use crate::Result;
use std::{
    collections::BTreeSet,
    env, fs,
    io::Write,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

/// Settings forced on every `git` invocation so untrusted repository config
/// (such as `core.fsmonitor` or `core.hooksPath`) cannot execute programs.
const HARDENED_GIT_CONFIG: [&str; 13] = [
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "diff.external=",
    "core.pager=cat",
    "credential.helper=",
    "core.sshCommand=false",
    "protocol.allow=never",
    "protocol.ext.allow=never",
    "safe.directory=*",
    "core.untrackedCache=false",
    "core.checkStat=default",
    "core.trustctime=true",
    "core.ignoreStat=false",
];

/// A manifest from the same checkout and revision as the capture.
pub struct Repository {
    root: PathBuf,
    tracked: BTreeSet<String>,
    is_git: bool,
}

impl Repository {
    pub fn new(root: &Path, tracked: impl IntoIterator<Item = String>) -> Result<Self> {
        let root = root
            .canonicalize()
            .map_err(|e| format!("repository root: {e}"))?;
        if !root.is_dir() {
            return Err("expected a repository directory".into());
        }
        let mut paths = BTreeSet::new();
        for path in tracked {
            if path.is_empty()
                || path.contains('\0')
                || path.split('/').any(|c| matches!(c, "" | "." | ".."))
            {
                return Err(format!("invalid manifest path: {path:?}"));
            }
            paths.insert(path);
        }
        Ok(Self {
            root,
            tracked: paths,
            is_git: false,
        })
    }

    /// Builds a read-only `git` command hardened against untrusted repository
    /// configuration (such as `core.fsmonitor` or `core.hooksPath`).
    pub fn hardened_git_command(root: &Path) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(root);
        for (key, _) in env::vars_os() {
            if let Some(name) = key.to_str()
                && name.starts_with("GIT_")
                && name != "GIT_EXEC_PATH"
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0");
        for cfg in HARDENED_GIT_CONFIG {
            cmd.arg("-c").arg(cfg);
        }
        cmd.arg("--no-replace-objects");
        cmd
    }

    pub fn git(root: &Path) -> Result<Self> {
        let not_git_root = || {
            format!(
                "--repo {}: not a git root; pass --manifest FILE",
                root.display()
            )
        };
        let run = |args: &[&str]| -> Result<Vec<u8>> {
            let out = Self::hardened_git_command(root)
                .args(args)
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("not a git repository") {
                    return Err(not_git_root());
                }
                return Err(format!("git failed: {stderr}"));
            }
            Ok(out.stdout)
        };
        if run(&["rev-parse", "--show-prefix"])? != b"\n" {
            return Err(not_git_root());
        }
        let bytes = run(&["ls-files", "--cached", "-z"])?;
        let data = String::from_utf8(bytes).map_err(|_| "manifest contains a non-UTF-8 path")?;
        let mut repo = Self::new(root, data.split_terminator('\0').map(str::to_owned))?;
        repo.is_git = true;
        Ok(repo)
    }

    /// Remove paths ignored by `.gitignore` when this repository was loaded from git.
    /// Keeps ephemeral build-output probes (like `target/debug/deps/libc.so.6`) out of
    /// ghost diagnostics without touching tracked files or non-git manifest checkouts.
    pub(crate) fn filter_ignored_ghosts(&self, ghosts: &mut BTreeSet<String>) {
        if !self.is_git || ghosts.is_empty() {
            return;
        }
        let all: Vec<String> = ghosts.iter().cloned().collect();
        let mut ignored = BTreeSet::new();
        // Batch under 16 KiB per invocation so writing stdin never blocks on a full pipe.
        let mut i = 0;
        while i < all.len() {
            let mut batch = Vec::new();
            while i < all.len() && (batch.is_empty() || batch.len() + all[i].len() < 16_384) {
                batch.extend_from_slice(all[i].as_bytes());
                batch.push(0);
                i += 1;
            }
            let Ok(mut child) = Self::hardened_git_command(&self.root)
                .args(["check-ignore", "-z", "--stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            else {
                return;
            };
            if let Some(mut stdin) = child.stdin.take()
                && stdin.write_all(&batch).is_err()
            {
                let _ = child.wait();
                return;
            }
            let Ok(out) = child.wait_with_output() else {
                return;
            };
            if out.status.success()
                && let Ok(text) = String::from_utf8(out.stdout)
            {
                for path in text.split_terminator('\0') {
                    ignored.insert(path.to_owned());
                }
            }
        }
        if !ignored.is_empty() {
            ghosts.retain(|p| !ignored.contains(p));
        }
    }

    pub(crate) fn is_tracked(&self, name: &str) -> bool {
        self.tracked.contains(name)
    }

    pub fn tracked_paths(&self) -> &BTreeSet<String> {
        &self.tracked
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn record(&self, path: &Path, seen: &mut BTreeSet<String>) {
        if let Ok(relative) = path.strip_prefix(&self.root)
            && let Some(name) = relative.to_str()
            && self.tracked.contains(name)
        {
            seen.insert(name.to_owned());
        }
    }

    /// Walk in kernel order so that a symlink followed by ".." uses its target's parent.
    pub(crate) fn resolve(
        &self,
        path: &Path,
        follow: bool,
        seen: &mut BTreeSet<String>,
    ) -> Result<PathBuf> {
        let mut links = 0;
        self.walk(&self.root.join(path), follow, seen, &mut links)
            .map_err(|e| {
                let raw = path.display().to_string();
                if e.contains(&raw) {
                    e
                } else {
                    format!("{e} (raw path: {raw})")
                }
            })
    }

    /// Normalize a failed (`ENOENT`) lookup relative to the repository root without
    /// requiring the missing target to exist. Returns `None` for paths outside the
    /// checkout, `.git` internals, already-tracked files, or unresolvable links.
    pub(crate) fn resolve_ghost(&self, path: &Path) -> Option<String> {
        let mut links = 0;
        let normalized = self.walk_ghost(&self.root.join(path), &mut links)?;
        let relative = normalized.strip_prefix(&self.root).ok()?;
        let name = relative.to_str()?;
        if name.is_empty()
            || name.contains('\0')
            || name == ".git"
            || name.starts_with(".git/")
            || self.tracked.contains(name)
            || name.split('/').any(|c| matches!(c, "" | "." | ".."))
        {
            return None;
        }
        Some(name.to_owned())
    }

    fn walk_ghost(&self, path: &Path, links: &mut usize) -> Option<PathBuf> {
        let mut here = PathBuf::new();
        let mut missing = false;
        for part in path.components() {
            match part {
                Component::RootDir => here.push("/"),
                Component::CurDir => (),
                Component::ParentDir => {
                    here.pop();
                }
                Component::Normal(name) => {
                    here.push(name);
                    if here.starts_with("/proc") {
                        return None;
                    }
                    if missing {
                        continue;
                    }
                    match fs::symlink_metadata(&here) {
                        Ok(m) if m.is_symlink() => {
                            *links += 1;
                            if *links > 40 {
                                return None;
                            }
                            let target = fs::read_link(&here).ok()?;
                            here.pop();
                            here = self.walk_ghost(&here.join(target), links)?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            missing = true;
                        }
                        Err(_) => return None,
                        Ok(_) => (),
                    }
                }
                Component::Prefix(_) => return None,
            }
        }
        Some(here)
    }

    fn walk(
        &self,
        path: &Path,
        follow: bool,
        seen: &mut BTreeSet<String>,
        links: &mut usize,
    ) -> Result<PathBuf> {
        let mut here = PathBuf::new();
        let mut parts = path.components().peekable();
        while let Some(part) = parts.next() {
            match part {
                Component::RootDir => here.push("/"),
                Component::CurDir => (),
                Component::ParentDir => {
                    here.pop();
                }
                Component::Normal(name) => {
                    here.push(name);
                    if parts.peek().is_none() && !follow {
                        break;
                    }
                    // procfs magic links refer to the tracee, not the importing process.
                    if here.starts_with("/proc") {
                        if matches!(
                            name.to_str(),
                            Some("cwd" | "root" | "fd" | "exe" | "map_files")
                        ) {
                            return Err(format!("process-relative magic link: {}", path.display()));
                        }
                        // Preserve the tracee-relative prefix for ordinary pseudo-files.
                        if matches!(name.to_str(), Some("self" | "thread-self")) {
                            continue;
                        }
                    }
                    match fs::symlink_metadata(&here) {
                        Ok(m) if m.is_symlink() => {
                            self.record(&here, seen);
                            *links += 1;
                            if *links > 40 {
                                return Err("too many symbolic links".into());
                            }
                            let target = fs::read_link(&here).map_err(|e| e.to_string())?;
                            here.pop();
                            here = self.walk(&here.join(target), true, seen, links)?;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if self.tracked.contains(
                                here.strip_prefix(&self.root)
                                    .ok()
                                    .and_then(Path::to_str)
                                    .unwrap_or(""),
                            ) {
                                return Err(format!(
                                    "tracked path missing during resolution: {}",
                                    here.display()
                                ));
                            }
                        }
                        Err(e) => return Err(format!("resolve {}: {e}", here.display())),
                        _ => (),
                    }
                }
                Component::Prefix(_) => return Err("expected a Unix path".into()),
            }
        }
        self.record(&here, seen);
        Ok(here)
    }
}
