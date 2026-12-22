use crate::Result;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{ErrorKind, Write},
    ops::Bound,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::OnceLock,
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

/// Names the traced run gave to files. An import reads the filesystem after the
/// run, when a moved directory may be back and a temporary symlink may be gone.
#[derive(Default)]
pub(crate) struct Names {
    /// New name to the name in the checkout, for tracked files and for
    /// directories that hold them.
    moved: BTreeMap<PathBuf, Given>,
    /// Symlink to its target, as the run wrote it.
    links: BTreeMap<PathBuf, Given>,
}

struct Given {
    is: PathBuf,
    /// The last trace line at which a lookup could still use this name.
    until: usize,
}

impl Names {
    /// The name the checkout has for what was called `name` at `line`.
    pub(crate) fn kept<'a>(&self, name: &'a Path, line: usize) -> Cow<'a, Path> {
        if self.moved.is_empty() {
            return Cow::Borrowed(name);
        }
        name.ancestors()
            .find_map(|dir| {
                let given = self.moved.get(dir).filter(|given| line <= given.until)?;
                rebase(name, dir, &given.is)
            })
            .map_or(Cow::Borrowed(name), Cow::Owned)
    }

    /// The symlink target `name` had at `line`: what the run wrote there, or else
    /// what the checkout has now.
    fn target(&self, name: &Path, line: usize) -> std::io::Result<Option<PathBuf>> {
        if let Some(given) = self.links.get(name).filter(|given| line <= given.until) {
            return Ok(Some(given.is.clone()));
        }
        let kept = self.kept(name, line);
        if fs::symlink_metadata(&kept)?.is_symlink() {
            fs::read_link(&kept).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Record a symlink the run made.
    pub(crate) fn link(&mut self, name: PathBuf, target: PathBuf, line: usize) {
        retire(&mut self.moved, &name, line);
        let until = usize::MAX;
        self.links.insert(name, Given { is: target, until });
    }

    /// Whether the run made a symlink.
    pub(crate) fn has_links(&self) -> bool {
        !self.links.is_empty()
    }

    /// Record that the run removed `name`. `line` is where the name ended.
    pub(crate) fn unlink(&mut self, name: &Path, line: usize) {
        retire(&mut self.links, name, line);
    }

    /// Record renames that took effect together: one, or the two halves of an
    /// exchange. `line` is where the old names ended.
    pub(crate) fn rename(&mut self, repo: &Repository, pairs: &[(PathBuf, PathBuf)], line: usize) {
        let (mut moved, mut links) = (Vec::new(), Vec::new());
        for (from, to) in pairs {
            let kept = self.kept(from, usize::MAX).into_owned();
            if repo.holds_tracked(&kept) {
                moved.push((to.clone(), kept));
            }
            moved.extend(carried(&self.moved, from, to));
            links.extend(carried(&self.links, from, to));
        }
        for (from, to) in pairs {
            for name in [from, to] {
                retire(&mut self.moved, name, line);
                retire(&mut self.links, name, line);
            }
        }
        let until = usize::MAX;
        for (name, is) in moved {
            // Back under its own name, it needs no entry.
            if name != is {
                self.moved.insert(name, Given { is, until });
            }
        }
        for (name, is) in links {
            self.links.insert(name, Given { is, until });
        }
    }
}

/// `path` with the leading `from` replaced by `to`.
pub(crate) fn rebase(path: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(from).ok()?;
    Some(if rest.as_os_str().is_empty() {
        to.to_owned()
    } else {
        to.join(rest)
    })
}

/// Names at or below `from` that are still in use, as they read below `to`.
fn carried(names: &BTreeMap<PathBuf, Given>, from: &Path, to: &Path) -> Vec<(PathBuf, PathBuf)> {
    names
        .range::<Path, _>((Bound::Included(from), Bound::Unbounded))
        .take_while(|(name, _)| name.starts_with(from))
        .filter(|(_, given)| given.until == usize::MAX)
        .filter_map(|(name, given)| Some((rebase(name, from, to)?, given.is.clone())))
        .collect()
}

/// End every name at or below `top` after `line`.
fn retire(names: &mut BTreeMap<PathBuf, Given>, top: &Path, line: usize) {
    for (_, given) in names
        .range_mut::<Path, _>((Bound::Included(top), Bound::Unbounded))
        .take_while(|(name, _)| name.starts_with(top))
    {
        given.until = given.until.min(line);
    }
}

/// A manifest from the same checkout and revision as the capture.
pub struct Repository {
    root: PathBuf,
    tracked: BTreeSet<String>,
    is_git: bool,
    hard_links: OnceLock<BTreeMap<FileId, Vec<String>>>,
}

/// The device and the inode of a file, the same for all its names.
type FileId = (u64, u64);

/// The identity of what stands at `path`, and whether other names lead to it too.
#[cfg(unix)]
fn file_id(path: &Path) -> Option<(FileId, bool)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).ok()?;
    (!meta.is_dir()).then(|| ((meta.dev(), meta.ino()), meta.nlink() > 1))
}

#[cfg(not(unix))]
fn file_id(_: &Path) -> Option<(FileId, bool)> {
    None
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
            hard_links: OnceLock::new(),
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

    /// Whether `path` is a tracked file or a directory above one.
    fn holds_tracked(&self, path: &Path) -> bool {
        if self.root.starts_with(path) {
            return !self.tracked.is_empty();
        }
        let Some(name) = path.strip_prefix(&self.root).ok().and_then(Path::to_str) else {
            return false;
        };
        let inside = format!("{name}/");
        self.tracked.contains(name)
            || self
                .tracked
                .range(inside.clone()..)
                .next()
                .is_some_and(|tracked| tracked.starts_with(&inside))
    }

    pub fn tracked_paths(&self) -> &BTreeSet<String> {
        &self.tracked
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The tracked files that have other names too, as they were when this was
    /// first asked. `skiptrace run` asks before the command starts, which can
    /// put another file under a tracked name.
    pub fn hard_links(&self) -> &BTreeMap<(u64, u64), Vec<String>> {
        self.hard_links.get_or_init(|| {
            let mut links: BTreeMap<_, Vec<_>> = BTreeMap::new();
            for name in &self.tracked {
                if let Some((id, true)) = file_id(&self.root.join(name)) {
                    links.entry(id).or_default().push(name.clone());
                }
            }
            links
        })
    }

    /// The tracked names of the file at `path`: its own, or those of a tracked
    /// file that `path` is another hard link of.
    pub fn tracked_names(&self, path: &Path) -> Vec<&str> {
        if let Some(name) = path.strip_prefix(&self.root).ok().and_then(Path::to_str)
            && let Some(name) = self.tracked.get(name)
        {
            return vec![name];
        }
        let links = self.hard_links();
        if links.is_empty() {
            return Vec::new();
        }
        file_id(path)
            .and_then(|(id, _)| links.get(&id))
            .map_or_else(Vec::new, |names| names.iter().map(String::as_str).collect())
    }

    fn record(&self, path: &Path, seen: &mut BTreeSet<String>) {
        seen.extend(self.tracked_names(path).into_iter().map(str::to_owned));
    }

    pub(crate) fn resolve(
        &self,
        path: &Path,
        follow: bool,
        seen: &mut BTreeSet<String>,
    ) -> Result<PathBuf> {
        self.resolve_during(path, follow, seen, &Names::default(), 0)
    }

    /// Walk in kernel order so that a symlink followed by ".." uses its target's
    /// parent. `names` holds what the run had renamed or linked by `line`. The
    /// result is the name at that time; `seen` gets the names in the checkout.
    pub(crate) fn resolve_during(
        &self,
        path: &Path,
        follow: bool,
        seen: &mut BTreeSet<String>,
        names: &Names,
        line: usize,
    ) -> Result<PathBuf> {
        let mut links = 0;
        self.walk(&self.root.join(path), follow, seen, &mut links, names, line)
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
        self.resolve_ghost_during(path, &Names::default(), 0)
    }

    /// [`Self::resolve_ghost`] with the names the run had given by `line`.
    pub(crate) fn resolve_ghost_during(
        &self,
        path: &Path,
        names: &Names,
        line: usize,
    ) -> Option<String> {
        let mut links = 0;
        let normalized = self.walk_ghost(&self.root.join(path), &mut links, names, line)?;
        let kept = names.kept(&normalized, line);
        let relative = kept.strip_prefix(&self.root).ok()?;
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

    fn walk_ghost(
        &self,
        path: &Path,
        links: &mut usize,
        names: &Names,
        line: usize,
    ) -> Option<PathBuf> {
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
                    match names.target(&here, line) {
                        Ok(Some(target)) => {
                            *links += 1;
                            if *links > 40 {
                                return None;
                            }
                            here.pop();
                            here = self.walk_ghost(&here.join(target), links, names, line)?;
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            missing = true;
                        }
                        Err(_) => return None,
                        Ok(None) => (),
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
        names: &Names,
        line: usize,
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
                    let kept = names.kept(&here, line);
                    match names.target(&here, line) {
                        Ok(Some(target)) => {
                            self.record(&kept, seen);
                            *links += 1;
                            if *links > 40 {
                                return Err("too many symbolic links".into());
                            }
                            here.pop();
                            here = self.walk(&here.join(target), true, seen, links, names, line)?;
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            if self.tracked.contains(
                                kept.strip_prefix(&self.root)
                                    .ok()
                                    .and_then(Path::to_str)
                                    .unwrap_or(""),
                            ) {
                                return Err(format!(
                                    "tracked path missing during resolution: {}",
                                    kept.display()
                                ));
                            }
                        }
                        Err(e) => return Err(format!("resolve {}: {e}", kept.display())),
                        Ok(None) => (),
                    }
                }
                Component::Prefix(_) => return Err("expected a Unix path".into()),
            }
        }
        self.record(&names.kept(&here, line), seen);
        Ok(here)
    }
}
