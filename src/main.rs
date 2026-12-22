#![forbid(unsafe_code)]
#![deny(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "these macros panic when a write fails"
)]
use skiptrace::{
    AuditOptions, External, GlobDialect, JobSpec, Observation, Policy, PredicateQuantifier, Report,
    Repository, Result, Rules, Selector, WorkflowEvent, audit_with_options, blind_spots,
    evidence::{EvidenceMeta, Subject, blind_spots_evidence, to_sarif, to_thulite_evidence_v1},
    extract_dorny_filters, extract_github_workflow, observation_lines, printable, trace,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env,
    ffi::OsString,
    fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const STRACE_FILTER: &str = "trace=?open,openat,?openat2,?stat,?stat64,?lstat,?lstat64,newfstatat,?fstatat64,?statx,?access,faccessat,?faccessat2,?readlink,readlinkat,statfs,execve,?execveat,clone,?clone3,?fork,?vfork,chdir,fchdir,close,?close_range,dup,?dup2,dup3,fcntl,?fcntl64,getcwd,wait4,waitid,exit,exit_group,chroot,pivot_root,setns,unshare,mount,?move_mount,umount2,?rename,?renameat,?renameat2,?link,linkat,?symlink,symlinkat,?unlink,unlinkat,?io_uring_setup,?io_uring_enter,?io_uring_register,?open_by_handle_at,?pidfd_getfd,recvmsg,?recvmmsg,?recvmmsg_time64";

/// Node.js, CMake and other libuv programs open an io_uring for their event loop,
/// and file access through one is invisible here. The command gets the answer of
/// a kernel without io_uring, and falls back to calls that the trace shows.
const STRACE_INJECT: &str = "inject=?io_uring_setup:error=ENOSYS";

/// Everything before the path that `-o` writes to.
const STRACE_ARGS: [&str; 9] = [
    "-f",
    "-y",
    "-s",
    "4096",
    "-e",
    STRACE_FILTER,
    "-e",
    STRACE_INJECT,
    "-o",
];

const HELP: &str = "skiptrace: find CI path filters that miss files a job actually reads.
Traces real commands under Linux strace (or audits saved JSONL observations)
and reports uncovered reads, ENOENT ghost probes, and repo-wide blind spots.

Example:
  skiptrace run --repo . --job check --rules filters.yml --explain --suggest -- cargo check

Exit codes:
  0  checked inputs covered (or observe / blind-spots succeeded)
  1  selector miss (or ghost miss with --fail-on-ghosts, or blind spot with --fail-on-blind-spots)
  2  inspection error, incomplete trace, or strict evidence gap (exit 2 wins over a miss)

Usage:
  skiptrace run --repo DIR --job ID [--revision REV] [--feature NAME]...
                [--rules FILE | --github-workflow FILE | --dorny-filters FILE |
                 --selector-cmd EXECUTABLE] [--dorny-quantifier some|every]
                [--out JSONL] [--keep-trace FILE] [--glob-dialect default|github]
                [--workflow-event push|pull_request] [--base-rules FILE]
                [--strict] [--require-job JOB[=FEATURE,...]]... [--min-paths N]
                [--allow-nonzero-root] [--show-cmd-output] [--ghosts] [--fail-on-ghosts]
                [--explain] [--suggest] [--blind-spots] [--html FILE] [--json]
                [--evidence FILE] [--sarif FILE]
                -- CMD [ARGS...]
  skiptrace observe --repo DIR --trace FILE --job ID --revision REV
                    [--feature NAME]... [--allow-nonzero-root] [--ghosts] [--out JSONL]
  skiptrace audit --repo DIR (--observations JSONL | --trace FILE --job ID --revision REV)
                  (--rules FILE | --github-workflow FILE | --dorny-filters FILE |
                   --selector-cmd EXECUTABLE) [--dorny-quantifier some|every]
                  [--glob-dialect default|github] [--workflow-event push|pull_request]
                  [--base-rules FILE] [--strict] [--require-job JOB[=FEATURE,...]]...
                  [--min-paths N] [--allow-nonzero-root] [--ghosts] [--fail-on-ghosts]
                  [--explain] [--suggest] [--blind-spots] [--html FILE] [--json]
                  [--evidence FILE] [--sarif FILE]
  skiptrace blind-spots --repo DIR
                  (--rules FILE | --github-workflow FILE | --dorny-filters FILE)
                  [--manifest FILE] [--format text|json] [--html FILE]
                  [--evidence FILE] [--fail-on-blind-spots]
  skiptrace extract-rules (--dorny-filters FILE | --github-workflow FILE)
                  [--dorny-quantifier some|every] [--workflow-event EVENT] [--out FILE]
  skiptrace --version | -V

Options:
  --manifest FILE         UTF-8 tracked paths, one per line (default: git ls-files -z)
  --cwd DIR               initial trace cwd, relative to --repo or absolute (default: repo root)
  --feature NAME          feature active during the traced run (repeatable)
  --glob-dialect DIALECT  rule pattern dialect: default or github
  --github-workflow FILE  extract static on.push/on.pull_request paths or paths-ignore
  --workflow-event EVENT  disambiguate workflow trigger: push or pull_request
  --dorny-filters FILE    read dorny/paths-filter groups from a filters file, or from inline
                          'filters: |' steps of a workflow; a group name acts as the job ID
  --dorny-quantifier Q    predicate-quantifier of a filters file: some (default) or every
  --base-rules FILE       compare OLD rules against NEW rules (newly/previously missed, newly covered)
  --require-job JOB       job that must be observed, or JOB=feat,feat for that feature set
  --min-paths N           minimum unique tracked paths per required job (enforced under --strict)
  --strict                exit 2 when evidence floor fails or a required job is absent
  --allow-nonzero-root    allow root traced command to exit nonzero without failing the trace
  --show-cmd-output       pass traced command stdout through instead of suppressing it by default
  --ghosts                capture and audit failed ENOENT probes inside the repository root
  --fail-on-ghosts        exit 1 on uncovered ghost ENOENT probes (implies --ghosts)
  --explain               print matching/negating rule provenance for each miss
  --suggest               compute and replay minimal faithful literal rules with blast radius
  --blind-spots           add tracked files that no job filter selects (never changes the exit)
  --fail-on-blind-spots   exit 1 from blind-spots when a tracked file is selected by no job
  --html FILE             write a self-contained HTML coverage/audit matrix page to FILE
  --evidence FILE         write thulite-evidence-v1 JSON report to FILE
  --sarif FILE            write SARIF 2.1.0 report to FILE (executionSuccessful: false on exit 2)
  --out JSONL             write canonical observation JSONL to FILE
  --keep-trace FILE       also write the raw strace capture to FILE

Under run, CMD inherits stdin and stderr while its stdout is suppressed by default (printing a
tail to stderr on nonzero exit) so the audit report owns the terminal. Pass --show-cmd-output
to stream CMD's stdout (to stderr when skiptrace writes a report/JSONL to stdout, or to stdout
when only --out FILE is written). Set NO_COLOR=1 to disable TTY ANSI colors.
Absent observations, incomplete traces and selector misses are reported apart.
Observations never authorize skipping a job.";

/// Options that only make sense where a selector is audited.
const AUDIT_ONLY: &[&str] = &[
    "--strict",
    "--require-job",
    "--min-paths",
    "--explain",
    "--suggest",
    "--fail-on-ghosts",
    "--blind-spots",
    "--rules",
    "--github-workflow",
    "--workflow-event",
    "--dorny-filters",
    "--dorny-quantifier",
    "--glob-dialect",
    "--base-rules",
    "--selector-cmd",
    "--evidence",
    "--sarif",
    "--html",
];

/// Options that name a file to read.
const INPUTS: &[&str] = &[
    "--manifest",
    "--trace",
    "--observations",
    "--rules",
    "--github-workflow",
    "--dorny-filters",
    "--base-rules",
];

/// Options that name a file to write.
const OUTPUTS: &[&str] = &["--out", "--keep-trace", "--html", "--evidence", "--sarif"];

/// Options that only the `blind-spots` command takes.
const MATRIX_ONLY: &[&str] = &["--format", "--fail-on-blind-spots"];

fn use_color() -> bool {
    if env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if env::var_os("TERM").is_some_and(|t| t == "dumb") {
        return false;
    }
    std::io::stdout().is_terminal()
}

#[derive(Default)]
struct Args {
    values: BTreeMap<String, String>,
    features: Vec<String>,
    require: Vec<String>,
    seen: BTreeSet<String>,
    json: bool,
    strict: bool,
    allow_nonzero_root: bool,
    show_cmd_output: bool,
    ghosts: bool,
    fail_on_ghosts: bool,
    explain: bool,
    suggest: bool,
    blind_spots: bool,
    fail_on_blind_spots: bool,
}

/// The files that this process was started with, open for reading, as descriptor and path.
/// The command inherits them, so no call in its trace names them.
#[cfg(unix)]
fn open_inputs() -> Vec<(String, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            // The link's own mode says how the descriptor was opened.
            let mode = entry.metadata().ok()?.permissions().mode();
            let path = fs::read_link(entry.path()).ok()?;
            (mode & 0o400 != 0).then(|| Some((entry.file_name().into_string().ok()?, path)))?
        })
        .collect()
}

#[cfg(not(unix))]
fn open_inputs() -> Vec<(String, PathBuf)> {
    Vec::new()
}

/// What tells one file from another: every path to a regular file gives the same answer,
/// and so does every path to a place where there is no file yet. Devices and pipes have none.
fn file_id(path: &Path) -> Option<PathBuf> {
    match fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) if meta.is_file() => {
            use std::os::unix::fs::MetadataExt as _;
            Some(PathBuf::from(format!("{}:{}", meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        Ok(meta) if meta.is_file() => fs::canonicalize(path).ok(),
        Ok(_) => None,
        Err(_) => {
            // A link to a file that is not there yet names that file. Linux follows 40 links.
            let mut path = path.to_path_buf();
            for _ in 0..40 {
                let Ok(target) = fs::read_link(&path) else {
                    break;
                };
                path.pop();
                path.push(target);
            }
            let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
            let folder = fs::canonicalize(folder.unwrap_or(Path::new("."))).ok()?;
            Some(folder.join(path.file_name()?))
        }
    }
}

impl Args {
    fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
        let mut a = Self::default();
        while let Some(flag) = it.next() {
            let switch = match flag.as_str() {
                "--json" => Some(&mut a.json),
                "--strict" => Some(&mut a.strict),
                "--allow-nonzero-root" => Some(&mut a.allow_nonzero_root),
                "--show-cmd-output" | "--passthrough-output" => Some(&mut a.show_cmd_output),
                "--ghosts" => Some(&mut a.ghosts),
                "--fail-on-ghosts" => Some(&mut a.fail_on_ghosts),
                "--explain" => Some(&mut a.explain),
                "--suggest" => Some(&mut a.suggest),
                "--blind-spots" => Some(&mut a.blind_spots),
                "--fail-on-blind-spots" => Some(&mut a.fail_on_blind_spots),
                "--repo" | "--trace" | "--job" | "--revision" | "--feature" | "--cwd"
                | "--manifest" | "--rules" | "--github-workflow" | "--workflow-event"
                | "--dorny-filters" | "--dorny-quantifier" | "--glob-dialect" | "--base-rules"
                | "--selector-cmd" | "--observations" | "--require-job" | "--min-paths"
                | "--out" | "--keep-trace" | "--evidence" | "--sarif" | "--html" | "--format" => {
                    None
                }
                _ => return Err(format!("unexpected argument {flag:?}")),
            };
            a.seen.insert(flag.clone());
            if let Some(switch) = switch {
                if std::mem::replace(switch, true) {
                    return Err(format!("duplicate {flag}"));
                }
                continue;
            }
            // `-` would become the name of a file; `./-` names one that is really called that.
            let option = if OUTPUTS.contains(&flag.as_str()) {
                "-"
            } else {
                "--"
            };
            let val = it
                .next()
                .filter(|s| !s.is_empty() && !s.starts_with(option))
                .ok_or_else(|| format!("missing value for {flag}"))?;
            if flag == "--feature" {
                a.features.push(val);
            } else if flag == "--require-job" {
                a.require.push(val);
            } else if a.values.insert(flag.clone(), val).is_some() {
                return Err(format!("duplicate {flag}"));
            }
        }
        a.check_outputs(&[])?;
        Ok(a)
    }

    /// Refuses an output that would destroy an input, a file that the traced command
    /// names or gets open, or another output.
    fn check_outputs(&self, command: &[String]) -> Result<()> {
        let value = |flag: &str| self.values.get(flag).map(String::as_str);
        let repo = Path::new(value("--repo").unwrap_or("."));
        let workdir = repo.join(value("--cwd").unwrap_or("."));
        let mut taken: Vec<(PathBuf, String)> = INPUTS
            .iter()
            .filter_map(|flag| value(flag).map(PathBuf::from))
            .chain(value("--selector-cmd").map(|cmd| repo.join(cmd)))
            .filter_map(|path| Some((file_id(&path)?, "is an input file".into())))
            .chain(command.iter().filter_map(|word| {
                Some((
                    file_id(&workdir.join(word))?,
                    "is a file the command names".into(),
                ))
            }))
            .chain(open_inputs().iter().filter_map(|(_, path)| {
                Some((file_id(path)?, "is a file the command gets open".into()))
            }))
            .collect();
        for flag in OUTPUTS {
            let Some(path) = value(flag) else { continue };
            let Some(id) = file_id(Path::new(path)) else {
                continue;
            };
            if let Some((_, why)) = taken.iter().find(|(other, _)| *other == id) {
                return Err(format!("{flag} {path} {why}; write it somewhere else"));
            }
            taken.push((id, format!("names the same file as {flag}")));
        }
        Ok(())
    }

    /// Parse for a mode that works on captures rather than on the whole manifest.
    fn parse_capture(it: impl Iterator<Item = String>) -> Result<Self> {
        let args = Self::parse(it)?;
        if args.given(MATRIX_ONLY) {
            return Err("--format and --fail-on-blind-spots apply to blind-spots".into());
        }
        Ok(args)
    }

    fn given(&self, flags: &[&str]) -> bool {
        flags.iter().any(|flag| self.seen.contains(*flag))
    }

    fn allow_only(&self, mode: &str, allowed: &[&str]) -> Result<()> {
        match self.seen.iter().find(|f| !allowed.contains(&f.as_str())) {
            Some(flag) => Err(format!("{flag} does not apply to {mode}")),
            None => Ok(()),
        }
    }

    fn take(&mut self, key: &str) -> Result<String> {
        self.values
            .remove(key)
            .ok_or_else(|| format!("missing {key}"))
    }

    fn done(&self) -> Result<()> {
        if let Some(key) = self.values.keys().next() {
            return Err(format!("unexpected {key} for these inputs"));
        }
        if !self.features.is_empty() {
            return Err("--feature requires --trace or run".into());
        }
        Ok(())
    }

    fn policy(&mut self) -> Result<Policy> {
        let mut require = Vec::new();
        for raw in &self.require {
            let spec = JobSpec::parse(raw)?;
            if require.contains(&spec) {
                return Err(format!("duplicate --require-job {raw}"));
            }
            require.push(spec);
        }
        let min_paths = match self.values.remove("--min-paths") {
            Some(raw) => {
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --min-paths {raw:?}"))?;
                if n == 0 {
                    return Err("--min-paths must be at least 1".into());
                }
                Some(n)
            }
            None => None,
        };
        Ok(Policy {
            strict: self.strict,
            require,
            min_paths,
        })
    }

    fn has_selector(&self) -> bool {
        self.values.contains_key("--rules")
            || self.values.contains_key("--github-workflow")
            || self.values.contains_key("--dorny-filters")
            || self.values.contains_key("--selector-cmd")
    }
}

/// Reads input files once, so that a receipt digests the bytes that were used.
#[derive(Default)]
struct Inputs {
    subjects: Vec<Subject>,
}

impl Inputs {
    fn read(&mut self, role: &str, path: &str) -> Result<String> {
        let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        self.subjects.push(Subject::new(role, path, &bytes));
        String::from_utf8(bytes).map_err(|_| format!("{path}: not valid UTF-8"))
    }

    fn repository(&mut self, args: &mut Args) -> Result<Repository> {
        let root = args.take("--repo")?;
        let root = Path::new(&root);
        if let Some(path) = args.values.remove("--manifest") {
            let text = self.read("manifest", &path)?;
            return Repository::new(root, text.lines().map(str::to_owned));
        }
        let repo = Repository::git(root)?;
        let mut listing = String::new();
        for path in repo.tracked_paths() {
            listing.push_str(path);
            listing.push('\0');
        }
        self.subjects.push(Subject::new(
            "manifest",
            "git ls-files -z",
            listing.as_bytes(),
        ));
        Ok(repo)
    }

    fn selector_command(&mut self, command: &str, repo_root: &Path) -> Result<()> {
        let path = if command.contains('/') {
            repo_root.join(command)
        } else {
            env::var_os("PATH")
                .iter()
                .flat_map(env::split_paths)
                .map(|dir| dir.join(command))
                .find(|path| path.is_file())
                .ok_or_else(|| format!("selector {command:?} not found on PATH"))?
        };
        let bytes = fs::read(&path).map_err(|e| format!("selector {command:?}: {e}"))?;
        self.subjects
            .push(Subject::new("selector_cmd", command, &bytes));
        Ok(())
    }
}

/// `strace -o` runs its argument as a shell command when it starts with `!` or
/// `|`. Refuse such a path, and pass every other one as an absolute path.
fn trace_output_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().as_encoded_bytes().starts_with(b"!")
        || path.as_os_str().as_encoded_bytes().starts_with(b"|")
    {
        return Err(format!(
            "refusing trace path {path:?}: strace runs an output path that starts with '!' or '|' as a command"
        ));
    }
    std::path::absolute(path).map_err(|e| format!("trace path {path:?}: {e}"))
}

/// How long to wait for the end of the trace stream after `strace` exits. Only
/// a process that reopened the pipe through `/proc` can hold it open longer.
const TRACE_DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// `strace` writes its trace into a pipe that this process reads. A file on a
/// full or failing disk loses whole lines while `strace` keeps going, and a
/// trace with lines missing can parse as complete. A pipe cannot drop data.
struct TracePipe {
    writer: Option<fs::File>,
    /// What `strace -o` opens: this process's descriptor for the write end.
    target: PathBuf,
    done: mpsc::Receiver<std::io::Result<Vec<u8>>>,
}

impl TracePipe {
    #[cfg(not(unix))]
    fn open() -> Result<Self> {
        Err("skiptrace run needs Linux".into())
    }

    #[cfg(unix)]
    fn open() -> Result<Self> {
        let (mut reader, writer) = std::io::pipe().map_err(|e| format!("trace pipe: {e}"))?;
        let writer = fs::File::from(std::os::fd::OwnedFd::from(writer));
        let target = PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            std::os::fd::AsRawFd::as_raw_fd(&writer)
        ));
        // `strace` resolves the target with the same /proc. Check that it names
        // this pipe and not a descriptor of some other process.
        let ours = writer.metadata().map_err(|e| format!("trace pipe: {e}"))?;
        let seen = fs::metadata(&target).map_err(|e| {
            format!(
                "trace pipe {}: {e} (skiptrace run needs /proc)",
                target.display()
            )
        })?;
        {
            use std::os::unix::fs::MetadataExt;
            if (seen.dev(), seen.ino()) != (ours.dev(), ours.ino()) {
                return Err(format!(
                    "trace pipe {} names another file (is /proc from another PID namespace?)",
                    target.display()
                ));
            }
        }
        let (tx, done) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = tx.send(reader.read_to_end(&mut bytes).map(|_| bytes));
        });
        Ok(Self {
            writer: Some(writer),
            target,
            done,
        })
    }

    /// Close this end and return everything `strace` wrote. Call it after `strace` exited.
    fn finish(mut self) -> Result<String> {
        drop(self.writer.take());
        let bytes = match self.done.recv_timeout(TRACE_DRAIN_LIMIT) {
            Ok(read) => read.map_err(|e| format!("read trace: {e}"))?,
            Err(_) => {
                return Err(format!(
                    "trace stream still open {}s after strace exited: another process holds it",
                    TRACE_DRAIN_LIMIT.as_secs()
                ));
            }
        };
        String::from_utf8(bytes).map_err(|_| "read trace: not valid UTF-8".into())
    }
}

/// A kept trace that names the tracked files among `inputs`, which the command was
/// started with. Each gets the line that `strace` prints when a program asks about an
/// open file, behind the line of the command's own start.
fn with_open_inputs(trace: &str, repo: &Repository, inputs: &[(String, PathBuf)]) -> String {
    let (first, rest) = trace.split_at(trace.find('\n').map_or(trace.len(), |end| end + 1));
    let Some((pid, _)) = first
        .split_once("execve(")
        .filter(|_| first.ends_with("= 0\n"))
    else {
        return trace.to_owned();
    };
    let mut out = first.to_owned();
    for (fd, path) in inputs {
        if repo.tracked_names(path).is_empty() {
            continue;
        }
        out.push_str(&format!("{pid}newfstatat({fd}<"));
        for byte in path.as_os_str().as_encoded_bytes() {
            if matches!(byte, b' '..=b'~') && !b"<>\"\\".contains(byte) {
                out.push(char::from(*byte));
            } else {
                out.push_str(&format!("\\{byte:03o}"));
            }
        }
        out.push_str(">, \"\", {...}, AT_EMPTY_PATH) = 0\n");
    }
    out + rest
}

/// Writes an answer to stdout. A reader that left early, such as `head`, is not an error.
fn print_out(text: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(format!("write to stdout: {e}")),
        _ => Ok(()),
    }
}

/// Writes a message to stderr. If that fails too, the exit code still tells.
fn print_err(text: &str) {
    // Only the help that some errors end with has lines of its own.
    let text = match text.strip_suffix(HELP) {
        Some(message) => format!("{}\n\n{HELP}", printable(message.trim_end())),
        None => printable(text),
    };
    let _ = writeln!(io::stderr(), "{text}");
}

fn write_output(path: &str, contents: &str) -> Result<()> {
    fs::write(path, contents).map_err(|e| format!("write {path}: {e}"))
}

fn detect_strace_version() -> Result<String> {
    let out = Command::new("strace")
        .arg("--version")
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                String::from("strace not found on PATH (install strace on Linux)")
            } else {
                format!("strace --version: {e}")
            }
        })?;
    if !out.status.success() {
        return Err(format!(
            "strace --version failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    let version = first
        .rsplit_once("version ")
        .map_or(first.as_str(), |(_, v)| v.trim());
    Ok(if version.is_empty() {
        String::from("unknown")
    } else {
        version.to_owned()
    })
}

fn default_revision(repo_root: &Path) -> String {
    Repository::hardened_git_command(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .unwrap_or_else(|| String::from("worktree"))
}

struct BuiltSelector {
    selector: Box<dyn Selector>,
    base_selector: Option<Box<dyn Selector>>,
    selector_kind: &'static str,
    glob_dialect: Option<GlobDialect>,
}

impl BuiltSelector {
    fn from_args(args: &mut Args, repo_root: &Path, inputs: &mut Inputs) -> Result<Self> {
        const SOURCES: [&str; 4] = [
            "--rules",
            "--github-workflow",
            "--dorny-filters",
            "--selector-cmd",
        ];
        let mut sources = SOURCES
            .iter()
            .filter_map(|flag| Some((*flag, args.values.remove(*flag)?)));
        let (source, path) = sources.next().ok_or(
            "missing selector (--rules, --github-workflow, --dorny-filters, or --selector-cmd)",
        )?;
        if sources.next().is_some() {
            return Err(
                "pass only one of --rules, --github-workflow, --dorny-filters, or --selector-cmd"
                    .into(),
            );
        }
        let event = args
            .values
            .remove("--workflow-event")
            .map(|raw| WorkflowEvent::parse(&raw))
            .transpose()?;
        let quantifier = args
            .values
            .remove("--dorny-quantifier")
            .map(|raw| PredicateQuantifier::parse(&raw))
            .transpose()?;
        let dialect = args
            .values
            .remove("--glob-dialect")
            .map(|raw| GlobDialect::parse(&raw))
            .transpose()?;
        if event.is_some() && source != "--github-workflow" {
            return Err("--workflow-event requires --github-workflow".into());
        }
        if quantifier.is_some() && source != "--dorny-filters" {
            return Err("--dorny-quantifier requires --dorny-filters".into());
        }
        if dialect.is_some() && !matches!(source, "--rules" | "--github-workflow") {
            return Err("--glob-dialect applies to --rules or --github-workflow".into());
        }

        let (selector, selector_kind, glob_dialect): (Box<dyn Selector>, _, _) = match source {
            "--rules" => {
                let dialect = dialect.unwrap_or_default();
                let rules = Rules::parse_with_dialect(&inputs.read("rules", &path)?, dialect)?;
                (Box::new(rules), "rules", Some(dialect))
            }
            "--github-workflow" => {
                let dialect = dialect.unwrap_or(GlobDialect::Github);
                let text = inputs.read("github_workflow", &path)?;
                let rules = extract_github_workflow(&text, event, dialect)?;
                (Box::new(rules), "github-workflow", Some(dialect))
            }
            "--dorny-filters" => {
                let rules =
                    extract_dorny_filters(&inputs.read("dorny_filters", &path)?, quantifier)?;
                let dialect = rules.dialect();
                (Box::new(rules), "dorny-filters", Some(dialect))
            }
            _ => {
                if args.values.contains_key("--evidence") {
                    inputs.selector_command(&path, repo_root)?;
                }
                (
                    Box::new(External::new(path, repo_root)),
                    "selector-cmd",
                    None,
                )
            }
        };
        let base_selector: Option<Box<dyn Selector>> = match args.values.remove("--base-rules") {
            Some(path) => Some(Box::new(Rules::parse_with_dialect(
                &inputs.read("base_rules", &path)?,
                glob_dialect.unwrap_or_default(),
            )?)),
            None => None,
        };
        Ok(Self {
            selector,
            base_selector,
            selector_kind,
            glob_dialect,
        })
    }

    fn rules(&self, purpose: &str) -> Result<&Rules> {
        self.selector.as_rules().ok_or_else(|| {
            format!("{purpose} requires --rules, --github-workflow, or --dorny-filters")
        })
    }

    fn meta(&self, command: &str, inputs: Inputs, strace_version: Option<String>) -> EvidenceMeta {
        EvidenceMeta {
            command: command.into(),
            subjects: inputs.subjects,
            strace_version,
            selector_kind: Some(self.selector_kind.into()),
            glob_dialect: self.glob_dialect.map(|d| d.as_str().into()),
        }
    }
}

/// Everything an audit needs from the command line, checked before any capture.
struct AuditPlan {
    built: BuiltSelector,
    policy: Policy,
    evidence_path: Option<String>,
    sarif_path: Option<String>,
    html_path: Option<String>,
    strace_version: Option<String>,
    flags: Args,
}

impl AuditPlan {
    fn from_args(mut args: Args, repo: &Repository, inputs: &mut Inputs) -> Result<Self> {
        let built = BuiltSelector::from_args(&mut args, repo.root(), inputs)?;
        if args.blind_spots {
            built.rules("--blind-spots")?;
        }
        let evidence_path = args.values.remove("--evidence");
        let sarif_path = args.values.remove("--sarif");
        let html_path = args.values.remove("--html");
        let policy = args.policy()?;
        args.done()?;
        Ok(Self {
            built,
            policy,
            evidence_path,
            sarif_path,
            html_path,
            strace_version: None,
            flags: args,
        })
    }

    fn finish(
        &self,
        command: &str,
        repo: &Repository,
        runs: &[Observation],
        unknown: Vec<String>,
        issue: Option<String>,
        mut inputs: Inputs,
    ) -> Result<u8> {
        let flags = &self.flags;
        let options = AuditOptions {
            check_ghosts: flags.ghosts || flags.fail_on_ghosts,
            fail_on_ghosts: flags.fail_on_ghosts,
            explain: flags.explain,
            suggest: flags.suggest,
            base_selector: self.built.base_selector.as_deref(),
        };
        let mut report = if runs.is_empty() && !unknown.is_empty() {
            let mut r = Report::default();
            r.check_ghosts = options.check_ghosts;
            r.fail_on_ghosts = options.fail_on_ghosts;
            r.explain = options.explain;
            r
        } else {
            audit_with_options(repo, runs, self.built.selector.as_ref(), &options)
        };
        report.unknown_traces += unknown.len();
        report.errors.extend(unknown);
        report.errors.extend(issue);
        report.apply_policy(runs, &self.policy);
        if flags.suggest {
            report.suppress_suggestion_if_incomplete();
        }
        if flags.blind_spots {
            report.blind_spots = Some(blind_spots(repo, self.built.rules("--blind-spots")?)?);
        }
        if let Some(path) = &self.html_path {
            let current = self.built.selector.as_rules();
            let html = match (
                current,
                self.built.base_selector.as_ref().and_then(|b| b.as_rules()),
            ) {
                (Some(new), Some(old)) => report.to_html_with_base(repo, new, old),
                _ => report.to_html(repo, current),
            };
            write_output(path, &html)?;
            inputs
                .subjects
                .push(Subject::new("html_report", path, html.as_bytes()));
        }

        if let Some(path) = &self.evidence_path {
            let meta = self
                .built
                .meta(command, inputs, self.strace_version.clone());
            write_output(
                path,
                &format!("{}\n", to_thulite_evidence_v1(&report, &meta)),
            )?;
        }
        if let Some(path) = &self.sarif_path {
            write_output(path, &format!("{}\n", to_sarif(&report)))?;
        }
        let text = if flags.json {
            report.to_json()
        } else {
            report.text_styled(use_color())
        };
        print_out(&format!("{text}\n"))?;
        Ok(report.exit_code())
    }
}

const STDOUT_TAIL_LIMIT: usize = 4096;

fn drain_tail(mut stream: impl Read) -> Vec<u8> {
    let mut ring = VecDeque::with_capacity(STDOUT_TAIL_LIMIT);
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if n >= STDOUT_TAIL_LIMIT {
                    ring.clear();
                    ring.extend(&buf[n - STDOUT_TAIL_LIMIT..n]);
                } else {
                    let overflow = (ring.len() + n).saturating_sub(STDOUT_TAIL_LIMIT);
                    ring.drain(..overflow);
                    ring.extend(&buf[..n]);
                }
            }
        }
    }
    ring.into_iter().collect()
}

fn run_capture(raw_args: Vec<String>) -> Result<u8> {
    let Some(sep) = raw_args.iter().position(|a| a == "--") else {
        return Err("skiptrace run requires -- CMD [ARGS...]".into());
    };
    let flag_args = raw_args[..sep].to_vec();
    let cmd_args = &raw_args[sep + 1..];
    if cmd_args.is_empty() {
        return Err("missing command after --".into());
    }

    let mut args = Args::parse_capture(flag_args.into_iter())?;
    args.check_outputs(cmd_args)?;
    let keep_trace = args
        .values
        .remove("--keep-trace")
        .map(|path| trace_output_path(Path::new(&path)))
        .transpose()?;
    let mut inputs = Inputs::default();
    let repo = inputs.repository(&mut args)?;
    let job_id = args.take("--job")?;
    let revision = args
        .values
        .remove("--revision")
        .unwrap_or_else(|| default_revision(repo.root()));
    let cwd = args.values.remove("--cwd").unwrap_or_else(|| ".".into());
    let out_path = args.values.remove("--out");
    let show_cmd_output = args.show_cmd_output;
    let feature_set = std::mem::take(&mut args.features);
    let import_options = trace::ImportOptions {
        allow_nonzero_root: args.allow_nonzero_root,
        capture_ghosts: args.ghosts || args.fail_on_ghosts,
    };

    // Reject a bad filter or option before spending a whole run on it.
    let plan = if args.has_selector() {
        Some(AuditPlan::from_args(args, &repo, &mut inputs)?)
    } else if args.given(AUDIT_ONLY) {
        return Err(
            "audit options require --rules, --github-workflow, --dorny-filters, or --selector-cmd"
                .into(),
        );
    } else {
        args.done()?;
        None
    };

    let strace_version = detect_strace_version()?;
    let inherited = open_inputs();
    // Before the command starts, which can put another file under a tracked name.
    repo.hard_links();
    let trace_pipe = TracePipe::open()?;
    let workdir = repo
        .root()
        .join(&cwd)
        .canonicalize()
        .map_err(|e| format!("initial cwd: {e}"))?;

    // By default, suppress command stdout (keeping only a bounded 4 KiB tail in
    // constant memory in case the command exits nonzero) so the audit report owns
    // the terminal cleanly. --show-cmd-output streams stdout directly.
    let (status, stdout_tail) = if show_cmd_output {
        let command_stdout = if plan.is_some() || out_path.is_none() {
            Stdio::from(std::io::stderr())
        } else {
            Stdio::inherit()
        };
        let status = Command::new("strace")
            .current_dir(&workdir)
            .args(STRACE_ARGS)
            .arg(&trace_pipe.target)
            .arg("--")
            .args(cmd_args)
            .stdout(command_stdout)
            .status()
            .map_err(|e| format!("launch strace: {e}"))?;
        (status, Vec::new())
    } else {
        let mut child = Command::new("strace")
            .current_dir(&workdir)
            .args(STRACE_ARGS)
            .arg(&trace_pipe.target)
            .arg("--")
            .args(cmd_args)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("launch strace: {e}"))?;
        let reader = child
            .stdout
            .take()
            .map(|stream| thread::spawn(move || drain_tail(stream)));
        let status = child.wait().map_err(|e| format!("wait strace: {e}"))?;
        let tail = reader
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default();
        (status, tail)
    };
    if !status.success() && !import_options.allow_nonzero_root && !stdout_tail.is_empty() {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "--- command stdout (tail) ---");
        let _ = stderr.write_all(&stdout_tail);
        if !stdout_tail.ends_with(b"\n") {
            let _ = writeln!(stderr);
        }
    }

    let raw_trace = trace_pipe.finish()?;
    let kept_trace = keep_trace.map(|path| (path, with_open_inputs(&raw_trace, &repo, &inherited)));
    if let Some((path, text)) = &kept_trace {
        fs::write(path, text).map_err(|e| format!("write trace {}: {e}", path.display()))?;
    }
    let mut capture =
        trace::import_with_options(&repo, Path::new(&cwd), &raw_trace, &import_options);
    for (_, path) in &inherited {
        let names = repo.tracked_names(path);
        capture.paths.extend(names.into_iter().map(str::to_owned));
    }

    let mut issue = capture.error;
    if !status.success() && !import_options.allow_nonzero_root {
        let detail = format!("command {:?} exited with {status}", cmd_args[0]);
        issue = Some(match issue {
            Some(prev) => format!("{prev}; {detail}"),
            None => detail,
        });
    }

    let obs = Observation {
        revision,
        job_id,
        feature_set,
        observed_paths: capture.paths.into_iter().collect(),
        ghost_paths: capture.ghost_paths.into_iter().collect(),
        trace_complete: issue.is_none(),
    };
    obs.validate()?;
    let row = format!("{}\n", obs.to_json());
    if let Some(path) = &out_path {
        write_output(path, &row)?;
    }

    if let Some(mut plan) = plan {
        plan.strace_version = Some(strace_version);
        // A temporary trace holds process IDs and is gone afterwards, so the
        // receipt binds the observation derived from it.
        inputs
            .subjects
            .push(Subject::new("observation", "jsonl", row.as_bytes()));
        if let Some((path, text)) = &kept_trace {
            inputs.subjects.push(Subject::new(
                "trace",
                &path.to_string_lossy(),
                text.as_bytes(),
            ));
        }
        return plan.finish("run", &repo, &[obs], Vec::new(), issue, inputs);
    }
    if out_path.is_none() {
        print_out(&row)?;
    }
    if let Some(e) = issue {
        print_err(&format!("unknown: {e}"));
        return Ok(2);
    }
    Ok(0)
}

fn blind_spots_report(mut args: Args) -> Result<u8> {
    args.allow_only(
        "blind-spots",
        &[
            "--repo",
            "--manifest",
            "--rules",
            "--github-workflow",
            "--workflow-event",
            "--dorny-filters",
            "--dorny-quantifier",
            "--glob-dialect",
            "--format",
            "--json",
            "--html",
            "--evidence",
            "--fail-on-blind-spots",
        ],
    )?;
    let json = match args.values.remove("--format").as_deref() {
        None => args.json,
        Some("json") => true,
        Some("text") if !args.json => false,
        Some(other) => {
            return Err(format!(
                "invalid --format {other:?} (expected 'text' or 'json')"
            ));
        }
    };
    let mut inputs = Inputs::default();
    let repo = inputs.repository(&mut args)?;
    let html_path = args.values.remove("--html");
    let built = BuiltSelector::from_args(&mut args, repo.root(), &mut inputs)?;
    let evidence_path = args.values.remove("--evidence");
    args.done()?;

    let matrix = blind_spots(&repo, built.rules("blind-spots")?)?;
    if let Some(path) = html_path {
        let html = matrix.to_html();
        write_output(&path, &html)?;
        inputs
            .subjects
            .push(Subject::new("html_report", &path, html.as_bytes()));
    }
    if let Some(path) = evidence_path {
        let meta = built.meta("blind-spots", inputs, None);
        let text = blind_spots_evidence(&matrix, args.fail_on_blind_spots, &meta);
        write_output(&path, &format!("{text}\n"))?;
    }
    let text = if json {
        matrix.to_json()
    } else {
        matrix.text_styled(use_color())
    };
    print_out(&format!("{text}\n"))?;
    Ok(u8::from(
        args.fail_on_blind_spots && matrix.blind_count() > 0,
    ))
}

fn extract_rules(mut args: Args) -> Result<u8> {
    args.allow_only(
        "extract-rules",
        &[
            "--dorny-filters",
            "--dorny-quantifier",
            "--github-workflow",
            "--workflow-event",
            "--out",
        ],
    )?;
    let out_path = args.values.remove("--out");
    let built = BuiltSelector::from_args(&mut args, Path::new("."), &mut Inputs::default())?;
    args.done()?;
    let rules = built.rules("extract-rules")?;
    let text = format!(
        "# extracted by skiptrace from {} (read with --glob-dialect {})\n{}",
        built.selector_kind,
        rules.dialect().as_str(),
        rules.to_rules_text()
    );
    match out_path {
        Some(path) => write_output(&path, &text)?,
        None => print_out(&text)?,
    }
    Ok(0)
}

fn run(mut it: impl Iterator<Item = String>) -> Result<u8> {
    let Some(mode) = it.next() else {
        return Err(format!("missing subcommand\n\n{HELP}"));
    };
    match mode.as_str() {
        "--help" | "-h" | "help" => {
            print_out(&format!("{HELP}\n"))?;
            return Ok(0);
        }
        "--version" | "-V" => {
            print_out(concat!("skiptrace ", env!("CARGO_PKG_VERSION"), "\n"))?;
            return Ok(0);
        }
        "run" => return run_capture(it.collect()),
        "blind-spots" | "--blind-spots" => return blind_spots_report(Args::parse(it)?),
        "extract-rules" => return extract_rules(Args::parse(it)?),
        "observe" | "audit" => (),
        other => return Err(format!("unknown subcommand '{other}'\n\n{HELP}")),
    }
    let mut args = Args::parse_capture(it)?;
    if args.show_cmd_output {
        return Err("--show-cmd-output applies only to run".into());
    }
    if mode == "observe" && args.given(AUDIT_ONLY) {
        return Err("--strict, --require-job, and audit options apply to audit".into());
    }
    let mut inputs = Inputs::default();
    let repo = inputs.repository(&mut args)?;
    let import_options = trace::ImportOptions {
        allow_nonzero_root: args.allow_nonzero_root,
        capture_ghosts: args.ghosts || args.fail_on_ghosts,
    };
    let mut issue = None;
    let mut malformed = Vec::new();
    let runs = if mode == "audit"
        && let Some(path) = args.values.remove("--observations")
    {
        let input = inputs.read("observations", &path)?;
        observation_lines(&input)
            .filter_map(|row| row.map_err(|e| malformed.push(e)).ok())
            .collect()
    } else {
        let path = args.take("--trace")?;
        let raw = inputs.read("trace", &path)?;
        let cwd = args.values.remove("--cwd").unwrap_or_else(|| ".".into());
        let capture = trace::import_with_options(&repo, Path::new(&cwd), &raw, &import_options);
        issue = capture.error;
        let obs = Observation {
            revision: args.take("--revision")?,
            job_id: args.take("--job")?,
            feature_set: std::mem::take(&mut args.features),
            observed_paths: capture.paths.into_iter().collect(),
            ghost_paths: capture.ghost_paths.into_iter().collect(),
            trace_complete: issue.is_none(),
        };
        obs.validate()?;
        vec![obs]
    };
    if mode == "observe" {
        let out_path = args.values.remove("--out");
        args.done()?;
        if let Some(path) = out_path {
            write_output(&path, &format!("{}\n", runs[0].to_json()))?;
        } else {
            print_out(&format!("{}\n", runs[0].to_json()))?;
        }
        if let Some(e) = issue {
            print_err(&format!("unknown: {e}"));
            return Ok(2);
        }
        return Ok(0);
    }
    let plan = AuditPlan::from_args(args, &repo, &mut inputs)?;
    plan.finish("audit", &repo, &runs, malformed, issue, inputs)
}

/// True if a report of this kind can be written to `path` without losing anything else.
fn replaceable(path: &str, kind: &str) -> bool {
    fs::metadata(path).map_or(true, |meta| {
        !meta.is_file()
            || meta.len() == 0
            || fs::read_to_string(path).is_ok_and(|old| old.contains(kind))
    })
}

/// Replace requested receipts with an `unknown` verdict when no report exists,
/// so that a result from an earlier run cannot stand in for this one. The
/// arguments may not parse as a whole, so a word after `--evidence` can name
/// any file. One that holds something else is left alone, such as the receipt
/// of the traced command when `--` is missing.
fn write_failure_receipts(command: &str, args: &[OsString], report: &Report) {
    let meta = EvidenceMeta {
        command: command.into(),
        ..EvidenceMeta::default()
    };
    let (evidence, sarif) = (to_thulite_evidence_v1(report, &meta), to_sarif(report));
    for pair in args.windows(2) {
        let (kind, text) = match pair[0].to_str() {
            Some("--evidence") => (
                r#""schema":"thulite-evidence-v1","tool":"skiptrace""#,
                &evidence,
            ),
            Some("--sarif") => (r#""driver":{"name":"skiptrace""#, &sarif),
            _ => continue,
        };
        if let Some(path) = pair[1].to_str()
            && !path.is_empty()
            && !path.starts_with('-')
            && replaceable(path, kind)
            && let Err(e) = write_output(path, &format!("{text}\n"))
        {
            print_err(&format!("skiptrace: {e}"));
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let command = match args.first().map(|mode| mode.to_string_lossy()) {
        Some(mode) if mode == "--blind-spots" => "blind-spots".to_owned(),
        mode => mode.unwrap_or_default().into_owned(),
    };
    let own: Vec<OsString> = args.iter().take_while(|a| *a != "--").cloned().collect();
    let parsed = args
        .into_iter()
        .map(|s| {
            s.into_string()
                .map_err(|_| String::from("non-UTF-8 argument"))
        })
        .collect::<Result<Vec<_>>>();
    match parsed.and_then(|v| run(v.into_iter())) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            let mut report = Report::default();
            report.errors.push(e);
            write_failure_receipts(&command, &own, &report);
            let json =
                matches!(command.as_str(), "audit" | "run") && own.iter().any(|a| a == "--json");
            if !json || print_out(&format!("{}\n", report.to_json())).is_err() {
                print_err(&format!("skiptrace: {}", report.errors[0]));
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strace_output_never_starts_a_command() {
        for bad in ["!touch x", "|cat", "!", "|"] {
            assert!(trace_output_path(Path::new(bad)).is_err(), "{bad}");
        }
        for good in ["kept.trace", "./!odd", "dir/|odd", "/tmp/!odd"] {
            let path = trace_output_path(Path::new(good)).unwrap();
            assert!(path.is_absolute(), "{good}");
        }
    }

    #[test]
    fn manual_capture_docs_carry_the_whole_filter() {
        let readme = include_str!("../README.md");
        assert!(readme.contains(STRACE_FILTER) && readme.contains(STRACE_INJECT));
    }
}
