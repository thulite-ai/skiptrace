//! Import one PID-prefixed Linux strace stream, starting at exec in the supplied cwd.
use crate::{
    Repository, Result,
    paths::{Names, rebase},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    rc::Rc,
};

/// Options controlling how a raw Linux `strace` stream is imported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportOptions {
    /// Allow the root traced process to exit with a nonzero exit code without
    /// marking the trace incomplete.
    pub allow_nonzero_root: bool,
    /// Record failed `ENOENT` read/stat lookups inside the repository root as
    /// `ghost_paths`.
    pub capture_ghosts: bool,
}

#[derive(Debug, Clone)]
pub struct Capture {
    pub paths: BTreeSet<String>,
    pub ghost_paths: BTreeSet<String>,
    pub root_exit_code: Option<i32>,
    pub error: Option<String>,
}

#[derive(Clone)]
struct Descriptor {
    path: PathBuf,
    close_on_exec: bool,
}

#[derive(Clone)]
struct CwdState {
    path: PathBuf,
    shared: bool,
    last_mutation_end: Option<usize>,
    last_unannotated_read_end: Option<usize>,
    /// `(mutation_end, path_before_mutation)` so annotated `AT_FDCWD<...>` captured
    /// before a concurrent `chdir` still validates against the checkout.
    prior_paths: Vec<(usize, PathBuf)>,
    ambiguous: bool,
}

impl CwdState {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            shared: false,
            last_mutation_end: None,
            last_unannotated_read_end: None,
            prior_paths: Vec::new(),
            ambiguous: false,
        }
    }

    fn read_unannotated(&mut self, begin: usize, end: usize) -> Result<PathBuf> {
        if self.shared {
            if self.ambiguous || self.last_mutation_end.is_some_and(|me| me >= begin) {
                return Err("ambiguous syscall ordering with shared process state".into());
            }
            self.last_unannotated_read_end = Some(
                self.last_unannotated_read_end
                    .map_or(end, |prev| prev.max(end)),
            );
        }
        Ok(self.path.clone())
    }

    fn read_for_chdir(&self, begin: usize) -> Result<PathBuf> {
        if self.shared && (self.ambiguous || self.last_mutation_end.is_some_and(|me| me >= begin)) {
            return Err("ambiguous syscall ordering with shared process state".into());
        }
        Ok(self.path.clone())
    }

    fn mutate(&mut self, new_path: PathBuf, begin: usize, end: usize) -> Result<()> {
        if self.shared {
            if self.last_unannotated_read_end.is_some_and(|re| re >= begin) {
                return Err("ambiguous syscall ordering with shared process state".into());
            }
            if self.last_mutation_end.is_some_and(|me| me >= begin) {
                self.ambiguous = true;
            }
            self.prior_paths.push((end, self.path.clone()));
            self.last_mutation_end = Some(self.last_mutation_end.map_or(end, |prev| prev.max(end)));
        }
        self.path = new_path;
        Ok(())
    }

    /// The directory itself was renamed. It is still the same directory.
    fn renamed(&mut self, new_path: PathBuf, end: usize) {
        let old = std::mem::replace(&mut self.path, new_path);
        if self.shared {
            self.prior_paths.push((end, old));
        }
    }

    fn check_observed(&self, observed: &Path, begin: usize) -> Result<()> {
        if observed == self.path.as_path() {
            return Ok(());
        }
        if self.shared
            && self
                .prior_paths
                .iter()
                .any(|(me, prior)| *me >= begin && observed == prior.as_path())
        {
            return Ok(());
        }
        Err(format!(
            "trace cwd {} differs from expected {} (check --repo and --cwd)",
            observed.display(),
            self.path.display()
        ))
    }
}

#[derive(Clone, Default)]
struct FdState {
    entries: BTreeMap<i32, Descriptor>,
    shared: bool,
    last_mutation_end: BTreeMap<i32, usize>,
    last_unannotated_read_end: BTreeMap<i32, usize>,
    ambiguous: BTreeSet<i32>,
    /// `(mutation_end, lo, hi)` for `close_range` calls on a shared fd table.
    bulk_mutations: Vec<(usize, u32, u32)>,
}

impl FdState {
    fn note_mutation(
        &mut self,
        fd: i32,
        begin: usize,
        end: usize,
        replaces_target: bool,
    ) -> Result<()> {
        if !self.shared {
            return Ok(());
        }
        if self
            .last_unannotated_read_end
            .get(&fd)
            .is_some_and(|&re| re >= begin)
        {
            return Err("ambiguous syscall ordering with shared process state".into());
        }
        let overlapped = self
            .last_mutation_end
            .get(&fd)
            .is_some_and(|&me| me >= begin)
            || self
                .bulk_mutations
                .iter()
                .any(|&(me, lo, hi)| me >= begin && (lo..=hi).contains(&(fd as u32)));
        if overlapped {
            self.ambiguous.insert(fd);
        } else if replaces_target {
            self.ambiguous.remove(&fd);
        }
        self.last_mutation_end
            .entry(fd)
            .and_modify(|prev| *prev = (*prev).max(end))
            .or_insert(end);
        Ok(())
    }

    fn note_bulk_close(&mut self, lo: u32, hi: u32, begin: usize, end: usize) -> Result<()> {
        if !self.shared {
            return Ok(());
        }
        for (&fd, &re) in &self.last_unannotated_read_end {
            if re >= begin && fd >= 0 && (lo..=hi).contains(&(fd as u32)) {
                return Err("ambiguous syscall ordering with shared process state".into());
            }
        }
        for (&fd, &me) in &self.last_mutation_end {
            if me >= begin && fd >= 0 && (lo..=hi).contains(&(fd as u32)) {
                self.ambiguous.insert(fd);
            }
        }
        self.bulk_mutations.push((end, lo, hi));
        Ok(())
    }

    fn read_unannotated(&mut self, fd: i32, begin: usize, end: usize) -> Result<Option<PathBuf>> {
        if self.shared {
            if self.ambiguous.contains(&fd)
                || self
                    .last_mutation_end
                    .get(&fd)
                    .is_some_and(|&me| me >= begin)
                || (fd >= 0
                    && self
                        .bulk_mutations
                        .iter()
                        .any(|&(me, lo, hi)| me >= begin && (lo..=hi).contains(&(fd as u32))))
            {
                return Err("ambiguous syscall ordering with shared process state".into());
            }
            self.last_unannotated_read_end
                .entry(fd)
                .and_modify(|prev| *prev = (*prev).max(end))
                .or_insert(end);
        }
        Ok(self.entries.get(&fd).map(|entry| entry.path.clone()))
    }
}

struct Process {
    cwd: Rc<RefCell<CwdState>>,
    fds: Rc<RefCell<FdState>>,
    dying: bool,
}

struct Event {
    order: usize,
    begin: usize,
    end: usize,
    pid: u32,
    body: String,
}

fn event_pid(line: &str) -> Result<(u32, &str)> {
    let line = line.trim_start();
    let (pid, body) = if let Some(s) = line.strip_prefix("[pid ") {
        s.split_once(']').ok_or("bad PID prefix")?
    } else {
        line.split_once(char::is_whitespace)
            .ok_or("missing PID prefix")?
    };
    let pid = pid
        .trim()
        .parse()
        .map_err(|_| "expected numeric PID (use strace -f -o)")?;
    Ok((pid, body.trim_start()))
}

/// Calls that give a file another name or take one away.
fn changes_names(call: &str) -> bool {
    matches!(
        call,
        "rename"
            | "renameat"
            | "renameat2"
            | "link"
            | "linkat"
            | "symlink"
            | "symlinkat"
            | "unlink"
            | "unlinkat"
    )
}

// Install a spawned child at syscall entry: it can log events before the parent's
// clone return. A new name is placed at entry too, because another process can use
// it before the call that gave it returns. Other resumed calls are placed at return
// while preserving their original `[begin, end]` span for shared-state overlap checks.
fn events(input: &str) -> Result<(Vec<Event>, Option<String>)> {
    let mut out = Vec::new();
    let mut pending: BTreeMap<u32, (usize, &str)> = BTreeMap::new();
    // A single-process stderr trace has no PID prefix. Mixing formats leaves
    // the identity of the unlabelled process ambiguous.
    let numbered = input.lines().next().is_some_and(|line| {
        let line = line.trim_start();
        line.starts_with("[pid ") || line.starts_with(|c: char| c.is_ascii_digit())
    });
    for (n, line) in input.lines().enumerate() {
        let (pid, body) = if numbered {
            event_pid(line).map_err(|e| format!("line {}: {e}", n + 1))?
        } else {
            (0, line.trim_start())
        };
        if let Some(start) = body.strip_suffix("<unfinished ...>") {
            if pending.insert(pid, (n, start)).is_some() {
                return Err(format!("line {}: overlapping calls", n + 1));
            }
        } else if let Some(resume) = body.strip_prefix("<... ") {
            let (name, tail) = resume
                .split_once(" resumed>")
                .ok_or("invalid resumed call")?;
            let (begin, start) = pending.remove(&pid).ok_or("resume without entry")?;
            if start.split_once('(').map(|p| p.0) != Some(name) {
                return Err("resumed syscall name mismatch".into());
            }
            let joined = format!("{start}{tail}");
            let order =
                if matches!(name, "clone" | "clone3" | "fork" | "vfork") || changes_names(name) {
                    begin
                } else {
                    n
                };
            out.push(Event {
                order,
                begin,
                end: n,
                pid,
                body: joined,
            });
        } else {
            if let Some(&(begin, start)) = pending.get(&pid) {
                let pending_name = start.split_once('(').map(|p| p.0).unwrap_or("");
                if body.starts_with("--- SIG") {
                    // Signals can be delivered before a syscall resumes.
                } else if body.starts_with("+++ killed by ") && body.ends_with(" +++") {
                    // A process killed by a fatal signal never prints `<... resumed>`.
                    pending.remove(&pid);
                    if changes_names(pending_name) {
                        // The name outlives the process that gave it.
                        out.push(Event {
                            order: begin,
                            begin,
                            end: n,
                            pid,
                            body: format!("{start}) = ?"),
                        });
                    }
                } else if body.starts_with("+++ exited with ")
                    && body.ends_with(" +++")
                    && matches!(
                        pending_name,
                        "wait4"
                            | "waitid"
                            | "exit"
                            | "exit_group"
                            | "recvmsg"
                            | "recvmmsg"
                            | "recvmmsg_time64"
                    )
                {
                    // Sibling thread terminated by another thread's `exit_group`.
                    pending.remove(&pid);
                } else {
                    return Err("missing syscall resumption".into());
                }
            }
            out.push(Event {
                order: n,
                begin: n,
                end: n,
                pid,
                body: body.to_owned(),
            });
        }
    }
    let tail_error =
        (!pending.is_empty()).then(|| String::from("unfinished syscall at end of trace"));
    out.sort_unstable_by_key(|e| (e.order, e.end));
    Ok((out, tail_error))
}

// Split only top-level arguments. Quoted strings, argv, structs and descriptor
// annotations can all contain commas. Reject unfinished strings or structures.
fn arguments_and_result(s: &str) -> Result<(Vec<&str>, &str)> {
    let (mut quoted, mut escaped, mut start) = (false, false, 0);
    let mut end = Vec::new();
    let mut args = Vec::new();
    for (i, c) in s.char_indices() {
        if end.last() == Some(&'>') {
            // strace escapes angle brackets inside -y annotations. Everything
            // else here, including quotes and parentheses, is filename data.
            if c == '>' {
                end.pop();
            }
        } else if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else {
            match c {
                '"' => quoted = true,
                '[' => end.push(']'),
                '{' => end.push('}'),
                '(' => end.push(')'),
                '<' => end.push('>'),
                '>' if s[..i].ends_with('=') => (),
                ')' if end.is_empty() => {
                    if i != 0 {
                        args.push(s[start..i].trim());
                    }
                    let ret = s[i + 1..]
                        .trim_start()
                        .strip_prefix("= ")
                        .ok_or("missing syscall result")?;
                    return Ok((args, ret));
                }
                ']' | '}' | ')' | '>' if end.pop() != Some(c) => {
                    return Err("malformed syscall argument".into());
                }
                ',' if end.is_empty() => {
                    args.push(s[start..i].trim());
                    start = i + 1;
                }
                _ => (),
            }
        }
    }
    Err("unfinished syscall arguments".into())
}

fn failed_result(ret: &str) -> Result<bool> {
    if ret.split([' ', '<']).next() != Some("-1") {
        return Ok(false);
    }
    let valid = ret
        .strip_prefix("-1 ")
        .and_then(|s| s.split_once(" ("))
        .is_some_and(|(name, detail)| {
            name.starts_with('E')
                && name.len() > 1
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && detail
                    .strip_suffix(')')
                    .is_some_and(|text| !text.is_empty())
        });
    if valid {
        Ok(true)
    } else {
        Err("malformed failed syscall result".into())
    }
}

fn is_enoent(ret: &str) -> bool {
    ret.starts_with("-1 ENOENT (")
}

fn pathname(s: &str) -> Result<String> {
    let raw = s
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or("unresolved or abbreviated pathname (increase strace -s)")?;
    decode_path(raw)
}

fn decode_path(raw: &str) -> Result<String> {
    let mut bytes = Vec::new();
    let mut chars = raw.bytes().peekable();
    while let Some(b) = chars.next() {
        if b != b'\\' {
            bytes.push(b);
            continue;
        }
        let c = chars.next().ok_or("unfinished pathname escape")?;
        let byte = match c {
            b'\\' | b'"' => c,
            b'n' => 10,
            b't' => 9,
            b'r' => 13,
            b'f' => 12,
            b'v' => 11,
            b'b' => 8,
            b'a' => 7,
            b'0'..=b'7' => {
                let mut v = u16::from(c - b'0');
                for _ in 0..2 {
                    if let Some(n @ b'0'..=b'7') = chars.peek().copied() {
                        chars.next();
                        v = v * 8 + u16::from(n - b'0');
                    } else {
                        break;
                    }
                }
                u8::try_from(v).map_err(|_| "invalid octal escape")?
            }
            b'x' => {
                let mut v = 0;
                for _ in 0..2 {
                    v = v * 16
                        + char::from(chars.next().ok_or("short hex escape")?)
                            .to_digit(16)
                            .ok_or("bad hex escape")?;
                }
                v as u8
            }
            _ => return Err("unsupported pathname escape".into()),
        };
        bytes.push(byte);
    }
    if bytes.contains(&0) {
        return Err("NUL in pathname".into());
    }
    String::from_utf8(bytes).map_err(|_| "non-UTF-8 pathname".into())
}

fn number(token: &str) -> Result<i32> {
    let value = if let Some(hex) = token.strip_prefix("0x") {
        i32::from_str_radix(hex, 16)
    } else {
        token.parse()
    };
    value.map_err(|_| format!("invalid syscall result or descriptor: {token}"))
}

fn descriptor_number(fd: &str) -> Result<i32> {
    number(fd.split_once('<').map_or(fd, |(value, _)| value))
}

/// The kernel's marker for an unlinked dentry. A file may also carry this name.
const DELETED: &str = " (deleted)";

fn annotated_path(fd: &str) -> Result<Option<PathBuf>> {
    let Some((_, rest)) = fd.split_once('<') else {
        return Ok(None);
    };
    // Newer strace prints the marker outside the annotation: `3</path>(deleted)`.
    if rest.ends_with(">(deleted)") {
        return Err(format!("deleted descriptor {fd}"));
    }
    let p = rest
        .strip_suffix('>')
        .ok_or("unfinished descriptor annotation")?;
    if !p.starts_with('/') || p.contains(['<', '>']) {
        return Err(format!("unresolved descriptor {fd}"));
    }
    let path = PathBuf::from(decode_path(p)?);
    // `AT_FDCWD</path (deleted)>` is ambiguous: it is either the kernel marker or
    // a real name. Only an existing literal path can be the latter. Callers still
    // compare the result with the tracked cwd or descriptor, so a deleted `x`
    // next to a real `x (deleted)` does not resolve to the wrong directory.
    if names_deleted(&path) && path.symlink_metadata().is_err() {
        return Err(format!("deleted descriptor {fd}"));
    }
    Ok(Some(path))
}

fn names_deleted(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .ends_with(DELETED.as_bytes())
}

/// True when `path` names a process-descriptor magic link such as `/dev/fd/N`,
/// `/dev/stdin`, `/proc/self/fd/N`, or `/proc/<pid>/fd/N`.
fn is_proc_fd_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => (),
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(name) => {
                let Some(s) = name.to_str() else {
                    return false;
                };
                parts.push(s);
            }
            std::path::Component::Prefix(_) => return false,
        }
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match parts.as_slice() {
        ["dev", "stdin" | "stdout" | "stderr"] => true,
        ["dev", "fd", n] if is_digits(n) => true,
        ["proc", "self" | "thread-self", "fd", n] if is_digits(n) => true,
        ["proc", pid, "fd", n] if is_digits(pid) && is_digits(n) => true,
        _ => false,
    }
}

/// True when `strace -y`'s kernel-resolved descriptor annotation identifies a
/// non-filesystem descriptor (pipe, socket, anon_inode, `/dev/null`, `/dev/pts/...`)
/// that can never point to a repository file.
fn is_non_filesystem_annotation(ann: &str) -> bool {
    ann.starts_with("pipe:[")
        || ann.starts_with("socket:[")
        || ann.starts_with("anon_inode:")
        || matches!(ann, "/dev/null" | "/dev/zero" | "/dev/tty")
        || ann.starts_with("/dev/pts/")
}

fn fd_annotation(fd: &str) -> Option<&str> {
    let (_, rest) = fd.split_once('<')?;
    rest.strip_suffix('>')
        .or_else(|| rest.strip_suffix(">(deleted)"))
}

fn format_resolve_error(err: &str, raw_path: &Path, annotation: Option<&str>) -> String {
    let mut msg = err.to_owned();
    let raw = raw_path.display().to_string();
    if !msg.contains(&raw) {
        msg.push_str(&format!(" (raw path: {raw})"));
    }
    match annotation {
        Some(ann) => msg.push_str(&format!(" [resolved: <{ann}>]")),
        None => msg.push_str(" [resolved: none]"),
    }
    msg
}

/// Collapse redundant parent directory ghost probes whenever a deeper child
/// probe under that directory is already present (e.g. `.cargo` is dropped
/// when `.cargo/config.toml` is present).
pub(crate) fn collapse_ghost_prefixes(ghosts: &mut BTreeSet<String>) {
    if ghosts.len() <= 1 {
        return;
    }
    let mut parents: BTreeSet<String> = BTreeSet::new();
    for path in ghosts.iter() {
        for (idx, _) in path.match_indices('/') {
            parents.insert(path[..idx].to_owned());
        }
    }
    if !parents.is_empty() {
        ghosts.retain(|p| !parents.contains(p));
    }
}

/// Replace every quoted string by `""` so that payload bytes chosen by a peer
/// cannot imitate decoded syscall fields. Also reports whether all were closed.
fn without_strings(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let (mut quoted, mut escaped) = (false, false);
    for c in s.chars() {
        if !quoted {
            out.push(c);
            quoted = c == '"';
        } else if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            out.push(c);
            quoted = false;
        }
    }
    (out, !quoted)
}

/// Check one `recvmsg`-family call. Returns `true` when the call never returned
/// because its process was terminated. A received `SCM_RIGHTS` descriptor can
/// name a file whose open was never witnessed, and so can any control data that
/// strace did not decode in full.
fn received_message(name: &str, rest: &str) -> Result<bool> {
    let (text, closed) = without_strings(rest);
    if text.contains("SCM_RIGHTS") {
        return Err(format!(
            "{name} received file descriptors (SCM_RIGHTS): reads through them are invisible to this capture"
        ));
    }
    if !closed {
        return Err("unfinished string in received message".into());
    }
    let (call, ret) = text.rsplit_once(" = ").ok_or("missing syscall result")?;
    if !call.trim_end().ends_with(')') {
        return Err("missing syscall result".into());
    }
    if ret == "?" {
        return Ok(true);
    }
    if ret.starts_with("? ERESTART") || failed_result(ret)? {
        return Ok(false);
    }
    let received = number(ret.split(' ').next().unwrap_or(ret))?;
    if received == 0 && name != "recvmsg" {
        return Ok(false);
    }
    let undecoded = !text.contains("msg_controllen=")
        || (name != "recvmsg" && text.contains("}, ...]"))
        || text.split("msg_control=").skip(1).any(|field| {
            let control = field.split("msg_controllen=").next().unwrap_or(field);
            !control.starts_with(['[', 'N']) || control.contains("...")
        });
    if undecoded {
        return Err(format!(
            "{name} control data was not fully decoded: received descriptors cannot be ruled out"
        ));
    }
    Ok(false)
}

impl Process {
    fn base(&self, fd: &str, begin: usize, end: usize) -> Result<PathBuf> {
        // When `strace -y` provides a kernel-resolved descriptor path annotation,
        // trust it directly instead of relying on shared-table ordering.
        if let Some(path) = annotated_path(fd)? {
            // The cwd annotation was already compared with the tracked cwd.
            if names_deleted(&path) && !fd.starts_with("AT_FDCWD<") {
                let num = descriptor_number(fd)?;
                if self.fds.borrow().entries.get(&num).map(|e| &e.path) != Some(&path) {
                    return Err(format!("ambiguous deleted descriptor {fd}"));
                }
            }
            return Ok(path);
        }
        if fd == "AT_FDCWD" {
            return self.cwd.borrow_mut().read_unannotated(begin, end);
        }
        let num = descriptor_number(fd)?;
        self.fds
            .borrow_mut()
            .read_unannotated(num, begin, end)?
            .ok_or_else(|| format!("unknown directory descriptor {fd} (use strace -y)"))
    }

    fn base_for_ghost(&self, fd: &str) -> Option<PathBuf> {
        if let Ok(Some(path)) = annotated_path(fd) {
            return Some(path);
        }
        if fd == "AT_FDCWD" {
            return Some(self.cwd.borrow().path.clone());
        }
        let num = descriptor_number(fd).ok()?;
        self.fds
            .borrow()
            .entries
            .get(&num)
            .map(|entry| entry.path.clone())
    }

    fn exec(&mut self) {
        let fds = Rc::make_mut(&mut self.fds).get_mut();
        fds.entries.retain(|_, entry| !entry.close_on_exec);
        // After execve unshares the descriptor table, prior thread-sharing history
        // no longer applies to this fresh process image.
        fds.shared = false;
        fds.last_mutation_end.clear();
        fds.last_unannotated_read_end.clear();
        fds.ambiguous.clear();
        fds.bulk_mutations.clear();
    }
}

struct Import<'a> {
    repo: &'a Repository,
    options: &'a ImportOptions,
    root_pid: u32,
    root_exit_code: &'a mut Option<i32>,
    processes: BTreeMap<u32, Process>,
    seen: &'a mut BTreeSet<String>,
    ghosts: &'a mut BTreeSet<String>,
    names: Names,
    saw_checkout: bool,
}

/// The path a call names: `raw`, below the directory `fd` when it is relative.
fn named_path(
    repo: &Repository,
    proc: &Process,
    saw_checkout: &mut bool,
    fd: &str,
    raw: &str,
    begin: usize,
    end: usize,
) -> Result<PathBuf> {
    let name = PathBuf::from(pathname(raw)?);
    if name.is_absolute() {
        *saw_checkout |= name.starts_with(repo.root());
        return Ok(name);
    }
    let base = proc.base(fd, begin, end)?;
    // The supplied starting cwd alone cannot identify the capture.
    if fd.contains('<') {
        *saw_checkout |= base.starts_with(repo.root());
    }
    Ok(base.join(name))
}

/// The program that the `#!` line of a script names, as Linux reads it.
fn interpreter(script: &Path) -> Option<Vec<u8>> {
    if !fs::metadata(script).ok()?.is_file() {
        return None;
    }
    let mut head = Vec::new();
    let file = fs::File::open(script).ok()?;
    file.take(256).read_to_end(&mut head).ok()?;
    let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let mut words = line.split(|b| matches!(b, b' ' | b'\t' | 0));
    Some(words.find(|word| !word.is_empty())?.to_vec())
}

impl Import<'_> {
    /// Follow the `#!` line of a program that was started, if it is a script. The
    /// kernel opens the interpreter itself, so no call in the trace names it.
    fn interpreters(
        &mut self,
        pid: u32,
        (begin, end): (usize, usize),
        mut program: PathBuf,
    ) -> Result<()> {
        // An interpreter can be a script too. Linux follows five.
        for _ in 0..5 {
            let Some(name) = interpreter(&self.names.kept(&program, begin)) else {
                break;
            };
            let name = String::from_utf8(name).map_err(|_| "non-UTF-8 interpreter path")?;
            let mut path = PathBuf::from(name);
            if path.is_relative() {
                let proc = self
                    .processes
                    .get(&pid)
                    .ok_or("PID has no matching spawn")?;
                path = proc.base("AT_FDCWD", begin, end)?.join(path);
            }
            program = self
                .repo
                .resolve_during(&path, true, self.seen, &self.names, begin)
                .map_err(|e| format_resolve_error(&e, &path, None))?;
        }
        Ok(())
    }

    /// Follow one rename, link or removal. `returned` is false when the process died in
    /// the call: the kernel may have finished it, so both names stay in use.
    fn change_names(
        &mut self,
        pid: u32,
        (begin, end): (usize, usize),
        returned: bool,
        call: &str,
        args: &[&str],
    ) -> Result<()> {
        let proc = self
            .processes
            .get(&pid)
            .ok_or("PID has no matching spawn")?;
        let arg = |i: usize| {
            args.get(i)
                .copied()
                .ok_or_else(|| format!("missing {call} argument"))
        };
        let mut path = |fd: &str, raw: &str| {
            named_path(self.repo, proc, &mut self.saw_checkout, fd, raw, begin, end)
        };
        let at = "AT_FDCWD";
        // Where a new name lands is a write, so it never counts as a lookup.
        let mut unread = BTreeSet::new();
        if call.starts_with("symlink") {
            let target = PathBuf::from(pathname(arg(0)?)?);
            let name = if call == "symlink" {
                path(at, arg(1)?)?
            } else {
                path(arg(1)?, arg(2)?)?
            };
            let name = self
                .repo
                .resolve_during(&name, false, &mut unread, &self.names, begin)?;
            self.names.link(name, target, end);
            return Ok(());
        }
        if call.starts_with("unlink") {
            // Only the end of a symlink that the run made changes a lookup.
            let directory = args.get(2).is_some_and(|flags| *flags != "0");
            if returned && self.names.has_links() && !directory {
                let name = if call == "unlink" {
                    path(at, arg(0)?)?
                } else {
                    path(arg(0)?, arg(1)?)?
                };
                let name =
                    self.repo
                        .resolve_during(&name, false, &mut unread, &self.names, begin)?;
                self.names.unlink(&name, end);
            }
            return Ok(());
        }
        let (old, new, flags) = if matches!(call, "rename" | "link") {
            (path(at, arg(0)?)?, path(at, arg(1)?)?, "")
        } else if arg(1)? == "\"\"" {
            // `linkat` on a descriptor: opening it was the lookup.
            return Ok(());
        } else {
            let flags = args.get(4).copied().unwrap_or("");
            (path(arg(0)?, arg(1)?)?, path(arg(2)?, arg(3)?)?, flags)
        };
        let linked = call.starts_with("link");
        if linked && is_proc_fd_path(&old) {
            return Ok(());
        }
        // The old name is looked up like any `stat`. For a file, that covers
        // every later read through its other name.
        let follow = linked && flags.contains("AT_SYMLINK_FOLLOW");
        let old = self
            .repo
            .resolve_during(&old, follow, self.seen, &self.names, begin)?;
        if linked {
            return Ok(());
        }
        let exchange = flags.contains("RENAME_EXCHANGE");
        let looked_up = if exchange {
            &mut *self.seen
        } else {
            &mut unread
        };
        let new = self
            .repo
            .resolve_during(&new, false, looked_up, &self.names, begin)?;
        if old == new {
            return Ok(());
        }
        let mut pairs = vec![(old.clone(), new.clone())];
        if exchange {
            pairs.push((new, old));
        }
        self.rename(&pairs, if returned { end } else { usize::MAX });
        Ok(())
    }

    /// Rename `pairs` at once. Directories that processes work in or hold open
    /// keep their identity, so their tracked names change too.
    fn rename(&mut self, pairs: &[(PathBuf, PathBuf)], end: usize) {
        self.names.rename(self.repo, pairs, end);
        let carried = |path: &Path| pairs.iter().find_map(|(from, to)| rebase(path, from, to));
        let mut done = BTreeSet::new();
        for process in self.processes.values() {
            if done.insert(Rc::as_ptr(&process.cwd).cast::<()>()) {
                let mut cwd = process.cwd.borrow_mut();
                if let Some(path) = carried(&cwd.path) {
                    cwd.renamed(path, end);
                }
            }
            if done.insert(Rc::as_ptr(&process.fds).cast::<()>()) {
                for entry in process.fds.borrow_mut().entries.values_mut() {
                    if let Some(path) = carried(&entry.path) {
                        entry.path = path;
                    }
                }
            }
        }
    }

    fn record_ghost(&mut self, pid: u32, line: usize, name: &str, args: &[&str]) {
        let Some(proc) = self.processes.get(&pid) else {
            return;
        };
        let (fd_arg, raw_path) = match name {
            "open" | "openat" | "openat2" => {
                let offset = usize::from(name != "open");
                let Some(&flags) = args.get(offset + 1) else {
                    return;
                };
                if flags.contains("O_WRONLY")
                    || flags.contains("O_TMPFILE")
                    || flags.contains("O_CREAT")
                {
                    return;
                }
                let fd = if offset == 1 {
                    match args.first() {
                        Some(&v) => v,
                        None => return,
                    }
                } else {
                    "AT_FDCWD"
                };
                let Some(&raw) = args.get(offset) else {
                    return;
                };
                (fd, raw)
            }
            "stat" | "stat64" | "lstat" | "lstat64" | "access" | "readlink" | "execve"
            | "statfs" => {
                let Some(&raw) = args.first() else {
                    return;
                };
                ("AT_FDCWD", raw)
            }
            "newfstatat" | "fstatat64" | "faccessat" | "faccessat2" | "statx" | "readlinkat"
            | "execveat" => {
                let (Some(&fd), Some(&raw)) = (args.first(), args.get(1)) else {
                    return;
                };
                if raw == "\"\"" {
                    return;
                }
                (fd, raw)
            }
            _ => return,
        };
        let Ok(decoded) = pathname(raw_path) else {
            return;
        };
        let rel_or_abs = PathBuf::from(decoded);
        let full = if rel_or_abs.is_absolute() {
            rel_or_abs
        } else {
            let Some(base) = proc.base_for_ghost(fd_arg) else {
                return;
            };
            base.join(rel_or_abs)
        };
        if let Some(ghost) = self.repo.resolve_ghost_during(&full, &self.names, line) {
            self.ghosts.insert(ghost);
        }
    }

    fn call(&mut self, pid: u32, begin: usize, end: usize, body: &str) -> Result<()> {
        let proc = self
            .processes
            .get_mut(&pid)
            .ok_or("PID has no matching spawn (capture process syscalls)")?;
        if let Some(code) = body
            .strip_prefix("+++ exited with ")
            .and_then(|s| s.strip_suffix(" +++"))
        {
            let exit_code = code
                .parse::<i32>()
                .map_err(|_| format!("invalid process exit code {code:?}"))?;
            self.processes.remove(&pid);
            if pid == self.root_pid {
                *self.root_exit_code = Some(exit_code);
                if exit_code != 0 && !self.options.allow_nonzero_root {
                    return Err(format!("process exited with {code}"));
                }
            }
            return Ok(());
        }
        if body.starts_with("+++ killed by ") && body.ends_with(" +++") {
            self.processes.remove(&pid);
            if pid == self.root_pid {
                return Err(format!("root process {body}"));
            }
            return Ok(());
        }
        if body.starts_with("--- SIG") && body.ends_with(" ---") {
            return Ok(());
        }
        if proc.dying {
            return Err("unexpected syscall after interrupted process termination".into());
        }
        let (name, rest) = body
            .split_once('(')
            .ok_or("invalid syscall or process termination")?;
        if matches!(name, "recvmsg" | "recvmmsg" | "recvmmsg_time64") {
            proc.dying = received_message(name, rest)?;
            return Ok(());
        }
        let (args, ret) = arguments_and_result(rest)?;
        if let Some(fd) = args.first().filter(|fd| fd.starts_with("AT_FDCWD<"))
            && let Some(observed) = annotated_path(fd)?
        {
            if !proc.cwd.borrow().ambiguous {
                proc.cwd.borrow().check_observed(&observed, begin)?;
            }
            self.saw_checkout |= observed.starts_with(self.repo.root());
        }
        if failed_result(ret)? {
            if self.options.capture_ghosts && is_enoent(ret) {
                self.record_ghost(pid, begin, name, &args);
            }
            return Ok(());
        }
        // The kernel undid the call to deliver a signal; a retry is logged again.
        if ret.starts_with("? ERESTART") {
            return Ok(());
        }
        if ret == "?" {
            if matches!(name, "exit" | "exit_group") {
                return Ok(());
            }
            if pid == self.root_pid {
                return Err(format!("interrupted syscall {name} without return value"));
            }
            proc.dying = true;
            if !changes_names(name) {
                return Ok(());
            }
            // The kernel may have given the new name before the process died.
            return self.change_names(pid, (begin, end), false, name, &args);
        }
        // A returned descriptor can carry a -y path, or fcntl can print
        // decoded flags in parentheses after the numeric result.
        let (value, annotation) = if let Some((fd, path)) = ret.split_once('<') {
            let path = path
                .strip_suffix('>')
                .filter(|p| !p.contains(['<', '>']))
                .ok_or("malformed result annotation")?;
            (fd, Some(path))
        } else if let Some((value, detail)) = ret.split_once(" (") {
            detail.strip_suffix(')').ok_or("unfinished result flags")?;
            (value, None)
        } else {
            (ret, None)
        };
        let result = number(value)?;
        let arg = |i: usize| {
            args.get(i)
                .copied()
                .ok_or_else(|| format!("missing {name} argument"))
        };
        let at = "AT_FDCWD";
        let mut input_path = |fd: &str, raw: &str| {
            named_path(self.repo, proc, &mut self.saw_checkout, fd, raw, begin, end)
        };
        match name {
            "fork" | "vfork" | "clone" | "clone3" => {
                let arglist = if name == "clone3" {
                    arg(0)?
                } else {
                    args.iter()
                        .find(|arg| arg.starts_with("flags="))
                        .copied()
                        .unwrap_or("")
                };
                let unsupported = matches!(name, "clone" | "clone3")
                    && (!arglist.contains("flags=")
                        || arglist.contains("flags=0x")
                        || arglist.contains("CLONE_NEW")
                        || arglist.contains("CLONE_UNTRACED"));
                let child = Process {
                    cwd: if !unsupported && arglist.contains("CLONE_FS") {
                        proc.cwd.borrow_mut().shared = true;
                        Rc::clone(&proc.cwd)
                    } else {
                        let mut cloned = proc.cwd.borrow().clone();
                        cloned.shared = false;
                        cloned.last_mutation_end = None;
                        cloned.last_unannotated_read_end = None;
                        cloned.prior_paths.clear();
                        cloned.ambiguous = unsupported;
                        Rc::new(RefCell::new(cloned))
                    },
                    fds: if !unsupported && arglist.contains("CLONE_FILES") {
                        proc.fds.borrow_mut().shared = true;
                        Rc::clone(&proc.fds)
                    } else {
                        let mut cloned = proc.fds.borrow().clone();
                        cloned.shared = false;
                        cloned.last_mutation_end.clear();
                        cloned.last_unannotated_read_end.clear();
                        cloned.ambiguous.clear();
                        cloned.bulk_mutations.clear();
                        Rc::new(RefCell::new(cloned))
                    },
                    dying: false,
                };
                let child_pid = u32::try_from(result).map_err(|_| "invalid child PID")?;
                if child_pid == 0 || self.processes.insert(child_pid, child).is_some() {
                    return Err("duplicate or invalid child PID".into());
                }
                if unsupported {
                    return Err("unsupported clone flags or namespace".into());
                }
            }
            "chdir" | "fchdir" => {
                let chdir_res: Result<()> = (|| {
                    let (p, ann) = if name == "chdir" {
                        let raw = PathBuf::from(pathname(arg(0)?)?);
                        let full = if raw.is_absolute() {
                            self.saw_checkout |= raw.starts_with(self.repo.root());
                            raw
                        } else {
                            let cwd = proc.cwd.borrow().read_for_chdir(begin)?;
                            cwd.join(raw)
                        };
                        (full, None)
                    } else {
                        let fd = arg(0)?;
                        (proc.base(fd, begin, end)?, fd_annotation(fd))
                    };
                    let resolved = self
                        .repo
                        .resolve_during(&p, true, self.seen, &self.names, begin)
                        .map_err(|e| format_resolve_error(&e, &p, ann))?;
                    proc.cwd.borrow_mut().mutate(resolved, begin, end)?;
                    Ok(())
                })();
                if let Err(e) = chdir_res {
                    proc.cwd.borrow_mut().ambiguous = true;
                    return Err(e);
                }
            }
            "open" | "openat" | "openat2" => {
                let offset = usize::from(name != "open");
                let drop_fd = |proc: &Process| {
                    let mut fds = proc.fds.borrow_mut();
                    let _ = fds.note_mutation(result, begin, end, true);
                    fds.entries.remove(&result);
                };
                let path = match input_path(if offset == 1 { arg(0)? } else { at }, arg(offset)?) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_fd(proc);
                        return Err(e);
                    }
                };
                let flags = arg(offset + 1)?;
                if name == "openat2"
                    && (!flags.contains("resolve=0}") || flags.contains("RESOLVE_"))
                {
                    drop_fd(proc);
                    return Err(format_resolve_error(
                        "unsupported openat2 resolution",
                        &path,
                        annotation,
                    ));
                }
                if flags.contains("O_WRONLY") || flags.contains("O_TMPFILE") {
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(result, begin, end, true)?;
                    fds.entries.remove(&result);
                } else if is_proc_fd_path(&path)
                    && annotation.is_some_and(is_non_filesystem_annotation)
                {
                    // Non-filesystem descriptors opened via /dev/fd/N or /proc/*/fd/N
                    // (e.g., rustc's jobserver pipes) cannot name repository files.
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(result, begin, end, true)?;
                    fds.entries.remove(&result);
                } else {
                    if !["O_RDONLY", "O_RDWR", "O_PATH"]
                        .iter()
                        .any(|f| flags.contains(f))
                    {
                        drop_fd(proc);
                        return Err(format_resolve_error(
                            "unknown open access flags",
                            &path,
                            annotation,
                        ));
                    }
                    let follow = !flags.contains("O_NOFOLLOW");
                    let physical =
                        match self
                            .repo
                            .resolve_during(&path, follow, self.seen, &self.names, begin)
                        {
                            Ok(p) => p,
                            Err(e) => {
                                drop_fd(proc);
                                return Err(format_resolve_error(&e, &path, annotation));
                            }
                        };
                    if let Some(raw) = annotation.filter(|p| p.starts_with('/')) {
                        let decoded = match decode_path(raw) {
                            Ok(d) => d,
                            Err(e) => {
                                drop_fd(proc);
                                return Err(format_resolve_error(&e, &path, annotation));
                            }
                        };
                        let observed = PathBuf::from(&decoded);
                        let deleted_untracked = decoded
                            .strip_suffix(" (deleted)")
                            .map(PathBuf::from)
                            .is_some_and(|stripped| {
                                stripped == physical
                                    && stripped
                                        .strip_prefix(self.repo.root())
                                        .ok()
                                        .and_then(Path::to_str)
                                        .is_none_or(|rel| !self.repo.is_tracked(rel))
                            });
                        self.saw_checkout |= observed.starts_with(self.repo.root());
                        if !deleted_untracked
                            && (physical.starts_with(self.repo.root())
                                || observed.starts_with(self.repo.root()))
                            && observed != physical
                        {
                            drop_fd(proc);
                            return Err(format!(
                                "trace opened {}, expected {} (raw path: {}, check --repo and --cwd)",
                                observed.display(),
                                physical.display(),
                                path.display()
                            ));
                        }
                    }
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(result, begin, end, true)?;
                    fds.entries.insert(
                        result,
                        Descriptor {
                            path: physical,
                            close_on_exec: flags.contains("O_CLOEXEC"),
                        },
                    );
                }
            }
            "stat" | "stat64" | "lstat" | "lstat64" | "access" | "readlink" | "execve"
            | "statfs" => {
                let path = input_path(at, arg(0)?)?;
                if name == "readlink"
                    && is_proc_fd_path(&path)
                    && args
                        .get(1)
                        .and_then(|s| pathname(s).ok())
                        .is_some_and(|t| is_non_filesystem_annotation(&t))
                {
                    return Ok(());
                }
                let res = self
                    .repo
                    .resolve_during(
                        &path,
                        !matches!(name, "lstat" | "lstat64" | "readlink"),
                        self.seen,
                        &self.names,
                        begin,
                    )
                    .map_err(|e| format_resolve_error(&e, &path, None));
                if name == "execve" {
                    proc.exec();
                    return self.interpreters(pid, (begin, end), res?);
                }
                res?;
            }
            "newfstatat" | "fstatat64" | "faccessat" | "faccessat2" | "statx" | "readlinkat"
            | "execveat" => {
                // Empty-path metadata on pipes and sockets carries no filesystem name.
                let fd = arg(0)?;
                if arg(1)? == "\"\""
                    && ["<pipe:[", "<socket:[", "<anon_inode:"]
                        .iter()
                        .any(|s| fd.contains(s))
                {
                    return Ok(());
                }
                let path = input_path(fd, arg(1)?)?;
                if name == "readlinkat"
                    && is_proc_fd_path(&path)
                    && args
                        .get(2)
                        .and_then(|s| pathname(s).ok())
                        .is_some_and(|t| is_non_filesystem_annotation(&t))
                {
                    return Ok(());
                }
                let flags = match name {
                    "statx" => arg(2)?,
                    "newfstatat" | "fstatat64" | "faccessat2" => arg(3)?,
                    "execveat" => arg(4)?,
                    _ => "",
                };
                let res = self
                    .repo
                    .resolve_during(
                        &path,
                        name != "readlinkat" && !flags.contains("AT_SYMLINK_NOFOLLOW"),
                        self.seen,
                        &self.names,
                        begin,
                    )
                    .map_err(|e| format_resolve_error(&e, &path, fd_annotation(fd)));
                if name == "execveat" {
                    proc.exec();
                    return self.interpreters(pid, (begin, end), res?);
                }
                res?;
            }
            "close" => {
                let fd_num = descriptor_number(arg(0)?)?;
                let mut fds = proc.fds.borrow_mut();
                fds.note_mutation(fd_num, begin, end, true)?;
                fds.entries.remove(&fd_num);
            }
            "close_range" => {
                let lo = arg(0)?
                    .parse::<u32>()
                    .map_err(|_| "invalid close_range start")?;
                let hi = match arg(1)? {
                    "~0U" | "UINT_MAX" => u32::MAX,
                    n => n.parse::<u32>().map_err(|_| "invalid close_range end")?,
                };
                let flags = arg(2)?;
                if flags.contains("CLOSE_RANGE_UNSHARE") {
                    let fds = Rc::make_mut(&mut proc.fds).get_mut();
                    fds.shared = false;
                    fds.last_mutation_end.clear();
                    fds.last_unannotated_read_end.clear();
                    fds.ambiguous.clear();
                    fds.bulk_mutations.clear();
                }
                let mut fds = proc.fds.borrow_mut();
                fds.note_bulk_close(lo, hi, begin, end)?;
                fds.entries.retain(|fd, entry| {
                    if *fd < 0 || !(lo..=hi).contains(&(*fd as u32)) {
                        return true;
                    }
                    entry.close_on_exec = flags.contains("CLOSE_RANGE_CLOEXEC");
                    entry.close_on_exec
                });
            }
            "dup" | "dup2" | "dup3" | "fcntl" | "fcntl64" => {
                let fd = arg(0)?;
                let operation = if name.starts_with("fcntl") {
                    arg(1)?
                } else {
                    name
                };
                if operation == "F_SETFD" {
                    let fd_num = descriptor_number(fd)?;
                    let cloexec = match arg(2)? {
                        "FD_CLOEXEC" | "0x1" | "1" => true,
                        "0" => false,
                        _ => return Err("unknown descriptor flags".into()),
                    };
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(fd_num, begin, end, false)?;
                    if let Some(entry) = fds.entries.get_mut(&fd_num) {
                        entry.close_on_exec = cloexec;
                    }
                } else if matches!(
                    operation,
                    "dup" | "dup2" | "dup3" | "F_DUPFD" | "F_DUPFD_CLOEXEC"
                ) {
                    if operation == "dup2" && descriptor_number(fd)? == result {
                        return Ok(());
                    }
                    let base = proc.base(fd, begin, end).ok();
                    let cloexec = operation == "F_DUPFD_CLOEXEC"
                        || (operation == "dup3" && arg(2)? == "O_CLOEXEC");
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(result, begin, end, true)?;
                    fds.entries.remove(&result);
                    if let Some(path) = base {
                        fds.entries.insert(
                            result,
                            Descriptor {
                                path,
                                close_on_exec: cloexec,
                            },
                        );
                    }
                }
            }
            "getcwd" => {
                let observed = PathBuf::from(pathname(arg(0)?)?);
                if !proc.cwd.borrow().ambiguous {
                    proc.cwd.borrow().check_observed(&observed, begin)?;
                }
                self.saw_checkout |= observed.starts_with(self.repo.root());
            }
            "wait4" | "waitid" => (),
            _ if changes_names(name) => {
                return self.change_names(pid, (begin, end), true, name, &args);
            }
            "io_uring_setup" | "io_uring_enter" | "io_uring_register" => {
                return Err(format!(
                    "{name} succeeded: file access through io_uring is invisible to this capture"
                ));
            }
            "open_by_handle_at" => {
                return Err(format!(
                    "{name} succeeded: a file opened by handle has no witnessed pathname"
                ));
            }
            "pidfd_getfd" => {
                return Err(format!(
                    "{name} succeeded: reads through a copied descriptor are invisible to this capture"
                ));
            }
            _ => return Err(format!("unsupported successful syscall {name}")),
        }
        Ok(())
    }
}

pub fn import(repo: &Repository, cwd: &Path, input: &str) -> Capture {
    import_with_options(repo, cwd, input, &ImportOptions::default())
}

pub fn import_with_options(
    repo: &Repository,
    cwd: &Path,
    input: &str,
    options: &ImportOptions,
) -> Capture {
    let mut paths = BTreeSet::new();
    let mut ghost_paths = BTreeSet::new();
    let mut root_exit_code = None;
    let mut first_error: Option<String> = None;
    let mut record_error = |err: String| {
        if first_error.is_none() {
            first_error = Some(err);
        }
    };
    let setup: Result<()> = (|| {
        let (events, tail_error) = events(input)?;
        if let Some(err) = tail_error {
            record_error(err);
        }
        let first = events.first().ok_or("empty trace")?;
        if !first.body.starts_with("execve(") && !first.body.starts_with("execveat(") {
            return Err("trace must start at exec".into());
        }
        let root_pid = first.pid;
        let cwd = repo
            .root()
            .join(cwd)
            .canonicalize()
            .map_err(|e| format!("initial cwd: {e}"))?;
        let root = Process {
            cwd: Rc::new(RefCell::new(CwdState::new(cwd))),
            fds: Rc::default(),
            dying: false,
        };
        let mut state = Import {
            repo,
            options,
            root_pid,
            root_exit_code: &mut root_exit_code,
            processes: BTreeMap::from([(root_pid, root)]),
            seen: &mut paths,
            ghosts: &mut ghost_paths,
            names: Names::default(),
            saw_checkout: false,
        };
        for event in events {
            if let Err(e) = state.call(event.pid, event.begin, event.end, &event.body) {
                record_error(format!("line {} (PID {}): {e}", event.end + 1, event.pid));
            }
        }
        if !state.processes.is_empty() {
            record_error("trace ended before every PID exited".into());
        }
        if state.seen.is_empty() && !state.saw_checkout {
            record_error("no capture path confirms the checkout (check --repo and --cwd)".into());
        }
        Ok(())
    })();
    if let Err(e) = setup {
        record_error(e);
    }
    collapse_ghost_prefixes(&mut ghost_paths);
    repo.filter_ignored_ghosts(&mut ghost_paths);
    Capture {
        paths,
        ghost_paths,
        root_exit_code,
        error: first_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glibc_clone3_shares_parent_state() {
        let repo = Repository::new(Path::new("."), []).unwrap();
        let options = ImportOptions::default();
        let mut paths = BTreeSet::new();
        let mut ghosts = BTreeSet::new();
        let mut root_exit_code = None;
        let parent = Process {
            cwd: Rc::new(RefCell::new(CwdState::new(repo.root().to_owned()))),
            fds: Rc::default(),
            dying: false,
        };
        let mut state = Import {
            repo: &repo,
            options: &options,
            root_pid: 7,
            root_exit_code: &mut root_exit_code,
            seen: &mut paths,
            ghosts: &mut ghosts,
            names: Names::default(),
            processes: BTreeMap::from([(7, parent)]),
            saw_checkout: false,
        };
        state.call(7, 0, 0, "clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, child_tid=0x1000, parent_tid=0x2000, exit_signal=0, stack=0x3000, stack_size=0x1000, tls=0x4000} => {parent_tid=[8]}, 88) = 8").unwrap();
        let parent = &state.processes[&7];
        let child = &state.processes[&8];
        assert!(Rc::ptr_eq(&parent.cwd, &child.cwd));
        assert!(Rc::ptr_eq(&parent.fds, &child.fds));
    }

    #[test]
    fn overlapping_shared_cwd_change_is_ambiguous() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-ambig-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("other")).unwrap();
        std::fs::write(tmp.join("fixture"), "ok").unwrap();
        std::fs::write(tmp.join("other/fixture"), "ok").unwrap();
        let repo = Repository::new(&tmp, ["fixture".into(), "other/fixture".into()]).unwrap();
        let stream = r#"7 execve("/bin/sh", ["sh"], 0x0) = 0
7 clone3({flags=CLONE_FS|CLONE_FILES} => {parent_tid=[8]}, 88) = 8
7 open("fixture", O_RDONLY <unfinished ...>
8 chdir("other") = 0
7 <... open resumed>) = 3
8 +++ exited with 0 +++
7 +++ exited with 0 +++
"#;
        let cap = import(&repo, Path::new("."), stream);
        std::fs::remove_dir_all(&tmp).ok();
        assert!(
            cap.error
                .as_deref()
                .is_some_and(|err| err.contains("ambiguous")),
            "{:?}",
            cap.error
        );
    }

    #[test]
    fn overlapping_annotated_shared_openat_succeeds() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-annot-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("other")).unwrap();
        std::fs::write(tmp.join("fixture"), "ok").unwrap();
        let repo = Repository::new(&tmp, ["fixture".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"7 execve("/bin/sh", ["sh"], 0x0) = 0
7 clone3({{flags=CLONE_FS|CLONE_FILES}} => {{parent_tid=[8]}}, 88) = 8
7 openat(AT_FDCWD<{root}>, "fixture", O_RDONLY <unfinished ...>
8 chdir("other") = 0
7 <... openat resumed>) = 3<{root}/fixture>
8 +++ exited with 0 +++
7 +++ exited with 0 +++
"#
        );
        let cap = import(&repo, Path::new("."), &stream);
        std::fs::remove_dir_all(&tmp).ok();
        assert_eq!(cap.error, None);
        assert!(cap.paths.contains("fixture"));
    }

    #[test]
    fn child_nonzero_and_signal_kill_do_not_poison_root_trace() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-child-exit-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("Cargo.toml"), "[package]\n").unwrap();
        let repo = Repository::new(&tmp, ["Cargo.toml".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"100 execve("/bin/sh", ["sh"], 0x0) = 0
100 fork() = 101
101 openat(AT_FDCWD<{root}>, "Cargo.toml", O_RDONLY) = 3<{root}/Cargo.toml>
101 +++ exited with 1 +++
100 fork() = 102
102 wait4(-1 <unfinished ...>
102 +++ killed by SIGKILL +++
100 fork() = 103
103 newfstatat(AT_FDCWD<{root}>, "/usr/bin/sleep", 0x1, 0) = ?
103 +++ killed by SIGKILL +++
100 +++ exited with 0 +++
"#
        );
        let cap = import(&repo, Path::new("."), &stream);
        std::fs::remove_dir_all(&tmp).ok();
        assert_eq!(cap.error, None);
        assert_eq!(cap.root_exit_code, Some(0));
        assert!(cap.paths.contains("Cargo.toml"));
    }

    #[test]
    fn root_nonzero_requires_opt_in_flag() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-root-exit-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("Cargo.toml"), "[package]\n").unwrap();
        let repo = Repository::new(&tmp, ["Cargo.toml".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"100 execve("/bin/sh", ["sh"], 0x0) = 0
100 openat(AT_FDCWD<{root}>, "Cargo.toml", O_RDONLY) = 3<{root}/Cargo.toml>
100 +++ exited with 1 +++
"#
        );
        let denied = import(&repo, Path::new("."), &stream);
        assert!(denied.error.is_some());
        assert_eq!(denied.root_exit_code, Some(1));

        let allowed = import_with_options(
            &repo,
            Path::new("."),
            &stream,
            &ImportOptions {
                allow_nonzero_root: true,
                capture_ghosts: false,
            },
        );
        std::fs::remove_dir_all(&tmp).ok();
        assert_eq!(allowed.error, None);
        assert_eq!(allowed.root_exit_code, Some(1));
        assert!(allowed.paths.contains("Cargo.toml"));
    }

    #[test]
    fn ghost_capture_records_repo_enoent_and_ignores_git_and_writes() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-ghosts-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("Cargo.toml"), "[package]\n").unwrap();
        let repo = Repository::new(&tmp, ["Cargo.toml".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"100 execve("/bin/sh", ["sh"], 0x0) = 0
100 openat(AT_FDCWD<{root}>, "Cargo.toml", O_RDONLY) = 3<{root}/Cargo.toml>
100 openat(AT_FDCWD<{root}>, ".cargo/config.toml", O_RDONLY) = -1 ENOENT (No such file or directory)
100 statx(AT_FDCWD<{root}>, "build.rs", AT_STATX_SYNC_AS_STAT, STATX_ALL, 0x1) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD<{root}>, ".git/shallow", O_RDONLY) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD<{root}>, "out.log", O_WRONLY|O_CREAT, 0644) = -1 ENOENT (No such file or directory)
100 openat(AT_FDCWD<{root}>, "/etc/nonexistent", O_RDONLY) = -1 ENOENT (No such file or directory)
100 +++ exited with 0 +++
"#
        );
        let cap = import_with_options(
            &repo,
            Path::new("."),
            &stream,
            &ImportOptions {
                allow_nonzero_root: false,
                capture_ghosts: true,
            },
        );
        std::fs::remove_dir_all(&tmp).ok();
        assert_eq!(cap.error, None);
        assert_eq!(
            cap.ghost_paths.into_iter().collect::<Vec<_>>(),
            vec![".cargo/config.toml", "build.rs"]
        );
    }

    /// Import `calls` between a tracked read and a clean root exit.
    fn import_calls(tag: &str, calls: &str) -> Capture {
        let tmp = std::env::temp_dir().join(format!("skiptrace-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("input"), "x").unwrap();
        let repo = Repository::new(&tmp, ["input".into()]).unwrap();
        let root = repo.root().display().to_string();
        let calls = calls.replace("ROOT", &root);
        let stream = format!(
            "7 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n7 openat(AT_FDCWD<{root}>, \"input\", O_RDONLY) = 3<{root}/input>\n{calls}\n7 +++ exited with 0 +++\n"
        );
        let cap = import(&repo, Path::new("."), &stream);
        std::fs::remove_dir_all(&tmp).ok();
        cap
    }

    #[test]
    fn every_invisible_file_access_call_fails_closed() {
        for (name, call) in [
            (
                "io_uring_setup",
                "io_uring_setup(4, {flags=0, sq_entries=4, sq_off={head=0, tail=4}}) = 4<anon_inode:[io_uring]>",
            ),
            (
                "io_uring_enter",
                "io_uring_enter(4<anon_inode:[io_uring]>, 1, 1, IORING_ENTER_GETEVENTS, NULL, 8) = 1",
            ),
            (
                "io_uring_enter",
                "io_uring_enter(4<anon_inode:[io_uring]>, 0, 0, 0, NULL, 8) = 0",
            ),
            (
                "io_uring_register",
                "io_uring_register(4<anon_inode:[io_uring]>, IORING_REGISTER_FILES, [3</x>], 1) = 0",
            ),
            (
                "open_by_handle_at",
                r#"open_by_handle_at(5</>, {handle_bytes=8, handle_type=1, f_handle="\x00"}, O_RDONLY) = 6<ROOT/input>"#,
            ),
            (
                "pidfd_getfd",
                "pidfd_getfd(4<anon_inode:[pidfd]>, 5<ROOT/input>, 0) = 6<ROOT/input>",
            ),
            (
                "SCM_RIGHTS",
                r#"recvmsg(4<socket:[1]>, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_control=[{cmsg_len=20, cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[6</a"b>]}], msg_controllen=24, msg_flags=0}, 0) = 1"#,
            ),
            (
                "SCM_RIGHTS",
                r#"recvmmsg(4<socket:[1]>, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_control=[{cmsg_len=28, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data={pid=1, uid=1, gid=1}}, {cmsg_len=20, cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[6</a>]}], msg_controllen=56, msg_flags=0}, msg_len=1}], 1, 0, NULL) = 1"#,
            ),
            (
                "not fully decoded",
                r#"recvmsg(4<socket:[1]>, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_control=0x7ffe, msg_controllen=24, msg_flags=0}, 0) = 1"#,
            ),
            (
                "not fully decoded",
                r#"recvmsg(4<socket:[1]>, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="x", iov_len=1}], msg_iovlen=1, msg_control=[{cmsg_len=20, cmsg_level=SOL_IP, cmsg_type=IP_TTL, cmsg_data=[64]}, ...], msg_controllen=9000, msg_flags=0}, 0) = 1"#,
            ),
            ("not fully decoded", "recvmsg(4<socket:[1]>, 0x7ffe, 0) = 1"),
            (
                "not fully decoded",
                "recvmmsg(4<socket:[1]>, 0x7ffe, 1, 0, NULL) = 1",
            ),
        ] {
            let cap = import_calls("blind", &format!("7 {call}"));
            let error = cap.error.unwrap_or_default();
            assert!(error.contains(name), "{call}: {error:?}");
            assert!(cap.paths.contains("input"));
        }
        // The same verdict applies when the call is split across two lines.
        let cap = import_calls(
            "blind-split",
            "7 recvmsg(4<socket:[1]>,  <unfinished ...>\n7 <... recvmsg resumed>{msg_control=[{cmsg_level=SOL_SOCKET, cmsg_type=SCM_RIGHTS, cmsg_data=[6</a>]}], msg_controllen=24, msg_flags=0}, 0) = 1",
        );
        assert!(cap.error.unwrap().contains("SCM_RIGHTS"));
    }

    #[test]
    fn failed_or_descriptor_free_calls_keep_the_trace_complete() {
        for call in [
            "io_uring_setup(4, {flags=0}) = -1 EPERM (Operation not permitted)",
            "io_uring_enter(4, 0, 0, 0, NULL, 8) = -1 EBADF (Bad file descriptor)",
            "io_uring_register(4, IORING_REGISTER_BUFFERS, NULL, 0) = -1 EFAULT (Bad address)",
            r#"open_by_handle_at(-100, {handle_bytes=4, handle_type=8, f_handle="\x00"}, O_RDONLY) = -1 EPERM (Operation not permitted)"#,
            "pidfd_getfd(4<anon_inode:[pidfd]>, 5</x>, 0) = -1 EPERM (Operation not permitted)",
            "recvmsg(4<socket:[1]>, {msg_namelen=110}, 0) = -1 EAGAIN (Resource temporarily unavailable)",
            "recvmsg(4<socket:[1]>, {msg_namelen=110}, 0) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)",
            "wait4(-1, 0x7ffe, 0, NULL) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)",
            "recvmmsg(4<socket:[1]>, 0x7ffe, 1, MSG_DONTWAIT, NULL) = 0 (Timeout)",
            // A payload that spells the marker is data, not ancillary descriptors.
            r#"recvmsg(4<socket:[1]>, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="cmsg_type=SCM_RIGHTS \"", iov_len=99}], msg_iovlen=1, msg_controllen=0, msg_flags=0}, 0)       = 9"#,
            r#"recvmsg(4<socket:[1]>, {msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="x"..., iov_len=9999}], msg_iovlen=1, msg_control=[{cmsg_len=28, cmsg_level=SOL_SOCKET, cmsg_type=SCM_CREDENTIALS, cmsg_data={pid=1, uid=1, gid=1}}], msg_controllen=32, msg_flags=0}, 0) = 9999"#,
            // The root thread was blocked in a receive when a sibling ended the process.
            "7 recvmsg(4<socket:[1]> <unfinished ...>) = ?",
        ] {
            let line = if call.starts_with("7 ") {
                call.to_owned()
            } else {
                format!("7 {call}")
            };
            assert_eq!(import_calls("seen", &line).error, None, "{call}");
        }
    }

    #[test]
    fn deleted_suffix_is_a_name_only_when_the_tracked_state_agrees() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-del-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("e (deleted)")).unwrap();
        std::fs::create_dir_all(tmp.join("e")).unwrap();
        std::fs::write(tmp.join("e (deleted)/f"), "x").unwrap();
        let repo = Repository::new(&tmp, ["e (deleted)/f".into()]).unwrap();
        let root = repo.root().display().to_string();
        let run = |calls: &str| {
            let calls = calls.replace("ROOT", &root);
            import(
                &repo,
                Path::new("."),
                &format!(
                    "7 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n{calls}\n7 +++ exited with 0 +++\n"
                ),
            )
        };
        let good = run(concat!(
            "7 openat(AT_FDCWD<ROOT>, \"e (deleted)\", O_RDONLY) = 3<ROOT/e (deleted)>\n",
            "7 openat(3<ROOT/e (deleted)>, \"f\", O_RDONLY) = 4<ROOT/e (deleted)/f>\n",
            "7 chdir(\"e (deleted)\") = 0\n",
            "7 openat(AT_FDCWD<ROOT/e (deleted)>, \"f\", O_RDONLY) = 5<ROOT/e (deleted)/f>",
        ));
        assert_eq!(good.error, None);
        assert!(good.paths.contains("e (deleted)/f"));

        for calls in [
            // `e` was opened (or entered) and then removed; its marker must not
            // resolve to the unrelated directory that really has this name.
            "7 openat(AT_FDCWD<ROOT>, \"e\", O_RDONLY) = 3<ROOT/e>\n7 openat(3<ROOT/e (deleted)>, \"f\", O_RDONLY) = 4",
            "7 chdir(\"e\") = 0\n7 openat(AT_FDCWD<ROOT/e (deleted)>, \"f\", O_RDONLY) = 4",
            "7 openat(AT_FDCWD<ROOT/gone (deleted)>, \"f\", O_RDONLY) = 4",
            "7 openat(3<ROOT/e>(deleted), \"f\", O_RDONLY) = 4",
        ] {
            assert!(run(calls).error.is_some(), "{calls}");
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// Run `lines` in a checkout that holds, after the run, `assets/{f,g}`,
    /// `other/f`, the tracked symlink `assets/link` to `../other/f`, and an
    /// untracked symlink `cur` to `other`. `lost/f` is tracked but gone.
    fn names_during_run(tag: &str, lines: &str) -> Capture {
        let tmp =
            std::env::temp_dir().join(format!("skiptrace-names-{tag}-{}", std::process::id()));
        for dir in ["assets", "other"] {
            std::fs::create_dir_all(tmp.join(dir)).unwrap();
        }
        for file in ["assets/f", "assets/g", "other/f"] {
            std::fs::write(tmp.join(file), "x").unwrap();
        }
        std::os::unix::fs::symlink("../other/f", tmp.join("assets/link")).unwrap();
        std::os::unix::fs::symlink("other", tmp.join("cur")).unwrap();
        let tracked = ["assets/f", "assets/g", "assets/link", "other/f", "lost/f"];
        let repo = Repository::new(&tmp, tracked.map(str::to_owned)).unwrap();
        let root = repo.root().display().to_string();
        let stream = format!(
            "7 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n{}\n7 +++ exited with 0 +++\n",
            lines
                .lines()
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let options = ImportOptions {
            capture_ghosts: true,
            ..ImportOptions::default()
        };
        let stream = stream
            .replace("STAT", "{st_mode=S_IFREG|0644, st_size=1, ...}")
            .replace("HERE", "AT_FDCWD<ROOT>")
            .replace("ROOT", &root);
        let cap = import_with_options(&repo, Path::new("."), &stream, &options);
        std::fs::remove_dir_all(&tmp).unwrap();
        cap
    }

    #[test]
    fn a_read_under_a_name_the_run_gave_is_a_read_of_the_tracked_file() {
        for (tag, lines, seen) in [
            (
                "directory moved and moved back",
                "7 renameat2(HERE, \"assets\", HERE, \"a2\", RENAME_NOREPLACE) = 0
                 7 newfstatat(HERE, \"a2/f\", STAT, 0) = 0
                 7 openat(HERE, \"a2/g\", O_RDONLY) = 3<ROOT/a2/g>
                 7 renameat2(HERE, \"a2\", HERE, \"assets\", RENAME_NOREPLACE) = 0",
                "assets/f assets/g",
            ),
            (
                "calls without a directory descriptor",
                "7 rename(\"assets\", \"a2\") = 0
                 7 chdir(\"a2\") = 0
                 7 open(\"f\", O_RDONLY) = 3
                 7 chdir(\"..\") = 0
                 7 access(\"a2/g\", R_OK) = 0
                 7 rename(\"a2\", \"assets\") = 0",
                "assets/f assets/g",
            ),
            (
                "moved twice, then out of the checkout",
                "7 rename(\"assets\", \"a2\") = 0
                 7 rename(\"a2\", \"/elsewhere/a3\") = 0
                 7 newfstatat(HERE, \"/elsewhere/a3/f\", STAT, 0) = 0
                 7 rename(\"/elsewhere/a3\", \"assets\") = 0",
                "assets/f",
            ),
            (
                "a symlink inside is read where it was then",
                "7 rename(\"assets\", \"other/a2\") = 0
                 7 readlinkat(HERE, \"other/a2/link\", \"../other/f\", 99) = 10
                 7 rename(\"other/a2\", \"assets\") = 0",
                "assets/link",
            ),
            (
                "a symlink inside is followed from the new place",
                "7 rename(\"assets\", \"a2\") = 0
                 7 openat(HERE, \"a2/link\", O_RDONLY) = 3<ROOT/other/f>
                 7 rename(\"a2\", \"assets\") = 0",
                "assets/link other/f",
            ),
            (
                "one file",
                "7 renameat(HERE, \"assets/f\", HERE, \"t\") = 0
                 7 openat(HERE, \"t\", O_RDONLY) = 3<ROOT/t>
                 7 renameat(HERE, \"t\", HERE, \"assets/f\") = 0",
                "assets/f",
            ),
            (
                "exchange",
                "7 renameat2(HERE, \"assets\", HERE, \"other\", RENAME_EXCHANGE) = 0
                 7 newfstatat(HERE, \"other/g\", STAT, 0) = 0
                 7 newfstatat(HERE, \"assets/f\", STAT, 0) = 0
                 7 renameat2(HERE, \"assets\", HERE, \"other\", RENAME_EXCHANGE) = 0",
                "assets/g other/f",
            ),
            (
                "hard links",
                "7 linkat(HERE, \"assets/f\", HERE, \"t\", 0) = 0
                 7 link(\"assets/g\", \"t2\") = 0
                 7 openat(HERE, \"t\", O_RDONLY) = 3<ROOT/t>",
                "assets/f assets/g",
            ),
            (
                "temporary symlinks",
                "7 symlinkat(\"assets\", HERE, \"t\") = 0
                 7 newfstatat(HERE, \"t/f\", STAT, 0) = 0
                 7 symlink(\"t/g\", \"t2\") = 0
                 7 openat(HERE, \"t2\", O_RDONLY) = 3<ROOT/assets/g>",
                "assets/f assets/g",
            ),
            (
                "a symlink that pointed elsewhere at first",
                "7 symlink(\"assets\", \"cur\") = 0
                 7 newfstatat(HERE, \"cur/g\", STAT, 0) = 0
                 7 symlink(\"other\", \"cur.new\") = 0
                 7 rename(\"cur.new\", \"cur\") = 0
                 7 newfstatat(HERE, \"cur/f\", STAT, 0) = 0",
                "assets/g other/f",
            ),
            (
                "a symlink whose name went to a file",
                "7 symlink(\"../assets/f\", \"other/f\") = 0
                 7 newfstatat(HERE, \"other/f\", STAT, 0) = 0
                 7 unlinkat(HERE, \"other/f\", 0) = 0
                 7 symlink(\"../assets/g\", \"other/f\") = 0
                 7 unlink(\"other/f\") = 0
                 7 newfstatat(HERE, \"other/f\", STAT, 0) = 0",
                "assets/f other/f",
            ),
            (
                "another process, inside the moved directory",
                "7 fork() = 8
                 8 chdir(\"assets\") = 0
                 7 rename(\"assets\", \"a2\") = 0
                 8 openat(AT_FDCWD<ROOT/a2>, \"f\", O_RDONLY) = 4<ROOT/a2/f>
                 8 open(\"g\", O_RDONLY) = 5
                 7 rename(\"a2\", \"assets\") = 0
                 8 openat(AT_FDCWD<ROOT/assets>, \"../other/f\", O_RDONLY) = 6<ROOT/other/f>
                 8 +++ exited with 0 +++",
                "assets/f assets/g other/f",
            ),
            (
                "lookups while the renames were still running",
                "7 fork() = 8
                 7 rename(\"assets\", \"a2\" <unfinished ...>
                 8 newfstatat(HERE, \"a2/f\", STAT, 0) = 0
                 7 <... rename resumed>) = 0
                 7 rename(\"a2\", \"assets\" <unfinished ...>
                 8 newfstatat(HERE, \"a2/g\", STAT, 0) = 0
                 7 <... rename resumed>) = 0
                 8 +++ exited with 0 +++",
                "assets/f assets/g",
            ),
            (
                "a scratch working directory that is gone",
                "7 chdir(\"scratch\") = 0
                 7 stat(\"../assets/f\", STAT) = 0
                 7 access(\"out.o\", R_OK) = 0
                 7 chdir(\"..\") = 0
                 7 stat(\"assets/g\", STAT) = 0",
                "assets/f assets/g",
            ),
        ] {
            let cap = names_during_run(&tag.replace([' ', ','], "-"), lines);
            assert_eq!(cap.error, None, "{tag}");
            let got: Vec<_> = cap.paths.iter().map(String::as_str).collect();
            assert_eq!(got.join(" "), seen, "{tag}");
        }
    }

    #[test]
    fn a_name_given_by_a_dying_process_still_counts() {
        for (tag, death) in [
            ("no-result", "8 rename(\"assets\", \"a2\") = ?"),
            ("no-return", "8 rename(\"assets\", \"a2\" <unfinished ...>"),
        ] {
            let cap = names_during_run(
                tag,
                &format!(
                    "7 fork() = 8
                     {death}
                     8 +++ killed by SIGKILL +++
                     7 newfstatat(HERE, \"a2/f\", STAT, 0) = 0
                     7 newfstatat(HERE, \"assets/g\", STAT, 0) = 0"
                ),
            );
            assert_eq!(cap.error, None, "{tag}");
            assert_eq!(cap.paths.len(), 2, "{tag}: {:?}", cap.paths);
        }
    }

    #[test]
    fn a_tracked_file_that_was_moved_for_good_is_unresolved() {
        let cap = names_during_run(
            "for-good",
            "7 rename(\"lost\", \"found\") = 0
             7 newfstatat(HERE, \"found/f\", STAT, 0) = 0",
        );
        assert!(cap.error.unwrap().contains("lost/f"));
    }

    #[test]
    fn new_names_that_are_not_reads_stay_out() {
        let cap = names_during_run(
            "not-reads",
            "7 openat(HERE, \"assets\", O_WRONLY|O_TMPFILE, 0600) = 5</tmp/#12 (deleted)>
             7 linkat(HERE, \"/proc/self/fd/5\", HERE, \"out\", AT_SYMLINK_FOLLOW) = 0
             7 linkat(5</tmp/#12 (deleted)>, \"\", HERE, \"out2\", AT_EMPTY_PATH) = 0
             7 rename(\"assets\", \"a2\") = -1 EBUSY (Device or resource busy)
             7 newfstatat(HERE, \"a2/f\", STAT, 0) = 0
             7 rename(\"scratch\", \"assets/f\") = 0
             7 symlink(\"nowhere\", \"assets/g\") = 0",
        );
        assert_eq!(cap.error, None);
        assert_eq!(cap.paths, BTreeSet::new());
    }

    #[test]
    fn a_missing_file_is_reported_under_the_name_the_checkout_has() {
        let cap = names_during_run(
            "ghosts",
            "7 rename(\"assets\", \"a2\") = 0
             7 openat(HERE, \"a2/missing\", O_RDONLY) = -1 ENOENT (No such file or directory)
             7 openat(HERE, \"a2/f/../h\", O_RDONLY) = -1 ENOENT (No such file or directory)
             7 rename(\"a2\", \"assets\") = 0
             7 symlink(\"other\", \"t\") = 0
             7 openat(HERE, \"t/i\", O_RDONLY) = -1 ENOENT (No such file or directory)",
        );
        assert_eq!(cap.error, None);
        let ghosts: Vec<_> = cap.ghost_paths.iter().map(String::as_str).collect();
        assert_eq!(ghosts, ["assets/h", "assets/missing", "other/i"]);
    }

    #[test]
    fn only_errno_results_can_skip_a_call() {
        assert_eq!(
            failed_result("-1 ENOENT (No such file or directory)"),
            Ok(true)
        );
        for result in [
            "-1",
            "-1 ENOENT",
            "-1 reason (failed)",
            "-1 ENOENT ()",
            "-1 ENOENT (missing",
        ] {
            assert!(failed_result(result).is_err(), "{result}");
        }
        let (args, result) = arguments_and_result(r#"3</file) = -1 EIO (error)>) = 0"#).unwrap();
        assert_eq!(args, ["3</file) = -1 EIO (error)>"]);
        assert_eq!(result, "0");
    }

    #[test]
    fn proc_fd_non_filesystem_annotations_are_ignored_cleanly() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-devfd-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(tmp.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let repo = Repository::new(&tmp, ["src/lib.rs".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"100 execve("/usr/bin/rustc", ["rustc"], 0x0) = 0
100 openat(AT_FDCWD<{root}>, "/dev/fd/3", O_RDONLY|O_CLOEXEC) = 4<pipe:[190694145]>
100 openat(AT_FDCWD<{root}>, "/dev/fd/6", O_WRONLY|O_CLOEXEC) = 7<pipe:[190694145]>
100 openat(AT_FDCWD<{root}>, "/proc/self/fd/5", O_RDONLY) = 8<socket:[99999]>
100 openat(AT_FDCWD<{root}>, "/proc/100/fd/9", O_RDONLY) = 10<anon_inode:[eventfd]>
100 openat(AT_FDCWD<{root}>, "/dev/fd/0", O_RDONLY) = 11</dev/null>
100 openat(AT_FDCWD<{root}>, "/dev/fd/1", O_RDWR) = 12</dev/pts/3>
100 openat(AT_FDCWD<{root}>, "/dev/stdin", O_RDONLY) = 13<pipe:[55555]>
100 readlink("/dev/fd/3", "pipe:[190694145]", 256) = 16
100 openat(AT_FDCWD<{root}>, "src/lib.rs", O_RDONLY|O_CLOEXEC) = 14<{root}/src/lib.rs>
100 +++ exited with 0 +++
"#
        );
        let cap = import(&repo, Path::new("."), &stream);
        std::fs::remove_dir_all(&tmp).ok();
        assert_eq!(cap.error, None);
        assert!(cap.paths.contains("src/lib.rs"));
    }

    #[test]
    fn unknown_syscall_error_keeps_subsequent_reads_and_reports_raw_and_annotation() {
        let tmp = std::env::temp_dir().join(format!("skiptrace-keepreads-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(tmp.join("src/lib.rs"), "mod util;\n").unwrap();
        std::fs::write(tmp.join("src/util.rs"), "pub fn f() {}\n").unwrap();
        let repo = Repository::new(&tmp, ["src/lib.rs".into(), "src/util.rs".into()]).unwrap();
        let root = repo.root().display();
        let stream = format!(
            r#"100 execve("/usr/bin/rustc", ["rustc"], 0x0) = 0
100 openat(AT_FDCWD<{root}>, "/dev/fd/3", O_RDONLY|O_CLOEXEC) = 4<{root}/secret.rs>
100 clone3({{flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_THREAD}} => {{parent_tid=[101]}}, 88) = 101
101 openat(AT_FDCWD<{root}>, "src/lib.rs", O_RDONLY|O_CLOEXEC) = 9<{root}/src/lib.rs>
100 openat(AT_FDCWD<{root}>, "src/util.rs", O_RDONLY|O_CLOEXEC) = 10<{root}/src/util.rs>
101 +++ exited with 0 +++
100 +++ exited with 0 +++
"#
        );
        let cap = import(&repo, Path::new("."), &stream);
        std::fs::remove_dir_all(&tmp).ok();
        let err = cap
            .error
            .expect("filesystem /dev/fd must still fail closed");
        assert!(err.contains("/dev/fd/3"), "{err}");
        assert!(err.contains(&format!("<{root}/secret.rs>")), "{err}");
        assert!(
            cap.paths.contains("src/lib.rs") && cap.paths.contains("src/util.rs"),
            "subsequent reads dropped: {:?}",
            cap.paths
        );
    }

    #[test]
    fn ghost_prefix_chains_collapse_parent_directories() {
        let mut set: BTreeSet<String> = [
            ".cargo",
            ".cargo/config",
            ".cargo/config.toml",
            "a",
            "a/b",
            "a/b/c.rs",
            "benches",
            "build.rs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        collapse_ghost_prefixes(&mut set);
        assert_eq!(
            set.into_iter().collect::<Vec<_>>(),
            vec![
                ".cargo/config",
                ".cargo/config.toml",
                "a/b/c.rs",
                "benches",
                "build.rs",
            ]
        );
    }
}
