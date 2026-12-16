//! Import one PID-prefixed Linux strace stream, starting at exec in the supplied cwd.
use crate::{Repository, Result};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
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

// Install a spawned child at syscall entry: it can log events before the parent's
// clone return. Other resumed calls are placed at return while preserving their
// original `[begin, end]` span for shared-state overlap checks.
fn events(input: &str) -> Result<Vec<Event>> {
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
            let order = if matches!(name, "clone" | "clone3" | "fork" | "vfork") {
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
            if let Some(&(_, start)) = pending.get(&pid) {
                let pending_name = start.split_once('(').map(|p| p.0).unwrap_or("");
                if body.starts_with("--- SIG") {
                    // Signals can be delivered before a syscall resumes.
                } else if body.starts_with("+++ killed by ") && body.ends_with(" +++") {
                    // A process killed by a fatal signal never prints `<... resumed>`.
                    pending.remove(&pid);
                } else if body.starts_with("+++ exited with ")
                    && body.ends_with(" +++")
                    && matches!(pending_name, "wait4" | "waitid" | "exit" | "exit_group")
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
    if !pending.is_empty() {
        return Err("unfinished syscall at end of trace".into());
    }
    out.sort_unstable_by_key(|e| (e.order, e.end));
    Ok(out)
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

fn annotated_path(fd: &str) -> Result<Option<PathBuf>> {
    if let Some((_, rest)) = fd.split_once('<') {
        let p = rest
            .strip_suffix('>')
            .ok_or("unfinished descriptor annotation")?;
        if p.starts_with('/') && !p.contains(['<', '>']) && !p.ends_with(" (deleted)") {
            return Ok(Some(decode_path(p)?.into()));
        }
        return Err(format!("unresolved descriptor {fd}"));
    }
    Ok(None)
}

impl Process {
    fn base(&self, fd: &str, begin: usize, end: usize) -> Result<PathBuf> {
        // When `strace -y` provides a kernel-resolved descriptor path annotation,
        // trust it directly instead of relying on shared-table ordering.
        if let Some(path) = annotated_path(fd)? {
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
    saw_checkout: bool,
}

impl Import<'_> {
    fn record_ghost(&mut self, pid: u32, name: &str, args: &[&str]) {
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
        if let Some(ghost) = self.repo.resolve_ghost(&full) {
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
        let (args, ret) = arguments_and_result(rest)?;
        if let Some(fd) = args.first().filter(|fd| fd.starts_with("AT_FDCWD<"))
            && let Some(observed) = annotated_path(fd)?
        {
            proc.cwd.borrow().check_observed(&observed, begin)?;
            self.saw_checkout |= observed.starts_with(self.repo.root());
        }
        if failed_result(ret)? {
            if self.options.capture_ghosts && is_enoent(ret) {
                self.record_ghost(pid, name, &args);
            }
            return Ok(());
        }
        if ret == "?" {
            if matches!(name, "exit" | "exit_group") {
                return Ok(());
            }
            if pid != self.root_pid {
                proc.dying = true;
                return Ok(());
            }
            return Err(format!("interrupted syscall {name} without return value"));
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
        let mut input_path = |fd: &str, raw: &str| -> Result<PathBuf> {
            let name = PathBuf::from(pathname(raw)?);
            if name.is_absolute() {
                self.saw_checkout |= name.starts_with(self.repo.root());
                return Ok(name);
            }
            let base = proc.base(fd, begin, end)?;
            // The supplied starting cwd alone cannot identify the capture.
            if fd.contains('<') {
                self.saw_checkout |= base.starts_with(self.repo.root());
            }
            Ok(base.join(name))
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
                if matches!(name, "clone" | "clone3")
                    && (!arglist.contains("flags=")
                        || arglist.contains("flags=0x")
                        || arglist.contains("CLONE_NEW")
                        || arglist.contains("CLONE_UNTRACED"))
                {
                    return Err("unsupported clone flags or namespace".into());
                }
                let child = Process {
                    cwd: if arglist.contains("CLONE_FS") {
                        proc.cwd.borrow_mut().shared = true;
                        Rc::clone(&proc.cwd)
                    } else {
                        let mut cloned = proc.cwd.borrow().clone();
                        cloned.shared = false;
                        cloned.last_mutation_end = None;
                        cloned.last_unannotated_read_end = None;
                        cloned.prior_paths.clear();
                        cloned.ambiguous = false;
                        Rc::new(RefCell::new(cloned))
                    },
                    fds: if arglist.contains("CLONE_FILES") {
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
            }
            "chdir" | "fchdir" => {
                let p = if name == "chdir" {
                    let raw = PathBuf::from(pathname(arg(0)?)?);
                    if raw.is_absolute() {
                        self.saw_checkout |= raw.starts_with(self.repo.root());
                        raw
                    } else {
                        proc.cwd.borrow().read_for_chdir(begin)?.join(raw)
                    }
                } else {
                    proc.base(arg(0)?, begin, end)?
                };
                let resolved = self.repo.resolve(&p, true, self.seen)?;
                proc.cwd.borrow_mut().mutate(resolved, begin, end)?;
            }
            "open" | "openat" | "openat2" => {
                let offset = usize::from(name != "open");
                let path = input_path(if offset == 1 { arg(0)? } else { at }, arg(offset)?)?;
                let flags = arg(offset + 1)?;
                if name == "openat2"
                    && (!flags.contains("resolve=0}") || flags.contains("RESOLVE_"))
                {
                    return Err("unsupported openat2 resolution".into());
                }
                if flags.contains("O_WRONLY") || flags.contains("O_TMPFILE") {
                    let mut fds = proc.fds.borrow_mut();
                    fds.note_mutation(result, begin, end, true)?;
                    fds.entries.remove(&result);
                } else {
                    if !["O_RDONLY", "O_RDWR", "O_PATH"]
                        .iter()
                        .any(|f| flags.contains(f))
                    {
                        return Err("unknown open access flags".into());
                    }
                    let physical =
                        self.repo
                            .resolve(&path, !flags.contains("O_NOFOLLOW"), self.seen)?;
                    if let Some(raw) = annotation.filter(|p| p.starts_with('/')) {
                        let decoded = decode_path(raw)?;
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
                            return Err(format!(
                                "trace opened {}, expected {} (check --repo and --cwd)",
                                observed.display(),
                                physical.display()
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
                self.repo.resolve(
                    &path,
                    !matches!(name, "lstat" | "lstat64" | "readlink"),
                    self.seen,
                )?;
                if name == "execve" {
                    proc.exec();
                }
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
                let flags = match name {
                    "statx" => arg(2)?,
                    "newfstatat" | "fstatat64" | "faccessat2" => arg(3)?,
                    "execveat" => arg(4)?,
                    _ => "",
                };
                self.repo.resolve(
                    &path,
                    name != "readlinkat" && !flags.contains("AT_SYMLINK_NOFOLLOW"),
                    self.seen,
                )?;
                if name == "execveat" {
                    proc.exec();
                }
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
                proc.cwd.borrow().check_observed(&observed, begin)?;
                self.saw_checkout |= observed.starts_with(self.repo.root());
            }
            "wait4" | "waitid" => (),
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
    let parsed = (|| {
        let events = events(input)?;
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
            saw_checkout: false,
        };
        for event in events {
            state
                .call(event.pid, event.begin, event.end, &event.body)
                .map_err(|e| format!("line {} (PID {}): {e}", event.end + 1, event.pid))?;
        }
        if !state.processes.is_empty() {
            return Err("trace ended before every PID exited".into());
        }
        if state.seen.is_empty() && !state.saw_checkout {
            return Err("no capture path confirms the checkout (check --repo and --cwd)".into());
        }
        Ok(())
    })();
    Capture {
        paths,
        ghost_paths,
        root_exit_code,
        error: parsed.err(),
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
}
