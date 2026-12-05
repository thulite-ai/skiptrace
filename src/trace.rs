//! Import one PID-prefixed Linux strace stream, starting at exec in the supplied cwd.
use crate::{Repository, Result};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    rc::Rc,
};

pub struct Capture {
    pub paths: BTreeSet<String>,
    pub error: Option<String>,
}

#[derive(Clone)]
struct Descriptor {
    path: PathBuf,
    close_on_exec: bool,
}

struct Process {
    cwd: Rc<RefCell<PathBuf>>,
    fds: Rc<RefCell<BTreeMap<i32, Descriptor>>>,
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
// clone return. Other resumed calls are placed at return.
fn events(input: &str) -> Result<Vec<(usize, u32, String)>> {
    let mut out = Vec::new();
    let mut pending = BTreeMap::new();
    let mut last_state_line = None;
    let mut last_ambiguous_resume = None;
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
            // A clone sharing both tables can install its references at entry.
            // Exit and wait calls do not read or change either table.
            let shares_both = matches!(name, "clone" | "clone3")
                && joined.contains("CLONE_FS")
                && joined.contains("CLONE_FILES");
            if !shares_both
                && uses_process_state(name)
                && last_state_line.is_some_and(|line| line > begin)
            {
                let (_, rest) = joined.split_once('(').ok_or("missing syscall arguments")?;
                let (_, ret) = arguments_and_result(rest)?;
                if !failed_result(ret)? {
                    last_ambiguous_resume = Some(n);
                }
            }
            let index = if matches!(name, "clone" | "clone3" | "fork" | "vfork") {
                begin
            } else {
                n
            };
            out.push((index, pid, joined));
        } else {
            if pending.contains_key(&pid) && !body.starts_with("--- SIG") {
                return Err("missing syscall resumption".into());
            }
            out.push((n, pid, body.to_owned()));
        }
        // Exits, waits and signal notices between entry and return cannot
        // change the cwd or descriptors used by the pending call.
        let name = body
            .strip_prefix("<... ")
            .unwrap_or(body)
            .split(['(', ' '])
            .next()
            .unwrap_or("");
        if uses_process_state(name) {
            last_state_line = Some(n);
        }
    }
    if !pending.is_empty() {
        return Err("unfinished syscall at end of trace".into());
    }
    if let Some(resume) = last_ambiguous_resume
        && out.iter().any(|(entry, _, body)| {
            *entry <= resume
                && (body.starts_with("clone(") || body.starts_with("clone3("))
                && (body.contains("CLONE_FS") || body.contains("CLONE_FILES"))
        })
    {
        return Err("ambiguous syscall ordering with shared process state".into());
    }
    out.sort_unstable_by_key(|e| e.0);
    Ok(out)
}

fn uses_process_state(name: &str) -> bool {
    !matches!(
        name,
        "wait4" | "waitid" | "exit" | "exit_group" | "+++" | "---"
    )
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

impl Process {
    fn base(&self, fd: &str) -> Result<PathBuf> {
        if let Some((_, rest)) = fd.split_once('<') {
            let p = rest
                .strip_suffix('>')
                .ok_or("unfinished descriptor annotation")?;
            if p.starts_with('/') && !p.contains(['<', '>']) && !p.ends_with(" (deleted)") {
                return Ok(decode_path(p)?.into());
            }
            return Err(format!("unresolved descriptor {fd}"));
        }
        if fd == "AT_FDCWD" {
            return Ok(self.cwd.borrow().clone());
        }
        self.fds
            .borrow()
            .get(&descriptor_number(fd)?)
            .map(|entry| entry.path.clone())
            .ok_or_else(|| format!("unknown directory descriptor {fd} (use strace -y)"))
    }
    fn exec(&mut self) {
        Rc::make_mut(&mut self.fds)
            .get_mut()
            .retain(|_, entry| !entry.close_on_exec);
    }
}

struct Import<'a> {
    repo: &'a Repository,
    processes: BTreeMap<u32, Process>,
    seen: &'a mut BTreeSet<String>,
    saw_checkout: bool,
}
fn check_cwd(proc: &Process, observed: &Path) -> Result<()> {
    let modeled = proc.cwd.borrow();
    if observed != modeled.as_path() {
        return Err(format!(
            "trace cwd {} differs from expected {} (check --repo and --cwd)",
            observed.display(),
            modeled.display()
        ));
    }
    Ok(())
}

impl Import<'_> {
    fn call(&mut self, pid: u32, body: &str) -> Result<()> {
        let proc = self
            .processes
            .get_mut(&pid)
            .ok_or("PID has no matching spawn (capture process syscalls)")?;
        if let Some(code) = body
            .strip_prefix("+++ exited with ")
            .and_then(|s| s.strip_suffix(" +++"))
        {
            if code != "0" {
                return Err(format!("process exited with {code}"));
            }
            self.processes.remove(&pid);
            return Ok(());
        }
        if body.starts_with("--- SIG") && body.ends_with(" ---") {
            return Ok(());
        }
        let (name, rest) = body
            .split_once('(')
            .ok_or("invalid syscall or process termination")?;
        let (args, ret) = arguments_and_result(rest)?;
        if let Some(fd) = args.first().filter(|fd| fd.starts_with("AT_FDCWD<")) {
            let observed = proc.base(fd)?;
            check_cwd(proc, &observed)?;
            self.saw_checkout |= observed.starts_with(self.repo.root());
        }
        if failed_result(ret)? {
            return Ok(());
        }
        if matches!(name, "exit" | "exit_group") && ret == "?" {
            return Ok(());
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
            let base = proc.base(fd)?;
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
                        Rc::clone(&proc.cwd)
                    } else {
                        Rc::new(proc.cwd.as_ref().clone())
                    },
                    fds: if arglist.contains("CLONE_FILES") {
                        Rc::clone(&proc.fds)
                    } else {
                        Rc::new(proc.fds.as_ref().clone())
                    },
                };
                let child_pid = u32::try_from(result).map_err(|_| "invalid child PID")?;
                if child_pid == 0 || self.processes.insert(child_pid, child).is_some() {
                    return Err("duplicate or invalid child PID".into());
                }
            }
            "chdir" | "fchdir" => {
                let p = if name == "chdir" {
                    input_path(at, arg(0)?)?
                } else {
                    proc.base(arg(0)?)?
                };
                *proc.cwd.borrow_mut() = self.repo.resolve(&p, true, self.seen)?;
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
                    proc.fds.borrow_mut().remove(&result);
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
                        let observed = PathBuf::from(decode_path(raw)?);
                        self.saw_checkout |= observed.starts_with(self.repo.root());
                        if (physical.starts_with(self.repo.root())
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
                    proc.fds.borrow_mut().insert(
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
                proc.fds.borrow_mut().remove(&descriptor_number(arg(0)?)?);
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
                    Rc::make_mut(&mut proc.fds);
                }
                proc.fds.borrow_mut().retain(|fd, entry| {
                    if !(lo..=hi).contains(&(*fd as u32)) {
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
                    if let Some(entry) = proc.fds.borrow_mut().get_mut(&descriptor_number(fd)?) {
                        entry.close_on_exec = match arg(2)? {
                            "FD_CLOEXEC" | "0x1" | "1" => true,
                            "0" => false,
                            _ => return Err("unknown descriptor flags".into()),
                        };
                    }
                } else if matches!(
                    operation,
                    "dup" | "dup2" | "dup3" | "F_DUPFD" | "F_DUPFD_CLOEXEC"
                ) {
                    if operation == "dup2" && descriptor_number(fd)? == result {
                        return Ok(());
                    }
                    let base = proc.base(fd).ok();
                    let cloexec = operation == "F_DUPFD_CLOEXEC"
                        || (operation == "dup3" && arg(2)? == "O_CLOEXEC");
                    let mut fds = proc.fds.borrow_mut();
                    fds.remove(&result);
                    if let Some(path) = base {
                        fds.insert(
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
                check_cwd(proc, &observed)?;
                self.saw_checkout |= observed.starts_with(self.repo.root());
            }
            "wait4" | "waitid" => (),
            _ => return Err(format!("unsupported successful syscall {name}")),
        }
        Ok(())
    }
}

pub fn import(repo: &Repository, cwd: &Path, input: &str) -> Capture {
    let mut paths = BTreeSet::new();
    let parsed = (|| {
        let events = events(input)?;
        let (_, pid, first) = events.first().ok_or("empty trace")?;
        if !first.starts_with("execve(") && !first.starts_with("execveat(") {
            return Err("trace must start at exec".into());
        }
        let cwd = repo
            .root()
            .join(cwd)
            .canonicalize()
            .map_err(|e| format!("initial cwd: {e}"))?;
        let root = Process {
            cwd: Rc::new(RefCell::new(cwd)),
            fds: Rc::default(),
        };
        let mut state = Import {
            repo,
            processes: BTreeMap::from([(*pid, root)]),
            seen: &mut paths,
            saw_checkout: false,
        };
        for (line, pid, body) in events {
            state
                .call(pid, &body)
                .map_err(|e| format!("line {} (PID {pid}): {e}", line + 1))?;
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
        error: parsed.err(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glibc_clone3_shares_parent_state() {
        let repo = Repository::new(Path::new("."), []).unwrap();
        let mut paths = BTreeSet::new();
        let parent = Process {
            cwd: Rc::new(RefCell::new(repo.root().to_owned())),
            fds: Rc::default(),
        };
        let mut state = Import {
            repo: &repo,
            seen: &mut paths,
            processes: BTreeMap::from([(7, parent)]),
            saw_checkout: false,
        };
        state.call(7, "clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, child_tid=0x1000, parent_tid=0x2000, exit_signal=0, stack=0x3000, stack_size=0x1000, tls=0x4000} => {parent_tid=[8]}, 88) = 8").unwrap();
        let parent = &state.processes[&7];
        let child = &state.processes[&8];
        assert!(Rc::ptr_eq(&parent.cwd, &child.cwd));
        assert!(Rc::ptr_eq(&parent.fds, &child.fds));
    }

    #[test]
    fn overlapping_shared_cwd_change_is_ambiguous() {
        let stream = r#"7 clone3({flags=CLONE_FS|CLONE_FILES} => {parent_tid=[8]}, 88) = 8
7 open("fixture", O_RDONLY <unfinished ...>
8 chdir("other") = 0
7 <... open resumed>) = 3
"#;
        assert!(events(stream).unwrap_err().contains("ambiguous"));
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
