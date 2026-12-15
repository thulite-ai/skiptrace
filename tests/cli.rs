#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_filter-audit");
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "filter-audit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let f = Self(root);
        fs::create_dir_all(f.0.join("assets/type")).unwrap();
        f.write("assets/type/menu.font", "menu\n");
        f.write("assets/index", "index");
        f.write("scratch", "generated");
        f.write("tracked", "assets/type/menu.font\nassets/index\n");
        f.rules("assets/**");
        f
    }
    fn write(&self, name: &str, s: &str) {
        fs::write(self.0.join(name), s).unwrap();
    }
    fn rules(&self, p: &str) {
        self.write("rules", &format!("package:\n  - '{p}'\n"));
    }
    #[cfg(target_os = "linux")]
    fn git_track(&self, path: &str) {
        for args in [&["init", "-q"][..], &["add", "--", path][..]] {
            assert!(
                Command::new("git")
                    .current_dir(&self.0)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    #[cfg(target_os = "linux")]
    fn git_audit(&self) -> Output {
        Command::new(BIN)
            .current_dir(&self.0)
            .args([
                "audit",
                "--repo",
                ".",
                "--trace",
                "capture",
                "--job",
                "package",
                "--revision",
                "fixture",
                "--rules",
                "rules",
            ])
            .output()
            .unwrap()
    }
    fn cmd(&self, mode: &str) -> Command {
        let mut c = Command::new(BIN);
        c.current_dir(&self.0)
            .args([mode, "--repo", ".", "--manifest", "tracked"]);
        c
    }
    fn trace(&self, mode: &str) -> Command {
        let mut c = self.cmd(mode);
        c.args([
            "--trace",
            "capture",
            "--job",
            "package",
            "--revision",
            "abc",
            "--feature",
            "print",
        ]);
        c
    }
    fn audited(&self) -> Output {
        self.trace("audit")
            .args(["--rules", "rules", "--json"])
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn check(out: Output, code: i32) -> String {
    assert_eq!(
        out.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
const START: &str = "410 execve(\"/bin/sh\", [\"sh\"], 0x0) = 0\n";
const END: &str = "410 +++ exited with 0 +++\n";

#[test]
fn cwd_dirfd_and_interleaved_family() {
    let f = Fixture::new();
    f.write(
        "capture",
        &format!(
            "{START}{}{}",
            r#"410 chdir("assets") = 0
410 openat(AT_FDCWD, "type", O_RDONLY|O_DIRECTORY) = 4
410 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>
411 fchdir(4) = 0
411 fork() = 412
412 openat(AT_FDCWD, "menu.font", O_RDONLY) = 7
412 +++ exited with 0 +++
411 +++ exited with 0 +++
410 <... clone resumed>) = 411
410 openat(AT_FDCWD, "index", O_RDONLY) = 8
410 openat(4, "menu.font", O_RDONLY) = 7
"#,
            END
        ),
    );
    let observed = check(f.trace("observe").output().unwrap(), 0);
    assert!(observed.contains(r#""observed_paths":["assets/index","assets/type/menu.font"]"#));
    f.write("runs", &observed);
    f.write(
        "rules",
        "package:\n  - '**'\n  - '!assets/**/*.font'\n  - 'assets/type/keep?.font'\n",
    );
    let output = check(
        f.cmd("audit")
            .args(["--observations", "runs", "--rules", "rules"])
            .output()
            .unwrap(),
        1,
    );
    assert!(output.contains("job package opened assets/type/menu.font, but changing assets/type/menu.font does not select package"));
    let json = check(f.audited(), 1);
    for expected in [
        r#""checked_paths":2"#,
        r#""covered_paths":1"#,
        r#""misses":1"#,
        r#""feature_set":["print"]"#,
        r#""revision":"abc""#,
    ] {
        assert!(json.contains(expected), "{json}");
    }
    f.write(
        "rules",
        "package:\n  - 'assets/**'\n  - '!**/*.font'\n  - '**/menu.f?nt'\n",
    );
    check(f.audited(), 0);
}

#[cfg(unix)]
#[test]
fn symlink_and_parent_follow_filesystem_order() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    symlink("assets/type", f.0.join("link")).unwrap();
    f.write("tracked", "assets/index\nassets/type/menu.font\nlink\n");
    f.write("capture",&format!("{START}410 openat(AT_FDCWD, \"link/../index\", O_RDONLY) = 4\n410 open(\"link/menu.font\", O_RDONLY) = 5\n410 stat(\"scratch\", {{...}}) = 0\n410 stat(\"/usr\", {{...}}) = 0\n{END}"));
    let out = check(f.trace("observe").output().unwrap(), 0);
    assert!(
        out.contains(r#""observed_paths":["assets/index","assets/type/menu.font","link"]"#),
        "{out}"
    );
}

#[test]
fn incomplete_or_ambiguous_capture_is_unknown() {
    let f = Fixture::new();
    for body in [
        "",
        "410 openat(AT_FDCWD, \"assets/index\", O_RDONLY) = 3\n",
        "410 openat(9, \"index\", O_RDONLY) = 4\n410 +++ exited with 0 +++\n",
        "410 openat(AT_FDCWD, \"assets/\"..., O_RDONLY) = 4\n410 +++ exited with 0 +++\n",
        "410 fork() = 501\n410 +++ exited with 0 +++\n",
        "501 +++ exited with 0 +++\n",
        "410 +++ killed by SIGKILL +++\n",
        "410 open(\"assets/index\", O_RDONLY <unfinished ...>\n",
        "410 clone(child_stack=NULL, flags=CLONE_NEWNS|SIGCHLD) = 500\n",
        "410 mystery(\"assets/index\") = 0\n410 +++ exited with 0 +++\n",
        "410 close(7) = 0\n410 fchdir(7) = 0\n410 +++ exited with 0 +++\n",
    ] {
        f.write("capture", &format!("{START}{body}"));
        assert!(
            check(f.trace("observe").output().unwrap(), 2).contains(r#""trace_complete":false"#)
        );
        assert!(check(f.audited(), 2).contains(r#""unknown_traces":1"#));
    }
}

#[test]
fn external_selector_receives_literal_path_and_context() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let path = "assets/$(echo hi) file";
    f.write(path, "data");
    f.write("tracked", &format!("{path}\nassets/index\n"));
    f.write("runs",&format!(r#"{{"trace_complete":true,"revision":"123","observed_paths":["{path}","assets/index","scratch"],"job_id":"package","feature_set":["print"]}}"#));
    f.write("choose",r#"#!/bin/sh
[ "$#" = 1 ] && [ "$FILTER_AUDIT_REVISION" = 123 ] && [ "$FILTER_AUDIT_FEATURE_SET" = '["print"]' ] || exit 7
case "$1" in
  'assets/$(echo hi) file') echo package ;;
  assets/index) echo other ;;
  *) exit 7 ;;
esac
"#);
    fs::set_permissions(f.0.join("choose"), fs::Permissions::from_mode(0o700)).unwrap();
    let run = || {
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--selector-cmd",
                "./choose",
                "--json",
            ])
            .output()
            .unwrap()
    };
    assert!(check(run(), 1).contains(r#""path":"assets/index""#));
    f.write("choose", "#!/bin/sh\nexit 3\n");
    assert!(check(run(), 2).contains(r#""checked_paths":0"#));
    f.write("choose", "#!/bin/sh\necho 'invalid id'\n");
    check(run(), 2);
}

#[test]
fn invalid_and_incomplete_jsonl() {
    let f = Fixture::new();
    let row = r#"{"revision":"abc","job_id":"package","feature_set":[],"observed_paths":["assets/index"],"trace_complete":true}"#;
    let run = || {
        f.cmd("audit")
            .args(["--observations", "runs", "--rules", "rules", "--json"])
            .output()
            .unwrap()
    };
    f.rules("none");
    f.write(
        "runs",
        &format!("{row}\n{}\n", row.replace("true", "false")),
    );
    let out = check(run(), 2);
    assert!(out.contains(r#""misses":2"#) && out.contains(r#""unknown_traces":1"#));
    for bad in [
        "",
        "{}",
        &row[..row.len() - 1],
        &row.replace("true", "null"),
        &row.replace("true", "true,\"trace_complete\":true"),
        &row.replace("[]", "[\"a\",]"),
    ] {
        f.write("runs", bad);
        check(run(), 2);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_strace_reads_input_missing_from_git_filter() {
    let f = Fixture::new();
    f.git_track("assets");
    let out = Command::new("strace")
        .current_dir(&f.0)
        .env("LC_ALL", "C")
        .args([
            "-f",
            "-y",
            "-s",
            "4096",
            "-e",
            "trace=%file,%process,close,dup,dup2,dup3,fcntl,fchdir,close_range",
            "-o",
            "capture",
            "/bin/sh",
            "-c",
            "(cd assets && cat type/menu.font ../scratch)",
        ])
        .output()
        .expect("install strace to run the Linux capture test");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"menu\ngenerated");
    f.rules("src/**");
    let out = check(f.git_audit(), 1);
    assert!(out.contains("job package opened assets/type/menu.font"));
    assert!(out.contains("checked 1 paths, covered 0, misses 1"));
    f.rules("assets/**/*.font");
    check(f.git_audit(), 0);
}

#[test]
fn invalid_rules_are_inspection_errors() {
    let f = Fixture::new();
    f.write(
        "capture",
        &format!("{START}410 open(\"assets/index\", O_RDONLY) = 3\n{END}"),
    );
    for rules in [
        "",
        "package:\n  - assets/[ab]\n",
        "package:\npackage:\n",
        "package:\n  - '**'\n  -  !assets/**\n",
        "package:\n  - assets/** \n",
        "package:\n  - ! assets/**\n",
        "  - '**'\n",
    ] {
        f.write("rules", rules);
        check(f.audited(), 2);
    }
}

#[test]
fn clone_shares_cwd_and_directory_descriptors_when_requested() {
    let f = Fixture::new();
    f.write(
        "capture",
        &format!(
            "{START}{}{}",
            r#"410 clone(child_stack=NULL, flags=CLONE_FS|CLONE_FILES|SIGCHLD) = 501
501 chdir("assets") = 0
501 open("type", O_RDONLY|O_DIRECTORY) = 4
501 +++ exited with 0 +++
410 openat(4, "menu.font", O_RDONLY) = 5
410 open("index", O_RDONLY) = 6
"#,
            END
        ),
    );
    let out = check(f.audited(), 0);
    assert!(out.contains(r#""checked_paths":2"#));
}

#[test]
fn exec_preserves_only_inheritable_directory_descriptors() {
    let f = Fixture::new();
    let prefix = format!(
        "{START}{}",
        r#"410 open("assets/type", O_RDONLY|O_DIRECTORY|O_CLOEXEC) = 3
410 dup(3) = 5
410 dup2(5, 5) = 5
410 close_range(6, 4294967295, 0) = 0
410 execve("/bin/sh", ["sh"], 0x0) = 0
"#
    );
    for (fd, code) in [(5, 0), (3, 2)] {
        f.write(
            "capture",
            &format!("{prefix}410 openat({fd}, \"menu.font\", O_RDONLY) = 8\n{END}"),
        );
        check(f.audited(), code);
    }
}

#[test]
fn malformed_neighbor_preserves_valid_counterexample() {
    let f = Fixture::new();
    f.rules("src/**");
    f.write("runs","broken\n{\"revision\":\"abc\",\"job_id\":\"package\",\"feature_set\":[],\"observed_paths\":[\"assets/index\"],\"trace_complete\":true}\n");
    let out = check(
        f.cmd("audit")
            .args(["--observations", "runs", "--rules", "rules", "--json"])
            .output()
            .unwrap(),
        2,
    );
    assert!(
        out.contains(r#""unknown_traces":1"#) && out.contains(r#""path":"assets/index""#),
        "{out}"
    );
}

#[test]
fn single_process_file_only_trace_without_pid_prefixes() {
    let f = Fixture::new();
    f.write(
        "capture",
        r#"execve("/bin/cat", ["cat", "assets/index"], 0x0) = 0
openat(AT_FDCWD, "assets/index", O_RDONLY) = 3
+++ exited with 0 +++
"#,
    );
    f.rules("src/**");
    assert!(check(f.audited(), 1).contains(r#""path":"assets/index""#));
}

#[test]
fn annotated_filename_is_a_missing_input() {
    let f = Fixture::new();
    let name = "x) = -1 y";
    f.write(name, "data");
    f.write("tracked", name);
    let root = f.0.canonicalize().unwrap();
    let root = root.display();
    f.write(
        "capture",
        &format!(
            r#"1 execve("/bin/cat", ["cat"], 0x0 /* 3 vars */) = 0
1 openat(AT_FDCWD<{root}>, "{name}", O_RDONLY) = 3<{root}/{name}>
1 +++ exited with 0 +++
"#
        ),
    );
    let out = check(f.audited(), 1);
    assert!(out.contains(r#""path":"x) = -1 y""#) && out.contains(r#""misses":1"#));
}

#[test]
fn capture_must_agree_with_checkout() {
    let capture = Fixture::new();
    let copy = Fixture::new();
    let root = capture.0.canonicalize().unwrap();
    let root = root.display();
    for call in [
        format!(r#"openat(AT_FDCWD<{root}>, "assets/index", O_RDONLY) = 3"#),
        format!(r#"openat(AT_FDCWD<{root}>, "{root}/assets/index", O_RDONLY) = 3"#),
        format!(r#"open("{root}/assets/index", O_RDONLY) = 3"#),
        format!(r#"open("assets/index", O_RDONLY) = 3<{root}/assets/index>"#),
        format!(r#"getcwd("{root}", 4096) = 100"#),
    ] {
        let trace = format!("{START}410 stat(\".\", {{...}}) = 0\n410 {call}\n{END}");
        capture.write("capture", &trace);
        check(capture.audited(), 0);
        copy.write("capture", &trace);
        let out = check(copy.audited(), 2);
        assert!(
            out.contains("--repo and --cwd") && out.contains(r#""unknown_traces":1"#),
            "{out}"
        );
    }
}

#[cfg(target_os = "linux")]
fn trace_python(f: &Fixture, program: &str) -> Output {
    let out = Command::new("strace")
        .current_dir(&f.0)
        .env("LC_ALL", "C")
        .args([
            "-f",
            "-y",
            "-s",
            "4096",
            "-e",
            "trace=%file,%process,close,close_range,dup,dup2,dup3,fcntl,fchdir",
            "-o",
            "capture",
            "python3",
            "-IS",
            "-c",
            program,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[cfg(target_os = "linux")]
#[test]
fn live_annotated_filename_is_a_missing_input() {
    let f = Fixture::new();
    f.write("x) = -1 y", "ok");
    f.git_track("x) = -1 y");
    trace_python(
        &f,
        r#"import os
fd = os.open("x) = -1 y", os.O_RDONLY)
os._exit(0 if os.read(fd, 2) == b"ok" else 1)"#,
    );
    let out = check(f.git_audit(), 1);
    assert!(
        out.contains("job package opened x) = -1 y")
            && out.contains("checked 1 paths, covered 0, misses 1")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_thread_reads_tracked_file() {
    let f = Fixture::new();
    f.git_track("assets/index");
    let out = trace_python(
        &f,
        r#"import threading
def read_input():
    with open("assets/index") as stream:
        print(stream.read())
worker = threading.Thread(target=read_input)
worker.start()
worker.join()"#,
    );
    assert_eq!(out.stdout, b"index\n");
    f.rules("src/**");
    assert!(check(f.git_audit(), 1).contains("job package opened assets/index"));
    f.rules("assets/**");
    assert!(check(f.git_audit(), 0).contains("checked 1 paths, covered 1"));
}

fn row(job: &str, paths: &str, complete: &str) -> String {
    format!(
        r#"{{"revision":"abc","job_id":"{job}","feature_set":[],"observed_paths":[{paths}],"trace_complete":{complete}}}"#
    )
}

#[test]
fn strict_profile_separates_absent_incomplete_and_misses() {
    let help = Command::new(BIN).arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("--strict"));
    assert!(help.contains("--require-job"));
    assert!(help.contains("never authorize skipping"));

    let f = Fixture::new();
    let audit = |extra: &[&str]| {
        f.cmd("audit")
            .args(["--observations", "runs", "--rules", "rules"])
            .args(extra)
            .output()
            .unwrap()
    };

    f.write("runs", "");
    let empty = check(audit(&[]), 2);
    assert!(empty.contains("absent: empty observation set"));
    assert!(!empty.contains("opened"));
    let empty_json = check(audit(&["--json", "--strict"]), 2);
    assert!(empty_json.contains(r#""misses":0"#));
    assert!(empty_json.contains(r#""absent":1"#));
    assert!(empty_json.contains(r#""incomplete":0"#));
    assert!(empty_json.contains("empty observation set"));
    assert!(empty_json.contains(r#""strict":true"#));

    f.rules("src/**");
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    let miss = check(audit(&[]), 1);
    assert!(miss.contains("job package opened assets/index"));
    assert!(miss.contains("absent 0, incomplete 0"));
    assert!(!miss.contains("absent:"));
    assert!(!miss.contains("incomplete:"));
    let strict_miss = check(audit(&["--strict"]), 1);
    assert!(strict_miss.contains("job package opened assets/index"));

    f.write("runs", &row("package", r#""assets/index""#, "false"));
    let partial = check(audit(&["--strict", "--json"]), 2);
    assert!(partial.contains(r#""incomplete":1"#));
    assert!(partial.contains(r#""misses":1"#));
    assert!(partial.contains(r#""path":"assets/index""#));
    assert!(partial.contains(r#""absent":0"#));
    let partial_text = check(audit(&["--strict"]), 2);
    assert!(partial_text.contains("incomplete: job package at abc"));
    assert!(partial_text.contains("job package opened assets/index"));

    f.write("rules", "docs:\n  - 'assets/**'\npackage:\n  - 'src/**'\n");
    f.write("runs", &row("docs", r#""assets/index""#, "true"));
    let noted = check(audit(&["--require-job", "package"]), 0);
    assert!(noted.contains("absent: no observation for job package"));
    assert!(noted.contains("checked 1 paths, covered 1, misses 0"));
    assert!(!noted.contains("opened"));
    let refused = check(
        audit(&["--strict", "--require-job", "package", "--json"]),
        2,
    );
    assert!(refused.contains(r#""absent":1"#));
    assert!(refused.contains("absent job package"));
    assert!(refused.contains(r#""misses":0"#));

    f.write("runs", &row("package", "", "true"));
    let open = check(audit(&[]), 0);
    assert!(open.contains("checked 0 paths, covered 0, misses 0"));
    assert!(!open.contains("evidence:"));
    let closed = check(audit(&["--strict"]), 2);
    assert!(closed.contains("evidence: checked 0 paths"));
    assert!(!closed.contains("opened"));
    assert!(!closed.contains("incomplete:"));

    f.rules("src/**");
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    let both = check(audit(&["--require-job", "docs"]), 1);
    assert!(both.contains("opened assets/index"));
    assert!(both.contains("absent: no observation for job docs"));
    let both_strict = check(audit(&["--strict", "--require-job", "docs"]), 2);
    assert!(both_strict.contains("opened assets/index"));
    assert!(both_strict.contains("absent: no observation for job docs"));

    f.rules("assets/**");
    f.write(
        "runs",
        r#"{"revision":"abc","job_id":"package","feature_set":["pdf","print"],"observed_paths":["assets/index"],"trace_complete":true}"#,
    );
    check(
        audit(&["--strict", "--require-job", "package=print,pdf"]),
        0,
    );
    let wrong = check(audit(&["--strict", "--require-job", "package=print"]), 2);
    assert!(wrong.contains("with features [\"print\"]"));

    let observe = f.trace("observe").arg("--strict").output().unwrap();
    assert_eq!(observe.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&observe.stderr).contains("apply to audit"));
}
