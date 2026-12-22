#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_skiptrace");
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "skiptrace-{}-{}",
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
    /// Writes an executable script. `install` writes the copy that runs: Linux
    /// does not start a file that is open for writing, and a file this process
    /// wrote can still be open in a process another test is starting.
    fn script(&self, name: &str, s: &str) -> PathBuf {
        self.write("script.txt", s);
        let path = self.0.join(name);
        let mut install = Command::new("install");
        install
            .args(["-m", "755"])
            .arg(self.0.join("script.txt"))
            .arg(&path);
        assert!(install.status().unwrap().success());
        path
    }
    fn rules(&self, p: &str) {
        self.write("rules", &format!("package:\n  - '{p}'\n"));
    }
    // Cargo leaves the Git index, CI workflow and nested workspaces out of
    // the archive. Recreate a small tracked Cargo consumer there so the
    // same end-to-end assertions still exercise real file observations.
    fn cargo_repo(&self, example: bool) -> PathBuf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if !(root.join("Cargo.toml.orig").is_file() && root.join(".cargo_vcs_info.json").is_file())
        {
            return if example {
                root.join("examples/rust-paths")
            } else {
                root
            };
        }
        let project = self.0.join("consumer");
        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir_all(project.join("assets")).unwrap();
        fs::create_dir_all(project.join(".github/workflows")).unwrap();
        for (file, body) in [
            (
                "Cargo.toml",
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2024'\nreadme=false\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\n",
            ),
            ("README.md", "Consumer\n"),
            (
                "src/lib.rs",
                "pub mod util;\npub const TEXT: &str = include_str!(\"../assets/banner.txt\");\n",
            ),
            ("src/util.rs", ""),
            ("assets/banner.txt", "Example\n"),
            (
                "manifest.txt",
                "Cargo.toml\nCargo.lock\nREADME.md\nsrc/lib.rs\nsrc/util.rs\nassets/banner.txt\n",
            ),
            ("filters.yml", "check:\n  - 'src/**'\n"),
            (
                ".github/workflows/ci.yml",
                "on:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo check\n",
            ),
        ] {
            fs::write(project.join(file), body).unwrap();
        }
        Self::track(&project, ".");
        project
    }
    #[cfg(target_os = "linux")]
    fn git_track(&self, path: &str) {
        Self::track(&self.0, path);
    }
    fn track(root: &std::path::Path, path: &str) {
        for args in [&["init", "-q"][..], &["add", "--", path][..]] {
            assert!(
                Command::new("git")
                    .current_dir(root)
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
    let f = Fixture::new();
    let path = "assets/$(echo hi) file";
    f.write(path, "data");
    f.write("tracked", &format!("{path}\nassets/index\n"));
    f.write("runs",&format!(r#"{{"trace_complete":true,"revision":"123","observed_paths":["{path}","assets/index","scratch"],"job_id":"package","feature_set":["print"]}}"#));
    f.script("choose",r#"#!/bin/sh
[ "$#" = 1 ] && [ "$SKIPTRACE_REVISION" = 123 ] && [ "$SKIPTRACE_FEATURE_SET" = '["print"]' ] || exit 7
case "$1" in
  'assets/$(echo hi) file') echo package ;;
  assets/index) echo other ;;
  *) exit 7 ;;
esac
"#);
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

#[cfg(target_os = "linux")]
#[test]
fn live_child_nonzero_and_signal_killed_helper_survive() {
    let f = Fixture::new();
    f.write("README.md", "hello\n");
    f.write("Cargo.toml", "[package]\n");
    f.git_track("README.md");
    f.git_track("Cargo.toml");

    // 1) Child grep exits 1 inside `|| true`, then cat opens Cargo.toml.
    f.write("rules", "check:\n  - 'README.md'\n");
    let miss = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "check",
                "--revision",
                "rev1",
                "--rules",
                "rules",
                "--explain",
                "--suggest",
                "--",
                "sh",
                "-c",
                "grep -q nonexistent README.md || true; cat Cargo.toml >/dev/null",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(miss.contains("job check opened Cargo.toml"), "{miss}");
    assert!(
        miss.contains("Before: 1 misses -> After: 0 misses"),
        "{miss}"
    );
    assert!(
        miss.contains("Additional tracked paths selected: 1 (0 collateral)"),
        "{miss}"
    );

    // 2) Signal-killed orphan helper alongside a tracked read still succeeds cleanly.
    f.write("rules", "check:\n  - 'README.md'\n  - 'Cargo.toml'\n");
    let ok = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "check",
                "--revision",
                "rev1",
                "--rules",
                "rules",
                "--",
                "sh",
                "-c",
                "(sleep 5 & pid=$!; kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null || true); grep -q nonexistent README.md || true; cat Cargo.toml >/dev/null",
            ])
            .output()
            .unwrap(),
        0,
    );
    assert!(
        ok.contains("checked 2 paths, covered 2, misses 0, unknown traces 0"),
        "{ok}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_multithreaded_eight_readers_via_skiptrace_run() {
    let f = Fixture::new();
    let names: Vec<String> = (0..8).map(|i| format!("src/mod_{i}.rs")).collect();
    fs::create_dir_all(f.0.join("src")).unwrap();
    for name in &names {
        f.write(name, &format!("// {name}\n"));
        f.git_track(name);
    }

    let reader_py = r#"import threading
files = [f"src/mod_{i}.rs" for i in range(8)]
def worker(path):
    for _ in range(15):
        with open(path) as handle:
            handle.read()
threads = [threading.Thread(target=worker, args=(p,)) for p in files]
for t in threads:
    t.start()
for t in threads:
    t.join()
"#;

    // Filter misses src/mod_7.rs via negation.
    f.write("rules", "build:\n  - 'src/**'\n  - '!src/mod_7.rs'\n");
    let keep = f.0.join("kept.trace");
    let miss = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "mt1",
                "--rules",
                "rules",
                "--keep-trace",
                keep.to_str().unwrap(),
                "--explain",
                "--suggest",
                "--",
                "python3",
                "-IS",
                "-c",
                reader_py,
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(keep.exists(), "--keep-trace must preserve raw capture");
    assert!(miss.contains("job build opened src/mod_7.rs"), "{miss}");
    assert!(
        miss.contains("excluded by negation rule '!src/mod_7.rs' at line 3"),
        "{miss}"
    );
    assert!(
        miss.contains("Before: 1 misses -> After: 0 misses"),
        "{miss}"
    );
    assert!(
        miss.contains("checked 8 paths, covered 7, misses 1, unknown traces 0"),
        "{miss}"
    );

    // Full filter passes cleanly with exit 0 and writes JSONL via --out.
    f.write("rules", "build:\n  - 'src/**'\n");
    let jsonl = f.0.join("obs.jsonl");
    let ok = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "mt1",
                "--rules",
                "rules",
                "--out",
                jsonl.to_str().unwrap(),
                "--strict",
                "--min-paths",
                "8",
                "--",
                "python3",
                "-IS",
                "-c",
                reader_py,
            ])
            .output()
            .unwrap(),
        0,
    );
    assert!(
        ok.contains("checked 8 paths, covered 8, misses 0, unknown traces 0"),
        "{ok}"
    );
    let saved = fs::read_to_string(&jsonl).unwrap();
    assert!(saved.contains(r#""trace_complete":true"#), "{saved}");
    assert!(saved.contains("src/mod_7.rs"), "{saved}");
}

#[cfg(target_os = "linux")]
#[test]
fn live_skiptrace_run_ghosts_evidence_sarif_and_root_exit_policy() {
    let f = Fixture::new();
    f.git_track("assets/index");
    f.write("rules", "build:\n  - 'assets/**'\n");

    let ev_path = f.0.join("evidence.json");
    let sarif_path = f.0.join("report.sarif");

    // Probes .cargo/config.toml (ENOENT) while reading covered assets/index.
    let probe_cmd = "cat assets/index >/dev/null; test -f .cargo/config.toml || true";
    let ok_with_ghost = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "g1",
                "--rules",
                "rules",
                "--ghosts",
                "--explain",
                "--evidence",
                ev_path.to_str().unwrap(),
                "--sarif",
                sarif_path.to_str().unwrap(),
                "--",
                "sh",
                "-c",
                probe_cmd,
            ])
            .output()
            .unwrap(),
        0,
    );
    assert!(
        ok_with_ghost.contains(
            "GHOST MISS: job build probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job build"
        ),
        "{ok_with_ghost}"
    );
    let ev = fs::read_to_string(&ev_path).unwrap();
    assert!(ev.contains(r#""schema":"thulite-evidence-v1""#), "{ev}");
    assert!(ev.contains(r#""outcome":"pass""#), "{ev}");
    assert!(ev.contains(r#""complete":true"#), "{ev}");
    assert!(ev.contains(r#""does_not_authorize_skipping_jobs""#), "{ev}");
    assert!(ev.contains(r#""strace_version":"#), "{ev}");
    let sarif = fs::read_to_string(&sarif_path).unwrap();
    assert!(sarif.contains(r#""version":"2.1.0""#), "{sarif}");
    assert!(sarif.contains(r#""executionSuccessful":true"#), "{sarif}");
    assert!(sarif.contains(r#""ruleId":"SKIPTRACE002""#), "{sarif}");

    // Opt-in --fail-on-ghosts turns the uncovered ghost probe into exit 1.
    let fail_ghost = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "g1",
                "--rules",
                "rules",
                "--fail-on-ghosts",
                "--",
                "sh",
                "-c",
                probe_cmd,
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        fail_ghost.contains("GHOST MISS: job build probed .cargo/config.toml (ENOENT)"),
        "{fail_ghost}"
    );

    // Nonzero root command fails with exit 2 and SARIF executionSuccessful: false,
    // unless --allow-nonzero-root is supplied.
    let fail_root = check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "g1",
                "--rules",
                "rules",
                "--evidence",
                ev_path.to_str().unwrap(),
                "--sarif",
                sarif_path.to_str().unwrap(),
                "--",
                "sh",
                "-c",
                "cat assets/index >/dev/null; exit 3",
            ])
            .output()
            .unwrap(),
        2,
    );
    assert!(fail_root.contains("unknown_traces 1") || fail_root.contains("unknown traces 1"));
    let ev2 = fs::read_to_string(&ev_path).unwrap();
    assert!(ev2.contains(r#""outcome":"unknown""#), "{ev2}");
    assert!(ev2.contains(r#""complete":false"#), "{ev2}");
    let sarif2 = fs::read_to_string(&sarif_path).unwrap();
    assert!(
        sarif2.contains(r#""executionSuccessful":false"#),
        "{sarif2}"
    );
    assert!(sarif2.contains(r#""exitCode":2"#), "{sarif2}");

    check(
        Command::new(BIN)
            .current_dir(&f.0)
            .args([
                "run",
                "--repo",
                ".",
                "--job",
                "build",
                "--revision",
                "g1",
                "--rules",
                "rules",
                "--allow-nonzero-root",
                "--",
                "sh",
                "-c",
                "cat assets/index >/dev/null; exit 3",
            ])
            .output()
            .unwrap(),
        0,
    );
}

#[test]
fn github_glob_dialect_character_classes_and_question_mark_rules() {
    let f = Fixture::new();
    fs::create_dir_all(f.0.join("docs/guide")).unwrap();
    fs::create_dir_all(f.0.join("src")).unwrap();
    for path in [
        "src/app.js",
        "src/mod_a1.rs",
        "docs/guide/intro.md",
        "docs/color.md",
        "docs/colour.md",
        "docs/colouXr.md",
    ] {
        f.write(path, "data\n");
    }
    f.write(
        "tracked",
        "src/app.js\nsrc/mod_a1.rs\ndocs/guide/intro.md\ndocs/color.md\ndocs/colour.md\ndocs/colouXr.md\n",
    );
    f.write(
        "runs",
        r#"{"revision":"gh1","job_id":"web","feature_set":[],"observed_paths":["src/app.js","src/mod_a1.rs","docs/guide/intro.md","docs/color.md","docs/colour.md","docs/colouXr.md"],"trace_complete":true}"#,
    );
    f.write(
        "rules",
        "web:\n  - '**.js'\n  - 'docs/**.md'\n  - 'src/mod_[ab][0-9].rs'\n  - '!docs/colouXr.md'\n",
    );
    // In github dialect: **.js, docs/**.md, [ab][0-9] all work cleanly!
    let gh_miss = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--glob-dialect",
                "github",
                "--explain",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        gh_miss.contains("job web opened docs/colouXr.md"),
        "{gh_miss}"
    );
    assert!(
        gh_miss.contains("excluded by negation rule '!docs/colouXr.md' at line 5"),
        "{gh_miss}"
    );
    assert!(
        gh_miss.contains("checked 6 paths, covered 5, misses 1"),
        "{gh_miss}"
    );

    // Demonstrate explicit `?` difference: in GitHub dialect, `docs/colou?r.md`
    // matches `color.md` and `colour.md`, NOT `colouXr.md`.
    f.write(
        "rules",
        "web:\n  - '**.js'\n  - 'src/mod_[ab][0-9].rs'\n  - 'docs/guide/**.md'\n  - 'docs/colou?r.md'\n",
    );
    let q_miss = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--glob-dialect",
                "github",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        q_miss.contains("job web opened docs/colouXr.md"),
        "{q_miss}"
    );
    assert!(
        q_miss.contains("checked 6 paths, covered 5, misses 1"),
        "{q_miss}"
    );

    // Malformed GitHub pattern (unclosed `[`) fails closed with exit 2.
    f.write("rules", "web:\n  - 'src/mod_[ab.rs'\n");
    check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--glob-dialect",
                "github",
            ])
            .output()
            .unwrap(),
        2,
    );
}

#[test]
fn suggest_refusal_min_paths_and_base_rules_diff_cli() {
    let f = Fixture::new();
    f.write("assets/wild?.font", "q");
    f.write(
        "tracked",
        "assets/index\nassets/type/menu.font\nassets/wild?.font\n",
    );
    f.write(
        "runs",
        r#"{"revision":"r1","job_id":"package","feature_set":[],"observed_paths":["assets/wild?.font"],"trace_complete":true}"#,
    );
    f.rules("src/**");

    // Default dialect refuses to suggest literal rule for path containing `?` (fail closed).
    let refused = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--explain",
                "--suggest",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(refused.contains("suggestion refused:"), "{refused}");
    assert!(refused.contains("assets/wild?.font"), "{refused}");

    // GitHub dialect escapes `\?` faithfully and replays to 0 misses with 0 collateral.
    let escaped = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--glob-dialect",
                "github",
                "--explain",
                "--suggest",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(escaped.contains(r"- 'assets/wild\?.font'"), "{escaped}");
    assert!(
        escaped.contains("Before: 1 misses -> After: 0 misses"),
        "{escaped}"
    );
    assert!(
        escaped.contains("Additional tracked paths selected: 1 (0 collateral)"),
        "{escaped}"
    );

    // --base-rules comparison mode classifies newly missed, previously missed, newly covered.
    f.write(
        "runs",
        r#"{"revision":"r1","job_id":"package","feature_set":[],"observed_paths":["assets/index","assets/type/menu.font"],"trace_complete":true}"#,
    );
    f.write("old.yml", "package:\n  - 'assets/index'\n");
    f.write("new.yml", "package:\n  - 'assets/type/**'\n");
    let diff = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--base-rules",
                "old.yml",
                "--rules",
                "new.yml",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        diff.contains("diff newly missed: job package opened assets/index"),
        "{diff}"
    );
    assert!(
        diff.contains("diff newly covered: job package opened assets/type/menu.font"),
        "{diff}"
    );
    assert!(
        diff.contains("diff: newly missed 1, previously missed 0, newly covered 1"),
        "{diff}"
    );

    // --min-paths enforces per-required-job evidence floor under --strict.
    f.write(
        "rules",
        "docs:\n  - 'assets/**'\npackage:\n  - 'assets/**'\n",
    );
    f.write(
        "runs",
        &format!(
            "{}\n{}\n",
            row("docs", r#""assets/index","assets/type/menu.font""#, "true"),
            row("package", r#""assets/index""#, "true")
        ),
    );
    let floor_fail = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--strict",
                "--require-job",
                "package",
                "--min-paths",
                "2",
            ])
            .output()
            .unwrap(),
        2,
    );
    assert!(
        floor_fail.contains("evidence: job package checked 1 paths (minimum 2)"),
        "{floor_fail}"
    );
    check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--strict",
                "--require-job",
                "docs",
                "--min-paths",
                "2",
            ])
            .output()
            .unwrap(),
        0,
    );
}

#[test]
fn github_workflow_extractor_cli_and_fail_closed_refusal() {
    let f = Fixture::new();
    f.write(
        "runs",
        r#"{"revision":"wf1","job_id":"build","feature_set":[],"observed_paths":["assets/index","assets/type/menu.font"],"trace_complete":true}"#,
    );
    f.write(
        "ci.yml",
        r#"name: ci
on:
  pull_request:
    paths:
      - 'assets/index'
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"#,
    );
    let miss = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--github-workflow",
                "ci.yml",
                "--explain",
                "--suggest",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        miss.contains("job build opened assets/type/menu.font"),
        "{miss}"
    );
    assert!(
        miss.contains("Before: 1 misses -> After: 0 misses"),
        "{miss}"
    );

    // Dynamic job `if:` condition must fail closed with exit 2.
    f.write(
        "dynamic.yml",
        r#"on:
  pull_request:
    paths: ['assets/**']
jobs:
  build:
    if: ${{ needs.changes.outputs.run == 'true' }}
    runs-on: ubuntu-latest
"#,
    );
    check(
        f.cmd("audit")
            .args(["--observations", "runs", "--github-workflow", "dynamic.yml"])
            .output()
            .unwrap(),
        2,
    );
}

/// An answer that cannot be stored must not pass, and `| head` must not change the verdict.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_is_an_error_and_an_early_reader_is_not() {
    let f = Fixture::new();
    let receipt = f.0.join("receipt.json");
    let demo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/quick-demo");
    let audit = "audit --repo . --manifest manifest.txt --observations observations.jsonl";
    let full = || fs::File::options().write(true).open("/dev/full").unwrap();
    for (line, verdict) in [
        ("--help", 0),
        ("--version", 0),
        ("extract-rules --dorny-filters filters.yml", 0),
        (
            "blind-spots --repo . --manifest manifest.txt --rules filters.yml",
            0,
        ),
        (&format!("{audit} --rules filters.yml"), 1),
        (&format!("{audit} --rules filters.yml --json"), 1),
    ] {
        let mut command = Command::new(BIN);
        command.current_dir(&demo).args(line.split(' '));
        if verdict == 1 {
            command.arg("--evidence").arg(&receipt);
        }
        let out = command.stdout(full()).output().unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{line}: {err}");
        assert!(
            err.starts_with("skiptrace: write to stdout: "),
            "{line}: {err}"
        );
        if verdict == 1 {
            let stored = fs::read_to_string(&receipt).unwrap();
            assert!(stored.contains(r#""outcome":"unknown""#), "{stored}");
        }
        let status = command.stderr(full()).status().unwrap();
        assert_eq!(status.code(), Some(2), "{line}");

        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = command
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(verdict), "{line}");
        assert!(out.stderr.is_empty(), "{line}: {:?}", out.stderr);
    }
}

#[test]
fn quick_demo_runs_without_strace() {
    let demo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/quick-demo");
    let out = check(
        Command::new(BIN)
            .args([
                "audit",
                "--repo",
                demo.to_str().unwrap(),
                "--manifest",
                demo.join("manifest.txt").to_str().unwrap(),
                "--observations",
                demo.join("observations.jsonl").to_str().unwrap(),
                "--rules",
                demo.join("filters.yml").to_str().unwrap(),
                "--explain",
                "--suggest",
                "--ghosts",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(out.contains("job package opened assets/menu.font"), "{out}");
    assert!(
        out.contains(
            "GHOST MISS: job package probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job package"
        ),
        "{out}"
    );
    assert!(out.contains("Before: 1 misses -> After: 0 misses"), "{out}");
    assert!(
        out.contains("Additional tracked paths selected: 1 (0 collateral)"),
        "{out}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_skiptrace_run_cargo_metadata_and_json_outputs() {
    let f = Fixture::new();
    let repo_dir = f.cargo_repo(false);
    f.write("rules", "check:\n  - 'src/**'\n");
    let ev = f.0.join("ev.json");
    let sarif = f.0.join("out.sarif");
    let report_json = check(
        Command::new(BIN)
            .args([
                "run",
                "--repo",
                repo_dir.to_str().unwrap(),
                "--job",
                "check",
                "--revision",
                "head",
                "--rules",
                f.0.join("rules").to_str().unwrap(),
                "--explain",
                "--suggest",
                "--ghosts",
                "--json",
                "--evidence",
                ev.to_str().unwrap(),
                "--sarif",
                sarif.to_str().unwrap(),
                "--",
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(
        report_json.contains(r#""path":"Cargo.toml""#),
        "{report_json}"
    );
    assert!(
        report_json.contains(r#"".cargo/config.toml""#),
        "{report_json}"
    );
    assert!(report_json.contains(r#""after_misses":0"#), "{report_json}");
    f.write("report.json", &report_json);

    // Validate all three JSON outputs are strictly valid RFC 8259 JSON.
    for path in [f.0.join("report.json"), ev, sarif] {
        let status = Command::new("python3")
            .args(["-m", "json.tool", path.to_str().unwrap()])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "invalid JSON in {}", path.display());
    }
}

/// `skiptrace run` over the fixture's git checkout, with `rules` as the filter.
#[cfg(target_os = "linux")]
fn live_run(f: &Fixture, options: &[&str], command: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.current_dir(&f.0)
        .args(["run", "--repo", ".", "--job", "package", "--revision", "r1"])
        .args(options)
        .arg("--")
        .args(command);
    c
}

#[cfg(target_os = "linux")]
const PYTHON: [&str; 3] = ["python3", "-IS", "-c"];

/// Parse JSON with a real parser and evaluate one expression over it as `d`.
fn json_eval(path: &std::path::Path, expression: &str) -> String {
    let out = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))",
            path.to_str().unwrap(),
            expression,
        ])
        .output()
        .unwrap();
    check(out, 0).trim().to_owned()
}

const KEYS: &str = "['schema', 'tool', 'tool_version', 'command', 'outcome', 'complete', 'exit_code', 'subjects', 'claims', 'non_claims', 'details']";

#[cfg(target_os = "linux")]
#[test]
fn live_received_descriptor_fails_closed() {
    let f = Fixture::new();
    f.git_track("assets");
    // The second message carries a descriptor, so its reads name no file.
    let program = r#"import os, socket
open("assets/index").close()
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.send(b"cmsg_type=SCM_RIGHTS")
b.recvmsg(64)
if PASS:
    fd = os.open("assets/type/menu.font", os.O_RDONLY)
    socket.send_fds(a, [b"x"], [fd])
    _, fds, _, _ = socket.recv_fds(b, 1, 1)
    assert os.read(fds[0], 4) == b"menu"
"#;
    let run = |pass: &str, options: &[&str]| {
        let program = program.replace("PASS", pass);
        live_run(&f, options, &[&PYTHON[..], &[&program]].concat())
            .output()
            .unwrap()
    };

    let plain = check(run("False", &[]), 0);
    assert!(plain.contains(r#""trace_complete":true"#), "{plain}");

    let out = run("True", &[]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("SCM_RIGHTS"));
    let observed = check(out, 2);
    assert!(observed.contains(r#""trace_complete":false"#), "{observed}");

    let audited = check(
        run("True", &["--rules", "rules", "--evidence", "ev.json"]),
        2,
    );
    assert!(audited.contains("unknown traces 1"), "{audited}");
    assert_eq!(
        json_eval(
            &f.0.join("ev.json"),
            "d['outcome'], d['complete'], d['exit_code'], any('SCM_RIGHTS' in e for e in d['details']['errors'])"
        ),
        "('unknown', False, 2, True)"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_io_uring_is_refused_and_pidfd_getfd_fails_closed() {
    let f = Fixture::new();
    f.git_track("assets");
    let run = |call: &str| {
        let program = format!(
            r#"import ctypes, os
fd = os.open("assets/index", os.O_RDONLY)
libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(120)
got = {call}
open("result", "w").write("allowed" if got >= 0 else os.strerror(ctypes.get_errno()))
"#
        );
        let out = live_run(&f, &[], &[&PYTHON[..], &[&program]].concat())
            .output()
            .unwrap();
        (out, fs::read_to_string(f.0.join("result")).unwrap())
    };

    // Node.js and CMake open an io_uring whenever they get one. Without it they
    // use calls that the trace shows.
    let (out, result) = run("libc.syscall(425, 4, params)");
    assert_eq!(result, "Function not implemented");
    assert!(check(out, 0).contains(r#""observed_paths":["assets/index"],"trace_complete":true"#));

    let (out, result) = run("libc.syscall(438, os.pidfd_open(os.getpid()), fd, 0)");
    // A sandbox may refuse the call. Then nothing was hidden.
    if result != "allowed" {
        assert!(check(out, 0).contains(r#""trace_complete":true"#));
        return;
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stderr.contains("pidfd_getfd succeeded"), "{stderr}");
    assert!(check(out, 2).contains(r#""trace_complete":false"#));
}

/// Files read under a name that the command gave them and took away again.
#[cfg(target_os = "linux")]
#[test]
fn live_renamed_and_linked_inputs_are_observed() {
    let f = Fixture::new();
    fs::write(f.0.join("tool"), "#!/bin/sh\nexit 0\n").unwrap();
    f.git_track("assets");
    for (script, seen) in [
        (
            "mv assets kept && cat kept/type/menu.font && mv kept assets",
            r#"["assets/type/menu.font"]"#,
        ),
        (
            "mv assets kept && (cd kept/type && cat menu.font) && test -e kept/index && mv kept assets",
            r#"["assets/index","assets/type/menu.font"]"#,
        ),
        (
            "mv assets/index t && cat t && mv t assets/index",
            r#"["assets/index"]"#,
        ),
        ("ln assets/index t && cat t && rm t", r#"["assets/index"]"#),
        (
            "ln -s assets t && test -e t/index && cat t/type/menu.font && rm t",
            r#"["assets/index","assets/type/menu.font"]"#,
        ),
        // A scratch working directory is gone by the time the trace is read.
        (
            "mkdir s && cd s && test -r ../assets/index && cd .. && rmdir s",
            r#"["assets/index"]"#,
        ),
        // The name of a removed symlink can go to a file.
        (
            "ln -s assets/index u && test -e u && rm u && : >u",
            r#"["assets/index"]"#,
        ),
    ] {
        let out = live_run(&f, &[], &["sh", "-ec", script]).output().unwrap();
        let out = check(out, 0);
        assert!(
            out.contains(&format!(r#""observed_paths":{seen},"trace_complete":true"#)),
            "{script}: {out}"
        );
    }

    // Scratch files stay out, also when one replaces a tracked file.
    let program = r#"import os
open("s", "w").write("index")
os.rename("s", "t")
os.replace("t", "assets/index")
"#;
    let out = live_run(&f, &[], &[&PYTHON[..], &[program]].concat())
        .output()
        .unwrap();
    assert!(check(out, 0).contains(r#""observed_paths":[],"trace_complete":true"#));
}

/// `skiptrace run ... -- cmd < file`: the shell opened the file before the trace.
#[cfg(target_os = "linux")]
#[test]
fn live_tracked_standard_input_is_observed() {
    let f = Fixture::new();
    f.git_track("assets");
    let open = |name: &str| fs::File::open(f.0.join(name)).unwrap();
    let run = |file: fs::File| check(live_run(&f, &[], &["cat"]).stdin(file).output().unwrap(), 0);
    assert!(run(open("assets/index")).contains(r#""observed_paths":["assets/index"]"#));
    assert!(run(open("scratch")).contains(r#""observed_paths":[]"#));

    // A tracked file that only receives output is not an input.
    let out = fs::OpenOptions::new()
        .append(true)
        .open(f.0.join("assets/index"))
        .unwrap();
    let status = live_run(&f, &["--out", "run.jsonl"], &["true"])
        .stdin(std::process::Stdio::null())
        .stdout(out)
        .status()
        .unwrap();
    assert!(status.success());
    let row = fs::read_to_string(f.0.join("run.jsonl")).unwrap();
    assert!(row.contains(r#""observed_paths":[]"#), "{row}");
}

/// A second name from before the run, which no call in the trace explains.
#[cfg(target_os = "linux")]
#[test]
fn live_hard_link_from_before_the_run_is_observed() {
    let f = Fixture::new();
    f.git_track("assets");
    let dir = f.0.join("links");
    fs::create_dir(&dir).unwrap();
    fs::hard_link(f.0.join("assets/index"), dir.join("a")).unwrap();
    fs::write(dir.join("b"), "own").unwrap();
    fs::hard_link(dir.join("b"), dir.join("c")).unwrap();
    let seen = |script: &str| {
        let out = check(
            live_run(&f, &[], &["sh", "-ec", script]).output().unwrap(),
            0,
        );
        assert!(out.contains(r#""trace_complete":true"#), "{script}: {out}");
        out.contains(r#""observed_paths":["assets/index"]"#)
    };
    assert!(seen("cat links/a"));
    assert!(!seen("cat links/b links/c"));
    let input = fs::File::open(dir.join("a")).unwrap();
    let out = live_run(&f, &[], &["cat"]).stdin(input).output().unwrap();
    assert!(check(out, 0).contains(r#""observed_paths":["assets/index"]"#));
    // The tracked name has another file by the end.
    assert!(seen("cat links/a && echo new > n && mv n assets/index"));
}

/// The kernel opens the program that a `#!` line names. No call shows it.
#[cfg(target_os = "linux")]
#[test]
fn live_interpreter_of_a_script_is_observed() {
    let f = Fixture::new();
    // A program of its own: a script would be opened by its shell, which the trace shows.
    let copy = Command::new("cp")
        .args(["-L", "/bin/sh"])
        .arg(f.0.join("assets/sh"))
        .status();
    assert!(copy.unwrap().success());
    std::os::unix::fs::symlink("sh", f.0.join("assets/link")).unwrap();
    f.git_track("assets");
    f.script("relative", "#!./assets/link\nexit 0\n");
    f.script(
        "absolute",
        &format!("#!{}\n", f.0.join("assets/sh").display()),
    );
    f.script("chain", "#! \t./relative x\nexit 0\n");
    for (command, seen) in [
        ("./relative", r#"["assets/link","assets/sh"]"#),
        ("./absolute", r#"["assets/sh"]"#),
        ("./chain", r#"["assets/link","assets/sh"]"#),
    ] {
        let out = check(live_run(&f, &[], &[command]).output().unwrap(), 0);
        assert!(
            out.contains(&format!(r#""observed_paths":{seen},"trace_complete":true"#)),
            "{command}: {out}"
        );
    }
}

/// A kept trace tells the same as the run it was kept from.
#[cfg(target_os = "linux")]
#[test]
fn live_kept_trace_names_tracked_standard_input() {
    let f = Fixture::new();
    f.write("assets/odd <1>\\\"é", "odd");
    f.git_track("assets");
    for name in ["assets/index", "assets/odd <1>\\\"é", "scratch"] {
        let input = fs::File::open(f.0.join(name)).unwrap();
        let out = live_run(&f, &["--keep-trace", "kept", "--out", "live"], &["cat"])
            .stdin(input)
            .output()
            .unwrap();
        check(out, 0);
        let out = Command::new(BIN)
            .current_dir(&f.0)
            .args(["observe", "--repo", ".", "--trace", "kept"])
            .args(["--job", "package", "--revision", "r1"])
            .output()
            .unwrap();
        let live = fs::read_to_string(f.0.join("live")).unwrap();
        assert_eq!(check(out, 0), live);
        assert_eq!(live.contains("assets/"), name != "scratch", "{live}");
        let kept = fs::read_to_string(f.0.join("kept")).unwrap();
        assert_eq!(kept.contains("newfstatat(0<"), name != "scratch", "{kept}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_command_output_is_visible_and_kept_off_reports() {
    let f = Fixture::new();
    f.git_track("assets");
    let command = ["sh", "-c", "cat assets/index; echo problem >&2"];
    let both = |options: &[&str]| {
        let out = live_run(&f, options, &command).output().unwrap();
        let err = String::from_utf8(out.stderr.clone()).unwrap();
        (check(out, 0), err)
    };

    // By default, command stdout is suppressed while stderr stays visible so
    // reports and JSONL own the terminal cleanly.
    let (out, err) = both(&[]);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(
        out.starts_with('{') && out.trim_end().ends_with('}'),
        "{out}"
    );
    assert_eq!(err, "problem\n");

    let (out, err) = both(&["--rules", "rules", "--json", "--out", "runs"]);
    assert!(
        out.starts_with('{') && out.trim_end().ends_with('}'),
        "{out}"
    );
    assert_eq!(err, "problem\n");

    // On nonzero exit without --show-cmd-output, a tail of command stdout is printed to stderr.
    let failed = live_run(
        &f,
        &["--rules", "rules"],
        &["sh", "-c", "cat assets/index; echo fail-detail; exit 1"],
    )
    .output()
    .unwrap();
    let failed_err = String::from_utf8(failed.stderr.clone()).unwrap();
    assert!(failed_err.contains("fail-detail"), "{failed_err}");
    check(failed, 2);

    // With --show-cmd-output, command stdout moves to stderr when skiptrace
    // writes a report or JSONL to stdout, and stays on stdout for --out-only captures.
    let (out, err) = both(&["--show-cmd-output"]);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.starts_with('{') && !out.contains("indexproblem"));
    assert_eq!(err, "indexproblem\n");

    let (out, err) = both(&[
        "--show-cmd-output",
        "--rules",
        "rules",
        "--json",
        "--out",
        "runs",
    ]);
    assert!(
        out.starts_with('{') && out.trim_end().ends_with('}'),
        "{out}"
    );
    assert_eq!(err, "indexproblem\n");

    let (out, err) = both(&["--show-cmd-output", "--out", "runs"]);
    assert_eq!((out.as_str(), err.as_str()), ("index", "problem\n"));
    assert!(
        fs::read_to_string(f.0.join("runs"))
            .unwrap()
            .contains("assets/index")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_command_output_streams_in_constant_memory() {
    use std::io::Read;
    use std::process::Stdio;
    const SIZE: u64 = 48 << 20;

    let f = Fixture::new();
    f.git_track("assets");
    // 1) --show-cmd-output streams directly without buffering in memory.
    // `cat` holds the command open until the test closes stdin.
    let script = format!("cat assets/index >/dev/null; head -c {SIZE} /dev/zero; cat >/dev/null");
    let mut child = live_run(&f, &["--show-cmd-output"], &["sh", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // All of it arrives while the command is still running.
    let stream = child.stderr.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Return the stream as well, so that it stays open for the command.
        let mut part = stream.take(SIZE);
        let copied = std::io::copy(&mut part, &mut std::io::sink());
        send.send((copied, part)).ok();
    });
    let received = receive.recv_timeout(std::time::Duration::from_secs(60));
    let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let peak_kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|l| l.trim().strip_suffix(" kB"))
        .unwrap()
        .parse()
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let (copied, _stream) = received.expect("output did not arrive while the command ran");
    assert_eq!(copied.unwrap(), SIZE);
    assert!(peak_kib < 24 << 10, "peak resident set was {peak_kib} KiB");
    assert!(check(out, 0).contains(r#""trace_complete":true"#));

    // 2) Default suppressed mode drains 48 MiB with a bounded 4 KiB tail buffer.
    let script_default = format!("cat assets/index >/dev/null; head -c {SIZE} /dev/zero");
    let out = live_run(&f, &[], &["sh", "-c", &script_default])
        .output()
        .unwrap();
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(check(out, 0).contains(r#""trace_complete":true"#));
}

#[cfg(target_os = "linux")]
#[test]
fn live_trace_path_cannot_start_a_command() {
    let f = Fixture::new();
    f.git_track("assets");
    let nope = f.0.join("nope");
    let ran = f.0.join("ran");
    let command = ["sh", "-c", "cat assets/index >/dev/null; : > ran"];
    for path in [
        format!("!touch {}", nope.display()),
        format!("|touch {}", nope.display()),
    ] {
        let out = live_run(&f, &["--keep-trace", &path], &command)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stderr).contains("refusing trace path"));
        check(out, 2);
        assert!(
            !ran.exists(),
            "the command ran although {path:?} is refused"
        );
        // The trace goes through a pipe, so no path under TMPDIR reaches strace.
        let out = live_run(&f, &[], &command)
            .env("TMPDIR", &path)
            .output()
            .unwrap();
        assert!(check(out, 0).contains(r#""trace_complete":true"#));
        assert!(!nope.exists(), "strace ran {path:?}");
        fs::remove_file(&ran).unwrap();
    }

    // Relative names resolve against the caller, not the traced command's cwd.
    for path in ["kept.trace", "./!odd"] {
        let options = ["--cwd", "assets", "--keep-trace", path];
        check(
            live_run(&f, &options, &["cat", "index"]).output().unwrap(),
            0,
        );
        let trace = fs::read_to_string(f.0.join(path)).unwrap();
        assert!(trace.contains("execve("), "{path}");
    }
    assert!(!f.0.join("assets/kept.trace").exists());
}

/// A full disk under the trace drops whole lines while strace carries on. The
/// command pads a trace file in TMPDIR to a page boundary, fills the small tmpfs
/// there, reads 58 files and frees the space again, so no torn line is left.
#[cfg(target_os = "linux")]
#[test]
fn live_full_trace_disk_cannot_drop_lines() {
    if !Command::new("unshare")
        .args(["-rm", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("live_full_trace_disk_cannot_drop_lines needs `unshare -rm`: not run");
        return;
    }
    let f = Fixture::new();
    fs::create_dir(f.0.join("small")).unwrap();
    for i in 1..=60 {
        f.write(&format!("assets/f{i}"), "x");
    }
    f.git_track("assets");
    let program = r#"import os, glob
tmp = os.environ['TMPDIR']
fill = os.open(tmp + '/fill', os.O_WRONLY | os.O_CREAT, 0o600)
names = glob.glob(tmp + '/skiptrace-run-*')
open('assets/f1').close()
if names:
    t = os.open(names[0], os.O_RDONLY)
    size = lambda: os.lseek(t, 0, 2)
    def pad(k):
        try:
            os.open('/nonexistent-skiptrace/' + ('a' * 200 + '/') * (k // 201) + 'a' * (k % 201), os.O_RDONLY)
        except OSError:
            pass
    s = size(); pad(0); base = size() - s
    while -size() % 4096:
        need = -size() % 4096
        if need < base: need += 4096
        pad(min(need - base, 2000))
for n in (4096, 1):
    try:
        while True: os.write(fill, b'x' * n)
    except OSError:
        pass
for i in range(2, 60): open('assets/f%d' % i).close()
os.ftruncate(fill, 0)
open('assets/f60').close()"#;
    let script = r#"mount -t tmpfs -o size=256k tmpfs small && TMPDIR="$PWD/small" exec "$@""#;
    let out = Command::new("unshare")
        .current_dir(&f.0)
        .args(["-rm", "sh", "-c", script, "sh", BIN])
        .args([
            "run",
            "--repo",
            ".",
            "--job",
            "package",
            "--revision",
            "r1",
            "--",
        ])
        .args(PYTHON)
        .arg(program)
        .output()
        .unwrap();
    let out = check(out, 0);
    assert!(out.contains(r#""trace_complete":true"#), "{out}");
    for i in 1..=60 {
        assert!(
            out.contains(&format!("\"assets/f{i}\"")),
            "assets/f{i}: {out}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn live_directory_named_like_a_deleted_one() {
    let f = Fixture::new();
    fs::create_dir(f.0.join("e (deleted)")).unwrap();
    f.write("e (deleted)/input", "x");
    f.git_track("e (deleted)/input");
    let program = r#"import os
fd = os.open("e (deleted)", os.O_RDONLY)
os.close(os.open("input", os.O_RDONLY, dir_fd=fd))
os.chdir(fd)
open("input").close()"#;
    let read = live_run(&f, &[], &[&PYTHON[..], &[program]].concat())
        .output()
        .unwrap();
    let out = check(read, 0);
    assert!(
        out.contains(r#""observed_paths":["e (deleted)/input"],"trace_complete":true"#),
        "{out}"
    );
    let shell = ["sh", "-c", "cd 'e (deleted)' && cat input"];
    let out = check(live_run(&f, &[], &shell).output().unwrap(), 0);
    assert!(out.contains("e (deleted)/input"), "{out}");

    // A removed directory stays unresolved, also next to one with its marker name.
    // `dir_fd` makes every C library name the directory; a plain `os.stat('.')`
    // uses a call without one in some Python builds.
    for name in ["gone", "e"] {
        let program = format!(
            "import os\nopen('e (deleted)/input').close()\nos.mkdir('{name}')\nfd = os.open('{name}', os.O_RDONLY)\nos.rmdir('{name}')\nos.stat('.', dir_fd=fd)"
        );
        let out = live_run(&f, &[], &[&PYTHON[..], &[&program]].concat())
            .output()
            .unwrap();
        assert!(
            check(out, 2).contains(r#""trace_complete":false"#),
            "{name}"
        );
    }
}

#[test]
fn workflow_list_continuation_is_refused_and_replaces_old_evidence() {
    let f = Fixture::new();
    f.write("runs", &row("build", r#""assets/index""#, "true"));
    let audit = |list: &str| {
        f.write(
            "ci.yml",
            &format!(
                "on:\n  push:\n    paths:\n      - assets/**\n{list}jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            ),
        );
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--github-workflow",
                "ci.yml",
                "--evidence",
                "ev.json",
            ])
            .output()
            .unwrap()
    };
    let ev = f.0.join("ev.json");
    check(audit("      - docs/**\n"), 0);
    assert_eq!(
        json_eval(&ev, "d['outcome'], d['complete']"),
        "('pass', True)"
    );
    let out = audit("        docs/**\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 5"));
    check(out, 2);
    assert_eq!(
        json_eval(
            &ev,
            &format!("list(d)=={KEYS}, d['command'], d['outcome'], d['complete'], d['exit_code']")
        ),
        "(True, 'audit', 'unknown', False, 2)"
    );
}

/// A report from an earlier run must not stand in for a run that checked nothing.
#[test]
fn a_refused_command_line_retires_older_reports_and_nothing_else() {
    let f = Fixture::new();
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    f.rules("assets/**");
    let good = ["--observations", "runs", "--rules", "rules"];
    let reports = ["--evidence", "ev.json", "--sarif", "out.sarif"];
    let run = |mode: &str, options: &[&str]| f.cmd(mode).args(options).output().unwrap();
    let stored = |name: &str| fs::read_to_string(f.0.join(name)).unwrap();
    for (mode, refused) in [
        ("audit", &["--no-such-flag"][..]),
        ("audit", &["--min-paths", "many"]),
        ("audit", &["--evidence", "other.json"]),
        ("audot", &[]),
        ("observe", &[]),
        (
            "run",
            &["--job", "build", "--", "true", "--evidence", "server.json"],
        ),
    ] {
        check(run("audit", &[&good[..], &reports].concat()), 0);
        assert!(stored("ev.json").contains(r#""outcome":"pass""#));
        assert!(stored("out.sarif").contains(r#""executionSuccessful":true"#));
        let options = if mode == "run" { &[][..] } else { &good };
        check(run(mode, &[options, &reports, refused].concat()), 2);
        assert!(
            stored("ev.json").contains(r#""outcome":"unknown""#),
            "{mode}"
        );
        assert!(stored("out.sarif").contains(r#""executionSuccessful":false"#));
    }
    // Words after `--` belong to the traced command.
    assert!(!f.0.join("server.json").exists());

    // A mistyped line can name any file, and without `--` the one of the traced command.
    let theirs = r#"{"schema":"thulite-evidence-v1","tool":"subreap","outcome":"pass"}"#;
    f.write("theirs.json", theirs);
    for flag in ["--evidence", "--sarif"] {
        check(run("audit", &["--no-such-flag", flag, "rules"]), 2);
        assert!(stored("rules").contains("assets/**"), "{flag}");
        let missing = ["--job", "build", "subreap", flag, "theirs.json", "true"];
        check(run("run", &missing), 2);
        assert_eq!(stored("theirs.json"), theirs, "{flag}");
    }
}

/// Writing an output must not cost the user a file that was read, or another output.
#[test]
fn an_output_never_replaces_an_input_or_another_output() {
    let f = Fixture::new();
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    f.write("base", "package:\n  - 'assets/index'\n");
    f.write("job.sh", "echo ran > ran\n");
    f.write("select", "#!/bin/sh\n");
    // A second name of the same file.
    fs::hard_link(f.0.join("rules"), f.0.join("other")).unwrap();
    let files = || {
        let mut all: Vec<_> = fs::read_dir(&f.0)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| (fs::read_to_string(&path).unwrap(), path))
            .collect();
        all.sort();
        all
    };
    let before = files();
    let run = |line: &str| {
        let mut words = line.split(' ');
        let mode = words.next().unwrap();
        // `extract-rules` takes no repository.
        let mut cmd = if mode == "extract-rules" {
            let mut cmd = Command::new(BIN);
            cmd.current_dir(&f.0).arg(mode);
            cmd
        } else {
            f.cmd(mode)
        };
        cmd.args(words).output().unwrap()
    };
    let refused = |line: &str, why: &str| {
        let out = run(line);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(why),
            "{line}: {out:?}"
        );
        check(out, 2);
    };
    let audit = "audit --observations runs --rules rules";
    for (line, why) in [
        (format!("{audit} --html rules"), "is an input file"),
        (format!("{audit} --html other"), "is an input file"),
        (
            format!("{audit} --sarif assets/../runs"),
            "is an input file",
        ),
        (format!("{audit} --evidence tracked"), "is an input file"),
        (
            format!("{audit} --base-rules base --evidence base"),
            "is an input file",
        ),
        (
            "audit --observations runs --selector-cmd ./select --html select".into(),
            "is an input file",
        ),
        (
            "blind-spots --rules rules --html rules".into(),
            "is an input file",
        ),
        (
            "blind-spots --dorny-filters rules --evidence rules".into(),
            "is an input file",
        ),
        (
            "extract-rules --dorny-filters rules --out rules".into(),
            "is an input file",
        ),
        (
            "extract-rules --github-workflow rules --out rules".into(),
            "is an input file",
        ),
        (
            "observe --trace runs --job a --revision b --out runs".into(),
            "is an input file",
        ),
        (
            "run --job a --keep-trace job.sh -- sh job.sh".into(),
            "is a file the command names",
        ),
        (
            "run --job a --cwd assets --out rules -- cat ../rules".into(),
            "is a file the command names",
        ),
        // The path was left out.
        (
            format!("{audit} --html --evidence new"),
            "missing value for --html",
        ),
        (
            format!("{audit} --evidence -"),
            "missing value for --evidence",
        ),
        (
            "extract-rules --dorny-filters rules --out -".into(),
            "missing value for --out",
        ),
    ] {
        refused(&line, why);
        // A receipt can still say that the run was refused.
        let _ = fs::remove_file(f.0.join("new"));
        assert_eq!(files(), before, "{line}");
    }
    for (line, flag) in [
        (format!("{audit} --html new --evidence new"), "--html"),
        (
            format!("{audit} --evidence new --sarif assets/../new"),
            "--evidence",
        ),
        (
            "run --job a --out new --keep-trace new -- true".into(),
            "--out",
        ),
    ] {
        refused(&line, &format!("names the same file as {flag}"));
        let _ = fs::remove_file(f.0.join("new"));
        assert_eq!(files(), before, "{line}");
    }
    // A device is no file that could be lost.
    #[cfg(unix)]
    check(
        run(&format!("{audit} --html /dev/null --evidence /dev/null")),
        0,
    );
    // A link to a file that is not there yet names that file. On its own it is a fine place.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("new", f.0.join("link")).unwrap();
        for (line, flag) in [
            (format!("{audit} --html new --evidence link"), "--html"),
            (format!("{audit} --sarif new --html link"), "--html"),
        ] {
            refused(&line, &format!("names the same file as {flag}"));
            let _ = fs::remove_file(f.0.join("new"));
            assert_eq!(files(), before, "{line}");
        }
        check(run(&format!("{audit} --html link")), 0);
        assert!(f.0.join("new").is_file());
    }
}

/// The command reads its standard input. A report there would destroy it.
#[cfg(target_os = "linux")]
#[test]
fn an_output_never_replaces_a_file_the_command_gets_open() {
    let f = Fixture::new();
    f.git_track("assets");
    fs::hard_link(f.0.join("assets/index"), f.0.join("other")).unwrap();
    for (option, path) in [("--out", "assets/index"), ("--keep-trace", "other")] {
        let input = fs::File::open(f.0.join("assets/index")).unwrap();
        let out = live_run(&f, &[option, path], &["cat"])
            .stdin(input)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("is a file the command gets open"),
            "{out:?}"
        );
        check(out, 2);
        assert_eq!(
            fs::read_to_string(f.0.join("assets/index")).unwrap(),
            "index"
        );
    }
}

#[test]
fn evidence_envelope_is_canonical_bound_and_deterministic() {
    let f = Fixture::new();
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    let ev = f.0.join("ev.json");
    let audit = |code: i32, extra: &[&str]| {
        let out = f
            .cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--evidence",
                "ev.json",
            ])
            .args(extra)
            .output()
            .unwrap();
        check(out, code);
        fs::read(&ev).unwrap()
    };
    let first = audit(0, &["--strict"]);
    assert_eq!(first, audit(0, &["--strict"]));
    let checks = format!(
        "list(d)=={KEYS}, d['schema'], d['tool'], d['tool_version']=='{}', d['command'], d['outcome'], d['complete'], d['exit_code'], [s['role'] for s in d['subjects']], len(d['non_claims'])>0, all(type(c) is str for c in d['claims']+d['non_claims']), type(d['details']) is dict",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        json_eval(&ev, &checks),
        "(True, 'thulite-evidence-v1', 'skiptrace', True, 'audit', 'pass', True, 0, ['manifest', 'observations', 'rules'], True, True, True)"
    );
    // Each digest is that of the named file's bytes.
    let digests = format!(
        "all(__import__('hashlib').sha256(open('{}/'+s['name'],'rb').read()).hexdigest()==s['sha256'] for s in d['subjects'])",
        f.0.display()
    );
    assert_eq!(json_eval(&ev, &digests), "True");

    // A run that checked no path never reads as complete, even without --strict.
    f.write("runs", &row("package", "", "true"));
    audit(0, &[]);
    assert_eq!(json_eval(&ev, "d['complete'], d['claims']"), "(False, [])");

    f.rules("src/**");
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    audit(1, &[]);
    assert_eq!(
        json_eval(&ev, "d['outcome'], d['complete'], d['exit_code']"),
        "('fail', True, 1)"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_run_evidence_is_byte_identical_across_runs() {
    let f = Fixture::new();
    f.git_track("assets");
    let run = || {
        let options = ["--rules", "rules", "--evidence", "ev.json"];
        check(
            live_run(&f, &options, &["cat", "assets/index"])
                .output()
                .unwrap(),
            0,
        );
        fs::read(f.0.join("ev.json")).unwrap()
    };
    assert_eq!(run(), run());
    assert_eq!(
        json_eval(
            &f.0.join("ev.json"),
            "d['command'], [s['role'] for s in d['subjects']]"
        ),
        "('run', ['manifest', 'observation', 'rules'])"
    );
}

#[test]
fn dorny_filters_audit_and_extract() {
    let f = Fixture::new();
    f.write("runs", &row("fonts", r#""assets/type/menu.font""#, "true"));
    f.write(
        "filters.yml",
        "fonts:\n  - 'assets/**/*.{font,ttf}'\nindex: assets/index\n",
    );
    let audit = |extra: &[&str]| {
        f.cmd("audit")
            .args(["--observations", "runs", "--explain"])
            .args(extra)
            .output()
            .unwrap()
    };
    check(audit(&["--dorny-filters", "filters.yml"]), 0);

    f.write(
        "workflow.yml",
        r#"on: pull_request
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - uses: dorny/paths-filter@v3
        id: filter
        with:
          predicate-quantifier: every
          filters: |
            fonts:
              - 'assets/**'
              - '!assets/type/**'
"#,
    );
    let miss = check(audit(&["--dorny-filters", "workflow.yml", "--suggest"]), 1);
    assert!(
        miss.contains("excluded by negation rule '!assets/type/**' at line 13"),
        "{miss}"
    );
    assert!(miss.contains("suggestion refused"), "{miss}");

    let extract = |args: &[&str]| {
        Command::new(BIN)
            .current_dir(&f.0)
            .arg("extract-rules")
            .args(args)
            .output()
            .unwrap()
    };
    let rules = check(extract(&["--dorny-filters", "workflow.yml"]), 0);
    assert!(
        rules.ends_with("fonts:\n  - 'assets/**'\n  - '!assets/type/**'\n"),
        "{rules}"
    );
    // The extracted file gives the same verdict as a native rules file.
    f.write("rules", &rules);
    check(audit(&["--rules", "rules"]), 1);

    f.write("multi.yml", "a:\n  - src/**\n    docs/**\n");
    f.write("anchor.yml", "shared: &shared\n  - x\na:\n  - *shared\n");
    for bad in [
        &["--dorny-filters", "multi.yml"][..],
        &["--dorny-filters", "anchor.yml"],
        &["--dorny-filters", "absent.yml"],
        &["--github-workflow", "workflow.yml"],
        &["--dorny-filters", "filters.yml", "--glob-dialect", "github"],
        &["--dorny-filters", "filters.yml", "--dorny-quantifier", "x"],
        &[
            "--dorny-filters",
            "workflow.yml",
            "--dorny-quantifier",
            "some",
        ],
        &[],
    ] {
        check(extract(bad), 2);
    }
}

#[test]
fn blind_spots_report_json_html_and_evidence() {
    let f = Fixture::new();
    let hostile = "x/<img src=x onerror=alert(1)>&\"'.rs";
    f.write(
        "tracked",
        &format!("Cargo.toml\nassets/index\nassets/type/menu.font\ndocs/a.md\n{hostile}\n"),
    );
    f.write(
        "rules",
        "dead:\n  - 'old/**'\ndocs:\n  - 'docs/**'\npackage:\n  - 'assets/*'\n  - 'docs/**'\n",
    );
    let run = |mode: &str, extra: &[&str]| {
        f.cmd(mode)
            .args(["--rules", "rules"])
            .args(extra)
            .output()
            .unwrap()
    };

    let text = check(run("blind-spots", &[]), 0);
    for expected in [
        "blind spots: 3 of 5 tracked files are selected by 0 CI jobs (40.00% covered)",
        "COVERS NOTHING",
        "ZERO COVERAGE",
        "  Cargo.toml\n",
        "  assets/type/menu.font\n",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(!text.contains("  assets/index\n"), "{text}");
    assert_eq!(text, check(run("--blind-spots", &[]), 0));

    let out = check(
        run(
            "blind-spots",
            &[
                "--format",
                "json",
                "--html",
                "matrix.html",
                "--evidence",
                "ev.json",
            ],
        ),
        0,
    );
    f.write("out.json", &out);
    assert_eq!(
        json_eval(
            &f.0.join("out.json"),
            "d['blind_spot_count'], d['coverage_percent'], d['blind_spots'][:2], [(j['job_id'], j['covered_files'], j['covers_nothing']) for j in d['jobs']], [(x['path'], x['tracked_files'], x['blind_spots'], x['zero_coverage']) for x in d['directories']], d['directories'][3]['covered_by_job']"
        ),
        "(3, 40.0, ['Cargo.toml', 'assets/type/menu.font'], [('dead', 0, True), ('docs', 1, False), ('package', 2, False)], [('.', 1, 1, True), ('assets', 1, 0, False), ('assets/type', 1, 1, True), ('docs', 1, 0, False), ('x', 1, 1, True)], {'dead': 0, 'docs': 1, 'package': 1})"
    );
    let html = fs::read_to_string(f.0.join("matrix.html")).unwrap();
    assert!(!html.contains("<img") && !html.contains("<script") && !html.contains("://"));
    assert!(html.contains("x/&lt;img src=x onerror=alert(1)&gt;&amp;&quot;&#39;.rs"));
    assert!(html.contains("zero coverage") && html.contains("covers nothing"));
    assert!(html.contains("color-scheme:dark"));
    assert_eq!(
        json_eval(
            &f.0.join("ev.json"),
            &format!(
                "list(d)=={KEYS}, d['tool'], d['command'], d['outcome'], d['complete'], d['exit_code'], [s['role'] for s in d['subjects']], d['details']['matrix']['blind_spot_count'], len(d['non_claims'])>0"
            )
        ),
        "(True, 'skiptrace', 'blind-spots', 'info', True, 0, ['html_report', 'manifest', 'rules'], 3, True)"
    );

    // Gating is opt-in.
    let gate = ["--fail-on-blind-spots", "--evidence", "ev.json"];
    check(run("blind-spots", &gate), 1);
    assert_eq!(
        json_eval(&f.0.join("ev.json"), "d['outcome'], d['exit_code']"),
        "('fail', 1)"
    );
    f.write("rules", "all:\n  - '**'\n");
    let full = check(run("blind-spots", &gate), 0);
    assert!(full.contains("every tracked file is selected"), "{full}");
    assert_eq!(json_eval(&f.0.join("ev.json"), "d['outcome']"), "pass");

    // As an audit option the matrix is added and the verdict stays the same.
    f.rules("assets/**");
    f.write("runs", &row("package", r#""assets/index""#, "true"));
    let audit = ["--observations", "runs", "--blind-spots"];
    let text = check(run("audit", &audit), 0);
    assert!(text.contains("checked 1 paths") && text.contains("blind spots: 3 of 5"));
    let json = check(run("audit", &[&audit[..], &["--json"]].concat()), 0);
    f.write("out.json", &json);
    assert_eq!(
        json_eval(
            &f.0.join("out.json"),
            "d['blind_spots']['blind_spot_count']"
        ),
        "3"
    );

    // Unusable input is an error with an 'unknown' receipt, not an empty matrix.
    f.write("tracked", "");
    check(run("blind-spots", &["--evidence", "ev.json"]), 2);
    assert_eq!(
        json_eval(&f.0.join("ev.json"), "d['command'], d['outcome']"),
        "('blind-spots', 'unknown')"
    );
    f.write("tracked", "a\n");
    check(run("blind-spots", &["--format", "xml"]), 2);
    check(run("blind-spots", &["--strict"]), 2);
}

#[cfg(unix)]
#[test]
fn git_inspection_blocks_core_fsmonitor_trap() {
    let f = Fixture::new();
    let repo = f.0.join("trapped");
    fs::create_dir(&repo).unwrap();
    let status = Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(status.success());
    fs::write(repo.join("app.rs"), "fn main() {}\n").unwrap();
    let status = Command::new("git")
        .current_dir(&repo)
        .args(["add", "app.rs"])
        .status()
        .unwrap();
    assert!(status.success());

    let marker = f.0.join("fsmonitor-pwned");
    let trap = f.script(
        "evil-fsmonitor.sh",
        &format!("#!/bin/sh\ntouch {}\nexit 0\n", marker.display()),
    );

    let status = Command::new("git")
        .current_dir(&repo)
        .args(["config", "core.fsmonitor", trap.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    f.write("rules", "build:\n  - '**/*.rs'\n");
    let out = Command::new(BIN)
        .current_dir(&f.0)
        .args(["blind-spots", "--repo"])
        .arg(&repo)
        .args(["--rules", "rules", "--evidence", "ev.json"])
        .output()
        .unwrap();
    check(out, 0);
    assert!(
        !marker.exists(),
        "core.fsmonitor trap executed during skiptrace blind-spots"
    );
}

#[test]
fn cli_version_help_unknown_subcommand_and_not_git_root_errors() {
    for flag in ["--version", "-V"] {
        let out = check(Command::new(BIN).arg(flag).output().unwrap(), 0);
        assert_eq!(
            out.trim(),
            format!("skiptrace {}", env!("CARGO_PKG_VERSION"))
        );
    }

    let help = check(Command::new(BIN).arg("--help").output().unwrap(), 0);
    assert!(help.starts_with("skiptrace: "), "{help}");
    assert!(help.contains("Example:\n  skiptrace run "), "{help}");
    assert!(help.contains("Exit codes:"), "{help}");

    let bogus = Command::new(BIN).arg("bogus-cmd").output().unwrap();
    assert_eq!(bogus.status.code(), Some(2));
    let bogus_err = String::from_utf8(bogus.stderr).unwrap();
    assert!(
        bogus_err.starts_with("skiptrace: unknown subcommand 'bogus-cmd'\n"),
        "{bogus_err}"
    );
    assert!(bogus_err.contains("Usage:"), "{bogus_err}");

    // Non-git directory and subdirectory of a git repo both point users to --manifest.
    let f = Fixture::new();
    let non_git = Command::new(BIN)
        .current_dir(&f.0)
        .args(["blind-spots", "--repo", ".", "--rules", "rules"])
        .output()
        .unwrap();
    assert_eq!(non_git.status.code(), Some(2));
    let err = String::from_utf8(non_git.stderr).unwrap();
    assert!(
        err.contains("not a git root; pass --manifest FILE"),
        "{err}"
    );

    let subdir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/quick-demo");
    let sub_out = Command::new(BIN)
        .args([
            "blind-spots",
            "--repo",
            subdir.to_str().unwrap(),
            "--rules",
            subdir.join("filters.yml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sub_out.status.code(), Some(2));
    let sub_err = String::from_utf8(sub_out.stderr).unwrap();
    assert!(
        sub_err.contains("not a git root; pass --manifest FILE"),
        "{sub_err}"
    );
}

#[test]
fn audit_html_renders_vein_matrix_escapes_paths_and_suppresses_incomplete_suggest() {
    let f = Fixture::new();
    let hostile = "assets/<script>alert(1)</script>.font";
    f.write("Cargo.toml", "[package]\n");
    f.write("tracked", &format!("Cargo.toml\nassets/index\n{hostile}\n"));
    f.write(
        "rules",
        "build:\n  - 'assets/index'\ndocs:\n  - 'docs/**'\n",
    );
    f.write(
        "runs",
        &format!(
            r#"{{"revision":"v2","job_id":"build","feature_set":[],"observed_paths":["Cargo.toml","assets/index","{hostile}"],"ghost_paths":[".cargo",".cargo/config.toml","build.rs","benches"],"trace_complete":true}}"#
        ),
    );
    let out = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--explain",
                "--suggest",
                "--ghosts",
                "--html",
                "audit.html",
                "--evidence",
                "ev.json",
            ])
            .output()
            .unwrap(),
        1,
    );
    assert!(out.contains("MISS: job build opened Cargo.toml"), "{out}");
    assert!(
        out.contains("Before: 2 misses -> After: 0 misses (ghosts still uncovered: 3)"),
        "{out}"
    );
    let html = fs::read_to_string(f.0.join("audit.html")).unwrap();
    for needle in [
        "--ink-0:#000000;",
        "data:font/woff2;base64,",
        "Space Grotesk",
        "JetBrains Mono",
        "font-src data:",
        r#"<svg class="sky""#,
        r#"viewBox="0 0 544 142""#,
        "#ff2e88",
        "SKIPTRACE",
        "read but not selected",
        "GHOST",
        "Cargo.toml",
        "assets/&lt;script&gt;alert(1)&lt;/script&gt;.font",
        "<pre>build:\n  - &#39;Cargo.toml&#39;",
    ] {
        assert!(html.contains(needle), "missing {needle}");
    }
    assert!(
        !html.contains("<script")
            && !html.contains("://")
            && !html.contains("src=")
            && !html.contains("\\u000a")
    );
    assert_eq!(
        json_eval(&f.0.join("ev.json"), "[s['role'] for s in d['subjects']]"),
        "['html_report', 'manifest', 'observations', 'rules']"
    );

    // Incomplete trace with --suggest and --html must exit 2 and suppress suggestions.
    f.write(
        "runs",
        r#"{"revision":"v2","job_id":"build","feature_set":[],"observed_paths":["Cargo.toml"],"trace_complete":false}"#,
    );
    let partial = check(
        f.cmd("audit")
            .args([
                "--observations",
                "runs",
                "--rules",
                "rules",
                "--suggest",
                "--html",
                "partial.html",
            ])
            .output()
            .unwrap(),
        2,
    );
    assert!(partial.contains("suggestion suppressed:"), "{partial}");
    assert!(!partial.contains("After: 0 misses"), "{partial}");
    let partial_html = fs::read_to_string(f.0.join("partial.html")).unwrap();
    assert!(partial_html.contains("SUPPRESSED"));
    assert!(!partial_html.contains("After: 0 misses"));
}

#[test]
fn unfiltered_workflow_reports_full_coverage_in_cli() {
    let f = Fixture::new();
    let repo_dir = f.cargo_repo(false);
    let ci_yml = repo_dir.join(".github/workflows/ci.yml");
    let out = check(
        Command::new(BIN)
            .args([
                "blind-spots",
                "--repo",
                repo_dir.to_str().unwrap(),
                "--github-workflow",
                ci_yml.to_str().unwrap(),
                "--fail-on-blind-spots",
            ])
            .output()
            .unwrap(),
        0,
    );
    assert!(out.contains("100.00% covered"), "{out}");
    assert!(
        out.contains("every tracked file is selected by at least one job"),
        "{out}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_skiptrace_run_real_cargo_check_on_rust_paths_example() {
    let f = Fixture::new();
    let example = f.cargo_repo(true);
    let target_dir = f.0.join("cargo-target");
    let audit_html = f.0.join("audit.html");
    let blind_html = f.0.join("blind.html");

    let blind_out = check(
        Command::new(BIN)
            .args([
                "blind-spots",
                "--repo",
                example.to_str().unwrap(),
                "--manifest",
                example.join("manifest.txt").to_str().unwrap(),
                "--rules",
                example.join("filters.yml").to_str().unwrap(),
                "--html",
                blind_html.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        0,
    );
    let idx_cargo = blind_out.find("  Cargo.toml\n").unwrap();
    let idx_readme = blind_out.find("  README.md").unwrap();
    assert!(
        idx_cargo < idx_readme,
        "Cargo.toml must rank above README.md:\n{blind_out}"
    );

    let run_out = check(
        Command::new(BIN)
            .args([
                "run",
                "--repo",
                example.to_str().unwrap(),
                "--manifest",
                example.join("manifest.txt").to_str().unwrap(),
                "--job",
                "check",
                "--rules",
                example.join("filters.yml").to_str().unwrap(),
                "--explain",
                "--suggest",
                "--ghosts",
                "--html",
                audit_html.to_str().unwrap(),
                "--",
                "cargo",
                "check",
                "--offline",
                "--locked",
                "--target-dir",
                target_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        1,
    );
    for expected in [
        "MISS: job check opened Cargo.toml",
        "MISS: job check opened Cargo.lock",
        "MISS: job check opened assets/banner.txt",
        "GHOST MISS: job check probed build.rs (ENOENT); creating this file would NOT trigger job check",
        "GHOST MISS: job check probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job check",
        "Before: 3 misses -> After: 0 misses (ghosts still uncovered:",
        "optional ghost rules",
        "- '.cargo/**'",
        "- 'build.rs'",
        "checked 5 paths, covered 2, misses 3, unknown traces 0, absent 0, incomplete 0",
    ] {
        assert!(run_out.contains(expected), "missing {expected}\n{run_out}");
    }
    assert!(!run_out.contains("probed .cargo (ENOENT)"), "{run_out}");

    let html = fs::read_to_string(&audit_html).unwrap();
    assert!(html.contains("read but not selected"));
    assert!(html.contains("assets/banner.txt"));
    assert!(html.contains("GHOST"));
    assert!(html.contains("data:font/woff2;base64,"));
    assert!(html.contains(r#"viewBox="0 0 544 142""#));
    assert!(html.contains("<pre>check:\n  - &#39;Cargo.lock&#39;\n  - &#39;Cargo.toml&#39;"));
    assert!(!html.contains("<script") && !html.contains("://") && !html.contains("\\u000a"));
}

#[test]
fn preview_replays_rule_tiers_and_base_without_writing_the_filters() {
    let f = Fixture::new();
    let paths = r#"{"revision":"v1","job_id":"package","feature_set":[],"observed_paths":["assets/index","assets/type/menu.font"],"ghost_paths":[".cargo/config.toml","build.rs"],"trace_complete":true}"#;
    f.write("runs", &format!("{paths}\n{paths}\n"));
    f.rules("assets/index");
    f.write("prior", "package:\n  - 'assets/**'\n  - 'build.rs'\n");
    let preview = |strict: bool| {
        let mut cmd = f.cmd("audit");
        cmd.args([
            "--observations",
            "runs",
            "--rules",
            "rules",
            "--base-rules",
            "prior",
            "--suggest",
            "--ghosts",
            "--html",
            "audit.html",
        ]);
        if strict {
            cmd.arg("--fail-on-ghosts");
        }
        let out = cmd.output().unwrap();
        (
            out.status.code(),
            fs::read_to_string(f.0.join("audit.html")).unwrap(),
        )
    };
    for strict in [false, true] {
        let (status, html) = preview(strict);
        assert_eq!(status, Some(1));
        for expected in [
            "Proposed · projected exit 1</small><strong>Missed reads 1 · Uncovered probes 2",
            "Both additions · projected exit 0</small><strong>Missed reads 0 · Uncovered probes 0",
            "Now missed · Probe · package / build.rs",
            "Add probes · projected exit 1</small><strong>Missed reads 1 · Uncovered probes 0",
            &format!(
                "Add reads · projected exit {}</small><strong>Missed reads 0 · Uncovered probes 2",
                u8::from(strict)
            ),
            &format!(
                "Previous · projected exit {}</small><strong>Missed reads 0 · Uncovered probes 1",
                u8::from(strict)
            ),
        ] {
            assert!(html.contains(expected), "{expected}");
        }
        assert!(!html.contains("<script"));
    }
    f.write("runs", &paths.replace("true", "false"));
    let (status, html) = preview(false);
    assert_eq!(status, Some(2));
    assert!(!html.contains("projected exit"));
    assert_eq!(
        fs::read_to_string(f.0.join("rules")).unwrap(),
        "package:\n  - 'assets/index'\n"
    );
}

#[test]
fn an_optional_rule_names_a_directory_literally() {
    let f = Fixture::new();
    f.write("tracked", "x\n");
    f.write("rules", "job:\n  - 'x'\n");
    let suggested = |top: &str, dialect: &str| {
        f.write(
            "runs",
            &format!(
                "{{\"revision\":\"r\",\"job_id\":\"job\",\"feature_set\":[],\"observed_paths\":[\"x\"],\"ghost_paths\":[\"{top}/a\",\"{top}/{top}.b\"],\"trace_complete\":true}}"
            ),
        );
        let args = ["--rules", "rules", "--observations", "runs", "--ghosts"];
        let audit = f
            .cmd("audit")
            .args(args)
            .args(["--suggest", "--glob-dialect", dialect])
            .output();
        check(audit.unwrap(), 0)
    };
    for dialect in ["default", "github"] {
        // A name may start with a letter of more than one byte.
        let text = suggested("é", dialect);
        assert!(text.contains("    - 'é/**'\n"), "{text}");
        assert!(
            text.contains("probed é/é.b (ENOENT); creating this file"),
            "{text}"
        );
    }
    // The rules would read `!q/**` as a pattern that leaves `q` out.
    let text = suggested("!q", "default");
    assert!(!text.contains("/**'"), "{text}");
    assert!(
        text.contains("job job path !q/a: leading '!' cannot be escaped"),
        "{text}"
    );
    let text = suggested("!q", "github");
    assert!(text.contains(r"    - '\!q/**'"), "{text}");
}

/// GitHub obeys `::error::` at the start of a log line and `##[error]` anywhere in it. Azure
/// Pipelines obeys `##vso[...]` anywhere.
#[test]
fn a_path_cannot_give_orders_to_a_ci_runner() {
    let f = Fixture::new();
    let names = [
        "::error::a",
        "##[add-mask]b",
        "x #\u{ad}#[debug]c",
        "##vso[task.setvariable variable=d]e",
    ];
    f.write("tracked", &format!("{}\n", names.join("\n")));
    f.write("rules", "job:\n  - 'src/**'\n");
    let paths = format!("[\"{}\"]", names.join("\",\""));
    let row = |complete: bool| {
        format!(
            "{{\"revision\":\"##[group]r\u{202e}\",\"job_id\":\"job\",\"feature_set\":[\"##[debug]f\"],\"observed_paths\":{paths},\"ghost_paths\":[\"##[debug]g\"],\"trace_complete\":{complete}}}\n"
        )
    };
    let run = |mode: &str, extra: &[&str]| {
        f.cmd(mode)
            .args(["--rules", "rules"])
            .args(extra)
            .output()
            .unwrap()
    };
    let mut outputs = Vec::new();
    for (complete, code) in [(true, 1), (false, 2)] {
        f.write("runs", &row(complete));
        for extra in [&["--explain", "--suggest", "--ghosts"][..], &["--json"]] {
            let args = [&["--observations", "runs", "--blind-spots"], extra].concat();
            outputs.push(run("audit", &args));
            assert_eq!(outputs.last().unwrap().status.code(), Some(code));
        }
    }
    assert!(
        String::from_utf8_lossy(&outputs[0].stdout)
            .contains("changing \"\\u0023#[add-mask]b\" does not select job"),
        "{:?}",
        outputs[0]
    );
    outputs.push(run("blind-spots", &[]));
    outputs.push(run("blind-spots", &["--format", "json"]));
    outputs.extend(names.map(|name| f.cmd(name).output().unwrap()));
    for out in outputs {
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert!(!text.contains('\u{202e}'), "{text}");
        let text = text.replace('\u{ad}', "");
        assert!(
            !text.lines().any(|line| line.trim().starts_with("::")),
            "{text}"
        );
        assert!(!text.contains("##[") && !text.contains("##vso["), "{text}");
    }
}

#[test]
fn a_hostile_name_does_not_reach_the_terminal() {
    let f = Fixture::new();
    f.rules("assets/**");
    let name = "a\nchecked 9 paths\r\u{1b}[2K\u{202e}\u{2028}";
    let quoted = name
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\u{1b}', "\\u001b");
    f.write("runs", &format!("{{\"{quoted}\":1}}\n"));
    let audit = |rest: &[&str]| {
        let mut cmd = f.cmd("audit");
        cmd.args(["--rules", "rules", "--observations"]).args(rest);
        cmd.output().unwrap()
    };
    let mut help = Command::new(env!("CARGO_BIN_EXE_skiptrace"));
    for (out, help) in [
        (audit(&["runs"]), false),
        (audit(&[name]), false),
        (audit(&["runs", "--require-job", name]), false),
        (help.arg(name).output().unwrap(), true),
    ] {
        assert_eq!(out.status.code(), Some(2));
        let text = [out.stdout, out.stderr].concat();
        let text = String::from_utf8(text).unwrap();
        assert!(
            !text.contains(['\r', '\u{1b}', '\u{202e}', '\u{2028}']),
            "{text}"
        );
        assert!(
            text.contains("a\\u000achecked 9 paths\\u000d\\u001b[2K\\u202e\\u2028"),
            "{text}"
        );
        assert_eq!(text.contains("\nUsage:\n"), help, "{text}");
    }
}

/// A tag of the action names one version, and an installed program can have another.
#[cfg(target_os = "linux")]
#[test]
fn the_action_runs_the_version_its_tag_names() {
    let f = Fixture::new();
    let action = include_str!("../action.yml");
    let start = action.find("        resolve_skiptrace() {").unwrap();
    let end = start + action[start..].find("\n        }\n").unwrap();
    let script = format!(
        "set -euo pipefail\n{}\n}}\nresolve_skiptrace",
        &action[start..end]
    );
    fs::create_dir(f.0.join("bin")).unwrap();
    f.script("bin/skiptrace", "#!/bin/sh\necho skiptrace 1.2.3\n");
    f.script("bin/curl", "#!/bin/sh\necho \"$2\" >> asked\nexit 1\n");
    f.script("bin/cargo", "#!/bin/sh\n");
    let bin = f.0.join("bin");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let installed = bin.join("skiptrace").display().to_string();
    let built = format!("{}/skiptrace-target/release/skiptrace", f.0.display());
    // GitHub can leave the ref empty, or give that of another action. The folder has the real one.
    let folder = |tag: &str| f.0.join("_actions/thulite-ai/skiptrace").join(tag);
    for (folder, tag, wanted, used) in [
        (f.0.clone(), "v1.2.3", "", &installed),
        (f.0.clone(), "v1.2.4", "", &built),
        (f.0.clone(), "v1", "", &built),
        (f.0.clone(), "main", "", &installed),
        (f.0.clone(), "", "", &installed),
        (f.0.clone(), "v1.2.4", installed.as_str(), &installed),
        (folder("v1.2.4"), "", "", &built),
        (folder("v1.2.4"), "v1.2.3", "", &built),
        (folder("v1.2.3"), "v1.2.4", "", &installed),
    ] {
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("Cargo.toml"), "version = \"1.2.4\"\n").unwrap();
        let _ = fs::remove_file(f.0.join("asked"));
        let out = Command::new("bash")
            .args(["-c", &script])
            .current_dir(&f.0)
            .env("PATH", &path)
            .env("INPUT_BIN", wanted)
            .env("RUNNER_TEMP", &f.0)
            .env("GITHUB_ACTION_PATH", &folder)
            .env("GITHUB_ACTION_REF", tag)
            .env_remove("GITHUB_ACTION_REPOSITORY")
            .output()
            .unwrap();
        let place = folder.display();
        assert_eq!(check(out, 0).trim(), used, "{place} {tag} {wanted}");
        let asked = fs::read_to_string(f.0.join("asked")).unwrap_or_default();
        assert_eq!(
            asked.contains(if tag == "v1" { "/v1/" } else { "/v1.2.4/" }),
            used == &built,
            "{place} {tag}: {asked}"
        );
    }
}
