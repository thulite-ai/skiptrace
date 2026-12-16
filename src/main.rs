#![forbid(unsafe_code)]
use skiptrace::{
    AuditOptions, External, GlobDialect, JobSpec, Observation, Policy, Report, Repository, Result,
    Rules, Selector, WorkflowEvent, audit_with_options,
    evidence::{EvidenceMeta, to_sarif, to_thulite_evidence_v1},
    extract_github_workflow, observation_lines, trace,
};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    sync::atomic::{AtomicU64, Ordering},
};

const STRACE_FILTER: &str = "trace=?open,openat,?openat2,?stat,?stat64,?lstat,?lstat64,newfstatat,?fstatat64,?statx,?access,faccessat,?faccessat2,?readlink,readlinkat,statfs,execve,?execveat,clone,?clone3,?fork,?vfork,chdir,fchdir,close,?close_range,dup,?dup2,dup3,fcntl,?fcntl64,getcwd,wait4,waitid,exit,exit_group,chroot,pivot_root,setns,unshare,mount,?move_mount,umount2";

const HELP: &str = "skiptrace run --repo DIR --job ID [--revision REV] [--feature NAME]...
              [--rules FILE | --github-workflow FILE | --selector-cmd EXECUTABLE]
              [--out JSONL] [--keep-trace FILE] [--glob-dialect default|github]
              [--workflow-event push|pull_request] [--base-rules FILE]
              [--strict] [--require-job JOB[=FEATURE,...]]... [--min-paths N]
              [--allow-nonzero-root] [--ghosts] [--fail-on-ghosts]
              [--explain] [--suggest] [--json] [--evidence FILE] [--sarif FILE]
              -- CMD [ARGS...]
skiptrace observe --repo DIR --trace FILE --job ID --revision REV
                  [--feature NAME]... [--allow-nonzero-root] [--ghosts] [--out JSONL]
skiptrace audit --repo DIR (--observations JSONL | --trace FILE --job ID --revision REV)
                (--rules FILE | --github-workflow FILE | --selector-cmd EXECUTABLE)
                [--glob-dialect default|github] [--workflow-event push|pull_request]
                [--base-rules FILE] [--strict] [--require-job JOB[=FEATURE,...]]...
                [--min-paths N] [--allow-nonzero-root] [--ghosts] [--fail-on-ghosts]
                [--explain] [--suggest] [--json] [--evidence FILE] [--sarif FILE]

--manifest FILE         UTF-8 tracked paths, one per line (default: git ls-files -z)
--cwd DIR               initial trace cwd, relative to --repo or absolute (default: repo root)
--feature NAME          feature active during the traced run (repeatable)
--glob-dialect DIALECT  rule pattern dialect: default or github
--github-workflow FILE  extract static on.push/on.pull_request paths or paths-ignore
--workflow-event EVENT  disambiguate workflow trigger: push or pull_request
--base-rules FILE       compare OLD rules against NEW rules (newly/previously missed, newly covered)
--require-job JOB       job that must be observed, or JOB=feat,feat for that feature set
--min-paths N           minimum unique tracked paths per required job (enforced under --strict)
--strict                exit 2 when evidence floor fails or a required job is absent
--allow-nonzero-root    allow root traced command to exit nonzero without failing the trace
--ghosts                capture and audit failed ENOENT probes inside the repository root
--fail-on-ghosts        exit 1 on uncovered ghost ENOENT probes (implies --ghosts)
--explain               print matching/negating rule provenance for each miss
--suggest               compute and replay minimal faithful literal rules with blast radius
--evidence FILE         write thulite-evidence-v1 JSON report to FILE
--sarif FILE            write SARIF 2.1.0 report to FILE (executionSuccessful: false on exit 2)
--out JSONL             write canonical observation JSONL to FILE
--keep-trace FILE       preserve raw strace capture at FILE instead of deleting temp trace
Exit 0: checked inputs covered. 1: selector miss (or ghost miss with --fail-on-ghosts).
2: inspection error, incomplete trace, or strict evidence gap. Exit 2 wins over a miss.
Absent observations, incomplete traces and selector misses are reported apart.
Observations never authorize skipping a job.";

struct Args {
    values: BTreeMap<String, String>,
    features: Vec<String>,
    require: Vec<String>,
    json: bool,
    strict: bool,
    allow_nonzero_root: bool,
    ghosts: bool,
    fail_on_ghosts: bool,
    explain: bool,
    suggest: bool,
}

impl Args {
    fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
        let mut a = Self {
            values: BTreeMap::new(),
            features: Vec::new(),
            require: Vec::new(),
            json: false,
            strict: false,
            allow_nonzero_root: false,
            ghosts: false,
            fail_on_ghosts: false,
            explain: false,
            suggest: false,
        };
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--json" => {
                    if a.json {
                        return Err("duplicate --json".into());
                    }
                    a.json = true;
                    continue;
                }
                "--strict" => {
                    if a.strict {
                        return Err("duplicate --strict".into());
                    }
                    a.strict = true;
                    continue;
                }
                "--allow-nonzero-root" => {
                    if a.allow_nonzero_root {
                        return Err("duplicate --allow-nonzero-root".into());
                    }
                    a.allow_nonzero_root = true;
                    continue;
                }
                "--ghosts" => {
                    if a.ghosts {
                        return Err("duplicate --ghosts".into());
                    }
                    a.ghosts = true;
                    continue;
                }
                "--fail-on-ghosts" => {
                    if a.fail_on_ghosts {
                        return Err("duplicate --fail-on-ghosts".into());
                    }
                    a.fail_on_ghosts = true;
                    continue;
                }
                "--explain" => {
                    if a.explain {
                        return Err("duplicate --explain".into());
                    }
                    a.explain = true;
                    continue;
                }
                "--suggest" => {
                    if a.suggest {
                        return Err("duplicate --suggest".into());
                    }
                    a.suggest = true;
                    continue;
                }
                "--repo" | "--trace" | "--job" | "--revision" | "--feature" | "--cwd"
                | "--manifest" | "--rules" | "--github-workflow" | "--workflow-event"
                | "--glob-dialect" | "--base-rules" | "--selector-cmd" | "--observations"
                | "--require-job" | "--min-paths" | "--out" | "--keep-trace" | "--evidence"
                | "--sarif" => (),
                _ => return Err(format!("unexpected argument {flag:?}")),
            }
            let val = it
                .next()
                .filter(|s| !s.is_empty() && !s.starts_with("--"))
                .ok_or_else(|| format!("missing value for {flag}"))?;
            if flag == "--feature" {
                a.features.push(val);
            } else if flag == "--require-job" {
                a.require.push(val);
            } else if a.values.insert(flag.clone(), val).is_some() {
                return Err(format!("duplicate {flag}"));
            }
        }
        Ok(a)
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
            || self.values.contains_key("--selector-cmd")
    }
}

struct TempTrace {
    path: PathBuf,
    cleanup: bool,
}

impl TempTrace {
    fn create_private() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = env::temp_dir();
        for _ in 0..64 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("skiptrace-run-{}-{n}.trace", std::process::id()));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(_) => {
                    return Ok(Self {
                        path,
                        cleanup: true,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create temp trace {}: {e}", path.display())),
            }
        }
        Err("could not allocate private temp trace file".into())
    }

    fn keep(path: PathBuf) -> Self {
        Self {
            path,
            cleanup: false,
        }
    }
}

impl Drop for TempTrace {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn read(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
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
    Command::new("git")
        .current_dir(repo_root)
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
    selector_kind: String,
    glob_dialect: Option<String>,
}

fn build_selector(args: &mut Args, repo_root: &Path) -> Result<BuiltSelector> {
    let rules_path = args.values.remove("--rules");
    let workflow_path = args.values.remove("--github-workflow");
    let selector_cmd = args.values.remove("--selector-cmd");
    let dialect_raw = args.values.remove("--glob-dialect");
    let event_raw = args.values.remove("--workflow-event");
    let base_rules_path = args.values.remove("--base-rules");

    let count = usize::from(rules_path.is_some())
        + usize::from(workflow_path.is_some())
        + usize::from(selector_cmd.is_some());
    if count == 0 {
        return Err("missing selector (--rules, --github-workflow, or --selector-cmd)".into());
    }
    if count > 1 {
        return Err("pass only one of --rules, --github-workflow, or --selector-cmd".into());
    }

    if event_raw.is_some() && workflow_path.is_none() {
        return Err("--workflow-event requires --github-workflow".into());
    }
    if dialect_raw.is_some() && selector_cmd.is_some() {
        return Err("--glob-dialect applies to --rules or --github-workflow".into());
    }

    let explicit_dialect = match dialect_raw {
        Some(raw) => Some(GlobDialect::parse(&raw)?),
        None => None,
    };

    let (selector, active_dialect, selector_kind): (
        Box<dyn Selector>,
        Option<GlobDialect>,
        String,
    ) = if let Some(path) = rules_path {
        let dialect = explicit_dialect.unwrap_or(GlobDialect::Default);
        (
            Box::new(Rules::parse_with_dialect(&read(&path)?, dialect)?),
            Some(dialect),
            String::from("rules"),
        )
    } else if let Some(path) = workflow_path {
        let dialect = explicit_dialect.unwrap_or(GlobDialect::Github);
        let event = match event_raw {
            Some(raw) => Some(WorkflowEvent::parse(&raw)?),
            None => None,
        };
        (
            Box::new(extract_github_workflow(&read(&path)?, event, dialect)?),
            Some(dialect),
            String::from("github-workflow"),
        )
    } else {
        let cmd = selector_cmd.unwrap();
        (
            Box::new(External::new(cmd, repo_root)),
            None,
            String::from("selector-cmd"),
        )
    };

    let base_selector: Option<Box<dyn Selector>> = if let Some(path) = base_rules_path {
        let dialect = active_dialect.unwrap_or(GlobDialect::Default);
        Some(Box::new(Rules::parse_with_dialect(&read(&path)?, dialect)?))
    } else {
        None
    };

    Ok(BuiltSelector {
        selector,
        base_selector,
        selector_kind,
        glob_dialect: active_dialect.map(|d| d.as_str().to_owned()),
    })
}

fn finish_audit(
    repo: &Repository,
    runs: &[Observation],
    malformed: Vec<String>,
    issue: Option<String>,
    args: &mut Args,
    strace_version: Option<String>,
) -> Result<u8> {
    let built = build_selector(args, repo.root())?;
    let evidence_path = args.values.remove("--evidence");
    let sarif_path = args.values.remove("--sarif");
    let policy = args.policy()?;
    args.done()?;

    let audit_opts = AuditOptions {
        check_ghosts: args.ghosts || args.fail_on_ghosts,
        fail_on_ghosts: args.fail_on_ghosts,
        explain: args.explain,
        suggest: args.suggest,
        base_selector: built.base_selector.as_deref(),
    };

    let mut report = if runs.is_empty() && !malformed.is_empty() {
        let mut r = Report::default();
        r.check_ghosts = audit_opts.check_ghosts;
        r.fail_on_ghosts = audit_opts.fail_on_ghosts;
        r.explain = audit_opts.explain;
        r
    } else {
        audit_with_options(repo, runs, built.selector.as_ref(), &audit_opts)
    };
    report.unknown_traces += malformed.len();
    report.errors.extend(malformed);
    if let Some(e) = issue {
        report.errors.push(e);
    }
    report.apply_policy(runs, &policy);

    if let Some(path) = evidence_path {
        let meta = EvidenceMeta {
            strace_version,
            selector_kind: Some(built.selector_kind),
            glob_dialect: built.glob_dialect,
        };
        write_output(
            &path,
            &format!("{}\n", to_thulite_evidence_v1(&report, &meta)),
        )?;
    }
    if let Some(path) = sarif_path {
        write_output(&path, &format!("{}\n", to_sarif(&report)))?;
    }

    println!(
        "{}",
        if args.json {
            report.to_json()
        } else {
            report.text()
        }
    );
    Ok(report.exit_code())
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

    let mut args = Args::parse(flag_args.into_iter())?;
    let root = args.take("--repo")?;
    let repo = if let Some(m) = args.values.remove("--manifest") {
        Repository::new(Path::new(&root), read(&m)?.lines().map(str::to_owned))?
    } else {
        Repository::git(Path::new(&root))?
    };

    let job_id = args.take("--job")?;
    let revision = args
        .values
        .remove("--revision")
        .unwrap_or_else(|| default_revision(repo.root()));
    let cwd = args.values.remove("--cwd").unwrap_or_else(|| ".".into());
    let out_path = args.values.remove("--out");
    let keep_trace = args.values.remove("--keep-trace");
    let will_audit = args.has_selector();

    if !will_audit
        && (args.strict
            || !args.require.is_empty()
            || args.values.contains_key("--min-paths")
            || args.explain
            || args.suggest
            || args.fail_on_ghosts
            || args.values.contains_key("--base-rules")
            || args.values.contains_key("--glob-dialect")
            || args.values.contains_key("--workflow-event")
            || args.values.contains_key("--evidence")
            || args.values.contains_key("--sarif"))
    {
        return Err("audit options require --rules, --github-workflow, or --selector-cmd".into());
    }

    let strace_version = detect_strace_version()?;
    let trace_file = match keep_trace {
        Some(path) => TempTrace::keep(PathBuf::from(path)),
        None => TempTrace::create_private()?,
    };
    let workdir = repo
        .root()
        .join(&cwd)
        .canonicalize()
        .map_err(|e| format!("initial cwd: {e}"))?;

    let output = Command::new("strace")
        .current_dir(&workdir)
        .args(["-f", "-y", "-s", "4096", "-e", STRACE_FILTER, "-o"])
        .arg(&trace_file.path)
        .arg("--")
        .arg(&cmd_args[0])
        .args(&cmd_args[1..])
        .output()
        .map_err(|e| format!("launch strace: {e}"))?;

    let raw_trace = fs::read_to_string(&trace_file.path)
        .map_err(|e| format!("read trace {}: {e}", trace_file.path.display()))?;

    let capture_ghosts = args.ghosts || args.fail_on_ghosts;
    let capture = trace::import_with_options(
        &repo,
        Path::new(&cwd),
        &raw_trace,
        &trace::ImportOptions {
            allow_nonzero_root: args.allow_nonzero_root,
            capture_ghosts,
        },
    );

    let mut issue = capture.error;
    if !output.status.success() && !args.allow_nonzero_root {
        let stderr_tail = String::from_utf8_lossy(&output.stderr);
        let stderr_trimmed = stderr_tail.trim();
        let detail = if stderr_trimmed.is_empty() {
            format!("command {:?} exited with {}", cmd_args[0], output.status)
        } else {
            format!(
                "command {:?} exited with {}: {stderr_trimmed}",
                cmd_args[0], output.status
            )
        };
        if let Some(prev) = issue {
            issue = Some(format!("{prev}; {detail}"));
        } else {
            issue = Some(detail);
        }
    }

    let obs = Observation {
        revision,
        job_id,
        feature_set: std::mem::take(&mut args.features),
        observed_paths: capture.paths.into_iter().collect(),
        ghost_paths: capture.ghost_paths.into_iter().collect(),
        trace_complete: issue.is_none(),
    };
    obs.validate()?;

    if let Some(path) = &out_path {
        write_output(path, &format!("{}\n", obs.to_json()))?;
    }

    if will_audit {
        return finish_audit(
            &repo,
            &[obs],
            Vec::new(),
            issue,
            &mut args,
            Some(strace_version),
        );
    }

    args.done()?;
    if out_path.is_none() {
        println!("{}", obs.to_json());
    }
    if let Some(e) = issue {
        eprintln!("unknown: {e}");
        return Ok(2);
    }
    Ok(0)
}

fn run(mut it: impl Iterator<Item = String>) -> Result<u8> {
    let mode = it.next().ok_or(HELP)?;
    if matches!(mode.as_str(), "--help" | "-h" | "help") {
        println!("{HELP}");
        return Ok(0);
    }
    if mode == "run" {
        return run_capture(it.collect());
    }
    if !matches!(mode.as_str(), "observe" | "audit") {
        return Err(HELP.into());
    }
    let mut args = Args::parse(it)?;
    if mode == "observe"
        && (args.strict
            || !args.require.is_empty()
            || args.explain
            || args.suggest
            || args.fail_on_ghosts
            || args.values.contains_key("--min-paths")
            || args.values.contains_key("--rules")
            || args.values.contains_key("--github-workflow")
            || args.values.contains_key("--workflow-event")
            || args.values.contains_key("--glob-dialect")
            || args.values.contains_key("--base-rules")
            || args.values.contains_key("--selector-cmd")
            || args.values.contains_key("--evidence")
            || args.values.contains_key("--sarif"))
    {
        return Err("--strict, --require-job, and audit options apply to audit".into());
    }
    let root = args.take("--repo")?;
    let repo = if let Some(m) = args.values.remove("--manifest") {
        Repository::new(Path::new(&root), read(&m)?.lines().map(str::to_owned))?
    } else {
        Repository::git(Path::new(&root))?
    };
    let mut issue = None;
    let mut malformed = Vec::new();
    let capture_ghosts = args.ghosts || args.fail_on_ghosts;
    let runs = if mode == "audit"
        && let Some(path) = args.values.remove("--observations")
    {
        let input = read(&path)?;
        observation_lines(&input)
            .filter_map(|row| match row {
                Ok(run) => Some(run),
                Err(e) => {
                    malformed.push(e);
                    None
                }
            })
            .collect()
    } else {
        let raw = read(&args.take("--trace")?)?;
        let cwd = args.values.remove("--cwd").unwrap_or_else(|| ".".into());
        let capture = trace::import_with_options(
            &repo,
            Path::new(&cwd),
            &raw,
            &trace::ImportOptions {
                allow_nonzero_root: args.allow_nonzero_root,
                capture_ghosts,
            },
        );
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
            println!("{}", runs[0].to_json());
        }
        if let Some(e) = issue {
            eprintln!("unknown: {e}");
            return Ok(2);
        }
        return Ok(0);
    }
    finish_audit(&repo, &runs, malformed, issue, &mut args, None)
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let json = args
        .first()
        .is_some_and(|mode| mode == "audit" || mode == "run")
        && args
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--json");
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
            if json {
                let mut report = Report::default();
                report.errors.push(e);
                println!("{}", report.to_json());
            } else {
                eprintln!("skiptrace: {e}");
            }
            ExitCode::from(2)
        }
    }
}
