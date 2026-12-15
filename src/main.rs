#![forbid(unsafe_code)]
use filter_audit::{
    External, JobSpec, Observation, Policy, Report, Repository, Result, Rules, Selector, audit,
    observation_lines, trace,
};
use std::{collections::BTreeMap, env, fs, path::Path, process::ExitCode};

const HELP: &str =
    "filter-audit observe --repo DIR --trace FILE --job ID --revision REV [--feature NAME]...
filter-audit audit --repo DIR (--observations JSONL | --trace FILE --job ID --revision REV)
                  (--rules FILE | --selector-cmd EXECUTABLE)
                  [--strict] [--require-job JOB[=FEATURE,...]] [--json]

--manifest FILE    UTF-8 tracked paths, one per line (default: git ls-files -z)
--cwd DIR          initial trace cwd, relative to --repo or absolute (default: repo root)
--feature NAME     feature active during the traced run (repeatable)
--require-job JOB  job that must be observed, or JOB=feat,feat for that feature set
--strict           exit 2 when no path was checked or a required job is absent
Exit 0: checked inputs covered. 1: selector miss. 2: inspection error, incomplete
trace, or strict evidence gap. Exit 2 wins over a miss.
Absent observations, incomplete traces and selector misses are reported apart.
Observations never authorize skipping a job.";

struct Args {
    values: BTreeMap<String, String>,
    features: Vec<String>,
    require: Vec<String>,
    json: bool,
    strict: bool,
}
impl Args {
    fn parse(mut it: impl Iterator<Item = String>) -> Result<Self> {
        let mut a = Self {
            values: BTreeMap::new(),
            features: Vec::new(),
            require: Vec::new(),
            json: false,
            strict: false,
        };
        while let Some(flag) = it.next() {
            if flag == "--json" && !a.json {
                a.json = true;
                continue;
            }
            if flag == "--strict" && !a.strict {
                a.strict = true;
                continue;
            }
            if !matches!(
                flag.as_str(),
                "--repo"
                    | "--trace"
                    | "--job"
                    | "--revision"
                    | "--feature"
                    | "--cwd"
                    | "--manifest"
                    | "--rules"
                    | "--selector-cmd"
                    | "--observations"
                    | "--require-job"
            ) {
                return Err(format!("unexpected argument {flag:?}"));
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
            return Err("--feature requires --trace".into());
        }
        Ok(())
    }
    fn policy(&self) -> Result<Policy> {
        let mut require = Vec::new();
        for raw in &self.require {
            let spec = JobSpec::parse(raw)?;
            if require.contains(&spec) {
                return Err(format!("duplicate --require-job {raw}"));
            }
            require.push(spec);
        }
        Ok(Policy {
            strict: self.strict,
            require,
        })
    }
}
fn read(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}
fn run(mut it: impl Iterator<Item = String>) -> Result<u8> {
    let mode = it.next().ok_or(HELP)?;
    if matches!(mode.as_str(), "--help" | "-h" | "help") {
        println!("{HELP}");
        return Ok(0);
    }
    if !matches!(mode.as_str(), "observe" | "audit") {
        return Err(HELP.into());
    }
    let mut args = Args::parse(it)?;
    if mode == "observe" && (args.strict || !args.require.is_empty()) {
        return Err("--strict and --require-job apply to audit".into());
    }
    let root = args.take("--repo")?;
    let repo = if let Some(m) = args.values.remove("--manifest") {
        Repository::new(Path::new(&root), read(&m)?.lines().map(str::to_owned))?
    } else {
        Repository::git(Path::new(&root))?
    };
    let mut issue = None;
    let mut malformed = Vec::new();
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
        let capture = trace::import(&repo, Path::new(&cwd), &raw);
        issue = capture.error;
        let obs = Observation {
            revision: args.take("--revision")?,
            job_id: args.take("--job")?,
            feature_set: std::mem::take(&mut args.features),
            observed_paths: capture.paths.into_iter().collect(),
            trace_complete: issue.is_none(),
        };
        obs.validate()?;
        vec![obs]
    };
    if mode == "observe" {
        args.done()?;
        println!("{}", runs[0].to_json());
        if let Some(e) = issue {
            eprintln!("unknown: {e}");
            return Ok(2);
        }
        return Ok(0);
    }
    let selector: Box<dyn Selector> = if let Some(path) = args.values.remove("--rules") {
        Box::new(Rules::parse(&read(&path)?)?)
    } else {
        Box::new(External::new(args.take("--selector-cmd")?, repo.root()))
    };
    args.done()?;
    let policy = args.policy()?;
    let mut report = if runs.is_empty() && !malformed.is_empty() {
        Report::default()
    } else {
        audit(&repo, &runs, selector.as_ref())
    };
    report.unknown_traces += malformed.len();
    report.errors.extend(malformed);
    if let Some(e) = issue {
        report.errors.push(e);
    }
    report.apply_policy(&runs, &policy);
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
fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let json =
        args.first().is_some_and(|mode| mode == "audit") && args.iter().any(|arg| arg == "--json");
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
                println!(
                    "{}",
                    Report {
                        errors: vec![e],
                        ..Report::default()
                    }
                    .to_json()
                );
            } else {
                eprintln!("filter-audit: {e}");
            }
            ExitCode::from(2)
        }
    }
}
