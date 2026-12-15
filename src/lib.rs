#![forbid(unsafe_code)]
//! Compare tracked inputs witnessed in one job configuration with its CI selector.

mod json;
mod paths;
mod selector;
pub mod trace;

pub use json::{observation_lines, observations};
pub use paths::Repository;
pub use selector::{External, Rules, Selector};
use std::{collections::BTreeSet, path::Path};

pub type Result<T> = std::result::Result<T, String>;

pub(crate) fn valid_job(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[derive(Debug, Clone)]
pub struct Observation {
    pub revision: String,
    pub job_id: String,
    pub feature_set: Vec<String>,
    pub observed_paths: Vec<String>,
    pub trace_complete: bool,
}

impl Observation {
    pub fn validate(&self) -> Result<()> {
        if self.revision.trim().is_empty()
            || self.revision.chars().any(char::is_control)
            || !valid_job(&self.job_id)
        {
            return Err("invalid revision or job ID".into());
        }
        if self
            .observed_paths
            .iter()
            .any(|p| p.is_empty() || p.contains('\0'))
        {
            return Err("empty path or embedded NUL".into());
        }
        Ok(())
    }

    fn fields(&self) -> String {
        format!(
            "\"revision\":{},\"job_id\":{},\"feature_set\":{}",
            json::quote(&self.revision),
            json::quote(&self.job_id),
            json::array(&self.feature_set)
        )
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{{},\"observed_paths\":{},\"trace_complete\":{}}}",
            self.fields(),
            json::array(&self.observed_paths),
            self.trace_complete
        )
    }
}

/// A job that must show up in the observations. `feature_set` of `None` accepts
/// any features; `Some` must match as a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub job_id: String,
    pub feature_set: Option<Vec<String>>,
}

impl JobSpec {
    pub fn parse(text: &str) -> Result<Self> {
        let (job, feature_set) = match text.split_once('=') {
            Some((job, rest)) => {
                let mut features = Vec::new();
                if !rest.is_empty() {
                    for feature in rest.split(',') {
                        if !valid_job(feature) {
                            return Err(format!("invalid feature in --require-job {text}"));
                        }
                        if features.iter().any(|seen: &String| seen == feature) {
                            return Err(format!("repeated feature in --require-job {text}"));
                        }
                        features.push(feature.to_owned());
                    }
                }
                (job, Some(features))
            }
            None => (text, None),
        };
        if !valid_job(job) {
            return Err(format!("invalid job in --require-job {text}"));
        }
        Ok(Self {
            job_id: job.to_owned(),
            feature_set,
        })
    }

    fn matches(&self, obs: &Observation) -> bool {
        self.job_id == obs.job_id
            && self
                .feature_set
                .as_ref()
                .is_none_or(|want| same_features(want, &obs.feature_set))
    }
}

fn same_features(want: &[String], got: &[String]) -> bool {
    let left: BTreeSet<&str> = want.iter().map(String::as_str).collect();
    let right: BTreeSet<&str> = got.iter().map(String::as_str).collect();
    left == right
}

/// What a strict run additionally refuses. Observations still never authorize
/// skipping a job; this only rejects missing evidence.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub strict: bool,
    pub require: Vec<JobSpec>,
}

/// No observation for an expected job, or no observations at all.
/// `job_id: None` is an empty observation set. `feature_set: None` means any
/// feature set was required; `Some` is the exact set that was missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absent {
    pub job_id: Option<String>,
    pub feature_set: Option<Vec<String>>,
}

/// A capture whose `trace_complete` flag is false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incomplete {
    pub revision: String,
    pub job_id: String,
    pub feature_set: Vec<String>,
}

#[derive(Default, Debug)]
pub struct Report {
    pub checked_paths: usize,
    pub covered_paths: usize,
    pub misses: Vec<Witness>,
    pub unknown_traces: usize,
    pub errors: Vec<String>,
    pub absent: Vec<Absent>,
    pub incomplete: Vec<Incomplete>,
    /// Reasons the run is refused as missing evidence (exit 2), apart from
    /// inspection errors and incomplete traces.
    pub evidence_gaps: Vec<String>,
    pub strict: bool,
}

#[derive(Debug)]
pub struct Witness {
    pub revision: String,
    pub job_id: String,
    pub feature_set: Vec<String>,
    pub path: String,
}

impl Report {
    pub fn exit_code(&self) -> u8 {
        // Inspection failures, incomplete traces and evidence gaps outrank a miss.
        if self.unknown_traces > 0 || !self.errors.is_empty() || !self.evidence_gaps.is_empty() {
            2
        } else {
            u8::from(!self.misses.is_empty())
        }
    }
    pub fn to_json(&self) -> String {
        let witnesses = self
            .misses
            .iter()
            .map(|w| {
                format!(
                    "{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"path\":{}}}",
                    json::quote(&w.job_id),
                    json::quote(&w.revision),
                    json::array(&w.feature_set),
                    json::quote(&w.path)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let absent = self
            .absent
            .iter()
            .map(|item| {
                let job = item
                    .job_id
                    .as_ref()
                    .map_or_else(|| String::from("null"), |id| json::quote(id));
                let features = item
                    .feature_set
                    .as_ref()
                    .map_or_else(|| String::from("null"), json::array);
                format!("{{\"job_id\":{job},\"feature_set\":{features}}}")
            })
            .collect::<Vec<_>>()
            .join(",");
        let incomplete = self
            .incomplete
            .iter()
            .map(|item| {
                format!(
                    "{{\"job_id\":{},\"revision\":{},\"feature_set\":{}}}",
                    json::quote(&item.job_id),
                    json::quote(&item.revision),
                    json::array(&item.feature_set)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"checked_paths\":{},\"covered_paths\":{},\"misses\":{},\"unknown_traces\":{},\"absent\":{},\"incomplete\":{},\"strict\":{},\"counterexamples\":[{}],\"absent_observations\":[{}],\"incomplete_traces\":[{}],\"evidence_gaps\":{},\"errors\":{}}}",
            self.checked_paths,
            self.covered_paths,
            self.misses.len(),
            self.unknown_traces,
            self.absent.len(),
            self.incomplete.len(),
            self.strict,
            witnesses,
            absent,
            incomplete,
            json::array(&self.evidence_gaps),
            json::array(&self.errors)
        )
    }
    pub fn text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for w in &self.misses {
            let p = if w.path.chars().any(char::is_control) {
                json::quote(&w.path)
            } else {
                w.path.clone()
            };
            writeln!(out,"job {j} opened {p}, but changing {p} does not select {j} (revision {}, features {})",w.revision,json::array(&w.feature_set),j=w.job_id).unwrap();
        }
        for item in &self.absent {
            match (&item.job_id, &item.feature_set) {
                (None, _) => writeln!(out, "absent: empty observation set").unwrap(),
                (Some(job), None) => {
                    writeln!(out, "absent: no observation for job {job}").unwrap();
                }
                (Some(job), Some(features)) => writeln!(
                    out,
                    "absent: no observation for job {job} with features {}",
                    json::array(features)
                )
                .unwrap(),
            }
        }
        for item in &self.incomplete {
            writeln!(
                out,
                "incomplete: job {} at {} (features {})",
                item.job_id,
                item.revision,
                json::array(&item.feature_set)
            )
            .unwrap();
        }
        if self
            .evidence_gaps
            .iter()
            .any(|gap| gap == "checked 0 paths")
        {
            writeln!(out, "evidence: checked 0 paths").unwrap();
        }
        for error in &self.errors {
            writeln!(out, "unknown: {error}").unwrap();
        }
        write!(
            out,
            "checked {} paths, covered {}, misses {}, unknown traces {}, absent {}, incomplete {}",
            self.checked_paths,
            self.covered_paths,
            self.misses.len(),
            self.unknown_traces,
            self.absent.len(),
            self.incomplete.len()
        )
        .unwrap();
        out
    }

    /// Notes jobs the policy asked for and did not see. In the strict profile,
    /// a missing job or a run that checked no path becomes an evidence gap.
    /// That gap is exit 2, ahead of any selector miss. It does not mean a
    /// present observation authorizes skipping other work.
    pub fn apply_policy(&mut self, observations: &[Observation], policy: &Policy) {
        self.strict = policy.strict;
        if observations.is_empty() {
            return;
        }
        for spec in &policy.require {
            if observations.iter().any(|obs| spec.matches(obs)) {
                continue;
            }
            self.absent.push(Absent {
                job_id: Some(spec.job_id.clone()),
                feature_set: spec.feature_set.clone(),
            });
            if policy.strict {
                let gap = match &spec.feature_set {
                    None => format!("absent job {}", spec.job_id),
                    Some(features) => format!(
                        "absent job {} features {}",
                        spec.job_id,
                        json::array(features)
                    ),
                };
                self.evidence_gaps.push(gap);
            }
        }
        if policy.strict
            && self.checked_paths == 0
            && self.unknown_traces == 0
            && self.errors.is_empty()
        {
            self.evidence_gaps.push("checked 0 paths".into());
        }
    }
}

/// Counts unique tracked paths per observation. An inspection failure takes priority
/// over misses; witnesses that could be checked remain in the report.
pub fn audit(repo: &Repository, observations: &[Observation], selector: &dyn Selector) -> Report {
    let mut report = Report::default();
    if observations.is_empty() {
        report.absent.push(Absent {
            job_id: None,
            feature_set: None,
        });
        report.evidence_gaps.push("empty observation set".into());
    }
    for obs in observations {
        let mut unknown = !obs.trace_complete;
        if unknown {
            report.incomplete.push(Incomplete {
                revision: obs.revision.clone(),
                job_id: obs.job_id.clone(),
                feature_set: obs.feature_set.clone(),
            });
            report.errors.push(format!(
                "{} at {}: incomplete trace",
                obs.job_id, obs.revision
            ));
        }
        if let Err(e) = obs.validate() {
            report.errors.push(e);
            report.unknown_traces += 1;
            continue;
        }
        let mut paths = BTreeSet::new();
        for name in &obs.observed_paths {
            // Canonical records already distinguish link metadata from target reads.
            if repo.is_tracked(name) {
                paths.insert(name.to_owned());
                continue;
            }
            if let Err(e) = repo.resolve(Path::new(name), true, &mut paths) {
                report.errors.push(e);
                unknown = true;
            }
        }
        for path in paths {
            match selector.selects(obs, &path) {
                Ok(covered) => {
                    report.checked_paths += 1;
                    if covered {
                        report.covered_paths += 1;
                    } else {
                        report.misses.push(Witness {
                            revision: obs.revision.clone(),
                            job_id: obs.job_id.clone(),
                            feature_set: obs.feature_set.clone(),
                            path,
                        });
                    }
                }
                Err(e) => {
                    unknown = true;
                    report.errors.push(e);
                }
            }
        }
        report.unknown_traces += usize::from(unknown);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "filter-audit-lib-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    struct Yes;
    impl Selector for Yes {
        fn selects(&self, _: &Observation, _: &str) -> Result<bool> {
            Ok(true)
        }
    }
    struct No;
    impl Selector for No {
        fn selects(&self, _: &Observation, _: &str) -> Result<bool> {
            Ok(false)
        }
    }

    fn sample(job: &str, paths: &[&str], complete: bool) -> Observation {
        Observation {
            revision: "rev".into(),
            job_id: job.into(),
            feature_set: Vec::new(),
            observed_paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            trace_complete: complete,
        }
    }

    fn run(observations: &[Observation], selector: &dyn Selector, policy: &Policy) -> Report {
        let tmp = Temp::new();
        let repo = Repository::new(&tmp.0, ["assets/index".into()]).unwrap();
        let mut report = audit(&repo, observations, selector);
        report.apply_policy(observations, policy);
        report
    }

    #[test]
    fn empty_set_is_absent_not_a_miss() {
        for strict in [false, true] {
            let report = run(
                &[],
                &Yes,
                &Policy {
                    strict,
                    ..Policy::default()
                },
            );
            assert_eq!(report.exit_code(), 2);
            assert!(report.misses.is_empty());
            assert!(report.incomplete.is_empty());
            assert_eq!(report.absent.len(), 1);
            assert!(report.absent[0].job_id.is_none());
            assert!(
                report
                    .evidence_gaps
                    .iter()
                    .any(|gap| gap == "empty observation set")
            );
            let text = report.text();
            assert!(text.contains("absent: empty observation set"));
            assert!(!text.contains("opened"));
            assert!(report.to_json().contains(r#""misses":0"#));
        }
    }

    #[test]
    fn strict_refuses_a_missing_job_and_zero_checked_paths() {
        let covered = sample("docs", &["assets/index"], true);
        let spec = JobSpec::parse("package").unwrap();
        let default = run(
            std::slice::from_ref(&covered),
            &Yes,
            &Policy {
                strict: false,
                require: vec![spec.clone()],
            },
        );
        assert_eq!(default.exit_code(), 0);
        assert_eq!(default.checked_paths, 1);
        assert!(default.evidence_gaps.is_empty());
        assert!(
            default
                .text()
                .contains("absent: no observation for job package")
        );

        let strict = run(
            &[covered],
            &Yes,
            &Policy {
                strict: true,
                require: vec![spec],
            },
        );
        assert_eq!(strict.exit_code(), 2);
        assert!(strict.misses.is_empty());
        assert!(
            strict
                .evidence_gaps
                .iter()
                .any(|gap| gap == "absent job package")
        );

        let quiet = sample("package", &[], true);
        let open = run(std::slice::from_ref(&quiet), &Yes, &Policy::default());
        assert_eq!(open.exit_code(), 0);
        assert_eq!(open.checked_paths, 0);
        assert!(open.absent.is_empty());

        let closed = run(
            &[quiet],
            &Yes,
            &Policy {
                strict: true,
                ..Policy::default()
            },
        );
        assert_eq!(closed.exit_code(), 2);
        assert!(closed.misses.is_empty());
        assert!(closed.incomplete.is_empty());
        assert!(closed.text().contains("evidence: checked 0 paths"));
    }

    #[test]
    fn incomplete_trace_stays_distinct_from_a_genuine_miss() {
        let miss = sample("package", &["assets/index"], true);
        for strict in [false, true] {
            let report = run(
                std::slice::from_ref(&miss),
                &No,
                &Policy {
                    strict,
                    ..Policy::default()
                },
            );
            assert_eq!(report.exit_code(), 1, "strict={strict}");
            assert_eq!(report.misses.len(), 1);
            assert!(report.incomplete.is_empty());
            assert!(report.absent.is_empty());
            assert!(report.evidence_gaps.is_empty());
            assert!(report.text().contains("does not select package"));
        }

        let partial = sample("package", &["assets/index"], false);
        let report = run(
            &[partial],
            &No,
            &Policy {
                strict: true,
                ..Policy::default()
            },
        );
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.incomplete.len(), 1);
        assert_eq!(report.misses.len(), 1);
        let text = report.text();
        assert!(text.contains("incomplete: job package at rev"));
        assert!(text.contains("does not select package"));
        assert!(!text.contains("absent:"));
    }

    #[test]
    fn required_feature_set_is_exact_and_order_free() {
        assert!(JobSpec::parse("").is_err());
        assert!(JobSpec::parse("bad job").is_err());
        assert!(JobSpec::parse("package=print,print").is_err());
        assert!(JobSpec::parse("docs").unwrap().feature_set.is_none());
        assert!(
            JobSpec::parse("docs=")
                .unwrap()
                .feature_set
                .unwrap()
                .is_empty()
        );

        let mut seen = sample("package", &["assets/index"], true);
        seen.feature_set = vec!["pdf".into(), "print".into()];
        let same = JobSpec::parse("package=print,pdf").unwrap();
        let report = run(
            std::slice::from_ref(&seen),
            &Yes,
            &Policy {
                strict: true,
                require: vec![same],
            },
        );
        assert_eq!(report.exit_code(), 0, "{}", report.text());
        assert!(report.absent.is_empty());

        let other = JobSpec::parse("package=print").unwrap();
        let report = run(
            &[seen],
            &Yes,
            &Policy {
                strict: true,
                require: vec![other],
            },
        );
        assert_eq!(report.exit_code(), 2);
        assert!(report.text().contains("with features [\"print\"]"));
        assert!(report.misses.is_empty());
    }
}
