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

#[derive(Default, Debug)]
pub struct Report {
    pub checked_paths: usize,
    pub covered_paths: usize,
    pub misses: Vec<Witness>,
    pub unknown_traces: usize,
    pub errors: Vec<String>,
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
        if self.unknown_traces > 0 || !self.errors.is_empty() {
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
        format!(
            "{{\"checked_paths\":{},\"covered_paths\":{},\"misses\":{},\"unknown_traces\":{},\"counterexamples\":[{}],\"errors\":{}}}",
            self.checked_paths,
            self.covered_paths,
            self.misses.len(),
            self.unknown_traces,
            witnesses,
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
        for error in &self.errors {
            writeln!(out, "unknown: {error}").unwrap();
        }
        write!(
            out,
            "checked {} paths, covered {}, misses {}, unknown traces {}",
            self.checked_paths,
            self.covered_paths,
            self.misses.len(),
            self.unknown_traces
        )
        .unwrap();
        out
    }
}

/// Counts unique tracked paths per observation. An inspection failure takes priority
/// over misses; witnesses that could be checked remain in the report.
pub fn audit(repo: &Repository, observations: &[Observation], selector: &dyn Selector) -> Report {
    let mut report = Report::default();
    if observations.is_empty() {
        report.errors.push("empty observation set".into());
    }
    for obs in observations {
        let mut unknown = !obs.trace_complete;
        if unknown {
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
