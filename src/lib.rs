#![forbid(unsafe_code)]
//! Compare tracked inputs witnessed in one job configuration with its CI selector.

mod blind;
mod dorny;
pub mod evidence;
mod json;
mod paths;
mod selector;
mod sha256;
pub mod trace;
mod workflow;

pub use blind::{BlindSpots, DirectoryCoverage, blind_spots};
pub use dorny::{PredicateQuantifier, extract_dorny_filters};
pub use json::{observation_lines, observations};
pub use paths::Repository;
pub use selector::{External, GlobDialect, MatchReason, Rules, Selector};
pub use workflow::{WorkflowEvent, extract_github_workflow};

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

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
    pub ghost_paths: Vec<String>,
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
            .chain(self.ghost_paths.iter())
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
        if self.ghost_paths.is_empty() {
            format!(
                "{{{},\"observed_paths\":{},\"trace_complete\":{}}}",
                self.fields(),
                json::array(&self.observed_paths),
                self.trace_complete
            )
        } else {
            format!(
                "{{{},\"observed_paths\":{},\"ghost_paths\":{},\"trace_complete\":{}}}",
                self.fields(),
                json::array(&self.observed_paths),
                json::array(&self.ghost_paths),
                self.trace_complete
            )
        }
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
    /// Minimum number of unique tracked paths required per `--require-job`
    /// (or total when `--require-job` is not given).
    pub min_paths: Option<usize>,
}

/// Options controlling extended audit diagnostics.
#[derive(Default)]
pub struct AuditOptions<'a> {
    pub check_ghosts: bool,
    pub fail_on_ghosts: bool,
    pub explain: bool,
    pub suggest: bool,
    pub base_selector: Option<&'a dyn Selector>,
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

/// A required job (or overall audit) checked fewer tracked paths than `--min-paths`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorShortfall {
    pub job_id: Option<String>,
    pub feature_set: Option<Vec<String>>,
    pub checked_paths: usize,
    pub min_paths: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub revision: String,
    pub job_id: String,
    pub feature_set: Vec<String>,
    pub path: String,
    pub reason: Option<MatchReason>,
}

impl Witness {
    pub(crate) fn to_json(&self) -> String {
        if let Some(reason) = &self.reason {
            format!(
                "{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"path\":{},\"reason\":{}}}",
                json::quote(&self.job_id),
                json::quote(&self.revision),
                json::array(&self.feature_set),
                json::quote(&self.path),
                reason.to_json()
            )
        } else {
            format!(
                "{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"path\":{}}}",
                json::quote(&self.job_id),
                json::quote(&self.revision),
                json::array(&self.feature_set),
                json::quote(&self.path)
            )
        }
    }
}

/// A missing file (`ENOENT`) probed inside the repository root that would not
/// trigger the job if created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostWitness {
    pub revision: String,
    pub job_id: String,
    pub feature_set: Vec<String>,
    pub path: String,
    pub reason: Option<MatchReason>,
}

impl GhostWitness {
    pub(crate) fn to_json(&self) -> String {
        if let Some(reason) = &self.reason {
            format!(
                "{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"path\":{},\"reason\":{}}}",
                json::quote(&self.job_id),
                json::quote(&self.revision),
                json::array(&self.feature_set),
                json::quote(&self.path),
                reason.to_json()
            )
        } else {
            format!(
                "{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"path\":{}}}",
                json::quote(&self.job_id),
                json::quote(&self.revision),
                json::array(&self.feature_set),
                json::quote(&self.path)
            )
        }
    }
}

/// Classification of paths when comparing `--base-rules OLD` against `--rules NEW`.
#[derive(Debug, Clone, Default)]
pub struct DiffSummary {
    pub newly_missed: Vec<Witness>,
    pub previously_missed: Vec<Witness>,
    pub newly_covered: Vec<Witness>,
}

/// A missed path that could not be faithfully expressed as a literal rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedSuggestion {
    pub job_id: String,
    pub path: String,
    pub reason: String,
}

/// Replay-verified literal rule additions for witnessed selector misses.
#[derive(Debug, Clone)]
pub struct Suggestion {
    pub additions: BTreeMap<String, Vec<String>>,
    pub before_misses: usize,
    pub after_misses: usize,
    pub additional_tracked_paths: usize,
    pub collateral_tracked_paths: usize,
    pub refused: Vec<RefusedSuggestion>,
}

#[derive(Default, Debug)]
pub struct Report {
    pub checked_paths: usize,
    pub covered_paths: usize,
    pub misses: Vec<Witness>,
    pub checked_ghost_paths: usize,
    pub covered_ghost_paths: usize,
    pub ghost_misses: Vec<GhostWitness>,
    pub check_ghosts: bool,
    pub fail_on_ghosts: bool,
    pub explain: bool,
    pub diff: Option<DiffSummary>,
    pub suggestion: Option<Suggestion>,
    pub unknown_traces: usize,
    pub errors: Vec<String>,
    pub absent: Vec<Absent>,
    pub incomplete: Vec<Incomplete>,
    pub floor_shortfalls: Vec<FloorShortfall>,
    /// Reasons the run is refused as missing evidence (exit 2), apart from
    /// inspection errors and incomplete traces.
    pub evidence_gaps: Vec<String>,
    pub strict: bool,
    /// Repo-wide filter coverage, when requested. It never changes the exit code.
    pub blind_spots: Option<BlindSpots>,
    observation_checked: Vec<BTreeSet<String>>,
}

pub(crate) fn format_path_display(path: &str) -> String {
    if path.chars().any(json::is_unsafe_display) {
        json::quote(path)
    } else {
        path.to_owned()
    }
}

impl Report {
    pub fn exit_code(&self) -> u8 {
        // Inspection failures, incomplete traces and evidence gaps outrank a miss.
        if self.unknown_traces > 0 || !self.errors.is_empty() || !self.evidence_gaps.is_empty() {
            2
        } else if !self.misses.is_empty() || (self.fail_on_ghosts && !self.ghost_misses.is_empty())
        {
            1
        } else {
            0
        }
    }

    pub fn to_json(&self) -> String {
        let witnesses = self
            .misses
            .iter()
            .map(Witness::to_json)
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
        let mut extra = String::new();
        if self.check_ghosts {
            let ghosts = self
                .ghost_misses
                .iter()
                .map(GhostWitness::to_json)
                .collect::<Vec<_>>()
                .join(",");
            extra.push_str(&format!(
                ",\"checked_ghost_paths\":{},\"covered_ghost_paths\":{},\"ghost_misses\":{},\"fail_on_ghosts\":{},\"ghost_counterexamples\":[{}]",
                self.checked_ghost_paths,
                self.covered_ghost_paths,
                self.ghost_misses.len(),
                self.fail_on_ghosts,
                ghosts
            ));
        }
        if let Some(diff) = &self.diff {
            let newly_missed = diff
                .newly_missed
                .iter()
                .map(Witness::to_json)
                .collect::<Vec<_>>()
                .join(",");
            let previously_missed = diff
                .previously_missed
                .iter()
                .map(Witness::to_json)
                .collect::<Vec<_>>()
                .join(",");
            let newly_covered = diff
                .newly_covered
                .iter()
                .map(Witness::to_json)
                .collect::<Vec<_>>()
                .join(",");
            extra.push_str(&format!(
                ",\"diff\":{{\"newly_missed\":[{newly_missed}],\"previously_missed\":[{previously_missed}],\"newly_covered\":[{newly_covered}]}}"
            ));
        }
        if let Some(s) = &self.suggestion {
            let additions = s
                .additions
                .iter()
                .map(|(job, pats)| format!("{}:{}", json::quote(job), json::array(pats)))
                .collect::<Vec<_>>()
                .join(",");
            let refused = s
                .refused
                .iter()
                .map(|r| {
                    format!(
                        "{{\"job_id\":{},\"path\":{},\"reason\":{}}}",
                        json::quote(&r.job_id),
                        json::quote(&r.path),
                        json::quote(&r.reason)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            extra.push_str(&format!(
                ",\"suggestion\":{{\"refused\":[{refused}],\"additions\":{{{additions}}},\"before_misses\":{},\"after_misses\":{},\"additional_tracked_paths\":{},\"collateral_tracked_paths\":{}}}",
                s.before_misses,
                s.after_misses,
                s.additional_tracked_paths,
                s.collateral_tracked_paths
            ));
        }
        if !self.floor_shortfalls.is_empty() {
            let floors = self
                .floor_shortfalls
                .iter()
                .map(|f| {
                    let job = f
                        .job_id
                        .as_ref()
                        .map_or_else(|| String::from("null"), |id| json::quote(id));
                    let features = f
                        .feature_set
                        .as_ref()
                        .map_or_else(|| String::from("null"), json::array);
                    format!(
                        "{{\"job_id\":{job},\"feature_set\":{features},\"checked_paths\":{},\"min_paths\":{}}}",
                        f.checked_paths, f.min_paths
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            extra.push_str(&format!(",\"evidence_floor_shortfalls\":[{floors}]"));
        }
        if let Some(blind) = &self.blind_spots {
            extra.push_str(&format!(",\"blind_spots\":{}", blind.to_json()));
        }
        format!(
            "{{\"checked_paths\":{},\"covered_paths\":{},\"misses\":{},\"unknown_traces\":{},\"absent\":{},\"incomplete\":{},\"strict\":{},\"counterexamples\":[{}],\"absent_observations\":[{}],\"incomplete_traces\":[{}],\"evidence_gaps\":{},\"errors\":{}{extra}}}",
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
            let p = format_path_display(&w.path);
            writeln!(
                out,
                "job {j} opened {p}, but changing {p} does not select {j} (revision {}, features {})",
                w.revision,
                json::array(&w.feature_set),
                j = w.job_id
            )
            .unwrap();
            if self.explain
                && let Some(reason) = &w.reason
            {
                writeln!(out, "  reason: {}", reason.summary(&w.job_id)).unwrap();
            }
        }
        for g in &self.ghost_misses {
            let p = format_path_display(&g.path);
            writeln!(
                out,
                "GHOST MISS: job {j} probed {p} (ENOENT); creating this file would NOT trigger job {j}",
                j = g.job_id
            )
            .unwrap();
            if self.explain
                && let Some(reason) = &g.reason
            {
                writeln!(out, "  reason: {}", reason.summary(&g.job_id)).unwrap();
            }
        }
        if let Some(diff) = &self.diff {
            for w in &diff.newly_missed {
                writeln!(
                    out,
                    "diff newly missed: job {} opened {} (was covered by base rules)",
                    w.job_id,
                    format_path_display(&w.path)
                )
                .unwrap();
            }
            for w in &diff.previously_missed {
                writeln!(
                    out,
                    "diff previously missed: job {} opened {}",
                    w.job_id,
                    format_path_display(&w.path)
                )
                .unwrap();
            }
            for w in &diff.newly_covered {
                writeln!(
                    out,
                    "diff newly covered: job {} opened {} (previously missed by base rules)",
                    w.job_id,
                    format_path_display(&w.path)
                )
                .unwrap();
            }
            writeln!(
                out,
                "diff: newly missed {}, previously missed {}, newly covered {}",
                diff.newly_missed.len(),
                diff.previously_missed.len(),
                diff.newly_covered.len()
            )
            .unwrap();
        }
        if let Some(s) = &self.suggestion {
            if !s.refused.is_empty() {
                writeln!(out, "suggestion refused:").unwrap();
                for r in &s.refused {
                    writeln!(
                        out,
                        "  job {} path {}: {}",
                        r.job_id,
                        format_path_display(&r.path),
                        r.reason
                    )
                    .unwrap();
                }
            } else {
                writeln!(out, "suggested rules:").unwrap();
                for (job, pats) in &s.additions {
                    writeln!(out, "  {job}:").unwrap();
                    for pat in pats {
                        writeln!(out, "    - '{pat}'").unwrap();
                    }
                }
                writeln!(
                    out,
                    "Before: {} misses -> After: {} misses",
                    s.before_misses, s.after_misses
                )
                .unwrap();
                writeln!(
                    out,
                    "Additional tracked paths selected: {} ({} collateral)",
                    s.additional_tracked_paths, s.collateral_tracked_paths
                )
                .unwrap();
            }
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
        for floor in &self.floor_shortfalls {
            match (&floor.job_id, &floor.feature_set) {
                (None, _) => writeln!(
                    out,
                    "evidence: checked {} paths (minimum {})",
                    floor.checked_paths, floor.min_paths
                )
                .unwrap(),
                (Some(job), None) => writeln!(
                    out,
                    "evidence: job {job} checked {} paths (minimum {})",
                    floor.checked_paths, floor.min_paths
                )
                .unwrap(),
                (Some(job), Some(features)) => writeln!(
                    out,
                    "evidence: job {job} with features {} checked {} paths (minimum {})",
                    json::array(features),
                    floor.checked_paths,
                    floor.min_paths
                )
                .unwrap(),
            }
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
        if self.check_ghosts {
            write!(
                out,
                ", ghost checked {}, ghost misses {}",
                self.checked_ghost_paths,
                self.ghost_misses.len()
            )
            .unwrap();
        }
        if let Some(blind) = &self.blind_spots {
            write!(out, "\n\n{}", blind.text()).unwrap();
        }
        out
    }

    /// Notes jobs the policy asked for and did not see. In the strict profile,
    /// a missing job, an evidence-floor shortfall, or a run that checked no path
    /// becomes an evidence gap (exit 2, ahead of any selector miss). It does not
    /// mean a present observation authorizes skipping other work.
    pub fn apply_policy(&mut self, observations: &[Observation], policy: &Policy) {
        self.strict = policy.strict;
        if observations.is_empty() {
            return;
        }
        for spec in &policy.require {
            let matching: Vec<usize> = observations
                .iter()
                .enumerate()
                .filter_map(|(i, obs)| spec.matches(obs).then_some(i))
                .collect();
            if matching.is_empty() {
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
                continue;
            }
            if let Some(min_paths) = policy.min_paths {
                let mut unique = BTreeSet::new();
                for idx in matching {
                    if let Some(paths) = self.observation_checked.get(idx) {
                        for p in paths {
                            unique.insert(p.as_str());
                        }
                    }
                }
                if unique.len() < min_paths {
                    self.floor_shortfalls.push(FloorShortfall {
                        job_id: Some(spec.job_id.clone()),
                        feature_set: spec.feature_set.clone(),
                        checked_paths: unique.len(),
                        min_paths,
                    });
                    if policy.strict {
                        let gap = match &spec.feature_set {
                            None => format!(
                                "job {} checked {} paths, below --min-paths {}",
                                spec.job_id,
                                unique.len(),
                                min_paths
                            ),
                            Some(features) => format!(
                                "job {} features {} checked {} paths, below --min-paths {}",
                                spec.job_id,
                                json::array(features),
                                unique.len(),
                                min_paths
                            ),
                        };
                        self.evidence_gaps.push(gap);
                    }
                }
            }
        }
        if policy.require.is_empty()
            && let Some(min_paths) = policy.min_paths
            && self.checked_paths < min_paths
            && self.unknown_traces == 0
            && self.errors.is_empty()
        {
            self.floor_shortfalls.push(FloorShortfall {
                job_id: None,
                feature_set: None,
                checked_paths: self.checked_paths,
                min_paths,
            });
            if policy.strict {
                self.evidence_gaps.push(format!(
                    "checked {} paths, below --min-paths {}",
                    self.checked_paths, min_paths
                ));
            }
        } else if policy.strict
            && policy.min_paths.is_none()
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
    audit_with_options(repo, observations, selector, &AuditOptions::default())
}

/// Extended audit supporting `--explain`, `--suggest`, `--ghosts` / `--fail-on-ghosts`,
/// and `--base-rules` comparison mode.
pub fn audit_with_options(
    repo: &Repository,
    observations: &[Observation],
    selector: &dyn Selector,
    options: &AuditOptions<'_>,
) -> Report {
    let check_ghosts = options.check_ghosts || options.fail_on_ghosts;
    let mut report = Report {
        check_ghosts,
        fail_on_ghosts: options.fail_on_ghosts,
        explain: options.explain,
        diff: options.base_selector.map(|_| DiffSummary::default()),
        ..Report::default()
    };
    if observations.is_empty() {
        report.absent.push(Absent {
            job_id: None,
            feature_set: None,
        });
        report.evidence_gaps.push("empty observation set".into());
    }
    for obs in observations {
        let mut checked_for_obs = BTreeSet::new();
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
            report.observation_checked.push(checked_for_obs);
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
            match selector.explain(obs, &path) {
                Ok((covered, reason)) => {
                    report.checked_paths += 1;
                    checked_for_obs.insert(path.clone());
                    let witness_reason = if options.explain { reason } else { None };
                    if covered {
                        report.covered_paths += 1;
                    } else {
                        report.misses.push(Witness {
                            revision: obs.revision.clone(),
                            job_id: obs.job_id.clone(),
                            feature_set: obs.feature_set.clone(),
                            path: path.clone(),
                            reason: witness_reason.clone(),
                        });
                    }
                    if let Some(base) = options.base_selector {
                        match base.selects(obs, &path) {
                            Ok(base_covered) => {
                                if let Some(diff) = report.diff.as_mut() {
                                    let entry = Witness {
                                        revision: obs.revision.clone(),
                                        job_id: obs.job_id.clone(),
                                        feature_set: obs.feature_set.clone(),
                                        path,
                                        reason: witness_reason,
                                    };
                                    match (base_covered, covered) {
                                        (true, false) => diff.newly_missed.push(entry),
                                        (false, false) => diff.previously_missed.push(entry),
                                        (false, true) => diff.newly_covered.push(entry),
                                        (true, true) => (),
                                    }
                                }
                            }
                            Err(e) => {
                                unknown = true;
                                report.errors.push(format!("base selector: {e}"));
                            }
                        }
                    }
                }
                Err(e) => {
                    unknown = true;
                    report.errors.push(e);
                }
            }
        }
        if check_ghosts {
            let mut ghosts = BTreeSet::new();
            for raw_ghost in &obs.ghost_paths {
                if repo.is_tracked(raw_ghost)
                    || raw_ghost == ".git"
                    || raw_ghost.starts_with(".git/")
                {
                    continue;
                }
                if let Some(norm) = repo.resolve_ghost(Path::new(raw_ghost)) {
                    ghosts.insert(norm);
                }
            }
            for ghost in ghosts {
                match selector.explain(obs, &ghost) {
                    Ok((covered, reason)) => {
                        report.checked_ghost_paths += 1;
                        if covered {
                            report.covered_ghost_paths += 1;
                        } else {
                            report.ghost_misses.push(GhostWitness {
                                revision: obs.revision.clone(),
                                job_id: obs.job_id.clone(),
                                feature_set: obs.feature_set.clone(),
                                path: ghost,
                                reason: if options.explain { reason } else { None },
                            });
                        }
                    }
                    Err(e) => {
                        unknown = true;
                        report.errors.push(e);
                    }
                }
            }
        }
        report.observation_checked.push(checked_for_obs);
        report.unknown_traces += usize::from(unknown);
    }

    if options.suggest && !report.misses.is_empty() {
        if let Some(rules) = selector.as_rules() {
            report.suggestion = Some(compute_suggestion(
                repo,
                observations,
                rules,
                &report.misses,
            ));
        } else {
            report
                .errors
                .push("--suggest requires --rules, --github-workflow, or --dorny-filters".into());
        }
    }

    report
}

fn compute_suggestion(
    repo: &Repository,
    observations: &[Observation],
    rules: &Rules,
    misses: &[Witness],
) -> Suggestion {
    let before_misses = misses.len();
    let mut missed_by_job: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for w in misses {
        missed_by_job
            .entry(w.job_id.clone())
            .or_default()
            .insert(w.path.clone());
    }

    let mut additions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut refused = Vec::new();
    for (job, paths) in &missed_by_job {
        for path in paths {
            let pattern = if rules.is_sealed(job) {
                Err("every pattern of this filter must match (predicate-quantifier 'every'), so adding one narrows it".into())
            } else {
                rules.literal_pattern(path)
            };
            match pattern {
                Ok(pattern) => {
                    additions.entry(job.clone()).or_default().push(pattern);
                }
                Err(reason) => {
                    refused.push(RefusedSuggestion {
                        job_id: job.clone(),
                        path: path.clone(),
                        reason,
                    });
                }
            }
        }
    }

    if !refused.is_empty() {
        return Suggestion {
            additions: BTreeMap::new(),
            before_misses,
            after_misses: before_misses,
            additional_tracked_paths: 0,
            collateral_tracked_paths: 0,
            refused,
        };
    }

    let patched = match rules.with_appended_rules(&additions) {
        Ok(patched) => patched,
        Err(reason) => {
            return Suggestion {
                additions: BTreeMap::new(),
                before_misses,
                after_misses: before_misses,
                additional_tracked_paths: 0,
                collateral_tracked_paths: 0,
                refused: vec![RefusedSuggestion {
                    job_id: String::from("*"),
                    path: String::from("*"),
                    reason,
                }],
            };
        }
    };

    // Replay against all observations to prove misses drop to zero.
    let replayed = audit(repo, observations, &patched);
    let after_misses = replayed.misses.len();
    if after_misses > 0 {
        let mut residual = Vec::new();
        for w in replayed.misses {
            residual.push(RefusedSuggestion {
                job_id: w.job_id,
                path: w.path,
                reason: "replayed literal suggestion did not cover path".into(),
            });
        }
        return Suggestion {
            additions: BTreeMap::new(),
            before_misses,
            after_misses,
            additional_tracked_paths: 0,
            collateral_tracked_paths: 0,
            refused: residual,
        };
    }

    // Replay against the entire tracked manifest to measure exact blast radius.
    let mut additional_tracked_paths = 0;
    let mut collateral_tracked_paths = 0;
    for (job, missed_set) in &missed_by_job {
        for tracked_path in repo.tracked_paths() {
            let before_sel = rules.explain_job(job, tracked_path).0;
            let after_sel = patched.explain_job(job, tracked_path).0;
            if !before_sel && after_sel {
                additional_tracked_paths += 1;
                if !missed_set.contains(tracked_path) {
                    collateral_tracked_paths += 1;
                }
            }
        }
    }

    if collateral_tracked_paths > 0 {
        return Suggestion {
            additions: BTreeMap::new(),
            before_misses,
            after_misses: before_misses,
            additional_tracked_paths,
            collateral_tracked_paths,
            refused: vec![RefusedSuggestion {
                job_id: String::from("*"),
                path: String::from("*"),
                reason: format!(
                    "literal suggestion unexpectedly selected {collateral_tracked_paths} collateral tracked path(s)"
                ),
            }],
        };
    }

    Suggestion {
        additions,
        before_misses,
        after_misses,
        additional_tracked_paths,
        collateral_tracked_paths,
        refused: Vec::new(),
    }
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
                "skiptrace-lib-{}-{}",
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
            ghost_paths: Vec::new(),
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
                min_paths: None,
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
                min_paths: None,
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
    fn min_paths_enforces_per_required_job_evidence_floor() {
        let docs = sample("docs", &["assets/index"], true);
        let empty_pkg = sample("package", &[], true);
        let spec = JobSpec::parse("package").unwrap();
        let report = run(
            &[docs, empty_pkg],
            &Yes,
            &Policy {
                strict: true,
                require: vec![spec],
                min_paths: Some(1),
            },
        );
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.checked_paths, 1);
        assert_eq!(report.floor_shortfalls.len(), 1);
        assert!(
            report
                .text()
                .contains("evidence: job package checked 0 paths (minimum 1)")
        );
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
                min_paths: None,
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
                min_paths: None,
            },
        );
        assert_eq!(report.exit_code(), 2);
        assert!(report.text().contains("with features [\"print\"]"));
        assert!(report.misses.is_empty());
    }

    #[test]
    fn explain_suggest_and_base_rules_diff_work_together() {
        let tmp = Temp::new();
        let repo = Repository::new(
            &tmp.0,
            [
                "src/lib.rs".into(),
                "assets/menu.font".into(),
                "assets/other.font".into(),
                "docs/readme.md".into(),
            ],
        )
        .unwrap();
        let base_rules = Rules::parse("package:\n  - 'src/**'\n  - 'assets/menu.font'\n").unwrap();
        let new_rules = Rules::parse("package:\n  - 'src/**'\n  - 'docs/**'\n").unwrap();
        let obs = sample(
            "package",
            &[
                "src/lib.rs",
                "assets/menu.font",
                "assets/other.font",
                "docs/readme.md",
            ],
            true,
        );
        let report = audit_with_options(
            &repo,
            &[obs],
            &new_rules,
            &AuditOptions {
                check_ghosts: false,
                fail_on_ghosts: false,
                explain: true,
                suggest: true,
                base_selector: Some(&base_rules),
            },
        );
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.misses.len(), 2);
        let diff = report.diff.as_ref().unwrap();
        assert_eq!(diff.newly_missed.len(), 1);
        assert_eq!(diff.newly_missed[0].path, "assets/menu.font");
        assert_eq!(diff.previously_missed.len(), 1);
        assert_eq!(diff.previously_missed[0].path, "assets/other.font");
        assert_eq!(diff.newly_covered.len(), 1);
        assert_eq!(diff.newly_covered[0].path, "docs/readme.md");

        let suggestion = report.suggestion.as_ref().unwrap();
        assert!(suggestion.refused.is_empty());
        assert_eq!(suggestion.before_misses, 2);
        assert_eq!(suggestion.after_misses, 0);
        assert_eq!(suggestion.additional_tracked_paths, 2);
        assert_eq!(suggestion.collateral_tracked_paths, 0);

        let text = report.text();
        assert!(text.contains("Before: 2 misses -> After: 0 misses"));
        assert!(text.contains("Additional tracked paths selected: 2 (0 collateral)"));
        assert!(text.contains("diff newly missed: job package opened assets/menu.font"));
        assert!(text.contains("diff newly covered: job package opened docs/readme.md"));
    }

    #[test]
    fn ghost_misses_stay_separate_unless_fail_on_ghosts() {
        let tmp = Temp::new();
        let repo = Repository::new(&tmp.0, ["src/lib.rs".into()]).unwrap();
        let rules = Rules::parse("build:\n  - 'src/**'\n").unwrap();
        let mut obs = sample("build", &["src/lib.rs"], true);
        obs.ghost_paths = vec![".cargo/config.toml".into()];

        let report = audit_with_options(
            &repo,
            std::slice::from_ref(&obs),
            &rules,
            &AuditOptions {
                check_ghosts: true,
                fail_on_ghosts: false,
                explain: true,
                suggest: false,
                base_selector: None,
            },
        );
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.misses.len(), 0);
        assert_eq!(report.ghost_misses.len(), 1);
        assert!(report.text().contains(
            "GHOST MISS: job build probed .cargo/config.toml (ENOENT); creating this file would NOT trigger job build"
        ));

        let strict_ghosts = audit_with_options(
            &repo,
            &[obs],
            &rules,
            &AuditOptions {
                check_ghosts: true,
                fail_on_ghosts: true,
                explain: false,
                suggest: false,
                base_selector: None,
            },
        );
        assert_eq!(strict_ghosts.exit_code(), 1);
    }
}
