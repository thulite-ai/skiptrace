#![forbid(unsafe_code)]
//! Compare tracked inputs witnessed in one job configuration with its CI selector.

mod blind;
mod dorny;
pub mod evidence;
mod html;
mod json;
mod paths;
mod preview;
mod selector;
mod sha256;
mod suggest;
pub mod trace;
mod workflow;

pub use blind::{BlindSpots, DirectoryCoverage, blind_spots};
pub use dorny::{PredicateQuantifier, extract_dorny_filters};
pub use json::{observation_lines, observations, printable};
pub use paths::Repository;
pub use selector::{External, GlobDialect, MatchReason, Rules, Selector};
pub use suggest::{RefusedSuggestion, Suggestion};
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
    /// Reason `--suggest` was suppressed (e.g. incomplete trace or exit-2 error).
    pub suggestion_suppressed: Option<String>,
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
    pub(crate) observed_by_job: BTreeMap<String, BTreeSet<String>>,
    pub(crate) covered_by_job: BTreeMap<String, BTreeSet<String>>,
    pub(crate) ghosts_by_job: BTreeMap<String, BTreeSet<String>>,
    pub(crate) covered_ghosts_by_job: BTreeMap<String, BTreeSet<String>>,
    suggest_requested: bool,
    observation_checked: Vec<BTreeSet<String>>,
}

pub(crate) fn format_path_display(path: &str) -> String {
    if printable(path) == path {
        path.to_owned()
    } else {
        json::quote(path)
    }
}

/// Distinguish file-like ghost paths (with an extension such as `.toml` or `.rs`)
/// from directory/extensionless probes (such as `benches`, `src/bin`, `.cargo`).
pub(crate) fn ghost_subject_kind(path: &str) -> &'static str {
    let base = path.rsplit('/').next().unwrap_or(path);
    if base.chars().skip(1).any(|c| c == '.') {
        "file"
    } else {
        "directory/path"
    }
}

const SUPPRESS_REASON: &str = "incomplete trace or audit error (exit 2): rule suggestions suppressed because partial observations cannot prove 0 misses";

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
            let fmt_map = |m: &BTreeMap<String, Vec<String>>| {
                m.iter()
                    .map(|(job, pats)| format!("{}:{}", json::quote(job), json::array(pats)))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let fmt_refused = |items: &[RefusedSuggestion]| {
                items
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
                    .join(",")
            };
            let additions = fmt_map(&s.additions);
            let refused = fmt_refused(&s.refused);
            let ghost_fields = if s.ghosts_checked {
                format!(
                    ",\"ghosts_still_uncovered\":{},\"ghost_additions\":{{{}}},\"ghost_refused\":[{}]",
                    s.uncovered_ghosts_after,
                    fmt_map(&s.ghost_additions),
                    fmt_refused(&s.ghost_refused),
                )
            } else {
                String::new()
            };
            extra.push_str(&format!(
                ",\"suggestion\":{{\"refused\":[{refused}],\"additions\":{{{additions}}},\"before_misses\":{},\"after_misses\":{},\"additional_tracked_paths\":{},\"collateral_tracked_paths\":{}{ghost_fields}}}",
                s.before_misses,
                s.after_misses,
                s.additional_tracked_paths,
                s.collateral_tracked_paths
            ));
        } else if let Some(reason) = &self.suggestion_suppressed {
            extra.push_str(&format!(
                ",\"suggestion_suppressed\":{}",
                json::quote(reason)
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
        self.text_styled(false)
    }

    /// Render the human-readable report, optionally adding subtle ANSI colors for a TTY.
    pub fn text_styled(&self, color: bool) -> String {
        use std::fmt::Write;
        let (red, yellow, green, dim, bold, reset) = if color {
            (
                "\x1b[1;31m",
                "\x1b[1;33m",
                "\x1b[32m",
                "\x1b[2m",
                "\x1b[1m",
                "\x1b[0m",
            )
        } else {
            ("", "", "", "", "", "")
        };
        let mut out = String::new();
        for w in &self.misses {
            let p = format_path_display(&w.path);
            writeln!(
                out,
                "{red}MISS:{reset} job {j} opened {p}, but changing {p} does not select {j} (revision {}, features {})",
                printable(&w.revision),
                json::array(&w.feature_set),
                j = w.job_id
            )
            .unwrap();
            if self.explain
                && let Some(reason) = &w.reason
            {
                writeln!(out, "{dim}  reason: {}{reset}", reason.summary(&w.job_id)).unwrap();
            }
        }
        for g in &self.ghost_misses {
            let p = format_path_display(&g.path);
            let kind = ghost_subject_kind(&g.path);
            writeln!(
                out,
                "{yellow}GHOST MISS:{reset} job {j} probed {p} (ENOENT); creating this {kind} would NOT trigger job {j}",
                j = g.job_id
            )
            .unwrap();
            if self.explain
                && let Some(reason) = &g.reason
            {
                writeln!(out, "{dim}  reason: {}{reset}", reason.summary(&g.job_id)).unwrap();
            }
        }
        if let Some(diff) = &self.diff {
            for w in &diff.newly_missed {
                writeln!(
                    out,
                    "{red}diff newly missed:{reset} job {} opened {} (was covered by base rules)",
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
                    "{green}diff newly covered:{reset} job {} opened {} (previously missed by base rules)",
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
        if let Some(reason) = &self.suggestion_suppressed {
            writeln!(out, "{yellow}suggestion suppressed:{reset} {reason}").unwrap();
        } else if let Some(s) = &self.suggestion {
            if !s.refused.is_empty() {
                writeln!(out, "{yellow}suggestion refused:{reset}").unwrap();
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
            } else if !s.additions.is_empty() {
                writeln!(out, "{bold}suggested rules:{reset}").unwrap();
                for (job, pats) in &s.additions {
                    writeln!(out, "  {job}:").unwrap();
                    for pat in pats {
                        writeln!(out, "    - '{pat}'").unwrap();
                    }
                }
                if s.ghosts_checked {
                    writeln!(
                        out,
                        "Before: {} misses -> {green}After: {} misses{reset} ({yellow}ghosts still uncovered: {}{reset})",
                        s.before_misses, s.after_misses, s.uncovered_ghosts_after
                    )
                    .unwrap();
                } else {
                    writeln!(
                        out,
                        "Before: {} misses -> {green}After: {} misses{reset}",
                        s.before_misses, s.after_misses
                    )
                    .unwrap();
                }
                writeln!(
                    out,
                    "Additional tracked paths selected: {} ({} collateral)",
                    s.additional_tracked_paths, s.collateral_tracked_paths
                )
                .unwrap();
            }
            if s.ghosts_checked && s.uncovered_ghosts_after > 0 {
                if s.additions.is_empty() && s.refused.is_empty() {
                    writeln!(
                        out,
                        "{yellow}ghosts still uncovered: {}{reset}",
                        s.uncovered_ghosts_after
                    )
                    .unwrap();
                }
                if !s.ghost_additions.is_empty() {
                    writeln!(
                        out,
                        "{bold}optional ghost rules{reset} {dim}(if you also want to cover ENOENT probes){reset}:"
                    )
                    .unwrap();
                    for (job, pats) in &s.ghost_additions {
                        writeln!(out, "  {job}:").unwrap();
                        for pat in pats {
                            writeln!(out, "    - '{pat}'").unwrap();
                        }
                    }
                }
                if !s.ghost_refused.is_empty() {
                    writeln!(out, "{yellow}optional ghost rules refused:{reset}").unwrap();
                    for r in &s.ghost_refused {
                        writeln!(
                            out,
                            "  job {} path {}: {}",
                            r.job_id,
                            format_path_display(&r.path),
                            r.reason
                        )
                        .unwrap();
                    }
                }
            }
        }
        for item in &self.absent {
            match (&item.job_id, &item.feature_set) {
                (None, _) => writeln!(out, "{red}absent:{reset} empty observation set").unwrap(),
                (Some(job), None) => {
                    writeln!(out, "{yellow}absent:{reset} no observation for job {job}").unwrap();
                }
                (Some(job), Some(features)) => writeln!(
                    out,
                    "{yellow}absent:{reset} no observation for job {job} with features {}",
                    json::array(features)
                )
                .unwrap(),
            }
        }
        for item in &self.incomplete {
            writeln!(
                out,
                "{red}incomplete:{reset} job {} at {} (features {})",
                item.job_id,
                printable(&item.revision),
                json::array(&item.feature_set)
            )
            .unwrap();
        }
        for floor in &self.floor_shortfalls {
            match (&floor.job_id, &floor.feature_set) {
                (None, _) => writeln!(
                    out,
                    "{red}evidence:{reset} checked {} paths (minimum {})",
                    floor.checked_paths, floor.min_paths
                )
                .unwrap(),
                (Some(job), None) => writeln!(
                    out,
                    "{red}evidence:{reset} job {job} checked {} paths (minimum {})",
                    floor.checked_paths, floor.min_paths
                )
                .unwrap(),
                (Some(job), Some(features)) => writeln!(
                    out,
                    "{red}evidence:{reset} job {job} with features {} checked {} paths (minimum {})",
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
            writeln!(out, "{red}evidence:{reset} checked 0 paths").unwrap();
        }
        for error in &self.errors {
            writeln!(out, "{red}unknown:{reset} {}", printable(error)).unwrap();
        }
        let summary_tone = match self.exit_code() {
            0 => green,
            1 => red,
            _ => yellow,
        };
        write!(
            out,
            "{summary_tone}checked {} paths, covered {}, misses {}, unknown traces {}, absent {}, incomplete {}",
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
        write!(out, "{reset}").unwrap();
        if let Some(blind) = &self.blind_spots {
            write!(out, "\n\n{}", blind.text_styled(color)).unwrap();
        }
        json::log_safe(&out)
    }

    /// Suppress `--suggest` output whenever the report has exit code 2 (incomplete
    /// trace, inspection error, or strict evidence gap) so partial observations can
    /// never claim `After: 0 misses`.
    pub fn suppress_suggestion_if_incomplete(&mut self) {
        if self.exit_code() == 2 && (self.suggest_requested || self.suggestion.is_some()) {
            self.suggestion = None;
            if self.suggestion_suppressed.is_none() {
                self.suggestion_suppressed = Some(SUPPRESS_REASON.into());
            }
        }
    }

    /// Render a self-contained, script-free HTML audit report with a tracked-file × job
    /// matrix styled in the Thulite Vein aesthetic.
    pub fn to_html(&self, repo: &Repository, rules: Option<&Rules>) -> String {
        html::render_audit(self, repo, rules, None)
    }

    /// Compare saved observations under the base and proposed built-in rules.
    pub fn to_html_with_base(&self, repo: &Repository, rules: &Rules, base: &Rules) -> String {
        html::render_audit(self, repo, Some(rules), Some(base))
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
        self.suppress_suggestion_if_incomplete();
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
        suggest_requested: options.suggest,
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
                    report
                        .observed_by_job
                        .entry(obs.job_id.clone())
                        .or_default()
                        .insert(path.clone());
                    let witness_reason = if options.explain { reason } else { None };
                    if covered {
                        report.covered_paths += 1;
                        report
                            .covered_by_job
                            .entry(obs.job_id.clone())
                            .or_default()
                            .insert(path.clone());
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
            trace::collapse_ghost_prefixes(&mut ghosts);
            for ghost in ghosts {
                match selector.explain(obs, &ghost) {
                    Ok((covered, reason)) => {
                        report.checked_ghost_paths += 1;
                        report
                            .ghosts_by_job
                            .entry(obs.job_id.clone())
                            .or_default()
                            .insert(ghost.clone());
                        if covered {
                            report.covered_ghost_paths += 1;
                            report
                                .covered_ghosts_by_job
                                .entry(obs.job_id.clone())
                                .or_default()
                                .insert(ghost);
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

    if options.suggest {
        if let Some(rules) = selector.as_rules() {
            if report.exit_code() == 2 {
                report.suppress_suggestion_if_incomplete();
            } else if !report.misses.is_empty()
                || (report.check_ghosts && !report.ghost_misses.is_empty())
            {
                report.suggestion = Some(suggest::compute_suggestion(
                    repo,
                    observations,
                    rules,
                    &report.misses,
                    report.check_ghosts,
                    &report.ghost_misses,
                ));
            }
        } else if !report.misses.is_empty()
            || (report.check_ghosts && !report.ghost_misses.is_empty())
        {
            report
                .errors
                .push("--suggest requires --rules, --github-workflow, or --dorny-filters".into());
        }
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

    #[test]
    fn incomplete_trace_suppresses_suggestions_never_claims_zero_misses() {
        let tmp = Temp::new();
        let repo = Repository::new(&tmp.0, ["Cargo.toml".into(), "src/lib.rs".into()]).unwrap();
        let rules = Rules::parse("check:\n  - 'src/**'\n").unwrap();
        let partial = sample("check", &["Cargo.toml", "src/lib.rs"], false);
        let report = audit_with_options(
            &repo,
            &[partial],
            &rules,
            &AuditOptions {
                check_ghosts: false,
                fail_on_ghosts: false,
                explain: true,
                suggest: true,
                base_selector: None,
            },
        );
        assert_eq!(report.exit_code(), 2);
        assert!(report.suggestion.is_none());
        assert!(report.suggestion_suppressed.is_some());
        let text = report.text();
        assert!(text.contains("MISS: job check opened Cargo.toml"), "{text}");
        assert!(text.contains("suggestion suppressed:"), "{text}");
        assert!(!text.contains("After: 0 misses"), "{text}");
        let json = report.to_json();
        assert!(json.contains("\"suggestion_suppressed\":"), "{json}");
        assert!(!json.contains("\"after_misses\":0"), "{json}");
    }

    #[test]
    fn suggest_with_ghosts_reports_uncovered_count_optional_tier_and_dir_wording() {
        let tmp = Temp::new();
        let repo = Repository::new(&tmp.0, ["Cargo.toml".into(), "src/lib.rs".into()]).unwrap();
        let rules = Rules::parse("check:\n  - 'src/**'\n").unwrap();
        let mut obs = sample("check", &["Cargo.toml", "src/lib.rs"], true);
        obs.ghost_paths = vec![
            ".cargo".into(),
            ".cargo/config".into(),
            ".cargo/config.toml".into(),
            "benches".into(),
            "build.rs".into(),
        ];
        let report = audit_with_options(
            &repo,
            &[obs],
            &rules,
            &AuditOptions {
                check_ghosts: true,
                fail_on_ghosts: false,
                explain: false,
                suggest: true,
                base_selector: None,
            },
        );
        assert_eq!(report.exit_code(), 1);
        // `.cargo` collapsed because `.cargo/config` and `.cargo/config.toml` exist.
        assert_eq!(report.ghost_misses.len(), 4);
        let text = report.text();
        assert!(text.contains("MISS: job check opened Cargo.toml"), "{text}");
        assert!(!text.contains("probed .cargo (ENOENT)"), "{text}");
        assert!(
            text.contains(
                "GHOST MISS: job check probed benches (ENOENT); creating this directory/path would NOT trigger job check"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "GHOST MISS: job check probed build.rs (ENOENT); creating this file would NOT trigger job check"
            ),
            "{text}"
        );
        assert!(
            text.contains("Before: 1 misses -> After: 0 misses (ghosts still uncovered: 4)"),
            "{text}"
        );
        assert!(text.contains("optional ghost rules"), "{text}");
        assert!(text.contains("    - '.cargo/**'"), "{text}");
        assert!(text.contains("    - 'build.rs'"), "{text}");
    }
}
