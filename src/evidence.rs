//! Machine-readable evidence (`thulite-evidence-v1`) and SARIF 2.1.0 emitters.

use crate::html::plural;
use crate::{BlindSpots, GhostWitness, Report, Witness, ghost_subject_kind, json, sha256};

/// One input or output bound to a receipt by digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subject {
    role: String,
    name: String,
    sha256: String,
}

impl Subject {
    /// Digest `contents` under a role such as `rules` and a name such as its path.
    pub fn new(role: &str, name: &str, contents: &[u8]) -> Self {
        Self {
            role: role.to_owned(),
            name: name.to_owned(),
            sha256: sha256::hex_digest(contents),
        }
    }
}

/// Auxiliary execution metadata included in `thulite-evidence-v1` artifacts.
#[derive(Debug, Clone, Default)]
pub struct EvidenceMeta {
    /// Operation name; an empty value means `audit`.
    pub command: String,
    pub subjects: Vec<Subject>,
    pub strace_version: Option<String>,
    pub selector_kind: Option<String>,
    pub glob_dialect: Option<String>,
}

impl EvidenceMeta {
    fn details(&self) -> Vec<String> {
        [
            ("strace_version", &self.strace_version),
            ("selector_kind", &self.selector_kind),
            ("glob_dialect", &self.glob_dialect),
        ]
        .into_iter()
        .filter_map(|(key, value)| Some(format!("\"{key}\":{}", json::quote(value.as_ref()?))))
        .collect()
    }
}

const UNSIGNED: &str =
    "does_not_authenticate_the_producer_this_envelope_is_unsigned_unless_wrapped";
const NO_SKIP: &str = "does_not_authorize_skipping_jobs";

/// The eleven top-level keys of `thulite-evidence-v1`, in order.
fn envelope(
    meta: &EvidenceMeta,
    outcome: &str,
    complete: bool,
    exit_code: u8,
    claims: &[String],
    non_claims: &[&str],
    details: &[String],
) -> String {
    let command = if meta.command.is_empty() {
        "audit"
    } else {
        &meta.command
    };
    let mut subjects = meta.subjects.clone();
    subjects.sort();
    subjects.dedup();
    let subjects = subjects
        .iter()
        .map(|s| {
            format!(
                "{{\"role\":{},\"name\":{},\"sha256\":{}}}",
                json::quote(&s.role),
                json::quote(&s.name),
                json::quote(&s.sha256)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let non_claims = non_claims
        .iter()
        .map(|s| json::quote(s))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"schema\":\"thulite-evidence-v1\",\"tool\":\"skiptrace\",\"tool_version\":{},\"command\":{},\"outcome\":{},\"complete\":{complete},\"exit_code\":{exit_code},\"subjects\":[{subjects}],\"claims\":{},\"non_claims\":[{non_claims}],\"details\":{{{}}}}}",
        json::quote(env!("CARGO_PKG_VERSION")),
        json::quote(command),
        json::quote(outcome),
        json::array(claims),
        details.join(",")
    )
}

/// Serialize an audit [`Report`] into the `thulite-evidence-v1` JSON schema.
pub fn to_thulite_evidence_v1(report: &Report, meta: &EvidenceMeta) -> String {
    let code = report.exit_code();
    let outcome = match code {
        0 => "pass",
        1 => "fail",
        _ => "unknown",
    };
    // A run that checked nothing is never complete evidence, even without --strict.
    let complete = code != 2
        && report.checked_paths > 0
        && report.incomplete.is_empty()
        && report.absent.is_empty()
        && report.floor_shortfalls.is_empty();

    let mut claims = Vec::new();
    if complete && report.misses.is_empty() {
        claims.push(format!(
            "job filters select every observed tracked input ({})",
            report.checked_paths
        ));
    }
    // A witnessed miss stands on its own, whatever else went wrong.
    if !report.misses.is_empty() {
        claims.push(format!(
            "job filters miss {}",
            plural(
                report.misses.len(),
                "observed tracked input",
                "observed tracked inputs"
            )
        ));
    }
    if report.check_ghosts {
        if complete && report.ghost_misses.is_empty() {
            claims.push(format!(
                "job filters select every probed missing path ({})",
                report.checked_ghost_paths
            ));
        }
        if !report.ghost_misses.is_empty() {
            claims.push(format!(
                "job filters miss {}",
                plural(
                    report.ghost_misses.len(),
                    "probed missing path",
                    "probed missing paths"
                )
            ));
        }
    }
    if report.strict && complete {
        claims.push("the strict evidence policy recorded no gap".into());
    }

    let mut details = meta.details();
    details.extend([
        format!("\"strict\":{}", report.strict),
        format!(
            "\"summary\":{{\"checked_paths\":{},\"covered_paths\":{},\"misses\":{},\"unknown_traces\":{},\"absent\":{},\"incomplete\":{},\"checked_ghost_paths\":{},\"covered_ghost_paths\":{},\"ghost_misses\":{}}}",
            report.checked_paths,
            report.covered_paths,
            report.misses.len(),
            report.unknown_traces,
            report.absent.len(),
            report.incomplete.len(),
            report.checked_ghost_paths,
            report.covered_ghost_paths,
            report.ghost_misses.len()
        ),
        format!(
            "\"counterexamples\":[{}]",
            report
                .misses
                .iter()
                .map(Witness::to_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        format!(
            "\"ghost_counterexamples\":[{}]",
            report
                .ghost_misses
                .iter()
                .map(GhostWitness::to_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        format!("\"evidence_gaps\":{}", json::array(&report.evidence_gaps)),
        format!("\"errors\":{}", json::array(&report.errors)),
    ]);
    if let Some(blind) = &report.blind_spots {
        details.push(format!("\"blind_spots\":{}", blind.to_json()));
    }
    envelope(
        meta,
        outcome,
        complete,
        code,
        &claims,
        &[
            NO_SKIP,
            "does_not_cover_unexecuted_branches",
            "does_not_cover_out_of_band_inputs",
            UNSIGNED,
        ],
        &details,
    )
}

/// Serialize a repo-wide coverage matrix into `thulite-evidence-v1`. Without
/// `gate` the result is informational (`info`, exit 0); with it, blind spots are
/// a failure (`fail`, exit 1).
pub fn blind_spots_evidence(blind: &BlindSpots, gate: bool, meta: &EvidenceMeta) -> String {
    let count = blind.blind_count();
    let (outcome, code) = match (gate, count) {
        (false, _) => ("info", 0),
        (true, 0) => ("pass", 0),
        (true, _) => ("fail", 1),
    };
    let mut details = meta.details();
    details.push(format!("\"matrix\":{}", blind.to_json()));
    envelope(
        meta,
        outcome,
        true,
        code,
        &[
            format!(
                "job filters select {} of {}",
                blind.covered_files(),
                plural(blind.tracked_files(), "tracked file", "tracked files")
            ),
            format!(
                "no job filter selects {}",
                plural(count, "tracked file", "tracked files")
            ),
        ],
        &[
            NO_SKIP,
            "does_not_establish_which_files_a_job_reads",
            "does_not_model_jobs_that_run_without_a_path_filter",
            UNSIGNED,
        ],
        &details,
    )
}

/// A repository path as a URI reference, so that a space, `#` or `%` in a name
/// keeps its meaning.
fn path_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Serialize an audit [`Report`] into SARIF 2.1.0.
///
/// Sets `invocations[0].executionSuccessful` to `false` whenever the audit
/// exit code is `2` (inspection error, incomplete trace, or strict evidence gap).
pub fn to_sarif(report: &Report) -> String {
    let exit_code = report.exit_code();
    let execution_successful = exit_code != 2;

    let rules = [
        (
            "SKIPTRACE001",
            "Tracked input missed by CI path filter",
            "A CI job opened a tracked repository file that would not trigger the job when modified.",
            "error",
        ),
        (
            "SKIPTRACE002",
            "Missing file probe (ENOENT) uncovered by CI path filter",
            "A CI job probed a non-existent repository path (ENOENT); creating this file would not trigger the job.",
            if report.fail_on_ghosts {
                "error"
            } else {
                "warning"
            },
        ),
        (
            "SKIPTRACE003",
            "Incomplete trace or strict evidence gap",
            "The audit could not complete cleanly due to an incomplete trace, absent required job, evidence-floor shortfall, or inspection error.",
            "error",
        ),
    ]
    .iter()
    .map(|(id, name, desc, level)| {
        format!(
            "{{\"id\":{},\"shortDescription\":{{\"text\":{}}},\"fullDescription\":{{\"text\":{}}},\"defaultConfiguration\":{{\"level\":{}}}}}",
            json::quote(id),
            json::quote(name),
            json::quote(desc),
            json::quote(level)
        )
    })
    .collect::<Vec<_>>()
    .join(",");

    let mut results = Vec::new();
    for w in &report.misses {
        let mut msg = format!(
            "MISS: job {} opened {}, but changing {} does not select {} (revision {}, features {})",
            w.job_id,
            w.path,
            w.path,
            w.job_id,
            w.revision,
            json::array(&w.feature_set)
        );
        if let Some(reason) = &w.reason {
            msg.push_str(&format!("; {}", reason.summary(&w.job_id)));
        }
        let reason_prop = w
            .reason
            .as_ref()
            .map(|r| format!(",\"reason\":{}", r.to_json()))
            .unwrap_or_default();
        results.push(format!(
            "{{\"ruleId\":\"SKIPTRACE001\",\"level\":\"error\",\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}}}}}],\"properties\":{{\"job_id\":{},\"revision\":{},\"feature_set\":{}{reason_prop}}}}}",
            json::quote(&msg),
            json::quote(&path_uri(&w.path)),
            json::quote(&w.job_id),
            json::quote(&w.revision),
            json::array(&w.feature_set)
        ));
    }
    for g in &report.ghost_misses {
        let level = if report.fail_on_ghosts {
            "error"
        } else {
            "warning"
        };
        let mut msg = format!(
            "GHOST MISS: job {} probed {} (ENOENT); creating this {} would NOT trigger job {}",
            g.job_id,
            g.path,
            ghost_subject_kind(&g.path),
            g.job_id
        );
        if let Some(reason) = &g.reason {
            msg.push_str(&format!("; {}", reason.summary(&g.job_id)));
        }
        let reason_prop = g
            .reason
            .as_ref()
            .map(|r| format!(",\"reason\":{}", r.to_json()))
            .unwrap_or_default();
        results.push(format!(
            "{{\"ruleId\":\"SKIPTRACE002\",\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}}}}}],\"properties\":{{\"job_id\":{},\"revision\":{},\"feature_set\":{},\"ghost\":true{reason_prop}}}}}",
            json::quote(level),
            json::quote(&msg),
            json::quote(&path_uri(&g.path)),
            json::quote(&g.job_id),
            json::quote(&g.revision),
            json::array(&g.feature_set)
        ));
    }

    let mut notifications = Vec::new();
    for gap in &report.evidence_gaps {
        notifications.push(format!(
            "{{\"descriptor\":{{\"id\":\"SKIPTRACE003\"}},\"level\":\"error\",\"message\":{{\"text\":{}}}}}",
            json::quote(&format!("evidence gap: {gap}"))
        ));
    }
    for err in &report.errors {
        notifications.push(format!(
            "{{\"descriptor\":{{\"id\":\"SKIPTRACE003\"}},\"level\":\"error\",\"message\":{{\"text\":{}}}}}",
            json::quote(err)
        ));
    }

    format!(
        "{{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"skiptrace\",\"version\":{},\"informationUri\":\"https://github.com/thulite-ai/skiptrace\",\"rules\":[{rules}]}}}},\"invocations\":[{{\"executionSuccessful\":{execution_successful},\"exitCode\":{exit_code},\"toolExecutionNotifications\":[{}]}}],\"results\":[{}]}}]}}",
        json::quote(env!("CARGO_PKG_VERSION")),
        notifications.join(","),
        results.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MatchReason;

    #[test]
    fn envelope_has_eleven_keys_and_sorted_unique_subjects() {
        let subjects = vec![
            Subject::new("rules", "b\u{202e}\"\n", b"abc"),
            Subject::new("manifest", "m", b""),
            Subject::new("manifest", "m", b""),
        ];
        let report = Report::default();
        let text = to_thulite_evidence_v1(
            &report,
            &EvidenceMeta {
                command: "run".into(),
                subjects,
                ..EvidenceMeta::default()
            },
        );
        let prefix = format!(
            "{{\"schema\":\"thulite-evidence-v1\",\"tool\":\"skiptrace\",\"tool_version\":\"{}\",\"command\":\"run\",\"outcome\":\"pass\",\"complete\":false,\"exit_code\":0,\"subjects\":[{}],\"claims\":[],\"non_claims\":[\"does_not_authorize_skipping_jobs\",",
            env!("CARGO_PKG_VERSION"),
            concat!(
                r#"{"role":"manifest","name":"m","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"#,
                r#"{"role":"rules","name":"b\u202e\"\n","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}"#
            )
        );
        assert!(text.starts_with(&prefix), "{text}");
    }

    #[test]
    fn evidence_and_sarif_encode_pass_miss_and_unknown_outcomes() {
        let mut pass = Report {
            checked_paths: 2,
            covered_paths: 2,
            strict: true,
            ..Report::default()
        };
        let meta = EvidenceMeta {
            strace_version: Some("7.3".into()),
            selector_kind: Some("rules".into()),
            glob_dialect: Some("github".into()),
            ..EvidenceMeta::default()
        };
        let ev_pass = to_thulite_evidence_v1(&pass, &meta);
        assert!(ev_pass.contains(r#""schema":"thulite-evidence-v1""#));
        assert!(ev_pass.contains(r#""outcome":"pass""#));
        assert!(ev_pass.contains(r#""complete":true"#));
        assert!(ev_pass.contains(r#""does_not_authorize_skipping_jobs""#));
        assert!(ev_pass.contains(r#""strace_version":"7.3""#));
        let sarif_pass = to_sarif(&pass);
        assert!(sarif_pass.contains(r#""executionSuccessful":true"#));

        pass.misses.push(Witness {
            revision: "abc".into(),
            job_id: "build".into(),
            feature_set: Vec::new(),
            path: "assets/50% é#1.font".into(),
            reason: Some(MatchReason::NoMatchingRule),
        });
        let ev_miss = to_thulite_evidence_v1(&pass, &meta);
        assert!(ev_miss.contains(r#""outcome":"fail""#));
        assert!(ev_miss.contains(r#""complete":true"#));
        let sarif_miss = to_sarif(&pass);
        assert!(sarif_miss.contains(r#""executionSuccessful":true"#));
        assert!(sarif_miss.contains(r#""ruleId":"SKIPTRACE001""#));
        assert!(sarif_miss.contains(r#""uri":"assets/50%25%20%C3%A9%231.font""#));

        pass.evidence_gaps.push("absent job pkg".into());
        let ev_unknown = to_thulite_evidence_v1(&pass, &meta);
        assert!(ev_unknown.contains(r#""outcome":"unknown""#));
        assert!(ev_unknown.contains(r#""complete":false"#));
        let sarif_unknown = to_sarif(&pass);
        assert!(sarif_unknown.contains(r#""executionSuccessful":false"#));
        assert!(sarif_unknown.contains(r#""exitCode":2"#));
    }
}
