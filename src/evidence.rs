//! Machine-readable evidence (`thulite-evidence-v1`) and SARIF 2.1.0 emitters.

use crate::{GhostWitness, Report, Witness, json};

/// Auxiliary execution metadata included in `thulite-evidence-v1` artifacts.
#[derive(Debug, Clone, Default)]
pub struct EvidenceMeta {
    pub strace_version: Option<String>,
    pub selector_kind: Option<String>,
    pub glob_dialect: Option<String>,
}

/// Serialize an audit [`Report`] into the `thulite-evidence-v1` JSON schema.
pub fn to_thulite_evidence_v1(report: &Report, meta: &EvidenceMeta) -> String {
    let code = report.exit_code();
    let outcome = match code {
        0 => "pass",
        1 => "miss",
        _ => "unknown",
    };
    let complete = report.unknown_traces == 0
        && report.errors.is_empty()
        && report.incomplete.is_empty()
        && report.absent.is_empty()
        && report.evidence_gaps.is_empty()
        && report.floor_shortfalls.is_empty();

    let mut tool_fields = vec![
        format!("\"name\":{}", json::quote("skiptrace")),
        format!("\"version\":{}", json::quote(env!("CARGO_PKG_VERSION"))),
    ];
    if let Some(sv) = &meta.strace_version {
        tool_fields.push(format!("\"strace_version\":{}", json::quote(sv)));
    }
    if let Some(sk) = &meta.selector_kind {
        tool_fields.push(format!("\"selector_kind\":{}", json::quote(sk)));
    }
    if let Some(gd) = &meta.glob_dialect {
        tool_fields.push(format!("\"glob_dialect\":{}", json::quote(gd)));
    }

    let mut claims = vec![
        format!(
            "{{\"id\":\"observed_inputs_checked\",\"holds\":{},\"detail\":{}}}",
            report.checked_paths > 0 && report.unknown_traces == 0 && report.errors.is_empty(),
            json::quote(&format!(
                "Checked {} unique tracked input path(s) against the configured selector.",
                report.checked_paths
            ))
        ),
        format!(
            "{{\"id\":\"observed_inputs_covered\",\"holds\":{},\"detail\":{}}}",
            report.misses.is_empty()
                && report.checked_paths > 0
                && report.unknown_traces == 0
                && report.errors.is_empty(),
            json::quote(&format!(
                "{} of {} checked tracked path(s) selected by their job filter ({} miss(es)).",
                report.covered_paths,
                report.checked_paths,
                report.misses.len()
            ))
        ),
    ];
    if report.check_ghosts {
        claims.push(format!(
            "{{\"id\":\"ghost_probes_covered\",\"holds\":{},\"detail\":{}}}",
            report.ghost_misses.is_empty()
                && report.unknown_traces == 0
                && report.errors.is_empty(),
            json::quote(&format!(
                "{} of {} probed missing path(s) (ENOENT) covered by job filters ({} ghost miss(es)).",
                report.covered_ghost_paths,
                report.checked_ghost_paths,
                report.ghost_misses.len()
            ))
        ));
    }
    if report.strict {
        claims.push(format!(
            "{{\"id\":\"strict_evidence_policy_satisfied\",\"holds\":{},\"detail\":{}}}",
            report.evidence_gaps.is_empty()
                && report.absent.is_empty()
                && report.incomplete.is_empty()
                && report.floor_shortfalls.is_empty(),
            json::quote(&format!(
                "Strict evidence check recorded {} gap(s), {} absent job(s), {} incomplete trace(s), and {} floor shortfall(s).",
                report.evidence_gaps.len(),
                report.absent.len(),
                report.incomplete.len(),
                report.floor_shortfalls.len()
            ))
        ));
    }

    let non_claims = [
        (
            "does_not_authorize_skipping_jobs",
            "Observations never authorize skipping a CI job; a clean audit describes only paths witnessed in these captures.",
        ),
        (
            "does_not_cover_unexecuted_branches",
            "Files not opened during the traced revision, platform, or feature set are not witnessed.",
        ),
        (
            "does_not_cover_out_of_band_inputs",
            "Environment variables, remote network fetches, inherited non-directory descriptors, and external host state are outside tracked-file observation.",
        ),
    ]
    .iter()
    .map(|(id, statement)| {
        format!(
            "{{\"id\":{},\"statement\":{}}}",
            json::quote(id),
            json::quote(statement)
        )
    })
    .collect::<Vec<_>>()
    .join(",");

    let counterexamples = report
        .misses
        .iter()
        .map(Witness::to_json)
        .collect::<Vec<_>>()
        .join(",");
    let ghost_counterexamples = report
        .ghost_misses
        .iter()
        .map(GhostWitness::to_json)
        .collect::<Vec<_>>()
        .join(",");

    format!(
        "{{\"schema\":\"thulite-evidence-v1\",\"tool\":{{{}}},\"outcome\":{},\"exit_code\":{code},\"complete\":{complete},\"strict\":{},\"summary\":{{\"checked_paths\":{},\"covered_paths\":{},\"misses\":{},\"unknown_traces\":{},\"absent\":{},\"incomplete\":{},\"checked_ghost_paths\":{},\"covered_ghost_paths\":{},\"ghost_misses\":{}}},\"claims\":[{}],\"non_claims\":[{non_claims}],\"counterexamples\":[{counterexamples}],\"ghost_counterexamples\":[{ghost_counterexamples}],\"evidence_gaps\":{},\"errors\":{}}}",
        tool_fields.join(","),
        json::quote(outcome),
        report.strict,
        report.checked_paths,
        report.covered_paths,
        report.misses.len(),
        report.unknown_traces,
        report.absent.len(),
        report.incomplete.len(),
        report.checked_ghost_paths,
        report.covered_ghost_paths,
        report.ghost_misses.len(),
        claims.join(","),
        json::array(&report.evidence_gaps),
        json::array(&report.errors)
    )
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
            "job {} opened {}, but changing {} does not select {} (revision {}, features {})",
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
            json::quote(&w.path),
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
            "GHOST MISS: job {} probed {} (ENOENT); creating this file would NOT trigger job {}",
            g.job_id, g.path, g.job_id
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
            json::quote(&g.path),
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
            path: "assets/menu.font".into(),
            reason: Some(MatchReason::NoMatchingRule),
        });
        let ev_miss = to_thulite_evidence_v1(&pass, &meta);
        assert!(ev_miss.contains(r#""outcome":"miss""#));
        assert!(ev_miss.contains(r#""complete":true"#));
        let sarif_miss = to_sarif(&pass);
        assert!(sarif_miss.contains(r#""executionSuccessful":true"#));
        assert!(sarif_miss.contains(r#""ruleId":"SKIPTRACE001""#));

        pass.evidence_gaps.push("absent job pkg".into());
        let ev_unknown = to_thulite_evidence_v1(&pass, &meta);
        assert!(ev_unknown.contains(r#""outcome":"unknown""#));
        assert!(ev_unknown.contains(r#""complete":false"#));
        let sarif_unknown = to_sarif(&pass);
        assert!(sarif_unknown.contains(r#""executionSuccessful":false"#));
        assert!(sarif_unknown.contains(r#""exitCode":2"#));
    }
}
