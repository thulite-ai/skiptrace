//! Script-free preview of path rules on the observed job/path pairs.
use crate::{Report, Rules, html::escape_html};
use std::fmt::Write;

pub(crate) const CSS: &str = r#"
.try{background:var(--surface);border:1px solid var(--line-strong);padding:18px;border-radius:12px;min-width:0;margin:0;color:var(--calcite-2)}
.try legend{font-weight:550;color:var(--calcite);padding:0 8px}
.try label{cursor:pointer;display:inline-flex;align-items:center;min-height:40px;padding:0 12px;gap:7px;font-size:14px}
.try input{accent-color:var(--thulite);margin:0}
.try label:has(:checked){background:var(--surface-hover);border-radius:6px;color:var(--calcite)}
.try .trial{margin:12px 0;border-top:1px solid var(--line);padding-top:14px}
.try strong{color:var(--calcite);font-size:18px;font-weight:550;display:block}
.try small{font-size:13px;display:block;margin:8px 0}
.try .patch{font:13px/1.6 var(--font-mono);display:block;overflow-wrap:anywhere}
@supports selector(:has(*)){
.try .trial{display:none}
.try:has(#try0:checked) .t0,.try:has(#try1:checked) .t1,.try:has(#try2:checked) .t2,
.try:has(#try3:checked) .t3,.try:has(#try4:checked) .t4{display:block}}
"#;

fn trial(
    out: &mut String,
    r: &Report,
    index: usize,
    label: &str,
    rules: &Rules,
    reference: &Rules,
) {
    let mut changes = String::new();
    let mut reads = 0_usize;
    let mut ghosts = 0_usize;
    let mut changed = 0_usize;
    for (kind, observed, miss) in [
        ("Read", &r.observed_by_job, &mut reads),
        ("Probe", &r.ghosts_by_job, &mut ghosts),
    ] {
        for (job, paths) in observed {
            for path in paths {
                let was = reference.explain_job(job, path).0;
                let covered = rules.explain_job(job, path).0;
                *miss += usize::from(!covered);
                if was != covered {
                    changed += 1;
                    if changed <= 24 {
                        let action = if covered { "Now covered" } else { "Now missed" };
                        writeln!(
                            changes,
                            r#"<span class="patch">{action} · {kind} · {} / {}</span>"#,
                            escape_html(job),
                            escape_html(path)
                        )
                        .unwrap();
                    }
                }
            }
        }
    }

    let probes = if r.check_ghosts {
        format!("Uncovered probes {ghosts}")
    } else {
        "probes not checked".into()
    };
    let code = u8::from(reads > 0 || (r.fail_on_ghosts && ghosts > 0));
    let extra = changed.saturating_sub(24);
    write!(out,r#"<div class="trial t{index}"><small>{label} · projected exit {code}</small><strong>Missed reads {reads} · {probes}</strong>{changes}"#).unwrap();
    if extra != 0 {
        write!(out, "<small>And {extra} more changed pairs</small>").unwrap();
    }
    out.push_str("</div>");
}

pub(crate) fn render(out: &mut String, r: &Report, rules: &Rules, base: Option<&Rules>) {
    if r.exit_code() == 2
        || !r.incomplete.is_empty()
        || !r.absent.is_empty()
        || !r.floor_shortfalls.is_empty()
    {
        return;
    }
    let mut choices = vec![(
        0,
        if base.is_some() {
            "Proposed"
        } else {
            "Current"
        },
        rules.clone(),
    )];
    if let Some(previous) = base {
        choices.push((1, "Previous", previous.clone()));
    }
    if let Some(s) = &r.suggestion
        && s.refused.is_empty()
    {
        let reads = rules.with_appended_rules(&s.additions);
        let probes = rules.with_appended_rules(&s.ghost_additions);
        let (Ok(reads), Ok(probes)) = (reads, probes) else {
            return;
        };
        if !s.additions.is_empty() && !s.ghost_additions.is_empty() {
            let Ok(both) = reads.with_appended_rules(&s.ghost_additions) else {
                return;
            };
            choices.push((4, "Both additions", both));
        }
        if !s.additions.is_empty() {
            choices.push((2, "Add reads", reads));
        }
        if !s.ghost_additions.is_empty() {
            choices.push((3, "Add probes", probes));
        }
    }
    if choices.len() < 2 {
        return;
    }
    let reference = base.unwrap_or(rules);
    out.push_str(
        r#"<h2>Rule preview</h2><fieldset class="try"><legend>Replay observed paths</legend>"#,
    );
    for (i, label, _) in &choices {
        let selected = if *i == 0 { " checked" } else { "" };
        write!(
            out,
            r#"<label><input type="radio" id="try{i}" name="trial"{selected}>{label}</label>"#
        )
        .unwrap();
    }
    for (i, label, candidate) in choices {
        trial(out, r, i, label, &candidate, reference);
    }
    let baseline = if base.is_some() {
        "previous rules"
    } else {
        "current rules"
    };
    let policy = if r.fail_on_ghosts {
        "Probes count toward failure."
    } else if r.check_ghosts {
        "Probes are informational."
    } else {
        ""
    };
    write!(out,"<small>Distinct job/path pairs compared with the {baseline}. {policy} No file changes. The original audit verdict stays above.</small></fieldset>").unwrap();
}
