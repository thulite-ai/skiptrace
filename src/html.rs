//! Self-contained, script-free HTML reports styled in the Thulite Vein
//! aesthetic: pure `#000000` OLED ground, static SVG starfield, outlined
//! lowercase `thulite` wordmark with a single `#ff2e88` pink i-dot, obsidian
//! glass tables, zero scripts, and zero external requests.

use crate::{
    BlindSpots, Report, Repository, Rules,
    blind::{blind_spot_priority, percent},
    json,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

/// Escape text for HTML element content and quoted attributes. Characters that
/// could hide or reorder a path are spelled out.
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if json::is_unsafe_display(c) => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out
}

/// Static subtle night sky rendered behind content (zero scripts, zero external URLs).
const SKY_SVG: &str = concat!(
    r##"<svg class="sky" aria-hidden="true" viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice">"##,
    r##"<circle cx="84" cy="72" r="1.1" fill="#fff" opacity=".34"/>"##,
    r##"<circle cx="210" cy="148" r=".8" fill="#fff" opacity=".20"/>"##,
    r##"<circle cx="342" cy="54" r="1.3" fill="#fff" opacity=".42"/>"##,
    r##"<circle cx="496" cy="186" r=".7" fill="#fff" opacity=".18"/>"##,
    r##"<circle cx="628" cy="92" r="1.0" fill="#fff" opacity=".28"/>"##,
    r##"<circle cx="774" cy="48" r=".9" fill="#fff" opacity=".24"/>"##,
    r##"<circle cx="912" cy="134" r="1.4" fill="#fff" opacity=".46"/>"##,
    r##"<circle cx="1044" cy="76" r=".8" fill="#fff" opacity=".22"/>"##,
    r##"<circle cx="1186" cy="162" r="1.1" fill="#fff" opacity=".32"/>"##,
    r##"<circle cx="1328" cy="64" r=".9" fill="#fff" opacity=".26"/>"##,
    r##"<circle cx="1474" cy="128" r="1.3" fill="#fff" opacity=".40"/>"##,
    r##"<circle cx="1552" cy="214" r=".7" fill="#fff" opacity=".18"/>"##,
    r##"<circle cx="136" cy="312" r=".9" fill="#fff" opacity=".24"/>"##,
    r##"<circle cx="288" cy="274" r="1.2" fill="#fff" opacity=".36"/>"##,
    r##"<circle cx="432" cy="356" r=".7" fill="#fff" opacity=".16"/>"##,
    r##"<circle cx="586" cy="296" r="1.0" fill="#fff" opacity=".26"/>"##,
    r##"<circle cx="718" cy="238" r=".8" fill="#fff" opacity=".20"/>"##,
    r##"<circle cx="864" cy="318" r="1.1" fill="#fff" opacity=".30"/>"##,
    r##"<circle cx="1018" cy="262" r=".7" fill="#fff" opacity=".18"/>"##,
    r##"<circle cx="1142" cy="344" r="1.3" fill="#fff" opacity=".38"/>"##,
    r##"<circle cx="1294" cy="288" r=".8" fill="#fff" opacity=".22"/>"##,
    r##"<circle cx="1426" cy="368" r="1.0" fill="#fff" opacity=".28"/>"##,
    r##"<circle cx="62" cy="518" r="1.2" fill="#fff" opacity=".34"/>"##,
    r##"<circle cx="194" cy="462" r=".7" fill="#fff" opacity=".16"/>"##,
    r##"<circle cx="358" cy="534" r="1.0" fill="#fff" opacity=".26"/>"##,
    r##"<circle cx="512" cy="488" r=".8" fill="#fff" opacity=".20"/>"##,
    r##"<circle cx="668" cy="572" r="1.3" fill="#fff" opacity=".38"/>"##,
    r##"<circle cx="814" cy="496" r=".7" fill="#fff" opacity=".18"/>"##,
    r##"<circle cx="962" cy="548" r="1.1" fill="#fff" opacity=".30"/>"##,
    r##"<circle cx="1108" cy="474" r=".9" fill="#fff" opacity=".24"/>"##,
    r##"<circle cx="1256" cy="564" r="1.2" fill="#fff" opacity=".34"/>"##,
    r##"<circle cx="1392" cy="512" r=".8" fill="#fff" opacity=".20"/>"##,
    r##"<circle cx="1524" cy="468" r="1.0" fill="#fff" opacity=".28"/>"##,
    r##"<circle cx="118" cy="712" r=".8" fill="#fff" opacity=".22"/>"##,
    r##"<circle cx="264" cy="668" r="1.3" fill="#fff" opacity=".40"/>"##,
    r##"<circle cx="418" cy="756" r=".7" fill="#fff" opacity=".16"/>"##,
    r##"<circle cx="572" cy="694" r="1.0" fill="#fff" opacity=".28"/>"##,
    r##"<circle cx="728" cy="782" r=".9" fill="#fff" opacity=".24"/>"##,
    r##"<circle cx="884" cy="716" r="1.2" fill="#fff" opacity=".34"/>"##,
    r##"<circle cx="1032" cy="798" r=".8" fill="#fff" opacity=".20"/>"##,
    r##"<circle cx="1178" cy="686" r="1.1" fill="#fff" opacity=".32"/>"##,
    r##"<circle cx="1336" cy="764" r=".7" fill="#fff" opacity=".18"/>"##,
    r##"<circle cx="1488" cy="704" r="1.4" fill="#fff" opacity=".44"/>"##,
    r##"<circle cx="182" cy="842" r="1.0" fill="#fff" opacity=".26"/>"##,
    r##"<circle cx="644" cy="856" r=".8" fill="#fff" opacity=".22"/>"##,
    r##"<circle cx="1238" cy="848" r="1.1" fill="#fff" opacity=".30"/>"##,
    r##"</svg>"##,
);

/// Outlined lowercase `thulite` wordmark (`viewBox="0 0 544 142"`) with the
/// single `#ff2e88` pink i-dot (exact geometry from Thulite Vein brand spec).
const WORDMARK_SVG: &str = concat!(
    r#"<svg class="mark" viewBox="0 0 544 142" role="img" aria-label="thulite">"#,
    r##"<path fill="#f3f3f3" d="M14 20Q14 17 17 17H39Q42 17 42 20V41H64Q67 41 67 44V63Q67 66 64 66H42V98Q42 113 57 113Q62 113 67 111V137Q60 140 52 140Q14 140 14 102V66H3Q0 66 0 63V44Q0 41 3 41H14Z"/>"##,
    r##"<path fill="#f3f3f3" d="M82 2H107Q109 2 109 4V53Q122 39 140 39Q175 39 175 81V138H147V85Q147 64 129 64Q109 64 109 85V138H80V4Q80 2 82 2Z"/>"##,
    r##"<path fill="#f3f3f3" d="M190 41H214Q217 41 217 44V96Q217 117 237 117Q257 117 257 96V44Q257 41 260 41H284V138H258V126Q246 141 228 141Q189 141 189 100V44Q189 41 190 41Z"/>"##,
    r##"<path fill="#f3f3f3" d="M299 2H324Q326 2 326 4V136Q326 138 324 138H299Q297 138 297 136V4Q297 2 299 2Z"/>"##,
    r##"<path fill="#f3f3f3" d="M341 41H366Q368 41 368 43V136Q368 138 366 138H341Q339 138 339 136V43Q339 41 341 41Z"/>"##,
    r##"<path fill="#f3f3f3" d="M393 20Q393 17 396 17H418Q421 17 421 20V41H443Q446 41 446 44V63Q446 66 443 66H421V98Q421 113 436 113Q441 113 446 111V137Q439 140 431 140Q393 140 393 102V66H382Q379 66 379 63V44Q379 41 382 41H393Z"/>"##,
    r##"<path fill="#f3f3f3" fill-rule="evenodd" d="M544 98H476Q479 117 499 117Q513 117 522 107L540 123Q525 142 499 142Q450 142 450 91Q450 39 497 39Q544 39 544 90ZM476 79H516Q512 63 497 63Q481 63 476 79Z"/>"##,
    r##"<circle cx="353.5" cy="15.5" r="15.5" fill="#ff2e88"/>"##,
    r#"</svg>"#,
);

const STYLE: &str = r#"
:root{
  color-scheme:dark;
  forced-color-adjust:none;
  --bg:#000000;
  --surface:rgba(14,14,18,.80);
  --surface-2:rgba(22,22,28,.90);
  --line:rgba(255,255,255,.08);
  --line-strong:rgba(255,255,255,.16);
  --calcite:#f3f3f3;
  --calcite-2:#b4b4b4;
  --hornblende:#a6a6a6;
  --thulite:#ff2e88;
  --selection:#282828;
  --miss:#ff6b6b;
  --miss-bg:rgba(255,107,107,.14);
  --miss-line:rgba(255,107,107,.38);
  --warn:#f4b860;
  --warn-bg:rgba(244,184,96,.12);
  --warn-line:rgba(244,184,96,.34);
  --ok:#6be09d;
  --ok-bg:rgba(107,224,157,.10);
  --ok-line:rgba(107,224,157,.30);
  --sel:#9bb6d6;
  --sel-bg:rgba(155,182,214,.08);
  --font-sans:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  --font-mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
*{box-sizing:border-box}
::selection{background:var(--selection);color:var(--calcite)}
:focus-visible{outline:2px solid var(--thulite);outline-offset:3px}
html,body{margin:0;padding:0;background:var(--bg);color:var(--calcite);font:400 15px/1.55 var(--font-sans)}
a{color:var(--calcite);text-decoration:underline;text-decoration-color:transparent;text-underline-offset:4px;transition:text-decoration-color 180ms ease}
a:hover,a:focus-visible{text-decoration-color:var(--thulite)}
.sky{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none}
main{position:relative;z-index:1;max-width:74rem;margin:0 auto;padding:2rem 1.25rem 4rem}
.topbar{display:flex;align-items:center;gap:.9rem;padding-bottom:1.5rem;border-bottom:1px solid var(--line);margin-bottom:2rem}
.mark{height:24px;width:auto;display:block}
.divider{width:1px;height:18px;background:var(--line-strong)}
.product{font:600 12px/1 var(--font-mono);letter-spacing:.18em;color:var(--calcite-2);text-transform:uppercase}
.ver{margin-left:auto;font:400 12px/1 var(--font-mono);color:var(--hornblende)}
h1{font-size:clamp(1.9rem,3.6vw,2.6rem);font-weight:500;letter-spacing:-.03em;margin:0 0 1.25rem;line-height:1.12}
.dot{color:var(--thulite);font-size:.86em}
h2{font-size:.82rem;font-family:var(--font-mono);font-weight:600;letter-spacing:.14em;text-transform:uppercase;color:var(--hornblende);margin:2.25rem 0 .75rem}
.verdict{background:var(--surface);border:1px solid var(--line-strong);border-left:3px solid var(--hornblende);border-radius:10px;padding:1.15rem 1.35rem;margin-bottom:1.25rem;backdrop-filter:blur(10px)}
.verdict.ok{border-left-color:var(--ok)}
.verdict.miss{border-left-color:var(--miss);background:linear-gradient(90deg,var(--miss-bg),var(--surface) 45%)}
.verdict.warn{border-left-color:var(--warn);background:linear-gradient(90deg,var(--warn-bg),var(--surface) 45%)}
.kicker{font:600 11px/1.4 var(--font-mono);letter-spacing:.16em;text-transform:uppercase;margin-bottom:.25rem}
.verdict.ok .kicker{color:var(--ok)}
.verdict.miss .kicker{color:var(--miss)}
.verdict.warn .kicker{color:var(--warn)}
.verdict-title{font-size:1.35rem;font-weight:600;letter-spacing:-.02em;margin:0 0 .3rem}
.verdict p{margin:0;color:var(--calcite-2)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr));gap:.75rem;margin-bottom:1.5rem}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:.85rem 1rem;backdrop-filter:blur(10px)}
.stat-label{font:500 11px/1.3 var(--font-mono);letter-spacing:.1em;text-transform:uppercase;color:var(--hornblende)}
.stat-val{font:600 1.45rem/1.25 var(--font-sans);font-variant-numeric:tabular-nums;margin-top:.2rem}
.stat-val.miss{color:var(--miss)}
.stat-val.warn{color:var(--warn)}
.stat-val.ok{color:var(--ok)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:10px;overflow:hidden;backdrop-filter:blur(10px);margin-bottom:1rem}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--line);padding:.5rem .8rem;text-align:right;white-space:nowrap}
tr:last-child th,tr:last-child td{border-bottom:none}
th:first-child,td.left{text-align:left}
thead th{background:var(--surface-2);color:var(--hornblende);font:600 11px/1.4 var(--font-mono);letter-spacing:.08em;text-transform:uppercase}
tbody th{font:400 13px/1.45 var(--font-mono);color:var(--calcite);font-weight:400}
tbody td{font:400 13px/1.45 var(--font-mono)}
tr.zero,tr.row-miss{background:var(--miss-bg)}
tr.row-ghost{background:var(--warn-bg)}
.badge{display:inline-block;padding:.12rem .48rem;border-radius:4px;font:600 11px/1.35 var(--font-mono);letter-spacing:.04em;vertical-align:middle}
.badge-miss{color:var(--miss);background:var(--miss-bg);border:1px solid var(--miss-line)}
.badge-warn{color:var(--warn);background:var(--warn-bg);border:1px solid var(--warn-line)}
.badge-ok{color:var(--ok);background:var(--ok-bg);border:1px solid var(--ok-line)}
.badge-sel{color:var(--sel);background:var(--sel-bg);border:1px solid var(--line-strong)}
.badge-crit{color:var(--miss);background:transparent;border:1px solid var(--miss-line);margin-left:.4rem;font-size:10px}
.blind{color:var(--miss);font-weight:600}
.ok,.full{color:var(--ok)}
.part{color:var(--calcite-2)}
.none{color:var(--hornblende);opacity:.65}
.cell-miss{color:var(--miss);font-weight:700}
.cell-ghost{color:var(--warn);font-weight:700}
.cell-read{color:var(--ok);font-weight:600}
.cell-sel{color:var(--sel)}
.legend{display:flex;flex-wrap:wrap;gap:.55rem 1rem;margin:0 0 .75rem;font:400 12px/1.5 var(--font-mono);color:var(--calcite-2)}
.legend span{display:inline-flex;align-items:center;gap:.35rem}
.list{list-style:none;margin:0;padding:.4rem 0}
.list li{padding:.42rem 1rem;border-bottom:1px solid var(--line);font:400 13px/1.5 var(--font-mono);overflow-wrap:anywhere}
.list li:last-child{border-bottom:none}
.reason{display:block;color:var(--hornblende);font-size:12px;margin-top:.15rem}
pre{margin:0;padding:.95rem 1.15rem;overflow-x:auto;font:400 13px/1.55 var(--font-mono);color:var(--calcite);border-top:1px solid var(--line)}
.panel-head{padding:.75rem 1.1rem;font:500 13px/1.45 var(--font-sans);color:var(--calcite-2)}
details{background:var(--surface);border:1px solid var(--line);border-radius:10px;overflow:hidden;backdrop-filter:blur(10px)}
summary{cursor:pointer;padding:.75rem 1rem;font:500 13px/1.4 var(--font-mono);color:var(--calcite-2)}
summary:hover{color:var(--calcite)}
details .scroll{border-top:1px solid var(--line)}
footer{color:var(--hornblende);margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:13px}
@media(prefers-contrast:more){
  :root{--line:rgba(255,255,255,.22);--line-strong:rgba(255,255,255,.38);--hornblende:#cfcfcf}
}
@media(prefers-reduced-transparency:reduce){
  :root{--surface:#0c0c10;--surface-2:#15151c}
  .sky{display:none}
}
@media print{
  .sky{display:none}
  main{padding:1rem}
}
"#;

fn page_start(title: &str) -> String {
    let version = env!("CARGO_PKG_VERSION");
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"dark\">\n<title>{} · skiptrace</title>\n<style>{STYLE}</style>\n</head>\n<body>\n{SKY_SVG}\n<main>\n<header class=\"topbar\">{WORDMARK_SVG}<span class=\"divider\" aria-hidden=\"true\"></span><span class=\"product\">SKIPTRACE</span><span class=\"ver\">v{version}</span></header>\n",
        escape_html(title)
    )
}

fn page_end(footer_note: &str) -> String {
    format!(
        "<footer>{}</footer>\n</main>\n</body>\n</html>\n",
        escape_html(footer_note)
    )
}

/// Render a standalone Vein-styled HTML page for `skiptrace blind-spots --html`.
pub(crate) fn render_blind_spots(matrix: &BlindSpots) -> String {
    let mut out = page_start("CI blind spots");
    let blind = matrix.blind_count();
    let tracked = matrix.tracked_files();
    let covered = matrix.covered_files();
    let pct = percent(covered, tracked);

    out.push_str("<h1>CI blind spots<span class=\"dot\">.</span></h1>\n");

    let (v_class, kicker, headline, summary) = if blind == 0 {
        (
            "ok",
            "FULL STATIC COVERAGE",
            "Every tracked file is selected by at least one job",
            format!("0 of {tracked} tracked files are blind spots ({pct}% covered)."),
        )
    } else {
        (
            "miss",
            "BLIND SPOTS DETECTED",
            "Tracked files exist that no CI path filter selects",
            format!(
                "{blind} of {tracked} tracked files are selected by 0 CI jobs ({pct}% covered)."
            ),
        )
    };
    writeln!(
        out,
        "<section class=\"verdict {v_class}\"><div class=\"kicker\">{kicker}</div><div class=\"verdict-title\">{headline}</div><p>{}</p></section>",
        escape_html(&summary)
    )
    .unwrap();

    writeln!(
        out,
        "<section class=\"stats\"><div class=\"stat\"><div class=\"stat-label\">Tracked files</div><div class=\"stat-val\">{tracked}</div></div><div class=\"stat\"><div class=\"stat-label\">Covered</div><div class=\"stat-val ok\">{covered}</div></div><div class=\"stat\"><div class=\"stat-label\">Blind spots</div><div class=\"stat-val {}\">{blind}</div></div><div class=\"stat\"><div class=\"stat-label\">Coverage</div><div class=\"stat-val\">{pct}%</div></div></section>",
        if blind == 0 { "ok" } else { "miss" }
    )
    .unwrap();

    out.push_str("<h2>Jobs</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Job</th><th scope=\"col\">Files</th><th scope=\"col\">Share</th></tr></thead>\n<tbody>\n");
    for (job, job_cov) in &matrix.jobs {
        let note = if *job_cov == 0 {
            " <span class=\"badge badge-miss\">covers nothing</span>"
        } else {
            ""
        };
        let row_cls = if *job_cov == 0 { " class=\"zero\"" } else { "" };
        writeln!(
            out,
            "<tr{row_cls}><th scope=\"row\">{}{note}</th><td>{job_cov}</td><td>{}%</td></tr>",
            escape_html(job),
            percent(*job_cov, tracked)
        )
        .unwrap();
    }
    out.push_str("</tbody></table></div></div>\n");

    out.push_str("<h2>Directories</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Directory</th><th scope=\"col\">Tracked</th><th scope=\"col\">Blind</th>");
    let mut heads = String::new();
    for (job, _) in &matrix.jobs {
        write!(heads, "<th scope=\"col\">{}</th>", escape_html(job)).unwrap();
    }
    writeln!(out, "{heads}</tr></thead>\n<tbody>").unwrap();
    for (path, dir) in &matrix.directories {
        let missing = dir.tracked_files - dir.covered_files;
        let (class, note) = if dir.covered_files == 0 {
            (
                " class=\"zero\"",
                " <span class=\"badge badge-miss\">zero coverage</span>",
            )
        } else {
            ("", "")
        };
        write!(
            out,
            "<tr{class}><th scope=\"row\">{}{note}</th><td>{}</td><td{}>{missing}</td>",
            escape_html(path),
            dir.tracked_files,
            if missing == 0 { "" } else { " class=\"blind\"" },
        )
        .unwrap();
        for n in &dir.per_job {
            let cls = if *n == 0 {
                "none"
            } else if *n == dir.tracked_files {
                "full"
            } else {
                "part"
            };
            write!(out, "<td class=\"{cls}\">{n}</td>").unwrap();
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table></div></div>\n");

    out.push_str("<h2>Blind spots (ranked by risk)</h2>\n<div class=\"panel\">");
    if blind == 0 {
        out.push_str(
            "<div class=\"panel-head\">Every tracked file is selected by at least one job.</div>",
        );
    } else {
        out.push_str("<ul class=\"list\">\n");
        for path in matrix.uncovered() {
            let badge = if blind_spot_priority(path) == 0 {
                "<span class=\"badge badge-crit\">build-critical</span>"
            } else {
                ""
            };
            writeln!(out, "<li>{}{badge}</li>", escape_html(path)).unwrap();
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");

    let open_attr = if tracked <= 80 { " open" } else { "" };
    writeln!(
        out,
        "<h2>File matrix</h2>\n<details{open_attr}><summary>All {tracked} tracked files</summary>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th>{heads}</tr></thead>\n<tbody>"
    )
    .unwrap();
    // Show blind spots first (risk-ranked), then covered files.
    let mut ordered: Vec<&(String, Vec<bool>)> = matrix.files.iter().collect();
    ordered.sort_by(|a, b| {
        let a_blind = !a.1.contains(&true);
        let b_blind = !b.1.contains(&true);
        b_blind
            .cmp(&a_blind)
            .then_with(|| {
                if a_blind {
                    blind_spot_priority(&a.0).cmp(&blind_spot_priority(&b.0))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.0.cmp(&b.0))
    });
    for (path, row) in ordered {
        let is_blind = !row.contains(&true);
        let class = if is_blind { " class=\"zero\"" } else { "" };
        let crit = if is_blind && blind_spot_priority(path) == 0 {
            "<span class=\"badge badge-crit\">build-critical</span>"
        } else {
            ""
        };
        write!(
            out,
            "<tr{class}><th scope=\"row\">{}{crit}</th>",
            escape_html(path)
        )
        .unwrap();
        for selected in row {
            out.push_str(if *selected {
                "<td class=\"full\">SEL</td>"
            } else {
                "<td class=\"none\">-</td>"
            });
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table></div></details>\n");
    out.push_str(&page_end(
        "Coverage here means that a filter selects the file, not that the job reads it. Observations never authorize skipping a job.",
    ));
    out
}

/// Render a standalone Vein-styled HTML audit report for `skiptrace audit --html`
/// and `skiptrace run --html`, including a tracked-file × job matrix with
/// highlighted `READ BUT NOT SELECTED` (MISS) and `GHOST` rows.
pub(crate) fn render_audit(report: &Report, repo: &Repository, rules: Option<&Rules>) -> String {
    let mut out = page_start("Path filter audit");
    out.push_str("<h1>Path filter audit<span class=\"dot\">.</span></h1>\n");

    let code = report.exit_code();
    let (v_class, kicker, headline, summary) = match code {
        2 => (
            "warn",
            "EXIT 2 · INCOMPLETE / UNKNOWN",
            "Audit could not complete cleanly",
            format!(
                "{} unknown trace(s), {} error(s), {} evidence gap(s). {} tracked input(s) checked ({} missed).",
                report.unknown_traces,
                report.errors.len(),
                report.evidence_gaps.len(),
                report.checked_paths,
                report.misses.len(),
            ),
        ),
        1 => (
            "miss",
            "EXIT 1 · SELECTOR MISS",
            "Observed inputs were missed by CI path filters",
            if report.check_ghosts {
                format!(
                    "{} tracked miss(es) out of {} checked input(s); {} uncovered ghost probe(s) out of {} checked.",
                    report.misses.len(),
                    report.checked_paths,
                    report.ghost_misses.len(),
                    report.checked_ghost_paths,
                )
            } else {
                format!(
                    "{} tracked miss(es) out of {} checked input(s).",
                    report.misses.len(),
                    report.checked_paths,
                )
            },
        ),
        _ => (
            "ok",
            "EXIT 0 · COVERED",
            "All checked tracked inputs are selected by their job filter",
            if report.check_ghosts && !report.ghost_misses.is_empty() {
                format!(
                    "{} of {} checked tracked input(s) covered; {} ghost ENOENT probe(s) uncovered (advisory).",
                    report.covered_paths,
                    report.checked_paths,
                    report.ghost_misses.len(),
                )
            } else {
                format!(
                    "{} of {} checked tracked input(s) covered.",
                    report.covered_paths, report.checked_paths,
                )
            },
        ),
    };
    writeln!(
        out,
        "<section class=\"verdict {v_class}\"><div class=\"kicker\">{kicker}</div><div class=\"verdict-title\">{headline}</div><p>{}</p></section>",
        escape_html(&summary)
    )
    .unwrap();

    // Summary stat cards.
    out.push_str("<section class=\"stats\">");
    writeln!(
        out,
        "<div class=\"stat\"><div class=\"stat-label\">Checked inputs</div><div class=\"stat-val\">{}</div></div>",
        report.checked_paths
    )
    .unwrap();
    writeln!(
        out,
        "<div class=\"stat\"><div class=\"stat-label\">Covered</div><div class=\"stat-val ok\">{}</div></div>",
        report.covered_paths
    )
    .unwrap();
    writeln!(
        out,
        "<div class=\"stat\"><div class=\"stat-label\">Misses</div><div class=\"stat-val {}\">{}</div></div>",
        if report.misses.is_empty() { "ok" } else { "miss" },
        report.misses.len()
    )
    .unwrap();
    if report.check_ghosts {
        writeln!(
            out,
            "<div class=\"stat\"><div class=\"stat-label\">Ghost probes</div><div class=\"stat-val\">{}</div></div>",
            report.checked_ghost_paths
        )
        .unwrap();
        writeln!(
            out,
            "<div class=\"stat\"><div class=\"stat-label\">Ghost misses</div><div class=\"stat-val {}\">{}</div></div>",
            if report.ghost_misses.is_empty() { "ok" } else { "warn" },
            report.ghost_misses.len()
        )
        .unwrap();
    }
    let issue_count = report.unknown_traces + report.evidence_gaps.len() + report.errors.len();
    writeln!(
        out,
        "<div class=\"stat\"><div class=\"stat-label\">Unknown / gaps</div><div class=\"stat-val {}\">{issue_count}</div></div>",
        if issue_count == 0 { "ok" } else { "warn" }
    )
    .unwrap();
    out.push_str("</section>\n");

    // Exit-2 diagnostics (if any).
    if !report.errors.is_empty()
        || !report.evidence_gaps.is_empty()
        || !report.incomplete.is_empty()
        || !report.absent.is_empty()
    {
        out.push_str(
            "<h2>Trace &amp; evidence diagnostics</h2>\n<div class=\"panel\"><ul class=\"list\">\n",
        );
        for item in &report.incomplete {
            writeln!(
                out,
                "<li><span class=\"badge badge-warn\">INCOMPLETE</span> job {} at {}</li>",
                escape_html(&item.job_id),
                escape_html(&item.revision)
            )
            .unwrap();
        }
        for item in &report.absent {
            let desc = match &item.job_id {
                None => String::from("empty observation set"),
                Some(job) => format!("no observation for job {job}"),
            };
            writeln!(
                out,
                "<li><span class=\"badge badge-warn\">ABSENT</span> {}</li>",
                escape_html(&desc)
            )
            .unwrap();
        }
        for gap in &report.evidence_gaps {
            writeln!(
                out,
                "<li><span class=\"badge badge-warn\">GAP</span> {}</li>",
                escape_html(gap)
            )
            .unwrap();
        }
        for err in &report.errors {
            writeln!(
                out,
                "<li><span class=\"badge badge-miss\">UNKNOWN</span> {}</li>",
                escape_html(err)
            )
            .unwrap();
        }
        out.push_str("</ul></div>\n");
    }

    // Witnessed misses & ghost misses.
    if !report.misses.is_empty() || !report.ghost_misses.is_empty() {
        out.push_str("<h2>Witnessed findings</h2>\n<div class=\"panel\"><ul class=\"list\">\n");
        for w in &report.misses {
            write!(
                out,
                "<li><span class=\"badge badge-miss\">READ BUT NOT SELECTED</span> <strong>{}</strong> · {}",
                escape_html(&w.path),
                escape_html(&w.job_id)
            )
            .unwrap();
            if let Some(reason) = &w.reason {
                write!(
                    out,
                    "<span class=\"reason\">{}</span>",
                    escape_html(&reason.summary(&w.job_id))
                )
                .unwrap();
            }
            out.push_str("</li>\n");
        }
        for g in &report.ghost_misses {
            write!(
                out,
                "<li><span class=\"badge badge-warn\">GHOST</span> <strong>{}</strong> · {} (ENOENT)",
                escape_html(&g.path),
                escape_html(&g.job_id)
            )
            .unwrap();
            if let Some(reason) = &g.reason {
                write!(
                    out,
                    "<span class=\"reason\">{}</span>",
                    escape_html(&reason.summary(&g.job_id))
                )
                .unwrap();
            }
            out.push_str("</li>\n");
        }
        out.push_str("</ul></div>\n");
    }

    // Suggestions (or suppression notice on exit 2).
    if let Some(reason) = &report.suggestion_suppressed {
        writeln!(
            out,
            "<h2>Rule suggestions</h2>\n<div class=\"panel\"><div class=\"panel-head\"><span class=\"badge badge-warn\">SUPPRESSED</span> {}</div></div>",
            escape_html(reason)
        )
        .unwrap();
    } else if let Some(s) = &report.suggestion {
        out.push_str("<h2>Rule suggestions</h2>\n");
        if !s.refused.is_empty() {
            out.push_str("<div class=\"panel\"><div class=\"panel-head\"><span class=\"badge badge-warn\">REFUSED</span></div><ul class=\"list\">\n");
            for r in &s.refused {
                writeln!(
                    out,
                    "<li>{} · {}: {}</li>",
                    escape_html(&r.job_id),
                    escape_html(&r.path),
                    escape_html(&r.reason)
                )
                .unwrap();
            }
            out.push_str("</ul></div>\n");
        } else if !s.additions.is_empty() {
            let mut yaml = String::new();
            for (job, pats) in &s.additions {
                writeln!(yaml, "{job}:").unwrap();
                for pat in pats {
                    writeln!(yaml, "  - '{pat}'").unwrap();
                }
            }
            let ghost_note = if s.ghosts_checked {
                format!(" · ghosts still uncovered: {}", s.uncovered_ghosts_after)
            } else {
                String::new()
            };
            writeln!(
                out,
                "<div class=\"panel\"><div class=\"panel-head\">Before: {} misses -&gt; After: {} misses{} · Additional tracked paths selected: {} ({} collateral)</div><pre>{}</pre></div>",
                s.before_misses,
                s.after_misses,
                escape_html(&ghost_note),
                s.additional_tracked_paths,
                s.collateral_tracked_paths,
                escape_html(yaml.trim_end())
            )
            .unwrap();
        }
        if s.ghosts_checked && !s.ghost_additions.is_empty() {
            let mut yaml = String::new();
            for (job, pats) in &s.ghost_additions {
                writeln!(yaml, "{job}:").unwrap();
                for pat in pats {
                    writeln!(yaml, "  - '{pat}'").unwrap();
                }
            }
            writeln!(
                out,
                "<div class=\"panel\"><div class=\"panel-head\">Optional ghost rules ({} uncovered ENOENT probe(s))</div><pre>{}</pre></div>",
                s.uncovered_ghosts_after,
                escape_html(yaml.trim_end())
            )
            .unwrap();
        }
    }

    // Tracked-file × job matrix.
    render_audit_matrix(&mut out, report, repo, rules);

    out.push_str(&page_end(
        "A clean audit describes only the inputs witnessed at that revision and feature set. Observations never authorize skipping a job.",
    ));
    out
}

fn render_audit_matrix(
    out: &mut String,
    report: &Report,
    repo: &Repository,
    rules: Option<&Rules>,
) {
    let mut job_set: BTreeSet<String> = BTreeSet::new();
    if let Some(r) = rules {
        for job in r.job_ids() {
            job_set.insert(job.to_owned());
        }
    }
    for job in report
        .observed_by_job
        .keys()
        .chain(report.ghosts_by_job.keys())
    {
        job_set.insert(job.clone());
    }
    for w in &report.misses {
        job_set.insert(w.job_id.clone());
    }
    for g in &report.ghost_misses {
        job_set.insert(g.job_id.clone());
    }
    let jobs: Vec<String> = job_set.into_iter().collect();

    // Quick lookup maps for misses & ghost misses per (job, path).
    let mut miss_set: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for w in &report.misses {
        miss_set
            .entry(w.job_id.as_str())
            .or_default()
            .insert(w.path.as_str());
    }
    let mut ghost_miss_set: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for g in &report.ghost_misses {
        ghost_miss_set
            .entry(g.job_id.as_str())
            .or_default()
            .insert(g.path.as_str());
    }

    // Classify all tracked paths and ghost paths into priority-ordered buckets:
    // 0 = tracked READ BUT NOT SELECTED (MISS)
    // 1 = GHOST MISS (uncovered ENOENT probe)
    // 2 = tracked READ + covered
    // 3 = GHOST covered
    // 4 = unread tracked BLIND SPOT (ranked by blind_spot_priority)
    // 5 = unread tracked SELECTED
    let mut miss_rows: Vec<String> = Vec::new();
    let mut read_ok_rows: Vec<String> = Vec::new();
    let mut blind_rows: Vec<String> = Vec::new();
    let mut sel_unread_rows: Vec<String> = Vec::new();

    let all_tracked: BTreeSet<String> = if rules.is_some() {
        repo.tracked_paths().clone()
    } else {
        let mut s = BTreeSet::new();
        for paths in report.observed_by_job.values() {
            s.extend(paths.iter().cloned());
        }
        s
    };

    for path in &all_tracked {
        let was_missed = jobs.iter().any(|j| {
            miss_set
                .get(j.as_str())
                .is_some_and(|s| s.contains(path.as_str()))
        });
        let was_read = jobs.iter().any(|j| {
            report
                .observed_by_job
                .get(j)
                .is_some_and(|s| s.contains(path))
        });
        let selected_any = rules.is_some_and(|r| jobs.iter().any(|j| r.explain_job(j, path).0));
        if was_missed {
            miss_rows.push(path.clone());
        } else if was_read {
            read_ok_rows.push(path.clone());
        } else if !selected_any {
            blind_rows.push(path.clone());
        } else {
            sel_unread_rows.push(path.clone());
        }
    }
    blind_rows.sort_by(|a, b| {
        blind_spot_priority(a)
            .cmp(&blind_spot_priority(b))
            .then(a.cmp(b))
    });

    let mut ghost_miss_rows: Vec<String> = Vec::new();
    let mut ghost_ok_rows: Vec<String> = Vec::new();
    if report.check_ghosts {
        let mut all_ghosts: BTreeSet<String> = BTreeSet::new();
        for paths in report.ghosts_by_job.values() {
            all_ghosts.extend(paths.iter().cloned());
        }
        for path in all_ghosts {
            let uncovered = jobs.iter().any(|j| {
                ghost_miss_set
                    .get(j.as_str())
                    .is_some_and(|s| s.contains(path.as_str()))
            });
            if uncovered {
                ghost_miss_rows.push(path);
            } else {
                ghost_ok_rows.push(path);
            }
        }
    }

    out.push_str("<h2>Tracked-file &times; job matrix</h2>\n");
    out.push_str("<div class=\"legend\"><span><span class=\"badge badge-miss\">MISS</span> read but not selected</span><span><span class=\"badge badge-warn\">GHOST</span> ENOENT probe not selected</span><span><span class=\"badge badge-ok\">READ + SEL</span> read and selected</span><span><span class=\"badge badge-sel\">SEL</span> filter selects (unread)</span><span><span class=\"none\">-</span> neither</span></div>\n");

    let mut heads = String::new();
    for job in &jobs {
        write!(heads, "<th scope=\"col\">{}</th>", escape_html(job)).unwrap();
    }

    let write_tracked_row = |dst: &mut String, path: &str, status_badge: &str, row_cls: &str| {
        let crit = if row_cls == " class=\"zero\"" && blind_spot_priority(path) == 0 {
            "<span class=\"badge badge-crit\">build-critical</span>"
        } else {
            ""
        };
        write!(
            dst,
            "<tr{row_cls}><th scope=\"row\">{}{crit}</th><td class=\"left\">{status_badge}</td>",
            escape_html(path)
        )
        .unwrap();
        for job in &jobs {
            let read = report
                .observed_by_job
                .get(job)
                .is_some_and(|s| s.contains(path));
            let missed = miss_set.get(job.as_str()).is_some_and(|s| s.contains(path));
            let covered_read = report
                .covered_by_job
                .get(job)
                .is_some_and(|s| s.contains(path));
            let static_sel = rules.is_some_and(|r| r.explain_job(job, path).0);
            if missed {
                dst.push_str("<td class=\"cell-miss\">MISS</td>");
            } else if read && covered_read {
                dst.push_str("<td class=\"cell-read\">READ + SEL</td>");
            } else if read {
                dst.push_str("<td class=\"cell-miss\">READ</td>");
            } else if static_sel {
                dst.push_str("<td class=\"cell-sel\">SEL</td>");
            } else {
                dst.push_str("<td class=\"none\">-</td>");
            }
        }
        dst.push_str("</tr>\n");
    };

    let write_ghost_row = |dst: &mut String, path: &str, uncovered: bool| {
        let (row_cls, badge) = if uncovered {
            (
                " class=\"row-ghost\"",
                "<span class=\"badge badge-warn\">GHOST</span>",
            )
        } else {
            ("", "<span class=\"badge badge-ok\">GHOST · SEL</span>")
        };
        write!(
            dst,
            "<tr{row_cls}><th scope=\"row\">{}</th><td class=\"left\">{badge}</td>",
            escape_html(path)
        )
        .unwrap();
        for job in &jobs {
            let probed = report
                .ghosts_by_job
                .get(job)
                .is_some_and(|s| s.contains(path));
            let missed = ghost_miss_set
                .get(job.as_str())
                .is_some_and(|s| s.contains(path));
            let covered_ghost = report
                .covered_ghosts_by_job
                .get(job)
                .is_some_and(|s| s.contains(path));
            let static_sel = rules.is_some_and(|r| r.explain_job(job, path).0);
            if missed {
                dst.push_str("<td class=\"cell-ghost\">GHOST MISS</td>");
            } else if probed && covered_ghost {
                dst.push_str("<td class=\"cell-read\">GHOST + SEL</td>");
            } else if static_sel {
                dst.push_str("<td class=\"cell-sel\">SEL</td>");
            } else {
                dst.push_str("<td class=\"none\">-</td>");
            }
        }
        dst.push_str("</tr>\n");
    };

    let primary_count =
        miss_rows.len() + ghost_miss_rows.len() + read_ok_rows.len() + ghost_ok_rows.len();
    let inline_rest = sel_unread_rows.len() + blind_rows.len() <= 60;

    out.push_str("<div class=\"panel\"><div class=\"scroll\"><table>\n");
    writeln!(
        out,
        "<thead><tr><th scope=\"col\">File</th><th scope=\"col\" class=\"left\">Status</th>{heads}</tr></thead>\n<tbody>"
    )
    .unwrap();
    for path in &miss_rows {
        write_tracked_row(
            out,
            path,
            "<span class=\"badge badge-miss\">READ BUT NOT SELECTED</span>",
            " class=\"row-miss\"",
        );
    }
    for path in &ghost_miss_rows {
        write_ghost_row(out, path, true);
    }
    for path in &read_ok_rows {
        write_tracked_row(out, path, "<span class=\"badge badge-ok\">READ</span>", "");
    }
    for path in &ghost_ok_rows {
        write_ghost_row(out, path, false);
    }
    if inline_rest {
        for path in &blind_rows {
            write_tracked_row(
                out,
                path,
                "<span class=\"badge badge-miss\">BLIND SPOT</span>",
                " class=\"zero\"",
            );
        }
        for path in &sel_unread_rows {
            write_tracked_row(
                out,
                path,
                "<span class=\"badge badge-sel\">SELECTED</span>",
                "",
            );
        }
    }
    if primary_count == 0 && (!inline_rest || (blind_rows.is_empty() && sel_unread_rows.is_empty()))
    {
        writeln!(
            out,
            "<tr><td class=\"left none\" colspan=\"{}\">No observed inputs in this report.</td></tr>",
            jobs.len() + 2
        )
        .unwrap();
    }
    out.push_str("</tbody></table></div></div>\n");

    if !inline_rest && (!blind_rows.is_empty() || !sel_unread_rows.is_empty()) {
        writeln!(
            out,
            "<details><summary>Unread tracked files ({} blind spots, {} selected)</summary>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th><th scope=\"col\" class=\"left\">Status</th>{heads}</tr></thead>\n<tbody>",
            blind_rows.len(),
            sel_unread_rows.len()
        )
        .unwrap();
        for path in &blind_rows {
            write_tracked_row(
                out,
                path,
                "<span class=\"badge badge-miss\">BLIND SPOT</span>",
                " class=\"zero\"",
            );
        }
        for path in &sel_unread_rows {
            write_tracked_row(
                out,
                path,
                "<span class=\"badge badge-sel\">SELECTED</span>",
                "",
            );
        }
        out.push_str("</tbody></table></div></details>\n");
    }
}
