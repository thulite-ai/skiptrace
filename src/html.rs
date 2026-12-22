//! Self-contained, script-free HTML reports styled in the Thulite Vein
//! aesthetic (`#000000` OLED ground, sparse static starfield + subtle grain,
//! embedded offline Space Grotesk & JetBrains Mono variable fonts under SIL
//! OFL 1.1, outlined lowercase `thulite` wordmark with a single `#ff2e88` pink
//! i-dot, calm monochrome obsidian panels, zero scripts, zero external requests).

use crate::{
    BlindSpots, MatchReason, Report, Repository, Rules,
    blind::{blind_spot_priority, percent},
    json,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    sync::OnceLock,
};

const SPACE_GROTESK_WOFF2: &[u8] = include_bytes!("fonts/space-grotesk-latin-wght-normal.woff2");
const JETBRAINS_MONO_WOFF2: &[u8] = include_bytes!("fonts/jetbrains-mono-latin-wght-normal.woff2");

/// Minimal standard RFC 4648 base64 encoder (zero dependencies, zero unsafe).
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn font_face_css() -> &'static str {
    static CSS: OnceLock<String> = OnceLock::new();
    CSS.get_or_init(|| {
        let sans = base64_encode(SPACE_GROTESK_WOFF2);
        let mono = base64_encode(JETBRAINS_MONO_WOFF2);
        format!(
            "/* Bundled fonts: Space Grotesk (Copyright 2020 The Space Grotesk Project Authors) and JetBrains Mono (Copyright 2020 The JetBrains Mono Project Authors), SIL Open Font License 1.1; see THIRD_PARTY_NOTICES.md. */\n\
@font-face{{font-family:\"Space Grotesk\";font-style:normal;font-weight:300 700;font-display:swap;src:url(\"data:font/woff2;base64,{sans}\") format(\"woff2\")}}\n\
@font-face{{font-family:\"JetBrains Mono\";font-style:normal;font-weight:100 800;font-display:swap;src:url(\"data:font/woff2;base64,{mono}\") format(\"woff2\")}}\n"
        )
    })
}

/// Escape single-line text for HTML element content and quoted attributes.
/// Control, line-separator, and bidi-reordering characters are spelled out.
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

/// Escape multiline `<pre>` text while preserving real `\n` line breaks.
fn escape_pre(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push('\n'),
            c if json::is_unsafe_display(c) => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out
}

/// Concise rule provenance without repeating the job ID already shown in its column.
fn concise_reason(reason: &MatchReason) -> String {
    match reason {
        MatchReason::UnknownJob => String::from("no filter block"),
        MatchReason::NoMatchingRule => String::from("no rule matched"),
        MatchReason::Included { line, pattern } => format!("matched '{pattern}' (line {line})"),
        MatchReason::Excluded { line, pattern } => {
            format!("excluded by '!{pattern}' (line {line})")
        }
    }
}

/// Quiet sparse night sky matching the Thulite Vein / scopedrift starfield
/// (zero scripts, zero external URLs).
const SKY_SVG: &str = concat!(
    r##"<svg class="sky" viewBox="0 0 1600 1000" preserveAspectRatio="xMidYMid slice" aria-hidden="true">"##,
    r##"<circle cx="58" cy="48" r="1.0" fill="#e6e6e6" opacity="0.28"/>"##,
    r##"<circle cx="142" cy="96" r="1.4" fill="#e6e6e6" opacity="0.48"/>"##,
    r##"<circle cx="218" cy="162" r="1.5" fill="#e6e6e6" opacity="0.54"/>"##,
    r##"<circle cx="294" cy="42" r="0.9" fill="#e6e6e6" opacity="0.24"/>"##,
    r##"<circle cx="368" cy="118" r="1.2" fill="#e6e6e6" opacity="0.38"/>"##,
    r##"<circle cx="446" cy="64" r="1.6" fill="#e6e6e6" opacity="0.58"/>"##,
    r##"<circle cx="522" cy="154" r="1.0" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="604" cy="82" r="1.3" fill="#e6e6e6" opacity="0.44"/>"##,
    r##"<circle cx="688" cy="36" r="1.7" fill="#e6e6e6" opacity="0.62"/>"##,
    r##"<circle cx="764" cy="134" r="1.1" fill="#e6e6e6" opacity="0.30"/>"##,
    r##"<circle cx="848" cy="68" r="0.9" fill="#e6e6e6" opacity="0.22"/>"##,
    r##"<circle cx="932" cy="112" r="1.4" fill="#e6e6e6" opacity="0.46"/>"##,
    r##"<circle cx="1018" cy="48" r="1.2" fill="#e6e6e6" opacity="0.36"/>"##,
    r##"<circle cx="1096" cy="146" r="1.6" fill="#e6e6e6" opacity="0.56"/>"##,
    r##"<circle cx="1184" cy="74" r="1.0" fill="#e6e6e6" opacity="0.28"/>"##,
    r##"<circle cx="1262" cy="132" r="1.5" fill="#e6e6e6" opacity="0.52"/>"##,
    r##"<circle cx="1348" cy="54" r="1.1" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"<circle cx="1432" cy="108" r="1.7" fill="#e6e6e6" opacity="0.64"/>"##,
    r##"<circle cx="1526" cy="62" r="1.2" fill="#e6e6e6" opacity="0.40"/>"##,
    r##"<circle cx="1568" cy="176" r="0.9" fill="#e6e6e6" opacity="0.24"/>"##,
    r##"<circle cx="46" cy="248" r="1.3" fill="#e6e6e6" opacity="0.44"/>"##,
    r##"<circle cx="128" cy="312" r="1.0" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="242" cy="264" r="1.6" fill="#e6e6e6" opacity="0.54"/>"##,
    r##"<circle cx="334" cy="218" r="0.9" fill="#e6e6e6" opacity="0.20"/>"##,
    r##"<circle cx="478" cy="242" r="1.2" fill="#e6e6e6" opacity="0.32"/>"##,
    r##"<circle cx="642" cy="214" r="1.0" fill="#e6e6e6" opacity="0.24"/>"##,
    r##"<circle cx="816" cy="238" r="1.4" fill="#e6e6e6" opacity="0.38"/>"##,
    r##"<circle cx="994" cy="206" r="1.1" fill="#e6e6e6" opacity="0.28"/>"##,
    r##"<circle cx="1162" cy="246" r="1.5" fill="#e6e6e6" opacity="0.46"/>"##,
    r##"<circle cx="1318" cy="216" r="1.0" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="1446" cy="278" r="1.3" fill="#e6e6e6" opacity="0.42"/>"##,
    r##"<circle cx="1548" cy="336" r="1.7" fill="#e6e6e6" opacity="0.60"/>"##,
    r##"<circle cx="82" cy="414" r="1.5" fill="#e6e6e6" opacity="0.50"/>"##,
    r##"<circle cx="174" cy="468" r="0.9" fill="#e6e6e6" opacity="0.22"/>"##,
    r##"<circle cx="286" cy="396" r="1.1" fill="#e6e6e6" opacity="0.30"/>"##,
    r##"<circle cx="512" cy="428" r="1.0" fill="#e6e6e6" opacity="0.22"/>"##,
    r##"<circle cx="748" cy="382" r="1.2" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="1064" cy="412" r="0.9" fill="#e6e6e6" opacity="0.20"/>"##,
    r##"<circle cx="1296" cy="386" r="1.3" fill="#e6e6e6" opacity="0.36"/>"##,
    r##"<circle cx="1418" cy="458" r="1.6" fill="#e6e6e6" opacity="0.52"/>"##,
    r##"<circle cx="1562" cy="494" r="1.1" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"<circle cx="38" cy="564" r="1.2" fill="#e6e6e6" opacity="0.38"/>"##,
    r##"<circle cx="116" cy="618" r="1.7" fill="#e6e6e6" opacity="0.62"/>"##,
    r##"<circle cx="224" cy="548" r="1.0" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="394" cy="592" r="1.3" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"<circle cx="672" cy="564" r="0.9" fill="#e6e6e6" opacity="0.20"/>"##,
    r##"<circle cx="918" cy="608" r="1.1" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="1214" cy="556" r="1.4" fill="#e6e6e6" opacity="0.40"/>"##,
    r##"<circle cx="1386" cy="612" r="1.0" fill="#e6e6e6" opacity="0.28"/>"##,
    r##"<circle cx="1512" cy="586" r="1.5" fill="#e6e6e6" opacity="0.48"/>"##,
    r##"<circle cx="54" cy="724" r="1.6" fill="#e6e6e6" opacity="0.54"/>"##,
    r##"<circle cx="168" cy="778" r="1.1" fill="#e6e6e6" opacity="0.32"/>"##,
    r##"<circle cx="292" cy="712" r="1.4" fill="#e6e6e6" opacity="0.44"/>"##,
    r##"<circle cx="468" cy="756" r="0.9" fill="#e6e6e6" opacity="0.24"/>"##,
    r##"<circle cx="614" cy="728" r="1.2" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"<circle cx="792" cy="768" r="1.5" fill="#e6e6e6" opacity="0.46"/>"##,
    r##"<circle cx="964" cy="734" r="1.0" fill="#e6e6e6" opacity="0.26"/>"##,
    r##"<circle cx="1142" cy="774" r="1.3" fill="#e6e6e6" opacity="0.40"/>"##,
    r##"<circle cx="1328" cy="718" r="1.6" fill="#e6e6e6" opacity="0.56"/>"##,
    r##"<circle cx="1476" cy="762" r="1.1" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"<circle cx="1564" cy="704" r="1.4" fill="#e6e6e6" opacity="0.46"/>"##,
    r##"<circle cx="76" cy="912" r="1.3" fill="#e6e6e6" opacity="0.40"/>"##,
    r##"<circle cx="212" cy="868" r="1.0" fill="#e6e6e6" opacity="0.28"/>"##,
    r##"<circle cx="386" cy="934" r="1.5" fill="#e6e6e6" opacity="0.50"/>"##,
    r##"<circle cx="554" cy="884" r="1.1" fill="#e6e6e6" opacity="0.30"/>"##,
    r##"<circle cx="718" cy="948" r="1.7" fill="#e6e6e6" opacity="0.65"/>"##,
    r##"<circle cx="884" cy="896" r="0.9" fill="#e6e6e6" opacity="0.22"/>"##,
    r##"<circle cx="1046" cy="942" r="1.4" fill="#e6e6e6" opacity="0.46"/>"##,
    r##"<circle cx="1224" cy="886" r="1.2" fill="#e6e6e6" opacity="0.36"/>"##,
    r##"<circle cx="1378" cy="952" r="1.6" fill="#e6e6e6" opacity="0.58"/>"##,
    r##"<circle cx="1518" cy="916" r="1.1" fill="#e6e6e6" opacity="0.34"/>"##,
    r##"</svg>"##,
);

const GRAIN_SVG: &str = concat!(
    r#"<svg class="grain" aria-hidden="true">"#,
    r#"<filter id="thulite-grain">"#,
    r#"<feTurbulence type="fractalNoise" baseFrequency="0.80" numOctaves="3" stitchTiles="stitch"/>"#,
    r#"</filter>"#,
    r#"<rect width="100%" height="100%" filter="url(#thulite-grain)"/>"#,
    r#"</svg>"#,
);

/// Outlined lowercase `thulite` wordmark (`viewBox="0 0 544 142"`) with the
/// single `#ff2e88` pink i-dot (exact geometry from Thulite Vein brand spec).
const WORDMARK_SVG: &str = concat!(
    r#"<svg class="mark" viewBox="0 0 544 142" role="img" aria-label="thulite">"#,
    r##"<g fill="#f3f3f3" fill-rule="evenodd">"##,
    r#"<path d="M14 20Q14 17 17 17H39Q42 17 42 20V41H64Q67 41 67 44V63Q67 66 64 66H42V98Q42 113 57 113Q62 113 67 111V137Q60 140 52 140Q14 140 14 102V66H3Q0 66 0 63V44Q0 41 3 41H14Z"/>"#,
    r#"<path d="M82 2H107Q109 2 109 4V53Q122 39 140 39Q175 39 175 81V138H147V85Q147 64 129 64Q109 64 109 85V138H80V4Q80 2 82 2Z"/>"#,
    r#"<path d="M190 41H214Q217 41 217 44V96Q217 117 237 117Q257 117 257 96V44Q257 41 260 41H284V138H258V126Q246 141 228 141Q189 141 189 100V44Q189 41 190 41Z"/>"#,
    r#"<path d="M299 2H324Q326 2 326 4V136Q326 138 324 138H299Q297 138 297 136V4Q297 2 299 2Z"/>"#,
    r#"<path d="M341 41H366Q368 41 368 43V136Q368 138 366 138H341Q339 138 339 136V43Q339 41 341 41Z"/>"#,
    r#"<path d="M393 20Q393 17 396 17H418Q421 17 421 20V41H443Q446 41 446 44V63Q446 66 443 66H421V98Q421 113 436 113Q441 113 446 111V137Q439 140 431 140Q393 140 393 102V66H382Q379 66 379 63V44Q379 41 382 41H393Z"/>"#,
    r#"<path d="M544 98H476Q479 117 499 117Q513 117 522 107L540 123Q525 142 499 142Q450 142 450 91Q450 39 497 39Q544 39 544 90ZM476 79H516Q512 63 497 63Q481 63 476 79Z"/>"#,
    r#"</g>"#,
    r##"<circle cx="353.5" cy="15.5" r="15.5" fill="#ff2e88"/>"##,
    r#"</svg>"#,
);

const STYLE: &str = r#"
:root{
  color-scheme:dark;
  forced-color-adjust:none;
  --ink-0:#000000;
  --ink-1:#070709;
  --surface:rgb(12 12 15 / 0.84);
  --surface-head:rgb(17 17 21 / 0.92);
  --surface-hover:rgb(22 22 27 / 0.92);
  --line:rgb(255 255 255 / 0.09);
  --line-strong:rgb(255 255 255 / 0.18);
  --calcite:#f3f3f3;
  --calcite-2:#b4b4b4;
  --hornblende:#a6a6a6;
  --quiet:rgb(255 255 255 / 0.26);
  --thulite:#ff2e88;
  --selection:#282828;
  --fail:#ef7467;
  --pass:#6fd19c;
  --open:#e2bd6d;
  --font-sans:"Space Grotesk",ui-sans-serif,system-ui,-apple-system,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;
  --ease-out:cubic-bezier(0.2,0.8,0.2,1);
  --state:var(--hornblende);
}
*{box-sizing:border-box;font-variant-ligatures:no-contextual!important}
::selection{background:var(--selection);color:var(--calcite)}
:focus-visible{outline:2px solid var(--thulite);outline-offset:3px}
html,body{
  margin:0;
  min-height:100%;
  background:var(--ink-0);
  color:var(--calcite);
  font:400 16px/1.55 var(--font-sans);
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
a{
  color:var(--calcite);
  text-decoration:none;
  padding-bottom:2px;
  border-bottom:1px solid transparent;
  transition:color 160ms var(--ease-out),border-color 280ms var(--ease-out);
}
a:hover,a:focus-visible{border-bottom-color:var(--thulite)}
.sky{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none}
.grain{position:fixed;inset:0;width:100%;height:100%;z-index:1;pointer-events:none;opacity:0.032;mix-blend-mode:overlay}
.bar,.top,main,footer{position:relative;z-index:2}
.bar{
  position:sticky;
  top:0;
  z-index:10;
  border-bottom:1px solid var(--line);
  background:rgb(0 0 0 / 0.72);
  backdrop-filter:blur(10px);
  -webkit-backdrop-filter:blur(10px);
}
.bar-inner,.top,main,footer{
  max-width:1180px;
  margin-inline:auto;
  padding-inline:28px;
}
.bar-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  min-height:60px;
  gap:16px;
}
.brand{display:flex;align-items:center;gap:14px}
.mark{display:block;height:22px;width:auto}
.sep{width:1px;height:18px;background:var(--line-strong)}
.product{
  font:500 0.8125rem/1 var(--font-mono);
  letter-spacing:0.14em;
  text-transform:uppercase;
  color:var(--calcite-2);
}
.bar-meta{
  font:400 0.8125rem/1 var(--font-mono);
  letter-spacing:0.04em;
  color:var(--hornblende);
}
.top{padding-top:36px}
.eyebrow{
  margin:0 0 10px;
  font:400 0.75rem/1.4 var(--font-mono);
  letter-spacing:0.12em;
  text-transform:uppercase;
  color:var(--hornblende);
}
h1{
  margin:0;
  font-size:clamp(2rem,3.2vw,2.65rem);
  font-weight:500;
  line-height:1.06;
  letter-spacing:-0.03em;
  color:var(--calcite);
}
.period{color:var(--thulite);margin-left:1px}
.lead{
  margin:10px 0 24px;
  max-width:72ch;
  font-size:0.975rem;
  color:var(--hornblende);
}
h2{
  margin:28px 0 10px;
  font:500 0.75rem/1.4 var(--font-mono);
  letter-spacing:0.12em;
  text-transform:uppercase;
  color:var(--hornblende);
}
.verdict{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  gap:6px 18px;
  padding:14px 18px;
  border:1px solid color-mix(in srgb,var(--state) 34%,var(--line));
  border-radius:8px;
  background:var(--surface);
}
.verdict[data-state="pass"]{--state:var(--pass)}
.verdict[data-state="fail"]{--state:var(--fail)}
.verdict[data-state="error"]{--state:var(--open)}
.verdict p{margin:0}
.status{
  font:600 1.02rem/1.2 var(--font-mono);
  letter-spacing:0.04em;
  text-transform:uppercase;
  color:var(--state);
}
.counts{
  font:400 0.84rem/1.4 var(--font-mono);
  font-variant-numeric:tabular-nums;
  color:var(--calcite-2);
  overflow-wrap:anywhere;
}
.verdict .verdict-meta{
  margin-left:auto;
  font:400 0.8125rem/1 var(--font-mono);
  font-variant-numeric:tabular-nums;
  color:var(--hornblende);
}
.ledger{
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  margin-top:12px;
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--surface);
  overflow:hidden;
}
.ledger-cell{
  padding:12px 16px;
  border-right:1px solid var(--line);
}
.ledger-cell:last-child{border-right:none}
.ledger-k{
  font:400 0.72rem/1.3 var(--font-mono);
  letter-spacing:0.1em;
  text-transform:uppercase;
  color:var(--hornblende);
}
.ledger-v{
  margin-top:4px;
  font:500 1.15rem/1.2 var(--font-mono);
  font-variant-numeric:tabular-nums;
  color:var(--calcite);
}
.panel{
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--surface);
  overflow:hidden;
}
.panel-head{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  justify-content:space-between;
  min-height:44px;
  gap:6px 14px;
  padding:10px 16px;
  border-bottom:1px solid var(--line);
  background:var(--surface-head);
}
.panel-title{
  font:500 0.8125rem/1.3 var(--font-mono);
  color:var(--calcite);
}
.panel-meta{
  font:400 0.78rem/1.4 var(--font-mono);
  font-variant-numeric:tabular-nums;
  color:var(--hornblende);
}
.split{
  display:grid;
  grid-template-columns:repeat(2,minmax(0,1fr));
  gap:16px;
}
.scroll{overflow-x:auto}
table{
  width:100%;
  border-collapse:collapse;
  font-variant-numeric:tabular-nums;
}
th,td{
  padding:9px 14px;
  border-bottom:1px solid var(--line);
  text-align:right;
  white-space:nowrap;
}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:none}
th:first-child,th.left,td.left{text-align:left}
th.col-tight{width:1%;padding-right:24px}
thead th{
  background:var(--surface-head);
  color:var(--hornblende);
  font:500 0.72rem/1.35 var(--font-mono);
  letter-spacing:0.09em;
  text-transform:uppercase;
}
tbody th{
  font:400 0.8125rem/1.45 var(--font-mono);
  color:var(--calcite);
}
tbody td{
  font:400 0.8125rem/1.45 var(--font-mono);
  color:var(--calcite-2);
}
.t-fail{color:var(--fail);font-weight:600}
.t-open{color:var(--open);font-weight:600}
.t-pass{color:var(--pass);font-weight:500}
.t-sel{color:var(--calcite-2)}
.t-muted{color:var(--hornblende)}
.t-quiet{color:var(--quiet)}
.note-inline{
  margin-left:10px;
  font:400 0.72rem/1 var(--font-mono);
  letter-spacing:0.04em;
  color:var(--fail);
}
.note-muted{
  margin-left:10px;
  font:400 0.72rem/1 var(--font-mono);
  color:var(--hornblende);
}
.legend{
  display:flex;
  flex-wrap:wrap;
  gap:4px 18px;
  margin:0 0 10px;
  font:400 0.76rem/1.5 var(--font-mono);
  color:var(--hornblende);
}
.legend span{display:inline-flex;align-items:baseline;gap:6px}
.legend b{font-weight:600}
pre{
  margin:0;
  padding:14px 16px;
  overflow-x:auto;
  font:400 12.5px/1.62 var(--font-mono);
  font-variant-numeric:tabular-nums;
  color:var(--calcite);
  tab-size:2;
}
details{
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--surface);
  overflow:hidden;
}
summary{
  cursor:pointer;
  padding:11px 16px;
  font:400 0.8125rem/1.4 var(--font-mono);
  color:var(--calcite-2);
  background:var(--surface-head);
}
summary:hover{color:var(--calcite)}
details[open] summary{border-bottom:1px solid var(--line)}
.empty-note{
  padding:14px 16px;
  margin:0;
  font:400 0.85rem/1.5 var(--font-sans);
  color:var(--hornblende);
}
footer p{
  margin:36px 0 52px;
  padding-top:20px;
  border-top:1px solid var(--line);
  max-width:74ch;
  font-size:0.84rem;
  color:var(--hornblende);
}
@media(prefers-reduced-motion:reduce){
  *{transition:none!important}
}
@media(prefers-reduced-transparency:reduce){
  .grain{display:none}
  .bar{backdrop-filter:none;-webkit-backdrop-filter:none;background:var(--ink-0)}
  :root{--surface:#0c0c0f;--surface-head:#111115}
}
@media(prefers-contrast:more){
  :root{
    --line:rgb(255 255 255 / 0.24);
    --line-strong:rgb(255 255 255 / 0.42);
    --calcite-2:#d6d6d6;
    --hornblende:#c4c4c4;
  }
}
@media(max-width:760px){
  .bar-inner,.top,main,footer{padding-inline:16px}
  .top{padding-top:24px}
  .split{grid-template-columns:minmax(0,1fr)}
  .ledger{grid-template-columns:repeat(2,minmax(0,1fr))}
  .ledger-cell{border-bottom:1px solid var(--line)}
  .verdict .verdict-meta{margin-left:0}
}
@media print{
  .sky,.grain{display:none}
  .bar{position:static;background:var(--ink-0)}
}
"#;

fn page_start(title: &str, eyebrow: &str, heading: &str, lead: &str) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let fonts = font_face_css();
    let preview = crate::preview::CSS;
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"dark\">\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'\">\n\
<title>{title_esc} · skiptrace</title>\n\
<style>\n\
{fonts}{STYLE}{preview}</style>\n\
</head>\n\
<body>\n\
{SKY_SVG}\n\
{GRAIN_SVG}\n\
<nav class=\"bar\" aria-label=\"Thulite skiptrace\">\n\
  <div class=\"bar-inner\">\n\
    <div class=\"brand\">\n\
      {WORDMARK_SVG}\n\
      <span class=\"sep\" aria-hidden=\"true\"></span>\n\
      <span class=\"product\">SKIPTRACE</span>\n\
    </div>\n\
    <span class=\"bar-meta\">v{version}</span>\n\
  </div>\n\
</nav>\n\
<header class=\"top\">\n\
  <p class=\"eyebrow\">{eyebrow_esc}</p>\n\
  <h1>{heading_esc}<span class=\"period\">.</span></h1>\n\
  <p class=\"lead\">{lead_esc}</p>\n\
</header>\n\
<main>\n",
        title_esc = escape_html(title),
        eyebrow_esc = escape_html(eyebrow),
        heading_esc = escape_html(heading),
        lead_esc = escape_html(lead),
    )
}

fn page_end(footer_note: &str) -> String {
    format!(
        "</main>\n<footer>\n  <p>{}</p>\n</footer>\n</body>\n</html>\n",
        escape_html(footer_note)
    )
}

fn blind_tier_label(path: &str) -> (&'static str, &'static str) {
    match blind_spot_priority(path) {
        0 => ("build-critical", "t-fail"),
        1 => ("code / asset", "t-sel"),
        _ => ("docs / meta", "t-muted"),
    }
}

pub(crate) fn plural(n: usize, singular: &str, plural_word: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural_word}")
    }
}

/// Render a standalone Vein-styled HTML page for `skiptrace blind-spots --html`.
pub(crate) fn render_blind_spots(matrix: &BlindSpots) -> String {
    let mut out = page_start(
        "CI blind spots",
        "Static coverage · offline report",
        "CI blind spots",
        "Every tracked file matched against every configured CI job filter, with build-critical blind spots ranked first.",
    );

    let blind = matrix.blind_count();
    let tracked = matrix.tracked_files();
    let covered = matrix.covered_files();
    let pct = percent(covered, tracked);

    let (state, status, counts) = if blind == 0 {
        (
            "pass",
            "COVERED",
            format!("0 of {tracked} tracked files selected by 0 jobs · {pct}% covered"),
        )
    } else {
        (
            "fail",
            "BLIND SPOTS",
            format!("{blind} of {tracked} tracked files selected by 0 jobs · {pct}% covered"),
        )
    };
    writeln!(
        out,
        "<div class=\"verdict\" data-state=\"{state}\">\n  <p class=\"status\">{status}</p>\n  <p class=\"counts\">{}</p>\n  <p class=\"verdict-meta\">{}</p>\n</div>",
        escape_html(&counts),
        plural(matrix.jobs.len(), "job", "jobs")
    )
    .unwrap();

    // Single calm hairline-divided horizontal ledger strip.
    writeln!(
        out,
        "<div class=\"ledger\" aria-label=\"Summary\">\n\
  <div class=\"ledger-cell\"><div class=\"ledger-k\">Tracked</div><div class=\"ledger-v\">{tracked}</div></div>\n\
  <div class=\"ledger-cell\"><div class=\"ledger-k\">Covered</div><div class=\"ledger-v t-pass\">{covered}</div></div>\n\
  <div class=\"ledger-cell\"><div class=\"ledger-k\">Blind spots</div><div class=\"ledger-v {}\">{blind}</div></div>\n\
  <div class=\"ledger-cell\"><div class=\"ledger-k\">Coverage</div><div class=\"ledger-v\">{pct}%</div></div>\n\
</div>",
        if blind == 0 { "t-pass" } else { "t-fail" }
    )
    .unwrap();

    // Jobs table.
    out.push_str("<h2>Jobs</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Job</th><th scope=\"col\">Files</th><th scope=\"col\">Share</th><th scope=\"col\">Status</th></tr></thead>\n<tbody>\n");
    for (job, job_cov) in &matrix.jobs {
        let share = percent(*job_cov, tracked);
        let (share_cls, note) = if *job_cov == 0 {
            ("t-fail", "<span class=\"t-fail\">covers nothing</span>")
        } else {
            ("t-sel", "<span class=\"t-muted\">active</span>")
        };
        writeln!(
            out,
            "<tr><th scope=\"row\">{}</th><td>{job_cov}</td><td class=\"{share_cls}\">{share}%</td><td>{note}</td></tr>",
            escape_html(job),
        )
        .unwrap();
    }
    out.push_str("</tbody></table></div></div>\n");

    // Directories table.
    out.push_str("<h2>Directories</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Directory</th><th scope=\"col\">Tracked</th><th scope=\"col\">Blind</th>");
    let mut heads = String::new();
    for (job, _) in &matrix.jobs {
        write!(heads, "<th scope=\"col\">{}</th>", escape_html(job)).unwrap();
    }
    writeln!(
        out,
        "{heads}<th scope=\"col\">Status</th></tr></thead>\n<tbody>"
    )
    .unwrap();
    for (path, dir) in &matrix.directories {
        let missing = dir.tracked_files - dir.covered_files;
        let blind_cls = if missing == 0 { "t-quiet" } else { "t-fail" };
        let status_cell = if dir.covered_files == 0 {
            "<span class=\"t-fail\">zero coverage</span>"
        } else if missing > 0 {
            "<span class=\"t-open\">partial</span>"
        } else {
            "<span class=\"t-pass\">covered</span>"
        };
        write!(
            out,
            "<tr><th scope=\"row\">{}</th><td>{}</td><td class=\"{blind_cls}\">{missing}</td>",
            escape_html(path),
            dir.tracked_files,
        )
        .unwrap();
        for n in &dir.per_job {
            let cls = if *n == 0 {
                "t-quiet"
            } else if *n == dir.tracked_files {
                "t-pass"
            } else {
                "t-sel"
            };
            write!(out, "<td class=\"{cls}\">{n}</td>").unwrap();
        }
        writeln!(out, "<td>{status_cell}</td></tr>").unwrap();
    }
    out.push_str("</tbody></table></div></div>\n");

    // Ranked blind spots ledger.
    out.push_str("<h2>Blind spots · ranked by risk</h2>\n<div class=\"panel\">");
    if blind == 0 {
        out.push_str(
            "<p class=\"empty-note\">Every tracked file is selected by at least one job.</p>",
        );
    } else {
        out.push_str("<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th><th scope=\"col\">Tier</th></tr></thead>\n<tbody>\n");
        for path in matrix.uncovered() {
            let (tier, cls) = blind_tier_label(path);
            writeln!(
                out,
                "<tr><th scope=\"row\">{}</th><td class=\"{cls}\">{tier}</td></tr>",
                escape_html(path)
            )
            .unwrap();
        }
        out.push_str("</tbody></table></div>");
    }
    out.push_str("</div>\n");

    // Complete file matrix.
    let open_attr = if tracked <= 80 { " open" } else { "" };
    writeln!(
        out,
        "<h2>File matrix</h2>\n<details{open_attr}><summary>All {tracked} tracked files</summary>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th>{heads}</tr></thead>\n<tbody>"
    )
    .unwrap();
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
        let note = if is_blind && blind_spot_priority(path) == 0 {
            "<span class=\"note-inline\">build-critical</span>"
        } else if is_blind {
            "<span class=\"note-muted\">blind</span>"
        } else {
            ""
        };
        write!(
            out,
            "<tr><th scope=\"row\">{}{note}</th>",
            escape_html(path)
        )
        .unwrap();
        for selected in row {
            out.push_str(if *selected {
                "<td class=\"t-pass\">SEL</td>"
            } else {
                "<td class=\"t-quiet\">—</td>"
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
/// and `skiptrace run --html`, with a compact `scopedrift`-style verdict bar,
/// single-row scannable findings ledger, crisp multiline YAML suggestions, and
/// a flat obsidian tracked-file × job matrix.
pub(crate) fn render_audit(
    report: &Report,
    repo: &Repository,
    rules: Option<&Rules>,
    base: Option<&Rules>,
) -> String {
    let mut out = page_start(
        "Path filter audit",
        "Observed inputs · offline report",
        "Path filter audit",
        "Tracked inputs and missing-file probes witnessed during execution, checked against CI job path filters.",
    );

    let code = report.exit_code();
    let (state, status) = match code {
        0 => ("pass", "PASS"),
        1 => ("fail", "FAIL"),
        _ => ("error", "UNKNOWN"),
    };
    let mut summary_parts = vec![
        format!("exit {code}"),
        format!(
            "{} of {}",
            plural(report.misses.len(), "miss", "misses"),
            plural(report.checked_paths, "input", "inputs")
        ),
    ];
    if report.check_ghosts {
        summary_parts.push(format!(
            "{} of {}",
            plural(report.ghost_misses.len(), "ghost miss", "ghost misses"),
            plural(report.checked_ghost_paths, "probe", "probes")
        ));
    }
    let issues = report.unknown_traces + report.evidence_gaps.len() + report.errors.len();
    summary_parts.push(format!("{issues} unknown"));
    let right_meta = format!("{} covered", report.covered_paths);

    writeln!(
        out,
        "<div class=\"verdict\" data-state=\"{state}\">\n  <p class=\"status\">{status}</p>\n  <p class=\"counts\">{}</p>\n  <p class=\"verdict-meta\">{}</p>\n</div>",
        escape_html(&summary_parts.join(" · ")),
        escape_html(&right_meta),
    )
    .unwrap();

    if let Some(rules) = rules
        && (base.is_some() || report.suggestion.is_some())
    {
        crate::preview::render(&mut out, report, rules, base);
    }
    // Trace / policy diagnostics (exit 2).
    if !report.errors.is_empty()
        || !report.evidence_gaps.is_empty()
        || !report.incomplete.is_empty()
        || !report.absent.is_empty()
    {
        out.push_str("<h2>Trace &amp; evidence diagnostics</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Kind</th><th scope=\"col\" class=\"left\">Detail</th></tr></thead>\n<tbody>\n");
        for item in &report.incomplete {
            writeln!(
                out,
                "<tr><th scope=\"row\" class=\"t-open\">INCOMPLETE</th><td class=\"left\">job {} at {}</td></tr>",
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
                "<tr><th scope=\"row\" class=\"t-open\">ABSENT</th><td class=\"left\">{}</td></tr>",
                escape_html(&desc)
            )
            .unwrap();
        }
        for gap in &report.evidence_gaps {
            writeln!(
                out,
                "<tr><th scope=\"row\" class=\"t-open\">GAP</th><td class=\"left\">{}</td></tr>",
                escape_html(gap)
            )
            .unwrap();
        }
        for err in &report.errors {
            writeln!(
                out,
                "<tr><th scope=\"row\" class=\"t-fail\">UNKNOWN</th><td class=\"left\">{}</td></tr>",
                escape_html(err)
            )
            .unwrap();
        }
        out.push_str("</tbody></table></div></div>\n");
    }

    // Compact single-row findings ledger (no repeated boilerplate cards).
    if !report.misses.is_empty() || !report.ghost_misses.is_empty() {
        out.push_str("<h2>Witnessed findings</h2>\n<div class=\"panel\"><div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\" class=\"col-tight\">Kind</th><th scope=\"col\" class=\"left\">Path</th><th scope=\"col\" class=\"left col-tight\">Job</th><th scope=\"col\">Reason</th></tr></thead>\n<tbody>\n");
        for w in &report.misses {
            let detail = w
                .reason
                .as_ref()
                .map_or_else(|| String::from("read, not selected"), concise_reason);
            writeln!(
                out,
                "<tr><th scope=\"row\" class=\"t-fail col-tight\">MISS</th><td class=\"left\">{}</td><td class=\"left t-sel\">{}</td><td class=\"t-muted\">{}</td></tr>",
                escape_html(&w.path),
                escape_html(&w.job_id),
                escape_html(&detail),
            )
            .unwrap();
        }
        for g in &report.ghost_misses {
            let detail = match &g.reason {
                Some(r) => format!("ENOENT · {}", concise_reason(r)),
                None => String::from("ENOENT · not selected"),
            };
            writeln!(
                out,
                "<tr><th scope=\"row\" class=\"t-open col-tight\">GHOST</th><td class=\"left\">{}</td><td class=\"left t-sel\">{}</td><td class=\"t-muted\">{}</td></tr>",
                escape_html(&g.path),
                escape_html(&g.job_id),
                escape_html(&detail),
            )
            .unwrap();
        }
        out.push_str("</tbody></table></div></div>\n");
    }

    // Rule suggestions (clean multiline YAML with real newlines; 2-column split when ghost tier present).
    if let Some(reason) = &report.suggestion_suppressed {
        writeln!(
            out,
            "<h2>Rule suggestions</h2>\n<div class=\"panel\"><div class=\"panel-head\"><span class=\"panel-title t-open\">SUPPRESSED</span><span class=\"panel-meta\">{}</span></div></div>",
            escape_html(reason)
        )
        .unwrap();
    } else if let Some(s) = &report.suggestion {
        out.push_str("<h2>Rule suggestions</h2>\n");
        if !s.refused.is_empty() {
            out.push_str("<div class=\"panel\"><div class=\"panel-head\"><span class=\"panel-title t-open\">REFUSED</span><span class=\"panel-meta\">path cannot be represented literally in active dialect</span></div><div class=\"scroll\"><table><tbody>\n");
            for r in &s.refused {
                writeln!(
                    out,
                    "<tr><th scope=\"row\">{}</th><td class=\"left t-sel\">{}</td><td class=\"t-muted\">{}</td></tr>",
                    escape_html(&r.path),
                    escape_html(&r.job_id),
                    escape_html(&r.reason),
                )
                .unwrap();
            }
            out.push_str("</tbody></table></div></div>\n");
        } else {
            let has_tracked = !s.additions.is_empty();
            let has_ghost = s.ghosts_checked && !s.ghost_additions.is_empty();
            if has_tracked && has_ghost {
                out.push_str("<div class=\"split\">\n");
            }
            if has_tracked {
                let mut yaml = String::new();
                for (job, pats) in &s.additions {
                    writeln!(yaml, "{job}:").unwrap();
                    for pat in pats {
                        writeln!(yaml, "  - '{pat}'").unwrap();
                    }
                }
                let ghost_suffix = if s.ghosts_checked && !has_ghost {
                    format!(
                        " · {} uncovered",
                        plural(s.uncovered_ghosts_after, "ghost", "ghosts")
                    )
                } else {
                    String::new()
                };
                writeln!(
                    out,
                    "<div class=\"panel\">\n\
  <div class=\"panel-head\">\n\
    <span class=\"panel-title\">Tracked inputs</span>\n\
    <span class=\"panel-meta\">{} -&gt; <span class=\"t-pass\">{} misses</span> · +{} tracked ({} collateral){}</span>\n\
  </div>\n\
  <pre>{}</pre>\n\
</div>",
                    s.before_misses,
                    s.after_misses,
                    s.additional_tracked_paths,
                    s.collateral_tracked_paths,
                    escape_html(&ghost_suffix),
                    escape_pre(yaml.trim_end()),
                )
                .unwrap();
            }
            if has_ghost {
                let mut yaml = String::new();
                for (job, pats) in &s.ghost_additions {
                    writeln!(yaml, "{job}:").unwrap();
                    for pat in pats {
                        writeln!(yaml, "  - '{pat}'").unwrap();
                    }
                }
                writeln!(
                    out,
                    "<div class=\"panel\">\n\
  <div class=\"panel-head\">\n\
    <span class=\"panel-title\">Optional ghost rules</span>\n\
    <span class=\"panel-meta\"><span class=\"t-open\">{} uncovered</span></span>\n\
  </div>\n\
  <pre>{}</pre>\n\
</div>",
                    plural(s.uncovered_ghosts_after, "ENOENT probe", "ENOENT probes"),
                    escape_pre(yaml.trim_end()),
                )
                .unwrap();
            }
            if has_tracked && has_ghost {
                out.push_str("</div>\n");
            }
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
    out.push_str(
        "<div class=\"legend\">\
<span><b class=\"t-fail\">MISS</b> read but not selected</span>\
<span><b class=\"t-open\">GHOST</b> ENOENT probe not selected</span>\
<span><b class=\"t-pass\">READ</b> read &amp; selected</span>\
<span><b class=\"t-sel\">SEL</b> filter selects</span>\
<span><b class=\"t-quiet\">—</b> neither</span>\
</div>\n",
    );

    let mut heads = String::new();
    for job in &jobs {
        write!(heads, "<th scope=\"col\">{}</th>", escape_html(job)).unwrap();
    }

    let write_tracked_row =
        |dst: &mut String, path: &str, state_label: &str, state_cls: &str, crit_note: bool| {
            let note = if crit_note && blind_spot_priority(path) == 0 {
                "<span class=\"note-inline\">build-critical</span>"
            } else {
                ""
            };
            write!(
            dst,
            "<tr><th scope=\"row\">{}{note}</th><td class=\"left {state_cls}\">{state_label}</td>",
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
                    dst.push_str("<td class=\"t-fail\">MISS</td>");
                } else if read && covered_read {
                    dst.push_str("<td class=\"t-pass\">READ</td>");
                } else if read {
                    dst.push_str("<td class=\"t-fail\">READ</td>");
                } else if static_sel {
                    dst.push_str("<td class=\"t-sel\">SEL</td>");
                } else {
                    dst.push_str("<td class=\"t-quiet\">—</td>");
                }
            }
            dst.push_str("</tr>\n");
        };

    let write_ghost_row = |dst: &mut String, path: &str, uncovered: bool| {
        let (state_label, state_cls) = if uncovered {
            ("GHOST", "t-open")
        } else {
            ("GHOST · SEL", "t-pass")
        };
        write!(
            dst,
            "<tr><th scope=\"row\">{}</th><td class=\"left {state_cls}\">{state_label}</td>",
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
                dst.push_str("<td class=\"t-open\">GHOST</td>");
            } else if probed && covered_ghost {
                dst.push_str("<td class=\"t-pass\">GHOST</td>");
            } else if static_sel {
                dst.push_str("<td class=\"t-sel\">SEL</td>");
            } else {
                dst.push_str("<td class=\"t-quiet\">—</td>");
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
        "<thead><tr><th scope=\"col\">File</th><th scope=\"col\" class=\"left\">State</th>{heads}</tr></thead>\n<tbody>"
    )
    .unwrap();
    for path in &miss_rows {
        write_tracked_row(out, path, "MISS", "t-fail", false);
    }
    for path in &ghost_miss_rows {
        write_ghost_row(out, path, true);
    }
    for path in &read_ok_rows {
        write_tracked_row(out, path, "READ", "t-pass", false);
    }
    for path in &ghost_ok_rows {
        write_ghost_row(out, path, false);
    }
    if inline_rest {
        for path in &blind_rows {
            let cls = if blind_spot_priority(path) == 0 {
                "t-fail"
            } else {
                "t-muted"
            };
            write_tracked_row(out, path, "BLIND", cls, true);
        }
        for path in &sel_unread_rows {
            write_tracked_row(out, path, "SEL", "t-muted", false);
        }
    }
    if primary_count == 0 && (!inline_rest || (blind_rows.is_empty() && sel_unread_rows.is_empty()))
    {
        writeln!(
            out,
            "<tr><td class=\"left t-muted\" colspan=\"{}\">No observed inputs in this report.</td></tr>",
            jobs.len() + 2
        )
        .unwrap();
    }
    out.push_str("</tbody></table></div></div>\n");

    if !inline_rest && (!blind_rows.is_empty() || !sel_unread_rows.is_empty()) {
        writeln!(
            out,
            "<details><summary>Unread tracked files ({} blind spots, {} selected)</summary>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th><th scope=\"col\" class=\"left\">State</th>{heads}</tr></thead>\n<tbody>",
            blind_rows.len(),
            sel_unread_rows.len()
        )
        .unwrap();
        for path in &blind_rows {
            let cls = if blind_spot_priority(path) == 0 {
                "t-fail"
            } else {
                "t-muted"
            };
            write_tracked_row(out, path, "BLIND", cls, true);
        }
        for path in &sel_unread_rows {
            write_tracked_row(out, path, "SEL", "t-muted", false);
        }
        out.push_str("</tbody></table></div></details>\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, want) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input), want);
        }
    }

    #[test]
    fn escape_pre_keeps_real_newlines_without_u000a() {
        let yaml = "check:\n  - 'Cargo.toml'\n  - 'assets/banner.txt'";
        let escaped = escape_pre(yaml);
        assert_eq!(
            escaped,
            "check:\n  - &#39;Cargo.toml&#39;\n  - &#39;assets/banner.txt&#39;"
        );
        assert!(!escaped.contains("\\u000a"));
    }
}
