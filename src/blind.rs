//! Repo-wide coverage matrix: which tracked files no CI job filter selects.

use crate::{Repository, Result, Rules, format_path_display, json};
use std::collections::BTreeMap;
use std::fmt::Write;

const TEXT_DIRECTORIES: usize = 20;
const TEXT_FILES: usize = 50;

/// Coverage of the tracked files directly inside one directory (`.` is the root).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryCoverage {
    pub tracked_files: usize,
    pub covered_files: usize,
    /// Files selected per job, in the order of [`BlindSpots::jobs`].
    pub per_job: Vec<usize>,
}

/// Every tracked file matched against every job filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlindSpots {
    /// Job IDs with the number of tracked files that each one selects.
    pub jobs: Vec<(String, usize)>,
    pub directories: BTreeMap<String, DirectoryCoverage>,
    /// Tracked path, then one flag per job in the order of `jobs`.
    pub files: Vec<(String, Vec<bool>)>,
}

/// Match the whole tracked manifest of `repo` against `rules`.
pub fn blind_spots(repo: &Repository, rules: &Rules) -> Result<BlindSpots> {
    if repo.tracked_paths().is_empty() {
        return Err("the manifest lists no tracked files".into());
    }
    let mut out = BlindSpots {
        jobs: rules.job_ids().map(|job| (job.to_owned(), 0)).collect(),
        ..BlindSpots::default()
    };
    for path in repo.tracked_paths() {
        let row: Vec<bool> = out
            .jobs
            .iter()
            .map(|(job, _)| rules.explain_job(job, path).0)
            .collect();
        let directory = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
        let dir = out.directories.entry(directory.to_owned()).or_default();
        dir.per_job.resize(out.jobs.len(), 0);
        dir.tracked_files += 1;
        dir.covered_files += usize::from(row.contains(&true));
        for (i, selected) in row.iter().enumerate() {
            dir.per_job[i] += usize::from(*selected);
            out.jobs[i].1 += usize::from(*selected);
        }
        out.files.push((path.clone(), row));
    }
    Ok(out)
}

/// Percentage with two decimals. It is cut off, not raised, so only full
/// coverage reads as 100.00.
fn percent(part: usize, whole: usize) -> String {
    let hundredths = (part as u128 * 10_000)
        .checked_div(whole as u128)
        .unwrap_or(0);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

impl BlindSpots {
    pub fn tracked_files(&self) -> usize {
        self.files.len()
    }

    /// Tracked files that no job filter selects.
    pub fn uncovered(&self) -> impl Iterator<Item = &str> {
        self.files
            .iter()
            .filter(|(_, row)| !row.contains(&true))
            .map(|(path, _)| path.as_str())
    }

    pub fn blind_count(&self) -> usize {
        self.uncovered().count()
    }

    pub fn covered_files(&self) -> usize {
        self.tracked_files() - self.blind_count()
    }

    pub fn to_json(&self) -> String {
        let jobs = self
            .jobs
            .iter()
            .map(|(job, covered)| {
                format!(
                    "{{\"job_id\":{},\"covered_files\":{covered},\"coverage_percent\":{},\"covers_nothing\":{}}}",
                    json::quote(job),
                    percent(*covered, self.tracked_files()),
                    *covered == 0
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let directories = self
            .directories
            .iter()
            .map(|(path, dir)| {
                let per_job = self
                    .jobs
                    .iter()
                    .zip(&dir.per_job)
                    .map(|((job, _), n)| format!("{}:{n}", json::quote(job)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "{{\"path\":{},\"tracked_files\":{},\"covered_files\":{},\"blind_spots\":{},\"zero_coverage\":{},\"covered_by_job\":{{{per_job}}}}}",
                    json::quote(path),
                    dir.tracked_files,
                    dir.covered_files,
                    dir.tracked_files - dir.covered_files,
                    dir.covered_files == 0
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let blind = self
            .uncovered()
            .map(json::quote)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"tracked_files\":{},\"covered_files\":{},\"blind_spot_count\":{},\"coverage_percent\":{},\"jobs\":[{jobs}],\"directories\":[{directories}],\"blind_spots\":[{blind}]}}",
            self.tracked_files(),
            self.covered_files(),
            self.blind_count(),
            percent(self.covered_files(), self.tracked_files()),
        )
    }

    pub fn text(&self) -> String {
        let mut out = format!(
            "blind spots: {} of {} tracked files are selected by 0 CI jobs ({}% covered)\n\n",
            self.blind_count(),
            self.tracked_files(),
            percent(self.covered_files(), self.tracked_files())
        );
        let rows: Vec<_> = self
            .jobs
            .iter()
            .map(|(job, covered)| {
                let flag = if *covered == 0 { "COVERS NOTHING" } else { "" };
                let share = format!("{}%", percent(*covered, self.tracked_files()));
                [job.clone(), covered.to_string(), share, flag.into()]
            })
            .collect();
        table(&mut out, ["JOB", "FILES", "SHARE", ""], &rows);

        let mut dirs: Vec<_> = self
            .directories
            .iter()
            .map(|(path, d)| (d.tracked_files - d.covered_files, path, d))
            .filter(|(blind, _, _)| *blind > 0)
            .collect();
        if dirs.is_empty() {
            out.push_str("\nevery tracked file is selected by at least one job");
            return out;
        }
        dirs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        let rows: Vec<_> = dirs
            .iter()
            .take(TEXT_DIRECTORIES)
            .map(|(blind, path, d)| {
                let flag = if d.covered_files == 0 {
                    "ZERO COVERAGE"
                } else {
                    ""
                };
                [
                    format_path_display(path),
                    blind.to_string(),
                    d.tracked_files.to_string(),
                    flag.into(),
                ]
            })
            .collect();
        out.push('\n');
        table(&mut out, ["DIRECTORY", "BLIND", "TRACKED", ""], &rows);
        more(&mut out, dirs.len(), TEXT_DIRECTORIES, "directories");

        out.push_str("\nBLIND SPOTS\n");
        for path in self.uncovered().take(TEXT_FILES) {
            writeln!(out, "  {}", format_path_display(path)).unwrap();
        }
        more(&mut out, self.blind_count(), TEXT_FILES, "files");
        out.truncate(out.trim_end().len());
        out
    }

    /// One dark, self-contained page: no scripts and no external requests.
    pub fn to_html(&self) -> String {
        let mut out = String::from(HTML_HEAD);
        let blind = self.blind_count();
        write!(
            out,
            "<h1>CI blind spots</h1>\n<p class=\"{}\">{blind} of {} tracked files are selected by 0 CI jobs ({}% covered)</p>\n",
            if blind == 0 { "ok" } else { "blind" },
            self.tracked_files(),
            percent(self.covered_files(), self.tracked_files())
        )
        .unwrap();

        out.push_str("<h2>Jobs</h2>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Job</th><th scope=\"col\">Files</th><th scope=\"col\">Share</th></tr></thead>\n<tbody>\n");
        for (job, covered) in &self.jobs {
            let note = if *covered == 0 {
                " <b class=\"blind\">covers nothing</b>"
            } else {
                ""
            };
            writeln!(
                out,
                "<tr><th scope=\"row\">{}{note}</th><td>{covered}</td><td>{}%</td></tr>",
                escape_html(job),
                percent(*covered, self.tracked_files())
            )
            .unwrap();
        }
        out.push_str("</tbody></table></div>\n<h2>Directories</h2>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">Directory</th><th scope=\"col\">Tracked</th><th scope=\"col\">Blind</th>");
        let mut heads = String::new();
        for (job, _) in &self.jobs {
            write!(heads, "<th scope=\"col\">{}</th>", escape_html(job)).unwrap();
        }
        writeln!(out, "{heads}</tr></thead>\n<tbody>").unwrap();
        for (path, dir) in &self.directories {
            let missing = dir.tracked_files - dir.covered_files;
            let (class, note) = if dir.covered_files == 0 {
                (" class=\"zero\"", " <b class=\"blind\">zero coverage</b>")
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
                let class = if *n == 0 {
                    "none"
                } else if *n == dir.tracked_files {
                    "full"
                } else {
                    "part"
                };
                write!(out, "<td class=\"{class}\">{n}</td>").unwrap();
            }
            out.push_str("</tr>\n");
        }
        out.push_str("</tbody></table></div>\n<h2>Blind spots</h2>\n");
        if blind == 0 {
            out.push_str("<p>Every tracked file is selected by at least one job.</p>\n");
        } else {
            out.push_str("<ul>\n");
            for path in self.uncovered() {
                writeln!(out, "<li>{}</li>", escape_html(path)).unwrap();
            }
            out.push_str("</ul>\n");
        }
        writeln!(
            out,
            "<h2>File matrix</h2>\n<details><summary>All {} tracked files</summary>\n<div class=\"scroll\"><table>\n<thead><tr><th scope=\"col\">File</th>{heads}</tr></thead>\n<tbody>",
            self.tracked_files()
        )
        .unwrap();
        for (path, row) in &self.files {
            let class = if row.contains(&true) {
                ""
            } else {
                " class=\"zero\""
            };
            write!(
                out,
                "<tr{class}><th scope=\"row\">{}</th>",
                escape_html(path)
            )
            .unwrap();
            for selected in row {
                out.push_str(if *selected {
                    "<td class=\"full\">yes</td>"
                } else {
                    "<td class=\"none\">-</td>"
                });
            }
            out.push_str("</tr>\n");
        }
        out.push_str("</tbody></table></div></details>\n<footer>Coverage here means that a filter selects the file, not that the job reads it. This report never authorizes skipping a job.</footer>\n</main>\n</body>\n</html>\n");
        out
    }
}

const HTML_HEAD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>CI blind spots</title>
<style>
:root{color-scheme:dark;--bg:#0f1214;--line:#2b3238;--text:#e4e8ea;--dim:#98a3aa;--bad:#ff9a8a;--good:#8fd6a8;--zero:#2b1a18}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:72rem;margin:0 auto;padding:2rem 1rem}
h1{font-size:1.6rem;margin:0}
h2{font-size:1.1rem;margin:2rem 0 .5rem}
.scroll{overflow-x:auto}
table{border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--line);padding:.35rem .75rem;text-align:right;white-space:nowrap}
th:first-child{text-align:left}
thead th{color:var(--dim);font-weight:600}
tbody th,li{font:13px/1.5 ui-monospace,monospace}
li{overflow-wrap:anywhere}
.zero{background:var(--zero)}
.blind{color:var(--bad)}
.ok,.full{color:var(--good)}
.none{color:var(--dim)}
summary{cursor:pointer}
footer{color:var(--dim);margin-top:2rem}
</style>
</head>
<body>
<main>
"#;

/// Escape text for HTML element content and quoted attributes. Characters that
/// could hide or reorder a path are spelled out.
fn escape_html(text: &str) -> String {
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

/// Left-align the first column, right-align the numbers, leave the note as is.
fn table(out: &mut String, head: [&str; 4], rows: &[[String; 4]]) {
    let width = |i: usize| {
        rows.iter()
            .map(|row| row[i].chars().count())
            .chain([head[i].len()])
            .max()
            .unwrap_or(0)
    };
    let (a, b, c) = (width(0), width(1), width(2));
    let mut line = |row: [&str; 4]| {
        let text = format!("{:<a$}  {:>b$}  {:>c$}  {}", row[0], row[1], row[2], row[3]);
        out.push_str(text.trim_end());
        out.push('\n');
    };
    line(head);
    for row in rows {
        line([&row[0], &row[1], &row[2], &row[3]]);
    }
}

fn more(out: &mut String, total: usize, shown: usize, what: &str) {
    if total > shown {
        writeln!(
            out,
            "... {} more {what} (--format json lists all)",
            total - shown
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn matrix(paths: &[&str], rules: &str) -> BlindSpots {
        let repo = Repository::new(Path::new("."), paths.iter().map(|p| (*p).to_owned())).unwrap();
        blind_spots(&repo, &Rules::parse(rules).unwrap()).unwrap()
    }

    #[test]
    fn counts_per_job_and_directory_add_up() {
        let m = matrix(
            &["Cargo.toml", "docs/a.md", "docs/b.md", "src/lib.rs"],
            "build:\n  - 'src/**'\ndead:\n  - 'old/**'\ndocs:\n  - 'docs/a.md'\n  - 'src/**'\n",
        );
        assert_eq!(
            m.jobs,
            [("build".into(), 1), ("dead".into(), 0), ("docs".into(), 2)]
        );
        assert_eq!(
            m.uncovered().collect::<Vec<_>>(),
            ["Cargo.toml", "docs/b.md"]
        );
        assert_eq!((m.covered_files(), m.blind_count()), (2, 2));
        assert_eq!(m.directories["docs"].per_job, [0, 0, 1]);
        assert_eq!(m.directories["."].covered_files, 0);
        let text = m.text();
        assert!(text.contains("2 of 4 tracked files are selected by 0 CI jobs (50.00% covered)"));
        assert!(text.contains("COVERS NOTHING") && text.contains("ZERO COVERAGE"));
        assert_eq!(m.to_json(), m.clone().to_json());
    }

    #[test]
    fn percentages_never_claim_full_coverage_early() {
        assert_eq!(percent(99_999, 100_000), "99.99");
        assert_eq!(percent(3, 3), "100.00");
        assert_eq!(percent(1, 3), "33.33");
        assert_eq!(percent(0, 0), "0.00");
    }

    #[test]
    fn text_names_what_it_leaves_out() {
        let paths: Vec<String> = (0..60).map(|i| format!("d{i:02}/f")).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let text = matrix(&refs, "build:\n  - 'src/**'\n").text();
        assert!(text.contains("... 40 more directories"), "{text}");
        assert!(text.contains("... 10 more files"), "{text}");
        let full = matrix(&["src/a"], "build:\n  - 'src/**'\n").text();
        assert!(full.contains("every tracked file is selected"));
    }

    #[test]
    fn html_escapes_every_path() {
        let path = "<script>alert('x')</script>&\"\u{202e}\n.rs";
        let html = matrix(&[path], "build:\n  - 'src/**'\n").to_html();
        assert!(!html.contains("<script"));
        assert!(html.contains(
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;\\u202e\\u000a.rs"
        ));
        assert!(!html.contains("http:") && !html.contains("https:") && !html.contains("src="));
    }
}
