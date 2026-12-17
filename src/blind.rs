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
pub(crate) fn percent(part: usize, whole: usize) -> String {
    let hundredths = (part as u128 * 10_000)
        .checked_div(whole as u128)
        .unwrap_or(0);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// Risk tier for ranking blind-spot files:
/// `0` = build/CI critical (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
///       `build.rs`, `.github/workflows/*`, `.cargo/*`, build scripts/manifests),
/// `1` = code, assets, tests, and other inputs,
/// `2` = docs, licenses, and ignore/repo metadata (`LICENSE-*`, `.gitignore`, `*.md`).
pub(crate) fn blind_spot_priority(path: &str) -> u8 {
    let base = path.rsplit('/').next().unwrap_or(path);
    if path.starts_with(".github/workflows/")
        || path.starts_with(".github/actions/")
        || path.starts_with(".cargo/")
        || path.starts_with("scripts/")
        || matches!(
            base,
            "Cargo.toml"
                | "Cargo.lock"
                | "build.rs"
                | "rust-toolchain"
                | "rust-toolchain.toml"
                | "rustfmt.toml"
                | ".rustfmt.toml"
                | "clippy.toml"
                | ".clippy.toml"
                | "action.yml"
                | "action.yaml"
                | "Makefile"
                | "GNUmakefile"
                | "Justfile"
                | "justfile"
                | "CMakeLists.txt"
                | "meson.build"
                | "BUILD"
                | "BUILD.bazel"
                | "WORKSPACE"
                | "flake.nix"
                | "flake.lock"
                | "default.nix"
                | "shell.nix"
                | "Dockerfile"
                | "Containerfile"
                | "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "tsconfig.json"
                | "pyproject.toml"
                | "setup.py"
                | "setup.cfg"
                | "poetry.lock"
                | "uv.lock"
                | "go.mod"
                | "go.sum"
                | "Gemfile"
                | "Gemfile.lock"
                | "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
        )
        || base.ends_with(".sh")
        || base.ends_with(".bash")
        || base.ends_with(".mk")
        || base.ends_with(".cmake")
    {
        return 0;
    }

    let upper = base.to_ascii_uppercase();
    if path.starts_with("docs/")
        || path.starts_with("doc/")
        || upper.starts_with("LICENSE")
        || upper.starts_with("README")
        || upper.starts_with("CHANGELOG")
        || upper.starts_with("CONTRIBUTING")
        || upper.starts_with("SECURITY")
        || upper.starts_with("CODE_OF_CONDUCT")
        || upper.starts_with("GOVERNANCE")
        || matches!(
            upper.as_str(),
            "COPYING" | "NOTICE" | "AUTHORS" | "PATENTS" | "CODEOWNERS"
        )
        || matches!(
            base,
            ".gitignore"
                | ".gitattributes"
                | ".gitmodules"
                | ".editorconfig"
                | ".mailmap"
                | ".dockerignore"
                | ".npmignore"
                | ".prettierignore"
                | ".eslintignore"
        )
        || base.ends_with(".md")
        || base.ends_with(".markdown")
        || base.ends_with(".rst")
        || base.ends_with(".adoc")
    {
        return 2;
    }

    1
}

impl BlindSpots {
    pub fn tracked_files(&self) -> usize {
        self.files.len()
    }

    /// Tracked files that no job filter selects, ranked with build/CI-critical
    /// files first and docs/license metadata last.
    pub fn uncovered(&self) -> impl Iterator<Item = &str> {
        let mut items: Vec<&str> = self
            .files
            .iter()
            .filter(|(_, row)| !row.contains(&true))
            .map(|(path, _)| path.as_str())
            .collect();
        items.sort_by(|a, b| {
            blind_spot_priority(a)
                .cmp(&blind_spot_priority(b))
                .then(a.cmp(b))
        });
        items.into_iter()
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
        self.text_styled(false)
    }

    /// Render the repo-wide blind-spot table, optionally adding subtle ANSI colors for a TTY.
    pub fn text_styled(&self, color: bool) -> String {
        let (red, green, bold, dim, reset) = if color {
            ("\x1b[1;31m", "\x1b[32m", "\x1b[1m", "\x1b[2m", "\x1b[0m")
        } else {
            ("", "", "", "", "")
        };
        let blind_count = self.blind_count();
        let lead_tone = if blind_count == 0 { green } else { red };
        let mut out = format!(
            "{lead_tone}blind spots:{reset} {blind_count} of {} tracked files are selected by 0 CI jobs ({}% covered)\n\n",
            self.tracked_files(),
            percent(self.covered_files(), self.tracked_files())
        );
        let rows: Vec<_> = self
            .jobs
            .iter()
            .map(|(job, covered)| {
                let flag = if *covered == 0 {
                    format!("{red}COVERS NOTHING{reset}")
                } else {
                    String::new()
                };
                let share = format!("{}%", percent(*covered, self.tracked_files()));
                [job.clone(), covered.to_string(), share, flag]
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
            out.push_str(&format!(
                "\n{green}every tracked file is selected by at least one job{reset}"
            ));
            return out;
        }
        dirs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        let rows: Vec<_> = dirs
            .iter()
            .take(TEXT_DIRECTORIES)
            .map(|(blind, path, d)| {
                let flag = if d.covered_files == 0 {
                    format!("{red}ZERO COVERAGE{reset}")
                } else {
                    String::new()
                };
                [
                    format_path_display(path),
                    blind.to_string(),
                    d.tracked_files.to_string(),
                    flag,
                ]
            })
            .collect();
        out.push('\n');
        table(&mut out, ["DIRECTORY", "BLIND", "TRACKED", ""], &rows);
        more(&mut out, dirs.len(), TEXT_DIRECTORIES, "directories");

        out.push_str(&format!("\n{bold}BLIND SPOTS{reset}\n"));
        for path in self.uncovered().take(TEXT_FILES) {
            if color && blind_spot_priority(path) == 0 {
                writeln!(
                    out,
                    "  {red}{}{reset} {dim}[build-critical]{reset}",
                    format_path_display(path)
                )
                .unwrap();
            } else {
                writeln!(out, "  {}", format_path_display(path)).unwrap();
            }
        }
        more(&mut out, blind_count, TEXT_FILES, "files");
        out.truncate(out.trim_end().len());
        out
    }

    /// One dark, self-contained page styled in the Thulite Vein aesthetic:
    /// no scripts and no external requests.
    pub fn to_html(&self) -> String {
        crate::html::render_blind_spots(self)
    }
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

    #[test]
    fn blind_spots_ranks_build_critical_files_above_docs_and_licenses() {
        let m = matrix(
            &[
                ".cargo/config.toml",
                ".github/workflows/ci.yml",
                ".gitignore",
                "Cargo.lock",
                "Cargo.toml",
                "LICENSE-MIT",
                "README.md",
                "assets/banner.txt",
                "build.rs",
                "docs/guide.md",
                "rust-toolchain.toml",
                "src/lib.rs",
            ],
            "check:\n  - 'src/**'\n",
        );
        let uncovered: Vec<&str> = m.uncovered().collect();
        assert_eq!(
            uncovered,
            vec![
                ".cargo/config.toml",
                ".github/workflows/ci.yml",
                "Cargo.lock",
                "Cargo.toml",
                "build.rs",
                "rust-toolchain.toml",
                "assets/banner.txt",
                ".gitignore",
                "LICENSE-MIT",
                "README.md",
                "docs/guide.md",
            ]
        );
    }
}
