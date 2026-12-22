use crate::{Observation, Result, valid_job};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

/// Path-filter pattern dialect supported by [`Rules`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GlobDialect {
    /// Original component-wise skiptrace dialect: `*` matches within a segment,
    /// `?` matches any single character except `/`, `**` is valid only as a full
    /// path segment, and character classes or escapes are rejected.
    #[default]
    Default,
    /// GitHub Actions `paths:` / `paths-ignore:` filter pattern dialect:
    /// `*` matches zero or more non-`/` characters, `**` matches zero or more of
    /// any character including `/` (with `**/` and `/**/` matching zero or more
    /// directories), `?` matches zero or one of the preceding atom, `+` matches
    /// one or more of the preceding atom, `[abc]` / `[0-9]` / `[a-z]` / `[A-Z]`
    /// match one character in the class, and `\` escapes special characters.
    Github,
}

impl GlobDialect {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "default" => Ok(Self::Default),
            "github" => Ok(Self::Github),
            _ => Err(format!(
                "invalid --glob-dialect {raw:?} (expected 'default' or 'github')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Github => "github",
        }
    }
}

/// Structured explanation of why a selector included or missed a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchReason {
    /// No filter block exists for the job ID.
    UnknownJob,
    /// None of the job's filter patterns matched the path.
    NoMatchingRule,
    /// Matched a positive inclusion rule at 1-based line `line`.
    Included { line: usize, pattern: String },
    /// Excluded by a negated (`!`) rule at 1-based line `line`.
    Excluded { line: usize, pattern: String },
}

impl MatchReason {
    pub fn summary(&self, job_id: &str) -> String {
        match self {
            Self::UnknownJob => format!("no filter block defined for job {job_id}"),
            Self::NoMatchingRule => format!("no rule matched for job {job_id}"),
            Self::Included { line, pattern } => {
                format!("matched rule '{pattern}' at line {line}")
            }
            Self::Excluded { line, pattern } => {
                format!("excluded by negation rule '!{pattern}' at line {line}")
            }
        }
    }

    pub(crate) fn to_json(&self) -> String {
        match self {
            Self::UnknownJob => r#"{"kind":"unknown_job"}"#.into(),
            Self::NoMatchingRule => r#"{"kind":"none"}"#.into(),
            Self::Included { line, pattern } => format!(
                r#"{{"kind":"included","line":{line},"pattern":{}}}"#,
                crate::json::quote(pattern)
            ),
            Self::Excluded { line, pattern } => format!(
                r#"{{"kind":"excluded","line":{line},"pattern":{}}}"#,
                crate::json::quote(pattern)
            ),
        }
    }
}

pub trait Selector {
    fn selects(&self, run: &Observation, path: &str) -> Result<bool>;

    fn explain(&self, run: &Observation, path: &str) -> Result<(bool, Option<MatchReason>)> {
        Ok((self.selects(run, path)?, None))
    }

    fn as_rules(&self) -> Option<&Rules> {
        None
    }
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

impl ClassItem {
    fn matches(&self, c: char) -> bool {
        match *self {
            Self::Single(expected) => c == expected,
            Self::Range(lo, hi) => c >= lo && c <= hi,
        }
    }
}

#[derive(Debug, Clone)]
enum Atom {
    Literal(char),
    Class(Vec<ClassItem>),
}

impl Atom {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Literal(expected) => c == *expected,
            Self::Class(items) => c != '/' && items.iter().any(|item| item.matches(c)),
        }
    }
}

#[derive(Debug, Clone)]
enum GithubToken {
    Atom(Atom),
    Optional(Atom),
    OneOrMore(Atom),
    Star,
    DoubleStar,
    LeadingDoubleStarSlash,
    SlashDoubleStarSlash,
}

#[derive(Debug, Clone)]
enum CompiledPattern {
    Default(String),
    Github(Vec<GithubToken>),
}

/// One compiled path-filter rule with its 1-based source line number.
#[derive(Debug, Clone)]
pub struct RuleEntry {
    pub line: usize,
    pub include: bool,
    pub pattern: String,
    compiled: CompiledPattern,
}

impl RuleEntry {
    fn matches(&self, path: &str) -> bool {
        match &self.compiled {
            CompiledPattern::Default(pattern) => glob_default(pattern, path),
            CompiledPattern::Github(tokens) => glob_github(tokens, path),
        }
    }
}

/// An ordered list of repository-relative globs per job.
#[derive(Debug, Clone)]
pub struct Rules {
    dialect: GlobDialect,
    jobs: BTreeMap<String, Vec<RuleEntry>>,
    /// Jobs whose source would change meaning if a literal rule were added.
    sealed: BTreeSet<String>,
}

impl Rules {
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_with_dialect(text, GlobDialect::Default)
    }

    pub fn parse_with_dialect(text: &str, dialect: GlobDialect) -> Result<Self> {
        let mut jobs: BTreeMap<String, Vec<RuleEntry>> = BTreeMap::new();
        let mut current = None;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let line_no = i + 1;
            let bad = || format!("invalid filter at line {line_no}");
            if let Some(job) = line.trim_end().strip_suffix(':').filter(|s| valid_job(s)) {
                if jobs.contains_key(job) {
                    return Err(format!("duplicate job {job}"));
                }
                current = Some(jobs.entry(job.to_owned()).or_default());
            } else {
                let rule = line.strip_prefix("  - ").ok_or_else(bad)?;
                let rule = match rule.chars().next() {
                    Some(c @ ('\'' | '"')) => rule
                        .trim_end()
                        .strip_prefix(c)
                        .unwrap()
                        .strip_suffix(c)
                        .ok_or_else(bad)?,
                    _ => {
                        let pattern = rule.strip_prefix('!').unwrap_or(rule);
                        if pattern.trim() != pattern {
                            return Err(bad());
                        }
                        rule
                    }
                };
                let (include, pattern) =
                    rule.strip_prefix('!').map_or((true, rule), |p| (false, p));
                let entry = Self::compile_entry(line_no, include, pattern, dialect)
                    .map_err(|reason| format!("invalid filter at line {line_no}: {reason}"))?;
                current.as_mut().ok_or_else(bad)?.push(entry);
            }
        }
        if jobs.is_empty() {
            return Err("empty filter specification".into());
        }
        Ok(Self::from_entries(dialect, jobs))
    }

    pub(crate) fn from_entries(
        dialect: GlobDialect,
        jobs: BTreeMap<String, Vec<RuleEntry>>,
    ) -> Self {
        Self {
            dialect,
            jobs,
            sealed: BTreeSet::new(),
        }
    }

    pub(crate) fn seal(&mut self, job: String) {
        self.sealed.insert(job);
    }

    pub(crate) fn is_sealed(&self, job: &str) -> bool {
        self.sealed.contains(job)
    }

    /// Job IDs (or filter group names) that have a filter block, in order.
    pub fn job_ids(&self) -> impl Iterator<Item = &str> {
        self.jobs.keys().map(String::as_str)
    }

    /// Render these rules in the `--rules` file format. Parsing the result with
    /// the same dialect selects the same paths.
    pub fn to_rules_text(&self) -> String {
        let mut out = String::new();
        for (job, entries) in &self.jobs {
            out.push_str(job);
            out.push_str(":\n");
            for entry in entries {
                let sign = if entry.include { "" } else { "!" };
                out.push_str(&format!("  - '{sign}{}'\n", entry.pattern));
            }
        }
        out
    }

    pub(crate) fn compile_entry(
        line: usize,
        include: bool,
        pattern: &str,
        dialect: GlobDialect,
    ) -> Result<RuleEntry> {
        let compiled = match dialect {
            GlobDialect::Default => {
                if pattern.is_empty()
                    || pattern.contains(['[', ']', '{', '}', '\\', '\'', '"', '#', '\t'])
                    || pattern.chars().any(char::is_control)
                    || pattern.split('/').any(|s| {
                        s.is_empty() || matches!(s, "." | "..") || (s.contains("**") && s != "**")
                    })
                {
                    return Err("unsupported default glob syntax".into());
                }
                CompiledPattern::Default(pattern.to_owned())
            }
            GlobDialect::Github => CompiledPattern::Github(compile_github(pattern)?),
        };
        Ok(RuleEntry {
            line,
            include,
            pattern: pattern.to_owned(),
            compiled,
        })
    }

    pub fn dialect(&self) -> GlobDialect {
        self.dialect
    }

    pub fn explain_job(&self, job_id: &str, path: &str) -> (bool, MatchReason) {
        let Some(rules) = self.jobs.get(job_id) else {
            return (false, MatchReason::UnknownJob);
        };
        match rules.iter().rev().find(|entry| entry.matches(path)) {
            None => (false, MatchReason::NoMatchingRule),
            Some(entry) if entry.include => (
                true,
                MatchReason::Included {
                    line: entry.line,
                    pattern: entry.pattern.clone(),
                },
            ),
            Some(entry) => (
                false,
                MatchReason::Excluded {
                    line: entry.line,
                    pattern: entry.pattern.clone(),
                },
            ),
        }
    }

    /// Build the smallest faithful literal inclusion pattern for `path` in this
    /// rules dialect, or fail closed if `path` cannot be represented faithfully.
    pub fn literal_pattern(&self, path: &str) -> Result<String> {
        if path.is_empty()
            || path.chars().any(crate::json::is_unsafe_display)
            || path.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(
                "path contains control or invisible characters, or invalid segments".into(),
            );
        }
        match self.dialect {
            GlobDialect::Default => {
                if path.starts_with('!') {
                    return Err(
                        "leading '!' cannot be escaped literally in default glob dialect".into(),
                    );
                }
                if path.contains(['*', '?', '[', ']', '{', '}', '\\', '\'', '"', '#', '\t']) {
                    return Err(
                        "path contains glob metacharacters or unsupported syntax in default dialect"
                            .into(),
                    );
                }
                Ok(path.to_owned())
            }
            GlobDialect::Github => {
                if path.contains(['{', '}', '\'', '"', '#', '\t']) {
                    return Err("path contains characters unsupported by rules syntax".into());
                }
                let mut out = String::with_capacity(path.len());
                for (idx, c) in path.chars().enumerate() {
                    if matches!(c, '*' | '?' | '+' | '[' | ']' | '\\') || (idx == 0 && c == '!') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                Ok(out)
            }
        }
    }

    /// Return a copy of these rules with literal inclusion patterns appended for
    /// each `(job_id, patterns)` entry.
    pub fn with_appended_rules(&self, additions: &BTreeMap<String, Vec<String>>) -> Result<Self> {
        let mut next = self.clone();
        for (job, patterns) in additions {
            let entries = next.jobs.entry(job.clone()).or_default();
            let mut next_line = entries.iter().map(|e| e.line).max().unwrap_or(0);
            for pattern in patterns {
                next_line += 1;
                let entry = Self::compile_entry(next_line, true, pattern, self.dialect)?;
                entries.push(entry);
            }
        }
        Ok(next)
    }
}

fn is_valid_github_range(lo: char, hi: char) -> bool {
    lo <= hi
        && ((lo.is_ascii_lowercase() && hi.is_ascii_lowercase())
            || (lo.is_ascii_uppercase() && hi.is_ascii_uppercase())
            || (lo.is_ascii_digit() && hi.is_ascii_digit()))
}

fn compile_github(pattern: &str) -> Result<Vec<GithubToken>> {
    if pattern.is_empty()
        || pattern.contains(['{', '}', '\'', '"', '#', '\t'])
        || pattern.chars().any(char::is_control)
        || pattern.contains("***")
    {
        return Err("unsupported GitHub filter syntax".into());
    }
    if pattern.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err("invalid path segment in GitHub filter".into());
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        if i == 0 && chars.len() >= 3 && chars[0] == '*' && chars[1] == '*' && chars[2] == '/' {
            tokens.push(GithubToken::LeadingDoubleStarSlash);
            i += 3;
            while i + 2 < chars.len()
                && chars[i] == '*'
                && chars[i + 1] == '*'
                && chars[i + 2] == '/'
            {
                i += 3;
            }
            continue;
        }
        if chars[i] == '/'
            && i + 3 < chars.len()
            && chars[i + 1] == '*'
            && chars[i + 2] == '*'
            && chars[i + 3] == '/'
        {
            tokens.push(GithubToken::SlashDoubleStarSlash);
            i += 4;
            while i + 2 < chars.len()
                && chars[i] == '*'
                && chars[i + 1] == '*'
                && chars[i + 2] == '/'
            {
                i += 3;
            }
            continue;
        }
        match chars[i] {
            '*' => {
                if chars.get(i + 1) == Some(&'*') {
                    tokens.push(GithubToken::DoubleStar);
                    i += 2;
                } else {
                    tokens.push(GithubToken::Star);
                    i += 1;
                }
            }
            '\\' => {
                let Some(&escaped) = chars.get(i + 1) else {
                    return Err("trailing backslash escape".into());
                };
                if !matches!(escaped, '*' | '?' | '+' | '[' | ']' | '\\' | '!') {
                    return Err(format!("unsupported escape sequence '\\{escaped}'"));
                }
                tokens.push(GithubToken::Atom(Atom::Literal(escaped)));
                i += 2;
            }
            '[' => {
                i += 1;
                if i >= chars.len() {
                    return Err("unclosed character class '['".into());
                }
                if matches!(chars[i], '!' | '^') {
                    return Err("negated character classes are not supported".into());
                }
                let mut items = Vec::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == ']' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    let c = chars[i];
                    if matches!(c, '[' | '/' | '\\' | '-') {
                        return Err(format!("invalid character {c:?} inside character class"));
                    }
                    if chars.get(i + 1) == Some(&'-') {
                        let Some(&hi) = chars.get(i + 2) else {
                            return Err("unclosed character class range".into());
                        };
                        if hi == ']' || !is_valid_github_range(c, hi) {
                            return Err(format!("invalid character class range '{c}-{hi}'"));
                        }
                        items.push(ClassItem::Range(c, hi));
                        i += 3;
                    } else {
                        items.push(ClassItem::Single(c));
                        i += 1;
                    }
                }
                if !closed {
                    return Err("unclosed character class '['".into());
                }
                if items.is_empty() {
                    return Err("empty character class '[]'".into());
                }
                tokens.push(GithubToken::Atom(Atom::Class(items)));
            }
            ']' => return Err("unmatched ']' in filter pattern".into()),
            '?' | '+' => {
                let q = chars[i];
                let Some(GithubToken::Atom(atom)) = tokens.pop() else {
                    return Err(format!(
                        "quantifier '{q}' must follow a literal character or character class"
                    ));
                };
                if matches!(atom, Atom::Literal('/')) {
                    return Err(format!("quantifier '{q}' cannot apply to '/'"));
                }
                tokens.push(if q == '?' {
                    GithubToken::Optional(atom)
                } else {
                    GithubToken::OneOrMore(atom)
                });
                i += 1;
            }
            c => {
                tokens.push(GithubToken::Atom(Atom::Literal(c)));
                i += 1;
            }
        }
    }

    Ok(tokens)
}

fn component(pattern: &str, name: &str) -> bool {
    let chars: Vec<char> = name.chars().collect();
    let mut matches = vec![false; chars.len() + 1];
    matches[0] = true;
    for p in pattern.chars() {
        if p == '*' {
            for i in 1..matches.len() {
                matches[i] |= matches[i - 1];
            }
        } else {
            for i in (1..matches.len()).rev() {
                matches[i] = matches[i - 1] && (p == '?' || p == chars[i - 1]);
            }
            matches[0] = false;
        }
    }
    matches[chars.len()]
}

fn glob_default(pattern: &str, path: &str) -> bool {
    let names: Vec<_> = path.split('/').collect();
    let mut matches = vec![false; names.len() + 1];
    matches[0] = true;
    for part in pattern.split('/') {
        if part == "**" {
            for i in 1..matches.len() {
                matches[i] |= matches[i - 1];
            }
        } else {
            for i in (1..matches.len()).rev() {
                matches[i] = matches[i - 1] && component(part, names[i - 1]);
            }
            matches[0] = false;
        }
    }
    matches[names.len()]
}

fn glob_github(tokens: &[GithubToken], path: &str) -> bool {
    let chars: Vec<char> = path.chars().collect();
    let n = chars.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;

    for token in tokens {
        let mut next = vec![false; n + 1];
        match token {
            GithubToken::Atom(atom) => {
                for i in 1..=n {
                    next[i] = dp[i - 1] && atom.matches(chars[i - 1]);
                }
            }
            GithubToken::Optional(atom) => {
                next[0] = dp[0];
                for i in 1..=n {
                    next[i] = dp[i] || (dp[i - 1] && atom.matches(chars[i - 1]));
                }
            }
            GithubToken::OneOrMore(atom) => {
                for i in 1..=n {
                    next[i] = (dp[i - 1] || next[i - 1]) && atom.matches(chars[i - 1]);
                }
            }
            GithubToken::Star => {
                next[0] = dp[0];
                for i in 1..=n {
                    next[i] = dp[i] || (next[i - 1] && chars[i - 1] != '/');
                }
            }
            GithubToken::DoubleStar => {
                next[0] = dp[0];
                for i in 1..=n {
                    next[i] = dp[i] || next[i - 1];
                }
            }
            GithubToken::LeadingDoubleStarSlash => {
                if dp[0] {
                    next[0] = true;
                    for i in 1..=n {
                        if chars[i - 1] == '/' {
                            next[i] = true;
                        }
                    }
                }
            }
            GithubToken::SlashDoubleStarSlash => {
                let mut in_star = vec![false; n + 1];
                for i in 1..=n {
                    let first_slash = dp[i - 1] && chars[i - 1] == '/';
                    in_star[i] = first_slash || in_star[i - 1];
                    next[i] = first_slash || (in_star[i - 1] && chars[i - 1] == '/');
                }
            }
        }
        dp = next;
    }

    dp[n]
}

impl Selector for Rules {
    fn selects(&self, run: &Observation, path: &str) -> Result<bool> {
        Ok(self.explain_job(&run.job_id, path).0)
    }

    fn explain(&self, run: &Observation, path: &str) -> Result<(bool, Option<MatchReason>)> {
        let (covered, reason) = self.explain_job(&run.job_id, path);
        Ok((covered, Some(reason)))
    }

    fn as_rules(&self) -> Option<&Rules> {
        Some(self)
    }
}

pub struct External {
    program: PathBuf,
    root: PathBuf,
}
impl External {
    pub fn new(program: impl Into<PathBuf>, root: &Path) -> Self {
        Self {
            program: program.into(),
            root: root.into(),
        }
    }
}
impl Selector for External {
    fn selects(&self, run: &Observation, path: &str) -> Result<bool> {
        let out = Command::new(&self.program)
            .arg(path)
            .current_dir(&self.root)
            .env("SKIPTRACE_REVISION", &run.revision)
            .env(
                "SKIPTRACE_FEATURE_SET",
                crate::json::array(&run.feature_set),
            )
            .output()
            .map_err(|e| format!("selector {:?}: {e}", self.program))?;
        if !out.status.success() {
            return Err(format!(
                "selector for {path:?}: {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim_end()
            ));
        }
        let jobs =
            std::str::from_utf8(&out.stdout).map_err(|_| "invalid selector output encoding")?;
        let mut selected = false;
        for job in jobs.lines() {
            if !valid_job(job) {
                return Err(format!("invalid selector output for {path:?}: {job:?}"));
            }
            selected |= job == run.job_id;
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_boundaries_and_unicode() {
        for (g, p, expect) in [
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/d/e/b", true),
            ("a/*", "a/b/c", false),
            ("a/?", "a/雪", true),
            ("*.rs", "d/a.rs", false),
            ("**/*.rs", "a.rs", true),
        ] {
            assert_eq!(glob_default(g, p), expect, "{g} {p}");
        }
    }

    #[test]
    fn github_dialect_double_star_classes_and_quantifiers() {
        let check = |pattern: &str, path: &str, expect: bool| {
            let tokens = compile_github(pattern).expect(pattern);
            assert_eq!(glob_github(&tokens, path), expect, "{pattern} vs {path}");
        };
        check("**.js", "app.js", true);
        check("**.js", "src/app.js", true);
        check("**.js", "a/b/c.js", true);
        check("**.js", "src/app.ts", false);

        check("docs/**.md", "docs/readme.md", true);
        check("docs/**.md", "docs/guide/intro.md", true);
        check("docs/**.md", "docs/.md", true);
        check("docs/**.md", "docs2/readme.md", false);

        check("docs/**", "docs/readme.md", true);
        check("docs/**", "docs/a/b.md", true);
        check("docs/**", "docs", false);

        check("**/*.rs", "lib.rs", true);
        check("**/*.rs", "src/lib.rs", true);
        check("a/**/b", "a/b", true);
        check("a/**/b", "a/x/y/b", true);
        check("a/**/b", "ax/b", false);

        check("src/v[0-9]/mod_[ab].rs", "src/v3/mod_a.rs", true);
        check("src/v[0-9]/mod_[ab].rs", "src/v9/mod_b.rs", true);
        check("src/v[0-9]/mod_[ab].rs", "src/vx/mod_a.rs", false);
        check("src/v[0-9]/mod_[ab].rs", "src/v3/mod_c.rs", false);
        check("src/[A-Z]*.rs", "src/App.rs", true);
        check("src/[A-Z]*.rs", "src/app.rs", false);

        // GitHub dialect `?` means zero-or-one of the preceding atom, not any single char.
        check("docs/colou?r.md", "docs/color.md", true);
        check("docs/colou?r.md", "docs/colour.md", true);
        check("docs/colou?r.md", "docs/colouXr.md", false);

        // `+` means one-or-more of the preceding atom.
        check("src/v[0-9]+/lib.rs", "src/v1/lib.rs", true);
        check("src/v[0-9]+/lib.rs", "src/v42/lib.rs", true);
        check("src/v[0-9]+/lib.rs", "src/v/lib.rs", false);

        // Escaped special characters match literally.
        check(r"docs/file\?.md", "docs/file?.md", true);
        check(r"docs/file\?.md", "docs/file1.md", false);
        check(r"docs/c\+\+.md", "docs/c++.md", true);
        check(r"\!special.txt", "!special.txt", true);
    }

    #[test]
    fn github_dialect_rejects_malformed_patterns() {
        for bad in [
            "",
            "src/[abc",
            "src/abc]",
            "src/[]",
            "src/[z-a]",
            "src/[a-9]",
            "src/[!a]",
            "src/[^a]",
            "src/[a-]",
            "src/[-a]",
            "?leading.rs",
            "+leading.rs",
            "src/?foo.rs",
            "src/*?foo.rs",
            "src/a??.rs",
            "src/***foo.rs",
            "src/{a,b}.rs",
            r"src/foo\",
            r"src/\d.rs",
            "/abs/path.rs",
            "trailing/",
            "a//b",
            "a/../b",
        ] {
            assert!(compile_github(bad).is_err(), "expected rejection for {bad}");
        }
    }

    #[test]
    fn explain_reports_exact_rule_line_and_negation() {
        let rules = Rules::parse(
            "package:\n  - 'assets/**'\n  - '!assets/drafts/**'\n  - 'assets/drafts/pin.font'\n",
        )
        .unwrap();
        assert_eq!(
            rules.explain_job("package", "assets/index"),
            (
                true,
                MatchReason::Included {
                    line: 2,
                    pattern: "assets/**".into(),
                }
            )
        );
        assert_eq!(
            rules.explain_job("package", "assets/drafts/wip.font"),
            (
                false,
                MatchReason::Excluded {
                    line: 3,
                    pattern: "assets/drafts/**".into(),
                }
            )
        );
        assert_eq!(
            rules.explain_job("package", "src/lib.rs"),
            (false, MatchReason::NoMatchingRule)
        );
        assert_eq!(
            rules.explain_job("other", "assets/index"),
            (false, MatchReason::UnknownJob)
        );
    }

    #[test]
    fn literal_pattern_refuses_unrepresentable_paths() {
        let default_rules = Rules::parse("pkg:\n  - 'src/**'\n").unwrap();
        assert_eq!(
            default_rules.literal_pattern("assets/menu.font").unwrap(),
            "assets/menu.font"
        );
        assert!(default_rules.literal_pattern("assets/menu?.font").is_err());
        assert!(default_rules.literal_pattern("assets/[ab].font").is_err());
        assert!(default_rules.literal_pattern("!lead.txt").is_err());
        assert!(default_rules.literal_pattern("a\u{200b}b.txt").is_err());

        let gh_rules =
            Rules::parse_with_dialect("pkg:\n  - 'src/**'\n", GlobDialect::Github).unwrap();
        assert_eq!(
            gh_rules.literal_pattern("assets/menu?.font").unwrap(),
            r"assets/menu\?.font"
        );
        assert_eq!(
            gh_rules.literal_pattern("!lead[1]+.txt").unwrap(),
            r"\!lead\[1\]\+.txt"
        );
        assert!(gh_rules.literal_pattern("assets/{a,b}.txt").is_err());
        assert!(gh_rules.literal_pattern("assets/a#b.txt").is_err());
    }
}
