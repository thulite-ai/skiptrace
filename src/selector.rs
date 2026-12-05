use crate::{Observation, Result, valid_job};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

pub trait Selector {
    fn selects(&self, run: &Observation, path: &str) -> Result<bool>;
}

/// An ordered list of repository-relative globs per job.
pub struct Rules(BTreeMap<String, Vec<(bool, String)>>);

impl Rules {
    pub fn parse(text: &str) -> Result<Self> {
        let mut jobs = BTreeMap::new();
        let mut current = None;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let bad = || format!("invalid filter at line {}", i + 1);
            if let Some(job) = line.trim_end().strip_suffix(':').filter(|s| valid_job(s)) {
                if jobs.contains_key(job) {
                    return Err(format!("duplicate job {job}"));
                }
                current = Some(jobs.entry(job.to_owned()).or_insert_with(Vec::new));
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
                if pattern.contains(['[', ']', '{', '}', '\\', '\'', '"', '#', '\t'])
                    || pattern.split('/').any(|s| {
                        s.is_empty() || matches!(s, "." | "..") || (s.contains("**") && s != "**")
                    })
                {
                    return Err(bad());
                }
                current
                    .as_mut()
                    .ok_or_else(bad)?
                    .push((include, pattern.to_owned()));
            }
        }
        if jobs.is_empty() {
            return Err("empty filter specification".into());
        }
        Ok(Self(jobs))
    }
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

fn glob(pattern: &str, path: &str) -> bool {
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

impl Selector for Rules {
    fn selects(&self, run: &Observation, path: &str) -> Result<bool> {
        Ok(self
            .0
            .get(&run.job_id)
            .and_then(|rules| rules.iter().rev().find(|(_, p)| glob(p, path)))
            .is_some_and(|(include, _)| *include))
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
            .env("FILTER_AUDIT_REVISION", &run.revision)
            .env(
                "FILTER_AUDIT_FEATURE_SET",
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
            assert_eq!(glob(g, p), expect, "{g} {p}");
        }
    }
}
