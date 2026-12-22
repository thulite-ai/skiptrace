//! Narrow, fail-closed extractor for `dorny/paths-filter` rules, read from a
//! filters file or from inline `with: filters: |` blocks in a workflow.
//!
//! Each filter group becomes a rules block named after the group. The action ORs
//! the patterns of a group by default, so there a `!` pattern selects every path
//! outside it; with `predicate-quantifier: every` it ANDs them and `!` excludes.
//! A group is translated only when ordered last-match-wins rules can express the
//! same selection, and anything else is an error.

use crate::{
    GlobDialect, Result, Rules,
    selector::RuleEntry,
    valid_job,
    workflow::{
        check_plain_line, is_blank, is_block_scalar_header, is_sequence_item, leading_spaces,
        parse_flow_list, parse_yaml_scalar, refuse_node_syntax, refuse_other_line_breaks,
        split_key_value, strip_yaml_comment, unquote_key,
    },
};
use std::collections::BTreeMap;

/// How `dorny/paths-filter` combines the patterns of one filter group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PredicateQuantifier {
    /// A path is selected when at least one pattern matches (the action's default).
    #[default]
    Some,
    /// A path is selected only when every pattern matches.
    Every,
}

impl PredicateQuantifier {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "some" => Ok(Self::Some),
            "every" => Ok(Self::Every),
            _ => Err(format!(
                "invalid predicate quantifier {raw:?} (expected 'some' or 'every')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Some => "some",
            Self::Every => "every",
        }
    }
}

const MAX_BRACE_PATTERNS: usize = 4096;

struct Group {
    name: String,
    line: usize,
    patterns: Vec<(usize, String)>,
}

/// Extract filter groups from a `dorny/paths-filter` filters file, or from every
/// step that uses the action when `text` is a workflow (top-level `on` and `jobs`).
///
/// `quantifier` applies to a filters file, where it defaults to
/// [`PredicateQuantifier::Some`]. A workflow states its own.
pub fn extract_dorny_filters(text: &str, quantifier: Option<PredicateQuantifier>) -> Result<Rules> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    refuse_other_line_breaks(text)?;
    let mut jobs = BTreeMap::new();
    let mut sealed = Vec::new();
    let sources = if is_workflow(text) {
        if quantifier.is_some() {
            return Err(
                "--dorny-quantifier applies to a filters file; a workflow sets 'predicate-quantifier' itself"
                    .into(),
            );
        }
        inline_filters(text)?
    } else {
        let lines: Vec<_> = text.lines().enumerate().map(|(i, l)| (i + 1, l)).collect();
        vec![(parse_groups(&lines)?, quantifier.unwrap_or_default())]
    };
    for (groups, quantifier) in sources {
        for group in groups {
            let entries = compile_group(&group, quantifier)?;
            if quantifier == PredicateQuantifier::Every {
                sealed.push(group.name.clone());
            }
            if jobs.insert(group.name.clone(), entries).is_some() {
                return Err(format!(
                    "filter group {} at line {} is defined by more than one step",
                    group.name, group.line
                ));
            }
        }
    }
    let mut rules = Rules::from_entries(GlobDialect::Default, jobs);
    for job in sealed {
        rules.seal(job);
    }
    Ok(rules)
}

fn is_workflow(text: &str) -> bool {
    let has = |want: &str| {
        text.lines().any(|line| {
            !line.starts_with([' ', '\t', '#'])
                && split_key_value(line).is_some_and(|(key, _)| unquote_key(key) == want)
        })
    };
    has("on") && has("jobs")
}

/// Parse `name: [list | scalar]` groups. `lines` carry their source line numbers
/// and start at the column of the group names.
fn parse_groups(lines: &[(usize, &str)]) -> Result<Vec<Group>> {
    let mut groups: Vec<Group> = Vec::new();
    // Whether the last group still takes `- ` items, and at which column.
    let mut open = false;
    let mut item_indent: Option<usize> = None;
    let mut saw_content = false;

    for &(line_no, raw) in lines {
        if is_blank(raw) {
            continue;
        }
        check_plain_line(raw, line_no)?;
        if raw.contains("${{") {
            return Err(format!(
                "unsupported dynamic expression in path filters at line {line_no}"
            ));
        }
        let indent = leading_spaces(raw, line_no)?;
        if raw[indent..].starts_with('#') {
            continue;
        }
        let clean = strip_yaml_comment(&raw[indent..], line_no)?;
        if indent == 0 && clean == "---" && !saw_content {
            saw_content = true;
            continue;
        }
        saw_content = true;

        if is_sequence_item(clean) {
            let Some(group) = groups.last_mut().filter(|_| open) else {
                return Err(format!(
                    "filter item outside a filter group at line {line_no}"
                ));
            };
            if indent != *item_indent.get_or_insert(indent) {
                return Err(format!(
                    "filter item at line {line_no} is not aligned with the first item"
                ));
            }
            let item = parse_yaml_scalar(&clean[1..], line_no)?;
            group.patterns.push((line_no, item));
            continue;
        }
        if indent != 0 {
            return Err(format!(
                "unsupported content in path filters at line {line_no}: every line must be a filter name or a single-line '- ' item"
            ));
        }
        let Some((raw_key, val)) = split_key_value(clean) else {
            return Err(format!("expected a filter name at line {line_no}"));
        };
        let name = unquote_key(raw_key);
        refuse_node_syntax(raw_key, val, line_no)?;
        if !valid_job(name) {
            return Err(format!(
                "unsupported filter name {name:?} at line {line_no}"
            ));
        }
        if groups.iter().any(|g| g.name == name) {
            return Err(format!("duplicate filter group {name} at line {line_no}"));
        }
        open = val.is_empty();
        item_indent = None;
        groups.push(Group {
            name: name.to_owned(),
            line: line_no,
            patterns: if open {
                Vec::new()
            } else if val.starts_with('[') {
                parse_flow_list(val, line_no)?
            } else {
                vec![(line_no, parse_yaml_scalar(val, line_no)?)]
            },
        });
    }
    if groups.is_empty() {
        return Err("path filters define no groups".into());
    }
    if let Some(group) = groups.iter().find(|g| g.patterns.is_empty()) {
        return Err(format!(
            "filter group {} at line {} has no patterns",
            group.name, group.line
        ));
    }
    Ok(groups)
}

fn compile_group(group: &Group, quantifier: PredicateQuantifier) -> Result<Vec<RuleEntry>> {
    let mut positive = Vec::new();
    let mut negative = Vec::new();
    for (line, raw) in &group.patterns {
        let (list, pattern) = match raw.strip_prefix('!') {
            Some(rest) => (&mut negative, Ok(rest)),
            None => (&mut positive, shortcut(raw)),
        };
        let expanded = pattern
            .and_then(expand_pattern)
            .map_err(|reason| format!("unsupported filter {raw:?} at line {line}: {reason}"))?;
        list.push((*line, expanded));
    }
    let refuse = |why: &str| {
        Err(format!(
            "filter group {} at line {} cannot be expressed as ordered rules: {why}",
            group.name, group.line
        ))
    };
    let mut entries = Vec::new();
    let mut add = |line: usize, include: bool, patterns: &[String]| -> Result<()> {
        for pattern in patterns {
            entries.push(
                Rules::compile_entry(line, include, pattern, GlobDialect::Default)
                    .map_err(|e| format!("unsupported filter {pattern:?} at line {line}: {e}"))?,
            );
        }
        Ok(())
    };
    let everything = [String::from("**")];
    match quantifier {
        // P1 or P2 or not N  ==  everything, except N, then P1 and P2 again.
        PredicateQuantifier::Some => {
            if negative.len() > 1 {
                return refuse(
                    "several '!' patterns are ORed under predicate-quantifier 'some' (did you mean 'every'?)",
                );
            }
            for (line, patterns) in &negative {
                add(*line, true, &everything)?;
                add(*line, false, patterns)?;
            }
            for (line, patterns) in &positive {
                add(*line, true, patterns)?;
            }
        }
        // P and not N1 and not N2  ==  P, except N1, except N2.
        PredicateQuantifier::Every => {
            match positive.as_slice() {
                [] => add(group.line, true, &everything)?,
                [(line, patterns)] => add(*line, true, patterns)?,
                _ => {
                    return refuse(
                        "several positive patterns are ANDed under predicate-quantifier 'every'",
                    );
                }
            }
            for (line, patterns) in &negative {
                add(*line, false, patterns)?;
            }
        }
    }
    Ok(entries)
}

/// What picomatch reads differently because it takes a shortcut for short
/// patterns. A pattern behind `!` takes none.
fn shortcut(pattern: &str) -> Result<&str> {
    match pattern {
        // These two want something behind the period.
        "*.*" => Ok("*.?*"),
        "**/*.*" => Ok("**/*.?*"),
        // Without a `/`, only the first sign of a run is escaped: `a++` is a
        // regular expression for one `+` or more.
        p if !p.starts_with('*')
            && !p.contains(['/', '[', ']', '{', '}', '"'])
            && ["++", "$$", "^^"].iter().any(|run| p.contains(run)) =>
        {
            Err("picomatch reads a doubled '+', '$' or '^' as a regular expression here".into())
        }
        p => Ok(p),
    }
}

/// Check that a picomatch pattern stays within the syntax that has the same
/// meaning in the default dialect, expanding `{a,b}` alternatives.
fn expand_pattern(pattern: &str) -> Result<Vec<String>> {
    if pattern.starts_with('!') {
        return Err("repeated negation".into());
    }
    if pattern.contains(['(', ')', '|']) {
        return Err("extended glob groups are not supported".into());
    }
    if pattern.trim() != pattern {
        return Err("leading or trailing space".into());
    }
    // picomatch lets `a/**` match `a` itself, but not when a `*` comes right
    // before the slash: `*/**` needs one more segment, which is `*/**/*` here.
    let mut stem = pattern;
    while let Some(shorter) = stem.strip_suffix("/**") {
        stem = shorter;
    }
    let deeper = (stem != pattern && stem.ends_with('*') && !stem.ends_with("**"))
        .then(|| format!("{stem}/**/*"));
    let pattern = deeper.as_deref().unwrap_or(pattern);

    let globstars = pattern.matches("**").count();
    let mut done = vec![String::new()];
    let mut rest = pattern;
    while let Some((before, tail)) = rest.split_once('{') {
        let (body, after) = tail.split_once('}').ok_or("unclosed '{'")?;
        let choices: Vec<&str> = body.split(',').collect();
        if choices.len() < 2
            || body.contains(['{', '\\'])
            || body.contains("**")
            || body.contains("..")
            || choices.iter().any(|c| c.is_empty())
            || body.starts_with('+')
            || after.starts_with('+')
        {
            return Err("unsupported brace expression".into());
        }
        // A name that ends with `.*` between braces needs something behind the
        // period: `{a.*,b}` does not match `a.`, and `a.*` does.
        let ends = after.is_empty() || after.starts_with('/');
        let choices: Vec<String> = choices
            .iter()
            .map(|c| match c.strip_suffix(".*") {
                Some(stem) if ends => format!("{stem}.?*"),
                _ => (*c).to_owned(),
            })
            .map(|c| c.replace(".*/", ".?*/"))
            .collect();
        if done.len() * choices.len() > MAX_BRACE_PATTERNS {
            return Err("too many brace alternatives".into());
        }
        done = done
            .iter()
            .flat_map(|head| choices.iter().map(move |c| format!("{head}{before}{c}")))
            .collect();
        rest = after;
    }
    for item in &mut done {
        item.push_str(rest);
        if item.contains('}') {
            return Err("unmatched '}'".into());
        }
        // `*{a,*}` must not turn into a globstar that the source never had.
        if item.matches("**").count() != globstars || item.starts_with('!') {
            return Err("ambiguous brace expression".into());
        }
    }
    Ok(done)
}

/// One significant workflow line. `col` is the column of its key, after any `- `.
struct Node<'a> {
    line: usize,
    indent: usize,
    col: usize,
    dash: bool,
    key: &'a str,
    val: &'a str,
    /// Lines of the block scalar that this line introduces.
    block: Vec<(usize, &'a str)>,
}

fn nodes(text: &str) -> Result<Vec<Node<'_>>> {
    let mut out: Vec<Node<'_>> = Vec::new();
    let mut block_col: Option<usize> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        if is_blank(raw) {
            continue;
        }
        let spaces = raw.len() - raw.trim_start_matches(' ').len();
        if let Some(col) = block_col {
            if spaces > col {
                out.last_mut()
                    .expect("a block follows its header")
                    .block
                    .push((line, raw));
                continue;
            }
            block_col = None;
        }
        let indent = leading_spaces(raw, line)?;
        if raw[indent..].starts_with('#') {
            continue;
        }
        check_plain_line(raw, line)?;
        let clean = strip_yaml_comment(&raw[indent..], line)?;
        if indent == 0 && clean == "---" && out.is_empty() {
            continue;
        }
        let dash = is_sequence_item(clean);
        let item = if dash { clean[1..].trim_start() } else { clean };
        let col = indent + clean.len() - item.len();
        let (raw_key, val) = split_key_value(item).unwrap_or(("", item));
        if item == "?"
            || item.starts_with("? ")
            || item.starts_with("?\t")
            || (raw_key.starts_with('"') && raw_key.contains('\\'))
        {
            return Err(format!("unsupported YAML mapping at line {line}"));
        }
        let key = unquote_key(raw_key);
        if is_block_scalar_header(val) {
            block_col = Some(if key.is_empty() { indent } else { col });
        }
        out.push(Node {
            line,
            indent,
            col,
            dash,
            key,
            val,
            block: Vec::new(),
        });
    }
    Ok(out)
}

/// The nodes nested under `all[at]`, where a sequence may share its key's column.
fn children<'n, 'a>(all: &'n [Node<'a>], at: usize) -> &'n [Node<'a>] {
    let parent = &all[at];
    let rest = &all[at + 1..];
    let end = rest
        .iter()
        .position(|n| n.indent < parent.col || (n.indent == parent.col && (!n.dash || parent.dash)))
        .unwrap_or(rest.len());
    &rest[..end]
}

fn is_dorny(val: &str) -> bool {
    val.trim_matches(['\'', '"'])
        .to_ascii_lowercase()
        .strip_prefix("dorny/paths-filter")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['@', '/']))
}

fn inline_filters(text: &str) -> Result<Vec<(Vec<Group>, PredicateQuantifier)>> {
    let all = nodes(text)?;
    let mut found = Vec::new();
    let mut claimed = 0;
    let mut seen_jobs = false;
    for (at, top) in all.iter().enumerate().filter(|(_, n)| n.indent == 0) {
        let body = children(&all, at);
        match top.key {
            "on" => {
                // A trigger filter narrows the step's filter in ways one rules
                // block cannot show.
                if let Some(n) = std::iter::once(top)
                    .chain(body)
                    .find(|n| n.key.starts_with("paths") || n.val.contains("paths"))
                {
                    return Err(format!(
                        "workflow combines a trigger path filter at line {} with dorny/paths-filter (audit each with its own command)",
                        n.line
                    ));
                }
            }
            "jobs" => {
                if seen_jobs || !top.val.is_empty() {
                    return Err(format!("unsupported 'jobs' at line {}", top.line));
                }
                seen_jobs = true;
                claimed += inline_jobs(body, &mut found)?;
            }
            _ => (),
        }
    }
    let mentioned = all
        .iter()
        .filter(|n| (n.key == "uses" && is_dorny(n.val)) || hides_dorny(n))
        .count();
    if mentioned != claimed {
        return Err("workflow uses dorny/paths-filter outside a plain job step".into());
    }
    if found.is_empty() {
        return Err("workflow has no step that uses dorny/paths-filter".into());
    }
    Ok(found)
}

/// A reference to the action in a form that the step walk does not read.
fn hides_dorny(n: &Node<'_>) -> bool {
    let names = |s: &str| s.to_ascii_lowercase().contains("dorny/paths-filter");
    match n.key {
        "uses" => !is_dorny(n.val) && (names(n.val) || n.block.iter().any(|(_, l)| names(l))),
        "run" | "name" => false,
        _ => names(n.val),
    }
}

fn inline_jobs(
    jobs: &[Node<'_>],
    found: &mut Vec<(Vec<Group>, PredicateQuantifier)>,
) -> Result<usize> {
    let mut claimed = 0;
    let Some(job_col) = jobs.first().map(|n| n.indent) else {
        return Ok(0);
    };
    for (at, job) in jobs.iter().enumerate().filter(|(_, n)| n.indent == job_col) {
        let props = children(jobs, at);
        let prop_col = props.first().map_or(0, |n| n.indent);
        let condition = props.iter().find(|n| n.indent == prop_col && n.key == "if");
        for (i, _) in props
            .iter()
            .enumerate()
            .filter(|(_, n)| n.indent == prop_col && !n.dash && n.key == "steps")
        {
            let steps = children(props, i);
            let step_col = steps.first().map_or(0, |n| n.indent);
            for (s, step) in steps
                .iter()
                .enumerate()
                .filter(|(_, n)| n.indent == step_col && n.dash)
            {
                let len = steps[s + 1..]
                    .iter()
                    .position(|n| n.indent <= step_col)
                    .unwrap_or(steps.len() - s - 1);
                let step_nodes = &steps[s..s + 1 + len];
                let is_key = |n: &&Node<'_>| n.col == step.col && (!n.dash || n.line == step.line);
                if !step_nodes
                    .iter()
                    .filter(is_key)
                    .any(|n| n.key == "uses" && is_dorny(n.val))
                {
                    continue;
                }
                claimed += 1;
                if let Some(n) = condition.or_else(|| {
                    step_nodes
                        .iter()
                        .filter(is_key)
                        .find(|n| n.key == "if" || n.key == "<<")
                }) {
                    return Err(format!(
                        "dorny/paths-filter step in job {} at line {} depends on '{}' at line {} (use --selector-cmd)",
                        job.key, step.line, n.key, n.line
                    ));
                }
                found.push(inline_step(step_nodes)?);
            }
        }
    }
    Ok(claimed)
}

/// Read `with: filters: |` and `predicate-quantifier` from one step.
fn inline_step(step: &[Node<'_>]) -> Result<(Vec<Group>, PredicateQuantifier)> {
    let (line, col) = (step[0].line, step[0].col);
    let mut inputs: Option<&[Node<'_>]> = None;
    for (at, node) in step.iter().enumerate() {
        if node.col != col || (node.dash && at != 0) {
            continue;
        }
        let nested = &step[at + 1..];
        let end = nested
            .iter()
            .position(|n| n.indent <= col)
            .unwrap_or(nested.len());
        match node.key {
            "uses" if end != 0 => {
                return Err(format!("unsupported 'uses' value at line {}", node.line));
            }
            "with" if inputs.is_some() || !node.val.is_empty() => {
                return Err(format!("unsupported 'with' at line {}", node.line));
            }
            "with" => inputs = Some(&nested[..end]),
            _ => (),
        }
    }
    let inputs = inputs
        .filter(|nodes| !nodes.is_empty())
        .ok_or_else(|| format!("dorny/paths-filter step at line {line} has no 'with' inputs"))?;

    let mut filters = None;
    let mut quantifier = None;
    for node in inputs {
        if node.indent != inputs[0].indent || node.dash || node.key.is_empty() || node.key == "<<" {
            return Err(format!(
                "unsupported content in dorny/paths-filter inputs at line {}",
                node.line
            ));
        }
        // Input names are case-insensitive on GitHub.
        let duplicate = match node.key.to_ascii_lowercase().as_str() {
            "filters" => {
                if !matches!(node.val, "|" | "|-" | "|+") {
                    return Err(format!(
                        "'filters' at line {} is not an inline '|' block (for a filters file, pass that file to --dorny-filters)",
                        node.line
                    ));
                }
                filters
                    .replace(parse_groups(&dedent(&node.block)?)?)
                    .is_some()
            }
            "predicate-quantifier" => {
                let raw = parse_yaml_scalar(node.val, node.line)?;
                quantifier
                    .replace(PredicateQuantifier::parse(&raw)?)
                    .is_some()
            }
            _ => false,
        };
        if duplicate {
            return Err(format!(
                "duplicate input {} at line {}",
                node.key, node.line
            ));
        }
    }
    Ok((
        filters
            .ok_or_else(|| format!("dorny/paths-filter step at line {line} has no 'filters'"))?,
        quantifier.unwrap_or_default(),
    ))
}

fn dedent<'a>(block: &[(usize, &'a str)]) -> Result<Vec<(usize, &'a str)>> {
    let Some(&(first, raw)) = block.first() else {
        return Ok(Vec::new());
    };
    let margin = leading_spaces(raw, first)?;
    block
        .iter()
        .map(|&(line, raw)| {
            if leading_spaces(raw, line)? < margin {
                return Err(format!("line {line} is indented less than its '|' block"));
            }
            Ok((line, &raw[margin..]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MatchReason;

    fn file(text: &str) -> Result<Rules> {
        extract_dorny_filters(text, None)
    }

    fn selected(rules: &Rules, group: &str, path: &str) -> bool {
        rules.explain_job(group, path).0
    }

    #[test]
    fn groups_lists_scalars_braces_and_line_numbers() {
        let rules = file(
            "# comment\nbackend:\n  - 'src/**' # why\n\n  # note\n  - Cargo.toml\nweb:\n- \"web/**/*.{ts,tsx}\"\ndocs: 'docs/**'\nci: [.github/**, 'ci/?.sh']\n",
        )
        .unwrap();
        assert_eq!(
            rules.job_ids().collect::<Vec<_>>(),
            ["backend", "ci", "docs", "web"]
        );
        assert_eq!(
            rules.explain_job("backend", "Cargo.toml").1,
            MatchReason::Included {
                line: 6,
                pattern: "Cargo.toml".into()
            }
        );
        for (group, path, want) in [
            ("backend", "src/a/b.rs", true),
            ("backend", "web/a.ts", false),
            ("web", "web/a.ts", true),
            ("web", "web/x/y.tsx", true),
            ("web", "web/x/y.js", false),
            ("docs", "docs/a", true),
            ("ci", ".github/workflows/ci.yml", true),
            ("ci", "ci/a.sh", true),
            ("ci", "ci/ab.sh", false),
        ] {
            assert_eq!(selected(&rules, group, path), want, "{group} {path}");
        }
    }

    #[test]
    fn negation_follows_the_quantifier() {
        let text = "code:\n  - '!docs/**'\n  - 'docs/build.rs'\n  - 'src/**'\n";
        // 'some': a path outside docs matches the '!' pattern by itself.
        let some = file(text).unwrap();
        assert!(selected(&some, "code", "README.md"));
        assert!(selected(&some, "code", "docs/build.rs"));
        assert!(!selected(&some, "code", "docs/intro.md"));
        assert_eq!(
            some.explain_job("code", "docs/intro.md").1,
            MatchReason::Excluded {
                line: 2,
                pattern: "docs/**".into()
            }
        );

        // Exclusion listed after the directory does not remove it under 'some'.
        let some = file("code:\n  - 'src/**'\n  - '!src/gen/**'\n").unwrap();
        assert!(selected(&some, "code", "src/gen/a.rs"));

        let every = |text: &str| extract_dorny_filters(text, Some(PredicateQuantifier::Every));
        let rules = every(
            "code:\n  - '!src/gen/**'\n  - 'src/**'\n  - '!**/*.{md,txt}'\nrest:\n  - '!src/**'\n",
        )
        .unwrap();
        for (group, path, want) in [
            ("code", "src/a.rs", true),
            ("code", "src/gen/a.rs", false),
            ("code", "src/a.md", false),
            ("code", "README", false),
            ("rest", "README", true),
            ("rest", "src/a.rs", false),
        ] {
            assert_eq!(selected(&rules, group, path), want, "{group} {path}");
        }
        assert!(rules.is_sealed("code"));

        // Combinations that ordered rules cannot express are refused.
        assert!(file("a:\n  - '!x/**'\n  - '!y/**'\n").is_err());
        assert!(every("a:\n  - 'x/**'\n  - '**/*.rs'\n").is_err());
    }

    /// Expectations recorded from picomatch 4.0.7 with `{ dot: true }`.
    #[test]
    fn patterns_agree_with_picomatch() {
        for (pattern, path, want) in [
            ("a/**", "a", true),
            ("a?/**", "ab", true),
            ("*b/**", "ab", true),
            ("{a,*}/**", "a", true),
            ("**/**", "a", true),
            ("*/**", "a", false),
            ("*/**", "a/b", true),
            ("a*/**", "ab", false),
            ("src/*/**", "src/a", false),
            ("src/*/**", "src/a/b/c", true),
            ("*/**/**", "a", false),
            ("**/*/**", "a", false),
            ("a/*/**/b", "a/x/b", true),
            ("**/*", ".github/x", true),
            ("*.js", ".js", true),
            ("src/?", "src/ab", false),
            ("*.*", "a.", false),
            ("*.*", "a.b", true),
            ("**/*.*", "a/b.", false),
            ("**/*.*", ".b", true),
            ("a/*.*", "a/b.", true),
            ("!*.*", "a.", false),
            ("a.*", "a.", true),
            ("{a.*,b}", "a.", false),
            ("{a.*,b}", "a.c", true),
            ("{a.*,b}/c", "a./c", false),
            ("{a.*/c,b}", "a./c", false),
            ("{a.*,b}c", "a.c", true),
            ("c++/*", "c++/a", true),
            ("*.c++", "a.c++", true),
        ] {
            let rules = file(&format!("g:\n  - '{pattern}'\n")).unwrap();
            assert_eq!(selected(&rules, "g", path), want, "{pattern} {path}");
        }
    }

    #[test]
    fn unsupported_yaml_and_patterns_fail_closed() {
        for bad in [
            "",
            "# only a comment\n",
            "a:\n",
            "a:\nb:\n  - x\n",
            "- x\n",
            "a:\n  - src/**\n    docs/**\n",
            "a:\n  - src/**\n  docs/**\n",
            "a:\n  - x\n    - y\n",
            "a:\n    - x\n  - y\n",
            "a:\n  - x\na:\n  - y\n",
            "a:\n  - x\n    b: y\n",
            "a:\n  b:\n    - x\n",
            "a: &shared\n  - x\n",
            "a:\n  - &one x\n",
            "a:\n  - *shared\n  - y\n",
            "a:\n  <<: *shared\n",
            "<<: *shared\n",
            "a: *shared\n",
            "a: !!str x\n",
            "a: {b: c}\n",
            "a: [x,\n  y]\n",
            "a: [x]\n  y\n",
            "a: x\n  y\n",
            "a: |\n  x\n",
            "a: >-\n  x\n",
            "a:\n  - |\n    x\n",
            "a:\n  - added|modified: 'x'\n",
            "a:\n  - 'added': 'x'\n",
            "a:\n  - [x, y]\n",
            "a:\n  -\n    x\n",
            "a:\n  - ${{ vars.X }}\n",
            "a:\n\t- x\n",
            "a:\n  - x\n\u{2028}\n",
            "a b:\n  - x\n",
            "a:\n  - x\n---\nb:\n  - y\n",
            "a:\n  - x\n...\n",
            // Pattern syntax outside the shared subset.
            "a:\n  - 'src/[ab].rs'\n",
            "a:\n  - 'src/+(a|b).rs'\n",
            "a:\n  - '!!src/**'\n",
            "a:\n  - 'src/**.js'\n",
            "a:\n  - 'src/{a,{b,c}}'\n",
            "a:\n  - 'src/{1..3}'\n",
            "a:\n  - 'src/{1..3,x}'\n",
            "a:\n  - 'src/{a,}'\n",
            "a:\n  - 'src/a}'\n",
            "a:\n  - 'src/{a,b'\n",
            "a:\n  - '{src/**,docs/**}'\n",
            "a:\n  - 'src/*{a,*}'\n",
            "a:\n  - 'src/{+a,b}'\n",
            "a:\n  - 'lib*.c++'\n",
            "a:\n  - './src/**'\n",
            "a:\n  - 'src/'\n",
            "a:\n  - ' src/**'\n",
            "a:\n  - 'src\\\\*'\n",
        ] {
            assert!(file(bad).is_err(), "accepted {bad:?}");
        }
    }

    const WORKFLOW: &str = r#"name: ci
on:
  pull_request:
    branches: [main]
jobs:
  changes:
    runs-on: ubuntu-latest
    outputs:
      backend: ${{ steps.filter.outputs.backend }}
    steps:
      - uses: actions/checkout@v4
      - name: |
          detect
        uses: dorny/paths-filter@v3
        id: filter
        with:
          token: ${{ github.token }}
          filters: |
            backend:
              - 'src/**'
              # shared
              - 'Cargo.toml'

            docs: 'docs/**'
      - run: |
          uses: dorny/paths-filter@v3
  build:
    needs: changes
    if: ${{ needs.changes.outputs.backend == 'true' }}
    runs-on: ubuntu-latest
    steps:
      - uses: "Dorny/paths-filter@v3"
        with:
          predicate-quantifier: 'every'
          filters: |-
            strict:
              - 'src/**'
              - '!src/gen/**'
"#;

    #[test]
    fn inline_workflow_blocks_keep_source_lines() {
        // The second step sits in a conditional job, which is refused.
        let error = file(WORKFLOW).unwrap_err();
        assert!(error.contains("depends on 'if'"), "{error}");

        let rules = file(&WORKFLOW.replace(
            "    if: ${{ needs.changes.outputs.backend == 'true' }}\n",
            "",
        ))
        .unwrap();
        assert_eq!(
            rules.job_ids().collect::<Vec<_>>(),
            ["backend", "docs", "strict"]
        );
        assert_eq!(
            rules.explain_job("backend", "Cargo.toml").1,
            MatchReason::Included {
                line: 22,
                pattern: "Cargo.toml".into()
            }
        );
        assert!(!selected(&rules, "strict", "src/gen/a.rs"));
        assert!(rules.is_sealed("strict") && !rules.is_sealed("backend"));
        assert!(extract_dorny_filters(WORKFLOW, Some(PredicateQuantifier::Some)).is_err());
    }

    #[test]
    fn unsupported_inline_shapes_fail_closed() {
        let step = |body: &str| file(&format!("on: push\njobs:\n  changes:\n    steps:\n{body}"));
        let good = "      - uses: dorny/paths-filter@v3\n        with:\n          filters: |\n            a:\n              - 'x/**'\n";
        assert!(step(good).is_ok());
        let around = format!(
            "    - name: What's new # it's a list\n      run: x\n{}",
            good.replace("\n  ", "\n")
                .replace("      - uses", "    - uses")
        );
        assert!(step(&around).is_ok(), "{around}");
        for bad in [
            "      - run: make\n".to_owned(),
            "      - uses: dorny/paths-filter@v3\n".to_owned(),
            good.replace("filters: |", "filters: >"),
            good.replace("filters: |", "filters: |2"),
            "      - uses: dorny/paths-filter@v3\n        with:\n          filters: .github/filters.yml\n"
                .to_owned(),
            "      - uses: dorny/paths-filter@v3\n        with: {filters: x}\n".to_owned(),
            "      - uses: dorny/paths-filter@v3\n        with: *shared\n".to_owned(),
            "      - uses: >-\n          dorny/paths-filter@v3\n".to_owned(),
            "      - {uses: dorny/paths-filter@v3}\n".to_owned(),
            good.replace("        with:", "        if: always()\n        with:"),
            good.replace("        with:", "        \"i\\x66\": x\n        with:"),
            good.replace("        with:", "        ? if\n        with:"),
            good.replace("        with:", "        <<: *shared\n        with:"),
            good.replace(
                "          filters",
                "          predicate-quantifier: ${{ x }}\n          filters",
            ),
            good.replace(
                "          filters",
                "          predicate-quantifier: every\n            x\n          filters",
            ),
            good.replace("- 'x/**'", "- 'x/**'\n                y/**"),
            format!("{good}{good}"),
            format!("{good}          filters: |\n            b: 'y'\n"),
            format!("{good}           b: 'y'\n"),
            format!("{good}      - steps:\n          - uses: dorny/paths-filter@v3\n"),
        ] {
            assert!(step(&bad).is_err(), "accepted {bad}");
        }
        // A trigger filter would intersect with the step filter.
        for on in [
            "on:\n  push:\n    paths: ['x/**']\n",
            "on:\n  push:\n    paths-ignore:\n      - 'x/**'\n",
            "on: {push: {paths: [x]}}\n",
        ] {
            let text = format!("{on}jobs:\n  changes:\n    steps:\n{good}");
            assert!(file(&text).unwrap_err().contains("trigger path filter"));
        }
    }

    #[test]
    fn rendered_rules_select_the_same_paths() {
        let rules = file("a:\n  - '!docs/**'\n  - 'docs/x.{md,txt}'\nb: 'src/*'\n").unwrap();
        let again = Rules::parse(&rules.to_rules_text()).unwrap();
        for path in ["docs/x.md", "docs/y.md", "src/a", "src/a/b", "z"] {
            for group in ["a", "b"] {
                assert_eq!(
                    selected(&rules, group, path),
                    selected(&again, group, path),
                    "{group} {path}"
                );
            }
        }
    }
}
