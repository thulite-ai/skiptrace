//! Narrow, fail-closed extractor for GitHub Actions workflow `paths` and
//! `paths-ignore` filters under `on.push` and `on.pull_request`.

use crate::{GlobDialect, Result, Rules, selector::RuleEntry, valid_job};
use std::collections::BTreeMap;

/// Trigger event to select when a GitHub Actions workflow defines different
/// filters for `push` and `pull_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowEvent {
    Push,
    PullRequest,
}

impl WorkflowEvent {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "push" => Ok(Self::Push),
            "pull_request" => Ok(Self::PullRequest),
            _ => Err(format!(
                "invalid --workflow-event {raw:?} (expected 'push' or 'pull_request')"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::PullRequest => "pull_request",
        }
    }
}

#[derive(Default)]
struct EventFilter {
    seen: bool,
    event_line: Option<usize>,
    paths_line: Option<usize>,
    paths: Option<Vec<(usize, String)>>,
    paths_ignore_line: Option<usize>,
    paths_ignore: Option<Vec<(usize, String)>>,
}

impl EventFilter {
    fn compile(&self, dialect: GlobDialect) -> Result<Option<Vec<RuleEntry>>> {
        if self.paths.is_some() && self.paths_ignore.is_some() {
            return Err("workflow trigger cannot specify both 'paths' and 'paths-ignore'".into());
        }
        if let Some(items) = &self.paths {
            if items.is_empty() {
                return Err("workflow 'paths' list is empty".into());
            }
            let mut entries = Vec::with_capacity(items.len());
            for (line, raw) in items {
                let (include, pattern) = raw
                    .strip_prefix('!')
                    .map_or((true, raw.as_str()), |p| (false, p));
                entries.push(
                    Rules::compile_entry(*line, include, pattern, dialect).map_err(|reason| {
                        format!("invalid workflow filter at line {line}: {reason}")
                    })?,
                );
            }
            return Ok(Some(entries));
        }
        if let Some(items) = &self.paths_ignore {
            if items.is_empty() {
                return Err("workflow 'paths-ignore' list is empty".into());
            }
            let header = self.paths_ignore_line.unwrap_or(1);
            let mut entries = Vec::with_capacity(items.len() + 1);
            entries.push(Rules::compile_entry(header, true, "**", dialect)?);
            for (line, raw) in items {
                let (include, pattern) = raw
                    .strip_prefix('!')
                    .map_or((false, raw.as_str()), |p| (true, p));
                entries.push(
                    Rules::compile_entry(*line, include, pattern, dialect).map_err(|reason| {
                        format!("invalid workflow filter at line {line}: {reason}")
                    })?,
                );
            }
            return Ok(Some(entries));
        }
        Ok(None)
    }
}

const DYNAMIC_FILTER_ACTIONS: &[&str] = &[
    "dorny/paths-filter",
    "tj-actions/changed-files",
    "jitterbit/get-changed-files",
    "trilom/file-changes-action",
    "lots0logs/gh-action-get-changed-files",
    "ana06/get-changed-files",
];

pub(crate) fn leading_spaces(line: &str, line_no: usize) -> Result<usize> {
    let mut spaces = 0;
    for b in line.bytes() {
        match b {
            b' ' => spaces += 1,
            b'\t' => return Err(format!("tab indentation unsupported at line {line_no}")),
            _ => break,
        }
    }
    Ok(spaces)
}

/// Refuse characters that YAML may read as a line break or as content while this
/// parser would read them as blank space.
pub(crate) fn check_plain_line(line: &str, line_no: usize) -> Result<()> {
    if line
        .chars()
        .any(|c| c != '\t' && c != ' ' && (c.is_control() || c.is_whitespace() || c == '\u{feff}'))
    {
        return Err(format!(
            "unsupported control or non-ASCII space character at line {line_no}"
        ));
    }
    Ok(())
}

/// A YAML blank line holds only spaces and tabs.
pub(crate) fn is_blank(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

pub(crate) fn is_sequence_item(clean: &str) -> bool {
    clean == "-" || clean.starts_with("- ")
}

pub(crate) fn strip_yaml_comment(s: &str, line_no: usize) -> Result<&str> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_space = true;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if prev_space => return Ok(s[..i].trim_end()),
                _ => (),
            }
        }
        prev_space = b == b' ' || b == b'\t';
        i += 1;
    }
    if in_single || in_double {
        return Err(format!("unclosed quote in workflow at line {line_no}"));
    }
    Ok(s.trim_end())
}

pub(crate) fn split_key_value(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b':' if i + 1 == bytes.len() || bytes[i + 1] == b' ' => {
                    let key = s[..i].trim();
                    let val = s[i + 1..].trim();
                    return Some((key, val));
                }
                _ => (),
            }
        }
    }
    None
}

/// Refuse anchors, aliases, tags, merge keys and keys that are not plain or quoted
/// scalars: the value they stand for is not on this line.
pub(crate) fn refuse_node_syntax(raw_key: &str, val: &str, line_no: usize) -> Result<()> {
    if unquote_key(raw_key) == "<<" || val.starts_with(['&', '*', '!']) {
        return Err(format!(
            "YAML anchors, aliases, tags, and merge keys are unsupported at line {line_no}"
        ));
    }
    if raw_key.is_empty()
        || raw_key.starts_with([
            '&', '*', '!', '[', ']', '{', '}', '|', '>', '%', '@', '`', ',',
        ])
        || raw_key.starts_with("? ")
        || (!val.starts_with(['\'', '"', '[', '{']) && (val.contains(": ") || val.ends_with(':')))
    {
        return Err(format!("unsupported YAML mapping at line {line_no}"));
    }
    Ok(())
}

pub(crate) fn unquote_key(key: &str) -> &str {
    if let Some(inner) = key.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else if let Some(inner) = key.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner
    } else {
        key
    }
}

pub(crate) fn parse_yaml_scalar(raw: &str, line_no: usize) -> Result<String> {
    let s = raw.trim();
    if raw.trim_start_matches(' ').starts_with('\t') {
        return Err(format!("tab before a filter item at line {line_no}"));
    }
    if s.is_empty() {
        return Err(format!("empty workflow filter item at line {line_no}"));
    }
    if s.contains("${{") {
        return Err(format!(
            "unsupported dynamic expression in workflow filter at line {line_no}"
        ));
    }
    if let Some(inner) = s.strip_prefix('\'') {
        let Some(inner) = inner.strip_suffix('\'') else {
            return Err(format!("unclosed single-quoted scalar at line {line_no}"));
        };
        if inner.replace("''", "").contains('\'') {
            return Err(format!("text after a quoted scalar at line {line_no}"));
        }
        return Ok(inner.replace("''", "'"));
    }
    if let Some(inner) = s.strip_prefix('"') {
        let Some(inner) = inner.strip_suffix('"') else {
            return Err(format!("unclosed double-quoted scalar at line {line_no}"));
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(format!("unfinished escape at line {line_no}"));
                };
                match esc {
                    '"' | '\\' | '/' => out.push(esc),
                    _ => {
                        // Preserve glob-level backslash escapes like \* or \? inside double quotes
                        // only when written as \\* in YAML; single \x in YAML double quotes is ambiguous.
                        return Err(format!(
                            "unsupported YAML double-quote escape '\\{esc}' at line {line_no} (use single quotes)"
                        ));
                    }
                }
            } else if c == '"' {
                return Err(format!("text after a quoted scalar at line {line_no}"));
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if s.starts_with([
        '*', '&', '!', '[', ']', '{', '}', '|', '>', '%', '@', '`', ',',
    ]) || ["-", "?", ":"].contains(&s)
        || ["- ", "? ", ": "].iter().any(|p| s.starts_with(p))
    {
        return Err(format!(
            "unquoted YAML indicator in workflow filter at line {line_no} (quote the pattern)"
        ));
    }
    if s.ends_with(':') || s.contains(": ") || s.contains(":\t") {
        return Err(format!(
            "unsupported nested mapping in filter list at line {line_no}"
        ));
    }
    if matches!(s, "~" | "null" | "Null" | "NULL") {
        return Err(format!("null filter item at line {line_no}"));
    }
    Ok(s.to_owned())
}

/// One item of a `[a, b]` list. Plain scalars there cannot hold flow indicators.
fn parse_flow_item(part: &str, line_no: usize) -> Result<String> {
    if !part.starts_with(['\'', '"']) && part.contains(['[', ']', '{', '}']) {
        return Err(format!(
            "unquoted YAML flow indicator at line {line_no} (quote the pattern)"
        ));
    }
    parse_yaml_scalar(part, line_no)
}

pub(crate) fn parse_flow_list(raw: &str, line_no: usize) -> Result<Vec<(usize, String)>> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("malformed flow list at line {line_no}"))?;
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b',' => {
                    let part = inner[start..i].trim();
                    if part.is_empty() {
                        return Err(format!("empty flow list item at line {line_no}"));
                    }
                    items.push((line_no, parse_flow_item(part, line_no)?));
                    start = i + 1;
                }
                _ => (),
            }
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(format!("unclosed quote in flow list at line {line_no}"));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push((line_no, parse_flow_item(tail, line_no)?));
    }
    Ok(items)
}

pub(crate) fn is_block_scalar_header(val: &str) -> bool {
    val.strip_prefix(['|', '>']).is_some_and(|rest| {
        rest.len() <= 2
            && rest
                .bytes()
                .all(|b| matches!(b, b'+' | b'-') || b.is_ascii_digit())
    })
}

fn same_entries(left: &[RuleEntry], right: &[RuleEntry]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(a, b)| a.include == b.include && a.pattern == b.pattern)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None,
    On,
    Jobs,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OnListKind {
    Paths,
    PathsIgnore,
}

/// A block sequence under `paths:` or `paths-ignore:` that is still open.
struct OpenList {
    event: WorkflowEvent,
    kind: OnListKind,
    key_indent: usize,
    /// Column of the first `- `. YAML reads any other column as a continuation
    /// of the previous item or as a different node.
    item_indent: Option<usize>,
}

/// The last key read inside the active trigger event.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastKey {
    None,
    /// `paths: [...]` or `branches: [...]`, which nothing may continue on later lines.
    Inline,
    /// A non-path key with a block list (e.g. `branches:` followed by `- main`).
    OtherBlock,
}

/// Extract static `on.push` / `on.pull_request` `paths` or `paths-ignore`
/// filters from a GitHub Actions workflow file into [`Rules`].
///
/// Fails closed on dynamic `${{ ... }}` expressions in triggers, job-level `if:`
/// conditions, reusable workflows (`jobs.<id>.uses`), dynamic path-filter actions,
/// YAML anchors/merges, any line inside a filter list that is not a `- ` item, or
/// ambiguous differences between `push` and `pull_request`.
pub fn extract_github_workflow(
    text: &str,
    event: Option<WorkflowEvent>,
    dialect: GlobDialect,
) -> Result<Rules> {
    let mut section = TopSection::None;
    let mut seen_on = false;
    let mut seen_jobs = false;
    let mut saw_content = false;

    let mut push = EventFilter::default();
    let mut pull_request = EventFilter::default();

    let mut on_inline = false;
    let mut on_event_indent: Option<usize> = None;
    let mut active_event: Option<WorkflowEvent> = None;
    let mut event_inline = false;
    let mut event_key_indent: Option<usize> = None;
    let mut last_key = LastKey::None;
    let mut active_list: Option<OpenList> = None;

    let mut job_ids: Vec<String> = Vec::new();
    let mut job_indent: Option<usize> = None;
    let mut active_job: Option<String> = None;
    let mut job_prop_indent: Option<usize> = None;

    // When skipping a YAML block scalar (`run: |`, etc.) outside `on:`, skip any
    // line strictly more indented than `block_indent`.
    let mut skip_block_indent: Option<usize> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if is_blank(raw_line) {
            continue;
        }
        let trimmed_raw = raw_line.trim();
        let indent = leading_spaces(raw_line, line_no)?;
        if let Some(block_indent) = skip_block_indent {
            if indent > block_indent {
                continue;
            }
            skip_block_indent = None;
        }
        if indent == 0 || section == TopSection::On {
            check_plain_line(raw_line, line_no)?;
        }
        if raw_line[indent..].starts_with('#') {
            continue;
        }
        if indent == 0 && trimmed_raw == "---" {
            if saw_content {
                return Err(format!(
                    "multi-document YAML workflow unsupported at line {line_no}"
                ));
            }
            saw_content = true;
            continue;
        }
        if indent == 0 && trimmed_raw == "..." {
            return Err(format!(
                "YAML document-end marker unsupported at line {line_no}"
            ));
        }
        saw_content = true;

        let clean = strip_yaml_comment(&raw_line[indent..], line_no)?;
        if clean.is_empty() {
            continue;
        }

        if indent == 0 {
            active_event = None;
            active_list = None;
            active_job = None;
            job_prop_indent = None;

            let Some((raw_key, val)) = split_key_value(clean) else {
                return Err(format!(
                    "expected top-level YAML mapping key at line {line_no}"
                ));
            };
            let key = unquote_key(raw_key);
            refuse_node_syntax(raw_key, val, line_no)?;
            match key {
                "on" => {
                    if seen_on {
                        return Err(format!("duplicate top-level 'on' at line {line_no}"));
                    }
                    seen_on = true;
                    section = TopSection::On;
                    on_inline = !val.is_empty();
                    if on_inline {
                        if val.contains("${{") {
                            return Err(format!(
                                "unsupported dynamic expression in workflow trigger at line {line_no}"
                            ));
                        }
                        if val.starts_with('{') || is_block_scalar_header(val) {
                            return Err(format!(
                                "unsupported inline trigger syntax at line {line_no}"
                            ));
                        }
                        // e.g. `on: push` or `on: [push, pull_request]` carries no path filters.
                        if val == "push" {
                            push.seen = true;
                            push.event_line = Some(line_no);
                        } else if val == "pull_request" {
                            pull_request.seen = true;
                            pull_request.event_line = Some(line_no);
                        } else if val.starts_with('[') {
                            for (_, ev) in parse_flow_list(val, line_no)? {
                                if ev == "push" {
                                    push.seen = true;
                                    push.event_line = Some(line_no);
                                } else if ev == "pull_request" {
                                    pull_request.seen = true;
                                    pull_request.event_line = Some(line_no);
                                }
                            }
                        }
                    }
                }
                "jobs" => {
                    if seen_jobs {
                        return Err(format!("duplicate top-level 'jobs' at line {line_no}"));
                    }
                    seen_jobs = true;
                    section = TopSection::Jobs;
                    if !val.is_empty() {
                        return Err(format!("unsupported inline 'jobs' value at line {line_no}"));
                    }
                }
                _ => {
                    section = TopSection::Other;
                    if is_block_scalar_header(val) {
                        skip_block_indent = Some(indent);
                    }
                }
            }
            continue;
        }

        match section {
            TopSection::None => {
                return Err(format!(
                    "unexpected indented line outside workflow section at line {line_no}"
                ));
            }
            TopSection::Other => {
                if let Some((_, val)) = split_key_value(clean)
                    && is_block_scalar_header(val)
                {
                    skip_block_indent = Some(indent);
                }
            }
            TopSection::On => {
                if clean.contains("${{") {
                    return Err(format!(
                        "unsupported dynamic expression in workflow 'on:' trigger at line {line_no}"
                    ));
                }
                if on_inline {
                    return Err(format!(
                        "unexpected content after inline 'on:' value at line {line_no}"
                    ));
                }
                let ev_indent = *on_event_indent.get_or_insert(indent);
                if indent < ev_indent {
                    return Err(format!(
                        "inconsistent indentation under 'on:' at line {line_no}"
                    ));
                }
                if indent == ev_indent {
                    active_list = None;
                    event_key_indent = None;
                    last_key = LastKey::None;
                    let Some((raw_key, val)) =
                        split_key_value(clean).filter(|_| !is_sequence_item(clean))
                    else {
                        return Err(format!(
                            "expected trigger event key under 'on:' at line {line_no}"
                        ));
                    };
                    let key = unquote_key(raw_key);
                    refuse_node_syntax(raw_key, val, line_no)?;
                    if val.starts_with('{') || is_block_scalar_header(val) {
                        return Err(format!(
                            "unsupported inline mapping or block scalar under 'on.{key}' at line {line_no}"
                        ));
                    }
                    event_inline = !val.is_empty();
                    active_event = match key {
                        "push" => Some(WorkflowEvent::Push),
                        "pull_request" => Some(WorkflowEvent::PullRequest),
                        _ => None,
                    };
                    if let Some(ev) = active_event {
                        let target = match ev {
                            WorkflowEvent::Push => &mut push,
                            WorkflowEvent::PullRequest => &mut pull_request,
                        };
                        if target.seen {
                            return Err(format!("duplicate 'on.{key}' at line {line_no}"));
                        }
                        target.seen = true;
                        target.event_line = Some(line_no);
                    }
                    continue;
                }

                // Inside an event under `on:`.
                let is_item = is_sequence_item(clean);
                if let Some(list) = active_list.as_mut() {
                    if is_item {
                        let expected = *list.item_indent.get_or_insert(indent);
                        if indent != expected || indent < list.key_indent {
                            return Err(format!(
                                "filter list item at line {line_no} is not aligned with the first item"
                            ));
                        }
                        let item = parse_yaml_scalar(&clean[1..], line_no)?;
                        let target = match list.event {
                            WorkflowEvent::Push => &mut push,
                            WorkflowEvent::PullRequest => &mut pull_request,
                        };
                        let items = match list.kind {
                            OnListKind::Paths => &mut target.paths,
                            OnListKind::PathsIgnore => &mut target.paths_ignore,
                        };
                        items.get_or_insert_default().push((line_no, item));
                        continue;
                    }
                    if indent > list.key_indent {
                        return Err(format!(
                            "unsupported content inside a workflow filter list at line {line_no}: every line must be a single-line '- ' item"
                        ));
                    }
                    active_list = None;
                }

                let Some(ev) = active_event else {
                    continue;
                };
                if event_inline {
                    return Err(format!(
                        "unexpected content after inline trigger value at line {line_no}"
                    ));
                }
                let key_indent = *event_key_indent.get_or_insert(indent);
                if indent < key_indent {
                    return Err(format!(
                        "inconsistent indentation inside workflow trigger at line {line_no}"
                    ));
                }
                if indent > key_indent || is_item {
                    // The value of a non-path trigger key (`branches:`, `tags:`, `types:`)
                    // must be a block sequence of `- ` items. Any other indented content
                    // (such as a misindented `paths:` key) fails closed.
                    if last_key != LastKey::OtherBlock || !is_item {
                        return Err(format!(
                            "unexpected content inside workflow trigger at line {line_no}"
                        ));
                    }
                    continue;
                }
                let Some((raw_key, val)) = split_key_value(clean) else {
                    return Err(format!(
                        "expected a key inside workflow trigger at line {line_no}"
                    ));
                };
                let key = unquote_key(raw_key);
                refuse_node_syntax(raw_key, val, line_no)?;
                let target = match ev {
                    WorkflowEvent::Push => &mut push,
                    WorkflowEvent::PullRequest => &mut pull_request,
                };
                let (kind, slot, slot_line) = match key {
                    "paths" => (OnListKind::Paths, &mut target.paths, &mut target.paths_line),
                    "paths-ignore" => (
                        OnListKind::PathsIgnore,
                        &mut target.paths_ignore,
                        &mut target.paths_ignore_line,
                    ),
                    _ => {
                        last_key = if val.is_empty() {
                            LastKey::OtherBlock
                        } else {
                            LastKey::Inline
                        };
                        continue;
                    }
                };
                if slot.is_some() {
                    return Err(format!("duplicate '{key}' key at line {line_no}"));
                }
                *slot_line = Some(line_no);
                last_key = LastKey::Inline;
                if val.is_empty() {
                    *slot = Some(Vec::new());
                    active_list = Some(OpenList {
                        event: ev,
                        kind,
                        key_indent: indent,
                        item_indent: None,
                    });
                } else if val.starts_with('[') {
                    *slot = Some(parse_flow_list(val, line_no)?);
                } else {
                    return Err(format!("unsupported '{key}' value at line {line_no}"));
                }
            }
            TopSection::Jobs => {
                let j_indent = *job_indent.get_or_insert(indent);
                if indent < j_indent {
                    return Err(format!(
                        "inconsistent indentation under 'jobs:' at line {line_no}"
                    ));
                }
                if indent == j_indent {
                    let Some((raw_key, val)) = split_key_value(clean) else {
                        return Err(format!("expected job ID under 'jobs:' at line {line_no}"));
                    };
                    let job = unquote_key(raw_key);
                    if !valid_job(job) {
                        return Err(format!(
                            "invalid job ID {job:?} in workflow at line {line_no}"
                        ));
                    }
                    if job_ids.iter().any(|existing| existing == job) {
                        return Err(format!("duplicate job {job} in workflow at line {line_no}"));
                    }
                    if !val.is_empty() {
                        return Err(format!(
                            "unsupported inline job definition for {job} at line {line_no}"
                        ));
                    }
                    job_ids.push(job.to_owned());
                    active_job = Some(job.to_owned());
                    job_prop_indent = None;
                    continue;
                }

                let Some(job) = active_job.as_deref() else {
                    return Err(format!(
                        "unexpected content under 'jobs:' at line {line_no}"
                    ));
                };
                let prop_indent = *job_prop_indent.get_or_insert(indent);
                if indent == prop_indent
                    && let Some((raw_key, val)) = split_key_value(clean)
                {
                    let key = unquote_key(raw_key);
                    refuse_node_syntax(raw_key, val, line_no)?;
                    if key == "if" {
                        return Err(format!(
                            "unsupported dynamic job condition 'jobs.{job}.if' at line {line_no} (use --selector-cmd)"
                        ));
                    }
                    if key == "uses" {
                        return Err(format!(
                            "unsupported reusable workflow 'jobs.{job}.uses' at line {line_no} (use --selector-cmd)"
                        ));
                    }
                    if key == "steps" && !val.is_empty() {
                        return Err(format!(
                            "unsupported inline 'jobs.{job}.steps' at line {line_no}"
                        ));
                    }
                    if is_block_scalar_header(val) {
                        skip_block_indent = Some(indent);
                    }
                    continue;
                }

                // Deeper job content (e.g. steps): reject dynamic path-filter actions
                // and skip block scalars like `run: |`.
                let item = clean.strip_prefix("- ").unwrap_or(clean).trim_start();
                if let Some((raw_key, val)) = split_key_value(item) {
                    let key = unquote_key(raw_key);
                    if key == "uses" {
                        if val.is_empty()
                            || val.starts_with(['&', '*', '!'])
                            || is_block_scalar_header(val)
                        {
                            return Err(format!(
                                "unsupported 'uses' value in job {job} at line {line_no}"
                            ));
                        }
                        // Action references are case-insensitive on GitHub.
                        let normalized = val.trim_matches(['\'', '"']).to_ascii_lowercase();
                        if DYNAMIC_FILTER_ACTIONS
                            .iter()
                            .any(|action| normalized.starts_with(action))
                        {
                            return Err(format!(
                                "unsupported dynamic path-filter action {normalized:?} in job {job} at line {line_no} (use --dorny-filters for dorny/paths-filter, or --selector-cmd)"
                            ));
                        }
                    }
                    if is_block_scalar_header(val) {
                        // Sibling keys of `- name: |` start at the key's own column.
                        skip_block_indent = Some(indent + clean.len() - item.len());
                    }
                }
            }
        }
    }

    if !seen_on {
        return Err("workflow is missing top-level 'on:' trigger".into());
    }
    if job_ids.is_empty() {
        return Err("workflow defines no jobs under 'jobs:'".into());
    }

    let push_rules = push.compile(dialect)?;
    let pr_rules = pull_request.compile(dialect)?;
    let unfiltered = |line: Option<usize>| -> Result<Vec<RuleEntry>> {
        Ok(vec![Rules::compile_entry(
            line.unwrap_or(1),
            true,
            "**",
            dialect,
        )?])
    };

    let chosen = match event {
        Some(WorkflowEvent::Push) => {
            if !push.seen {
                return Err("workflow does not define an 'on.push' trigger".into());
            }
            match push_rules {
                Some(entries) => entries,
                None => unfiltered(push.event_line)?,
            }
        }
        Some(WorkflowEvent::PullRequest) => {
            if !pull_request.seen {
                return Err("workflow does not define an 'on.pull_request' trigger".into());
            }
            match pr_rules {
                Some(entries) => entries,
                None => unfiltered(pull_request.event_line)?,
            }
        }
        None => match (push.seen, push_rules, pull_request.seen, pr_rules) {
            (true, Some(p), false, _) => p,
            (false, _, true, Some(pr)) => pr,
            (true, None, false, _) => unfiltered(push.event_line)?,
            (false, _, true, None) => unfiltered(pull_request.event_line)?,
            (true, None, true, None) => unfiltered(push.event_line.or(pull_request.event_line))?,
            (true, Some(p), true, Some(pr)) => {
                if same_entries(&p, &pr) {
                    pr
                } else {
                    return Err(
                        "workflow defines different path filters for 'push' and 'pull_request' (pass --workflow-event push|pull_request)".into(),
                    );
                }
            }
            (true, Some(_), true, None) | (true, None, true, Some(_)) => {
                return Err(
                    "workflow filters only one of 'push' and 'pull_request' (pass --workflow-event push|pull_request)".into(),
                );
            }
            (false, _, false, _) => {
                return Err("workflow defines no 'on.push' or 'on.pull_request' trigger".into());
            }
        },
    };

    let mut map = BTreeMap::new();
    for job in job_ids {
        map.insert(job, chosen.clone());
    }
    Ok(Rules::from_entries(dialect, map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MatchReason;

    #[test]
    fn extracts_pull_request_paths_and_preserves_line_numbers() {
        let yaml = r#"name: ci
on:
  pull_request:
    paths:
      - 'src/**'
      - 'Cargo.toml'
      - '!src/generated/**'
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: test
        run: |
          if: not a yaml key inside shell
          cargo test
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: cargo clippy
"#;
        let rules = extract_github_workflow(yaml, None, GlobDialect::Github).unwrap();
        assert_eq!(
            rules.explain_job("build", "src/lib.rs"),
            (
                true,
                MatchReason::Included {
                    line: 5,
                    pattern: "src/**".into(),
                }
            )
        );
        assert_eq!(
            rules.explain_job("lint", "src/generated/out.rs"),
            (
                false,
                MatchReason::Excluded {
                    line: 7,
                    pattern: "src/generated/**".into(),
                }
            )
        );
        assert_eq!(
            rules.explain_job("build", "assets/menu.font"),
            (false, MatchReason::NoMatchingRule)
        );
        assert_eq!(
            rules.explain_job("deploy", "src/lib.rs"),
            (false, MatchReason::UnknownJob)
        );
    }

    #[test]
    fn extracts_paths_ignore_with_re_inclusion() {
        let yaml = r#"on:
  push:
    paths-ignore: ['docs/**', '**.md', '!docs/spec.md']
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
"#;
        let rules = extract_github_workflow(yaml, None, GlobDialect::Github).unwrap();
        assert!(rules.explain_job("test", "src/main.rs").0);
        assert!(!rules.explain_job("test", "README.md").0);
        assert!(!rules.explain_job("test", "docs/intro.txt").0);
        assert!(rules.explain_job("test", "docs/spec.md").0);
    }

    fn push_paths(body: &str) -> Result<Rules> {
        let yaml = format!(
            "on:\n  push:\n{body}jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
        );
        extract_github_workflow(&yaml, None, GlobDialect::Github)
    }

    #[test]
    fn multi_line_list_continuation_fails_closed() {
        // YAML folds this into the single pattern 'src/** docs/**', which selects
        // neither directory. Reading it as 'src/**' would report false coverage.
        let error =
            push_paths("    paths:\n      - src/**\n        docs/**\n").expect_err("continuation");
        assert!(error.contains("line 5"), "{error}");
        for bad in [
            "    paths-ignore:\n      - src/**\n        docs/**\n",
            "    paths:\n      - src/**\n\n        docs/**\n",
            "    paths:\n      - src/**\n        # note\n        docs/**\n",
            // Deeper or shallower dashes belong to another node.
            "    paths:\n      - src/**\n        - docs/**\n",
            "    paths:\n        - src/**\n      - docs/**\n",
            "    paths:\n      - src/**\n      docs/**\n",
            "    paths:\n      - src/**\n     branches: [main]\n",
            "    paths:\n      - src/**\n        key: value\n",
            "    paths:\n      -\n        src/**\n",
            "    paths:\n      - |\n        src/**\n",
            "    paths:\n      - - src/**\n",
            "    paths:\n      - src: docs\n",
            "    paths:\n      - 'src/**' 'docs/**'\n",
            "    paths:\n      - \"src/**\" \"docs/**\"\n",
            "    paths:\n      - ~\n",
            "    paths:\n    - src/**\n      docs/**\n",
            "    paths:\n      src/**\n",
            "    paths: ['src/**']\n      docs/**\n",
            "    paths: ['src/**',\n      'docs/**']\n",
            "    paths: [src/{a,b}]\n",
            "    paths:\n      - src/**\n\u{a0}\n",
            "    paths:\n      - src/**\n        \u{a0}x\n",
            "    paths:\n      - src/**\r        docs/**\n",
            "    other:\n      - x\n      paths: ['src/**']\n",
            "  push:\n    paths: ['src/**']\n",
        ] {
            assert!(push_paths(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn single_line_lists_comments_and_neighbor_keys_still_parse() {
        for good in [
            "    paths:\n      - src/**\n\n      # note\n      - 'docs/**' # why\n",
            "    paths:\n    - src/**\n    - docs/**\n    branches:\n    - main\n",
            "    branches:\n      - main\n      - 'release/**'\n    paths:\n      - src/**\n      - docs/**\n    tags: [v1]\n",
            "    branches: [main]\n    paths: [src/**, \"docs/**\"]\n",
            "    paths:\r\n      - src/**\r\n      - docs/**\r\n",
        ] {
            let rules = push_paths(good).unwrap_or_else(|e| panic!("{good:?}: {e}"));
            assert!(rules.explain_job("build", "src/a.rs").0, "{good:?}");
            assert!(rules.explain_job("build", "docs/a.md").0, "{good:?}");
            assert!(!rules.explain_job("build", "main").0, "{good:?}");
        }
    }

    #[test]
    fn dynamic_filter_actions_cannot_hide_from_the_scan() {
        for step in [
            "      - uses: Dorny/Paths-Filter@v3\n",
            "      -   uses: 'dorny/paths-filter@v3'\n",
            "      - name: |\n          filter\n        uses: dorny/paths-filter@v3\n",
            "      - uses: >-\n          dorny/paths-filter@v3\n",
            "      - uses:\n          dorny/paths-filter@v3\n",
        ] {
            let yaml =
                format!("on:\n  push:\n    paths: ['src/**']\njobs:\n  build:\n    steps:\n{step}");
            assert!(
                extract_github_workflow(&yaml, None, GlobDialect::Github).is_err(),
                "{step}"
            );
        }
    }

    #[test]
    fn refuses_dynamic_expressions_job_if_and_mismatched_triggers() {
        let dynamic_on = r#"on:
  pull_request:
    paths:
      - '${{ vars.PATHS }}'
jobs:
  build:
    runs-on: ubuntu-latest
"#;
        assert!(extract_github_workflow(dynamic_on, None, GlobDialect::Github).is_err());

        let job_if = r#"on:
  pull_request:
    paths: ['src/**']
jobs:
  build:
    if: ${{ needs.detect.outputs.rust == 'true' }}
    runs-on: ubuntu-latest
"#;
        assert!(extract_github_workflow(job_if, None, GlobDialect::Github).is_err());

        let paths_filter_action = r#"on:
  pull_request:
    paths: ['src/**']
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: dorny/paths-filter@v3
"#;
        assert!(extract_github_workflow(paths_filter_action, None, GlobDialect::Github).is_err());

        let mismatch = r#"on:
  push:
    paths: ['src/**']
  pull_request:
    paths: ['src/**', 'Cargo.toml']
jobs:
  build:
    runs-on: ubuntu-latest
"#;
        assert!(extract_github_workflow(mismatch, None, GlobDialect::Github).is_err());
        let pr = extract_github_workflow(
            mismatch,
            Some(WorkflowEvent::PullRequest),
            GlobDialect::Github,
        )
        .unwrap();
        assert!(pr.explain_job("build", "Cargo.toml").0);
        let push =
            extract_github_workflow(mismatch, Some(WorkflowEvent::Push), GlobDialect::Github)
                .unwrap();
        assert!(!push.explain_job("build", "Cargo.toml").0);
    }

    #[test]
    fn unfiltered_push_and_pull_request_workflows_report_full_coverage() {
        for yaml in [
            "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "on: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
            "on:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
        ] {
            let rules = extract_github_workflow(yaml, None, GlobDialect::Github).unwrap();
            assert!(rules.explain_job("test", "Cargo.toml").0, "{yaml}");
            assert!(rules.explain_job("test", "src/lib.rs").0, "{yaml}");
            assert!(rules.explain_job("test", "docs/readme.md").0, "{yaml}");
        }
        // Only workflow_dispatch (no push/pull_request) still fails closed.
        let manual = "on:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-latest\n";
        assert!(extract_github_workflow(manual, None, GlobDialect::Github).is_err());
        // Filtered push + unfiltered pull_request still requires --workflow-event.
        let mixed = "on:\n  push:\n    paths: ['src/**']\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n";
        assert!(extract_github_workflow(mixed, None, GlobDialect::Github).is_err());
        let pr =
            extract_github_workflow(mixed, Some(WorkflowEvent::PullRequest), GlobDialect::Github)
                .unwrap();
        assert!(pr.explain_job("test", "Cargo.toml").0);
    }
}
