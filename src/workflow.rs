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
    paths: Option<Vec<(usize, String)>>,
    paths_ignore_line: Option<usize>,
    paths_ignore: Option<Vec<(usize, String)>>,
}

impl EventFilter {
    /// The list that `key` fills, if it is one of the two path filters.
    fn list(&mut self, key: &str) -> Option<&mut Option<Vec<(usize, String)>>> {
        match key {
            "paths" => Some(&mut self.paths),
            "paths-ignore" => Some(&mut self.paths_ignore),
            _ => None,
        }
    }

    /// Read the value of a path filter on the line of its key: a list, a single
    /// pattern, or nothing yet. Says whether `key` is a path filter at all.
    fn set(
        &mut self,
        key: &str,
        val: &str,
        line_no: usize,
        pattern: fn(&str, usize) -> Result<String>,
    ) -> Result<bool> {
        let Some(list) = self.list(key) else {
            return Ok(false);
        };
        if list.is_some() {
            return Err(format!("duplicate '{key}' key at line {line_no}"));
        }
        *list = Some(match val {
            "" => Vec::new(),
            _ if val.starts_with('[') => parse_flow_list(val, line_no)?,
            _ => vec![(line_no, pattern(val, line_no)?)],
        });
        if key == "paths-ignore" {
            self.paths_ignore_line = Some(line_no);
        }
        Ok(true)
    }

    fn compile(&self, dialect: GlobDialect) -> Result<Option<Vec<RuleEntry>>> {
        if self.paths.is_some() && self.paths_ignore.is_some() {
            return Err("workflow trigger cannot specify both 'paths' and 'paths-ignore'".into());
        }
        if let Some(items) = &self.paths {
            if items.is_empty() {
                return Err("workflow 'paths' list is empty".into());
            }
            // GitHub asks for this too.
            if items.iter().all(|(_, raw)| raw.starts_with('!')) {
                return Err("workflow 'paths' list needs a pattern without '!'".into());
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

/// The two triggers that can have a path filter.
#[derive(Default)]
struct Triggers {
    push: EventFilter,
    pull_request: EventFilter,
}

impl Triggers {
    fn of(&mut self, event: WorkflowEvent) -> &mut EventFilter {
        match event {
            WorkflowEvent::Push => &mut self.push,
            WorkflowEvent::PullRequest => &mut self.pull_request,
        }
    }

    /// Note that the event called `name` triggers the workflow, and return its
    /// filter if it can have one.
    fn see(&mut self, name: &str, line_no: usize) -> Result<Option<WorkflowEvent>> {
        let Ok(event) = WorkflowEvent::parse(name) else {
            return Ok(None);
        };
        let filter = self.of(event);
        if filter.seen {
            return Err(format!("duplicate 'on.{name}' at line {line_no}"));
        }
        filter.seen = true;
        filter.event_line = Some(line_no);
        Ok(Some(event))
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

/// Refuse line breaks other than `\n` and `\r\n`. A YAML reader may end a line
/// there, and what follows would be hidden from this one.
pub(crate) fn refuse_other_line_breaks(text: &str) -> Result<()> {
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let line = line.strip_suffix("\r\n").unwrap_or(line);
        if line.contains(['\r', '\u{85}', '\u{2028}', '\u{2029}']) {
            return Err(format!(
                "unsupported line break character at line {}",
                i + 1
            ));
        }
    }
    Ok(())
}

/// The characters that YAML trims from a line.
const BLANK: [char; 2] = [' ', '\t'];

/// A character with a meaning of its own on its line: one of `[]{},`, the `:`
/// after a key, or the `#` of a comment. Inside a text none of them has one.
struct Mark {
    at: usize,
    byte: u8,
    /// How many `[` and `{` are open around it.
    depth: usize,
}

/// The marks of a line that begins with a key, a value or a `- `, or `None` when
/// a quote stays open. A quote opens only where a value may begin: the one in
/// `don't` is a letter.
fn marks(line: &str) -> Option<Vec<Mark>> {
    let bytes = line.as_bytes();
    let blank = |at: usize| matches!(bytes.get(at), None | Some(b' ' | b'\t'));
    let flow = |at: usize| matches!(bytes.get(at), Some(b'[' | b']' | b'{' | b'}' | b','));
    let mut marks: Vec<Mark> = Vec::new();
    let mut open = Vec::new();
    let mut may_begin = true;
    // After a quoted text or a closing bracket a `:` needs no space.
    let mut closed = false;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let mut depth = open.len();
        let mut mark = true;
        match byte {
            b' ' | b'\t' => mark = false,
            b'#' if at == 0 || blank(at - 1) => (),
            b'\'' | b'"' if may_begin => {
                at = closing_quote(bytes, at)?;
                (mark, may_begin, closed) = (false, false, true);
            }
            b'-' | b'?' if may_begin && blank(at + 1) => mark = false,
            // An anchor or a tag: the value is still to come.
            b'&' | b'!' if may_begin => {
                while !blank(at + 1) && (depth == 0 || !flow(at + 1)) {
                    at += 1;
                }
                mark = false;
            }
            b'[' | b'{' if may_begin || depth > 0 => {
                open.push(byte);
                (may_begin, closed) = (true, false);
            }
            b']' | b'}' if open.last() == Some(&if byte == b']' { b'[' } else { b'{' }) => {
                open.pop();
                depth -= 1;
                (may_begin, closed) = (false, true);
            }
            b',' if depth > 0 => (may_begin, closed) = (true, false),
            b':' if blank(at + 1) || (depth > 0 && (closed || flow(at + 1))) => {
                (may_begin, closed) = (true, false);
            }
            _ => (mark, may_begin, closed) = (false, false, false),
        }
        if mark {
            marks.push(Mark { at, byte, depth });
            if byte == b'#' {
                break;
            }
        }
        at += 1;
    }
    Some(marks)
}

/// Where the quoted text that begins at `at` ends.
fn closing_quote(bytes: &[u8], mut at: usize) -> Option<usize> {
    let quote = bytes[at];
    loop {
        at += 1;
        match *bytes.get(at)? {
            b'\\' if quote == b'"' => at += 1,
            b if b != quote => (),
            b'\'' if bytes.get(at + 1) == Some(&b'\'') => at += 1,
            _ => return Some(at),
        }
    }
}

pub(crate) fn strip_yaml_comment(s: &str, line_no: usize) -> Result<&str> {
    let marks = marks(s).ok_or_else(|| format!("unclosed quote in workflow at line {line_no}"))?;
    let end = marks
        .last()
        .filter(|mark| mark.byte == b'#')
        .map_or(s.len(), |mark| mark.at);
    Ok(s[..end].trim_end_matches(BLANK))
}

pub(crate) fn split_key_value(s: &str) -> Option<(&str, &str)> {
    let colon = marks(s)?
        .into_iter()
        .find(|mark| mark.byte == b':' && mark.depth == 0)?
        .at;
    Some((
        s[..colon].trim_matches(BLANK),
        s[colon + 1..].trim_matches(BLANK),
    ))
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
        || (raw_key.starts_with(['\'', '"']) && unquote_key(raw_key) == raw_key)
        || (raw_key.starts_with('"') && raw_key.contains('\\'))
        || (!val.starts_with(['\'', '"', '[', '{'])
            && (val.contains(": ") || val.contains(":\t") || val.ends_with(':')))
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

/// `text` with the escapes of a double-quoted YAML text read. Only good for a search:
/// a backslash outside such a text is read in the same way, and one that stands for a
/// blank or a control character becomes a letter.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let digits = match after.bytes().next() {
            Some(b'x') => 2,
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => 0,
        };
        let code = after.get(1..1 + digits).filter(|code| !code.is_empty());
        if let Some(c) = code
            .and_then(|code| u32::from_str_radix(code, 16).ok())
            .and_then(char::from_u32)
        {
            out.push(c);
            rest = &after[1 + digits..];
        } else {
            let mut chars = after.chars();
            out.extend(chars.next());
            rest = chars.as_str();
        }
    }
    out + rest
}

pub(crate) fn parse_yaml_scalar(raw: &str, line_no: usize) -> Result<String> {
    let s = raw.trim_matches(BLANK);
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

/// What stands between the commas of a `[...]` or `{...}` that takes up all of
/// `raw`, each part with the place of the `:` after its key. A comma may follow
/// the last part.
fn flow_parts(raw: &str, opening: u8, line_no: usize) -> Result<Vec<(&str, Option<usize>)>> {
    let malformed = || format!("malformed flow list at line {line_no}");
    let marks =
        marks(raw).ok_or_else(|| format!("unclosed quote in flow list at line {line_no}"))?;
    let [first, inner @ .., last] = marks.as_slice() else {
        return Err(malformed());
    };
    if (first.at, first.byte) != (0, opening)
        || (last.at + 1, last.depth) != (raw.len(), 0)
        || inner.iter().any(|mark| mark.depth == 0)
    {
        return Err(malformed());
    }
    let mut parts = Vec::new();
    let mut colon = None;
    let mut start = 1;
    for mark in inner.iter().filter(|mark| mark.depth == 1) {
        match mark.byte {
            b':' => colon = colon.or(Some(mark.at - start)),
            b',' => {
                parts.push((&raw[start..mark.at], colon.take()));
                start = mark.at + 1;
            }
            _ => (),
        }
    }
    let tail = &raw[start..last.at];
    if !is_blank(tail) {
        parts.push((tail, colon));
    }
    if parts.iter().any(|(part, _)| is_blank(part)) {
        return Err(format!("empty flow list item at line {line_no}"));
    }
    Ok(parts)
}

pub(crate) fn parse_flow_list(raw: &str, line_no: usize) -> Result<Vec<(usize, String)>> {
    flow_parts(raw, b'[', line_no)?
        .into_iter()
        .map(|(part, _)| Ok((line_no, parse_flow_item(part.trim_matches(BLANK), line_no)?)))
        .collect()
}

/// The keys and values of a `{...}` that takes up all of `raw`.
fn parse_flow_mapping(raw: &str, line_no: usize) -> Result<Vec<(&str, &str)>> {
    flow_parts(raw, b'{', line_no)?
        .into_iter()
        .map(|(part, colon)| {
            let colon =
                colon.ok_or_else(|| format!("unsupported inline mapping at line {line_no}"))?;
            let key = part[..colon].trim_matches(BLANK);
            let val = part[colon + 1..].trim_matches(BLANK);
            refuse_node_syntax(key, val, line_no)?;
            Ok((unquote_key(key), val))
        })
        .collect()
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

/// A block sequence under `paths:` or `paths-ignore:` that is still open.
struct OpenList {
    event: WorkflowEvent,
    key: String,
    key_indent: usize,
    /// Column of the first `- `. YAML reads any other column as a continuation
    /// of the previous item or as a different node.
    item_indent: Option<usize>,
}

/// The last key read inside the active trigger event.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastKey {
    None,
    /// An event other than the two with path filters, whose value is still to come.
    OtherEvent,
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
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    refuse_other_line_breaks(text)?;

    let mut section = TopSection::None;
    let mut seen_on = false;
    let mut seen_jobs = false;
    let mut saw_content = false;

    let mut triggers = Triggers::default();

    let mut on_inline = false;
    let mut on_event_indent: Option<usize> = None;
    // Whether `on:` holds a list of event names.
    let mut on_list = false;
    let mut active_event: Option<WorkflowEvent> = None;
    let mut event_inline = false;
    let mut event_key_indent: Option<usize> = None;
    let mut last_key = LastKey::None;
    let mut active_list: Option<OpenList> = None;

    let mut job_ids: Vec<String> = Vec::new();
    let mut job_indent: Option<usize> = None;
    let mut active_job: Option<String> = None;
    let mut job_prop_indent: Option<usize> = None;

    // When skipping a YAML block scalar (`run: |`, etc.), skip any line strictly
    // more indented than the key that began it.
    let mut skip_block_indent: Option<usize> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if is_blank(raw_line) {
            continue;
        }
        let spaces = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if skip_block_indent.is_some_and(|block| spaces > block) {
            continue;
        }
        skip_block_indent = None;
        let indent = leading_spaces(raw_line, line_no)?;
        if indent == 0 || section == TopSection::On {
            check_plain_line(raw_line, line_no)?;
        }
        let clean = strip_yaml_comment(&raw_line[indent..], line_no)?;
        if clean.is_empty() {
            continue;
        }
        if indent == 0 && clean == "---" {
            if saw_content {
                return Err(format!(
                    "multi-document YAML workflow unsupported at line {line_no}"
                ));
            }
            saw_content = true;
            continue;
        }
        if indent == 0 && clean == "..." {
            return Err(format!(
                "YAML document-end marker unsupported at line {line_no}"
            ));
        }
        saw_content = true;
        let dash = is_sequence_item(clean);

        // The list of event names may stand at the column of `on:` itself.
        if indent == 0 && !(dash && section == TopSection::On && !on_inline) {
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
                    if val.starts_with('{') || is_block_scalar_header(val) {
                        return Err(format!(
                            "unsupported inline trigger syntax at line {line_no}"
                        ));
                    }
                    // e.g. `on: push` or `on: [push, pull_request]` carries no path filters.
                    if val.starts_with('[') {
                        for (_, name) in parse_flow_list(val, line_no)? {
                            triggers.see(&name, line_no)?;
                        }
                    } else if on_inline {
                        triggers.see(&parse_yaml_scalar(val, line_no)?, line_no)?;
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
                if on_event_indent.is_none() {
                    on_list = dash;
                }
                let ev_indent = *on_event_indent.get_or_insert(indent);
                if indent < ev_indent || (on_list && (indent > ev_indent || !dash)) {
                    return Err(format!(
                        "inconsistent indentation under 'on:' at line {line_no}"
                    ));
                }
                if on_list {
                    triggers.see(&parse_yaml_scalar(&clean[1..], line_no)?, line_no)?;
                    continue;
                }
                if indent == ev_indent {
                    // `schedule:` and the like may take a list at their own column.
                    if dash && last_key == LastKey::OtherEvent {
                        continue;
                    }
                    active_list = None;
                    event_key_indent = None;
                    let Some((raw_key, val)) = split_key_value(clean).filter(|_| !dash) else {
                        return Err(format!(
                            "expected trigger event key under 'on:' at line {line_no}"
                        ));
                    };
                    let key = unquote_key(raw_key);
                    refuse_node_syntax(raw_key, val, line_no)?;
                    if is_block_scalar_header(val) {
                        return Err(format!(
                            "unsupported block scalar under 'on.{key}' at line {line_no}"
                        ));
                    }
                    event_inline = !val.is_empty();
                    active_event = triggers.see(key, line_no)?;
                    let settings = match val {
                        _ if val.starts_with('{') => parse_flow_mapping(val, line_no)?,
                        "" | "~" | "null" => Vec::new(),
                        _ if active_event.is_none() => Vec::new(),
                        _ => return Err(format!("unsupported 'on.{key}' value at line {line_no}")),
                    };
                    last_key = LastKey::None;
                    if let Some(ev) = active_event {
                        for (key, val) in settings {
                            triggers.of(ev).set(key, val, line_no, parse_flow_item)?;
                        }
                    } else if !event_inline {
                        last_key = LastKey::OtherEvent;
                    }
                    continue;
                }

                // Inside an event under `on:`.
                if let Some(list) = active_list.as_mut() {
                    if dash {
                        let expected = *list.item_indent.get_or_insert(indent);
                        if indent != expected || indent < list.key_indent {
                            return Err(format!(
                                "filter list item at line {line_no} is not aligned with the first item"
                            ));
                        }
                        let item = parse_yaml_scalar(&clean[1..], line_no)?;
                        if let Some(items) = triggers.of(list.event).list(&list.key) {
                            items.get_or_insert_default().push((line_no, item));
                        }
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
                    if let Some((_, val)) = split_key_value(clean)
                        && is_block_scalar_header(val)
                    {
                        skip_block_indent = Some(indent);
                    }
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
                if indent > key_indent || dash {
                    // The value of a non-path trigger key (`branches:`, `tags:`, `types:`)
                    // must be a block sequence of `- ` items. Any other indented content
                    // (such as a misindented `paths:` key) fails closed.
                    if last_key != LastKey::OtherBlock || !dash {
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
                let is_filter = triggers.of(ev).set(key, val, line_no, parse_yaml_scalar)?;
                last_key = if is_filter || !val.is_empty() {
                    LastKey::Inline
                } else {
                    LastKey::OtherBlock
                };
                if is_filter && val.is_empty() {
                    active_list = Some(OpenList {
                        event: ev,
                        key: key.to_owned(),
                        key_indent: indent,
                        item_indent: None,
                    });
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
                if indent < prop_indent {
                    return Err(format!(
                        "inconsistent indentation in job {job} at line {line_no}"
                    ));
                }
                // The items of a list may stand at the column of its key, so a
                // step can begin at the same column as `steps:`.
                if indent == prop_indent && !dash && !clean.starts_with([']', '}']) {
                    let Some((raw_key, val)) = split_key_value(clean) else {
                        return Err(format!("expected a key in job {job} at line {line_no}"));
                    };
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
                let item = if dash {
                    clean[1..].trim_start_matches(BLANK)
                } else {
                    clean
                };
                let (key, val) = split_key_value(item).unwrap_or(("", item));
                let key = unescaped(unquote_key(key));
                if key == "uses"
                    && (val.is_empty()
                        || val.starts_with(['&', '*', '!'])
                        || is_block_scalar_header(val))
                {
                    return Err(format!(
                        "unsupported 'uses' value in job {job} at line {line_no}"
                    ));
                }
                // The name of such an action is refused in any form, such as a step
                // in braces. Action references are case-insensitive on GitHub.
                let text = unescaped(item).to_ascii_lowercase();
                if !matches!(key.as_str(), "run" | "name")
                    && let Some(action) = DYNAMIC_FILTER_ACTIONS
                        .iter()
                        .find(|action| text.contains(*action))
                {
                    return Err(format!(
                        "unsupported dynamic path-filter action {action:?} in job {job} at line {line_no} (use --dorny-filters for dorny/paths-filter, or --selector-cmd)"
                    ));
                }
                if is_block_scalar_header(val) {
                    // Sibling keys of `- name: |` start at the key's own column.
                    skip_block_indent = Some(indent + clean.len() - item.len());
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

    let Triggers { push, pull_request } = triggers;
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
            // Steps may begin at the column of `steps:`.
            "    - uses: dorny/paths-filter@v3\n",
            "    - name: |\n        filter\n      uses: dorny/paths-filter@v3\n",
            "      - { uses: dorny/paths-filter@v3 }\n",
            "      - {name: x, 'uses':  \"tj-actions/changed-files@v1\"}\n",
            "      - uses:\tdorny/paths-filter@v3\n",
            "      - \"us\\x65s\": dorny/paths-filter@v3\n",
            "      - ? uses\n        : dorny/paths-filter@v3\n",
            // A condition of the job by another spelling of `if`.
            "      - run: x\n    \"i\\x66\": false\n",
            "      - run: x\n    ? if\n",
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
    fn a_dynamic_filter_is_found_behind_yaml_escapes() {
        let read = |step: &str| {
            let yaml = format!("on: push\njobs:\n  build:\n    steps:\n{step}");
            extract_github_workflow(&yaml, None, GlobDialect::Github)
        };
        for step in [
            "      - uses: \"dorny\\/paths-filter@v3\"\n",
            "      - { \"uses\": \"dorny\\x2fpaths-filter@v3\" }\n",
            "      - \"us\\u0065s\": \"\\U00000064orny/paths-filter@v3\"\n",
            "      - \"us\\x65s\": >-\n          dorny/paths-filter@v3\n",
        ] {
            assert!(read(step).is_err(), "{step}");
        }
        for step in [
            "      - uses: \"actions\\/checkout@v7\"\n",
            "      - env: { A: \"C:\\\\x\\n\\x4\", B: 'it\\s' }\n        run: \"echo \\\"a\\\"\"\n",
        ] {
            read(step).unwrap_or_else(|e| panic!("{step}: {e}"));
        }
    }

    #[test]
    fn a_paths_list_needs_a_pattern_that_includes() {
        for (list, fine) in [
            ("paths: ['!docs/**']", false),
            ("paths: ['!docs/**', '!a']", false),
            ("paths: ['src/**', '!src/a']", true),
            ("paths-ignore: ['docs/**']", true),
        ] {
            let yaml = format!("on:\n  push:\n    {list}\njobs:\n  build:\n    steps:\n");
            let rules = extract_github_workflow(&yaml, None, GlobDialect::Github);
            assert_eq!(rules.is_ok(), fine, "{list}");
        }
    }

    #[test]
    fn a_quote_inside_a_text_is_a_letter() {
        let yaml = "on:\n  push:\n    paths: ['src/**'] # what's built\njobs:\n  build:\n    name: Don't stop\n    steps:\n    - name: Check there's no difference # it's quick\n      run: echo \"a\n    -   name: 5\" disk\n      env: { A: b'c, D: 'e # f' }\n";
        let rules = extract_github_workflow(yaml, None, GlobDialect::Github).unwrap();
        assert!(rules.explain_job("build", "src/a.rs").0);
        assert!(!rules.explain_job("build", "docs/a.md").0);
        // A quoted text that goes on below is not followed.
        for open in ["name: 'a", "name: \"a", "needs: ['a, b]", "name: \"a\\\""] {
            let yaml = format!("on: push\njobs:\n  build:\n    {open}\n      b\n");
            let error = extract_github_workflow(&yaml, None, GlobDialect::Github).unwrap_err();
            assert!(error.contains("unclosed quote"), "{open}: {error}");
        }
    }

    #[test]
    fn triggers_are_read_in_every_plain_style() {
        let read = |on: &str, event| {
            let yaml = format!("{on}jobs:\n  build:\n    steps:\n    - run: make\n");
            extract_github_workflow(&yaml, event, GlobDialect::Github)
        };
        for unfiltered in [
            "on: 'push'\n",
            "on:\n  - push\n  - pull_request\n",
            "on:\n- push # why\n- \"release\"\n",
            "on:\n  push: {}\n  pull_request: { branches: [main], types: [opened, edited], }\n",
            "on:\n  push: ~\n  workflow_dispatch: {}\n",
            "\u{feff}on: push\n",
        ] {
            let rules = read(unfiltered, None).unwrap_or_else(|e| panic!("{unfiltered:?}: {e}"));
            assert!(rules.explain_job("build", "docs/a.md").0, "{unfiltered:?}");
        }
        for filtered in [
            "on:\n  push: { paths: ['src/**', \"a,b\"], branches: [main] }\n",
            "on:\n  push: {\"paths\":['src/**']}\n",
            "on:\n  push: { paths: src/** }\n",
            "on:\n  push:\n    paths: 'src/**'\n    branches: main\n",
            // A list at the column of its own event, with more keys below.
            "on:\n  schedule:\n  - cron: '0 1 * * *'\n    timezone: UTC\n  push:\n    paths: [src/**]\n",
            "on:\n  workflow_dispatch:\n    inputs:\n      a:\n        description: |\n          paths: 'don't\n  push:\n    paths: [src/**]\n",
        ] {
            let rules = read(filtered, None).unwrap_or_else(|e| panic!("{filtered:?}: {e}"));
            assert!(rules.explain_job("build", "src/a.rs").0, "{filtered:?}");
            assert!(!rules.explain_job("build", "docs/a.md").0, "{filtered:?}");
        }
        for bad in [
            "on:\n  - push\n  pull_request:\n",
            "on:\n  - push\n    - pull_request\n",
            "on:\n  - push:\n      paths: ['src/**']\n",
            "on:\n- push\n  x\n",
            "on:\n  push:\n  - x\n",
            "on:\n  push: main\n",
            "on:\n  push: [main]\n",
            "on:\n  push: { branches: [main]\n  }\n",
            "on:\n  push: { branches: [main} ]\n",
            "on:\n  push: { paths: ['src/**'], paths: ['docs/**'] }\n",
            "on:\n  push: { paths: src/[ab] }\n",
            "on:\n  push: { paths }\n",
            "on:\n  push: { <<: *shared }\n",
            "on:\n  push: { \"path\\x73\": ['src/**'] }\n",
            "on:\n  push:\n    \"path\\x73\": ['src/**']\n",
            "on:\n  push:\n    paths: src/**\n      docs/**\n",
            "on:\n  push: # x\r    paths: ['src/**']\n",
            "on: push # x\u{2028}jobs: y\n",
            "\u{feff}\u{feff}on: push\n",
        ] {
            assert!(
                read(bad, Some(WorkflowEvent::Push)).is_err(),
                "accepted {bad:?}"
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
