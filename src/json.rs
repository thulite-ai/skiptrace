use crate::{Observation, Result};
use std::collections::BTreeSet;
use std::fmt::Write;

/// Characters that could hide or reorder text when a receipt is displayed:
/// controls, line separators and bidirectional formatting.
pub(crate) fn is_unsafe_display(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

/// `text` on one line, with escapes for characters that drive a terminal or
/// hide or reorder text.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe_display(c) {
            write!(out, "\\u{:04x}", c as u32).unwrap();
        } else {
            out.push(c);
        }
    }
    out
}

pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Every such character is in the basic plane: one escape is enough.
            c if is_unsafe_display(c) => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn array<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    format!(
        "[{}]",
        items
            .into_iter()
            .map(|s| quote(s))
            .collect::<Vec<_>>()
            .join(",")
    )
}

struct Parser<'a>(&'a str);
impl Parser<'_> {
    fn eat(&mut self, token: &str) -> bool {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            return true;
        }
        false
    }

    fn need(&mut self, token: &str) -> Result<()> {
        self.eat(token)
            .then_some(())
            .ok_or_else(|| format!("expected {token}"))
    }

    fn char(&mut self) -> Result<char> {
        let c = self.0.chars().next().ok_or("unfinished string")?;
        self.0 = &self.0[c.len_utf8()..];
        Ok(c)
    }

    fn hex(&mut self) -> Result<u32> {
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16 + self.char()?.to_digit(16).ok_or("invalid Unicode escape")?;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String> {
        self.need("\"")?;
        let mut s = String::new();
        loop {
            let c = match self.char()? {
                '"' => return Ok(s),
                '\\' => match self.char()? {
                    c @ ('"' | '\\' | '/') => c,
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'b' => '\x08',
                    'f' => '\x0c',
                    'u' => {
                        let mut value = self.hex()?;
                        if (0xd800..=0xdbff).contains(&value) {
                            self.0 = self.0.strip_prefix("\\u").ok_or("unpaired surrogate")?;
                            let low = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err("invalid surrogate".into());
                            }
                            value = 0x10000 + (value - 0xd800) * 1024 + low - 0xdc00;
                        }
                        char::from_u32(value).ok_or("invalid code point")?
                    }
                    _ => return Err("invalid escape".into()),
                },
                c if c < ' ' => return Err("unescaped control character".into()),
                c => c,
            };
            s.push(c);
        }
    }

    fn strings(&mut self) -> Result<Vec<String>> {
        self.need("[")?;
        let mut items = Vec::new();
        if !self.eat("]") {
            loop {
                items.push(self.string()?);
                if self.eat("]") {
                    break;
                }
                self.need(",")?;
            }
        }
        Ok(items)
    }

    fn observation(&mut self) -> Result<Observation> {
        let (mut rev, mut job, mut features, mut paths, mut ghosts, mut complete) =
            (None, None, None, None, None, None);
        let mut seen = BTreeSet::new();
        self.need("{")?;
        loop {
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate field {key}"));
            }
            self.need(":")?;
            match key.as_str() {
                "revision" => rev = Some(self.string()?),
                "job_id" => job = Some(self.string()?),
                "feature_set" => features = Some(self.strings()?),
                "observed_paths" => paths = Some(self.strings()?),
                "ghost_paths" => ghosts = Some(self.strings()?),
                "trace_complete" => {
                    complete = Some(if self.eat("true") {
                        true
                    } else {
                        self.need("false")?;
                        false
                    })
                }
                _ => return Err(format!("unexpected field {key}")),
            }
            if self.eat("}") {
                break;
            }
            self.need(",")?;
        }
        self.eat("");
        if !self.0.is_empty() {
            return Err("trailing JSON data".into());
        }
        let obs = Observation {
            revision: rev.ok_or("missing revision")?,
            job_id: job.ok_or("missing job_id")?,
            feature_set: features.ok_or("missing feature_set")?,
            observed_paths: paths.ok_or("missing observed_paths")?,
            ghost_paths: ghosts.unwrap_or_default(),
            trace_complete: complete.ok_or("missing trace_complete")?,
        };
        obs.validate()?;
        Ok(obs)
    }
}

/// Iterate records independently so a malformed run cannot hide another run's witness.
pub fn observation_lines(input: &str) -> impl Iterator<Item = Result<Observation>> + '_ {
    input.lines().enumerate().map(|(i, line)| {
        Parser(line)
            .observation()
            .map_err(|e| format!("observation line {}: {e}", i + 1))
    })
}

pub fn observations(input: &str) -> Result<Vec<Observation>> {
    if input.is_empty() {
        return Err("empty observation file".into());
    }
    observation_lines(input).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_and_surrogates() {
        let s = "é🐝\\\"\n\x07";
        assert_eq!(Parser(&quote(s)).string().unwrap(), s);
        assert_eq!(Parser(r#""\ud83d\udc1d""#).string().unwrap(), "🐝");
        let hidden = "a\u{7f}\u{85}\u{202e}\u{2028}\u{feff}b";
        assert_eq!(quote(hidden), r#""a\u007f\u0085\u202e\u2028\ufeffb""#);
        assert_eq!(Parser(&quote(hidden)).string().unwrap(), hidden);
        for bad in [r#""\ud800""#, r#""\udc00""#, r#""\x20""#] {
            assert!(Parser(bad).string().is_err());
        }
    }
}
