//! A reader for the small XML bodies of WebDAV, and what is needed to write such XML.
//!
//! It goes through the text once and without recursion. It knows no document types and no entities but the five of XML.

use crate::{Name, Wrong};
use std::borrow::Cow;

const LONGEST: usize = 64 * 1024;
const LEVELS: usize = 32;
/// Elements and attributes together.
const NAMES: usize = 256;
/// A namespace is written back with each unknown property of each file, so a long one would make an answer huge.
const LONGEST_SPACE: usize = 256;
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const BLANK: [char; 3] = [' ', '\t', '\n'];

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    Start(Name),
    Text(String),
    End,
}

pub struct Reader<'a> {
    rest: &'a str,
    /// What follows the last element that has begun, from its name on.
    begun: &'a str,
    /// The open elements, as they are written.
    open: Vec<&'a str>,
    /// Prefix, namespace, and the level that declares them. An empty prefix: names without one.
    spaces: Vec<(&'a str, String, usize)>,
    /// The languages of texts, and the levels that say them.
    languages: Vec<(String, usize)>,
    names: usize,
    has_root: bool,
    /// `<a/>` has begun and ends with the next event.
    is_short: bool,
}

/// The body as text: UTF-8 with simple line ends, and only characters that XML allows.
pub fn text(body: &[u8]) -> Result<Cow<'_, str>, Wrong> {
    if body.len() > LONGEST {
        return Err(Wrong::Request);
    }
    let text = std::str::from_utf8(body).map_err(|_| Wrong::Request)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !text.chars().all(is_allowed) {
        return Err(Wrong::Request);
    }
    Ok(if text.contains('\r') { text.replace("\r\n", "\n").replace('\r', "\n").into() } else { text.into() })
}

impl<'a> Reader<'a> {
    /// Reads what `text` has given.
    pub fn new(text: &'a str) -> Self {
        let (open, spaces, languages) = (Vec::new(), Vec::new(), Vec::new());
        Self { rest: text, begun: text, open, spaces, languages, names: 0, has_root: false, is_short: false }
    }

    /// Lets what follows have as many names as a whole text.
    pub fn count_again(&mut self) {
        self.names = 0;
    }

    /// What comes next. `None`: the document is complete.
    #[expect(clippy::should_implement_trait, reason = "an iterator would hand out events after a mistake")]
    pub fn next(&mut self) -> Result<Option<Event>, Wrong> {
        if std::mem::take(&mut self.is_short) {
            return Ok(Some(self.close()));
        }
        loop {
            if self.rest.is_empty() {
                return if self.has_root && self.open.is_empty() { Ok(None) } else { Err(Wrong::Request) };
            }
            let Some(markup) = self.rest.strip_prefix('<') else {
                let (raw, rest) = self.rest.split_at(self.rest.find('<').unwrap_or(self.rest.len()));
                self.rest = rest;
                if raw.contains("]]>") {
                    return Err(Wrong::Request);
                }
                if !self.open.is_empty() {
                    return plain(raw).map(|text| Some(Event::Text(text)));
                }
                if !raw.trim_matches(BLANK).is_empty() {
                    return Err(Wrong::Request);
                }
                continue;
            };
            if let Some(rest) = markup.strip_prefix('?').filter(|_| self.open.is_empty()) {
                self.rest = cut(rest, "?>")?.1;
            } else if let Some(rest) = markup.strip_prefix("!--") {
                self.rest = cut(rest, "--")?.1.strip_prefix('>').ok_or(Wrong::Request)?;
            } else if let Some(rest) = markup.strip_prefix("![CDATA[").filter(|_| !self.open.is_empty()) {
                let (raw, rest) = cut(rest, "]]>")?;
                self.rest = rest;
                return Ok(Some(Event::Text(raw.to_owned())));
            } else if let Some(rest) = markup.strip_prefix('/') {
                let (name, rest) = cut(rest, ">")?;
                if self.open.last() != Some(&name.trim_end_matches(BLANK)) {
                    return Err(Wrong::Request);
                }
                self.rest = rest;
                return Ok(Some(self.close()));
            } else {
                // `<!DOCTYPE` ends here as well: no name begins with `!`.
                return self.start(markup).map(Some);
            }
        }
    }

    fn start(&mut self, markup: &'a str) -> Result<Event, Wrong> {
        if self.open.len() == LEVELS || (self.has_root && self.open.is_empty()) {
            return Err(Wrong::Request);
        }
        let (name, mut rest) = self.name(markup)?;
        self.begun = markup;
        self.open.push(name);
        self.has_root = true;
        let mut keys = Vec::new();
        self.rest = loop {
            let next = rest.trim_start_matches(BLANK);
            if let Some(after) = next.strip_prefix('>') {
                break after;
            }
            if let Some(after) = next.strip_prefix("/>") {
                self.is_short = true;
                break after;
            }
            if next.len() == rest.len() {
                return Err(Wrong::Request);
            }
            let (key, after) = self.name(next)?;
            let after = after.trim_start_matches(BLANK).strip_prefix('=').ok_or(Wrong::Request)?.trim_start_matches(BLANK);
            let quote = after.chars().next().filter(|sign| matches!(sign, '"' | '\'')).ok_or(Wrong::Request)?;
            let (value, after) = after[1..].split_once(quote).ok_or(Wrong::Request)?;
            if value.contains('<') || keys.contains(&key) {
                return Err(Wrong::Request);
            }
            let value = plain(value)?;
            match key.split_once(':') {
                None if key == "xmlns" => self.declare("", value)?,
                Some(("xml", "lang")) => self.languages.push((value, self.open.len())),
                Some(("xmlns", prefix)) => self.declare(prefix, value)?,
                _ => {}
            }
            keys.push(key);
            rest = after;
        };
        // An attribute may stand before the declaration of its prefix.
        for (prefix, _) in keys.iter().filter_map(|key| key.split_once(':')).filter(|(prefix, _)| *prefix != "xmlns") {
            self.space(prefix)?;
        }
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        Ok(Event::Start(Name { space: self.space(prefix)?.into(), name: local.into() }))
    }

    /// The name at the beginning, with its prefix, and what follows it.
    fn name(&mut self, text: &'a str) -> Result<(&'a str, &'a str), Wrong> {
        self.names += 1;
        let (name, rest) = text.split_at(text.find(|sign| sign != ':' && !is_in_name(sign)).unwrap_or(text.len()));
        let is_word = |word: &str| word.starts_with(begins_name) && word.chars().all(is_in_name);
        let is_right = self.names <= NAMES && name.split(':').count() <= 2 && name.split(':').all(is_word);
        is_right.then_some((name, rest)).ok_or(Wrong::Request)
    }

    fn declare(&mut self, prefix: &'a str, space: String) -> Result<(), Wrong> {
        // A document may repeat the built-in declaration of xml.
        if prefix == "xml" && space == XML_NAMESPACE {
            return Ok(());
        }
        // A prefix cannot stand for no namespace, and the two of XML itself are fixed.
        if matches!(prefix, "xml" | "xmlns") || (space.is_empty() && !prefix.is_empty()) || space.len() > LONGEST_SPACE {
            return Err(Wrong::Request);
        }
        self.spaces.push((prefix, space, self.open.len()));
        Ok(())
    }

    fn space(&self, prefix: &str) -> Result<&str, Wrong> {
        match self.spaces.iter().rev().find(|(own, ..)| *own == prefix) {
            Some((_, space, _)) => Ok(space),
            None if prefix.is_empty() => Ok(""),
            None if prefix == "xml" => Ok(XML_NAMESPACE),
            None => Err(Wrong::Request),
        }
    }

    fn close(&mut self) -> Event {
        self.open.pop();
        while self.spaces.last().is_some_and(|(_, _, level)| *level > self.open.len()) {
            self.spaces.pop();
        }
        self.languages.pop_if(|(_, level)| *level > self.open.len());
        Event::End
    }

    /// Goes on to the end of the element that has just begun, and returns it as text that means the same at any other place.
    pub fn element(&mut self) -> Result<Vec<u8>, Wrong> {
        let (level, begun) = (self.open.len(), self.begun);
        let name = self.open.last().copied().ok_or(Wrong::Request)?;
        let own: Vec<&str> = self.spaces.iter().filter(|(_, _, at)| *at == level).map(|(prefix, ..)| *prefix).collect();
        let is_told = self.languages.last().is_some_and(|(_, at)| *at == level);
        while self.open.len() >= level {
            self.next()?.ok_or(Wrong::Request)?;
        }
        let whole = &begun[..begun.len() - self.rest.len()];
        let mut text = format!("<{name}").into_bytes();
        // What counts here because the elements around it say so.
        for (at, (prefix, space, _)) in self.spaces.iter().enumerate() {
            let is_last = !self.spaces[at + 1..].iter().any(|(other, ..)| other == prefix) && !own.contains(prefix);
            let is_used = if prefix.is_empty() { !space.is_empty() } else { whole.contains(&format!("{prefix}:")) };
            if is_last && is_used {
                put(&mut text, if prefix.is_empty() { " xmlns" } else { " xmlns:" });
                put(&mut text, prefix);
                put(&mut text, "=\"");
                escape(space, &mut text);
                put(&mut text, "\"");
            }
        }
        if let Some((language, _)) = self.languages.last().filter(|_| !is_told) {
            put(&mut text, " xml:lang=\"");
            escape(language, &mut text);
            put(&mut text, "\"");
        }
        put(&mut text, &whole[name.len()..]);
        Ok(text)
    }
}

fn cut<'a>(text: &'a str, end: &str) -> Result<(&'a str, &'a str), Wrong> {
    text.split_once(end).ok_or(Wrong::Request)
}

/// Text with the signs that its entities stand for.
fn plain(mut raw: &str) -> Result<String, Wrong> {
    let mut text = String::with_capacity(raw.len());
    while let Some((before, after)) = raw.split_once('&') {
        let (entity, after) = cut(after, ";")?;
        text.push_str(before);
        text.push(match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => number(entity).ok_or(Wrong::Request)?,
        });
        raw = after;
    }
    text.push_str(raw);
    Ok(text)
}

/// `#38` or `#x26`.
fn number(entity: &str) -> Option<char> {
    let digits = entity.strip_prefix('#')?;
    let (digits, radix) = digits.strip_prefix('x').map_or((digits, 10), |digits| (digits, 16));
    // Without this, a sign before the number would pass.
    if !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    u32::from_str_radix(digits, radix).ok().and_then(char::from_u32).filter(|sign| is_allowed(*sign))
}

fn is_allowed(sign: char) -> bool {
    matches!(sign, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

fn begins_name(sign: char) -> bool {
    matches!(sign, 'A'..='Z' | 'a'..='z' | '_' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}'
        | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}'
        | '\u{10000}'..='\u{effff}')
}

fn is_in_name(sign: char) -> bool {
    begins_name(sign) || matches!(sign, '0'..='9' | '-' | '.' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}

pub(crate) fn put(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
}

/// Writes text for the inside of an element or of quotes. A sign that XML cannot hold becomes U+FFFD.
pub(crate) fn escape(text: &str, out: &mut Vec<u8>) {
    for sign in text.chars() {
        match sign {
            '&' => put(out, "&amp;"),
            '<' => put(out, "&lt;"),
            '>' => put(out, "&gt;"),
            '"' => put(out, "&quot;"),
            '\t' => put(out, "&#9;"),
            '\n' => put(out, "&#10;"),
            '\r' => put(out, "&#13;"),
            _ => put(out, if is_allowed(sign) { sign } else { '\u{fffd}' }.encode_utf8(&mut [0; 4])),
        }
    }
}

/// Writes how an element begins, without its `>`. `D` stands for the protocol in every answer.
pub(crate) fn begin(name: &Name, out: &mut Vec<u8>) {
    put(out, if name.space == b"DAV:" { "<D:" } else { "<" });
    out.extend_from_slice(&name.name);
    if name.space != b"DAV:" {
        put(out, " xmlns=\"");
        escape(&String::from_utf8_lossy(&name.space), out);
        put(out, "\"");
    }
}

/// Writes how an element ends.
pub(crate) fn finish(name: &Name, out: &mut Vec<u8>) {
    put(out, if name.space == b"DAV:" { "</D:" } else { "</" });
    out.extend_from_slice(&name.name);
    put(out, ">");
}
