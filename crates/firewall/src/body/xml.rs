//! XML bodies: the text of the document and the value of every attribute.
//!
//! A document that declares entities or default values itself is refused. Those hide text from whoever does not expand
//! them, and expanding them can take any amount of memory.
use super::{Emit, Result};
use crate::vars::Var;
use memchr::memmem;
use std::borrow::Cow;

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
    unresolved: Option<&'a [u8]>,
    external: bool,
}

/// Which views of the document the rules see.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    On,
    OnlyArgs,
}

/// Direct text belongs to its element even across child elements. Each child borrows the ends of the two buffers, then
/// gives them back on closing. No element copies the text of all its descendants into ARGS.
struct Arguments {
    path: Vec<u8>,
    own: Vec<u8>,
    stack: Vec<(usize, usize, bool)>,
    left: usize,
}

impl Arguments {
    fn begin(&mut self, tag: &[u8]) {
        if let Some((_, _, has_child)) = self.stack.last_mut() {
            *has_child = true;
        }
        self.stack.push((self.path.len(), self.own.len(), false));
        self.path.push(b'.');
        let local = tag.rsplit(|b| *b == b':').next().unwrap_or(tag);
        self.path.extend_from_slice(local);
    }

    fn attribute(&mut self, name: &[u8], value: &[u8], emit: &mut Emit) -> Result {
        let end = self.path.len();
        self.path.extend_from_slice(b".@");
        self.path.extend_from_slice(name);
        argument(&mut self.left, &self.path, value, emit)?;
        self.path.truncate(end);
        Ok(())
    }

    fn end(&mut self, emit: &mut Emit) -> Result {
        let (path, from, has_child) = self.stack.pop().expect("each end has its start");
        let value = &self.own[from..];
        if !has_child || !value.iter().all(|b| is_space(*b)) {
            argument(&mut self.left, &self.path, value, emit)?;
        }
        self.path.truncate(path);
        self.own.truncate(from);
        Ok(())
    }
}

/// Repeating a long parent name for many short children must stay within the same budget as for JSON.
fn argument(left: &mut usize, path: &[u8], value: &[u8], emit: &mut Emit) -> Result {
    *left = left.checked_sub(path.len() + value.len()).ok_or("XML: the names are too long for a body of this size")?;
    emit(Var::ArgsPost, path, value)
}

/// Receives the name and the value of an attribute.
pub type Each<'a> = dyn FnMut(&[u8], &[u8]) -> Result + 'a;

/// Appends the text of the document to `text` and calls `attribute` for every attribute that is not a namespace.
pub fn parse(s: &[u8], depth: usize, text: &mut Vec<u8>, attribute: &mut Each) -> Result {
    parse_with(s, depth, text, Mode::Off, &mut |_, name, value| attribute(name, value)).map_err(|error| match error {
        Cow::Borrowed(message) => message,
        Cow::Owned(_) => "XML: unknown entity",
    })
}

/// With arguments enabled, emit each attribute and each element's own text under its dotted path.
pub fn parse_with(s: &[u8], depth: usize, text: &mut Vec<u8>, mode: Mode, emit: &mut Emit) -> std::result::Result<(), Cow<'static, str>> {
    let converted = from_utf16(s)?;
    let data = converted.as_deref().map(str::as_bytes).unwrap_or_else(|| s.strip_prefix(b"\xef\xbb\xbf").unwrap_or(s));
    let mut r = Reader { s: data, i: 0, unresolved: None, external: false };
    let mut args = (mode != Mode::Off).then(|| Arguments {
        path: b"xml".to_vec(),
        own: Vec::new(),
        stack: Vec::new(),
        left: s.len().saturating_mul(8).max(65536),
    });
    let result = document(&mut r, converted.is_some(), depth, text, &mut args, mode, emit);
    if let Some(name) = r.unresolved {
        if result.is_err() {
            return Err("XML: Failed to parse document for ARGS.".into());
        }
        let name = String::from_utf8_lossy(&name[..name.len().min(128)]);
        return Err(format!("XML: Unresolved entity reference '{name}' in document for ARGS.").into());
    }
    result.map_err(Cow::Borrowed)
}

fn from_utf16(s: &[u8]) -> Result<Option<String>> {
    let (unit, s): (fn([u8; 2]) -> u16, _) = match s {
        [0xff, 0xfe, rest @ ..] => (u16::from_le_bytes, rest),
        [0xfe, 0xff, rest @ ..] => (u16::from_be_bytes, rest),
        [b'<', 0, ..] => (u16::from_le_bytes, s),
        [0, b'<', ..] => (u16::from_be_bytes, s),
        _ => return Ok(None),
    };
    let (pairs, odd) = s.as_chunks();
    let text = char::decode_utf16(pairs.iter().map(|c| unit(*c))).collect::<std::result::Result<_, _>>();
    if odd.is_empty() { text.map(Some).map_err(|_| INVALID) } else { Err(INVALID) }
}

const INVALID: &str = "XML: invalid character";

pub const OPENS_FILES: &str = "XML: an entity from outside is not allowed.";

/// `<?xml` in EBCDIC, the letters of mainframes. libxml2 opens it, and with it PHP.
const ON_MAINFRAMES: &[u8] = b"\x4c\x6f\xa7\x94\x93";

/// Whether a document could begin like this, in whatever letters.
pub fn begins(s: &[u8]) -> bool {
    s.starts_with(ON_MAINFRAMES) || super::guess::in_utf8(&s[..s.len().min(4096)]).trim_ascii_start().starts_with(b"<")
}

/// Whether the signs of ASCII stand in this document as one byte each, so that whoever takes it for something else reads them too.
pub fn is_in_ascii(s: &[u8]) -> bool {
    !s.starts_with(ON_MAINFRAMES) && matches!(super::guess::in_utf8(&s[..s.len().min(16)]), Cow::Borrowed(_))
}

/// A document of version 1.1 as one of version 1.0, when both mean the same. Programs in Java write 1.1, such as Jenkins. Only there two more signs
/// end a line, so one that has them stays as it is, and is refused.
pub fn in_version_1_0(s: &[u8]) -> Cow<'_, [u8]> {
    let text = s.strip_prefix(b"\xef\xbb\xbf").unwrap_or(s);
    let declared =
        text.strip_prefix(b"<?xml version=").and_then(|rest| rest.strip_prefix(b"'1.1'").or_else(|| rest.strip_prefix(b"\"1.1\"")));
    match declared {
        Some(rest) if memmem::find(rest, b"\xc2\x85").is_none() && memmem::find(rest, b"\xe2\x80\xa8").is_none() => {
            [&b"<?xml version='1.0'"[..], rest].concat().into()
        }
        _ => s.into(),
    }
}

/// Whether this text declares an entity that stands somewhere else, such as `<!ENTITY a SYSTEM "file:///etc/passwd">`.
pub fn opens_files(s: &[u8]) -> bool {
    let text = super::guess::in_utf8(s);
    memmem::find_iter(&text, b"<!ENTITY").any(|at| {
        let line = &text[at..];
        // The name of the word cannot stand in the value, which is in quotes.
        let end = line.iter().position(|b| matches!(b, b'"' | b'\'' | b'>')).unwrap_or(line.len());
        [&b"SYSTEM"[..], b"PUBLIC"].iter().any(|word| memmem::find(&line[..end], word).is_some())
    })
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Reads a document in UTF-8 or another encoding that keeps ASCII where it is. `converted` says that it was in UTF-16.
fn document(
    r: &mut Reader,
    converted: bool,
    depth: usize,
    text: &mut Vec<u8>,
    args: &mut Option<Arguments>,
    mode: Mode,
    emit: &mut Emit,
) -> Result {
    let s = r.s;
    let mut open: Vec<&[u8]> = Vec::new();
    let mut seen_root = false;
    let is_utf8 = if s.starts_with(b"<?xml") && s.get(5).is_some_and(|b| is_space(*b)) { r.declaration(converted)? } else { true };
    if s.iter().any(|b| *b < b' ' && !is_space(*b)) || is_utf8 && std::str::from_utf8(s).is_err() {
        return Err(INVALID);
    }
    while r.i < s.len() {
        let end = memchr::memchr(b'<', &s[r.i..]).map_or(s.len(), |n| r.i + n);
        let run = &s[r.i..end];
        r.i = end;
        if open.is_empty() {
            if !run.iter().all(|b| is_space(*b)) {
                return Err("XML: text outside the root element");
            }
        } else {
            let start = text.len();
            decode(run, text, &mut r.unresolved, r.external)?;
            if let Some(args) = args {
                args.own.extend_from_slice(&text[start..]);
            }
        }
        let rest = &s[end..];
        if rest.is_empty() {
            break;
        } else if rest.starts_with(b"<!--") {
            r.skip_past(4, b"-->")?;
        } else if rest.starts_with(b"<![CDATA[") && !open.is_empty() {
            let data = r.skip_past(9, b"]]>")?;
            text.extend_from_slice(data);
            if let Some(args) = args {
                args.own.extend_from_slice(data);
            }
        } else if rest.starts_with(b"<?") {
            r.i += 2;
            if r.name()?.eq_ignore_ascii_case(b"xml") {
                return Err("XML: a declaration has to be at the start");
            }
            r.skip_past(0, b"?>")?;
        } else if rest.starts_with(b"<!DOCTYPE") && !seen_root {
            r.external = r.doctype()? && mode != Mode::Off;
        } else if rest.starts_with(b"</") {
            r.i += 2;
            let name = r.name()?;
            r.space();
            if open.pop() != Some(name) || !r.eat(b'>') {
                return Err("XML: a closing tag does not match");
            }
            if let Some(args) = args {
                args.end(emit)?;
            }
        } else {
            if open.is_empty() && seen_root {
                return Err("XML: more than one root element");
            }
            seen_root = true;
            r.i += 1;
            let name = r.name()?;
            if open.len() >= depth {
                return Err("XML: nested too deep");
            }
            if let Some(args) = args {
                args.begin(name);
            }
            let empty = r.attributes(&mut |name, value| {
                if mode != Mode::OnlyArgs && name != b"xmlns" && !name.starts_with(b"xmlns:") {
                    emit(Var::XmlAttributes, name, value)?;
                }
                if let Some(args) = args {
                    args.attribute(name, value, emit)?;
                }
                Ok(())
            })?;
            if !empty {
                open.push(name);
            } else if let Some(args) = args {
                args.end(emit)?;
            }
        }
    }
    if seen_root && open.is_empty() { Ok(()) } else { Err("XML: the document is not complete") }
}

/// Whether every byte below 128 in a text with this encoding is the ASCII character. Names differ in case and punctuation.
fn keeps_ascii(encoding: &str) -> bool {
    const NAMES: [&str; 12] =
        ["utf8", "ascii", "usascii", "koi8r", "koi8u", "tis620", "eucjp", "euckr", "euccn", "gb2312", "windows874", "cp874"];
    const FAMILIES: [(&str, std::ops::RangeInclusive<u16>); 5] =
        [("iso8859", 1..=16), ("latin", 1..=10), ("isolatin", 1..=1), ("windows125", 0..=8), ("cp125", 0..=8)];
    let numbered = |(name, numbers): &(&str, _)| {
        encoding.strip_prefix(name).and_then(|n| n.parse().ok()).is_some_and(|n| std::ops::RangeInclusive::contains(numbers, &n))
    };
    NAMES.contains(&encoding) || FAMILIES.iter().any(numbered)
}

/// Appends `run` with its references resolved.
fn decode<'a>(run: &'a [u8], out: &mut Vec<u8>, unresolved: &mut Option<&'a [u8]>, external: bool) -> Result {
    const BAD: &str = "XML: invalid reference";
    let mut rest = run;
    while let Some(at) = memchr::memchr(b'&', rest) {
        out.extend_from_slice(&rest[..at]);
        let end = memchr::memchr(b';', &rest[at..]).ok_or(BAD)?;
        let name = &rest[at + 1..at + end];
        rest = &rest[at + end + 1..];
        match name {
            b"lt" => out.push(b'<'),
            b"gt" => out.push(b'>'),
            b"amp" => out.push(b'&'),
            b"quot" => out.push(b'"'),
            b"apos" => out.push(b'\''),
            [b'#', digits @ ..] => {
                let (digits, base) = digits.strip_prefix(b"x").map_or((digits, 10), |hex| (hex, 16));
                let digits = std::str::from_utf8(digits).ok().filter(|d| !d.starts_with('+')).ok_or(BAD)?;
                let code = u32::from_str_radix(digits, base).ok().and_then(char::from_u32);
                let c = code.filter(|c| !matches!(c, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}'));
                out.extend_from_slice(c.ok_or(BAD)?.encode_utf8(&mut [0; 4]).as_bytes());
            }
            // An external declaration is never fetched. Keep inspecting later arguments and report the first missing name.
            _ if external && !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(b)) => {
                unresolved.get_or_insert(name);
            }
            _ => return Err("XML: unknown entity"),
        }
    }
    out.extend_from_slice(rest);
    Ok(())
}

impl<'a> Reader<'a> {
    /// Reads `<?xml version="1.0" encoding="utf-8"?>`. Returns whether the text is in UTF-8.
    fn declaration(&mut self, converted: bool) -> Result<bool> {
        const BAD: &str = "XML: invalid declaration";
        self.i += 5;
        let (mut version, mut encoding) = (None, None);
        while self.space() && !self.s[self.i..].starts_with(b"?>") {
            let name = self.name()?;
            self.space();
            if !self.eat(b'=') {
                return Err(BAD);
            }
            self.space();
            let value = self.quoted()?;
            match name {
                b"version" if version.is_none() => version = Some(value),
                b"encoding" if encoding.is_none() => encoding = Some(value),
                b"standalone" => {}
                _ => return Err(BAD),
            }
        }
        if !(self.eat(b'?') && self.eat(b'>')) {
            return Err(BAD);
        }
        if version != Some(b"1.0") {
            return Err("XML: Unsupported XML version (only 1.0 is accepted).");
        }
        let encoding =
            encoding.map(|e| e.iter().filter(|b| b.is_ascii_alphanumeric()).map(|b| char::from(b.to_ascii_lowercase())).collect());
        let is_known = |e: &String| if converted { e.starts_with("utf16") || e.starts_with("ucs2") } else { keeps_ascii(e) };
        if !encoding.as_ref().is_none_or(is_known) {
            return Err("XML: Unsupported character encoding.");
        }
        Ok(converted || encoding.is_none_or(|e: String| e == "utf8"))
    }

    fn space(&mut self) -> bool {
        let start = self.i;
        while self.s.get(self.i).is_some_and(|b| is_space(*b)) {
            self.i += 1;
        }
        self.i > start
    }

    fn eat(&mut self, b: u8) -> bool {
        let found = self.s.get(self.i) == Some(&b);
        self.i += usize::from(found);
        found
    }

    /// Moves past `end`, which must follow the opening of `open` bytes. Returns what lies between.
    fn skip_past(&mut self, open: usize, end: &[u8]) -> Result<&'a [u8]> {
        let from = self.i + open;
        let n = self.s.get(from..).and_then(|s| memmem::find(s, end)).ok_or("XML: a section is not closed")?;
        self.i = from + n + end.len();
        Ok(&self.s[from..from + n])
    }

    fn name(&mut self) -> Result<&'a [u8]> {
        let rest = &self.s[self.i.min(self.s.len())..];
        let end = rest.iter().position(|b| is_space(*b) || b"/><=\"'&!?;".contains(b)).unwrap_or(rest.len());
        self.i += end;
        if end == 0 { Err("XML: a name is missing") } else { Ok(&rest[..end]) }
    }

    fn quoted(&mut self) -> Result<&'a [u8]> {
        const BAD: &str = "XML: a value is not quoted";
        let quote = *self.s.get(self.i).filter(|b| matches!(b, b'"' | b'\'')).ok_or(BAD)?;
        let rest = &self.s[self.i + 1..];
        let end = memchr::memchr(quote, rest).ok_or(BAD)?;
        self.i += end + 2;
        Ok(&rest[..end])
    }

    /// Reads the attributes and the end of a start tag. Returns whether the element is empty (`<a/>`).
    fn attributes(&mut self, each: &mut Each) -> Result<bool> {
        let mut value = Vec::new();
        loop {
            let spaced = self.space();
            if self.eat(b'>') {
                return Ok(false);
            }
            if self.s[self.i.min(self.s.len())..].starts_with(b"/>") {
                self.i += 2;
                return Ok(true);
            }
            if !spaced {
                return Err("XML: a tag is not closed");
            }
            let name = self.name()?;
            self.space();
            if !self.eat(b'=') {
                return Err("XML: an attribute has no value");
            }
            self.space();
            let raw = self.quoted()?;
            if raw.contains(&b'<') {
                return Err("XML: < in an attribute");
            }
            value.clear();
            decode(raw, &mut value, &mut self.unresolved, self.external)?;
            each(name, &value)?;
        }
    }

    /// Reads the document type and reports whether there is an external identifier. Never opens it.
    fn doctype(&mut self) -> Result<bool> {
        self.i += 9;
        let mut external = false;
        while !self.eat(b'>') {
            match self.s.get(self.i).ok_or("XML: the document type is not closed")? {
                b'"' | b'\'' => {
                    self.quoted()?;
                    external = true;
                }
                b'[' => return Err("XML: DTD internal subset is not allowed."),
                b'<' => return Err("XML: the document type is not closed"),
                _ => self.i += 1,
            }
        }
        Ok(external)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Result<String> {
        let (mut text, mut attributes) = (Vec::new(), Vec::new());
        let mut each = |_: &[u8], v: &[u8]| {
            attributes.push(String::from_utf8_lossy(v).into_owned());
            Ok(())
        };
        parse(s.as_bytes(), 8, &mut text, &mut each)?;
        Ok(format!("{}|{}", String::from_utf8_lossy(&text), attributes.join(",")))
    }

    #[test]
    fn collects_text_and_attributes() {
        let s = "<?xml version=\"1.0\" encoding='Latin-1' ?><!DOCTYPE a SYSTEM \"[\">\n<?xml-stylesheet a?><a xmlns=\"z\" \
                 x='1&amp;2'>uni&#111;n <!-- no --><b y=\"&#x41;\"/><![CDATA[<c>]]>&lt;</a>\n";
        assert_eq!(run(s).unwrap(), "union <c><|1&2,A");
        for encoding in ["", "<?xml version='1.0' encoding='utf-16'?>"] {
            let wide = format!("\u{feff}{encoding}<a>hi</a>").encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
            let mut text = Vec::new();
            parse(&wide, 8, &mut text, &mut |_, _| Ok(())).unwrap();
            assert_eq!(text, b"hi");
            assert!(parse(&wide[..wide.len() - 1], 8, &mut text, &mut |_, _| Ok(())).is_err());
        }
    }

    #[test]
    fn arguments_keep_the_text_around_children_and_include_namespaces() {
        let source = br#"<p:r xmlns:p="urn:q" p:k="one&amp;two">before<a>inside</a><![CDATA[after]]><b/></p:r>"#;
        let (mut text, mut args) = (Vec::new(), Vec::new());
        parse_with(source, 8, &mut text, Mode::On, &mut |var, name, value| {
            args.push((var, String::from_utf8_lossy(name).into_owned(), String::from_utf8_lossy(value).into_owned()));
            Ok(())
        })
        .unwrap();
        assert_eq!(text, b"beforeinsideafter");
        let view = args.iter().map(|(var, name, value)| (*var, name.as_str(), value.as_str())).collect::<Vec<_>>();
        assert_eq!(
            view,
            [
                (Var::ArgsPost, "xml.r.@xmlns:p", "urn:q"),
                (Var::XmlAttributes, "p:k", "one&two"),
                (Var::ArgsPost, "xml.r.@p:k", "one&two"),
                (Var::ArgsPost, "xml.r.a", "inside"),
                (Var::ArgsPost, "xml.r.b", ""),
                (Var::ArgsPost, "xml.r", "beforeafter"),
            ]
        );
    }

    #[test]
    fn repeated_paths_consume_the_argument_budget() {
        let name = "a".repeat(1024);
        let xml = format!("<{name}>{}</{name}>", "<item/>".repeat(100));
        let mut bytes = 0;
        let result = parse_with(xml.as_bytes(), 8, &mut Vec::new(), Mode::OnlyArgs, &mut |var, name, value| {
            assert_eq!(var, Var::ArgsPost);
            bytes += name.len() + value.len();
            Ok(())
        });
        assert!(result.is_err());
        assert!((64000..=65536).contains(&bytes));
    }

    #[test]
    fn unresolved_entities_are_reported_and_later_values_are_still_inspected() {
        let xml = br#"<!DOCTYPE r SYSTEM "x.dtd"><r>&missing;<a>seen</a></r>"#;
        let mut found = false;
        let result = parse_with(xml, 8, &mut Vec::new(), Mode::OnlyArgs, &mut |_, name, value| {
            found |= name == b"xml.r.a" && value == b"seen";
            Ok(())
        });
        assert!(found);
        assert!(result.unwrap_err().contains("Unresolved entity reference 'missing'"));
        assert!(parse(xml, 8, &mut Vec::new(), &mut |_, _| Ok(())).is_err());
    }

    #[test]
    fn refuses_what_it_cannot_inspect() {
        for bad in [
            "",
            "<a>",
            "<a></b>",
            "<a/><b/>",
            "x<a/>",
            "<a b=c/>",
            "<a>&x;</a>",
            "<a>&#+60;</a>",
            "<a>&#8;</a>",
            "<a>\x08</a>",
            "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>",
            "<!DOCTYPE a SYSTEM 'x' []><a/>",
            "<?xml version=\"1.0\" encoding=\"utf-7\"?><a/>",
            "<?xml version=\"1.0\" encoding=\"utf-16\"?><a/>",
            "<?xml version=\"1.1\"?><a/>",
            "<?xml encoding=\"utf-8\"?><a/>",
            "\n<?xml version=\"1.0\"?><a/>",
            "<a><a><a><a><a><a><a><a><a>",
        ] {
            assert!(run(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_version_1_1_where_it_means_the_same() {
        for good in ["<?xml version='1.1' encoding='UTF-8'?><a b=\"c\">d</a>", "\u{feff}<?xml version=\"1.1\"?>\n<a/>", "<a/>"] {
            assert!(run(std::str::from_utf8(&in_version_1_0(good.as_bytes())).unwrap()).is_ok(), "{good}");
        }
        for bad in ["<a\u{85}b=\"c\"/>", "<a>\u{2028}</a>", "<a>&#8;</a>"] {
            let bad = format!("<?xml version='1.1'?>{bad}");
            assert!(run(std::str::from_utf8(&in_version_1_0(bad.as_bytes())).unwrap()).is_err(), "{bad}");
        }
    }
}
