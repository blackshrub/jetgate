//! XML bodies: the text of the document and the value of every attribute.
//!
//! A document that declares entities or default values itself is refused. Those hide text from whoever does not expand
//! them, and expanding them can take any amount of memory.
use super::Result;
use memchr::memmem;

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

/// Receives the name and the value of an attribute.
pub type Each<'a> = dyn FnMut(&[u8], &[u8]) -> Result + 'a;

/// Appends the text of the document to `text` and calls `attribute` for every attribute that is not a namespace.
pub fn parse(s: &[u8], depth: usize, text: &mut Vec<u8>, attribute: &mut Each) -> Result {
    match from_utf16(s)? {
        Some(converted) => document(converted.as_bytes(), true, depth, text, attribute),
        None => document(s.strip_prefix(b"\xef\xbb\xbf").unwrap_or(s), false, depth, text, attribute),
    }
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

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Reads a document in UTF-8 or another encoding that keeps ASCII where it is. `converted` says that it was in UTF-16.
fn document(s: &[u8], converted: bool, depth: usize, text: &mut Vec<u8>, attribute: &mut Each) -> Result {
    let mut r = Reader { s, i: 0 };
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
            decode(run, text)?;
        }
        let rest = &s[end..];
        if rest.is_empty() {
            break;
        } else if rest.starts_with(b"<!--") {
            r.skip_past(4, b"-->")?;
        } else if rest.starts_with(b"<![CDATA[") && !open.is_empty() {
            text.extend_from_slice(r.skip_past(9, b"]]>")?);
        } else if rest.starts_with(b"<?") {
            r.i += 2;
            if r.name()?.eq_ignore_ascii_case(b"xml") {
                return Err("XML: a declaration has to be at the start");
            }
            r.skip_past(0, b"?>")?;
        } else if rest.starts_with(b"<!DOCTYPE") && !seen_root {
            r.doctype()?;
        } else if rest.starts_with(b"</") {
            r.i += 2;
            let name = r.name()?;
            r.space();
            if open.pop() != Some(name) || !r.eat(b'>') {
                return Err("XML: a closing tag does not match");
            }
        } else {
            if open.is_empty() && seen_root {
                return Err("XML: more than one root element");
            }
            seen_root = true;
            r.i += 1;
            let name = r.name()?;
            if !r.attributes(attribute)? {
                open.push(name);
                if open.len() > depth {
                    return Err("XML: nested too deep");
                }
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
fn decode(run: &[u8], out: &mut Vec<u8>) -> Result {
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
            decode(raw, &mut value)?;
            if name != b"xmlns" && !name.starts_with(b"xmlns:") {
                each(name, &value)?;
            }
        }
    }

    /// Reads `<!DOCTYPE a SYSTEM "b">`.
    fn doctype(&mut self) -> Result {
        self.i += 9;
        while !self.eat(b'>') {
            match self.s.get(self.i).ok_or("XML: the document type is not closed")? {
                b'"' | b'\'' => _ = self.quoted()?,
                b'[' => return Err("XML: DTD internal subset is not allowed."),
                b'<' => return Err("XML: the document type is not closed"),
                _ => self.i += 1,
            }
        }
        Ok(())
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
}
