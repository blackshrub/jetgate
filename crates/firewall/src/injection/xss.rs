//! Finds script injection in a value.
//!
//! A value is read the way a browser reads a page. It is an injection when it holds a tag that can run or load something, an
//! attribute that runs a script, an address that is a script, or a comment that a browser takes for more than that. Nobody knows
//! where in a page the value ends up, so it is read as text, as the inside of a tag, and as the end of each kind of quoted text.
use crate::bytes::ByteSet;
use memchr::{memchr, memmem};
use std::sync::LazyLock;

/// The names of events in order, without `on` and without those that start with another one.
static EVENTS: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let mut events = Vec::<&str>::new();
    for event in super::entries(include_str!("events.txt")) {
        if !events.last().is_some_and(|last| event.starts_with(last)) {
            events.push(event);
        }
    }
    events
});
const LONGEST_EVENT: usize = 44;

const WHITE: ByteSet = ByteSet::of(b" \t\n\x0b\x0c\r\0");

fn starts_with(s: &[u8], start: &[u8]) -> bool {
    s.get(..start.len()).is_some_and(|s| s.eq_ignore_ascii_case(start))
}

/// A name in capitals. Old browsers pass over zero bytes. A name that does not fit is not on any list and comes out empty.
struct Name {
    text: [u8; 16],
    len: usize,
}

impl Name {
    fn new(s: &[u8]) -> Self {
        let mut name = Self { text: [0; 16], len: 0 };
        for b in s.iter().filter(|b| **b != 0) {
            if name.len == name.text.len() {
                return Self { len: 0, ..name };
            }
            name.text[name.len] = b.to_ascii_uppercase();
            name.len += 1;
        }
        name
    }
}

fn is_dangerous_tag(s: &[u8]) -> bool {
    let name = Name::new(s);
    let is_listed = matches!(
        &name.text[..name.len],
        b"APPLET"
            | b"BASE"
            | b"COMMENT"
            | b"EMBED"
            | b"FRAME"
            | b"FRAMESET"
            | b"HANDLER"
            | b"IFRAME"
            | b"IMPORT"
            | b"ISINDEX"
            | b"LINK"
            | b"LISTENER"
            | b"META"
            | b"NOSCRIPT"
            | b"OBJECT"
            | b"SCRIPT"
            | b"STYLE"
            | b"VMLFRAME"
            | b"XML"
            | b"XSS"
    );
    is_listed || starts_with(s, b"SVG") || starts_with(s, b"XSL")
}

/// What the value of an attribute can do.
#[derive(Clone, Copy, PartialEq)]
enum Attribute {
    Nothing,
    /// Runs or draws whatever the value says.
    Run,
    /// Opens the address in the value.
    Open,
    /// Sets the attribute that the value names.
    Set,
}

fn attribute(s: &[u8]) -> Attribute {
    if s.len() >= 5 && (starts_with(s, b"ON") && is_event(&s[2..]) || starts_with(s, b"XMLNS") || starts_with(s, b"XLINK")) {
        return Attribute::Run;
    }
    let name = Name::new(s);
    match &name.text[..name.len] {
        b"DATAFORMATAS" | b"DATASRC" | b"FILTER" | b"STYLE" => Attribute::Run,
        b"ACTION" | b"BACKGROUND" | b"BY" | b"DYNSRC" | b"FOLDER" | b"FORMACTION" | b"FROM" | b"HANDLER" | b"HREF" | b"LOWSRC"
        | b"POSTER" | b"SRC" | b"TO" | b"VALUES" => Attribute::Open,
        b"ATTRIBUTENAME" => Attribute::Set,
        _ => Attribute::Nothing,
    }
}

/// Whether a name starts with that of an event. Only the last event in front of it can be its start.
fn is_event(s: &[u8]) -> bool {
    let mut start = [0; LONGEST_EVENT];
    let start = &mut start[..s.len().min(LONGEST_EVENT)];
    start.copy_from_slice(&s[..start.len()]);
    start.make_ascii_uppercase();
    let at = EVENTS.partition_point(|event| event.as_bytes() <= &*start);
    at > 0 && start.starts_with(EVENTS[at - 1].as_bytes())
}

/// Whether an address is a script or a page of its own.
fn is_script(s: &[u8]) -> bool {
    let start = s.iter().position(|b| !matches!(b, 0..=b' ' | 0x7f..)).unwrap_or(s.len());
    let (mut rest, mut scheme, mut len) = (&s[start..], [0; 11], 0);
    while len < scheme.len() && !rest.is_empty() {
        let (c, n) = character(rest);
        rest = &rest[n..];
        // Browsers pass over these, and over everything up to a space in front.
        if matches!(c, 0 | 9 | 10 | 13) || len == 0 && c <= 32 {
            continue;
        }
        let Ok(c) = u8::try_from(c) else { break };
        scheme[len] = c.to_ascii_uppercase();
        len += 1;
    }
    [b"DATA".as_slice(), b"VIEW-SOURCE", b"JAVA", b"VBSCRIPT"].iter().any(|name| scheme.starts_with(name))
}

/// The first character, which may be written as `&#106;`, `&#x6a;`, `&Tab;` or `&NewLine;`, and its length.
fn character(s: &[u8]) -> (u32, usize) {
    let plain = (u32::from(s[0]), 1);
    let (digits, base) = match s {
        [b'&', b'#', b'x' | b'X', digits @ ..] => (digits, 16),
        [b'&', b'#', digits @ ..] => (digits, 10),
        _ if s.starts_with(b"&Tab;") => return (9, 5),
        _ if s.starts_with(b"&NewLine;") => return (10, 9),
        _ => return plain,
    };
    let (mut c, mut n) = (0, 0);
    while let Some(digit) = digits.get(n).and_then(|b| char::from(*b).to_digit(base)) {
        c = c * base + digit;
        n += 1;
        if c > 0x10_00ff {
            return plain;
        }
    }
    if n == 0 {
        return plain;
    }
    (c, s.len() - digits.len() + n + usize::from(digits.get(n) == Some(&b';')))
}

/// Comments for old versions of Internet Explorer and for XML do more than comment.
fn is_dangerous_comment(s: &[u8]) -> bool {
    memchr(b'`', s).is_some()
        || s.len() > 3 && (starts_with(s, b"[IF") || starts_with(s, b"XML"))
        || starts_with(s, b"IMPORT")
        || starts_with(s, b"ENTITY")
}

/// Where the text of a comment ends, and where the text behind it starts.
fn comment_end(s: &[u8]) -> Option<(usize, usize)> {
    memchr::memchr_iter(b'-', s).find_map(|n| {
        let next = n + 1 + s[n + 1..].iter().take_while(|b| **b == 0).count();
        matches!(s.get(next..next + 2), Some(b"->" | b"!>")).then_some((n, next + 2))
    })
}

/// Reads the value from inside a tag or from outside.
fn read(s: &[u8], mut in_tag: bool) -> bool {
    let mut at = 0;
    loop {
        if in_tag {
            let Some(skip) = s[at..].iter().position(|b| !WHITE.has(*b) && *b != b'/') else { return false };
            at += skip;
            if s[at] == b'>' {
                at += 1;
                in_tag = false;
                continue;
            }
            // A name has at least one character, whatever that is.
            let name = &s[at..];
            let len = 1 + name[1..].iter().take_while(|b| !WHITE.has(**b) && !matches!(b, b'/' | b'=' | b'>')).count();
            at += len;
            let gap = s[at..].iter().take_while(|b| WHITE.has(**b)).count();
            if s.get(at + gap) != Some(&b'=') {
                continue;
            }
            at += gap + 1;
            let Some(gap) = s[at..].iter().position(|b| !WHITE.has(*b)) else { return false };
            at += gap;
            let (value, end) = match s[at] {
                quote @ (b'"' | b'\'' | b'`') => {
                    at += 1;
                    (&s[at..], memchr(quote, &s[at..]))
                }
                _ => (&s[at..], s[at..].iter().position(|b| WHITE.has(*b) || *b == b'>')),
            };
            let value = &value[..end.unwrap_or(value.len())];
            let runs = match attribute(&name[..len]) {
                Attribute::Nothing => false,
                Attribute::Run => true,
                Attribute::Open => is_script(value),
                Attribute::Set => attribute(value) != Attribute::Nothing,
            };
            if runs || end.is_none() {
                return runs;
            }
            at += value.len() + usize::from(s[at + value.len()] != b'>');
            continue;
        }
        let Some(n) = memchr(b'<', &s[at..]) else { return false };
        at += n + 1;
        let rest = &s[at..];
        let is_end = rest.first() == Some(&b'/');
        let name = &rest[usize::from(is_end)..];
        match (is_end, name.first()) {
            (_, None) => return false,
            (_, Some(b'a'..=b'z' | b'A'..=b'Z')) | (false, Some(0)) => {
                let len = name.iter().take_while(|b| **b == 0 || !WHITE.has(**b) && !matches!(b, b'/' | b'>')).count();
                // `</script>` only ends something.
                if !(is_end && name.get(len) == Some(&b'>')) && is_dangerous_tag(&name[..len]) {
                    return true;
                }
                at += usize::from(is_end) + len;
                in_tag = true;
                continue;
            }
            (false, Some(b'!')) if starts_with(name, b"!DOCTYPE") => return true,
            (false, Some(b'!')) if name.starts_with(b"![CDATA[") => {
                let Some(n) = memmem::find(name, b"]]>") else { return false };
                at += n + 3;
                continue;
            }
            (true, _) | (false, Some(b'!' | b'?' | b'%')) => {}
            _ => continue,
        }
        let (skip, end) = match rest {
            [b'!', b'-', b'-', text @ ..] => (3, comment_end(text)),
            [b'%', text @ ..] => (1, memmem::find(text, b"%>").map(|n| (n, n + 2))),
            _ => (1, memchr(b'>', &rest[1..]).map(|n| (n, n + 1))),
        };
        let text = &rest[skip..];
        if is_dangerous_comment(end.map_or(text, |(n, _)| &text[..n])) {
            return true;
        }
        let Some((_, next)) = end else { return false };
        at += skip + next;
    }
}

/// Whether the value is a script injection.
pub fn detect(s: &[u8]) -> bool {
    let behind = |quote| memchr(quote, s).is_some_and(|n| read(&s[n + 1..], true));
    memchr::memchr2(b'<', b'=', s).is_some() && (read(s, false) || read(s, true) || behind(b'\'') || behind(b'"') || behind(b'`'))
}
