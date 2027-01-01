//! Texts in answers that others take the place of.
use super::{charset, fault};
use crate::{
    http::{Body, Headers},
    known::Known,
    part::{Part, Text},
};
use config::types;
use encoding_rs::Decoder;
use std::borrow::Cow;

/// So many places are looked at together.
const BLOCK: usize = 32;

/// What changes in one answer.
#[derive(Default)]
pub struct Changes {
    /// Makes UTF-8 out of a text in another encoding, before anything is looked for in it.
    decoder: Option<Decoder>,
    pairs: Vec<Pair>,
    /// The end of what has come so far, if one of the texts may begin there.
    held: Vec<u8>,
    /// Commands in it are carried out first.
    pub fills_in: bool,
}

struct Pair {
    /// In small letters. Empty once it is not looked for any more.
    from: Vec<u8>,
    to: Vec<u8>,
    is_once: bool,
}

/// Several parts in one answer.
fn is_envelope(kind: &[u8]) -> bool {
    types::bare(kind).eq_ignore_ascii_case(b"multipart/byteranges")
}

/// Whether an answer with status 206 is a part of the bytes of a text. Interfaces of databases also send 206 for some rows of a list, with a line such
/// as `Content-Range: 0-24/573`. That is a whole text.
pub fn is_in_bytes(head: &(impl Headers + ?Sized)) -> bool {
    let is_named = |range: &[u8]| range.get(..5).is_some_and(|unit| unit.eq_ignore_ascii_case(b"bytes"));
    head.first(b"content-range").is_some_and(is_named) || head.first(b"content-type").is_some_and(is_envelope)
}

/// Whether the rules read an answer of this type. Several parts in one answer may be of any type.
pub fn is_for_rules(known: &Known, head: &(impl Headers + ?Sized)) -> bool {
    let reads = |number| known.setup.firewall(number).0.program.settings.reads_response(head.all(b"content-type"));
    let is_open = || head.first(b"content-type").is_some_and(is_envelope);
    known.setup.ready(known.area).reads_answers && (is_open() || known.area.settings.rules.is_some_and(reads))
}

impl Changes {
    /// What changes in an answer of an application. Nothing if it stays as it is.
    pub fn new(known: &Known, status: u16, head: &(impl Headers + ?Sized)) -> Option<Box<Self>> {
        if !Self::are_wanted(known, true) || matches!(status, 100..=199 | 204 | 304) || head.first(b"content-length") == Some(b"0") {
            return None;
        }
        let changes = Self::of_text(known, head.first(b"content-type")?, true)?;
        if let Some(how) = head.all(b"content-encoding").find(|how| !how.eq_ignore_ascii_case(b"identity")) {
            let how = String::from_utf8_lossy(how);
            let line = format!(
                "An application compresses its answers with {how} although it is not asked to, and \"{}\" finds no text in them. \
                 Switch that off in the application: jetgate compresses them for visitors",
                match changes.pairs.is_empty() {
                    _ if changes.fills_in => "includes",
                    true => "charset",
                    false => "replace",
                }
            );
            fault::say(line, known);
            return None;
        }
        Some(changes)
    }

    /// Whether answers here may change: those of applications, or files.
    pub fn are_wanted(known: &Known, is_of_app: bool) -> bool {
        let settings = &known.area.settings;
        !settings.replace.is_empty()
            || settings.recode.is_some()
            || settings.includes.as_ref().is_some_and(|includes| includes.of_apps || !is_of_app)
    }

    /// Whether an application is asked for all of a text here: it changes on its way, or the rules read it.
    pub fn need_all(known: &Known) -> bool {
        Self::are_wanted(known, true) || known.setup.ready(known.area).reads_answers
    }

    /// Whether an answer with status 206 is a part of a text that is needed as a whole. Several parts together do not say of what type they are, and one
    /// may come without its type.
    pub fn are_in_part(known: &Known, head: &(impl Headers + ?Sized), is_asked_for_bytes: bool) -> bool {
        let is_changed = || {
            let is_open = head.first(b"content-type").is_none_or(is_envelope);
            Self::are_wanted(known, true) && (is_open || Self::new(known, 206, head).is_some())
        };
        // Rules that only watch do not keep an application from sending what it wants.
        let is_read = || (is_asked_for_bytes || !known.area.settings.watch) && is_for_rules(known, head);
        (is_asked_for_bytes || is_in_bytes(head)) && (is_changed() || is_read())
    }

    /// Whether the visitor asks for bytes. Other units name rows of a list, and the application needs to know which ones.
    pub fn asks_for_bytes(known: &Known) -> bool {
        known.header(b"range").any(|range| range.to_ascii_lowercase().windows(4).any(|word| word == b"byte"))
    }

    /// Whether an application can be asked for all of a page after it has sent a part. Other requests go without "Range" where texts change: it
    /// only means something for GET (RFC 9110, 14.2).
    pub fn can_ask_again(known: &Known, body: Body) -> bool {
        known.gets || known.method() == b"GET" && body == Body::NONE
    }

    /// What changes in a text of this type that a file or an application has. jetgate writes its own ones in UTF-8.
    pub fn of_text(known: &Known, kind: &[u8], is_of_app: bool) -> Option<Box<Self>> {
        let (changes, decoder) = (Self::in_type(known, kind, is_of_app), charset::decoder(known, kind));
        if decoder.is_none() {
            return changes;
        }
        let mut changes = changes.unwrap_or_default();
        changes.decoder = decoder;
        Some(changes)
    }

    /// Whether the text comes in another encoding.
    pub fn is_converted(&self) -> bool {
        self.decoder.is_some()
    }

    /// The next part of the text in UTF-8, and nothing else changed.
    pub fn decode(&mut self, part: Part, is_last: bool) -> Part {
        let Some(decoder) = &mut self.decoder else { return part };
        let part = charset::decode(decoder, part, is_last);
        if is_last {
            self.decoder = None;
        }
        part
    }

    /// All of the text in UTF-8, before commands in it are carried out.
    pub fn decode_all<'t>(&mut self, text: &'t [u8]) -> Cow<'t, [u8]> {
        match self.decoder.take().map(|decoder| decoder.encoding().decode(text).0) {
            Some(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
            Some(Cow::Borrowed(text)) => Cow::Borrowed(text.as_bytes()),
            None => Cow::Borrowed(text),
        }
    }

    /// What else changes in answers of this type.
    pub fn in_type(known: &Known, kind: &[u8], is_of_app: bool) -> Option<Box<Self>> {
        let kind = types::bare(kind);
        let is_meant = |wanted: &String| wanted == "*" || wanted.as_bytes().eq_ignore_ascii_case(kind);
        let includes = known.area.settings.includes.as_ref().filter(|includes| includes.of_apps || !is_of_app);
        let fills_in = includes.is_some_and(|includes| includes.types.iter().any(is_meant));
        let all = known.area.settings.replace.iter().filter(|one| one.types.iter().any(is_meant));
        let pairs =
            all.map(|one| Pair { from: known.filled(&one.from).to_ascii_lowercase(), to: known.filled(&one.to), is_once: one.is_once });
        let pairs: Vec<Pair> = pairs.filter(|pair| !pair.from.is_empty()).collect();
        (fills_in || !pairs.is_empty()).then(|| Box::new(Self { pairs, fills_in, ..Self::default() }))
    }

    /// Puts the new texts into the next part of an answer. What may be the beginning of a text waits for the part after it.
    pub fn apply(&mut self, mut part: Part, is_last: bool) -> Part {
        part = self.decode(part, is_last);
        if self.pairs.is_empty() && self.held.is_empty() {
            return part;
        }
        let is_joined = !self.held.is_empty();
        if is_joined {
            part = Text::from([&self.held[..], &part].concat()).into();
        }
        let text = &part[..];
        let (mut out, mut done) = (Text::new(), 0);
        let mut next: Vec<Option<usize>> = self.pairs.iter().map(|pair| find(text, &pair.from)).collect();
        let keep = loop {
            // The first one in the text counts, and of those at the same place the first one in the configuration.
            let first = next.iter().enumerate().filter_map(|(which, at)| Some(((*at)?, which))).min();
            let begun = if is_last { None } else { self.begun(text, done) };
            let (at, which) = match (first, begun) {
                (Some(first), begun) if begun.is_none_or(|begun| first < begun) => first,
                (_, begun) => break begun.map_or(text.len(), |(at, _)| at),
            };
            let pair = &mut self.pairs[which];
            out.extend_from_slice(&text[done..at]);
            out.extend_from_slice(&pair.to);
            done = at + pair.from.len();
            if pair.is_once {
                pair.from.clear();
            }
            for (next, pair) in next.iter_mut().zip(&self.pairs) {
                if next.is_some_and(|at| at < done) {
                    *next = find(&text[done..], &pair.from).map(|at| done + at);
                }
            }
        };
        self.held = text[keep..].to_vec();
        if done > 0 {
            out.extend_from_slice(&text[done..keep]);
            part = out.into();
        } else {
            part.shorten(keep);
        }
        self.pairs.retain(|pair| !pair.from.is_empty());
        part
    }

    /// Where the end of a text, from this place on, may be the beginning of one that is looked for, and of which.
    fn begun(&self, text: &[u8], done: usize) -> Option<(usize, usize)> {
        let place = |from: &[u8]| {
            let start = done.max((text.len() + 1).saturating_sub(from.len()));
            (start..text.len()).find(|&at| text[at..].eq_ignore_ascii_case(&from[..text.len() - at]))
        };
        self.pairs.iter().enumerate().filter_map(|(which, pair)| Some((place(&pair.from)?, which))).min()
    }
}

/// Where a text begins in another one, in small or capital letters. It is given in small ones, and an empty one is nowhere.
fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    let end = wanted.len().checked_sub(1)?;
    let count = text.len().checked_sub(end)?;
    let (first, last) = (wanted[0] | 0x20, wanted[end] | 0x20);
    let is_here = |at: &usize| text[*at..=at + end].eq_ignore_ascii_case(wanted);
    let (starts, rest) = text[..count].as_chunks::<BLOCK>();
    let (ends, _) = text[end..].as_chunks::<BLOCK>();
    for (number, (starts, ends)) in starts.iter().zip(ends).enumerate() {
        // Where the first letter and the last one are both right, the text may be, and there are few such places.
        let mut may_be = false;
        for (a, b) in starts.iter().zip(ends) {
            may_be |= (a | 0x20 == first) & (b | 0x20 == last);
        }
        let at = number * BLOCK;
        if may_be && let Some(at) = (at..at + BLOCK).find(is_here) {
            return Some(at);
        }
    }
    (count - rest.len()..count).find(is_here)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changes(pairs: &[(&str, &str, bool)]) -> Changes {
        let pair = |&(from, to, is_once): &(&str, &str, bool)| Pair { from: from.into(), to: to.into(), is_once };
        Changes { pairs: pairs.iter().map(pair).collect(), ..Changes::default() }
    }

    fn part(text: &str) -> Part {
        Text::from(text.as_bytes().to_vec()).into()
    }

    #[test]
    fn puts_texts_in_the_place_of_others_wherever_a_part_ends() {
        let long = format!("{}</HEAD>{}</head>", "<a head>".repeat(40), "/head".repeat(30));
        let long_wanted = format!("{}<b></head>{}</head>", "<a head>".repeat(40), "/head".repeat(30));
        for (pairs, text, wanted) in [
            (&[("</head>", "<b></head>", true)][..], "<Head></HEAD></head>", "<Head><b></head></head>"),
            (&[("</head>", "<b></head>", true)], &long, &long_wanted),
            (&[("a", "bb", false)], "aAba", "bbbbbbb"),
            (&[("aab", "x", false)], "aaab aaaab aa", "ax aax aa"),
            // The new text is not looked at again.
            (&[("a", "b", false), ("b", "a", false)], "abab", "baba"),
            // The first one in the text counts, and of those at the same place the first one in the list.
            (&[("abcdef", "1", false), ("cd", "2", false)], "abcdef abcd", "1 ab2"),
            (&[("ab", "1", false), ("abc", "2", false)], "abc", "1c"),
            (&[("abc", "2", false), ("ab", "1", false)], "abc abd", "2 1d"),
            (&[("bc", "1", false), ("abx", "2", false)], "abc abx", "a1 2"),
            // One that is done lets the others go on.
            (&[("a", "1", true), ("b", "2", false)], "abab", "12a2"),
            (&[("ab", "", false)], "abcab", "c"),
            (&[("\u{e9}", "e", false)], "caf\u{e9}", "cafe"),
            (&[("caf\u{e9}", "shop", false)], "CAF\u{e9} CAF\u{c9}", "shop CAF\u{c9}"),
            (&[("caf\u{e9}", "shop", false), ("caf\u{c9}", "shop", false)], "CAF\u{e9} CAF\u{c9}", "shop shop"),
        ] {
            for first in 0..=text.len() {
                for second in first..=text.len() {
                    let mut changes = changes(pairs);
                    let parts = [&text.as_bytes()[..first], &text.as_bytes()[first..second], &text.as_bytes()[second..]];
                    let new = parts.iter().enumerate().flat_map(|(n, bytes)| {
                        let bytes: Part = Text::from(bytes.to_vec()).into();
                        changes.apply(bytes, n == 2).to_vec()
                    });
                    let new = String::from_utf8(new.collect()).unwrap();
                    assert_eq!(new, *wanted, "{text:?} after {first} and {second}");
                    if text.len() > 100 {
                        // One more for each of the many places would only take time.
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn holds_back_no_more_than_it_must() {
        let mut changes = changes(&[("</head>", "x", true)]);
        assert_eq!(&changes.apply(part("one <"), false)[..], b"one ");
        assert_eq!(&changes.apply(part("b> two </he"), false)[..], b"<b> two ");
        assert_eq!(&changes.apply(part(""), false)[..], b"");
        assert_eq!(&changes.apply(part("ad>three</head>"), false)[..], b"xthree</head>");
        assert!(changes.pairs.is_empty() && changes.held.is_empty(), "nothing is left to do");
        assert_eq!(&changes.apply(part("</"), false)[..], b"</");
    }

    #[test]
    fn finds_a_text_at_every_place() {
        for length in [1, 2, 7, 31, 32, 33, 40] {
            let wanted: Vec<u8> = (0..length).map(|n| b'a' + (n % 26) as u8).collect();
            for before in 0..100 {
                for after in [0, 1, 31, 64] {
                    let text = [&vec![b'.'; before][..], &wanted.to_ascii_uppercase(), &vec![b'.'; after]].concat();
                    assert_eq!(find(&text, &wanted), Some(before), "{length} {before} {after}");
                    assert_eq!(find(&text[..before + length - 1], &wanted), None);
                }
            }
        }
        assert_eq!((find(b"abc", b""), find(b"", b"a"), find(b"[]", b"{}")), (None, None, None));
    }
}
