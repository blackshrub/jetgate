//! Texts that hold other texts: GraphQL documents, JSON and base64.
//!
//! An application takes such a value apart before it does anything with it. So what counts is each text in it, not the signs around them.
use crate::transform::base64_decode;
use memchr::{memchr, memchr_iter};
use std::borrow::Cow;

/// Selections within selections of GraphQL. Nobody asks for more.
const DEEPEST: usize = 64;
/// So many signs of base64 hold twelve, and hardly an attack is shorter.
const SHORTEST: usize = 16;

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    texts: Vec<Cow<'a, [u8]>>,
}

/// The texts in a GraphQL document, and its comments: nothing else in it can hold what somebody else would run. Nothing: it is none.
pub fn of_graphql(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    let mut first = s.iter().position(|c| !c.is_ascii_whitespace())?;
    // Editors know the language by a comment in the first line: #graphql
    while s[first] == b'#' {
        first += memchr::memchr(b'\n', &s[first..])?;
        first += s[first..].iter().position(|c| !c.is_ascii_whitespace())?;
    }
    if s[first] != b'{' && ![&b"query"[..], b"mutation", b"subscription", b"fragment"].iter().any(|word| s[first..].starts_with(word)) {
        return None;
    }
    let mut r = Reader { s, at: first, texts: Vec::new() };
    r.skip();
    while r.at < s.len() {
        r.definition()?;
    }
    Some(r.texts)
}

/// The names and values of a form, or of the query of an address, that is a value itself: `en=click&ep.title=Shoes`. A line is a form of its own.
/// Where a shell would run what stands behind a blank, the name has to stay in front of it: `a=1 id`
pub fn of_form(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    // What begins in one part could end in another one.
    if s.len() < 7
        || memchr::memchr3(b'&', b'\n', b'\r', s).is_none()
        || memchr::memchr(b'=', s).is_none()
        || super::has_pair(s, |a, b| {
            let is_quote = (a == b'\'') | (a == b'"') | (a == b'`') | (a == b'<') | (a == b'\\');
            is_quote | (a == b'$') & ((b == b'(') | (b == b'{')) | (a == b'>') & (b == b'(')
        })
        || matches!(s.last(), Some(b'\'' | b'"' | b'`' | b'<' | b'\\'))
    {
        return None;
    }
    let is_of_address = |c: &u8| c.is_ascii_alphanumeric() || b"/:._~%@+,;-!*".contains(c);
    let (address, form) = match s.iter().position(|c| !is_of_address(c)) {
        Some(at) if s[at] == b'?' => (&s[..at], &s[at + 1..]),
        _ => (&s[..0], s),
    };
    let mut texts = Vec::new();
    let mut count = 0;
    // Programs that count visitors put a group of fields between two names: c.&a=1&.c&b=2
    let is_end_of_group = |part: &[u8]| {
        part.strip_prefix(b".")
            .or(part.strip_suffix(b"."))
            .is_some_and(|name| !name.is_empty() && name.iter().all(u8::is_ascii_alphanumeric))
    };
    for part in form.split(|c| matches!(c, b'&' | b'\n' | b'\r')).filter(|part| !part.is_empty() && !is_end_of_group(part)) {
        let (name, value) = part.split_at(part.iter().position(|c| *c == b'=')?);
        let is_closed = |open: u8, close: u8| value.iter().filter(|c| **c == open).count() == value.iter().filter(|c| **c == close).count();
        if name.is_empty()
            || !name.iter().all(|c| c.is_ascii_alphanumeric() || b"_.-[]%$~:@".contains(c))
            || !is_closed(b'(', b')')
            || !is_closed(b'[', b']')
            || !is_closed(b'{', b'}')
        {
            return None;
        }
        count += 1;
        // The name of a field, as in list[0][id], holds nothing.
        if name.iter().any(|c| b"%$~:@".contains(c)) {
            texts.push(name.into());
        }
        texts.push(value[1..].into());
        if value.iter().any(|c| matches!(c, b' ' | b'\t' | b'+' | b'%')) {
            let (mut plain, mut inside) = (Vec::new(), Vec::new());
            crate::transform::url_decode(part, &mut plain);
            crate::transform::url_decode(&value[1..], &mut inside);
            if of_json(&inside).is_none() && !super::shell::is_remark(&inside) && super::shell::runs(&plain) {
                texts.push(plain.into());
            }
        }
    }
    if !address.is_empty() {
        texts.push(address.into());
    }
    (count > 1).then_some(texts)
}

/// The texts in quotes in what looks like JSON and has a mistake in it, or is written as programs write it: `{id:'a\'b'}`
pub fn of_loose(s: &[u8]) -> Vec<Cow<'_, [u8]>> {
    let mut texts = Vec::new();
    let s = s.trim_ascii_start();
    if !matches!(s.first(), Some(b'{' | b'[')) {
        return texts;
    }
    let mut at = 0;
    while let Some(quote) = s.get(at) {
        at += 1;
        if !matches!(quote, b'"' | b'\'') {
            continue;
        }
        let inside = &s[at..];
        let mut end = 0;
        while let Some(c) = inside.get(end) {
            match c {
                b'\\' => end += 1,
                c if c == quote => break,
                _ => {}
            }
            end += 1;
        }
        // A text that does not end is none.
        let Some(text) = inside.get(..end).filter(|_| end < inside.len()) else { break };
        // {'$ne': 1} has a condition, and {'operator': '$ne'} only its name.
        if text.starts_with(b"$") && inside[end + 1..].trim_ascii_start().starts_with(b":") {
            texts.push([b"\"", text, b"\":"].concat().into());
        } else if text.contains(&b'\\') {
            let mut plain = Vec::with_capacity(text.len());
            crate::transform::decode_script(text, &mut plain);
            texts.push(plain.into());
        } else {
            texts.push(text.into());
        }
        at += end + 1;
    }
    texts
}

/// Whether a text has only the signs of base64, and enough of them to hold something. Decoders pass over blanks and the ends of lines. The parts of
/// a token for a login stand between dots.
pub fn may_be_base64(s: &[u8]) -> bool {
    let is_part = |c: u8| {
        c.is_ascii_alphanumeric()
            | (c == b'+')
            | (c == b'/')
            | (c == b'-')
            | (c == b'_')
            | (c == b'=')
            | (c == b'.')
            | (c == b' ')
            | (c == b'\r')
            | (c == b'\n')
    };
    s.len() >= SHORTEST && super::first(s, |c| !is_part(c)).is_none()
}

/// The texts that an application finds when it decodes a value in base64, and whether they are the parts of a token for a login. What comes out of an ordinary word or number is no text, and neither is a
/// packed record with some words in it, such as the beacons of advertisers.
pub fn of_base64(s: &[u8]) -> (Vec<Vec<u8>>, bool) {
    if matches!(s.len(), 8 | 12) {
        return (of_short_base64(s).into_iter().collect(), false);
    }
    if !may_be_base64(s) {
        return (Vec::new(), false);
    }
    // Authorization: Bearer eyJhbGciOi….eyJzdWIiOi….…
    let token = memchr(b' ', s).filter(|at| s[..*at].iter().all(u8::is_ascii_alphabetic)).map(|at| &s[at + 1..]);
    let token = token.filter(|token| memchr_iter(b'.', token).count() >= 2 && memchr(b' ', token).is_none());
    let s = token.unwrap_or(s);
    let is_token = memchr(b'.', s).is_some();
    // /a/PHNjcmlwdD4: each folder of a path may be a text. As a whole it could begin with a slash, too.
    let folders = s.strip_prefix(b"/").map(|path| path.split(|c| *c == b'/')).into_iter().flatten();
    let parts = s.split(|c| *c == b'.').chain(folders.filter(|folder| !folder.contains(&b'.')));
    // In a form that nobody has encoded a plus sign arrives as a blank, and some programs put it back. A sentence has more blanks.
    let with_plus = |part: &&[u8]| {
        let blanks = memchr_iter(b' ', part).count();
        blanks > 0 && blanks * 12 <= part.len() && memchr::memchr2(b'\n', b'\r', part).is_none()
    };
    let parts = parts.filter(|part| part.len() >= SHORTEST);
    let parts = parts.flat_map(|part| {
        let again = Some(part).filter(with_plus).map(|part| part.iter().map(|c| if *c == b' ' { b'+' } else { *c }).collect());
        [Some(Cow::Borrowed(part)), again.map(Cow::Owned)].into_iter().flatten()
    });
    let decoded = parts.filter_map(|part| {
        let mut text = Vec::with_capacity(part.len() / 4 * 3 + 3);
        base64_decode(&part, true, &mut text);
        if is_text(&text) { Some(text) } else { of_utf16(&text) }
    });
    let folders = s.split(|c| *c == b'/').filter(|folder| folder.len() < s.len()).filter_map(of_short_base64);
    (decoded.chain(folders).collect(), is_token)
}

/// A word of 8 or 12 signs is a word. Only when it opens as a whole text with the signs of a program in it, somebody has packed one: `cHJvbXB0KDEp`.
/// One that ends as base64 does may hold anything: `MSBvciAxPTE=`
pub fn of_short_base64(s: &[u8]) -> Option<Vec<u8>> {
    let is_sign = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_');
    if !matches!(s.len(), 8 | 10..=12) || !s.iter().all(is_sign) {
        return None;
    }
    let mut text = Vec::with_capacity(9);
    base64_decode(s, true, &mut text);
    let is_packed = s.ends_with(b"=") || text.iter().filter(|c| b"<>(){}'\"`;|&$#*".contains(c)).count() > 1;
    (is_packed && text.iter().all(|c| matches!(c, b' '..=b'~'))).then_some(text)
}

/// A text in UTF-16, in which every other byte of plain letters is 0. PowerShell takes its programs like that, in base64.
pub fn of_utf16(s: &[u8]) -> Option<Vec<u8>> {
    let s = s.strip_prefix(b"\xFF\xFE").or_else(|| s.strip_prefix(b"\xFE\xFF")).unwrap_or(s);
    let zero = usize::from(*s.first()? != 0);
    let is_plain = |pair: &[u8]| pair[zero] == 0 && matches!(pair[1 - zero], b'\t' | b'\r' | b'\n' | b' '..=b'~');
    if s.len() < 6 || !s.chunks_exact(2).take(4).all(is_plain) {
        return None;
    }
    let letters = s.chunks_exact(2).map(|pair| u16::from(pair[zero]) << 8 | u16::from(pair[1 - zero]));
    Some(char::decode_utf16(letters).map(|letter| letter.unwrap_or(char::REPLACEMENT_CHARACTER)).collect::<String>().into_bytes())
}

/// A text with its signs in UTF-7, which old browsers and programs for mail read: `+ADw-script+AD4-`
pub fn of_utf7(s: &[u8]) -> Option<Vec<u8>> {
    const LONGEST: usize = 24;
    let (mut text, mut copied, mut count) = (Vec::new(), 0, 0);
    // In a form that nobody has encoded a plus sign arrives as a blank.
    for at in memchr::memchr2_iter(b'+', b' ', s) {
        if at < copied || s.get(at + 1) != Some(&b'A') {
            continue;
        }
        let end = at + 1 + s[at + 1..].iter().take(LONGEST).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/')).count();
        if s.get(end) != Some(&b'-') || end - at < 4 {
            continue;
        }
        let mut letters = Vec::new();
        base64_decode(&s[at + 1..end], false, &mut letters);
        if letters.chunks_exact(2).all(|pair| pair[0] == 0 && pair[1].is_ascii_punctuation()) {
            text.extend_from_slice(&s[copied..at]);
            text.extend(letters.chunks_exact(2).map(|pair| pair[1]));
            copied = end + 1;
            count += 1;
        }
    }
    (count > 1).then(|| {
        text.extend_from_slice(&s[copied..]);
        text
    })
}

/// The value in an address with a single field, as in the header Referer: `https://www.example.com/search?q=1%20or%201=1`. One with more fields holds a
/// form. What stands behind `#` is no part of it.
pub fn of_address(s: &[u8]) -> Option<&[u8]> {
    if !s.starts_with(b"/") && !s.starts_with(b"http://") && !s.starts_with(b"https://") {
        return None;
    }
    let s = &s[..memchr(b'#', s).unwrap_or(s.len())];
    let form = &s[memchr(b'?', s)? + 1..];
    let value = &form[memchr(b'=', form)? + 1..];
    (!value.is_empty() && memchr(b'&', value).is_none()).then_some(value)
}

/// The last name in the path of names that the engine writes for a value in JSON: `1 or 1=1` of `json.list.1 or 1=1`
pub fn of_name(s: &[u8]) -> Option<&[u8]> {
    let path = s.strip_prefix(b"json.")?;
    let plain = path.iter().position(|c| !c.is_ascii_alphanumeric() && !matches!(c, b'.' | b'_' | b'-'))?;
    Some(&path[memchr::memrchr(b'.', &path[..plain]).map_or(0, |at| at + 1)..])
}

/// A text in which pieces are packed in base64, with these opened: `<svg onload=YWxlcnQoMSk+`. Only what opens as a text with the signs of a program
/// in it counts, so a word stays a word.
pub fn of_pieces(s: &[u8]) -> Option<Vec<u8>> {
    /// `alert()` packed
    const LEAST: usize = 12;
    memchr::memchr3(b'<', b'\'', b'"', s).or_else(|| memchr(b'=', s))?;
    super::effort::spend(s.len() / 8);
    let is_sign = |c: u8| c.is_ascii_alphanumeric() | (c == b'+') | (c == b'/');
    let (mut out, mut copied, mut at, mut piece) = (Vec::new(), 0, 0, Vec::new());
    while let Some(start) = s[at..].iter().position(|c| is_sign(*c)).map(|n| at + n) {
        let end = s[start..].iter().position(|c| !is_sign(*c)).map_or(s.len(), |n| start + n);
        at = end;
        // In a form that nobody has encoded, the plus sign at the end arrives as a blank.
        let behind = s[end..].iter().take(2).take_while(|c| **c == b'=').count();
        let is_blank = behind == 0 && (end - start) % 4 == 3 && s.get(end).is_none_or(|c| *c == b' ');
        let is_whole = end + behind - start == s.len();
        if end - start + behind + usize::from(is_blank) < LEAST || !is_blank && (end - start + behind) % 4 != 0 || is_whole {
            continue;
        }
        piece.clear();
        base64_decode(&s[start..end], true, &mut piece);
        if is_blank {
            // The last two bits of the sign that is missing: `>` for the most part
            let mut whole = s[start..end].to_vec();
            whole.push(b'+');
            piece.clear();
            base64_decode(&whole, true, &mut piece);
        }
        if piece.iter().all(|c| matches!(c, b' '..=b'~')) && piece.iter().filter(|c| b"<>(){}'\"`;|&$#*:=".contains(c)).count() > 1 {
            out.extend_from_slice(&s[copied..start]);
            out.extend_from_slice(&piece);
            at = (end + behind + usize::from(is_blank)).min(s.len());
            copied = at;
        }
    }
    (copied > 0).then(|| {
        out.extend_from_slice(&s[copied..]);
        out
    })
}

/// What programs in Java, JavaScript and others read where a text has letters in the form \u0074\u0068. Nobody writes four of them in a row who could
/// write the letters.
pub fn of_escapes(s: &[u8]) -> Option<Vec<u8>> {
    let letter = |at: usize| match s.get(at..at + 6)? {
        [b'\\', b'u', b'0', b'0', high, low] => {
            let digit = |c: u8| char::from(c).to_digit(16).and_then(|n| u8::try_from(n).ok());
            Some(digit(*high)? << 4 | digit(*low)?).filter(u8::is_ascii)
        }
        _ => None,
    };
    let first = memchr::memmem::find(s, b"\\u00")?;
    memchr::memmem::find_iter(&s[first..], b"\\u00").map(|at| first + at).find(|at| (0..4).all(|n| letter(at + 6 * n).is_some()))?;
    let (mut text, mut at) = (Vec::with_capacity(s.len()), 0);
    while at < s.len() {
        let found = letter(at);
        text.push(found.unwrap_or(s[at]));
        at += if found.is_some() { 6 } else { 1 };
    }
    Some(text)
}

/// The same for letters in the form ~27~20, as some programs for offices write them in addresses.
pub fn of_tildes(s: &[u8]) -> Option<Vec<u8>> {
    memchr(b'~', s)?;
    let digit = |c: u8| char::from(c).to_digit(16).and_then(|n| u8::try_from(n).ok());
    let letter = |rest: &[u8]| Some(digit(*rest.first()?)? << 4 | digit(*rest.get(1)?)?);
    let (mut text, mut count, mut rest) = (Vec::with_capacity(s.len()), 0, s);
    while let Some(at) = memchr(b'~', rest) {
        text.extend_from_slice(&rest[..at]);
        text.push(letter(&rest[at + 1..])?);
        rest = &rest[at + 3..];
        count += 1;
    }
    text.extend_from_slice(rest);
    (count > 3).then_some(text)
}

/// The text without what is only there to hide its words from a reader: signs within a word that nobody sees (`un\u{200b}ion`), letters in two bytes
/// that need one (`%c0%af` is a slash for some decoders), blanks that an address drops (`java&Tab;script`), the borders of texts in a list that a
/// program joins (`uni\",\"on`), and signs of which other programs make plain ones (`\u{2bc}` is a quote for Windows). Where nothing but letters that
/// look like English ones keeps a text from being plain, as in `\u{455}elect`, it is read as it looks.
pub fn of_disguise(s: &[u8]) -> Option<Vec<u8>> {
    if !s.is_ascii()
        && let Some(text) = as_it_looks(s)
    {
        return Some(text);
    }
    const DROPPED: [&[u8]; 2] = [b"&Tab;", b"&NewLine;"];
    const BORDER: &[u8] = b"\\\",\\\"";
    let has = |sign: &[u8]| memchr::memmem::find(s, sign).is_some();
    // An object in JSON that is a text itself has names, a list of words has none.
    let is_list = || s.len() <= 256 && has(BORDER) && !has(b"\":") && !has(b"{");
    if s.is_ascii() && (memchr::memchr2(b'&', b'\\', s).is_none() || !DROPPED.iter().any(|sign| has(sign)) && !is_list()) {
        return None;
    }
    let is_word = |at: Option<usize>| at.and_then(|at| s.get(at)).is_some_and(u8::is_ascii_alphanumeric);
    let hidden = |at: usize| -> Option<(usize, Option<u8>)> {
        match &s[at..] {
            [b'&', ..] => DROPPED.iter().find(|sign| s[at..].starts_with(sign)).map(|sign| (sign.len(), None)),
            [b'\\', ..] => {
                let is_border = s[at..].starts_with(BORDER) && is_word(at.checked_sub(1)) && is_word(Some(at + BORDER.len()));
                is_border.then_some((BORDER.len(), None))
            }
            [high @ (0xC0 | 0xC1), low @ 0x80..=0xBF, ..] => Some((2, Some(high << 6 | low & 0x3F))),
            [0xE0, high @ (0x80 | 0x81), low @ 0x80..=0xBF, ..] => Some((3, Some(high << 6 | low & 0x3F))),
            [0xE2, 0x80, 0x8B..=0x8F, ..] | [0xE2, 0x81, 0xA0..=0xA4, ..] | [0xEF, 0xBB, 0xBF, ..]
                if is_word(at.checked_sub(1)) && (is_word(Some(at + 3)) || s.get(at + 3) == Some(&b',')) =>
            {
                Some((3, None))
            }
            [0xC2, 0xAD, ..] if is_word(at.checked_sub(1)) && is_word(Some(at + 2)) => Some((2, None)),
            rest => plain_sign(rest).map(|(sign, length)| (length, Some(sign))),
        }
    };
    let may_hide = |c: &u8| matches!(c, b'&' | b'\\' | 0xC0..=0xC2 | 0xCA | 0xCB | 0xCD | 0xE0..=0xE3 | 0xEF);
    let first = s.iter().enumerate().find(|(at, c)| may_hide(c) && hidden(*at).is_some())?.0;
    let (mut text, mut at) = (s[..first].to_vec(), first);
    while let Some(c) = s.get(at) {
        let (length, letter) = may_hide(c).then_some(at).and_then(hidden).unwrap_or((1, Some(*c)));
        text.extend(letter);
        at += length;
    }
    Some(text)
}

/// The plain sign that a program makes of the one at the beginning, and its length: Windows when it writes a text in the alphabet of Western Europe,
/// and everybody who brings texts into a normal form (NFKC).
fn plain_sign(s: &[u8]) -> Option<(u8, usize)> {
    let length = if *s.first()? < 0xE0 { 2 } else { 3 };
    let sign = match s {
        [0xCA, 0xB9 | 0xBC, ..] | [0xCB, 0x88, ..] | [0xE2, 0x80, 0xB2, ..] => b'\'',
        [0xCA, 0xBA, ..] => b'"',
        [0xCB, 0x8B, ..] | [0xE1, 0xBF, 0xAF, ..] | [0xE2, 0x80, 0xB5, ..] => b'`',
        [0xCD, 0xBE, ..] => b';',
        [0xE2, 0x81, 0x84, ..] | [0xE2, 0x88, 0x95, ..] => b'/',
        [0xE2, 0x88, 0x96, ..] => b'\\',
        [0xE2, 0x88, 0xA3, ..] | [0xE2, 0x9D, 0x98, ..] => b'|',
        [0xE2, 0x8C, 0xA9, ..] | [0xE3, 0x80, 0x88, ..] => b'<',
        [0xE2, 0x8C, 0xAA, ..] | [0xE3, 0x80, 0x89, ..] => b'>',
        [0xE2, 0x80, 0xA4, ..] => b'.',
        [0xE2, 0x81, 0xBD, ..] | [0xE2, 0x82, 0x8D, ..] => b'(',
        [0xE2, 0x81, 0xBE, ..] | [0xE2, 0x82, 0x8E, ..] => b')',
        // The small signs
        [0xEF, 0xB9, small @ 0x90..=0xAB, ..] => match small {
            0x90 | 0x91 => b',',
            0x92 => b'.',
            0x94 => b';',
            0x95 => b':',
            0x96 => b'?',
            0x97 => b'!',
            0x99 => b'(',
            0x9A => b')',
            0x9B => b'{',
            0x9C => b'}',
            0x9F => b'#',
            0xA0 => b'&',
            0xA1 => b'*',
            0xA2 => b'+',
            0xA3 => b'-',
            0xA4 => b'<',
            0xA5 => b'>',
            0xA6 => b'=',
            0xA8 => b'\\',
            0xA9 => b'$',
            0xAA => b'%',
            0xAB => b'@',
            _ => return None,
        },
        _ => return None,
    };
    Some((sign, length))
}

/// The same text in plain letters, if each of the others looks like one of them or becomes one in Windows: letters of Russian and Greek, and the wide
/// ones of Chinese and Japanese texts.
fn as_it_looks(s: &[u8]) -> Option<Vec<u8>> {
    let letter = |rest: &[u8]| -> Option<(u8, usize)> {
        let twin = match rest {
            [0xEF, 0xBC, wide @ 0x81..=0xBF, ..] => return Some((wide - 0x60, 3)),
            [0xEF, 0xBD, wide @ 0x80..=0x9E, ..] => return Some((wide - 0x20, 3)),
            [0xD0, letter, ..] => match letter {
                0x85 => b'S',
                0x86 => b'I',
                0x88 => b'J',
                0x90 => b'A',
                0x92 => b'B',
                0x95 => b'E',
                0x9A => b'K',
                0x9C => b'M',
                0x9D => b'H',
                0x9E => b'O',
                0xA0 => b'P',
                0xA1 => b'C',
                0xA2 => b'T',
                0xA5 => b'X',
                0xB0 => b'a',
                0xB5 => b'e',
                0xBA => b'k',
                0xBE => b'o',
                _ => return None,
            },
            [0xD1, letter, ..] => match letter {
                0x80 => b'p',
                0x81 => b'c',
                0x82 => b't',
                0x83 => b'y',
                0x85 => b'x',
                0x95 => b's',
                0x96 => b'i',
                0x98 => b'j',
                _ => return None,
            },
            [0xD2, 0xBB, ..] => b'h',
            [0xD4, letter, ..] => match letter {
                0x81 => b'd',
                0x9B => b'q',
                0x9D => b'w',
                _ => return None,
            },
            [0xCE, letter, ..] => match letter {
                0x91 => b'A',
                0x92 => b'B',
                0x93 => b'G',
                0x95 => b'E',
                0x96 => b'Z',
                0x97 => b'H',
                0x98 | 0xA4 => b'T',
                0x99 => b'I',
                0x9A => b'K',
                0x9C => b'M',
                0x9D => b'N',
                0x9F | 0xA9 => b'O',
                0xA1 => b'P',
                0xA3 => b'S',
                0xA5 => b'Y',
                0xA6 => b'F',
                0xA7 => b'X',
                0xB1 => b'a',
                0xB4 => b'd',
                0xB5 => b'e',
                0xB9 => b'i',
                0xBA => b'k',
                0xBD => b'v',
                0xBF => b'o',
                _ => return None,
            },
            [0xCF, letter, ..] => match letter {
                0x80 | 0x81 => b'p',
                0x83 => b's',
                0x84 => b't',
                0x85 => b'u',
                0x86 => b'f',
                0x87 => b'x',
                _ => return None,
            },
            _ => return plain_sign(rest),
        };
        Some((twin, 2))
    };
    // Most texts in another alphabet end this at their first word.
    let (mut text, mut at) = (Vec::new(), 0);
    while let Some(c) = s.get(at) {
        let (sign, length) = if c.is_ascii() { (*c, 1) } else { letter(&s[at..])? };
        text.push(sign);
        at += length;
    }
    Some(text)
}

/// The texts in a document that is a value itself: XML, or what PHP writes when it stores something, `a:1:{s:2:"id";s:8:"1 or 1=1";}`
pub fn of_document(s: &[u8]) -> Vec<Vec<u8>> {
    let s = s.trim_ascii_start();
    let mut texts = Vec::new();
    if s.starts_with(b"<?xml") {
        // What comes before a mistake has been read.
        _ = crate::body::xml::parse_with(s, DEEPEST, &mut Vec::new(), crate::body::xml::Mode::On, &mut |_, _, value| {
            texts.push(value.to_vec());
            Ok(())
        });
        return texts;
    }
    let mut rest = if memchr(b'"', s).is_some() { s } else { b"" };
    while let Some(at) = memchr::memmem::find(rest, b":\"") {
        let (front, text) = (&rest[..at], &rest[at + 2..]);
        let digits = front.iter().rev().take_while(|c| c.is_ascii_digit()).count();
        rest = text;
        if digits == 0 || digits > 7 || !front[..at - digits].ends_with(b"s:") {
            continue;
        }
        let length = front[at - digits..].iter().fold(0, |sum, c| 10 * sum + usize::from(c - b'0'));
        if text.get(length) == Some(&b'"') {
            texts.push(text[..length].to_vec());
            rest = &text[length..];
        }
    }
    texts
}

fn is_text(s: &[u8]) -> bool {
    std::str::from_utf8(s).is_ok_and(|s| !s.bytes().any(|c| c.is_ascii_control() && !matches!(c, b'\t' | b'\r' | b'\n')))
}

/// The names and texts in JSON: nothing else in it can hold what somebody else would run. Nothing: it is none, or has a mistake in it.
pub fn of_json(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    let s = s.trim_ascii();
    if !matches!((s.first(), s.last()), (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))) {
        return None;
    }
    let mut r = Reader { s, at: 0, texts: Vec::new() };
    // One value in each line, as programs report what they have counted
    while r.at < s.len() {
        r.json()?;
    }
    Some(r.texts)
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    /// Goes over blanks and commas, which mean nothing, and keeps the comments.
    fn skip(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => self.at += 1,
                b'#' => {
                    let rest = &self.s[self.at + 1..];
                    let length = memchr::memchr2(b'\n', b'\r', rest).unwrap_or(rest.len());
                    self.texts.push(Cow::Borrowed(&rest[..length]));
                    self.at += 1 + length;
                }
                _ => return,
            }
        }
    }

    fn sign(&mut self, sign: &[u8]) -> bool {
        let there = self.s[self.at..].starts_with(sign);
        if there {
            self.at += sign.len();
            self.skip();
        }
        there
    }

    fn name(&mut self) -> Option<&'a [u8]> {
        let rest = &self.s[self.at..];
        let length = rest.iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').unwrap_or(rest.len());
        if length == 0 || rest[0].is_ascii_digit() {
            return None;
        }
        self.at += length;
        self.skip();
        Some(&rest[..length])
    }

    fn definition(&mut self) -> Option<()> {
        if self.peek() == Some(b'{') {
            return self.selection();
        }
        let word = self.name()?;
        if word == b"fragment" {
            self.name()?;
            (self.name()? == b"on").then_some(())?;
            self.name()?;
        } else {
            matches!(word, b"query" | b"mutation" | b"subscription").then_some(())?;
            if self.peek() != Some(b'{') && self.peek() != Some(b'(') && self.peek() != Some(b'@') {
                self.name()?;
            }
            if self.sign(b"(") {
                while !self.sign(b")") {
                    self.sign(b"$").then_some(())?;
                    self.name()?;
                    self.sign(b":").then_some(())?;
                    self.kind()?;
                    if self.sign(b"=") {
                        self.value(0)?;
                    }
                    self.directives()?;
                }
            }
        }
        self.directives()?;
        self.selection()
    }

    /// `[ID!]!`
    fn kind(&mut self) -> Option<()> {
        let mut lists = 0;
        while self.sign(b"[") {
            lists += 1;
        }
        self.name()?;
        self.sign(b"!");
        for _ in 0..lists {
            self.sign(b"]").then_some(())?;
            self.sign(b"!");
        }
        Some(())
    }

    fn directives(&mut self) -> Option<()> {
        while self.sign(b"@") {
            self.name()?;
            self.arguments()?;
        }
        Some(())
    }

    fn arguments(&mut self) -> Option<()> {
        if self.sign(b"(") {
            while !self.sign(b")") {
                self.name()?;
                self.sign(b":").then_some(())?;
                self.value(0)?;
            }
        }
        Some(())
    }

    /// `{ a b: c(d: 1) { e } ...f ... on G { h } }`
    fn selection(&mut self) -> Option<()> {
        self.sign(b"{").then_some(())?;
        let mut depth = 1;
        while depth > 0 {
            if self.sign(b"}") {
                depth -= 1;
                continue;
            }
            if self.sign(b"...") {
                if self.peek().is_some_and(|c| c != b'{' && c != b'@') && self.name()? == b"on" {
                    self.name()?;
                }
            } else {
                self.name()?;
                if self.sign(b":") {
                    self.name()?;
                }
                self.arguments()?;
            }
            self.directives()?;
            if self.sign(b"{") {
                depth += 1;
                (depth < DEEPEST).then_some(())?;
            }
        }
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<()> {
        (depth < DEEPEST).then_some(())?;
        match self.peek()? {
            b'$' => {
                self.sign(b"$");
                self.name()?;
            }
            b'"' => {
                let text = self.text()?;
                self.texts.push(text);
                self.skip();
            }
            b'[' => {
                self.sign(b"[");
                while !self.sign(b"]") {
                    self.value(depth + 1)?;
                }
            }
            b'{' => {
                self.sign(b"{");
                while !self.sign(b"}") {
                    self.name()?;
                    self.sign(b":").then_some(())?;
                    self.value(depth + 1)?;
                }
            }
            b'-' | b'0'..=b'9' => {
                let rest = &self.s[self.at..];
                self.at += rest.iter().position(|c| !c.is_ascii_digit() && !b"-+.eE".contains(c)).unwrap_or(rest.len());
                self.skip();
            }
            _ => {
                self.name()?;
            }
        }
        Some(())
    }

    /// Goes over the blanks of JSON, and returns the sign behind them.
    fn next(&mut self) -> Option<u8> {
        let rest = &self.s[self.at..];
        self.at += rest.iter().position(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))?;
        self.peek()
    }

    /// A value of JSON, read as strictly as the standard has it, however deep it is: applications send hundreds of levels.
    fn json(&mut self) -> Option<()> {
        let mut open = Vec::new();
        loop {
            match self.next()? {
                b'"' => {
                    let text = self.quoted()?;
                    self.texts.push(text);
                }
                bracket @ (b'{' | b'[') => {
                    self.at += 1;
                    if self.next()? != bracket + 2 {
                        open.push(bracket);
                        self.key(bracket)?;
                        continue;
                    }
                    self.at += 1;
                }
                b'-' | b'0'..=b'9' => {
                    let rest = &self.s[self.at..];
                    self.at += rest.iter().position(|c| !c.is_ascii_digit() && !b"-+.eE".contains(c)).unwrap_or(rest.len());
                }
                _ => {
                    let rest = &self.s[self.at..];
                    self.at += [&b"true"[..], b"false", b"null"].iter().find(|word| rest.starts_with(word))?.len();
                }
            }
            // Behind a value the brackets close, or the next one comes.
            loop {
                let Some(&bracket) = open.last() else { return Some(()) };
                let sign = self.next()?;
                self.at += 1;
                if sign == bracket + 2 {
                    open.pop();
                    continue;
                }
                (sign == b',').then_some(())?;
                self.key(bracket)?;
                break;
            }
        }
    }

    /// The name in front of a value, where the bracket asks for one.
    fn key(&mut self, bracket: u8) -> Option<()> {
        if bracket == b'{' {
            (self.next()? == b'"').then_some(())?;
            let name = self.quoted()?;
            // {"$ne": 1} has a condition, and {"operator": "$ne"} only its name.
            self.texts.push(if name.starts_with(b"$") { [b"\"", &name[..], b"\":"].concat().into() } else { name });
            (self.next()? == b':').then_some(())?;
            self.at += 1;
        }
        Some(())
    }

    /// A text in quotes, or one of many lines between `"""`.
    fn text(&mut self) -> Option<Cow<'a, [u8]>> {
        if let Some(block) = self.s[self.at..].strip_prefix(b"\"\"\"") {
            let length = memchr::memmem::find(block, b"\"\"\"")?;
            self.at += length + 6;
            return Some(Cow::Borrowed(&block[..length]));
        }
        self.quoted()
    }

    /// A text in quotes, without what hides its signs.
    fn quoted(&mut self) -> Option<Cow<'a, [u8]>> {
        let inside = &self.s[self.at + 1..];
        let mut plain: Option<Vec<u8>> = None;
        let mut at = 0;
        loop {
            match *inside.get(at)? {
                b'"' => {
                    self.at += at + 2;
                    return Some(plain.map_or(Cow::Borrowed(&inside[..at]), Cow::Owned));
                }
                b'\\' => {
                    let plain = plain.get_or_insert_with(|| inside[..at].to_vec());
                    let code = |from: usize| {
                        inside
                            .get(from..from + 4)
                            .and_then(|s| u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok())
                            .and_then(char::from_u32)
                    };
                    let sign = *inside.get(at + 1)?;
                    at += 2;
                    match (sign, code(at)) {
                        (b'n', _) => plain.push(b'\n'),
                        (b'r', _) => plain.push(b'\r'),
                        (b't', _) => plain.push(b'\t'),
                        (b'u', Some(letter)) => {
                            plain.extend_from_slice(letter.encode_utf8(&mut [0; 4]).as_bytes());
                            at += 4;
                        }
                        (other, _) => plain.push(other),
                    }
                }
                c => {
                    if let Some(plain) = &mut plain {
                        plain.push(c);
                    }
                    at += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        of_address, of_base64, of_disguise, of_document, of_escapes, of_form, of_graphql, of_json, of_loose, of_name, of_pieces,
        of_short_base64, of_tildes, of_utf7, of_utf16,
    };

    #[test]
    fn reads_letters_that_are_written_as_numbers() {
        let text = |s: &str| of_escapes(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text(r"a=\u0027\u0069\u0064\u0027.b".replace(r"\\", r"\").as_str()).unwrap(), "a='id'.b");
        // Three in a row are an accent or two, and the others are no letters.
        assert_eq!(text(r"\u0041\u0042\u0043".replace(r"\\", r"\").as_str()), None);
        assert_eq!(text(r"\u4f60\u597d\u4f60\u597d".replace(r"\\", r"\").as_str()), None);
    }

    #[test]
    fn reads_a_text_in_utf_16() {
        let text = |s: &[u8]| of_utf16(s).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text(b"<\0b\0>\0 \0\xe9\0").unwrap(), "<b> \u{e9}");
        assert_eq!(text(b"\0<\0b\0>\0 \0\xe9").unwrap(), "<b> \u{e9}");
        assert_eq!(text(b"\xff\xfe1\0 \0o\0r\0").unwrap(), "1 or");
        for none in [&b""[..], b"a\0", b"a plain text", b"\0\0\0\x1cftypisom", b"a\0b\0cd", b"1\x002\x00\x01\x01a\0b\0"] {
            assert_eq!(text(none), None, "{none:?}");
        }
        // powershell -enc
        assert_eq!(of_base64(b"PABiAD4AIABpAGQA").0, [b"<b> id"]);
    }

    #[test]
    fn reads_signs_in_utf_7() {
        let text = |s: &str| of_utf7(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text("a+ADw-b+AD4-c").unwrap(), "a<b>c");
        assert_eq!(text("+ACIAPgA8-b ACA- AD4-").unwrap(), "\"><b ACA->");
        for none in ["", "+", "+A", "a+ADw-b", "1+AB-2+AC-3", "C+Alpha- and +Army-", "+AGE-b+AGI-"] {
            assert_eq!(text(none), None, "{none}");
        }
    }

    #[test]
    fn finds_the_value_in_an_address_and_the_last_name_in_a_path_of_names() {
        let value = |s: &'static str| of_address(s.as_bytes()).map(|text| std::str::from_utf8(text).unwrap());
        assert_eq!(value("https://example.com/search?q=1%20or%201=1#top"), Some("1%20or%201=1"));
        assert_eq!(value("/login?next=/a"), Some("/a"));
        for none in ["", "/", "a?b=c", "/a#b?c=d", "/a?b=", "/a?b", "/a?b=c&d=e", "javascript:a?b=c"] {
            assert_eq!(value(none), None, "{none}");
        }
        let name = |s: &'static str| of_name(s.as_bytes()).map(|text| std::str::from_utf8(text).unwrap());
        assert_eq!(
            (name("json.1 or 1=1"), name("json.a.0.1 or 1=1"), name("json.a b.c")),
            (Some("1 or 1=1"), Some("1 or 1=1"), Some("a b.c"))
        );
        assert_eq!((name("json.a.b"), name("a.1 or 1=1"), name("json.")), (None, None, None));
    }

    #[test]
    fn takes_a_form_within_a_value_apart() {
        let texts = |s: &str| {
            of_form(s.as_bytes()).map(|texts| texts.iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>())
        };
        assert_eq!(texts("a=1&b=2").unwrap(), ["1", "2"]);
        assert_eq!(texts("https://example.com/x?a=1&b=2&").unwrap(), ["1", "2", "https://example.com/x"]);
        assert_eq!(texts("en=click&t=5\r\nen=scroll&t=6").unwrap(), ["click", "5", "scroll", "6"]);
        // Where a shell runs what stands behind a blank, the name has to stay in front of it. JSON is taken apart later.
        assert_eq!(texts("a=1&b=2+id").unwrap(), ["1", "2+id", "b=2 id"]);
        // Names around a group of fields, and a remark that no shell would run.
        assert_eq!(texts("c.&a=1&.c&b=2").unwrap(), ["1", "2"]);
        assert_eq!(texts("a=1&b=fe+id").unwrap(), ["1", "fe+id"]);
        // An escaped name is shorter than it looks.
        assert_eq!(texts("a%5B%5D=1&b[$ne]=2 3").unwrap(), ["a%5B%5D", "1", "b[$ne]", "2 3"]);
        assert_eq!(texts("a=1&b=Nice (and near)").unwrap(), ["1", "Nice (and near)"]);
        assert_eq!(texts("a=1&b=%7B%22c%22%3A+1%7D").unwrap(), ["1", "%7B%22c%22%3A+1%7D"]);
        for none in [
            "",
            "a=1",
            "a&b=1",
            "a=1&id",
            "a=1&;id=2",
            "a='1&b=' id",
            "a=$(1&b=2)",
            "a=alert(1&b==2)",
            "a=<b&c=>",
            "x y=1&z=2",
            "https://example.com/?a&b=1",
        ] {
            assert_eq!(texts(none), None, "{none}");
        }
    }

    fn texts(s: &str) -> Option<Vec<String>> {
        of_graphql(s.as_bytes()).map(|texts| texts.iter().map(|t| String::from_utf8_lossy(t).into_owned()).collect())
    }

    #[test]
    fn knows_a_graphql_document() {
        let none: Vec<String> = Vec::new();
        for query in [
            "{ shop { id name } }",
            "query A($id: ID!, $n: [Int!]! = [1, -2.5e3], $b: Boolean = false) { a(id: $id) @skip(if: $b) { ...f ... on B { c: d } } }\nfragment f on C { e }",
            "mutation Save($input: SaveInput!) {\n  save(input: $input) {\n    ok\n    location: place(id: null)\n  }\n}\n",
            "subscription { a(b: {c: [D, true], e: {f: 1}}) }",
            "query Q @live { a }",
            "{ a ... { b } ... @include(if: true) { c } }",
        ] {
            assert_eq!(texts(query), Some(none.clone()), "{query}");
        }
        assert_eq!(
            texts("#graphql\n{ a(b: \"x\\\"\\u003cy\", c: \"\"\"two\nlines\"\"\") } # end"),
            Some(vec!["x\"<y".into(), "two\nlines".into(), " end".into()])
        );
    }

    #[test]
    fn knows_what_is_none() {
        for text in [
            "",
            "abc",
            "{",
            "{}}",
            "{ a",
            "{{ a }}",
            "{ alert(1) }",
            "{ a; b }",
            "query",
            "query { a } | id",
            "queryx { a }",
            "{ a(b: `id`) }",
            "{\"a\": 1}",
            "{ a(b: \"x) }",
        ] {
            assert_eq!(texts(text), None, "{text}");
        }
        assert_eq!(of_graphql(&b"{a".repeat(100_000)), None);
        assert_eq!(of_graphql(&[&b"{a(b:"[..], &b"[".repeat(100_000)].concat()), None);
    }

    #[test]
    fn opens_a_short_word_only_when_it_holds_signs_of_a_program() {
        let text = |s: &str| of_short_base64(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text("YCRpZGA=").as_deref(), Some("`$id`"));
        assert_eq!(text("PGI+YTwvYj4=").as_deref(), Some("<b>a</b>"));
        // What ends as base64 does is some.
        assert_eq!((text("PGI-YTwvYj4").as_deref(), text("MSBvciAxPTE=").as_deref()), (Some("<b>a</b>"), Some("1 or 1=1")));
        for word in ["Password", "abcdefgh1234", "x", "", "MSBvciAxPTE", "`$id`;id", "AAECAwQ="] {
            assert_eq!(text(word), None, "{word}");
        }
    }

    #[test]
    fn opens_pieces_that_hold_signs_of_a_program() {
        let text = |s: &str| of_pieces(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text("<svg onload=YWxlcnQoMSk=>").as_deref(), Some("<svg onload=alert(1)>"));
        // The plus sign at the end has become a blank on its way, or the end of the text.
        for end in ["+", " ", ""] {
            assert_eq!(text(&format!("<svg onload=YWxlcnQoMSk{end}")).as_deref(), Some("<svg onload=alert(1)>"), "{end:?}");
        }
        assert_eq!(text("a='YWxlcnQoMSk7' b='YWxlcnQoMik7'").as_deref(), Some("a='alert(1);' b='alert(2);'"));
        for plain in [
            "YWxlcnQoMSk7",
            "a YWxlcnQoMSk7 b",
            "<a href=Passwordpassword>",
            "a=abcdefghijkl&b=mnopqrstuvwx",
            "<b class=\"container-fluid\">SGVsbG8gd29ybGQh</b>",
            "sha256=47DEQpj8HBSa",
            "",
        ] {
            assert_eq!(text(plain), None, "{plain}");
        }
    }

    #[test]
    fn reads_letters_behind_a_tilde() {
        let text = |s: &str| of_tildes(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text("~27~20or~20~27a").as_deref(), Some("' or 'a"));
        for none in ["a~b", "~/a/~b", "~41~42", "~4", "", "~27~20or~20~27~"] {
            assert_eq!(text(none), None, "{none}");
        }
    }

    #[test]
    fn reads_what_only_looks_like_something_else() {
        let text = |s: &str| of_disguise(s.as_bytes()).map(|text| String::from_utf8_lossy(&text).into_owned());
        for (hidden, plain) in [
            // Letters of Russian and Greek between English ones, and wide ones
            ("un\u{456}on s\u{435}lect", "union select"),
            ("\u{3c5}nion", "union"),
            ("\u{ff1c}b\u{ff1e}", "<b>"),
            // Signs of which Windows and the normal form of a text make plain ones
            ("x\u{2bc} or 1", "x' or 1"),
            ("\u{2044}etc\u{2215}passwd", "/etc/passwd"),
            ("a\u{fe54}id", "a;id"),
            // Signs that nobody sees
            ("sel\u{200b}ect", "select"),
            ("scr\u{ad}ipt \u{4f60}", "script \u{4f60}"),
            ("java&Tab;script", "javascript"),
            (r#"uni\",\"on"#, "union"),
        ] {
            assert_eq!(text(hidden).as_deref(), Some(plain), "{hidden}");
        }
        assert_eq!(of_disguise(b"..\xc0\xafetc \xe4").as_deref(), Some(&b"../etc \xe4"[..]));
        for other in [
            "",
            "union",
            "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}",
            "\u{4f60}\u{597d}",
            "caf\u{e9}",
            r#"{\"a\":\"b\",\"c\":1}"#,
            "a & b",
        ] {
            assert_eq!(text(other), None, "{other}");
        }
    }

    #[test]
    fn takes_the_texts_out_of_a_document() {
        let texts = |s: &str| of_document(s.as_bytes()).iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>();
        assert_eq!(texts("<?xml version=\"1.0\"?><a><b>1 or 2</b><c>d</c></a>"), ["1 or 2", "d"]);
        assert_eq!(texts("a:1:{s:2:\"id\";s:5:\"a\";'b\";}"), ["id", "a\";'b"]);
        for none in ["", "<a>b</a>", "s:3:\"ab\"", "css:5:\"a", "s:\"a\"", "s:99999999:\"a\""] {
            assert_eq!(texts(none), [""; 0], "{none}");
        }
    }

    #[test]
    fn takes_the_texts_out_of_what_is_almost_json() {
        let texts = |s: &str| of_loose(s.as_bytes()).iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>();
        assert_eq!(texts(" {id:'1\\' or 1=1', \"a\": \"b\\n'\",} "), ["1' or 1=1", "a", "b\n'"]);
        for none in ["", "it's a 'b'", "{", "{a:1}", "{'a", "['\\'"] {
            assert_eq!(texts(none), [""; 0], "{none}");
        }
    }

    #[test]
    fn takes_the_texts_out_of_json() {
        let texts: Vec<_> = of_json(br#" {"a": ["x\ny", -5.1e3, null, {"b\"": "\u0027 or 1=1"}, {}, []]} "#)
            .unwrap()
            .iter()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .collect();
        assert_eq!(texts, ["a", "x\ny", "b\"", "' or 1=1"]);
        // Programs that count write one value in each line, and a name with a $ is a condition.
        let more: Vec<_> =
            of_json(b"{\"a\":1}\n{\"$ne\":\"$eq\"}").unwrap().iter().map(|t| String::from_utf8_lossy(t).into_owned()).collect();
        assert_eq!(more, ["a", "\"$ne\":", "$eq"]);
        // What stands between the texts is no JSON, so an application would read it in another way.
        for text in [
            r#"{"a"#,
            r#""a""#,
            r#"{"a": 1; id}"#,
            r#"{"a": "b" or 1=1}"#,
            r#"{"a": 1}, {"b": 2}"#,
            r#"["a" "b"]"#,
            r#"{'a': 1}"#,
            r#"["a",]"#,
            r#"[<script>]"#,
            "[]]",
        ] {
            assert_eq!(of_json(text.as_bytes()), None, "{text}");
        }
        let deep = |close: usize| of_json(&[&br#"{"a":["#.repeat(100_000)[..], &b"]}".repeat(close)].concat()).map(|texts| texts.len());
        assert_eq!((deep(100_000), deep(99_999), deep(100_001)), (Some(100_000), None, None));
    }
}
