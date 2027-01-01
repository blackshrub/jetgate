//! Bodies whose type says something else than what they hold, or nothing. Many applications read JSON or a form without a look at the
//! type, so the rules have to see the values in it. Another text is one value. And whatever nobody could take for one of them passes as it
//! is: a picture, a file, a message in Protobuf.
use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub enum Guess<'a> {
    /// One document or several.
    Json(Cow<'a, [u8]>),
    Xml,
    Form,
    Nothing,
}

/// What an application could read out of this. `is_named` says that the request names a type.
pub fn guess(body: &[u8], is_named: bool) -> Guess<'_> {
    let text = in_utf8(body);
    let from = text.iter().position(|byte| !is_blank(*byte)).unwrap_or(text.len());
    match text.get(from) {
        // Some libraries take a broken letter for a question mark and read on.
        Some(b'{' | b'[') => Guess::Json(match text {
            Cow::Borrowed(text) => lossy(&text[from..]),
            Cow::Owned(mut text) => Cow::Owned(text.split_off(from)),
        }),
        Some(b'<') => Guess::Xml,
        _ if is_form(body, is_named) => Guess::Form,
        _ => Guess::Nothing,
    }
}

/// Whether JSON or XML could go on like this, for a program that takes it as loosely as any does. One long file in a hundred begins with such a sign by
/// chance.
pub fn begins_well(body: &[u8]) -> bool {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte >= 0x80 || b"_$.:+-".contains(byte);
    let text = in_utf8(&body[..body.len().min(4096)]);
    let mut rest = text.trim_ascii_start();
    if let [b'<', next, ..] = rest {
        let name = &rest[1..];
        let end = name.iter().position(|byte| !is_name(byte)).unwrap_or(name.len());
        return matches!(next, b'!' | b'?') || end > 0 && matches!(name.get(end), None | Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'));
    }
    while let [bracket @ (b'{' | b'['), inside @ ..] = rest {
        rest = inside.trim_ascii_start();
        // A name with its value, or the first value of several.
        let ends: &[u8] = if *bracket == b'{' { b":=" } else { b",;]" };
        let behind = match rest {
            [] | [b'}' | b']' | b'/' | b'#', ..] => return true,
            [quote @ (b'"' | b'\''), name @ ..] => match memchr::memchr(*quote, name) {
                Some(end) => &name[end + 1..],
                None => return true,
            },
            [b'{' | b'[', ..] if *bracket == b'[' => continue,
            _ => match rest.iter().position(|byte| !is_name(byte) || *byte == b':') {
                Some(0) => return false,
                Some(end) => &rest[end..],
                None => return true,
            },
        };
        return behind.trim_ascii_start().first().is_none_or(|byte| ends.contains(byte));
    }
    false
}

/// Whether this is a text, in the letters of whatever language. Pictures, programs and messages in Protobuf have bytes that no text has.
pub fn is_text(body: &[u8]) -> bool {
    !in_utf8(body).iter().any(is_odd)
}

fn is_odd(byte: &u8) -> bool {
    *byte < b' ' && !matches!(byte, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b) || *byte == 0x7f
}

/// The texts in a body. One sign that no text has must not hide all the others from the rules, so it only ends a text here.
pub fn texts(body: &[u8]) -> Vec<&[u8]> {
    if is_text(body) {
        return vec![body];
    }
    body.utf8_chunks().flat_map(|part| part.valid().as_bytes().split(is_odd)).filter(|text| !text.is_empty()).collect()
}

/// Whether this is a text but for a few signs that no text has, or that are no letters of Unicode.
pub fn is_nearly_text(body: &[u8]) -> bool {
    let mut left = body.len() / 64 + 1;
    body.utf8_chunks().all(|part| {
        let odd = part.valid().bytes().filter(is_odd).count() + usize::from(!part.invalid().is_empty());
        let is_within = odd <= left;
        left = left.saturating_sub(odd);
        is_within
    })
}

/// The parts `name=value` of a body that is no text, between two `&`. Some applications read whatever comes as a form: PHP with `parse_str` and
/// `php://input`, Ruby when no type is named. In a packed file such a part stands by chance ten times in a megabyte, so a value counts only if
/// somebody could have written it.
pub fn form_in_noise(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.split(|byte| *byte == b'&').filter(|part| value_of(part.trim_ascii_start()).is_some_and(holds_text))
}

/// Whether somebody could have written this: it has 16 readable signs one after the other, or is readable for the most part.
pub fn holds_text(value: &[u8]) -> bool {
    let is_readable = |byte: &u8| matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r');
    value.split(|byte| !is_readable(byte)).any(|run| run.len() >= 16)
        || value.iter().filter(|byte| is_readable(byte)).count() * 4 >= value.len() * 3
}

/// Whether a PUT to this address stores a file, as in /files/build.sh. If the name of a program stands in it, the program gets the body. Only
/// the two of Nextcloud store whatever comes.
pub fn names_a_file(path: &[u8]) -> bool {
    const PROGRAMS: [&[u8]; 11] = [b"phtml", b"asp", b"aspx", b"ashx", b"asmx", b"jsp", b"jspx", b"cfm", b"cgi", b"fcgi", b"do"];
    let ending = |name: &[u8]| {
        let ending = &name[name.iter().rposition(|byte| *byte == b'.')? + 1..];
        ((1..=10).contains(&ending.len()) && ending.iter().all(u8::is_ascii_alphanumeric)).then(|| ending.to_ascii_lowercase())
    };
    let is_program = |name: &[u8]| {
        let name = name.split(|byte| *byte == b';').next().unwrap_or(name);
        ending(name).is_some_and(|ending| ending.starts_with(b"php") || PROGRAMS.contains(&&ending[..]))
    };
    let names = || path.split(|byte| *byte == b'/');
    if names().any(|name| name == b"remote.php" || name == b"public.php") {
        return true;
    }
    // Behind a semicolon stand values of the name in front of it, and not its ending.
    let last = names().next_back().unwrap_or_default();
    !last.contains(&b';') && ending(last).is_some() && !names().any(is_program)
}

/// The texts in a call of GWT, `7|0|2|https://example.com/|add|1|2|`. The third number says how many there are, and only numbers and short signs may
/// follow. Nothing: it is none.
pub fn texts_of_gwt(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut parts = body.trim_ascii().strip_suffix(b"|")?.split(|byte| *byte == b'|');
    let mut number = || {
        std::str::from_utf8(parts.next()?)
            .ok()
            .filter(|text| text.len() < 7 && text.bytes().all(|byte| byte.is_ascii_digit()))?
            .parse::<usize>()
            .ok()
    };
    let (version, _, count) = (number()?, number()?, number()?);
    let texts: Vec<Vec<u8>> = parts.by_ref().take(count).map(<[u8]>::to_vec).collect();
    // \! is a line in a text, and a backslash before it is one of its own.
    let plain = |text: Vec<u8>| {
        let mut plain = Vec::with_capacity(text.len());
        let mut rest = &text[..];
        while let Some((byte, more)) = rest.split_first() {
            let taken = match (byte, more.first()) {
                (b'\\', Some(b'!')) => {
                    plain.push(b'|');
                    1
                }
                (b'\\', Some(next)) => {
                    plain.extend([b'\\', *next]);
                    1
                }
                _ => {
                    plain.push(*byte);
                    0
                }
            };
            rest = &more[taken..];
        }
        plain
    };
    let is_sign = |part: &[u8]| part.len() <= 24 && part.iter().all(|byte| byte.is_ascii_alphanumeric() || b"$_.+-".contains(byte));
    ((5..10).contains(&version) && texts.len() == count && parts.all(is_sign)).then(|| texts.into_iter().map(plain).collect())
}

/// The sign between the documents of a sequence (RFC 7464) counts as well.
pub fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x1e)
}

/// Libraries find out by themselves in which of the ways of Unicode JSON is written.
pub fn in_utf8(body: &[u8]) -> Cow<'_, [u8]> {
    let starts = |byte: u8| matches!(byte, b'{' | b'[' | b'<' | b' ' | b'\t' | b'\r' | b'\n');
    let (size, is_big, skip) = match *body {
        [0xef, 0xbb, 0xbf, ..] => return Cow::Borrowed(&body[3..]),
        [0xff, 0xfe, 0, 0, ..] => (4, false, 4),
        [0, 0, 0xfe, 0xff, ..] => (4, true, 4),
        [0xff, 0xfe, ..] => (2, false, 2),
        [0xfe, 0xff, ..] => (2, true, 2),
        [first, 0, 0, 0, ..] if starts(first) => (4, false, 0),
        [0, 0, 0, first, ..] if starts(first) => (4, true, 0),
        [first, 0, ..] if starts(first) => (2, false, 0),
        [0, first, ..] if starts(first) => (2, true, 0),
        _ => return Cow::Borrowed(body),
    };
    let number = |unit: &[u8]| {
        let add = |sum: u32, byte: &u8| sum << 8 | u32::from(*byte);
        if is_big { unit.iter().fold(0, add) } else { unit.iter().rev().fold(0, add) }
    };
    let units = body[skip..].chunks_exact(size).map(number);
    let text: String = if size == 4 {
        units.map(|unit| char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
    } else {
        char::decode_utf16(units.map(|unit| unit as u16)).map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
    };
    Cow::Owned(text.into_bytes())
}

/// The text of an answer with its letters where ASCII has them. Some applications let a client choose how the answer is written. In UTF-16 and UTF-32
/// the letters of ASCII have zeros beside them, and no other text has any.
pub fn in_ascii(text: &[u8]) -> Cow<'_, [u8]> {
    if memchr::memchr(0, text).is_some() {
        return text.iter().copied().filter(|&byte| byte != 0).collect::<Vec<_>>().into();
    }
    // The blank of EBCDIC is the sign for "at" in ASCII, and its letters are no UTF-8.
    let is_on_mainframes = || str::from_utf8(text).is_err_and(|e| e.error_len().is_some()) && text.contains(&0x40);
    if memchr::memchr(b' ', text).is_none() && is_on_mainframes() {
        return text.iter().map(|&byte| of_mainframe(byte)).collect::<Vec<_>>().into();
    }
    text.into()
}

/// A sign of EBCDIC in ASCII, as far as all its versions agree on it.
fn of_mainframe(byte: u8) -> u8 {
    const SIGNS: [(u8, &[u8]); 16] = [
        (0x05, b"\t"),
        (0x15, b"\n"),
        (0x25, b"\n"),
        (0x40, b" "),
        (0x4b, b".<(+"),
        (0x50, b"&"),
        (0x5b, b"$*);"),
        (0x60, b"-/"),
        (0x6b, b",%_>?"),
        (0x7a, b":#@'=\""),
        (0x81, b"abcdefghi"),
        (0x91, b"jklmnopqr"),
        (0xa2, b"stuvwxyz"),
        (0xc1, b"ABCDEFGHI"),
        (0xd1, b"JKLMNOPQR"),
        (0xe2, b"STUVWXYZ"),
    ];
    match byte {
        0xf0..=0xf9 => byte - 0xc0,
        _ => SIGNS.iter().find_map(|(first, signs)| signs.get(usize::from(byte.checked_sub(*first)?)).copied()).unwrap_or(b'.'),
    }
}

fn lossy(body: &[u8]) -> Cow<'_, [u8]> {
    match String::from_utf8_lossy(body) {
        Cow::Borrowed(_) => Cow::Borrowed(body),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

/// Whether this is `name=value&…`. Some frameworks take a body without a type for a form. If there is a type, the text has to be written
/// like a form to its end, or every file with settings would be one.
fn is_form(body: &[u8], is_named: bool) -> bool {
    value_of(body).is_some() && (!is_named || !body.iter().any(|byte| *byte <= b' ' || *byte >= 0x7f))
}

/// What stands behind `name=`.
fn value_of(part: &[u8]) -> Option<&[u8]> {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"_-.[]%+$".contains(byte);
    let end = part.iter().take(256).position(|byte| !is_name(byte)).filter(|end| *end > 0)?;
    part[end..].strip_prefix(b"=")
}

/// From this length on, letters and digits without a break are a file in base64.
const RUN: usize = 4096;
/// So much of it the rules read: what kind of file it is stands at the beginning.
const KEPT: usize = 1024;
/// One letter of 64 is a slash in base64. With more than one of so many this is something else, or a file that is mostly empty.
const SLASHES: usize = 16;

/// The text with the files in it cut short. A picture within JSON has megabytes in which no rule of OWASP could find anything.
pub fn without_files(text: &[u8]) -> Cow<'_, [u8]> {
    match without_word(text) {
        Cow::Borrowed(text) => cut(text),
        Cow::Owned(text) => Cow::Owned(cut(&text).into_owned()),
    }
}

/// Leaves out the words `data:` and `;base64` before a picture, a sound or a document in base64. Rules refuse every address of this kind,
/// because PHP runs a program in it, a browser a page, and a shell the command `base64`. None of that is in such a file, and if there is a
/// program, the words stay. So does everything else between them.
fn without_word(text: &[u8]) -> Cow<'_, [u8]> {
    const WORD: &[u8] = b"data:";
    const CODE: &[u8] = b";base64";
    let mut rest = Vec::new();
    let mut copied = 0;
    for at in memchr::memmem::find_iter(text, WORD) {
        let start = at + WORD.len();
        let kind = &text[start..];
        let Some(end) = memchr::memchr(b',', &kind[..kind.len().min(256)]) else { continue };
        let (kind, file) = (&kind[..end], &kind[end + 1..]);
        let file = &file[..file.iter().position(|byte| !is_base64(*byte)).unwrap_or(file.len())];
        let Some(kind) = kind.strip_suffix(CODE).filter(|kind| is_harmless(kind)) else { continue };
        if !holds_php(file) {
            rest.extend_from_slice(&text[copied..at]);
            rest.extend_from_slice(kind);
            copied = start + end;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    rest.extend_from_slice(&text[copied..]);
    Cow::Owned(rest)
}

/// Whether a browser shows, plays or stores a file of this type, and never runs it.
fn is_harmless(kind: &[u8]) -> bool {
    let name = &kind[..memchr::memchr(b';', kind).unwrap_or(kind.len())];
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"/.+-".contains(byte);
    let starts = [&b"image/"[..], b"audio/", b"video/", b"font/", b"application/vnd.", b"application/x-font"];
    let names = [&b"application/pdf"[..], b"application/octet-stream", b"application/zip", b"application/gzip", b"application/msword"];
    name.iter().all(is_name)
        && !name.ends_with(b"xml")
        && !name.ends_with(b"html")
        && (names.contains(&name) || starts.iter().any(|start| name.starts_with(start)))
}

/// `<?php` in base64, for each of the three places in a group where it may begin, and `<?=` where a file begins with it.
fn holds_php(file: &[u8]) -> bool {
    file.starts_with(b"PD89") || NEEDLES.iter().any(|needle| memchr::memmem::find(file, needle).is_some())
}

fn cut(text: &[u8]) -> Cow<'_, [u8]> {
    let mut short = Vec::new();
    // What has been copied, and where the letters began.
    let (mut copied, mut start) = (0, 0);
    while text.len() - start >= RUN {
        // From the back, because most texts have a blank soon.
        let run = &text[start..start + RUN];
        if let Some(last) = run.iter().rposition(|byte| !is_base64(*byte)) {
            start += last + 1;
            continue;
        }
        let end = text[start + RUN..].iter().position(|byte| !is_base64(*byte)).map_or(text.len(), |more| start + RUN + more);
        // Thousands of slashes before the name of a file are still that file.
        let slashes = text[start..end].iter().filter(|byte| **byte == b'/').count();
        if slashes > (end - start) / SLASHES {
            start = end;
            continue;
        }
        short.extend_from_slice(&text[copied..start + KEPT]);
        (copied, start) = (end, end);
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    short.extend_from_slice(&text[copied..]);
    Cow::Owned(short)
}

const NEEDLES: [&[u8]; 3] = [b"PD9waH", b"w/cGhw", b"8P3Boc"];

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// The parts of a body of several, such as `multipart/related`, each with its head. Read more loosely than a form of a browser: whatever
/// some library could take for a part is one.
pub fn parts<'a>(content_type: &[u8], body: &'a [u8]) -> Vec<(&'a [u8], &'a [u8])> {
    let Some(boundary) = parameter(content_type, b"boundary").filter(|boundary| !boundary.is_empty()) else { return Vec::new() };
    let delimiter = [b"--", boundary].concat();
    let places: Vec<usize> = memchr::memmem::find_iter(body, &delimiter).collect();
    let ends = places.iter().skip(1).copied().chain([body.len()]);
    let pieces = places.iter().zip(ends).map(|(from, to)| &body[from + delimiter.len()..to]);
    pieces.filter(|piece| !piece.starts_with(b"--")).map(split_head).collect()
}

/// The body with its parts, for somebody who takes all of it for one form. The heads of the parts, and those of requests in them, are lines that
/// belong there and none that a value adds. So blanks take the place of their ends.
pub fn with_heads_in_line(body: &[u8], parts: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut all = body.to_vec();
    let place = |text: &[u8]| text.as_ptr() as usize - body.as_ptr() as usize;
    for (head, content) in parts {
        // The empty line behind a head ends it.
        let (inner, rest) = split_head(content);
        all[place(head)..place(rest)].iter_mut().filter(|c| matches!(c, b'\r' | b'\n')).for_each(|c| *c = b' ');
        // In `GET /files?fields=id HTTP/1.1` the last value is `id`.
        let line = inner.split(|c| matches!(c, b'\r' | b'\n')).next().unwrap_or_default();
        if let Some(at) = line.len().checked_sub(b" HTTP/1.1".len()).filter(|at| line[*at..].starts_with(b" HTTP/")) {
            all[place(line) + at] = b'&';
        }
    }
    all
}

/// What stands before the first empty line, and what behind it.
pub fn split_head(text: &[u8]) -> (&[u8], &[u8]) {
    let ends = [&b"\r\n\r\n"[..], b"\n\n"].into_iter().filter_map(|end| Some((memchr::memmem::find(text, end)?, end.len())));
    match ends.min() {
        Some((at, length)) => (&text[..at], &text[at + length..]),
        None => (&text[..0], text),
    }
}

/// The value of `name=value` in a line such as `Content-Disposition`.
pub fn parameter<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let is_here = |at: &usize| {
        let before = at.checked_sub(1).is_none_or(|before| matches!(line[before], b';' | b' ' | b'\t' | b'\n'));
        before && line[*at..].get(..name.len()).is_some_and(|found| found.eq_ignore_ascii_case(name))
    };
    let mut places = (0..line.len()).filter(is_here);
    let value = places.find_map(|at| line[at + name.len()..].trim_ascii_start().strip_prefix(b"="))?.trim_ascii_start();
    Some(match value.strip_prefix(b"\"") {
        Some(quoted) => &quoted[..memchr::memchr(b'"', quoted).unwrap_or(quoted.len())],
        None => &value[..value.iter().position(|byte| *byte == b';' || is_blank(*byte)).unwrap_or(value.len())],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_read_in_every_encoding_that_a_client_can_choose() {
        let text = "You have an error in your SQL syntax; near '1' at line 20 (a*b), <B>x=3</B>";
        let wide = |unit: fn(u32) -> Vec<u8>| text.chars().flat_map(|letter| unit(letter.into())).collect::<Vec<_>>();
        let forms = [
            wide(|unit| (unit as u16).to_le_bytes().into()),
            wide(|unit| (unit as u16).to_be_bytes().into()),
            wide(|unit| unit.to_le_bytes().into()),
            wide(|unit| unit.to_be_bytes().into()),
        ];
        for form in &forms {
            assert_eq!(String::from_utf8_lossy(&in_ascii(form)), text);
        }
        // The same words as a program in Java writes them in IBM037.
        let words = b"\xe8\x96\xa4\x40\x88\x81\xa5\x85\x40\x81\x95\x40\x85\x99\x99\x96\x99\x7a\x40\x4d\xf1\x5d\x25\x4c\x81\x6e\x7d\x5e";
        assert_eq!(String::from_utf8_lossy(&in_ascii(words)), "You have an error: (1)\n<a>';");
        for same in ["", "ann@example.org", "Größe: 5 m²", "价格@店", "{\"a\":1}"] {
            assert!(matches!(in_ascii(same.as_bytes()), Cow::Borrowed(text) if text == same.as_bytes()), "{same}");
        }
        // Cut in the middle of a letter.
        assert!(matches!(in_ascii(&"a@é".as_bytes()[..3]), Cow::Borrowed(_)));
    }

    #[test]
    fn a_put_to_the_name_of_a_file_stores_it() {
        for path in ["/files/build.sh", "/a.txt", "/repo/shop-1.4.tgz", "/remote.php/dav/files/ann/Makefile", "/v1.2/notes.md"] {
            assert!(names_a_file(path.as_bytes()), "{path}");
        }
        for path in "/ /notes /v1.2/notes /notes/ /import.php /import.PHP7/x.txt /note;x.txt /a.jsp;v=1/x.txt /x.".split(' ') {
            assert!(!names_a_file(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn a_call_of_gwt_says_how_many_texts_it_has() {
        let texts = |body: &str| {
            texts_of_gwt(body.as_bytes())
                .map(|texts| texts.iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>())
        };
        assert_eq!(
            texts("7|0|2|https://example.com/|a\\!b \\\\\\u0041|1|-2.5|Abc$_|\n").unwrap(),
            ["https://example.com/", "a|b \\\\\\u0041"]
        );
        for none in ["", "7|0|1|id|;id|", "7|0|3|a|b|", "7|0|1|id", "id|0|1|a|1|", "7|0|1|a|1|2 3|", "70|0|1|a|1|", "7|0|99999999|a|"] {
            assert_eq!(texts(none), None, "{none}");
        }
    }

    #[test]
    fn a_long_file_is_no_document_because_of_its_first_byte() {
        for text in [
            "{\"a\": 1",
            "{ }",
            "{'a\u{1}b':1}",
            "{a=1}",
            "{ // a",
            "[1, 2]",
            "[{\"a\":[\"b\"]}]",
            "[[[true]",
            "[\"a\"]",
            "<a>",
            "<?xml version",
            "<!--",
            "<a:b c",
            "{\"a",
            "[ ",
            " <a/>",
        ] {
            assert!(begins_well(text.as_bytes()), "{text}");
        }
        for body in [&b"{\x01\x02"[..], b"<\x80^", b"<<", b"[\x02", b"{\"a\"\x02", b"[ab\x03", b"{a b", b"<a\x01", b"{{"] {
            assert!(!begins_well(body), "{body:?}");
        }
    }

    #[test]
    fn a_text_has_no_bytes_of_a_file() {
        assert!(is_text("Žluťoučký kůň\r\n\t; ls".as_bytes()) && is_text(b"caf\xe9") && is_text(b"\xff\xfea\0b\0"));
        assert!(!is_text(b"\x0a\x05hello\x12\x01") && !is_text(b"PK\x03\x04") && !is_text(b"a\0"));
    }

    #[test]
    fn finds_json_whatever_stands_in_front_and_however_it_is_written() {
        let text = r#" {"a":"é"}"#;
        let wide = |units: Vec<Vec<u8>>| units.concat();
        let little16 = wide(text.encode_utf16().map(|unit| unit.to_le_bytes().to_vec()).collect());
        let big16 = wide(text.encode_utf16().map(|unit| unit.to_be_bytes().to_vec()).collect());
        let little32 = wide(text.chars().map(|one| (one as u32).to_le_bytes().to_vec()).collect());
        let big32 = wide(text.chars().map(|one| (one as u32).to_be_bytes().to_vec()).collect());
        let marked = [
            [&b"\xef\xbb\xbf"[..], text.as_bytes()].concat(),
            [&b"\xff\xfe"[..], &little16].concat(),
            [&b"\xfe\xff"[..], &big16].concat(),
            [&b"\xff\xfe\0\0"[..], &little32].concat(),
            [&b"\0\0\xfe\xff"[..], &big32].concat(),
        ];
        for body in [text.as_bytes().to_vec(), little16, big16, little32, big32].iter().chain(&marked) {
            assert_eq!(guess(body, true), Guess::Json(Cow::Borrowed(text.trim_start().as_bytes())), "{}", body.escape_ascii());
        }
        assert!(matches!(guess(b"\x1e{\"a\":1}\n\x1e{\"a\":2}", true), Guess::Json(_)));
        assert_eq!(guess(b"{\"a\":\"\xff\"}", true), Guess::Json("{\"a\":\"\u{fffd}\"}".as_bytes().into()));
        assert_eq!(guess(b"  <a/>", true), Guess::Xml);
    }

    #[test]
    fn a_file_is_not_a_form() {
        assert_eq!(guess(b"id=1%20union&b=2", true), Guess::Form);
        assert_eq!(guess(b"id=1 union select", false), Guess::Form);
        for other in
            [&b"PATH=/usr/bin\nHOME=/root\n"[..], b"id=1 or 2", b"=", b"", b"a", b"\x89PNG\r\n\x1a\n", b"Dear Ann,\nx=1", b"id=\xff"]
        {
            assert_eq!(guess(other, true), Guess::Nothing, "{}", other.escape_ascii());
        }
    }

    #[test]
    fn a_file_in_a_text_is_cut_short() {
        let file = "QUJD".repeat(3000);
        assert_eq!(&without_files(file.as_bytes())[..], &file.as_bytes()[..KEPT]);
        let text = format!("![a picture](data:image/png;base64,{file}) and <b>text</b> {file}");
        let want = format!("![a picture](image/png,{0}) and <b>text</b> {0}", &file[..KEPT]);
        assert_eq!(String::from_utf8_lossy(&without_files(text.as_bytes())), want);
        for whole in ["word ".repeat(5000), "a".repeat(RUN - 1), format!("{} {}", "a".repeat(RUN - 1), "b".repeat(RUN - 1)), String::new()]
        {
            assert!(matches!(without_files(whole.as_bytes()), Cow::Borrowed(same) if same == whole.as_bytes()));
        }
    }

    #[test]
    fn a_picture_loses_the_word_that_rules_refuse() {
        let seen = |text: &str| String::from_utf8_lossy(&without_files(text.as_bytes())).into_owned();
        assert_eq!(seen("data:image/png;base64,iVBORw0KGgo="), "image/png,iVBORw0KGgo=");
        assert_eq!(seen("a data:audio/ogg;codecs=opus;base64,T2dn b"), "a audio/ogg;codecs=opus,T2dn b");
        // Programs, pages, drawings with programs, and whatever is not base64.
        for same in [
            "data:text/html;base64,PHNjcmlwdD4=",
            "data:image/svg+xml;base64,PHN2Zz4=",
            "data:,x",
            "data:image/png,<script>",
            "data:image/png;base64,R0lGODlhPD9waHAgcGhwaW5mbygpOz8+",
            "data:image/png;base64,R0lGODlhIDw/cGhwIHBocGluZm8oKTs/Pg==",
            "data:image/png;base64,R0lGODlhICA8P3BocCBwaHBpbmZvKCk7Pz4=",
            "data:text/plain;base64,PD89YA==",
            "data: more than one word",
        ] {
            assert_eq!(seen(same), same);
        }
    }

    #[test]
    fn finds_the_parts() {
        let body = b"before\r\n--x\r\nContent-Type: application/json\r\n\r\n{\"a\":1}\r\n--x\nContent-Disposition: form-data; name=\"b\"\n\n2\n--x--\r\n";
        let all = parts(b"multipart/related; type=\"application/json\"; Boundary=\"x\"", body);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].1, b"{\"a\":1}\r\n");
        assert_eq!(parameter(all[1].0, b"name"), Some(&b"b"[..]));
        assert_eq!(parameter(b"form-data; filename=\"b\"", b"name"), None);
        assert!(parts(b"multipart/mixed", body).is_empty());
    }
}
