//! The transformation functions of the ModSecurity rule language, byte for byte.
use crate::bytes::ByteSet;
use std::{array, sync::LazyLock};

const SPACE: ByteSet = ByteSet::of(b" \t\n\x0b\x0c\r");
const NBSP: u8 = 0xa0;

macro_rules! transforms {
    ($($variant:ident $($name:literal)|+),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Transform { $($variant),* }

        impl Transform {
            pub fn parse(name: &str) -> Option<Self> {
                $(if $(name.eq_ignore_ascii_case($name))||+ { return Some(Self::$variant); })*
                None
            }
        }
    };
}

transforms! {
    Base64Decode "base64Decode",
    Base64DecodeExt "base64DecodeExt",
    Base64Encode "base64Encode",
    CmdLine "cmdLine" | "cmd_line",
    PhpArgsNames "phpArgsNames",
    CompressWhitespace "compressWhitespace",
    CssDecode "cssDecode",
    EscapeSeqDecode "escapeSeqDecode",
    HexDecode "hexDecode",
    HexEncode "hexEncode",
    HtmlEntityDecode "htmlEntityDecode",
    JsDecode "jsDecode",
    Length "length",
    Lowercase "lowercase",
    Md5 "md5",
    NormalizePath "normalizePath" | "normalisePath",
    NormalizePathWin "normalizePathWin" | "normalisePathWin",
    ParityEven7bit "parityEven7bit",
    ParityOdd7bit "parityOdd7bit",
    ParityZero7bit "parityZero7bit",
    RemoveComments "removeComments",
    RemoveCommentsChar "removeCommentsChar",
    RemoveNulls "removeNulls",
    RemoveWhitespace "removeWhitespace",
    ReplaceComments "replaceComments",
    ReplaceNulls "replaceNulls",
    Sha1 "sha1",
    SqlHexDecode "sqlHexDecode",
    Trim "trim",
    TrimLeft "trimLeft",
    TrimRight "trimRight",
    Uppercase "uppercase",
    UrlDecode "urlDecode",
    UrlDecodeUni "urlDecodeUni",
    UrlEncode "urlEncode",
    Utf8ToUnicode "utf8toUnicode",
}

/// Best-fit bytes for code points above ASCII, from a `SecUnicodeMapFile`.
pub struct UnicodeMap(Box<[i16; 65536]>);

impl UnicodeMap {
    /// Reads the section of one code page. Lines look like `20127 (US-ASCII)` followed by `00a0:20 00a1:21 ...`.
    pub fn parse(text: &str, code_page: &str) -> Option<Self> {
        let mut map = Box::new([-1i16; 65536]);
        let mut inside = false;
        let mut any = false;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let mut words = line.split_whitespace().peekable();
            if words.peek().is_some_and(|w| !w.contains(':')) {
                inside = words.next() == Some(code_page);
                if !words.peek().is_some_and(|w| w.contains(':')) {
                    continue;
                }
            }
            if !inside {
                continue;
            }
            for pair in words {
                let (code, byte) = pair.split_once(':')?;
                map[usize::from(u16::from_str_radix(code, 16).ok()?)] = i16::from(u8::from_str_radix(byte, 16).ok()?);
                any = true;
            }
        }
        any.then_some(Self(map))
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// ModSecurity's `hexDecode` takes every letter for a digit and never refuses one.
fn loose_digit(b: u8) -> u8 {
    if b >= b'A' { (b & 0xdf).wrapping_sub(b'A').wrapping_add(10) } else { b.wrapping_sub(b'0') }
}

/// The byte written as two hex digits at `i`.
fn hex2(s: &[u8], i: usize) -> Option<u8> {
    Some(hex(*s.get(i)?)? << 4 | hex(*s.get(i + 1)?)?)
}

/// The low byte of four hex digits at `i`. Full-width forms (ff01 to ff5e) become their ASCII twins.
fn hex4(s: &[u8], i: usize) -> Option<(u16, u8)> {
    let (hi, lo) = (hex2(s, i)?, hex2(s, i + 2)?);
    let byte = if hi == 0xff && lo > 0 && lo < 0x5f { lo + 0x20 } else { lo };
    Some((u16::from(hi) << 8 | u16::from(lo), byte))
}

fn is_space(b: u8) -> bool {
    SPACE.has(b)
}

impl Transform {
    /// Bytes this transformation needs to see before it can change anything. `None`: it changes any value.
    pub fn touches(self) -> Option<ByteSet> {
        use Transform::*;
        Some(match self {
            Lowercase => ByteSet::EMPTY.with(b'A', b'Z'),
            Uppercase => ByteSet::EMPTY.with(b'a', b'z'),
            UrlDecode | UrlDecodeUni => ByteSet::of(b"%+"),
            HtmlEntityDecode => ByteSet::of(b"&"),
            JsDecode | CssDecode | EscapeSeqDecode => ByteSet::of(b"\\"),
            RemoveNulls | ReplaceNulls => ByteSet::of(b"\0"),
            RemoveWhitespace | CompressWhitespace | Trim | TrimLeft | TrimRight => SPACE.with(NBSP, NBSP),
            ReplaceComments => ByteSet::of(b"*"),
            RemoveCommentsChar | RemoveComments => ByteSet::of(b"*-#"),
            NormalizePath => ByteSet::of(b"/."),
            NormalizePathWin => ByteSet::of(b"/.\\"),
            PhpArgsNames => ByteSet::of(b". ["),
            CmdLine => ByteSet::of(b"\"'\\^ ,;\t\r\n/(").with(b'A', b'Z'),
            ParityZero7bit => ByteSet::EMPTY.with(0x80, 0xff),
            Utf8ToUnicode => ByteSet::of(b"\0").with(0x80, 0xff),
            SqlHexDecode => ByteSet::of(b"xX"),
            Base64Decode | Base64DecodeExt | Base64Encode | HexDecode | HexEncode | Length | Md5 | ParityEven7bit | ParityOdd7bit
            | Sha1 | UrlEncode => return None,
        })
    }

    pub fn apply(self, s: &[u8], out: &mut Vec<u8>, unicode: Option<&UnicodeMap>) {
        use Transform::*;
        out.clear();
        match self {
            Base64Decode => base64_decode(s, false, out),
            Base64DecodeExt => base64_decode(s, true, out),
            Base64Encode => base64_encode(s, out),
            PhpArgsNames => php_args_names(s, out),
            CmdLine => cmd_line(s, out),
            CompressWhitespace => {
                let mut inside = false;
                for &b in s {
                    let space = is_space(b) || b == NBSP;
                    if !(space && inside) {
                        out.push(if space { b' ' } else { b });
                    }
                    inside = space;
                }
            }
            CssDecode => css_decode(s, out),
            EscapeSeqDecode => escape_seq_decode(s, out),
            HexDecode => out.extend(s.chunks_exact(2).map(|d| loose_digit(d[0]) << 4 | loose_digit(d[1]))),
            HexEncode => to_hex(s, out),
            HtmlEntityDecode => html_entity_decode(s, out),
            JsDecode => js_decode(s, out),
            Length => out.extend_from_slice(s.len().to_string().as_bytes()),
            Lowercase => out.extend(s.iter().map(u8::to_ascii_lowercase)),
            Uppercase => out.extend(s.iter().map(u8::to_ascii_uppercase)),
            Md5 => out.extend_from_slice(&md5(s)),
            Sha1 => out.extend_from_slice(&sha1(s)),
            NormalizePath => normalize_path(s, false, out),
            NormalizePathWin => normalize_path(s, true, out),
            ParityEven7bit => out.extend(s.iter().map(|b| b & 0x7f | ((b & 0x7f).count_ones() as u8 & 1) << 7)),
            ParityOdd7bit => out.extend(s.iter().map(|b| b & 0x7f | (!(b & 0x7f).count_ones() as u8 & 1) << 7)),
            ParityZero7bit => out.extend(s.iter().map(|b| b & 0x7f)),
            RemoveComments => remove_comments(s, out),
            RemoveCommentsChar => remove_comments_char(s, out),
            RemoveNulls => out.extend(s.iter().filter(|b| **b != 0)),
            ReplaceNulls => out.extend(s.iter().map(|&b| if b == 0 { b' ' } else { b })),
            RemoveWhitespace => out.extend(s.iter().filter(|b| !is_space(**b) && **b != NBSP)),
            ReplaceComments => replace_comments(s, out),
            SqlHexDecode => sql_hex_decode(s, out),
            Trim | TrimLeft | TrimRight => {
                let start = if self == TrimRight { 0 } else { s.iter().position(|b| !is_space(*b)).unwrap_or(s.len()) };
                let end = if self == TrimLeft { s.len() } else { s.iter().rposition(|b| !is_space(*b)).map_or(start, |i| i + 1) };
                out.extend_from_slice(&s[start..end.max(start)]);
            }
            UrlDecode => url_decode(s, out),
            UrlDecodeUni => url_decode_uni(s, out, unicode),
            UrlEncode => {
                for &b in s {
                    match b {
                        b' ' => out.push(b'+'),
                        b'*' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => out.push(b),
                        _ => {
                            out.push(b'%');
                            to_hex(&[b], out);
                        }
                    }
                }
            }
            Utf8ToUnicode => utf8_to_unicode(s, out),
        }
    }
}

fn to_hex(s: &[u8], out: &mut Vec<u8>) {
    for b in s {
        out.extend([b >> 4, b & 15].map(|n| b"0123456789abcdef"[usize::from(n)]));
    }
}

/// Decodes `%XX`. Broken escapes stay as they are.
pub fn percent_decode(s: &[u8], out: &mut Vec<u8>) {
    decode(s, out, b'+');
}

/// Decodes `%XX`, and `+` as a space, the way form fields are written.
pub fn url_decode(s: &[u8], out: &mut Vec<u8>) {
    decode(s, out, b' ');
}

fn decode(s: &[u8], out: &mut Vec<u8>, plus: u8) {
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' if let Some(b) = hex2(s, i + 1) => {
                out.push(b);
                i += 3;
            }
            b => {
                out.push(if b == b'+' { plus } else { b });
                i += 1;
            }
        }
    }
}

fn url_decode_uni(s: &[u8], out: &mut Vec<u8>, unicode: Option<&UnicodeMap>) {
    decode_letters(s, out, |code, low, out| {
        let mapped = unicode.map_or(-1, |m| m.0[usize::from(code)]);
        out.push(u8::try_from(mapped).unwrap_or(low));
    });
}

/// The same, but a letter beyond Latin stays what it is. Only its last byte would make signs of every Russian word.
pub fn decode_percent(s: &[u8], out: &mut Vec<u8>) {
    decode_letters(s, out, keep_letter);
}

/// `letter` writes what `%u0041` stands for. It gets the number and its last byte.
fn decode_letters(s: &[u8], out: &mut Vec<u8>, letter: impl Fn(u16, u8, &mut Vec<u8>)) {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            if matches!(s.get(i + 1), Some(b'u' | b'U')) {
                if let Some((code, low)) = hex4(s, i + 2) {
                    letter(code, low, out);
                    i += 6;
                } else {
                    out.extend_from_slice(&s[i..i + 2]);
                    i += 2;
                }
                continue;
            }
            if let Some(b) = hex2(s, i + 1) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if s[i] == b'+' { b' ' } else { s[i] });
        i += 1;
    }
}

fn html_entity_decode(s: &[u8], out: &mut Vec<u8>) {
    let run = |from: usize, ok: fn(&u8) -> bool| from + s[from..].iter().take_while(|b| ok(b)).count();
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'&' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let from = i + 1;
        let end;
        let decoded = if s.get(from) == Some(&b'#') {
            let is_hex = matches!(s.get(from + 1), Some(b'x' | b'X'));
            let (digits, base) = if is_hex { (from + 2, 16) } else { (from + 1, 10) };
            end = run(digits, if is_hex { u8::is_ascii_hexdigit } else { u8::is_ascii_digit });
            let number = s[digits..end]
                .iter()
                .fold(0i64, |n, &d| n.checked_mul(base).and_then(|n| n.checked_add(i64::from(hex(d).unwrap_or(0)))).unwrap_or(i64::MAX));
            (end > digits).then_some((number as u8, end))
        } else {
            end = run(from, u8::is_ascii_alphanumeric);
            named_entity(&s[from..end]).map(|(b, n)| (b, from + n))
        };
        i = if let Some((b, end)) = decoded {
            out.push(b);
            end + usize::from(s.get(end) == Some(&b';'))
        } else {
            out.extend_from_slice(&s[i..end]);
            end
        };
    }
}

/// The names HTML gives to ASCII characters, to the space that does not break and to the soft hyphen.
const ENTITIES: [(&[u8], u8); 44] = [
    // These need no semicolon: `&ltimg` is `<img`.
    (b"amp", b'&'),
    (b"gt", b'>'),
    (b"lt", b'<'),
    (b"nbsp", NBSP),
    (b"quot", b'"'),
    (b"shy", 0xad),
    (b"apos", b'\''),
    (b"ast", b'*'),
    (b"bsol", b'\\'),
    (b"colon", b':'),
    (b"comma", b','),
    (b"commat", b'@'),
    (b"diacriticalgrave", b'`'),
    (b"dollar", b'$'),
    (b"equals", b'='),
    (b"excl", b'!'),
    (b"grave", b'`'),
    (b"hat", b'^'),
    (b"lbrace", b'{'),
    (b"lbrack", b'['),
    (b"lcub", b'{'),
    (b"lowbar", b'_'),
    (b"lpar", b'('),
    (b"lsqb", b'['),
    (b"midast", b'*'),
    (b"newline", b'\n'),
    (b"nonbreakingspace", NBSP),
    (b"num", b'#'),
    (b"percnt", b'%'),
    (b"period", b'.'),
    (b"plus", b'+'),
    (b"quest", b'?'),
    (b"rbrace", b'}'),
    (b"rbrack", b']'),
    (b"rcub", b'}'),
    (b"rpar", b')'),
    (b"rsqb", b']'),
    (b"semi", b';'),
    (b"sol", b'/'),
    (b"tab", b'\t'),
    (b"underbar", b'_'),
    (b"verbar", b'|'),
    (b"vert", b'|'),
    (b"verticalline", b'|'),
];

/// What the name after an `&` stands for, and how much of the name that takes.
fn named_entity(name: &[u8]) -> Option<(u8, usize)> {
    let whole = ENTITIES.iter().find(|(n, _)| name.eq_ignore_ascii_case(n));
    let start = || ENTITIES[..6].iter().find(|(n, _)| name.get(..n.len()).is_some_and(|s| s.eq_ignore_ascii_case(n)));
    whole.or_else(start).map(|(n, b)| (*b, n.len()))
}

/// Up to three octal digits at `i`: the byte and how many digits it took.
fn octal(s: &[u8], i: usize) -> Option<(u8, usize)> {
    let n = s[i.min(s.len())..].iter().take(3).take_while(|b| matches!(b, b'0'..=b'7')).count();
    let digits = &s[i..i + n];
    (n > 0).then(|| (digits.iter().fold(0u32, |v, d| v * 8 + u32::from(d - b'0')) as u8, n))
}

fn js_decode(s: &[u8], out: &mut Vec<u8>) {
    decode_escapes(s, out, |_, low, out| out.push(low));
}

/// The same, but a letter beyond Latin stays what it is, as in `decode_percent`. Newer scripts also write `\u{3c}`.
pub fn decode_script(s: &[u8], out: &mut Vec<u8>) {
    let mut rest = s;
    while let Some(at) = memchr::memmem::find(rest, b"\\u{") {
        let digits = rest[at + 3..].iter().take(7).take_while(|c| c.is_ascii_hexdigit()).count();
        let number = std::str::from_utf8(&rest[at + 3..at + 3 + digits]).ok().and_then(|digits| u32::from_str_radix(digits, 16).ok());
        let letter = number.filter(|_| rest.get(at + 3 + digits) == Some(&b'}')).and_then(char::from_u32);
        let end = if letter.is_some() { at + 4 + digits } else { at + 3 };
        decode_escapes(&rest[..if letter.is_some() { at } else { end }], out, keep_letter);
        out.extend(letter.into_iter().flat_map(|letter| letter.to_string().into_bytes()));
        rest = &rest[end..];
    }
    decode_escapes(rest, out, keep_letter);
}

/// Writes the letter with this number. `low`: its last byte, or the plain letter that looks like a wide one.
fn keep_letter(code: u16, low: u8, out: &mut Vec<u8>) {
    match code {
        0..=0xff | 0xff01..=0xff5e => out.push(low),
        _ => out
            .extend_from_slice(char::from_u32(u32::from(code)).unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut [0; 4]).as_bytes()),
    }
}

/// `letter` writes what `\u0041` stands for. It gets the number and its last byte.
fn decode_escapes(s: &[u8], out: &mut Vec<u8>, letter: impl Fn(u16, u8, &mut Vec<u8>)) {
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let c = s[i + 1];
        if c == b'u'
            && let Some((code, low)) = hex4(s, i + 2)
        {
            letter(code, low, out);
            i += 6;
        } else if c == b'x'
            && let Some(b) = hex2(s, i + 2)
        {
            out.push(b);
            i += 4;
        } else if let Some((mut b, mut n)) = octal(s, i + 1) {
            // Three digits above 377 do not fit a byte, so only two are used.
            if n == 3 && c > b'3' {
                n = 2;
                b = (c - b'0') * 8 + (s[i + 2] - b'0');
            }
            out.push(b);
            i += 1 + n;
        } else {
            out.push(match c {
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 11,
                c => c,
            });
            i += 2;
        }
    }
}

fn css_decode(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= s.len() {
            break;
        }
        let n = s[i..].iter().take(6).take_while(|b| b.is_ascii_hexdigit()).count();
        if n > 0 {
            let digits = &s[i..i + n];
            let mut b = if n == 1 { hex(digits[0]).unwrap_or(0) } else { hex2(digits, n - 2).unwrap_or(0) };
            let full = match n {
                4 => true,
                5 => digits[0] == b'0',
                6 => digits[..2] == *b"00",
                _ => false,
            };
            if full && b > 0 && b < 0x5f && digits[n - 4..n - 2].eq_ignore_ascii_case(b"ff") {
                b += 0x20;
            }
            out.push(b);
            i += n;
            // One whitespace ends the escape. CRLF counts as one.
            if i < s.len() && is_space(s[i]) {
                i += if s[i..].starts_with(b"\r\n") { 2 } else { 1 };
            }
        } else if matches!(s[i], b'\n' | b'\r' | 0x0c) {
            i += if s[i..].starts_with(b"\r\n") { 2 } else { 1 };
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
}

fn escape_seq_decode(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let c = s[i + 1];
        let (b, n) = match c {
            b'a' => (7, 2),
            b'b' => (8, 2),
            b'f' => (12, 2),
            b'n' => (b'\n', 2),
            b'r' => (b'\r', 2),
            b't' => (b'\t', 2),
            b'v' => (11, 2),
            b'x' | b'X' if let Some(b) = hex2(s, i + 2) => (b, 4),
            b'0'..=b'7' => octal(s, i + 1).map_or((c, 2), |(b, n)| (b, 1 + n)),
            c => (c, 2),
        };
        out.push(b);
        i += n;
    }
}

fn php_args_names(mut s: &[u8], out: &mut Vec<u8>) {
    while let Some(rest) = s.strip_prefix(b" ") {
        s = rest;
    }
    let end = s.iter().position(|b| *b == b'[').unwrap_or(s.len());
    if end == 0 {
        return;
    }
    out.extend(s[..end].iter().map(|&b| if matches!(b, b' ' | b'.') { b'_' } else { b }));
    s = &s[end..];
    while let Some(rest) = s.strip_prefix(b"[") {
        let Some(close) = rest.iter().position(|b| *b == b']') else {
            out.push(b'_');
            out.extend_from_slice(rest);
            break;
        };
        out.push(b'[');
        if &rest[..close] != b" " {
            out.extend_from_slice(&rest[..close]);
        }
        out.push(b']');
        s = &rest[close + 1..];
    }
}

fn cmd_line(s: &[u8], out: &mut Vec<u8>) {
    let mut space = false;
    for &b in s {
        match b {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    out.push(b' ');
                    space = true;
                }
            }
            b'/' | b'(' => {
                if space {
                    out.pop();
                }
                space = false;
                out.push(b);
            }
            _ => {
                out.push(b.to_ascii_lowercase());
                space = false;
            }
        }
    }
}

fn replace_comments(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(b"/*") {
            out.push(b' ');
            i = memchr::memmem::find(&s[i + 2..], b"*/").map_or(s.len(), |n| i + 2 + n + 2);
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
}

fn remove_comments(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        let open = if rest.starts_with(b"/*") {
            2
        } else if rest.starts_with(b"<!--") {
            4
        } else if rest.starts_with(b"--") || rest[0] == b'#' {
            // The line feed stays.
            i += memchr::memchr(b'\n', rest).unwrap_or(rest.len());
            continue;
        } else {
            out.push(rest[0]);
            i += 1;
            continue;
        };
        // Either mark ends either kind.
        let close = (open..rest.len()).find(|n| rest[*n..].starts_with(b"*/") || rest[*n..].starts_with(b"-->"));
        let Some(n) = close else {
            out.push(b' ');
            return;
        };
        i += n + if rest[n] == b'*' { 2 } else { 3 };
    }
}

fn remove_comments_char(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        let marks: [&[u8]; 6] = [b"/*", b"*/", b"<!--", b"-->", b"--", b"#"];
        if let Some(m) = marks.iter().find(|m| s[i..].starts_with(m)) {
            i += m.len();
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
}

/// Resolves `.`, `..` and repeated slashes. A relative path keeps the `..` it cannot resolve.
fn normalize_path(s: &[u8], windows: bool, out: &mut Vec<u8>) {
    let slash = |b: u8| b == b'/' || windows && b == b'\\';
    if s.is_empty() {
        return;
    }
    let absolute = slash(s[0]);
    let trailing = slash(s[s.len() - 1]);
    // Where each kept segment starts, so that `..` can drop the last one.
    let mut starts: Vec<usize> = Vec::new();
    if absolute {
        out.push(b'/');
    }
    let base = out.len();
    for segment in s.split(|b| slash(*b)) {
        match segment {
            b"" | b"." => {}
            b".." => {
                let resolvable = starts.last().is_some_and(|&at| out[at..] != *b"../");
                if resolvable {
                    out.truncate(starts.pop().unwrap_or(base));
                } else if !absolute {
                    starts.push(out.len());
                    out.extend_from_slice(b"../");
                }
            }
            _ => {
                starts.push(out.len());
                out.extend_from_slice(segment);
                out.push(b'/');
            }
        }
    }
    if !trailing && out.len() > base {
        out.pop();
    }
}

fn base64_value(b: u8) -> Option<u32> {
    Some(u32::from(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Skips every byte that is not a digit, padding too. The extended form also takes the digits of the URL-safe alphabet.
pub(crate) fn base64_decode(s: &[u8], extended: bool, out: &mut Vec<u8>) {
    let (mut acc, mut n) = (0u32, 0);
    for &b in s {
        let digit = match b {
            b'-' if extended => Some(62),
            b'_' if extended => Some(63),
            b => base64_value(b),
        };
        let Some(v) = digit else { continue };
        acc = acc << 6 | v;
        n += 1;
        if n == 4 {
            out.extend_from_slice(&acc.to_be_bytes()[1..]);
            (acc, n) = (0, 0);
        }
    }
    match n {
        2 => out.push((acc >> 4) as u8),
        3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
        _ => {}
    }
}

fn base64_encode(s: &[u8], out: &mut Vec<u8>) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in s.chunks(3) {
        let v = chunk.iter().fold(0u32, |v, &b| v << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            out.push(if i > chunk.len() { b'=' } else { ALPHABET[(v >> (18 - 6 * i) & 63) as usize] });
        }
    }
}

fn sql_hex_decode(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        let digits = if s[i] == b'0' && matches!(s.get(i + 1), Some(b'x' | b'X')) {
            s[i + 2..].iter().take_while(|b| b.is_ascii_hexdigit()).count()
        } else {
            0
        };
        if digits == 0 {
            out.push(s[i]);
            i += 1;
            continue;
        }
        i += 2;
        let end = i + digits;
        // An odd number of digits has a zero before the first one.
        if digits % 2 == 1 {
            out.extend(hex(s[i]));
            i += 1;
        }
        while i < end {
            out.extend(hex2(s, i));
            i += 2;
        }
    }
}

/// Writes every multi-byte UTF-8 character as `%uXXXX`, so the next `urlDecodeUni` can map it. Characters that are not
/// complete lose their first byte, and a NUL is only kept at the end.
fn utf8_to_unicode(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let n = match c {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        let tail = s.get(i + 1..i + n).filter(|t| t.iter().all(|b| b & 0xc0 == 0x80));
        let is_too_high = c == 0xf4 && tail.is_some_and(|t| t[0] >= 0x90);
        if n == 1 && (c != 0 || i + 1 == s.len()) || is_too_high {
            out.push(c);
        } else if let Some(tail) = tail.filter(|_| n > 1) {
            let code = tail.iter().fold(u32::from(c) & (0x7f >> n), |v, &b| v << 6 | u32::from(b & 0x3f));
            out.extend_from_slice(format!("%u{code:04x}").as_bytes());
            i += n - 1;
        }
        i += 1;
    }
}

fn sha1(s: &[u8]) -> [u8; 20] {
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut msg = s.to_vec();
    msg.push(0x80);
    msg.resize(msg.len().next_multiple_of(64) + if msg.len() % 64 > 56 { 64 } else { 0 }, 0);
    let end = msg.len();
    msg[end - 8..].copy_from_slice(&(s.len() as u64 * 8).to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (w, b) in w.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, w) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => (b & c | !b & d, 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => (b & c | b & d | c & d, 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*w);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = [0; 20];
    for (o, h) in out.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&h.to_be_bytes());
    }
    out
}

pub fn md5(s: &[u8]) -> [u8; 16] {
    static ADDED: LazyLock<[u32; 64]> = LazyLock::new(|| array::from_fn(|i| (((i + 1) as f64).sin().abs() * 4294967296.0) as u32));
    const SHIFTS: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut msg = s.to_vec();
    msg.push(0x80);
    msg.resize(msg.len().next_multiple_of(64) + if msg.len() % 64 > 56 { 64 } else { 0 }, 0);
    let end = msg.len();
    msg[end - 8..].copy_from_slice(&(s.len() as u64 * 8).to_le_bytes());
    for block in msg.chunks_exact(64) {
        let word = |i: usize| u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => (b & c | !b & d, i),
                1 => (d & b | !d & c, (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(ADDED[i]).wrapping_add(word(g));
            (a, d, c, b) = (d, c, b, b.wrapping_add(t.rotate_left(SHIFTS[i / 16][i % 4])));
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = [0; 16];
    for (o, h) in out.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&h.to_le_bytes());
    }
    out
}
