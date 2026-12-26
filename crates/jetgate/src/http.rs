//! HTTP/1.1 head parsing and rewriting. Strict by default: anything ambiguous is refused.
use std::{mem::MaybeUninit, slice};

const MAX_HEADERS: usize = 100;

pub enum Head<T> {
    Partial,
    Bad,
    Ok(T),
}

/// The name and the value of a header.
pub type Field<'a> = (&'a [u8], &'a [u8]);

/// Room for the headers of a message.
pub struct Fields<'a> {
    items: [MaybeUninit<Field<'a>>; MAX_HEADERS],
    count: usize,
}

impl<'a> Fields<'a> {
    pub fn new() -> Self {
        Self { items: [const { MaybeUninit::uninit() }; MAX_HEADERS], count: 0 }
    }

    fn push(&mut self, field: Field<'a>) -> Option<()> {
        self.items.get_mut(self.count)?.write(field);
        self.count += 1;
        Some(())
    }

    fn all(&self) -> &[Field<'a>] {
        // SAFETY: this many have been written.
        unsafe { slice::from_raw_parts(self.items.as_ptr().cast(), self.count) }
    }
}

/// A request head. Its parts lie in the read buffer.
pub struct Request<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a [u8],
    pub headers: &'a [Field<'a>],
    /// Bytes of the read buffer this request used.
    pub used: usize,
    pub keep_alive: bool,
    pub body: Body,
    /// The client waits for permission before it sends the body.
    pub expects: bool,
    /// What the client wants to speak instead of HTTP.
    pub upgrade: Option<&'a [u8]>,
    lines: Lines<'a>,
}

/// How the end of a body is found.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Body {
    Length(u64),
    Chunked,
    UntilClose,
}

impl Body {
    pub const NONE: Self = Self::Length(0);
}

/// A response head. Its parts lie in the read buffer.
pub struct Response<'a> {
    pub status: u16,
    pub headers: &'a [Field<'a>],
    pub head_len: usize,
    pub body: Body,
    pub reusable: bool,
    /// What is spoken from now on instead of HTTP.
    pub upgrade: Option<&'a [u8]>,
    lines: Lines<'a>,
}

static TOKEN: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = c.is_ascii_alphanumeric()
            || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        i += 1;
    }
    t
};

fn is_control(c: u8) -> bool {
    c < 0x20 && c != b'\t' || c == 0x7f
}

fn is_value(v: &[u8]) -> bool {
    !v.iter().any(|&c| is_control(c))
}

/// The bytes at the start that may be part of a name.
fn token(b: &[u8]) -> &[u8] {
    let mut n = 0;
    while let Some(part) = b[n..].first_chunk() {
        let plain = letters_digits_hyphens(part).trailing_ones() as usize;
        n += plain;
        if plain < 16 {
            break;
        }
    }
    // Nearly always this only sees that the name has ended.
    while b.get(n).is_some_and(|&c| TOKEN[usize::from(c)]) {
        n += 1;
    }
    &b[..n]
}

/// Whether a name is this one, which has only small letters and hyphens.
fn is<const N: usize>(name: &[u8], small: &[u8; N]) -> bool {
    // No other character of a name becomes one of these.
    name.len() == N && name.iter().zip(small).fold(0, |differs, (&c, &s)| differs | (c | 0x20) ^ s) == 0
}

/// Whether this can be sent as a header without breaking the message.
pub fn is_field(name: &[u8], value: &[u8]) -> bool {
    !name.is_empty() && token(name).len() == name.len() && is_value(value)
}

pub fn write_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    [name, b": ", value, b"\r\n"].iter().for_each(|part| out.extend_from_slice(part));
}

/// Finds the control characters. In a head only those are allowed that end a line, so each is the end of one or a mistake.
struct Controls<'a> {
    bytes: &'a [u8],
    /// Where the block starts that was looked at last, and what in it was not returned yet, one bit for each byte.
    block: usize,
    found: u64,
    next: usize,
}

impl Iterator for Controls<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while self.found == 0 {
            let rest = self.bytes.get(self.next..).filter(|rest| !rest.is_empty())?;
            self.found = if let Some(block) = rest.first_chunk() {
                controls(block)
            } else {
                let mut block = [b' '; 64];
                block[..rest.len()].copy_from_slice(rest);
                controls(&block)
            };
            self.block = self.next;
            self.next += 64;
        }
        let at = self.block + self.found.trailing_zeros() as usize;
        self.found &= self.found - 1;
        Some(at)
    }
}

/// One bit for each byte.
#[cfg(target_arch = "x86_64")]
fn letters_digits_hyphens(part: &[u8; 16]) -> u16 {
    use std::arch::x86_64::*;
    // SAFETY: there are 16 bytes to load, and every processor of this kind has these instructions.
    unsafe {
        let c = _mm_loadu_si128(part.as_ptr().cast());
        let up_to = |c, most| _mm_cmpeq_epi8(_mm_min_epu8(c, _mm_set1_epi8(most)), c);
        let letter = up_to(_mm_sub_epi8(_mm_or_si128(c, _mm_set1_epi8(0x20)), _mm_set1_epi8(b'a' as i8)), 25);
        let digit = up_to(_mm_sub_epi8(c, _mm_set1_epi8(b'0' as i8)), 9);
        let hyphen = _mm_cmpeq_epi8(c, _mm_set1_epi8(b'-' as i8));
        _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(letter, digit), hyphen)) as u16
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn letters_digits_hyphens(part: &[u8; 16]) -> u16 {
    part.iter().rev().fold(0, |found, &c| found << 1 | u16::from(c.is_ascii_alphanumeric() || c == b'-'))
}

/// One bit for each byte.
#[cfg(target_arch = "x86_64")]
fn controls(block: &[u8; 64]) -> u64 {
    use std::arch::x86_64::*;
    let mut found = 0;
    for (i, part) in block.chunks_exact(16).enumerate() {
        // SAFETY: there are 16 bytes to load, and every processor of this kind has these instructions.
        let mask = unsafe {
            let c = _mm_loadu_si128(part.as_ptr().cast());
            let low = _mm_cmpeq_epi8(_mm_min_epu8(c, _mm_set1_epi8(0x1f)), c);
            let tab = _mm_cmpeq_epi8(c, _mm_set1_epi8(0x09));
            let delete = _mm_cmpeq_epi8(c, _mm_set1_epi8(0x7f));
            _mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(tab, low), delete))
        };
        found |= u64::from(mask as u32) << (16 * i);
    }
    found
}

#[cfg(not(target_arch = "x86_64"))]
fn controls(block: &[u8; 64]) -> u64 {
    block.iter().rev().fold(0, |found, &c| found << 1 | u64::from(is_control(c)))
}

fn tokens(v: &[u8]) -> impl Iterator<Item = &[u8]> {
    v.split(|&c| c == b',').map(|t| t.trim_ascii()).filter(|t| !t.is_empty())
}

fn hop_by_hop(name: &[u8]) -> bool {
    match name.len() {
        2 => is(name, b"te"),
        // It is answered here.
        6 => is(name, b"expect"),
        7 => is(name, b"upgrade") || is(name, b"trailer"),
        10 => is(name, b"connection") || is(name, b"keep-alive"),
        16 => is(name, b"proxy-connection"),
        17 => is(name, b"transfer-encoding"),
        _ => false,
    }
}

fn number(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 18 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(v.iter().fold(0, |n, &c| n * 10 + u64::from(c - b'0')))
}

/// The lines of a head, and what the headers say about the message.
#[derive(Default)]
struct Lines<'a> {
    first: &'a [u8],
    /// The header lines as they came, without the empty one at the end.
    raw: &'a [u8],
    /// Where in `raw` lines lie that end here, and how many such places there are.
    cuts: [(usize, usize); 4],
    cut: usize,
    /// Not every line has the form in which headers are passed on.
    unusual: bool,
    /// The length of the head.
    used: usize,
    length: Option<u64>,
    chunked: bool,
    close: bool,
    keep: bool,
    hosts: usize,
    expects: bool,
    /// `Connection` asks for another protocol, and `Upgrade` names it.
    wants_upgrade: bool,
    upgrade: Option<&'a [u8]>,
    /// `Connection` names further headers that end here.
    nominated: bool,
}

impl<'a> Lines<'a> {
    fn read(b: &'a [u8], fields: &mut Fields<'a>) -> Head<Self> {
        let mut lines = Self::default();
        let mut controls = Controls { bytes: b, block: 0, found: 0, next: 0 };
        let mut start = 0;
        loop {
            let Some(end) = controls.next() else { return Head::Partial };
            let after = controls.next();
            match after {
                _ if b[end] != b'\r' => return Head::Bad,
                None if end + 1 == b.len() => return Head::Partial,
                Some(after) if after == end + 1 && b[after] == b'\n' => {}
                _ => return Head::Bad,
            }
            let line = &b[start..end];
            if start == 0 {
                (lines.first, lines.used) = (line, end + 2);
            } else if start == end {
                lines.raw = &b[lines.used..start];
                lines.used = end + 2;
                // Both framings at once is how requests are smuggled.
                return if lines.chunked && lines.length.is_some() { Head::Bad } else { Head::Ok(lines) };
            } else if lines.header(line, token(&b[start..]), start - lines.used, fields).is_none() {
                return Head::Bad;
            }
            start = end + 2;
        }
    }

    /// Reads a header line, which starts with this name and at this place among the header lines.
    #[inline(always)]
    fn header(&mut self, line: &'a [u8], name: &'a [u8], at: usize, fields: &mut Fields<'a>) -> Option<()> {
        let mut value = line[name.len()..].strip_prefix(b":").filter(|_| !name.is_empty())?;
        let usual = value.first() == Some(&b' ');
        while let [b' ' | b'\t', rest @ ..] = value {
            value = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = value {
            value = rest;
        }
        self.unusual |= !usual || name.len() + 2 + value.len() != line.len();
        fields.push((name, value))?;
        match name.len() {
            4 if is(name, b"host") => self.hosts += 1,
            14 if is(name, b"content-length") => {
                let length = number(value)?;
                if self.length.is_some_and(|old| old != length) {
                    return None;
                }
                self.length = Some(length);
            }
            _ if hop_by_hop(name) => {
                if let Some(cut) = self.cuts.get_mut(self.cut) {
                    *cut = (at, at + line.len() + 2);
                    self.cut += 1;
                } else {
                    self.unusual = true;
                }
                if is(name, b"connection") {
                    for t in tokens(value) {
                        if t.eq_ignore_ascii_case(b"close") {
                            self.close = true;
                        } else if t.eq_ignore_ascii_case(b"keep-alive") {
                            self.keep = true;
                        } else if t.eq_ignore_ascii_case(b"upgrade") {
                            self.wants_upgrade = true;
                        } else {
                            self.nominated = true;
                        }
                    }
                }
                match name.len() {
                    6 if value.eq_ignore_ascii_case(b"100-continue") => self.expects = true,
                    7 if is(name, b"upgrade") => self.upgrade = Some(value),
                    // Nothing else is needed, and what others read differently is how requests are smuggled.
                    17 if self.chunked || !value.eq_ignore_ascii_case(b"chunked") => return None,
                    17 => self.chunked = true,
                    _ => {}
                }
            }
            _ => {}
        }
        Some(())
    }

    /// Writes the headers that are for the other side too.
    fn write(&self, headers: &[Field], out: &mut Vec<u8>) {
        if !self.unusual && !self.nominated {
            let mut from = 0;
            for &(start, end) in &self.cuts[..self.cut] {
                out.extend_from_slice(&self.raw[from..start]);
                from = end;
            }
            return out.extend_from_slice(&self.raw[from..]);
        }
        let is_nominated = |name: &[u8]| {
            let mut connection = headers.iter().filter(|h| is(h.0, b"connection"));
            connection.any(|h| tokens(h.1).any(|t| t.eq_ignore_ascii_case(name)))
        };
        for (name, value) in headers {
            if !hop_by_hop(name) && !(self.nominated && is_nominated(name)) {
                write_field(name, value, out);
            }
        }
    }
}

/// Reads one request head.
pub fn request<'a>(b: &'a [u8], fields: &'a mut Fields<'a>) -> Head<Request<'a>> {
    let lines = match Lines::read(b, fields) {
        Head::Ok(lines) => lines,
        Head::Partial => return Head::Partial,
        Head::Bad => return Head::Bad,
    };
    let method = token(lines.first);
    let Some((rest, version)) = lines.first[method.len()..].split_last_chunk::<8>() else { return Head::Bad };
    let [b' ', target @ .., b' '] = rest else { return Head::Bad };
    let http11 = version == b"HTTP/1.1";
    let headers = fields.all();
    let Some(target) = path(method, target, headers) else { return Head::Bad };
    if !(http11 || version == b"HTTP/1.0" && !lines.chunked)
        || method.is_empty()
        // The firewall does not look behind a #.
        || !target.iter().all(|&c| c > 0x20 && c < 0x7f && c != b'#')
        || lines.hosts > 1
        || (http11 && lines.hosts == 0)
    {
        return Head::Bad;
    }
    let keep_alive = !lines.close && (http11 || lines.keep);
    let body = if lines.chunked { Body::Chunked } else { Body::Length(lines.length.unwrap_or(0)) };
    let upgrade = lines.upgrade.filter(|_| lines.wants_upgrade && http11);
    let expects = lines.expects && http11;
    Head::Ok(Request { method, target, version, headers, used: lines.used, keep_alive, body, expects, upgrade, lines })
}

/// The path and the query of a target. A proxy can be asked with a whole address, whose host has to be the one in `Host`.
fn path<'a>(method: &[u8], target: &'a [u8], headers: &[Field]) -> Option<&'a [u8]> {
    if target.first() == Some(&b'/') || (target == b"*" && method == b"OPTIONS") {
        return Some(target);
    }
    let after = [&b"http://"[..], b"https://"].iter().find_map(|&start| {
        let (scheme, rest) = target.split_at_checked(start.len())?;
        scheme.eq_ignore_ascii_case(start).then_some(rest)
    })?;
    let (host, path) = after.split_at(after.iter().position(|&c| c == b'/')?);
    headers.iter().any(|h| is(h.0, b"host") && h.1.eq_ignore_ascii_case(host)).then_some(path)
}

impl Request<'_> {
    pub fn is_safe(&self) -> bool {
        matches!(self.method, b"GET" | b"HEAD" | b"OPTIONS")
    }

    /// Writes the request that goes to the application, up to the lines about its body and the empty one at the end.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.clear();
        [self.method, b" ", self.target, b" HTTP/1.1\r\n"].iter().for_each(|part| out.extend_from_slice(part));
        self.lines.write(self.headers, out);
    }
}

/// Reads one response head.
pub fn response<'a>(b: &'a [u8], to_head: bool, fields: &'a mut Fields<'a>) -> Head<Response<'a>> {
    let lines = match Lines::read(b, fields) {
        Head::Ok(lines) => lines,
        Head::Partial => return Head::Partial,
        Head::Bad => return Head::Bad,
    };
    let [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor, b' ', digits @ ..] = lines.first else { return Head::Bad };
    let Some(status) = digits.first_chunk::<3>().and_then(|digits| number(digits)) else { return Head::Bad };
    let body = match lines.length {
        _ if to_head || status < 200 || status == 204 || status == 304 => Body::NONE,
        _ if lines.chunked && *minor == b'1' => Body::Chunked,
        _ if lines.chunked => return Head::Bad,
        Some(n) => Body::Length(n),
        None => Body::UntilClose,
    };
    let reusable = !lines.close && *minor == b'1' && body != Body::UntilClose;
    let upgrade = lines.upgrade.filter(|_| status == 101);
    Head::Ok(Response { status: status as u16, headers: fields.all(), head_len: lines.used, body, reusable, upgrade, lines })
}

impl Response<'_> {
    /// Writes the head that goes to the client, up to the lines about the connection and the empty one at the end.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.clear();
        [b"HTTP/1.1 ", &self.lines.first[9..], b"\r\n"].iter().for_each(|part| out.extend_from_slice(part));
        self.lines.write(self.headers, out);
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Writes the start of an answer without a body.
pub fn write_refusal(status: u16, location: Option<&[u8]>, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\ncontent-length: 0\r\n", reason(status)).as_bytes());
    if let Some(to) = location.filter(|to| is_value(to)) {
        write_field(b"location", to, out);
    }
}

/// Reads a body that comes in chunks.
#[derive(Default)]
pub struct Chunks {
    at: At,
    /// How much of the chunk is still to come.
    left: u64,
    digits: u8,
    /// How long the lines were that say nothing of use.
    extra: u16,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum At {
    #[default]
    Size,
    Extension,
    SizeEnd,
    Content,
    ContentReturn,
    ContentEnd,
    /// The start of a line after the last chunk.
    Line,
    Trailer,
    TrailerEnd,
    LastEnd,
    Done,
}

impl Chunks {
    pub fn is_done(&self) -> bool {
        self.at == At::Done
    }

    /// Moves what these bytes hold of the content to their front. Returns how much that is, and how many of the bytes belong to the
    /// body, or nothing if they break the rules.
    pub fn read(&mut self, bytes: &mut [u8]) -> Option<(usize, usize)> {
        let (mut read, mut kept) = (0, 0);
        while read < bytes.len() && self.at != At::Done {
            if self.at == At::Content {
                let take = self.left.min((bytes.len() - read) as u64) as usize;
                if read > kept {
                    bytes.copy_within(read..read + take, kept);
                }
                (read, kept, self.left) = (read + take, kept + take, self.left - take as u64);
                if self.left == 0 {
                    self.at = At::ContentReturn;
                }
                continue;
            }
            let c = bytes[read];
            read += 1;
            self.at = match (self.at, c) {
                (At::Size, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F') if self.digits < 15 => {
                    self.left = self.left * 16 + u64::from((c as char).to_digit(16)?);
                    self.digits += 1;
                    At::Size
                }
                (At::Size | At::Extension, b'\r') if self.digits > 0 => At::SizeEnd,
                (At::Size, b';' | b' ' | b'\t') if self.digits > 0 => At::Extension,
                (At::Extension, c) if !is_control(c) => self.waste(At::Extension)?,
                (At::SizeEnd, b'\n') => {
                    self.digits = 0;
                    if self.left == 0 { At::Line } else { At::Content }
                }
                (At::ContentReturn, b'\r') => At::ContentEnd,
                (At::ContentEnd, b'\n') => At::Size,
                (At::Line, b'\r') => At::LastEnd,
                (At::Trailer, b'\r') => At::TrailerEnd,
                (At::Line | At::Trailer, c) if !is_control(c) => self.waste(At::Trailer)?,
                (At::TrailerEnd, b'\n') => At::Line,
                (At::LastEnd, b'\n') => At::Done,
                _ => return None,
            };
        }
        Some((kept, read))
    }

    fn waste(&mut self, at: At) -> Option<At> {
        self.extra += 1;
        (self.extra <= 8192).then_some(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(s: &str) -> Option<String> {
        let (mut out, mut fields) = (Vec::new(), Fields::new());
        let Head::Ok(r) = request(s.as_bytes(), &mut fields) else { return None };
        r.write(&mut out);
        Some(String::from_utf8(out).unwrap() + "\r\n")
    }

    #[test]
    fn strips_hop_by_hop_and_nominated_headers() {
        let out = req("GET /a?b=1 HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, X-Secret\r\nX-Secret: 1\r\nAccept: */*\r\n\r\n");
        assert_eq!(out.unwrap(), "GET /a?b=1 HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n");
    }

    #[test]
    fn writes_headers_in_one_form() {
        let out = req("GET / HTTP/1.1\r\nHost:x\r\nA:  1 \r\nTE: trailers\r\nB:\t2\r\nC:\r\nKeep-Alive: 5\r\nD: 3 4\r\n\r\n");
        assert_eq!(out.unwrap(), "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nB: 2\r\nC: \r\nD: 3 4\r\n\r\n");
        // More headers that end here than places are remembered for.
        let out = req(&format!("GET / HTTP/1.1\r\nHost: x\r\n{}A: 1\r\n\r\n", "Keep-Alive: 5\r\nB: 2\r\n".repeat(5)));
        assert_eq!(out.unwrap(), format!("GET / HTTP/1.1\r\nHost: x\r\n{}A: 1\r\n\r\n", "B: 2\r\n".repeat(5)));
    }

    #[test]
    fn waits_for_the_whole_head() {
        let whole = format!("GET /{} HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n", "a".repeat(70));
        for length in 0..whole.len() {
            assert!(matches!(request(&whole.as_bytes()[..length], &mut Fields::new()), Head::Partial), "{length}");
        }
        assert!(matches!(request(whole.as_bytes(), &mut Fields::new()), Head::Ok(Request { used, .. }) if used == whole.len()));
    }

    #[test]
    fn reads_names_of_any_length() {
        for c in 0..=255 {
            for length in [0, 1, 7, 15, 16, 17, 31, 32, 40] {
                let mut bytes = [b'a'; 60];
                (bytes[length], bytes[length + 1]) = (c, b':');
                assert_eq!(token(&bytes).len(), if TOKEN[usize::from(c)] { length + 1 } else { length }, "{c} after {length}");
            }
        }
        assert!(is(b"Transfer-ENCODING", b"transfer-encoding") && !is(b"Transfer-Encodinh", b"transfer-encoding") && !is(b"te", b"tea"));
    }

    #[test]
    fn finds_every_control_character() {
        for c in 0..=255 {
            for at in [0, 1, 15, 16, 62, 63, 64, 99] {
                let mut bytes = [b'x'; 100];
                bytes[at] = c;
                let found: Vec<usize> = Controls { bytes: &bytes, block: 0, found: 0, next: 0 }.collect();
                assert_eq!(found, if is_control(c) { vec![at] } else { vec![] }, "{c} at {at}");
            }
        }
    }

    #[test]
    fn refuses_ambiguous_requests() {
        for bad in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: +0\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",
            "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /a#?b HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n folded: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\0c\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\rc\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\r\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX\r\n\r\n",
            "GET / HTTP/1.1 \r\nHost: a\r\n\r\n",
            "GET / a HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /\u{e4} HTTP/1.1\r\nHost: a\r\n\r\n",
            "\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
            " / HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            assert!(req(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn reads_response_framing() {
        let mut fields = Fields::new();
        let r = response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, &mut fields);
        assert!(matches!(r, Head::Ok(Response { status: 200, head_len: 38, body: Body::Length(5), reusable: true, .. })));
    }
    #[test]
    fn reads_what_belongs_to_a_body() {
        let framing = |more: &str| {
            let (text, mut fields) = (format!("POST / HTTP/1.1\r\nHost: a\r\n{more}\r\n"), Fields::new());
            if let Head::Ok(r) = request(text.as_bytes(), &mut fields) { Some((r.body, r.expects, r.upgrade.is_some())) } else { None }
        };
        assert_eq!(framing(""), Some((Body::NONE, false, false)));
        assert_eq!(framing("Content-Length: 7\r\nExpect: 100-Continue\r\n"), Some((Body::Length(7), true, false)));
        assert_eq!(framing("Transfer-Encoding: Chunked\r\n"), Some((Body::Chunked, false, false)));
        assert_eq!(framing("Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"), Some((Body::NONE, false, true)));
        assert_eq!(framing("Upgrade: websocket\r\n"), Some((Body::NONE, false, false)));
        for bad in ["gzip, chunked", "chunked, chunked", "identity", "", "chunked\r\nTransfer-Encoding: chunked", " chunked;x"] {
            assert_eq!(framing(&format!("Transfer-Encoding: {bad}\r\n")), None, "{bad}");
        }
        assert!(req("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n").is_none());
    }

    #[test]
    fn reads_whole_addresses() {
        let out = req("GET http://a.example/x?y HTTP/1.1\r\nHost: A.example\r\n\r\n");
        assert_eq!(out.unwrap(), "GET /x?y HTTP/1.1\r\nHost: A.example\r\n\r\n");
        assert!(req("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n").is_some());
        for bad in ["GET *", "GET http://b/x", "GET ftp://a/x", "GET http://a", "GET a", "CONNECT a:443", "GET //a/x#"] {
            assert!(req(&format!("{bad} HTTP/1.1\r\nHost: a\r\n\r\n")).is_none(), "{bad}");
        }
    }

    #[test]
    fn reads_chunks_cut_anywhere() {
        let whole = b"5\r\nhello\r\n1;name=\"value\"\r\n \r\n00a\r\n0123456789\r\n000\r\nX-Sum: 1\r\n\r\nNEXT";
        for first in 0..whole.len() {
            for second in first..whole.len() {
                let (mut chunks, mut content, mut used) = (Chunks::default(), Vec::new(), 0);
                for piece in [&whole[..first], &whole[first..second], &whole[second..]] {
                    let mut piece = piece.to_vec();
                    let (kept, read) = chunks.read(&mut piece).unwrap();
                    content.extend_from_slice(&piece[..kept]);
                    used += read;
                }
                assert!(chunks.is_done() && content == b"hello 0123456789" && used == whole.len() - 4, "{first} {second}");
            }
        }
        for bad in [
            &b"\r\n"[..],
            b"g\r\n",
            b"5\nhello",
            b"5\r\nhelloX",
            b"5\r\nhello\n",
            b"-1\r\n",
            b"0x5\r\n",
            b" 5\r\n",
            b"1111111111111111\r\n",
            b"5;a\x00\r\n",
            b"0\r\n\n",
            b"0\r\na\n",
            b";a\r\n",
        ] {
            assert!(Chunks::default().read(&mut bad.to_vec()).is_none(), "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
