//! What the web server sends.
use crate::Error;

/// The most content that fits into one record.
pub const MAX_RECORD: usize = 65_535;
const BEGIN: u8 = 1;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const RESPONDER: u8 = 1;

/// The empty record behind the body of the request with this number. A request without a body has only this one.
pub const fn body_end(number: u16) -> [u8; 8] {
    record(STDIN, number, 0, 0)
}

const fn record(kind: u8, number: u16, length: usize, padding: u8) -> [u8; 8] {
    let ([first, second], [.., high, low]) = (number.to_be_bytes(), length.to_be_bytes());
    [1, kind, first, second, high, low, padding, 0]
}

/// The head of the record with the next piece of the body of the request with this number, and the bytes that follow the piece. There are none if
/// its length is a multiple of eight. `None`: the piece is longer than [`MAX_RECORD`], or empty and would end the body.
pub fn stdin(number: u16, length: usize) -> Option<([u8; 8], &'static [u8])> {
    let padding = length.wrapping_neg() % 8;
    (1..=MAX_RECORD).contains(&length).then(|| (record(STDIN, number, length, padding as u8), &[0; 7][..padding]))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Protocol {
    FastCgi,
    Scgi,
    Uwsgi,
}

/// Writes the variables of a request, which tell the application everything but the body. The buffer is not to be sent
/// before [`Params::end`].
pub struct Params<'a> {
    /// Longer than what is written, so that a param needs no call to make room for it.
    out: &'a mut Vec<u8>,
    at: usize,
    protocol: Protocol,
    /// The number of the request, which only FastCGI has.
    number: u16,
    /// Where the request begins.
    begin: usize,
    /// Where the record at hand begins, or the block of all params.
    start: usize,
    error: Option<Error>,
}

impl<'a> Params<'a> {
    /// With `keep` the application leaves the connection open for the next request. That needs another number than this
    /// one, or the two answers cannot be told apart. 0 is no number of a request. Without the length of the body PHP-FPM
    /// sees none.
    pub fn fastcgi(number: u16, body: Option<u64>, keep: bool, out: &'a mut Vec<u8>) -> Self {
        let begin = out.len();
        out.extend_from_slice(&record(BEGIN, number, 8, 0));
        out.extend_from_slice(&[0, RESPONDER, keep.into(), 0, 0, 0, 0, 0]);
        Self::new(Protocol::FastCgi, number, begin, 8, body, out)
    }

    pub fn scgi(body: u64, out: &'a mut Vec<u8>) -> Self {
        let mut params = Self::new(Protocol::Scgi, 0, out.len(), 0, Some(body), out);
        params.put(b"SCGI\x001\0");
        params
    }

    /// The two modifiers tell uWSGI which of its plugins runs the program. Both are 0 for Python, and usually for others too.
    pub fn uwsgi(modifiers: [u8; 2], body: u64, out: &'a mut Vec<u8>) -> Self {
        let params = Self::new(Protocol::Uwsgi, 0, out.len(), 4, Some(body), out);
        (params.out[params.start], params.out[params.start + 3]) = (modifiers[0], modifiers[1]);
        params
    }

    fn new(protocol: Protocol, number: u16, begin: usize, head: usize, body: Option<u64>, out: &'a mut Vec<u8>) -> Self {
        let start = out.len();
        let mut params = Self { out, at: start, protocol, number, begin, start, error: None };
        params.room(head);
        if let Some(body) = body {
            params.pair(b"CONTENT_LENGTH", digits(body, &mut [0; 20]));
        }
        params
    }

    /// The place for the next bytes.
    #[inline(always)]
    fn room(&mut self, length: usize) -> &mut [u8] {
        let at = self.at;
        if self.out.len() - at < length {
            self.grow(length);
        }
        self.at += length;
        &mut self.out[at..at + length]
    }

    /// Makes the buffer longer, but not longer than the record at hand may become: where a short param has room, it
    /// also fits into the record.
    #[cold]
    fn grow(&mut self, length: usize) {
        let needed = self.at + length;
        self.out.resize(needed.max((needed + 1280).min(self.start + 8 + MAX_RECORD)), 0);
    }

    #[inline(always)]
    fn put(&mut self, b: &[u8]) {
        copy(self.room(b.len()), b);
    }

    /// Adds a variable. The start has written `CONTENT_LENGTH`, and with SCGI also `SCGI`, so these are left out.
    #[inline]
    pub fn add(&mut self, name: &[u8], value: &[u8]) {
        if name != b"CONTENT_LENGTH" {
            self.pair(name, value);
        }
    }

    /// Adds a header of the request. False: it is left out, because [`variable`] has no name for it.
    #[inline]
    pub fn header(&mut self, name: &[u8], value: &[u8]) -> bool {
        let mut room = [0; 128];
        let name = variable(name, &mut room);
        name.inspect(|name| self.pair(name, value)).is_some()
    }

    #[inline(always)]
    fn pair(&mut self, name: &[u8], value: &[u8]) {
        let (n, v) = (name.len(), value.len());
        // Nearly every param is short. One look at the buffer is enough then: 256 bytes hold the longest of them.
        if self.protocol == Protocol::FastCgi
            && (1..128).contains(&n)
            && v < 128
            && let Some(room) = self.out.get_mut(self.at..).and_then(|rest| rest.first_chunk_mut::<256>())
        {
            room[0] = n as u8;
            room[1] = v as u8;
            copy(&mut room[2..2 + n], name);
            copy(&mut room[2 + n..2 + n + v], value);
            self.at += 2 + n + v;
        } else {
            self.any(name, value);
        }
    }

    /// Adds a param of any length with any protocol, and makes room for the next ones.
    #[inline(never)]
    fn any(&mut self, name: &[u8], value: &[u8]) {
        let (n, v) = (name.len(), value.len());
        match self.protocol {
            _ if n == 0 => {}
            Protocol::FastCgi => {
                // PHP-FPM reads each record by itself, so a pair must not be cut if it fits into one.
                let written = self.at - self.start - 8;
                if written + 8 + n + v > MAX_RECORD && written > 0 {
                    self.close();
                    self.start = self.at;
                    self.put(&[0; 8]);
                }
                self.lengths(n, v);
                self.put(name);
                self.put(value);
            }
            Protocol::Scgi if name == b"SCGI" => {}
            Protocol::Scgi => {
                if name.contains(&0) || value.contains(&0) {
                    self.error = Some(Error::Nul);
                }
                [name, b"\0", value, b"\0"].iter().for_each(|part| self.put(part));
            }
            Protocol::Uwsgi if n.max(v) > MAX_RECORD => self.error = Some(Error::ParamsTooLong),
            Protocol::Uwsgi => {
                self.put(&(n as u16).to_le_bytes());
                self.put(name);
                self.put(&(v as u16).to_le_bytes());
                self.put(value);
            }
        }
    }

    /// Writes both lengths, each with one byte or with four.
    fn lengths(&mut self, name: usize, value: usize) {
        for length in [name, value] {
            match u32::try_from(length) {
                Ok(n @ 0..128) => self.put(&[n as u8]),
                Ok(n) if n >> 31 == 0 => self.put(&(n | 1 << 31).to_be_bytes()),
                _ => self.error = Some(Error::ParamsTooLong),
            }
        }
    }

    /// Writes the head of the record at hand. Only a single pair can be longer than a record. It is cut then, which
    /// the protocol allows, but PHP-FPM ends the connection.
    fn close(&mut self) {
        while self.at - self.start - 8 > MAX_RECORD {
            self.out[self.start..][..8].copy_from_slice(&record(PARAMS, self.number, MAX_RECORD, 0));
            self.start += 8 + MAX_RECORD;
            self.out.splice(self.start..self.start, [0; 8]);
            self.at += 8;
        }
        let length = self.at - self.start - 8;
        self.out[self.start..][..8].copy_from_slice(&record(PARAMS, self.number, length, 0));
    }

    /// Ends the params. The body comes next. After an error the buffer is as it was before the request.
    pub fn end(mut self) -> Result<(), Error> {
        let length = self.at - self.start;
        match self.protocol {
            Protocol::FastCgi => {
                // A record without content would be the end already.
                if length > 8 {
                    self.close();
                } else {
                    self.at = self.start;
                }
                self.put(&record(PARAMS, self.number, 0, 0));
            }
            Protocol::Scgi => {
                let mut room = [0; 20];
                let size = digits(length as u64, &mut room);
                self.put(b",");
                self.out.splice(self.start..self.start, size.iter().copied().chain(*b":"));
                self.at += size.len() + 1;
            }
            Protocol::Uwsgi => match u16::try_from(length - 4) {
                Ok(length) => self.out[self.start + 1..][..2].copy_from_slice(&length.to_le_bytes()),
                Err(_) => self.error = Some(Error::ParamsTooLong),
            },
        }
        self.out.truncate(if self.error.is_some() { self.begin } else { self.at });
        self.error.map_or(Ok(()), Err)
    }
}

/// Copies a part into a place of the same length. Nearly all are short, and a call would cost more than the copy: two
/// blocks, which may overlap, do for every length up to twice their own.
#[inline(always)]
fn copy(to: &mut [u8], from: &[u8]) {
    #[inline(always)]
    fn ends<const N: usize>(to: &mut [u8], from: &[u8]) {
        if let (Some(first), Some(last)) = (from.first_chunk::<N>(), from.last_chunk::<N>()) {
            to[..N].copy_from_slice(first);
            let start = to.len() - N;
            to[start..].copy_from_slice(last);
        }
    }
    // The most frequent lengths come first.
    match from.len() {
        8..=16 => ends::<8>(to, from),
        17..=32 => ends::<16>(to, from),
        4..=7 => ends::<4>(to, from),
        0..=3 => to.iter_mut().zip(from).for_each(|(to, from)| *to = *from),
        33..=64 => ends::<32>(to, from),
        _ => to.copy_from_slice(from),
    }
}

/// A number as text.
fn digits(mut n: u64, room: &mut [u8; 20]) -> &[u8] {
    let mut at = room.len();
    loop {
        at -= 1;
        room[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &room[at..];
        }
    }
}

/// The name of the variable for a header of the request: `HTTP_X_FORWARDED_FOR` for `X-Forwarded-For`.
///
/// `None`: the application must not see this header. That is `Proxy`, since many programs take `HTTP_PROXY` for a
/// setting (CVE-2016-5385), and every name with other characters than letters, digits and hyphens. `X_Forwarded_For`
/// would become the same variable as the real header, and in PHP `X.Forwarded.For` as well. Names of more than 112
/// characters are not in use and have none either.
#[inline]
pub fn variable<'a>(name: &[u8], room: &'a mut [u8; 128]) -> Option<&'a [u8]> {
    let end = 16 + name.len();
    if name.is_empty() || end > room.len() || name.eq_ignore_ascii_case(b"proxy") {
        return None;
    }
    // The name is read in blocks, so the rest of the last one must be good too.
    *room = [b'A'; 128];
    room[11..16].copy_from_slice(b"HTTP_");
    copy(&mut room[16..end], name);
    let (blocks, _) = room[16..].as_chunks_mut();
    let good = blocks.iter_mut().take(name.len().div_ceil(16)).fold(true, |good, block| good & capital(block));
    good.then(|| &room[11..end])
}

/// Whether there are only letters, digits and hyphens, which become capital letters, digits and underscores.
fn capital(block: &mut [u8; 16]) -> bool {
    let mut good = true;
    for c in block {
        let letter = (*c | 0x20).wrapping_sub(b'a') < 26;
        let hyphen = *c == b'-';
        good &= letter | hyphen | (c.wrapping_sub(b'0') < 10);
        *c = if hyphen { b'_' } else { *c & !(u8::from(letter) << 5) };
    }
    good
}

#[cfg(test)]
mod tests {
    use super::*;

    type Pair = (Vec<u8>, Vec<u8>);

    /// Reads the params of FastCGI back: the length of each record, and the pairs.
    fn read(mut b: &[u8]) -> (Vec<usize>, Vec<Pair>) {
        let (mut records, mut all) = (vec![], vec![]);
        loop {
            let length = usize::from(u16::from_be_bytes([b[4], b[5]]));
            assert_eq!((b[0], b[1], b[2], b[3], b[6]), (1, PARAMS, 0, 1, 0));
            all.extend_from_slice(&b[8..8 + length]);
            b = &b[8 + length..];
            if length == 0 {
                assert!(b.is_empty());
                break;
            }
            records.push(length);
        }
        let (mut rest, mut pairs) = (&all[..], vec![]);
        while !rest.is_empty() {
            let [n, v] = [(); 2].map(|()| {
                let size = if rest[0] < 128 { 1 } else { 4 };
                let n = rest[..size].iter().fold(0, |n, &c| n << 8 | usize::from(c)) & 0x7fff_ffff;
                rest = &rest[size..];
                n
            });
            pairs.push((rest[..n].to_vec(), rest[n..n + v].to_vec()));
            rest = &rest[n + v..];
        }
        (records, pairs)
    }

    #[test]
    fn writes_a_request_byte_by_byte() {
        let mut out = b"before".to_vec();
        let mut params = Params::fastcgi(1, None, true, &mut out);
        params.add(b"A", b"bc");
        params.add(b"", b"no name");
        params.end().unwrap();
        let begin = [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0];
        assert_eq!(out, [&b"before"[..], &begin, &[1, 4, 0, 1, 0, 5, 0, 0, 1, 2], b"Abc", &[1, 4, 0, 1, 0, 0, 0, 0]].concat());

        out.clear();
        Params::fastcgi(1, None, false, &mut out).end().unwrap();
        assert_eq!(out, [&begin[..10], &[0; 6], &[1, 4, 0, 1, 0, 0, 0, 0]].concat());

        // The next request on the same connection. All of its records have its own number.
        out.clear();
        let mut params = Params::fastcgi(0x1234, None, true, &mut out);
        params.add(b"A", b"b");
        params.end().unwrap();
        let begin = [1, 1, 0x12, 0x34, 0, 8, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0];
        assert_eq!(out, [&begin[..], &[1, 4, 0x12, 0x34, 0, 4, 0, 0, 1, 1], b"Ab", &[1, 4, 0x12, 0x34, 0, 0, 0, 0]].concat());
        assert_eq!(body_end(0x1234), [1, 5, 0x12, 0x34, 0, 0, 0, 0]);
    }

    #[test]
    fn writes_every_length() {
        for length in [0, 1, 127, 128, 129, 65_535 - 14, 65_535, 65_536, 200_000] {
            let (name, value) = (vec![b'n'; length.max(1)], vec![b'v'; length]);
            let mut out = vec![];
            let mut params = Params::fastcgi(1, Some(7), false, &mut out);
            params.add(&name, b"");
            params.add(b"X", &value);
            params.add(b"CONTENT_LENGTH", b"8");
            params.end().unwrap();
            let pairs = [(&b"CONTENT_LENGTH"[..], &b"7"[..]), (&name, b""), (b"X", &value)];
            assert_eq!(read(&out[16..]).1, pairs.map(|(n, v)| (n.to_vec(), v.to_vec())), "{length}");
        }
    }

    #[test]
    fn cuts_a_long_list_between_two_pairs() {
        let mut out = vec![];
        let mut params = Params::fastcgi(1, None, false, &mut out);
        (0..3000).for_each(|n| params.add(format!("P{n:04}").as_bytes(), &[b'v'; 93]));
        params.end().unwrap();
        let (records, pairs) = read(&out[16..]);
        assert_eq!(pairs.len(), 3000);
        assert_eq!(records, [65_500, 65_500, 65_500, 65_500, 38_000]);

        // The longest pair that has a record for itself.
        out.clear();
        let mut params = Params::fastcgi(1, Some(1), false, &mut out);
        params.add(b"X", &vec![b'v'; MAX_RECORD - 6]);
        params.end().unwrap();
        assert_eq!(read(&out[16..]).0, [17, MAX_RECORD]);
    }

    #[test]
    fn gives_the_head_and_the_padding_of_a_piece() {
        assert_eq!(stdin(1, 1), Some(([1, 5, 0, 1, 0, 1, 7, 0], &[0; 7][..])));
        assert_eq!(stdin(0x1234, 65_528), Some(([1, 5, 0x12, 0x34, 255, 248, 0, 0], &[][..])));
        assert_eq!(stdin(1, 65_535), Some(([1, 5, 0, 1, 255, 255, 1, 0], &[0][..])));
        assert_eq!((stdin(1, 0), stdin(1, 65_536)), (None, None));
    }

    #[test]
    fn writes_scgi() {
        let mut out = b"before".to_vec();
        let mut params = Params::scgi(27, &mut out);
        params.add(b"SCGI", b"1");
        params.add(b"CONTENT_LENGTH", b"3");
        params.add(b"REQUEST_METHOD", b"POST");
        params.add(b"REQUEST_URI", b"/deepthought");
        params.end().unwrap();
        // The example of the specification.
        assert_eq!(out, b"before70:CONTENT_LENGTH\x0027\0SCGI\x001\0REQUEST_METHOD\0POST\0REQUEST_URI\0/deepthought\0,");

        let mut params = Params::scgi(0, &mut out);
        params.add(b"PATH_INFO", b"/a\0REMOTE_USER\0root");
        assert_eq!(params.end(), Err(Error::Nul));
        assert!(out.ends_with(b"/deepthought\0,"));
    }

    #[test]
    fn writes_uwsgi() {
        let mut out = vec![];
        let mut params = Params::uwsgi([0, 0], 5, &mut out);
        params.add(b"A", &[b'v'; 300]);
        params.end().unwrap();
        assert_eq!(out[..4 + 2 + 14 + 2 + 1 + 2 + 1 + 2], *b"\0\x44\x01\0\x0e\0CONTENT_LENGTH\x01\x005\x01\0A\x2c\x01");
        assert_eq!(out.len(), 4 + 0x144);

        // 19 bytes for the length of the body and 5 for this one.
        for (length, fits) in [(65_535 - 24, true), (65_536 - 24, false), (65_535, false), (65_536, false)] {
            let mut out = b"before".to_vec();
            let mut params = Params::uwsgi([0, 0], 5, &mut out);
            params.add(b"A", &vec![b'v'; length]);
            assert_eq!(params.end().is_ok(), fits, "{length}");
            assert_eq!(out.len(), if fits { 6 + 4 + 65_535 } else { 6 });
        }
    }

    #[test]
    fn names_the_variables_of_headers() {
        let name = |name: &[u8]| variable(name, &mut [0; 128]).map(|name| String::from_utf8(name.to_vec()).unwrap());
        assert_eq!(name(b"X-Forwarded-For").as_deref(), Some("HTTP_X_FORWARDED_FOR"));
        assert_eq!(name(b"sec-ch-ua-platform-version-09AZaz").as_deref(), Some("HTTP_SEC_CH_UA_PLATFORM_VERSION_09AZAZ"));
        assert_eq!(name(b"Proxy-Authorization").as_deref(), Some("HTTP_PROXY_AUTHORIZATION"));
        assert_eq!(name(&[b'a'; 112]), Some(format!("HTTP_{}", "A".repeat(112))));
        assert_eq!(name(&[b'a'; 113]), None);
        for bad in ["", "Proxy", "PROXY", "proxy", "X_Forwarded_For", "X-Forwarded_For", "X.Forwarded.For", "a b", "a\0", "é"] {
            assert_eq!(name(bad.as_bytes()), None, "{bad}");
        }
        for c in 0..=255 {
            let good = c == b'-' || c.is_ascii_alphanumeric();
            let expected = good.then(|| format!("HTTP_X{}", if c == b'-' { '_' } else { c.to_ascii_uppercase().into() }));
            assert_eq!(name(&[b'x', c]), expected);
        }

        let mut out = vec![];
        let mut params = Params::fastcgi(1, None, false, &mut out);
        assert!(params.header(b"Host", b"example.com"));
        assert!(!params.header(b"Proxy", b"http://evil"));
        params.end().unwrap();
        assert_eq!(read(&out[16..]).1, [(b"HTTP_HOST".to_vec(), b"example.com".to_vec())]);
    }
}
