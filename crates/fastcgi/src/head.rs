//! What stands in front of the content of an answer: the head that a CGI program writes.
use crate::Error;
use std::io::BufRead;

/// The name and the value of a header.
pub type Field<'a> = (&'a [u8], &'a [u8]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head<'a> {
    pub status: u16,
    pub reason: Option<&'a [u8]>,
    /// So many bytes belong to the head. The content begins behind them.
    pub length: usize,
    lines: &'a [u8],
}

/// Reads the head at the start of an answer. `None`: it is not complete yet. It is asked again from the start then,
/// with all bytes so far. A head of more than `limit` bytes is an error.
///
/// Without a status it is 200, or 302 if there is a `Location`. Some applications, uWSGI among them, begin with the
/// status line of HTTP instead.
pub fn head(b: &[u8], limit: usize) -> Result<Option<Head<'_>>, Error> {
    let within = &b[..b.len().min(limit)];
    let (mut given, mut moved, mut start, mut at) = (None, false, 0, 0);
    while let Some((line, next)) = line(&within[at..]) {
        if line.is_empty() {
            let (status, reason) = given.unwrap_or((if moved { 302 } else { 200 }, None));
            return Ok(Some(Head { status, reason, length: at + next, lines: &b[start..at] }));
        }
        if at == 0 && line.starts_with(b"HTTP/") {
            let space = line.iter().position(|&c| c == b' ').ok_or(Error::Status)?;
            given = Some(status(trim(&line[space..]))?);
            start = next;
        } else {
            let (name, value) = field(line).ok_or(Error::HeadLine)?;
            // An empty value is the same as no line.
            if name.eq_ignore_ascii_case(b"status") && !value.is_empty() {
                let status = status(value)?;
                given.get_or_insert(status);
            }
            moved |= name.eq_ignore_ascii_case(b"location") && !value.is_empty() && is_value(value);
        }
        at += next;
    }
    if b.len() < limit { Ok(None) } else { Err(Error::HeadTooLong) }
}

impl<'a> Head<'a> {
    /// The lines for the client, in their order. Those that speak about the connection are left out, because it is not
    /// the application's, and those with a control character in the value.
    pub fn lines(&self) -> impl Iterator<Item = Field<'a>> + use<'a> {
        let mut rest = self.lines;
        std::iter::from_fn(move || {
            let (line, next) = line(rest)?;
            rest = &rest[next..];
            field(line)
        })
        .filter(|(name, value)| !is_own(name) && is_value(value))
    }
}

/// The first line without its end, and where the next one begins.
fn line(b: &[u8]) -> Option<(&[u8], usize)> {
    // The fast search for a byte that the standard library has. It cannot fail in memory.
    let next = (&mut &*b).skip_until(b'\n').ok()?;
    let line = b[..next].strip_suffix(b"\n")?;
    Some((line.strip_suffix(b"\r").unwrap_or(line), next))
}

fn field(line: &[u8]) -> Option<Field<'_>> {
    let end = line.iter().position(|&c| !TOKEN[usize::from(c)])?;
    (end > 0 && line[end] == b':').then(|| (&line[..end], trim(&line[end + 1..])))
}

/// The characters of a name.
const TOKEN: [bool; 256] = {
    let mut table = [false; 256];
    let mut c = 0;
    while c < 128 {
        let other = matches!(c as u8, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~');
        table[c] = (c as u8).is_ascii_alphanumeric() || other;
        c += 1;
    }
    table
};

fn is_value(v: &[u8]) -> bool {
    let good = |good, &c: &u8| good & (c >= 0x20 && c != 0x7f || c == b'\t');
    // Blocks of a fixed size take few instructions. The last one overlaps the one before.
    match v.last_chunk::<16>() {
        Some(last) => v.as_chunks::<16>().0.iter().chain([last]).all(|block| block.iter().fold(true, good)),
        None => v.iter().fold(true, good),
    }
}

fn trim(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

/// `404 Not Found`. A status under 200 is no answer: the client would wait for another one.
fn status(v: &[u8]) -> Result<(u16, Option<&[u8]>), Error> {
    let (number, reason) = v.split_at_checked(3).ok_or(Error::Status)?;
    let good = number.iter().all(u8::is_ascii_digit) && number[0] >= b'2' && matches!(reason, [] | [b' ', ..]) && is_value(reason);
    let number = number.iter().fold(0, |n, &c| n * 10 + u16::from(c & 15));
    let reason = trim(reason);
    if good { Ok((number, (!reason.is_empty()).then_some(reason))) } else { Err(Error::Status) }
}

/// Whether a line is for the web server alone.
fn is_own(name: &[u8]) -> bool {
    let own: &[&str] = match name.len() {
        2 => &["te"],
        6 => &["status"],
        7 => &["trailer", "upgrade"],
        10 => &["connection", "keep-alive"],
        16 => &["proxy-connection"],
        17 => &["transfer-encoding"],
        _ => &[],
    };
    own.iter().any(|own| name.eq_ignore_ascii_case(own.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The status with its reason, and the lines.
    fn read(b: &str) -> Result<(String, Vec<String>), Error> {
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let head = head(b.as_bytes(), 1000)?.expect("a complete head");
        assert_eq!(&b[head.length..], "content");
        let reason = head.reason.map(|reason| format!(" {}", text(reason)));
        Ok((format!("{}{}", head.status, reason.unwrap_or_default()), head.lines().map(|(n, v)| text(n) + "=" + &text(v)).collect()))
    }

    #[test]
    fn reads_the_status() {
        for (b, status) in [
            ("\ncontent", "200"),
            ("\r\ncontent", "200"),
            ("A: b\n\ncontent", "200"),
            ("Status: 404 Not Found\r\n\r\ncontent", "404 Not Found"),
            ("STATUS:404\n\ncontent", "404"),
            ("Status: 500 \nStatus: 201 Created\n\ncontent", "500"),
            ("Location: /a\n\ncontent", "302"),
            ("Location: /a\nStatus: 301\n\ncontent", "301"),
            ("Location:\nStatus:\n\ncontent", "200"),
            ("HTTP/1.1 503 Service Unavailable\r\nA: b\r\n\r\ncontent", "503 Service Unavailable"),
            ("HTTP/1.0 200\nLocation: /a\n\ncontent", "200"),
        ] {
            assert_eq!(read(b).unwrap().0, status, "{b:?}");
        }
        for bad in ["40", "4044", "404Not", "abc", "101 Switching Protocols", "099", "404 a\rb", "+40"] {
            assert_eq!(read(&format!("Status: {bad}\n\ncontent")), Err(Error::Status), "{bad}");
            assert_eq!(read(&format!("HTTP/1.1 {bad}\n\ncontent")), Err(Error::Status), "{bad}");
        }
        assert_eq!(read("HTTP/1.1\n\ncontent"), Err(Error::Status));
    }

    #[test]
    fn hands_out_clean_lines() {
        let b = "Set-Cookie: a=1\r\nstatus: 200\nX-Empty:\nConnection: X-Empty\nset-cookie:b=2; Path=/ \t\r\nKeep-Alive: 5\n\
            Transfer-Encoding: chunked\nUpgrade: h2c\nTE: gzip\nTrailer: A\nProxy-Connection: close\nX-Split: a\rSet-Cookie: evil\n\
            X-Nul: a\0b\nX-Del: \x7f\nX-Tab: a\tb\nX-Name: é: c\nSet-Cookie: a=1\n\ncontent";
        let lines = ["Set-Cookie=a=1", "X-Empty=", "set-cookie=b=2; Path=/", "X-Tab=a\tb", "X-Name=é: c", "Set-Cookie=a=1"];
        assert_eq!(read(b).unwrap().1, lines);
        assert!(read("HTTP/1.1 200 OK\n\ncontent").unwrap().1.is_empty());
    }

    #[test]
    fn refuses_an_answer_without_a_head() {
        for b in
            ["<html>\n", "<a href=\"https://example.com\">\n", ": a\n", " A: b\n", "A : b\n", "A: b\nPHP Warning\n", "A\0: b\n", "HTTP\n"]
        {
            assert_eq!(head(b.as_bytes(), 1000), Err(Error::HeadLine), "{b:?}");
        }
        // Every character of a name, and every one of a value.
        for c in 0..=255u8 {
            let line = [b"a", &[c][..], b": b\n\n"].concat();
            let token = c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:\n".contains(&c);
            assert_eq!(head(&line, 1000).is_ok(), token && c != b'\n', "{c}");
            let line = [b"a: ", &[b'x'; 20][..], &[c], b"y\n\n"].concat();
            let lines = head(&line, 1000).ok().flatten().map(|head| head.lines().count());
            let expected = if c == b'\n' { None } else { Some(usize::from(c == b'\t' || !c.is_ascii_control())) };
            assert_eq!(lines, expected, "{c}");
        }
        // It may still become one.
        assert_eq!(head(b"no line yet", 1000), Ok(None));
    }

    #[test]
    fn waits_for_a_head_in_many_pieces() {
        let b = b"Status: 404 Not Found\r\nA: b\r\n\r\ncontent";
        let length = b.len() - 7;
        for n in 0..b.len() {
            assert_eq!(head(&b[..n], 1000).unwrap().map(|head| head.length), (n >= length).then_some(length), "{n}");
            // The limit counts the same, however the pieces come.
            let limited = head(&b[..n], length - 1);
            assert_eq!(limited, if n < length - 1 { Ok(None) } else { Err(Error::HeadTooLong) }, "{n}");
        }
        assert_eq!(head(b, length).unwrap().unwrap().status, 404);
        assert_eq!(head(b"", 0), Err(Error::HeadTooLong));
    }
}
