//! Pages directly from memcached: the key that is asked for, and how the answer to it is read.
use super::http;
use std::{io::Write as _, mem, ops::Range};

/// memcached knows no longer key.
const LONGEST_KEY: usize = 250;
/// 1 GB.
const LONGEST_PAGE: u64 = 1 << 30;
/// The first line has the key, two numbers and one word.
const LONGEST_LINE: usize = LONGEST_KEY + 60;
/// What follows a page.
const END: &[u8] = b"\r\nEND\r\n";

/// A key as it is sent. What would end it there is written as %XX, so nobody can put a second command behind it. `None` if memcached has no
/// page with such a key.
pub fn key(text: &[u8]) -> Option<Vec<u8>> {
    let mut key = Vec::with_capacity(text.len());
    for &c in text {
        match c {
            0..=b' ' | b'%' | 0x7f => _ = write!(key, "%{c:02X}"),
            _ => key.push(c),
        }
    }
    (1..=LONGEST_KEY).contains(&key.len()).then_some(key)
}

/// Something came that is no answer to the question.
#[derive(Debug)]
pub struct Strange;

/// How far an answer has come.
enum At {
    Line(Vec<u8>),
    /// So much of the page is still to come.
    Page(u64),
    /// So much of what follows the page is here.
    End(usize),
    Over,
}

/// Reads the answer for one key, in pieces of any size.
pub struct Reader {
    key: Vec<u8>,
    kind: String,
    gzip: u32,
    at: At,
    /// The flags of the page and its length, if there is one.
    page: Option<(u32, u64)>,
    is_clean: bool,
}

impl Reader {
    /// A page whose flags have one of the bits in `gzip` is packed.
    pub fn new(key: Vec<u8>, kind: &str, gzip: u32) -> Self {
        Self { key, kind: kind.to_owned(), gzip, at: At::Line(Vec::new()), page: None, is_clean: true }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.at, At::Over)
    }

    /// Whether the answer has ended as it should, and nothing came behind it.
    pub fn is_clean(&self) -> bool {
        self.is_clean
    }

    /// Whether memcached has no page with this key.
    pub fn is_missing(&self) -> bool {
        self.is_done() && self.page.is_none()
    }

    /// Reads on, and returns where in these bytes the page is.
    pub fn next(&mut self, bytes: &[u8]) -> Result<Range<usize>, Strange> {
        let mut at = 0;
        if let At::Line(line) = &mut self.at {
            let end = bytes.iter().position(|&c| c == b'\n');
            at = end.map_or(bytes.len(), |end| end + 1);
            if line.len() + at > LONGEST_LINE {
                return Err(Strange);
            }
            line.extend_from_slice(&bytes[..at]);
            if end.is_none() {
                return Ok(0..0);
            }
            let line = mem::take(line);
            self.page = self.first(&line)?;
            self.at = self.page.map_or(At::Over, |(_, length)| At::Page(length));
        }
        let start = at;
        if let At::Page(left) = &mut self.at {
            let here = (*left).min((bytes.len() - at) as u64);
            *left -= here;
            at += here as usize;
            if *left == 0 {
                self.at = At::End(0);
            }
        }
        let page = start..at;
        if let At::End(come) = self.at {
            let here = (bytes.len() - at).min(END.len() - come);
            let is_so = bytes[at..at + here] == END[come..come + here];
            at += here;
            // The page is whole in any case. Only the connection is of no more use.
            self.is_clean &= is_so;
            self.at = if is_so && come + here < END.len() { At::End(come + here) } else { At::Over };
        }
        self.is_clean &= at == bytes.len();
        Ok(page)
    }

    /// What the first line says: the flags of the page and its length, or that there is none.
    fn first(&self, line: &[u8]) -> Result<Option<(u32, u64)>, Strange> {
        let line = line.strip_suffix(b"\r\n").ok_or(Strange)?;
        if line == b"END" {
            return Ok(None);
        }
        let rest = line.strip_prefix(b"VALUE ").and_then(|rest| rest.strip_prefix(&*self.key));
        let rest = rest.and_then(|rest| rest.strip_prefix(b" ")).ok_or(Strange)?;
        let at = rest.iter().position(|&c| c == b' ').ok_or(Strange)?;
        let flags = http::number(&rest[..at]).and_then(|flags| u32::try_from(flags).ok()).ok_or(Strange)?;
        let length = http::number(&rest[at + 1..]).filter(|&length| length <= LONGEST_PAGE).ok_or(Strange)?;
        Ok(Some((flags, length)))
    }

    /// The head of the answer as HTTP has it, and the length of the page. `None` as long as the first line is not here.
    pub fn head(&self) -> Option<(Vec<u8>, u64)> {
        if let At::Line(_) = self.at {
            return None;
        }
        let mut text = Vec::with_capacity(128);
        let (flags, length) = self.page.unwrap_or_default();
        let _ = match self.page {
            Some(_) => write!(text, "HTTP/1.1 200 OK\r\ncontent-type: {}\r\n", self.kind),
            None => write!(text, "HTTP/1.1 404 Not Found\r\n"),
        };
        if flags & self.gzip != 0 {
            text.extend_from_slice(b"content-encoding: gzip\r\n");
        }
        let _ = write!(text, "content-length: {length}\r\n\r\n");
        Some((text, length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads an answer in pieces of this size. Returns the head, the page, and whether the connection can be used again.
    fn read(answer: &[u8], size: usize) -> Option<(String, Vec<u8>, bool)> {
        let (mut reader, mut page) = (Reader::new(b"page:/a".to_vec(), "text/html", 2), Vec::new());
        for piece in answer.chunks(size) {
            page.extend_from_slice(&piece[reader.next(piece).ok()?]);
        }
        let (head, _) = reader.head()?;
        Some((String::from_utf8(head).ok()?, page, reader.is_done() && reader.is_clean()))
    }

    #[test]
    fn a_key_is_one_word() {
        assert_eq!(key(b"page:/a b\r\nflush_all%\x7f\xc3").unwrap(), b"page:/a%20b%0D%0Aflush_all%25%7F\xc3");
        assert_eq!(key(&[b'a'; 250]).map(|key| key.len()), Some(250));
        assert!(key(&[b'a'; 251]).is_none() && key(&[b' '; 84]).is_none() && key(b"").is_none());
    }

    #[test]
    fn answers_are_read_in_pieces_of_any_size() {
        for size in 1..40 {
            let (head, page, is_free) = read(b"VALUE page:/a 3 7\r\nEND\r\n12\r\nEND\r\n", size).unwrap();
            assert_eq!(head, "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-encoding: gzip\r\ncontent-length: 7\r\n\r\n");
            assert_eq!((&*page, is_free), (&b"END\r\n12"[..], true));
            let (head, page, is_free) = read(b"END\r\n", size).unwrap();
            assert_eq!((&*head, page.len(), is_free), ("HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n", 0, true));
            // The page is whole, and what follows it is not what should.
            for end in ["\r\nEND\r\nEND\r\n", "\r\nVALUE", "12"] {
                let (_, page, is_free) = read(format!("VALUE page:/a 0 2\r\nab{end}").as_bytes(), size).unwrap();
                assert_eq!((&*page, is_free), (&b"ab"[..], false), "{end:?}");
            }
            for strange in [
                "ERROR\r\n",
                "SERVER_ERROR out of memory\r\n",
                "CLIENT_ERROR bad command\r\n",
                "END\n",
                "VALUE page:/b 0 2\r\nab\r\nEND\r\n",
                "VALUE page:/a 0 -2\r\nab\r\nEND\r\n",
                "VALUE page:/a 0 1073741825\r\nab",
                "VALUE page:/a 4294967296 2\r\nab",
                "VALUE page:/a 2\r\nab",
            ] {
                assert!(read(strange.as_bytes(), size).is_none(), "{strange:?}");
            }
        }
    }

    #[test]
    fn no_answer_makes_it_stumble() {
        let answers: [&[u8]; 4] =
            [b"VALUE page:/a 2 5\r\nhello\r\nEND\r\n", b"END\r\n", b"VALUE page:/a 0 0\r\n\r\nEND\r\n", b"SERVER_ERROR out of memory\r\n"];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut any = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        for _ in 0..100_000 {
            let mut answer = answers[any(answers.len())].to_vec();
            for _ in 0..any(4) {
                let at = any(answer.len());
                match any(3) {
                    0 => answer[at] = any(256) as u8,
                    1 => answer.insert(at, b"\r\n 019EV"[any(8)]),
                    _ => _ = answer.remove(at),
                }
            }
            let (mut reader, mut rest, mut length) = (Reader::new(b"page:/a".to_vec(), "text/html", 2), &answer[..], 0);
            while !rest.is_empty() {
                let (piece, others) = rest.split_at(1 + any(rest.len()));
                rest = others;
                let Ok(here) = reader.next(piece) else { break };
                length += piece[here].len() as u64;
            }
            if let Some((_, whole)) = reader.head() {
                assert!(length <= whole && (length == whole || !reader.is_done()), "{:?}", answer.escape_ascii().to_string());
            }
        }
    }
}
