//! What a FastCGI application answers.
use crate::Error;
use std::ops::Range;

const END: u8 = 3;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

/// The next part of an answer. The ranges are places in the buffer that was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// The answer itself: first its head, then the content.
    Content(Range<usize>),
    /// Something for the log, see [`log_line`].
    Log(Range<usize>),
    /// The answer is complete. The reader is ready for the next one on this connection.
    End(End),
    /// Everything is read, and more has to come. A connection that ends now has cut the answer off.
    More,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// What the application says about itself, like the exit status of a program.
    pub status: u32,
    /// It did not take the request at all.
    pub refused: Option<Refused>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The connection carries another request.
    Busy,
    /// It has no room for more requests.
    Overloaded,
    /// It does not answer requests, but does another job.
    Role,
}

/// Reads the records of an answer, in whatever pieces they come. It looks at nothing but their heads.
#[derive(Debug)]
pub struct Reader {
    /// The number of the request that they answer.
    number: u16,
    /// The start of a head, or of the content of the last record, whose rest has not come yet.
    held: [u8; 8],
    count: usize,
    kind: u8,
    /// So much of the record is still to come.
    content: usize,
    padding: usize,
    end: Option<End>,
}

impl Reader {
    pub fn new(number: u16) -> Self {
        Self { number, held: [0; 8], count: 0, kind: 0, content: 0, padding: 0, end: None }
    }

    /// The next part of what is in the buffer from `at` on, which moves behind it. After [`Part::End`] nothing should
    /// be left: the connection must not be used again if there is.
    #[inline]
    pub fn next(&mut self, b: &[u8], at: &mut usize) -> Result<Part, Error> {
        loop {
            let there = b.len().saturating_sub(*at);
            if self.content > 0 {
                if self.kind == END {
                    let Some([a, b, c, d, status, ..]) = self.eight(b, at) else { return Ok(Part::More) };
                    let refused = match status {
                        0 => None,
                        1 => Some(Refused::Busy),
                        2 => Some(Refused::Overloaded),
                        3 => Some(Refused::Role),
                        _ => return Err(Error::End),
                    };
                    self.end = Some(End { status: u32::from_be_bytes([a, b, c, d]), refused });
                    self.content = 0;
                    continue;
                }
                let n = self.content.min(there);
                if n == 0 {
                    return Ok(Part::More);
                }
                let part = *at..*at + n;
                *at += n;
                self.content -= n;
                match self.kind {
                    STDOUT => return Ok(Part::Content(part)),
                    STDERR => return Ok(Part::Log(part)),
                    _ => continue,
                }
            }
            if self.padding > 0 {
                let n = self.padding.min(there);
                *at += n;
                self.padding -= n;
                if self.padding > 0 {
                    return Ok(Part::More);
                }
            }
            if let Some(end) = self.end.take() {
                return Ok(Part::End(end));
            }
            let Some([version, kind, first, second, high, low, padding, _]) = self.eight(b, at) else { return Ok(Part::More) };
            if version != 1 {
                return Err(Error::Version(version));
            }
            self.content = u16::from_be_bytes([high, low]).into();
            self.padding = padding.into();
            // No other request runs here. A record that belongs to none, to one before this, or to one that is unknown, is skipped.
            let is_ours = u16::from_be_bytes([first, second]) == self.number;
            self.kind = if is_ours { kind } else { 0 };
            match self.kind {
                0 if !is_ours => {}
                STDOUT | STDERR => {}
                END if self.content == 8 => {}
                END => return Err(Error::End),
                _ => return Err(Error::Record(kind)),
            }
        }
    }

    /// The next eight bytes, as soon as they are all there.
    #[inline]
    fn eight(&mut self, b: &[u8], at: &mut usize) -> Option<[u8; 8]> {
        let rest = b.get(*at..)?;
        if self.count == 0
            && let Some(all) = rest.first_chunk()
        {
            *at += 8;
            return Some(*all);
        }
        let n = rest.len().min(8 - self.count);
        self.held[self.count..][..n].copy_from_slice(&rest[..n]);
        *at += n;
        self.count = (self.count + n) % 8;
        (self.count == 0 && n > 0).then_some(self.held)
    }
}

/// What the application wrote for the log, as one line. Control characters could fake other lines of the log.
pub fn log_line(b: &[u8]) -> String {
    String::from_utf8_lossy(b.trim_ascii()).replace(char::is_control, " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, id: u16, content: &[u8], padding: u8) -> Vec<u8> {
        let ([i, d], [high, low]) = (id.to_be_bytes(), (content.len() as u16).to_be_bytes());
        [&[1, kind, i, d, high, low, padding, 9], content, &vec![0xee; padding.into()]].concat()
    }

    /// The content, the log and the end.
    type Answer = (Vec<u8>, Vec<u8>, Option<End>);

    /// Reads an answer in pieces of this size, each in a buffer of its own.
    fn read(b: &[u8], size: usize) -> Result<Answer, Error> {
        let (mut reader, mut content, mut log, mut end) = (Reader::new(1), vec![], vec![], None);
        for piece in b.chunks(size) {
            let mut at = 0;
            loop {
                match reader.next(piece, &mut at)? {
                    Part::Content(part) => content.extend_from_slice(&piece[part]),
                    Part::Log(part) => log.extend_from_slice(&piece[part]),
                    Part::End(e) => assert_eq!(end.replace(e), None),
                    Part::More => break,
                }
            }
            assert_eq!(at, piece.len());
        }
        Ok((content, log, end))
    }

    #[test]
    fn reads_an_answer_in_any_pieces() {
        let long: Vec<u8> = (0..65_535u32).map(|n| (n % 251) as u8).collect();
        let answer = [
            record(STDOUT, 1, b"Status: 200\n\n", 3),
            record(STDERR, 1, b"PHP Warning", 255),
            record(STDOUT, 2, b"not ours", 5),
            record(11, 0, b"\x63\0\0\0\0\0\0\0", 0),
            record(STDOUT, 1, &long, 1),
            record(STDOUT, 1, b"", 8),
            record(STDERR, 1, b"", 0),
            record(END, 1, &[0, 0, 1, 2, 0, 0, 0, 0], 7),
        ]
        .concat();
        let content = [b"Status: 200\n\n", &long[..]].concat();
        for size in (1..40).chain([1000, 65_535, 65_536, answer.len()]) {
            let end = Some(End { status: 258, refused: None });
            assert_eq!(read(&answer, size), Ok((content.clone(), b"PHP Warning".to_vec(), end)), "{size}");
        }
        // Whole records are handed out whole.
        let (mut reader, mut at) = (Reader::new(1), 0);
        assert_eq!(reader.next(&answer, &mut at), Ok(Part::Content(8..21)));
        assert_eq!(at, 21);
        // However early the connection ends, it is no end of the answer.
        for cut in (0..700).chain(answer.len() - 60..answer.len()) {
            assert_eq!(read(&answer[..cut], 100).unwrap().2, None, "{cut}");
        }
    }

    #[test]
    fn reads_one_answer_after_another() {
        let answer = [record(STDOUT, 1, b"one", 5), record(END, 1, &[0; 8], 0)].concat();
        let both = answer.repeat(2);
        let (mut reader, mut at, mut ends) = (Reader::new(1), 0, vec![]);
        while ends.len() < 2 {
            if let Part::End(_) = reader.next(&both, &mut at).unwrap() {
                ends.push(at);
            }
        }
        assert_eq!(ends, [answer.len(), both.len()]);
    }

    #[test]
    fn skips_what_belongs_to_the_request_before() {
        let late = [record(STDOUT, 0x1201, b"late", 0), record(END, 0x1201, &[0; 8], 0)].concat();
        let answer = [late, record(STDOUT, 0x1202, b"ours", 4), record(END, 0x1202, &[0; 8], 0)].concat();
        let (mut reader, mut at) = (Reader::new(0x1202), 0);
        let Ok(Part::Content(part)) = reader.next(&answer, &mut at) else { panic!("no content") };
        assert_eq!(&answer[part], b"ours");
        assert_eq!(reader.next(&answer, &mut at), Ok(Part::End(End { status: 0, refused: None })));
        assert_eq!(at, answer.len());
    }

    #[test]
    fn says_why_a_request_is_refused() {
        for (status, refused) in [(1, Refused::Busy), (2, Refused::Overloaded), (3, Refused::Role)] {
            let end = read(&record(END, 1, &[0, 0, 0, 0, status, 0, 0, 0], 0), 5).unwrap().2.unwrap();
            assert_eq!(end.refused, Some(refused));
        }
    }

    #[test]
    fn finds_what_breaks_the_protocol() {
        for size in [1, 100] {
            assert_eq!(read(b"HTTP/1.1 200 OK", size), Err(Error::Version(b'H')));
            for kind in [0, 1, 2, 4, 5, 8, 9, 10, 11, 200] {
                assert_eq!(read(&record(kind, 1, b"abc", 0), size), Err(Error::Record(kind)));
            }
            for content in [&b""[..], &[0; 7], &[0; 9], &[0, 0, 0, 0, 4, 0, 0, 0]] {
                assert_eq!(read(&record(END, 1, content, 0), size), Err(Error::End));
            }
        }
        // Whatever comes, and whoever goes on after a mistake: it never panics.
        let (mut n, mut reader) = (1u32, Reader::new(1));
        for _ in 0..200_000 {
            let b: Vec<u8> = (0..n % 23)
                .map(|_| {
                    n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (n >> 24) as u8 % 9
                })
                .collect();
            n = n.wrapping_add(1);
            let mut at = 0;
            while reader.next(&b, &mut at).is_ok_and(|part| part != Part::More) {}
            assert!(at <= b.len());
        }
        assert_eq!(reader.next(b"", &mut 5), Ok(Part::More));
    }

    #[test]
    fn makes_one_line_for_the_log() {
        assert_eq!(log_line(b"PHP message: a\n127.0.0.1 - - \x1b[1m\xff\n"), "PHP message: a 127.0.0.1 - -  [1m\u{fffd}");
    }
}
