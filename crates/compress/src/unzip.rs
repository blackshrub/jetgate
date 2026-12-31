//! Reads what somebody else has compressed with gzip, or with the same method and another head.
use zlib_rs::{Inflate, InflateFlush, Status};

/// So much text comes out at a time.
pub const ROOM: usize = 16 * 1024;

pub struct Unzip {
    engine: Inflate,
    has_ended: bool,
    room: Vec<u8>,
}

impl Default for Unzip {
    fn default() -> Self {
        // The 16 stand for the head and the end that gzip has.
        Self::new(true, 15 + 16)
    }
}

impl Unzip {
    /// For a text with the head that these bits of the window stand for, or with none.
    pub fn new(has_head: bool, window: u8) -> Self {
        Self { engine: Inflate::new(has_head, window), has_ended: false, room: vec![0; ROOM] }
    }

    /// How many bytes it has read.
    pub fn used(&self) -> usize {
        usize::try_from(self.engine.total_in()).unwrap_or(usize::MAX)
    }

    /// Whether the text came to its end, and the sum behind it is right.
    pub fn has_ended(&self) -> bool {
        self.has_ended
    }

    /// Hands over the text of these bytes, piece by piece, until `take` has enough. Returns whether it wants more bytes.
    pub fn read(&mut self, mut bytes: &[u8], mut take: impl FnMut(&[u8]) -> bool) -> bool {
        loop {
            let (read, written) = (self.engine.total_in(), self.engine.total_out());
            let status = self.engine.decompress(bytes, &mut self.room, InflateFlush::NoFlush);
            let length = (self.engine.total_out() - written) as usize;
            bytes = &bytes[(self.engine.total_in() - read) as usize..];
            self.has_ended = matches!(status, Ok(Status::StreamEnd));
            // What came out before a mistake is text as well.
            if length > 0 && take(&self.room[..length]) || matches!(status, Ok(Status::StreamEnd) | Err(_)) {
                return false;
            }
            if length < self.room.len() && (bytes.is_empty() || matches!(status, Ok(Status::BufError))) {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Coding, Encoder, Then};

    #[test]
    fn gives_back_what_was_there() {
        let text: Vec<u8> = (0..60_000u32).flat_map(|i| (i % 977).to_string().into_bytes()).collect();
        let (mut encoder, mut zipped) = (Encoder::new(Coding::Gzip, 6), Vec::new());
        encoder.begin(None);
        encoder.add(&text, Then::Nothing, &mut zipped);
        for size in [1, 100, zipped.len()] {
            let (mut unzip, mut out) = (Unzip::default(), Vec::new());
            let mut take = |text: &[u8]| {
                out.extend_from_slice(text);
                false
            };
            let ends = zipped.chunks(size).filter(|part| !unzip.read(part, &mut take)).count();
            assert_eq!((out == text, ends), (true, 1), "in pieces of {size}");
        }
        // Whoever has enough does not have to read the rest.
        let mut seen = 0;
        let mut take = |text: &[u8]| {
            seen += text.len();
            true
        };
        assert!(!Unzip::default().read(&zipped, &mut take));
        assert_eq!(seen, ROOM);
        assert!(!Unzip::default().read(b"<html><head>", |_| false));
    }
}
