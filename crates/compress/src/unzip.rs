//! Reads what somebody else has compressed with gzip.
use zlib_rs::{Inflate, InflateFlush, Status};

/// So much text comes out at a time.
const ROOM: usize = 16 * 1024;

pub struct Unzip {
    engine: Inflate,
    room: Vec<u8>,
}

impl Default for Unzip {
    fn default() -> Self {
        // The 16 stand for the head and the end that gzip has.
        Self { engine: Inflate::new(true, 15 + 16), room: vec![0; ROOM] }
    }
}

impl Unzip {
    /// Hands over the text of these bytes, piece by piece, until `take` has enough. Returns whether it wants more bytes.
    pub fn read(&mut self, mut bytes: &[u8], mut take: impl FnMut(&[u8]) -> bool) -> bool {
        loop {
            let (read, written) = (self.engine.total_in(), self.engine.total_out());
            let Ok(status) = self.engine.decompress(bytes, &mut self.room, InflateFlush::NoFlush) else { return false };
            let length = (self.engine.total_out() - written) as usize;
            bytes = &bytes[(self.engine.total_in() - read) as usize..];
            if length > 0 && take(&self.room[..length]) || status == Status::StreamEnd {
                return false;
            }
            if length < self.room.len() && (bytes.is_empty() || status == Status::BufError) {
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
