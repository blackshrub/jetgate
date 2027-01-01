//! Makes answers smaller, in the codings that browsers understand.
//!
//! It does no input or output: every call gets a piece of text and adds what comes out of it to a buffer.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod brotli;
mod choice;
mod common;
mod deflate;
mod follow;
mod gzip;
mod huffman;
mod learn;
mod search;
mod unpack;
mod unzip;
mod window;
mod zstd;

pub use choice::{Codings, quality, wanted};
pub use common::Common;
pub use learn::learn;
use std::sync::Arc;
pub use unpack::Packing;
pub use unzip::Unzip;

/// The one that takes the least time comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Coding {
    /// As small as gzip at its best, in a fraction of the time.
    Zstd,
    /// The smallest for texts that are compressed once and sent often.
    Brotli,
    /// Everybody understands it.
    Gzip,
}

impl Coding {
    pub const ALL: [Self; 3] = [Self::Zstd, Self::Brotli, Self::Gzip];

    /// Whether an encoder makes use of what answers have in common.
    pub const fn shares(self, level: u8) -> bool {
        matches!(self, Self::Gzip) && level <= gzip::LAST_OWN
    }

    /// As `Accept-Encoding` and `Content-Encoding` call it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }

    fn is_called(self, name: &[u8]) -> bool {
        name.eq_ignore_ascii_case(self.name().as_bytes()) || self == Self::Gzip && name.eq_ignore_ascii_case(b"x-gzip")
    }
}

/// What comes after a piece of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// More, so there is no hurry to give anything out.
    More,
    /// Nobody knows. The visitor should be able to read all that is here.
    Pause,
    Nothing,
}

/// Compresses one answer after the other. Its memory is made once.
pub struct Encoder {
    coding: Coding,
    level: u8,
    engine: Engine,
    /// So many bytes without a meaning are still to be written.
    padding: usize,
    /// Nothing of the answer has come out yet, so its head comes first.
    is_new: bool,
    /// What has come out ends in the middle of a block.
    is_open: bool,
}

/// The shortest padding there is. In gzip, nothing that says nothing is eight bytes long.
pub const LEAST_PADDING: usize = 9;

enum Engine {
    Zstd(zstd::Zstd),
    /// Boxed, because it is much larger than the others.
    Brotli(Box<brotli::Brotli>),
    Gzip(gzip::Gzip),
}

impl Encoder {
    /// Levels as everybody knows them: 1 to 19 for zstd, 0 to 11 for Brotli, 1 to 9 for gzip.
    pub fn new(coding: Coding, level: u8) -> Self {
        let engine = match coding {
            Coding::Zstd => Engine::Zstd(zstd::Zstd::new(level)),
            Coding::Brotli => Engine::Brotli(Box::new(brotli::Brotli::new(level))),
            Coding::Gzip => Engine::Gzip(gzip::Gzip::new(level)),
        };
        Self { coding, level, engine, padding: 0, is_new: true, is_open: false }
    }

    pub fn coding(&self) -> Coding {
        self.coding
    }

    /// Whether `new` would make the same again.
    pub fn is_for(&self, coding: Coding, level: u8) -> bool {
        (self.coding, self.level) == (coding, level)
    }

    /// Starts a new answer, whether the last one came to its end or not. With its length it can be made smaller and faster.
    pub fn begin(&mut self, length: Option<u64>) {
        (self.padding, self.is_new, self.is_open) = (0, true, false);
        match &mut self.engine {
            Engine::Zstd(engine) => engine.begin(length),
            Engine::Brotli(engine) => engine.begin(length),
            Engine::Gzip(engine) => engine.begin(length),
        }
    }

    /// Makes the next part that comes out so many bytes longer, which every decoder skips. When their number cannot be foreseen, and each
    /// part that goes out alone has its own, nobody learns from the lengths what an answer says.
    pub fn pad(&mut self, bytes: usize) {
        self.padding = bytes.max(LEAST_PADDING);
    }

    /// Tells the encoder what all answers have in common that it gets from now on, or that nothing is known about them. Only our own
    /// engine for gzip makes use of it.
    pub fn share(&mut self, common: Option<Arc<Common>>) {
        if let Engine::Gzip(engine) = &mut self.engine {
            engine.share(common);
        }
    }

    /// How many bytes of the last answer were not known before, if anything was known about it.
    pub fn new_bytes(&self) -> Option<usize> {
        if let Engine::Gzip(engine) = &self.engine { engine.new_bytes() } else { None }
    }

    /// Adds the next piece, and writes what comes out of it. After `Then::Nothing` only `begin` may follow.
    pub fn add(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        if let (Engine::Brotli(engine), 1.., true) = (&mut self.engine, self.padding, self.is_new) {
            // Its head does not fill a byte, so only the library itself can write behind it.
            engine.pad(self.padding, out);
            (self.padding, self.is_new) = (0, false);
        }
        // The padding stands between two blocks, so what is left of the last one comes first.
        let is_due = self.padding > 0 && self.is_open;
        if is_due {
            self.write(&[], Then::Pause, out);
        }
        let start = out.len();
        out.resize(start + self.padding, 0);
        self.write(text, then, out);
        let first = start + self.padding;
        if out.len() == first && !is_due {
            // It waits until something comes.
            return out.truncate(start);
        }
        if self.padding > 0 {
            self.fill(start, out);
        }
        self.is_new = false;
    }

    fn write(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        let start = out.len();
        match &mut self.engine {
            Engine::Zstd(engine) => engine.add(text, then, out),
            Engine::Brotli(engine) => engine.add(text, then, out),
            Engine::Gzip(engine) => engine.add(text, then, out),
        }
        self.is_open = then == Then::More && (self.is_open || out.len() > start);
    }

    /// Writes the padding into the room that was left for it, behind the head if that has just come.
    fn fill(&mut self, start: usize, out: &mut [u8]) {
        let first = start + self.padding;
        let head = match self.coding {
            _ if !self.is_new => 0,
            Coding::Zstd => zstd::head(&out[first..]),
            _ => gzip::HEAD,
        };
        out.copy_within(first..first + head, start);
        let room = &mut out[start + head..first + head];
        match self.coding {
            Coding::Zstd => zstd::pad(room),
            Coding::Brotli => brotli::pad(room),
            Coding::Gzip => gzip::pad(room),
        }
        self.padding = 0;
    }
}

/// Room for what may come out of this much text at once. If it is not enough, there is a second round.
fn room(length: usize) -> usize {
    length + length / 128 + 128
}
