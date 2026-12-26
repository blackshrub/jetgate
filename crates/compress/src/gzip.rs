//! gzip (RFC 1952): up to level 6 with our own engine, above that with the zlib that is written in Rust.
use crate::{Then, deflate::Deflate, room};
use zlib_rs::{DeflateConfig, DeflateFlush, Status, crc32::crc32};

/// A gzip file, not a zlib one.
const GZIP: i32 = 16;

/// The head that is written has no extras.
pub const HEAD: usize = 10;
const HAS_NAME: u8 = 8;

/// Fills this much behind the head with the name of a file, which only says something to whoever unpacks one.
pub fn pad(head: &mut [u8], room: &mut [u8]) {
    head[3] |= HAS_NAME;
    room.fill(b'-');
    room[room.len() - 1] = 0;
}

pub enum Gzip {
    Own(Box<Own>),
    Zlib(zlib_rs::Deflate),
}

pub struct Own {
    engine: Deflate,
    sum: u32,
    length: u32,
    has_head: bool,
}

impl Gzip {
    pub fn new(level: u8) -> Self {
        if level <= 6 {
            return Self::Own(Box::new(Own { engine: Deflate::new(), sum: 0, length: 0, has_head: false }));
        }
        let config = DeflateConfig { level: level.min(9).into(), window_bits: GZIP + 15, ..DeflateConfig::default() };
        Self::Zlib(zlib_rs::Deflate::new_with_config(config))
    }

    pub fn begin(&mut self, length: Option<u64>) {
        match self {
            Self::Own(own) => {
                own.engine.begin(length);
                (own.sum, own.length, own.has_head) = (0, 0, false);
            }
            Self::Zlib(engine) => engine.reset(),
        }
    }

    pub fn add(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        match self {
            Self::Own(own) => own.add(text, then, out),
            Self::Zlib(engine) => with_zlib(engine, text, then, out),
        }
    }
}

impl Own {
    fn add(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        if !self.has_head {
            self.has_head = true;
            // Deflate, no name, no time, an unknown system.
            out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
        }
        (self.sum, self.length) = (crc32(self.sum, text), self.length.wrapping_add(text.len() as u32));
        self.engine.add(text, out);
        match then {
            Then::More => (),
            Then::Pause => self.engine.pause(out),
            Then::Nothing => {
                self.engine.end(out);
                out.extend_from_slice(&self.sum.to_le_bytes());
                out.extend_from_slice(&self.length.to_le_bytes());
            }
        }
    }
}

fn with_zlib(engine: &mut zlib_rs::Deflate, mut text: &[u8], then: Then, out: &mut Vec<u8>) {
    let flush = match then {
        Then::More => DeflateFlush::NoFlush,
        Then::Pause => DeflateFlush::SyncFlush,
        Then::Nothing => DeflateFlush::Finish,
    };
    loop {
        let (start, read, written) = (out.len(), engine.total_in(), engine.total_out());
        out.resize(start + room(text.len()), 0);
        let status = engine.compress(text, &mut out[start..], flush);
        let is_full = engine.total_out() - written == (out.len() - start) as u64;
        out.truncate(start + (engine.total_out() - written) as usize);
        text = &text[(engine.total_in() - read) as usize..];
        let is_over = match then {
            Then::Nothing => !matches!(status, Ok(Status::Ok)),
            _ => text.is_empty() && !is_full,
        };
        if is_over || status.is_err() {
            return;
        }
    }
}
