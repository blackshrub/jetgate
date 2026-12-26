//! gzip (RFC 1952), with the zlib that is written in Rust.
use crate::{Then, room};
use zlib_rs::{Deflate, DeflateConfig, DeflateFlush, Status};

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

pub struct Gzip(Deflate);

impl Gzip {
    pub fn new(level: u8) -> Self {
        let config = DeflateConfig { level: i32::from(level.clamp(1, 9)), window_bits: GZIP + 15, ..DeflateConfig::default() };
        Self(Deflate::new_with_config(config))
    }

    pub fn begin(&mut self) {
        self.0.reset();
    }

    pub fn add(&mut self, mut text: &[u8], then: Then, out: &mut Vec<u8>) {
        let flush = match then {
            Then::More => DeflateFlush::NoFlush,
            Then::Pause => DeflateFlush::SyncFlush,
            Then::Nothing => DeflateFlush::Finish,
        };
        loop {
            let (start, read, written) = (out.len(), self.0.total_in(), self.0.total_out());
            out.resize(start + room(text.len()), 0);
            let status = self.0.compress(text, &mut out[start..], flush);
            let is_full = self.0.total_out() - written == (out.len() - start) as u64;
            out.truncate(start + (self.0.total_out() - written) as usize);
            text = &text[(self.0.total_in() - read) as usize..];
            let is_over = match then {
                Then::Nothing => !matches!(status, Ok(Status::Ok)),
                _ => text.is_empty() && !is_full,
            };
            if is_over || status.is_err() {
                return;
            }
        }
    }
}
