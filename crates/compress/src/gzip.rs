//! gzip (RFC 1952): up to level 6 with our own engine, above that with the zlib that is written in Rust.
use crate::{Common, Then, deflate::Deflate, follow::Follow, room};
use std::sync::Arc;
use zlib_rs::{DeflateConfig, DeflateFlush, Status, crc32::crc32};

/// A gzip file, not a zlib one.
const GZIP: i32 = 16;

/// The last level that our own engine takes care of.
pub const LAST_OWN: u8 = 6;

/// The head that is written has no extras.
pub const HEAD: usize = 10;

/// Fills this much between two whole bytes with blocks that hold nothing. One that is not compressed takes five bytes. With one, two or
/// three in front of it that have the codes that everybody knows, it takes six, seven or nine.
pub fn pad(room: &mut [u8]) {
    const LONGER: [&[u8]; 5] = [
        b"",
        b"\x02\0\0\0\xff\xff",
        b"\x02\x08\0\0\0\xff\xff",
        b"\x02\0\0\0\xff\xff\x02\x08\0\0\0\xff\xff",
        b"\x02\x08\x20\0\0\0\0\xff\xff",
    ];
    let longer = LONGER[room.len() % 5];
    let (first, rest) = room.split_at_mut(longer.len());
    first.copy_from_slice(longer);
    rest.chunks_exact_mut(5).for_each(|block| block.copy_from_slice(b"\0\0\0\xff\xff"));
}

pub enum Gzip {
    Own(Own),
    Zlib(zlib_rs::Deflate),
}

pub struct Own {
    sum: u32,
    length: u32,
    /// How long the answer will be, if that is known.
    expected: Option<u64>,
    /// What other answers say too, if that is known.
    common: Option<Arc<Common>>,
    /// The engine that makes use of it, and the one for all other texts. Each is only made when it is needed.
    follow: Option<Box<Follow>>,
    engine: Option<Box<Deflate>>,
    /// The first of the two has written the last part. Only behind a pause the other one may go on.
    is_following: bool,
    is_free: bool,
    is_new: bool,
}

/// Behind a pause, a part that is shorter than this is not worth a new block with the codes of the site.
const PART: usize = 2048;

impl Gzip {
    pub fn new(level: u8) -> Self {
        if level <= LAST_OWN {
            return Self::Own(Own {
                sum: 0,
                length: 0,
                expected: None,
                common: None,
                follow: None,
                engine: None,
                is_following: false,
                is_free: true,
                is_new: true,
            });
        }
        let config = DeflateConfig { level: level.min(9).into(), window_bits: GZIP + 15, ..DeflateConfig::default() };
        Self::Zlib(zlib_rs::Deflate::new_with_config(config))
    }

    pub fn begin(&mut self, length: Option<u64>) {
        match self {
            Self::Own(own) => {
                (own.sum, own.length, own.expected) = (0, 0, length);
                (own.is_free, own.is_new) = (true, true);
            }
            Self::Zlib(engine) => engine.reset(),
        }
    }

    pub fn share(&mut self, common: Option<Arc<Common>>) {
        if let Self::Own(own) = self {
            own.common = common;
        }
    }

    pub fn new_bytes(&self) -> Option<usize> {
        let Self::Own(own) = self else { return None };
        own.follow.as_ref().filter(|_| own.is_following).map(|follow| follow.fresh())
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
        let is_new = std::mem::take(&mut self.is_new);
        if is_new {
            // Deflate, no name, no time, an unknown system.
            out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
        }
        (self.sum, self.length) = (crc32(self.sum, text), self.length.wrapping_add(text.len() as u32));
        let common = self.common.as_ref();
        if std::mem::replace(&mut self.is_free, then == Then::Pause) {
            let is_following = common.is_some() && (text.len() >= PART || is_new && then == Then::Nothing);
            // The one that goes on has not seen what the other one wrote, so it begins anew.
            if is_new || is_following != self.is_following {
                self.is_following = is_following;
                match common.filter(|_| is_following) {
                    Some(common) => self.follow.get_or_insert_with(|| Box::new(Follow::new())).begin(common),
                    None => self.engine.get_or_insert_with(|| Box::new(Deflate::new())).begin(self.expected.filter(|_| is_new)),
                }
            }
        }
        if let (true, Some(common), Some(engine)) = (self.is_following, common, &mut self.follow) {
            engine.add(common, text, out);
            match then {
                Then::More => (),
                Then::Pause => engine.pause(common, out),
                Then::Nothing => engine.end(common, out),
            }
        } else if let Some(engine) = &mut self.engine {
            engine.add(text, out);
            match then {
                Then::More => (),
                Then::Pause => engine.pause(out),
                Then::Nothing => engine.end(out),
            }
        }
        if then == Then::Nothing {
            out.extend_from_slice(&self.sum.to_le_bytes());
            out.extend_from_slice(&self.length.to_le_bytes());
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
