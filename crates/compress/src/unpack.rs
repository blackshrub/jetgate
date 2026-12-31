//! Reads what somebody else has packed, for whoever has to look at the text.
use crate::{Coding, Unzip, unzip::ROOM};
use std::io::Read;
use zstd_safe::{DCtx, InBuffer, OutBuffer};

/// How an answer is packed.
#[derive(Debug, Clone, Copy)]
pub enum Packing {
    Known(Coding),
    /// Nobody packs like this here, but applications do.
    Deflate,
}

impl Packing {
    /// What a line `Content-Encoding` says, if that can be read.
    pub fn named(name: &[u8]) -> Option<Self> {
        let known = Coding::ALL.into_iter().find(|coding| coding.is_called(name)).map(Self::Known);
        known.or_else(|| name.eq_ignore_ascii_case(b"deflate").then_some(Self::Deflate))
    }

    /// The first `most` bytes of the text, or what there is before the place where it is broken or cut off. However much a few bytes
    /// stand for, it takes no more memory than that and the window of the method, which is 16 MB at most.
    pub fn unpack(self, packed: &[u8], most: usize) -> Vec<u8> {
        let mut text = Vec::new();
        let take = |piece: &[u8]| {
            text.extend_from_slice(piece);
            text.len() >= most
        };
        match self {
            Self::Known(Coding::Gzip) => unzip(packed, take),
            // The head of zlib belongs to it, but some leave that out.
            Self::Deflate => _ = Unzip::new(packed.first().is_some_and(|first| first & 15 == 8), 15).read(packed, take),
            Self::Known(Coding::Zstd) => unpack_zstd(packed, take),
            // This byte stands for a window of up to 1 GB, and no browser reads that.
            Self::Known(Coding::Brotli) if packed.first() == Some(&0x11) => {}
            Self::Known(Coding::Brotli) => _ = brotli::Decompressor::new(packed, ROOM).take(most as u64).read_to_end(&mut text),
        }
        text.truncate(most);
        text
    }
}

/// Several files of gzip one after the other are one text, and most applications read all of them.
fn unzip(mut packed: &[u8], mut take: impl FnMut(&[u8]) -> bool) {
    let mut has_enough = false;
    while packed.starts_with(&[0x1f, 0x8b]) && !has_enough {
        let mut unzip = Unzip::default();
        unzip.read(packed, |piece| {
            has_enough = take(piece);
            has_enough
        });
        packed = &packed[unzip.used().clamp(1, packed.len())..];
    }
}

fn unpack_zstd(packed: &[u8], mut take: impl FnMut(&[u8]) -> bool) {
    let (mut engine, mut room, mut from) = (DCtx::create(), Vec::with_capacity(ROOM), InBuffer::around(packed));
    loop {
        let is_broken = engine.decompress_stream(&mut OutBuffer::around(&mut room), &mut from).is_err();
        // A full room may mean that there is more, also when all bytes are read.
        if take(&room) || is_broken || from.pos == packed.len() && room.len() < room.capacity() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Encoder, Then};
    use miniz_oxide::deflate::{compress_to_vec, compress_to_vec_zlib};

    fn packed(text: &[u8]) -> Vec<(Packing, Vec<u8>)> {
        let known = Coding::ALL.map(|coding| {
            let (mut encoder, mut out) = (Encoder::new(coding, 5), Vec::new());
            encoder.begin(None);
            encoder.add(text, Then::Nothing, &mut out);
            (Packing::Known(coding), out)
        });
        let deflated = [compress_to_vec_zlib(text, 6), compress_to_vec(text, 6)].map(|bytes| (Packing::Deflate, bytes));
        known.into_iter().chain(deflated).collect()
    }

    #[test]
    fn reads_every_file_of_several() {
        let zip = |text: &[u8]| {
            let (mut encoder, mut out) = (Encoder::new(Coding::Gzip, 5), Vec::new());
            encoder.begin(None);
            encoder.add(text, Then::Nothing, &mut out);
            out
        };
        let (gzip, bytes) = (Packing::Known(Coding::Gzip), [zip(b"one "), zip(b""), zip(b"two")].concat());
        assert_eq!(gzip.unpack(&bytes, usize::MAX), b"one two");
        assert_eq!(gzip.unpack(&bytes, 5), b"one t");
        // What is no gzip behind it is no text.
        assert_eq!(gzip.unpack(&[&bytes[..], b"three"].concat(), usize::MAX), b"one two");
    }

    #[test]
    fn gives_the_text_as_far_as_it_goes() {
        // Nothing in it comes again, so every part of the packed bytes stands for some text.
        let mut seed = 1u32;
        let numbers = (0..200_000).flat_map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 20).to_string().into_bytes()
        });
        let text: Vec<u8> = numbers.collect();
        for (packing, mut bytes) in packed(&text) {
            assert!(packing.unpack(&bytes, usize::MAX) == text, "{packing:?}");
            assert!(packing.unpack(&bytes, 100_000) == text[..100_000], "{packing:?} with a limit");
            let half = packing.unpack(&bytes[..bytes.len() / 2], usize::MAX);
            assert!(half.len() > 100_000 && text.starts_with(&half), "{packing:?} has {} bytes in its first half", half.len());
            if let Packing::Known(Coding::Gzip) = packing {
                // The length at the end is wrong, and browsers show the page all the same.
                *bytes.last_mut().unwrap() ^= 1;
                assert!(packing.unpack(&bytes, usize::MAX) == text, "{packing:?} with a wrong end");
            }
        }
        let named =
            ["GZIP", "x-gzip", "deflate", "br", "zstd", "identity", "gzip, br"].map(|name| Packing::named(name.as_bytes()).is_some());
        assert_eq!(named, [true, true, true, true, true, false, false]);
    }

    #[test]
    fn a_bomb_takes_no_more_room_than_it_may() {
        for (packing, bytes) in packed(&vec![b'a'; 16 << 20]) {
            let text = packing.unpack(&bytes, 1000);
            assert!(text == [b'a'; 1000] && text.capacity() <= ROOM, "{packing:?} takes {}", text.capacity());
        }
        assert!(Packing::Known(Coding::Brotli).unpack(&[0x11, 30, 0, 0], 1000).is_empty());
    }
}
