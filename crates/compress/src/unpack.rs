//! Reads what somebody else has packed, for whoever has to look at the text.
use crate::{Coding, Unzip, unzip::ROOM};
use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, enc::StandardAlloc};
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
    /// stand for, it takes no more memory than that and the window of the method, which is 128 MB at most.
    pub fn unpack(self, packed: &[u8], most: usize) -> Vec<u8> {
        self.unpack_all(packed, most).0
    }

    /// The same, and whether nobody could find more in these bytes: the text has come to its end or is as long as `most`, nothing stands
    /// behind it, and there is no second way to read it.
    pub fn unpack_all(self, packed: &[u8], most: usize) -> (Vec<u8>, bool) {
        let (mut text, is_all) = match self {
            Self::Known(Coding::Zstd) => collect(most, |take| unpack_zstd(packed, take)),
            // This byte stands for a window of up to 1 GB, and no browser reads that.
            Self::Known(Coding::Brotli) if packed.first() == Some(&0x11) => Default::default(),
            Self::Known(Coding::Brotli) => unpack_brotli(packed, most),
            // Many programs look at the head and not at the name to tell these two apart.
            _ if packed.starts_with(&GZIP) => collect(most, |take| unzip(packed, take)),
            Self::Deflate => inflate(packed, most),
            Self::Known(Coding::Gzip) => Some(inflate(packed, most)).filter(|(_, is_all)| *is_all).unwrap_or_default(),
        };
        text.truncate(most);
        (text, is_all)
    }

    /// The few bytes that somebody finds who unpacks what is not packed at all, one text for each way to read it. Some applications say gzip of
    /// bytes that are encrypted, or write packed ones as if they were letters. Nothing: somebody could find more than that.
    pub fn scraps(self, bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        /// So much comes out of noise before no reader goes on.
        const FEW: usize = 1024;
        /// The second byte of gzip, and of older ways to pack that programs for gzip read too.
        const SECOND: [u8; 5] = [0x8b, 0x9d, 0x9e, 0xa0, 0x1e];
        /// The head of gzip. Some leave it out without a look at it.
        const HEAD: usize = 10;
        let is_file = bytes.first() == Some(&GZIP[0]) && bytes.get(1).is_none_or(|second| SECOND.contains(second));
        // Programs that look at no head are written for deflate, and some of them go on after a mistake.
        if !matches!(self, Self::Known(Coding::Gzip)) || is_file {
            return None;
        }
        let mut found = Vec::new();
        for (has_head, start) in [(true, 0), (false, 0), (false, HEAD)] {
            let (text, _) = collect(FEW + 1, |take| Unzip::new(has_head, 15).read(bytes.get(start..).unwrap_or_default(), take));
            match text.len() {
                0 => {}
                1..=FEW => found.push(text),
                _ => return None,
            }
        }
        Some(found)
    }
}

const GZIP: [u8; 2] = [0x1f, 0x8b];

/// Gives `read` something that takes the pieces of a text and says when there is enough. `read` says whether it came to the end.
fn collect(most: usize, read: impl FnOnce(&mut dyn FnMut(&[u8]) -> bool) -> bool) -> (Vec<u8>, bool) {
    let mut text = Vec::new();
    let has_ended = read(&mut |piece| {
        text.extend_from_slice(piece);
        text.len() >= most
    });
    let is_all = has_ended || text.len() >= most;
    (text, is_all)
}

/// Several files of gzip one after the other are one text, and most applications read all of them. Zeros may fill up the space behind them.
fn unzip(mut packed: &[u8], take: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    /// Nobody packs a text into more of them, and each one takes time, even with nothing in it.
    const FILES: usize = 10_000;
    let mut left = FILES;
    while packed.starts_with(&GZIP) && left > 0 {
        let mut unzip = Unzip::default();
        unzip.read(packed, &mut *take);
        if !unzip.has_ended() {
            return false;
        }
        (packed, left) = (&packed[unzip.used()..], left - 1);
    }
    packed.iter().all(|byte| *byte == 0)
}

/// The head of zlib belongs to deflate, but some leave it out, and some do not expect it.
fn inflate(packed: &[u8], most: usize) -> (Vec<u8>, bool) {
    let read = |has_head| {
        let mut unzip = Unzip::new(has_head, 15);
        let (text, _) = collect(most, |take| unzip.read(packed, take));
        let is_over = unzip.has_ended() || text.len() >= most;
        (text, is_over, unzip.used() == packed.len())
    };
    let has_head = packed.first().is_some_and(|first| first & 15 == 8);
    let (text, is_over, is_used_up) = read(has_head);
    let is_all = is_over && (is_used_up || text.len() >= most) && !(has_head && read(false).1);
    (text, is_all)
}

/// The library gives nothing of what came before a mistake that it finds in the same call. So it gets one block at a time.
fn unpack_zstd(packed: &[u8], take: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    /// The library asks for the head of the next block together with a block.
    const HEAD: usize = 3;
    let (mut engine, mut room, mut at, mut wanted) = (DCtx::create(), Vec::with_capacity(ROOM), 0, 1);
    loop {
        let mut from = InBuffer::around(&packed[at..packed.len().min(at + wanted)]);
        let result = engine.decompress_stream(&mut OutBuffer::around(&mut room), &mut from);
        at += from.pos;
        let Ok(more) = result else { return false };
        // A full room may mean that there is more, also when all bytes are read.
        if take(&room) || at == packed.len() && room.len() < room.capacity() {
            return more == 0;
        }
        wanted = if more > HEAD { more - HEAD } else { more.max(1) };
    }
}

fn unpack_brotli(packed: &[u8], most: usize) -> (Vec<u8>, bool) {
    /// So many bytes the library may have read ahead when it finds a mistake.
    const AHEAD: usize = 16;
    let mut brotli = Brotli::default();
    match brotli.read(packed, most) {
        BrotliResult::ResultFailure => {
            // It keeps what came right before the mistake, but not when that is all it knows of.
            let (mut again, end) = (Brotli::default(), brotli.at);
            for end in end.saturating_sub(AHEAD)..=end {
                if matches!(again.read(&packed[..end], most), BrotliResult::ResultFailure) {
                    break;
                }
            }
            let is_all = again.text.len() >= most;
            (again.text, is_all)
        }
        result => {
            let is_all = matches!(result, BrotliResult::ResultSuccess) && brotli.at == packed.len() || brotli.text.len() >= most;
            (brotli.text, is_all)
        }
    }
}

struct Brotli {
    state: BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>,
    /// How much of the packed bytes it has read.
    at: usize,
    total: usize,
    text: Vec<u8>,
}

impl Default for Brotli {
    fn default() -> Self {
        let state = BrotliState::new(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
        Self { state, at: 0, total: 0, text: Vec::new() }
    }
}

impl Brotli {
    /// Reads on in these bytes, which begin with those of the last time.
    fn read(&mut self, packed: &[u8], most: usize) -> BrotliResult {
        loop {
            let mut end = self.text.len();
            self.text.resize(end + ROOM, 0);
            let (mut left, mut room) = (packed.len() - self.at, ROOM);
            let (at, total, state) = (&mut self.at, &mut self.total, &mut self.state);
            let result = BrotliDecompressStream(&mut left, at, packed, &mut room, &mut end, &mut self.text, total, state);
            self.text.truncate(end);
            if self.text.len() >= most || !matches!(result, BrotliResult::NeedsMoreOutput) {
                return result;
            }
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
    fn keeps_what_came_before_a_mistake() {
        let zstd = b"\x28\xb5\x2f\xfd\x20\x01\x08\x00\x00a\x07\x00\x00";
        assert_eq!(Packing::Known(Coding::Zstd).unpack_all(zstd, 100), (b"a".to_vec(), false));
        // Whatever comes behind them, the first bytes stand for the same text.
        let text: Vec<u8> = (0..9_000u32).flat_map(|number| (number * 7919 % 10_007).to_string().into_bytes()).collect();
        for (packing, bytes) in packed(&text) {
            for length in (1..bytes.len()).step_by(bytes.len() / 60) {
                let (start, noise) = (packing.unpack(&bytes[..length], usize::MAX), [&bytes[..length], &[0xff; 40]].concat());
                let (more, is_all) = packing.unpack_all(&noise, usize::MAX);
                assert!(text.starts_with(&start) && more.starts_with(&start) && !is_all, "{packing:?} after {length} bytes");
            }
        }
    }

    #[test]
    fn says_whether_somebody_could_find_more() {
        let text = b"a text of a few words, a text of a few words";
        let text_of = |files: usize| files * text.len();
        let is_all = |packing: Packing, bytes: &[u8]| packing.unpack_all(bytes, 1000).1;
        for (packing, bytes) in packed(text) {
            assert_eq!(packing.unpack_all(&bytes, 1000), (text.to_vec(), true), "{packing:?}");
            assert_eq!(packing.unpack_all(&bytes, 9), (text[..9].to_vec(), true), "{packing:?} with a limit");
            assert!(!is_all(packing, &bytes[..bytes.len() - 1]), "{packing:?} without its end");
            assert!(!is_all(packing, &[&bytes[..], b"more"].concat()), "{packing:?} with more behind it");
            assert!(!is_all(packing, b"") && !is_all(packing, b"{\"name\": \"a text\"}"), "{packing:?} of something else");
        }
        let (gzip, zlib) = (Packing::Known(Coding::Gzip), compress_to_vec_zlib(text, 6));
        let whole = packed(text).into_iter().find(|(packing, _)| matches!(packing, Packing::Known(Coding::Gzip))).unwrap().1;
        assert!(is_all(gzip, &[&whole[..], &whole, &[0; 100]].concat()) && is_all(Packing::Deflate, &whole) && is_all(gzip, &zlib));
        // Some read a file with a sign that the standard keeps for later, and some do not.
        let mut signed = whole.clone();
        signed[3] |= 0x80;
        assert!(!is_all(gzip, &signed) && !is_all(gzip, &[&whole[..], &signed].concat()));
        // Each of many files takes time, and nobody needs that many.
        let (text, is_all) = gzip.unpack_all(&whole.repeat(10_001), usize::MAX);
        assert_eq!((text.len(), is_all), (text_of(10_000), false));
    }

    #[test]
    fn knows_what_nobody_can_unpack() {
        let gzip = Packing::Known(Coding::Gzip);
        let as_letters = |bytes: &[u8]| bytes.iter().map(|byte| char::from(*byte)).collect::<String>().into_bytes();
        let long: Vec<u8> = (0..3000u32).map(|n| b'a' + (n * n % 101 % 26) as u8).collect();
        for (packing, bytes) in packed(&long) {
            assert_eq!(packing.scraps(&bytes), None, "{packing:?}");
            if matches!(packing, Packing::Known(Coding::Gzip)) {
                assert!(gzip.scraps(&as_letters(&bytes)).is_some() && Packing::Deflate.scraps(&as_letters(&bytes)).is_none());
            }
        }
        // Encrypted bytes that an application sends with this name.
        let noise = [0x7a, 0xcc, 0x31, 0x79, 0x4c, 0x57, 0x56, 0x75, 0x59, 0x30, 0x87, 0x6f, 0x88, 0x3a];
        assert_eq!(gzip.scraps(&noise).map(|found| found[0].clone()), Some(vec![0xe3, 0x08, 0x93]));
        // Older ways that programs for gzip know, and a text without a head or behind one that is none, whatever follows it.
        let behind = |rest: &[u8]| [&[0x1f; 10][..], &compress_to_vec(&long, 6), rest].concat();
        let bare = [&compress_to_vec(&long, 6)[..], b"more"].concat();
        for bytes in [&b"\x1f\x9d\x90a"[..], b"\x1f\xa0a", b"\x1f\x1ea", b"\x1f", &bare, &behind(&[0; 8]), &behind(b""), &behind(&[1; 99])]
        {
            assert_eq!(gzip.scraps(bytes), None, "{bytes:?}");
        }
        // A short one is told.
        for bytes in
            [compress_to_vec(b"hidden", 6), compress_to_vec_zlib(b"hidden", 6), [&[9; 10][..], &compress_to_vec(b"hidden", 6)].concat()]
        {
            assert!(gzip.scraps(&bytes).is_none_or(|found| found.contains(&b"hidden".to_vec())), "{bytes:?}");
        }
    }

    #[test]
    fn two_ways_to_read_it_are_a_doubt() {
        // With the head of zlib these are 65,506 bytes as they are. Without it, a first piece of 29 bytes and a second one with another text.
        let mut inner = vec![b'z'; 65_506];
        let hidden = compress_to_vec(b"hidden", 6);
        inner[27..27 + hidden.len()].copy_from_slice(&hidden);
        let (a, b) = inner.iter().fold((1u32, 0u32), |(a, b), byte| ((a + u32::from(*byte)) % 65_521, (b + a + u32::from(*byte)) % 65_521));
        let bytes = [&[8, 29, 0, 0xe2, 0xff, 0x1d, 0][..], &inner, &[3, 0], &(b << 16 | a).to_be_bytes()].concat();
        let (text, is_all) = Packing::Deflate.unpack_all(&bytes, usize::MAX);
        assert!(text == inner && !is_all);
        let (mut unzip, mut other) = (Unzip::new(false, 15), Vec::new());
        unzip.read(&bytes, |piece| {
            other.extend_from_slice(piece);
            false
        });
        assert!(other.ends_with(b"hidden") && unzip.has_ended());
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
