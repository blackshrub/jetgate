//! What clients, applications and rule updates have packed. What we pack ourselves has to come back as it was.
#![no_main]
use compress::{Coding, Encoder, Packing, Then, Unzip};
use jetgate_fuzz::{grown, pieces};
use libfuzzer_sys::fuzz_target;
use zstd_safe::{DCtx, InBuffer, OutBuffer};

/// A few bytes can stand for gigabytes, and nobody asks for more than this at once.
const MOST: usize = 1 << 20;

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    let kind = usize::from(kind);
    match (kind % 4, kind & 4) {
        (3, _) => read(Packing::Deflate, rest),
        (at, 0) => read(Packing::Known(Coding::ALL[at]), rest),
        (at, _) => come_back(Coding::ALL[at], &grown(rest, 1 << 16)),
    }
});

/// Whatever the bytes are, there is no more text than was asked for, and a smaller limit only cuts it off.
fn read(packing: Packing, input: &[u8]) {
    let (pieces, packed) = pieces(input);
    let text = packing.unpack(packed, MOST);
    assert!(text.len() <= MOST);
    let few = text.len() / 3;
    assert!(packing.unpack(packed, few) == text[..few], "a smaller limit gives another text");
    // The first bytes stand for the same text, whatever comes behind them.
    let start = packing.unpack(&packed[..packed.len() * 2 / 3], MOST);
    // What is no gzip, although it says so, only counts if it is whole.
    let is_named_wrong = matches!(packing, Packing::Known(Coding::Gzip)) && !packed.starts_with(&[0x1f, 0x8b]);
    assert!(is_named_wrong || text.starts_with(&start), "a mistake takes away what came before it");
    if let (Packing::Known(Coding::Zstd), Some(whole)) = (packing, at_once(packed)) {
        assert!(text == whole, "a part of the text is missing");
    }
    assert!(unzip(&[packed]) == unzip(&pieces), "one piece and many give another text");
}

/// The same library with room for the whole text, so that nothing has to wait in it. `None` if that is not enough, or if it is broken.
fn at_once(packed: &[u8]) -> Option<Vec<u8>> {
    let (mut engine, mut text, mut from) = (DCtx::create(), Vec::with_capacity(MOST), InBuffer::around(packed));
    {
        let mut room = OutBuffer::around(&mut text);
        while from.pos < packed.len() {
            engine.decompress_stream(&mut room, &mut from).ok()?;
            if room.pos() == room.capacity() {
                return None;
            }
        }
    }
    Some(text)
}

fn unzip(pieces: &[&[u8]]) -> (Vec<u8>, bool) {
    let (mut unzip, mut text) = (Unzip::default(), Vec::new());
    let take = |part: &[u8], text: &mut Vec<u8>| {
        text.extend_from_slice(part);
        text.len() >= MOST
    };
    let wants_more = pieces.iter().all(|piece| unzip.read(piece, |part| take(part, &mut text)));
    text.truncate(MOST);
    (text, wants_more)
}

fn come_back(coding: Coding, text: &[u8]) {
    let (mut encoder, mut packed) = (Encoder::new(coding, 5), Vec::new());
    encoder.begin(None);
    encoder.add(text, Then::Nothing, &mut packed);
    assert!(Packing::Known(coding).unpack(&packed, MOST) == text, "{coding:?} gives back another text");
}
