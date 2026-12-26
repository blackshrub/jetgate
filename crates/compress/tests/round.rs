//! What goes in comes out again, read by decoders that share no code with the encoders.
use compress::{Coding, Encoder, LEAST_PADDING, Then};
use std::{array::from_fn, io::Read, sync::LazyLock};
use zstd_safe::{DCtx, InBuffer, OutBuffer};

fn read(coding: Coding, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        Coding::Zstd => _ = ruzstd::decoding::StreamingDecoder::new(bytes).unwrap().read_to_end(&mut out).unwrap(),
        Coding::Brotli => _ = brotli_decompressor::Decompressor::new(bytes, 4096).read_to_end(&mut out).unwrap(),
        Coding::Gzip => {
            let end = bytes.len() - 8;
            out = miniz_oxide::inflate::decompress_to_vec(&bytes[head(bytes)..end]).unwrap();
            assert_eq!(bytes[end + 4..], (out.len() as u32).to_le_bytes());
            assert_eq!(bytes[end..end + 4], sum(&out).to_le_bytes());
        }
    }
    out
}

/// The length of the head of a gzip file, which may have a name.
fn head(bytes: &[u8]) -> usize {
    assert_eq!(bytes[..3], [0x1f, 0x8b, 8]);
    match bytes[3] {
        0 => 10,
        8 => 10 + bytes[10..].iter().position(|&byte| byte == 0).unwrap() + 1,
        other => panic!("extras {other}"),
    }
}

/// CRC-32, as plain as it can be.
fn sum(bytes: &[u8]) -> u32 {
    static TABLE: LazyLock<[u32; 256]> =
        LazyLock::new(|| from_fn(|byte| (0..8).fold(byte as u32, |sum, _| if sum & 1 == 1 { sum >> 1 ^ 0xedb8_8320 } else { sum >> 1 })));
    let table = &*TABLE;
    !bytes.iter().fold(!0, |sum, &byte| sum >> 8 ^ table[(sum as u8 ^ byte) as usize])
}

/// A page like others: tags that come back, words, and numbers that do not.
fn page(length: usize, mut seed: u32) -> Vec<u8> {
    let words = [
        "<li class=\"item\">",
        "</li>\n",
        "price",
        " and ",
        "the ",
        "<a href=\"/products/",
        "\">",
        "</a>",
        "bottle",
        "glass",
        "{\"id\":",
        ",",
    ];
    let mut text = Vec::with_capacity(length + 32);
    while text.len() < length {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        match words.get(seed as usize % 16) {
            Some(word) => text.extend_from_slice(word.as_bytes()),
            None => text.extend_from_slice(seed.to_string().as_bytes()),
        }
    }
    text.truncate(length);
    text
}

/// Nothing in it comes back.
fn noise(length: usize, seed: u32) -> Vec<u8> {
    page(length, seed).iter().zip(1u32..).map(|(c, n)| (n.wrapping_mul(2_654_435_761) >> 13) as u8 ^ c).collect()
}

fn encoders() -> impl Iterator<Item = (Coding, u8, Encoder)> {
    let levels = |coding| match coding {
        Coding::Zstd => &[1, 3, 19][..],
        Coding::Brotli => &[0, 1, 5, 9, 11],
        Coding::Gzip => &[1, 5, 9],
    };
    Coding::ALL.into_iter().flat_map(move |coding| levels(coding).iter().map(move |&level| (coding, level, Encoder::new(coding, level))))
}

#[test]
fn whole_answers() {
    for (coding, level, mut encoder) in encoders() {
        for length in [0, 1, 2, 15, 16, 100, 1000, 4096, 20_000, 65_535, 65_536, 200_000] {
            for text in [page(length, 7), vec![b'a'; length], noise(length, 9)] {
                for told in [Some(length as u64), None] {
                    let mut out = b"kept".to_vec();
                    encoder.begin(told);
                    encoder.add(&text, Then::Nothing, &mut out);
                    assert_eq!(out[..4], *b"kept");
                    assert!(read(coding, &out[4..]) == text, "{coding:?} {level}, {length} bytes, {told:?}");
                    assert!(out.len() < length + length / 10 + 64, "{coding:?} {level} makes {} of {length} bytes", out.len());
                }
            }
        }
    }
}

/// Where the search, the codes or the blocks of our own engine come to a limit.
#[test]
fn texts_at_the_limits() {
    let mut encoder = Encoder::new(Coding::Gzip, 5);
    let mut check = |name: &str, text: &[u8]| {
        for parts in [&[][..], &[1, 2, 3000, 20_000, 0, 1, 40_000, 0, 65_535, 65_536, 7]] {
            let (mut out, mut rest) = (Vec::new(), text);
            encoder.begin(Some(text.len() as u64));
            for &length in parts {
                let (part, after) = rest.split_at(rest.len().min(length));
                rest = after;
                encoder.add(part, if length % 3 == 0 { Then::Pause } else { Then::More }, &mut out);
            }
            encoder.add(rest, Then::Nothing, &mut out);
            assert!(read(Coding::Gzip, &out) == text, "{name}, {} bytes, {} parts", text.len(), parts.len());
        }
    };
    for length in (0..=300).chain([32_767, 32_768, 32_769, 65_534, 65_535, 65_536, 65_537, 98_303, 98_304, 98_305, 131_072, 400_000]) {
        check("page", &page(length, 7));
        check("one letter", &vec![b'a'; length]);
        check("noise", &noise(length, 9));
    }
    // It comes back after exactly this many bytes. 32,768 is the furthest that the format can say.
    for far in [1, 2, 3, 4, 5, 7, 8, 9, 255, 256, 257, 258, 32_000, 32_766, 32_767, 32_768, 32_769, 32_770, 65_535, 65_536, 65_537] {
        check(&format!("again after {far}"), &noise(far, 3).repeat(3));
    }
    // Each letter comes as often as the two before it together. The best codes would be longer than the format allows.
    let (mut text, mut before, mut now) = (Vec::new(), 1, 1);
    for letter in 0..22u8 {
        text.resize(text.len() + now, letter * 11);
        (before, now) = (now, before + now);
    }
    let mixed: Vec<u8> = (0..text.len()).map(|at| text[at * 7919 % text.len()]).collect();
    check("fibonacci", &mixed);
}

/// The length of an answer must not tell a visitor what somebody else has got before.
#[test]
fn nothing_is_left_of_the_text_before() {
    let text = page(50_000, 11);
    for (coding, level, mut encoder) in encoders() {
        let make = |encoder: &mut Encoder, text: &[u8]| {
            let mut out = Vec::new();
            encoder.begin(Some(text.len() as u64));
            encoder.add(text, Then::Nothing, &mut out);
            out
        };
        let alone = make(&mut encoder, &text);
        for before in [&text[..], &text[20_000..], &noise(70_000, 2), b"", b"short"] {
            make(&mut encoder, before);
            assert!(make(&mut encoder, &text) == alone, "{coding:?} {level} after {} bytes", before.len());
        }
        assert!(make(&mut Encoder::new(coding, level), &text) == alone, "{coding:?} {level}, a new one");
    }
}

#[test]
fn padding_makes_answers_longer_and_nothing_else() {
    let text = page(30_000, 5);
    for (coding, level, mut encoder) in encoders() {
        let mut make = |padding, parts: &[(usize, Then)]| {
            let (mut out, mut rest) = (b"kept".to_vec(), &text[..]);
            encoder.begin(Some(text.len() as u64));
            if padding > 0 {
                encoder.pad(padding);
            }
            for &(length, then) in parts {
                let (part, after) = rest.split_at(length);
                rest = after;
                encoder.add(part, then, &mut out);
                assert!(then != Then::Pause || so_far(coding, &out[4..]) == text.len() - rest.len(), "{coding:?} {level}");
            }
            assert_eq!(out[..4], *b"kept");
            assert!(read(coding, &out[4..]) == text, "{coding:?} {level} with {padding}");
            out.len()
        };
        let ways = [
            &[(30_000, Then::Nothing)][..],
            &[(10, Then::Pause), (29_990, Then::Nothing)],
            &[(0, Then::More), (100, Then::More), (9_900, Then::More), (20_000, Then::Pause), (0, Then::Nothing)],
        ];
        for parts in ways {
            let length = make(0, parts);
            for padding in [LEAST_PADDING, 9, 10, 57, 107, 300] {
                let more = make(padding, parts) - length;
                assert!(more.abs_diff(padding) <= usize::from(coding == Coding::Brotli) * 2, "{coding:?} {level}: {more} for {padding}");
            }
        }
    }
}

#[test]
fn every_part_can_be_read_when_it_is_sent() {
    let text = page(100_000, 3);
    for (coding, level, mut encoder) in encoders() {
        // An answer that was given up must not leave anything behind.
        encoder.begin(None);
        encoder.add(b"nobody wants to see this", Then::More, &mut Vec::new());
        encoder.begin(None);
        let (mut out, mut rest) = (Vec::new(), &text[..]);
        for length in [1, 2, 3000, 20_000, 0, 1, 40_000, 0] {
            let (part, after) = rest.split_at(length);
            rest = after;
            encoder.add(part, Then::Pause, &mut out);
            assert_eq!(so_far(coding, &out), text.len() - rest.len(), "{coding:?} {level}");
        }
        encoder.add(rest, Then::More, &mut out);
        encoder.add(&[], Then::Nothing, &mut out);
        assert!(read(coding, &out) == text, "{coding:?} {level}");
    }
}

/// How much a visitor can read who has only this much of an answer.
fn so_far(coding: Coding, bytes: &[u8]) -> usize {
    let mut count = 0;
    let mut out = [0; 4096];
    match coding {
        Coding::Zstd => {
            // The other decoder holds back as much as it may still have to look at. This one is that of the browsers.
            let (mut decoder, mut from) = (DCtx::create(), InBuffer::around(bytes));
            loop {
                let mut to = OutBuffer::around(&mut out[..]);
                decoder.decompress_stream(&mut to, &mut from).unwrap();
                match to.pos() {
                    0 => break,
                    more => count += more,
                }
            }
        }
        Coding::Brotli => {
            let mut decoder = brotli_decompressor::Decompressor::new(bytes, 4096);
            while let Ok(more @ 1..) = decoder.read(&mut out) {
                count += more;
            }
        }
        Coding::Gzip => {
            let mut state = miniz_oxide::inflate::stream::InflateState::new_boxed(miniz_oxide::DataFormat::Raw);
            let mut rest = &bytes[head(bytes)..];
            loop {
                let done = miniz_oxide::inflate::stream::inflate(&mut state, rest, &mut out, miniz_oxide::MZFlush::None);
                rest = &rest[done.bytes_consumed..];
                count += done.bytes_written;
                if done.bytes_written == 0 {
                    break;
                }
            }
        }
    }
    count
}
