//! What goes in comes out again, read by decoders that share no code with the encoders.
mod tools;

use compress::{Coding, Encoder, LEAST_PADDING, Then};
use tools::{noise, page, read, so_far};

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

#[test]
fn brotli_needs_room_only_for_what_it_writes() {
    let text = vec![b'a'; 128 * 1024];
    let mut encoder = Encoder::new(Coding::Brotli, 5);
    let mut out = Vec::new();
    encoder.begin(Some(text.len() as u64));
    for part in text.chunks(32 * 1024) {
        encoder.add(part, Then::More, &mut out);
    }
    encoder.add(&[], Then::Nothing, &mut out);
    assert!(out.capacity() < 1024);
    assert!(read(Coding::Brotli, &out) == text);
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
            for padding in [LEAST_PADDING, 10, 11, 12, 13, 14, 57, 107, 300] {
                let more = make(padding, parts) - length;
                assert!(more.abs_diff(padding) <= usize::from(coding == Coding::Brotli) * 2, "{coding:?} {level}: {more} for {padding}");
            }
        }
    }
}

#[test]
fn each_part_can_have_a_padding_of_its_own() {
    use Then::{More, Nothing, Pause};
    // The long parts fill blocks, which then come out in the middle of a text.
    let ways = [
        &[(3000, Pause), (1, Pause), (0, Pause), (40_000, Pause), (20, Nothing)][..],
        &[(200_000, More), (10, More), (150_000, More), (90_000, More), (5, Pause), (100_000, More), (0, Nothing)],
        &[(0, More), (1, More), (70_000, More), (70_000, Nothing)],
    ];
    for (coding, level, mut encoder) in encoders() {
        for parts in ways {
            let text = page(parts.iter().map(|(length, _)| length).sum(), 11);
            let mut make = |least: Option<usize>| {
                let (mut out, mut rest, mut lengths) = (Vec::new(), &text[..], Vec::new());
                encoder.begin(Some(text.len() as u64));
                for (number, &(length, then)) in parts.iter().enumerate() {
                    let (part, after) = rest.split_at(length);
                    (rest, _) = (after, least.map(|least| encoder.pad(least + number)));
                    let start = out.len();
                    encoder.add(part, then, &mut out);
                    assert!(then != Pause || so_far(coding, &out) == text.len() - rest.len(), "{coding:?} {level}");
                    lengths.push(out.len() - start);
                }
                assert!(read(coding, &out) == text, "{coding:?} {level} with {least:?}");
                lengths
            };
            let (none, plain) = (make(None), make(Some(LEAST_PADDING)));
            assert!(none.iter().sum::<usize>() < plain.iter().sum());
            for least in [10, 11, 57, 258, 300] {
                for ((number, length), plain) in make(Some(least)).into_iter().enumerate().zip(&plain) {
                    // Whatever comes out is longer by what was asked for, and nothing is as it was.
                    let more = length - plain;
                    let is_right = more.abs_diff(least - LEAST_PADDING) <= usize::from(coding == Coding::Brotli && number == 0) * 2;
                    assert!(is_right || length == 0 && *plain == 0, "{coding:?} {level}, part {number}: {more} for {least}");
                }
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
