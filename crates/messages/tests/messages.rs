//! Everything is read in pieces, because that is how it comes from the network.

use messages::{Kind, Message, Messages, Next, Packed, Wrong, agreed, close};
use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::deflate::core::{CompressorOxide, TDEFLFlush, compress, create_comp_flags_from_zip_params};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::time::{Duration, Instant};

const KEEPS: Packed = Packed { client_forgets: false, server_forgets: false };
const FORGETS: Packed = Packed { client_forgets: true, server_forgets: true };
const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// Kind, content, and whether it was cut.
type Found = Vec<(Kind, Vec<u8>, bool)>;

thread_local! {
    /// The bytes of memory that this thread has now, and the most that it has had.
    static MEMORY: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}

fn count(change: isize) {
    let _ = MEMORY.try_with(|memory| {
        let (now, most) = memory.get();
        memory.set((now + change, most.max(now + change)));
    });
}

struct Counting;

// SAFETY: every call goes on to the allocator of the system as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller keeps the rules of this method, which are the same.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: as above.
        unsafe { System.dealloc(place, layout) }
    }

    unsafe fn realloc(&self, place: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size as isize - layout.size() as isize);
        // SAFETY: as above.
        unsafe { System.realloc(place, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Numbers that are the same in every run.
struct Random(Cell<u64>);

impl Random {
    fn number(&self) -> u64 {
        let mut number = self.0.get();
        number ^= number << 13;
        number ^= number >> 7;
        number ^= number << 17;
        self.0.set(number);
        number.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&self, end: usize) -> usize {
        (((self.number() >> 32) * end as u64) >> 32) as usize
    }

    fn one_in(&self, all: usize) -> bool {
        self.below(all) == 0
    }

    fn pick<'a, T>(&self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }

    fn bytes(&self, length: usize) -> Vec<u8> {
        (0..length).map(|_| (self.number() >> 56) as u8).collect()
    }

    /// Words that repeat, with characters of one to four bytes.
    fn text(&self, length: usize) -> Vec<u8> {
        let mut text = String::new();
        while text.len() < length {
            let word = *self.pick(&["a", "Hello ", "ä", "€", "😀", "{\"name\":"]);
            text.push_str(if text.len() + word.len() <= length { word } else { "x" });
        }
        text.into_bytes()
    }

    fn mask(&self, is_client: bool) -> Option<[u8; 4]> {
        is_client.then(|| if self.one_in(10) { [0; 4] } else { (self.number() as u32).to_ne_bytes() })
    }
}

fn side(is_client: bool, packed: Option<Packed>, most: usize) -> Messages {
    if is_client { Messages::of_client(packed, most) } else { Messages::of_server(packed, most) }
}

/// Writes a frame, byte by byte and with nothing of the crate.
fn frame(out: &mut Vec<u8>, first: u8, content: &[u8], mask: Option<[u8; 4]>) {
    out.push(first);
    let masked = if mask.is_some() { 0x80 } else { 0 };
    match content.len() {
        short @ ..=125 => out.push(masked | short as u8),
        middle @ ..=0xffff => {
            out.push(masked | 126);
            out.extend((middle as u16).to_be_bytes());
        }
        long => {
            out.push(masked | 127);
            out.extend((long as u64).to_be_bytes());
        }
    }
    out.extend(mask.iter().flatten());
    let mask = mask.unwrap_or_default();
    out.extend(content.iter().enumerate().map(|(at, byte)| byte ^ mask[at % 4]));
}

fn compressor() -> CompressorOxide {
    CompressorOxide::new(create_comp_flags_from_zip_params(6, -15, 0))
}

/// Packs a message that may refer to those before, without the last four bytes.
fn flushed(compressor: &mut CompressorOxide, content: &[u8]) -> Vec<u8> {
    let mut packed = vec![0; content.len() * 2 + 1000];
    let (_, read, written) = compress(compressor, content, &mut packed, TDEFLFlush::Sync);
    assert_eq!(read, content.len());
    packed.truncate(written);
    assert_eq!(packed.split_off(written - 4), [0, 0, 0xff, 0xff]);
    packed
}

/// The same with blocks that hold the bytes as they are.
fn stored(content: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    for piece in content.chunks(65_535) {
        let length = piece.len() as u16;
        packed.push(0);
        packed.extend(length.to_le_bytes());
        packed.extend((!length).to_le_bytes());
        packed.extend_from_slice(piece);
    }
    packed.push(0);
    packed
}

/// The same with a last block, for senders that cannot flush.
fn finished(content: &[u8]) -> Vec<u8> {
    let mut packed = compress_to_vec(content, 6);
    packed.push(0);
    packed
}

/// Reads all bytes in pieces of `size`: the messages, how many bytes may go on, and the mistake.
fn read(messages: &mut Messages, bytes: &[u8], size: usize) -> (Found, usize, Option<Wrong>) {
    let (mut found, mut gone, mut wrong) = (Vec::new(), 0, None);
    for piece in bytes.chunks(size) {
        let next = messages.read(piece, &mut |message| {
            found.push((message.kind, message.content.to_vec(), message.is_cut));
            true
        });
        gone += next.may_go;
        wrong = next.wrong;
    }
    (found, gone, wrong)
}

#[test]
fn heartbeats_inside_a_message_are_released_exactly_once() {
    for client in [true, false] {
        let mask = client.then_some([1, 2, 3, 4]);
        let (mut start, mut ping, mut pong, mut end) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        frame(&mut start, 0x01, b"hi", mask);
        frame(&mut ping, 0x89, &[7; 125], mask);
        frame(&mut pong, 0x8a, b"", mask);
        frame(&mut end, 0x80, b"!", mask);
        let middle = [ping.as_slice(), pong.as_slice()].concat();
        for split in 0..=middle.len() {
            let mut messages = side(client, None, 100);
            let mut controls = Vec::new();
            let mut sent = Vec::new();
            let mut waiting = Vec::new();
            for part in [&start[..], &middle[..split], &middle[split..]] {
                waiting.extend_from_slice(part);
                let next = messages.read_with_controls(part, &mut |_| panic!("incomplete message"), Some(&mut controls), &mut || false);
                assert_eq!(next.may_go, 0);
                for range in &controls {
                    sent.extend_from_slice(&waiting[range.clone()]);
                }
                for range in controls.iter().rev() {
                    waiting.drain(range.clone());
                }
            }
            assert_eq!(sent, middle);
            assert_eq!(waiting, start);
            let next = messages.read_with_controls(&end, &mut |message| message.content == b"hi!", Some(&mut controls), &mut || false);
            assert_eq!(next.may_go, start.len() + end.len());
            assert!(controls.is_empty());
        }
        let whole = [start, middle, end].concat();
        let mut controls = Vec::new();
        let next = side(client, None, 100).read_with_controls(&whole, &mut |_| true, Some(&mut controls), &mut || false);
        assert_eq!(next.may_go, whole.len());
        assert!(controls.is_empty());
    }
}

#[test]
fn whoever_stops_between_two_messages_misses_nothing() {
    let random = Random(Cell::new(0x5709));
    for _ in 0..200 {
        let is_client = random.one_in(2);
        let mut bytes = Vec::new();
        for number in 0..random.below(12) {
            let mask = random.mask(is_client);
            match random.below(5) {
                0 => frame(&mut bytes, 0x89, &random.bytes(random.below(126)), mask),
                1 => {
                    frame(&mut bytes, 0x01, b"two ", mask);
                    frame(&mut bytes, 0x8a, b"", mask);
                    frame(&mut bytes, 0x80, b"parts", mask);
                }
                _ => frame(&mut bytes, 0x81, format!("message {number}").as_bytes(), mask),
            }
        }
        let refused = random.pick(&["message 3", "nothing"]).as_bytes();
        let (mut whole, mut found) = (side(is_client, None, 100), Vec::new());
        let all = whole.read(&bytes, &mut |message| {
            found.push(message.content.to_vec());
            message.content != refused
        });
        assert_eq!(all.read, bytes.len());
        let (mut messages, mut heard, mut at, mut went, mut stops) = (side(is_client, None, 100), Vec::new(), 0, 0, 0);
        loop {
            // The bytes come in pieces, and after each message it is enough.
            let end = (at + 1 + random.below(60)).min(bytes.len());
            let mut judge = |message: Message<'_>| {
                heard.push(message.content.to_vec());
                message.content != refused
            };
            let next = messages.read_with_controls(&bytes[at..end], &mut judge, None, &mut || true);
            stops += usize::from(next.read < end - at);
            // Only the last message and what came inside it is held back when somebody else has to judge it.
            assert!(next.last <= next.may_go && (next.last > 0) == (next.may_go > 0));
            if next.read < end - at {
                let (stop, start) = (at + next.read, at + next.read - next.last);
                assert!(matches!(bytes[start] & 15, 1 | 9 | 10), "{start} to {stop}");
                assert_eq!(
                    bytes[start] >> 7 == 1,
                    bytes[start..stop].len() == 2 + usize::from(bytes[start + 1] & 127) + usize::from(is_client) * 4
                );
            }
            (at, went) = (at + next.read, went + next.may_go);
            if at == bytes.len() {
                assert_eq!((heard, went, next.is_refused, next.wrong), (found, all.may_go, all.is_refused, all.wrong), "{stops} stops");
                break;
            }
        }
    }
}

#[test]
fn the_examples_of_the_standards_come_out_right() {
    let hello = || vec![(Kind::Text, b"Hello".to_vec(), false)];
    let binary = |length: usize| vec![(Kind::Binary, vec![7; length], false)];
    let long = |head: &[u8], length: usize| [head, &vec![7; length]].concat();
    for (bytes, is_client, expected) in [
        // RFC 6455, section 5.7.
        (vec![0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f], false, hello()),
        (vec![0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58], true, hello()),
        (vec![0x01, 0x03, 0x48, 0x65, 0x6c, 0x80, 0x02, 0x6c, 0x6f], false, hello()),
        (vec![0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f], false, vec![]),
        (vec![0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58], true, vec![]),
        (long(&[0x82, 0x7e, 0x01, 0x00], 256), false, binary(256)),
        (long(&[0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0], 65_536), false, binary(65_536)),
        // RFC 7692, section 7.2.3: one block, two fragments, the window of the message before, a stored
        // block, a last block, two blocks, and an empty message.
        (vec![0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00], false, hello()),
        (vec![0x41, 0x03, 0xf2, 0x48, 0xcd, 0x80, 0x04, 0xc9, 0xc9, 0x07, 0x00], false, hello()),
        (vec![0xc1, 7, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0, 0xc1, 5, 0xf2, 0x00, 0x11, 0x00, 0x00], false, [hello(), hello()].concat()),
        (vec![0xc1, 0x0b, 0, 5, 0, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0], false, hello()),
        (vec![0xc1, 0x08, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00], false, hello()),
        (vec![0xc1, 0x0d, 0xf2, 0x48, 0x05, 0, 0, 0, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0x00], false, hello()),
        (vec![0xc1, 0x01, 0x00], false, vec![(Kind::Text, vec![], false)]),
    ] {
        for size in [1, 2, 3, bytes.len()] {
            let mut messages = side(is_client, Some(KEEPS), 100_000);
            assert_eq!(read(&mut messages, &bytes, size), (expected.clone(), bytes.len(), None));
        }
    }
}

#[test]
fn every_mistake_has_its_number() {
    // The number, how many bytes before the mistake may go on, what was agreed on, and what the server sends.
    let mistakes: &[(u16, usize, Option<Packed>, &[u8])] = &[
        (1002, 0, None, &[0x81, 0x80, 1, 2, 3, 4]),
        // Lengths that need fewer bytes, or that are out of range.
        (1002, 0, None, &[0x82, 126, 0, 125]),
        (1002, 0, None, &[0x82, 127, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
        (1002, 0, None, &[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        // Fragments and control frames in the wrong place or form.
        (1002, 0, None, &[0x80, 0]),
        (1002, 0, None, &[0x01, 0, 0x81, 0]),
        (1002, 0, None, &[0x09, 0]),
        (1002, 0, None, &[0x89, 126, 0, 126]),
        (1002, 2, None, &[0x89, 0, 0x83, 0]),
        (1002, 3, None, &[0x82, 1, 7, 0x8b, 0]),
        // The reserved bits.
        (1002, 0, Some(KEEPS), &[0xa1, 0]),
        (1002, 0, Some(KEEPS), &[0x91, 0]),
        (1002, 0, None, &[0xc1, 0]),
        (1002, 0, Some(KEEPS), &[0xc9, 0]),
        (1002, 0, Some(KEEPS), &[0x41, 0, 0xc0, 0]),
        // Close frames.
        (1002, 0, None, &[0x88, 1, 3]),
        (1002, 2, None, &[0x88, 0, 0x89, 0]),
        // Text that is not UTF-8, or ends inside a character.
        (1007, 0, None, &[0x81, 1, 0xff]),
        (1007, 0, None, &[0x81, 1, 0xc3]),
        // Packed: an unknown block, an end inside a block, no block at all, a reference to before the
        // beginning, something behind a last block, and a reference to a message that is forgotten.
        (1007, 0, Some(KEEPS), &[0xc1, 1, 0xff]),
        (1007, 0, Some(KEEPS), &[0xc1, 2, 0xf2, 0x48]),
        (1007, 0, Some(KEEPS), &[0xc1, 0]),
        (1007, 0, Some(KEEPS), &[0xc1, 4, 2, 2, 0, 0]),
        (1007, 0, Some(KEEPS), &[0xc1, 14, 0xf3, 72, 0xcd, 0xc9, 0xc9, 7, 0, 0xf2, 72, 0xcd, 0xc9, 0xc9, 7, 0]),
        (1007, 9, Some(FORGETS), &[0xc1, 7, 0xf2, 72, 0xcd, 0xc9, 0xc9, 7, 0, 0xc1, 5, 0xf2, 0, 17, 0, 0]),
    ];
    for &(code, may_go, packed, bytes) in mistakes {
        for size in [1, bytes.len()] {
            let mut messages = side(false, packed, 1000);
            let (_, gone, wrong) = read(&mut messages, bytes, size);
            assert_eq!((wrong.map(|wrong| wrong.code), gone), (Some(code), may_go), "{bytes:x?}");
            // It stays wrong.
            assert_eq!(messages.read(&[0x89, 0], &mut |_| true), Next { read: 2, may_go: 0, last: 0, is_refused: false, wrong });
        }
    }
    let (_, _, wrong) = read(&mut side(true, None, 10), &[0x81, 0], 2);
    assert_eq!(wrong.map(|wrong| wrong.code), Some(1002));

    let close = |code: u16| {
        let [high, low] = code.to_be_bytes();
        read(&mut side(false, None, 10), &[0x88, 2, high, low], 4).2.map(|wrong| wrong.code)
    };
    for code in [1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999] {
        assert_eq!(close(code), None, "{code}");
    }
    for code in [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65_535] {
        assert_eq!(close(code), Some(1002), "{code}");
    }
}

#[test]
fn a_close_frame_completes_the_message_that_it_interrupts() {
    // The last byte of the text is half a character.
    let bytes = [0x01, 4, b'H', b'e', b'l', 0xc3, 0x89, 0, 0x88, 0];
    let expected = (vec![(Kind::Text, b"Hel".to_vec(), true)], bytes.len(), None);
    assert_eq!(read(&mut side(false, None, 100), &bytes, 1), expected);

    let next = side(false, None, 100).read(&bytes, &mut |_| false);
    assert_eq!(next, Next { read: bytes.len(), may_go: 0, last: 0, is_refused: true, wrong: None });
}

#[test]
fn a_close_frame_is_written_for_both_sides() {
    let mut out = Vec::new();
    close(Wrong { code: 1002, reason: "Hello" }, None, &mut out);
    assert_eq!(out, [0x88, 7, 3, 0xea, b'H', b'e', b'l', b'l', b'o']);

    // A reason that is too long ends behind a whole character.
    let mut out = Vec::new();
    close(Wrong { code: 1009, reason: "ä".repeat(100).leak() }, Some(MASK), &mut out);
    assert_eq!((out[1], out.len()), (0x80 | 124, 6 + 124));
    assert_eq!(read(&mut side(true, None, 10), &out, 1), (vec![], out.len(), None));
}

#[test]
fn what_was_agreed_on_is_understood() {
    let ask = |values: &[&str]| agreed(values.iter().map(|value| value.as_bytes()));
    assert_eq!(ask(&[]), Ok(None));
    assert_eq!(ask(&[" , "]), Ok(None));
    assert_eq!(ask(&["permessage-deflate"]), Ok(Some(KEEPS)));
    assert_eq!(
        ask(&["", "Permessage-Deflate ;SERVER_no_context_takeover; client_max_window_bits=\"12\" ,"]),
        Ok(Some(Packed { client_forgets: false, server_forgets: true }))
    );
    assert_eq!(
        ask(&["permessage-deflate; client_no_context_takeover; server_max_window_bits = 8"]),
        Ok(Some(Packed { client_forgets: true, server_forgets: false }))
    );
    for value in [
        "x-webkit-deflate-frame",
        "permessage-deflate, permessage-bzip2",
        "permessage-deflate, permessage-deflate",
        "permessage-deflate; client_max_window_bits=16",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; client_no_context_takeover=1",
        "permessage-deflate; something",
    ] {
        assert_eq!(ask(&[value]), Err(()), "{value}");
    }
    assert_eq!(ask(&["permessage-deflate", "permessage-deflate"]), Err(()));
}

#[test]
fn random_conversations_come_out_as_they_went_in() {
    let random = Random(Cell::new(0x17a));
    for round in 0..1000 {
        let (is_client, forgets) = (random.one_in(2), random.one_in(2));
        // The other side does the opposite, which must not matter.
        let packed = Packed { client_forgets: forgets == is_client, server_forgets: forgets != is_client };
        let packed = (!random.one_in(4)).then_some(packed);
        let packing = random.below(3);
        let most = *random.pick(&[0, 1, 50, 3000, 200_000]);
        let mut compressor = compressor();

        let (mut bytes, mut expected) = (Vec::new(), Found::new());
        // Up to these places everything may go on, after so many messages.
        let mut ends = vec![(0, 0)];
        let control = |bytes: &mut Vec<u8>| {
            let content = random.bytes(random.below(126));
            frame(bytes, *random.pick(&[0x89, 0x8a]), &content, random.mask(is_client));
        };
        for _ in 0..=random.below(8) {
            let length = match random.below(10) {
                0 => *random.pick(&[65_535, 65_536, 100_000]),
                _ => random.below(*random.pick(&[2, 130, 5000])),
            };
            let is_text = random.one_in(2);
            let mut content = if is_text || random.one_in(2) { random.text(length) } else { random.bytes(length) };
            let is_packed = packed.is_some() && !random.one_in(3);
            let sent = match packing {
                _ if !is_packed => content.clone(),
                0 => stored(&content),
                1 => finished(&content),
                _ => {
                    if forgets {
                        compressor.reset();
                    }
                    flushed(&mut compressor, &content)
                }
            };

            let mut first = if is_text { 1 } else { 2 };
            if is_packed {
                first |= 0x40;
            }
            let mut rest = &sent[..];
            while random.one_in(2) {
                let (piece, after) = rest.split_at(random.below(rest.len() + 1));
                frame(&mut bytes, first, piece, random.mask(is_client));
                (first, rest) = (0, after);
                if random.one_in(3) {
                    control(&mut bytes);
                }
            }
            frame(&mut bytes, first | 0x80, rest, random.mask(is_client));

            let is_cut = content.len() > most;
            content.truncate(most);
            while is_text && std::str::from_utf8(&content).is_err() {
                content.pop();
            }
            expected.push((if is_text { Kind::Text } else { Kind::Binary }, content, is_cut));
            ends.push((bytes.len(), expected.len()));
            while random.one_in(3) {
                control(&mut bytes);
                ends.push((bytes.len(), expected.len()));
            }
        }
        if random.one_in(3) {
            close(Wrong { code: 1001, reason: "" }, random.mask(is_client), &mut bytes);
            ends.push((bytes.len(), expected.len()));
        }

        let refused = if random.one_in(4) { random.below(expected.len()) } else { usize::MAX };
        let size = *random.pick(&[1, 7, 300, 20_000, bytes.len()]);
        let mut messages = side(is_client, packed, most);
        let (mut found, mut read, mut gone) = (Found::new(), 0, 0);
        while read < bytes.len() {
            let some = (1 + random.below(size)).min(bytes.len() - read);
            let next = messages.read(&bytes[read..][..some], &mut |message| {
                found.push((message.kind, message.content.to_vec(), message.is_cut));
                found.len() <= refused
            });
            read += some;
            gone += next.may_go;
            let end = ends.iter().rev().find(|(end, after)| *end <= read && *after <= refused);
            assert_eq!(Some(gone), end.map(|(end, _)| *end), "round {round}");
            assert_eq!((next.is_refused, next.wrong), (found.len() > refused, None), "round {round}");
        }
        expected.truncate(refused.saturating_add(1));
        assert!(found == expected, "round {round}");
    }
}

#[test]
fn changed_frames_do_no_harm() {
    const MOST: usize = 1000;
    let random = Random(Cell::new(0x17a1));
    let mut compressor = compressor();
    let mut pack = |_| {
        compressor.reset();
        flushed(&mut compressor, &random.text(random.below(5000)))
    };
    let packed: Vec<Vec<u8>> = (0..50).map(&mut pack).collect();
    for _ in 0..100_000 {
        let is_client = random.one_in(2);
        let mut bytes = Vec::new();
        for _ in 0..2 {
            let usual = *random.pick(&[0x81, 0x82, 0x01, 0x80, 0xc1, 0xc2, 0x41, 0x89, 0x88]);
            let first = if random.one_in(8) { random.number() as u8 } else { usual };
            let noise = random.bytes(random.below(200));
            let content = if random.one_in(2) { random.pick(&packed) } else { &noise };
            frame(&mut bytes, first, content, random.mask(is_client));
        }
        for _ in 0..random.below(4) {
            let at = random.below(bytes.len());
            bytes[at] = random.number() as u8;
        }
        let mut messages = side(is_client, *random.pick(&[None, Some(KEEPS), Some(FORGETS)]), MOST);
        let (mut read, mut gone) = (0, 0);
        while read < bytes.len() {
            let some = 1 + random.below(bytes.len() - read);
            let next = messages.read(&bytes[read..][..some], &mut |message| {
                assert!(message.content.len() <= MOST);
                assert!(message.kind == Kind::Binary || std::str::from_utf8(message.content).is_ok());
                true
            });
            read += some;
            gone += next.may_go;
            assert!(gone <= read);
        }
    }
}

#[test]
fn a_bomb_takes_neither_memory_nor_time() {
    const MOST: usize = 64 * 1024;
    // 16 MB of zeros, 64 times. Each part ends with a whole byte, so they can stand behind each other.
    let mut part = flushed(&mut compressor(), &vec![0; 16 << 20]);
    part.extend([0, 0, 0xff, 0xff]);
    let mut bomb = part.repeat(64);
    bomb.truncate(bomb.len() - 4);
    assert!(bomb.len() < 1_050_000, "{}", bomb.len());
    let mut bytes = Vec::new();
    frame(&mut bytes, 0xc2, &bomb, Some(MASK));

    for packed in [KEEPS, FORGETS] {
        let mut found = None;
        let before = MEMORY.get().0;
        MEMORY.set((before, before));
        let begin = Instant::now();
        let next = Messages::of_client(Some(packed), MOST).read(&bytes, &mut |message| {
            found = Some((message.content.len(), message.is_cut));
            true
        });
        let (time, memory) = (begin.elapsed(), MEMORY.get().1 - before);
        println!("{time:?}, {memory} bytes of memory");
        assert!(cfg!(debug_assertions) || time < Duration::from_secs(1), "{time:?}");
        assert!(memory <= (MOST + 64 * 1024) as isize, "{memory}");
        if packed == KEEPS {
            assert_eq!((found, next.may_go, next.wrong.map(|wrong| wrong.code)), (None, 0, Some(1009)));
        } else {
            assert_eq!((found, next.may_go, next.wrong), (Some((MOST, true)), bytes.len(), None));
        }
    }
}

#[test]
fn speed_of_masked_frames() {
    for (name, first) in [("text", 0x81), ("binary", 0x82)] {
        let mut bytes = Vec::new();
        for _ in 0..4 {
            frame(&mut bytes, first, &[b'a'; 16 * 1024], Some(MASK));
        }
        let mut messages = Messages::of_client(None, 128 * 1024);
        for _ in 0..100 {
            let mut count = 0;
            let next = messages.read(&bytes, &mut |message| {
                count += 1;
                assert!(!message.is_cut);
                assert_eq!(message.content, &[b'a'; 16 * 1024]);
                true
            });
            assert_eq!((count, next.may_go, next.wrong), (4, bytes.len(), None));
        }
        if std::env::var_os("JETGATE_MEASURE").is_none() {
            continue;
        }
        let (begin, mut read) = (Instant::now(), 0);
        while begin.elapsed() < Duration::from_secs(1) {
            for _ in 0..100 {
                let judge = &mut |message: messages::Message<'_>| !black_box(message.content).is_empty();
                read += messages.read(black_box(&bytes), judge).may_go;
            }
        }
        println!("{name}: {:.1} GB per second", read as f64 / begin.elapsed().as_secs_f64() / 1e9);
    }
}
