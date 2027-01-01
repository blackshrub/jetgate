//! WebSocket: what either side can send. However it comes, the other side gets exactly the messages that the firewall has judged.
#![no_main]
use jetgate_fuzz::pieces;
use libfuzzer_sys::fuzz_target;
use messages::{Frames, Kind, Message, Messages, Packed, Wrong, agreed, close};

/// How a connection is followed.
struct Setup {
    is_client: bool,
    packed: Option<Packed>,
    most: usize,
    /// The number of the message that is refused, or 0.
    refused: usize,
}

/// What has become of the bytes.
struct Passed {
    judged: Vec<(Kind, Vec<u8>, bool)>,
    went: Vec<u8>,
    is_refused: bool,
    wrong: Option<Wrong>,
}

/// What somebody reads who knows nothing but the frames.
#[derive(Default)]
struct Plain {
    /// Type, whether it is packed, and the content of all its frames.
    messages: Vec<(u8, bool, Vec<u8>)>,
    /// The frames that are no Ping and no Pong, byte for byte, and then the others.
    data: Vec<u8>,
    controls: Vec<Vec<u8>>,
    /// The last message has no end.
    is_open: bool,
}

fuzz_target!(|input: &[u8]| {
    let Some((&[kind, flags, limits], rest)) = input.split_first_chunk() else { return };
    let packed = Packed { client_forgets: flags & 4 != 0, server_forgets: flags & 8 != 0 };
    let setup = Setup {
        is_client: flags & 1 == 0,
        packed: (flags & 2 != 0).then_some(packed),
        most: [0, 1, 125, 5000, 1 << 17][usize::from(limits >> 3) % 5],
        refused: usize::from(limits & 7),
    };
    match kind % 3 {
        0 => stranger(&setup, rest),
        1 => ours(&setup, rest),
        _ => extensions(rest),
    }
});

/// Whatever comes, in any pieces.
fn stranger(setup: &Setup, input: &[u8]) {
    let (cut, whole) = pieces(input);
    let at_once = pass(setup, &[whole], false);
    let plain = check(setup, &at_once);
    let in_pieces = pass(setup, &cut, false);
    check(setup, &in_pieces);
    // The rest of a long message is not unpacked if no later one refers to it. Where that begins depends on the pieces.
    let forgets = setup.packed.is_some_and(|packed| if setup.is_client { packed.client_forgets } else { packed.server_forgets });
    if forgets && [&at_once, &in_pieces].iter().any(|one| one.judged.iter().any(|(.., is_cut)| *is_cut) || one.wrong.is_some()) {
        return;
    }
    assert_eq!(in_pieces.judged, at_once.judged, "the pieces have changed the messages");
    assert!(in_pieces.went == at_once.went, "the pieces have changed what goes on");
    assert_eq!((in_pieces.is_refused, in_pieces.wrong), (at_once.is_refused, at_once.wrong), "the pieces have changed the end");
    // Ping and Pong may overtake a message, and nothing else may.
    let apart = pass(setup, &cut, true);
    let overtaken = check(setup, &apart);
    assert_eq!(apart.judged, at_once.judged, "Ping and Pong have changed the messages");
    assert!(overtaken.data == plain.data, "Ping and Pong have changed what goes on");
    assert!(overtaken.controls.starts_with(&plain.controls), "a Ping or Pong is lost");
}

/// Follows these pieces as the server does, with a queue for what may not go on yet.
fn pass(setup: &Setup, pieces: &[&[u8]], apart: bool) -> Passed {
    let mut messages = if setup.is_client { Messages::of_client } else { Messages::of_server }(setup.packed, setup.most);
    let mut passed = Passed { judged: Vec::new(), went: Vec::new(), is_refused: false, wrong: None };
    let (mut queue, mut controls) = (Vec::new(), Vec::new());
    for piece in pieces {
        queue.extend_from_slice(piece);
        let has_ended = passed.is_refused || passed.wrong.is_some();
        let judged = &mut passed.judged;
        let mut judge = |message: Message<'_>| {
            assert!(!has_ended, "a message after the end");
            judged.push((message.kind, message.content.to_vec(), message.is_cut));
            judged.len() != setup.refused
        };
        let next = messages.read_with_controls(piece, &mut judge, apart.then_some(&mut controls));
        assert!(next.may_go <= queue.len(), "more may go on than has come");
        assert!(!has_ended || (next.may_go == 0 && controls.is_empty()), "something goes on after the end");
        assert!(messages.kept() <= setup.most, "keeps {} bytes", messages.kept());
        passed.went.extend_from_slice(&queue[..next.may_go]);
        let mut left = next.may_go;
        for range in &controls {
            assert!(left <= range.start && range.start < range.end, "the same bytes go on twice");
            passed.went.extend_from_slice(&queue[range.clone()]);
            left = range.end;
        }
        controls.iter().rev().for_each(|range| drop(queue.drain(range.clone())));
        queue.drain(..next.may_go);
        (passed.is_refused, passed.wrong) = (next.is_refused, next.wrong);
    }
    passed
}

/// What has gone on are whole frames, and their messages are those that were judged.
fn check(setup: &Setup, passed: &Passed) -> Plain {
    let mut frames = Frames::default();
    frames.follow(&passed.went);
    assert!(frames.is_between(), "half a frame has gone on");
    let plain = plain(&passed.went, setup.is_client);
    let let_through = passed.judged.len() - usize::from(passed.is_refused);
    assert_eq!(plain.messages.len(), let_through, "another number of messages");
    for ((kind, judged, is_cut), (opcode, is_packed, content)) in passed.judged.iter().zip(&plain.messages) {
        assert_eq!(*opcode, if *kind == Kind::Text { 1 } else { 2 });
        assert!(judged.len() <= setup.most, "more than was asked for");
        assert!(*kind == Kind::Binary || std::str::from_utf8(judged).is_ok(), "a text that is none");
        if !is_packed {
            assert!(content.starts_with(judged), "another message was judged");
            // A character of a text that is not complete is left out.
            let least = if *is_cut { content.len().min(setup.most).saturating_sub(3) } else { content.len() };
            assert!(judged.len() >= least, "only {} of {} bytes were judged, and nobody was told", judged.len(), content.len());
        }
    }
    assert!(!plain.is_open || passed.judged.last().is_some_and(|(.., is_cut)| *is_cut), "half a message was judged, and nobody was told");
    if let Some(wrong) = passed.wrong {
        for mask in [None, Some([1, 2, 3, 4])] {
            let mut out = Vec::new();
            close(wrong, mask, &mut out);
            let mut other = if mask.is_some() { Messages::of_client } else { Messages::of_server }(None, 0);
            let next = other.read(&out, &mut |_| false);
            assert_eq!((next.may_go, next.wrong), (out.len(), None), "the other side does not understand why it ends");
        }
    }
    plain
}

/// Reads whole frames in the simplest way.
fn plain(mut bytes: &[u8], is_client: bool) -> Plain {
    let mut plain = Plain::default();
    while let Some((&[first, second], rest)) = bytes.split_first_chunk() {
        let number = |bytes: &[u8]| bytes.iter().fold(0, |sum, &byte| sum << 8 | usize::from(byte));
        let (length, rest) = match second & 127 {
            126 => (number(&rest[..2]), &rest[2..]),
            127 => (number(&rest[..8]), &rest[8..]),
            short => (usize::from(short), rest),
        };
        assert_eq!(second & 128 != 0, is_client, "masked by the wrong side");
        let (mask, rest) = rest.split_at(if is_client { 4 } else { 0 });
        let (content, after) = rest.split_at(length);
        let frame = &bytes[..bytes.len() - after.len()];
        let content = content.iter().enumerate().map(|(at, byte)| byte ^ mask.get(at % 4).unwrap_or(&0));
        match first & 15 {
            9 | 10 => plain.controls.push(frame.to_vec()),
            8 => assert!(after.is_empty(), "something behind the close frame"),
            0 => plain.messages.last_mut().filter(|_| plain.is_open).expect("a message that goes on").2.extend(content),
            opcode => {
                assert!(!plain.is_open, "a message inside another one");
                plain.messages.push((opcode, first & 64 != 0, content.collect()));
            }
        }
        if first & 15 < 8 {
            plain.is_open = first & 128 == 0;
        }
        if first & 15 < 9 {
            plain.data.extend_from_slice(frame);
        }
        bytes = after;
    }
    plain
}

/// Messages that keep the rules arrive as they were meant, in as many frames and pieces as the fuzzer likes.
fn ours(setup: &Setup, input: &[u8]) {
    let (lengths, mut rest) = input.split_at(input.len().min(8));
    let setup = Setup { refused: 0, ..*setup };
    let (mut all, mut meant) = (Vec::new(), Vec::new());
    while let Some((&[how, times, length], after)) = rest.split_first_chunk() {
        let (part, after) = after.split_at(after.len().min(length.into()));
        rest = after;
        // Up to 70,000 bytes, for every way to write a length.
        let mut content = part.repeat(usize::from(times).min(70_000 / part.len().max(1)));
        let is_text = how & 1 == 0;
        if is_text {
            content = String::from_utf8_lossy(&content).into_owned().into_bytes();
        }
        let is_packed = setup.packed.is_some() && how & 2 != 0;
        let sent = if is_packed { stored(&content) } else { content.clone() };
        let count = usize::from(how >> 2 & 3) + 1;
        let size = sent.len().div_ceil(count).max(1);
        for at in 0..count {
            let piece = &sent[(at * size).min(sent.len())..((at + 1) * size).min(sent.len())];
            let opcode = if at > 0 { 0 } else { u8::from(!is_text) + 1 + if is_packed { 64 } else { 0 } };
            frame(opcode + if at + 1 == count { 128 } else { 0 }, piece, setup.is_client, &mut all);
            if how & 16 != 0 {
                frame(128 + 9 + (how >> 5 & 1), &part[..part.len().min(125)], setup.is_client, &mut all);
            }
        }
        let is_cut = content.len() > setup.most;
        content.truncate(setup.most);
        if is_text && let Err(mistake) = std::str::from_utf8(&content) {
            content.truncate(mistake.valid_up_to());
        }
        meant.push((if is_text { Kind::Text } else { Kind::Binary }, content, is_cut));
        if all.len() > 300_000 {
            break;
        }
    }
    let (mut cut, mut left) = (Vec::new(), &all[..]);
    for &length in lengths {
        let (piece, behind) = left.split_at(left.len().min(usize::from(length) * if length > 200 { 300 } else { 1 }));
        cut.push(piece);
        left = behind;
    }
    cut.push(left);
    for apart in [false, true] {
        let passed = pass(&setup, &cut, apart);
        check(&setup, &passed);
        assert_eq!(passed.wrong, None, "a message that keeps the rules is refused");
        assert!(passed.judged == meant, "other messages than were sent");
        assert_eq!(passed.went.len(), all.len(), "something has not arrived");
    }
}

fn frame(first: u8, content: &[u8], is_client: bool, out: &mut Vec<u8>) {
    let (masked, mask) = if is_client { (128, [7, 0, 200, content.len() as u8]) } else { (0, [0; 4]) };
    out.push(first);
    match content.len() {
        short @ 0..126 => out.push(masked | short as u8),
        middle @ 126..65_536 => out.extend([&[masked | 126][..], &(middle as u16).to_be_bytes()].concat()),
        long => out.extend([&[masked | 127][..], &(long as u64).to_be_bytes()].concat()),
    }
    if is_client {
        out.extend(mask);
    }
    out.extend(content.iter().enumerate().map(|(at, byte)| byte ^ mask[at % 4]));
}

/// The simplest way to pack something: blocks that only say how long they are. The last one is empty, and only its first byte is sent.
fn stored(content: &[u8]) -> Vec<u8> {
    let block = |part: &[u8]| [&[0][..], &(part.len() as u16).to_le_bytes(), &(!(part.len() as u16)).to_le_bytes(), part].concat();
    content.chunks(65_535).flat_map(block).chain([0]).collect()
}

/// Several lines mean the same as one with commas, and capital letters mean the same as small ones.
fn extensions(text: &[u8]) {
    let lines = || text.split(|&byte| byte == b'\n');
    let found = agreed(lines());
    assert_eq!(agreed([&lines().collect::<Vec<_>>().join(&b","[..])[..]].into_iter()), found, "one line, another answer");
    assert_eq!(agreed([&text.to_ascii_uppercase()[..]].into_iter().flat_map(|all| all.split(|&byte| byte == b'\n'))), found);
    let text = text.to_ascii_lowercase();
    let has = |name: &[u8]| text.windows(name.len()).any(|part| part == name);
    if let Ok(found) = found {
        assert_eq!(found.is_some(), has(b"permessage-deflate"), "packed or not");
        let packed = found.unwrap_or_default();
        let forgets = (has(b"client_no_context_takeover"), has(b"server_no_context_takeover"));
        assert_eq!((packed.client_forgets, packed.server_forgets), forgets, "another side forgets");
    }
}
