//! What the targets have in common.

/// A client of QUIC that keeps no rule, and the line between it and the server.
#[path = "../../crates/quic/tests/common/mod.rs"]
pub mod quic_client;

/// Cuts an input into pieces. Its first byte says how many cuts there are, and the next ones how long the piece before each cut is, so that
/// the fuzzer can move them. The last piece is the rest. The second value is everything in one piece.
pub fn pieces(input: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let Some((&cuts, rest)) = input.split_first() else { return (vec![input], input) };
    let (lengths, whole) = rest.split_at(rest.len().min(usize::from(cuts % 16)));
    let (mut pieces, mut left) = (Vec::with_capacity(lengths.len() + 1), whole);
    for &length in lengths {
        let (piece, behind) = left.split_at(left.len().min(length.into()));
        pieces.push(piece);
        left = behind;
    }
    pieces.push(left);
    (pieces, whole)
}

/// Fields to compare. We write names in lower case, so capital letters do not count.
pub fn in_lower_case<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields.map(|(name, value)| (name.to_ascii_lowercase(), value.to_vec())).collect()
}

/// A text that grows: what stands between the first two bytes of 1 comes up to 32,768 times, as the first byte of the input says, but
/// `most` bytes are the end. What takes ever longer with each repetition is a slow input that way, although the fuzzer makes short ones.
pub fn grown(input: &[u8], most: usize) -> Vec<u8> {
    let Some((&times, rest)) = input.split_first() else { return Vec::new() };
    let mut parts = rest.splitn(3, |&byte| byte == 1);
    let [head, middle, tail] = [(); 3].map(|()| parts.next().unwrap_or_default());
    let room = most.saturating_sub(head.len() + tail.len()) / middle.len().max(1);
    [head, &middle.repeat(room.min(1 << (times % 16))), tail].concat()
}
