use crate::{HEAD, length_bytes};

/// Follows only where the frames of one side begin and end. A frame of somebody else fits between two of them, and nowhere else.
#[derive(Clone, Copy, Default)]
pub struct Frames {
    /// The head of the next frame, as far as it has come.
    head: [u8; HEAD],
    length: usize,
    /// So much of the content of this one has not come yet.
    left: u64,
}

impl Frames {
    /// Takes the next bytes that this side has sent.
    pub fn follow(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let some = usize::try_from(self.left).map_or(rest.len(), |left| left.min(rest.len()));
            rest = &rest[some..];
            self.left -= some as u64;
            let Some((byte, after)) = rest.split_first() else { break };
            rest = after;
            self.head[self.length] = *byte;
            self.length += 1;
            let size = length_bytes(self.head[1]);
            let is_masked = self.head[1] & 0x80 != 0;
            if self.length >= 2 && self.length == 2 + size + if is_masked { 4 } else { 0 } {
                self.left = match size {
                    0 => u64::from(self.head[1] & 0x7f),
                    _ => self.head[2..2 + size].iter().fold(0, |sum, byte| (sum << 8) | u64::from(*byte)),
                };
                (self.head, self.length) = ([0; HEAD], 0);
            }
        }
    }

    /// Whether all frames so far are complete.
    #[must_use]
    pub fn is_between(&self) -> bool {
        self.length == 0 && self.left == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_each_frame_is_known() {
        let long = [&[0x82, 126, 1, 0][..], &[7; 256]].concat();
        let longest = [&[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0][..], &[7; 1 << 16]].concat();
        let frames =
            [&b"\x81\x05Hello"[..], b"\x8a\x00", b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", &long, &longest, b"\x88\x02\x03\xe8"];
        let all = frames.concat();
        let ends: Vec<_> = frames.iter().scan(0, |at, frame| (*at += frame.len(), Some(*at)).1).collect();
        for step in [1, 2, 3, 7, 1000, all.len()] {
            let (mut own, mut at) = (Frames::default(), 0);
            assert!(own.is_between());
            for piece in all.chunks(step) {
                own.follow(piece);
                at += piece.len();
                assert_eq!(own.is_between(), ends.contains(&at), "{at} in pieces of {step}");
            }
        }
    }
}
