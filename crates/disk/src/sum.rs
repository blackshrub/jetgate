//! A checksum of 64 bits. It finds damage and is no protection against intent.

/// Odd, so that multiplying loses nothing.
const FACTOR: u64 = 0x9e37_79b9_7f4a_7c15;

/// Takes the bytes in pieces. Where they are cut makes no difference.
pub struct Sum {
    /// Four sums side by side, which the processor works on at the same time.
    lanes: [u64; 4],
    rest: [u8; 32],
    filled: usize,
    length: u64,
}

impl Default for Sum {
    fn default() -> Self {
        Self { lanes: [1, 2, 3, 4], rest: [0; 32], filled: 0, length: 0 }
    }
}

impl Sum {
    pub fn of(bytes: &[u8]) -> u64 {
        let mut sum = Self::default();
        sum.add(bytes);
        sum.end()
    }

    pub fn add(&mut self, mut bytes: &[u8]) {
        self.length += bytes.len() as u64;
        if self.filled > 0 {
            let (now, later) = bytes.split_at(bytes.len().min(32 - self.filled));
            self.rest[self.filled..self.filled + now.len()].copy_from_slice(now);
            self.filled += now.len();
            if self.filled < 32 {
                return;
            }
            self.lanes = mix(self.lanes, &self.rest);
            bytes = later;
        }
        let (stripes, rest) = bytes.as_chunks::<32>();
        self.lanes = stripes.iter().fold(self.lanes, mix);
        self.rest[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    pub fn end(mut self) -> u64 {
        self.rest[self.filled..].fill(0);
        mix(self.lanes, &self.rest).iter().fold(self.length, |sum, lane| {
            let sum = (sum.rotate_left(29) ^ lane).wrapping_mul(FACTOR);
            sum ^ (sum >> 32)
        })
    }
}

/// Each step can be undone, so a change within one word always changes the sum.
fn mix(mut lanes: [u64; 4], stripe: &[u8; 32]) -> [u64; 4] {
    let (words, _) = stripe.as_chunks::<8>();
    for (lane, word) in lanes.iter_mut().zip(words) {
        *lane = (*lane ^ u64::from_le_bytes(*word)).wrapping_mul(FACTOR).rotate_left(29);
    }
    lanes
}

#[cfg(test)]
mod tests {
    use super::Sum;
    use std::collections::HashSet;

    fn bytes(length: usize) -> Vec<u8> {
        (0..length).map(|at| (at * 131 + at / 7) as u8).collect()
    }

    #[test]
    fn cuts_make_no_difference() {
        for length in [0, 1, 31, 32, 33, 64, 100, 1000] {
            let bytes = bytes(length);
            for step in [1, 7, 31, 32, 33, 64, 500] {
                let mut sum = Sum::default();
                bytes.chunks(step).for_each(|piece| sum.add(piece));
                assert_eq!(sum.end(), Sum::of(&bytes), "{length} bytes in pieces of {step}");
            }
        }
    }

    #[test]
    fn every_bit_and_every_length_counts() {
        let mut bytes = bytes(200);
        let whole = Sum::of(&bytes);
        for bit in 0..bytes.len() * 8 {
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(Sum::of(&bytes), whole, "bit {bit}");
            bytes[bit / 8] ^= 1 << (bit % 8);
        }
        let mut seen = HashSet::new();
        assert!((0..1000).all(|length| seen.insert(Sum::of(&vec![0; length]))));
    }
}
