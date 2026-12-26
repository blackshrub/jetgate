//! A set of rules, one bit for each.
use std::hash::Hasher;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bits(Vec<u64>);

impl Bits {
    pub fn new(len: usize) -> Self {
        Self(vec![0; len.div_ceil(64)])
    }

    /// Makes room for `len` numbers, none of them set.
    pub fn reset(&mut self, len: usize) {
        self.0.clear();
        self.0.resize(len.div_ceil(64), 0);
    }

    pub fn set(&mut self, i: usize) {
        self.0[i >> 6] |= 1 << (i & 63);
    }

    pub fn unset(&mut self, i: usize) {
        self.0[i >> 6] &= !(1 << (i & 63));
    }

    pub fn has(&self, i: usize) -> bool {
        self.0[i >> 6] >> (i & 63) & 1 == 1
    }

    pub fn words(&self) -> &[u64] {
        &self.0
    }

    pub fn words_mut(&mut self) -> &mut [u64] {
        &mut self.0
    }

    pub fn clear(&mut self) {
        self.0.fill(0);
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    pub fn meets(&self, o: &Self) -> bool {
        self.0.iter().zip(&o.0).any(|(a, b)| a & b != 0)
    }

    /// Drops every number that is not in `o`.
    pub fn keep(&mut self, o: &Self) {
        self.0.iter_mut().zip(&o.0).for_each(|(a, b)| *a &= b);
    }

    pub fn remove(&mut self, o: &Self) {
        self.0.iter_mut().zip(&o.0).for_each(|(a, b)| *a &= !b);
    }

    /// Adds every number from `range`.
    pub fn set_range(&mut self, range: std::ops::Range<usize>) {
        for (word, bits) in self.words_in(range) {
            self.0[word] |= bits;
        }
    }

    pub fn clear_range(&mut self, range: std::ops::Range<usize>) {
        for (word, bits) in self.words_in(range) {
            self.0[word] &= !bits;
        }
    }

    /// The words that `range` touches, each with its bits.
    fn words_in(&self, range: std::ops::Range<usize>) -> impl Iterator<Item = (usize, u64)> + use<> {
        let below = |n: usize| if n >= 64 { !0 } else { (1u64 << n) - 1 };
        let words = if range.is_empty() { 0..0 } else { range.start >> 6..range.end.div_ceil(64) };
        words.map(move |w| (w, below(range.end - (w << 6)) & !below(range.start.saturating_sub(w << 6))))
    }

    pub fn add(&mut self, o: &Self) {
        self.0.iter_mut().zip(&o.0).for_each(|(a, b)| *a |= b);
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> {
        self.0.iter().enumerate().flat_map(|(w, bits)| {
            let mut bits = *bits;
            std::iter::from_fn(move || {
                let i = (bits != 0).then(|| w * 64 + bits.trailing_zeros() as usize);
                bits &= bits.wrapping_sub(1);
                i
            })
        })
    }
}

/// A hash for small numbers of our own.
#[derive(Default)]
pub(crate) struct Mix(u64);

impl Hasher for Mix {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|b| self.write_u64(u64::from(*b)));
    }

    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    }

    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_and_clears_ranges() {
        for (from, to) in [(0, 0), (3, 9), (0, 64), (60, 70), (64, 128), (1, 200), (130, 131), (200, 200)] {
            let mut bits = Bits::new(200);
            bits.set_range(from..to);
            assert!((0..200).all(|i| bits.has(i) == (from..to).contains(&i)));
            let mut rest = Bits::new(200);
            rest.set_range(0..200);
            rest.clear_range(from..to);
            assert!((0..200).all(|i| rest.has(i) != (from..to).contains(&i)));
        }
    }
}
