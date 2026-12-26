//! A set of byte values. Knowing which bytes a value contains rules out most work before it starts.

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct ByteSet(pub [u64; 4]);

impl ByteSet {
    pub const EMPTY: Self = Self([0; 4]);

    pub const fn of(bytes: &[u8]) -> Self {
        let mut set = Self::EMPTY;
        let mut i = 0;
        while i < bytes.len() {
            set = set.with(bytes[i], bytes[i]);
            i += 1;
        }
        set
    }

    /// Adds every byte from `lo` to `hi`, both included.
    pub const fn with(mut self, lo: u8, hi: u8) -> Self {
        let mut b = lo as usize;
        while b <= hi as usize {
            self.0[b >> 6] |= 1 << (b & 63);
            b += 1;
        }
        self
    }

    /// The bytes that occur in `s`.
    pub fn present(s: &[u8]) -> Self {
        let mut set = [0u64; 4];
        for &b in s {
            set[usize::from(b >> 6)] |= 1 << (b & 63);
        }
        Self(set)
    }

    pub const fn has(&self, b: u8) -> bool {
        self.0[(b >> 6) as usize] >> (b & 63) & 1 == 1
    }

    pub const fn union(self, o: Self) -> Self {
        Self([self.0[0] | o.0[0], self.0[1] | o.0[1], self.0[2] | o.0[2], self.0[3] | o.0[3]])
    }

    pub const fn invert(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    pub const fn meets(&self, o: &Self) -> bool {
        (self.0[0] & o.0[0]) | (self.0[1] & o.0[1]) | (self.0[2] & o.0[2]) | (self.0[3] & o.0[3]) != 0
    }

    pub const fn is_within(&self, o: &Self) -> bool {
        (self.0[0] & !o.0[0]) | (self.0[1] & !o.0[1]) | (self.0[2] & !o.0[2]) | (self.0[3] & !o.0[3]) == 0
    }

    pub const fn count(&self) -> u32 {
        self.0[0].count_ones() + self.0[1].count_ones() + self.0[2].count_ones() + self.0[3].count_ones()
    }
}
