//! The text of an answer as it comes, and a quick look for what it says again.
//!
//! One look at each beginning of four bytes, one pass, and no second thoughts. That is enough for what is left of an answer once
//! everything that is known already has been taken out of it.
use crate::search::table;
use std::mem;

/// So much text is at hand at once.
pub const WINDOW: usize = 1 << 17;
/// When it is full it moves on by this much. More than deflate can look back is left then.
pub const HALF: usize = WINDOW / 2;
/// Deflate can look back this far.
pub const FAR: usize = 1 << 15;
pub const LONGEST: usize = 258;
const PLACES: usize = 1 << 13;
/// The count of places begins here, so that what was never seen is out of reach.
const FIRST: u32 = 1 << 17;

/// Where the pieces of a text go: into bits, or only into a count.
pub trait Out {
    fn letters(&mut self, window: &Window, from: usize, to: usize);
    fn repeat(&mut self, length: usize, distance: usize);
}

pub struct Window {
    text: Box<[u8; WINDOW + 8]>,
    /// So much of it is filled.
    pub end: usize,
    /// Where each beginning of four bytes was seen last.
    places: Box<[u32; PLACES]>,
    /// The place of the first byte. Places are counted on from one answer to the next, with a gap that no repeat can bridge. So nobody
    /// ever finds what somebody else has got, and nothing has to be wiped out between two answers.
    pub base: u32,
}

impl Window {
    pub fn new() -> Self {
        Self { text: table(), end: 0, places: table(), base: FIRST }
    }

    /// Begins the next answer. Says whether the count has started again, because it was at its end.
    pub fn begin(&mut self) -> bool {
        self.base = self.base.wrapping_add((self.end + HALF) as u32);
        self.end = 0;
        self.text[..8].fill(0);
        self.wrap()
    }

    fn wrap(&mut self) -> bool {
        let is_over = !(FIRST..u32::MAX - 4 * WINDOW as u32).contains(&self.base);
        if is_over {
            self.places.fill(0);
            self.base = FIRST;
        }
        is_over
    }

    /// Takes as much of a text as there is room for, and gives back the rest.
    pub fn put<'t>(&mut self, text: &'t [u8]) -> &'t [u8] {
        let (now, later) = text.split_at(text.len().min(WINDOW - self.end));
        self.text[self.end..self.end + now.len()].copy_from_slice(now);
        self.end += now.len();
        // What stands behind the text is no part of it, and must not depend on what was there before.
        self.text[self.end..self.end + 8].fill(0);
        later
    }

    /// Makes room for more. Says whether the count has started again.
    pub fn slide(&mut self) -> bool {
        self.text.copy_within(HALF.., 0);
        self.end -= HALF;
        self.base += HALF as u32;
        self.wrap()
    }

    pub fn text(&self, from: usize, to: usize) -> &[u8] {
        &self.text[from..to]
    }

    #[inline(always)]
    pub fn letter(&self, at: usize) -> u8 {
        self.text[at % WINDOW]
    }

    #[inline(always)]
    pub fn eight(&self, at: usize) -> u64 {
        let at = at % WINDOW;
        u64::from_le_bytes(self.text[at..at + 8].try_into().expect("eight bytes"))
    }

    /// How many bytes are the same at two places, up to `most`.
    #[inline(always)]
    pub fn same(&self, one: usize, other: usize, most: usize) -> usize {
        let mut length = 0;
        while length < most {
            let differs = self.eight(one + length) ^ self.eight(other + length);
            if differs != 0 {
                return (length + differs.trailing_zeros() as usize / 8).min(most);
            }
            length += 8;
        }
        most
    }

    /// How far back the last place is that begins with these four bytes, and from now on this one is the last.
    #[inline(always)]
    pub fn before(&mut self, word: u32, at: usize) -> Option<usize> {
        let here = self.base.wrapping_add(at as u32);
        let place = &mut self.places[word.wrapping_mul(0x9e37_79b1) as usize >> 19];
        let distance = here.wrapping_sub(mem::replace(place, here)) as usize;
        (distance.wrapping_sub(1) < FAR && distance <= at && self.eight(at - distance) as u32 == word).then_some(distance)
    }

    /// Writes `from..to`, which nobody knows yet.
    #[inline(always)]
    pub fn search(&mut self, from: usize, to: usize, out: &mut impl Out) {
        let (mut here, mut told) = (from, from);
        while here + 4 <= to {
            let ahead = self.eight(here);
            let Some(distance) = self.before(ahead as u32, here) else {
                self.before((ahead >> 8) as u32, here + 1);
                // Where nothing comes back for long, as in a picture, only a few places are worth a look.
                here += 2 + (here - told) / 64;
                continue;
            };
            let mut length = self.same(here, here - distance, (to - here).min(LONGEST));
            let (mut start, mut next) = (here, here + 1);
            // Perhaps it began one byte earlier.
            if start > told && start > distance && length < LONGEST && self.letter(start - 1) == self.letter(start - 1 - distance) {
                (start, length) = (start - 1, length + 1);
            }
            out.letters(self, told, start);
            out.repeat(length, distance);
            here = start + length;
            told = here;
            while next < here {
                self.before(self.eight(next) as u32, next);
                next += 2;
            }
        }
        out.letters(self, told, to);
    }
}
