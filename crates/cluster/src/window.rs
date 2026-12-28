//! Which messages of a sender have come already.

/// So many of the last serial numbers are remembered.
const WIDTH: u64 = 1024;
const WORDS: usize = (WIDTH / 64) as usize;

pub(crate) struct Window {
    highest: u64,
    /// A bit for each number, at its place modulo the width.
    seen: [u64; WORDS],
}

impl Window {
    /// Nothing has come yet, and this is the first number that will.
    pub(crate) fn at(first: u64) -> Self {
        Self { highest: first, seen: [0; WORDS] }
    }

    /// Whether this number counts: it is one of the last ones and comes for the first time.
    pub(crate) fn takes(&mut self, number: u64) -> bool {
        if number > self.highest {
            if number - self.highest >= WIDTH {
                self.seen = [0; WORDS];
            } else {
                // Their places still tell about the numbers that leave the window now.
                for new in self.highest + 1..=number {
                    let (word, bit) = place(new);
                    self.seen[word] &= !bit;
                }
            }
            self.highest = number;
        } else if self.highest - number >= WIDTH {
            return false;
        }
        let (word, bit) = place(number);
        let is_new = self.seen[word] & bit == 0;
        self.seen[word] |= bit;
        is_new
    }
}

fn place(number: u64) -> (usize, u64) {
    ((number % WIDTH / 64) as usize, 1 << (number % 64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Random;
    use std::collections::HashSet;

    #[test]
    fn a_number_counts_once_and_only_among_the_last_1024() {
        let mut random = Random(3);
        let (mut window, mut highest, mut seen) = (Window::at(5_000), 5_000, HashSet::new());
        for _ in 0..200_000 {
            let number = match random.number() % 100 {
                0 => highest + random.number() % 3_000,
                1..50 => highest + random.number() % 4,
                _ => highest - random.number() % 1_100,
            };
            let counts = number + WIDTH > highest && seen.insert(number);
            highest = highest.max(number);
            assert_eq!(window.takes(number), counts, "{number}, the highest is {highest}");
        }
    }

    #[test]
    fn the_last_number_of_all_is_one_like_the_others() {
        let mut window = Window::at(u64::MAX - 1);
        assert!(window.takes(u64::MAX));
        assert!(window.takes(u64::MAX - 1));
        assert!(!window.takes(u64::MAX));
    }
}
