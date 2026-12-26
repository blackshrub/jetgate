//! Finds which of thousands of literals occur in a text, without regard to case.
//!
//! Every literal is filed under the four neighbouring bytes that ordinary texts have least often. One bit for each
//! group of four says whether anything is filed there, and most positions of a text need nothing else.
use crate::{bits::Bits, pattern::share};
use std::ops::Range;

/// Lists of entries, found by a number of which few have a list.
#[derive(Clone)]
struct Index<const WORDS: usize> {
    filled: Box<[u64; WORDS]>,
    /// How many lists come before those of each word.
    before: Box<[u16; WORDS]>,
    starts: Vec<u32>,
}

impl<const WORDS: usize> Index<WORDS> {
    /// `keys` are sorted, one for each entry.
    fn new(keys: &[usize]) -> Self {
        let mut index = Self { filled: Box::new([0; WORDS]), before: Box::new([0; WORDS]), starts: Vec::new() };
        for (at, key) in keys.iter().enumerate() {
            if at == 0 || keys[at - 1] != *key {
                index.filled[key >> 6] |= 1 << (key & 63);
                index.starts.push(at as u32);
            }
        }
        index.starts.push(keys.len() as u32);
        let mut lists = 0;
        for (word, before) in index.filled.iter().zip(index.before.iter_mut()) {
            *before = lists;
            lists += word.count_ones() as u16;
        }
        index
    }

    fn list(&self, key: usize) -> Range<usize> {
        let (word, bit) = (key >> 6, key & 63);
        if self.filled[word] >> bit & 1 == 0 {
            return 0..0;
        }
        let n = usize::from(self.before[word]) + (self.filled[word] & ((1 << bit) - 1)).count_ones() as usize;
        self.starts[n] as usize..self.starts[n + 1] as usize
    }
}

#[derive(Clone)]
struct Entry {
    text: Range<u32>,
    /// How much of the literal comes after the bytes it is filed under.
    after: u32,
    owners: Range<u32>,
}

#[derive(Clone)]
pub struct Literals {
    /// Letters of both cases share a class.
    classes: [u8; 256],
    /// Literals of two and of three bytes by their classes, longer ones by a hash of four.
    twos: Filed<64>,
    threes: Filed<4096>,
    fours: Filed<4096>,
    texts: Vec<u8>,
    owners: Vec<u32>,
}

/// The class of bytes that few literals have, and of those that none has.
const RARE: u8 = 62;
const NEVER: u8 = 63;

#[derive(Clone)]
struct Filed<const WORDS: usize> {
    index: Index<WORDS>,
    entries: Vec<Entry>,
}

impl<const WORDS: usize> Filed<WORDS> {
    fn new(mut list: Vec<(usize, Entry)>) -> Self {
        list.sort_by_key(|e| e.0);
        let index = Index::new(&list.iter().map(|e| e.0).collect::<Vec<_>>());
        Self { index, entries: list.into_iter().map(|e| e.1).collect() }
    }

    fn has(&self, key: usize) -> bool {
        self.index.filled[key >> 6 & (WORDS - 1)] >> (key & 63) & 1 == 1
    }
}

/// Where the literals with these four classes are filed.
fn hash(four: usize) -> usize {
    ((four as u32 & 0xff_ffff).wrapping_mul(0x9e37_79b1) >> 14) as usize
}

impl Literals {
    /// Takes literals of at least two bytes in lower case, each with the rules that look for it.
    pub fn new(literals: &[(Vec<u8>, Vec<u32>)]) -> Self {
        let mut counts = [0usize; 256];
        literals.iter().flat_map(|l| &l.0).for_each(|b| counts[usize::from(*b)] += 1);
        let mut used: Vec<u8> = (0..=255).filter(|b| counts[usize::from(*b)] > 0).collect();
        used.sort_by_key(|b| std::cmp::Reverse(counts[usize::from(*b)]));
        let mut classes = [NEVER; 256];
        for (class, b) in used.iter().enumerate() {
            let class = (class as u8).min(RARE);
            classes[usize::from(*b)] = class;
            classes[usize::from(b.to_ascii_uppercase())] = class;
        }
        let key = |s: &[u8]| s.iter().fold(0, |k, b| k << 6 | usize::from(classes[usize::from(*b)]));

        let (mut texts, mut owners) = (Vec::new(), Vec::new());
        let (mut twos, mut threes, mut fours) = (Vec::new(), Vec::new(), Vec::new());
        let mut filed = vec![0u32; 1 << 18];
        // The shortest have the least choice, so they go first.
        let mut order: Vec<_> = literals.iter().collect();
        order.sort_by_key(|l| l.0.len());
        for (text, rules) in order {
            let start = texts.len() as u32;
            texts.extend_from_slice(text);
            let first = owners.len() as u32;
            owners.extend_from_slice(rules);
            let entry = |after: usize| Entry { text: start..texts.len() as u32, after: after as u32, owners: first..owners.len() as u32 };
            match text.len() {
                2 => twos.push((key(text), entry(0))),
                3 => threes.push((key(text), entry(0))),
                n => {
                    let cost = |at: &usize| {
                        let four = &text[*at..at + 4];
                        four.iter().map(|b| share(*b)).product::<f64>() * f64::from(1 + filed[hash(key(four))])
                    };
                    let at = (0..n - 3).min_by(|a, b| cost(a).total_cmp(&cost(b))).expect("a literal of four bytes or more");
                    let k = hash(key(&text[at..at + 4]));
                    filed[k] += 1;
                    fours.push((k, entry(n - at - 4)));
                }
            }
        }
        Self { classes, twos: Filed::new(twos), threes: Filed::new(threes), fours: Filed::new(fours), texts, owners }
    }

    /// Adds the rules of every literal in `s` to `found`.
    pub fn find(&self, s: &[u8], found: &mut Bits) {
        const SHORT: usize = 128;
        let mut key = 0xff_ffff;
        let mut starts = |twos: &[u64; 64], b: u8| {
            key = key << 6 | usize::from(self.classes[usize::from(b)]);
            let short = twos[key >> 6 & 63] | self.threes.index.filled[key >> 6 & 4095];
            ((short >> (key & 63) & 1 == 1) | self.fours.has(hash(key))).then_some(key)
        };
        let (short, long) = s.split_at(s.len().min(SHORT));
        for (i, b) in short.iter().enumerate() {
            if let Some(key) = starts(&self.twos.index.filled, *b) {
                self.compare(s, i + 1, key, found);
            }
        }
        if long.is_empty() {
            return;
        }
        // Common pairs would stop the loop again and again, and once is enough: each leaves the list when it is found.
        let mut twos = *self.twos.index.filled;
        for (i, b) in long.iter().enumerate() {
            if let Some(key) = starts(&twos, *b) {
                let (before, bit) = (key >> 6 & 63, key & 63);
                if before.max(bit) < usize::from(RARE) {
                    twos[before] &= !(1 << bit);
                }
                self.compare(s, SHORT + i + 1, key, found);
            }
        }
    }

    /// Compares the literals filed under the bytes that end at `end`.
    fn compare(&self, s: &[u8], end: usize, key: usize, found: &mut Bits) {
        let twos = &self.twos.entries[self.twos.index.list(key & 0xfff)];
        let threes = &self.threes.entries[self.threes.index.list(key & 0x3ffff)];
        let fours = &self.fours.entries[self.fours.index.list(hash(key))];
        for e in twos.iter().chain(threes).chain(fours) {
            let text = &self.texts[e.text.start as usize..e.text.end as usize];
            let end = end + e.after as usize;
            if end >= text.len() && end <= s.len() && s[end - text.len()..end].eq_ignore_ascii_case(text) {
                self.owners[e.owners.start as usize..e.owners.end as usize].iter().for_each(|r| found.set(*r as usize));
            }
        }
    }

    /// The most literals filed under the same bytes.
    pub fn longest_list(&self) -> usize {
        self.fours.index.starts.windows(2).map(|w| (w[1] - w[0]) as usize).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_a_plain_search_finds() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as usize % n
        };
        // More kinds of bytes than there are classes, so that some have to share one.
        let mut text = |len: usize, kinds: usize| -> Vec<u8> { (0..len).map(|_| (below(kinds) * 37 + 40) as u8).collect() };
        for kinds in [3, 5, 90, 256] {
            let mut literals: Vec<(Vec<u8>, Vec<u32>)> =
                (0..300u32).map(|n| (text(2 + n as usize % 5, kinds).to_ascii_lowercase(), vec![n, 300 + n % 7])).collect();
            literals.sort();
            literals.dedup_by(|a, b| a.0 == b.0);
            let find = Literals::new(&literals);
            for len in (0..40).chain([200, 1000]) {
                let s = text(len, kinds);
                let (mut got, mut want) = (Bits::new(320), Bits::new(320));
                find.find(&s, &mut got);
                let lower = s.to_ascii_lowercase();
                for (l, owners) in &literals {
                    if memchr::memmem::find(&lower, l).is_some() {
                        owners.iter().for_each(|o| want.set(*o as usize));
                    }
                }
                assert_eq!(got, want, "{:?}", s.escape_ascii().to_string());
            }
        }
    }
}
