//! Our own way to write deflate (RFC 1951). Everything that reads gzip reads it.
use crate::{
    huffman,
    search::{Found, SIZE, Search},
};

/// The first symbol for the length of a repeat, and the one that ends a block.
pub const LENGTHS: usize = 257;
pub const END: usize = 256;
/// Four letters fit into the bits that are free at any time, if none has more than this.
pub const LONGEST_CODE: usize = 14;

/// Which symbol stands for a length from 3 on, for each of the 29 symbols its first length and its extra bits.
pub static LENGTH_SYMBOLS: [u8; 256] = length_symbols();
const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
pub const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

const fn length_symbols() -> [u8; 256] {
    let (mut symbols, mut symbol, mut length) = ([0; 256], 0, 0);
    while length < 256 {
        if symbol < 28 && length + 3 >= LENGTH_BASE[symbol + 1] as usize {
            symbol += 1;
        }
        symbols[length] = symbol as u8;
        length += 1;
    }
    symbols
}

/// The symbol for a distance less one, up to 255. Further ones take the same steps, each 128 times as wide.
static NEAR: [u8; 256] = near();

const fn near() -> [u8; 256] {
    let (mut symbols, mut at) = ([0; 256], 0u32);
    while at < 256 {
        symbols[at as usize] = if at < 4 {
            at as u8
        } else {
            let high = at.ilog2();
            (2 * high + (at >> (high - 1) & 1)) as u8
        };
        at += 1;
    }
    symbols
}

#[inline(always)]
pub fn distance_symbol(less_one: u16) -> usize {
    if less_one < 256 { NEAR[usize::from(less_one)].into() } else { usize::from(NEAR[usize::from(less_one >> 7) % 256]) + 14 }
}

pub fn distance_extra(symbol: usize) -> u32 {
    (symbol as u32 / 2).saturating_sub(1)
}

/// The order in which the lengths of the codes for lengths are written.
const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

pub struct Deflate {
    search: Search,
    letters: [u32; MOST_LETTERS],
    distances: [u32; 30],
    /// Bits that do not fill a byte yet.
    bits: u64,
    count: u32,
}

/// Two of them stand for nothing, but the codes that everybody knows leave room for them.
pub const MOST_LETTERS: usize = 288;

impl Deflate {
    pub fn new() -> Self {
        Self { search: Search::new(), letters: [0; MOST_LETTERS], distances: [0; 30], bits: 0, count: 0 }
    }

    pub fn begin(&mut self, length: Option<u64>) {
        self.search.begin(length);
        (self.bits, self.count) = (0, 0);
    }

    /// Adds text, and writes a block as soon as no more fits into one.
    pub fn add(&mut self, mut text: &[u8], out: &mut Vec<u8>) {
        while !text.is_empty() {
            if self.search.length() == SIZE {
                self.block(false, out);
            }
            let rest = self.search.put(text);
            if rest.len() == text.len() {
                self.search.go();
            }
            text = rest;
        }
    }

    /// Writes all that waits, up to a whole byte, so that a visitor can read it.
    pub fn pause(&mut self, out: &mut Vec<u8>) {
        if self.search.length() > 0 {
            self.block(false, out);
        }
        self.stored(&[], false, out);
    }

    /// Writes all that waits and ends the text.
    pub fn end(&mut self, out: &mut Vec<u8>) {
        self.block(true, out);
        if self.count > 0 {
            out.push(self.bits as u8);
        }
    }

    /// Writes a text between two blocks of somebody else, who has some bits left that do not fill a byte yet. Gives back the same.
    pub fn between(&mut self, bits: u64, count: u32, text: &[u8], out: &mut Vec<u8>) -> (u64, u32) {
        self.begin(Some(text.len() as u64));
        (self.bits, self.count) = (bits, count);
        self.add(text, out);
        self.block(false, out);
        (self.bits, self.count)
    }

    fn stored(&mut self, text: &[u8], is_last: bool, out: &mut Vec<u8>) {
        let bits = self.bits | u64::from(is_last) << self.count;
        out.extend_from_slice(&bits.to_le_bytes()[..(self.count as usize + 3).div_ceil(8)]);
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!text.len() as u16).to_le_bytes());
        out.extend_from_slice(text);
        (self.bits, self.count) = (0, 0);
    }

    #[inline(never)]
    fn block(&mut self, is_last: bool, out: &mut Vec<u8>) {
        self.search.go();
        let found = &mut self.search.found;
        self.letters.fill(0);
        for &letter in &found.letters[..found.letter] {
            self.letters[usize::from(letter)] += 1;
        }
        self.letters[END] = 1;
        self.distances.fill(0);
        for step in &mut found.steps[..found.step] {
            self.letters[LENGTHS + usize::from(LENGTH_SYMBOLS[usize::from(step.length as u8)])] += 1;
            let symbol = distance_symbol(step.distance);
            self.distances[symbol] += 1;
            step.symbol = symbol as u16;
        }
        let found = &self.search.found;

        // The extra bits are the same in every way to write it.
        let extra: u32 = self.letters[LENGTHS..].iter().zip(LENGTH_EXTRA).map(|(count, extra)| count * u32::from(extra)).sum::<u32>()
            + self.distances.iter().enumerate().map(|(symbol, count)| count * distance_extra(symbol)).sum::<u32>();
        let mut own = Lengths { letters: [0; MOST_LETTERS], distances: [0; 30] };
        huffman::lengths(&self.letters, LONGEST_CODE, &mut own.letters);
        huffman::lengths(&self.distances, LONGEST_CODE, &mut own.distances);
        let head = own.head();
        let (dynamic, fixed) = (head.cost + own.cost(self), FIXED.cost(self));
        let cost = extra + 3 + dynamic.min(fixed);
        if cost > 8 * found.length as u32 + 40 {
            let text = [self.search.text().0, self.search.text().1].concat();
            let mut parts = text.chunks(0xffff).peekable();
            while let Some(part) = parts.next() {
                self.stored(part, is_last && parts.peek().is_none(), out);
            }
            return self.search.next();
        }

        let from = out.len();
        out.resize(from + (self.count + cost) as usize / 8 + 16, 0);
        let mut bits = Bits { out: &mut out[from..], at: 0, bits: self.bits, count: self.count };
        bits.add(u64::from(is_last), 1);
        if dynamic < fixed {
            bits.add(2, 2);
            head.write(&mut bits);
            Codes::new(&own).write(found, &mut bits);
        } else {
            bits.add(1, 2);
            Codes::new(&FIXED).write(found, &mut bits);
        }
        (self.bits, self.count) = (bits.bits, bits.count);
        let length = from + bits.at;
        out.truncate(length);
        self.search.next();
    }
}

pub struct Lengths {
    pub letters: [u8; MOST_LETTERS],
    pub distances: [u8; 30],
}

/// The codes that everybody knows. They need no head.
static FIXED: Lengths = Lengths { letters: fixed_letters(), distances: [5; 30] };

const fn fixed_letters() -> [u8; MOST_LETTERS] {
    let (mut lengths, mut at) = ([8; MOST_LETTERS], 144);
    while at < 280 {
        lengths[at] = if at < 256 { 9 } else { 7 };
        at += 1;
    }
    lengths
}

impl Lengths {
    fn cost(&self, counts: &Deflate) -> u32 {
        let cost =
            |counts: &[u32], lengths: &[u8]| counts.iter().zip(lengths).map(|(count, &length)| count * u32::from(length)).sum::<u32>();
        cost(&counts.letters, &self.letters) + cost(&counts.distances, &self.distances)
    }

    /// Says in few bits which lengths these are.
    #[inline(never)]
    pub fn head(&self) -> Head {
        let letters = self.letters.iter().rposition(|&length| length > 0).map_or(LENGTHS, |last| LENGTHS.max(last + 1));
        let distances = self.distances.iter().rposition(|&length| length > 0).map_or(1, |last| last + 1);
        let mut all = [0; MOST_LETTERS + 30];
        all[..letters].copy_from_slice(&self.letters[..letters]);
        all[letters..letters + distances].copy_from_slice(&self.distances[..distances]);
        let mut head = Head { letters, distances, words: [(0, 0); MOST_LETTERS + 30], count: 0, lengths: [0; 19], many: 0, cost: 0 };
        let mut counts = [0; 19];
        let mut rest = &all[..letters + distances];
        while let Some(&length) = rest.first() {
            let mut run = rest.iter().take_while(|&&other| other == length).count();
            rest = &rest[run..];
            let mut say = |symbol: u8, extra: usize| {
                head.words[head.count] = (symbol, extra as u8);
                head.count += 1;
                counts[usize::from(symbol)] += 1;
            };
            if length > 0 {
                say(length, 0);
                run -= 1;
            }
            while run > 0 {
                let part = match (length, run) {
                    (_, ..3) => 1,
                    (0, _) => run.min(138),
                    _ => run.min(6),
                };
                match (length, part) {
                    (_, 1) => say(length, 0),
                    (0, ..11) => say(17, part - 3),
                    (0, _) => say(18, part - 11),
                    _ => say(16, part - 3),
                }
                run -= part;
            }
        }
        huffman::lengths(&counts, 7, &mut head.lengths);
        head.many = ORDER.iter().rposition(|&symbol| head.lengths[symbol] > 0).map_or(4, |last| 4.max(last + 1));
        let words: u32 = (0..19).map(|symbol| counts[symbol] * (u32::from(head.lengths[symbol]) + extra(symbol as u8))).sum();
        head.cost = 14 + 3 * head.many as u32 + words;
        head
    }
}

/// How many bits follow a symbol for lengths.
fn extra(symbol: u8) -> u32 {
    match symbol {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

pub struct Head {
    letters: usize,
    distances: usize,
    words: [(u8, u8); MOST_LETTERS + 30],
    count: usize,
    lengths: [u8; 19],
    many: usize,
    /// How many bits it takes.
    cost: u32,
}

impl Head {
    pub fn write(&self, bits: &mut Bits) {
        bits.add((self.letters - LENGTHS) as u64 | (self.distances as u64 - 1) << 5 | (self.many as u64 - 4) << 10, 14);
        bits.flush();
        for &symbol in &ORDER[..self.many] {
            bits.add(self.lengths[symbol].into(), 3);
            bits.flush();
        }
        let mut codes = [0; 19];
        huffman::codes(&self.lengths, |symbol, code| codes[symbol] = code);
        for &(symbol, more) in &self.words[..self.count] {
            let length = u32::from(self.lengths[usize::from(symbol)]);
            bits.add(u64::from(codes[usize::from(symbol)]) | u64::from(more) << length, length + extra(symbol));
            bits.flush();
        }
    }
}

/// All that is written for a symbol: the bits from bit 8 on, below them how many they are.
pub struct Codes {
    pub letters: [u32; 256 + 1],
    /// For each length from 3 on, together with its extra bits.
    pub repeats: [u32; 256],
    pub distances: [Far; 32],
}

#[derive(Clone, Copy, Default)]
pub struct Far {
    /// The first distance less one that it stands for.
    pub first: u16,
    pub code: u16,
    pub length: u8,
    /// With the extra bits.
    pub all: u8,
}

impl Codes {
    #[inline(never)]
    pub fn new(lengths: &Lengths) -> Self {
        let mut codes = Self { letters: [0; 257], repeats: [0; 256], distances: [Far::default(); 32] };
        huffman::codes(&lengths.letters, |symbol, code| {
            let length = u32::from(lengths.letters[symbol]);
            let Some(repeat) = symbol.checked_sub(LENGTHS) else {
                codes.letters[symbol] = u32::from(code) << 8 | length;
                return;
            };
            let (Some(first), Some(&extra)) = (LENGTH_BASE.get(repeat), LENGTH_EXTRA.get(repeat)) else { return };
            let first = usize::from(*first) - 3;
            // The longest of all has a symbol of its own.
            for more in 0..(1 << extra).min(256 - first) {
                if first + more < 255 || repeat == 28 {
                    codes.repeats[first + more] = (u32::from(code) | (more as u32) << length) << 8 | (length + u32::from(extra));
                }
            }
        });
        huffman::codes(&lengths.distances, |symbol, code| {
            let (length, extra) = (lengths.distances[symbol], distance_extra(symbol));
            let first = if symbol < 2 { symbol as u16 } else { (2 + (symbol as u16 & 1)) << extra };
            codes.distances[symbol] = Far { first, code, length, all: length + extra as u8 };
        });
        codes
    }

    #[inline(never)]
    fn write(&self, found: &Found, bits: &mut Bits) {
        let mut at = 0;
        for step in &found.steps[..found.step] {
            at = self.letters(found, at, step.letters.into(), bits);
            let (length, far) = (self.repeats[usize::from(step.length as u8)], self.distances[usize::from(step.symbol % 32)]);
            bits.add((length >> 8).into(), length & 255);
            bits.add(u64::from(far.code) | u64::from(step.distance - far.first) << far.length, far.all.into());
            bits.flush();
        }
        self.letters(found, at, found.letter - found.told, bits);
        let end = self.letters[END];
        bits.add((end >> 8).into(), end & 255);
        bits.flush();
    }

    #[inline(always)]
    fn letters(&self, found: &Found, at: usize, count: usize, bits: &mut Bits) -> usize {
        for four in found.letters[at..at + count].chunks(4) {
            for &letter in four {
                let code = self.letters[usize::from(letter)];
                bits.add((code >> 8).into(), code & 255);
            }
            bits.flush();
        }
        at + count
    }
}

/// Bits on their way out. Between two calls of `flush` there is room for 56.
pub struct Bits<'a> {
    pub out: &'a mut [u8],
    pub at: usize,
    pub bits: u64,
    pub count: u32,
}

impl Bits<'_> {
    #[inline(always)]
    pub fn add(&mut self, bits: u64, count: u32) {
        self.bits |= bits << (self.count & 63);
        self.count += count;
    }

    #[inline(always)]
    fn flush(&mut self) {
        self.out[self.at..self.at + 8].copy_from_slice(&self.bits.to_le_bytes());
        self.at += self.count as usize / 8;
        self.bits >>= self.count & 56;
        self.count &= 7;
    }
}
