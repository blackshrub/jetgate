//! Writes an answer of which much is known already: the pieces that it has in common with others are copied as ready bits, and only what
//! is new gets compressed.
use crate::{
    common::{Common, IS_BLANK, LENGTH, MAY_BEGIN, MOST, NONE, Word},
    deflate::{Deflate, END, distance_symbol},
    search::table,
    window::{FAR, HALF, LONGEST, Out, Window},
};
use std::array::from_fn;

/// Nobody searches a new text that is shorter than this.
const SHORT: usize = 16;
/// Behind so many letters nobody expects the next piece any more.
const FAR_FROM_IT: usize = 256;
/// A new text of this length may get codes of its own. That costs some more bytes, and saves whatever its letters would take above so
/// many bits.
const OWN: usize = 512;
const USUAL: usize = 6;
const PRICE: usize = 250;
/// So many letters are written before somebody looks whether there is still room.
const AT_ONCE: usize = MOST;
/// Bits are gathered here before they are handed over. A step begins in the first half, and none of them needs the other one.
const ROOM: usize = 1 << 15;

/// How the next step of an answer is written, or only counted.
pub trait Steps: Out {
    /// Writes what no piece has.
    fn search(&mut self, window: &mut Window, from: usize, to: usize);
    fn letter(&mut self, letter: u8);
    /// Writes letters up to one with which a piece may begin, or behind a blank. Returns where that is.
    fn until(&mut self, window: &Window, from: usize, to: usize) -> usize;
    /// Writes a piece that begins here in the count of the window. `placed` says where the others were written last.
    fn piece(&mut self, piece: u16, here: u32, placed: &[u32]);
    /// Writes a text with codes of its own if those of the site do not suit it. Says whether it has done so.
    fn own(&mut self, text: &[u8]) -> bool;
}

pub struct Follow {
    walk: Walk,
    room: Box<[u8; ROOM + 8]>,
    /// Bits that do not fill a byte yet.
    bits: u64,
    count: u32,
    has_block: bool,
    own: Option<Box<Deflate>>,
}

/// Goes through a text from piece to piece.
pub struct Walk {
    pub window: Window,
    /// It has come so far in the window.
    here: usize,
    state: State,
    /// Where each piece was seen last, in the count of the window.
    placed: Vec<u32>,
    /// How many bytes of the answer were in no piece.
    fresh: usize,
}

/// What is known behind a piece: which ones mostly come next, and whether a long text comes before that.
#[derive(Clone, Copy)]
struct State {
    next: [u16; 2],
    is_long: bool,
}

/// A repeat that is not written yet, because it may go on.
#[derive(Clone, Copy, Default)]
struct Run {
    start: usize,
    distance: usize,
    /// It goes on up to here at most. Nothing is under way when this is 0.
    end: usize,
}

impl Run {
    /// Writes as much of it as has been followed.
    #[inline(always)]
    fn close(&mut self, window: &Window, at: usize, out: &mut impl Steps) {
        if self.end > 0 {
            if at - self.start < 4 {
                out.letters(window, self.start, at)
            } else {
                out.repeat(at - self.start, self.distance)
            }
            self.end = 0;
        }
    }
}

impl Follow {
    pub fn new() -> Self {
        Self { walk: Walk::new(), room: table(), bits: 0, count: 0, has_block: false, own: None }
    }

    /// Begins the next answer.
    pub fn begin(&mut self, common: &Common) {
        self.walk.begin(common);
        (self.bits, self.count, self.has_block) = (0, 0, false);
    }

    /// How many bytes of the answer were in no piece.
    pub fn fresh(&self) -> usize {
        self.walk.fresh
    }

    /// Takes a text. It is only written when no more fits in.
    pub fn add(&mut self, common: &Common, mut text: &[u8], out: &mut Vec<u8>) {
        loop {
            text = self.walk.window.put(text);
            if text.is_empty() {
                return;
            }
            self.write(common, false, out);
            self.walk.slide();
        }
    }

    /// Writes all that waits, up to a whole byte, so that a visitor can read it.
    pub fn pause(&mut self, common: &Common, out: &mut Vec<u8>) {
        self.write(common, true, out);
        self.close(common, out);
        // An empty block without codes fills the last byte.
        out.extend_from_slice(&self.bits.to_le_bytes()[..(self.count as usize + 3).div_ceil(8)]);
        out.extend_from_slice(&[0, 0, 0xff, 0xff]);
        (self.bits, self.count) = (0, 0);
    }

    /// Writes all that waits and ends the text.
    pub fn end(&mut self, common: &Common, out: &mut Vec<u8>) {
        self.write(common, true, out);
        self.close(common, out);
        // The last block is an empty one with the codes that everybody knows.
        let bits = self.bits | 0b11 << self.count;
        out.extend_from_slice(&bits.to_le_bytes()[..(self.count as usize + 10).div_ceil(8)]);
        (self.bits, self.count) = (0, 0);
    }

    fn write(&mut self, common: &Common, is_over: bool, out: &mut Vec<u8>) {
        let Self { walk, room, bits, count, has_block, own } = self;
        if walk.here == walk.window.end {
            return;
        }
        let mut writer = Writer { common, out, own, room, at: 0, bits: *bits, count: *count };
        if !*has_block {
            writer.open();
        }
        walk.go(common, is_over, &mut writer);
        (*bits, *count, *has_block) = (writer.bits, writer.count, true);
        let at = writer.at;
        out.extend_from_slice(&room[..at]);
    }

    /// Ends the block.
    fn close(&mut self, common: &Common, out: &mut Vec<u8>) {
        if self.has_block {
            let end = common.codes.letters[END];
            let bits = self.bits | u64::from(end >> 8) << self.count;
            let count = self.count + (end & LENGTH);
            out.extend_from_slice(&bits.to_le_bytes()[..count as usize / 8]);
            (self.bits, self.count, self.has_block) = (bits >> (count & 56), count & 7, false);
        }
    }
}

impl Walk {
    pub fn new() -> Self {
        Self { window: Window::new(), here: 0, state: State { next: [NONE; 2], is_long: true }, placed: Vec::new(), fresh: 0 }
    }

    /// Begins the next answer.
    pub fn begin(&mut self, common: &Common) {
        // Whatever was in the last answer is out of reach in this one, unless the count has started again.
        if self.window.begin() {
            self.placed.clear();
        }
        self.placed.resize(common.pieces.len(), 0);
        self.state = State { next: common.first, is_long: true };
        (self.here, self.fresh) = (0, 0);
    }

    /// Makes room for more text.
    fn slide(&mut self) {
        self.here -= HALF;
        if self.window.slide() {
            self.placed.fill(0);
        }
    }

    /// Goes to the end of what has been put into the window, and says each step.
    #[inline(always)]
    pub fn go(&mut self, common: &Common, is_over: bool, out: &mut impl Steps) {
        let Self { window, placed, .. } = self;
        let (end, base) = (window.end, window.base);
        // A piece at the very end may be cut off, so it waits for the rest.
        let stop = if is_over { end } else { end - MOST };
        let State { mut next, mut is_long } = self.state;
        // Everything before `told` is written, or in the repeat that is under way.
        let (mut at, mut told, mut fresh) = (self.here, self.here, 0);
        let (mut last_piece, mut run) = (at, Run::default());
        'all: while at + 8 <= end && at < stop {
            let ahead = window.eight(at);
            if common.may_begin(ahead as u8) {
                // The two that mostly come next, and then all others.
                for look in 0..3 {
                    let piece = match next.get(look) {
                        Some(piece) => *piece,
                        None => common.find(ahead, window.eight(at + 8), window.text(at, end)),
                    };
                    let Some(known) = common.pieces.get(usize::from(piece)) else { continue };
                    let length = known.length as usize;
                    if known.begins != ahead || length > end - at {
                        continue;
                    }
                    let (here, last) = (base.wrapping_add(at as u32), &mut placed[usize::from(piece)]);
                    let distance = here.wrapping_sub(*last) as usize;
                    let (is_again, is_under_way) = (distance <= FAR, run.end >= at + length);
                    // Whatever comes behind it and is the same again is part of the repeat.
                    let most = if is_under_way { length } else { end - at };
                    let mut same = if is_again { window.same(at, at - distance, most) } else { length };
                    if same < length || !is_again && *window.text(at, at + length) != *common.text(known) {
                        continue;
                    }
                    if at > told {
                        // Only a long text is still to be written.
                        fresh += at - told;
                        write_new(window, told, at, out);
                    }
                    *last = here;
                    if is_under_way {
                        // The repeat has all of it.
                        at += length;
                        if known.is_long || run.end == at {
                            run.close(window, at, out);
                        }
                    } else {
                        run.close(window, at, out);
                        if is_again {
                            at += same;
                            while same > LONGEST {
                                // Never leave less than a repeat has at least.
                                let part = if same < LONGEST + 3 { LONGEST - 3 } else { LONGEST };
                                out.repeat(part, distance);
                                same -= part;
                            }
                            out.repeat(same, distance);
                        } else {
                            out.piece(piece, here, placed);
                            at += length;
                        }
                    }
                    (told, last_piece, next, is_long) = (at, at, known.next, known.is_long);
                    continue 'all;
                }
            } else if !is_long && run.end == 0 {
                // What begins here has perhaps been in this answer before.
                if let Some(distance) = window.before(ahead as u32, at) {
                    run = Run { start: at, distance, end: at + window.same(at, at - distance, (end - at).min(LONGEST)) };
                }
            }

            // No piece begins here.
            let start = at;
            at += 1;
            if is_long {
                while at < stop && !common.may_begin(window.letter(at)) {
                    at += 1;
                }
                continue;
            }
            if run.end > 0 {
                while at < run.end && !common.may_begin(window.letter(at)) {
                    at += 1;
                }
                if at == run.end {
                    run.close(window, at, out);
                }
            } else {
                out.letter(ahead as u8);
                if ahead as u8 != b' ' {
                    at = out.until(window, at, end.min(at + AT_ONCE));
                }
                is_long = at - last_piece > FAR_FROM_IT;
            }
            fresh += at - start;
            told = at;
        }
        // What is left at the end is too short for a piece.
        let last = if is_over { end } else { at };
        run.close(window, at, out);
        if told < last {
            fresh += last - told;
            write_new(window, told, last, out);
        }
        self.fresh += fresh;
        self.state = State { next, is_long };
        self.here = last;
    }
}

/// Writes a text that is in no piece.
#[inline(always)]
fn write_new(window: &mut Window, from: usize, to: usize, out: &mut impl Steps) {
    if to - from < SHORT {
        out.letters(window, from, to);
    } else if to - from < OWN || !out.own(window.text(from, to)) {
        out.search(window, from, to);
    }
}

/// Writes in bits. Between two calls of `flush` there is room for 56 of them.
struct Writer<'a> {
    common: &'a Common,
    out: &'a mut Vec<u8>,
    own: &'a mut Option<Box<Deflate>>,
    room: &'a mut [u8; ROOM + 8],
    at: usize,
    bits: u64,
    count: u32,
}

impl Writer<'_> {
    /// Does something with a copy, which the compiler can keep in registers. For all that it knows, any byte that is written could
    /// change this one.
    #[inline(always)]
    fn with<T>(&mut self, work: impl FnOnce(&mut Writer) -> T) -> T {
        let Self { common, out, own, room, at, bits, count } = self;
        let mut copy = Writer { common, out, own, room, at: *at, bits: *bits, count: *count };
        let done = work(&mut copy);
        (*at, *bits, *count) = (copy.at, copy.bits, copy.count);
        done
    }

    #[inline(always)]
    fn add(&mut self, bits: u64, count: u32) {
        self.bits |= bits << (self.count & 63);
        self.count += count;
    }

    #[inline(always)]
    fn flush(&mut self) {
        let at = self.at % ROOM;
        self.room[at..at + 8].copy_from_slice(&self.bits.to_le_bytes());
        self.at += self.count as usize / 8;
        self.bits >>= self.count & 56;
        self.count &= 7;
    }

    /// Makes sure that the next step begins in the first half of the room.
    #[inline(always)]
    fn make_room(&mut self) {
        if self.at >= ROOM / 2 {
            hand_over(&self.room[..self.at], self.out);
            self.at = 0;
        }
    }

    #[inline(always)]
    fn say(&mut self, word: &Word) {
        self.add(word.bits >> 8, word.bits as u32 & LENGTH);
        self.flush();
    }

    #[inline(always)]
    fn code(&mut self, code: u32) {
        self.add((code >> 8).into(), code & LENGTH);
    }

    #[inline(always)]
    fn distance(&mut self, less_one: u16) {
        let far = self.common.codes.distances[distance_symbol(less_one) % 32];
        self.add(u64::from(far.code) | u64::from(less_one - far.first) << far.length, far.all.into());
        self.flush();
    }

    /// Begins a block with the codes of the site.
    fn open(&mut self) {
        self.common.head.iter().for_each(|word| self.say(word));
    }
}

#[cold]
#[inline(never)]
fn hand_over(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(bytes);
}

impl Out for Writer<'_> {
    #[inline(always)]
    fn letters(&mut self, window: &Window, mut from: usize, to: usize) {
        let codes = &self.common.codes.letters;
        while from < to {
            self.make_room();
            let part = to.min(from + AT_ONCE);
            while from + 4 <= part {
                let four = window.eight(from).to_le_bytes();
                four[..4].iter().for_each(|&letter| self.code(codes[usize::from(letter)]));
                self.flush();
                from += 4;
            }
            while from < part {
                self.code(codes[usize::from(window.letter(from))]);
                from += 1;
            }
            self.flush();
        }
    }

    #[inline(always)]
    fn repeat(&mut self, length: usize, distance: usize) {
        self.make_room();
        let code = self.common.codes.repeats[(length - 3) % 256];
        self.add((code >> 8).into(), code & LENGTH);
        self.distance((distance - 1) as u16);
    }
}

impl Steps for Writer<'_> {
    #[inline(never)]
    fn search(&mut self, window: &mut Window, from: usize, to: usize) {
        self.with(|copy| window.search(from, to, copy));
    }

    #[inline(always)]
    fn letter(&mut self, letter: u8) {
        self.code(self.common.codes.letters[usize::from(letter)]);
        self.flush();
    }

    #[inline(always)]
    fn until(&mut self, window: &Window, mut at: usize, to: usize) -> usize {
        self.make_room();
        self.with(|copy| {
            let codes = &copy.common.codes.letters;
            while at + 4 <= to {
                let four = window.eight(at).to_le_bytes();
                let four: [u32; 4] = from_fn(|n| codes[usize::from(four[n])]);
                if (four[0] | four[1] | four[2] | four[3]) & (MAY_BEGIN | IS_BLANK) != 0 {
                    break;
                }
                four.iter().for_each(|&code| copy.code(code));
                copy.flush();
                at += 4;
            }
            while at < to {
                let code = codes[usize::from(window.letter(at))];
                if code & MAY_BEGIN != 0 {
                    break;
                }
                copy.code(code);
                copy.flush();
                at += 1;
                if code & IS_BLANK != 0 {
                    break;
                }
            }
            at
        })
    }

    #[inline(never)]
    fn piece(&mut self, piece: u16, here: u32, placed: &[u32]) {
        let (from, to) = self.common.pieces[usize::from(piece)].words;
        self.make_room();
        self.with(|copy| {
            for word in &copy.common.words[from as usize..to as usize] {
                if word.from == NONE {
                    copy.say(word);
                    continue;
                }
                let less_one = here.wrapping_add_signed(word.delta.into()).wrapping_sub(placed[usize::from(word.from)]).wrapping_sub(1);
                if less_one < FAR as u32 {
                    copy.say(word);
                    copy.distance(less_one as u16);
                } else {
                    let (from, to) = copy.common.others[word.other as usize];
                    copy.common.other_words[from as usize..to as usize].iter().for_each(|word| copy.say(word));
                }
            }
        });
    }

    #[inline(never)]
    fn own(&mut self, text: &[u8]) -> bool {
        // Some of the letters say enough about all of them.
        let step = text.len() / (OWN / 4);
        let some = text.iter().step_by(step);
        let least = USUAL * some.len() + 8 * PRICE / step;
        let codes = &self.common.codes.letters;
        if some.map(|&letter| codes[usize::from(letter)] & LENGTH).sum::<u32>() as usize <= least {
            return false;
        }
        self.code(codes[END]);
        self.flush();
        hand_over(&self.room[..self.at], self.out);
        self.at = 0;
        let own = self.own.get_or_insert_with(|| Box::new(Deflate::new()));
        (self.bits, self.count) = own.between(self.bits, self.count, text, self.out);
        self.open();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{learn::learn, window::WINDOW};

    /// Places are counted on from one answer to the next. At the end of the count all of them are forgotten.
    #[test]
    fn the_count_of_places_starts_again() {
        let page =
            |n: u32| (0..n * 700).map(|at| format!("<li id=\"{at}\">{}</li>", at.wrapping_mul(n * 7 + 1) % 1000)).collect::<String>();
        let samples: Vec<Vec<u8>> = (10..22).map(|n| page(n).into_bytes()).collect();
        let common = learn(&samples[..], 5).expect("they have much in common");
        for before in [0, 1, 70_000, 200_000, 500_000] {
            let mut follow = Follow::new();
            follow.walk.window.base = u32::MAX - 4 * WINDOW as u32 - before;
            for text in &samples {
                let mut out = Vec::new();
                follow.begin(&common);
                follow.add(&common, text, &mut out);
                follow.end(&common, &mut out);
                assert!(miniz_oxide::inflate::decompress_to_vec(&out).is_ok_and(|same| same == *text), "{before} places before the end");
            }
            assert!(follow.walk.window.base < 1 << 27);
        }
    }
}
