//! Finds out what the answers of a site have in common, and compresses that as well as it can be done.
//!
//! A piece may be told to everybody only if it has gone to many visitors as a whole. That is why each sample has to come from another
//! visitor. The codes are made for what is written in the samples, but which letters visitors have in texts of their own is left out.
use crate::{
    common::{ALIKE, Common, IS_BLANK, KEY, LEAST, LENGTH, MAY_BEGIN, MOST, NONE, Piece, Word, eight, mix},
    deflate::{
        Bits, Codes, END, LENGTH_EXTRA, LENGTH_SYMBOLS, LENGTHS, LONGEST_CODE, Lengths, MOST_LETTERS, distance_extra, distance_symbol,
    },
    follow::{Steps, Walk},
    huffman,
    window::{FAR, LONGEST, Out, Window},
};
use std::{
    cmp::Reverse,
    collections::{HashMap, hash_map::Entry},
};

/// An atom is never longer than this.
const ATOM: usize = 256;
/// A long piece is only of use where all of it is. So its parts are pieces too, and these are never longer than this.
const PART: usize = 1024;
/// Atoms are joined so many times at most. Each time twice as many can become one.
const ROUNDS: usize = 24;
/// A piece that is shorter than this has to be in half of the samples.
const RARE: usize = 16;
/// Behind a piece after which so many bytes come on average, they are searched.
const LONG: usize = 14;
/// So many places are tried for each repeat.
const TRIES: usize = 200;
/// The codes and the repeats are made to fit each other in so many rounds.
const FITTINGS: usize = 2;
/// So many samples say enough about the codes.
const COUNTED: usize = 16;
/// There are never more pieces than this, and never more bytes in them.
const PIECES: usize = 16 * 1024;
const BYTES: usize = 512 * 1024;

/// How often each letter comes in usual texts.
const USUAL: [u8; 26] = [85, 21, 45, 34, 112, 18, 25, 30, 75, 2, 11, 55, 30, 67, 72, 32, 2, 76, 57, 70, 36, 10, 13, 3, 18, 3];

/// A text of a sample: where it begins, and which one it is.
type Place = (usize, u32);

/// One step in the writing of a text: a repeat, or one letter, which has no distance.
#[derive(Clone, Copy)]
struct Go {
    length: usize,
    distance: usize,
}

/// Learns from answers, each of which went to another visitor. Only what `need` of them have in common may be told to others.
pub fn learn(samples: &[Vec<u8>], need: usize) -> Option<Common> {
    // Behind the lists of all samples come those with the parts instead of the long pieces.
    let (texts, lists) = join(samples, need);
    let (kept, lists) = choose(samples.len(), need, &texts, &lists);
    if kept.is_empty() {
        return None;
    }

    // Each piece is written as it is best where it was seen first.
    let mut homes = vec![None; kept.len()];
    for (n, list) in lists.iter().enumerate() {
        for (place, &(_, piece)) in list.iter().enumerate() {
            homes[piece as usize].get_or_insert((n, place));
        }
    }
    let homes: Vec<(usize, usize)> = homes.into_iter().map(|home| home.expect("it was seen")).collect();
    let mut fields: Vec<Option<Field>> = lists.iter().map(|_| None).collect();
    for &(n, _) in &homes {
        fields[n].get_or_insert_with(|| Field::new(&samples[n % samples.len()], &lists[n], &kept));
    }
    let site = Site { samples, kept, lists, homes, fields };

    // The first codes only know the letters of the pieces.
    let mut counts = Counts::new();
    site.kept.iter().copied().flatten().for_each(|&letter| counts.letters[usize::from(letter)] += 1);
    let some = counts.letters.iter().sum::<u32>() / 60;
    counts.letters[LENGTHS..LENGTHS + 29].fill(some);
    let mut lengths = counts.lengths();
    let mut common = None;
    for _ in 0..FITTINGS {
        let costs = Costs::new(&lengths);
        let ways: Vec<Vec<Go>> = (0..site.kept.len()).map(|piece| site.parse(piece, &costs)).collect();
        let count = Count { fresh: [0; 256], counts: Counts::new(), common: &site.build(&ways, &lengths), ways: &ways };
        lengths = count.all(samples).lengths();
        common = Some(site.build(&ways, &lengths));
    }
    common
}

/// Cuts a text where something new begins: a new one starts at each `<`, `"`, `,` and `}`, and behind each `>` and `:`.
fn atoms(text: &[u8]) -> Vec<(usize, usize)> {
    let (mut all, mut start) = (Vec::new(), 0);
    for at in 1..=text.len() {
        let is_new = |&next| matches!(next, b'<' | b'"' | b',' | b'}') || matches!(text[at - 1], b'>' | b':');
        if text.get(at).is_none_or(is_new) || at - start == ATOM {
            all.push((start, at));
            start = at;
        }
    }
    all
}

/// Joins atoms that stand side by side, again and again, for as long as enough samples have the whole. Returns all texts that came up,
/// and for each sample which of them it consists of, and then for each sample once more which parts it consists of.
fn join(samples: &[Vec<u8>], need: usize) -> (Vec<&[u8]>, Vec<Vec<Place>>) {
    let (mut texts, mut numbers) = (Vec::new(), HashMap::new());
    let mut number = |text| match numbers.entry(text) {
        Entry::Occupied(known) => *known.get(),
        Entry::Vacant(new) => {
            texts.push(text);
            *new.insert(texts.len() as u32 - 1)
        }
    };
    let mut lists: Vec<Vec<Place>> =
        samples.iter().map(|text| atoms(text).into_iter().map(|(from, to)| (from, number(&text[from..to]))).collect()).collect();
    let (mut most, mut parts) = (PART, Vec::new());
    for _ in 0..ROUNDS {
        // How often each text comes, and how often each pair, and in how many samples.
        let mut counts: HashMap<u32, u32> = HashMap::new();
        let mut pairs: HashMap<(u32, u32), Pair> = HashMap::new();
        for (sample, list) in lists.iter().enumerate() {
            list.iter().for_each(|&(_, text)| *counts.entry(text).or_default() += 1);
            for (n, pair) in list.windows(2).enumerate() {
                let end = list.get(n + 2).map_or(samples[sample].len(), |after| after.0);
                let pair = pairs.entry((pair[0].1, pair[1].1)).or_insert(Pair { length: end - pair[0].0, ..Pair::default() });
                pair.count += 1;
                if pair.last != sample + 1 {
                    (pair.seen, pair.last) = (pair.seen + 1, sample + 1);
                }
            }
        }
        // The pair that comes most often goes first. Two that are equal must not both win.
        let worth = |pair: &[Place]| {
            let (one, two) = (pair[0].1, pair[1].1);
            let Pair { count, seen, length, .. } = pairs[&(one, two)];
            // The rarer one mostly stands beside the other. Signs like `</div>` stand everywhere, and a site may have many kinds of pages,
            // so neither the more common one nor the number of samples says anything.
            let belongs = count * 2 >= counts[&one].min(counts[&two]);
            let order = (one.wrapping_mul(0x9e37_79b1) ^ two).wrapping_mul(0x85eb_ca77);
            if seen >= need && length <= most && belongs { u64::from(count) << 32 | u64::from(order) } else { 0 }
        };
        let mut is_over = true;
        for (text, list) in samples.iter().zip(&mut lists) {
            let worths: Vec<u64> = list.windows(2).map(worth).chain([0, 0]).collect();
            let (mut new, mut at, mut before) = (Vec::with_capacity(list.len()), 0, 0);
            while let Some(&place) = list.get(at) {
                if worths[at] > before && worths[at] >= worths[at + 1] {
                    let end = list.get(at + 2).map_or(text.len(), |after| after.0);
                    new.push((place.0, number(&text[place.0..end])));
                    (at, before, is_over) = (at + 2, 0, false);
                } else {
                    new.push(place);
                    (at, before) = (at + 1, worths[at]);
                }
            }
            *list = new;
        }
        if is_over && most == MOST {
            break;
        }
        if is_over {
            (most, parts) = (MOST, lists.clone());
        }
    }
    lists.extend(parts);
    (texts, lists)
}

#[derive(Default)]
struct Pair {
    count: u32,
    seen: usize,
    /// The last sample that had it, counted from 1.
    last: usize,
    length: usize,
}

/// Chooses the texts that become pieces, and says where the samples have them.
fn choose<'t>(samples: usize, need: usize, texts: &[&'t [u8]], lists: &[Vec<Place>]) -> (Vec<&'t [u8]>, Vec<Vec<Place>>) {
    let is_good = |&(text, seen): &(&[u8], usize)| {
        // Sites never leave these two signs as they are in a text that a visitor has written. So nobody can find out with a text of
        // their own what the pieces are.
        let is_from_the_site = text.iter().any(|sign| matches!(sign, b'<' | b'"'));
        seen >= need && is_from_the_site && text.len() >= LEAST && (text.len() >= RARE || seen * 2 >= samples)
    };
    // None begins with a letter or a digit, or somebody would have to look for it at nearly every byte.
    let mut skip: Vec<usize> = texts.iter().map(|text| text.iter().take_while(|letter| letter.is_ascii_alphanumeric()).count()).collect();
    // The parts of long pieces are no reason to look at more places. They begin with a sign with which others begin too.
    let mut begins = [false; 256];
    let whole = count(samples, &lists[..samples], texts, &skip);
    whole.into_iter().filter(is_good).for_each(|(text, _)| begins[usize::from(text[0])] = true);
    for &(_, text) in lists[samples..].iter().flatten() {
        let text = text as usize;
        skip[text] = texts[text].iter().position(|&sign| begins[usize::from(sign)]).unwrap_or(texts[text].len());
    }
    let mut good: Vec<_> = count(samples, lists, texts, &skip).into_iter().filter(is_good).collect();
    good.sort_unstable_by_key(|&(text, seen)| (Reverse(seen * text.len()), text));
    let mut room = BYTES;
    let fits = |text: &&[u8]| {
        let is_room = text.len() <= room;
        room -= if is_room { text.len() } else { 0 };
        is_room
    };
    let kept: Vec<_> = good.into_iter().map(|(text, _)| text).filter(fits).take(PIECES).collect();
    let numbers: HashMap<&[u8], u32> = kept.iter().copied().zip(0..).collect();
    let known = |&(at, text): &Place| {
        let skip = skip[text as usize];
        Some((at + skip, *numbers.get(&texts[text as usize][skip..])?))
    };
    (kept, lists.iter().map(|list| list.iter().filter_map(known).collect()).collect())
}

/// In how many samples each text is, without what is skipped of it.
fn count<'t>(samples: usize, lists: &[Vec<Place>], texts: &[&'t [u8]], skip: &[usize]) -> HashMap<&'t [u8], usize> {
    // With each of them stands the last sample that had it, counted from 1.
    let mut seen: HashMap<&[u8], (usize, usize)> = HashMap::new();
    for sample in 0..samples {
        for &(_, text) in lists[sample..].iter().step_by(samples).flatten() {
            let seen = seen.entry(&texts[text as usize][skip[text as usize]..]).or_default();
            if seen.1 != sample + 1 {
                *seen = (seen.0 + 1, sample + 1);
            }
        }
    }
    seen.into_iter().map(|(text, (seen, _))| (text, seen)).collect()
}

/// What there is to repeat in a sample.
struct Field {
    /// Which place in the list of pieces each byte belongs to.
    area: Vec<u32>,
    /// Where each beginning of three bytes is, as far as pieces go.
    places: HashMap<[u8; 3], Vec<u32>>,
}

/// Belongs to no piece.
const NOBODY: u32 = u32::MAX;

impl Field {
    fn new(text: &[u8], list: &[Place], kept: &[&[u8]]) -> Self {
        let mut area = vec![NOBODY; text.len()];
        for (n, &(at, piece)) in list.iter().enumerate() {
            area[at..at + kept[piece as usize].len()].fill(n as u32);
        }
        let mut places: HashMap<[u8; 3], Vec<u32>> = HashMap::new();
        for (at, three) in text.windows(3).enumerate() {
            if area[at] != NOBODY {
                places.entry([three[0], three[1], three[2]]).or_default().push(at as u32);
            }
        }
        Self { area, places }
    }
}

struct Site<'t> {
    samples: &'t [Vec<u8>],
    /// The pieces, and where each sample has them. Behind the lists of all samples come those with the parts of long pieces.
    kept: Vec<&'t [u8]>,
    lists: Vec<Vec<Place>>,
    /// Where each piece was seen first: the list, and the place in it.
    homes: Vec<(usize, usize)>,
    fields: Vec<Option<Field>>,
}

impl Site<'_> {
    fn home(&self, piece: usize) -> (&[u8], &Field, usize) {
        let (n, place) = self.homes[piece];
        (&self.samples[n % self.samples.len()], self.fields[n].as_ref().expect("every home has one"), self.lists[n][place].0)
    }

    /// The cheapest way to write a piece.
    fn parse(&self, piece: usize, costs: &Costs) -> Vec<Go> {
        let (text, field, from) = self.home(piece);
        let many = self.kept[piece].len();
        let mut best = vec![(u32::MAX, Go { length: 1, distance: 0 }); many + 1];
        best[0].0 = 0;
        for at in 0..many {
            let (here, so_far) = (from + at, best[at].0);
            let new = so_far + costs.letters[usize::from(text[here])];
            if new < best[at + 1].0 {
                best[at + 1] = (new, Go { length: 1, distance: 0 });
            }
            if at + 3 > many {
                continue;
            }
            let Some(places) = field.places.get(&text[here..here + 3]) else { continue };
            let before = places.partition_point(|&place| (place as usize) < here);
            let mut longest = 2;
            for place in places[..before].iter().rev().take(TRIES).map(|&place| place as usize) {
                if here - place > FAR {
                    break;
                }
                // It lies in this piece, or completely in another one.
                let same = |length: &usize| {
                    text[place + length] == text[here + length] && (place >= from || field.area[place + length] == field.area[place])
                };
                let length = (0..(many - at).min(LONGEST)).take_while(same).count();
                if length <= longest {
                    continue;
                }
                let far = so_far + costs.distances[distance_symbol((here - place - 1) as u16)];
                for length in longest + 1..=length {
                    let new = far + costs.repeats[length - 3];
                    if new < best[at + length].0 {
                        best[at + length] = (new, Go { length, distance: here - place });
                    }
                }
                longest = length;
            }
        }
        let (mut way, mut at) = (Vec::new(), many);
        while at > 0 {
            way.push(best[at].1);
            at -= best[at].1.length;
        }
        way.reverse();
        way
    }

    /// Whether mostly a long text comes behind each piece.
    fn are_long(&self) -> Vec<bool> {
        let mut gaps = vec![(0, 0); self.kept.len()];
        for (text, list) in self.samples.iter().cycle().zip(&self.lists) {
            for (n, &(at, piece)) in list.iter().enumerate() {
                let next = list.get(n + 1).map_or(text.len(), |next| next.0);
                let (gap, sum) = (next - at - self.kept[piece as usize].len(), &mut gaps[piece as usize]);
                *sum = (sum.0 + gap, sum.1 + usize::from(gap > 0));
            }
        }
        gaps.into_iter().map(|(all, count)| all > 0 && all >= count * LONG).collect()
    }

    /// The two that mostly come behind each piece.
    fn successors(&self) -> Vec<[u16; 2]> {
        let mut next = vec![[NONE; 2]; self.kept.len()];
        for lists in self.lists.chunks(self.samples.len()) {
            // A part comes behind other parts. Behind all other pieces there may be longer ones.
            let is_new: Vec<bool> = next.iter().map(|next| next[0] == NONE).collect();
            let mut pairs: HashMap<(u32, u32), u32> = HashMap::new();
            lists.iter().flat_map(|list| list.windows(2)).for_each(|pair| *pairs.entry((pair[0].1, pair[1].1)).or_default() += 1);
            let mut pairs: Vec<_> = pairs.into_iter().collect();
            pairs.sort_unstable_by_key(|&(pair, count)| (Reverse(count), pair));
            for ((one, two), _) in pairs {
                if let (true, Some(free)) = (is_new[one as usize], next[one as usize].iter_mut().find(|next| **next == NONE)) {
                    *free = two as u16;
                }
            }
        }
        next
    }

    /// Writes the pieces in the way that was chosen for each of them.
    fn build(&self, ways: &[Vec<Go>], lengths: &Lengths) -> Common {
        let first = self.lists.iter().find_map(|list| list.first()).map_or(NONE, |first| first.1 as u16);
        let places = (self.kept.len() * 4).next_power_of_two().max(16);
        let mut common = Common {
            text: Vec::with_capacity(self.kept.iter().map(|text| text.len()).sum()),
            pieces: Vec::with_capacity(self.kept.len()),
            words: Vec::new(),
            others: Vec::new(),
            other_words: Vec::new(),
            long: vec![NONE; places],
            short: vec![NONE; places],
            shift: 64 - places.trailing_zeros(),
            first: [first, NONE],
            codes: Codes::new(lengths),
            head: head(lengths),
        };
        for (piece, (next, is_long)) in self.successors().into_iter().zip(self.are_long()).enumerate() {
            let text = self.kept[piece];
            let from = common.words.len() as u32;
            self.write(piece, &ways[piece], &mut common);
            common.pieces.push(Piece {
                start: common.text.len() as u32,
                length: text.len() as u32,
                words: (from, common.words.len() as u32),
                next,
                more: NONE,
                is_long,
                begins: eight(text),
            });
            common.text.extend_from_slice(text);
            common.codes.letters[usize::from(text[0])] |= MAY_BEGIN;
        }
        common.codes.letters[usize::from(b' ')] |= IS_BLANK;

        // The longest one is looked at first.
        let mut order: Vec<usize> = (0..self.kept.len()).collect();
        order.sort_by_key(|&piece| Reverse(self.kept[piece].len()));
        let mut chains: HashMap<(bool, usize), (usize, usize)> = HashMap::new();
        for piece in order {
            let text = self.kept[piece];
            let more = text.get(8..KEY).map(eight);
            let slot = (mix(eight(text), more.unwrap_or(0)) >> common.shift) as usize;
            // The last one that begins like this, and how many there are.
            let (last, count) = chains.entry((more.is_some(), slot)).or_default();
            match count {
                0 if more.is_some() => common.long[slot] = piece as u16,
                0 => common.short[slot] = piece as u16,
                1..ALIKE => common.pieces[*last].more = piece as u16,
                _ => continue,
            }
            (*last, *count) = (piece, *count + 1);
        }
        common
    }

    fn write(&self, piece: usize, way: &[Go], common: &mut Common) {
        let (_, field, home) = self.home(piece);
        let (text, list) = (self.kept[piece], &self.lists[self.homes[piece].0]);
        let (mut say, mut at) = (Say::new(), 0);
        for go in way {
            if go.distance == 0 {
                say.code(common.codes.letters[usize::from(text[at])]);
                at += 1;
                continue;
            }
            let length = common.codes.repeats[go.length - 3];
            say.make_room(length & 255);
            let (bits, count) = (say.bits, say.count);
            say.code(length);
            if go.distance <= at {
                let less_one = (go.distance - 1) as u16;
                let far = common.codes.distances[distance_symbol(less_one)];
                say.add(u64::from(far.code) | u64::from(less_one - far.first) << far.length, far.all.into());
            } else {
                // It is in another piece. If that is not there, the letters are.
                let mut other = Say { words: Vec::new(), bits, count };
                text[at..at + go.length].iter().for_each(|&letter| other.code(common.codes.letters[usize::from(letter)]));
                let from = common.other_words.len() as u32;
                common.other_words.extend(other.end());
                common.others.push((from, common.other_words.len() as u32));
                let place = home + at - go.distance;
                let (start, source) = list[field.area[place] as usize];
                say.link(source as u16, (at as i32 - (place - start) as i32) as i16, common.others.len() as u32 - 1);
            }
            at += go.length;
        }
        common.words.extend(say.end());
    }
}

/// The words that begin a block with these codes.
fn head(lengths: &Lengths) -> Vec<Word> {
    let mut room = vec![0; 1024];
    let mut bits = Bits { out: &mut room, at: 0, bits: 0, count: 0 };
    // Not the last one, and it has codes of its own.
    bits.add(0b100, 3);
    lengths.head().write(&mut bits);
    let Bits { at, bits, count, .. } = bits;
    let mut say = Say::new();
    room[..at].iter().for_each(|&byte| say.add(byte.into(), 8));
    say.add(bits, count);
    say.end()
}

/// Words that say some bits.
struct Say {
    words: Vec<Word>,
    bits: u64,
    count: u32,
}

impl Say {
    fn new() -> Self {
        Self { words: Vec::new(), bits: 0, count: 0 }
    }

    fn make_room(&mut self, count: u32) {
        if self.count + count > 56 {
            self.link(NONE, 0, 0);
        }
    }

    fn add(&mut self, bits: u64, count: u32) {
        self.make_room(count);
        self.bits |= bits << self.count;
        self.count += count;
    }

    fn code(&mut self, code: u32) {
        self.add((code >> 8).into(), code & LENGTH);
    }

    fn link(&mut self, from: u16, delta: i16, other: u32) {
        self.words.push(Word { bits: self.bits << 8 | u64::from(self.count), other, from, delta });
        (self.bits, self.count) = (0, 0);
    }

    fn end(mut self) -> Vec<Word> {
        if self.count > 0 {
            self.link(NONE, 0, 0);
        }
        self.words
    }
}

/// How many bits each step takes, with its extra bits.
struct Costs {
    letters: [u32; 256],
    repeats: [u32; 256],
    distances: [u32; 30],
}

impl Costs {
    fn new(lengths: &Lengths) -> Self {
        let repeat = |length: usize| {
            let symbol = usize::from(LENGTH_SYMBOLS[length]);
            u32::from(lengths.letters[LENGTHS + symbol]) + u32::from(LENGTH_EXTRA[symbol])
        };
        Self {
            letters: std::array::from_fn(|letter| lengths.letters[letter].into()),
            repeats: std::array::from_fn(repeat),
            distances: std::array::from_fn(|symbol| u32::from(lengths.distances[symbol]) + distance_extra(symbol)),
        }
    }
}

/// How often each symbol is written.
struct Counts {
    letters: [u32; MOST_LETTERS],
    distances: [u32; 30],
}

impl Counts {
    fn new() -> Self {
        Self { letters: [0; MOST_LETTERS], distances: [0; 30] }
    }

    fn repeat(&mut self, length: usize, distance: usize) {
        self.letters[LENGTHS + usize::from(LENGTH_SYMBOLS[length - 3])] += 1;
        self.distances[distance_symbol((distance - 1) as u16)] += 1;
    }

    /// Every symbol gets a code, because nobody knows what the next answer will say.
    fn lengths(&self) -> Lengths {
        let mut lengths = Lengths { letters: [0; MOST_LETTERS], distances: [0; 30] };
        let some = |counts: &[u32]| {
            let all = u64::from(counts.iter().sum::<u32>().max(1));
            counts.iter().map(|&count| (u64::from(count) * 200_000 / all) as u32 + 4).collect::<Vec<u32>>()
        };
        // Two of the symbols for letters stand for nothing.
        let mut letters = some(&self.letters[..LENGTHS + 29]);
        letters[END] = 1;
        huffman::lengths(&letters, LONGEST_CODE, &mut lengths.letters);
        huffman::lengths(&some(&self.distances), LONGEST_CODE, &mut lengths.distances);
        lengths
    }
}

/// Counts what would be written.
struct Count<'a> {
    /// The letters that are in no piece.
    fresh: [u32; 256],
    counts: Counts,
    common: &'a Common,
    ways: &'a [Vec<Go>],
}

impl Count<'_> {
    fn all(mut self, samples: &[Vec<u8>]) -> Counts {
        let (mut walk, common) = (Walk::new(), self.common);
        for text in samples.iter().take(COUNTED) {
            walk.begin(common);
            walk.window.put(text);
            walk.go(common, true, &mut self);
        }
        // How many digits, small letters and capital letters were new is told, but not which ones.
        let class = |letter: usize| match letter as u8 {
            b'0'..=b'9' => 0,
            b'a'..=b'z' => 1,
            b'A'..=b'Z' => 2,
            128.. => 3,
            sign => 4 + usize::from(sign),
        };
        let usual = |letter: usize| match letter as u8 {
            letter @ (b'a'..=b'z' | b'A'..=b'Z') => u64::from(USUAL[usize::from((letter | 32) - b'a')]),
            _ => 1,
        };
        let (mut all, mut fresh) = ([0; 4 + 128], [0; 4 + 128]);
        for letter in 0..256 {
            all[class(letter)] += usual(letter);
            fresh[class(letter)] += u64::from(self.fresh[letter]);
        }
        for letter in 0..256 {
            self.counts.letters[letter] += (fresh[class(letter)] * usual(letter) / all[class(letter)]) as u32;
        }
        self.counts
    }
}

impl Out for Count<'_> {
    fn letters(&mut self, window: &Window, from: usize, to: usize) {
        window.text(from, to).iter().for_each(|&letter| self.letter(letter));
    }

    fn repeat(&mut self, length: usize, distance: usize) {
        self.counts.repeat(length, distance);
    }
}

impl Steps for Count<'_> {
    fn search(&mut self, window: &mut Window, from: usize, to: usize) {
        window.search(from, to, self);
    }

    fn letter(&mut self, letter: u8) {
        self.fresh[usize::from(letter)] += 1;
    }

    fn until(&mut self, window: &Window, mut at: usize, to: usize) -> usize {
        while at < to && !self.common.may_begin(window.letter(at)) {
            self.letter(window.letter(at));
            at += 1;
            if window.letter(at - 1) == b' ' {
                break;
            }
        }
        at
    }

    fn piece(&mut self, piece: u16, _: u32, _: &[u32]) {
        let text = self.common.text(&self.common.pieces[usize::from(piece)]);
        let mut at = 0;
        for go in &self.ways[usize::from(piece)] {
            match go.distance {
                0 => self.counts.letters[usize::from(text[at])] += 1,
                distance => self.counts.repeat(go.length, distance),
            }
            at += go.length;
        }
    }

    fn own(&mut self, _: &[u8]) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::array::from_fn;

    const NEED: usize = 5;
    const FRAME: [&str; 4] =
        ["<!doctype html><p class=\"greeting\">Hello ", "</p>\n<ul id=\"list\"><li>one</li><li>", "</li></ul>", "</html>\n"];

    /// Letters that look like chance, from one half of the alphabet or from the other.
    fn word(seed: usize, length: usize, half: u8) -> String {
        let letter = |n: usize| {
            let chance = (seed * 1_000_003 + n).wrapping_mul(0x9e37_79b1_85eb_ca87);
            char::from(b'a' + (chance >> 40) as u8 % 13 + half * 13)
        };
        (0..length).map(letter).collect()
    }

    fn pages(half: u8, extra: impl Fn(usize) -> String) -> [Vec<u8>; 16] {
        let [first, second, third, last] = FRAME;
        let page = |n| format!("{first}{}{second}{}{third}{}{last}", word(n, 9, half), word(n + 50, 60, half), extra(n));
        from_fn(|n| page(n).into_bytes())
    }

    #[test]
    fn what_only_some_visitors_got_stays_with_them() {
        let secret = "<a href=\"/reset?key=Qk7ZpW3xVt9Lm2\">Set a new password</a>";
        let has_it = |visitors| {
            let samples = pages(0, |n| if n < visitors { secret.to_owned() } else { String::new() });
            let text = learn(&samples, NEED).expect("the frame is the same").text;
            secret.as_bytes().windows(LEAST).any(|part| text.windows(LEAST).any(|other| other == part))
        };
        assert!((1..NEED).all(|visitors| !has_it(visitors)));
        assert!(has_it(16));
    }

    /// Whoever writes a text of their own that is shown on a page can never write one that is a piece.
    #[test]
    fn every_piece_has_a_sign_that_sites_do_not_leave_in_the_text_of_a_visitor() {
        let samples = pages(0, |_| "<p>Closed on Monday, Tuesday, Wednesday: the secret plan of the board, as told</p>".to_owned());
        let common = learn(&samples, NEED).expect("the frame is the same");
        let pieces: Vec<&[u8]> = common.pieces.iter().map(|piece| common.text(piece)).collect();
        assert!(pieces.len() >= 3, "{}", pieces.len());
        assert!(pieces.iter().all(|piece| piece.iter().any(|sign| matches!(sign, b'<' | b'"'))));
    }

    #[test]
    fn codes_say_nothing_about_the_letters_of_visitors() {
        let codes = |half| {
            let common = learn(&pages(half, |_| String::new()), NEED).expect("the frame is the same");
            common.head.iter().map(|word| word.bits).collect::<Vec<_>>()
        };
        assert_eq!(codes(0), codes(1));
    }
}
