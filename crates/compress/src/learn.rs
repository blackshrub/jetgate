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
    hash::{BuildHasher, RandomState},
};

/// An atom is never longer than this.
const ATOM: usize = 256;
/// A long piece is only of use where all of it is. So its parts are pieces too, and these are never longer than this.
const PART: usize = 1024;
/// Atoms are joined so many times at most. Each time twice as many can become one.
const ROUNDS: usize = 24;
/// A piece that is shorter than this has to be in half of the samples.
const SHORT: usize = 16;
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

/// A piece in a sample: where it begins, and which one it is.
type Place = (u32, u32);
/// In a list of texts, which ones come one after the other in a sample, this and a length stand for one that too few samples have.
const RARE: u32 = 1 << 31;
/// No place.
const NOWHERE: u32 = u32::MAX;

/// One step in the writing of a text: a repeat, or one letter, which has no distance.
#[derive(Clone, Copy)]
struct Go {
    length: u16,
    distance: u16,
}

impl Go {
    const LETTER: Self = Self { length: 1, distance: 0 };
}

/// Many lists, one behind the other. As one large piece of memory they leave no gaps behind when they are gone.
#[derive(Clone)]
struct Lists<T> {
    all: Vec<T>,
    ends: Vec<usize>,
}

impl<T: Copy> Lists<T> {
    fn new() -> Self {
        Self { all: Vec::new(), ends: Vec::new() }
    }

    /// Ends the list that `all` was filled for.
    fn end(&mut self) {
        self.ends.push(self.all.len());
    }

    fn len(&self) -> usize {
        self.ends.len()
    }

    fn get(&self, n: usize) -> &[T] {
        &self.all[n.checked_sub(1).map_or(0, |before| self.ends[before])..self.ends[n]]
    }

    fn iter(&self) -> impl Iterator<Item = &[T]> {
        (0..self.len()).map(|n| self.get(n))
    }

    fn extend(&mut self, more: &Self) {
        let start = self.all.len();
        self.all.reserve_exact(more.all.len());
        self.all.extend_from_slice(&more.all);
        self.ends.extend(more.ends.iter().map(|end| start + end));
    }
}

/// Learns from answers, each of which went to another visitor. Only what `need` of them have in common may be told to others.
pub fn learn(samples: &[impl AsRef<[u8]>], need: usize) -> Option<Common> {
    let samples: &[&[u8]] = &samples.iter().map(AsRef::as_ref).collect::<Vec<_>>();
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
    // Those of the same sample are written one after the other, so only one sample at a time has to be taken apart.
    let mut order: Vec<usize> = (0..kept.len()).collect();
    order.sort_by_key(|&piece| homes[piece].0);
    let site = Site { samples, kept, lists, homes, order };

    // The first codes only know the letters of the pieces.
    let mut counts = Counts::new();
    site.kept.iter().copied().flatten().for_each(|&letter| counts.letters[usize::from(letter)] += 1);
    let some = counts.letters.iter().sum::<u32>() / 60;
    counts.letters[LENGTHS..LENGTHS + 29].fill(some);
    let mut lengths = counts.lengths();
    let mut common = None;
    for _ in 0..FITTINGS {
        let costs = Costs::new(&lengths);
        let ways = site.ways(&costs);
        let count = Count { fresh: [0; 256], counts: Counts::new(), common: &site.build(&ways, &lengths), ways: &ways };
        lengths = count.all(samples).lengths();
        common = Some(site.build(&ways, &lengths));
    }
    common
}

/// Cuts a text where something new begins: a new one starts at each `<`, `"`, `,` and `}`, and behind each `>` and `:`.
fn atoms(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    (1..=text.len()).filter_map(move |at| {
        let is_new = |&next| matches!(next, b'<' | b'"' | b',' | b'}') || matches!(text[at - 1], b'>' | b':');
        let is_over = text.get(at).is_none_or(is_new) || at - start == ATOM;
        is_over.then(|| &text[std::mem::replace(&mut start, at)..at])
    })
}

/// Joins atoms that stand side by side, again and again, for as long as enough samples have the whole. Returns all texts that came up,
/// and for each sample which of them it consists of, and then for each sample once more which parts it consists of.
fn join<'t>(samples: &[&'t [u8]], need: usize) -> (Vec<&'t [u8]>, Lists<u32>) {
    // Most atoms are in one sample only. They are left out before they cost any memory.
    let mut rough = Rough::new(samples.iter().map(|text| text.len()).sum::<usize>() / 16);
    let mut count = 0;
    for (sample, text) in samples.iter().enumerate() {
        atoms(text).for_each(|atom| {
            rough.add(atom, sample);
            count += 1;
        });
    }

    let mut texts = Texts::default();
    let mut lists: Lists<u32> = Lists::new();
    lists.all.reserve_exact(count);
    for text in samples {
        // Those that nobody else has become one.
        let mut rare = 0;
        for atom in atoms(text) {
            if rough.count(atom) < need {
                rare += atom.len() as u32;
                continue;
            }
            lists.all.extend((rare > 0).then_some(RARE + rare));
            lists.all.push(texts.number(atom));
            rare = 0;
        }
        lists.all.extend((rare > 0).then_some(RARE + rare));
        lists.end();
    }
    drop(rough);

    let (mut most, mut parts, mut worths) = (PART, None, Vec::new());
    // How often each text comes, and how often each pair.
    let (mut counts, mut pairs) = (Vec::new(), HashMap::<(u32, u32), Pair>::new());
    for _ in 0..ROUNDS {
        counts.clear();
        counts.resize(texts.all.len(), 0u32);
        pairs.clear();
        for (sample, list) in lists.iter().enumerate() {
            list.iter().filter(|&&text| text < RARE).for_each(|&text| counts[text as usize] += 1);
            for pair in list.windows(2).filter(|pair| pair[0].max(pair[1]) < RARE) {
                let pair = pairs.entry((pair[0], pair[1])).or_default();
                pair.count += 1;
                if pair.last != sample as u32 + 1 {
                    (pair.seen, pair.last) = (pair.seen + 1, sample as u32 + 1);
                }
            }
        }
        // The pair that comes most often goes first. Two that are equal must not both win.
        let worth = |texts: &Texts, pair: &[u32]| {
            let (one, two) = (pair[0], pair[1]);
            let Some(&Pair { count, seen, .. }) = pairs.get(&(one, two)) else { return 0 };
            // The rarer one mostly stands beside the other. Signs like `</div>` stand everywhere, and a site may have many kinds of pages,
            // so neither the more common one nor the number of samples says anything.
            let belongs = count * 2 >= counts[one as usize].min(counts[two as usize]);
            let order = (one.wrapping_mul(0x9e37_79b1) ^ two).wrapping_mul(0x85eb_ca77);
            let fits = texts.length(one) + texts.length(two) <= most;
            if seen as usize >= need && belongs && fits { u64::from(count) << 32 | u64::from(order) } else { 0 }
        };
        // The lists get shorter, so they are written over themselves.
        let (mut is_over, mut many, mut start) = (true, 0, 0);
        for (n, text) in samples.iter().enumerate() {
            let list = start..lists.ends[n];
            worths.clear();
            worths.extend(lists.all[list.clone()].windows(2).map(|pair| worth(&texts, pair)).chain([0; 2]));
            let (mut at, mut before, mut place) = (start, 0, 0);
            while at < list.end {
                let (one, own) = (lists.all[at], worths[at - start]);
                let mut length = texts.length(one);
                if own > before && own >= worths[at - start + 1] {
                    length += texts.length(lists.all[at + 1]);
                    lists.all[many] = texts.number(&text[place..place + length]);
                    (at, before, is_over) = (at + 2, 0, false);
                } else {
                    lists.all[many] = one;
                    (at, before) = (at + 1, own);
                }
                (many, place) = (many + 1, place + length);
            }
            (lists.ends[n], start) = (many, list.end);
        }
        lists.all.truncate(many);
        if many < lists.all.capacity() / 2 {
            lists.all.shrink_to_fit();
        }
        if is_over && most == MOST {
            break;
        }
        if is_over {
            (most, parts) = (MOST, Some(lists.clone()));
        }
    }
    parts.iter().for_each(|parts| lists.extend(parts));
    (texts.all, lists)
}

/// Roughly in how many samples something is. It is never less than the truth, but may be more.
struct Rough {
    hash: RandomState,
    /// With each count stands the last sample, counted from 1.
    counts: Vec<(u16, u16)>,
}

impl Rough {
    fn new(size: usize) -> Self {
        Self { hash: RandomState::new(), counts: vec![(0, 0); size.next_power_of_two()] }
    }

    fn slot(&self, what: &[u8]) -> usize {
        self.hash.hash_one(what) as usize & (self.counts.len() - 1)
    }

    fn add(&mut self, what: &[u8], sample: usize) {
        let slot = self.slot(what);
        let (count, last) = &mut self.counts[slot];
        if *last != sample as u16 + 1 {
            (*count, *last) = (*count + 1, sample as u16 + 1);
        }
    }

    fn count(&self, what: &[u8]) -> usize {
        self.counts[self.slot(what)].0.into()
    }
}

/// Gives each text a number.
#[derive(Default)]
struct Texts<'t> {
    all: Vec<&'t [u8]>,
    numbers: HashMap<&'t [u8], u32>,
}

impl<'t> Texts<'t> {
    /// How long a text of a list is.
    fn length(&self, text: u32) -> usize {
        if text < RARE { self.all[text as usize].len() } else { (text - RARE) as usize }
    }

    fn number(&mut self, text: &'t [u8]) -> u32 {
        match self.numbers.entry(text) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(new) => {
                self.all.push(text);
                *new.insert(self.all.len() as u32 - 1)
            }
        }
    }
}

#[derive(Default)]
struct Pair {
    count: u32,
    seen: u32,
    /// The last sample that had it, counted from 1.
    last: u32,
}

/// Chooses the texts that become pieces, and says where the samples have them.
fn choose<'t>(samples: usize, need: usize, texts: &[&'t [u8]], lists: &Lists<u32>) -> (Vec<&'t [u8]>, Lists<Place>) {
    let is_good = |&(text, seen): &(&[u8], usize)| {
        // Sites never leave these two signs as they are in a text that a visitor has written. So nobody can find out with a text of
        // their own what the pieces are.
        let is_from_the_site = text.iter().any(|sign| matches!(sign, b'<' | b'"'));
        seen >= need && is_from_the_site && text.len() >= LEAST && (text.len() >= SHORT || seen * 2 >= samples)
    };
    // None begins with a letter or a digit, or somebody would have to look for it at nearly every byte.
    let mut skip: Vec<usize> = texts.iter().map(|text| text.iter().take_while(|letter| letter.is_ascii_alphanumeric()).count()).collect();
    // The parts of long pieces are no reason to look at more places. They begin with a sign with which others begin too.
    let mut begins = [false; 256];
    let whole = count(samples, lists, samples, texts, &skip);
    whole.into_iter().filter(is_good).for_each(|(text, _)| begins[usize::from(text[0])] = true);
    for text in (samples..lists.len()).flat_map(|n| lists.get(n)).filter(|&&text| text < RARE).map(|&text| text as usize) {
        skip[text] = texts[text].iter().position(|&sign| begins[usize::from(sign)]).unwrap_or(texts[text].len());
    }
    let mut good: Vec<_> = count(samples, lists, lists.len(), texts, &skip).into_iter().filter(is_good).collect();
    good.sort_unstable_by_key(|&(text, seen)| (Reverse(seen * text.len()), text));
    let mut room = BYTES;
    let fits = |text: &&[u8]| {
        let is_room = text.len() <= room;
        room -= if is_room { text.len() } else { 0 };
        is_room
    };
    let kept: Vec<_> = good.into_iter().map(|(text, _)| text).filter(fits).take(PIECES).collect();
    let numbers: HashMap<&[u8], u32> = kept.iter().copied().zip(0..).collect();
    let mut places = Lists::new();
    for list in lists.iter() {
        let mut at = 0;
        for &text in list {
            if text >= RARE {
                at += text - RARE;
                continue;
            }
            let (all, skip) = (texts[text as usize], skip[text as usize]);
            places.all.extend(numbers.get(&all[skip..]).map(|&piece| (at + skip as u32, piece)));
            at += all.len() as u32;
        }
        places.end();
    }
    (kept, places)
}

/// In how many samples each text is, without what is skipped of it. It looks at so many of the lists.
fn count<'t>(samples: usize, lists: &Lists<u32>, many: usize, texts: &[&'t [u8]], skip: &[usize]) -> HashMap<&'t [u8], usize> {
    // With each of them stands the last sample that had it, counted from 1.
    let mut seen: HashMap<&[u8], (usize, usize)> = HashMap::new();
    for sample in 0..samples {
        for &text in (sample..many).step_by(samples).flat_map(|n| lists.get(n)).filter(|&&text| text < RARE) {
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
    area: Vec<u16>,
    /// Where the three bytes that begin here came last, as far as pieces go.
    before: Vec<u32>,
}

impl Field {
    fn new(text: &[u8], list: &[Place], kept: &[&[u8]]) -> Self {
        let mut area = vec![NONE; text.len()];
        for (n, &(at, piece)) in list.iter().enumerate() {
            area[at as usize..][..kept[piece as usize].len()].fill(n as u16);
        }
        let (mut before, mut last) = (vec![NOWHERE; text.len()], HashMap::new());
        for (at, three) in text.windows(3).enumerate().filter(|&(at, _)| area[at] != NONE) {
            before[at] = last.insert([three[0], three[1], three[2]], at as u32).unwrap_or(NOWHERE);
        }
        Self { area, before }
    }
}

struct Site<'t> {
    samples: &'t [&'t [u8]],
    /// The pieces, and where each sample has them. Behind the lists of all samples come those with the parts of long pieces.
    kept: Vec<&'t [u8]>,
    lists: Lists<Place>,
    /// Where each piece was seen first: the list, and the place in it.
    homes: Vec<(usize, usize)>,
    /// All pieces, those of the same list side by side.
    order: Vec<usize>,
}

/// How each piece is written.
struct Ways {
    steps: Vec<Go>,
    /// From where to where the steps of a piece go.
    of: Vec<(usize, usize)>,
}

impl Ways {
    fn get(&self, piece: usize) -> &[Go] {
        &self.steps[self.of[piece].0..self.of[piece].1]
    }
}

impl Site<'_> {
    /// The sample in which a piece was seen first, the list of its pieces, and where in the sample this one begins.
    fn home(&self, piece: usize) -> (&[u8], &[Place], usize) {
        let (n, place) = self.homes[piece];
        (self.samples[n % self.samples.len()], self.lists.get(n), self.lists.get(n)[place].0 as usize)
    }

    /// The cheapest way to write each piece.
    fn ways(&self, costs: &Costs) -> Ways {
        let mut ways = Ways { steps: Vec::new(), of: vec![(0, 0); self.kept.len()] };
        for pieces in self.order.chunk_by(|&one, &other| self.homes[one].0 == self.homes[other].0) {
            let (text, list, _) = self.home(pieces[0]);
            let field = Field::new(text, list, &self.kept);
            for &piece in pieces {
                let start = ways.steps.len();
                self.parse(piece, &field, costs, &mut ways.steps);
                ways.of[piece] = (start, ways.steps.len());
            }
        }
        ways
    }

    /// Adds the steps of the cheapest way to write a piece.
    fn parse(&self, piece: usize, field: &Field, costs: &Costs, steps: &mut Vec<Go>) {
        let (text, _, from) = self.home(piece);
        let many = self.kept[piece].len();
        let mut best = vec![(u32::MAX, Go::LETTER); many + 1];
        best[0].0 = 0;
        for at in 0..many {
            let (here, so_far) = (from + at, best[at].0);
            let new = so_far + costs.letters[usize::from(text[here])];
            if new < best[at + 1].0 {
                best[at + 1] = (new, Go::LETTER);
            }
            if at + 3 > many {
                continue;
            }
            let (mut longest, mut next) = (2, field.before[here]);
            for _ in 0..TRIES {
                let place = next as usize;
                if next == NOWHERE || here - place > FAR {
                    break;
                }
                next = field.before[place];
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
                        best[at + length] = (new, Go { length: length as u16, distance: (here - place) as u16 });
                    }
                }
                longest = length;
            }
        }
        let (start, mut at) = (steps.len(), many);
        while at > 0 {
            steps.push(best[at].1);
            at -= usize::from(best[at].1.length);
        }
        steps[start..].reverse();
    }

    /// Whether mostly a long text comes behind each piece.
    fn are_long(&self) -> Vec<bool> {
        let mut gaps = vec![(0, 0); self.kept.len()];
        for (text, list) in self.samples.iter().cycle().zip(self.lists.iter()) {
            for (n, &(at, piece)) in list.iter().enumerate() {
                let next = list.get(n + 1).map_or(text.len(), |next| next.0 as usize);
                let (gap, sum) = (next - at as usize - self.kept[piece as usize].len(), &mut gaps[piece as usize]);
                *sum = (sum.0 + gap, sum.1 + usize::from(gap > 0));
            }
        }
        gaps.into_iter().map(|(all, count)| all > 0 && all >= count * LONG).collect()
    }

    /// The two that mostly come behind each piece.
    fn successors(&self) -> Vec<[u16; 2]> {
        let mut next = vec![[NONE; 2]; self.kept.len()];
        for lists in (0..self.lists.len()).step_by(self.samples.len()) {
            let lists = (lists..lists + self.samples.len()).map(|n| self.lists.get(n));
            // A part comes behind other parts. Behind all other pieces there may be longer ones.
            let is_new: Vec<bool> = next.iter().map(|next| next[0] == NONE).collect();
            let mut pairs: HashMap<(u32, u32), u32> = HashMap::new();
            lists.flat_map(|list| list.windows(2)).for_each(|pair| *pairs.entry((pair[0].1, pair[1].1)).or_default() += 1);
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
    fn build(&self, ways: &Ways, lengths: &Lengths) -> Common {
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
            self.write(piece, ways.get(piece), &mut common);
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
        common.words.shrink_to_fit();
        common.others.shrink_to_fit();
        common.other_words.shrink_to_fit();
        common
    }

    fn write(&self, piece: usize, way: &[Go], common: &mut Common) {
        let (_, list, home) = self.home(piece);
        let (text, mut say, mut at) = (self.kept[piece], Say::new(), 0);
        for go in way {
            let (go_on, distance) = (usize::from(go.length), usize::from(go.distance));
            if distance == 0 {
                say.code(common.codes.letters[usize::from(text[at])]);
                at += 1;
                continue;
            }
            let length = common.codes.repeats[go_on - 3];
            say.make_room(length & 255);
            let (bits, count) = (say.bits, say.count);
            say.code(length);
            if distance <= at {
                let less_one = go.distance - 1;
                let far = common.codes.distances[distance_symbol(less_one)];
                say.add(u64::from(far.code) | u64::from(less_one - far.first) << far.length, far.all.into());
            } else {
                // It is in another piece. If that is not there, the letters are.
                let mut other = Say { words: Vec::new(), bits, count };
                text[at..at + go_on].iter().for_each(|&letter| other.code(common.codes.letters[usize::from(letter)]));
                let from = common.other_words.len() as u32;
                common.other_words.extend(other.end());
                common.others.push((from, common.other_words.len() as u32));
                let place = home + at - distance;
                let (start, source) = list[list.partition_point(|known| known.0 as usize <= place) - 1];
                say.link(source as u16, (at as i32 - (place - start as usize) as i32) as i16, common.others.len() as u32 - 1);
            }
            at += go_on;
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
    ways: &'a Ways,
}

impl Count<'_> {
    fn all(mut self, samples: &[&[u8]]) -> Counts {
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
        for go in self.ways.get(piece.into()) {
            match go.distance {
                0 => self.counts.letters[usize::from(text[at])] += 1,
                distance => self.counts.repeat(go.length.into(), distance.into()),
            }
            at += usize::from(go.length);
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
