//! Finds what a text says for the second time.
//!
//! The text lies in a ring of 64 KB, and a place in it is a `u16`, so that no look can ever go outside. A table keeps the last four
//! places for each beginning of four bytes. It is only a hint: what is found there is always compared with the text itself.
//!
//! Only every second place is remembered or looked at where that is enough. A repeat that was found too late is made longer towards its
//! beginning, so hardly anything is missed. The table then reaches back twice as far, and the result even gets smaller.

/// So much text fits in, and a block never has more.
pub const SIZE: usize = 1 << 16;
/// Deflate can look back this far.
const FAR: usize = 1 << 15;
const BUCKETS: usize = 1 << 13;
const WAYS: usize = 4;

/// A repeat has at least this many bytes, and at most `LONGEST`.
const SHORTEST: usize = 4;
const LONGEST: usize = 258;
/// After a repeat of this length nobody looks for a longer one at the next byte.
const LONG: usize = 24;

/// Some letters, and then a repeat.
#[derive(Clone, Copy, Default)]
pub struct Step {
    pub letters: u16,
    /// Less three.
    pub length: u16,
    /// Less one.
    pub distance: u16,
    /// The symbol that stands for this distance, for whoever writes it.
    pub symbol: u16,
}

pub struct Search {
    ring: Ring,
    table: Table,
    /// So much of the text has been put into the ring, and so much of that has been searched.
    end: usize,
    here: usize,
    pub found: Found,
}

/// What makes up a block.
pub struct Found {
    /// The bytes that are in no repeat.
    pub letters: Box<[u8; SIZE + 8]>,
    pub steps: Box<[Step; SIZE / SHORTEST]>,
    /// How many there are of both, and how many letters belong to these steps.
    pub letter: usize,
    pub step: usize,
    pub told: usize,
    /// The length of the text.
    pub length: usize,
}

struct Ring(Box<[u8; SIZE + 8]>);

struct Table {
    /// The latest place is in the lowest bits.
    places: Box<[u64; BUCKETS]>,
    /// The last bucket that is used. A short text needs only some of them.
    last: usize,
}

/// Memory for a table of a fixed length.
pub fn table<T: Clone + Default, const N: usize>() -> Box<[T; N]> {
    vec![T::default(); N].try_into().ok().expect("it has this length")
}

/// Eight bytes from a place on.
#[inline(always)]
pub fn eight(bytes: &[u8; SIZE + 8], at: u16) -> u64 {
    let at = usize::from(at);
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

impl Ring {
    /// The first eight bytes of the ring lie behind its end once more.
    fn put(&mut self, at: u16, text: &[u8]) {
        let (ring, again) = self.0.split_at_mut(SIZE);
        let (start, end) = ring.split_at_mut(usize::from(at));
        let first = text.len().min(end.len());
        end[..first].copy_from_slice(&text[..first]);
        start[..text.len() - first].copy_from_slice(&text[first..]);
        again.copy_from_slice(&ring[..8]);
    }

    #[inline(always)]
    fn eight(&self, at: u16) -> u64 {
        eight(&self.0, at)
    }

    #[inline(always)]
    fn four(&self, at: u16) -> u32 {
        self.eight(at) as u32
    }

    /// How many bytes are the same at two places, up to `most`.
    #[inline(always)]
    fn same(&self, one: u16, other: u16, most: usize) -> usize {
        let mut length = 0;
        while length < most {
            let differs = self.eight(one.wrapping_add(length as u16)) ^ self.eight(other.wrapping_add(length as u16));
            if differs != 0 {
                return (length + differs.trailing_zeros() as usize / 8).min(most);
            }
            length += 8;
        }
        most
    }
}

impl Table {
    /// The last places that began like this one, and from now on this one too.
    #[inline(always)]
    fn swap(&mut self, word: u32, place: u16) -> u64 {
        let bucket = &mut self.places[(u64::from(word).wrapping_mul(0x9e37_79b1_85eb_ca87) >> 51) as usize & self.last];
        let old = *bucket;
        *bucket = old << 16 | u64::from(place);
        old
    }
}

impl Found {
    /// Adds a repeat and the letters before it.
    #[inline(always)]
    fn add(&mut self, ring: &Ring, from: usize, letters: usize, length: usize, distance: u16) {
        self.keep(ring, from, letters);
        // Some letters may wait since the last time that there was no more text.
        let letters = (self.letter - self.told) as u16;
        self.steps[self.step % (SIZE / SHORTEST)] =
            Step { letters, length: (length - 3) as u16, distance: distance.wrapping_sub(1), symbol: 0 };
        self.step += 1;
        self.told = self.letter;
    }

    /// Eight at a time. What is too much is written over by the next ones.
    #[inline(always)]
    fn keep(&mut self, ring: &Ring, from: usize, letters: usize) {
        let mut done = 0;
        while done < letters {
            let to = (self.letter + done) % SIZE;
            self.letters[to..to + 8].copy_from_slice(&ring.eight((from + done) as u16).to_le_bytes());
            done += 8;
        }
        self.letter += letters;
    }
}

impl Search {
    pub fn new() -> Self {
        let found = Found { letters: table(), steps: table(), letter: 0, step: 0, told: 0, length: 0 };
        Self { ring: Ring(table()), table: Table { places: table(), last: 0 }, end: 0, here: 0, found }
    }

    /// Forgets the last text. What comes out must not depend on what somebody else has got before.
    pub fn begin(&mut self, length: Option<u64>) {
        let bits = length.map_or(13, |length| (length / 3).next_power_of_two().trailing_zeros().clamp(9, 13));
        self.table.last = (1 << bits) - 1;
        self.table.places[..1 << bits].fill(0);
        (self.end, self.here) = (0, 0);
        self.next();
    }

    /// Begins the next block.
    pub fn next(&mut self) {
        let found = &mut self.found;
        (found.letter, found.step, found.told, found.length) = (0, 0, 0, 0);
    }

    /// Takes as much of a text as there is room for, and gives back the rest.
    pub fn put<'t>(&mut self, text: &'t [u8]) -> &'t [u8] {
        let room = (SIZE - self.here.min(FAR)).min(SIZE - self.found.length) - (self.end - self.here);
        let (now, later) = text.split_at(text.len().min(room));
        self.ring.put(self.end as u16, now);
        self.end += now.len();
        later
    }

    /// How long the block gets with the text that has not been searched yet.
    pub fn length(&self) -> usize {
        self.found.length + self.end - self.here
    }

    /// The text of the block, in two parts.
    pub fn text(&self) -> (&[u8], &[u8]) {
        let start = (self.here - self.found.length) % SIZE;
        let first = self.found.length.min(SIZE - start);
        (&self.ring.0[start..start + first], &self.ring.0[..self.found.length - first])
    }

    /// Searches the text that has been put in.
    #[inline(never)]
    pub fn go(&mut self) {
        let Self { ring, table, end, found, .. } = self;
        let (mut here, end) = (self.here, *end);
        found.length += end - here;
        // The end of the last repeat.
        let mut from = here;
        while here + 8 < end {
            let place = here as u16;
            let text = ring.eight(place);
            let word = text as u32;
            let mut old = table.swap(word, place);
            let mut left = WAYS;
            while left > 0 && ring.four(old as u16) != word {
                (old, left) = (old >> 16, left - 1);
            }
            let is_near = |far: u16| usize::from(far.wrapping_sub(1)) < FAR;
            let mut distance = place.wrapping_sub(old as u16);
            if left == 0 || !is_near(distance) {
                table.swap((text >> 8) as u32, place.wrapping_add(1));
                // Where nothing comes back for long, as in a picture, only a few places are worth a look.
                here += 2 + (here - from) / 64;
                continue;
            }
            let most = (end - here).min(LONGEST);
            let mut length = ring.same(place, old as u16, most);
            for _ in 1..left {
                old >>= 16;
                let (other, last) = (old as u16, length as u16 - 3);
                if ring.four(other.wrapping_add(last)) == ring.four(place.wrapping_add(last)) && length < most {
                    let (more, far) = (ring.same(place, other, most), place.wrapping_sub(other));
                    if more > length && is_near(far) {
                        (length, distance) = (more, far);
                    }
                }
            }
            // Perhaps it began one byte earlier.
            let mut next = here + 1;
            let is_earlier = |here: usize, distance: u16| {
                let before = here.wrapping_sub(1);
                here > from && here > distance.into() && ring.0[before % SIZE] == ring.0[before.wrapping_sub(distance.into()) % SIZE]
            };
            if is_earlier(here, distance) && length < LONGEST {
                (here, length) = (here - 1, length + 1);
            }
            // Perhaps there is a longer one that begins at the next byte.
            while length < LONG && next + 8 < end {
                let place = next as u16;
                let mut old = table.swap(ring.four(place), place);
                // It has to reach further than this one.
                let most = (end - next).min(LONGEST);
                let least = here + length - next;
                let last = place.wrapping_add(least as u16 - 3);
                let mut found = false;
                for _ in 0..WAYS {
                    let far = place.wrapping_sub(old as u16);
                    if least >= 3 && ring.four(last.wrapping_sub(far)) == ring.four(last) && is_near(far) {
                        let more = ring.same(place, old as u16, most);
                        let earlier = usize::from(more < LONGEST && is_earlier(next, far));
                        if more + earlier > length {
                            (here, length, distance, found) = (next - earlier, more + earlier, far, true);
                        }
                    }
                    old >>= 16;
                }
                next += 1;
                if !found {
                    break;
                }
            }
            found.add(ring, from, here - from, length, distance);
            here += length;
            from = here;
            while next < here.min(end - 8) {
                table.swap(ring.four(next as u16), next as u16);
                next += 2;
            }
        }
        found.keep(ring, from, end - from);
        self.here = end;
    }
}
