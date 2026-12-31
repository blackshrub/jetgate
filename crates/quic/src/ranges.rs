//! The packet numbers that have arrived in one packet number space, RFC 9000 sections 12.3 and 13.2.3.

/// More holes than this has no line that still works. An ACK frame with all of them fits into one packet.
const MOST: usize = 64;
/// RFC 9000 section 12.3.
const LARGEST: u64 = (1 << 62) - 1;

/// From `start` up to, but without, `end`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Range {
    start: u64,
    end: u64,
}

/// Lowest first, so that the end where nearly everything happens is the cheap one. A good line never needs the heap.
#[derive(Debug)]
enum Store {
    Few(u8, [Range; 2]),
    Many(Vec<Range>),
}

impl Store {
    fn all(&self) -> &[Range] {
        match self {
            Store::Few(count, ranges) => &ranges[..usize::from(*count)],
            Store::Many(ranges) => ranges,
        }
    }

    fn all_mut(&mut self) -> &mut [Range] {
        match self {
            Store::Few(count, ranges) => &mut ranges[..usize::from(*count)],
            Store::Many(ranges) => ranges,
        }
    }

    fn insert(&mut self, at: usize, range: Range) {
        match self {
            Store::Few(count, ranges) if usize::from(*count) < ranges.len() => {
                ranges[at..].rotate_right(1);
                ranges[at] = range;
                *count += 1;
            }
            Store::Few(_, ranges) => {
                let mut many = Vec::with_capacity(8);
                many.extend_from_slice(ranges);
                many.insert(at, range);
                *self = Store::Many(many);
            }
            Store::Many(ranges) => ranges.insert(at, range),
        }
    }

    fn remove(&mut self, at: usize, how_many: usize) {
        match self {
            Store::Few(count, ranges) => {
                ranges[at..].rotate_left(how_many);
                *count -= how_many as u8;
            }
            Store::Many(ranges) => drop(ranges.drain(at..at + how_many)),
        }
    }
}

#[derive(Debug)]
pub struct Ranges {
    /// Every number below counts as seen, whether it came or not.
    floor: u64,
    store: Store,
}

impl Default for Ranges {
    fn default() -> Self {
        Ranges { floor: 0, store: Store::Few(0, [Range::default(); 2]) }
    }
}

impl Ranges {
    /// False when the packet has to be dropped, because it came before or cannot be told apart from one that did. To be asked only
    /// after the packet is decrypted, RFC 9001 section 9.5.
    #[inline]
    pub fn insert(&mut self, number: u64) -> bool {
        match self.store.all_mut().last_mut() {
            Some(highest) if highest.end == number => {
                highest.end += 1;
                true
            }
            _ => self.insert_anywhere(number),
        }
    }

    fn insert_anywhere(&mut self, number: u64) -> bool {
        if number < self.floor || number > LARGEST {
            return false;
        }
        let ranges = self.store.all_mut();
        let at = ranges.partition_point(|range| range.end < number);
        match ranges.get(at).copied() {
            Some(range) if range.end == number => {
                ranges[at].end += 1;
                if let Some(next) = ranges.get(at + 1).copied()
                    && next.start == number + 1
                {
                    ranges[at].end = next.end;
                    self.store.remove(at + 1, 1);
                }
            }
            Some(range) if range.start <= number => return false,
            Some(range) if range.start == number + 1 => ranges[at].start = number,
            _ => self.insert_alone(at, number),
        }
        true
    }

    fn insert_alone(&mut self, mut at: usize, number: u64) {
        if let [lowest, ..] = *self.store.all()
            && self.store.all().len() == MOST
        {
            if at == 0 {
                self.floor = number + 1;
                return;
            }
            self.floor = lowest.end;
            self.store.remove(0, 1);
            at -= 1;
        }
        self.store.insert(at, Range { start: number, end: number + 1 });
    }

    /// Takes away everything up to and with `number`: the client knows that it arrived, RFC 9000 section 13.2.4.
    pub fn forget(&mut self, number: u64) {
        self.floor = self.floor.max(number.saturating_add(1));
        let gone = self.store.all().partition_point(|range| range.end <= self.floor);
        self.store.remove(0, gone);
        if let Some(lowest) = self.store.all_mut().first_mut() {
            lowest.start = lowest.start.max(self.floor);
        }
    }

    /// One more than the highest number so far. The full number of a packet is worked out from it, RFC 9000 appendix A.3.
    pub fn expected(&self) -> u64 {
        self.store.all().last().map_or(self.floor, |highest| highest.end)
    }

    /// The lowest and the highest number of each range, the highest range first, as an ACK frame wants them.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (u64, u64)> + '_ {
        self.store.all().iter().rev().map(|range| (range.start, range.end - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn random(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn list(ranges: &Ranges) -> Vec<(u64, u64)> {
        ranges.iter().collect()
    }

    #[derive(Default)]
    struct Model {
        floor: u64,
        numbers: BTreeSet<u64>,
    }

    impl Model {
        fn list(&self) -> Vec<(u64, u64)> {
            let mut list: Vec<(u64, u64)> = Vec::new();
            for &number in self.numbers.iter().rev() {
                match list.last_mut() {
                    Some(range) if range.0 == number + 1 => range.0 = number,
                    _ => list.push((number, number)),
                }
            }
            list
        }

        fn insert(&mut self, number: u64) -> bool {
            if number < self.floor || !self.numbers.insert(number) {
                return false;
            }
            let list = self.list();
            if list.len() > MOST {
                self.forget(list[MOST].1);
            }
            true
        }

        fn forget(&mut self, number: u64) {
            self.floor = self.floor.max(number + 1);
            self.numbers = self.numbers.split_off(&self.floor);
        }
    }

    #[test]
    fn like_the_model() {
        let mut state = 0x9e37_79b9_7f4a_7c15;
        let mut full = 0;
        for round in 0..60 {
            let (mut ranges, mut model, mut base) = (Ranges::default(), Model::default(), 0);
            let spread = [4, 40, 400][round % 3];
            for _ in 0..500 {
                let number = base + random(&mut state) % spread;
                if random(&mut state).is_multiple_of(100) {
                    ranges.forget(number);
                    model.forget(number);
                } else {
                    assert_eq!(ranges.insert(number), model.insert(number), "{number}");
                }
                assert_eq!(list(&ranges), model.list());
                assert_eq!(ranges.floor, model.floor);
                assert_eq!(ranges.expected(), model.numbers.last().map_or(model.floor, |highest| highest + 1));
                full += usize::from(ranges.iter().len() == MOST);
                base += random(&mut state) % 2;
            }
        }
        assert!(full > 1000, "{full}");
    }

    #[test]
    fn in_order() {
        let mut ranges = Ranges::default();
        assert_eq!((ranges.expected(), ranges.iter().len()), (0, 0));
        for number in 0..1000 {
            assert!(ranges.insert(number));
            assert!(!ranges.insert(number));
        }
        assert_eq!(list(&ranges), [(0, 999)]);
        assert!(ranges.insert(1005));
        assert_eq!(list(&ranges), [(1005, 1005), (0, 999)]);
        assert!(matches!(ranges.store, Store::Few(2, _)));
        assert!(size_of::<Ranges>() <= 48);
    }

    #[test]
    fn the_lowest_goes() {
        let mut ranges = Ranges::default();
        for number in 0..65 {
            assert!(ranges.insert(number * 2 + 10));
        }
        assert_eq!(ranges.iter().len(), MOST);
        assert_eq!(ranges.iter().last(), Some((12, 12)));
        assert!(!ranges.insert(10) && !ranges.insert(3));
        assert!(ranges.insert(11));
        assert_eq!(ranges.iter().last(), Some((11, 12)));
        // Lower than all the others while there is no room: it is new, and forgotten at once.
        ranges.forget(12);
        assert!(ranges.insert(1000) && ranges.insert(13));
        assert_eq!((ranges.iter().len(), ranges.iter().last()), (MOST, Some((13, 14))));
    }

    #[test]
    fn new_and_forgotten_at_once() {
        let mut ranges = Ranges::default();
        for number in 0..64 {
            assert!(ranges.insert(number * 2 + 10));
        }
        assert!(ranges.insert(5));
        assert!(!ranges.insert(5) && !ranges.insert(4));
        assert_eq!((ranges.iter().len(), ranges.iter().last()), (MOST, Some((10, 10))));
        assert!(ranges.insert(6));
    }

    #[test]
    fn forgotten_counts_as_seen() {
        let mut ranges = Ranges::default();
        assert!(ranges.insert(3) && ranges.insert(4) && ranges.insert(5));
        ranges.forget(4);
        assert_eq!(list(&ranges), [(5, 5)]);
        assert!(!ranges.insert(0) && !ranges.insert(4) && !ranges.insert(5));
        ranges.forget(5);
        assert_eq!((ranges.expected(), ranges.iter().len()), (6, 0));
        ranges.forget(2);
        assert!(!ranges.insert(5) && ranges.insert(6));
    }

    #[test]
    fn the_largest_numbers() {
        let mut ranges = Ranges::default();
        assert!(ranges.insert(LARGEST));
        assert!(!ranges.insert(LARGEST + 2) && !ranges.insert(u64::MAX));
        ranges.forget(u64::MAX);
        assert_eq!(ranges.iter().len(), 0);
        assert!(!ranges.insert(LARGEST));
    }
}
