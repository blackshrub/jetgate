//! Counts requests and connections, for all workers together.
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

const SHARDS: usize = 64;
/// More than this many keys in a shard are looked through for old ones.
const MANY: usize = 2048;
/// Whoever had many bad ends at once pays for all of them, but not longer than this many seconds.
const LONGEST: u64 = 3600;

/// What is known about a key: when it was seen last, and how much over the rate it is, in thousandths of a request. Or how many
/// connections it has.
#[derive(Default)]
struct Seen {
    last: u64,
    count: u64,
    /// So many hold a place until it is known how they end.
    open: u32,
}

pub struct Counter {
    shards: Vec<Mutex<(HashMap<u64, Seen>, usize)>>,
    keys: RandomState,
    /// Thousandths of a request in a second. Zero: it counts connections.
    rate: u64,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    Wait(Duration),
    Refuse,
}

impl Counter {
    pub fn new(rate: u64) -> Self {
        Self { shards: (0..SHARDS).map(|_| Mutex::new((HashMap::new(), MANY))).collect(), keys: RandomState::new(), rate }
    }

    pub fn counts_connections(&self) -> bool {
        self.rate == 0
    }

    fn shard(&self, key: u64) -> MutexGuard<'_, (HashMap<u64, Seen>, usize)> {
        self.shards[key as usize % SHARDS].lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a key is called here.
    pub fn number(&self, key: &[u8]) -> u64 {
        self.keys.hash_one(key)
    }

    /// So much of a count is forgiven by now.
    fn forgiven(&self, seen: &Seen, now: u64) -> u64 {
        now.saturating_sub(seen.last) * self.rate / 1000
    }

    /// Forgets old keys if there are many.
    fn tidy(&self, (seen, many): &mut (HashMap<u64, Seen>, usize), now: u64) {
        if seen.len() > *many {
            seen.retain(|_, seen| seen.open > 0 || seen.count > self.forgiven(seen, now));
            *many = (seen.len() * 2).max(MANY);
        }
    }

    /// Another request. So many may come at once over the rate, and so many of those wait until it is their turn.
    pub fn request(&self, key: &[u8], burst: u32, waiting: u32, now: u64) -> Verdict {
        let key = self.number(key);
        let mut shard = self.shard(key);
        self.tidy(&mut shard, now);
        let seen = &mut shard.0;
        let is_new = !seen.contains_key(&key);
        let known = seen.entry(key).or_insert(Seen { last: now, count: 0, open: 0 });
        let count = if is_new { 0 } else { (known.count + 1000).saturating_sub(self.forgiven(known, now)) };
        if count > u64::from(burst) * 1000 {
            return Verdict::Refuse;
        }
        (known.last, known.count) = (now, count);
        match count.saturating_sub(u64::from(burst - waiting.min(burst)) * 1000) {
            0 => Verdict::Pass,
            over => Verdict::Wait(Duration::from_millis(over * 1000 / self.rate)),
        }
    }

    /// Another request that counts only if it ends badly. So many of those may come at once over the rate. One that holds a place keeps
    /// it until its end is known: a thousand guesses at once get no further than one after the other. `Wait` means that all places
    /// are held, so it is to ask again.
    pub fn attempt(&self, key: u64, most: u32, holds: bool, now: u64) -> Verdict {
        let mut shard = self.shard(key);
        if !holds && !shard.0.contains_key(&key) {
            return Verdict::Pass;
        }
        self.tidy(&mut shard, now);
        let known = shard.0.entry(key).or_insert(Seen { last: now, count: 0, open: 0 });
        let free = (u64::from(most.max(1)) * 1000).saturating_sub(known.count.saturating_sub(self.forgiven(known, now))) / 1000;
        match holds {
            _ if free == 0 => Verdict::Refuse,
            true if free <= known.open.into() => Verdict::Wait(Duration::ZERO),
            true => {
                known.open += 1;
                Verdict::Pass
            }
            false => Verdict::Pass,
        }
    }

    /// How one has ended that came at this time, and whether it held a place.
    pub fn end(&self, key: u64, is_bad: bool, held: bool, came: u64) {
        let mut shard = self.shard(key);
        self.tidy(&mut shard, came);
        let known = shard.0.entry(key).or_insert(Seen { last: came, count: 0, open: 0 });
        known.open -= u32::from(held && known.open > 0);
        if is_bad {
            let count = (known.count.saturating_sub(self.forgiven(known, came)) + 1000).min((self.rate * LONGEST).max(1000));
            (known.last, known.count) = (known.last.max(came), count);
        } else if known.open == 0 && known.count == 0 {
            shard.0.remove(&key);
        }
    }

    /// Another connection, if there are not so many already. Returns what `leave` wants to know.
    pub fn enter(&self, key: &[u8], most: u32) -> Option<u64> {
        let key = self.keys.hash_one(key);
        let mut shard = self.shard(key);
        let seen = shard.0.entry(key).or_default();
        if seen.count >= u64::from(most) {
            return None;
        }
        seen.count += 1;
        Some(key)
    }

    pub fn leave(&self, key: u64) {
        let mut shard = self.shard(key);
        if let Some(seen) = shard.0.get_mut(&key) {
            seen.count = seen.count.saturating_sub(1);
            if seen.count == 0 {
                shard.0.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_a_rate() {
        let counter = Counter::new(10_000);
        // Two over the rate pass at once, one waits, and one is too much.
        let all: Vec<Verdict> = (0..5).map(|_| counter.request(b"a", 3, 1, 1000)).collect();
        assert_eq!(all, [Verdict::Pass, Verdict::Pass, Verdict::Pass, Verdict::Wait(Duration::from_millis(100)), Verdict::Refuse]);
        assert_eq!(counter.request(b"b", 3, 1, 1000), Verdict::Pass, "somebody else");
        assert_eq!(counter.request(b"a", 3, 1, 1200), Verdict::Pass, "two tenths of a second later two more are free");
    }

    #[test]
    fn counts_bad_ends() {
        let (counter, minute) = (Counter::new(84), 60_000);
        let key = counter.number(b"a");
        // Good ones cost nothing, however many there are.
        for _ in 0..100 {
            assert_eq!(counter.attempt(key, 5, true, 0), Verdict::Pass);
            counter.end(key, false, true, 0);
        }
        // Many at once: five have a place, the others hear how those have ended.
        let first: Vec<Verdict> = (0..7).map(|_| counter.attempt(key, 5, true, 0)).collect();
        assert_eq!(first[4..], [Verdict::Pass, Verdict::Wait(Duration::ZERO), Verdict::Wait(Duration::ZERO)]);
        assert_eq!(counter.attempt(key, 5, false, 0), Verdict::Pass, "one that holds no place does not wait");
        counter.end(key, false, true, 0);
        assert_eq!(counter.attempt(key, 5, true, 0), Verdict::Pass, "a good end has given its place back");
        (0..5).for_each(|_| counter.end(key, true, true, 0));
        assert_eq!([true, false].map(|holds| counter.attempt(key, 5, holds, 0)), [Verdict::Refuse, Verdict::Refuse]);
        assert_eq!(counter.attempt(counter.number(b"b"), 5, true, 0), Verdict::Pass, "somebody else");
        assert_eq!(counter.attempt(key, 5, true, minute / 5), Verdict::Pass, "one is forgiven after twelve seconds");
        // A thousand that held no place are paid for one by one, for an hour at most.
        let many = counter.number(b"c");
        (0..1000).for_each(|_| counter.end(many, true, false, 0));
        assert_eq!([59, 61].map(|time| counter.attempt(many, 5, false, time * minute)), [Verdict::Refuse, Verdict::Pass]);
    }

    #[test]
    fn counts_connections() {
        let counter = Counter::new(0);
        let first = counter.enter(b"a", 2);
        assert!(first.is_some() && counter.enter(b"a", 2).is_some() && counter.enter(b"a", 2).is_none());
        counter.leave(first.unwrap());
        assert!(counter.enter(b"a", 2).is_some());
    }

    #[test]
    fn forgets_old_keys() {
        let counter = Counter::new(1000);
        for n in 0..1_000_000u32 {
            counter.request(&n.to_le_bytes(), 5, 0, u64::from(n));
        }
        let kept: usize = counter.shards.iter().map(|shard| shard.lock().unwrap().0.len()).sum();
        assert!(kept < SHARDS * MANY * 2, "{kept}");
    }
}
