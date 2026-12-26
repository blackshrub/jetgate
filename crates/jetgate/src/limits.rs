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

/// What is known about a key: when it was seen last, and how much over the rate it is, in thousandths of a request. Or how many
/// connections it has.
#[derive(Default)]
struct Seen {
    last: u64,
    count: u64,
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

    /// Another request. So many may come at once over the rate, and so many of those wait until it is their turn.
    pub fn request(&self, key: &[u8], burst: u32, waiting: u32, now: u64) -> Verdict {
        let key = self.keys.hash_one(key);
        let mut shard = self.shard(key);
        let (seen, many) = &mut *shard;
        if seen.len() > *many {
            seen.retain(|_, seen| seen.count > now.saturating_sub(seen.last) * self.rate / 1000);
            *many = (seen.len() * 2).max(MANY);
        }
        let is_new = !seen.contains_key(&key);
        let known = seen.entry(key).or_insert(Seen { last: now, count: 0 });
        let count = if is_new { 0 } else { (known.count + 1000).saturating_sub(now.saturating_sub(known.last) * self.rate / 1000) };
        if count > u64::from(burst) * 1000 {
            return Verdict::Refuse;
        }
        (known.last, known.count) = (now, count);
        match count.saturating_sub(u64::from(burst - waiting.min(burst)) * 1000) {
            0 => Verdict::Pass,
            over => Verdict::Wait(Duration::from_millis(over * 1000 / self.rate)),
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
