//! Counts requests and connections, for all workers together. The servers of a cluster count requests together as well.
use cluster::Secret;
use config::model::{self, Rate};
use std::{
    cmp::Reverse,
    collections::{HashMap, hash_map::Entry},
    hash::{BuildHasher, RandomState},
    mem,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};

const SHARDS: usize = 64;
/// More than this many keys in a shard are looked through for old ones.
const MANY: usize = 2048;
/// No more than this many stay after that, which makes half a million for a counter.
const MOST: usize = 8192;
/// Whoever had many bad ends at once pays for all of them, but not longer than this many seconds if the limit then lets somebody through.
const LONGEST: u64 = 3600;
/// This bit of [`Seen::fresh`] says that the key is on the list of its shard.
const LISTED: u32 = 1 << 31;

/// What is known about a key: when it was seen last, and how much of what it did is not forgiven yet, in thousandths of a request. Or how
/// many connections it has.
#[derive(Default)]
struct Seen {
    last: u64,
    count: u64,
    /// So many hold a place until it is known how they end.
    open: u32,
    /// So many were counted here, and the other servers have not heard of them yet.
    fresh: u32,
}

impl Seen {
    fn new(now: u64) -> Self {
        Self { last: now, ..Self::default() }
    }

    /// One more for the other servers. True if the key has to go on the list: there are so many now, and it is not on it.
    fn note(&mut self, least: u32) -> bool {
        self.fresh = self.fresh.saturating_add(1);
        let is_due = (least..LISTED).contains(&self.fresh);
        if is_due {
            self.fresh |= LISTED;
        }
        is_due
    }
}

struct Shard {
    seen: HashMap<u64, Seen>,
    /// The passwords that are being tried for a key, and how many requests bring each of them.
    tried: HashMap<(u64, u64), u32>,
    /// With more keys than this it is looked through.
    many: usize,
    /// The keys of which the other servers have to hear.
    tell: Vec<u64>,
}

pub struct Counter {
    shards: Vec<Mutex<Shard>>,
    keys: RandomState,
    /// None: it counts connections.
    rate: Option<Rate>,
    /// The largest burst of the lines that use it now.
    burst: AtomicU32,
    /// With this, a key has the same number on every server of the cluster.
    shared: Option<Secret>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    Wait(Duration),
    Refuse,
}

/// What a request holds until it is known how it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// It is only a question.
    Nothing,
    /// It is more than that, like a form with a password.
    Place,
    /// It brings this password in its head. All requests with the same one share a place, like those for the pictures of a page.
    Password(u64),
}

/// A request that counts for a limit only if it ends with one of its numbers.
pub struct Attempt<'s> {
    pub counter: &'s Counter,
    pub limit: &'s model::Limit,
    pub key: u64,
    pub came: u64,
    pub claim: Claim,
    pub has_place: bool,
    pub is_bad: bool,
}

impl Attempt<'_> {
    /// Whether others hold all places, so that nobody knows yet whether this one is over the limit.
    pub fn waits(&self) -> bool {
        self.claim != Claim::Nothing && !self.has_place
    }

    /// The place is for the next one. This attempt can still end badly.
    fn give_back(&mut self) {
        if self.has_place {
            self.counter.end(self.key, false, self.claim, self.came);
        }
        (self.claim, self.has_place) = (Claim::Nothing, false);
    }

    /// The password was right.
    pub fn is_let_in(&mut self) {
        if matches!(self.claim, Claim::Password(_)) {
            self.give_back();
        }
    }

    /// Whether an answer with this status makes it a bad one. If not, it keeps no place until the end of a long answer.
    pub fn begins_badly(&mut self, status: u16) -> bool {
        self.is_bad = self.limit.statuses.iter().any(|&(first, last)| (first..=last).contains(&status));
        if !self.is_bad {
            self.give_back();
        }
        self.is_bad
    }

    pub fn end_with(mut self, status: u16) {
        self.begins_badly(status);
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.is_bad || self.has_place {
            self.counter.end(self.key, self.is_bad, if self.has_place { self.claim } else { Claim::Nothing }, self.came);
        }
    }
}

impl Counter {
    pub fn new(rate: Option<Rate>, burst: u32) -> Self {
        let shard = |_| Mutex::new(Shard { seen: HashMap::new(), tried: HashMap::new(), many: MANY, tell: Vec::new() });
        Self { shards: (0..SHARDS).map(shard).collect(), keys: RandomState::new(), rate, burst: burst.into(), shared: None }
    }

    pub fn counts_connections(&self) -> bool {
        self.rate.is_none()
    }

    /// It goes on with a new configuration.
    pub fn allow(&self, burst: u32) {
        self.burst.store(burst, Relaxed);
    }

    /// Whether anybody is in it.
    pub fn has_counted(&self) -> bool {
        self.shards.iter().any(|shard| !shard.lock().unwrap_or_else(PoisonError::into_inner).seen.is_empty())
    }

    fn shard(&self, key: u64) -> MutexGuard<'_, Shard> {
        self.shards[key as usize % SHARDS].lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a key is called here.
    pub fn number(&self, key: &[u8]) -> u64 {
        match &self.shared {
            Some(secret) => secret.hash_of(key),
            None => self.keys.hash_one(key),
        }
    }

    /// So much of a count is forgiven by now.
    fn forgiven(&self, seen: &Seen, now: u64) -> u64 {
        self.rate.map_or(0, |rate| rate.forgives(now.saturating_sub(seen.last)))
    }

    /// Forgets old keys if there are many. One on the list stays until the other servers have heard of it. One with less than that is not
    /// worth a message once it is forgiven, and would stay for ever.
    fn tidy(&self, shard: &mut Shard, now: u64) {
        if shard.seen.len() <= shard.many {
            return;
        }
        let mut least = 0;
        loop {
            let mut held = 0;
            shard.seen.retain(|_, seen| {
                let is_held = seen.open > 0 || seen.fresh >= LISTED;
                held += usize::from(is_held);
                is_held || seen.count.saturating_sub(self.forgiven(seen, now)) > least
            });
            if shard.seen.len() <= MOST.max(held * 2) {
                break;
            }
            // Somebody may be inventing keys. Those that have done the least go first, so nobody is rid of a long record that way.
            least = least.saturating_mul(2).max(1000);
        }
        shard.many = (shard.seen.len() * 2).max(MANY);
    }

    /// So many more count that came at this time.
    fn raise(&self, known: &mut Seen, by: u32, came: u64) {
        let left = known.count.saturating_sub(self.forgiven(known, came));
        // A slow rate makes up for less in an hour than a limit lets through. One more than that is what nobody gets past.
        let enough = (u64::from(self.burst.load(Relaxed)) + 1) * 1000;
        let most = self.rate.map_or(0, |rate| rate.forgives(LONGEST * 1000)).max(enough).max(left);
        (known.last, known.count) = (known.last.max(came), (left + u64::from(by) * 1000).min(most));
    }

    /// Another request. So many may come at once over the rate, and so many of those wait until it is their turn.
    pub fn request(&self, key: &[u8], burst: u32, waiting: u32, now: u64) -> Verdict {
        let key = self.number(key);
        let shard = &mut *self.shard(key);
        self.tidy(shard, now);
        let known = shard.seen.entry(key).or_insert(Seen::new(now));
        let before = known.count.saturating_sub(self.forgiven(known, now));
        if before > u64::from(burst) * 1000 {
            return Verdict::Refuse;
        }
        (known.last, known.count) = (now, before + 1000);
        // The others hear of a tenth of the burst at a time, so that a visitor costs few messages.
        if self.shared.is_some() && known.note((burst / 10).max(1)) {
            shard.tell.push(key);
        }
        match before.saturating_sub(u64::from(burst - waiting.min(burst)) * 1000) {
            0 => Verdict::Pass,
            over => Verdict::Wait(Duration::from_millis(self.rate.map_or(0, |rate| rate.takes(over)))),
        }
    }

    /// What a password is called here.
    pub fn password(&self, sent: &[&[u8]]) -> Claim {
        Claim::Password(self.keys.hash_one(sent))
    }

    /// Another request that counts only if it ends badly. So many of those may come at once over the rate. One that holds a place keeps
    /// it until its end is known: a thousand guesses at once get no further than one after the other. `Wait` means that all places
    /// are held, so it is to ask again.
    pub fn attempt(&self, key: u64, most: u32, hold: Claim, now: u64) -> Verdict {
        let shard = &mut *self.shard(key);
        if hold == Claim::Nothing && !shard.seen.contains_key(&key) {
            return Verdict::Pass;
        }
        self.tidy(shard, now);
        let known = shard.seen.entry(key).or_insert(Seen::new(now));
        let free = (u64::from(most.max(1)) * 1000).saturating_sub(known.count.saturating_sub(self.forgiven(known, now))) / 1000;
        if free == 0 {
            return Verdict::Refuse;
        }
        let shared = if let Claim::Password(password) = hold { shard.tried.get_mut(&(key, password)) } else { None };
        match (hold, shared) {
            (Claim::Nothing, _) => {}
            (_, Some(requests)) => *requests += 1,
            _ if free <= known.open.into() => return Verdict::Wait(Duration::ZERO),
            _ => {
                known.open += 1;
                if let Claim::Password(password) = hold {
                    shard.tried.insert((key, password), 1);
                }
            }
        }
        Verdict::Pass
    }

    /// How one has ended that came at this time, and what it held.
    pub fn end(&self, key: u64, is_bad: bool, held: Claim, came: u64) {
        let shard = &mut *self.shard(key);
        self.tidy(shard, came);
        let known = shard.seen.entry(key).or_insert(Seen::new(came));
        let is_free = match held {
            Claim::Nothing => false,
            Claim::Place => true,
            Claim::Password(password) => match shard.tried.entry((key, password)) {
                Entry::Occupied(mut requests) if *requests.get() > 1 => {
                    *requests.get_mut() -= 1;
                    false
                }
                Entry::Occupied(last) => last.remove() > 0,
                Entry::Vacant(_) => false,
            },
        };
        known.open -= u32::from(is_free && known.open > 0);
        if is_bad {
            self.raise(known, 1, came);
            if self.shared.is_some() && known.note(1) {
                shard.tell.push(key);
            }
        } else if known.open == 0 && known.count == 0 {
            shard.seen.remove(&key);
        }
    }

    /// Another connection, if there are not so many already. Returns what `leave` wants to know.
    pub fn enter(&self, key: &[u8], most: u32) -> Option<u64> {
        let key = self.keys.hash_one(key);
        let mut shard = self.shard(key);
        let seen = shard.seen.entry(key).or_default();
        if seen.count >= u64::from(most) {
            return None;
        }
        seen.count += 1;
        Some(key)
    }

    pub fn leave(&self, key: u64) {
        let mut shard = self.shard(key);
        if let Some(seen) = shard.seen.get_mut(&key) {
            seen.count = seen.count.saturating_sub(1);
            if seen.count == 0 {
                shard.seen.remove(&key);
            }
        }
    }
}

/// What the servers of a cluster tell each other. Connections are not among it: each server counts its own.
impl Counter {
    pub fn shared(rate: Option<Rate>, burst: u32, secret: Secret) -> Self {
        Self { shared: Some(secret), ..Self::new(rate, burst) }
    }

    /// Takes out what the other servers have to hear: the number of each key, and how many more were counted here. This has to be called
    /// all the time, also while no other server answers, because the keys stay until then.
    pub fn drain(&self, tell: &mut Vec<(u64, u32)>) {
        for shard in &self.shards {
            let shard = &mut *shard.lock().unwrap_or_else(PoisonError::into_inner);
            tell.extend(shard.tell.drain(..).filter_map(|key| {
                let known = shard.seen.get_mut(&key)?;
                Some((key, mem::take(&mut known.fresh) & !LISTED))
            }));
        }
    }

    /// Another server has counted so many. `now` is the time of this one.
    pub fn add(&self, key: u64, count: u32, now: u64) {
        let shard = &mut *self.shard(key);
        self.tidy(shard, now);
        self.raise(shard.seen.entry(key).or_insert(Seen::new(now)), count, now);
    }

    /// The highest remaining counts across all counters for a server that has missed them.
    /// Leave out what the next drain will send, so the other server does not count it twice.
    pub fn highest<'a>(counters: impl IntoIterator<Item = (u64, &'a Self)>, most: usize, now: u64) -> HashMap<u64, Vec<(u64, u32)>> {
        let mut all = Vec::new();
        let trim = |keys: &mut Vec<(u64, u64, u32)>| {
            if keys.len() > most {
                keys.select_nth_unstable_by_key(most, |&(number, key, left)| (Reverse(left), number, key));
                keys.truncate(most);
            }
        };
        for (number, counter) in counters {
            let left = |(key, seen): (&u64, &Seen)| {
                let untold = counter.forgiven(seen, now) + u64::from(seen.fresh & !LISTED) * 1000;
                let left = u32::try_from(seen.count.saturating_sub(untold)).unwrap_or(u32::MAX);
                (left > 0).then_some((number, *key, left))
            };
            for shard in &counter.shards {
                all.extend(shard.lock().unwrap_or_else(PoisonError::into_inner).seen.iter().filter_map(left));
                if all.len() > most * 2 {
                    trim(&mut all);
                }
            }
        }
        trim(&mut all);
        let mut grouped = HashMap::<_, Vec<_>>::new();
        for (number, key, left) in all {
            grouped.entry(number).or_default().push((key, left));
        }
        grouped
    }

    /// Another server knows that so much is left of this key. Where less is known here, something was missed.
    pub fn learn(&self, key: u64, left: u32, now: u64) {
        let shard = &mut *self.shard(key);
        self.tidy(shard, now);
        let known = shard.seen.entry(key).or_insert(Seen::new(now));
        if u64::from(left) > known.count.saturating_sub(self.forgiven(known, now)) {
            (known.last, known.count) = (known.last.max(now), left.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Counter {
        fn left(&self, most: usize, now: u64) -> Vec<(u64, u32)> {
            Self::highest([(0, self)], most, now).remove(&0).unwrap_or_default()
        }
    }

    fn of(requests: u32, seconds: u32, burst: u32) -> Counter {
        Counter::new(Rate::new(requests, seconds), burst)
    }

    /// One in an hour is less than a thousandth in a second.
    #[test]
    fn a_slow_rate_is_kept_exactly() {
        for (requests, seconds) in [(3, 86400), (1, 3600), (10, 86400), (7, 86400), (100, 86400), (5, 60)] {
            let counter = of(requests, seconds, requests);
            // Somebody who asks all the time, for thirty days.
            let asked = (0..30 * 86400).step_by(10).map(|second| counter.request(b"a", requests, 0, second * 1000));
            let passed = asked.filter(|one| *one == Verdict::Pass).count() as f64;
            let wanted = f64::from(requests) * (1.0 + 30.0 * 86400.0 / f64::from(seconds));
            assert!((wanted * 0.99..=wanted + 1.0).contains(&passed), "{requests} in {seconds} s: {passed} of {wanted}");
        }
    }

    #[test]
    fn a_limit_gets_to_its_burst_however_slow_it_is() {
        for (requests, seconds, burst) in [(10, 86400, 10), (500, 86400, 500), (1, 3600, 5), (10, 3600, 50), (1, 86400, 1)] {
            let counter = of(requests, seconds, burst);
            let key = counter.number(b"a");
            let guesses = |now| {
                let is_let_in = |_: &i32| counter.attempt(key, burst, Claim::Place, now) == Verdict::Pass;
                (0..1000).take_while(is_let_in).inspect(|_| counter.end(key, true, Claim::Place, now)).count()
            };
            assert_eq!(guesses(0), burst as usize, "{requests} in {seconds} s");
            let each = u64::from(seconds) * 1000 / u64::from(requests);
            let later = [each - each / 100, each * 2 + each / 100].map(guesses);
            assert_eq!(later, [0, 2.min(burst as usize)], "{requests} in {seconds} s");
            // In a cluster the others hear of it, with the same result.
            let [first, second] = both(requests, seconds, burst);
            (0..burst).for_each(|_| first.end(key, true, Claim::Nothing, 0));
            tell(&first, &second, 0);
            assert_eq!(second.attempt(key, burst, Claim::Place, 0), Verdict::Refuse, "{requests} in {seconds} s");
            second.add(second.number(b"b"), burst + 1, 0);
            assert_eq!(second.request(b"b", burst, 0, 0), Verdict::Refuse, "{requests} in {seconds} s");
        }
    }

    #[test]
    fn keeps_a_rate() {
        let counter = of(10, 1, 3);
        // Two over the rate pass at once, one waits, and one is too much.
        let all: Vec<Verdict> = (0..5).map(|_| counter.request(b"a", 3, 1, 1000)).collect();
        assert_eq!(all, [Verdict::Pass, Verdict::Pass, Verdict::Pass, Verdict::Wait(Duration::from_millis(100)), Verdict::Refuse]);
        assert_eq!(counter.request(b"b", 3, 1, 1000), Verdict::Pass, "somebody else");
        assert_eq!(counter.request(b"a", 3, 1, 1200), Verdict::Pass, "two tenths of a second later two more are free");
    }

    #[test]
    fn requests_with_the_same_password_share_a_place() {
        let counter = of(5, 60, 5);
        let (key, passwords) = (counter.number(b"a"), [&b"1"[..], b"2", b"3"].map(|password| counter.password(&[password])));
        let attempt = |hold| counter.attempt(key, 2, hold, 0);
        // A page with many pictures needs one place, however many of them come at once.
        (0..100).for_each(|_| assert_eq!(attempt(passwords[0]), Verdict::Pass));
        assert_eq!(
            [attempt(passwords[1]), attempt(passwords[2]), attempt(Claim::Place)],
            [Verdict::Pass, Verdict::Wait(Duration::ZERO), Verdict::Wait(Duration::ZERO)]
        );
        (0..99).for_each(|_| counter.end(key, false, passwords[0], 0));
        assert_eq!(attempt(passwords[2]), Verdict::Wait(Duration::ZERO), "the last of them still holds it");
        counter.end(key, false, passwords[0], 0);
        assert_eq!(attempt(passwords[2]), Verdict::Pass);
        passwords[1..].iter().for_each(|&password| counter.end(key, true, password, 0));
        assert_eq!(attempt(passwords[0]), Verdict::Refuse, "two were wrong");
        assert!(counter.shard(key).tried.is_empty());
    }

    #[test]
    fn counts_bad_ends() {
        let (counter, minute) = (of(5, 60, 5), 60_000);
        let key = counter.number(b"a");
        // Good ones cost nothing, however many there are.
        for _ in 0..100 {
            assert_eq!(counter.attempt(key, 5, Claim::Place, 0), Verdict::Pass);
            counter.end(key, false, Claim::Place, 0);
        }
        // Many at once: five have a place, the others hear how those have ended.
        let first: Vec<Verdict> = (0..7).map(|_| counter.attempt(key, 5, Claim::Place, 0)).collect();
        assert_eq!(first[4..], [Verdict::Pass, Verdict::Wait(Duration::ZERO), Verdict::Wait(Duration::ZERO)]);
        assert_eq!(counter.attempt(key, 5, Claim::Nothing, 0), Verdict::Pass, "one that holds no place does not wait");
        counter.end(key, false, Claim::Place, 0);
        assert_eq!(counter.attempt(key, 5, Claim::Place, 0), Verdict::Pass, "a good end has given its place back");
        (0..5).for_each(|_| counter.end(key, true, Claim::Place, 0));
        assert_eq!([Claim::Place, Claim::Nothing].map(|hold| counter.attempt(key, 5, hold, 0)), [Verdict::Refuse, Verdict::Refuse]);
        assert_eq!(counter.attempt(counter.number(b"b"), 5, Claim::Place, 0), Verdict::Pass, "somebody else");
        assert_eq!(counter.attempt(key, 5, Claim::Place, minute / 5), Verdict::Pass, "one is forgiven after twelve seconds");
        // A thousand that held no place are paid for one by one, for an hour at most.
        let many = counter.number(b"c");
        (0..1000).for_each(|_| counter.end(many, true, Claim::Nothing, 0));
        assert_eq!([59, 61].map(|time| counter.attempt(many, 5, Claim::Nothing, time * minute)), [Verdict::Refuse, Verdict::Pass]);
    }

    #[test]
    fn counts_connections() {
        let counter = Counter::new(None, 2);
        let first = counter.enter(b"a", 2);
        assert!(first.is_some() && counter.enter(b"a", 2).is_some() && counter.enter(b"a", 2).is_none());
        counter.leave(first.unwrap());
        assert!(counter.enter(b"a", 2).is_some());
    }

    #[test]
    fn forgets_old_keys() {
        // With a burst of 100 nobody hears of a single request, and that is no reason to keep it.
        for (counter, burst) in [(of(1, 1, 5), 5), (Counter::shared(Rate::new(1, 1), 100, secret("a", 1)), 100)] {
            for n in 0..1_000_000u32 {
                counter.request(&n.to_le_bytes(), burst, 0, u64::from(n));
            }
            let kept: usize = counter.shards.iter().map(|shard| shard.lock().unwrap().seen.len()).sum();
            assert!(kept < SHARDS * MANY * 2, "{kept}");
        }
        // Those that the other servers have to hear of wait for it.
        let (counter, mut told) = (Counter::shared(Rate::new(1, 1), 5, secret("a", 1)), Vec::new());
        for n in 0..200_000u32 {
            counter.request(&n.to_le_bytes(), 5, 0, u64::from(n));
        }
        counter.drain(&mut told);
        assert_eq!(told.len(), 200_000);
        assert_eq!(size_of::<Seen>(), 24, "there may be millions of them");
    }

    #[test]
    fn invented_keys_take_only_so_much_memory() {
        // One in a minute, so that nothing is forgiven while they come.
        let counter = of(1, 60, 4);
        let known = || counter.request(b"known", 4, 0, 0);
        assert_eq!([(); 6].map(|()| known()).last(), Some(&Verdict::Refuse));
        for n in 0..2_000_000u32 {
            assert_eq!(counter.request(&n.to_le_bytes(), 4, 0, 0), Verdict::Pass);
        }
        let kept: usize = counter.shards.iter().map(|shard| shard.lock().unwrap().seen.len()).sum();
        assert!(kept <= SHARDS * MOST * 2, "{kept}");
        assert_eq!(known(), Verdict::Refuse, "they do not push out what somebody has done");
    }

    fn secret(key: &str, own: u32) -> Secret {
        cluster::Cluster::new(key.repeat(64).as_bytes(), own, [own as u8; 16], 0).unwrap().secret()
    }

    /// The same counter on two servers.
    fn both(requests: u32, seconds: u32, burst: u32) -> [Counter; 2] {
        [1, 2].map(|own| Counter::shared(Rate::new(requests, seconds), burst, secret("a", own)))
    }

    /// Returns how many the one has told the other for each key.
    fn tell(from: &Counter, to: &Counter, now: u64) -> Vec<u32> {
        let mut told = Vec::new();
        from.drain(&mut told);
        told.iter().for_each(|&(key, count)| to.add(key, count, now));
        told.iter().map(|&(_, count)| count).collect()
    }

    #[test]
    fn a_key_has_one_number_in_a_cluster() {
        let [first, second] = both(1, 1, 5);
        assert_eq!(first.number(b"a"), second.number(b"a"));
        assert_ne!(first.number(b"a"), Counter::shared(Rate::new(1, 1), 1, secret("b", 1)).number(b"a"));
    }

    #[test]
    fn two_servers_count_like_one() {
        let ([first, second], alone, mut now) = (both(1, 1, 9), of(1, 1, 9), 0);
        for n in 0..10_000u64 {
            // More than the rate allows, and all is forgiven in the pauses.
            now += if n % 500 == 0 { 60_000 } else { n * 7919 % 1500 };
            let (here, there) = if n * 31 % 7 < 3 { (&first, &second) } else { (&second, &first) };
            assert_eq!(here.request(b"a", 9, 4, now), alone.request(b"a", 9, 4, now), "request {n}");
            tell(here, there, now);
        }
    }

    #[test]
    fn a_tenth_of_the_burst_is_told_at_a_time() {
        let [first, second] = both(1, 1, 5);
        let mut passed = 0;
        for _ in 0..100 {
            for (here, there) in [(&first, &second), (&second, &first)] {
                passed += u32::from(here.request(b"a", 100, 0, 0) == Verdict::Pass);
                tell(here, there, 0);
            }
        }
        assert!((100..=110).contains(&passed), "{passed}");
        let told = |burst| {
            first.request(b"b", burst, 0, 0);
            tell(&first, &second, 0)
        };
        assert_eq!([(); 7].map(|()| told(50)).concat(), [5]);
        assert_eq!(told(10), [3], "the same key in a limit with a smaller burst");
    }

    #[test]
    fn bad_ends_count_on_all_servers() {
        let [first, second] = both(5, 60, 5);
        let key = first.number(b"a");
        for _ in 0..5 {
            assert_eq!(second.attempt(key, 5, Claim::Nothing, 0), Verdict::Pass);
            first.end(key, true, Claim::Nothing, 0);
            assert_eq!(tell(&first, &second, 0), [1]);
        }
        assert_eq!([&first, &second].map(|counter| counter.attempt(key, 5, Claim::Place, 0)), [Verdict::Refuse, Verdict::Refuse]);
        assert!(tell(&second, &first, 0).is_empty(), "nobody hears what is known already");
    }

    #[test]
    fn a_busy_shard_can_use_the_space_of_an_idle_one_on_reconnection() {
        let [counter, other] = both(1, 1, 5);
        for (key, count) in [(0, 8), (64, 7), (128, 6), (192, 5), (1, 1)] {
            counter.add(key, count, 1000);
        }
        let mut told = counter.left(3, 1000);
        told.sort_unstable();
        assert_eq!(told, [(0, 8000), (64, 7000), (128, 6000)]);
        let together = || Counter::highest([(1, &counter), (2, &other)], 3, 1000);
        assert_eq!(together()[&1].len(), 3);
        other.add(2, 9, 1000);
        let mut chosen = together();
        chosen.get_mut(&1).unwrap().sort_unstable();
        assert_eq!(chosen[&1], [(0, 8000), (64, 7000)]);
        assert_eq!(chosen[&2], [(2, 9000)]);
    }

    #[test]
    fn who_was_away_learns_what_is_left() {
        let [first, second] = both(1, 1, 5);
        let key = first.number(b"a");
        // The second one has missed five bad ends, and has counted two of its own.
        (0..5).for_each(|_| first.end(key, true, Claim::Nothing, 0));
        first.drain(&mut Vec::new());
        (0..2).for_each(|_| second.end(key, true, Claim::Nothing, 0));
        let teach = |now| first.left(100, now).iter().for_each(|&(key, left)| second.learn(key, left, now));
        // The last one is on its way already, and is no part of the answer.
        first.end(key, true, Claim::Nothing, 1000);
        assert_eq!(first.left(100, 1000), [(key, 4000)]);
        (0..3).for_each(|_| teach(1000));
        tell(&first, &second, 1000);
        assert_eq!([999, 1000].map(|later| second.attempt(key, 5, Claim::Nothing, 1000 + later)), [Verdict::Refuse, Verdict::Pass]);
        teach(1_000_000);
        assert_eq!(first.left(100, 1_000_000), [], "all is forgiven");

        // Of many, those that did the most.
        for n in 0..100_000_u32 {
            first.add(first.number(&n.to_le_bytes()), 1 + n % 50, 1_000_000);
        }
        let told = first.left(640, 1_000_000);
        assert_eq!(told.len(), 640);
        assert!(told.iter().all(|&(_, left)| left > 45_000), "{:?}", told.iter().map(|(_, left)| left).min());
    }

    #[test]
    fn what_others_have_counted_is_forgiven_too() {
        let [counter, _] = both(1, 1, 5);
        let key = counter.number(b"a");
        counter.add(key, 10, 0);
        assert_eq!([0, 4999, 5000].map(|now| counter.request(b"a", 5, 0, now)), [Verdict::Refuse, Verdict::Refuse, Verdict::Pass]);
        counter.add(key, u32::MAX, 5000);
        let hour = [3_599_999, 3_600_000].map(|now| counter.request(b"a", 5, 0, now));
        assert_eq!(hour, [Verdict::Refuse, Verdict::Pass], "an hour at most");
    }
}
