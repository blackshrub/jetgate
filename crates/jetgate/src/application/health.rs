//! What is known about each application: whether it is well, and whether it may be asked at all. All workers share it, so what one of them
//! finds out holds for the others at once.
use super::Queue;
use crate::clock;
use config::model::Check;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    mem,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
    },
    time::Duration,
};

/// Left out until its checks pass.
const OUT: u64 = u64::MAX;

/// In a list of those that are paused: it does not go on with anybody.
pub const ENDED: &str = "ended";

#[derive(Default)]
pub struct Health {
    /// Requests that have failed one after the other.
    failed: AtomicU32,
    /// Until when it is left out. Zero: it is well. A time that has passed: the next request finds out.
    until: AtomicU64,
    /// Somebody has been sent to find out, so an answer means that it is back.
    is_tried: AtomicBool,
    is_paused: AtomicBool,
    /// Whatever is under way there has to end.
    is_ended: AtomicBool,
    /// When a datagram came from it last.
    spoken: AtomicU64,
    /// When it came back, by the clock of the machine. Zero: it was never away.
    back: AtomicU64,
    /// A reload and a failure on another worker must agree on who decides when it is back.
    about: Mutex<About>,
    /// Workers without a limit count locally. A later limit must include their outstanding requests.
    unlimited: Mutex<Vec<Arc<AtomicU32>>>,
    has_unlimited: AtomicBool,
    /// Requests admitted under a limit, shared by all workers.
    taken: AtomicU32,
    /// Even a request that started without a limit can free a place after a reload.
    pub(super) queue: OnceLock<Arc<Queue>>,
}

/// A run of consecutive health checks belongs to the member, even if another worker takes over.
struct Results {
    check: Check,
    passed: bool,
    count: u32,
}

#[derive(Default)]
struct About {
    results: Option<Box<Results>>,
    is_known: bool,
    /// Seconds since 1970.
    since: u64,
    why: String,
}

/// A transition to report after releasing the lock.
pub(super) enum Change {
    Back(u64),
    Left(String),
}

/// How an application is, for people.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Well,
    /// It gets no requests until its checks pass, or for this many milliseconds more.
    Out(Option<u64>),
    /// The time that it was left out for is over. The next request finds out whether it is back.
    Unsure,
}

#[derive(Default)]
struct All {
    /// By the name of the group and the address.
    known: HashMap<(String, String), Weak<Health>>,
    /// The addresses that get no requests because somebody has said so, and since when.
    paused: BTreeMap<String, u64>,
    /// Those of them that do not even go on with what they had.
    ended: BTreeSet<String>,
}

static ALL: LazyLock<Mutex<All>> = LazyLock::new(Mutex::default);

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl All {
    /// Whether an address is paused, and whether everything there has to end.
    fn how(&self, address: &str) -> (bool, bool) {
        (self.paused.contains_key(address), self.ended.contains(address))
    }

    /// Lets every group that has this address know how it is now.
    fn tell(&self, address: &str) {
        let (is_paused, is_ended) = self.how(address);
        let same = self.known.iter().filter(|((_, name), _)| name == address).filter_map(|(_, known)| known.upgrade());
        same.for_each(|health| {
            if health.is_paused.swap(is_paused, Relaxed) && !is_paused {
                health.is_back();
            }
            health.is_ended.store(is_ended, Relaxed);
        });
    }
}

impl Health {
    /// What is known about an address in a group, also from the configuration before this one.
    pub fn of(group: &str, address: &str) -> Arc<Self> {
        let mut all = lock(&ALL);
        let key = (group.to_owned(), address.to_owned());
        if let Some(known) = all.known.get(&key).and_then(Weak::upgrade) {
            return known;
        }
        let (is_paused, is_ended) = all.how(address);
        let new = Arc::new(Self { is_paused: is_paused.into(), is_ended: is_ended.into(), ..Self::default() });
        if all.known.len() == all.known.capacity() {
            all.known.retain(|_, known| known.strong_count() > 0);
        }
        all.known.insert(key, Arc::downgrade(&new));
        new
    }

    /// Only the worker that owns this count writes it.
    pub fn unlimited_count(&self) -> Arc<AtomicU32> {
        let count = Arc::default();
        let mut all = lock(&self.unlimited);
        // Nobody else holds those of a configuration that is gone.
        all.retain(|count| Arc::strong_count(count) > 1);
        all.push(Arc::clone(&count));
        self.has_unlimited.store(true, SeqCst);
        count
    }

    /// A limited group only needs the lock while a configuration without a limit is still around.
    fn without_limit(&self) -> u32 {
        if !self.has_unlimited.load(SeqCst) {
            return 0;
        }
        let mut all = lock(&self.unlimited);
        all.retain(|count| Arc::strong_count(count) > 1);
        if all.is_empty() {
            self.has_unlimited.store(false, SeqCst);
        }
        all.iter().map(|count| count.load(Relaxed)).sum()
    }

    /// How many requests are under way in all workers.
    pub fn busy(&self) -> u32 {
        self.taken.load(SeqCst).saturating_add(self.without_limit())
    }

    /// Whether there is one of so many places left. All workers share them.
    pub fn has_place(&self, limit: u32) -> bool {
        self.busy() < limit
    }

    pub fn take_place(&self, limit: u32) -> bool {
        if limit == 0 {
            self.taken.fetch_add(1, SeqCst);
            return true;
        }
        let left = limit.saturating_sub(self.without_limit());
        self.taken.fetch_update(SeqCst, SeqCst, |taken| (taken < left).then(|| taken + 1)).is_ok()
    }

    pub fn give_place_back(&self) {
        self.taken.fetch_sub(1, SeqCst);
    }

    /// Says whether checks decide from now on.
    pub fn expect_checks(&self, check: Option<&Check>) {
        let mut about = lock(&self.about);
        if about.results.as_ref().map(|r| &r.check) != check {
            about.results = check.map(|check| Box::new(Results { check: check.clone(), passed: false, count: 0 }));
        }
        if check.is_some() && self.until.load(Relaxed) != 0 {
            // A check must also bring back a member left out before checks were enabled.
            self.until.store(OUT, Relaxed);
        } else if check.is_none() && self.is_out() {
            self.set(&mut about, 0, String::new);
        }
    }

    /// Count a result and apply it before a reload can change the check.
    pub(super) fn checked(&self, check: &Check, was_out: bool, result: Result<(), String>) -> Option<Change> {
        let mut about = lock(&self.about);
        let results = about.results.as_mut()?;
        if results.check != *check {
            return None;
        }
        let passed = result.is_ok();
        results.count = if results.passed == passed { results.count.saturating_add(1) } else { 1 };
        results.passed = passed;
        let count = results.count;
        let first = !mem::replace(&mut about.is_known, true);
        match result {
            Ok(()) if was_out && self.is_out() && count >= check.passes => {
                let since = about.since;
                self.set(&mut about, 0, String::new);
                Some(Change::Back(about.since.saturating_sub(since)))
            }
            Err(why) if self.is_out() => {
                about.why = why;
                None
            }
            // Of one that nobody knows yet, nothing speaks for it.
            Err(why) if first || count >= check.fails => {
                self.set(&mut about, OUT, || why.clone());
                Some(Change::Left(why))
            }
            _ => None,
        }
    }

    pub fn is_paused(&self) -> bool {
        self.is_paused.load(Relaxed)
    }

    /// Whether whatever is under way there has to end, and nobody stays with it.
    pub fn is_ended(&self) -> bool {
        self.is_ended.load(Relaxed)
    }

    /// Whether requests go there, or may try it.
    pub fn is_open(&self, now: u64) -> bool {
        self.until.load(Relaxed) <= now
    }

    /// Whether it is left out until its checks pass.
    pub fn is_out(&self) -> bool {
        self.until.load(Relaxed) == OUT
    }

    /// Whether a request may go there. Once the time is over that it was left out for, a single one finds out whether it is back.
    pub fn takes(&self, now: u64, pause: Duration) -> bool {
        let until = self.until.load(Relaxed);
        if until == 0 {
            return true;
        }
        let is_first = until <= now && self.until.compare_exchange(until, now + pause.as_millis() as u64, Relaxed, Relaxed).is_ok();
        if is_first {
            self.is_tried.store(true, Relaxed);
        }
        is_first
    }

    /// A request goes there although it is left out, because there is nobody else.
    pub fn try_anyway(&self) {
        if self.until.load(Relaxed) != 0 && !self.is_tried.load(Relaxed) {
            self.is_tried.store(true, Relaxed);
        }
    }

    /// A request has got no answer. After so many in a row it is left out for a while, or until its checks pass.
    pub fn has_failed(&self, failures: u32, pause: Duration, why: impl FnOnce() -> String) {
        if failures == 0 {
            return;
        }
        let was_out = self.until.load(Relaxed) != 0;
        if !was_out && self.failed.fetch_add(1, Relaxed) + 1 < failures {
            return;
        }
        let mut about = lock(&self.about);
        self.failed.store(0, Relaxed);
        self.is_tried.store(false, Relaxed);
        let until = if about.results.is_some() { OUT } else { clock::now() + pause.as_millis() as u64 };
        if self.until.load(Relaxed) != 0 {
            self.until.store(until, Relaxed);
        } else {
            self.set(&mut about, until, why);
        }
    }

    /// Something has come from it in a datagram.
    pub fn has_spoken(&self, now: u64) {
        self.spoken.store(now, Relaxed);
        self.has_answered();
    }

    /// Whether nobody has got a datagram from it since then.
    pub fn is_silent_since(&self, time: u64) -> bool {
        self.spoken.load(Relaxed) < time
    }

    pub fn has_answered(&self) {
        if self.failed.load(Relaxed) != 0 {
            self.failed.store(0, Relaxed);
        }
        // Answers that were under way before it failed say nothing.
        if !matches!(self.until.load(Relaxed), 0 | OUT) && self.is_tried.load(Relaxed) {
            let mut about = lock(&self.about);
            if about.results.is_none() && self.is_tried.swap(false, Relaxed) {
                self.set(&mut about, 0, String::new);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn leave_out(&self, why: &str) -> bool {
        (0..CHECK.fails).any(|_| matches!(self.checked(&CHECK, self.is_out(), Err(why.to_owned())), Some(Change::Left(_))))
    }

    #[cfg(test)]
    pub(super) fn take_back(&self) -> Option<u64> {
        (0..CHECK.passes).find_map(|_| match self.checked(&CHECK, self.is_out(), Ok(())) {
            Some(Change::Back(time)) => Some(time),
            _ => None,
        })
    }

    fn set(&self, about: &mut About, until: u64, why: impl FnOnce() -> String) {
        // A request can take a member out of service after any number of successful checks.
        if let Some(results) = &mut about.results {
            results.count = 0;
        }
        about.since = clock::since_1970() / 1000;
        about.why = why();
        if until == 0 {
            self.is_tried.store(false, Relaxed);
            self.is_back();
        }
        self.until.store(until, Relaxed);
    }

    fn is_back(&self) {
        self.back.store(clock::now().max(1), Relaxed);
    }

    /// For how many milliseconds it has been back, if it was away.
    pub fn back_for(&self, now: u64) -> Option<u64> {
        let back = self.back.load(Relaxed);
        (back > 0).then(|| now.saturating_sub(back))
    }

    /// How it is, since when, and why.
    pub fn state(&self) -> (State, u64, String) {
        let about = lock(&self.about);
        let (until, now) = (self.until.load(Relaxed), clock::now());
        let state = match until {
            0 => State::Well,
            OUT => State::Out(None),
            _ if until > now => State::Out(Some(until - now)),
            _ => State::Unsure,
        };
        (state, about.since, about.why.clone())
    }
}

/// Sends no requests to an address any more, whatever group it is in. Those under way go on.
pub fn pause(address: &str, since: u64) {
    let mut all = lock(&ALL);
    all.paused.entry(address.to_owned()).or_insert(since);
    all.tell(address);
}

/// Lets one that is paused not even go on with what it had, until it gets requests again.
pub fn end(address: &str) {
    let mut all = lock(&ALL);
    all.ended.insert(address.to_owned());
    all.tell(address);
}

/// Sends requests to it again. Returns whether it was paused.
pub fn resume(address: &str) -> bool {
    let mut all = lock(&ALL);
    let was_paused = all.paused.remove(address).is_some();
    all.ended.remove(address);
    all.tell(address);
    was_paused
}

/// The addresses that get no requests because somebody has said so, and since when.
pub fn paused() -> BTreeMap<String, u64> {
    lock(&ALL).paused.clone()
}

/// The same as a text: in each line an address, and since when. One where everything has ended has a second line that says so.
pub fn list() -> String {
    let all = lock(&ALL);
    let paused = all.paused.iter().map(|(address, since)| format!("{address} {since}\n"));
    paused.chain(all.ended.iter().map(|address| format!("{address} {ENDED}\n"))).collect()
}

/// Pauses those in such a list, and nobody else.
pub fn take_list(text: &str) {
    let lines = || text.lines().filter_map(|line| line.rsplit_once(' '));
    let mut all = lock(&ALL);
    let new = lines().filter_map(|(address, since)| Some((address.to_owned(), since.parse().ok()?))).collect();
    let old = mem::replace(&mut all.paused, new);
    all.ended = lines().filter(|(_, word)| *word == ENDED).map(|(address, _)| address.to_owned()).collect();
    old.keys().chain(all.paused.keys()).for_each(|address| all.tell(address));
}

/// How many requests are under way for an address, in all groups that have it.
pub fn busy(address: &str) -> u32 {
    let all = lock(&ALL);
    all.known.iter().filter(|((_, name), _)| name == address).filter_map(|(_, known)| known.upgrade()).map(|health| health.busy()).sum()
}

/// What servers call an address in one of the groups when they tell each other about it.
pub fn in_group(group: &str, address: &str) -> String {
    format!("{group}\n{address}")
}

/// How many requests are under way for each address in each group, without those that have none.
pub fn busy_in_groups() -> BTreeMap<String, u32> {
    let all = lock(&ALL);
    let each = all.known.iter().filter_map(|((group, address), known)| Some((in_group(group, address), known.upgrade()?.busy())));
    each.filter(|(_, busy)| *busy > 0).collect()
}

#[cfg(test)]
pub(super) const CHECK: Check = Check {
    path: None,
    grpc: None,
    every: Duration::from_secs(1),
    within: Duration::from_secs(1),
    statuses: Vec::new(),
    host: None,
    fails: 2,
    passes: 2,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returning_to_a_previous_check_starts_over() {
        let health = Health::default();
        let other = Check { path: Some("/other".into()), ..CHECK };
        health.expect_checks(Some(&CHECK));
        assert!(health.checked(&CHECK, false, Ok(())).is_none());
        assert!(health.checked(&CHECK, false, Err("one".into())).is_none());
        health.expect_checks(Some(&other));
        health.expect_checks(Some(&CHECK));
        assert!(health.checked(&other, false, Err("old".into())).is_none());
        assert!(health.checked(&CHECK, false, Err("two".into())).is_none());
        assert!(!health.is_out());
        assert!(matches!(health.checked(&CHECK, false, Err("three".into())), Some(Change::Left(_))));
    }

    #[test]
    fn an_old_answer_cannot_stand_in_for_the_first_check() {
        let health = Health::default();
        let other = Check { path: Some("/other".into()), ..CHECK };
        health.expect_checks(Some(&CHECK));
        health.expect_checks(Some(&other));
        assert!(health.checked(&CHECK, false, Ok(())).is_none());
        assert!(matches!(health.checked(&other, false, Err("failed".into())), Some(Change::Left(_))));
        assert!(health.checked(&other, true, Ok(())).is_none());
        assert!(health.checked(&CHECK, true, Ok(())).is_none());
        assert!(health.is_out());
        assert!(matches!(health.checked(&other, true, Ok(())), Some(Change::Back(_))));
    }

    const PAUSE: Duration = Duration::from_secs(10);

    fn fail(health: &Health, failures: u32) {
        health.has_failed(failures, PAUSE, || "nobody listens there".to_owned());
    }

    #[test]
    fn it_is_left_out_after_failures_in_a_row() {
        let health = Health::default();
        let now = clock::now();
        fail(&health, 0);
        assert!(health.takes(now, PAUSE), "zero failures mean that it is never left out");
        fail(&health, 3);
        fail(&health, 3);
        health.has_answered();
        fail(&health, 3);
        fail(&health, 3);
        assert!(health.is_open(now) && health.takes(now, PAUSE));
        fail(&health, 3);
        assert!(!health.is_open(clock::now()) && !health.takes(clock::now(), PAUSE));
        let (state, _, why) = health.state();
        assert!(matches!(state, State::Out(Some(left)) if left > 9000), "{state:?}");
        assert_eq!(why, "nobody listens there");
    }

    #[test]
    fn a_single_request_finds_out_whether_it_is_back() {
        let health = Health::default();
        fail(&health, 1);
        // An answer that was under way says nothing.
        health.has_answered();
        assert!(!health.is_open(clock::now()));
        let later = clock::now() + 20_000;
        assert!(health.is_open(later) && health.takes(later, PAUSE), "the first may try");
        assert!(!health.takes(later, PAUSE), "the second may not");
        health.has_answered();
        assert!(health.takes(clock::now(), PAUSE) && health.takes(clock::now(), PAUSE));
        assert_eq!(health.state().0, State::Well);

        fail(&health, 1);
        assert!(health.takes(later, PAUSE));
        fail(&health, 5);
        assert!(!health.is_open(clock::now()), "one failure is enough for whoever tries");
    }

    #[test]
    fn only_checks_bring_back_what_they_look_after() {
        let health = Health::default();
        health.expect_checks(Some(&CHECK));
        fail(&health, 1);
        assert!(health.is_out() && !health.takes(u64::MAX - 1, PAUSE));
        health.try_anyway();
        health.has_answered();
        assert!(health.is_out(), "a request goes there because nobody else is there, and proves nothing");
        assert!(!health.leave_out("GET /health was answered with 503"), "it was out already");
        assert_eq!(health.state().2, "GET /health was answered with 503");
        assert!(health.take_back().unwrap() < 60);
        assert_eq!(health.state(), (State::Well, health.state().1, String::new()));
        assert!(health.leave_out("no"));
        // A configuration without checks would never bring it back.
        health.expect_checks(None);
        assert!(health.takes(clock::now(), PAUSE));
    }

    #[test]
    fn checks_take_over_a_failure_from_the_previous_configuration() {
        let health = Health::default();
        fail(&health, 1);
        health.expect_checks(Some(&CHECK));
        assert!(health.is_out(), "the checker must count successful checks towards recovery");
        assert_eq!(health.state().2, "nobody listens there");
        assert!(!health.takes(clock::now() + 20_000, PAUSE), "the old pause no longer decides");
        assert!(health.take_back().is_some());
        assert!(health.takes(clock::now(), PAUSE) && health.takes(clock::now(), PAUSE));
    }

    #[test]
    fn a_check_that_ends_after_checks_were_disabled_has_no_say() {
        let health = Health::default();
        health.expect_checks(Some(&CHECK));
        health.expect_checks(None);
        assert!(!health.leave_out("late failure"));
        assert!(health.takes(clock::now(), PAUSE));
        fail(&health, 1);
        assert_eq!(health.take_back(), None);
        assert!(!health.takes(clock::now(), PAUSE), "a late success must not cancel the new pause");
    }

    #[test]
    fn an_address_is_paused_in_every_group() {
        let address = "192.0.2.1:7001";
        let [first, other] = [Health::of("health-a", address), Health::of("health-a", "192.0.2.1:7002")];
        pause(address, 5);
        pause(address, 9);
        assert_eq!(paused().get(address), Some(&5), "the first time counts");
        let second = Health::of("health-b", address);
        assert!(first.is_paused() && second.is_paused() && !other.is_paused());
        assert!(Arc::ptr_eq(&first, &Health::of("health-a", address)));
        end(address);
        assert!(first.is_ended() && second.is_ended() && Health::of("health-c", address).is_ended() && !other.is_ended());
        assert!(list().contains("192.0.2.1:7001 5\n") && list().contains("192.0.2.1:7001 ended\n"), "the next server hears of both");
        assert!(resume(address) && !resume(address));
        assert!(!first.is_paused() && !second.is_paused() && !first.is_ended() && !list().contains(address));
    }

    #[test]
    fn requests_are_counted_over_all_workers_and_groups() {
        let address = "192.0.2.2:7001";
        let [first, second] = ["health-c", "health-d"].map(|group| Health::of(group, address));
        let counts = [first.unlimited_count(), first.unlimited_count(), second.unlimited_count()];
        counts.iter().zip([1, 2, 4]).for_each(|(count, busy)| count.store(busy, Relaxed));
        assert_eq!((first.busy(), busy(address), busy("192.0.2.2:7009")), (3, 7, 0));
        drop(counts);
        assert_eq!((first.busy(), lock(&first.unlimited).len()), (0, 0), "counts that nobody writes any more are gone");
        assert!(!first.has_unlimited.load(SeqCst));
    }
}
