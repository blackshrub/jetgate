//! What the answers of a site have in common. It is learned from some of them, and from then on only what is new in the others has to be
//! compressed.
//!
//! The answers it learns from may be meant for one visitor only. So they stay in memory, for a minute at most, and only what several
//! visitors got letter by letter is kept.
use crate::{clock, known::Known, later::Later, runtime::here};
use compress::{Coding, Common, Encoder, Then, learn};
use std::{
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{
            AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
};

/// It learns from so many answers at first, each of which went to another visitor. As long as that helps it goes on with four times as
/// many, because a site may have many kinds of pages.
const FIRST: usize = 24;
const MOST: usize = 384;
/// Only what so many of these visitors got is kept.
const NEED: usize = 5;
/// No more than this is looked at of an answer, and of all that it learns from together.
const LONGEST: usize = 128 << 10;
const ENOUGH: usize = 4 << 20;
/// So long it waits for enough answers, in thousandths of a second. Then it learns from those that have come, or forgets them.
const PATIENCE: u64 = 60_000;
/// It is only worth it if no more than this part of an answer is new,
const WORTH: f64 = 0.7;
/// or else it tries again after this time. It never waits longer.
const LATER: u64 = 3_600_000;
/// Learning takes one hundredth of the time of one processor at most, and a tenth as long as each time brings more than the last one.
const REST: u64 = 100;
const HURRY: u64 = 10;
/// The answers of all blocks take no more memory than this, and neither does all that is learned.
const ANSWERS: usize = 16 << 20;
const LEARNED: usize = 32 << 20;
/// After so many answers it looks whether they are still like those that it has learned from.
const LOOK: u32 = 64;

/// What all blocks have together.
pub struct Learner {
    thread: Later,
    /// How many bytes of answers are kept for learning.
    answers: AtomicUsize,
    /// Everybody who has learned something.
    learned: Mutex<Vec<Weak<Learned>>>,
}

impl Default for Learner {
    fn default() -> Self {
        Self { thread: Later::new("learner", 10), answers: AtomicUsize::new(0), learned: Mutex::default() }
    }
}

/// What is known about the answers of one kind in one block of the configuration.
pub struct Learned {
    learner: Arc<Learner>,
    /// The number of what is known, which nothing else has. It is 0 as long as there is nothing.
    number: AtomicU32,
    /// From this time on answers are wanted.
    wants: AtomicU64,
    /// When it was needed last.
    used: AtomicU64,
    state: Mutex<State>,
}

/// Not before somebody says so.
const NEVER: u64 = u64::MAX;

#[derive(Default)]
struct State {
    common: Option<Arc<Common>>,
    /// The answers that it learns from next, whom they went to or will go to, and when the first of them came.
    answers: Answers,
    visitors: Vec<IpAddr>,
    began: u64,
    /// Goes up each time it begins to gather answers.
    round: u32,
    /// How many answers it learns from. It is 0 before the first time.
    size: usize,
    /// Which part of an answer was new when it was learned. More cannot be expected.
    expected: f64,
    /// What came since the last look: answers, their bytes, and how many of them were new.
    count: u32,
    all: usize,
    new: usize,
    /// It does not learn again before this time, and rests longer each time that it does not help.
    ready: u64,
    rest: u64,
}

/// Answers, one behind the other. They lie in one large piece of memory, which goes back to the system as a whole.
#[derive(Default)]
struct Answers {
    text: Vec<u8>,
    ends: Vec<usize>,
}

impl Answers {
    fn add(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
        self.ends.push(self.text.len());
    }

    fn all(&self) -> Vec<&[u8]> {
        let starts = [0].iter().chain(&self.ends);
        starts.zip(&self.ends).map(|(&from, &to)| &self.text[from..to]).collect()
    }
}

/// An answer that something can be learned from.
pub struct Sample {
    learned: Arc<Learned>,
    round: u32,
    /// What came so far, if more is still to come.
    text: Vec<u8>,
    /// So many bytes are counted for it.
    bytes: usize,
}

/// Counts what is known. No two blocks ever have the same number.
static LAST: AtomicU32 = AtomicU32::new(0);

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Learned {
    pub fn new(learner: Arc<Learner>) -> Arc<Self> {
        let (number, wants, used) = (AtomicU32::new(0), AtomicU64::new(0), AtomicU64::new(0));
        Arc::new(Self { learner, number, wants, used, state: Mutex::default() })
    }

    /// The number of what is known now. 0 stands for nothing.
    pub fn number(&self) -> u32 {
        self.number.load(Acquire)
    }

    /// What is known, and its number.
    pub fn common(&self) -> (Option<Arc<Common>>, u32) {
        let state = lock(&self.state);
        (state.common.clone(), self.number.load(Relaxed))
    }

    /// Wants to look at the answer to this request if something can be learned from it. Says whether it is the first one that it looks at.
    pub fn sample(self: &Arc<Self>, known: &Known) -> Option<(Sample, bool)> {
        let now = here().now();
        if now < self.wants.load(Relaxed) {
            return None;
        }
        // Somebody else is just doing the same.
        let mut state = self.state.try_lock().ok()?;
        let is_first = state.visitors.is_empty();
        if is_first {
            (state.began, state.round) = (now, state.round.wrapping_add(1));
        }
        let visitor = visitor(known);
        // Some of the answers never come to an end.
        if state.visitors.contains(&visitor) || state.visitors.len() >= state.size.max(FIRST) * 2 || now > state.began + PATIENCE {
            return None;
        }
        state.visitors.push(visitor);
        Some((Sample { learned: self.clone(), round: state.round, text: Vec::new(), bytes: 0 }, is_first))
    }

    /// Whether it still waits for answers. Somebody has to ask every second, or else it would keep them for too long.
    pub fn is_waiting(self: &Arc<Self>, now: u64) -> bool {
        let mut state = lock(&self.state);
        if now <= state.began + PATIENCE {
            return !state.visitors.is_empty();
        }
        if state.answers.ends.len() >= FIRST {
            self.begin(&mut state);
        } else {
            self.learner.answers.fetch_sub(state.answers.text.len(), Relaxed);
            (state.answers, state.visitors) = (Answers::default(), Vec::new());
        }
        false
    }

    /// Takes an answer, and begins to learn once there are enough of them. Says whether it was still wanted.
    fn add(self: &Arc<Self>, round: u32, text: &[u8]) -> bool {
        let mut state = lock(&self.state);
        if state.round != round || state.visitors.is_empty() {
            return false;
        }
        state.answers.add(text);
        if state.answers.ends.len() >= state.size.max(FIRST) || state.answers.text.len() >= ENOUGH {
            self.begin(&mut state);
        }
        true
    }

    /// Lets the thread learn from the answers that have come.
    fn begin(self: &Arc<Self>, state: &mut State) {
        self.wants.store(NEVER, Relaxed);
        let answers = mem::take(&mut state.answers);
        (state.visitors, state.ready) = (Vec::new(), NEVER);
        let (learned, bytes) = (self.clone(), answers.text.len());
        let is_next = self.learner.thread.add(Box::new(move || {
            learned.learn(&answers.all());
            drop(answers);
            learned.learner.answers.fetch_sub(bytes, Relaxed);
        }));
        if !is_next {
            self.learner.answers.fetch_sub(bytes, Relaxed);
            self.wants.store(here().now() + PATIENCE, Relaxed);
        }
    }

    /// Finds out what these answers have in common, and keeps that if it is better than what was known before.
    fn learn(self: &Arc<Self>, answers: &[&[u8]]) {
        let start = clock::now();
        let new = learn(answers, NEED).map(Arc::new);
        let before = self.common().0;
        let part = |common: &Option<Arc<Common>>| common.as_ref().map_or(1.0, |common| new_part(common, answers));
        let (old_part, new_part) = (part(&before), part(&new));

        let mut state = lock(&self.state);
        let now = clock::now();
        let is_better = new_part < old_part.min(WORTH);
        if is_better {
            state.common = new;
            self.number.store(LAST.fetch_add(1, Relaxed) + 1, Release);
            self.used.store(now, Relaxed);
        }
        (state.expected, state.count, state.all, state.new) = (if is_better { new_part } else { old_part }, 0, 0, 0);
        // More answers may say more.
        let goes_on = new_part < old_part * 0.9 && state.size < MOST;
        state.size = if goes_on { state.size.max(FIRST) * 4 } else { state.size }.min(MOST);
        let took = now - start;
        state.rest = if goes_on { took * HURRY } else { (state.rest * 2).max(took * REST) }.min(LATER);
        state.ready = now + state.rest;
        let next = if state.common.is_some() { NEVER } else { now + LATER };
        self.wants.store(if goes_on { state.ready } else { next }, Relaxed);
        drop(state);
        self.learner.make_room(self);
    }

    /// Counts how much of an answer was new. When that becomes more than it was, the site has changed, or there is more to learn.
    pub fn count(&self, all: usize, new: usize) {
        let now = here().now();
        self.used.store(now, Relaxed);
        let Ok(mut state) = self.state.try_lock() else { return };
        (state.count, state.all, state.new) = (state.count + 1, state.all + all, state.new + new);
        if state.count < LOOK {
            return;
        }
        let part = state.new as f64 / state.all as f64;
        (state.count, state.all, state.new) = (0, 0, 0);
        if part <= state.expected * 1.25 + 0.02 {
            state.rest = 0;
        } else if now >= state.ready && self.wants.load(Relaxed) == NEVER {
            self.wants.store(now, Relaxed);
        }
    }

    fn size(&self) -> usize {
        lock(&self.state).common.as_ref().map_or(0, |common| common.size())
    }
}

impl Learner {
    /// Forgets what has not been needed for the longest time, until everything fits.
    fn make_room(&self, new: &Arc<Learned>) {
        let mut all = lock(&self.learned);
        all.retain(|learned| learned.strong_count() > 0 && !learned.ptr_eq(&Arc::downgrade(new)));
        all.push(Arc::downgrade(new));
        let mut some: Vec<Arc<Learned>> = all.iter().filter_map(Weak::upgrade).collect();
        some.sort_by_key(|learned| learned.used.load(Relaxed));
        let mut size: usize = some.iter().map(|learned| learned.size()).sum();
        for learned in some {
            if size <= LEARNED {
                return;
            }
            size -= learned.size();
            let mut state = lock(&learned.state);
            state.common = None;
            learned.number.store(0, Release);
            learned.wants.store(clock::now() + LATER, Relaxed);
        }
    }
}

/// Which part of these answers is new for whoever knows this.
fn new_part(common: &Arc<Common>, answers: &[&[u8]]) -> f64 {
    let (mut encoder, mut out, mut new) = (Encoder::new(Coding::Gzip, 5), Vec::new(), 0);
    encoder.share(Some(common.clone()));
    for text in answers {
        out.clear();
        encoder.begin(Some(text.len() as u64));
        encoder.add(text, Then::Nothing, &mut out);
        new += encoder.new_bytes().unwrap_or(text.len());
    }
    new as f64 / answers.iter().map(|text| text.len()).sum::<usize>().max(1) as f64
}

impl Sample {
    /// Takes the next part of the answer. Gives itself back as long as there is more to come.
    pub fn add(mut self, text: &[u8], then: Then) -> Option<Self> {
        let some = &text[..text.len().min(LONGEST - self.text.len())];
        if self.learned.learner.answers.fetch_add(some.len(), Relaxed) + some.len() > ANSWERS {
            self.learned.learner.answers.fetch_sub(some.len(), Relaxed);
            return None;
        }
        self.bytes += some.len();
        // Most answers come in one part, and that is not kept here.
        let is_all = self.text.is_empty() && then == Then::Nothing;
        if !is_all {
            self.text.extend_from_slice(some);
        }
        if then != Then::Nothing && self.text.len() < LONGEST {
            return Some(self);
        }
        if self.learned.add(self.round, if is_all { some } else { &self.text }) {
            // They are counted for those that it learns from now.
            self.bytes = 0;
        }
        None
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.learned.learner.answers.fetch_sub(self.bytes, Relaxed);
    }
}

/// Who gets an answer. All who come from the same network count as one, so nobody becomes several visitors by changing the address.
fn visitor(known: &Known) -> IpAddr {
    let told = |name: &'static [u8]| {
        let first = known.header(name).next()?.split(|&letter| letter == b',').next()?;
        let first = std::str::from_utf8(first.trim_ascii()).ok()?;
        first.parse().or_else(|_| first.parse().map(|address: SocketAddr| address.ip())).ok()
    };
    let address = known.client.ip();
    if address != known.visitor.peer.ip() {
        return network(address);
    }
    seen_as(address, || told(b"x-forwarded-for").or_else(|| told(b"x-real-ip")))
}

/// What a proxy in an own network says about the visitor is believed here, even if the configuration does not mention that proxy. A
/// stranger could pretend to be many visitors with it, and what is learned would come from this one alone.
fn seen_as(address: IpAddr, told: impl Fn() -> Option<IpAddr>) -> IpAddr {
    let own = network(address);
    if own == address.to_canonical() { told().map_or(own, network) } else { own }
}

/// The network that an address belongs to. In a private one each address is a machine of its own.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(own) if own.is_private() || own.is_loopback() || own.is_link_local() => own.into(),
        IpAddr::V4(public) => Ipv4Addr::from_bits(public.to_bits() & !0xff).into(),
        IpAddr::V6(own) if own.is_loopback() || own.is_unique_local() || own.is_unicast_link_local() => own.into(),
        IpAddr::V6(public) => Ipv6Addr::from_bits(public.to_bits() >> 80 << 80).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_proxy_in_an_own_network_can_name_the_visitor() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for (peer, told, seen) in [
            ("127.0.0.1", Some("9.8.7.6"), "9.8.7.0"),
            ("::ffff:10.1.2.3", Some("9.8.7.6"), "9.8.7.0"),
            ("fd00::1", Some("2001:db8:1:2::3"), "2001:db8:1::"),
            ("10.1.2.3", None, "10.1.2.3"),
            ("203.0.113.9", Some("9.8.7.6"), "203.0.113.0"),
            ("2001:db8:5:6::7", Some("9.8.7.6"), "2001:db8:5::"),
        ] {
            assert_eq!(seen_as(ip(peer), || told.map(ip)), ip(seen), "{peer} {told:?}");
        }
    }
}
