//! The numbers of the server, as Prometheus reads them. Each worker counts for itself, and only if a line "metrics" stands somewhere or
//! `jetgate top` looks, so that it costs a request next to nothing. They are added up when somebody asks, in a thread that no visitor waits for.
use crate::{
    certificates, clock,
    control::Call,
    depot, faults,
    known::Known,
    later::Later,
    log, net,
    rules::Told,
    runtime::{self, here},
    secure::Secure,
    server::{self, Shared},
    setup::{Live, Setup},
};
use config::model::{CacheStore, Site, Stream};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fmt::{Display, Write},
    fs, mem,
    os::unix::fs::MetadataExt,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Something counts for the first of these times that it was not slower than. In billionths of a second.
pub const STEPS: [u64; 18] = [
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
    30_000_000_000,
    60_000_000_000,
];
/// A worker says its numbers within this time, or it hangs.
const PATIENCE: Duration = Duration::from_secs(2);
/// So many applications whose address comes from requests have lines of their own. The others are told together, because visitors could
/// make up any number of them.
const OTHERS: usize = 100;

/// How long something took.
#[derive(Clone, Default)]
pub struct Times {
    /// How many belong to each step, and how many took longer than the last one.
    steps: [u64; STEPS.len() + 1],
    /// Total nanoseconds. With 10,000 requests in flight, 64 bits last only three weeks.
    sum: u128,
}

impl Times {
    fn add(&mut self, time: Duration) {
        let nanos = time.as_nanos();
        let elapsed = u64::try_from(nanos).unwrap_or(u64::MAX);
        self.steps[STEPS.partition_point(|&step| step < elapsed)] += 1;
        self.sum += nanos;
    }

    fn join(&mut self, other: &Self) {
        self.steps.iter_mut().zip(other.steps).for_each(|(own, more)| *own += more);
        self.sum += other.sum;
    }

    fn count(&self) -> u64 {
        self.steps.iter().sum()
    }
}

/// Adds to the number for a key. There are only a few of them, so nothing is faster than to look at each.
fn count<K: PartialEq>(all: &mut Vec<(K, u64)>, key: K, more: u64) {
    match all.iter_mut().find(|(known, _)| *known == key) {
        Some((_, number)) => *number += more,
        None => all.push((key, more)),
    }
}

fn join<K: PartialEq + Clone>(all: &mut Vec<(K, u64)>, others: &[(K, u64)]) {
    others.iter().for_each(|(key, more)| count(all, key.clone(), *more));
}

/// What the firewall has said about a request.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Passed,
    /// Some of the rules have found something, and it has passed.
    Noticed,
    Refused,
}

const VERDICTS: [&str; 3] = ["passed", "noticed", "refused"];

/// What a worker has counted for a site.
#[derive(Clone, Default)]
pub struct OfSite {
    /// Requests that are being answered.
    busy: u64,
    /// Answers, by protocol and status.
    answers: Vec<((&'static str, u16), u64)>,
    times: Times,
    received: u64,
    sent: u64,
    /// What has come of looking into a cache, by its name.
    cached: Vec<((String, &'static str), u64)>,
    verdicts: [u64; VERDICTS.len()],
    /// The same for messages that came over WebSocket.
    messages: [u64; VERDICTS.len()],
}

impl OfSite {
    fn join(&mut self, other: &Self) {
        self.busy += other.busy;
        join(&mut self.answers, &other.answers);
        self.times.join(&other.times);
        self.received += other.received;
        self.sent += other.sent;
        join(&mut self.cached, &other.cached);
        self.verdicts.iter_mut().zip(other.verdicts).for_each(|(own, more)| *own += more);
        self.messages.iter_mut().zip(other.messages).for_each(|(own, more)| *own += more);
    }

    pub fn add_message(&mut self, verdict: Verdict) {
        self.messages[verdict as usize] += 1;
    }

    fn answered(&self) -> u64 {
        self.answers.iter().map(|(_, number)| number).sum()
    }
}

thread_local! {
    /// Connections with at least one request in progress on this worker.
    static WRITING: Cell<u64> = const { Cell::new(0) };
}

/// A request of a visitor, for the numbers of its site.
pub struct Counting<'s> {
    site: &'s RefCell<OfSite>,
    streams: Option<&'s Cell<u32>>,
    began: Instant,
}

impl<'s> Counting<'s> {
    /// Nothing if nobody wants to know the numbers.
    pub fn begin(setup: &'s Setup, site: &Site) -> Option<Self> {
        let site = setup.numbers(site)?;
        site.borrow_mut().busy += 1;
        WRITING.set(WRITING.get() + 1);
        Some(Self { site, streams: None, began: Instant::now() })
    }

    /// Only the first request on a shared connection adds a writing connection.
    pub fn share(&mut self, streams: &'s Cell<u32>) {
        if streams.get() != 0 {
            WRITING.set(WRITING.get() - 1);
        }
        streams.set(streams.get() + 1);
        self.streams = Some(streams);
    }

    pub fn time(&self) -> Duration {
        self.began.elapsed()
    }

    /// Adds what has come of it, once the answer has left or nobody waits for it any more.
    pub fn end(&self, known: &Known, time: Duration, verdict: Option<Verdict>) {
        let mut site = self.site.borrow_mut();
        let protocol = match known.protocol() {
            b"HTTP/1.1" => "HTTP/1.1",
            b"HTTP/2.0" => "HTTP/2",
            b"HTTP/3.0" => "HTTP/3",
            b"HTTP/1.0" => "HTTP/1.0",
            _ => "unknown",
        };
        count(&mut site.answers, (protocol, known.status), 1);
        if !known.is_endless {
            site.times.add(time);
        }
        site.received += known.size();
        site.sent += known.sent;
        if !known.cache.is_empty() {
            let store = &known.setup.config().caches[known.store].name;
            match site.cached.iter_mut().find(|((name, what), _)| name == store && *what == known.cache) {
                Some((_, number)) => *number += 1,
                None => site.cached.push(((store.clone(), known.cache), 1)),
            }
        }
        verdict.into_iter().for_each(|verdict| site.verdicts[verdict as usize] += 1);
    }
}

impl Drop for Counting<'_> {
    fn drop(&mut self) {
        self.site.borrow_mut().busy -= 1;
        if let Some(streams) = self.streams {
            streams.set(streams.get() - 1);
            if streams.get() != 0 {
                return;
            }
        }
        WRITING.set(WRITING.get() - 1);
    }
}

/// How a connection that was sent on came to its end: who was done first, or what stood in its way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Visitor,
    Application,
    /// One side was gone all at once.
    VisitorLost,
    ApplicationLost,
    /// Nothing has moved for too long.
    Idle,
    /// No server of the application has taken it.
    Unreachable,
    Denied,
    /// The visitor did not get through the handshake of TLS.
    Handshake,
}

const ENDS: [&str; 8] = ["visitor", "application", "visitor-lost", "application-lost", "idle", "unreachable", "denied", "handshake"];

impl Ended {
    /// The word for it, in the log as in the numbers.
    pub fn word(self) -> &'static str {
        ENDS[self as usize]
    }
}

/// What a worker has counted for a site whose connections are sent on.
#[derive(Clone, Default)]
pub struct OfStream {
    open: u64,
    ended: [u64; ENDS.len()],
    /// Bytes that went there, and that came back.
    moved: [u64; 2],
}

impl OfStream {
    fn join(&mut self, other: &Self) {
        self.open += other.open;
        self.ended.iter_mut().zip(other.ended).for_each(|(own, more)| *own += more);
        self.moved.iter_mut().zip(other.moved).for_each(|(own, more)| *own += more);
    }

    /// Counts bytes there (0) or back (1) as soon as they have moved, because such a connection may stay for days.
    pub fn moved(&mut self, way: usize, more: u64) {
        self.moved[way] += more;
    }
}

/// A connection that is sent on, for the numbers of its site.
pub struct Sending<'s>(&'s RefCell<OfStream>);

impl<'s> Sending<'s> {
    /// Nothing if nobody wants to know the numbers.
    pub fn begin(setup: &'s Setup, stream: &Stream) -> Option<Self> {
        let own = setup.stream_numbers(stream)?;
        own.borrow_mut().open += 1;
        Some(Self(own))
    }

    pub fn moved(&self, way: usize, more: u64) {
        self.0.borrow_mut().moved(way, more);
    }

    pub fn end(&self, ended: Ended) {
        self.0.borrow_mut().ended[ended as usize] += 1;
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().open -= 1;
    }
}

/// Why there is no good answer from an application.
#[derive(Clone, Copy)]
pub enum Reason {
    Unreachable,
    Timeout,
    Closed,
    Invalid,
    /// It has answered with a status for which another one is asked.
    Status,
    /// The answer has broken off.
    Cut,
}

const REASONS: [&str; 6] = ["unreachable", "timeout", "closed", "invalid", "status", "cut"];

/// What a worker has counted for an application.
#[derive(Clone, Default)]
pub struct OfMember {
    answers: Vec<(u16, u64)>,
    times: Times,
    failures: [u64; REASONS.len()],
    /// The same for copies of requests: no visitor has noticed what went wrong with these.
    copies: Vec<(u16, u64)>,
    copy_times: Option<Box<Times>>,
    lost_copies: [u64; REASONS.len()],
    /// How it is at the moment, which is only written here when somebody asks.
    pub busy: u64,
    pub idle: u64,
    /// Whether it gets requests. Nothing if somebody has taken it out, be it in the configuration or with a command.
    pub is_up: Option<bool>,
    pub is_paused: bool,
}

impl OfMember {
    pub fn answered(&mut self, status: u16, time: Duration, is_copy: bool) {
        if is_copy {
            count(&mut self.copies, status, 1);
            self.copy_times.get_or_insert_default().add(time);
        } else {
            count(&mut self.answers, status, 1);
            self.times.add(time);
        }
    }

    pub fn failed(&mut self, reason: Reason, is_copy: bool) {
        let failures = if is_copy { &mut self.lost_copies } else { &mut self.failures };
        failures[reason as usize] += 1;
    }

    fn has_copies(&self) -> bool {
        !self.copies.is_empty() || self.lost_copies != [0; REASONS.len()]
    }

    fn join(&mut self, other: &Self) {
        join(&mut self.answers, &other.answers);
        self.times.join(&other.times);
        self.failures.iter_mut().zip(other.failures).for_each(|(own, more)| *own += more);
        join(&mut self.copies, &other.copies);
        if let Some(times) = &other.copy_times {
            self.copy_times.get_or_insert_default().join(times);
        }
        self.lost_copies.iter_mut().zip(other.lost_copies).for_each(|(own, more)| *own += more);
        self.busy += other.busy;
        self.idle += other.idle;
        // All workers know the same, but they are not asked at the same moment.
        self.is_up = self.is_up.into_iter().chain(other.is_up).reduce(|one, two| one && two);
        self.is_paused |= other.is_paused;
    }
}

/// The handshakes that a worker has gone through.
#[derive(Clone, Default)]
pub struct Handshakes {
    /// By the version of TLS, and whether the visitor was known from before.
    done: Vec<((&'static str, bool), u64)>,
    pub failed: u64,
}

impl Handshakes {
    pub fn add(&mut self, secure: &Secure) {
        count(&mut self.done, (secure.version, secure.is_resumed), 1);
    }
}

/// When the server was started, in seconds since 1970.
static STARTED: OnceLock<u64> = OnceLock::new();
/// When its configuration was taken over, and whether something was wrong with a newer one.
static TAKEN_OVER: AtomicU64 = AtomicU64::new(0);
static IS_REFUSED: AtomicBool = AtomicBool::new(false);

/// Writes down that a configuration has come just now, and whether it is in use.
pub fn note_configuration(is_in_use: bool) {
    let now = clock::since_1970() / 1000;
    STARTED.get_or_init(|| now);
    IS_REFUSED.store(!is_in_use, Relaxed);
    if is_in_use {
        TAKEN_OVER.store(now, Relaxed);
    }
}

/// Workers answering the same batch share the rendered bytes, even on different threads.
type Snapshot = Arc<[u8]>;

/// Somebody who wants to know the numbers.
struct Asker {
    is_short: bool,
    /// Where the text is put.
    text: Arc<Mutex<Option<Snapshot>>>,
    /// The worker that serves it, and what calls it there.
    worker: usize,
    call: Box<dyn FnOnce() + Send>,
}

/// Whoever has asked since the last time. All of them get the same answer.
static ASKERS: Mutex<Vec<Asker>> = Mutex::new(Vec::new());
static TELLER: Later = Later::new("numbers", 0);

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The numbers as a text. Nothing if a worker does not say its own, because everybody would believe a sum that is too small.
pub async fn page(is_short: bool) -> Option<Snapshot> {
    let (worker, shared) = server::place()?;
    let (call, make) = runtime::call();
    let text = Arc::<Mutex<Option<Snapshot>>>::default();
    lock(&ASKERS).push(Asker { is_short, text: text.clone(), worker, call: Box::new(make) });
    if !TELLER.add(Box::new(|| tell(shared))) {
        return None;
    }
    here().limit(PATIENCE * 2);
    call.wait().await.ok()?;
    lock(&text).take()
}

/// Whether `jetgate top` looks at the numbers, so that they are counted also if the configuration does not ask for them.
static IS_WATCHED: AtomicBool = AtomicBool::new(false);
/// When it has looked last.
static LOOKED: Mutex<Option<Instant>> = Mutex::new(None);
/// Nobody looks any more after this time.
const LOOKS: Duration = Duration::from_secs(5);

pub fn is_watched() -> bool {
    IS_WATCHED.load(Relaxed)
}

/// Says what `jetgate top` shows: one thing in a line, and last in it what may have blanks. The applications are such lines already.
pub fn answer(call: Call, shared: &'static Shared, applications: String) {
    let work = move || {
        *lock(&LOOKED) = Some(Instant::now());
        let is_first = !IS_WATCHED.swap(true, Relaxed);
        let sum = Sum::of(shared).map(|sum| sum.top() + &applications);
        call.answer(&sum.ok_or_else(|| "A worker of the server does not answer. Its messages may say why.\n".to_owned()));
        while is_first && is_watched() {
            thread::sleep(LOOKS);
            if lock(&LOOKED).is_none_or(|last| last.elapsed() >= LOOKS) {
                IS_WATCHED.store(false, Relaxed);
            }
        }
    };
    // Without a thread the call ends here, and the command says that nothing has answered.
    let _ = thread::Builder::new().name("top".to_owned()).spawn(work);
}

/// Answers everybody who has asked until now.
fn tell(shared: &'static Shared) {
    let askers = mem::take(&mut *lock(&ASKERS));
    if askers.is_empty() {
        // Somebody who has asked together with others was answered with them.
        return;
    }
    let sum = Sum::of(shared);
    let (mut full, mut short) = (None, None);
    for Asker { is_short, text, worker, call } in askers {
        *lock(&text) = sum.as_ref().map(|sum| match is_short {
            true => short.get_or_insert_with(|| Snapshot::from(sum.short().as_bytes())).clone(),
            false => full.get_or_insert_with(|| Snapshot::from(sum.full().as_bytes())).clone(),
        });
        shared.tell(worker, call);
    }
}

/// What one worker has counted.
struct Own {
    live: Arc<Live>,
    /// In the order of the names in `live`.
    sites: Vec<OfSite>,
    /// Each with the name of its site.
    streams: Vec<(String, OfStream)>,
    /// Each with the name of its group, its own, and whether the configuration has it.
    members: Vec<(String, String, bool, OfMember)>,
    connections: u64,
    writing: u64,
    handshakes: Handshakes,
}

impl Own {
    fn copy() -> Option<Self> {
        let (setup, (connections, handshakes)) = (server::current()?, server::arrivals()?);
        let sites = setup.counted.iter().map(|site| site.borrow().clone()).collect();
        let streams = setup.counted_streams.iter().map(|(name, own)| (name.clone(), own.borrow().clone())).collect();
        let members = setup.members().into_iter().map(|(group, member, is_known)| (group, member.name.clone(), is_known, member.numbers()));
        Some(Self { live: setup.live.clone(), sites, streams, members: members.collect(), connections, writing: WRITING.get(), handshakes })
    }
}

/// What all workers have counted, and what is known besides.
struct Sum {
    shared: &'static Shared,
    live: Arc<Live>,
    sites: BTreeMap<String, OfSite>,
    streams: BTreeMap<String, OfStream>,
    /// By the name of the group and that of the member.
    members: BTreeMap<(String, String), OfMember>,
    connections: u64,
    writing: u64,
    handshakes: Handshakes,
    certificates: BTreeMap<String, (Option<u64>, bool)>,
    rules: Vec<Told>,
}

impl Sum {
    /// Has every worker say what it has counted, and adds it up.
    fn of(shared: &'static Shared) -> Option<Self> {
        let (give, given) = mpsc::channel();
        let are_all_here = shared.tell_all_within(PATIENCE, |_| {
            let give = give.clone();
            Box::new(move || _ = give.send(Own::copy()))
        });
        drop(give);
        let all = given.try_iter().collect::<Option<Vec<Own>>>().filter(|_| are_all_here)?;
        let live = all.first()?.live.clone();
        let certificates = certificates::numbers(&live, clock::since_1970() / 1000);
        let rules = Told::last(&live);
        let (sites, streams, members, handshakes) = Default::default();
        let mut sum = Self { shared, live, sites, streams, members, connections: 0, writing: 0, handshakes, certificates, rules };
        all.iter().for_each(|own| sum.add(own));
        sum.sites.values_mut().for_each(|site| {
            site.answers.sort_unstable();
            site.cached.sort_unstable();
        });
        for member in sum.members.values_mut() {
            member.answers.sort_unstable();
            member.copies.sort_unstable();
        }
        sum.handshakes.done.sort_unstable();
        Some(sum)
    }

    fn add(&mut self, own: &Own) {
        /// The applications that are not in the configuration, as long as they are not too many.
        static SEEN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
        for (name, site) in own.live.names.iter().zip(&own.sites) {
            self.sites.entry(name.clone()).or_default().join(site);
        }
        for (name, stream) in &own.streams {
            self.streams.entry(name.clone()).or_default().join(stream);
        }
        for (group, member, is_known, numbers) in &own.members {
            let mut seen = lock(&SEEN);
            let is_told = *is_known || seen.contains(group) || seen.len() < OTHERS && seen.insert(group.clone());
            let name = if is_told { (group.clone(), member.clone()) } else { ("others".to_owned(), "others".to_owned()) };
            self.members.entry(name).or_default().join(numbers);
        }
        self.connections += own.connections;
        self.writing += own.writing;
        join(&mut self.handshakes.done, &own.handshakes.done);
        self.handshakes.failed += own.handshakes.failed;
    }

    fn full(&self) -> String {
        let mut page = Page::default();
        for (name, kind, help, write) in &NUMBERS {
            let start = page.out.len();
            let _ = writeln!(page.out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            (page.name, page.is_empty) = (name, true);
            write(&mut page, self);
            if page.is_empty {
                page.out.truncate(start);
            }
        }
        page.out
    }

    fn top(&self) -> String {
        let is_accepted = u8::from(!IS_REFUSED.load(Relaxed));
        let mut said = format!("connections {}\naccepted {is_accepted}\n", self.shared.clients());
        let now = clock::since_1970() / 1000;
        for (name, (end, is_in_trouble)) in &self.certificates {
            let is_expired = end.is_some_and(|end| end <= now);
            if is_expired || *is_in_trouble {
                let _ = writeln!(said, "certificate {} {name}", if is_expired { "expired" } else { "trouble" });
            }
        }
        for (name, site) in &self.sites {
            let failed: u64 = site.answers.iter().filter(|((_, status), _)| *status >= 500).map(|(_, number)| number).sum();
            let steps: Vec<_> = site.times.steps.iter().map(u64::to_string).collect();
            let (busy, answered, refused) = (site.busy, site.answered(), site.verdicts[Verdict::Refused as usize]);
            let (sent, time, steps) = (site.sent, site.times.sum, steps.join(","));
            let _ = writeln!(said, "site {busy} {answered} {failed} {refused} {sent} {time} {steps} {name}");
        }
        for (name, OfStream { open, ended, moved: [received, sent] }) in &self.streams {
            // An application that ends a connection hard may well be done with it, so only those count as failed that it has not taken.
            let (failed, refused) = (ended[Ended::Unreachable as usize], ended[Ended::Denied as usize]);
            let all = open + ended.iter().sum::<u64>();
            let _ = writeln!(said, "service {open} {all} {failed} {refused} {received} {sent} {name}");
        }
        said
    }

    /// The text of nginx, blanks at the ends of its lines included, for programs that know that one.
    fn short(&self) -> String {
        let (active, came) = (self.shared.clients() as u64, self.connections);
        let busy: u64 = self.sites.values().map(|site| site.busy).sum();
        let requests = busy + self.sites.values().map(OfSite::answered).sum::<u64>();
        let writing = self.writing.min(active);
        let waiting = active - writing;
        format!(
            "Active connections: {active} \nserver accepts handled requests\n {came} {came} {requests} \n\
             Reading: 0 Writing: {writing} Waiting: {waiting} \n"
        )
    }
}

/// The text while it is written.
#[derive(Default)]
struct Page {
    out: String,
    /// What is told now, and whether there is nothing about it yet.
    name: &'static str,
    is_empty: bool,
}

type Labels<'a> = &'a [(&'a str, &'a str)];

impl Page {
    fn line(&mut self, labels: Labels, number: impl Display) {
        self.line_of("", labels, number);
    }

    /// The same for a name with an end of its own.
    fn line_of(&mut self, end: &str, labels: Labels, number: impl Display) {
        self.is_empty = false;
        [self.name, end].iter().for_each(|part| self.out.push_str(part));
        for (place, (label, value)) in labels.iter().enumerate() {
            let _ = write!(self.out, "{}{label}=\"", if place == 0 { '{' } else { ',' });
            for c in value.chars() {
                match c {
                    '\n' => self.out.push_str("\\n"),
                    '\\' | '"' => self.out.extend(['\\', c]),
                    c => self.out.push(c),
                }
            }
            self.out.push('"');
        }
        let _ = writeln!(self.out, "{} {number}", if labels.is_empty() { "" } else { "}" });
    }

    fn times(&mut self, labels: Labels, times: &Times) {
        if times.count() == 0 {
            return;
        }
        let mut until_here = 0;
        for (place, number) in times.steps.iter().enumerate() {
            until_here += number;
            let step = STEPS.get(place).map_or_else(|| "+Inf".to_owned(), |&step| seconds(step.into()).to_string());
            self.line_of("_bucket", &[labels, &[("le", &step)]].concat(), until_here);
        }
        self.line_of("_sum", labels, seconds(times.sum));
        self.line_of("_count", labels, until_here);
    }

    /// A line for each site.
    fn sites(&mut self, sum: &Sum, number: impl Fn(&OfSite) -> u64) {
        sum.sites.iter().for_each(|(site, own)| self.line(&[("site", site)], number(own)));
    }

    /// A line for each site whose connections are sent on.
    fn streams(&mut self, sum: &Sum, number: impl Fn(&OfStream) -> u64) {
        sum.streams.iter().for_each(|(site, own)| self.line(&[("site", site)], number(own)));
    }

    /// A line for each application that has a number.
    fn members(&mut self, sum: &Sum, number: impl Fn(&OfMember) -> Option<u64>) {
        for ((group, member), own) in &sum.members {
            number(own).into_iter().for_each(|number| self.line(&[("application", group), ("member", member)], number));
        }
    }

    /// A line for each cache.
    fn caches(&mut self, sum: &Sum, number: impl Fn(&cache::Numbers, &CacheStore) -> u64) {
        for (store, own) in sum.live.stores.iter().zip(&sum.live.config.caches) {
            self.line(&[("cache", &own.name)], number(&store.numbers(), own));
        }
    }

    /// A line for each cache with a place on the disk.
    fn depots(&mut self, sum: &Sum, number: impl Fn(&depot::Numbers) -> u64) {
        for (depot, own) in sum.live.depots.iter().zip(&sum.live.config.caches) {
            depot.iter().for_each(|depot| self.line(&[("cache", &own.name)], number(&depot.numbers())));
        }
    }
}

fn seconds(billionths: u128) -> f64 {
    billionths as f64 / 1e9
}

/// What the text of all numbers is, for Prometheus and whoever reads the same.
pub const KIND: &[u8] = b"text/plain; version=0.0.4; charset=utf-8";

const COUNTER: &str = "counter";
const GAUGE: &str = "gauge";
const HISTOGRAM: &str = "histogram";

/// A name, what kind of number it is, what it says, and what writes its lines.
type Number = (&'static str, &'static str, &'static str, fn(&mut Page, &Sum));

/// All numbers, in the order in which they are written.
const NUMBERS: [Number; 54] = [
    ("jetgate_info", GAUGE, "Version of the server.", |page, _| page.line(&[("version", env!("CARGO_PKG_VERSION"))], 1)),
    ("jetgate_workers", GAUGE, "Worker threads that serve requests.", |page, sum| page.line(&[], sum.shared.loads.len())),
    (
        "jetgate_configuration_accepted",
        GAUGE,
        "1 if the configuration that was read last is in use, 0 if it contained a mistake and the previous one remains in use.",
        |page, _| page.line(&[], u8::from(!IS_REFUSED.load(Relaxed))),
    ),
    (
        "jetgate_configuration_timestamp_seconds",
        GAUGE,
        "Time at which the current configuration took effect, in seconds since 1970.",
        |page, _| page.line(&[], TAKEN_OVER.load(Relaxed)),
    ),
    (
        "jetgate_faults_total",
        COUNTER,
        "Faults of jetgate itself since this server process started. Each one ended only the request, connection or job that met it, is described in the log, and is worth a report.",
        |page, _| page.line(&[], faults::seen()),
    ),
    ("jetgate_log_lines_lost_total", COUNTER, "Log lines that could not be written, for example because the disk was full.", |page, _| {
        page.line(&[], log::lost())
    }),
    ("jetgate_connections", GAUGE, "Open client connections.", |page, sum| page.line(&[], sum.shared.clients())),
    ("jetgate_connections_total", COUNTER, "Client connections accepted.", |page, sum| page.line(&[], sum.connections)),
    (
        "jetgate_tls_handshakes_total",
        COUNTER,
        "Completed TLS handshakes, by version. A resumed handshake is that of a returning client.",
        |page, sum| {
            for ((version, is_resumed), number) in &sum.handshakes.done {
                page.line(&[("version", version), ("resumed", if *is_resumed { "yes" } else { "no" })], number);
            }
        },
    ),
    (
        "jetgate_tls_handshake_failures_total",
        COUNTER,
        "TLS handshakes over TCP that were not completed, including those that the client abandoned.",
        |page, sum| page.line(&[], sum.handshakes.failed),
    ),
    ("jetgate_requests_total", COUNTER, "Answered requests.", |page, sum| {
        for (site, own) in &sum.sites {
            for ((protocol, code), number) in &own.answers {
                page.line(&[("site", site), ("protocol", protocol), ("code", &code.to_string())], number);
            }
        }
    }),
    ("jetgate_requests_in_progress", GAUGE, "Requests that are being answered.", |page, sum| page.sites(sum, |site| site.busy)),
    (
        "jetgate_request_duration_seconds",
        HISTOGRAM,
        "Time from the header of a request to the end of its response, without WebSocket connections and event streams.",
        |page, sum| sum.sites.iter().for_each(|(site, own)| page.times(&[("site", site)], &own.times)),
    ),
    ("jetgate_received_bytes_total", COUNTER, "Bytes received with answered requests, without encryption.", |page, sum| {
        page.sites(sum, |site| site.received)
    }),
    ("jetgate_sent_bytes_total", COUNTER, "Bytes sent in responses, without encryption.", |page, sum| page.sites(sum, |site| site.sent)),
    ("jetgate_cache_requests_total", COUNTER, "Requests for which a cache was consulted, by result.", |page, sum| {
        for (site, own) in &sum.sites {
            for ((cache, result), number) in &own.cached {
                page.line(&[("site", site), ("cache", cache), ("result", &result.to_ascii_lowercase())], number);
            }
        }
    }),
    ("jetgate_cache_bytes", GAUGE, "Memory used by the responses in a cache.", |page, sum| page.caches(sum, |now, _| now.bytes)),
    ("jetgate_cache_limit_bytes", GAUGE, "Memory that a cache may use.", |page, sum| page.caches(sum, |_, store| store.size)),
    ("jetgate_cache_pages", GAUGE, "Responses in a cache.", |page, sum| page.caches(sum, |now, _| now.pages)),
    ("jetgate_cache_disk_bytes", GAUGE, "Bytes that a cache takes on the disk.", |page, sum| page.depots(sum, |now| now.bytes)),
    ("jetgate_cache_disk_pages", GAUGE, "Responses that a cache has on the disk.", |page, sum| page.depots(sum, |now| now.pages)),
    ("jetgate_cache_disk_hits_total", COUNTER, "Responses that came back from the disk.", |page, sum| page.depots(sum, |now| now.hits)),
    ("jetgate_firewall_requests_total", COUNTER, "Requests inspected by the firewall, by verdict.", |page, sum| {
        for (site, own) in sum.sites.iter().filter(|_| !sum.live.config.rules.is_empty()) {
            let all = VERDICTS.iter().zip(own.verdicts);
            all.for_each(|(verdict, number)| page.line(&[("site", site), ("verdict", verdict)], number));
        }
    }),
    ("jetgate_firewall_messages_total", COUNTER, "WebSocket messages inspected by the firewall, by verdict.", |page, sum| {
        for (site, own) in sum.sites.iter().filter(|(_, own)| own.messages != [0; VERDICTS.len()]) {
            let all = VERDICTS.iter().zip(own.messages);
            all.for_each(|(verdict, number)| page.line(&[("site", site), ("verdict", verdict)], number));
        }
    }),
    (
        "jetgate_rules_info",
        GAUGE,
        "Versions of the rules of the firewall: the one in use and, during a trial, the new one.",
        |page, sum| {
            for rules in &sum.rules {
                let used = rules.used.or_else(|| rules.set.in_program());
                for (state, version) in [("used", used), ("trial", rules.trial.map(|(version, _)| version))] {
                    let Some(version) = version.map(|version| version.to_string()) else { continue };
                    page.line(&[("set", rules.set.word()), ("version", &version), ("state", state)], 1);
                }
            }
        },
    ),
    (
        "jetgate_rules_trial_refusals",
        GAUGE,
        "Requests that only the rules on trial would have refused, since the trial began.",
        |page, sum| sum.rules.iter().for_each(|rules| page.line(&[("set", rules.set.word())], rules.alone)),
    ),
    ("jetgate_rules_asked_timestamp_seconds", GAUGE, "Time of the last query for newer rules, in seconds since 1970.", |page, sum| {
        for rules in &sum.rules {
            rules.state.asked.into_iter().for_each(|asked| page.line(&[("set", rules.set.word())], asked));
        }
    }),
    ("jetgate_rules_trouble", GAUGE, "1 if the last query for newer rules failed. The log states the reason.", |page, sum| {
        sum.rules.iter().for_each(|rules| page.line(&[("set", rules.set.word())], u8::from(rules.state.said.is_some())));
    }),
    (
        "jetgate_cluster_member_up",
        GAUGE,
        "1 if another server of the cluster was heard within the last 5 seconds, otherwise 0.",
        |page, sum| {
            let others = sum.live.mates.iter().flat_map(|mates| mates.others());
            others.for_each(|(ip, is_here)| page.line(&[("member", &ip.to_string())], u8::from(is_here)));
        },
    ),
    (
        "jetgate_cluster_messages_refused_total",
        COUNTER,
        "Messages that were not accepted, because the sender has another key, another time or no place in the cluster.",
        |page, sum| sum.live.mates.iter().for_each(|mates| page.line(&[], mates.refused.load(Relaxed))),
    ),
    (
        "jetgate_cluster_purges_lost_total",
        COUNTER,
        "Messages about purges that did not reach every server of the cluster, because more than 10,000 were waiting or a server that is there did not confirm them. One purge has up to three.",
        |page, sum| sum.live.mates.iter().for_each(|mates| page.line(&[], mates.lost.load(Relaxed))),
    ),
    (
        "jetgate_stream_connections",
        GAUGE,
        "Open connections of tcp:// and tls:// services, and sessions of udp:// services.",
        |page, sum| page.streams(sum, |own| own.open),
    ),
    (
        "jetgate_stream_connections_total",
        COUNTER,
        "Closed connections and sessions of these services, by the way they ended.",
        |page, sum| {
            for (site, own) in &sum.streams {
                let all = ENDS.iter().zip(own.ended);
                all.for_each(|(end, number)| page.line(&[("site", site), ("end", end)], number));
            }
        },
    ),
    (
        "jetgate_stream_received_bytes_total",
        COUNTER,
        "Bytes forwarded from clients to the applications of tcp://, tls:// and udp:// services.",
        |page, sum| page.streams(sum, |own| own.moved[0]),
    ),
    (
        "jetgate_stream_sent_bytes_total",
        COUNTER,
        "Bytes forwarded from the applications of tcp://, tls:// and udp:// services to clients.",
        |page, sum| page.streams(sum, |own| own.moved[1]),
    ),
    ("jetgate_application_requests_total", COUNTER, "Responses of the application servers, by status.", |page, sum| {
        for ((group, member), own) in &sum.members {
            for (code, number) in &own.answers {
                page.line(&[("application", group), ("member", member), ("code", &code.to_string())], number);
            }
        }
    }),
    (
        "jetgate_application_failures_total",
        COUNTER,
        "Requests that an application server did not answer properly, by reason.",
        |page, sum| {
            for ((group, member), own) in &sum.members {
                let all = REASONS.iter().zip(own.failures);
                all.for_each(|(why, number)| page.line(&[("application", group), ("member", member), ("reason", why)], number));
            }
        },
    ),
    (
        "jetgate_application_copy_requests_total",
        COUNTER,
        "Responses of the application servers to copies of requests, by status.",
        |page, sum| {
            for ((group, member), own) in &sum.members {
                for (code, number) in &own.copies {
                    page.line(&[("application", group), ("member", member), ("code", &code.to_string())], number);
                }
            }
        },
    ),
    (
        "jetgate_application_copy_failures_total",
        COUNTER,
        "Copies of requests that an application server did not answer properly, by reason.",
        |page, sum| {
            for ((group, member), own) in sum.members.iter().filter(|(_, own)| own.has_copies()) {
                let all = REASONS.iter().zip(own.lost_copies);
                all.for_each(|(why, number)| page.line(&[("application", group), ("member", member), ("reason", why)], number));
            }
        },
    ),
    (
        "jetgate_application_answer_seconds",
        HISTOGRAM,
        "Time from the delivery of a request to an application server until the header of its response.",
        |page, sum| {
            let all = sum.members.iter();
            all.for_each(|((group, member), own)| page.times(&[("application", group), ("member", member)], &own.times));
        },
    ),
    (
        "jetgate_application_copy_answer_seconds",
        HISTOGRAM,
        "Time from the delivery of a copy to an application server until the header of its response.",
        |page, sum| {
            for ((group, member), own) in &sum.members {
                if let Some(times) = &own.copy_times {
                    page.times(&[("application", group), ("member", member)], times);
                }
            }
        },
    ),
    ("jetgate_application_busy", GAUGE, "Requests in progress on an application server, and connections forwarded to it.", |page, sum| {
        page.members(sum, |own| Some(own.busy));
    }),
    (
        "jetgate_application_idle_connections",
        GAUGE,
        "Open connections to an application server that are waiting for a request.",
        |page, sum| {
            page.members(sum, |own| Some(own.idle));
        },
    ),
    (
        "jetgate_application_up",
        GAUGE,
        "0 while an application server receives no requests because it has failed, otherwise 1.",
        |page, sum| page.members(sum, |own| own.is_up.map(u64::from)),
    ),
    ("jetgate_application_paused", GAUGE, "1 for an application server that was paused with: jetgate pause", |page, sum| {
        page.members(sum, |own| Some(own.is_paused.into()));
    }),
    ("jetgate_certificate_expiry_timestamp_seconds", GAUGE, "Time at which a certificate expires, in seconds since 1970.", |page, sum| {
        for (name, (until, _)) in &sum.certificates {
            until.iter().for_each(|until| page.line(&[("name", name)], until));
        }
    }),
    (
        "jetgate_certificate_trouble",
        GAUGE,
        "1 if there is a problem with a certificate. This command names it: jetgate certificates",
        |page, sum| {
            let all = sum.certificates.iter();
            all.for_each(|(name, (_, is_trouble))| page.line(&[("name", name)], u8::from(*is_trouble)));
        },
    ),
    ("process_cpu_seconds_total", COUNTER, "Processor time used.", |page, _| page.line(&[], cpu_seconds())),
    ("process_resident_memory_bytes", GAUGE, "Memory in use.", |page, _| memory().iter().for_each(|(_, used)| page.line(&[], used))),
    ("process_virtual_memory_bytes", GAUGE, "Reserved address space, most of it not in use.", |page, _| {
        memory().iter().for_each(|(all, _)| page.line(&[], all));
    }),
    ("process_open_fds", GAUGE, "Open files and connections.", |page, _| open_files().iter().for_each(|number| page.line(&[], number))),
    ("process_max_fds", GAUGE, "Maximum number of open files and connections.", |page, _| page.line(&[], most_files())),
    ("process_threads", GAUGE, "Threads of the server.", |page, _| threads().iter().for_each(|number| page.line(&[], number))),
    ("process_start_time_seconds", GAUGE, "Time at which the server started, in seconds since 1970.", |page, _| {
        STARTED.get().iter().for_each(|started| page.line(&[], started));
    }),
];

fn cpu_seconds() -> f64 {
    // SAFETY: it is made of numbers, for which zeros are valid, and the call writes nothing else.
    let used = unsafe {
        let mut used: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &raw mut used);
        used
    };
    [used.ru_utime, used.ru_stime].iter().map(|time| time.tv_sec as f64 + time.tv_usec as f64 / 1e6).sum()
}

/// How much memory is laid out, and how much of it is in use.
fn memory() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/self/statm").ok()?;
    let mut pages = text.split(' ').map_while(|word| word.parse::<u64>().ok());
    let size = net::page_size() as u64;
    Some((pages.next()? * size, pages.next()? * size))
}

/// The folder of the open files belongs to root, and says how many there are in place of a size. Kernels before 6.2 say nothing.
fn open_files() -> Option<u64> {
    fs::metadata("/proc/self/fd").ok().map(|about| about.size()).filter(|&number| number > 0)
}

fn most_files() -> u64 {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the call writes only into this one.
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    limit.rlim_cur
}

fn threads() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/stat").ok()?;
    // The name of the program can have anything in it, but nothing after it has a bracket.
    text.rsplit(')').next()?.split_ascii_whitespace().nth(17)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_times_keep_adding_up_across_workers() {
        let mut times = Times::default();
        times.add(Duration::from_secs(1));
        // Double the number of one-second requests until their total exceeds u64 nanoseconds.
        for _ in 0..35 {
            times.join(&times.clone());
        }
        let mut page = Page { name: "duration", ..Page::default() };
        page.times(&[], &times);
        let count = 1_u64 << 35;
        assert!(page.out.ends_with(&format!("duration_sum {count}\nduration_count {count}\n")));
    }
}
