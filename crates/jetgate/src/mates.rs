//! The servers of a cluster: what one of them counts for a limit or takes out of its cache, the others know about a tenth of a second later.

use plain::named;
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io::{self, ErrorKind, Read},
    mem,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::unix::fs::MetadataExt,
    path::Path,
    slice,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use aws_lc_rs::{hmac, rand};
use cache::Store;
use certificates::Answers;
use cluster::{Cluster, Due, EVERY_STORE, LONGEST, LONGEST_KEY, Message, Pending, Received, Secret};
use config::{
    model::{self, Address, Rate},
    tree::At,
};

use crate::{clock, exchange::purge, faults, limits::Counter, say, setup::Live, signin::ended};

/// So often the others hear what was counted here.
const TICK: Duration = Duration::from_millis(100);
/// Once in so many ticks they hear that this server is there.
const ALIVE: u64 = 10;
/// No more datagrams than this are opened between two ticks, so that nobody who has the address of a server gets a whole processor.
const MOST_HEARD: usize = 2_000;
/// For so many ticks the process before may keep the port without a word about it.
const PATIENCE: u64 = 100;
const SHORTEST_KEY: usize = 32;
/// Sessions that were signed out travel as purges of a cache with this name, which nobody can give to a cache. Version 1.0.0 confirms them
/// too and takes nothing out.
const SIGNED_OUT: &[u8] = b"sessions\nsigned out";
/// So many of them fit into one message.
const SIGNED_OUT_AT_ONCE: usize = LONGEST_KEY / ended::RECORD * ended::RECORD;
/// A server that was away hears so many messages about them in one tick, so that it can read them as fast as they come.
const TOLD_AT_ONCE: usize = 100;
/// More purges than this do not wait for the others.
const MOST_WAITING: usize = 10_000;
/// In thousandths of a second. After a longer silence nobody knows which purges were lost.
pub const LONGEST_SILENCE: u64 = 60_000;
/// So long a purge is repeated. It is a little more, so that everybody hears it who is back before that.
const REPEATED: u64 = LONGEST_SILENCE + 2_000;
/// The longest datagram with the heads of UDP and IPv6.
const PACKET: usize = LONGEST + 48;
/// The log says the same thing only after this time again.
const QUIET: u64 = 60_000;
/// An issuer of certificates is asked to look for a proof after this time, whether the others have it or not.
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// So many ticks a server that ends waits for the others to hear its last purges.
const FAREWELL: u64 = 10;
/// After such a silence the log names the server.
const GONE: u64 = 10_000;
/// The others say every second that they are there. Some of that may get lost.
const HERE: u64 = 5_000;
/// After a shorter silence nothing was missed but what was lost on the way.
const MISSED: u64 = 2_500;
/// So often a server that was away asks each of the others what it has missed, once a second. An answer can get lost.
const ASKED: u64 = 3;
/// About so many keys go into the answer, for all limits together.
const MOST_LEFT: usize = 16_000;

/// By the number that each of them has on every server.
type Counters = HashMap<u64, Arc<Counter>>;

pub struct Mates {
    /// The line of the configuration, for what there is to say about it.
    at: String,
    /// All of them with their numbers, this server too.
    members: Vec<(u32, SocketAddr)>,
    key: Vec<u8>,
    pub secret: Secret,
    /// For the cookies of sticky sessions.
    pub sticky: hmac::Key,
    /// The place of this server among them.
    own: OnceLock<usize>,
    /// What the thread has not sent yet.
    queue: Mutex<Queue>,
    heard: Mutex<Heard>,
    /// So many datagrams nobody of the cluster has sent, or not with this key, at this time and for the first time.
    pub refused: AtomicU64,
    /// So many messages about purges had to make room for newer ones before every server had them, or a server that is there did not confirm
    /// them. One purge has up to three.
    pub lost: AtomicU64,
}

#[derive(Default)]
struct Queue {
    purges: VecDeque<Purge>,
    /// So many had to make room for newer ones.
    lost: usize,
    /// Answers for issuers of certificates. The channel is closed once the others have them.
    proofs: Vec<(String, mpsc::Sender<()>)>,
}

/// What the others have to take out of the store whose name has this hash.
struct Purge {
    store: u64,
    key: Vec<u8>,
    is_beginning: bool,
}

impl Mates {
    /// Reads the key. Those from before are kept if nothing about them has changed.
    pub fn new(line: &model::Cluster, base: &Path, place: &dyn Fn(At) -> String, before: Option<&Arc<Self>>) -> Result<Arc<Self>, String> {
        let (at, path) = (place(line.at), base.join(&line.key));
        let path = path.display();
        let cure = "Make a key with \"jetgate cluster-key\" and copy it to every server of the cluster";
        let (mode, key) = read(&base.join(&line.key)).map_err(|e| format!("{at}: the key {path} cannot be read: {e}. {cure}."))?;
        if mode & 0o007 != 0 {
            return Err(format!("{at}: every user of this machine can open the key {path}. Close it with \"chmod 600 {path}\"."));
        }
        if key.len() < SHORTEST_KEY {
            return Err(format!("{at}: the key {path} is shorter than {SHORTEST_KEY} characters. {cure}."));
        }
        // The one that speaks for this server is made later, when it is known which of them this is.
        let cluster = Cluster::new(&key, 0, [0; 16], 0).map_err(|why| format!("{at}: {why}"))?;
        let (secret, sticky) = (cluster.secret(), hmac::Key::new(hmac::HMAC_SHA256, cluster.sticky().bytes()));
        let mut members: Vec<(u32, SocketAddr)> = Vec::new();
        for ip in line.members.iter().map(IpAddr::to_canonical) {
            let number = match ip {
                IpAddr::V4(ip) => ip.into(),
                IpAddr::V6(ip) => (secret.hash_of(&ip.octets()) >> 32) as u32,
            };
            if let Some((_, same)) = members.iter().find(|(known, _)| *known == number) {
                let same = same.ip();
                return Err(format!("{at}: a cluster cannot tell {same} and {ip} apart. Give one of these servers another address."));
            }
            members.push((number, SocketAddr::new(ip, line.port)));
        }
        if members.windows(2).any(|two| two[0].1.is_ipv4() != two[1].1.is_ipv4()) {
            return Err(format!("{at}: the servers of a cluster need addresses of one kind. Write only IPv4 or only IPv6 addresses."));
        }
        let same = before.filter(|before| before.members == members && before.key == key);
        Ok(same.cloned().unwrap_or_else(|| {
            Arc::new(Self {
                at,
                members,
                key,
                secret,
                sticky,
                own: OnceLock::new(),
                queue: Mutex::default(),
                heard: Mutex::new(Heard::since(clock::since_1970())),
                refused: AtomicU64::new(0),
                lost: AtomicU64::new(0),
            })
        }))
    }

    /// A peer may have purged a page while this process was stopped.
    pub fn can_restore(&self, saved: u64) -> bool {
        lock(&self.heard).can_restore(saved, clock::since_1970())
    }

    fn tell(&self, store: u64, key: &[u8], is_beginning: bool) {
        // A longer key does not fit into a datagram. The others then take out all that begin like it.
        let beginning = &key[..key.len().min(LONGEST_KEY)];
        let is_beginning = is_beginning || beginning.len() < key.len();
        let mut queue = lock(&self.queue);
        if queue.purges.len() == MOST_WAITING {
            queue.purges.pop_front();
            queue.lost += 1;
        }
        queue.purges.push_back(Purge { store, key: beginning.to_vec(), is_beginning });
    }

    /// Has the others close the door to these sessions as well.
    pub fn tell_signed_out(&self, records: &[u8]) {
        let store = self.signed_out();
        records.chunks(SIGNED_OUT_AT_ONCE).for_each(|some| self.tell(store, some, false));
    }

    fn signed_out(&self) -> u64 {
        self.secret.hash_of(SIGNED_OUT)
    }

    /// Has the others give this answer to an issuer of certificates as well. It returns when those that are there have it.
    pub fn hand_on(&self, answer: &str) {
        let (open, wait) = mpsc::channel();
        lock(&self.queue).proofs.push((answer.to_owned(), open));
        _ = wait.recv_timeout(LONGEST_WAIT);
    }

    /// The other servers, and whether this one hears them.
    pub fn others(&self) -> Vec<(IpAddr, bool)> {
        let (own, heard, now) = (self.own.get(), lock(&self.heard), clock::since_1970());
        let others = self.members.iter().enumerate().filter(|(place, _)| Some(place) != own);
        others.map(|(_, (number, address))| (address.ip(), heard.is_here(*number, now))).collect()
    }

    /// Finds the one whose address this machine has. `listening` are the addresses where this server answers visitors.
    fn find(&self, listening: &[IpAddr]) -> Result<(), String> {
        if self.own.get().is_some() {
            return Ok(());
        }
        let at = &self.at;
        let mut here = Vec::new();
        for (place, (_, address)) in self.members.iter().enumerate() {
            match UdpSocket::bind(address) {
                Err(e) if e.kind() == ErrorKind::AddrNotAvailable => {}
                // One that is in use belongs to this machine as well. The process before may still have it.
                Err(e) if e.kind() != ErrorKind::AddrInUse => {
                    return Err(format!("{at}: {address} cannot be opened over UDP: {e}. The servers of the cluster meet there."));
                }
                _ => here.push(place),
            }
        }
        let ip = |place: &usize| self.members[*place].1.ip();
        // Several servers of a cluster can share a machine, if each of them listens on its own address.
        let named: Vec<usize> = here.iter().filter(|place| listening.contains(&ip(place))).copied().collect();
        let list = |ips: Vec<IpAddr>| ips.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
        match (&here[..], &named[..]) {
            ([own], _) | (_, [own]) => _ = self.own.set(*own),
            ([], _) => {
                let all = list(self.members.iter().map(|(_, address)| address.ip()).collect());
                return Err(format!("{at}: this machine has none of the addresses {all}. Add the one of this server to \"cluster\"."));
            }
            _ => {
                let all = list(here.iter().map(ip).collect());
                let cure = "Write one address for each server. Servers that share a machine must each listen on their own address";
                return Err(format!("{at}: this machine has more than one address of the cluster: {all}. {cure}."));
            }
        }
        Ok(())
    }
}

/// The rights and the text of a key file.
fn read(path: &Path) -> io::Result<(u32, Vec<u8>)> {
    let (mut file, mut key) = (named::open(path)?, Vec::new());
    file.read_to_end(&mut key)?;
    Ok((file.metadata()?.mode(), key.trim_ascii().to_vec()))
}

/// Whether a key has the same number for both, so that what was counted can be kept.
pub fn have_same_key(one: Option<&Arc<Mates>>, other: Option<&Arc<Mates>>) -> bool {
    one.map(|mates| &mates.key) == other.map(|mates| &mates.key)
}

/// Finds out which server of the cluster this one is. Without that it must not start, because it could not say who speaks.
pub fn find(live: &Live) -> Result<(), String> {
    let Some(mates) = &live.mates else { return Ok(()) };
    let ip = |address: &Address| if let Address::Ip(ip, _) = address { Some(ip.to_canonical()) } else { None };
    mates.find(&live.config.listeners.iter().filter_map(|listener| ip(&listener.address)).collect::<Vec<_>>())
}

/// Has the other servers take out what was taken out here: of the store with this number, or of all without one. Nobody waits for them.
pub fn tell(live: &Live, store: Option<usize>, key: &[u8], is_beginning: bool) {
    let Some(mates) = &live.mates else { return };
    let store = store.map_or(EVERY_STORE, |number| mates.secret.hash_of(live.config.caches[number].name.as_bytes()));
    mates.tell(store, key, is_beginning);
}

/// What the thread works on. A new configuration brings its own.
#[derive(Default)]
struct Shared {
    counters: Counters,
    /// With the hashes of their names, by which the others call them.
    stores: Vec<(u64, Store)>,
    answers: Arc<Answers>,
}

impl Shared {
    fn take_out(&self, store: u64, key: &[u8], is_beginning: bool) {
        let meant = self.stores.iter().filter(|(name, _)| store == EVERY_STORE || *name == store);
        meant.for_each(|(_, store)| _ = purge::take(store, key, is_beginning));
    }

    /// Somebody is heard again who was silent for a while. After a longer one, `true`, everything goes out of the caches.
    fn welcome(&self, ip: IpAddr, silence: u64) -> bool {
        let (seconds, is_long) = (silence / 1000, silence > LONGEST_SILENCE);
        if is_long && !self.stores.is_empty() {
            self.take_out(EVERY_STORE, b"", true);
            say::warning!("{ip} was not heard for {seconds} seconds. A purge can have been lost, so this server has emptied its caches.");
        } else {
            say::info!("{ip} is heard again after {seconds} seconds");
        }
        is_long
    }

    /// A purge of this server is lost, and nobody knows which pages it was about.
    fn miss(&self, ip: IpAddr) {
        if !self.stores.is_empty() {
            self.take_out(EVERY_STORE, b"", true);
            say::warning!(
                "A purge from {ip} has not arrived, so this server has emptied its caches. If that happens again, check that UDP packets of \
                 {PACKET} bytes get from {ip} to this server."
            );
        }
    }
}

/// When the others were heard, all in thousandths of a second since 1970.
struct Heard {
    start: u64,
    pages_since: u64,
    last: HashMap<u32, u64>,
    /// The log has named them, and they are still silent.
    gone: HashSet<u32>,
    /// They have ended as they should, so nothing of theirs is lost.
    left: HashSet<u32>,
}

impl Heard {
    fn since(start: u64) -> Self {
        Self { start, pages_since: start, last: HashMap::new(), gone: HashSet::new(), left: HashSet::new() }
    }

    fn can_restore(&mut self, saved: u64, now_ms: u64) -> bool {
        if now_ms.abs_diff(saved) > LONGEST_SILENCE {
            return false;
        }
        self.pages_since = self.start.min(saved);
        true
    }

    fn silence(&self, number: u32, now_ms: u64) -> u64 {
        // Somebody may also have put the clock back.
        now_ms.abs_diff(*self.last.get(&number).unwrap_or(&self.start))
    }

    /// Whether something of what this one counted was missed, because it was silent, or this server was not there.
    fn has_missed(&self, number: u32, now_ms: u64) -> bool {
        self.last.get(&number).is_none_or(|last| now_ms.abs_diff(*last) > MISSED)
    }

    /// Notes that this one is heard now. If it was silent for too long, or the log has said so, this is how long it was.
    fn note(&mut self, number: u32, now_ms: u64) -> Option<u64> {
        let before = self.last.insert(number, now_ms).unwrap_or(self.pages_since);
        let silence = now_ms.abs_diff(before);
        let (was_gone, had_left) = (self.gone.remove(&number), self.left.remove(&number));
        (!had_left && (was_gone || silence > LONGEST_SILENCE)).then_some(silence)
    }

    fn is_here(&self, number: u32, now_ms: u64) -> bool {
        self.last.contains_key(&number) && self.silence(number, now_ms) <= HERE
    }

    /// Whether the log has to name this one now, because it has been silent for a while.
    fn is_newly_gone(&mut self, number: u32, now_ms: u64) -> bool {
        self.silence(number, now_ms) > GONE && !self.left.contains(&number) && self.gone.insert(number)
    }
}

/// The thread that speaks with the others.
pub struct Running {
    mates: Arc<Mates>,
    shared: Arc<Mutex<Shared>>,
    is_over: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Running {
    pub fn stop(&self) {
        self.is_over.store(true, Ordering::Relaxed);
    }

    /// Waits until the others know that this server ends. That takes a second at most.
    pub fn part(self) {
        self.stop();
        _ = self.thread.join();
    }
}

/// Lets this server speak with the others of its cluster. As long as they are the same, the thread from before goes on: a new one would
/// not hear them at once.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    let shared = live.mates.as_ref().map(|mates| shared(live, &mates.secret)).unwrap_or_default();
    let is_same = |before: &Running| {
        let is_same = live.mates.as_ref().is_some_and(|mates| Arc::ptr_eq(mates, &before.mates));
        is_same && !before.is_over.load(Ordering::Relaxed)
    };
    let before = match before {
        Some(before) if is_same(&before) => {
            *lock(&before.shared) = shared;
            return Some(before);
        }
        before => before,
    };
    before.iter().for_each(Running::stop);
    let mates = live.mates.clone()?;
    let own = *mates.own.get()?;
    let (shared, is_over) = (Arc::new(Mutex::new(shared)), Arc::<AtomicBool>::default());
    let its = (mates.clone(), shared.clone(), is_over.clone());
    let thread = thread::spawn(move || {
        before.into_iter().for_each(|before| _ = before.thread.join());
        let wait = |pause| {
            let until = Instant::now() + pause;
            while Instant::now() < until && !its.2.load(Ordering::Relaxed) {
                thread::sleep(TICK);
            }
        };
        faults::again(|| run(&its.0, own, &its.1, &its.2), wait);
    });
    Some(Running { mates, shared, is_over, thread })
}

/// Hears the others and tells them what was counted and taken out here, until the server does not need it any more.
fn run(mates: &Mates, own: usize, shared: &Mutex<Shared>, is_over: &AtomicBool) {
    let mut random = [0; 16];
    // It fails only on a system that has no random numbers at all, and TLS does not start there either.
    rand::fill(&mut random).expect("the system gives random numbers");
    let (start, (number, address)) = (clock::since_1970(), mates.members[own]);
    let mut cluster = Cluster::new(&mates.key, number, random, start).expect("the key was good when it was read");
    let others: Vec<(u32, SocketAddr)> = mates.members.iter().filter(|(other, _)| *other != number).copied().collect();
    let (mut pending, mut lost, mut quiet_until) = (Pending::default(), 0, 0);
    let mut received = Received::default();
    // So many purges these servers have not confirmed, although they are there.
    let (mut given_up, mut lacking, mut given_up_quiet) = (0, BTreeSet::new(), 0);
    // When the log has named a server that has handed on a proof.
    let mut lenders: HashMap<u32, u64> = HashMap::new();
    let (mut proofs, mut last_tick): (Vec<(u64, mpsc::Sender<()>)>, Option<u64>) = Default::default();
    // Those that this server asks what it has missed, since this tick.
    let mut asked: Vec<(u32, u64)> = Vec::new();
    // What is still to be said to those that have asked this server: the sessions that were signed out.
    let mut answers: VecDeque<((u32, SocketAddr), Vec<u8>)> = VecDeque::new();
    let signed_out = mates.signed_out();
    let mut socket = None;
    for tick in 0_u64.. {
        let next = Instant::now() + TICK;
        if socket.is_none() {
            socket = UdpSocket::bind(address).ok();
            asked = others.iter().filter(|_| socket.is_some()).map(|(other, _)| (*other, tick)).collect();
            if socket.is_none() && tick == PATIENCE {
                say::warning!(
                    "{address} is still in use over UDP. Until it is free, this server shares neither limits nor purges with its cluster."
                );
            }
        }
        match &socket {
            Some(socket) => hear(socket, next, &others, &mates.refused, |datagram| {
                let now_ms = clock::since_1970();
                let opened = cluster.open(datagram, now_ms);
                // Somebody can have the key and still not stand in the line.
                let place = |number| others.iter().find(|(other, _)| *other == number);
                let known = opened.and_then(|(sender, message)| Some((sender, place(sender.number)?, message)));
                let Some((sender, from, message)) = known else {
                    mates.refused.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let now = clock::now();
                let is_lost = received.hear(&sender, &message, now, REPEATED);
                // Only this word shows that a server is there. If the others did as well, somebody on the way could hold back just the one
                // that says how many purges there are.
                if matches!(message, Message::Alive { .. } | Message::Told { .. }) {
                    let mut heard = lock(&mates.heard);
                    if heard.has_missed(from.0, now_ms) || is_lost {
                        asked.retain(|(other, _)| *other != from.0);
                        asked.push((from.0, tick));
                    }
                    let silence = heard.note(from.0, now_ms);
                    drop(heard);
                    let shared = lock(shared);
                    let is_empty = silence.is_some_and(|silence| shared.welcome(from.1.ip(), silence));
                    if is_lost && !is_empty {
                        shared.miss(from.1.ip());
                    }
                    if is_lost || is_empty {
                        received.emptied();
                    }
                }
                match message {
                    Message::Used { counter, keys } => {
                        let Some(counter) = lock(shared).counters.get(&counter).cloned() else { return };
                        let now = clock::now();
                        keys.iter().for_each(|(key, count)| counter.add(*key, *count, now));
                    }
                    Message::Purge { number, store, key, is_beginning } => {
                        if store == signed_out {
                            ended::end(&key, now_ms / 1000);
                        } else {
                            lock(shared).take_out(store, &key, is_beginning);
                        }
                        send(socket, &mut cluster, &Message::Heard { number }, slice::from_ref(from));
                    }
                    Message::Proof { number, answer } => {
                        lock(shared).answers.lend(&answer);
                        // Whoever has the key could fill the log with it.
                        if lenders.get(&from.0).is_none_or(|said| now >= said + QUIET) {
                            lenders.insert(from.0, now);
                            say::info!(
                                "{} orders a certificate and has handed on the proof for it. This server shows it to the issuer as well.",
                                from.1.ip()
                            );
                        }
                        send(socket, &mut cluster, &Message::Heard { number }, slice::from_ref(from));
                    }
                    Message::Heard { number } => _ = pending.heard(from.0, number),
                    Message::Told { ends: true, .. } => _ = lock(&mates.heard).left.insert(from.0),
                    Message::Bye if received.takes_bye(from.0) => _ = lock(&mates.heard).left.insert(from.0),
                    Message::Ask => {
                        let counters: Vec<_> = lock(shared).counters.iter().map(|(number, counter)| (*number, counter.clone())).collect();
                        let all = counters.iter().map(|(number, counter)| (*number, counter.as_ref()));
                        for (counter, keys) in Counter::highest(all, MOST_LEFT, clock::now()) {
                            send(socket, &mut cluster, &Message::Left { counter, keys }, slice::from_ref(from));
                        }
                        if answers.iter().all(|(to, _)| to != from) {
                            let all = ended::all(now_ms / 1000);
                            answers.extend(all.chunks(SIGNED_OUT_AT_ONCE).map(|some| (*from, some.to_vec())));
                        }
                    }
                    Message::Left { counter, keys } => {
                        let Some(counter) = lock(shared).counters.get(&counter).cloned() else { return };
                        let now = clock::now();
                        keys.iter().for_each(|(key, left)| counter.learn(*key, *left, now));
                    }
                    Message::Alive { .. } | Message::Told { .. } | Message::Bye => {}
                }
            }),
            None => thread::sleep(TICK),
        }
        // The counters are emptied without a socket too, because they keep every key until then.
        let mut messages: Vec<Message> = lock(shared).counters.iter().filter_map(|(number, counter)| told(*number, counter)).collect();
        if tick % ALIVE == 0 {
            // It goes out before the purges of this tick, so that nobody misses one that is still on its way.
            let purges = cluster.purges();
            messages.push(Message::Told { purges, open: pending.open(purges), ends: false });
            let now_ms = clock::since_1970();
            for (number, silent) in others.iter().filter(|_| socket.is_some()) {
                if lock(&mates.heard).is_newly_gone(*number, now_ms) {
                    say::warning!(
                        "{} has not been heard for {} seconds, so it shares neither limits nor purges. Check that it runs, that both \
                         servers have the same key and the same time, that nothing blocks UDP port {} between them, and that its messages \
                         come from this address.",
                        silent.ip(),
                        GONE / 1000,
                        silent.port()
                    );
                }
            }
        }
        let (now, queue) = (clock::now(), mem::take(&mut *lock(&mates.queue)));
        // Those that had to make room are counted too, so that the others notice that they do not come.
        (0..queue.lost).for_each(|_| _ = cluster.purge());
        let mut tell_all = |message: Message| {
            pending.add(message.clone(), others.iter().map(|(other, _)| *other).collect(), now, REPEATED);
            messages.push(message);
        };
        for Purge { store, key, is_beginning } in queue.purges {
            tell_all(Message::Purge { number: cluster.purge(), store, key, is_beginning });
        }
        for (answer, open) in queue.proofs {
            let number = cluster.number();
            tell_all(Message::Proof { number, answer });
            proofs.push((number, open));
        }
        if let Some(socket) = &socket {
            // Counts that get lost are not sent again. The next tick brings newer ones.
            messages.iter().for_each(|message| send(socket, &mut cluster, message, &others));
            for (other, _) in asked.iter().filter(|(_, since)| (tick - since).is_multiple_of(ALIVE)) {
                let other: Vec<_> = others.iter().filter(|(number, _)| number == other).copied().collect();
                send(socket, &mut cluster, &Message::Ask, &other);
            }
            asked.retain(|(_, since)| tick - since < (ASKED - 1) * ALIVE);
            for (to, key) in answers.drain(..answers.len().min(TOLD_AT_ONCE)) {
                // It has no number of its own, because the other servers would miss it.
                send(socket, &mut cluster, &Message::Purge { number: 0, store: signed_out, key, is_beginning: false }, &[to]);
            }
            for due in pending.due(now) {
                match due {
                    Due::Again { message, to } => {
                        let silent: Vec<_> = others.iter().filter(|(other, _)| to.contains(other)).copied().collect();
                        send(socket, &mut cluster, &message, &silent);
                    }
                    // Who is not there empties its caches when it is back, and the log has named it already.
                    Due::GivenUp { message: Message::Purge { .. }, silent } => {
                        let (heard, now_ms) = (lock(&mates.heard), clock::since_1970());
                        let there = others.iter().filter(|(other, _)| silent.contains(other) && heard.is_here(*other, now_ms));
                        let there: Vec<_> = there.map(|(_, address)| address.ip()).collect();
                        if !there.is_empty() {
                            given_up += 1;
                            lacking.extend(there);
                            mates.lost.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Due::GivenUp { .. } => {}
                }
            }
        }
        if given_up > 0 && now >= given_up_quiet {
            let servers = lacking.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
            say::warning!(
                "Messages about purges that {servers} did not confirm within {} seconds: {given_up}. The server is heard, so the network may lose large \
                 packets. Check that UDP packets of {PACKET} bytes reach its port {}. It empties its caches by itself, but not with version \
                 1.0.0: then run \"jetgate purge '*'\".",
                REPEATED / 1000,
                address.port()
            );
            (given_up, given_up_quiet) = (0, now + QUIET);
            lacking.clear();
        }
        // Nobody waits for a server that is not there.
        let (heard, now_ms) = (lock(&mates.heard), clock::since_1970());
        proofs.retain(|(number, _)| pending.silent(*number).iter().any(|other| heard.silence(*other, now_ms) <= HERE));
        drop(heard);
        let newly_lost = queue.lost + pending.shorten(MOST_WAITING);
        mates.lost.fetch_add(newly_lost as u64, Ordering::Relaxed);
        lost += newly_lost;
        if lost > 0 && now >= quiet_until {
            say::warning!(
                "{lost} messages about purges have not reached every server of the cluster, because more than {MOST_WAITING} were waiting. \
                 \"jetgate purge '*'\" empties the caches of all servers."
            );
            (lost, quiet_until) = (0, now + QUIET);
        }
        if is_over.load(Ordering::Relaxed) {
            let (has_all, last_tick) =
                (others.iter().filter(|(other, _)| !pending.waits_for(*other)), last_tick.get_or_insert(tick + FAREWELL));
            let has_all: Vec<_> = has_all.copied().collect();
            if has_all.len() == others.len() || tick >= *last_tick || socket.is_none() {
                let purges = cluster.purges();
                let told = Message::Told { purges, open: pending.open(purges), ends: true };
                // Version 1.0.0 understands only the second one.
                return socket.iter().for_each(|socket| {
                    send(socket, &mut cluster, &told, &others);
                    send(socket, &mut cluster, &Message::Bye, &has_all);
                });
            }
        }
    }
}

fn send(socket: &UdpSocket, cluster: &mut Cluster, message: &Message, to: &[(u32, SocketAddr)]) {
    for datagram in cluster.seal(message, clock::since_1970()).unwrap_or_default() {
        to.iter().for_each(|(_, to)| _ = socket.send_to(&datagram, to));
    }
}

fn told(number: u64, counter: &Counter) -> Option<Message> {
    let mut keys = Vec::new();
    counter.drain(&mut keys);
    (!keys.is_empty()).then_some(Message::Used { counter: number, keys })
}

/// Takes what these servers send until the next tick. What comes from another address is thrown away before anybody looks into it, and it does
/// not use up what may be read, so that a stranger cannot silence the servers.
fn hear(socket: &UdpSocket, next: Instant, others: &[(u32, SocketAddr)], refused: &AtomicU64, mut take: impl FnMut(&[u8])) {
    let left = || next.saturating_duration_since(Instant::now());
    // One byte more than the longest good one has, so that a longer one is not cut down to it.
    let mut datagram = [0; LONGEST + 1];
    let mut count = 0;
    while count < MOST_HEARD {
        let left = left();
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match socket.recv_from(&mut datagram) {
            Ok((length, from)) if others.iter().any(|(_, address)| address.ip() == from.ip().to_canonical()) => {
                count += 1;
                take(&datagram[..length]);
            }
            Ok(_) => _ = refused.fetch_add(1, Ordering::Relaxed),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    thread::sleep(left());
}

/// The stores, and the counters that all servers share. Those of connections are not among them.
fn shared(live: &Live, secret: &Secret) -> Shared {
    let lines = &live.config.counters;
    let all = numbers(lines, secret).into_iter().zip(&live.counters).zip(lines);
    let counters = all.filter(|(_, line)| line.rate.is_some()).map(|((number, counter), _)| (number, counter.clone())).collect();
    let names = live.config.caches.iter().map(|line| secret.hash_of(line.name.as_bytes()));
    Shared { counters, stores: names.zip(live.stores.iter().cloned()).collect(), answers: live.ports.answers.clone() }
}

/// What each counter is called between the servers. The line where it stands is no part of that, because their files may differ.
fn numbers(counters: &[model::Counter], secret: &Secret) -> Vec<u64> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let number = |counter: &model::Counter| {
        let name = if counter.name.starts_with("line ") { "" } else { &counter.name };
        let about = format!("{name}\n{}\n{:?}", counter.rate.map_or(0, Rate::rounded), counter.key);
        let place = seen.entry(about.clone()).and_modify(|place| *place += 1).or_default();
        secret.hash_of(format!("{about}\n{place}").as_bytes())
    };
    counters.iter().map(number).collect()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::{env, fs, os::unix::fs::PermissionsExt, process, sync::atomic::AtomicU32};

    use config::value::{Piece, Text};

    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef\n";

    fn mates(members: &[&str], key: &str, mode: u32) -> Result<Arc<Mates>, String> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("jetgate-mates-{}-{}", process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        let path = env::temp_dir().join(name);
        fs::write(&path, key).unwrap();
        fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let members = members.iter().map(|ip| ip.parse().unwrap()).collect();
        let line = model::Cluster { at: At::default(), members, key: path.clone(), port };
        let mates = Mates::new(&line, Path::new("/"), &|_| "line 1".into(), None);
        fs::remove_file(path).unwrap();
        if let Ok(mates) = &mates {
            let gone = Mates::new(&line, Path::new("/"), &|_| "line 1".into(), Some(mates)).err().unwrap();
            assert!(gone.contains("cannot be read") && gone.contains("jetgate cluster-key"), "{gone}");
        }
        mates
    }

    fn why<T>(result: Result<T, String>) -> String {
        result.err().unwrap()
    }

    #[test]
    fn wants_a_key_that_nobody_else_can_read() {
        let two = ["10.0.0.1", "10.0.0.2"];
        assert_eq!(mates(&two, KEY, 0o640).ok().unwrap().key.len(), 32, "the end of the line is not a part of it");
        assert!(why(mates(&two, KEY, 0o644)).contains("chmod 600 /"));
        assert!(why(mates(&two, &KEY[1..], 0o600)).contains("shorter than 32"));
    }

    #[test]
    fn gives_every_server_a_number() {
        let numbers = |members: &[&str]| Ok::<_, String>(mates(members, KEY, 0o600)?.members.iter().map(|(number, _)| *number).collect());
        let six: Vec<u32> = numbers(&["2001:db8::1", "2001:db8::2"]).unwrap();
        assert_eq!(numbers(&["10.0.0.1", "10.0.0.2"]), Ok(vec![0x0a00_0001, 0x0a00_0002]));
        assert_eq!(numbers(&["2001:db8::2", "2001:db8::1"]), Ok(vec![six[1], six[0]]), "each server gets to the same ones");
        assert!(why(numbers(&["10.0.0.1", "::ffff:10.0.0.1"])).contains("cannot tell 10.0.0.1 and 10.0.0.1 apart"));
        assert!(why(numbers(&["10.0.0.1", "2001:db8::1"])).contains("only IPv4 or only IPv6"));
    }

    #[test]
    fn finds_itself() {
        let own = |members: &[&str], listening: &str| {
            let mates = mates(members, KEY, 0o600)?;
            mates.find(&[listening.parse().unwrap()])?;
            Ok::<_, String>(mates.members[mates.own.get().copied().unwrap()].1.ip().to_string())
        };
        assert_eq!(own(&["192.0.2.1", "127.0.0.1"], "0.0.0.0"), Ok("127.0.0.1".into()));
        assert!(why(own(&["192.0.2.1", "192.0.2.2"], "0.0.0.0")).contains("none of the addresses 192.0.2.1, 192.0.2.2"));
        assert!(why(own(&["127.0.0.1", "127.0.0.2"], "0.0.0.0")).contains("more than one address of the cluster: 127.0.0.1, 127.0.0.2"));
        assert_eq!(own(&["127.0.0.1", "127.0.0.2"], "127.0.0.2"), Ok("127.0.0.2".into()), "the other one shares the machine");
        let mates = mates(&["127.0.0.1", "192.0.2.1"], KEY, 0o600).ok().unwrap();
        // If this fails, somebody else has the port, which is the same.
        let _before = UdpSocket::bind(mates.members[0].1);
        assert_eq!(mates.find(&[]), Ok(()), "the process before still has the port");
    }

    #[test]
    fn the_first_contact_counts_the_time_a_saved_page_waited_for_a_restart() {
        let start = 1_000_000;
        let mut heard = Heard::since(start);
        assert!(!heard.can_restore(start - 61_000, start));
        assert!(heard.can_restore(start - 55_000, start));
        assert_eq!(heard.silence(1, start + 15_000), 15_000);
        assert_eq!(heard.note(1, start + 5_000), None);
        assert_eq!(heard.note(2, start + 15_000), Some(70_000));
        assert_eq!(heard.note(1, start + 16_000), None);
        assert_eq!(heard.note(2, start + 16_000), None);
    }

    #[test]
    fn notices_who_was_silent_for_too_long() {
        let start = 1_000_000;
        let mut heard = Heard::since(start);
        assert_eq!(heard.note(1, start + 60_000), None, "nobody has missed anything in the first minute");
        assert_eq!(heard.note(2, start + 75_000), Some(75_000));
        assert_eq!(heard.note(2, start + 75_001), None, "once for each return");
        assert_eq!(heard.note(1, start + 100_000), None);
        assert_eq!(heard.note(2, start + 135_002), Some(60_001));
        assert_eq!(heard.note(1, start), Some(100_000), "the clock was put back");
        assert!(heard.has_missed(3, start), "it was never heard");
        assert_eq!([2_500, 2_501].map(|later| heard.has_missed(1, start + later)), [false, true]);
    }

    #[test]
    fn names_a_silent_server_once() {
        let start = 1_000_000;
        let mut heard = Heard::since(start);
        assert!(!heard.is_here(1, start), "it has not said anything yet");
        assert!(!heard.is_newly_gone(1, start + 10_000) && heard.is_newly_gone(1, start + 10_001));
        assert!(!heard.is_newly_gone(1, start + 11_000), "the log has it already");
        assert_eq!(heard.note(1, start + 20_000), Some(20_000));
        assert!(heard.is_here(1, start + 25_000) && !heard.is_here(1, start + 25_001));
        assert_eq!(heard.note(1, start + 26_000), None, "nobody has named this silence");
        assert!(heard.is_newly_gone(1, start + 36_001), "and the next one is named again");
        heard.note(1, start + 40_000);
        heard.left.insert(1);
        assert!(!heard.is_newly_gone(1, start + 90_000), "it has said that it ends");
        assert_eq!(heard.note(1, start + 900_000), None, "and nothing was lost meanwhile");
        assert_eq!(heard.note(1, start + 961_000), Some(61_000));
    }

    #[test]
    fn the_oldest_purges_make_room() {
        let mates = mates(&["10.0.0.1", "10.0.0.2"], KEY, 0o600).ok().unwrap();
        (0..=MOST_WAITING as u64).for_each(|store| mates.tell(store, b"a", false));
        mates.tell(5, &[b'a'; LONGEST_KEY + 1], false);
        let queue = mem::take(&mut *lock(&mates.queue));
        assert_eq!((queue.purges.len(), queue.lost, queue.purges[0].store), (MOST_WAITING, 2, 2));
        let last = queue.purges.back().unwrap();
        assert_eq!((last.key.len(), last.is_beginning), (LONGEST_KEY, true), "all that begin like a key that is too long");
    }

    #[test]
    fn calls_a_counter_the_same_wherever_it_stands() {
        let secret = mates(&["10.0.0.1", "10.0.0.2"], KEY, 0o600).ok().unwrap().secret;
        let counter = |name: &str, key: &str, rate| {
            let key = Text(vec![Piece::Fixed(key.into())]);
            model::Counter { name: name.into(), key, rate: Rate::new(rate, 1), burst: 1 }
        };
        let all =
            numbers(&[counter("line 3", "a", 1), counter("line 4", "b", 1), counter("line 5", "a", 1), counter("own", "a", 1)], &secret);
        let moved =
            numbers(&[counter("own", "a", 1), counter("line 7", "a", 1), counter("line 9", "a", 1), counter("line 11", "b", 1)], &secret);
        assert_eq!(moved, [all[3], all[0], all[2], all[1]]);
        assert!((0..4).all(|one| (0..one).all(|other| all[one] != all[other])));
        assert_ne!(numbers(&[counter("line 3", "a", 2)], &secret)[0], all[0]);
    }
}
