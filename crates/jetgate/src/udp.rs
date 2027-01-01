//! UDP services. Each client, which is an address with its port, has a session with one server of the application: what it sends goes
//! there, and what comes back goes to the client.
use crate::{
    application::{Busy, Member, Tried},
    buffers::Kind,
    clock,
    datagram::{self, Batch},
    doors::{advice, is_unknown, patiently},
    exchange::fault::{Fault, said},
    faults,
    http3::recover,
    learned::network,
    net,
    numbers::{Ended, Reason, Sending},
    route::says,
    runtime::{Ask, Keep, here, received, sleep},
    say,
    server::{Counted, count as count_client, is_ending, is_leaving},
    setup::{Live, Setup},
    tcp::{Line, complain, key_of, turn},
};
use config::model::{Config, Stream};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    fs,
    future::poll_fn,
    io, mem,
    net::{IpAddr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    pin::pin,
    rc::Rc,
    sync::{Arc, PoisonError, Weak, atomic::AtomicU64},
    task::Poll,
    time::{Duration, Instant},
};

/// So many sessions have a place in each worker, if the machine has enough ports for them.
const MOST: usize = 16 * 1024;
/// If all places are taken, whoever has more than this part of them gives some back first.
const SHARE: usize = 8;
/// This part of the places becomes free at once, because it takes time to look at all.
const ROOM: usize = 16;
/// The time that sessions get to close their sockets, if others need the ports.
const GIVEN: Duration = Duration::from_millis(20);
/// So long, in milliseconds, nobody gets the port of a session whose server may still answer. What comes too late would reach them.
const REST: u64 = 30_000;
/// So many addresses that are refused get a line in the log each minute. A datagram costs its sender nothing, and a full disk stops everybody.
const REFUSED: usize = 1024;
/// What a client sends is kept for another server until one has answered, but only for so many milliseconds, so much of it, and so much for
/// all clients of a worker.
const KEPT: u64 = 1000;
const KEPT_SIZE: usize = 64 * 1024;
const KEPT_IN_ALL: usize = 16 * 1024 * 1024;
/// The time between two looks at the sessions, in milliseconds.
const LOOK: std::ops::RangeInclusive<u64> = 50..=1000;

/// The sockets of a port, one for each worker. While it is open, their number stays the same, because the kernel finds the worker of a
/// client by it.
#[derive(Clone)]
pub struct Opened {
    pub address: SocketAddr,
    pub sockets: Vec<Arc<OwnedFd>>,
}

/// All ports of a configuration. Those that are open already stay as they are.
pub fn open(config: &Config, before: &[Opened], workers: usize) -> Result<Vec<Opened>, String> {
    let open = |address: SocketAddr| {
        if let Some(known) = before.iter().find(|known| known.address == address && !known.sockets.is_empty()) {
            return Ok(known.clone());
        }
        match patiently(|| net::plain_datagrams(address, workers)) {
            Ok(sockets) => Ok(Opened { address, sockets: sockets.into_iter().map(Arc::new).collect() }),
            // Many machines have no IPv6, and nobody has asked for it.
            Err(e) if address.ip().is_unspecified() && address.is_ipv6() && is_unknown(&e) => Ok(Opened { address, sockets: Vec::new() }),
            Err(e) => Err(format!("cannot listen on udp://{address}: {e}\n{}", advice(&e, address.port()))),
        }
    };
    config.datagrams.iter().map(|port| open(port.address)).collect()
}

/// The addresses at which the ports of a configuration are open.
pub fn addresses(live: &Live) -> Vec<SocketAddr> {
    let sockets = live.datagrams.lock().unwrap_or_else(PoisonError::into_inner);
    let open = live.config.datagrams.iter().zip(&*sockets).filter(|(_, sockets)| !sockets.is_empty());
    open.map(|(port, _)| port.address).collect()
}

/// What a worker knows about a port.
struct Port {
    address: SocketAddr,
    socket: Arc<OwnedFd>,
    /// The configuration for new sessions, and the number of the site in it.
    site: RefCell<(Rc<Setup>, usize)>,
    /// Whether somebody reads here. While the next server does it, the sessions of this one only send their answers from here.
    is_read: Cell<bool>,
    is_over: Cell<bool>,
    task: Cell<u32>,
}

/// A client may ask several of our addresses, and each of them answers for itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    port: RawFd,
    client: SocketAddr,
    to: Option<IpAddr>,
}

/// Datagrams, each with the size of the pieces in it.
#[derive(Default)]
struct Kept {
    datagrams: Vec<(Vec<u8>, usize)>,
    size: usize,
}

impl Kept {
    /// Returns false if there is no room for it.
    fn add(&mut self, batch: &Batch) -> bool {
        let (size, all) = (self.size + batch.bytes.len(), KEPT_NOW.get() + batch.bytes.len());
        let has_room = (size <= KEPT_SIZE || self.datagrams.is_empty()) && all <= KEPT_IN_ALL;
        if has_room {
            self.datagrams.push((batch.bytes.to_vec(), batch.segment));
            self.size = size;
            KEPT_NOW.set(all);
        }
        has_room
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        KEPT_NOW.set(KEPT_NOW.get() - self.size);
    }
}

struct Session {
    key: Key,
    port: Rc<Port>,
    setup: Rc<Setup>,
    stream: usize,
    since: u64,
    last: Cell<u64>,
    /// How many answers are still to come, if that is known.
    awaited: Cell<u64>,
    /// Bytes that went there, and that came back.
    moved: [Cell<u64>; 2],
    /// The way to the server, once there is one.
    link: RefCell<Option<Rc<OwnedFd>>>,
    /// What the next server would get. None once a server has proved to be there.
    kept: RefCell<Option<Kept>>,
    /// The server is gone.
    is_lost: Cell<bool>,
    /// The client has gone on after an answer. Whoever invents an address does not see the answer.
    is_known: Cell<bool>,
    /// Another one needs its port, at once.
    gives_way: Cell<bool>,
    ended: Cell<Option<Ended>>,
    task: Cell<u32>,
    _counted: Option<Counted>,
}

#[derive(Default)]
struct Sessions {
    all: HashMap<Key, Rc<Session>>,
    /// The ports of sessions that are over while their servers may still answer, each with the time when it becomes free.
    resting: VecDeque<(u64, Rc<OwnedFd>)>,
    /// How many ports this worker may have.
    places: usize,
    /// When the machine had no port left. Until the time that is given is over, those that give way are still closing theirs.
    lacked: u64,
    /// When there was no more room for what is kept.
    forgot: u64,
    /// Who was refused in this minute.
    refused: (u64, HashSet<IpAddr>),
    is_looked_after: bool,
}

thread_local! {
    static PORTS: RefCell<Vec<Rc<Port>>> = const { RefCell::new(Vec::new()) };
    static SESSIONS: RefCell<Sessions> = RefCell::default();
    /// How many bytes are kept for all clients.
    static KEPT_NOW: Cell<usize> = const { Cell::new(0) };
}

/// How many sessions a worker may have. Each needs a port of its own to the server, and the machine has few. A quarter is left for all others,
/// such as whoever looks up a name.
fn places(workers: usize) -> usize {
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let mut ends = range.split_whitespace().filter_map(|end| end.parse::<usize>().ok());
    let ports = ends.next().zip(ends.next()).map_or(28_232, |(first, last)| (last + 1).saturating_sub(first));
    (ports * 3 / 4 / workers.max(1)).clamp(1, MOST)
}

/// From now on, this worker reads at the ports of this configuration, and at no others. Sessions go on with the one they began with.
pub fn follow(setup: &Rc<Setup>, number: usize, workers: usize) {
    SESSIONS.with_borrow_mut(|sessions| sessions.places = places(workers));
    let sockets = setup.live.datagrams.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let mut now = Vec::new();
    PORTS.with_borrow_mut(|ports| {
        for (port, sockets) in setup.config().datagrams.iter().zip(&sockets) {
            for socket in sockets.iter().skip(number).step_by(workers).filter_map(Weak::upgrade) {
                let site = (setup.clone(), port.stream);
                let known = ports.iter().find(|known| Arc::ptr_eq(&known.socket, &socket)).cloned();
                let port = known.unwrap_or_else(|| {
                    let (address, site, is_read) = (port.address, site.clone().into(), Cell::default());
                    Rc::new(Port { address, socket, site, is_read, is_over: Cell::default(), task: Cell::default() })
                });
                *port.site.borrow_mut() = site;
                now.push(port);
            }
        }
        for port in ports.iter().filter(|port| !now.iter().any(|now| Rc::ptr_eq(now, port))) {
            port.is_over.set(true);
            SESSIONS.with_borrow_mut(|sessions| sessions.close(port.socket.as_raw_fd()));
            here().wake(port.task.get());
        }
        *ports = now;
        for port in ports.iter().filter(|port| !is_leaving() && !port.is_read.get()) {
            if let Err(e) = here().make_buffers(Kind::Wide) {
                say::error!("cannot read at udp://{}: {e}", port.address);
                continue;
            }
            port.is_read.set(true);
            let own = port.clone();
            port.task.set(here().spawn(faults::ever(move || receive(own.clone()))));
        }
    });
}

/// Takes in what clients send, until the port closes or the next server does it.
async fn receive(port: Rc<Port>) {
    let is_over = || port.is_over.get() || is_leaving();
    while !is_over() {
        let asked = here().ask(Ask::Datagrams(port.socket.as_raw_fd(), datagram::shape()), Keep::Nothing);
        let error = loop {
            let (result, flags) = poll_fn(|_| {
                if is_over() {
                    asked.stop();
                }
                asked.next().map_or(Poll::Pending, Poll::Ready)
            })
            .await;
            let buffer = received(result, flags);
            // What the kernel has given out already is nowhere else, so nobody but this server can answer it.
            if let Some(batch) = datagram::read(&buffer).filter(|_| !port.is_over.get()) {
                faults::only(|| port.take(&batch));
            }
            if asked.is_over() {
                break -result.min(0);
            }
        };
        recover(error).await;
    }
    port.is_read.set(false);
}

impl Port {
    fn take(self: &Rc<Self>, batch: &Batch) {
        let own = (batch.to.unwrap_or(self.address.ip()), self.address.port());
        // Nobody can be answered at port 0, and with somebody who claims to be this port, jetgate would talk to itself for ever.
        if batch.from.port() == 0 || (batch.from.ip(), batch.from.port()) == own {
            return;
        }
        let key = Key { port: self.socket.as_raw_fd(), client: batch.from, to: batch.to };
        let known = SESSIONS.with_borrow(|sessions| sessions.all.get(&key).cloned());
        if let Some(session) = known {
            if session.is_silent() {
                // The timer is late.
                session.end(Ended::Idle);
            } else if session.pass(batch) {
                return;
            }
        }
        let (setup, stream) = self.site.borrow().clone();
        match says(&setup.config().streams[stream].access, key.client.ip().to_canonical()) {
            Some(false) => refuse(&setup, stream, batch),
            _ => Session::begin(self, key, (setup, stream), batch),
        }
    }
}

/// Whoever is not allowed in gets no session, so nobody has to make room for them.
fn refuse(setup: &Rc<Setup>, number: usize, batch: &Batch) {
    let (client, since, moved) = (batch.from.ip().to_canonical(), here().now(), [batch.bytes.len() as u64, 0]);
    if let Some(counting) = Sending::begin(setup, &setup.config().streams[number]) {
        counting.end(Ended::Denied);
    }
    if SESSIONS.with_borrow_mut(|sessions| sessions.is_news(client, since / 60_000)) {
        Line { client, name: None, busy: None, moved, since, ended: Ended::Denied }.write(setup, number);
    }
}

/// How many datagrams the kernel has put together.
fn count(batch: &Batch) -> u64 {
    batch.bytes.len().div_ceil(batch.segment.max(1)).max(1) as u64
}

/// Whether an error says that nobody is there. The others are about one datagram, such as one that is too long for a network.
fn is_gone(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENOPROTOOPT | libc::EHOSTDOWN))
}

/// Whether this machine has no more sockets or ports to give, for which the server can do nothing.
fn is_lack(error: &io::Error) -> bool {
    let code = error.raw_os_error();
    matches!(code, Some(libc::EMFILE | libc::ENFILE | libc::EAGAIN | libc::ENOBUFS | libc::ENOMEM))
}

impl Session {
    fn begin(port: &Rc<Port>, key: Key, (setup, stream): (Rc<Setup>, usize), batch: &Batch) {
        let now = here().now();
        let session = Rc::new(Self {
            key,
            port: port.clone(),
            setup,
            stream,
            since: now,
            last: Cell::new(now),
            awaited: Cell::default(),
            moved: Default::default(),
            link: RefCell::default(),
            kept: RefCell::new(Some(Kept::default())),
            is_lost: Cell::default(),
            is_known: Cell::default(),
            gives_way: Cell::default(),
            ended: Cell::default(),
            task: Cell::default(),
            _counted: count_client(),
        });
        if !session.keep(batch) {
            SESSIONS.with_borrow_mut(Sessions::forget);
            // If all others still wait for a server as well, it gets lost, as in every network.
            if !session.keep(batch) {
                return;
            }
        }
        session.has_passed(batch);
        SESSIONS.with_borrow_mut(|sessions| sessions.add(session.clone()));
        session.task.set(here().spawn(serve(session.clone())));
    }

    fn network(&self) -> IpAddr {
        network(self.key.client.ip())
    }

    fn about(&self) -> &Stream {
        &self.setup.config().streams[self.stream]
    }

    /// The answers to each datagram, if their number is known.
    fn answers(&self) -> Option<u64> {
        self.about().udp.as_ref()?.answers.map(u64::from)
    }

    fn count(&self, way: usize, length: usize) {
        self.last.set(here().now());
        self.moved[way].set(self.moved[way].get() + length as u64);
        if let Some(numbers) = self.setup.stream_numbers(self.about()) {
            numbers.borrow_mut().moved(way, length as u64);
        }
    }

    /// Whether nothing has moved for so long that it is over.
    fn is_silent(&self) -> bool {
        here().now().saturating_sub(self.last.get()) >= self.about().idle.as_millis() as u64
    }

    fn end(&self, ended: Ended) {
        self.ended.set(Some(ended));
        here().wake(self.task.get());
    }

    /// How it has ended. When the server ends, only answers that are known to come are still waited for.
    fn has_ended(&self) -> Option<Ended> {
        self.ended.get().or_else(|| (is_ending() && self.awaited.get() == 0).then_some(Ended::Idle))
    }

    /// Keeps it for a server that does not have it yet. Returns false if there is no room, or if a server has proved to be there.
    fn keep(&self, batch: &Batch) -> bool {
        self.kept.borrow_mut().as_mut().is_some_and(|kept| kept.add(batch))
    }

    /// Sends on what the client says. Returns false if the server is gone, and this session cannot find another one.
    fn pass(&self, batch: &Batch) -> bool {
        self.is_known.set(self.is_known.get() || self.moved[1].get() > 0);
        let is_kept = self.keep(batch);
        let sent = self.link.borrow().as_ref().map(|link| datagram::send(link, None, None, batch.bytes, batch.segment));
        if matches!(&sent, Some(Err(e)) if is_gone(e)) {
            self.is_lost.set(true);
            here().wake(self.task.get());
            if self.kept.borrow().is_none() {
                return false;
            }
        }
        // What finds neither room nor a way gets lost, as in every network, and nobody will answer it.
        if is_kept || matches!(sent, Some(Ok(()))) {
            self.has_passed(batch);
        }
        true
    }

    /// Notes what goes to the server, and that it may answer.
    fn has_passed(&self, batch: &Batch) {
        self.count(0, batch.bytes.len());
        self.awaited.set(self.awaited.get() + self.answers().unwrap_or(0) * count(batch));
    }

    /// Gives an answer to the client, from the address that it has asked.
    fn answer(&self, batch: &Batch) {
        // It gets lost if there is no room for it, as in every network.
        let _ = datagram::send(&*self.port.socket, Some(self.key.client), self.key.to, batch.bytes, batch.segment);
        self.count(1, batch.bytes.len());
        self.awaited.set(self.awaited.get().saturating_sub(count(batch)));
    }

    /// Whether the server may still send something, which is for nobody else.
    fn may_be_answered(&self) -> bool {
        self.answers().is_none() || self.awaited.get() > 0
    }

    /// Opens a way to a server, if it has that many addresses. If the machine has no port left for it, others make room.
    async fn open(&self, member: &Member, place: usize) -> Option<io::Result<OwnedFd>> {
        let from = self.about().app_from;
        let link = member.link(place, from)?;
        if !link.as_ref().is_err_and(is_lack) || !SESSIONS.with_borrow_mut(Sessions::make_ports) {
            return Some(link);
        }
        sleep(GIVEN).await;
        member.link(place, from)
    }

    /// Finds a server, and passes on what it says until the session is over. The way there is still open then.
    async fn go_on(&self, busy: &mut Option<Busy>) -> Ended {
        let (stream, client) = (self.about(), self.key.client.ip().to_canonical());
        let group = &self.setup.groups[stream.app];
        let key = key_of(group, client);
        let mut tried = Tried::default();
        for _ in 0..group.members().len() {
            let Some((number, chosen)) = turn(group, stream, &key, &tried).await else { break };
            let busy = busy.insert(chosen);
            let member = &busy.0;
            // A name may have several addresses.
            for place in 0.. {
                let Some(link) = self.open(member, place).await else { break };
                let error = match link {
                    Ok(link) => {
                        let link = Rc::new(link);
                        self.is_lost.set(false);
                        *self.link.borrow_mut() = Some(link.clone());
                        self.send_kept(&link);
                        let heard = pin!(async { Ok(self.hear(&link, member).await) });
                        let ended = busy.unless_over(heard).await.unwrap_or_default();
                        if let Some(ended) = ended {
                            // A question without an answer says nothing about a server that answers others.
                            if self.awaited.get() > 0 && self.is_silent() && member.health.is_silent_since(self.since) {
                                let why = format!("no answer within {}. Is this machine there?", said(stream.idle));
                                member.count_failure(Reason::Timeout, false);
                                member.has_failed(|| why.clone());
                                complain(stream, &member.name, &why);
                            }
                            return ended;
                        }
                        self.link.take();
                        io::Error::from_raw_os_error(libc::ECONNREFUSED)
                    }
                    Err(e) => e,
                };
                let fault = Fault::away(&error, stream.connect);
                if is_lack(&error) {
                    complain(stream, &member.name, &format!("this machine has no port or no file left for one more client ({error})"));
                } else {
                    // Without an address of its kind on this machine, the server can do nothing for it either.
                    if error.raw_os_error() != Some(libc::EADDRNOTAVAIL) {
                        member.count_failure(Reason::Unreachable, false);
                        member.has_failed(|| fault.why().to_owned());
                    }
                    complain(stream, &member.name, fault.why());
                }
                if self.kept.borrow().is_none() {
                    return Ended::ApplicationLost;
                }
                if let Some(ended) = self.has_ended() {
                    return ended;
                }
            }
            tried.insert(number);
        }
        Ended::Unreachable
    }

    fn send_kept(&self, link: &Rc<OwnedFd>) {
        for (bytes, segment) in self.kept.borrow().iter().flat_map(|kept| &kept.datagrams) {
            if datagram::send(link, None, None, bytes, *segment).is_err_and(|e| is_gone(&e)) {
                self.is_lost.set(true);
                return;
            }
        }
    }

    /// Passes on what the server says. None says that it is gone.
    async fn hear(&self, link: &Rc<OwnedFd>, member: &Member) -> Option<Ended> {
        let since = Instant::now();
        let mut is_first = true;
        loop {
            let asked = here().ask(Ask::Datagrams(link.as_raw_fd(), datagram::shape()), Keep::Link(link.clone()));
            let error = loop {
                let next = poll_fn(|_| match asked.next() {
                    Some(next) => Poll::Ready(Some(next)),
                    None if self.has_ended().is_some() || self.is_lost.get() => Poll::Ready(None),
                    None => Poll::Pending,
                });
                let Some((result, flags)) = next.await else { return self.has_ended() };
                let buffer = received(result, flags);
                if let Some(batch) = datagram::read(&buffer) {
                    // The reply can arrive before the next round that closes silent sessions.
                    if self.is_silent() {
                        return Some(Ended::Idle);
                    }
                    if mem::replace(&mut is_first, false) {
                        self.kept.take();
                        member.health.has_spoken(here().now());
                        member.took(200, since.elapsed());
                    }
                    self.answer(&batch);
                    if self.answers().is_some_and(|answers| answers > 0) && self.awaited.get() == 0 {
                        return Some(Ended::Application);
                    }
                }
                if asked.is_over() {
                    break -result.min(0);
                }
            };
            if is_gone(&io::Error::from_raw_os_error(error)) {
                return None;
            }
            recover(error).await;
        }
    }
}

/// Looks after one session until it is over, and writes down how it went.
async fn serve(session: Rc<Session>) {
    let counting = Sending::begin(&session.setup, session.about());
    let mut busy = None;
    let ended = session.go_on(&mut busy).await;
    session.ended.set(Some(ended));
    SESSIONS.with_borrow_mut(|sessions| sessions.leave(&session));
    counting.iter().for_each(|counting| counting.end(ended));
    let moved = [session.moved[0].get(), session.moved[1].get()];
    let client = session.key.client.ip().to_canonical();
    Line { client, name: None, busy: busy.as_ref(), moved, since: session.since, ended }.write(&session.setup, session.stream);
}

impl Sessions {
    fn add(&mut self, session: Rc<Session>) {
        if self.all.len() + self.resting.len() >= self.places {
            self.make_room(false);
        }
        self.all.insert(session.key, session);
        self.look_after();
    }

    fn look_after(&mut self) {
        if !mem::replace(&mut self.is_looked_after, true) {
            here().spawn(faults::ever(look_after));
        }
    }

    /// Makes room for what a new client sends. What a server got already is only kept for the case that it is away.
    fn forget(&mut self) {
        let now = here().now();
        // To look at all takes time, and those who wait for a server are the same as a moment ago.
        if now >= self.forgot + GIVEN.as_millis() as u64 {
            self.forgot = now;
            let is_sent = |session: &&Rc<Session>| session.link.borrow().is_some() && !session.is_lost.get();
            self.all.values().filter(is_sent).for_each(|session| _ = session.kept.take());
        }
    }

    /// Whether some ports become free, now that others on this machine have taken the last one.
    fn make_ports(&mut self) -> bool {
        let now = here().now();
        if now < self.lacked + GIVEN.as_millis() as u64 {
            return true;
        }
        self.lacked = now;
        self.make_room(true)
    }

    /// Takes some ports from those who need them the least, so that neither one stranger with many ports nor many invented addresses push
    /// out everybody else. If one network has far more sessions than others, they are taken from it. Of clients who have not shown yet that
    /// they get an answer at their address, all together may not have more either. With `is_open`, only ports count that are open already.
    fn make_room(&mut self, is_open: bool) -> bool {
        static LAST: AtomicU64 = AtomicU64::new(0);
        let mut networks: [HashMap<IpAddr, usize>; 2] = Default::default();
        for session in self.all.values() {
            *networks[usize::from(session.is_known.get())].entry(session.network()).or_default() += 1;
        }
        let share = self.places / SHARE;
        let greedy = |known: usize| networks[known].iter().max_by_key(|(_, count)| **count).filter(|(_, count)| **count > share);
        let who = match (greedy(0), greedy(1)) {
            (Some((network, _)), _) => (Some(*network), Some(false)),
            _ if networks[0].values().sum::<usize>() > share => (None, Some(false)),
            (_, Some((network, _))) => (Some(*network), Some(true)),
            _ => (None, None),
        };
        let count = (self.places / ROOM).max(1);
        if who == (None, None) && !self.resting.is_empty() {
            self.resting.drain(..count.min(self.resting.len()));
            return true;
        }
        let is_meant = |session: &&Rc<Session>| {
            who.0.is_none_or(|network| network == session.network())
                && who.1.is_none_or(|is_known| is_known == session.is_known.get())
                && (!is_open || session.link.borrow().is_some())
        };
        let mut meant: Vec<_> = self.all.values().filter(is_meant).cloned().collect();
        let count = count.min(meant.len());
        if count == 0 {
            return false;
        }
        meant.select_nth_unstable_by_key(count - 1, |session| session.last.get());
        for session in &meant[..count] {
            self.all.remove(&session.key);
            session.gives_way.set(true);
            session.end(Ended::Idle);
        }
        if clock::is_first_in_minute(&LAST) {
            let names = meant[0].about().names.join(", ");
            let most = who.0.map_or_else(String::new, |network| format!(", first those from the network of {network}"));
            say::warning!(
                "{names}: a worker has {} clients, and has no ports for more. New ones take the places of those that were silent for the \
                 longest time{most}. Sessions end sooner with \"timeout idle\" and \"answers\". \"sysctl net.ipv4.ip_local_port_range\" \
                 says how many ports the machine has for all",
                self.all.len() + count
            );
        }
        true
    }

    /// Whether a line in the log should say that this client is refused.
    fn is_news(&mut self, client: IpAddr, minute: u64) -> bool {
        if self.refused.0 != minute {
            self.refused = (minute, HashSet::new());
        }
        self.refused.1.len() < REFUSED && self.refused.1.insert(client)
    }

    /// A session is over. If its server may still answer, nobody else gets the port for a while.
    fn leave(&mut self, session: &Rc<Session>) {
        if self.all.get(&session.key).is_some_and(|known| Rc::ptr_eq(known, session)) {
            self.all.remove(&session.key);
        }
        let link = session.link.take().filter(|_| !session.gives_way.get() && session.may_be_answered());
        if let Some(link) = link.filter(|link| net::rest(link).is_ok()) {
            self.resting.push_back((here().now() + REST, link));
            self.look_after();
        }
    }

    /// Ends all sessions of a port.
    fn close(&mut self, port: RawFd) {
        self.all.retain(|key, session| {
            if key.port == port {
                session.end(Ended::Idle);
            }
            key.port != port
        });
    }

    /// Ends what was silent for too long. Returns when to look again, in milliseconds.
    fn look(&mut self, now: u64) -> Option<u64> {
        let mut next = *LOOK.end();
        let is_free = |(until, _): &(u64, Rc<OwnedFd>)| *until <= now;
        self.resting.drain(..self.resting.iter().take_while(|resting| is_free(resting)).count());
        self.all.retain(|_, session| {
            let silent = now.saturating_sub(session.last.get());
            let most = session.about().idle.as_millis() as u64;
            if silent >= most {
                session.end(Ended::Idle);
                return false;
            }
            if now.saturating_sub(session.since) > KEPT && session.link.borrow().is_some() && !session.is_lost.get() {
                session.kept.take();
            }
            next = next.min(most - silent);
            true
        });
        self.is_looked_after = !self.all.is_empty() || !self.resting.is_empty();
        self.is_looked_after.then(|| next.max(*LOOK.start()))
    }
}

/// The one timer for all sessions of a worker, as long as there are some.
async fn look_after() {
    let mut next = Some(*LOOK.start());
    while let Some(time) = next {
        sleep(Duration::from_millis(time)).await;
        next = SESSIONS.with_borrow_mut(|sessions| sessions.look(here().now()));
    }
}
