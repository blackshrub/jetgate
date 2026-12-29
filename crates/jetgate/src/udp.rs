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
    collections::{HashMap, VecDeque},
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

/// So many sessions have a place in each worker.
const MOST: usize = 16 * 1024;
/// What a client sends is kept for another server until one has answered, but only for so many milliseconds, and so much of it.
const KEPT: u64 = 1000;
const KEPT_SIZE: usize = 64 * 1024;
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
type Kept = Vec<(Vec<u8>, usize)>;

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
    ended: Cell<Option<Ended>>,
    task: Cell<u32>,
    _counted: Option<Counted>,
}

#[derive(Default)]
struct Sessions {
    all: HashMap<Key, Rc<Session>>,
    /// Each with the time of its last use, as it was when it got its place here. Some have ended since.
    order: VecDeque<(u64, Rc<Session>)>,
    is_looked_after: bool,
}

thread_local! {
    static PORTS: RefCell<Vec<Rc<Port>>> = const { RefCell::new(Vec::new()) };
    static SESSIONS: RefCell<Sessions> = RefCell::default();
}

/// From now on, this worker reads at the ports of this configuration, and at no others. Sessions go on with the one they began with.
pub fn follow(setup: &Rc<Setup>, number: usize, workers: usize) {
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
        Session::begin(self, key, batch);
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
    matches!(code, Some(libc::EMFILE | libc::ENFILE | libc::EAGAIN | libc::ENOBUFS | libc::ENOMEM | libc::EADDRNOTAVAIL))
}

impl Session {
    fn begin(port: &Rc<Port>, key: Key, batch: &Batch) {
        let (setup, stream) = port.site.borrow().clone();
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
            kept: RefCell::new(Some(Vec::new())),
            is_lost: Cell::default(),
            ended: Cell::default(),
            task: Cell::default(),
            _counted: count_client(),
        });
        session.pass(batch);
        SESSIONS.with_borrow_mut(|sessions| sessions.add(session.clone()));
        session.task.set(here().spawn(serve(session.clone())));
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
        Sending::of(&self.setup, self.about()).iter().for_each(|counting| counting.moved(way, length as u64));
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

    /// Sends on what the client says. Returns false if the server is gone, and this session cannot find another one.
    fn pass(&self, batch: &Batch) -> bool {
        let is_kept = self.kept.borrow_mut().as_mut().is_some_and(|kept| {
            if kept.iter().map(|(bytes, _)| bytes.len()).sum::<usize>() + batch.bytes.len() <= KEPT_SIZE || kept.is_empty() {
                kept.push((batch.bytes.to_vec(), batch.segment));
            }
            true
        });
        if let Some(link) = &*self.link.borrow()
            && datagram::send(link, None, None, batch.bytes, batch.segment).is_err_and(|e| is_gone(&e))
        {
            self.is_lost.set(true);
            here().wake(self.task.get());
            if !is_kept {
                return false;
            }
        }
        self.count(0, batch.bytes.len());
        self.awaited.set(self.awaited.get() + self.answers().unwrap_or(0) * count(batch));
        true
    }

    /// Gives an answer to the client, from the address that it has asked.
    fn answer(&self, batch: &Batch) {
        // It gets lost if there is no room for it, as in every network.
        let _ = datagram::send(&*self.port.socket, Some(self.key.client), self.key.to, batch.bytes, batch.segment);
        self.count(1, batch.bytes.len());
        self.awaited.set(self.awaited.get().saturating_sub(count(batch)));
    }

    /// Finds a server, and passes on what it says until the session is over.
    async fn go_on(&self, busy: &mut Option<Busy>) -> Ended {
        let (stream, client) = (self.about(), self.key.client.ip().to_canonical());
        if says(&stream.access, client) == Some(false) {
            return Ended::Denied;
        }
        let group = &self.setup.groups[stream.app];
        let key = key_of(group, client);
        let mut tried = Tried::default();
        for _ in 0..group.members().len() {
            let Some((number, chosen)) = turn(group, stream, &key, &tried).await else { break };
            let busy = busy.insert(chosen);
            let member = &busy.0;
            // A name may have several addresses.
            for place in 0.. {
                let Some(link) = member.link(place, stream.app_from) else { break };
                let error = match link {
                    Ok(link) => {
                        let link = Rc::new(link);
                        self.is_lost.set(false);
                        *self.link.borrow_mut() = Some(link.clone());
                        self.send_kept(&link);
                        let heard = pin!(async { Ok(self.hear(&link, member).await) });
                        let ended = busy.unless_over(heard).await.unwrap_or_default();
                        self.link.take();
                        if let Some(ended) = ended {
                            // A question without an answer says nothing about a server that answers others.
                            if self.awaited.get() > 0 && self.is_silent() && member.health.is_silent_since(self.since) {
                                let why = format!("no answer within {}. Is this machine there?", said(stream.idle));
                                member.count_failure(Reason::Timeout, false);
                                complain(stream, &member.name, &why);
                                member.has_failed(|| why);
                            }
                            return ended;
                        }
                        io::Error::from_raw_os_error(libc::ECONNREFUSED)
                    }
                    Err(e) => e,
                };
                let fault = Fault::away(&error, stream.connect);
                if !is_lack(&error) {
                    member.count_failure(Reason::Unreachable, false);
                    member.has_failed(|| fault.why().to_owned());
                }
                complain(stream, &member.name, fault.why());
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
        for (bytes, segment) in self.kept.borrow().iter().flatten() {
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
    SESSIONS.with_borrow_mut(|sessions| sessions.forget(&session));
    counting.iter().for_each(|counting| counting.end(ended));
    let moved = [session.moved[0].get(), session.moved[1].get()];
    let client = session.key.client.ip().to_canonical();
    Line { client, name: None, busy: busy.as_ref(), moved, since: session.since, ended }.write(&session.setup, session.stream);
}

impl Sessions {
    fn add(&mut self, session: Rc<Session>) {
        if self.all.len() >= MOST && !self.all.contains_key(&session.key) {
            self.make_room();
        }
        // Those that have ended leave their places from time to time.
        if self.order.len() >= 2 * MOST {
            self.order.retain(|(_, session)| session.ended.get().is_none());
        }
        self.order.push_back((session.last.get(), session.clone()));
        self.all.insert(session.key, session);
        if !mem::replace(&mut self.is_looked_after, true) {
            here().spawn(faults::ever(look_after));
        }
    }

    /// Ends the session that nobody has used for the longest time.
    fn make_room(&mut self) {
        static LAST: AtomicU64 = AtomicU64::new(0);
        while let Some((time, session)) = self.order.pop_front() {
            let last = session.last.get();
            if session.ended.get().is_some() {
                continue;
            }
            if last != time {
                self.order.push_back((last, session));
                continue;
            }
            self.forget(&session);
            session.end(Ended::Idle);
            if clock::is_first_in_minute(&LAST) {
                let names = session.about().names.join(", ");
                say::warning!(
                    "{names}: a worker has {MOST} clients at once, and no more are possible. New ones take the places of those that were silent for the longest time"
                );
            }
            return;
        }
    }

    fn forget(&mut self, session: &Rc<Session>) {
        if self.all.get(&session.key).is_some_and(|known| Rc::ptr_eq(known, session)) {
            self.all.remove(&session.key);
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
        self.order.retain(|(_, session)| session.ended.get().is_none());
    }

    /// Ends what was silent for too long. Returns when to look again, in milliseconds.
    fn look(&mut self, now: u64) -> Option<u64> {
        let mut next = *LOOK.end();
        let Self { all, order, is_looked_after } = self;
        order.retain(|(_, session)| {
            let silent = now.saturating_sub(session.last.get());
            let most = session.about().idle.as_millis() as u64;
            if session.ended.get().is_some() {
                return false;
            }
            if silent >= most {
                all.remove(&session.key);
                session.end(Ended::Idle);
                return false;
            }
            if now.saturating_sub(session.since) > KEPT && session.link.borrow().is_some() && !session.is_lost.get() {
                session.kept.take();
            }
            next = next.min(most - silent);
            true
        });
        *is_looked_after = !order.is_empty();
        is_looked_after.then(|| next.max(*LOOK.start()))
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
