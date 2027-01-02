//! The applications behind the server, and the connections to them.
pub mod check;
pub mod health;
pub mod queue;
mod sought;
pub mod sticky;
mod translate;

use crate::{
    clock, containers, faults,
    grpc::Link,
    known::Known,
    net::{self, Address},
    numbers::{OfMember, Reason},
    part::{Part, Text},
    runtime::{here, sleep},
    server,
    socket::{Either, Socket, first_of},
    told::{self, Told},
};
use aws_lc_rs::hmac;
use config::model::{self, Config, Pick, ProxyProtocol};
use health::Health;
use queue::{Front, Queue};
use sought::Sought;
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::HashMap,
    future::poll_fn,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    ops::Deref,
    os::fd::OwnedFd,
    pin::{Pin, pin},
    rc::{Rc, Weak},
    sync::{
        Arc, Condvar, LazyLock, Mutex, PoisonError, RwLock,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use sticky::Sticky;

/// The addresses that a name has at the moment.
pub type Found = Arc<Addresses>;

#[derive(Default)]
pub struct Addresses {
    current: RwLock<Answer>,
    /// Check a kept connection without taking the lock on each request.
    revision: AtomicU64,
}

#[derive(Default)]
struct Answer {
    addresses: Vec<SocketAddr>,
    from_containers: bool,
}

impl Addresses {
    fn replace(&self, addresses: Vec<SocketAddr>, from_containers: bool) {
        let mut old = self.current.write().unwrap_or_else(PoisonError::into_inner);
        // A DNS lookup may just have timed out. A container that has lost its name is gone for certain.
        if addresses.is_empty() && !old.from_containers {
            return;
        }
        old.from_containers = from_containers;
        if old.addresses != addresses {
            old.addresses = addresses;
            self.revision.fetch_add(1, Relaxed);
        }
    }
}

/// Names of applications. They are looked up again and again, so an application may move.
#[derive(Clone, Default)]
pub struct Names(Arc<RwLock<HashMap<(String, u16), Found>>>);

const LOOKED_UP_AGAIN: Duration = Duration::from_secs(10);
/// Whether to do that at once.
static AGAIN: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// PHP-FPM and its like keep a process busy with each connection, also with one that nobody uses. A request that has waited this long may
/// be waiting for such a process.
const LET_GO: Duration = Duration::from_millis(5);
/// How many milliseconds a connection may wait for the next request when there are already as many as should be kept.
const MOMENT: u64 = 1000;
/// With no more idle connections than this, the first one that is closed has all of them looked at.
const ALWAYS: usize = 64;
/// How many requests wait for each of these applications, in all workers together.
static WAITING: LazyLock<Mutex<HashMap<String, Arc<AtomicU32>>>> = LazyLock::new(Mutex::default);

impl Names {
    /// Looks up the names of this configuration that nobody has looked up yet. They stay known for as long as somebody has the result.
    pub fn add(&self, config: &Config) -> Vec<Found> {
        let members = config.groups.iter().flat_map(|group| &group.members);
        let names =
            members.filter_map(|member| if let model::Address::Name(name, port) = &member.address { Some((name, port)) } else { None });
        names.map(|(name, &port)| self.get(name, port)).collect()
    }

    /// The addresses of a name. One that is new is looked up at once.
    fn get(&self, name: &str, port: u16) -> Found {
        let key = (name.to_owned(), port);
        if let Some(found) = self.0.read().unwrap_or_else(PoisonError::into_inner).get(&key) {
            return found.clone();
        }
        let found = Found::default();
        look_up(name, port, &found);
        self.0.write().unwrap_or_else(PoisonError::into_inner).entry(key).or_insert(found).clone()
    }

    /// Looks all names up again until nobody needs them any more.
    pub fn keep_fresh(&self) {
        let names = Arc::downgrade(&self.0);
        let mut look = move || {
            loop {
                let is_new = AGAIN.0.lock().unwrap_or_else(PoisonError::into_inner);
                let waited = AGAIN.1.wait_timeout_while(is_new, LOOKED_UP_AGAIN, |is_new| !*is_new);
                *waited.unwrap_or_else(PoisonError::into_inner).0 = false;
                let Some(names) = names.upgrade() else { return };
                let all: Vec<_> = {
                    let mut names = names.write().unwrap_or_else(PoisonError::into_inner);
                    // Some are left of a configuration from before.
                    names.retain(|_, found| Arc::strong_count(found) > 1);
                    names.iter().map(|(key, found)| (key.clone(), found.clone())).collect()
                };
                all.iter().for_each(|((name, port), found)| look_up(name, *port, found));
            }
        };
        std::thread::spawn(move || faults::again(&mut look, std::thread::sleep));
    }
}

/// Has all names looked up now, because containers have other addresses.
pub fn look_again() {
    *AGAIN.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
    AGAIN.1.notify_one();
}

fn look_up(name: &str, port: u16, found: &Found) {
    let mut addresses: Vec<SocketAddr> = containers::addresses(name).into_iter().map(|address| (address, port).into()).collect();
    let from_containers = !addresses.is_empty();
    if !from_containers && let Ok(found) = (name, port).to_socket_addrs() {
        addresses.extend(found);
    }
    addresses.sort();
    addresses.dedup();
    found.replace(addresses, from_containers);
}

enum Place {
    Fixed(Address),
    Named(Found),
    /// A name that came with a request.
    Sought(Sought),
}

/// Several addresses that do the same work.
pub struct Group {
    members: Vec<Rc<Member>>,
    pick: Pick,
    /// This worker reuses the same list. Selection never waits for I/O.
    available: RefCell<Vec<usize>>,
    turn: Cell<u64>,
    /// Keep the line across reloads even when the new configuration no longer admits waiters.
    queue: Option<Arc<Queue>>,
    /// How many new requests may wait, and for how long, in this configuration.
    queue_limit: Option<(usize, Duration)>,
    /// Shared by this worker's waiting requests, even across a change of configuration.
    queue_members: OnceCell<Arc<queue::Members>>,
    /// How a visitor stays with one of them.
    sticky: Option<Sticky>,
}

/// Members that already had this request. The first 64 fit in one word.
/// Larger groups need more space only on retries that skip later members.
#[derive(Default, Clone)]
pub struct Tried {
    first: u64,
    more: Vec<u64>,
}

impl Tried {
    pub fn insert(&mut self, n: usize) {
        if n < 64 {
            self.first |= 1 << n;
        } else {
            let word = n / 64 - 1;
            if word >= self.more.len() {
                self.more.resize(word + 1, 0);
            }
            self.more[word] |= 1 << (n % 64);
        }
    }

    fn contains(&self, n: usize) -> bool {
        if n < 64 { self.first >> n & 1 != 0 } else { self.more.get(n / 64 - 1).is_some_and(|word| word >> (n % 64) & 1 != 0) }
    }
}

/// Why nobody gets a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// All that could answer are at their limit.
    Full,
    /// There is nobody who may be asked, or who has not been asked yet.
    Nobody,
}

pub struct Member {
    /// As it was written.
    pub name: String,
    place: Place,
    weight: u32,
    is_backup: bool,
    is_down: bool,
    /// After so many failures in a row it is left alone for a while. Zero: never.
    failures: u32,
    pause: Duration,
    /// So many requests at a time at most, in all workers together. Zero: any number.
    limit: u32,
    /// Keep a shared count when a limit or the choice of member needs it on every request.
    count_together: bool,
    /// For so many milliseconds after it has come back, it gets less than its share.
    slow_start: u64,
    /// Only where that decides who gets a request.
    usual: Option<Cell<Usual>>,
    /// What all workers know about it.
    pub health: Arc<Health>,
    credit: Cell<i64>,
    turn: Cell<usize>,
    /// Requests of this worker that it is working on. Others may read it.
    busy: Arc<AtomicU32>,
    /// Connections that wait for a request, and since when.
    idle: RefCell<Vec<(Box<Connected>, u64)>>,
    /// The connections of this worker that carry calls with gRPC.
    pub links: RefCell<Vec<Rc<Link>>>,
    keep: usize,
    keep_time: u64,
    /// The task that removes those which the application has closed.
    sweeper: Cell<Option<u32>>,
    /// Whether it has to look at all of them.
    is_swept: Cell<bool>,
    /// Known once a request had to wait for a process.
    waiting: OnceCell<Arc<AtomicU32>>,
    numbers: Rc<RefCell<OfMember>>,
}

/// How long an application takes to begin an answer, as this worker has seen it lately.
#[derive(Clone, Copy, Default)]
struct Usual {
    seconds: f64,
    answers: u32,
    /// When the last one came.
    at: u64,
}

/// After so many milliseconds, what was measured before counts for about a third.
const FORGETS: f64 = 10_000.0;

impl Usual {
    fn left(self, now: u64) -> f64 {
        (-(now.saturating_sub(self.at) as f64) / FORGETS).exp()
    }

    fn with(self, status: u16, time: Duration, now: u64) -> Self {
        let mut new = time.as_secs_f64();
        if status >= 500 {
            // Whoever is in trouble often says so quickly. That is no reason to send all the others there as well.
            new = new.max(self.seconds).max(1.0);
        }
        let answers = self.answers.saturating_add(1);
        let counts = (1.0 - self.left(now)).max(1.0 / f64::from(answers));
        Self { seconds: self.seconds + (new - self.seconds) * counts, answers, at: now }
    }

    /// What to expect now. One that nobody has asked for some time gets another chance.
    fn now(self, now: u64) -> Option<f64> {
        (self.answers > 0).then(|| self.seconds * self.left(now))
    }
}

fn no_http2(contact: &Contact) -> io::Error {
    let why = if contact.is_translated { "its address begins with h2://" } else { "gRPC needs it" };
    io::Error::new(ErrorKind::Unsupported, format!("it does not speak HTTP/2 there, and {why}"))
}

/// How an application is contacted. A connection that was made in another way does not do.
#[derive(Clone, Default)]
pub struct Contact {
    /// Without it, nothing is encrypted.
    pub secured: Option<Secured>,
    /// The address of this machine that it comes from. Without it, the kernel chooses one.
    pub from: Option<IpAddr>,
    /// What it hears first: who the visitor is, or that this is only a check. Such a connection serves nobody else.
    pub told: Option<(ProxyProtocol, Option<Told>)>,
    /// The application speaks HTTP/2, and whoever asks for the connection HTTP/1.1.
    pub is_translated: bool,
}

impl Contact {
    /// A connection made for one of them may serve the other.
    pub fn is_same(&self, other: &Self) -> bool {
        let is_secured = match (&self.secured, &other.secured) {
            (Some(one), Some(other)) => one.by.is_same(&other.by) && one.name == other.name,
            (None, None) => true,
            _ => false,
        };
        is_secured && self.from == other.from && self.told == other.told
    }
}

/// A connection to an application. It remembers how it was made, because not every request may use it.
pub struct Connected {
    socket: Socket,
    revision: u64,
    from: Option<IpAddr>,
    /// The application knows it as the connection of one visitor.
    is_for_one: Cell<bool>,
    /// Where that visitor finds it again.
    seat: RefCell<Weak<Seat>>,
    /// It only leads to a translator, which contacts the application like this.
    translated: Option<Rc<Contact>>,
}

impl Connected {
    /// From now on nobody else gets it. Without a seat it ends after the answer.
    pub fn reserve(&self, seat: Option<&Rc<Seat>>) {
        self.is_for_one.set(true);
        self.seat.replace(seat.map_or_else(Weak::new, Rc::downgrade));
    }

    /// Whether it can carry one more request: it is open, and nothing has come that nobody has asked for. That would be taken for the answer
    /// to this request. The worker may not have looked for a while, so the socket is asked too.
    fn is_ready(&self) -> bool {
        !self.is_disturbed() && self.is_empty()
    }
}

/// Keeps the connection that an application has signed in as a whole, for as long as the visitor's own one is open.
pub struct Seat {
    /// A server in front may send the requests of many visitors over one connection.
    pub visitor: IpAddr,
    link: RefCell<Option<(Rc<Member>, Box<Connected>)>>,
}

impl Seat {
    pub fn new(visitor: IpAddr) -> Self {
        Self { visitor, link: RefCell::new(None) }
    }

    /// Which server of the group the connection leads to.
    pub fn place_in(&self, group: &Group) -> Option<usize> {
        let link = self.link.borrow();
        let (own, _) = link.as_ref()?;
        group.members.iter().position(|member| Rc::ptr_eq(member, own))
    }

    /// The connection, if it leads to this server and is still open.
    pub fn take(&self, member: &Rc<Member>, contact: &Contact) -> Option<Box<Connected>> {
        let (_, link) = self.link.borrow_mut().take_if(|(own, link)| Rc::ptr_eq(own, member) && member.fits(link, contact))?;
        link.is_ready().then_some(link)
    }
}

impl Deref for Connected {
    type Target = Socket;

    fn deref(&self) -> &Socket {
        &self.socket
    }
}

/// Encrypted, and to somebody whose certificate was checked like this and for this name.
#[derive(Clone)]
pub struct Secured {
    pub by: tls::Client,
    /// Without one, each application is asked for by its own host.
    pub name: Option<String>,
}

impl Secured {
    /// Requests may name a host with its port. `address` is where the configuration sends them: a group with a name of its own is asked
    /// for by that.
    pub fn new(by: tls::Client, name: Option<String>, address: &str, group: &Group) -> Self {
        let host = host_of(address);
        let is_own = group.members.first().is_some_and(|first| host_of(&first.name) == host);
        let name = name.filter(|name| !name.is_empty()).map(|name| host_of(&name).to_owned());
        Self { by, name: name.or_else(|| (!is_own).then(|| host.to_owned())) }
    }

    fn name<'a>(&'a self, member: &'a Member) -> &'a str {
        self.name.as_deref().unwrap_or_else(|| host_of(&member.name))
    }
}

/// A request on a new connection, which may have to wait for a process.
pub struct Wait {
    waiting: Arc<AtomicU32>,
    _still: Arc<()>,
}

impl Drop for Wait {
    fn drop(&mut self) {
        self.waiting.fetch_sub(1, Relaxed);
    }
}

/// An address as the configuration has it.
pub fn written(address: &model::Address) -> String {
    match address {
        model::Address::Ip(ip, port) => SocketAddr::new(*ip, *port).to_string(),
        model::Address::Name(name, port) => format!("{name}:{port}"),
        model::Address::Unix(path) => format!("unix:{}", path.display()),
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        // After a reload an empty pool has no socket left to wake its sweeper.
        if let Some(sweeper) = self.sweeper.get() {
            here().wake(sweeper);
        }
    }
}

impl Member {
    fn new(member: &model::Member, group: &model::Group, names: Option<&Names>, queue: Option<&Arc<Queue>>) -> Self {
        let place = match &member.address {
            model::Address::Ip(ip, port) => Place::Fixed(SocketAddr::new(*ip, *port).into()),
            model::Address::Unix(path) => Address::unix(path).map_or_else(|| Place::Named(Found::default()), Place::Fixed),
            model::Address::Name(name, port) => match names {
                Some(names) => Place::Named(names.get(name, *port)),
                None => Place::Sought(Sought::new(name, *port)),
            },
        };
        let name = written(&member.address);
        let health = Health::of(&group.name, &name);
        let count_together = member.limit > 0 || group.members.len() > 1 && matches!(group.pick, Pick::LeastBusy | Pick::Fastest);
        health.expect_checks(group.check.as_ref());
        if let Some(queue) = queue.filter(|_| member.limit > 0) {
            health.queue.get_or_init(|| queue.clone());
        }
        Self {
            name,
            place,
            weight: member.weight,
            is_backup: member.backup,
            is_down: member.down,
            failures: member.failures,
            pause: member.pause,
            limit: member.limit,
            slow_start: member.slow_start.as_millis() as u64,
            usual: matches!(group.pick, Pick::Fastest).then(Cell::default),
            count_together,
            busy: if count_together { Arc::default() } else { health.unlimited_count() },
            health,
            credit: Cell::new(0),
            turn: Cell::new(0),
            links: RefCell::default(),
            idle: RefCell::default(),
            keep: group.keep,
            keep_time: group.keep_time.as_millis() as u64,
            sweeper: Cell::new(None),
            is_swept: Cell::new(false),
            waiting: OnceCell::new(),
            numbers: Rc::default(),
        }
    }

    /// What this worker has counted, and how it is at the moment.
    pub fn numbers(&self) -> OfMember {
        let mut numbers = self.numbers.borrow().clone();
        (numbers.busy, numbers.idle) = (self.busy.load(Relaxed).into(), self.idle.borrow().len() as u64);
        numbers.is_up = self.is_wanted().then(|| self.health.is_open(clock::now()));
        numbers.is_paused = self.health.is_paused();
        numbers
    }

    /// Whether its name has led somewhere, if it came with a request.
    fn is_found(&self) -> bool {
        if let Place::Sought(name) = &self.place { name.is_found() } else { true }
    }

    /// Whether requests may go there at all.
    fn is_wanted(&self) -> bool {
        !self.is_down && !self.health.is_paused()
    }

    /// Tells it from all others, in every worker.
    fn id(&self) -> usize {
        Arc::as_ptr(&self.health) as usize
    }

    /// Whether it may get one more request.
    fn has_room(&self) -> bool {
        self.limit == 0 || self.health.has_place(self.limit)
    }

    /// Counts an answer, and how long it took until its head was here.
    pub fn count_answer(&self, status: u16, time: Duration, is_copy: bool) {
        self.numbers.borrow_mut().answered(status, time, is_copy);
        self.took(status, time);
    }

    /// Remembers how long it has taken, if somebody wants to know.
    pub fn took(&self, status: u16, time: Duration) {
        if let Some(usual) = &self.usual {
            usual.set(usual.get().with(status, time, clock::now()));
        }
    }

    /// Whether the time that it takes decides who gets a request.
    pub fn is_timed(&self) -> bool {
        self.usual.is_some()
    }

    /// Its share of the requests, with a thousand for each unit of its weight. One that has just come back begins with nearly nothing.
    fn share(&self, now: u64) -> i64 {
        let whole = i64::from(self.weight.max(1)) * 1000;
        if self.slow_start == 0 {
            return whole;
        }
        match self.health.back_for(now) {
            Some(time) if time < self.slow_start => (i128::from(whole) * i128::from(time) / i128::from(self.slow_start)).max(1) as i64,
            _ => whole,
        }
    }

    pub fn count_failure(&self, why: Reason, is_copy: bool) {
        self.numbers.borrow_mut().failed(why, is_copy);
    }

    /// Sees to it that a request gets a process, until what this returns is dropped: connections that nobody uses give way.
    pub fn wait(&self) -> Wait {
        let waiting = self.all_waiting().clone();
        waiting.fetch_add(1, Relaxed);
        let still = Arc::new(());
        let (name, is_waiting) = (self.name.clone(), Arc::downgrade(&still));
        here().spawn(async move {
            sleep(LET_GO).await;
            if is_waiting.strong_count() > 0 {
                server::let_go(&name, &is_waiting);
            }
        });
        Wait { waiting, _still: still }
    }

    /// How many requests wait for a process, in all workers together.
    fn all_waiting(&self) -> &Arc<AtomicU32> {
        self.waiting.get_or_init(|| {
            let mut all = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
            all.retain(|_, waiting| Arc::strong_count(waiting) > 1);
            all.entry(self.name.clone()).or_default().clone()
        })
    }

    /// Closes the connections that nobody uses, if somebody still waits for a process.
    pub fn let_go(&self) {
        if self.all_waiting().load(Relaxed) > 0 {
            self.idle.take();
        }
    }

    /// Whether the configuration says the same about both.
    fn is_like(&self, other: &Self) -> bool {
        let words =
            |member: &Self| (member.weight, member.is_backup, member.is_down, member.failures, member.pause, member.keep, member.keep_time);
        let limits = |member: &Self| (member.limit, member.count_together, member.slow_start, member.is_timed());
        self.name == other.name && words(self) == words(other) && limits(self) == limits(other)
    }

    /// A connection that is still open, and that has carried requests before. Ask for it after `all_heard`. One that is encrypted belongs to its name and its kind of
    /// check.
    pub fn used(&self, contact: &Contact) -> Option<Box<Connected>> {
        // A new one shows first whether the application is there.
        if contact.told.is_some() || contact.is_translated && !crate::grpc::has_room(self, contact) {
            return None;
        }
        let mut idle = self.idle.borrow_mut();
        while let Some(place) = idle.iter().rposition(|(link, _)| self.fits(link, contact)) {
            let (link, _) = idle.remove(place);
            if link.is_ready() {
                return Some(link);
            }
        }
        None
    }

    /// Which addresses a new connection would use.
    pub fn revision(&self) -> u64 {
        self.current_revision(true)
    }

    fn current_revision(&self, for_request: bool) -> u64 {
        match &self.place {
            Place::Named(found) => found.revision.load(Relaxed),
            Place::Sought(name) => name.revision(for_request),
            Place::Fixed(_) => 0,
        }
    }

    /// Whether the connection was made in the way that is needed now.
    fn fits(&self, link: &Connected, contact: &Contact) -> bool {
        if link.revision != self.revision() {
            return false;
        }
        if contact.is_translated || link.translated.is_some() {
            return contact.is_translated && link.translated.as_ref().is_some_and(|own| own.is_same(contact));
        }
        link.from == contact.from
            && match &contact.secured {
                Some(secured) => link.with_tls(|tls| tls.is_by(&secured.by, secured.name(self))) == Some(true),
                None => !link.is_secure(),
            }
    }

    /// A new connection, with the handshake of TLS if it is to be encrypted, all within this time.
    pub async fn connect(self: &Rc<Self>, time: Duration, contact: &Contact) -> io::Result<Box<Connected>> {
        if contact.is_translated {
            return translate::connect(self, time, contact).await;
        }
        let (link, came) = self.open(time, contact).await?;
        if came.is_empty() { Ok(link) } else { Err(io::Error::new(ErrorKind::InvalidData, "it sends something before it is asked")) }
    }

    /// Makes a connection. With HTTP/2 both sides may speak first, so what came with the handshake is returned too.
    pub async fn open(&self, time: Duration, contact: &Contact) -> io::Result<(Box<Connected>, Part)> {
        here().limit(time);
        let secured = contact.secured.as_ref();
        let is_http2 = secured.is_some_and(|secured| secured.by.is_for_http2());
        let secured = secured.map(|secured| secured.by.connect(secured.name(self))).transpose();
        let secured = secured.map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
        let revision = self.revision();
        let mut socket = self.reach(contact.from).await?;
        let mut came = Part::EMPTY;
        if let Some((version, told)) = &contact.told {
            let mut head = Vec::new();
            told::write(told.as_ref(), *version, &mut head);
            socket.send(Text::from(head).into(), false).await?;
        }
        if let Some(connection) = secured {
            came = socket.encrypt(connection, Part::EMPTY).await.map_err(|e| match e.kind() {
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => ErrorKind::UnexpectedEof.into(),
                _ if e.get_ref().and_then(|e| e.downcast_ref()).is_some_and(tls::Error::is_about_protocols) => no_http2(contact),
                _ => e,
            })?;
            if is_http2 && socket.with_tls(|tls| tls.alpn() == Some(b"h2".as_slice())) != Some(true) {
                return Err(no_http2(contact));
            }
        }
        let is_for_one = Cell::new(contact.told.is_some());
        let link = Connected { socket, revision, from: contact.from, is_for_one, seat: RefCell::default(), translated: None };
        Ok((Box::new(link), came))
    }

    /// A socket for datagrams to one of its addresses. None if there are no more of them.
    pub fn link(&self, place: usize, from: Option<IpAddr>) -> Option<io::Result<OwnedFd>> {
        let found = match &self.place {
            Place::Fixed(address) => return (place == 0).then(|| net::link(address, from)),
            Place::Named(found) => found.current.read().unwrap_or_else(PoisonError::into_inner).addresses.get(place).copied(),
            // No stream takes its address from a request.
            Place::Sought(_) => None,
        };
        let nobody = || Err(io::Error::new(ErrorKind::NotFound, "its name has no address"));
        found.map(|address| net::link(&address.into(), from)).or_else(|| (place == 0).then(nobody))
    }

    // Reserve just the starting point. Another request may connect while this one waits.
    fn addresses<'a>(&self, found: &'a [SocketAddr]) -> impl Iterator<Item = SocketAddr> + 'a {
        let at = if found.is_empty() {
            0
        } else {
            let at = self.turn.get().wrapping_add(1);
            self.turn.set(at);
            at % found.len()
        };
        let (before, after) = found.split_at(at);
        after.iter().chain(before).copied()
    }

    async fn reach(&self, from: Option<IpAddr>) -> io::Result<Socket> {
        let found = match &self.place {
            Place::Fixed(address) => return Socket::connect(address, from).await,
            Place::Named(found) => found.current.read().unwrap_or_else(PoisonError::into_inner).addresses.clone(),
            Place::Sought(name) => name.addresses().await?,
        };
        let nowhere = "its name has no address. Correct the name, or look whether the DNS of this server knows it";
        let (mut last, mut tries) = (io::Error::new(ErrorKind::HostUnreachable, nowhere), 0);
        for address in self.addresses(&found) {
            match Socket::connect(&address.into(), from).await {
                Ok(socket) => return Ok(socket),
                Err(e) => last = e,
            }
            // An address of the other kind costs no time.
            tries += usize::from(from.is_none_or(|from| from.is_ipv4() == address.is_ipv4()));
            if tries == 3 {
                break;
            }
        }
        Err(last)
    }

    /// Keeps a connection for the next request.
    pub fn keep(self: &Rc<Self>, link: Box<Connected>) {
        if link.is_for_one.get() {
            let seat = link.seat.borrow().upgrade();
            if let Some(seat) = seat.filter(|_| !link.is_cut() && !self.health.is_paused()) {
                link.receive_later();
                seat.link.replace(Some((self.clone(), link)));
            }
            return;
        }
        let is_wanted = self.waiting.get().is_some_and(|waiting| waiting.load(Relaxed) > 0);
        // One that is paused may be about to end, and would wait for them.
        if is_wanted || link.is_cut() || self.health.is_paused() || self.keep == 0 {
            return;
        }
        // Shows at once if the application closes it.
        link.receive_later();
        let sweeper = self.sweeper.get().unwrap_or_else(|| {
            let member = Rc::downgrade(self);
            let sweeper = here().spawn(async move {
                let mut calls = 0;
                poll_fn::<(), _>(|_| {
                    let Some(member) = member.upgrade() else { return Poll::Ready(()) };
                    calls += 1;
                    // Each closed one calls. With very many, looking at all of them each time would take too long, and once in a second
                    // somebody looks anyway.
                    if member.is_swept.take() || calls * ALWAYS >= member.idle.borrow().len() {
                        calls = 0;
                        member.sweep();
                    }
                    Poll::Pending
                })
                .await;
            });
            self.sweeper.set(Some(sweeper));
            sweeper
        });
        link.call(sweeper);
        self.idle.borrow_mut().push((link, clock::now()));
        // Nobody else sees to it that they are closed in time where no log is written.
        if let Some(setup) = server::current() {
            setup.tidy();
        }
    }

    /// Closes those that the application has closed, and those that nobody has needed for too long. The last one that came back is the
    /// first one to be used again, so the first ones here have waited longest. While there are more than should be kept, they only stay
    /// for a moment: under a high load they are needed again at once, and to make new ones all the time would cost more than the requests.
    fn sweep(&self) {
        let mut idle = self.idle.borrow_mut();
        let (now, mut surplus) = (clock::now(), idle.len().saturating_sub(self.keep));
        // Idle connections alone must not keep a name in use.
        let revision = self.current_revision(false);
        idle.retain(|(link, since)| {
            let time = if surplus > 0 { self.keep_time.min(MOMENT) } else { self.keep_time };
            let stays = link.revision == revision && !link.is_disturbed() && now < since + time;
            surplus -= usize::from(surplus > 0 && !stays);
            stays
        });
    }

    /// Has connections closed that have waited too long. Returns whether there are any that wait.
    pub fn look_after(&self) -> bool {
        let waits = !self.idle.borrow().is_empty();
        self.is_swept.set(waits);
        if let Some(sweeper) = self.sweeper.get().filter(|_| waits) {
            here().wake(sweeper);
        }
        waits
    }

    pub fn has_failed(&self, why: impl FnOnce() -> String) {
        self.health.has_failed(self.failures, self.pause, why);
    }
}

/// Counts a request for as long as an application works on it.
pub struct Busy(pub Rc<Member>);

impl Busy {
    /// Nothing if it has as many as it may.
    fn new(member: &Rc<Member>) -> Option<Self> {
        if member.count_together && !member.health.take_place(member.limit) {
            return None;
        }
        // Nobody else writes it.
        member.busy.store(member.busy.load(Relaxed) + 1, Relaxed);
        Some(Self(member.clone()))
    }

    /// Whether whatever is under way there has to end.
    pub fn is_over(&self) -> bool {
        self.0.health.is_ended()
    }

    /// Does this until it is done, or fails as soon as it has to end. Then the worker has all its tasks look again.
    pub async fn unless_over<T>(&self, work: Pin<&mut impl Future<Output = io::Result<T>>>) -> io::Result<T> {
        let over = poll_fn(|_| if self.is_over() { Poll::Ready(()) } else { Poll::Pending });
        // Work that always has something to do would never let the other one look.
        match first_of(pin!(over), work).await {
            Either::First(()) => Err(ErrorKind::ConnectionAborted.into()),
            Either::Second(done) => done,
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let member = &self.0;
        member.busy.store(member.busy.load(Relaxed).saturating_sub(1), Relaxed);
        if member.count_together {
            member.health.give_place_back();
        }
        if let Some(queue) = member.health.queue.get() {
            queue.call(member);
        }
    }
}

impl Group {
    /// Members that were in the group before, just as they are now, go on with their connections and with what is known about them. Of
    /// one that is different now, only what was counted stays. `key` is that of the cluster, for sticky sessions. Without `names`, the
    /// address came with a request.
    pub fn new(group: &model::Group, names: Option<&Names>, key: Option<&hmac::Key>, before: Option<&Self>) -> Self {
        let turn = before.map_or(0, |old| old.turn.get());
        let mut before = before.map_or_else(Vec::new, |before| before.members.clone());
        let queue = group.members.iter().any(|member| member.limit > 0).then(|| Queue::of(&group.name));
        let members = group.members.iter().map(|member| {
            let mut new = Member::new(member, group, names, queue.as_ref());
            if let Some(place) = before.iter().position(|old| old.is_like(&new)) {
                return before.swap_remove(place);
            }
            if let Some(place) = before.iter().position(|old| old.name == new.name) {
                new.numbers = before.swap_remove(place).numbers.clone();
            }
            Rc::new(new)
        });
        let members: Vec<_> = members.collect();
        // Removing the last limit still leaves earlier requests waiting for these members.
        let queue = queue.or_else(|| members.iter().find_map(|member| member.health.queue.get().cloned()));
        let sticky = group.sticky.as_ref().map(|(name, time)| Sticky::new(name, *time, &members, key));
        Self {
            members,
            pick: group.pick.clone(),
            available: RefCell::default(),
            turn: Cell::new(turn),
            queue,
            queue_limit: group.queue,
            queue_members: OnceCell::new(),
            sticky,
        }
    }

    /// Workers take turns independently. Start them at different points in the same sequence so a short burst does not all go to
    /// the first member. Only a new group needs this. On reload the members keep their credit.
    pub fn start_at(&self, worker: usize) {
        if self.pick == Pick::Random {
            // Workers that start at the same instant need different sequences, even after a reload.
            self.turn.set((worker as u64).reverse_bits());
            return;
        }
        if worker == 0 || self.members.len() < 2 || !matches!(self.pick, Pick::Turns | Pick::LeastBusy) {
            return;
        }
        let mut all = self.available.borrow_mut();
        all.clear();
        for backup in [false, true] {
            all.extend(self.members.iter().enumerate().filter(|(_, m)| m.is_backup == backup && m.is_wanted()).map(|(n, _)| n));
            if all.len() > 1 {
                let now = clock::now();
                for _ in 0..worker {
                    self.pick(&mut all, b"", now);
                }
            }
            all.clear();
        }
    }

    /// Whether the names of its members have led somewhere, if they came with a request.
    pub fn is_found(&self) -> bool {
        self.members.iter().all(|member| member.is_found())
    }

    pub fn members(&self) -> &[Rc<Member>] {
        &self.members
    }

    /// Whether requests wait in a line while all are at their limit.
    pub fn has_queue(&self) -> bool {
        self.queue_limit.is_some()
    }

    /// Whether there is somebody who has not been asked yet, and who has room.
    pub fn has_more(&self, tried: &Tried, current: usize) -> bool {
        self.members.iter().enumerate().any(|(n, member)| n != current && !tried.contains(n) && member.is_wanted() && member.has_room())
    }

    /// Whether nobody gets a request because somebody has said so.
    pub fn is_paused(&self) -> bool {
        !self.members.iter().any(|member| member.is_wanted()) && self.members.iter().any(|member| !member.is_down)
    }

    /// What decides who gets a request, if that is a value.
    pub fn key(&self) -> Option<&config::value::Text> {
        if let Pick::By(text) = &self.pick { Some(text) } else { None }
    }

    /// Chooses who gets a request. `tried` has one bit for each that has failed with it, and `own` is the one where the visitor stays.
    pub fn choose(&self, key: &[u8], tried: &Tried, own: Option<usize>) -> Result<(usize, Busy), Refused> {
        // Nobody overtakes those who wait.
        let line = self.queue.as_ref().filter(|queue| queue.length() > 0);
        if line.is_none() && own.is_none() {
            return self.look(key, tried);
        }
        let front = line.map_or_else(Front::default, |queue| queue.front(self));
        if let Some(own) = own.filter(|&own| self.answers_its_own(own, tried)) {
            if front.leaves(Some(self.members[own].id()))
                && let Some(chosen) = self.take(own)
            {
                return Ok(chosen);
            }
            if self.has_queue() {
                return Err(Refused::Full);
            }
        }
        if front.leaves(None) { self.look_behind(&front, key, tried) } else { Err(Refused::Full) }
    }

    /// Looks for one that nobody in front waits for.
    fn look_behind(&self, front: &Front, key: &[u8], tried: &Tried) -> Result<(usize, Busy), Refused> {
        let mut excluded = None;
        for (n, member) in self.members.iter().enumerate() {
            if front.wants(member.id()) {
                excluded.get_or_insert_with(|| tried.clone()).insert(n);
            }
        }
        self.look(key, excluded.as_ref().unwrap_or(tried)).map_err(|why| if excluded.is_some() { Refused::Full } else { why })
    }

    fn look(&self, key: &[u8], tried: &Tried) -> Result<(usize, Busy), Refused> {
        let is_new = |n: usize| !tried.contains(n);
        if let [only] = &self.members[..] {
            if !is_new(0) || !only.is_wanted() {
                return Err(Refused::Nobody);
            }
            let busy = Busy::new(only).ok_or(Refused::Full)?;
            only.health.try_anyway();
            return Ok((0, busy));
        }
        let all = || self.members.iter().enumerate().filter(|(n, member)| is_new(*n) && member.is_wanted());
        let mut available = self.available.borrow_mut();
        loop {
            let now = clock::now();
            let is_fine = |member: &Member| member.health.is_open(now) && member.has_room();
            // Take a single snapshot. Another worker may take the last place before we reserve it.
            available.clear();
            for backup in [false, true] {
                available.extend(all().filter_map(|(n, member)| (member.is_backup == backup && is_fine(member)).then_some(n)));
                if !available.is_empty() {
                    break;
                }
            }
            let probing = available.is_empty();
            if probing {
                // Wait for room at a healthy member before trying one that failed.
                if all().any(|(_, member)| member.limit > 0 && member.health.is_open(now)) {
                    return Err(Refused::Full);
                }
                available.extend(all().filter_map(|(n, member)| member.has_room().then_some(n)));
                if available.is_empty() {
                    return Err(if all().next().is_some() { Refused::Full } else { Refused::Nobody });
                }
            }
            let number = self.pick(&mut available, key, now).ok_or(Refused::Nobody)?;
            let member = &self.members[number];
            // Another worker may have been faster.
            let Some(busy) = Busy::new(member) else { continue };
            if probing {
                member.health.try_anyway();
                return Ok((number, busy));
            }
            // If it was left out until now, one request finds out whether it is back. The others go elsewhere.
            if member.health.takes(now, member.pause) {
                return Ok((number, busy));
            }
        }
    }

    fn pick(&self, all: &mut [usize], key: &[u8], now: u64) -> Option<usize> {
        let load = |member: &Member, busy: u32| f64::from(busy) / member.share(now) as f64;
        match all {
            [] => return None,
            [only] => return Some(*only),
            _ => {}
        }
        match self.pick {
            Pick::By(_) if !key.is_empty() => {
                // Hash the common prefix once, keeping the same hash of (key, name).
                let mut prefix = DefaultHasher::new();
                key.hash(&mut prefix);
                let score = |&n: &usize| {
                    let member = &self.members[n];
                    let mut hasher = prefix.clone();
                    member.name.hash(&mut hasher);
                    let place = hasher.finish();
                    (n, member.share(now) as f64 / -((place as f64 + 1.0) / 2f64.powi(64)).ln())
                };
                all.iter().map(score).max_by(|a, b| a.1.total_cmp(&b.1)).map(|(n, _)| n)
            }
            Pick::Random => {
                // Draw both candidates in proportion to their weights, then take the less busy one.
                let share = |n: usize| self.members[n].share(now) as u64;
                let whole: u64 = all.iter().copied().map(share).sum();
                let turn = self.turn.get().wrapping_add(1);
                self.turn.set(turn);
                let chosen = |draw: u64| {
                    let mut hasher = DefaultHasher::new();
                    (turn, draw, now).hash(&mut hasher);
                    let mut at = hasher.finish() % whole;
                    for &n in all.iter() {
                        let weight = share(n);
                        if at < weight {
                            return n;
                        }
                        at -= weight;
                    }
                    // A member can begin its slow start between the two passes.
                    all[all.len() - 1]
                };
                let busy = |member: &Member| load(member, member.busy.load(Relaxed));
                [chosen(0), chosen(1)].into_iter().min_by(|&a, &b| busy(&self.members[a]).total_cmp(&busy(&self.members[b])))
            }
            _ => {
                let usual = |member: &Member| member.usual.as_ref().and_then(|usual| usual.get().now(now));
                let longest = if matches!(self.pick, Pick::Fastest) {
                    all.iter().filter_map(|&n| usual(&self.members[n])).fold(0.0, f64::max)
                } else {
                    0.0
                };
                // Look once per member. While we compare them, other workers can take or return places.
                let mut count = all.len();
                if matches!(self.pick, Pick::LeastBusy | Pick::Fastest) {
                    let mut least = f64::INFINITY;
                    let mut returning = 0;
                    count = 0;
                    for i in 0..all.len() {
                        let n = all[i];
                        let member = &self.members[n];
                        let busy = member.health.busy();
                        // A server that has just come back can be the only idle one. Let it share the
                        // work with the least busy of the others until it has its full weight again.
                        if self.pick == Pick::LeastBusy
                            && busy == 0
                            && member.slow_start != 0
                            && member.share(now) < i64::from(member.weight.max(1)) * 1000
                        {
                            all[count] = n;
                            all.swap(count, returning);
                            returning += 1;
                            count += 1;
                            continue;
                        }
                        let score = match self.pick {
                            Pick::Fastest => match usual(member) {
                                // One request to find out. Until it answers, expect the worst time.
                                None if busy == 0 => 0.0,
                                time => (f64::from(busy) + 1.0) / member.share(now) as f64 * time.unwrap_or(longest).max(f64::MIN_POSITIVE),
                            },
                            _ => load(member, busy),
                        };
                        if score < least {
                            (least, count) = (score, returning);
                        }
                        if score == least {
                            all[count] = n;
                            count += 1;
                        }
                    }
                }
                // Those that are equal take turns. The first wins a tie in credit.
                if count == 1 {
                    return Some(all[0]);
                }
                let tied = &all[..count];
                let whole: i64 = tied.iter().map(|&n| self.members[n].share(now)).sum();
                let (mut highest, mut best) = (i64::MIN, None);
                for &n in tied {
                    let member = &self.members[n];
                    // Credit from a much heavier group can be worth hundreds of turns here.
                    let previous = member.credit.get();
                    let credit = member.share(now) + if previous.abs() <= whole { previous } else { 0 };
                    member.credit.set(credit);
                    if best.is_none() || credit > highest {
                        (highest, best) = (credit, Some(n));
                    }
                }
                let best = best?;
                let credit = &self.members[best].credit;
                credit.set(credit.get() - whole);
                Some(best)
            }
        }
    }
}

/// The group with a name that an application stands for.
fn group_of<'k>(known: &'k Known, app: &model::App) -> Option<&'k Group> {
    if let model::To::Group(number) = &app.to { known.setup.groups.get(*number).map(|group| &**group) } else { None }
}

/// The group for an address that is only known now, as `host:port` or `unix:/path`. The rest is the path behind it.
pub fn split(address: &[u8]) -> Option<(String, &[u8])> {
    if address.starts_with(b"unix:") {
        let end = address
            .windows(2)
            .position(|pair| pair == b":/")
            .and_then(|first| address[first + 2..].windows(2).position(|pair| pair == b":/").map(|next| first + 2 + next));
        let (socket, rest) = end.map_or((address, &b""[..]), |end| (&address[..end], &address[end + 1..]));
        return Some((String::from_utf8(socket.to_vec()).ok()?, rest));
    }
    let start = [&b"http://"[..], b"https://"].iter().find_map(|&scheme| address.strip_prefix(scheme)).unwrap_or(address);
    let end = start.iter().position(|&c| matches!(c, b'/' | b'?')).unwrap_or(start.len());
    let host = std::str::from_utf8(&start[..end]).ok()?;
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']');
    (!host.is_empty() && host.chars().all(is_plain)).then(|| (host.to_owned(), &start[end..]))
}

/// The host of an address, without its port.
pub fn host_of(address: &str) -> &str {
    if address.starts_with("unix:") {
        return "localhost";
    }
    let is_port = |port: &str| !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit());
    let cut = address.rsplit_once(':').filter(|(host, port)| is_port(port) && (!host.contains(':') || host.ends_with(']')));
    cut.map_or(address, |(host, _)| host).trim_start_matches('[').trim_end_matches(']')
}

/// An address for https that names no port is meant with the usual one.
pub fn with_port(address: String) -> String {
    let has_port = address.rsplit_once(':').is_some_and(|(_, port)| port.bytes().all(|c| c.is_ascii_digit()));
    if has_port || address.starts_with("unix:") { address } else { address + ":443" }
}

/// A group with one address, which came with a request.
pub fn single(text: &str) -> Option<Group> {
    let address = text;
    let address = if let Some(path) = address.strip_prefix("unix:") {
        model::Address::Unix(path.into())
    } else if let Ok(address) = address.parse::<SocketAddr>() {
        model::Address::Ip(address.ip(), address.port())
    } else {
        let (name, port) = address.rsplit_once(':').map_or(Some((address, 80)), |(name, port)| Some((name, port.parse().ok()?)))?;
        name.parse().map_or_else(|_| model::Address::Name(name.to_owned(), port), |ip| model::Address::Ip(ip, port))
    };
    let member = model::Member {
        address,
        weight: 1,
        backup: false,
        down: false,
        failures: 0,
        pause: Duration::ZERO,
        limit: 0,
        slow_start: Duration::ZERO,
    };
    let name = text.to_owned();
    let group = model::Group { name, members: vec![member], keep: 64, keep_time: Duration::from_secs(60), ..Default::default() };
    Some(Group::new(&group, None, None, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group with these members, and how to choose one of them.
    fn group(name: &str, pick: Pick, members: &[(u32, u64)]) -> Group {
        with_limit(name, pick, members, 0)
    }

    fn with_limit(name: &str, pick: Pick, members: &[(u32, u64)], limit: u32) -> Group {
        // A pause is for an address in all groups, also in those of tests that run at the same time.
        let mut own = DefaultHasher::new();
        name.hash(&mut own);
        let [.., a, b, c] = own.finish().to_be_bytes();
        let member = |(n, &(weight, slow)): (usize, &(u32, u64))| model::Member {
            address: model::Address::Ip([127, a, b, c].into(), n as u16 + 1),
            weight,
            backup: false,
            down: false,
            failures: 1,
            pause: Duration::from_secs(10),
            limit,
            slow_start: Duration::from_millis(slow),
        };
        let members = members.iter().enumerate().map(member).collect();
        Group::new(&model::Group { name: name.to_owned(), members, pick, ..model::Group::default() }, None, None, None)
    }

    #[test]
    fn replacing_a_member_retires_its_sweeper() {
        use crate::runtime::{
            give_way,
            tests::{in_both, task_count},
        };
        use std::{os::fd::IntoRawFd, os::unix::net::UnixStream};

        async fn replace() -> (usize, usize) {
            let before = task_count();
            for _ in 0..32 {
                let group = single("127.0.0.1:8077").unwrap();
                let member = &group.members[0];
                let (_peer, own) = UnixStream::pair().unwrap();
                own.set_nonblocking(true).unwrap();
                let link = Box::new(Connected {
                    socket: Socket::accepted(own.into_raw_fd()),
                    revision: member.revision(),
                    from: None,
                    is_for_one: Cell::default(),
                    seat: RefCell::default(),
                    translated: None,
                });
                member.keep(link);
                give_way().await;
                let link = member.used(&Contact::default()).unwrap();
                assert!(!member.look_after());
                drop(link);
                drop(group);
                give_way().await;
            }
            (before, task_count())
        }
        assert_eq!(in_both(replace), [(1, 1); 2]);
    }

    #[test]
    fn only_an_address_from_the_dns_survives_a_failed_lookup() {
        let found = Found::default();
        let address = "127.0.0.1:8077".parse().unwrap();
        found.replace(vec![address], true);
        found.replace(vec![address], false);
        found.replace(Vec::new(), false);
        assert_eq!(found.current.read().unwrap().addresses, [address]);
        found.replace(vec![address], true);
        found.replace(Vec::new(), false);
        assert!(found.current.read().unwrap().addresses.is_empty());
    }

    #[test]
    fn a_new_address_takes_the_next_request_on_both_protocols() {
        use crate::runtime::{give_way, tests::in_both};
        use std::{os::fd::IntoRawFd, os::unix::net::UnixStream};

        async fn moved() -> (bool, bool, bool) {
            let found = Found::default();
            let address = "127.0.0.1:0".parse().unwrap();
            found.replace(vec![address], true);
            let mut group = single("shop-web-1:0").unwrap();
            Rc::get_mut(&mut group.members[0]).unwrap().place = Place::Named(found.clone());
            let member = &group.members[0];
            let (_peer, own) = UnixStream::pair().unwrap();
            own.set_nonblocking(true).unwrap();
            let link = Connected {
                socket: Socket::accepted(own.into_raw_fd()),
                revision: member.revision(),
                from: None,
                is_for_one: Cell::default(),
                seat: RefCell::default(),
                translated: None,
            };
            member.keep(Box::new(link));
            give_way().await;
            let contact = Rc::new(Contact::default());
            let fields = crate::grpc::fields_of(b"GET / HTTP/1.1\r\nHost: shop.test\r\n", false, false);
            let call = || crate::grpc::call(member, Duration::from_secs(1), &contact, &fields, true).unwrap();
            let first = call();
            found.replace(vec![address], true);
            let kept = member.used(&contact).unwrap();
            member.keep(kept);
            let second = call();
            found.replace(vec!["127.0.0.2:0".parse().unwrap()], true);
            (first.is_first() && !second.is_first(), member.used(&contact).is_none(), call().is_first())
        }
        assert_eq!(in_both(moved), [(true, true, true); 2]);
    }

    #[test]
    fn a_connection_with_something_in_it_is_not_used_again() {
        use crate::runtime::{all_heard, give_way, tests::in_both};
        use std::{io::Write, net::Shutdown, os::fd::IntoRawFd, os::unix::net::UnixStream};

        /// A connection that is kept, and the application at its other end.
        async fn kept(member: &Rc<Member>) -> UnixStream {
            let (peer, own) = UnixStream::pair().unwrap();
            own.set_nonblocking(true).unwrap();
            let link = Connected {
                socket: Socket::accepted(own.into_raw_fd()),
                revision: member.revision(),
                from: None,
                is_for_one: Cell::default(),
                seat: RefCell::default(),
                translated: None,
            };
            member.keep(Box::new(link));
            give_way().await;
            peer
        }
        async fn use_again() -> [bool; 5] {
            let group = single("127.0.0.1:8077").unwrap();
            let member = &group.members[0];
            let is_there = || member.used(&Contact::default()).is_some();
            let _quiet = kept(member).await;
            let quiet = is_there();
            // The loop has had no chance to look at either of these two.
            let mut late = kept(member).await;
            late.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let late = is_there();
            // A program that another test starts has a copy of this end for a moment, so to drop it would not be enough.
            let closed = kept(member).await;
            closed.shutdown(Shutdown::Both).unwrap();
            let closed = is_there();
            // A visitor's request and an answer too many come at the same time, in either order. The kernel tells both at once.
            let mut both = [false; 2];
            for (is_first, is_used) in [true, false].into_iter().zip(&mut both) {
                let mut peer = kept(member).await;
                let (mut visitor, own) = UnixStream::pair().unwrap();
                own.set_nonblocking(true).unwrap();
                let own = Socket::accepted(own.into_raw_fd());
                own.receive_later();
                give_way().await;
                let mut say =
                    |is_visitor: bool| if is_visitor { visitor.write_all(b"GET").unwrap() } else { peer.write_all(b"HTTP").unwrap() };
                say(is_first);
                say(!is_first);
                own.receive().await.unwrap();
                all_heard().await;
                *is_used = is_there();
            }
            [quiet, late, closed, both[0], both[1]]
        }
        assert_eq!(in_both(use_again), [[true, false, false, false, false]; 2]);
    }

    /// How many of so many requests each gets that end before the next one comes.
    fn shares(group: &Group, count: usize) -> Vec<usize> {
        let mut got = vec![0; group.members.len()];
        (0..count).for_each(|_| got[group.choose(b"", &Tried::default(), None).unwrap().0] += 1);
        got
    }

    #[test]
    fn equally_busy_servers_take_turns_by_weight() {
        let group = group("least-with-weights", Pick::LeastBusy, &[(3, 0), (1, 0)]);
        assert_eq!(shares(&group, 8), [6, 2]);
        let (first, _active) = group.choose(b"", &Tried::default(), None).unwrap();
        let (second, _next) = group.choose(b"", &Tried::default(), None).unwrap();
        assert_eq!((first, second), (0, 1));
    }

    #[test]
    fn random_draws_respect_the_weights() {
        for (weight, expected) in [(2, 6667usize), (9, 9000)] {
            let group = group("random-with-weights", Pick::Random, &[(weight, 0), (1, 0)]);
            let first = (0..10_000).filter(|_| group.pick(&mut [0, 1], b"", 1_000_000) == Some(0)).count();
            assert!(first.abs_diff(expected) < 300, "weight {weight}, first {first}");
        }
    }

    #[test]
    fn a_change_of_members_does_not_give_one_of_them_all_the_turns() {
        for pick in [Pick::LeastBusy, Pick::Turns] {
            let equal = group("changing", pick.clone(), &[(1000, 0), (1, 0), (1, 0)]);
            for _ in 0..400 {
                equal.pick(&mut [0, 1], b"", 1_000_000).unwrap();
            }
            let turns = (0..100).filter(|_| equal.pick(&mut [1, 2], b"", 1_000_000) == Some(1)).count();
            assert_eq!(turns, 50);
            let weighted = group("smaller", pick, &[(10, 0), (3, 0), (1, 0)]);
            assert_eq!(weighted.pick(&mut [0, 1, 2], b"", 1_000_000), Some(0));
            let turns = (0..4).filter(|_| weighted.pick(&mut [1, 2], b"", 1_000_000) == Some(1)).count();
            assert_eq!(turns, 3);
        }
    }

    #[test]
    fn a_returning_server_shares_the_work_even_when_the_other_one_is_busy() {
        let group = group("back", Pick::LeastBusy, &[(1, 60_000), (1, 0)]);
        let health = &group.members[0].health;
        health.expect_checks(Some(&health::CHECK));
        health.leave_out("maintenance");
        let (chosen, _held) = group.choose(b"", &Tried::default(), None).unwrap();
        assert_eq!(chosen, 1);
        assert!(health.take_back().is_some());
        let got = shares(&group, 100);
        assert!(got[0] <= 2, "{got:?}");
    }

    #[test]
    fn workers_do_not_all_draw_the_same_server_in_the_same_millisecond() {
        let mut got = [0; 2];
        for worker in 0..32 {
            let group = group("same-time", Pick::Random, &[(1, 0), (1, 0)]);
            group.start_at(worker);
            got[group.pick(&mut [0, 1], b"", 1_000_000).unwrap()] += 1;
        }
        assert!(!got.contains(&0), "{got:?}");
    }

    #[test]
    fn a_burst_across_workers_follows_the_weights() {
        for pick in [Pick::Turns, Pick::LeastBusy] {
            for (name, weights, expected) in [("equal", [1, 1], [8, 8]), ("weighted", [30, 10], [12, 4])] {
                let workers: Vec<_> = (0..16)
                    .map(|worker| {
                        let group = group(name, pick.clone(), &weights.map(|weight| (weight, 0)));
                        group.start_at(worker);
                        group
                    })
                    .collect();
                for _ in 0..8 {
                    let mut got = [0; 2];
                    for group in &workers {
                        got[group.choose(b"", &Tried::default(), None).unwrap().0] += 1;
                    }
                    assert_eq!(got, expected, "{name}");
                }
            }
        }
    }

    #[test]
    fn one_that_is_back_gets_more_and_more() {
        let group = group("slow", Pick::Turns, &[(1, 60_000), (1, 60_000), (2, 0)]);
        assert_eq!(shares(&group, 400), [100, 100, 200], "nobody was away");
        let first = &group.members[0];
        first.health.expect_checks(Some(&health::CHECK));
        first.health.leave_out("it is ill");
        assert_eq!(shares(&group, 300), [0, 100, 200]);
        assert!(first.health.take_back().is_some());
        let back = clock::now();
        assert_eq!(
            [0, 30_000, 60_000].map(|later| first.share(back + later + 5)),
            [1, 500, 1000].map(|share| share.max(first.share(back + 5).min(share)))
        );
        let got = shares(&group, 300);
        assert!(got[0] <= 2 && got[1] >= 99, "{got:?}");
        // Whoever was paused has often been started anew.
        let (third, second) = (group.members[2].name.clone(), group.members[1].name.clone());
        [&third, &second].into_iter().for_each(|name| health::pause(name, 0));
        assert_eq!(shares(&group, 10), [10, 0, 0]);
        [&third, &second].into_iter().for_each(|name| _ = health::resume(name));
        let got = shares(&group, 100);
        assert!(got[2] > 95, "one without the word has all of its share at once: {got:?}");
    }

    #[test]
    fn changing_the_available_members_preserves_weights_and_key_placement() {
        let group = group("placement", Pick::By(Default::default()), &[(2, 0), (1, 0), (3, 0)]);
        assert_eq!(shares(&group, 60), [20, 10, 30]);
        for key in [b"a".as_slice(), b"longer than one word", &[0xff; 128]] {
            for tried in [0u64, 1, 2, 3, 4, 6, 7, 0] {
                let score = |member: &Member| {
                    let mut hash = DefaultHasher::new();
                    (key, &member.name).hash(&mut hash);
                    member.share(0) as f64 / -((hash.finish() as f64 + 1.0) / 2f64.powi(64)).ln()
                };
                let expected = group
                    .members
                    .iter()
                    .enumerate()
                    .filter(|(n, _)| tried >> n & 1 == 0)
                    .max_by(|a, b| score(a.1).total_cmp(&score(b.1)))
                    .map(|(n, _)| n);
                assert_eq!(group.choose(key, &Tried { first: tried, ..Tried::default() }, None).ok().map(|(n, _)| n), expected);
            }
        }
    }

    #[test]
    fn retries_and_sticky_visitors_can_skip_every_member_of_a_large_group() {
        let group = group("many", Pick::By(Default::default()), &[(1, 0); 130]);
        let mut tried = Tried::default();
        for n in (0..130).rev().filter(|&n| n != 64) {
            tried.insert(n);
        }
        assert!(!group.has_more(&tried, 64));
        assert!(group.has_more(&tried, 128));
        assert_eq!(group.choose(b"page", &tried, Some(129)).unwrap().0, 64);
        let mut front = Front::default();
        front.add(group.members[64].id());
        assert!(matches!(group.look_behind(&front, b"page", &tried), Err(Refused::Full)));
        tried.insert(64);
        assert!(matches!(group.choose(b"page", &tried, Some(64)), Err(Refused::Nobody)));
    }

    #[test]
    fn concurrent_connections_try_each_address_once() {
        let group = group("addresses", Pick::Turns, &[(1, 0)]);
        let member = &group.members[0];
        let found = [SocketAddr::from(([127, 0, 0, 1], 1001)), SocketAddr::from(([127, 0, 0, 1], 1002))];
        assert_eq!(member.addresses(&[]).next(), None);
        let mut a = member.addresses(&found);
        assert_eq!(a.next(), Some(found[1]));
        let mut b = member.addresses(&found);
        assert_eq!(b.next(), Some(found[0]));
        assert_eq!(a.next(), Some(found[0]));
        assert_eq!(b.next(), Some(found[1]));
        assert_eq!((a.next(), b.next()), (None, None));
    }

    #[test]
    fn a_probe_after_failures_goes_to_a_member_with_room() {
        let group = with_limit("probing", Pick::Turns, &[(1, 0), (1, 0)], 1);
        for member in &group.members {
            member.health.expect_checks(Some(&health::CHECK));
        }
        let _first = Busy::new(&group.members[0]).unwrap();
        group.members[1].health.leave_out("failed");
        let choose = || group.choose(b"", &Tried::default(), None);
        assert!(matches!(choose(), Err(Refused::Full)));
        group.members[0].health.leave_out("failed");
        let (n, _second) = choose().unwrap();
        assert_eq!(n, 1);
        assert!(matches!(choose(), Err(Refused::Full)));
    }

    #[test]
    fn a_request_on_another_worker_counts_when_choosing_a_member() {
        for pick in [Pick::LeastBusy, Pick::Fastest] {
            for limit in [0, 4] {
                let worker = || with_limit("two-workers", pick.clone(), &[(1, 0), (1, 0)], limit);
                let (first, second) = (worker(), worker());
                let (member, guard) = first.choose(b"", &Tried::default(), None).unwrap();
                let (other, also) = second.choose(b"", &Tried::default(), None).unwrap();
                assert_ne!(member, other);
                assert!(first.members.iter().all(|m| m.health.busy() == 1));
                drop((guard, also));
                assert!(second.members.iter().all(|m| m.health.busy() == 0));
            }
        }
    }

    #[test]
    fn the_fastest_gets_most() {
        let group = group("fast", Pick::Fastest, &[(1, 0), (1, 0), (1, 0)]);
        // Everybody gets one request to find out, and nobody a second one before that has been answered.
        let first: Vec<_> = (0..3).map(|_| group.choose(b"", &Tried::default(), None).unwrap()).collect();
        assert_eq!(first.iter().map(|(n, _)| 1 << n).sum::<i32>(), 7);
        let known = group.choose(b"", &Tried::default(), None).unwrap();
        drop((first, known));
        [40, 5, 10].iter().zip(&group.members).for_each(|(&time, member)| member.count_answer(200, Duration::from_millis(time), false));
        assert_eq!(shares(&group, 50), [0, 50, 0]);
        // What it is working on counts as well: twice as fast with twice as much to do is the same.
        let busy: Vec<_> = (0..6).map(|_| group.choose(b"", &Tried::default(), None).unwrap()).collect();
        let got = [0, 1, 2].map(|n| busy.iter().filter(|(chosen, _)| *chosen == n).count());
        assert_eq!(got, [0, 4, 2]);
        drop(busy);
        // One that only says that it is broken is quick, but not fast.
        (0..200).for_each(|_| group.members[1].count_answer(503, Duration::from_micros(50), false));
        assert_eq!(shares(&group, 50), [0, 0, 50]);
    }

    #[test]
    fn what_was_slow_gets_another_chance() {
        let usual = Usual::default().with(200, Duration::from_secs(1), 1000).with(200, Duration::from_secs(3), 1000);
        assert_eq!(usual.now(1000), Some(2.0), "at first, all answers count the same");
        assert!(usual.now(1000 + 30_000).unwrap() < 0.1);
        let later = usual.with(200, Duration::from_millis(10), 1000 + 60_000);
        assert!(later.seconds < 0.02, "what was a minute ago does not count: {}", later.seconds);
        let many = |usual, time, from| (from..from + 10_000).fold(usual, |usual: Usual, n| usual.with(200, Duration::from_millis(time), n));
        let steady = many(many(usual, 1000, 1000), 10, 11_000);
        assert!((0.3..0.45).contains(&steady.seconds), "after ten seconds, about a third is left: {}", steady.seconds);
        assert_eq!(Usual::default().now(5), None);
    }
}
