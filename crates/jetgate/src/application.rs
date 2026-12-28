//! The applications behind the server, and the connections to them.
pub mod check;
pub mod health;
pub mod queue;
pub mod sticky;

use crate::{
    clock,
    known::Known,
    net::Address,
    numbers::{OfMember, Reason},
    part::Part,
    runtime::{here, sleep},
    server,
    socket::{Either, Socket, first_of},
};
use config::model::{self, Config, Pick};
use health::Health;
use queue::{Front, Queue};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::HashMap,
    future::poll_fn,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, ErrorKind},
    net::{SocketAddr, ToSocketAddrs},
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc, LazyLock, Mutex, PoisonError, RwLock,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use sticky::Sticky;

/// The addresses that a name has at the moment.
pub type Found = Arc<RwLock<Vec<SocketAddr>>>;

/// Names of applications. They are looked up again and again, so an application may move.
#[derive(Clone, Default)]
pub struct Names(Arc<RwLock<HashMap<(String, u16), Found>>>);

const LOOKED_UP_AGAIN: Duration = Duration::from_secs(10);

/// PHP-FPM and its like keep a process busy with each connection, also with one that nobody uses. A request that has waited this long may
/// be waiting for such a process.
const LET_GO: Duration = Duration::from_millis(5);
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
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(LOOKED_UP_AGAIN);
                let Some(names) = names.upgrade() else { return };
                let all: Vec<_> = {
                    let mut names = names.write().unwrap_or_else(PoisonError::into_inner);
                    // Some are left of a configuration from before, or of an address that was only in one request.
                    names.retain(|_, found| Arc::strong_count(found) > 1);
                    names.iter().map(|(key, found)| (key.clone(), found.clone())).collect()
                };
                all.iter().for_each(|((name, port), found)| look_up(name, *port, found));
            }
        });
    }
}

fn look_up(name: &str, port: u16, found: &Found) {
    // While nobody answers, the old addresses are the best guess.
    let Ok(addresses) = (name, port).to_socket_addrs() else { return };
    let mut addresses: Vec<SocketAddr> = addresses.collect();
    addresses.sort();
    addresses.dedup();
    if !addresses.is_empty() && *found.read().unwrap_or_else(PoisonError::into_inner) != addresses {
        *found.write().unwrap_or_else(PoisonError::into_inner) = addresses;
    }
}

enum Place {
    Fixed(Address),
    Named(Found),
}

/// Several addresses that do the same work.
pub struct Group {
    members: Vec<Rc<Member>>,
    pick: Pick,
    turn: Cell<u64>,
    /// While all are at their limit, so many requests wait, for so long.
    queue: Option<(Arc<Queue>, usize, Duration)>,
    /// How a visitor stays with one of them.
    sticky: Option<Sticky>,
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
    /// Who has to know when one of them ends.
    queue: Option<Arc<Queue>>,
    /// What all workers know about it.
    pub health: Arc<Health>,
    credit: Cell<i64>,
    turn: Cell<usize>,
    /// Requests of this worker that it is working on. Others may read it.
    busy: Arc<AtomicU32>,
    /// Connections that wait for a request, and since when.
    idle: RefCell<Vec<(Socket, u64)>>,
    keep: usize,
    keep_time: u64,
    /// The task that removes those which the application has closed.
    sweeper: Cell<Option<u32>>,
    /// Known once a request had to wait for a process.
    waiting: OnceCell<Arc<AtomicU32>>,
    numbers: Rc<RefCell<OfMember>>,
}

/// What the way to an application has to be: encrypted, and to somebody whose certificate was checked like this and for this name.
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
    _still: Rc<()>,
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

impl Member {
    fn new(member: &model::Member, group: &model::Group, names: &Names) -> Self {
        let place = match &member.address {
            model::Address::Ip(ip, port) => Place::Fixed(SocketAddr::new(*ip, *port).into()),
            model::Address::Unix(path) => Address::unix(path).map_or_else(|| Place::Named(Found::default()), Place::Fixed),
            model::Address::Name(name, port) => Place::Named(names.get(name, *port)),
        };
        let name = written(&member.address);
        let health = Health::of(&group.name, &name);
        health.expect_checks(group.check.is_some());
        Self {
            name,
            place,
            weight: member.weight,
            is_backup: member.backup,
            is_down: member.down,
            failures: member.failures,
            pause: member.pause,
            limit: member.limit,
            queue: group.queue.map(|_| Queue::of(&group.name)),
            busy: health.count(),
            health,
            credit: Cell::new(0),
            turn: Cell::new(0),
            idle: RefCell::default(),
            keep: group.keep,
            keep_time: group.keep_time.as_millis() as u64,
            sweeper: Cell::new(None),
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
    pub fn count_answer(&self, status: u16, time: Duration) {
        self.numbers.borrow_mut().answered(status, time);
    }

    pub fn count_failure(&self, why: Reason) {
        self.numbers.borrow_mut().failed(why);
    }

    /// Sees to it that a request gets a process, until what this returns is dropped: connections that nobody uses give way.
    pub fn wait(&self) -> Wait {
        let find = || {
            let mut all = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
            all.retain(|_, waiting| Arc::strong_count(waiting) > 1);
            all.entry(self.name.clone()).or_default().clone()
        };
        let waiting = self.waiting.get_or_init(find).clone();
        waiting.fetch_add(1, Relaxed);
        let still = Rc::new(());
        let (name, is_waiting) = (self.name.clone(), Rc::downgrade(&still));
        here().spawn(async move {
            sleep(LET_GO).await;
            if is_waiting.strong_count() > 0 {
                server::let_go(&name);
            }
        });
        Wait { waiting, _still: still }
    }

    /// Closes the connections that nobody uses.
    pub fn let_go(&self) {
        self.idle.take();
    }

    /// Whether the configuration says the same about both.
    fn is_like(&self, other: &Self) -> bool {
        let words =
            |member: &Self| (member.weight, member.is_backup, member.is_down, member.failures, member.pause, member.keep, member.keep_time);
        let limits = |member: &Self| (member.limit, member.queue.is_some());
        self.name == other.name && words(self) == words(other) && limits(self) == limits(other)
    }

    /// A connection that is still open, and that has carried requests before. One that is encrypted belongs to its name and its kind of
    /// check.
    pub fn used(&self, secured: Option<&Secured>) -> Option<Socket> {
        let fits = |socket: &Socket| match secured {
            Some(secured) => socket.with_tls(|tls| tls.is_by(&secured.by, secured.name(self))) == Some(true),
            None => !socket.is_secure(),
        };
        let mut idle = self.idle.borrow_mut();
        while let Some(place) = idle.iter().rposition(|(socket, _)| fits(socket)) {
            let (socket, _) = idle.remove(place);
            if !socket.is_disturbed() {
                return Some(socket);
            }
        }
        None
    }

    /// A new connection, with the handshake of TLS if it is to be encrypted, all within this time.
    pub async fn connect(&self, time: Duration, secured: Option<&Secured>) -> io::Result<Socket> {
        here().limit(time);
        let secured = secured.map(|secured| secured.by.connect(secured.name(self))).transpose();
        let secured = secured.map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
        let mut socket = self.reach().await?;
        if let Some(connection) = secured {
            let came = socket.encrypt(connection, Part::EMPTY).await.map_err(|e| match e.kind() {
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => ErrorKind::UnexpectedEof.into(),
                _ => e,
            })?;
            // It would pass for the answer to the first request.
            if !came.is_empty() {
                return Err(io::Error::new(ErrorKind::InvalidData, "it sends something before it is asked"));
            }
        }
        Ok(socket)
    }

    async fn reach(&self) -> io::Result<Socket> {
        let found = match &self.place {
            Place::Fixed(address) => return Socket::connect(address).await,
            Place::Named(found) => found.read().unwrap_or_else(PoisonError::into_inner).clone(),
        };
        let mut last = io::Error::from(io::ErrorKind::HostUnreachable);
        for _ in 0..found.len().min(3) {
            self.turn.set(self.turn.get().wrapping_add(1));
            match Socket::connect(&found[self.turn.get() % found.len()].into()).await {
                Ok(socket) => return Ok(socket),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Keeps a connection for the next request.
    pub fn keep(self: &Rc<Self>, socket: Socket) {
        let is_wanted = self.waiting.get().is_some_and(|waiting| waiting.load(Relaxed) > 0);
        // One that is paused may be about to end, and would wait for them.
        if is_wanted || socket.is_cut() || self.health.is_paused() || self.idle.borrow().len() >= self.keep {
            return;
        }
        // Shows at once if the application closes it.
        socket.receive_later();
        let sweeper = self.sweeper.get().unwrap_or_else(|| {
            let member = Rc::downgrade(self);
            let sweeper = here().spawn(async move {
                poll_fn::<(), _>(|_| {
                    let Some(member) = member.upgrade() else { return Poll::Ready(()) };
                    let now = clock::now();
                    member.idle.borrow_mut().retain(|(socket, since)| !socket.is_disturbed() && now < since + member.keep_time);
                    Poll::Pending
                })
                .await;
            });
            self.sweeper.set(Some(sweeper));
            sweeper
        });
        socket.call(sweeper);
        self.idle.borrow_mut().push((socket, clock::now()));
    }

    /// Has connections closed that have waited too long. Returns whether there are any that wait.
    pub fn look_after(&self) -> bool {
        let waits = !self.idle.borrow().is_empty();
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
        if member.limit > 0 && !member.health.take_place(member.limit) {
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
        if member.limit > 0 {
            member.health.give_place_back();
            member.queue.iter().for_each(|queue| queue.call(member.id()));
        }
    }
}

impl Group {
    /// Members that were in the group before, just as they are now, go on with their connections and with what is known about them. Of
    /// one that is different now, only what was counted stays.
    pub fn new(group: &model::Group, names: &Names, before: Option<&Self>) -> Self {
        let mut before = before.map_or_else(Vec::new, |before| before.members.clone());
        let members = group.members.iter().map(|member| {
            let mut new = Member::new(member, group, names);
            if let Some(place) = before.iter().position(|old| old.is_like(&new)) {
                return before.swap_remove(place);
            }
            if let Some(place) = before.iter().position(|old| old.name == new.name) {
                new.numbers = before.swap_remove(place).numbers.clone();
            }
            Rc::new(new)
        });
        let members: Vec<_> = members.collect();
        let queue = group.queue.map(|(most, time)| (Queue::of(&group.name), most, time));
        let sticky = group.sticky.as_ref().map(|(name, time)| Sticky::new(name, *time, &members));
        Self { members, pick: group.pick.clone(), turn: Cell::new(0), queue, sticky }
    }

    pub fn members(&self) -> &[Rc<Member>] {
        &self.members
    }

    /// Whether requests wait in a line while all are at their limit.
    pub fn has_queue(&self) -> bool {
        self.queue.is_some()
    }

    /// Whether there is somebody who has not been asked yet, and who has room.
    pub fn has_more(&self, tried: u64) -> bool {
        self.members.iter().enumerate().any(|(n, member)| member.is_wanted() && (n >= 64 || tried >> n & 1 == 0) && member.has_room())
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
    pub fn choose(&self, key: &[u8], tried: u64, own: Option<usize>) -> Result<(usize, Busy), Refused> {
        // Nobody overtakes those who wait.
        let line = self.queue.as_ref().filter(|(queue, ..)| queue.length() > 0);
        if line.is_none() && own.is_none() {
            return self.look(key, tried);
        }
        let front = line.map_or_else(Front::default, |(queue, ..)| queue.front());
        if let Some(own) = own.filter(|&own| self.answers_its_own(own, tried)) {
            if front.leaves(Some(self.members[own].id()))
                && let Some(chosen) = self.take(own)
            {
                return Ok(chosen);
            }
            if self.queue.is_some() {
                return Err(Refused::Full);
            }
        }
        if front.leaves(None) { self.look_behind(&front, key, tried) } else { Err(Refused::Full) }
    }

    /// Looks for one that nobody in front waits for.
    fn look_behind(&self, front: &Front, key: &[u8], tried: u64) -> Result<(usize, Busy), Refused> {
        let wanted = self.members.iter().take(64).enumerate().filter(|(_, member)| front.wants(member.id()));
        let wanted = wanted.fold(0, |all, (n, _)| all | 1 << n);
        self.look(key, tried | wanted).map_err(|why| if wanted > 0 { Refused::Full } else { why })
    }

    fn look(&self, key: &[u8], tried: u64) -> Result<(usize, Busy), Refused> {
        let is_new = |n: usize| n >= 64 || tried >> n & 1 == 0;
        if let [only] = &self.members[..] {
            if !is_new(0) || !only.is_wanted() {
                return Err(Refused::Nobody);
            }
            let busy = Busy::new(only).ok_or(Refused::Full)?;
            only.health.try_anyway();
            return Ok((0, busy));
        }
        let all = || self.members.iter().enumerate().filter(|(n, member)| is_new(*n) && member.is_wanted());
        loop {
            let now = clock::now();
            let is_fine = |member: &Member| member.health.is_open(now) && member.has_room();
            let well = |is_backup: bool| all().filter(move |(_, member)| member.is_backup == is_backup && is_fine(member));
            // One look, not two: another worker may take the last room between them.
            let mut well = [false, true].into_iter().map(|is_backup| well(is_backup).collect::<Vec<_>>());
            let Some(well) = well.find(|well| !well.is_empty()) else { break };
            let (number, member) = self.pick(well, key).ok_or(Refused::Nobody)?;
            // Another worker may have been faster.
            let Some(busy) = Busy::new(member) else { continue };
            // If it was left out until now, one request finds out whether it is back. The others go elsewhere.
            if member.health.takes(now, member.pause) {
                return Ok((number, busy));
            }
        }
        // Room at one that is well is worth more than an answer from one that is not.
        if all().any(|(_, member)| member.limit > 0 && member.health.is_open(clock::now())) {
            return Err(Refused::Full);
        }
        // All of them have failed lately. One of them may be back.
        let (number, member) = self.pick(all().collect(), key).ok_or(Refused::Nobody)?;
        let busy = Busy::new(member).ok_or(Refused::Full)?;
        member.health.try_anyway();
        Ok((number, busy))
    }

    fn pick<'a>(&self, all: Vec<(usize, &'a Rc<Member>)>, key: &[u8]) -> Option<(usize, &'a Rc<Member>)> {
        let share = |member: &Member| f64::from(member.busy.load(Relaxed) + 1) / f64::from(member.weight.max(1));
        let hash = |what: &dyn Fn(&mut DefaultHasher)| {
            let mut hasher = DefaultHasher::new();
            what(&mut hasher);
            hasher.finish()
        };
        self.turn.set(self.turn.get() + 1);
        match self.pick {
            Pick::By(_) if !key.is_empty() => {
                // Whoever leaves or comes changes nothing for the others.
                let score = |member: &Member| {
                    let place = hash(&|hasher| (key, &member.name).hash(hasher));
                    f64::from(member.weight.max(1)) / -((place as f64 + 1.0) / 2f64.powi(64)).ln()
                };
                all.into_iter().max_by(|a, b| score(a.1).total_cmp(&score(b.1)))
            }
            Pick::Random => {
                let chosen =
                    |n: u64| all.get(hash(&|hasher| (self.turn.get(), n, clock::now()).hash(hasher)) as usize % all.len().max(1)).copied();
                [chosen(0)?, chosen(1)?].into_iter().min_by(|a, b| share(a.1).total_cmp(&share(b.1)))
            }
            _ => {
                let least = all.iter().map(|(_, member)| share(member)).fold(f64::INFINITY, f64::min);
                let all: Vec<_> =
                    all.into_iter().filter(|(_, member)| !matches!(self.pick, Pick::LeastBusy) || share(member) <= least).collect();
                let whole: i64 = all.iter().map(|(_, member)| i64::from(member.weight.max(1))).sum();
                all.iter().for_each(|(_, member)| member.credit.set(member.credit.get() + i64::from(member.weight.max(1))));
                let best = all.into_iter().rev().max_by_key(|(_, member)| member.credit.get())?;
                best.1.credit.set(best.1.credit.get() - whole);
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

/// A group with one address.
pub fn single(text: &str, names: &Names) -> Option<Group> {
    let address = text;
    let address = if let Some(path) = address.strip_prefix("unix:") {
        model::Address::Unix(path.into())
    } else if let Ok(address) = address.parse::<SocketAddr>() {
        model::Address::Ip(address.ip(), address.port())
    } else {
        let (name, port) = address.rsplit_once(':').map_or(Some((address, 80)), |(name, port)| Some((name, port.parse().ok()?)))?;
        name.parse().map_or_else(|_| model::Address::Name(name.to_owned(), port), |ip| model::Address::Ip(ip, port))
    };
    let member = model::Member { address, weight: 1, backup: false, down: false, failures: 0, pause: Duration::ZERO, limit: 0 };
    let name = text.to_owned();
    let group = model::Group { name, members: vec![member], keep: 64, keep_time: Duration::from_secs(60), ..Default::default() };
    Some(Group::new(&group, names, None))
}
