//! Takes new connections, and gives each to the worker that has the fewest.
use crate::{
    application::check,
    clock,
    doors::{Door, Ear, Ways},
    faults, http1, http2, http3,
    known::Visitor,
    mail::Mailbox,
    memory, net,
    numbers::Handshakes,
    part::Part,
    rights::Rights,
    runtime::{self, Ask, Keep, Turn, here, sleep},
    say,
    secure::{Port, Secure},
    setup::{Live, Setup},
    socket::Socket,
    streams, tcp, told, udp,
};
use aws_lc_rs::hmac;
use protocols::http3::{Arrival, Home};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    future::poll_fn,
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    rc::{Rc, Weak},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc,
    },
    task::Poll,
    thread,
    time::Duration,
};

/// A worker keeps a new client as long as it has at most this part more of them than another one. Whoever has more answers more slowly.
const EVEN: usize = 32;
/// More workers than this cannot tell each other about connections, nor can they do so for more doors.
pub const WORKERS: u32 = 10;
pub const MOST_WORKERS: usize = 1 << WORKERS;

/// Nobody is let in any more, and whoever is here gets the last answer.
static IS_ENDING: AtomicBool = AtomicBool::new(false);
/// The same, because another server has taken over. Nobody is in a hurry then.
static IS_LEAVING: AtomicBool = AtomicBool::new(false);

/// What all workers use, whatever the configuration says.
pub struct Shared {
    /// One for each worker.
    pub loads: Vec<Load>,
    /// With this, the workers know what comes from HTTP/3 clients that one of them has let in.
    pub secret: [u8; 32],
    /// How many servers have had this place before.
    pub generation: u8,
}

/// What others see of a worker.
#[repr(align(64))]
pub struct Load {
    clients: AtomicUsize,
    ring: AtomicI32,
    mail: Mailbox,
}

impl Shared {
    pub fn new(workers: usize, secret: [u8; 32], generation: u8) -> io::Result<Self> {
        let load = |_| Ok(Load { clients: AtomicUsize::new(0), ring: AtomicI32::new(-1), mail: Mailbox::new()? });
        Ok(Self { loads: (0..workers).map(load).collect::<io::Result<_>>()?, secret, generation })
    }

    /// How many visitors there are.
    pub fn clients(&self) -> usize {
        self.loads.iter().map(|load| load.clients.load(Relaxed)).sum()
    }
}

struct Worker {
    number: usize,
    shared: &'static Shared,
    setup: Rc<Setup>,
    /// Those from before, for as long as somebody still gets an answer from them.
    old: Vec<Weak<Setup>>,
    /// Those that take the datagrams of a door, each by the door and the place of its socket there.
    endpoints: HashMap<(usize, usize), Rc<http3::Shared>>,
    /// How many visitors have come so far.
    visitors: Cell<u64>,
    handshakes: RefCell<Handshakes>,
}

thread_local! {
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

/// What a worker needs to begin. It says that it has begun by dropping `ready`.
pub struct Job {
    pub live: Arc<Live>,
    pub shared: &'static Shared,
    pub ready: mpsc::Sender<()>,
}

/// Serves clients until something fails that cannot be mended. First it becomes somebody else, drops `hired`, and waits for its job. It lets
/// nobody in until it is told.
pub fn run(number: usize, rights: Option<&Rights>, hired: mpsc::Sender<()>, job: &mpsc::Receiver<Job>) -> io::Result<()> {
    runtime::run(told, || {
        // The memory that it shares with the kernel is there now, and from here on it can reach no more than what visitors may see.
        rights.map(Rights::take).transpose()?;
        drop(hired);
        let Ok(Job { live, shared, ready }) = job.recv() else {
            // The server ends before it has begun, and has said why.
            loop {
                thread::park();
            }
        };
        here().look_at_clocks();
        employ(number, live, shared);
        begin(number, shared);
        drop(ready);
        Ok(())
    })
}

/// These two are calls of their own, so that what they need of the stack is free again while the worker runs.
#[inline(never)]
fn employ(number: usize, live: Arc<Live>, shared: &'static Shared) {
    let setup = Rc::new(Setup::new(live, None, number));
    let (old, endpoints, visitors, handshakes) = Default::default();
    WORKER.set(Some(Worker { number, shared, setup, old, endpoints, visitors, handshakes }));
}

#[inline(never)]
fn begin(number: usize, shared: &'static Shared) {
    let load = &shared.loads[number];
    load.ring.store(here().ring(), Relaxed);
    here().spawn(faults::ever(|| load.mail.read()));
    if number == 0 {
        here().spawn(faults::ever(tidy_stores));
    }
    look_after_applications();
}

/// Lets visitors in who come from now on.
fn listen(ears: Vec<Ear>) {
    read_datagrams();
    for Ear { door, place, connections, datagrams, ways } in ears {
        if let Some(socket) = connections {
            here().spawn(look_again(Arc::downgrade(&socket), door));
            here().spawn(faults::ever(move || accept(socket.clone(), door)));
        }
        if let Some(socket) = datagrams {
            with_worker_mut(|worker| worker.take_datagrams(socket, ways, door, place));
        }
    }
}

/// Asks applications whether they are well, for the configuration that holds now.
fn look_after_applications() {
    if let Some((setup, number, workers)) = with_worker(|worker| (worker.setup.clone(), worker.number, worker.shared.loads.len())) {
        check::start(&setup, number, workers);
    }
}

/// Reads at the ports for UDP services, for the configuration that holds now.
fn read_datagrams() {
    if let Some((setup, number, workers)) = with_worker(|worker| (worker.setup.clone(), worker.number, worker.shared.loads.len())) {
        udp::follow(&setup, number, workers);
    }
}

/// Throws out pages that nobody has asked for in a long time.
async fn tidy_stores() {
    loop {
        sleep(Duration::from_secs(5)).await;
        if let Some(setup) = current() {
            setup.live.stores.iter().for_each(|store| store.sweep(here().time()));
        }
    }
}

fn with_worker<T>(what: impl FnOnce(&Worker) -> T) -> Option<T> {
    WORKER.with_borrow(|worker| worker.as_ref().map(what))
}

fn with_worker_mut(what: impl FnOnce(&mut Worker)) {
    WORKER.with_borrow_mut(|worker| worker.as_mut().map(what));
}

/// Closes the connections to an application that nobody uses, in all workers.
pub fn let_go(name: &str, waiting: &std::sync::Weak<()>) {
    let Some(shared) = with_worker(|worker| worker.shared) else { return };
    for load in &shared.loads {
        let name = name.to_owned();
        load.mail.put(while_waiting(waiting.clone(), move || let_go_here(&name)));
    }
}

// A worker can read this after the request has finished and its connection is back in the pool.
fn while_waiting(waiting: std::sync::Weak<()>, release: impl FnOnce()) -> impl FnOnce() {
    move || {
        if waiting.strong_count() > 0 {
            release();
        }
    }
}

/// The same in this worker only, also where somebody still gets an answer from the configuration before.
pub fn let_go_here(name: &str) {
    with_worker(|worker| {
        worker.setup.let_go(name);
        worker.old.iter().filter_map(Weak::upgrade).for_each(|old| old.let_go(name));
    });
}

/// The configuration that holds from now on.
pub fn current() -> Option<Rc<Setup>> {
    with_worker(|worker| worker.setup.clone())
}

/// What a door answers with to datagrams of a connection that it does not know ends this connection, if it is one of its own. With the same
/// secret for all doors it would also end one at another door, and a stranger could ask for it.
fn secret_of(shared: &[u8; 32], door: SocketAddr) -> [u8; 32] {
    let mut secret = [0; 32];
    secret.copy_from_slice(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, shared), door.to_string().as_bytes()).as_ref());
    secret
}

/// The number of this worker, and what it shares with the others.
pub fn place() -> Option<(usize, &'static Shared)> {
    with_worker(|worker| (worker.number, worker.shared))
}

/// How many visitors have come to this worker so far, and their handshakes.
pub fn arrivals() -> Option<(u64, Handshakes)> {
    with_worker(|worker| (worker.visitors.get(), worker.handshakes.borrow().clone()))
}

pub fn is_ending() -> bool {
    IS_ENDING.load(Relaxed)
}

/// Whether everybody should go somewhere else for the next answer.
pub fn is_leaving() -> bool {
    IS_LEAVING.load(Relaxed) || is_ending()
}

/// Whether a visitor has to leave at once if it waits for nothing, because nobody is served any more where it came in, or because its
/// certificate has ended.
pub fn is_over(visitor: &Visitor) -> bool {
    let has_ended = visitor.secure.as_ref().is_some_and(|secure| secure.has_ended());
    is_ending() || has_ended || with_worker(|worker| worker.setup.live.door(visitor).is_none()) == Some(true)
}

/// Whether this answer should be the last one on a connection.
pub fn is_last(visitor: &Visitor) -> bool {
    is_leaving() || is_over(visitor)
}

/// Whether nobody may come in here any more, be it with connections or with datagrams.
fn is_closed(door: usize) -> bool {
    is_leaving() || with_worker(|worker| worker.setup.live.door_at(door).is_none()) == Some(true)
}

pub fn is_closed_for_quic(door: usize) -> bool {
    is_ending() || with_worker(|worker| worker.setup.live.door_at(door).is_none_or(|door| !door.has_quic)) == Some(true)
}

impl Shared {
    /// Has one worker do something.
    pub fn tell(&self, worker: usize, letter: impl FnOnce() + Send + 'static) {
        self.loads[worker].mail.put(letter);
    }

    /// Has all workers do something, and waits until all of them have done it. Returns whether that worked. No worker may call this,
    /// because it would wait for itself.
    pub fn tell_all(&self, letter: impl FnMut(usize) -> Box<dyn FnOnce() + Send>) -> bool {
        self.tell_all_within(PATIENCE, letter)
    }

    pub fn tell_all_within(&self, time: Duration, mut letter: impl FnMut(usize) -> Box<dyn FnOnce() + Send>) -> bool {
        let (is_done, all_done) = mpsc::channel::<()>();
        for (number, load) in self.loads.iter().enumerate() {
            let (letter, is_done) = (letter(number), is_done.clone());
            load.mail.put(move || {
                letter();
                drop(is_done);
            });
        }
        drop(is_done);
        // It ends with an error when nobody can say anything any more.
        all_done.recv_timeout(time) == Err(mpsc::RecvTimeoutError::Disconnected)
    }

    /// Goes on with another configuration. Visitors who are here notice nothing, unless their door is gone.
    pub fn change(&self, live: &Arc<Live>, ears: Vec<Vec<Ear>>) -> bool {
        // Before somebody comes in at a new door, everybody knows it.
        let is_known = self.tell_all(|_| {
            let live = live.clone();
            Box::new(move || change(live))
        });
        is_known && self.listen(ears)
    }

    /// Lets visitors in at these doors, each worker at its own.
    pub fn listen(&self, ears: Vec<Vec<Ear>>) -> bool {
        let mut ears = ears.into_iter();
        self.tell_all(|_| {
            let ears = ears.next().unwrap_or_default();
            Box::new(move || listen(ears))
        })
    }

    /// Lets nobody in any more, because another server does. Those who are here get all that they have asked for. The datagrams for
    /// their connections come in on these ways from now on, each with its door and its place.
    pub fn leave(&self, ways: Vec<Vec<(usize, usize, Arc<OwnedFd>)>>) {
        IS_LEAVING.store(true, Relaxed);
        let mut ways = ways.into_iter();
        self.tell_all(|_| {
            let ways = ways.next().unwrap_or_default();
            Box::new(move || leave(ways))
        });
    }

    /// Goes on as before, because the other server is gone.
    pub fn come_back(&self, ears: Vec<Vec<Ear>>) {
        IS_LEAVING.store(false, Relaxed);
        self.tell_all(|_| {
            Box::new(|| {
                with_worker_mut(|worker| {
                    worker.endpoints.values().for_each(|endpoint| endpoint.come_back());
                    worker.renew_endpoints();
                });
            })
        });
        self.listen(ears);
    }

    /// Nobody is left who gets datagrams from this server before.
    pub fn forget(&self, generation: u8) {
        self.tell_all(|_| {
            Box::new(move || _ = with_worker(|worker| worker.endpoints.values().for_each(|endpoint| endpoint.forget(generation))))
        });
    }

    /// Lets nobody in any more. Whoever waits for nothing has to leave, and the others get their answers.
    pub fn end(&self) {
        IS_ENDING.store(true, Relaxed);
        self.wake();
    }

    /// Has everybody look again at what they wait for.
    pub fn wake(&self) {
        self.tell_all(|_| Box::new(|| here().wake_all()));
    }

    /// Writes down what has happened until now.
    pub fn write_logs(&self) {
        self.tell_all(|_| Box::new(|| _ = with_worker(Worker::write_logs)));
    }
}

/// How long the others wait for a worker that does not answer.
const PATIENCE: Duration = Duration::from_secs(10);

fn change(live: Arc<Live>) {
    let Some((old, number)) = with_worker(|worker| (worker.setup.clone(), worker.number)) else { return };
    let setup = Rc::new(Setup::new(live, Some(&old), number));
    let is_less = old.live.doors.iter().flatten().count()
        > setup.live.doors.iter().zip(&old.live.doors).filter(|(new, old)| new.is_some() && old.is_some()).count();
    with_worker_mut(|worker| {
        worker.setup = setup;
        worker.old.retain(|old| old.strong_count() > 0);
        worker.old.push(Rc::downgrade(&old));
        worker.renew_endpoints();
    });
    look_after_applications();
    if is_less {
        here().wake_all();
    }
}

fn leave(ways: Vec<(usize, usize, Arc<OwnedFd>)>) {
    with_worker(|worker| {
        for (&(door, place), endpoint) in &worker.endpoints {
            let way = ways.iter().find(|way| (way.0, way.1) == (door, place));
            endpoint.leave(way.map(|(_, _, way)| way.clone()));
        }
    });
    read_datagrams();
    here().wake_all();
}

/// Lets visitors in until the door is closed.
async fn accept(socket: Arc<OwnedFd>, door: usize) {
    while !is_closed(door) {
        let asked = here().ask(Ask::Accept(socket.as_raw_fd()), Keep::Nothing);
        let last = loop {
            let (result, _) = poll_fn(|_| {
                if is_closed(door) {
                    asked.stop();
                }
                asked.next().map_or(Poll::Pending, Poll::Ready)
            })
            .await;
            if result >= 0 {
                with_worker(|worker| worker.place(result, door));
            }
            if asked.is_over() {
                break result;
            }
        };
        if last < 0 && !is_closed(door) {
            // Mostly there are too many open files. Trying again at once would only spin.
            sleep(Duration::from_millis(10)).await;
        }
    }
    // Whoever has knocked before that still gets in, if no other server is there for that.
    while !IS_LEAVING.load(Relaxed)
        && let Some(descriptor) = net::accept(&*socket)
    {
        with_worker(|worker| worker.place(descriptor, door));
    }
}

/// Lets in who has knocked while another server went. The kernel wakes one of those who wait at a door, and for a moment that can be one
/// who is gone already, whose visitor nobody would hear of until the next one comes.
async fn look_again(socket: std::sync::Weak<OwnedFd>, door: usize) {
    let mut pause = Duration::from_millis(1);
    while pause < Duration::from_secs(4) {
        sleep(pause).await;
        pause *= 2;
        // Nobody else may keep a door open that is closed.
        let Some(socket) = socket.upgrade().filter(|_| !is_closed(door)) else { return };
        while let Some(descriptor) = net::accept(&*socket) {
            with_worker(|worker| worker.place(descriptor, door));
        }
    }
}

/// Gets a connection from another worker, or one that another worker could not get.
fn told(what: u32, descriptor: i32, heard: bool) {
    let (place, door) = (what as usize & (MOST_WORKERS - 1), what as usize >> WORKERS);
    with_worker(|worker| {
        if !heard {
            worker.shared.loads[place].clients.fetch_sub(1, Relaxed);
            worker.shared.loads[worker.number].clients.fetch_add(1, Relaxed);
        }
        worker.begin(descriptor, door);
    });
}

/// Counts a client for as long as it is served.
pub struct Counted(&'static Load);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Relaxed);
    }
}

impl Worker {
    /// One more client is served here, without another worker having a say in it.
    fn count(&self) -> Counted {
        let load = &self.shared.loads[self.number];
        load.clients.fetch_add(1, Relaxed);
        Counted(load)
    }

    /// Chooses who serves a new client. The kernel spreads few connections unevenly, and the slowest answers come from the worker
    /// with the most.
    fn place(&self, descriptor: RawFd, door: usize) {
        let loads = &self.shared.loads;
        let clients = |n: usize| loads[n].clients.load(Relaxed);
        let own = clients(self.number);
        let place = if own == 0 {
            self.number
        } else if own == 1 {
            // Give idle workers a first client before taking a second. Limit the search on large machines.
            (1..loads.len().min(33))
                .map(|n| (self.number + n) % loads.len())
                .find(|&n| clients(n) == 0 && loads[n].ring.load(Relaxed) >= 0)
                .unwrap_or(self.number)
        } else {
            // Looking at a few of the others is nearly as good as looking at all of them, and costs less.
            let others = (0..4.min(loads.len() - 1)).map(|n| (self.number + 1 + (own + n) % (loads.len() - 1)) % loads.len());
            let least = others.filter(|&n| loads[n].ring.load(Relaxed) >= 0).min_by_key(|&n| clients(n));
            least.filter(|&n| own > clients(n) + own / EVEN).unwrap_or(self.number)
        };
        loads[place].clients.fetch_add(1, Relaxed);
        if place == self.number {
            self.begin(descriptor, door);
        } else {
            here().tell(loads[place].ring.load(Relaxed), (place | door << WORKERS) as u32, descriptor);
        }
    }

    fn visitor(&self, door: usize, peer: SocketAddr, server: SocketAddr, secure: Option<Box<Secure>>) -> Visitor {
        self.visitors.set(self.visitors.get() + 1);
        let number = self.visitors.get() * self.shared.loads.len() as u64 + self.number as u64;
        Visitor { door: door as u32, number, secure, ..Visitor::new(peer, server) }
    }

    /// Has the datagrams of a door looked after.
    fn take_datagrams(&mut self, socket: Arc<OwnedFd>, ways: Ways, door: usize, place: usize) {
        let live = &self.setup.live;
        let Some(&Door { address: Some(address), listener, .. }) = live.door_at(door) else { return };
        // Whoever has the door already goes on.
        if self.endpoints.get(&(door, place)).is_some_and(|endpoint| !endpoint.is_over()) {
            return;
        }
        let home = Home { worker: place as u8, generation: self.shared.generation };
        let secret = secret_of(&self.shared.secret, address);
        if let Some(port) = live.ports.at(listener)
            && let Some(endpoint) = http3::start(socket, ways, door, port.tls.quic(), self.setup.times(listener), home, secret)
        {
            self.endpoints.insert((door, place), endpoint);
        }
    }

    /// Those who come from now on get the certificates and the times of the new configuration.
    fn renew_endpoints(&mut self) {
        self.endpoints.retain(|_, endpoint| !endpoint.is_over());
        for (&(door, _), endpoint) in &self.endpoints {
            let listener = self.setup.live.door_at(door).filter(|door| door.has_quic).map(|door| door.listener);
            match listener.and_then(|listener| Some((self.setup.live.ports.at(listener)?, listener))) {
                Some((port, listener)) => endpoint.renew(port.tls.quic(), self.setup.times(listener)),
                None => endpoint.ring(),
            }
        }
    }

    fn write_logs(&self) {
        self.old.iter().filter_map(Weak::upgrade).chain([self.setup.clone()]).for_each(|setup| setup.write_logs());
    }

    /// Starts to serve a client.
    fn begin(&self, descriptor: RawFd, door: usize) {
        let counted = Counted(&self.shared.loads[self.number]);
        let socket = Socket::accepted(descriptor);
        let live = &self.setup.live;
        memory::watch();
        if memory::is_used_up() {
            return;
        }
        let (peer, server) = match live.door_at(door) {
            // Whoever may open a local socket is on this machine.
            Some(Door { address: None, .. }) => (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            known => {
                // Without an address, it has left again.
                let Ok(peer) = net::peer(descriptor) else { return };
                let exact = known.and_then(|door| door.address).filter(|address| !address.ip().is_unspecified());
                let Some(server) = exact.or_else(|| net::own(descriptor).ok()) else { return };
                (peer, server)
            }
        };
        let visitor = self.visitor(door, peer, server, None);
        // The door may have been closed since then, and another one taken its place.
        let Some(door) = live.door(&visitor) else { return };
        let port = live.ports.at(door.listener).cloned();
        let listener = &live.config.listeners[door.listener];
        let way = (!listener.streams.is_empty()).then(|| tcp::Way { setup: self.setup.clone(), listener: door.listener });
        if listener.proxy {
            here().spawn(introduce(socket, visitor, port, way, counted));
        } else {
            meet(socket, visitor, port, way, Part::EMPTY, counted);
        }
    }
}

/// Somebody who has come with datagrams, for as long as the connection lasts.
pub struct Guest {
    pub connection: Rc<streams::Connection>,
    _counted: Counted,
}

/// Counts a client of a UDP service.
pub fn count() -> Option<Counted> {
    with_worker(Worker::count)
}

/// Lets somebody in who speaks HTTP/3. Such clients stay with the worker that got their first datagram.
pub fn guest(door: usize, arrival: Arrival) -> Guest {
    let found = with_worker(|worker| {
        let live = &worker.setup.live;
        let known = live.door_at(door);
        let mut server = known.and_then(|door| door.address).unwrap_or(arrival.from);
        arrival.to.into_iter().for_each(|ip| server.set_ip(ip));
        let port = known.and_then(|door| live.ports.at(door.listener));
        let secure = port.map(|port| Box::new(Secure::with_quic(arrival.handshake, port)));
        secure.iter().for_each(|secure| worker.handshakes.borrow_mut().add(secure));
        Guest { connection: streams::Connection::new(worker.visitor(door, arrival.from, server, secure)), _counted: worker.count() }
    });
    found.expect("only a worker has visitors")
}

/// Begins with a visitor of whom these bytes have come already. With a `way`, it may be one who is sent on.
pub fn meet(socket: Socket, visitor: Visitor, port: Option<Arc<Port>>, way: Option<tcp::Way>, came: Part, counted: Counted) {
    match (way, port) {
        (Some(way), port) => here().spawn(tcp::sort(socket, visitor, port, way, came, counted)),
        (None, Some(port)) => here().spawn(greet(socket, visitor, port, came, counted)),
        (None, None) => here().spawn(http1::serve(socket, visitor, came, counted)),
    };
}

/// Gives a visitor as long as anybody has of whom nothing is known yet.
fn limit(visitor: &Visitor) {
    if let Some(setup) = current() {
        here().limit(setup.times_for(visitor).head);
    }
}

/// Lets the server in front say who the visitor is, before anything else is read.
async fn introduce(socket: Socket, mut visitor: Visitor, port: Option<Arc<Port>>, way: Option<tcp::Way>, counted: Counted) {
    limit(&visitor);
    let mut came = Part::EMPTY;
    let (used, said) = loop {
        match told::read(&came) {
            told::Read::Told(used, said) => break (used, said),
            told::Read::Bad => return complain(&visitor),
            told::Read::Partial => {}
        }
        match socket.receive().await {
            // Some look whether there is somebody, and leave again.
            Ok(part) if part.is_empty() => return,
            Ok(part) if came.is_empty() => came = part,
            Ok(part) => came.append(&part),
            Err(_) => return,
        }
    };
    came.skip(used);
    visitor.told = said.map(Box::new);
    meet(socket, visitor, port, way, came, counted);
}

/// Says that somebody has come to a door where only servers may come that say who their visitor is. Once a minute is enough.
fn complain(visitor: &Visitor) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let (now, last) = (clock::now() / 60_000 + 1, LAST.load(Relaxed));
    if now != last && LAST.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
        let (server, peer) = (visitor.server, visitor.peer.ip());
        say::warning!(
            "{server}: {peer} did not begin with the PROXY protocol, so its connection was closed. Have the server in front send it, or \
             take the word \"proxy\" out of the line with \"listen\""
        );
    }
}

/// Goes through the handshake with somebody of whom these bytes have come already. Returns what has come behind it, or nothing if it
/// has failed.
pub async fn encrypt(socket: &mut Socket, visitor: &mut Visitor, port: &Port, came: Part) -> Option<Part> {
    Turn::to_begin_heavy().await;
    // Nobody waits for the keys of somebody whose time was up before the turn came.
    let first = if here().is_late() {
        None
    } else {
        // Nobody knows the site yet. Whoever names an address that they have not reached only gets to see another certificate.
        let connection = port.tls.connection(Some(visitor.reached(None).ip()));
        socket.encrypt(connection, came).await.ok()
    };
    let Some(first) = first else {
        with_worker(|worker| worker.handshakes.borrow_mut().failed += 1);
        return None;
    };
    visitor.secure = socket.with_tls(|connection| Box::new(Secure::new(connection, port)));
    visitor.secure.iter().for_each(|secure| _ = with_worker(|worker| worker.handshakes.borrow_mut().add(secure)));
    Some(first)
}

/// Goes through the handshake with a new client, and finds out what it speaks. All that is needed for it is given back then:
/// another task serves the client.
async fn greet(mut socket: Socket, mut visitor: Visitor, port: Arc<Port>, mut came: Part, counted: Counted) {
    limit(&visitor);
    if came.is_empty() {
        let Ok(first) = socket.receive().await else { return };
        came = first;
    }
    // Some speak HTTP at a port for HTTPS. They are told where to go.
    if !came.is_empty() && !came[0].is_ascii_uppercase() {
        let Some(first) = encrypt(&mut socket, &mut visitor, &port, came).await else { return };
        came = first;
    }
    if came.is_empty() && visitor.secure.is_none() {
        return;
    }
    if socket.with_tls(|connection| connection.alpn() == Some(b"h2")) == Some(true) {
        here().spawn(http2::serve(socket, visitor, came, counted));
    } else {
        here().spawn(http1::serve(socket, visitor, came, counted));
    }
}

#[test]
fn a_late_message_does_not_close_a_returned_connection() {
    let request = Arc::new(());
    let closed = Cell::new(0);
    let message = || while_waiting(Arc::downgrade(&request), || closed.set(closed.get() + 1));
    let early = message();
    let late = message();
    early();
    assert_eq!(closed.get(), 1);
    drop(request);
    late();
    assert_eq!(closed.get(), 1);
}

#[test]
fn a_quiet_worker_keeps_closing_files_after_two_reloads() {
    use crate::runtime::tests::{in_both, task_count};
    use crate::why::Quotes;
    use std::{path::Path, sync::LazyLock, time::Instant};

    static SHARED: LazyLock<Shared> = LazyLock::new(|| Shared::new(1, [0; 32], 0).unwrap());

    async fn visit() -> (bool, bool, usize) {
        let mut checked = config::report::check_text("jetgate.conf", "log off\nrules off\nhttp://example.org { files . }\n".to_owned(), "");
        let config = checked.config.take().unwrap();
        let place = |at| checked.sources.place(at);
        let live = Live::new(config, Path::new("."), &place, &|cfg| Arc::new(Quotes::new(cfg, &checked)), None, true).unwrap();
        let live = Arc::new(live);
        employ(0, live.clone(), &SHARED);
        let before = task_count();
        let old = current().unwrap();
        let path = std::env::current_exe().unwrap();
        let file = old.look(path.as_os_str().as_encoded_bytes(), None, false);
        assert!(file.file().is_some());
        let entry = Rc::downgrade(&file);
        drop(file);
        let previous = Rc::downgrade(&old);
        drop(old);
        change(live.clone());
        change(live);
        let start = Instant::now();
        while previous.strong_count() != 0 && start.elapsed() < Duration::from_secs(5) {
            sleep(Duration::from_millis(20)).await;
        }
        // The first configuration can go. The file stays for reuse, with just one task to close it later.
        let result = (previous.strong_count() == 0, entry.strong_count() > 0, task_count() - before);
        WORKER.set(None);
        result
    }
    assert_eq!(in_both(visit), [(true, true, 1); 2]);
}
