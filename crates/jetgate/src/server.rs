//! Takes new connections, and gives each to the worker that has the fewest.
use crate::{
    http1, http2, http3,
    known::Visitor,
    net,
    part::Part,
    runtime::{self, Ask, Keep, Turn, here, sleep},
    secure::{Port, Secure},
    setup::{Live, Setup},
    socket::Socket,
};
use protocols::http3::Arrival;
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicUsize, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};

/// How many requests take as long as a handshake.
const HANDSHAKE: u32 = 16;
/// More workers than this cannot tell each other about connections, nor can they do so for more doors.
const WORKERS: u32 = 10;
pub const MOST_WORKERS: usize = 1 << WORKERS;
/// The last number would mean something else to the runtime.
pub const MOST_DOORS: usize = (1 << (24 - WORKERS)) - 1;

/// Where visitors come in.
pub struct Door {
    /// Nothing for a local socket.
    pub address: Option<SocketAddr>,
    /// The number that the configuration has for it.
    pub listener: usize,
    /// It takes datagrams too.
    pub has_quic: bool,
}

/// What a worker has of a door.
pub struct Ear {
    pub connections: OwnedFd,
    pub datagrams: Option<OwnedFd>,
}

/// What all workers use.
pub struct Shared {
    pub live: Arc<Live>,
    pub doors: Vec<Door>,
    /// One for each worker.
    pub loads: Vec<Load>,
    /// With this, the workers know what comes from HTTP/3 clients that one of them has let in.
    pub secret: [u8; 32],
}

/// What the other workers see of a worker.
#[repr(align(64))]
pub struct Load {
    clients: AtomicUsize,
    ring: AtomicI32,
}

impl Default for Load {
    fn default() -> Self {
        Self { clients: AtomicUsize::new(0), ring: AtomicI32::new(-1) }
    }
}

struct Worker {
    number: usize,
    shared: &'static Shared,
    setup: Rc<Setup>,
    /// How many visitors have come so far.
    visitors: Cell<u64>,
}

thread_local! {
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

/// Serves clients until something fails that cannot be mended. Calls `ready` when it has all it needs.
pub fn run(number: usize, ears: Vec<Ear>, shared: &'static Shared, ready: impl FnOnce()) -> io::Result<()> {
    let setup = Rc::new(Setup::new(shared.live.clone()));
    WORKER.set(Some(Worker { number, shared, setup: setup.clone(), visitors: Cell::new(0) }));
    let gets_datagrams = ears.iter().any(|ear| ear.datagrams.is_some());
    runtime::run(told, gets_datagrams, || {
        for (door, ear) in ears.into_iter().enumerate() {
            here().spawn(accept(ear.connections, door));
            let listener = shared.doors[door].listener;
            if let Some((socket, port)) = ear.datagrams.zip(shared.live.ports.at(listener)) {
                http3::start(socket, door, port.tls.quic(), setup.times(listener), number, shared.secret);
            }
        }
        shared.loads[number].ring.store(here().ring(), Relaxed);
        if number == 0 && !shared.live.stores.is_empty() {
            here().spawn(tidy_stores());
        }
        ready();
    })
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

/// The configuration that holds from now on.
pub fn current() -> Option<Rc<Setup>> {
    with_worker(|worker| worker.setup.clone())
}

async fn accept(socket: OwnedFd, door: usize) {
    loop {
        let asked = here().ask(Ask::Accept(socket.as_raw_fd()), Keep::Nothing);
        loop {
            let (result, _) = poll_fn(|_| asked.next().map_or(Poll::Pending, Poll::Ready)).await;
            if result >= 0 {
                with_worker(|worker| worker.place(result, door));
            }
            if asked.is_over() {
                if result < 0 {
                    // Mostly there are too many open files. Trying again at once would only spin.
                    sleep(Duration::from_millis(10)).await;
                }
                break;
            }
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
    /// Chooses who serves a new client. The kernel spreads few connections unevenly, and the slowest answers come from the worker
    /// with the most.
    fn place(&self, descriptor: RawFd, door: usize) {
        let loads = &self.shared.loads;
        let clients = |n: usize| loads[n].clients.load(Relaxed);
        let own = clients(self.number);
        let place = if own == 0 {
            self.number
        } else {
            // Looking at a few of the others is nearly as good as looking at all of them, and costs less.
            let others = (0..4.min(loads.len() - 1)).map(|n| (self.number + 1 + (own + n) % (loads.len() - 1)) % loads.len());
            let least = others.filter(|&n| loads[n].ring.load(Relaxed) >= 0).min_by_key(|&n| clients(n));
            least.filter(|&n| own > clients(n) + own / 8).unwrap_or(self.number)
        };
        loads[place].clients.fetch_add(1, Relaxed);
        if place == self.number {
            self.begin(descriptor, door);
        } else {
            here().tell(loads[place].ring.load(Relaxed), (place | door << WORKERS) as u32, descriptor);
        }
    }

    fn visitor(&self, door: &Door, peer: SocketAddr, server: SocketAddr, secure: Option<Box<Secure>>) -> Visitor {
        self.visitors.set(self.visitors.get() + 1);
        let number = self.visitors.get() * self.shared.loads.len() as u64 + self.number as u64;
        let (listener, has_quic) = (door.listener, door.has_quic);
        Visitor { peer, server, listener, number, requests: Cell::new(0), secure, has_quic, told_quic: Cell::new(usize::MAX) }
    }

    /// Starts to serve a client.
    fn begin(&self, descriptor: RawFd, door: usize) {
        let counted = Counted(&self.shared.loads[self.number]);
        let socket = Socket::accepted(descriptor);
        let door = &self.shared.doors[door];
        let (peer, server) = match door.address {
            Some(address) => {
                // Without an address, it has left again.
                let Ok(peer) = net::peer(descriptor) else { return };
                let is_exact = !address.ip().is_unspecified();
                (peer, if is_exact { address } else { net::own(descriptor).unwrap_or(address) })
            }
            // Whoever may open a local socket is on this machine.
            None => (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        };
        let visitor = self.visitor(door, peer, server, None);
        match self.setup.live.ports.at(door.listener) {
            Some(port) => here().spawn(greet(socket, visitor, port.clone(), counted)),
            None => here().spawn(http1::serve(socket, visitor, Part::EMPTY, counted)),
        };
    }
}

/// Somebody who has come with datagrams, for as long as the connection lasts.
pub struct Guest {
    pub visitor: Rc<Visitor>,
    _counted: Counted,
}

/// Lets somebody in who speaks HTTP/3. Such clients stay with the worker that got their first datagram.
pub fn guest(door: usize, arrival: Arrival) -> Guest {
    let found = with_worker(|worker| {
        let (load, door) = (&worker.shared.loads[worker.number], &worker.shared.doors[door]);
        load.clients.fetch_add(1, Relaxed);
        let mut server = door.address.unwrap_or(arrival.from);
        arrival.to.into_iter().for_each(|ip| server.set_ip(ip));
        let port = worker.setup.live.ports.at(door.listener);
        let secure = port.map(|port| Box::new(Secure::with_quic(arrival.handshake, port)));
        Guest { visitor: Rc::new(worker.visitor(door, arrival.from, server, secure)), _counted: Counted(load) }
    });
    found.expect("only a worker has visitors")
}

/// Goes through the handshake with a new client, and finds out what it speaks. All that is needed for it is given back then:
/// another task serves the client.
async fn greet(mut socket: Socket, mut visitor: Visitor, port: Arc<Port>, counted: Counted) {
    if let Some(setup) = current() {
        here().limit(setup.times(visitor.listener).head);
    }
    let Ok(mut came) = socket.receive().await else { return };
    // Some speak HTTP at a port for HTTPS. They are told where to go.
    if !came.is_empty() && !came[0].is_ascii_uppercase() {
        Turn::to_begin(HANDSHAKE).await;
        let connection = port.tls.connection(Some(visitor.server.ip()));
        match socket.encrypt(connection, came).await {
            Ok(first) => came = first,
            Err(_) => return,
        }
    }
    visitor.secure = socket.with_tls(|connection| Box::new(Secure::new(connection, &port)));
    if came.is_empty() && visitor.secure.is_none() {
        return;
    }
    if socket.with_tls(|connection| connection.alpn() == Some(b"h2")) == Some(true) {
        here().spawn(http2::serve(socket, visitor, came, counted));
    } else {
        here().spawn(http1::serve(socket, visitor, came, counted));
    }
}
