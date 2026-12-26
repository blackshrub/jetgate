//! Takes new connections, and gives each to the worker that has the fewest.
use crate::{
    application::Application,
    exchange::{self, Setup},
    files::Files,
    http1,
    net::{self, Address},
    runtime::{self, Ask, Keep, here, sleep},
    socket::Socket,
};
use firewall::engine::Firewall;
use std::{
    cell::RefCell,
    future::poll_fn,
    io,
    net::{SocketAddr, TcpListener},
    os::fd::{AsRawFd, RawFd},
    rc::Rc,
    sync::atomic::{AtomicI32, AtomicUsize, Ordering::Relaxed},
    task::Poll,
    time::Duration,
};

/// Who answers the requests that pass.
pub enum Origin {
    Application(Address),
    Files(Box<Files>),
}

/// What all workers use.
pub struct Shared {
    pub origin: Origin,
    pub firewall: Option<Firewall>,
    /// One for each worker.
    pub loads: Vec<Load>,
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
    address: SocketAddr,
    setup: Rc<Setup>,
}

thread_local! {
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

/// Serves clients until something fails that cannot be mended. Calls `ready` when it has all it needs.
pub fn run(number: usize, listener: TcpListener, shared: &'static Shared, ready: impl FnOnce()) -> io::Result<()> {
    let address = listener.local_addr()?;
    let origin = match &shared.origin {
        Origin::Application(address) => exchange::Origin::Application(Application::new(address.clone())),
        Origin::Files(files) => exchange::Origin::Files(files),
    };
    let setup = Rc::new(Setup::new(shared, origin));
    WORKER.set(Some(Worker { number, shared, address, setup: setup.clone() }));
    runtime::run(told, || {
        here().spawn(async move {
            if let exchange::Origin::Application(application) = &setup.origin {
                application.sweep().await;
            }
        });
        here().spawn(accept(listener));
        shared.loads[number].ring.store(here().ring(), Relaxed);
        ready();
    })
}

fn with_worker<T>(what: impl FnOnce(&Worker) -> T) -> Option<T> {
    WORKER.with_borrow(|worker| worker.as_ref().map(what))
}

async fn accept(listener: TcpListener) {
    loop {
        let asked = here().ask(Ask::Accept(listener.as_raw_fd()), Keep::Nothing);
        loop {
            let (result, _) = poll_fn(|_| asked.next().map_or(Poll::Pending, Poll::Ready)).await;
            if result >= 0 {
                with_worker(|worker| worker.place(result));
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
fn told(place: u32, descriptor: i32, heard: bool) {
    with_worker(|worker| {
        if !heard {
            worker.shared.loads[place as usize].clients.fetch_sub(1, Relaxed);
            worker.shared.loads[worker.number].clients.fetch_add(1, Relaxed);
        }
        worker.begin(descriptor);
    });
}

/// Counts a client for as long as it is served.
struct Counted(&'static Load);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Relaxed);
    }
}

impl Worker {
    /// Chooses who serves a new client. The kernel spreads few connections unevenly, and the slowest answers come from the worker
    /// with the most.
    fn place(&self, descriptor: RawFd) {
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
            self.begin(descriptor);
        } else {
            here().tell(loads[place].ring.load(Relaxed), place as u32, descriptor);
        }
    }

    /// Starts to serve a client.
    fn begin(&self, descriptor: RawFd) {
        let counted = Counted(&self.shared.loads[self.number]);
        let socket = Socket::accepted(descriptor);
        // Without an address, it has left again.
        let Ok(address) = net::peer(descriptor) else { return };
        let (setup, server) = (self.setup.clone(), self.address);
        here().spawn(async move {
            let _counted = counted;
            http1::serve(socket, address, server, setup).await;
        });
    }
}
