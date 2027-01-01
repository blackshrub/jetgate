//! Addresses of names that come with a request, as in `app {host}:8080`.
//!
//! Anybody can make up such a name, and the DNS that answers for it may take as long as it likes. So no worker waits for it: everybody else
//! on that worker would wait too.
use crate::{containers, net, runtime, server};
use std::{
    io::{self, ErrorKind},
    mem,
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

/// Addresses are looked up again when somebody needs them after this time.
const FRESH: Duration = Duration::from_secs(10);
/// Until then they serve while that goes on. Later somebody else may have them.
const USABLE: Duration = Duration::from_secs(60);
/// So many new names may be looked up at the same time.
const NEW: usize = 64;
/// With those that had an address before. Made-up names cannot take their place.
const MOST: usize = 96;
static UNDER_WAY: AtomicUsize = AtomicUsize::new(0);

pub struct Sought {
    name: String,
    port: u16,
    known: Arc<Mutex<Known>>,
}

#[derive(Default)]
struct Known {
    addresses: Vec<SocketAddr>,
    since: Option<Instant>,
    is_under_way: bool,
    /// Calls those who wait for the first addresses.
    waiting: Vec<Box<dyn FnOnce() + Send>>,
}

/// A place among the names that are looked up.
struct Room;

impl Room {
    fn take(most: usize) -> Option<Self> {
        UNDER_WAY.fetch_update(Relaxed, Relaxed, |count| (count < most).then_some(count + 1)).ok().map(|_| Self)
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        UNDER_WAY.fetch_sub(1, Relaxed);
    }
}

fn lock(known: &Mutex<Known>) -> MutexGuard<'_, Known> {
    known.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Known {
    fn is_younger_than(&self, time: Duration) -> bool {
        self.since.is_some_and(|since| since.elapsed() < time)
    }
}

impl Sought {
    pub fn new(name: &str, port: u16) -> Self {
        Self { name: name.to_owned(), port, known: Arc::default() }
    }

    /// Whether it has led somewhere.
    pub fn is_found(&self) -> bool {
        !lock(&self.known).addresses.is_empty()
    }

    /// The addresses of the name, within the time that the task may wait.
    pub async fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        let inside = containers::addresses(&self.name);
        if !inside.is_empty() {
            return Ok(inside.into_iter().map(|address| (address, self.port).into()).collect());
        }
        let call = {
            let mut known = lock(&self.known);
            if !known.is_under_way && !known.is_younger_than(FRESH) {
                let has_begun = self.look_up(&mut known);
                // Without room for it, those from before are the best guess.
                has_begun.or_else(|e| if known.addresses.is_empty() { Err(e) } else { Ok(()) })?;
            }
            if !known.is_under_way || !known.addresses.is_empty() && known.is_younger_than(USABLE) {
                return Ok(known.addresses.clone());
            }
            let (worker, shared) = server::place().ok_or(ErrorKind::NotFound)?;
            let (call, make) = runtime::call();
            known.waiting.push(Box::new(move || shared.tell(worker, make)));
            call
        };
        call.wait().await?;
        Ok(lock(&self.known).addresses.clone())
    }

    fn look_up(&self, known: &mut Known) -> io::Result<()> {
        let most = if known.addresses.is_empty() { NEW } else { MOST };
        let room = Room::take(most).ok_or_else(|| io::Error::other("too many names are looked up at the moment"))?;
        let (name, port, theirs) = (self.name.clone(), self.port, self.known.clone());
        let work = move || {
            let _room = room;
            // A worker has started it, which may have a core of its own that it needs for its visitors.
            net::stay_on(net::cores());
            let found = (&*name, port).to_socket_addrs().map(Vec::from_iter).unwrap_or_default();
            let mut known = lock(&theirs);
            // While nobody answers, the old addresses are the best guess.
            if !found.is_empty() {
                known.addresses = found;
                known.addresses.sort();
                known.addresses.dedup();
            }
            (known.since, known.is_under_way) = (Some(Instant::now()), false);
            let waiting = mem::take(&mut known.waiting);
            drop(known);
            waiting.into_iter().for_each(|call| call());
        };
        thread::Builder::new().name("names".to_owned()).spawn(work)?;
        known.is_under_way = true;
        Ok(())
    }
}
