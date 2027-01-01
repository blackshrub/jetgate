//! Addresses of names that come with a request, as in `app {host}:8080`.
//!
//! Anybody can make up such a name, and the DNS that answers for it may take as long as it likes. So no worker waits for it: everybody else
//! on that worker would wait too.
use crate::{containers, net, runtime, server};
use std::{
    cell::{Cell, Ref, RefCell},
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
    inside: RefCell<Inside>,
    /// The worker can use a fresh answer without taking the lock.
    dns: Cell<(Option<Instant>, u64)>,
}

/// A busy name need not take the lock of the container list for every request.
#[derive(Default)]
struct Inside {
    checked: u64,
    changed: u64,
    addresses: Vec<SocketAddr>,
}

#[derive(Default)]
struct Known {
    addresses: Vec<SocketAddr>,
    since: Option<Instant>,
    is_under_way: bool,
    retired: bool,
    revision: u64,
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

    fn answered(&mut self, mut found: Vec<SocketAddr>) {
        // While nobody answers, the old addresses are the best guess.
        if !found.is_empty() {
            found.sort();
            found.dedup();
            // The very first connection is already waiting with the current revision.
            if !self.retired && !self.addresses.is_empty() && self.addresses != found {
                self.revision = self.revision.wrapping_add(1);
            }
            self.addresses = found;
        }
        (self.since, self.is_under_way, self.retired) = (Some(Instant::now()), false, false);
    }
}

impl Sought {
    pub fn new(name: &str, port: u16) -> Self {
        Self { name: name.to_owned(), port, known: Arc::default(), inside: RefCell::default(), dns: Cell::default() }
    }

    fn inside(&self) -> Ref<'_, Inside> {
        let now = containers::revision();
        if self.inside.borrow().checked != now {
            let mut inside = self.inside.borrow_mut();
            let addresses: Vec<SocketAddr> = containers::addresses(&self.name).into_iter().map(|ip| (ip, self.port).into()).collect();
            if addresses != inside.addresses {
                inside.addresses = addresses;
                inside.changed = now;
            }
            inside.checked = now;
        }
        self.inside.borrow()
    }

    /// A request may use the same connection for hours without asking for addresses again.
    pub fn revision(&self, for_request: bool) -> u64 {
        let inside = self.inside();
        let (since, mut revision) = self.dns.get();
        if for_request && inside.addresses.is_empty() && since.is_none_or(|at| at.elapsed() >= FRESH) {
            let mut known = lock(&self.known);
            if !known.addresses.is_empty() {
                self.refresh(&mut known);
            }
            revision = known.revision;
            self.dns.set((known.since, revision));
        }
        inside.changed.wrapping_add(revision)
    }

    /// The name had an address before. Without room for a lookup, that address still serves.
    fn refresh(&self, known: &mut Known) {
        if !known.is_under_way && !known.is_younger_than(FRESH) {
            let _ = self.look_up(known);
        }
        if known.is_under_way && !known.retired && !known.is_younger_than(USABLE) {
            // New connections now wait for the answer. Put them all in the next revision, just once.
            known.revision = known.revision.wrapping_add(1);
            known.retired = true;
        }
    }

    /// Whether it has led somewhere.
    pub fn is_found(&self) -> bool {
        !self.inside().addresses.is_empty() || !lock(&self.known).addresses.is_empty()
    }

    /// The addresses of the name, within the time that the task may wait.
    pub async fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        {
            let inside = self.inside();
            if !inside.addresses.is_empty() {
                return Ok(inside.addresses.clone());
            }
        }
        let call = {
            let mut known = lock(&self.known);
            if !known.addresses.is_empty() {
                self.refresh(&mut known);
            } else if !known.is_under_way && !known.is_younger_than(FRESH) {
                self.look_up(&mut known)?;
            }
            if !known.is_under_way || !known.addresses.is_empty() && !known.retired {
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
            known.answered(found);
            let waiting = mem::take(&mut known.waiting);
            drop(known);
            waiting.into_iter().for_each(|call| call());
        };
        thread::Builder::new().name("names".to_owned()).spawn(work)?;
        known.is_under_way = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_request_checks_the_name_even_with_an_open_connection() {
        // A numeric name lets the system answer locally.
        let name = Sought::new("127.0.0.1", 8077);
        let (done, wait) = std::sync::mpsc::channel();
        {
            let mut known = lock(&name.known);
            known.answered(vec!["127.0.0.2:8077".parse().unwrap()]);
            known.since = Some(Instant::now() - FRESH);
            known.waiting.push(Box::new(move || done.send(()).unwrap()));
        }
        let old = name.revision(false);
        assert!(!lock(&name.known).is_under_way);
        assert_eq!(name.revision(true), old);
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_ne!(name.revision(true), old);
        assert_eq!(lock(&name.known).addresses, ["127.0.0.1:8077".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn only_a_change_or_a_long_wait_retires_connections() {
        let (a, b) = ("127.0.0.1:80".parse().unwrap(), "127.0.0.2:80".parse().unwrap());
        let name = Sought::new("shop.example", 80);
        let mut known = lock(&name.known);
        let first = known.revision;
        known.answered(vec![a, b]);
        known.answered(vec![b, a, b]);
        known.answered(Vec::new());
        assert_eq!(known.addresses, [a, b]);
        assert_eq!(known.revision, first);

        known.is_under_way = true;
        known.since = Some(Instant::now() - USABLE);
        name.refresh(&mut known);
        let waiting = known.revision;
        assert_ne!(waiting, first);
        assert!(known.retired);
        name.refresh(&mut known);
        known.answered(vec![a]);
        assert!(!known.retired);
        assert_eq!(known.revision, waiting);
        assert_eq!(known.addresses, [a]);
    }
}
