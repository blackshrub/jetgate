//! The addresses that visitors come in through. Each has a number that it keeps, also when the configuration changes.
use crate::{net, setup::Live};
use config::model::Address;
use std::{
    collections::HashSet,
    fs,
    io::{self, ErrorKind},
    iter,
    net::{SocketAddr, ToSocketAddrs},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

/// The last number would mean something else to the runtime.
pub const MOST: usize = (1 << (24 - crate::server::WORKERS)) - 1;

/// A door, as one configuration sees it.
#[derive(Clone)]
pub struct Door {
    /// Nothing for a local socket.
    pub address: Option<SocketAddr>,
    /// The number that the configuration has for it.
    pub listener: usize,
    /// It takes datagrams too.
    pub has_quic: bool,
}

/// What a worker gets of a door that has been opened. It holds on to it for as long as somebody comes in there.
pub struct Ear {
    pub door: usize,
    pub connections: Option<Arc<OwnedFd>>,
    pub datagrams: Option<Arc<OwnedFd>>,
}

/// What a configuration asks for, and how often it has asked for the same before.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Wanted {
    Address(SocketAddr, usize),
    Socket(PathBuf),
}

struct Known {
    wanted: Wanted,
    /// Port 0 means any free one, so this can be another address than the one that is wanted.
    address: Option<SocketAddr>,
    /// One for each worker, and none while it is closed.
    connections: Vec<Arc<OwnedFd>>,
    /// Without HTTP/3, they are left from before, while somebody still uses one of them.
    datagrams: Vec<Arc<OwnedFd>>,
    has_quic: bool,
}

/// All doors that were ever open, by their numbers.
#[derive(Default)]
pub struct Doors(Vec<Known>);

/// What has to be opened for a new configuration.
struct New {
    listener: usize,
    wanted: Wanted,
    /// The number of the door, if there was one with this address before.
    number: Option<usize>,
    address: Option<SocketAddr>,
    connections: Vec<Arc<OwnedFd>>,
    datagrams: Vec<Arc<OwnedFd>>,
    has_quic: bool,
}

impl Doors {
    /// Opens what this configuration wants and is not open yet. Returns what each worker gets of it. If something cannot be opened,
    /// everything stays as it was.
    pub fn open(&mut self, live: &mut Live, base: &Path, workers: usize, say: &mut dyn FnMut(String)) -> Result<Vec<Vec<Ear>>, String> {
        let mut all = Vec::new();
        if let Err(why) = self.prepare(&mut all, live, base, workers, say) {
            all.iter().filter(|new| !new.connections.is_empty()).for_each(|new| new.wanted.remove());
            return Err(why);
        }
        Ok(self.take(live, all, workers))
    }

    fn prepare(&self, all: &mut Vec<New>, live: &Live, base: &Path, workers: usize, say: &mut dyn FnMut(String)) -> Result<(), String> {
        for (listener, wanted) in wanted(live, base)? {
            let number = self.0.iter().position(|known| known.wanted == wanted);
            let before = number.map(|number| &self.0[number]).filter(|known| !known.connections.is_empty() && wanted.is_there());
            let (address, connections) = match (before, &wanted) {
                (Some(known), _) => (known.address, Vec::new()),
                (None, Wanted::Address(address, _)) => {
                    match patiently(|| net::listeners(*address, workers, self.has_neighbour(*address))) {
                        Ok((address, found)) => (Some(address), found),
                        // Many machines have no IPv6, and nobody has asked for it.
                        Err(e) if address.ip().is_unspecified() && address.is_ipv6() && is_unknown(&e) => continue,
                        Err(e) => return Err(format!("cannot listen on {address}: {e}\n{}", advice(&e, address.port()))),
                    }
                }
                (None, Wanted::Socket(path)) => match net::listeners_at(path, workers) {
                    Ok(found) => (None, found),
                    Err(e) => return Err(format!("cannot listen on unix:{}: {e}\n{}", path.display(), advice(&e, 0))),
                },
            };
            let connections = connections.into_iter().map(Arc::new).collect();
            all.push(New { listener, wanted, number, address, connections, datagrams: Vec::new(), has_quic: false });
        }
        for new in &mut *all {
            let is_wanted = live.ports.at(new.listener).is_some_and(|port| port.has_quic()) && !live.config.listeners[new.listener].proxy;
            if let Some(address) = new.address.filter(|_| is_wanted) {
                let left = new.number.map_or(&[][..], |number| &self.0[number].datagrams);
                new.datagrams = if left.is_empty() { self.open_quic(address, workers, say) } else { left.to_vec() };
                new.has_quic = !new.datagrams.is_empty();
            }
        }
        let count = self.0.len() + all.iter().filter(|new| new.number.is_none()).count();
        if count > MOST {
            return Err(format!("there are {count} addresses to listen on, and {MOST} are possible. Write fewer of them"));
        }
        // Nobody can come in before all of this has worked.
        for (new, socket) in all.iter().flat_map(|new| new.connections.iter().map(move |socket| (new, socket))) {
            net::listen(&**socket).map_err(|e| format!("cannot listen on {}: {e}\n{}", new.name(), advice(&e, new.port())))?;
        }
        Ok(())
    }

    /// From now on, what is new belongs to the others.
    fn take(&mut self, live: &mut Live, all: Vec<New>, workers: usize) -> Vec<Vec<Ear>> {
        let mut ears: Vec<Vec<Ear>> = (0..workers).map(|_| Vec::new()).collect();
        let mut doors: Vec<Option<Door>> = vec![None; self.0.len()];
        for new in all {
            let New { listener, wanted, number, address, connections, datagrams, has_quic } = new;
            let number = number.unwrap_or_else(|| {
                self.0.push(Known { wanted, address, connections: Vec::new(), datagrams: Vec::new(), has_quic });
                doors.push(None);
                self.0.len() - 1
            });
            doors[number] = Some(Door { address, listener, has_quic });
            let known = &mut self.0[number];
            // Those that are still in use go to their workers once more, which go on with them.
            let more = datagrams.iter().cloned().map(Some).chain(iter::repeat(None));
            for (ears, (connections, datagrams)) in
                ears.iter_mut().zip(connections.iter().cloned().map(Some).chain(iter::repeat(None)).zip(more))
            {
                if connections.is_some() || datagrams.is_some() {
                    ears.push(Ear { door: number, connections, datagrams });
                }
            }
            known.address = address;
            if !connections.is_empty() {
                known.connections = connections;
            }
            if !datagrams.is_empty() {
                known.datagrams = datagrams;
            }
        }
        for (known, door) in self.0.iter_mut().zip(&doors) {
            if door.is_none() && !known.connections.is_empty() {
                known.connections.clear();
                known.wanted.remove();
            }
            known.has_quic = door.as_ref().is_some_and(|door| door.has_quic);
        }
        live.doors = doors;
        ears
    }

    /// Closes what nobody uses any more. Returns whether somebody still has an answer to send where no others may come in.
    pub fn tidy(&mut self) -> bool {
        for known in self.0.iter_mut().filter(|known| !known.has_quic) {
            // All at once: the kernel finds them by their places, which would change.
            if known.datagrams.iter().all(|socket| Arc::strong_count(socket) == 1) {
                known.datagrams.clear();
            }
        }
        self.0.iter().any(|known| !known.has_quic && !known.datagrams.is_empty())
    }

    /// Whether we have the port already, at another address that has this one in it or is in it.
    fn has_neighbour(&self, address: SocketAddr) -> bool {
        self.0.iter().filter(|known| !known.connections.is_empty()).filter_map(|known| known.address).any(|own| {
            let (one, other) = (own.ip(), address.ip());
            own.port() == address.port()
                && own.is_ipv4() == address.is_ipv4()
                && (one == other || one.is_unspecified() || other.is_unspecified())
        })
    }

    /// Opens the same address for datagrams, where HTTP/3 comes in. Without it, visitors use HTTP/2.
    fn open_quic(&self, address: SocketAddr, workers: usize, say: &mut dyn FnMut(String)) -> Vec<Arc<OwnedFd>> {
        // A connection id has one byte for the number of the worker.
        match patiently(|| net::datagrams(address, workers.min(256), self.has_neighbour(address))) {
            Ok(found) => found.into_iter().map(Arc::new).collect(),
            Err(e) => {
                let port = address.port();
                let why = if e.kind() == ErrorKind::AddrInUse {
                    format!("Another program has UDP port {port}. See which one with: ss -lunp 'sport = :{port}'")
                } else {
                    e.to_string()
                };
                say(format!("{address} goes without HTTP/3, and visitors get HTTP/2 there. {why}"));
                Vec::new()
            }
        }
    }

    /// Closes all of them. Whoever comes now finds nobody.
    pub fn close(&mut self) {
        for known in self.0.iter_mut().filter(|known| !known.connections.is_empty()) {
            known.connections.clear();
            known.wanted.remove();
        }
    }
}

impl New {
    fn name(&self) -> String {
        self.address.map_or_else(|| self.wanted.name(), |address| address.to_string())
    }

    fn port(&self) -> u16 {
        self.address.map_or(0, |address| address.port())
    }
}

impl Wanted {
    fn name(&self) -> String {
        match self {
            Self::Address(address, _) => address.to_string(),
            Self::Socket(path) => format!("unix:{}", path.display()),
        }
    }

    /// Somebody may have taken a socket out of its folder. Then nobody finds it any more.
    fn is_there(&self) -> bool {
        if let Self::Socket(path) = self { path.exists() } else { true }
    }

    fn remove(&self) {
        if let Self::Socket(path) = self {
            let _ = fs::remove_file(path);
        }
    }
}

/// The addresses that the configuration has listeners for, with their numbers.
fn wanted(live: &Live, base: &Path) -> Result<Vec<(usize, Wanted)>, String> {
    let (mut all, mut seen) = (Vec::new(), HashSet::new());
    for (number, listener) in live.config.listeners.iter().enumerate() {
        let addresses: Vec<SocketAddr> = match &listener.address {
            Address::Ip(ip, port) => vec![SocketAddr::from((*ip, *port))],
            Address::Name(name, port) => match (&**name, *port).to_socket_addrs() {
                Ok(found) => found.collect(),
                Err(e) => return Err(format!("cannot listen on {name}:{port}: this name has no address here: {e}")),
            },
            Address::Unix(path) => {
                all.push((number, Wanted::Socket(base.join(path))));
                continue;
            }
        };
        for address in addresses {
            let wanted = (0..).map(|before| Wanted::Address(address, before)).find(|wanted| seen.insert(wanted.clone()));
            all.extend(wanted.map(|wanted| (number, wanted)));
        }
    }
    Ok(all)
}

/// Tries it for half a second. The kernel takes a moment to close what a server has left behind that was killed.
fn patiently<T>(open: impl Fn() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..10 {
        match open() {
            Err(e) if e.kind() == ErrorKind::AddrInUse => thread::sleep(Duration::from_millis(50)),
            other => return other,
        }
    }
    open()
}

fn is_unknown(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::AddrNotAvailable | ErrorKind::Unsupported) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// What to do about an address that cannot be opened.
fn advice(error: &io::Error, port: u16) -> String {
    match error.kind() {
        ErrorKind::AddrInUse if port > 0 => {
            format!("Another program has this port. See which one with: ss -ltnp 'sport = :{port}'\nStop it, or write another port in the configuration.")
        }
        ErrorKind::PermissionDenied if port > 0 && port < 1024 => {
            "Ports below 1024 need more rights. Start jetgate as root, or allow it once with:\nsudo setcap cap_net_bind_service=+ep \"$(command -v jetgate)\"".to_owned()
        }
        ErrorKind::AddrNotAvailable => "This machine does not have this address. See which ones it has with: ip -brief address".to_owned(),
        ErrorKind::NotFound => "The folder does not exist. Make it first, or write another path in the configuration.".to_owned(),
        ErrorKind::PermissionDenied => "The user that jetgate runs as may not write in this folder.".to_owned(),
        _ => "Write another address in the configuration.".to_owned(),
    }
}
