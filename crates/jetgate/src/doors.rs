//! The addresses that visitors come in through. Each has a number that it keeps, also when the configuration changes.
use crate::{
    handover::{Line, MANY, Message},
    net,
    setup::Live,
    udp,
};
use config::model::Address;
use std::{
    collections::HashSet,
    io::{self, ErrorKind},
    net::{SocketAddr, ToSocketAddrs},
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, PoisonError},
    thread,
    time::Duration,
};

/// The last number would mean something else to the runtime.
pub const MOST: usize = (1 << (24 - crate::server::WORKERS)) - 1;

/// So many workers can take datagrams, because a connection id has one byte for the number of the worker.
const MOST_QUIC: usize = 256;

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

/// Where the datagrams go that belong to servers from before, each with its generation.
pub type Ways = Vec<(u8, Arc<OwnedFd>)>;

/// What a worker gets of a door that has been opened. It holds on to it for as long as somebody comes in there.
pub struct Ear {
    pub door: usize,
    /// Which of the sockets of this door these are. The kernel finds the one for a datagram by it.
    pub place: usize,
    pub connections: Option<Arc<OwnedFd>>,
    pub datagrams: Option<Arc<OwnedFd>>,
    pub ways: Ways,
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
    /// The number that it had at the server before this one.
    given: Option<usize>,
    /// To the servers from before, each with its generation, and one for each of the sockets.
    ways: Vec<(u8, Vec<Arc<OwnedFd>>)>,
    /// The ends for this server of those that the next one has got.
    own: Vec<Arc<OwnedFd>>,
}

/// All doors that were ever open, by their numbers.
#[derive(Default)]
pub struct Doors {
    all: Vec<Known>,
    /// Sockets in folders that nobody needs any more.
    left: Vec<Wanted>,
    /// For UDP services.
    ports: Vec<udp::Opened>,
}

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
        let ports = udp::open(&live.config, &self.ports, workers)?;
        let mut all = Vec::new();
        if let Err(why) = self.prepare(&mut all, live, base, workers, say) {
            all.iter().filter(|new| !new.connections.is_empty()).for_each(|new| new.wanted.remove());
            return Err(why);
        }
        self.ports = ports;
        self.show_ports(live);
        Ok(self.take(live, all, workers))
    }

    /// The workers find the ports for UDP services in the configuration, which does not keep them open.
    fn show_ports(&self, live: &Live) {
        let ports = self.ports.iter().map(|port| port.sockets.iter().map(Arc::downgrade).collect()).collect();
        *live.datagrams.lock().unwrap_or_else(PoisonError::into_inner) = ports;
    }

    /// Closes the ports for UDP services that the next server has not taken over. The others stay, because this one may have to go on.
    pub fn close_ports(&mut self, live: &Live, is_taken: impl Fn(SocketAddr) -> bool) {
        self.ports.iter_mut().filter(|port| !is_taken(port.address)).for_each(|port| port.sockets.clear());
        self.show_ports(live);
    }

    /// Opens those again, because the next server is gone.
    pub fn open_ports(&mut self, live: &Live, workers: usize) -> Result<(), String> {
        self.ports = udp::open(&live.config, &self.ports, workers)?;
        self.show_ports(live);
        Ok(())
    }

    /// Gives the ports for UDP services to the next server. Sessions that have begun here go on, and send their answers from there.
    pub fn give_ports(&self, line: &Line) -> io::Result<()> {
        self.ports.iter().try_for_each(|port| give(line, &format!("udp {}", port.address), &port.sockets))
    }

    fn prepare(&self, all: &mut Vec<New>, live: &Live, base: &Path, workers: usize, say: &mut dyn FnMut(String)) -> Result<(), String> {
        for (listener, wanted) in wanted(live, base)? {
            let number = self.all.iter().position(|known| known.wanted == wanted);
            let before = number.map(|number| &self.all[number]).filter(|known| !known.connections.is_empty() && wanted.is_there());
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
                let left = new.number.map_or(&[][..], |number| &self.all[number].datagrams);
                new.datagrams = if left.is_empty() { self.open_quic(address, workers, say) } else { left.to_vec() };
                new.has_quic = !new.datagrams.is_empty();
            }
        }
        let count = self.all.len() + all.iter().filter(|new| new.number.is_none()).count();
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
        let mut doors: Vec<Option<Door>> = vec![None; self.all.len()];
        for new in all {
            let New { listener, wanted, number, address, connections, datagrams, has_quic } = new;
            let number = number.unwrap_or_else(|| {
                self.all.push(Known::new(wanted, address));
                doors.push(None);
                self.all.len() - 1
            });
            doors[number] = Some(Door { address, listener, has_quic });
            let known = &mut self.all[number];
            // Those that are still in use go to their workers once more, which go on with them.
            known.spread(number, &connections, &datagrams, &mut ears);
            known.address = address;
            if !connections.is_empty() {
                known.connections = connections;
            }
            if !datagrams.is_empty() {
                known.datagrams = datagrams;
            }
        }
        for (known, door) in self.all.iter_mut().zip(&doors) {
            if door.is_none() && !known.connections.is_empty() {
                known.connections.clear();
                self.left.push(known.wanted.clone());
            }
            known.has_quic = door.as_ref().is_some_and(|door| door.has_quic);
        }
        live.doors = doors;
        ears
    }

    /// Opens more of what the server before this one had, if this one has more workers. Where that does not work, there are enough of them
    /// to let everybody in, and new connections are spread among all workers anyway.
    pub fn grow(&mut self, live: &Live, workers: usize) {
        for port in self.ports.iter_mut().filter(|port| !port.sockets.is_empty()) {
            let more = (port.sockets.len()..workers).map_while(|_| net::one_more_plain(port.address).ok());
            port.sockets.extend(more.map(Arc::new));
        }
        self.show_ports(live);
        for known in self.all.iter_mut().filter(|known| known.given.is_some() && !known.connections.is_empty()) {
            let before = known.connections.len();
            for place in before..workers {
                // All workers share a local socket.
                let more = known
                    .address
                    .map_or_else(|| Ok(known.connections[place % before].clone()), |address| net::one_more_listener(address).map(Arc::new));
                known.connections.extend(more.ok());
            }
            if let Some(address) = known.address.filter(|_| known.has_quic) {
                let more = net::more_datagrams(address, known.datagrams.len(), workers.min(MOST_QUIC));
                known.datagrams.extend(more.into_iter().flatten().map(Arc::new));
            }
        }
    }

    /// All that is open, for workers that have nothing yet. If there are fewer of them than when it was opened, some get more of it.
    pub fn ears(&self, workers: usize) -> Vec<Vec<Ear>> {
        let mut ears: Vec<Vec<Ear>> = (0..workers).map(|_| Vec::new()).collect();
        for (number, known) in self.all.iter().enumerate() {
            known.spread(number, &known.connections, if known.has_quic { &known.datagrams } else { &[] }, &mut ears);
        }
        ears
    }

    /// Removes what is left in folders of sockets that are closed.
    pub fn sweep(&mut self) {
        self.left.drain(..).for_each(|wanted| wanted.remove());
    }

    /// Gives all that is open to the next server, and ways on which it passes back what belongs to this one.
    pub fn give(&mut self, line: &Line, generation: u8) -> io::Result<()> {
        for (number, known) in self.all.iter_mut().enumerate().filter(|(_, known)| !known.connections.is_empty()) {
            match (&known.wanted, known.address) {
                (Wanted::Address(wanted, before), Some(address)) => line.say(&format!("address {number} {before} {wanted} {address}"))?,
                (Wanted::Address(..), None) => continue,
                (Wanted::Socket(path), _) => line.say(&format!("socket {number} {}", path.display()))?,
            }
            give(line, "connections", &known.connections)?;
            if !known.has_quic {
                continue;
            }
            give(line, "datagrams", &known.datagrams)?;
            let ways = known.datagrams.iter().map(|_| net::way()).collect::<io::Result<Vec<_>>>()?;
            let (own, theirs): (Vec<_>, Vec<_>) = ways.into_iter().map(|(own, theirs)| (Arc::new(own), Arc::new(theirs))).unzip();
            known.own = own;
            give(line, &format!("ways {generation}"), &theirs)?;
            known.ways.iter().try_for_each(|(generation, ways)| give(line, &format!("ways {generation}"), ways))?;
        }
        Ok(())
    }

    /// Takes over what the server before this one gives. None if it is nothing that belongs to a door.
    pub fn accept(&mut self, message: Message) -> Option<()> {
        let (what, rest) = message.text.split_once(' ').unwrap_or((&message.text, ""));
        let mut sockets = message.sockets.into_iter().map(Arc::new);
        let new = |number: &str, wanted, address| Some(Known { given: Some(number.parse().ok()?), ..Known::new(wanted, address) });
        match what {
            "address" => {
                let mut parts = rest.split(' ');
                let (number, before) = (parts.next()?, parts.next()?.parse().ok()?);
                let (wanted, address) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
                self.all.push(new(number, Wanted::Address(wanted, before), Some(address))?);
            }
            "socket" => {
                let (number, path) = rest.split_once(' ')?;
                self.all.push(new(number, Wanted::Socket(path.into()), None)?);
            }
            "connections" => self.all.last_mut()?.connections.extend(sockets),
            "datagrams" => self.all.last_mut()?.datagrams.extend(sockets),
            "ways" => {
                let (generation, ways) = (rest.parse().ok()?, &mut self.all.last_mut()?.ways);
                match ways.iter_mut().find(|(of, _)| *of == generation) {
                    Some((_, known)) => known.extend(&mut sockets),
                    None => ways.push((generation, sockets.collect())),
                }
            }
            "udp" => {
                let address = rest.parse().ok()?;
                match self.ports.last_mut().filter(|port| port.address == address) {
                    Some(port) => port.sockets.extend(sockets),
                    None => self.ports.push(udp::Opened { address, sockets: sockets.collect() }),
                }
            }
            _ => return None,
        }
        Some(())
    }

    /// The numbers that those doors had at the server before this one whose datagrams go through this one now. It goes on with the others
    /// by itself, so this one lets go of them.
    pub fn taken(&mut self) -> Vec<usize> {
        for known in self.all.iter_mut().filter(|known| !known.has_quic) {
            known.datagrams.clear();
            known.ways.clear();
        }
        self.all.iter().filter(|known| known.has_quic).filter_map(|known| known.given).collect()
    }

    /// For each worker, where the datagrams for its connections come in from now on: the door, the place, and the way. `taken` are the
    /// doors that the next server looks after.
    pub fn ways(&self, taken: &[usize], workers: usize) -> Vec<Vec<(usize, usize, Arc<OwnedFd>)>> {
        let mut ways: Vec<Vec<_>> = (0..workers).map(|_| Vec::new()).collect();
        for (number, known) in self.all.iter().enumerate().filter(|(number, _)| taken.contains(number)) {
            known.own.iter().enumerate().for_each(|(place, way)| ways[place % workers].push((number, place, way.clone())));
        }
        ways
    }

    /// Nothing comes any more for this server from before.
    pub fn forget(&mut self, generation: u8) {
        self.all.iter_mut().for_each(|known| known.ways.retain(|(of, _)| *of != generation));
    }

    /// Lets go of what the next server has.
    pub fn leave(&mut self) {
        self.ports.clear();
        self.all.iter_mut().for_each(|known| known.connections.clear());
    }

    /// Closes what nobody uses any more. Returns whether somebody still has an answer to send where no others may come in.
    pub fn tidy(&mut self) -> bool {
        for known in self.all.iter_mut().filter(|known| !known.has_quic) {
            // All at once: the kernel finds them by their places, which would change.
            if known.datagrams.iter().all(|socket| Arc::strong_count(socket) == 1) {
                known.datagrams.clear();
            }
        }
        self.all.iter().any(|known| !known.has_quic && !known.datagrams.is_empty())
    }

    /// Whether we have the port already, at another address that has this one in it or is in it.
    fn has_neighbour(&self, address: SocketAddr) -> bool {
        self.all.iter().filter(|known| !known.connections.is_empty()).filter_map(|known| known.address).any(|own| {
            let (one, other) = (own.ip(), address.ip());
            own.port() == address.port()
                && own.is_ipv4() == address.is_ipv4()
                && (one == other || one.is_unspecified() || other.is_unspecified())
        })
    }

    /// Opens the same address for datagrams, where HTTP/3 comes in. Without it, visitors use HTTP/2.
    fn open_quic(&self, address: SocketAddr, workers: usize, say: &mut dyn FnMut(String)) -> Vec<Arc<OwnedFd>> {
        match patiently(|| net::datagrams(address, workers.min(MOST_QUIC), self.has_neighbour(address))) {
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
        self.ports.clear();
        for known in self.all.iter_mut().filter(|known| !known.connections.is_empty()) {
            known.connections.clear();
            known.wanted.remove();
        }
    }
}

/// Gives the next server its own descriptors of these sockets.
fn give(line: &Line, what: &str, sockets: &[Arc<OwnedFd>]) -> io::Result<()> {
    sockets.chunks(MANY).try_for_each(|some| line.give(what, &some.iter().map(|socket| socket.as_raw_fd()).collect::<Vec<_>>()))
}

impl Known {
    fn new(wanted: Wanted, address: Option<SocketAddr>) -> Self {
        let (connections, datagrams, ways, own) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        Self { wanted, address, connections, datagrams, has_quic: false, given: None, ways, own }
    }

    /// Gives each worker its part of these sockets.
    fn spread(&self, door: usize, connections: &[Arc<OwnedFd>], datagrams: &[Arc<OwnedFd>], ears: &mut [Vec<Ear>]) {
        for place in 0..connections.len().max(datagrams.len()) {
            let ways = self.ways.iter().filter_map(|(generation, all)| Some((*generation, all.get(place)?.clone()))).collect();
            let (connections, datagrams) = (connections.get(place).cloned(), datagrams.get(place).cloned());
            ears[place % ears.len()].push(Ear { door, place, connections, datagrams, ways });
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
            net::remove_socket(path);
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
pub fn patiently<T>(open: impl Fn() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..10 {
        match open() {
            Err(e) if e.kind() == ErrorKind::AddrInUse => thread::sleep(Duration::from_millis(50)),
            other => return other,
        }
    }
    open()
}

pub fn is_unknown(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::AddrNotAvailable | ErrorKind::Unsupported) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// What to do if this process may not open any more files.
pub const MORE_FILES: &str = "The service needs more open files than it may have. Allow more, for example with LimitNOFILE=1048576, or say how \
                              many workers it should be, for example: workers 2";

/// What to do about an address that cannot be opened.
pub fn advice(error: &io::Error, port: u16) -> String {
    match error.kind() {
        ErrorKind::AddrInUse if port > 0 => {
            format!("Another program has this port. See which one with: ss -ltnp 'sport = :{port}'\nStop it, or write another port in the configuration.")
        }
        // What the file of the program may do does not count then.
        ErrorKind::PermissionDenied if port > 0 && port < 1024 && crate::rights::gets_no_new() => {
            "Ports below 1024 need the permission CAP_NET_BIND_SERVICE, and whoever starts jetgate has to give it. In a service of systemd, add:\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nFor a container: --sysctl net.ipv4.ip_unprivileged_port_start=0".to_owned()
        }
        ErrorKind::PermissionDenied if port > 0 && port < 1024 => {
            "Ports below 1024 need more rights. Start jetgate as root, or allow it once with:\nsudo setcap cap_net_bind_service=+ep \"$(command -v jetgate)\"".to_owned()
        }
        _ if error.raw_os_error() == Some(libc::EMFILE) => MORE_FILES.to_owned(),
        ErrorKind::AddrNotAvailable => "This machine does not have this address. See which ones it has with: ip -brief address".to_owned(),
        ErrorKind::NotFound => "The folder does not exist. Make it first, or write another path in the configuration.".to_owned(),
        ErrorKind::PermissionDenied => "The user that jetgate runs as may not write in this folder.".to_owned(),
        _ => "Write another address in the configuration.".to_owned(),
    }
}
