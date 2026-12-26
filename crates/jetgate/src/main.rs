//! A web server that checks every request: one thread per core, with io_uring or epoll.
//!
//! Usage: jetgate [FILE|FOLDER]
//!
//! FILE is a configuration, and FOLDER one with configurations in it, or with files to show on http://localhost:8080.
mod application;
mod buffers;
mod certificates;
mod clock;
mod datagram;
mod epoll;
mod exchange;
mod files;
mod http;
mod http1;
mod http2;
mod http3;
mod known;
mod limits;
mod log;
mod net;
mod part;
mod route;
mod runtime;
mod secure;
mod server;
mod setup;
mod slab;
mod socket;
mod streams;

use config::{model::Address, report};
use server::{Door, Ear, Load, Shared};
use setup::Live;
use std::{
    fmt::Display,
    io::{self, ErrorKind},
    net::{SocketAddr, ToSocketAddrs},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process,
    sync::Arc,
    thread,
};

/// Where a configuration is if nobody says it.
const USUAL: &str = "/etc/jetgate";

fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    process::exit(1)
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().map_or_else(|| PathBuf::from(USUAL), PathBuf::from);
    let path = std::path::absolute(&path).unwrap_or(path);
    if args.next().is_some() {
        eprintln!("usage: jetgate [FILE|FOLDER]");
        process::exit(2);
    }
    let (base, mut checked, shown) = read(&path);
    let Some(config) = checked.config.take_if(|_| checked.problems.is_empty()) else { fail(checked.report(&path, false).trim_end()) };
    let workers = config.workers.unwrap_or_else(|| net::cores().len()).clamp(1, server::MOST_WORKERS);
    // The paths in a configuration start where it lies.
    if let Err(e) = std::env::set_current_dir(&base) {
        fail(format_args!("the folder {} cannot be entered: {e}", base.display()));
    }
    let live = Live::new(config, &base, &|at| checked.sources.place(at)).unwrap_or_else(|e| fail(e.trim_end()));
    live.ports.notes.iter().for_each(|note| eprintln!("{note}"));
    net::raise_file_limit();
    let (doors, mut ears) = open(&live, &base, workers);
    live.lookup.keep_fresh();
    let mut secret = [0; 32];
    if tls::rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut secret).is_err() {
        fail("the system has no random numbers to give, and without them nothing can be kept secret");
    }
    // Used until the process ends.
    let shared: &Shared =
        Box::leak(Box::new(Shared { live: Arc::new(live), doors, loads: (0..workers).map(|_| Load::default()).collect(), secret }));
    certificates::start(shared.live.clone());
    let cores = net::cores();
    let work = move |number: usize, ears: Vec<Ear>, ready: fn(&Shared)| {
        // With a core for each worker, the scheduler could only put two of them on the same one.
        if cores.len() == workers {
            net::stay_on(cores[number]);
        }
        if let Err(e) = server::run(number, ears, shared, || ready(shared)) {
            fail(format_args!("a worker cannot go on: {e}"));
        }
    };
    let others = ears.split_off(1);
    for (number, ears) in others.into_iter().enumerate() {
        let work = work.clone();
        thread::spawn(move || work(number + 1, ears, |_| {}));
    }
    if let Some(folder) = &shown {
        eprintln!("http://localhost:8080 shows the files in {folder}, to this machine only.");
        eprintln!("For others, write this line into a file and start jetgate with that file: :8080 files \"{folder}\"");
    }
    // This thread is a worker too.
    work(0, ears.remove(0), |shared| {
        for door in &shared.doors {
            match (door.address, &shared.live.config.listeners[door.listener].address) {
                (None, Address::Unix(path)) => eprintln!("listening on unix:{}", path.display()),
                (address, _) => {
                    let address = address.map_or(String::new(), |address| address.to_string());
                    eprintln!("listening on {address}{}", if door.has_quic { ", with HTTP/3 too" } else { "" });
                }
            }
        }
        net::forget_code();
    });
}

/// Reads the configuration, and says where its relative paths start. The last one is a folder that has none and is shown as it is.
fn read(path: &Path) -> (PathBuf, report::Checked, Option<String>) {
    let checked = report::check(path);
    if path.is_dir() {
        if checked.sources.paths().next().is_none() && path != Path::new(USUAL) {
            // A folder without a configuration is one with files to show.
            let folder = path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
            let checked = report::check_text("jetgate", format!("localhost:8080 files \"{folder}\"\n"));
            return (path.to_path_buf(), checked, Some(folder));
        }
        return (path.to_path_buf(), checked, None);
    }
    (path.parent().map_or_else(PathBuf::new, Path::to_path_buf), checked, None)
}

/// Opens everything that visitors come in through. The second list has what each worker gets of it.
fn open(live: &Live, base: &Path, workers: usize) -> (Vec<Door>, Vec<Vec<Ear>>) {
    let (mut doors, mut ears) = (Vec::new(), (0..workers).map(|_| Vec::new()).collect::<Vec<Vec<Ear>>>());
    let mut add = |listener, address: Option<SocketAddr>, found: Vec<OwnedFd>| {
        let datagrams = address.map_or_else(Vec::new, |address| open_quic(live, listener, address, workers));
        doors.push(Door { address, listener, has_quic: !datagrams.is_empty() });
        let datagrams = datagrams.into_iter().map(Some).chain(std::iter::repeat_with(|| None));
        for ((ears, connections), datagrams) in ears.iter_mut().zip(found).zip(datagrams) {
            ears.push(Ear { connections, datagrams });
        }
    };
    for (number, listener) in live.config.listeners.iter().enumerate() {
        let addresses: Vec<SocketAddr> = match &listener.address {
            Address::Ip(ip, port) => vec![SocketAddr::from((*ip, *port))],
            Address::Name(name, port) => match (&**name, *port).to_socket_addrs() {
                Ok(found) => found.collect(),
                Err(e) => fail(format_args!("cannot listen on {name}:{port}: this name has no address here: {e}")),
            },
            Address::Unix(path) => {
                let path = base.join(path);
                match net::listeners_at(&path, workers) {
                    Ok(found) => add(number, None, found),
                    Err(e) => fail(format_args!("cannot listen on unix:{}: {e}\n{}", path.display(), advice(&e, 0))),
                }
                continue;
            }
        };
        for address in addresses {
            match net::listeners(address, workers) {
                Ok((address, found)) => add(number, Some(address), found),
                // Many machines have no IPv6, and nobody has asked for it.
                Err(e) if address.ip().is_unspecified() && address.is_ipv6() && is_unknown(&e) => {}
                Err(e) => fail(format_args!("cannot listen on {address}: {e}\n{}", advice(&e, address.port()))),
            }
        }
    }
    if doors.len() > server::MOST_DOORS {
        fail(format_args!("the configuration has {} addresses to listen on, and {} are possible", doors.len(), server::MOST_DOORS));
    }
    (doors, ears)
}

/// Opens the same address for datagrams, where HTTP/3 comes in. Without it, visitors use HTTP/2.
fn open_quic(live: &Live, listener: usize, address: SocketAddr, workers: usize) -> Vec<OwnedFd> {
    let is_wanted = live.ports.at(listener).is_some_and(|port| port.has_quic());
    if !is_wanted || live.config.listeners[listener].proxy {
        return Vec::new();
    }
    // A connection id has one byte for the number of the worker.
    net::datagrams(address, workers.min(256)).unwrap_or_else(|e| {
        let port = address.port();
        let why = if e.kind() == ErrorKind::AddrInUse {
            format!("Another program has UDP port {port}. See which one with: ss -lunp 'sport = :{port}'")
        } else {
            e.to_string()
        };
        eprintln!("{address} goes without HTTP/3, and visitors get HTTP/2 there. {why}");
        Vec::new()
    })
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
