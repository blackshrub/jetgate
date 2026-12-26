//! A web server that checks every request: one thread per core, with io_uring or epoll.
//!
//! Usage: jetgate [FILE|FOLDER]
//!
//! FILE is a configuration, and FOLDER one with configurations in it, or with files to show on http://localhost:8080.
mod application;
mod buffers;
mod clock;
mod epoll;
mod exchange;
mod files;
mod http;
mod http1;
mod http2;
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
use server::{Door, Load, Shared};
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
    let (doors, mut sockets) = open(&live, &base, workers);
    live.lookup.keep_fresh();
    // Used until the process ends.
    let shared: &Shared =
        Box::leak(Box::new(Shared { live: Arc::new(live), doors, loads: (0..workers).map(|_| Load::default()).collect() }));
    let cores = net::cores();
    let work = move |number: usize, sockets: Vec<OwnedFd>, ready: fn(&Shared)| {
        // With a core for each worker, the scheduler could only put two of them on the same one.
        if cores.len() == workers {
            net::stay_on(cores[number]);
        }
        if let Err(e) = server::run(number, sockets, shared, || ready(shared)) {
            fail(format_args!("a worker cannot go on: {e}"));
        }
    };
    let mut of_worker = || sockets.iter_mut().filter_map(Vec::pop).collect::<Vec<_>>();
    let first = of_worker();
    for number in 1..workers {
        let (work, sockets) = (work.clone(), of_worker());
        thread::spawn(move || work(number, sockets, |_| {}));
    }
    if let Some(folder) = &shown {
        eprintln!("http://localhost:8080 shows the files in {folder}, to this machine only.");
        eprintln!("For others, write this line into a file and start jetgate with that file: :8080 files \"{folder}\"");
    }
    // This thread is a worker too.
    work(0, first, |shared| {
        for door in &shared.doors {
            match (door.address, &shared.live.config.listeners[door.listener].address) {
                (None, Address::Unix(path)) => eprintln!("listening on unix:{}", path.display()),
                (address, _) => eprintln!("listening on {}", address.map_or(String::new(), |address| address.to_string())),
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

/// Opens everything that visitors come in through, once for each worker.
fn open(live: &Live, base: &Path, workers: usize) -> (Vec<Door>, Vec<Vec<OwnedFd>>) {
    let (mut doors, mut sockets) = (Vec::new(), Vec::new());
    let mut add = |listener, address, found| {
        doors.push(Door { address, listener });
        sockets.push(found);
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
    (doors, sockets)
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
