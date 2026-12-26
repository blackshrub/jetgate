//! A web server that checks every request: one thread and one io_uring ring per core.
//!
//! Usage: jetgate LISTEN APPLICATION THREADS [RULES]
//!
//! APPLICATION is the address that gets the requests, or a folder whose files answer them.
mod application;
mod buffers;
mod exchange;
mod files;
mod http;
mod http1;
mod net;
mod part;
mod runtime;
mod server;
mod slab;
mod socket;

use files::Files;
use firewall::{engine::Firewall, program};
use server::{Load, Origin, Shared};
use std::{fmt::Display, net::SocketAddr, path::Path, process, thread};

fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    process::exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ([_, listen, application, threads] | [_, listen, application, threads, _]) = &args[..] else {
        eprintln!("usage: jetgate LISTEN APPLICATION THREADS [RULES]");
        process::exit(2);
    };
    let listen: SocketAddr = listen.parse().unwrap_or_else(|_| fail(format_args!("{listen} is not an address")));
    let threads = threads.parse().ok().filter(|&n| n > 0).unwrap_or_else(|| fail(format_args!("{threads} is not a number of threads")));
    let firewall = args.get(4).map(|rules| match program::load(Path::new(rules)) {
        Ok(program) => {
            program.notes.iter().for_each(|n| eprintln!("note: {n}"));
            Firewall::new(program)
        }
        Err(errors) => {
            errors.iter().for_each(|e| eprintln!("{e}"));
            process::exit(2);
        }
    });
    let origin = if let Ok(address) = application.parse::<SocketAddr>() {
        Origin::Application(address.into())
    } else if let Some(address) = application.strip_prefix("unix:").and_then(|path| net::Address::unix(Path::new(path))) {
        Origin::Application(address)
    } else {
        let files = Files::load(Path::new(application))
            .unwrap_or_else(|e| fail(format_args!("{application} is neither an address nor a folder that can be read: {e}")));
        eprintln!("answering {} files from {application}", files.count());
        Origin::Files(Box::new(files))
    };
    net::raise_file_limit();
    let listeners = net::listeners(listen, threads).unwrap_or_else(|e| fail(format_args!("cannot listen on {listen}: {e}")));
    let address = listeners[0].local_addr().unwrap_or(listen);
    // Used until the process ends.
    let shared: &Shared = Box::leak(Box::new(Shared { origin, firewall, loads: (0..threads).map(|_| Load::default()).collect() }));
    let cores = net::cores();
    let work = move |number: usize, listener, ready: fn(SocketAddr)| {
        // With a core for each worker, the scheduler could only put two of them on the same one.
        if cores.len() == threads {
            net::stay_on(cores[number]);
        }
        if let Err(e) = server::run(number, listener, shared, || ready(address)) {
            fail(format_args!("a worker cannot go on: {e}"));
        }
    };
    let mut listeners = listeners.into_iter().enumerate();
    let first = listeners.next();
    for (number, listener) in listeners {
        let work = work.clone();
        thread::spawn(move || work(number, listener, |_| {}));
    }
    // This thread is a worker too.
    if let Some((number, listener)) = first {
        work(number, listener, |address| {
            eprintln!("listening on {address}");
            net::forget_code();
        });
    }
}
