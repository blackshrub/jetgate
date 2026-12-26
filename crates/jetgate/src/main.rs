//! A web server that checks every request: one thread per core, with io_uring or epoll.
//!
//! Usage: jetgate [FILE|FOLDER]
//!
//! FILE is a configuration, and FOLDER one with configurations in it, or with files to show on http://localhost:8080.
//! For everything else: jetgate help
mod application;
mod buffers;
mod certificates;
mod clock;
mod commands;
mod control;
mod datagram;
mod doors;
mod epoll;
mod exchange;
mod files;
mod http;
mod http1;
mod http2;
mod http3;
mod keeper;
mod known;
mod later;
mod learned;
mod limits;
mod log;
mod mail;
mod memory;
mod net;
mod part;
mod reuse;
mod rights;
mod route;
mod runtime;
mod secure;
mod server;
mod setup;
mod slab;
mod smaller;
mod socket;
mod streams;
mod systemd;
mod tags;

use std::{fmt::Display, process};

/// Where a configuration is if nobody says it.
const USUAL: &str = "/etc/jetgate";
/// So many open connections for each worker are nothing unusual. Room for them takes 32 KB.
const CONNECTIONS: usize = 4096;

fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    process::exit(1)
}

fn main() {
    memory::begin();
    keeper::run(commands::run())
}
