//! A web server that checks every request: one thread per core, with io_uring or epoll.
//!
//! Usage: jetgate [FILE|FOLDER]
//!
//! FILE is a configuration, and FOLDER one with configurations in it, or with files to show on http://localhost:8080.
//! For everything else: jetgate help
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
mod account;
mod application;
mod atlas;
mod buffers;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod calls;
mod careless;
mod certificates;
mod clock;
mod commands;
mod containers;
mod control;
#[cfg(any(test, target_env = "musl"))]
mod copies;
mod crew;
mod datagram;
mod depot;
mod doors;
mod drive;
mod epoll;
mod errors;
mod exchange;
mod faults;
mod files;
mod grpc;
mod guard;
mod guide;
mod handover;
mod http;
mod http1;
mod http2;
mod http3;
mod issuers;
mod keeper;
mod knock;
mod known;
mod later;
mod learned;
mod limits;
mod links;
mod list;
mod log;
mod login;
mod mail;
mod mates;
mod memory;
mod net;
mod numbers;
mod own;
mod pace;
mod part;
mod records;
mod reuse;
mod rights;
mod route;
mod rules;
mod runtime;
mod say;
mod secure;
mod server;
mod setup;
mod shares;
mod signature;
mod signin;
mod slab;
mod smaller;
mod socket;
mod spelling;
mod spool;
mod streams;
mod systemd;
mod tags;
mod tcp;
mod token;
mod told;
mod trial;
mod udp;
mod why;

use commands::Start;
use handover::Task;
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
    faults::watch();
    rights::settle_names();
    if handover::stands_in() {
        keeper::stand_in();
    }
    let asked = commands::run();
    if guard::is_wanted() {
        guard::run();
    }
    guard::meet();
    match handover::task() {
        Some(Task::TakeOver(line)) => keeper::run(asked.start(), Some(line)),
        Some(Task::GoBehind(caller)) => keeper::run(Start { caller: Some(caller), ..asked.start() }, None),
        None => {
            let start = asked.start();
            if start.is_daemon {
                let why =
                    |e| fail(format_args!("the server cannot go to the background: {e}\nIt stays in the foreground with: daemon off;"));
                process::exit(i32::from(!start.program.go_behind().unwrap_or_else(why)));
            }
            keeper::run(start, None)
        }
    }
}
