//! Checks that the kernel refuses calls to a server that root has started, with one filter however often it has been restarted.
#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod common;

use common::*;
use std::fs;

/// How many filters each thread of a process has. Nothing before Linux 5.9, which does not say it.
fn filters(process: u32) -> Vec<u32> {
    let threads = fs::read_dir(format!("/proc/{process}/task")).unwrap();
    // A thread can end before its turn.
    let of_thread = |status: String| status.lines().find_map(|line| line.strip_prefix("Seccomp_filters:")?.trim().parse().ok());
    threads.filter_map(|thread| fs::read_to_string(thread.unwrap().path().join("status")).ok().and_then(of_thread)).collect()
}

#[test]
fn a_restart_adds_no_second_filter() {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(own) = filters(std::process::id()).first().copied() else { return };
    let mut server = Server::with("example.org {\nlisten 127.0.0.1:0\nrules off\nrespond 200 one\n}\n", &[]);
    for round in 0..3 {
        assert_eq!(server.get("/"), (200, b"one".to_vec()));
        let found = filters(server.serving());
        assert!(found.len() > 1 && found.iter().all(|count| *count == own + 1), "round {round}: {found:?}, and {own} here");
        let first = server.number;
        let (is_done, said) = server.restart();
        assert!(is_done && server.number != first, "{said}");
    }
}
