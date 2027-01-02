//! Checks who has to go when memory runs short, and who may stay.
mod common;

use common::{forms::noise, origin::*, *};
use std::{
    io::{Read, Write},
    net::TcpStream,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// A text that gets only a little smaller, and is longer than what the system takes for a client who does not read.
const LONG: usize = 24 << 20;

/// An application with this text, for a server with one worker.
fn start(memory: &str, lines: &str) -> (Origin, Server) {
    let text: Vec<u8> = noise(LONG / 2).iter().flat_map(|byte| format!("{byte:02x}").into_bytes()).collect();
    let origin = Origin::new(move |head, _, stream| {
        let size = if target(head) == "/little" { 1000 } else { text.len() };
        reply(stream, 200, "Content-Type: text/plain\r\n", &text[..size]);
    });
    let site = format!("listen 127.0.0.1:0\n{lines}\n/file files www\napp http://{}", origin.address);
    let server = Server::with(&format!("workers 1\n{memory}\nexample.org {{\n{site}\n}}"), &[("www/file", &"x".repeat(LONG))]);
    (origin, server)
}

/// Gives every connection from now on little room for what waits for its client. Without this, the settings of the machine decide how much of
/// an answer the kernel takes for a client who does not read. That can be some megabytes, and all of it has to get smaller first.
fn leave_little_room(server: &Server) {
    let number = server.serving();
    let own = |fd: libc::c_long| {
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: the kernel has just made it, and nobody else knows it.
        unsafe { OwnedFd::from_raw_fd(fd as i32) }
    };
    // SAFETY: the call takes only numbers.
    let process = own(unsafe { libc::syscall(libc::SYS_pidfd_open, number, 0) });
    let mut listeners = 0;
    for entry in std::fs::read_dir(format!("/proc/{number}/fd")).unwrap().flatten() {
        if !std::fs::read_link(entry.path()).is_ok_and(|to| to.to_string_lossy().starts_with("socket:")) {
            continue;
        }
        let fd: i32 = entry.file_name().to_str().unwrap().parse().unwrap();
        // SAFETY: the call takes only numbers.
        let socket = TcpStream::from(own(unsafe { libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), fd, 0) }));
        // Connections take this over from the socket that listens.
        if socket.local_addr().is_ok_and(|address| address == server.address) {
            hold_little(&socket, libc::SO_SNDBUF);
            listeners += 1;
        }
    }
    assert!(listeners > 0, "nobody listens");
}

/// Somebody who asks for something and does not read yet.
fn visitor(server: &Server, target: &str, more: &str) -> TcpStream {
    let mut stream = server.connect();
    hold_little(&stream, libc::SO_RCVBUF);
    // A server that has no memory left closes it at once.
    let _ = stream.write_all(request(target, more).as_bytes());
    stream
}

/// Those who do not read at all: an answer of the application as it is, the same with fewer bytes, and a file.
fn stalled(server: &Server) -> [TcpStream; 3] {
    [("/", ""), ("/", "Accept-Encoding: gzip\r\n"), ("/file", "")].map(|(target, more)| visitor(server, target, more))
}

/// Whether the server has ended this connection. What has come before stays where it is.
fn is_over(stream: &TcpStream) -> bool {
    let mut asked = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLRDHUP, revents: 0 };
    // SAFETY: the kernel writes only into this one place.
    unsafe { libc::poll(&raw mut asked, 1, 0) };
    asked.revents != 0
}

/// With bodies that the rules want to see whole, clients can fill the memory without waiting for anything themselves. These here have connections
/// from before, and send as much as it takes until nobody new gets in.
fn fill(server: &Server) -> Vec<TcpStream> {
    until(|| has_answer(server));
    let body = vec![b'a'; 1 << 20];
    let head =
        format!("POST /little HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n", body.len() + 1);
    let mut uploads: Vec<_> = (0..96).map(|_| server.connect()).collect();
    for (number, stream) in uploads.iter_mut().enumerate() {
        stream.write_all(&[head.as_bytes(), &body].concat()).unwrap();
        if number > 40 {
            // It takes a moment until the server sees it.
            thread::sleep(Duration::from_millis(150));
            if !has_answer(server) {
                return uploads;
            }
        }
    }
    panic!("there was enough memory for all of them")
}

/// Waits until this is so.
#[track_caller]
fn until(is_so: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(100));
    }
}

fn has_answer(server: &Server) -> bool {
    let mut stream = visitor(server, "/little", "Connection: close\r\n");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).is_ok() && parts_of(&answer).is_some_and(|(status, body)| status == 200 && body.len() == 1000)
}

/// Nothing at all, if the server has closed the connection.
fn parts_of(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    (!answer.is_empty()).then(|| parts(answer))
}

/// Somebody who reads slowly gets the whole answer.
#[test]
fn whoever_takes_nothing_has_to_go_when_memory_runs_short() {
    let (_origin, server) = start("memory 96M", "timeout send 10m");
    until(|| has_answer(&server));
    let is_fast = Arc::<AtomicBool>::default();
    // They read all the time, also while others fill the memory.
    let slow = ["", "Accept-Encoding: gzip\r\n"].map(|more| {
        let (mut stream, is_fast) = (visitor(&server, "/", &format!("{more}Connection: close\r\n")), is_fast.clone());
        thread::spawn(move || {
            let mut answer = Vec::new();
            while !is_fast.load(Ordering::Relaxed) {
                let mut piece = [0; 16384];
                let length = stream.read(&mut piece).unwrap();
                assert!(length > 0, "after {} bytes", answer.len());
                answer.extend_from_slice(&piece[..length]);
                thread::sleep(Duration::from_millis(200));
            }
            stream.read_to_end(&mut answer).unwrap();
            answer
        })
    });
    let all: Vec<_> = (0..5).flat_map(|_| stalled(&server)).collect();
    thread::sleep(Duration::from_secs(1));
    assert!(!all.iter().any(is_over));
    let start = Instant::now();
    let mut uploads = Vec::new();
    while !all.iter().all(is_over) {
        // In a control group with others, the server can only guess what the kernel holds for it. When they take less, there is enough again, and
        // whoever still waits may stay. So it has to run short once more.
        let left: Vec<_> = (0..all.len()).filter(|at| !is_over(&all[*at])).collect();
        assert!(start.elapsed() < PATIENCE, "these still wait: {left:?}, and this is in the log:\n{}", server.log.lock().unwrap());
        uploads.clear();
        uploads = fill(&server);
        let short = Instant::now();
        while short.elapsed() < Duration::from_secs(10) && !all.iter().all(is_over) {
            thread::sleep(Duration::from_millis(100));
        }
    }
    assert!(server.logged("Memory runs short: this server uses "));
    drop(uploads);
    until(|| has_answer(&server));
    assert!(server.logged("There is enough memory again: "));
    is_fast.store(true, Ordering::Relaxed);
    let answers = slow.map(|reader| reader.join().unwrap());
    assert_eq!(parts(&answers[0]).1.len(), LONG);
    assert!(answers[1].ends_with(b"\r\n0\r\n\r\n"));
}

/// The kernel would keep what waits for them for minutes, and up to some megabytes for each.
#[test]
fn whoever_takes_nothing_leaves_nothing_behind() {
    let (_origin, server) = start("", "rules off\ntimeout send 1s");
    let all = stalled(&server);
    until(|| all.iter().all(is_over));
}

#[test]
fn nobody_new_gets_in_while_nothing_is_left() {
    let (_origin, server) = start("memory 96M", "timeout send 10m");
    // A small body has its place, whatever others hold.
    let mut small = server.connect();
    small.write_all(b"POST /little HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n").unwrap();
    small.write_all(&[b'a'; 999]).unwrap();
    let mut uploads = fill(&server);
    // Whoever is here already gets an answer. If less than nothing is left, a large body has to go.
    let first = uploads.swap_remove(0);
    let answers = [small, first].map(|mut stream| {
        stream.write_all(b"a").unwrap();
        let mut answer = [0; 12];
        stream.read_exact(&mut answer).unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    });
    assert_eq!(answers[0], "HTTP/1.1 200");
    assert!(["HTTP/1.1 200", "HTTP/1.1 503"].contains(&&*answers[1]), "{}", answers[1]);
    drop(uploads);
    until(|| has_answer(&server));
}

/// Only so many answers can get smaller at the same time.
#[test]
fn whoever_takes_nothing_makes_room_for_others_who_want_less() {
    let (_origin, server) = start("", "rules off\ntimeout send 10m");
    leave_little_room(&server);
    let ask = || visitor(&server, "/", "Accept-Encoding: gzip\r\n");
    let gets_smaller = |mut stream: &TcpStream| {
        let mut head = [0; 400];
        stream.read_exact(&mut head).unwrap();
        String::from_utf8_lossy(&head).to_ascii_lowercase().contains("content-encoding: gzip")
    };
    let all: Vec<_> = (0..64).map(|_| ask()).collect();
    assert!(all.iter().all(gets_smaller));
    assert!(!gets_smaller(&ask()));
    until(|| gets_smaller(&ask()));
}

/// Each of these visitors asks for another page, and none of them reads it. The store keeps what it can, and then the application waits for them.
#[test]
fn whoever_takes_nothing_of_a_kept_page_cannot_fill_the_memory() {
    const PAGE: usize = 6 << 20;
    let origin = Origin::new(|head, _, stream| {
        let size = if target(head) == "/little" { 1000 } else { PAGE };
        reply(stream, 200, "Content-Type: text/plain\r\n", &vec![b'x'; size]);
    });
    let lines = format!("timeout send 10m\ncache in pages\ncache 1m\napp http://{}", origin.address);
    let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
    let server = Server::with(&format!("workers 1\ncache-store pages 64MB\n{site}"), &[]);
    leave_little_room(&server);
    let taken = || {
        let text = std::fs::read_to_string(format!("/proc/{}/smaps_rollup", server.serving())).unwrap();
        let line = text.lines().find_map(|line| line.strip_prefix("Anonymous:")).unwrap();
        line.split_whitespace().next().unwrap().parse::<u64>().unwrap() >> 10
    };
    let before = taken();
    let mut all = Vec::new();
    for number in 0..60 {
        all.push(visitor(&server, &format!("/long?{number}"), ""));
        // Nobody else waits for them or gets an error, whether there is room for a page or not.
        assert!(has_answer(&server));
        // Time for the page to arrive, so that the next one can push it out.
        thread::sleep(Duration::from_millis(30));
    }
    until(|| (0..60).all(|number| origin.count(&format!("/long?{number}")) == 1));
    thread::sleep(Duration::from_secs(1));
    let after = taken();
    println!("{before} MB before, {after} MB after");
    assert!(after < before + 64 + 48, "{before} MB before, {after} MB after");
}
