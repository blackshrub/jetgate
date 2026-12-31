//! Checks that an application gets no more requests at a time than its limit allows, and that others wait for their turn.
mod common;

use common::{PATIENCE, Server, next_answer, request};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

/// An application that needs a while for each request, and for `/hold` until somebody lets go.
#[derive(Default)]
struct Slow {
    now: AtomicU32,
    most: AtomicU32,
    seen: Mutex<Vec<String>>,
    may_end: AtomicBool,
}

impl Slow {
    fn start(name: &'static str) -> (Arc<Self>, String) {
        let slow = Arc::new(Self::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let all = slow.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let slow = all.clone();
                thread::spawn(move || slow.answer(stream, name));
            }
        });
        (slow, address)
    }

    fn answer(&self, mut stream: TcpStream, name: &str) -> Option<()> {
        let mut from = BufReader::new(stream.try_clone().ok()?);
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                (from.read_until(b'\n', &mut head).ok()? > 0).then_some(())?;
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            // Some machines have a program that asks every new port what it is. What it wants does not count.
            if !head.contains("\r\nhost: example.org\r\n") {
                return None;
            }
            let path = head.split(' ').nth(1)?.to_owned();
            self.most.fetch_max(self.now.fetch_add(1, SeqCst) + 1, SeqCst);
            self.seen.lock().unwrap().push(path.clone());
            while path == "/hold" && !self.may_end.load(SeqCst) {
                thread::sleep(Duration::from_millis(2));
            }
            thread::sleep(Duration::from_millis(30));
            self.now.fetch_sub(1, SeqCst);
            write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{name}", name.len()).ok()?;
        }
    }

    #[track_caller]
    fn has_seen(&self, count: usize) {
        let start = Instant::now();
        while self.seen.lock().unwrap().len() < count {
            assert!(start.elapsed() < PATIENCE, "it has seen {:?}", self.seen.lock().unwrap());
            thread::sleep(Duration::from_millis(2));
        }
    }
}

/// The site of a test. Programs that ask every new port of a machine what it is get an answer from the server itself.
fn site(lines: &str) -> String {
    let strangers = "localhost 127.0.0.1 {\nlisten 127.0.0.1:0\nrules off\nrespond 404\n}";
    format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp shop\n/numbers {{\nmetrics\n}}\n}}\n{strangers}\ngroup shop {{\n{lines}\n}}\n"
    )
}

fn send(server: &Server, path: &str) -> BufReader<TcpStream> {
    let mut stream = server.connect();
    stream.write_all(request(path, "").as_bytes()).unwrap();
    BufReader::new(stream)
}

/// Both workers report their requests after they have had a turn. The request for the numbers counts too.
#[track_caller]
fn in_progress(server: &Server, count: usize) {
    let wanted = format!(r#"jetgate_requests_in_progress{{site="example.org"}} {}"#, count + 1);
    let start = Instant::now();
    loop {
        let (status, body) = server.get("/numbers");
        assert_eq!(status, 200);
        let text = String::from_utf8(body).unwrap();
        if text.lines().any(|line| line == wanted) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "missing {wanted}: {:?}",
            text.lines().find(|line| line.starts_with("jetgate_requests_in_progress"))
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn line_up(server: &Server, paths: [&str; 3]) -> [BufReader<TcpStream>; 3] {
    let mut count = 1;
    paths.map(|path| {
        let client = send(server, path);
        count += 1;
        in_progress(server, count);
        client
    })
}

#[test]
fn a_visitor_who_left_frees_a_place_but_one_still_reading_keeps_it() {
    for has_ring in [true, false] {
        let (slow, address) = Slow::start("shop");
        let server = Server::begin(&site(&format!("{address} limit 1\nqueue 1 1m")), &[], has_ring);
        let mut held = send(&server, "/hold");
        slow.has_seen(1);
        let left = send(&server, "/left");
        in_progress(&server, 2);
        drop(left);
        in_progress(&server, 1);
        let mut patient = send(&server, "/patient");
        patient.get_ref().shutdown(Shutdown::Write).unwrap();
        const WORD: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut answer = [0; WORD.len()];
        patient.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, WORD);
        assert_eq!(server.get("/full").0, 503);
        slow.may_end.store(true, SeqCst);
        assert_eq!(next_answer(&mut held).0, 200);
        assert_eq!(next_answer(&mut patient), (200, b"shop".to_vec()));
        assert_eq!(*slow.seen.lock().unwrap(), ["/hold", "/patient"]);
    }
}

#[test]
fn a_limit_holds_for_all_workers_together() {
    for has_ring in [true, false] {
        let [(first, one), (second, two)] = ["first", "second"].map(Slow::start);
        let server = Server::begin(&site(&format!("{one} limit 2\n{two} limit 2\nqueue 100 1m")), &[], has_ring);
        let start = Instant::now();
        thread::scope(|scope| {
            for _ in 0..40 {
                scope.spawn(|| assert_eq!(server.get("/").0, 200, "{}", server.log.lock().unwrap()));
            }
        });
        assert_eq!([first.most.load(SeqCst), second.most.load(SeqCst)], [2, 2]);
        assert!(start.elapsed() >= Duration::from_millis(300), "ten rounds of 30 ms, but it took {:?}", start.elapsed());
        assert_eq!(first.seen.lock().unwrap().len() + second.seen.lock().unwrap().len(), 40);
    }
}

#[test]
fn whoever_came_first_is_next_and_the_others_get_503() {
    for has_ring in [true, false] {
        let (slow, address) = Slow::start("shop");
        let server = Server::begin(&site(&format!("{address} limit 1\nqueue 3 3s")), &[], has_ring);
        let mut held = send(&server, "/hold");
        slow.has_seen(1);
        let start = Instant::now();
        let mut waiting = line_up(&server, ["/1", "/2", "/3"]);
        let full = Instant::now();
        assert_eq!(server.get("/4").0, 503);
        assert!(full.elapsed() < Duration::from_millis(2700), "it was not told at once, but after {:?}", full.elapsed());
        for one in &mut waiting {
            assert_eq!(next_answer(one).0, 503);
        }
        assert!(start.elapsed() >= Duration::from_secs(3), "they have waited for only {:?}", start.elapsed());
        assert!(server.logged("it has as many requests as its limit allows, and nobody else could wait, or wait any longer"));

        let mut waiting = line_up(&server, ["/5", "/6", "/7"]);
        slow.may_end.store(true, SeqCst);
        assert_eq!(next_answer(&mut held).0, 200);
        for one in &mut waiting {
            assert_eq!(next_answer(one).0, 200);
        }
        assert_eq!(*slow.seen.lock().unwrap(), ["/hold", "/5", "/6", "/7"]);
        assert_eq!(slow.most.load(SeqCst), 1);
    }
}

#[test]
fn without_a_queue_nobody_waits_and_a_backup_helps_out() {
    let [(slow, one), (_, two)] = ["first", "second"].map(Slow::start);
    let server = Server::with(&site(&format!("{one} limit 1")), &[]);
    let mut held = send(&server, "/hold");
    slow.has_seen(1);
    assert_eq!(server.get("/").0, 503);
    let (is_fine, said) = server.change(&site(&format!("{one} limit 1\n{two} backup")));
    assert!(is_fine, "{said}");
    assert_eq!(server.get("/"), (200, b"second".to_vec()));
    slow.may_end.store(true, SeqCst);
    assert_eq!(next_answer(&mut held).0, 200);
    assert_eq!(server.get("/"), (200, b"first".to_vec()));
}

#[test]
fn a_higher_limit_helps_although_somebody_waits_with_the_old_one() {
    let (slow, address) = Slow::start("shop");
    let server = Server::with(&site(&format!("{address} limit 1\nqueue 1 1m")), &[]);
    let mut held = send(&server, "/hold");
    slow.has_seen(1);
    let mut waiting = send(&server, "/old");
    in_progress(&server, 2);
    let (is_fine, said) = server.change(&site(&format!("{address} limit 2\nqueue 1 1m")));
    assert!(is_fine, "{said}");
    // The whole waiting line belongs to the old request. The new place needs no wait.
    let start = Instant::now();
    assert_eq!(server.get("/new").0, 200);
    assert!(start.elapsed() < Duration::from_secs(30), "it has waited for {:?}", start.elapsed());
    slow.may_end.store(true, SeqCst);
    assert_eq!((next_answer(&mut held).0, next_answer(&mut waiting).0), (200, 200));
}
