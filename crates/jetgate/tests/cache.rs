//! Checks the answers that are kept for the next ones who ask for the same.
mod common;

use common::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

fn target(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

/// An application that answers as the test says, and remembers what it was asked.
struct Origin {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    /// The test gets the head of a request and how many came before it for the same target.
    fn new(reply: impl Fn(&str, usize, &mut TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Self { address: listener.local_addr().unwrap(), seen: Arc::default() };
        let (all, reply) = (origin.seen.clone(), Arc::new(reply));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, all, reply) = (stream.unwrap(), all.clone(), reply.clone());
                thread::spawn(move || {
                    stream.set_nodelay(true).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if !matches!(reader.read_line(&mut head), Ok(1..)) {
                                return;
                            }
                        }
                        if content(&head, &mut reader).is_err() {
                            return;
                        }
                        let count = {
                            let mut all = all.lock().unwrap();
                            all.push(head.clone());
                            all.iter().filter(|other| target(other) == target(&head)).count() - 1
                        };
                        reply(&head, count, &mut stream);
                    }
                });
            }
        });
        origin
    }

    /// The heads it got for a target.
    fn asked(&self, what: &str) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|head| target(head) == what).cloned().collect()
    }

    fn count(&self, what: &str) -> usize {
        self.asked(what).len()
    }
}

fn reply(stream: &mut TcpStream, status: u16, lines: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {status} Fine\r\n{lines}Content-Length: {}\r\n\r\n", body.len());
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}

const LONG: &str = "Cache-Control: max-age=600\r\n";
const SHORT: &str = "Cache-Control: max-age=1\r\n";

/// A server in front of it. Its answers say what the cache had to do with them.
fn server(origin: &Origin, lines: &str, has_ring: bool) -> Server {
    let address = origin.address;
    let site = format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\napp {address}\n{lines}");
    Server::begin(&format!("example.org {{\n{site}\n}}\n"), &[], has_ring)
}

/// What the cache had to do with an answer.
fn how(answer: &str) -> &str {
    answer.split("x-cache: ").nth(1).or_else(|| answer.split("X-Cache: ").nth(1)).map_or("", |rest| rest.split("\r\n").next().unwrap())
}

/// Asks once more until the cache has this to do with the answer.
#[track_caller]
fn until(server: &Server, target: &str, wanted: &str) -> String {
    let start = Instant::now();
    loop {
        let answer = ask(server, target, "");
        if how(&answer) == wanted {
            return answer;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no {wanted}, only\n{answer}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Lets a page of `SHORT` get old.
fn wait_a_little() {
    thread::sleep(Duration::from_millis(1100));
}

const DATE: &str = "Sat, 26 Dec 2026 08:00:00 GMT";

#[test]
fn a_page_is_asked_for_once() {
    let origin = Origin::new(|_, _, stream| {
        reply(stream, 200, &format!("{LONG}Content-Type: text/plain\r\nETag: \"one\"\r\nLast-Modified: {DATE}\r\n"), b"0123456789");
    });
    let server = server(&origin, "", true);
    // What the first visitor has already and wants of it is not the application's business.
    let first = ask(&server, "/page", "Range: bytes=2-4\r\nIf-None-Match: \"other\"\r\n");
    has(&first, &["HTTP/1.1 206 ", "content-range: bytes 2-4/10\r\n", "content-length: 3\r\n", "\r\n\r\n234"]);
    assert_eq!(how(&first), "MISS");
    let seen = origin.asked("/page").concat().to_ascii_lowercase();
    assert!(!seen.contains("range") && !seen.contains("if-none-match"), "{seen}");

    let hit = ask(&server, "/page", "");
    has(&hit, &["HTTP/1.1 200 OK\r\n", "Content-Type: text/plain\r\n", "ETag: \"one\"\r\n", "\r\nage: ", "\r\n\r\n0123456789"]);
    has(&hit, &["accept-ranges: bytes\r\n", "Content-Length: 10\r\n"]);
    assert_eq!(how(&hit), "HIT");
    let head = String::from_utf8(server.send("HEAD /page HTTP/1.1\r\nHost: EXAMPLE.org:80\r\nConnection: close\r\n\r\n")).unwrap();
    has(&head, &["HTTP/1.1 200 OK\r\n", "Content-Length: 10\r\n"]);
    assert!(head.ends_with("\r\n\r\n") && how(&head) == "HIT", "{head}");
    for (more, start, end) in [
        ("Range: bytes=-3\r\n", "HTTP/1.1 206 ", "\r\n\r\n789"),
        ("Range: bytes=7-\r\nIf-Range: \"one\"\r\n", "HTTP/1.1 206 ", "\r\n\r\n789"),
        ("Range: bytes=7-\r\nIf-Range: \"two\"\r\n", "HTTP/1.1 200 ", "\r\n\r\n0123456789"),
        ("If-None-Match: \"one\"\r\n", "HTTP/1.1 304 ", "\r\n\r\n"),
        ("If-None-Match: W/\"one\", \"two\"\r\n", "HTTP/1.1 304 ", "\r\n\r\n"),
        (&format!("If-Modified-Since: {DATE}\r\n"), "HTTP/1.1 304 ", "\r\n\r\n"),
        ("If-Modified-Since: Fri, 25 Dec 2026 08:00:00 GMT\r\n", "HTTP/1.1 200 ", "\r\n\r\n0123456789"),
        ("If-Match: \"one\"\r\n", "HTTP/1.1 200 ", "\r\n\r\n0123456789"),
    ] {
        let answer = ask(&server, "/page", more);
        assert!(answer.starts_with(start) && answer.ends_with(end) && how(&answer) == "HIT", "{more}{answer}");
        assert_eq!(answer.to_ascii_lowercase().contains("content-length"), start != "HTTP/1.1 304 ", "{answer}");
    }
    has(&ask(&server, "/page", "Range: bytes=10-\r\n"), &["HTTP/1.1 416 ", "content-range: bytes */10\r\n"]);
    has(&ask(&server, "/page", "If-Match: \"two\"\r\n"), &["HTTP/1.1 412 "]);
    assert_eq!(origin.count("/page"), 1);
    // Another query is another page, and so is another host.
    assert_eq!(how(&ask(&server, "/page?2", "")), "MISS");
    assert_eq!(origin.count("/page?2"), 1);
}

#[test]
fn many_at_once_ask_the_application_once() {
    for has_ring in [true, false] {
        let origin = Origin::new(|head, _, stream| {
            thread::sleep(Duration::from_millis(200));
            if target(head) == "/chunks" {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{LONG}Transfer-Encoding: chunked\r\n\r\n").as_bytes());
                let _ = stream.write_all(&chunked(&body(200_000), 7000));
            } else {
                reply(stream, 200, LONG, &body(200_000));
            }
        });
        let server = server(&origin, "", has_ring);
        for path in ["/slow", "/chunks"] {
            let answers = thread::scope(|scope| {
                let visitors: Vec<_> = (0..40).map(|_| scope.spawn(|| server.send(&request(path, "Connection: close\r\n")))).collect();
                visitors.into_iter().map(|visitor| visitor.join().unwrap()).collect::<Vec<_>>()
            });
            assert!(answers.iter().all(|answer| parts(answer) == (200, body(200_000))));
            let fetched = answers.iter().filter(|answer| how(&String::from_utf8_lossy(answer)) == "MISS").count();
            assert_eq!((fetched, origin.count(path)), (1, 1), "{path}, with a ring: {has_ring}");
        }
    }
}

#[test]
fn those_who_wait_get_a_page_while_it_comes() {
    for has_ring in [true, false] {
        let (more, next) = mpsc::channel::<()>();
        let next = Mutex::new(next);
        let all = body(3_000_000);
        let origin = Origin::new({
            let all = all.clone();
            move |_, _, stream| {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{LONG}Content-Length: {}\r\n\r\n", all.len()).as_bytes());
                let _ = stream.write_all(&all[..70_000]);
                next.lock().unwrap().recv().unwrap();
                let _ = stream.write_all(&all[70_000..]);
            }
        });
        let server = server(&origin, "", has_ring);
        let begin = |count: usize| {
            let mut visitor = server.connect();
            visitor.write_all(request("/large", "Connection: close\r\n").as_bytes()).unwrap();
            let mut start = vec![0; count];
            visitor.read_exact(&mut start).unwrap();
            (visitor, start)
        };
        // The application waits, but what it has sent is with everybody.
        let (first, _) = begin(50_000);
        let (mut second, mut start) = begin(50_000);
        more.send(()).unwrap();
        // The first one is slow and takes nothing more, which holds up nobody.
        second.read_to_end(&mut start).unwrap();
        assert_eq!(parts(&start), (200, all.clone()));
        let hit = String::from_utf8_lossy(&start[..500]).into_owned();
        assert_eq!((how(&hit), origin.count("/large")), ("HIT", 1));
        drop(first);
        assert_eq!(server.get("/large"), (200, all.clone()));
        let part = server.send(&request("/large", "Range: bytes=1000000-2000000\r\nConnection: close\r\n"));
        assert_eq!(parts(&part), (206, all[1_000_000..=2_000_000].to_vec()));
        assert_eq!(origin.count("/large"), 1);
    }
}

#[test]
fn an_answer_that_breaks_off_is_not_kept() {
    let origin = Origin::new(|head, count, stream| {
        if count > 0 {
            return reply(stream, 200, LONG, &body(100_000));
        }
        let start = if target(head) == "/chunks" { "Transfer-Encoding: chunked\r\n\r\nC350\r\n" } else { "Content-Length: 100000\r\n\r\n" };
        let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{LONG}{start}").as_bytes());
        let _ = stream.write_all(&body(100_000)[..40_000]);
        let _ = stream.shutdown(Shutdown::Both);
    });
    let server = server(&origin, "", true);
    for path in ["/length", "/chunks"] {
        let mut broken = Vec::new();
        let mut visitor = server.connect();
        visitor.write_all(request(path, "").as_bytes()).unwrap();
        // The visitor learns that it is not all.
        let _ = visitor.read_to_end(&mut broken);
        assert!(broken.starts_with(b"HTTP/1.1 200 ") && broken.len() < 50_000 && !broken.ends_with(b"0\r\n\r\n"), "{}", broken.len());
        assert_eq!(server.get(path), (200, body(100_000)));
        assert_eq!(server.get(path), (200, body(100_000)));
        assert_eq!(origin.count(path), 2);
    }
}

#[test]
fn an_old_page_is_renewed_while_visitors_still_get_it() {
    for has_ring in [true, false] {
        let origin = Origin::new(|head, count, stream| match (target(head), count) {
            ("/same", 1..) => reply(stream, 304, &format!("{LONG}X-New: yes\r\n"), b""),
            (_, 0) => reply(stream, 200, &format!("{SHORT}ETag: \"one\"\r\nLast-Modified: {DATE}\r\n"), b"old"),
            _ => reply(stream, 200, LONG, b"new"),
        });
        let server = server(&origin, "", has_ring);
        for (path, body) in [("/same", "old"), ("/other", "new")] {
            assert_eq!(how(&ask(&server, path, "")), "MISS");
            wait_a_little();
            let old = ask(&server, path, "Range: bytes=0-0\r\n");
            has(&old, &["HTTP/1.1 206 ", "\r\n\r\no"]);
            assert_eq!(how(&old), "STALE");
            let new = until(&server, path, "HIT");
            assert!(new.ends_with(&format!("\r\n\r\n{body}")), "{new}");
            assert_eq!((origin.count(path), new.contains("X-New: yes")), (2, path == "/same"));
            let seen = &origin.asked(path)[1];
            has(seen, &["if-none-match: \"one\"\r\n", &format!("if-modified-since: {DATE}\r\n")]);
            assert!(!seen.to_ascii_lowercase().contains("range"), "{seen}");
        }
    }
}

#[test]
fn an_old_page_is_checked_first_if_the_site_wants_that() {
    let origin = Origin::new(|head, count, stream| match (target(head), count) {
        ("/same", 1..) => reply(stream, 304, LONG, b""),
        _ => reply(stream, 200, &format!("{SHORT}ETag: \"one\"\r\n"), if count == 0 { b"old" } else { b"new" }),
    });
    let server = server(&origin, "cache-stale off", true);
    for path in ["/same", "/other"] {
        assert_eq!(how(&ask(&server, path, "")), "MISS");
    }
    wait_a_little();
    let same = ask(&server, "/same", "");
    assert!(same.ends_with("\r\n\r\nold") && how(&same) == "REVALIDATED", "{same}");
    assert_eq!(how(&ask(&server, "/same", "If-None-Match: \"one\"\r\n")), "HIT");
    let other = ask(&server, "/other", "");
    assert!(other.ends_with("\r\n\r\nnew") && how(&other) == "EXPIRED", "{other}");
    assert_eq!((origin.count("/same"), origin.count("/other")), (2, 2));
}

#[test]
fn an_old_page_stands_in_for_an_application_that_has_failed() {
    let is_down = Arc::new(AtomicBool::new(false));
    let down = is_down.clone();
    let origin = Origin::new(move |head, count, stream| {
        if !down.load(Ordering::Relaxed) {
            return reply(stream, 200, SHORT, b"page");
        }
        match target(head) {
            "/silent" => thread::sleep(Duration::from_secs(3)),
            "/broken" => reply(stream, 503, "", b"sorry"),
            "/wrong" => _ = stream.write_all(b"what?\r\n\r\n"),
            "/missing" => reply(stream, 404, "", b"gone"),
            _ => _ = stream.shutdown(Shutdown::Both),
        }
        assert!(count > 0);
    });
    let server = server(&origin, "cache-stale failure timeout 503\nretry off\ntimeout answer 300ms", true);
    let paths = ["/closes", "/silent", "/broken", "/wrong", "/missing"];
    paths.iter().for_each(|path| assert_eq!(how(&ask(&server, path, "")), "MISS"));
    is_down.store(true, Ordering::Relaxed);
    wait_a_little();
    for path in &paths[..4] {
        let answer = ask(&server, path, "");
        assert!(answer.starts_with("HTTP/1.1 200 ") && answer.ends_with("\r\n\r\npage") && how(&answer) == "STALE", "{path}\n{answer}");
        assert!(origin.count(path) >= 2);
    }
    // This is no failure, only another answer.
    has(&ask(&server, "/missing", ""), &["HTTP/1.1 404 ", "\r\n\r\ngone"]);
    // There is no old page.
    assert_eq!(server.get("/closes/other").0, 502);
}

#[test]
fn what_is_for_one_visitor_goes_to_nobody_else() {
    let origin = Origin::new(|head, count, stream| {
        let lines = match target(head) {
            "/cookie" => "Set-Cookie: who=you\r\nCache-Control: max-age=60\r\n",
            "/private" => "Cache-Control: private, max-age=60\r\n",
            "/none" => "Cache-Control: no-store\r\n",
            _ => LONG,
        };
        match head.contains("\r\nRange: bytes=1-1\r\n") {
            true => reply(stream, 206, &format!("{lines}Content-Range: bytes 1-1/2\r\n"), &count.to_string().into_bytes()),
            false => reply(stream, 200, lines, format!("{count}!").as_bytes()),
        }
    });
    let server =
        server(&origin, "cache-skip {cookie.fresh}\ncache-leave-out {cookie.session}\ncache-private {cookie.login}\ncache-stale off", true);
    for path in ["/cookie", "/private", "/none"] {
        for number in 0..3 {
            let answer = ask(&server, path, "");
            assert!(answer.ends_with(&format!("\r\n\r\n{number}!")) && how(&answer) == "MISS", "{answer}");
        }
        // Only the application can say what a part of it is.
        let part = ask(&server, path, "Range: bytes=1-1\r\n");
        assert!(part.starts_with("HTTP/1.1 206 ") && part.ends_with("\r\n\r\n3"), "{part}");
    }
    // The first who wants a part of a page that turns out to be private.
    let origin_asked = |path: &str| origin.asked(path).iter().map(|head| head.contains("\r\nRange: ")).collect::<Vec<_>>();
    has(&ask(&server, "/private?2", "Range: bytes=1-1\r\n"), &["HTTP/1.1 206 "]);
    assert_eq!(origin_asked("/private?2"), [false, true][..1 + usize::from(origin.count("/private?2") > 1)]);

    // With a login, nothing is kept unless the application says that it is for all.
    has(&ask(&server, "/login", "Authorization: Basic eDp5\r\n"), &["\r\n\r\n0!"]);
    has(&ask(&server, "/login", ""), &["\r\n\r\n1!"]);
    has(&ask(&server, "/login", ""), &["\r\n\r\n1!"]);
    // `cache-leave-out`: the visitor gets what is there, but adds nothing.
    has(&ask(&server, "/session", "Cookie: session=1\r\n"), &["\r\n\r\n0!"]);
    has(&ask(&server, "/session", ""), &["\r\n\r\n1!"]);
    has(&ask(&server, "/session", "Cookie: session=1\r\n"), &["\r\n\r\n1!", "X-Cache: HIT\r\n"]);
    // `cache-skip`: the visitor gets a new one, which everybody gets from then on.
    has(&ask(&server, "/session", "Cookie: fresh=1\r\n"), &["\r\n\r\n2!", "X-Cache: BYPASS\r\n"]);
    has(&ask(&server, "/session", ""), &["\r\n\r\n2!", "X-Cache: HIT\r\n"]);
    has(&ask(&server, "/session", "Cookie: fresh=1; session=1\r\n"), &["\r\n\r\n3!", "X-Cache: BYPASS\r\n"]);
    has(&ask(&server, "/session", ""), &["\r\n\r\n2!", "X-Cache: HIT\r\n"]);
    // `cache-private`: both.
    has(&ask(&server, "/session", "Cookie: login=1\r\n"), &["\r\n\r\n4!", "X-Cache: BYPASS\r\n"]);
    has(&ask(&server, "/session", ""), &["\r\n\r\n2!", "X-Cache: HIT\r\n"]);
    // Other methods have nothing to do with it.
    let post = "POST /session HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
    has(&String::from_utf8(server.send(post)).unwrap(), &["\r\n\r\n5!"]);
}

#[test]
fn nobody_can_change_a_page_for_all_others() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, LONG, head.to_ascii_lowercase().as_bytes()));
    let server = server(&origin, "", true);
    let tricks = "X-Original-URL: /evil\r\nX-Rewrite-URL: /evil\r\nX-HTTP-Method-Override: evil\r\nX-Forwarded-Host: evil\r\n\
                  X-Forwarded-Scheme: evil\r\nX-Host: evil\r\nForwarded: host=evil\r\nX-Good: yes\r\n";
    let first = ask(&server, "/", tricks);
    assert!(!first.contains("evil") && first.contains("x-good: yes") && how(&first) == "MISS", "{first}");
    assert_eq!(how(&ask(&server, "/", "")), "HIT");
    // An answer that is not kept for others gets them as they were written.
    let post = format!("POST / HTTP/1.1\r\nHost: example.org\r\n{tricks}Content-Length: 0\r\nConnection: close\r\n\r\n");
    has(&String::from_utf8(server.send(&post)).unwrap(), &["x-original-url: /evil\r\n"]);
}

#[test]
fn rules_judge_an_answer_before_it_is_kept() {
    let origin = Origin::new(|head, _, stream| {
        let status = if target(head) == "/broken" { 500 } else { 200 };
        reply(stream, status, LONG, b"page");
    });
    let lines = format!("header X-Cache {{cache}}\ncache any 1m\napp {}", origin.address);
    let server = Server::answering(&lines, Some(RULES));
    for count in 1..3 {
        assert_eq!((server.get("/broken").0, origin.count("/broken")), (503, count));
    }
    assert_eq!((server.get("/?q=an+attack").0, origin.count("/?q=an+attack")), (403, 0));
    assert_eq!((how(&ask(&server, "/", "")), how(&ask(&server, "/", ""))), ("MISS", "HIT"));
}

#[test]
fn missing_pages_do_not_reach_the_application_twice() {
    let origin = Origin::new(|_, _, stream| reply(stream, 404, LONG, b"from the application"));
    let lines = "files .\nerrors 404 /404.html\nerrors-from-app on\napp http://ADDRESS\ncache 1m\nheader X-Cache {cache}";
    let lines = lines.replace("ADDRESS", &origin.address.to_string()).replace("files .\n", "");
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n/404.html {{\nfiles www\n}}\n/* {{\n{lines}\n}}\n}}\n");
    let server = Server::with(&config, &[("www/404.html", "our own page")]);
    for _ in 0..3 {
        has(&ask(&server, "/nowhere", ""), &["HTTP/1.1 404 ", "\r\n\r\nour own page"]);
    }
    assert_eq!(origin.count("/nowhere"), 1);
}

#[test]
fn a_page_leaves_when_its_store_is_full() {
    // Every answer has to be right while pages come, get old and are thrown out all the time.
    for has_ring in [true, false] {
        let origin = Origin::new(|head, _, stream| {
            let size = target(head)[1..].parse().unwrap();
            if size % 3 == 0 {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{SHORT}Transfer-Encoding: chunked\r\n\r\n").as_bytes());
                let _ = stream.write_all(&chunked(&body(size), 9000));
            } else {
                reply(stream, 200, SHORT, &body(size));
            }
        });
        let address = origin.address;
        let site = format!("listen 127.0.0.1:0\nrules off\ncache 1m in small\napp {address}");
        let server = Server::begin(&format!("cache-store small 3MB\nexample.org {{\n{site}\n}}\n"), &[], has_ring);
        thread::scope(|scope| {
            for visitor in 0..8_usize {
                let server = &server;
                scope.spawn(move || {
                    let mut stream = BufReader::new(server.connect());
                    for step in 0..250_usize {
                        let size = [0, 1, 700, 5000, 30_000, 70_000, 150_000, 300_000][(step * 7 + visitor) % 8] + step % 9;
                        let more = if step % 5 == 0 && size > 0 { "Range: bytes=0-0\r\n" } else { "" };
                        stream.get_mut().write_all(request(&format!("/{size}"), more).as_bytes()).unwrap();
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            assert!(stream.read_line(&mut head).unwrap() > 0, "it ended after {head:?}");
                        }
                        let small = head.to_ascii_lowercase();
                        let got = if small.contains("transfer-encoding: chunked") {
                            content(&head, &mut stream).unwrap()
                        } else {
                            let length = small.split("content-length: ").nth(1).unwrap().split("\r\n").next().unwrap();
                            let mut got = vec![0; length.parse().unwrap()];
                            stream.read_exact(&mut got).unwrap();
                            got
                        };
                        let is_part = head.starts_with("HTTP/1.1 206");
                        let wanted = if is_part { body(size)[..1].to_vec() } else { body(size) };
                        assert!(got == wanted, "{size}: {} bytes\n{head}", got.len());
                    }
                });
            }
        });
    }
}
