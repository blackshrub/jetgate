//! Checks the answers that are kept for the next ones who ask for the same.
mod common;

use common::{authority::*, origin::*, *};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::Shutdown,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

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
        assert!(start.elapsed() < PATIENCE, "no {wanted}, only\n{answer}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Lets a page of `SHORT` get old.
fn wait_a_little() {
    thread::sleep(Duration::from_millis(1100));
}

const DATE: &str = "Sat, 26 Dec 2026 08:00:00 GMT";

#[test]
fn validators_take_precedence_over_dates_and_ranges() {
    let origin = Origin::new(|_, _, stream| {
        reply(stream, 200, &format!("{LONG}ETag: \"one\"\r\nLast-Modified: {DATE}\r\n"), b"abc");
    });
    let server = server(&origin, "", true);
    let later = "Sat, 26 Dec 2026 08:00:01 GMT";
    let earlier = "Sat, 26 Dec 2026 07:59:59 GMT";
    for (headers, status) in [
        (format!("If-Match: \"one\"\r\nIf-Unmodified-Since: {earlier}"), 200),
        (format!("If-Modified-Since: {later}"), 304),
        (format!("If-None-Match: \"two\"\r\nIf-Modified-Since: {later}"), 200),
        (format!("If-Modified-Since: {DATE}\r\nIf-Modified-Since: {earlier}"), 200),
        (format!("If-Unmodified-Since: {earlier}\r\nIf-Unmodified-Since: {later}"), 200),
        (format!("Range: bytes=1-\r\nIf-Range: {DATE}"), 206),
        (format!("Range: bytes=1-\r\nIf-Range: {later}"), 200),
        ("Range: bytes=1-\r\nIf-Range: *".into(), 200),
        ("Range: bytes=1-\r\nIf-Range: \"two\", \"one\"".into(), 200),
        ("Range: bytes=1-\r\nRange: bytes=2-".into(), 200),
    ] {
        let response = ask(&server, "/page", &format!("{headers}\r\n"));
        let body = match status {
            304 => "",
            206 => "bc",
            _ => "abc",
        };
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")) && response.ends_with(&format!("\r\n\r\n{body}")),
            "{headers}\n{response}"
        );
    }
    assert_eq!(origin.count("/page"), 1);
}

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

/// A long page that is sent often leaves out of the kernel, whole or in part, also if it is kept in several pieces, and so does its
/// smaller form.
#[test]
fn a_long_page_arrives_whole_each_time() {
    let text = |target: &str| {
        let length = target.rsplit('/').next().unwrap().parse().unwrap();
        (0..length).map(|n: usize| b'a' + (n / 7 % 23 + n / 40_000) as u8 % 26).collect::<Vec<u8>>()
    };
    let origin = Origin::new(move |head, _, stream| {
        reply(stream, 200, &format!("{LONG}Content-Type: application/octet-stream\r\n"), &text(target(head)));
    });
    for has_ring in [true, false] {
        let site = format!("listen 127.0.0.1:0\nrules off\ncache 16m\napp {}", origin.address);
        let server = Server::begin(&format!("example.org {{\n{site}\n}}\n"), &[], has_ring);
        let mut stream = server.connect();
        for _ in 0..24 {
            for length in [1_000, 32_768, 65_536, 400_000] {
                let page = format!("/{length}");
                let whole = text(&page);
                for (more, range) in [("", 0..length), (&*format!("Range: bytes=5-{}\r\n", length - 9), 5..length - 8)] {
                    stream.write_all(request(&page, more).as_bytes()).unwrap();
                    let (status, came) = next_answer(&mut std::io::BufReader::new(&stream));
                    assert!(
                        status == if more.is_empty() { 200 } else { 206 } && came == whole[range],
                        "{page} {more}: {status}, {}",
                        came.len()
                    );
                }
            }
        }
    }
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
fn two_failed_fetches_are_enough_to_wait_for() {
    for has_ring in [true, false] {
        for failures in [1, 2] {
            let (came, next) = mpsc::channel();
            let (free, hold) = mpsc::channel();
            let hold = Mutex::new(hold);
            let origin = Origin::new(move |_, n, stream| {
                let _ = came.send(n);
                let _ = hold.lock().unwrap().recv();
                if n < failures {
                    reply(stream, 503, "", b"busy");
                } else {
                    reply(stream, 200, LONG, b"ready");
                }
            });
            // One worker, so that a round trip to /numbers also lets everyone it woke up run again.
            let site = format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\napp {}", origin.address);
            let config = format!("workers 1\nexample.org {{\n{site}\ncache-together 1m\nretry off\n/numbers {{\nmetrics\n}}\n}}");
            let server = Server::begin(&config, &[], has_ring);
            let visitors: Vec<_> = (0..4)
                .map(|_| {
                    let mut visitor = server.connect();
                    visitor.write_all(request("/page", "Connection: close\r\n").as_bytes()).unwrap();
                    visitor
                })
                .collect();
            // Each failure ends one request. Count those still waiting and the request for the numbers themselves.
            for n in 0..failures {
                assert_eq!(next.recv_timeout(PATIENCE).unwrap(), n);
                let start = Instant::now();
                let want = format!("jetgate_requests_in_progress{{site=\"example.org\"}} {}", 5 - n);
                while !ask(&server, "/numbers", "").contains(&want) {
                    assert!(start.elapsed() < PATIENCE, "{want}");
                    thread::sleep(Duration::from_millis(5));
                }
                free.send(()).unwrap();
            }
            // On the first retry the others still wait. After two failures, both remaining visitors can go ahead.
            next.recv_timeout(PATIENCE).unwrap();
            if failures == 2 {
                next.recv_timeout(PATIENCE).unwrap();
            }
            drop(free);
            let mut successes = 0;
            for mut visitor in visitors {
                let mut answer = String::new();
                visitor.read_to_string(&mut answer).unwrap();
                if answer.ends_with("ready") {
                    successes += 1;
                } else {
                    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
                }
            }
            assert_eq!(successes, 4 - failures);
            assert_eq!(how(&ask(&server, "/page", "")), "HIT");
            assert_eq!(origin.count("/page"), if failures == 2 { 4 } else { 2 });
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
fn nothing_is_held_back_while_the_application_pauses() {
    // The store takes larger pieces than the application sends, and this is not a whole number of them.
    const BEFORE: usize = 1_500_000;
    for has_ring in [true, false] {
        let (more, next) = mpsc::channel::<()>();
        let next = Mutex::new(next);
        let all = body(3_000_000);
        let origin = Origin::new({
            let all = all.clone();
            move |_, _, stream| {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{LONG}Content-Length: {}\r\n\r\n", all.len()).as_bytes());
                all[..BEFORE].chunks(7000).for_each(|piece| _ = stream.write_all(piece));
                next.lock().unwrap().recv().unwrap();
                all[BEFORE..].chunks(7000).for_each(|piece| _ = stream.write_all(piece));
            }
        });
        let server = server(&origin, "", has_ring);
        let begin = || {
            let mut visitor = server.connect();
            visitor.write_all(request("/large", "Connection: close\r\n").as_bytes()).unwrap();
            let (mut answer, mut byte) = (Vec::new(), [0]);
            while !answer.ends_with(b"\r\n\r\n") {
                visitor.read_exact(&mut byte).unwrap();
                answer.push(byte[0]);
            }
            let head = answer.len();
            answer.resize(head + BEFORE, 0);
            visitor.read_exact(&mut answer[head..]).unwrap();
            (visitor, answer)
        };
        // Both have all that came before the pause, and the application goes on only then.
        let visitors = [begin(), begin()];
        more.send(()).unwrap();
        let mut answers = visitors.map(|(mut visitor, mut answer)| {
            visitor.read_to_end(&mut answer).unwrap();
            answer
        });
        let third = server.send(&request("/large", "Connection: close\r\n"));
        for (answer, wanted) in answers.iter_mut().chain([&mut { third }]).zip(["MISS", "HIT", "HIT"]) {
            assert_eq!(parts(answer), (200, all.clone()));
            assert_eq!(how(&String::from_utf8_lossy(&answer[..500])), wanted);
        }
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
fn a_response_can_be_left_out_when_the_application_confirms_the_old_page() {
    let mut cases = Vec::new();
    for (value, hide, kept) in
        [("answer.x-once", "", false), ("answer.x-once", "hide X-Once", true), ("app.header.x-once", "hide X-Once", false)]
    {
        let origin = Origin::new(|_, count, stream| match count {
            0 => reply(stream, 200, &format!("{SHORT}ETag: \"one\"\r\n"), b"old"),
            1 => reply(stream, 304, &format!("{LONG}X-Once: 1\r\n"), b""),
            _ => reply(stream, 200, LONG, b"new"),
        });
        let server = server(&origin, &format!("cache-stale off\ncache-leave-out {{{value}}}\n{hide}"), true);
        assert_eq!(how(&ask(&server, "/same", "")), "MISS");
        cases.push((server, origin, kept));
    }
    wait_a_little();
    for (server, origin, kept) in cases {
        let next = ask(&server, "/same", "");
        assert!(next.ends_with("\r\n\r\nold") && how(&next) == "REVALIDATED", "{next}");
        let last = ask(&server, "/same", "");
        let (status, body, count) = if kept { ("HIT", "old", 2) } else { ("EXPIRED", "new", 3) };
        assert!(last.ends_with(body) && how(&last) == status, "{last}");
        assert_eq!(origin.count("/same"), count);
    }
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
fn a_response_header_can_leave_the_answer_out_of_the_cache() {
    for (value, hide, kept) in
        [("answer.x-once", "", false), ("answer.x-once", "hide X-Once", true), ("app.header.x-once", "hide X-Once", false)]
    {
        let origin = Origin::new(|_, count, stream| {
            let once = if count == 0 { "X-Once: 1\r\n" } else { "" };
            reply(stream, 200, &format!("{LONG}{once}"), format!("{count}!").as_bytes());
        });
        let settings = format!("cache-leave-out {{{value}}}\n{hide}");
        let server = server(&origin, &settings, true);
        let first = ask(&server, "/page", "");
        assert_eq!(how(&first), "MISS");
        if !kept {
            assert_eq!(how(&ask(&server, "/page", "")), "MISS");
        }
        let last = ask(&server, "/page", "");
        assert_eq!(how(&last), "HIT");
        assert!(last.ends_with(if kept { "0!" } else { "1!" }), "{last}");
    }
}

#[test]
fn a_fixed_header_can_leave_an_answer_out() {
    for (field, expected) in [("header X-Once 1", "MISS"), ("header X-Once 1 ok", "MISS"), ("header -X-Once", "HIT")] {
        let origin = Origin::new(|_, _, stream| reply(stream, 200, LONG, b"site"));
        let server = server(&origin, &format!("{field}\ncache-leave-out {{answer.x-once}}"), false);
        assert_eq!(how(&ask(&server, "/site", "")), "MISS");
        assert_eq!(how(&ask(&server, "/site", "")), expected, "{field}");
    }
}

#[test]
fn a_map_of_the_status_can_leave_an_answer_out() {
    let origin = Origin::new(|_, _, stream| reply(stream, 200, LONG, b"page"));
    let site = format!(
        "map {{skip}} from {{status}} {{\n200 1\nelse 0\n}}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\ncache 1m\napp {}\ncache-leave-out {{skip}}\n}}",
        origin.address
    );
    let server = Server::begin(&site, &[], false);
    for _ in 0..2 {
        assert!(ask(&server, "/same", "").ends_with("page"));
    }
    assert_eq!(origin.count("/same"), 2);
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
    let lines = "cache-skip {cookie.fresh}\ncache-leave-out {cookie.session}\ncache-private {cookie.login} {cookie.in_*}\ncache-stale off";
    let server = server(&origin, lines, true);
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
    // Names that end differently on each site, several cookies of the same name with an empty one first, and what only looks like one.
    for cookies in ["a=1; in_5f2c=me", "in_a=; in_b=0; in_c=me", "login=; login=1", "login=0; login=1"] {
        assert_eq!(how(&ask(&server, "/session", &format!("Cookie: {cookies}\r\n"))), "BYPASS", "{cookies}");
    }
    for cookies in ["min_5f2c=me", "in_=", "in_a", "a=in_b=1", "login=", "logins=1", "in=1"] {
        assert_eq!(how(&ask(&server, "/session", &format!("Cookie: {cookies}\r\n"))), "HIT", "{cookies}");
    }
}

#[test]
fn nobody_can_change_a_page_for_all_others() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, LONG, head.to_ascii_lowercase().as_bytes()));
    let server = server(&origin, "", true);
    let tricks = "X-Original-URL: /evil\r\nX-Rewrite-URL: /evil\r\nX-HTTP-Method-Override: evil\r\nX-Forwarded-Host: evil\r\n\
                  X-Forwarded-Scheme: evil\r\nX-Host: evil\r\nForwarded: host=evil\r\nX-Forwarded-Port: evil\r\n\
                  X-Forwarded-Prefix: //evil\r\nX-Forwarded-Ssl: evil\r\nX-Good: yes\r\n";
    let first = ask(&server, "/", tricks);
    assert!(!first.contains("evil") && first.contains("x-good: yes") && how(&first) == "MISS", "{first}");
    assert_eq!(how(&ask(&server, "/", "")), "HIT");
    // Which method is meant is up to the visitor if nobody else gets the answer.
    let post = format!("POST / HTTP/1.1\r\nHost: example.org\r\n{tricks}Content-Length: 0\r\nConnection: close\r\n\r\n");
    let answer = String::from_utf8(server.send(&post)).unwrap();
    has(&answer, &["x-http-method-override: evil\r\n"]);
    assert_eq!(answer.matches("evil").count(), 1, "{answer}");
}

/// After an answer that was not kept, the next request goes to the application as its visitor has sent it.
#[test]
fn an_answer_to_the_words_of_one_visitor_is_not_kept() {
    let origin = Origin::new(|head, _, stream| {
        let head = head.to_ascii_lowercase();
        let find = |name: &str| head.lines().find_map(|line| line.strip_prefix(name).map(str::to_owned));
        let said = find("remote-user: ").or_else(|| find("x-original-url: ")).or_else(|| find("x-http-method-override: "));
        // Without a name there is no page, as behind a server that has everybody sign in.
        let status = if target(&head).starts_with("/in") && said.is_none() { 401 } else { 200 };
        reply(stream, status, "", said.unwrap_or_else(|| "nobody".to_owned()).as_bytes());
    });
    let site = |lines: &str| {
        let address = origin.address;
        let lines = format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\napp {address}\n{lines}");
        Server::begin(&format!("example.org {{\n{lines}\n}}\n"), &[], true)
    };
    let front = site("trust 127.0.0.0/8 from X-Forwarded-For");
    for (name, count) in [("alice", 3), ("bob", 3)] {
        for _ in 0..count {
            let answer = ask(&front, "/in/page", &format!("X-Forwarded-For: 192.0.2.1\r\nRemote-User: {name}\r\n"));
            assert!(answer.ends_with(name) || answer.starts_with("HTTP/1.1 401 "), "{name} reads {answer}");
        }
    }
    assert!(!ask(&front, "/in/page", "X-Forwarded-For: 192.0.2.1\r\n").contains("alice"));
    let plain = site("");
    let config = format!(
        "events {{}}\nhttp {{\nproxy_cache_path pages keys_zone=pages:1m;\nserver {{\nlisten 127.0.0.1:0;\nadd_header X-Cache $upstream_cache_status;\n\
         location / {{ proxy_pass http://{}; proxy_cache pages; proxy_cache_valid 1m; }}\n}}\n}}\n",
        origin.address
    );
    let nginx = Server::with(&config, &[]);
    for (server, trick) in [(&plain, "X-HTTP-Method-Override: evil\r\n"), (&nginx, "X-Original-URL: evil\r\n")] {
        // The first one is not kept, because it comes with a password.
        ask(server, "/page", "Authorization: Basic YTpi\r\n");
        ask(server, "/page", trick);
        for _ in 0..2 {
            let answer = ask(server, "/page", "");
            assert!(answer.ends_with("nobody"), "{trick} {answer}");
        }
        assert_eq!(how(&until(server, "/page", "HIT")), "HIT");
    }
}

#[test]
fn a_condition_that_takes_pages_out_does_not_open_a_login() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let lines =
        "login ./users\ncache-key {user}{uri}\ncache-purge if {header.x-gone}\n/text respond 200 hidden\n/list { files www; list on }";
    let address = origin.address;
    let site = format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\napp {address}\n{lines}");
    let server = Server::with(&format!("example.org {{\n{site}\n}}\n"), &[("users", "bob:{PLAIN}bobs\n"), ("www/list/a.txt", "a")]);
    let bob = "Authorization: Basic Ym9iOmJvYnM=\r\n";
    for target in ["/text", "/a", "/list/"] {
        assert!(ask(&server, target, "X-Gone: 1\r\n").starts_with("HTTP/1.1 401 "), "{target}");
    }
    has(&ask(&server, "/text", bob), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/a", &format!("X-Gone: 1\r\n{bob}")), &["HTTP/1.1 204 "]);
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

/// Asks with the method PURGE: the number of the answer and its text.
fn purge(server: &Server, target: &str, more: &str) -> (u16, String) {
    let raw = format!("PURGE {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{more}\r\n");
    let (number, body) = parts(&server.send(&raw));
    (number, String::from_utf8(body).unwrap())
}

const ONE: &str = "One page was taken out of the cache.\n";
const NOTHING: &str = "Nothing was kept for it.\n";

/// How often the application has got the method PURGE.
fn purges(origin: &Origin) -> usize {
    origin.seen.lock().unwrap().iter().filter(|head| head.starts_with("PURGE ")).count()
}

fn fine(stream: &mut std::net::TcpStream) {
    reply(stream, 200, LONG, b"page");
}

#[test]
fn a_page_is_taken_out_for_a_request_that_may_do_so() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    for has_ring in [true, false] {
        // With the rules on, which forbid the method to everybody else.
        let site = format!("listen 127.0.0.1:0\nheader X-Cache {{cache}}\ncache 1m\ncache-purge\napp {}", origin.address);
        let server = Server::begin(&format!("example.org {{\n{site}\n}}\n"), &[], has_ring);
        let count = purges(&origin);
        for target in ["/news/one", "/news/one?a=1", "/news/two", "/other"] {
            until(&server, target, "HIT");
        }
        assert_eq!(purge(&server, "/news/one", ""), (200, ONE.to_owned()));
        // Every worker keeps copies of its own, and none of them may give it out any more.
        assert_eq!(how(&ask(&server, "/news/one", "")), "MISS");
        for target in ["/news/one?a=1", "/news/two", "/other"] {
            assert_eq!(how(&ask(&server, target, "")), "HIT", "{target}");
        }
        assert_eq!(purge(&server, "/news/*", ""), (200, "3 pages were taken out of the cache.\n".to_owned()));
        assert_eq!(how(&ask(&server, "/other", "")), "HIT");
        for target in ["/news/one", "/news/one?a=1", "/news/two"] {
            assert_eq!(how(&ask(&server, target, "")), "MISS", "{target}");
        }
        assert_eq!(purge(&server, "/never", ""), (200, NOTHING.to_owned()));
        assert_eq!(purges(&origin), count, "the application was asked");
    }
}

#[test]
fn only_the_named_addresses_take_pages_out() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let far = server(&origin, "cache-purge from 192.0.2.0/24", true);
    until(&far, "/a", "HIT");
    let refused = "127.0.0.1 may not take pages out of the cache. This line allows it: cache-purge from 127.0.0.1\n";
    assert_eq!(purge(&far, "/a", ""), (403, refused.to_owned()));
    assert_eq!(how(&ask(&far, "/a", "")), "HIT");
    // This machine is this machine, whichever of its addresses it uses. A visitor of a proxy on it is somebody else.
    let everywhere = "example.org {\nlisten 0.0.0.0:0\nrules off\nheader X-Cache {cache}\ncache 1m\ncache-purge\n\
                      trust 127.0.0.0/8 from X-Forwarded-For\napp ADDRESS\n}\n";
    let own = Server::with(&everywhere.replace("ADDRESS", &origin.address.to_string()), &[]);
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // Nothing is sent: this only asks which address of its own the machine would use.
    let public = probe.connect("192.0.2.1:9").ok().map(|()| probe.local_addr().unwrap().ip());
    for address in ["127.0.0.1".parse().ok(), public].into_iter().flatten() {
        until(&own, "/a", "HIT");
        let mut stream = std::net::TcpStream::connect((address, own.address.port())).unwrap();
        stream.write_all(b"PURGE /a HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n").unwrap();
        assert_eq!(next_answer(&mut BufReader::new(stream)), (200, ONE.into()), "{address}");
    }
    assert_eq!(purge(&own, "/a", "X-Forwarded-For: 192.0.2.7\r\n").0, 403);
    // Without the line, the method is the application's business.
    let without = server(&origin, "", true);
    until(&without, "/a", "HIT");
    assert_eq!(purge(&without, "/a", ""), (200, "page".to_owned()));
    assert_eq!(purges(&origin), 1);
    assert_eq!(how(&ask(&without, "/a", "")), "HIT");
    // A block can shut what the site has opened, and say another number for nothing.
    let lines = "cache-purge from all or 412\n/shut/* {\ncache-purge off\n}\n/closed/* {\nallow 192.0.2.0/24\n}";
    let some = server(&origin, lines, true);
    until(&some, "/shut/a", "HIT");
    assert_eq!(purge(&some, "/a", ""), (412, NOTHING.to_owned()));
    purge(&some, "/shut/a", "");
    assert_eq!(how(&ask(&some, "/shut/a", "")), "HIT");
    assert_eq!(purge(&some, "/closed/a", "").0, 403);
}

/// Applications ask from the same machine, and there nobody has a certificate at hand.
#[test]
fn pages_of_a_site_with_tls_are_taken_out_without_it() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let lines = |purge: &str| format!("header X-Cache {{cache}}\ncache 1m\n{purge}\napp {}", origin.address);
    let server = two_sites(&lines("cache-purge"), &lines("cache-purge from 192.0.2.0/24"), &[], true);
    let secure = |host: &'static str| {
        let connection = ClientConnection::new(client(false, false), ServerName::try_from(host).unwrap()).unwrap();
        let mut stream = StreamOwned::new(connection, server.connect());
        write!(stream, "GET /a HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        how(&next_head(&mut BufReader::new(stream)).0).to_owned()
    };
    let plain = |method: &str, host: &str| {
        String::from_utf8(server.send(&format!("{method} /a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"))).unwrap()
    };
    for host in ["site.test", "other.test"] {
        while secure(host) != "HIT" {}
    }
    has(&plain("PURGE", "site.test"), &["HTTP/1.1 200 ", ONE]);
    assert_eq!(secure("site.test"), "MISS");
    // Everything else goes to HTTPS, and so does whoever may not take pages out.
    has(&plain("GET", "site.test"), &["HTTP/1.1 301 ", "location: https://site.test:"]);
    let refused = plain("PURGE", "other.test");
    assert!(!refused.starts_with("HTTP/1.1 200 "), "{refused}");
    assert_eq!(secure("other.test"), "HIT");
    assert_eq!(purges(&origin), 0);
}

#[test]
fn keys_of_a_site_find_their_page_too() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let lines = "cache-key {scheme}{method}{host}{uri}\ncache-purge\n/purge {\npurge default {header.x-key} or 404\n}\n\
                 /when/* {\ncache-purge if {header.x-gone}\n}";
    let server = server(&origin, lines, true);
    let fill = |target: &str| {
        until(&server, target, "HIT");
        let head = format!("HEAD {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
        (0..2).for_each(|_| drop(server.send(&head)));
    };
    // One for GET and one for HEAD, as the key wants it.
    fill("/a");
    assert_eq!(purge(&server, "/a", ""), (200, "2 pages were taken out of the cache.\n".to_owned()));
    assert_eq!(how(&ask(&server, "/a", "")), "MISS");
    fill("/b/1");
    fill("/b/2");
    assert_eq!(purge(&server, "/b/*", ""), (200, "4 pages were taken out of the cache.\n".to_owned()));
    assert_eq!(how(&ask(&server, "/b/1", "")), "MISS");
    // A block of its own takes the key as it is.
    fill("/c");
    has(&ask(&server, "/purge", "X-Key: httpGETexample.org/c\r\n"), &["HTTP/1.1 200 ", ONE]);
    assert_eq!(how(&ask(&server, "/c", "")), "MISS");
    has(&ask(&server, "/purge", "X-Key: httpGETexample.org/none\r\n"), &["HTTP/1.1 404 ", NOTHING]);
    has(&ask(&server, "/purge", "X-Key: httpHEADexample.org/*\r\n"), &["HTTP/1.1 200 ", ONE]);
    // A condition, as in NGINX Plus, with any method.
    fill("/when/a");
    has(&ask(&server, "/when/a", "X-Gone: 1\r\n"), &["HTTP/1.1 204 "]);
    assert_eq!(how(&ask(&server, "/when/a", "")), "MISS");
    assert_eq!(how(&ask(&server, "/when/a", "X-Gone: 0\r\n")), "HIT");
}

#[test]
fn a_page_leaves_by_its_name_on_the_command_line() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let server = server(&origin, "/key/* {\ncache-key {scheme}:{uri}\n}", true);
    let say = |name: &str| {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_jetgate"));
        let number = server.first().to_string();
        let run = { run }.args(["purge", name, &number]).output().unwrap();
        (run.status.success(), String::from_utf8([run.stdout, run.stderr].concat()).unwrap())
    };
    for target in ["/a", "/a/b", "/a?c", "/key/a"] {
        until(&server, target, "HIT");
    }
    assert_eq!(say("http://EXAMPLE.org:80/a"), (true, ONE.to_owned()));
    assert_eq!(how(&ask(&server, "/a", "")), "MISS");
    assert_eq!(how(&ask(&server, "/a?c", "")), "HIT");
    assert_eq!(say("example.org/a?c"), (true, ONE.to_owned()));
    assert_eq!(say("http:/key/a"), (true, ONE.to_owned()));
    assert_eq!(say("http://example.org/a*"), (true, "2 pages were taken out of the cache.\n".to_owned()));
    let (is_done, said) = say("https://example.org/a");
    assert!(is_done && said.starts_with(NOTHING) && said.contains("jetgate purge 'https://example.org/news/*'"), "{said}");
    assert_eq!(say("https://example.org/none/*"), (true, NOTHING.to_owned()));
    say("*");
    assert_eq!(say("*"), (true, "The cache is empty already.\n".to_owned()));
    until(&server, "/a", "HIT");
    assert!(say("*").0);
    assert_eq!(how(&ask(&server, "/a", "")), "MISS");
    // The longest address that fits into a request.
    let long = format!("/{}", "a".repeat(7000));
    until(&server, &long, "HIT");
    assert_eq!(say(&format!("http://example.org{long}")), (true, ONE.to_owned()));
}

#[test]
fn files_of_nginx_take_pages_out_in_all_their_ways() {
    let origin = Origin::new(|_, _, stream| fine(stream));
    let app = origin.address;
    let config = format!(
        r#"events {{}}
        http {{
            map $request_method $of {{ HEAD HEAD; default GET; }}
            map $request_method $wants_out {{ PURGE 1; default 0; }}
            map "$remote_addr:$request_method" $may_purge {{ ~^127\. 1; default 0; }}
            proxy_cache_path pages levels=1:2 keys_zone=pages:1m;
            add_header X-Cache $upstream_cache_status;
            proxy_cache pages;
            proxy_set_header Host $host;
            server {{
                listen 127.0.0.1:0;
                proxy_cache_key "$scheme$of$host$request_uri";
                location / {{ proxy_pass http://{app}; }}
                location = /purge {{
                    limit_except POST {{ deny all; }}
                    if ($may_purge = 0) {{ return 403; }}
                    proxy_cache_purge pages $http_x_purge_key;
                }}
                location ~ /out(/.*) {{
                    allow 127.0.0.1;
                    deny all;
                    proxy_cache_purge pages "$scheme$of$host$1";
                }}
                location ~ /closed(/.*) {{ allow 192.0.2.1; deny all; proxy_cache_purge pages "$scheme$of$host$1"; }}
                location /method/ {{ proxy_pass http://{app}; proxy_cache_purge PURGE from 127.0.0.1; }}
                location /far/ {{ proxy_pass http://{app}; proxy_cache_purge PURGE from 192.0.2.1; }}
                location /plus/ {{ proxy_pass http://{app}; proxy_cache_purge $wants_out; }}
            }}
            server {{
                listen 127.0.0.1:0;
                server_name usual.test;
                location / {{ proxy_pass http://{app}; }}
                location ~ /out(/.*) {{ proxy_cache_purge pages ${{scheme}}{app}$1$is_args$args; cache_purge_legacy_status off; }}
            }}
        }}"#
    );
    let server = Server::with(&config, &[]);
    let say = |method: &str, host: &str, target: &str, more: &str| {
        let raw = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{more}\r\n");
        parts(&server.send(&raw)).0
    };
    let gone = |target: &str| how(&ask(&server, target, "")) == "MISS";
    for target in ["/a", "/b?c=d", "/method/a", "/far/a", "/plus/a"] {
        until(&server, target, "HIT");
    }
    assert_eq!(say("POST", "example.org", "/purge", "X-Purge-Key: httpGETexample.org/a\r\nContent-Length: 0\r\n"), 200);
    assert!(gone("/a"));
    assert_eq!(say("POST", "example.org", "/purge", "X-Purge-Key: httpGETexample.org/none\r\nContent-Length: 0\r\n"), 412);
    assert_eq!(say("PUT", "example.org", "/purge", "X-Purge-Key: httpGETexample.org/a\r\nContent-Length: 0\r\n"), 403);
    // The path of the location has no query, and that of nginx has none either.
    assert_eq!(say("GET", "example.org", "/out/b?c=d", ""), 412);
    assert!(!gone("/b?c=d"));
    assert_eq!(say("GET", "example.org", "/out/a", ""), 200);
    assert!(gone("/a"));
    assert_eq!(say("GET", "example.org", "/closed/a", ""), 403);
    assert_eq!(say("PURGE", "example.org", "/method/a", ""), 200);
    assert!(gone("/method/a"));
    assert_eq!(say("PURGE", "example.org", "/method/none", ""), 412);
    assert_eq!(say("PURGE", "example.org", "/far/a", ""), 403);
    assert!(!gone("/far/a"));
    assert_eq!(say("PURGE", "example.org", "/plus/a", ""), 204);
    assert!(gone("/plus/a"));
    // The key that nginx makes by itself.
    for _ in 0..2 {
        assert_eq!(say("GET", "usual.test", "/b?c=d", ""), 200);
    }
    let count = origin.count("/b?c=d");
    assert_eq!(say("GET", "usual.test", "/out/b?c=d", ""), 200);
    assert_eq!(say("GET", "usual.test", "/out/b?c=d", ""), 404);
    assert_eq!(say("GET", "usual.test", "/b?c=d", ""), 200);
    assert_eq!(origin.count("/b?c=d"), count + 1);
}

#[test]
fn two_applications_with_one_key_do_not_share_their_pages() {
    let [one, two] = ["one", "two"].map(|name| Origin::new(move |_, _, stream| reply(stream, 200, LONG, name.as_bytes())));
    let site = |name: &str, origin: &Origin| {
        format!("server {{ listen 127.0.0.1:0; server_name {name}.test; location / {{ proxy_pass http://{}; }} }}\n", origin.address)
    };
    let lines = "proxy_cache_path pages keys_zone=z:1m; proxy_cache z; proxy_cache_key $scheme$proxy_host$request_uri;";
    let config = format!("events {{}}\nhttp {{ {lines}\n{}{} }}\n", site("one", &one), site("two", &two));
    let server = Server::with(&config, &[]);
    for _ in 0..3 {
        for name in ["one", "two"] {
            let raw = format!("GET /page HTTP/1.1\r\nHost: {name}.test\r\nConnection: close\r\n\r\n");
            assert_eq!(parts(&server.send(&raw)), (200, name.as_bytes().to_vec()));
        }
    }
    assert_eq!((one.count("/page"), two.count("/page")), (1, 1));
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
