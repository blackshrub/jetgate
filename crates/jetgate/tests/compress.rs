//! Checks answers that get smaller on their way to the visitor.
mod common;

use common::{forms::*, origin::*, *};
use std::{
    io::{BufReader, Read, Write},
    net::TcpStream,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// What today's browsers send.
const ALL: &str = "Accept-Encoding: gzip, deflate, br, zstd\r\n";
const HTML: &str = "Content-Type: text/html; charset=utf-8\r\n";

/// An answer as a visitor sees it.
struct Seen {
    head: String,
    status: u16,
    /// How the body came.
    coding: String,
    /// How long it was on its way.
    sent: usize,
    text: Vec<u8>,
}

impl Seen {
    fn of(answer: &[u8]) -> Self {
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("an answer with a head") + 4;
        let head = std::str::from_utf8(&answer[..end]).unwrap().to_owned();
        let (status, body) = parts(answer);
        let mut seen = Self { head, status, coding: String::new(), sent: body.len(), text: Vec::new() };
        seen.coding = seen.field("content-encoding").to_owned();
        seen.text = if body.is_empty() { body } else { open(&seen.coding, &body) };
        seen
    }

    /// The value of a header that comes once at most.
    #[track_caller]
    fn field(&self, name: &str) -> &str {
        let mut values = self.head.lines().filter_map(|line| line.split_once(": ").filter(|(own, _)| own.eq_ignore_ascii_case(name)));
        let value = values.next().map_or("", |(_, value)| value);
        assert!(values.next().is_none(), "{name} comes twice in\n{}", self.head);
        value
    }
}

fn get(server: &Server, target: &str, lines: &str) -> Seen {
    Seen::of(&server.send(&request(target, &format!("{lines}Connection: close\r\n"))))
}

fn head(server: &Server, target: &str, lines: &str) -> Seen {
    Seen::of(&server.send(&format!("HEAD {target} HTTP/1.1\r\nHost: example.org\r\n{lines}Connection: close\r\n\r\n")))
}

/// A server with these lines for its only site, in front of an application.
fn before(origin: &Origin, lines: &str, has_ring: bool) -> Server {
    Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\napp {}\n}}\n", origin.address), &[], has_ring)
}

/// Sends a body in parts of this size.
fn send_parts(stream: &mut TcpStream, lines: &str, body: &[u8], size: usize) {
    let head = format!("HTTP/1.1 200 Fine\r\n{lines}Transfer-Encoding: chunked\r\n\r\n");
    let _ = stream.write_all(&[head.as_bytes(), &chunked(body, size)].concat());
}

/// An application with the same page in all ways in which one can come.
fn application(text: String) -> Origin {
    Origin::new(move |head, _, stream| {
        let lines = format!("{HTML}ETag: \"one\"\r\n");
        let body = if head.starts_with("HEAD ") { "" } else { &text };
        match target(head) {
            "/parts" => send_parts(stream, &lines, body.as_bytes(), 3000),
            "/close" => {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{lines}Connection: close\r\n\r\n{body}").as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            "/slow" => {
                // The length is known, but the page is not here at once.
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{lines}Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                for part in body.as_bytes().chunks(body.len() / 3 + 1) {
                    thread::sleep(Duration::from_millis(2));
                    let _ = stream.write_all(part);
                }
            }
            _ => {
                let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\n{lines}Content-Length: {}\r\n\r\n{body}", text.len()).as_bytes());
            }
        }
    })
}

#[test]
fn everybody_gets_the_best_form() {
    for (length, has_ring) in [(1500, true), (15_000, true), (300_000, true), (15_000, false), (300_000, false)] {
        let text = page(length);
        let origin = application(text.clone());
        let server = before(&origin, "", has_ring);
        for (wanted, coding) in [
            ("gzip, deflate, br, zstd", "zstd"),
            ("gzip, deflate, br", "br"),
            ("gzip, deflate", "gzip"),
            ("GZIP;q=0.5", "gzip"),
            ("zstd;q=0, br;q=0.0, *", "gzip"),
            ("identity", ""),
            ("deflate", ""),
        ] {
            for path in ["/page", "/slow", "/parts", "/close"] {
                let seen = get(&server, path, &format!("Accept-Encoding: {wanted}\r\n"));
                let what = format!("{path} with {length} bytes for {wanted:?}, io_uring: {has_ring}\n{}", seen.head);
                assert_eq!((seen.status, &*seen.coding), (200, coding), "{what}");
                assert!(seen.text == text.as_bytes(), "{what}");
                assert_eq!(seen.field("vary"), "accept-encoding", "{what}");
                assert_eq!(seen.field("content-type"), "text/html; charset=utf-8");
                assert_eq!(seen.field("etag"), if coding.is_empty() { "\"one\"" } else { "W/\"one~jet\"" }, "{what}");
                if !coding.is_empty() {
                    assert!(seen.sent < length * 2 / 3, "{} bytes, {what}", seen.sent);
                }
                let is_long = !seen.field("content-length").is_empty();
                if path == "/page" && length < 16_000 {
                    assert_eq!(seen.field("content-length"), seen.sent.to_string(), "it was there as a whole, {what}");
                }
                assert!(is_long != (seen.field("transfer-encoding") == "chunked"), "{what}");
            }
            let seen = head(&server, "/page", &format!("Accept-Encoding: {wanted}\r\n"));
            assert_eq!((&*seen.coding, seen.text.len(), seen.field("vary")), (coding, 0, "accept-encoding"), "{}", seen.head);
            assert_eq!(seen.field("content-length"), if coding.is_empty() { length.to_string() } else { String::new() });
        }
        assert_eq!(get(&server, "/page", "").coding, "", "nobody has asked for one");
    }
}

#[test]
fn what_stays_as_it_is() {
    let text = page(5000);
    let origin = Origin::new({
        let text = text.clone();
        move |head, _, stream| {
            // The query says what comes in the head.
            let lines = target(head).split_once('?').map_or("", |(_, lines)| lines).replace("%20", " ").replace("%0A", "\r\n");
            let body = if target(head).starts_with("/short") { &text[..999] } else { &text };
            let status = if target(head).starts_with("/part") { 206 } else { 200 };
            reply(stream, status, &format!("{lines}\r\n"), body.as_bytes());
        }
    });
    let server =
        before(&origin, "/off/* {\ncompress off\n}\n/few/* {\ncompress gzip over 100\n}\n/more/* {\ncompress types model/obj\n}\n", true);
    let html = "?Content-Type:%20text/html";
    for (target, coding, vary) in [
        (format!("/{html}"), "zstd", "accept-encoding"),
        ("/?Content-Type:%20application/json".to_owned(), "zstd", "accept-encoding"),
        ("/?Content-Type:%20image/svg+xml".to_owned(), "zstd", "accept-encoding"),
        ("/?Content-Type:%20image/png".to_owned(), "", ""),
        ("/?Content-Type:%20model/obj".to_owned(), "", ""),
        ("/more/?Content-Type:%20model/obj".to_owned(), "zstd", "accept-encoding"),
        ("/more/?Content-Type:%20text/css".to_owned(), "zstd", "accept-encoding"),
        // They arrive one by one, and each of them must be there at once.
        ("/?Content-Type:%20text/event-stream".to_owned(), "", ""),
        ("/?Content-Type:%20Text/Event-Stream%20;%20charset=utf-8".to_owned(), "", ""),
        ("/?Content-Type:%20text/event-stream-log".to_owned(), "zstd", "accept-encoding"),
        ("/?X-Kind:%20none".to_owned(), "", ""),
        (format!("/{html}%0ACache-Control:%20no-transform"), "", ""),
        (format!("/{html}%0AContent-Digest:%20sha-256=:abc=:"), "", ""),
        (format!("/{html}%0AVary:%20Accept-Encoding,Cookie"), "zstd", "Accept-Encoding,Cookie"),
        (format!("/{html}%0AVary:%20*"), "zstd", "*"),
        (format!("/short{html}"), "", ""),
        (format!("/part{html}"), "", ""),
        (format!("/off/{html}"), "", ""),
        (format!("/few/short{html}"), "gzip", "accept-encoding"),
    ] {
        let seen = get(&server, &target, ALL);
        assert_eq!((&*seen.coding, seen.field("vary")), (coding, vary), "{target}\n{}", seen.head);
        assert!(text.as_bytes().starts_with(&seen.text) && seen.text.len() >= 999, "{target}");
    }
    let seen = get(&server, &format!("/{html}%0AVary:%20Cookie"), ALL);
    has(&seen.head, &["Vary: Cookie\r\n", "vary: accept-encoding\r\n"]);
    // The application has done it by itself.
    let seen = get(&server, &format!("/{html}%0AX-Kind:%20a%0AContent-Encoding:%20gzip"), "");
    has(&seen.head, &["Content-Encoding: gzip\r\n", "Content-Length: 5000\r\n"]);
    assert!(origin.seen.lock().unwrap().iter().any(|head| head.contains("zstd")), "an application may do it by itself");
}

#[test]
fn nothing_gets_longer() {
    let origin = Origin::new(|head, _, stream| {
        let body = noise(target(head)[1..].parse().unwrap());
        reply(stream, 200, "Content-Type: text/plain\r\n", &body);
    });
    for lines in ["", "cache 1m"] {
        let server = before(&origin, lines, true);
        for length in [1200, 15_000] {
            for _ in 0..2 {
                let seen = get(&server, &format!("/{length}"), ALL);
                assert_eq!((&*seen.coding, seen.field("vary")), ("", "accept-encoding"));
                assert!(seen.text == noise(length) && seen.field("content-length") == length.to_string());
            }
        }
    }
}

#[test]
fn every_part_leaves_at_once() {
    for (coding, has_ring) in [("zstd", true), ("br", true), ("gzip", true), ("br", false)] {
        let (go, gone) = mpsc::channel::<()>();
        let gone = Mutex::new(gone);
        let origin = Origin::new(move |_, _, stream| {
            stream.write_all(format!("HTTP/1.1 200 Fine\r\n{HTML}Transfer-Encoding: chunked\r\n\r\n").as_bytes()).unwrap();
            for number in 0..5 {
                let part = format!("part {number};");
                stream.write_all(format!("{:x}\r\n{part}\r\n", part.len()).as_bytes()).unwrap();
                // The next one only comes when the visitor has read this one.
                gone.lock().unwrap().recv().unwrap();
            }
            stream.write_all(b"0\r\n\r\n").unwrap();
        });
        let server = before(&origin, "", has_ring);
        let mut stream = server.connect();
        stream.write_all(request("/", &format!("Accept-Encoding: {coding}\r\nConnection: close\r\n")).as_bytes()).unwrap();
        let (mut all, mut room, mut wanted) = (Vec::new(), [0; 4096], String::new());
        for number in 0..5 {
            wanted += &format!("part {number};");
            loop {
                let count = stream.read(&mut room).unwrap();
                assert!(count > 0, "it ended too early");
                all.extend_from_slice(&room[..count]);
                // Some chunks are here, but not yet the last one.
                let body = all.windows(4).position(|w| w == b"\r\n\r\n").map_or(&[][..], |end| &all[end + 4..]);
                if open(coding, &chunks(body)) == wanted.as_bytes() {
                    break;
                }
            }
            go.send(()).unwrap();
        }
        stream.read_to_end(&mut all).unwrap();
        let seen = Seen::of(&all);
        assert_eq!((&*seen.coding, &*seen.text), (coding, wanted.as_bytes()));
    }
}

/// What is in the chunks that have come so far.
fn chunks(mut from: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    while let Some(end) = from.windows(2).position(|w| w == b"\r\n") {
        let length = usize::from_str_radix(std::str::from_utf8(&from[..end]).unwrap(), 16).unwrap();
        let Some(chunk) = from.get(end + 2..end + 2 + length) else { break };
        all.extend_from_slice(chunk);
        from = from.get(end + 4 + length..).unwrap_or_default();
    }
    all
}

#[test]
fn an_application_gets_the_names_back_that_it_has_given() {
    let origin = Origin::new(|head, _, stream| {
        let is_known = head.to_ascii_lowercase().contains("if-none-match: \"one\"");
        if is_known {
            stream.write_all(b"HTTP/1.1 304 Fine\r\nETag: \"one\"\r\nContent-Length: 2000\r\nVary: Origin\r\n\r\n").unwrap();
        } else {
            reply(stream, 200, &format!("{HTML}ETag: \"one\"\r\n"), page(2000).as_bytes());
        }
    });
    let server = before(&origin, "", true);
    let seen = get(&server, "/", ALL);
    let tag = seen.field("etag").to_owned();
    assert_eq!((&*seen.coding, &*tag), ("zstd", "W/\"one~jet\""));
    let seen = get(&server, "/", &format!("{ALL}If-None-Match: \"two\", {tag}\r\n"));
    assert_eq!((seen.status, seen.text.len()), (200, 2000), "the application here only knows a single one");
    let seen = get(&server, "/", &format!("{ALL}If-None-Match: {tag}\r\n"));
    assert_eq!((seen.status, seen.field("etag"), seen.sent), (304, &*tag, 0), "the visitor hears the name that it knows");
    has(&seen.head.to_ascii_lowercase(), &["vary: origin\r\n", "vary: accept-encoding\r\n"]);
    assert_eq!(seen.field("content-length"), "");
    // Whoever has it as it is hears that name.
    let seen = get(&server, "/", &format!("{ALL}If-None-Match: \"one\"\r\n"));
    assert_eq!((seen.status, seen.field("etag")), (304, "\"one\""));
    // An application that watches over changes would refuse a weak name.
    server.send(&format!("PUT / HTTP/1.1\r\nHost: example.org\r\nIf-Match: {tag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
    let asked = origin.asked("/");
    has(&asked[1], &["\r\nif-none-match: \"two\", \"one\"\r\n"]);
    has(&asked[4], &["PUT / ", "\r\nif-match: \"one\"\r\n"]);
    assert!(asked.iter().all(|head| !head.contains("~jet")));
}

#[test]
fn a_request_can_keep_an_application_response_in_its_original_form() {
    let text = page(5000);
    let origin = application(text.clone());
    let server = before(&origin, "/kept {\ncache 1m\nheader X-Cache {cache}\n}", true);
    let preferences = "Accept-Encoding: br;q=0.4\r\nAccept-Encoding: zstd;q=0, gzip;q=0.9\r\n";
    let plain = format!("{preferences}Cache-Control: max-age=300\r\nCache-Control: max-stale, No-Transform\r\n");
    for path in ["/page", "/kept"] {
        for (n, (lines, coding)) in [(&*plain, ""), (preferences, "gzip"), (&*plain, ""), (preferences, "gzip")].into_iter().enumerate() {
            let seen = get(&server, path, lines);
            assert_eq!((&*seen.coding, seen.status), (coding, 200), "{path} {n}\n{}", seen.head);
            assert_eq!(seen.text, text.as_bytes());
            assert_eq!(seen.field("etag"), if coding.is_empty() { "\"one\"" } else { "W/\"one~jet\"" });
            if path == "/kept" {
                assert_eq!(seen.field("x-cache"), if n == 0 { "MISS" } else { "HIT" });
            }
        }
        let seen = head(&server, path, &plain);
        assert_eq!((&*seen.coding, seen.field("etag"), seen.sent), ("", "\"one\"", 0));
    }
}

#[test]
fn a_cache_condition_does_not_hide_the_final_response_fields() {
    let origin = Origin::new(move |_, _, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 3\r\n\r\nabc");
    });
    let settings = format!(
        "map {{policy}} from {{answer.content-type}}-{{answer.accept-ranges}} {{\n~*charset=utf-8-bytes no-transform\nelse public\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\ncache 1m\ncompress off\ncharset utf-8\n\
         cache-leave-out {{answer.x-skip}}\nheader X-Cache {{cache}}\nheader Cache-Control {{policy}}\n}}",
        origin.address
    );
    let server = Server::begin(&settings, &[], false);
    for (answer, how) in [(get(&server, "/page", ""), "MISS"), (get(&server, "/page", ""), "HIT"), (head(&server, "/page", ""), "HIT")] {
        assert_eq!(answer.field("x-cache"), how);
        assert_eq!(answer.field("content-type"), "text/html; charset=utf-8");
        assert_eq!(answer.field("accept-ranges"), "bytes");
        assert_eq!(answer.field("cache-control"), "no-transform", "{}", answer.head);
    }
}

#[test]
fn head_describes_the_form_that_is_already_in_the_store() {
    let origin = application(page(150_000));
    let server = before(&origin, "cache 1m\nheader X-Cache {cache}", false);
    for (path, condition) in [("/page", ""), ("/parts", "If-None-Match: \"another\"\r\n")] {
        assert_eq!(get(&server, path, "").field("x-cache"), "MISS");
        assert_eq!(get(&server, path, "Accept-Encoding: gzip\r\n").coding, "gzip");
        let headers = format!("{ALL}{condition}");
        let seen = head(&server, path, &headers);
        let full = get(&server, path, &headers);
        assert_eq!((seen.status, seen.sent, seen.field("x-cache")), (200, 0, "HIT"));
        assert_eq!(full.coding, "gzip");
        assert_eq!(seen.coding, full.coding);
        assert_eq!(seen.field("etag"), full.field("etag"));
    }
}

#[test]
fn a_cached_page_keeps_its_tag_when_checked_by_date_or_wildcard() {
    let date = "Fri, 15 Jan 2027 08:00:00 GMT";
    let text = page(5000);
    let origin = Origin::new(move |_, _, stream| {
        let lines = format!("{HTML}ETag: \"one\"\r\nLast-Modified: {date}\r\n");
        reply(stream, 200, &lines, text.as_bytes());
    });
    for ring in [false, true] {
        let server = before(&origin, "cache 1m\nheader X-Cache {cache}", ring);
        for offer in [ALL, ""] {
            let full = get(&server, "/page", offer);
            for line in [format!("If-Modified-Since: {date}"), "If-None-Match: *".to_owned()] {
                let same = get(&server, "/page", &format!("{offer}{line}\r\n"));
                assert_eq!((same.status, same.field("x-cache")), (304, "HIT"));
                assert_eq!((same.field("etag"), same.field("vary")), (full.field("etag"), "accept-encoding"), "{line}");
            }
        }
    }
}

#[test]
fn a_page_is_made_smaller_once_for_all() {
    for has_ring in [true, false] {
        let text = page(150_000);
        let origin = application(text.clone());
        let server = before(&origin, "cache 1m\nheader X-Cache {cache}", has_ring);
        for path in ["/page", "/parts", "/slow"] {
            for (number, (wanted, coding)) in [
                ("gzip, br, zstd", "zstd"),
                ("", ""), // The first cache hit only needs the original page.
                ("gzip, br, zstd", "zstd"),
                ("br", "br"),
                ("br", "br"),
                ("gzip", "gzip"),
                ("", ""),
                ("zstd", "zstd"),
            ]
            .into_iter()
            .enumerate()
            {
                let seen = get(&server, path, &format!("Accept-Encoding: {wanted}\r\n"));
                let what = format!("{path} for {wanted:?}, number {number}\n{}", seen.head);
                assert_eq!((&*seen.coding, seen.field("x-cache")), (coding, if number == 0 { "MISS" } else { "HIT" }), "{what}");
                assert!(seen.text == text.as_bytes(), "{what}");
                assert_eq!(seen.field("vary"), "accept-encoding", "{what}");
                assert_eq!(seen.field("etag"), if coding.is_empty() { "\"one\"" } else { "W/\"one~jet\"" }, "{what}");
                if number > 0 {
                    assert_eq!(seen.field("content-length"), seen.sent.to_string(), "{what}");
                    assert_eq!(seen.field("accept-ranges"), if coding.is_empty() { "bytes" } else { "" }, "{what}");
                }
            }
            let seen = get(&server, path, &format!("{ALL}If-None-Match: W/\"one~jet\"\r\n"));
            assert_eq!((seen.status, seen.field("etag"), seen.field("vary")), (304, "W/\"one~jet\"", "accept-encoding"));
            let seen = get(&server, path, &format!("{ALL}If-None-Match: \"one\"\r\n"));
            assert_eq!((seen.status, seen.field("etag")), (304, "\"one\""));
            let seen = get(&server, path, &format!("{ALL}Range: bytes=10-99\r\n"));
            assert_eq!(
                (seen.status, &*seen.coding, &*seen.text),
                (206, "", &text.as_bytes()[10..100]),
                "a part is one of the text as it is"
            );
            // All forms are there now, and whoever can read them all gets the smallest. It may have become even smaller meanwhile.
            let least = ["zstd", "br", "gzip"].map(|coding| get(&server, path, &format!("Accept-Encoding: {coding}\r\n")).sent);
            let seen = get(&server, path, &format!("{ALL}Range: bytes=10-99\r\nIf-Range: W/\"one~jet\"\r\n"));
            assert_eq!((seen.status, seen.text.len()), (200, text.len()), "nobody can put two forms together");
            assert!(least.iter().all(|&size| seen.sent <= size), "{} {least:?}", seen.sent);
            let expected = seen.coding;
            let seen = head(&server, path, ALL);
            assert_eq!((&*seen.coding, seen.sent, seen.field("content-length")), (&*expected, 0, ""));
            let asked = origin.asked(path);
            assert_eq!(asked.len(), 1);
            assert!(!asked[0].to_ascii_lowercase().contains("accept-encoding"), "the store wants it as it is");
        }
    }
}

#[test]
fn nobody_learns_from_its_length_what_an_answer_says() {
    let text = page(20_000);
    let origin = Origin::new({
        let text = text.clone();
        move |head, _, stream| {
            let vary = if target(head).starts_with("/vary") { "Vary: Accept-Language, Cookie\r\n" } else { "" };
            reply(stream, 200, &format!("{HTML}{vary}"), text.as_bytes());
        }
    });
    // What a map says is for everybody if it only looks at the address.
    let maps = "map {age} from {host} {\nelse v1\n}\nmap {who} from {cookie.session} {\n1 one\nelse other\n}\nmap {both} from {host} {\n\
        else {who}\n}\n";
    for (lines, path, is_personal) in [
        ("", "/", true),
        ("cache 1m", "/", false),
        ("cache 1m", "/vary", true),
        ("cache 1m\ncache-key {uri}{cookie.session}", "/", true),
        ("cache 1m\ncache-key {host}{uri}", "/", false),
        ("cache 1m\ncache-key {age}{uri}", "/", false),
        ("cache 1m\ncache-key {who}{uri}", "/", true),
        ("cache 1m\ncache-key {both}{uri}", "/", true),
    ] {
        let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\napp {}\n}}\n", origin.address);
        let server = Server::with(&format!("{maps}{site}"), &[]);
        for coding in ["zstd", "br", "gzip"] {
            let ask = |number| {
                let seen = get(&server, &format!("{path}?{number}"), &format!("Accept-Encoding: {coding}\r\nCookie: session=1\r\n"));
                assert_eq!((seen.status, &*seen.coding), (200, coding), "{}", seen.head);
                assert!(seen.text == text.as_bytes());
                seen.sent
            };
            let lengths: std::collections::BTreeSet<usize> = (0..20).map(ask).collect();
            let what = format!("{lines:?} {path} {coding} {lengths:?}");
            // Twenty of a hundred lengths are hardly ever fewer than ten different ones.
            assert!(if is_personal { lengths.len() >= 10 } else { lengths.len() == 1 }, "{what}");
            assert!(lengths.last().unwrap() - lengths.first().unwrap() < 110, "{what}");
        }
    }
}

#[test]
fn nobody_learns_from_the_length_of_a_part_either() {
    let text = page(9_000);
    let origin = Origin::new({
        let text = text.clone();
        move |_, _, stream| {
            stream.set_nodelay(true).unwrap();
            stream.write_all(format!("HTTP/1.1 200 Fine\r\n{HTML}Transfer-Encoding: chunked\r\n\r\n").as_bytes()).unwrap();
            for part in text.as_bytes().chunks(3_000) {
                stream.write_all(&[format!("{:x}\r\n", part.len()).as_bytes(), part, b"\r\n"].concat()).unwrap();
                thread::sleep(Duration::from_millis(60));
            }
            stream.write_all(b"0\r\n\r\n").unwrap();
        }
    });
    let server = before(&origin, "", true);
    for coding in ["zstd", "br", "gzip"] {
        let ask = |number| {
            let answer = server.send(&request(&format!("/?{number}"), &format!("Accept-Encoding: {coding}\r\nConnection: close\r\n")));
            let seen = Seen::of(&answer);
            assert_eq!((seen.status, &*seen.coding), (200, coding), "{}", seen.head);
            assert!(seen.text == text.as_bytes());
            let (mut rest, mut lengths) = (&answer[seen.head.len()..], Vec::new());
            while let Some(end) = rest.windows(2).position(|two| two == b"\r\n") {
                let length = usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap(), 16).unwrap();
                rest = &rest[(end + 2 + length + 2).min(rest.len())..];
                lengths.push(length);
            }
            lengths
        };
        let answers: Vec<_> = thread::scope(|scope| {
            let all: Vec<_> = (0..20).map(|number| scope.spawn(move || ask(number))).collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        for part in 0..3 {
            // A busy machine may send two parts as one.
            let lengths: std::collections::BTreeSet<_> = answers.iter().filter(|all| all.len() >= 4).map(|all| all[part]).collect();
            assert!(lengths.len() >= 8, "part {part} in {coding}: {lengths:?}");
        }
    }
}

#[test]
fn what_a_browser_asks_for_a_stranger_is_not_compressed() {
    const OPEN: &str = "Access-Control-Allow-Origin: https://friend.example\r\nAccess-Control-Allow-Credentials: true\r\n";
    let text = page(20_000);
    let origin = Origin::new({
        let text = text.clone();
        move |head, _, stream| {
            let lines = if target(head) == "/open" { OPEN } else { "" };
            reply(stream, 200, &format!("{HTML}{lines}"), text.as_bytes());
        }
    });
    let app = format!("app {}", origin.address);
    let server = Server::with(
        &format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\n{app}\n/told {{\n{app}\nheader Access-Control-Allow-Origin {{header.origin}}\n\
             header Access-Control-Allow-Credentials true\n}}\n/same {{\n{app}\ncache 1m\n}}\n\
             /own {{\n{app}\ncache 1m\ncache-private {{cookie.session}}\n}}\n}}\n"
        ),
        &[],
    );
    let (cross, cookie) = ("Sec-Fetch-Site: cross-site\r\n", "Cookie: session=1\r\n");
    let (friend, enemy) = ("Origin: https://friend.example\r\n", "Origin: https://enemy.example\r\n");
    for (path, lines, coding) in [
        ("/", [cross, cookie, ""], ""),
        ("/", [cross, "Authorization: Basic YTpi\r\n", ""], ""),
        ("/", [cross, cookie, "Sec-Fetch-Dest: iframe\r\n"], ""),
        // Nobody is known there, a script brings its own token, or the user sees each new page.
        ("/", [cross, "", ""], "zstd"),
        ("/", [cross, "Authorization: Bearer abc\r\n", ""], "zstd"),
        ("/", [cross, cookie, "Sec-Fetch-Dest: document\r\n"], "zstd"),
        // Its own pages ask, or a program that says nothing about it.
        ("/", ["Sec-Fetch-Site: same-origin\r\n", cookie, ""], "zstd"),
        ("/", ["Sec-Fetch-Site: same-site\r\n", cookie, ""], "zstd"),
        ("/", ["", cookie, ""], "zstd"),
        // Whoever may read the answer does not need its length.
        ("/open", [cross, cookie, friend], "zstd"),
        ("/open", [cross, cookie, enemy], ""),
        ("/open", [cross, cookie, ""], ""),
        ("/told", [cross, cookie, friend], "zstd"),
        // Everybody gets the same.
        ("/same", ["", cookie, ""], "zstd"),
        ("/same", [cross, cookie, ""], "zstd"),
        ("/own", ["", cookie, ""], "zstd"),
        ("/own", [cross, cookie, ""], ""),
    ] {
        let seen = get(&server, path, &format!("{ALL}{}", lines.concat()));
        assert_eq!((seen.status, &*seen.coding), (200, coding), "{path} {lines:?}\n{}", seen.head);
        assert!(seen.text == text.as_bytes(), "{path} {lines:?}");
        assert!(seen.head.to_ascii_lowercase().contains("vary: accept-encoding"), "{}", seen.head);
    }
}

#[test]
fn many_wait_for_the_same_form() {
    for has_ring in [true, false] {
        let text = page(400_000);
        let origin = {
            let text = text.clone();
            Origin::new(move |_, _, stream| {
                let head = format!("HTTP/1.1 200 Fine\r\n{HTML}Content-Length: {}\r\n\r\n", text.len());
                stream.write_all(head.as_bytes()).unwrap();
                for part in text.as_bytes().chunks(100_000) {
                    thread::sleep(Duration::from_millis(30));
                    stream.write_all(part).unwrap();
                }
            })
        };
        let server = before(&origin, "cache 1m", has_ring);
        let all = Barrier::new(24);
        thread::scope(|scope| {
            for number in 0..24 {
                let (server, all, text) = (&server, &all, &text);
                scope.spawn(move || {
                    all.wait();
                    let (wanted, coding) = [("zstd, br", "zstd"), ("br", "br"), ("gzip", "gzip"), ("identity", "")][number % 4];
                    let seen = get(server, "/", &format!("Accept-Encoding: {wanted}\r\n"));
                    assert_eq!((seen.status, &*seen.coding), (200, coding), "{}", seen.head);
                    assert!(seen.text == text.as_bytes(), "{coding}");
                });
            }
        });
        assert_eq!(origin.count("/"), 1);
    }
}

#[test]
fn configured_headers_can_keep_the_original_bytes() {
    let text = page(5000);
    let origin = application(text.clone());
    let files = [("www/a.html", &*text), ("www/a.html.gz", "prepared")];
    for line in [
        "header Content-Digest sha-256=:abc=:",
        "header +Repr-Digest sha-256=:abc=:",
        "header Digest value",
        "header content-md5 value",
        "header Cache-Control \"public, No-Transform\"",
        "header +Cache-Control {header.policy}",
    ] {
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{line}\n/app/* app {}\n}}", origin.address);
        let server = Server::with(&config, &files);
        for path in ["/a.html", "/app/a"] {
            let seen = get(&server, path, "Accept-Encoding: gzip\r\nPolicy: public, no-transform\r\n");
            assert_eq!((seen.status, &*seen.coding), (200, ""), "{path} {line}");
            assert_eq!(seen.text, text.as_bytes());
        }
        if line.ends_with("{header.policy}") {
            let seen = get(&server, "/app/a", "Accept-Encoding: gzip\r\nPolicy: public\r\n");
            assert_eq!(seen.coding, "gzip");
        }
    }
}

#[test]
fn a_map_can_keep_a_file_or_a_cached_answer_as_it_is() {
    let text = page(5000);
    let origin = application(text.clone());
    for (source, pattern, file, miss, hit) in [
        ("status", "200", true, true, true),
        ("answer.content-type", "~*^text/html", true, true, true),
        ("answer.last-modified", "~.+", true, false, false),
        ("answer.x-style", "hold", true, true, true),
        ("answer.date", "~.+", true, false, false),
        ("answer.age", "~^[0-9]+$", false, false, true),
        ("answer.vary", "~*^accept-encoding", true, true, true),
        ("answer.content-length", "5000", true, true, true),
        ("answer.content-encoding", "gzip", false, false, false),
    ] {
        let settings = format!(
            "map {{policy}} from {{{source}}} {{\n{pattern} no-transform\nelse public\n}}\n\
             example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nheader X-Style hold ok\nheader +Vary Origin\nheader Cache-Control {{policy}}\nheader X-Status {{status}}\n\
             /app/* {{\napp {}\ncache 5m\n}}\n}}",
            origin.address
        );
        let server = Server::with(&settings, &[("www/test.html", &*text)]);
        for (path, keep) in [("/test.html", file), ("/app/one", miss), ("/app/one", hit)] {
            let first = get(&server, path, "Accept-Encoding: gzip\r\n");
            assert_eq!(first.text, text.as_bytes());
            let second = head(&server, path, "Accept-Encoding: gzip\r\n");
            let confirmed = get(&server, path, "Accept-Encoding: gzip\r\nIf-None-Match: *\r\n");
            assert_eq!(confirmed.status, 304, "{source} {path}");
            assert_eq!(confirmed.field("x-status"), "304");
            for key in ["cache-control", "etag"] {
                assert!(!second.field(key).is_empty());
                assert_eq!(confirmed.field(key), second.field(key), "{source} {path}\n{}", confirmed.head);
            }
            for (seen, plain) in [(first, keep), (second, if path == "/test.html" { file } else { hit })] {
                assert_eq!(seen.field("cache-control"), if plain { "no-transform" } else { "public" }, "{source}\n{}", seen.head);
                assert_eq!(seen.coding, if plain { "" } else { "gzip" }, "{source}\n{}", seen.head);
            }
        }
    }
}

#[test]
fn a_small_file_and_a_cached_page_keep_their_policy_on_a_304() {
    let text = page(32);
    let origin = application(text.clone());
    let config = format!(
        "map {{policy}} from {{answer.content-length}} {{\n32 no-transform\nelse public\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules off\ncompress off\nfiles www\nheader Cache-Control {{policy}}\n\
         /app/* {{\napp {}\ncache 1m\n}}\n}}",
        origin.address
    );
    let server = Server::with(&config, &[("www/test.html", &*text)]);
    for path in ["/test.html", "/app/one"] {
        let first = get(&server, path, "");
        let next = get(&server, path, &format!("If-None-Match: {}\r\n", first.field("etag")));
        assert_eq!(first.status, 200);
        assert_eq!(next.status, 304);
        assert_eq!(first.field("cache-control"), "no-transform");
        assert_eq!(next.field("cache-control"), "no-transform", "{path}\n{}", next.head);
    }
}

#[test]
fn a_policy_can_use_the_charset_and_range_that_jetgate_supplies() {
    let text = page(5000);
    let origin = Origin::new(move |_, _, stream| {
        let _ = stream
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{text}", text.len()).as_bytes());
    });
    for (field, pattern) in [("content-type", "~*charset=utf-8"), ("accept-ranges", "bytes"), ("content-range", "~.+")] {
        let site = format!(
            "map {{policy}} from {{answer.{field}}} {{\n{pattern} no-transform\nelse public\n}}\n\
             example.org {{\nlisten 127.0.0.1:0\nrules off\ncharset utf-8\nheader Cache-Control {{policy}}\n\
             app {}\ncache 5m\nheader X-Cache {{cache}}\n}}",
            origin.address
        );
        let server = Server::begin(&site, &[], false);
        for cache in ["MISS", "HIT"] {
            let seen = get(&server, "/page", "Accept-Encoding: gzip\r\n");
            assert_eq!(seen.field("x-cache"), cache);
            let keep = field != "content-range";
            assert_eq!(seen.field("cache-control"), if keep { "no-transform" } else { "public" }, "{field}\n{}", seen.head);
            assert_eq!(seen.coding, if keep { "" } else { "gzip" }, "{field}\n{}", seen.head);
        }
        if field == "content-range" {
            let part = get(&server, "/page", "Range: bytes=10-99\r\nAccept-Encoding: gzip\r\n");
            assert_eq!(part.status, 206);
            assert_eq!(part.field("content-range"), "bytes 10-99/5000");
            assert_eq!(part.field("cache-control"), "no-transform", "{}", part.head);
        }
    }
}

#[test]
fn a_header_from_the_application_can_keep_the_original_bytes_on_hits_too() {
    let text = page(5000);
    let body = text.clone();
    let origin = Origin::new(move |head, _, stream| {
        let policy = if target(head) == "/a" { "no-transform" } else { "public" };
        reply(stream, 200, &format!("{HTML}X-Policy: {policy}\r\n"), body.as_bytes());
    });
    for (line, kept) in [
        ("header Cache-Control {answer.x-policy}", true),
        ("header Cache-Control {answer.x-policy}\nhide X-Policy", false),
        ("header Cache-Control {app.header.x-policy}\nhide X-Policy", true),
    ] {
        let server = before(&origin, &format!("cache 1m\nheader X-Cache {{cache}}\n{line}"), true);
        for path in ["/a", "/b"] {
            for state in ["MISS", "HIT"] {
                let seen = get(&server, path, "Accept-Encoding: gzip\r\n");
                assert_eq!(seen.field("x-cache"), state);
                let plain = kept && path == "/a";
                assert_eq!(seen.field("cache-control") == "no-transform", plain, "{line}\n{}", seen.head);
                assert_eq!(seen.coding, if plain { "" } else { "gzip" }, "{line}\n{}", seen.head);
                assert_eq!(seen.text, text.as_bytes());
            }
        }
    }
}

#[test]
fn a_header_for_successful_responses_only_leaves_errors_alone() {
    let text = page(5000);
    let body = text.clone();
    let origin = Origin::new(move |_, _, stream| {
        let _ = stream.write_all(format!("HTTP/1.1 404 Missing\r\n{HTML}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
    });
    for line in ["header Cache-Control no-transform ok", "header Cache-Control {header.policy} ok", "header Content-Digest sample ok"] {
        let server = before(&origin, line, false);
        let seen = get(&server, "/a", "Accept-Encoding: gzip\r\nPolicy: no-transform\r\n");
        assert_eq!(
            (seen.status, &*seen.coding, seen.field("Cache-Control"), seen.field("Content-Digest")),
            (404, "gzip", "", ""),
            "{line}"
        );
        assert_eq!(seen.text, text.as_bytes());
    }
}

#[test]
fn compression_uses_the_status_seen_by_the_visitor() {
    let text = page(5000);
    for (directive, origin_status, status, coding, policy) in
        [("errors 404 /lost/page", 200, 404, "gzip", ""), ("errors 404 as 200 /lost/page", 404, 200, "", "no-transform")]
    {
        let body = text.clone();
        let origin = Origin::new(move |_, _, stream| {
            let _ = stream
                .write_all(format!("HTTP/1.1 {origin_status} Example\r\n{HTML}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
        });
        let lines = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{directive}\n/lost/* {{\napp {}\nheader Cache-Control no-transform ok\n}}\n}}\n",
            origin.address
        );
        let server = Server::with(&lines, &[("www/index.html", "start")]);
        let seen = get(&server, "/missing", "Accept-Encoding: gzip\r\n");
        assert_eq!((seen.status, &*seen.coding, seen.field("Cache-Control")), (status, coding, policy), "{directive}");
        assert_eq!(seen.text, text.as_bytes());
    }
}

#[test]
fn hiding_application_headers_keeps_the_fields_of_files_and_direct_answers() {
    let page = page(8192);
    let data = page.clone();
    let origin = Origin::new(move |_, _, stream| {
        reply(
            stream,
            200,
            "Content-Type: text/html\r\nVary: Cookie\r\nETag: \"app\"\r\nLast-Modified: Fri, 15 Jan 2027 08:00:00 GMT\r\n",
            data.as_bytes(),
        )
    });
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nhide Content-Type Last-Modified ETag Vary\n\
        /direct.html {{ respond 200 news }}\n/via {{ app {} }}\n}}\n",
        origin.address
    );
    let server = Server::with(&config, &[("www/asset.html", &page)]);
    assert_eq!(get(&server, "/direct.html", "").field("content-type"), "text/html");
    for path in ["/asset.html", "/via"] {
        let answer = get(&server, path, "Accept-Encoding: gzip\r\n");
        assert_eq!(&*answer.text, page.as_bytes());
        assert_eq!(&*answer.coding, "gzip");
        assert_eq!(answer.field("vary"), "accept-encoding");
        assert_eq!(answer.field("content-type"), if path == "/via" { "" } else { "text/html" });
        for name in ["last-modified", "etag"] {
            assert_eq!(answer.field(name).is_empty(), path == "/via", "{name} on {path}");
        }
    }
}

#[test]
fn a_file_advertises_ranges_once_if_the_site_allows_it() {
    for (lines, ranges) in [
        ("header -Accept-Ranges", ""),
        ("header Accept-Ranges none", "none"),
        ("header +Accept-Ranges bytes\nheader +Content-Type text/html", "bytes"),
    ] {
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{lines}\n/direct.html {{ respond 200 news }}\n}}");
        let server = Server::with(&config, &[("www/asset.html", "news")]);
        let answer = get(&server, "/asset.html", "");
        assert_eq!(answer.field("accept-ranges"), ranges);
        assert_eq!(answer.field("content-type"), "text/html");
        assert_eq!(get(&server, "/direct.html", "").field("content-type"), "text/html");
        let partial = get(&server, "/asset.html", "Range: bytes=1-2\r\n");
        assert_eq!(partial.status, 206);
        assert_eq!(&*partial.text, b"ew");
        assert_eq!(partial.field("accept-ranges"), ranges);
    }
}

#[test]
fn an_answer_variable_sees_the_type_set_by_the_site() {
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "Content-Type: text/html\r\n", b"news"));
    for (line, expected) in
        [("header +Content-Type text/html", "text/html"), ("header Content-Type text/csv ok", "text/csv"), ("header -Content-Type", "")]
    {
        let text = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{line}\nheader X-Seen {{answer.content-type}}\n\
            /direct.html {{ respond 200 news }}\n/via {{ app {} }}\n}}",
            origin.address
        );
        let server = Server::with(&text, &[("www/asset.html", "news")]);
        for path in ["/asset.html", "/direct.html", "/via"] {
            let answer = get(&server, path, "");
            assert_eq!(answer.field("content-type"), expected, "{path} {line}");
            assert_eq!(answer.field("x-seen"), expected, "{path} {line}");
        }
    }
}

#[test]
fn adding_the_same_link_twice_sends_it_once() {
    let origin = Origin::new(|head, _, stream| {
        let status = if target(head) == "/missing" { 404 } else { 200 };
        reply(stream, status, "Link: </css>\r\n", b"news")
    });
    let text = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\n\
        header +Link {{header.link}}\nheader +link {{header.link}}\n\
        /ok {{\nheader Link </style> ok\nheader +link </style>\n}}\n\
        /missing {{\nheader Link </style> ok\nheader +link </other>\nheader +link </style>\n}}\n}}",
        origin.address
    );
    let server = Server::with(&text, &[]);
    assert_eq!(get(&server, "/ok", "").field("link"), "</style>");
    assert_eq!(get(&server, "/", "Link: </css>\r\n").field("link"), "</css>");
    for (path, sent) in [("/missing", ""), ("/", "Link: </style>\r\n")] {
        let answer = get(&server, path, sent);
        let links: Vec<_> = answer
            .head
            .lines()
            .filter_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case("link").then_some(value)
            })
            .collect();
        if path == "/missing" {
            assert_eq!(links, ["</css>", "</other>", "</style>"]);
        } else {
            assert_eq!(links, ["</css>", "</style>"]);
        }
    }
}

#[test]
fn files_get_smaller_too() {
    let (small, large) = (page(5000), page(3 << 20));
    let huge = page(17 << 20);
    let files = [
        ("www/index.html", &*small),
        ("www/large.css", &*large),
        ("www/huge.json", &*huge),
        ("www/short.js", "let a"),
        ("www/photo.jpg", &*small),
        ("www/made.js", &*small),
        ("www/made.js.br", "made before"),
        ("www/packed/a.js", &*small),
        ("www/packed/a.js.br", "made before"),
    ];
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\n/packed/* {\nheader Content-Encoding gzip\n}\n}\n";
    for has_ring in [true, false] {
        let server = Server::begin(config, &files, has_ring);
        for _ in 0..2 {
            for (path, coding, text) in [
                ("/", "zstd", &small),
                ("/", "br", &small),
                ("/", "gzip", &small),
                ("/large.css", "zstd", &large),
                ("/large.css", "gzip", &large),
                ("/huge.json", "zstd", &huge),
            ] {
                let seen = get(&server, path, &format!("Accept-Encoding: {coding}\r\n"));
                assert_eq!((&*seen.coding, seen.field("vary"), seen.field("accept-ranges")), (coding, "accept-encoding", ""), "{path}");
                assert!(seen.text == text.as_bytes() && seen.sent < text.len() * 2 / 3, "{path} {coding}");
                assert_eq!(seen.field("content-length").is_empty(), path == "/huge.json", "{path}\n{}", seen.head);
            }
        }
        let seen = get(&server, "/", ALL);
        let tag = seen.field("etag").to_owned();
        assert!(tag.starts_with("W/\"") && tag.ends_with("~jet\""), "{tag}");
        let seen = get(&server, "/", &format!("{ALL}If-None-Match: {tag}\r\n"));
        assert_eq!((seen.status, seen.field("etag"), seen.field("vary")), (304, &*tag, "accept-encoding"));
        let plain = get(&server, "/", "");
        assert_eq!((&*plain.coding, plain.field("accept-ranges"), plain.text.len()), ("", "bytes", 5000));
        let own = plain.field("etag");
        assert_eq!(tag, format!("W/{}~jet\"", &own[..own.len() - 1]));
        let date = plain.field("last-modified");
        for (offer, expected) in [(ALL, &*tag), ("", own)] {
            for condition in [format!("If-Modified-Since: {date}"), "If-None-Match: *".to_owned()] {
                let same = get(&server, "/", &format!("{offer}{condition}\r\n"));
                assert_eq!((same.status, same.field("etag"), same.field("vary")), (304, expected, "accept-encoding"), "{condition}");
            }
        }
        let seen = get(&server, "/", &format!("{ALL}If-None-Match: {own}\r\n"));
        assert_eq!((seen.status, seen.field("etag")), (304, own));
        let seen = get(&server, "/", &format!("{ALL}Range: bytes=5-9\r\nIf-Range: {own}\r\n"));
        assert_eq!((seen.status, &*seen.coding, &*seen.text), (206, "", &small.as_bytes()[5..10]));
        let seen = get(&server, "/", &format!("{ALL}Range: bytes=5-9\r\nIf-Range: {tag}\r\n"));
        assert_eq!((seen.status, seen.coding.is_empty(), seen.text.len()), (200, false, 5000));
        for path in ["/short.js", "/photo.jpg"] {
            let seen = get(&server, path, ALL);
            assert_eq!((&*seen.coding, seen.field("vary")), ("", ""), "{path}");
        }
        // One that lies next to it is as good as it gets.
        let raw = server.send(&request("/made.js", &format!("{ALL}Connection: close\r\n")));
        let (_, body) = parts(&raw);
        has(&String::from_utf8_lossy(&raw), &["content-encoding: br\r\n", "content-length: 11\r\n"]);
        assert_eq!(body, b"made before");
        let seen = get(&server, "/made.js", "Accept-Encoding: gzip\r\n");
        assert_eq!((&*seen.coding, seen.text.len()), ("gzip", 5000));
        // A line says that this one is compressed already.
        let raw = server.send(&request("/packed/a.js", &format!("{ALL}Connection: close\r\n")));
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.to_ascii_lowercase().matches("content-encoding: ").count() == 1 && body == small, "{head}");
    }
}

#[test]
fn what_is_sent_again_gets_smaller() {
    // It has to be one that people have written. Made up ones have too little in common with those that Brotli is made for.
    let text = include_str!("../../../README.md").to_owned();
    let (mut encoder, mut best) = (::compress::Encoder::new(::compress::Coding::Brotli, 11), Vec::new());
    encoder.begin(Some(text.len() as u64));
    encoder.add(text.as_bytes(), ::compress::Then::More, &mut best);
    encoder.add(b"", ::compress::Then::Nothing, &mut best);
    let origin = application(text.clone());
    let files = [("www/index.html", &*text)];
    for has_ring in [true, false] {
        let lines = format!("cache 1m\n/file/* {{ files www }}\napp {}", origin.address);
        let server = Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &files, has_ring);
        for path in ["/page", "/file/"] {
            // Whoever comes first gets what is made fastest. For the next ones there is something better, and in the end the best.
            let mut steps: Vec<(String, usize)> = Vec::new();
            for number in 1.. {
                let seen = get(&server, path, ALL);
                assert!(seen.text == text.as_bytes(), "{path} {number}\n{}", seen.head);
                let step = (seen.coding, seen.sent);
                if steps.last().is_none_or(|last| *last != step) {
                    assert!(steps.len() < 2 || step.1 < steps[steps.len() - 1].1, "{path} {number}: {step:?} after {steps:?}");
                    steps.push(step);
                }
                if steps[steps.len() - 1].1 == best.len() {
                    break;
                }
                // Each of the many workers would need more for itself.
                assert!(number < 200, "{path}: {steps:?}");
                thread::sleep(Duration::from_millis(if number < 100 { 20 } else { 500 }));
            }
            let codings: Vec<&str> = steps.iter().map(|(coding, _)| &**coding).collect();
            // The best one is made by another thread, which may be quicker than the one for the good one.
            assert!(matches!(*codings, ["zstd", "br"] | ["zstd", "br", "br"]), "{path}: {steps:?}, best {}", best.len());
        }
    }
}

#[test]
fn a_file_that_changes_is_made_again() {
    let server = Server::with("example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\n}\n", &[("www/index.html", &page(5000))]);
    assert!(get(&server, "/", ALL).text == page(5000).as_bytes());
    std::fs::write(server.folder.join("www/index.html"), page(6000)).unwrap();
    let start = Instant::now();
    loop {
        let seen = get(&server, "/", ALL);
        assert!(!seen.coding.is_empty());
        if seen.text == page(6000).as_bytes() {
            return;
        }
        assert!(seen.text == page(5000).as_bytes() && start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_answer_that_breaks_off_does_not_look_whole() {
    let origin = Origin::new(|head, _, stream| {
        let (text, asked) = (page(100_000), head.to_string());
        let head = match target(head) {
            "/parts" => format!("HTTP/1.1 200 Fine\r\n{HTML}Transfer-Encoding: chunked\r\n\r\n10000\r\n"),
            "/short" => format!("HTTP/1.1 200 Fine\r\n{HTML}Content-Length: 5000\r\n\r\n"),
            _ => format!("HTTP/1.1 200 Fine\r\n{HTML}Content-Length: 100000\r\n\r\n"),
        };
        let length = if head.contains(" 5000\r") { 2000 } else { 50_000 };
        let _ = stream.write_all(&[head.as_bytes(), &text.as_bytes()[..length]].concat());
        if ["/parts", "/long"].contains(&target(&asked)) {
            // The start is on its way before anybody knows that the rest does not come.
            thread::sleep(Duration::from_millis(100));
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });
    for has_ring in [true, false] {
        let server = before(&origin, "", has_ring);
        for path in ["/parts", "/long"] {
            let raw = server.send(&request(path, ALL));
            assert!(raw.starts_with(b"HTTP/1.1 200 ") && !raw.ends_with(b"0\r\n\r\n"), "{path}");
        }
        // Nothing of these has left yet when the end follows at once. On a busy machine it may take a few tries until it does.
        for path in ["/short", "/at-once"] {
            assert!((0..20).any(|_| ask(&server, path, ALL).starts_with("HTTP/1.1 502 ")), "{path}");
        }
    }
}

#[test]
fn everybody_gets_an_answer_when_there_are_many() {
    common::room_for_sockets();
    let text = page(60_000);
    let is_open = Arc::new(AtomicBool::new(false));
    let origin = Origin::new({
        let (text, is_open) = (text.clone(), is_open.clone());
        move |head, _, stream| {
            let (first, rest) = text.as_bytes().split_at(30_000);
            stream.write_all(format!("HTTP/1.1 200 Fine\r\n{HTML}Content-Length: {}\r\n\r\n", text.len()).as_bytes()).unwrap();
            let _ = stream.write_all(first);
            while target(head) == "/wait" && !is_open.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(5));
            }
            let _ = stream.write_all(rest);
        }
    });
    let server = before(&origin, "", true);
    // Each of two workers has 64 encoders. All of them are in use, and then all visitors leave.
    for is_patient in [true, false] {
        is_open.store(false, Ordering::Relaxed);
        let mut streams: Vec<TcpStream> = (0..300).map(|_| server.connect()).collect();
        for stream in &mut streams {
            stream.write_all(request("/wait", &format!("{ALL}Connection: close\r\n")).as_bytes()).unwrap();
        }
        let mut codings = Vec::new();
        for stream in &mut streams {
            let mut first = [0; 200];
            stream.read_exact(&mut first).unwrap();
            codings.push(String::from_utf8_lossy(&first).contains("content-encoding: zstd"));
        }
        assert!(codings.contains(&true) && codings.contains(&false), "some of them get it as it is");
        if is_patient {
            is_open.store(true, Ordering::Relaxed);
            for stream in &mut streams {
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).unwrap();
                assert!(rest.len() > 5000);
            }
        }
    }
    is_open.store(true, Ordering::Relaxed);
    let start = Instant::now();
    while get(&server, "/", ALL).coding != "zstd" {
        assert!(start.elapsed() < PATIENCE, "the encoders have not come back");
        thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..300 {
        assert!(get(&server, "/", ALL).text == text.as_bytes());
    }
}

#[test]
fn a_connection_stays_usable() {
    let text = page(9000);
    let origin = application(text.clone());
    for lines in ["", "cache 1m"] {
        let server = before(&origin, lines, true);
        let mut stream = BufReader::new(server.connect());
        for number in 0..20 {
            let coding = ["zstd", "br", "gzip"][number % 3];
            let is_head = number % 4 == 3;
            let method = if is_head { "HEAD" } else { "GET" };
            let asked = format!("{method} /page HTTP/1.1\r\nHost: example.org\r\nAccept-Encoding: {coding}\r\n\r\n");
            stream.get_mut().write_all(asked.as_bytes()).unwrap();
            if is_head {
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    std::io::BufRead::read_line(&mut stream, &mut head).unwrap();
                }
                has(&head, &[&format!("content-encoding: {coding}\r\n")]);
            } else {
                let (head, body) = next_head(&mut stream);
                has(&head, &[&format!("content-encoding: {coding}\r\n")]);
                assert!(open(coding, &body) == text.as_bytes(), "{number}");
            }
        }
    }
}

#[test]
fn nginx_files_say_it_in_their_words() {
    let text = page(5000);
    let origin = application(text.clone());
    let address = origin.address;
    for (lines, coding) in [
        ("", "zstd"),
        // Whoever has switched it on gets the newer ones as well.
        ("gzip on; gzip_types text/css; gzip_vary on;", "zstd"),
        ("gzip off;", ""),
    ] {
        let config =
            format!("events {{}}\nhttp {{ {lines}\nserver {{ listen 127.0.0.1:0; location / {{ proxy_pass http://{address}; }} }} }}\n");
        let seen = get(&Server::with(&config, &[]), "/page", ALL);
        assert_eq!((&*seen.coding, seen.text.len()), (coding, 5000), "{lines}");
        assert_eq!(seen.field("vary"), if coding.is_empty() { "" } else { "accept-encoding" });
    }
}
