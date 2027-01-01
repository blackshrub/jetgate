//! Checks large files that the cache keeps in parts.
mod common;

use common::{origin::*, *};
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const LONG: &str = "Cache-Control: max-age=600\r\n";
const SHORT: &str = "Cache-Control: max-age=1\r\n";

/// A server in front of it that keeps files in small parts.
fn server(origin: &Origin, lines: &str) -> Server {
    server_with(origin, lines, true)
}

fn server_with(origin: &Origin, lines: &str, has_ring: bool) -> Server {
    let address = origin.address;
    let site = format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\ncache-parts 64KB\napp {address}\n{lines}");
    Server::begin(&format!("cache-store small 4MB\nexample.org {{\n{site}\n}}\n"), &[], has_ring)
}

/// The ranges that were asked for, in order, and a dash where it was all of the file.
fn asked(origin: &Origin, target: &str) -> Vec<String> {
    let of = |head: &String| field(head, "range").map_or("-".to_owned(), |range| range.trim_start_matches("bytes=").to_owned());
    origin.asked(target).iter().map(of).collect()
}

fn range(place: usize, total: usize) -> String {
    format!("{}-{}", place * PART, ((place + 1) * PART).min(total) - 1)
}

/// The status, what the cache had to do with it, and the body.
fn get(server: &Server, target: &str, more: &str) -> (u16, String, Vec<u8>) {
    let answer = server.send(&request(target, &format!("{more}Connection: close\r\n")));
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
    let head = String::from_utf8_lossy(&answer[..end]).into_owned();
    let (status, body) = parts(&answer);
    (status, field(&head, "x-cache").unwrap_or_default().to_owned(), body)
}

fn hit(status: u16, body: &[u8]) -> (u16, String, Vec<u8>) {
    (status, "HIT".to_owned(), body.to_vec())
}

fn miss(body: &[u8]) -> (u16, String, Vec<u8>) {
    (200, "MISS".to_owned(), body.to_vec())
}

#[test]
fn the_first_download_in_parts_obeys_the_speed_of_the_application() {
    let all = body(2 * PART);
    let fields = format!("{LONG}Content-Type: video/mp4\r\nX-Accel-Limit-Rate: 262144\r\n");
    let origin = Origin::with(&Held::new("one", &fields, all.clone()));
    let server = server(&origin, "");
    let start = Instant::now();
    assert_eq!(get(&server, "/film", ""), miss(&all));
    // Five steps of a tenth of a second. The first two leave at once.
    assert!(start.elapsed() >= Duration::from_millis(250));
    assert_eq!(get(&server, "/film", ""), hit(200, &all));
    assert_eq!(asked(&origin, "/film"), [range(0, all.len()), range(1, all.len())]);
}

#[test]
fn a_large_file_is_kept_in_parts() {
    let all = body(10 * PART + 1000);
    let held = Held::new("one", &format!("{LONG}Content-Type: video/mp4\r\nX-Own: yes\r\n"), all.clone());
    let origin = Origin::with(&held);
    let mut server = server(&origin, "");
    let answer = server.send(&request("/film", "Connection: close\r\n"));
    let head = String::from_utf8_lossy(&answer[..400]).into_owned();
    has(&head, &["HTTP/1.1 200 OK\r\n", "Content-Type: video/mp4\r\n", "X-Own: yes\r\n", "ETag: \"one\"\r\n", "Accept-Ranges: bytes\r\n"]);
    let length = format!("content-length: {}\r\n", all.len());
    assert!(head.to_ascii_lowercase().contains(&length) && !head.to_ascii_lowercase().contains("content-range"), "{head}");
    assert_eq!(parts(&answer), (200, all.clone()));
    // Each part was fetched once, and all but the first only from the same version.
    let wanted: Vec<String> = (0..11).map(|place| range(place, all.len())).collect();
    assert_eq!(asked(&origin, "/film"), wanted);
    assert!(origin.asked("/film")[1..].iter().all(|head| field(head, "if-range") == Some("\"one\"")));

    assert_eq!(get(&server, "/film", ""), hit(200, &all));
    let last = all.len() - 1;
    for (range, from, to) in [
        ("0-0", 0, 0),
        ("5-9", 5, 9),
        ("65535-65536", 65535, 65536),
        ("65536-131071", 65536, 131_071),
        ("100000-400000", 100_000, 400_000),
        ("-5", last - 4, last),
        ("655360-", 655_360, last),
        ("300000-99999999", 300_000, last),
        ("0-", 0, last),
    ] {
        let answer = server.send(&request("/film", &format!("Range: bytes={range}\r\nConnection: close\r\n")));
        assert!(
            String::from_utf8_lossy(&answer[..500.min(answer.len())])
                .contains(&format!("content-range: bytes {from}-{to}/{}\r\n", all.len()))
        );
        assert_eq!(parts(&answer), (206, all[from..=to].to_vec()), "{range}");
    }
    for (more, status, body) in [
        ("If-None-Match: \"one\"\r\n", 304, &b""[..]),
        ("Range: bytes=7-9\r\nIf-Range: \"one\"\r\n", 206, &all[7..10]),
        ("Range: bytes=7-9\r\nIf-Range: \"two\"\r\n", 200, &all),
    ] {
        assert_eq!(get(&server, "/film", more), hit(status, body), "{more}");
    }
    // Nobody has to send several ranges of a page, and none is sent of others that are kept.
    assert_eq!(get(&server, "/film", "Range: bytes=0-1,5-6\r\n"), hit(200, &all));
    assert_eq!(get(&server, "/film", "Range: bytes=999999-\r\n").0, 416);
    assert_eq!(get(&server, "/film", "If-Match: \"two\"\r\n").0, 412);
    let head = String::from_utf8(server.send("HEAD /film HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")).unwrap();
    assert!(head.to_ascii_lowercase().contains(&length) && head.ends_with("\r\n\r\n"), "{head}");
    // All of it goes along to the next version of the server.
    assert!(server.restart().0);
    assert_eq!(get(&server, "/film", ""), hit(200, &all));
    assert_eq!(origin.count("/film"), 11);
}

#[test]
fn an_old_file_is_there_while_the_new_one_is_fetched() {
    let (old, new) = (body(8 * PART), vec![b'n'; 9 * PART]);
    let held = Held::new("old", "Cache-Control: max-age=1, stale-while-revalidate=600\r\n", old.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "");
    assert_eq!(get(&server, "/film", ""), miss(&old));
    *held.lock().unwrap() = Held { name: "new", lines: LONG.to_owned(), body: Arc::new(new.clone()) };
    thread::sleep(Duration::from_millis(1100));
    let (status, how, body) = get(&server, "/film", "");
    assert!((status, &*how) == (200, "STALE") && body == old, "{status} {how}");
    let start = Instant::now();
    while get(&server, "/film", "").2 != new {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(get(&server, "/film", ""), hit(200, &new));
    assert_eq!(origin.count("/film"), 17);
}

#[test]
fn only_the_parts_are_fetched_that_somebody_wants() {
    let all = body(40 * PART);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "");
    let (from, to) = (30 * PART + 10, 31 * PART + 20);
    assert_eq!(get(&server, "/film", &format!("Range: bytes={from}-{to}\r\n")).2, all[from..=to]);
    assert_eq!(asked(&origin, "/film"), [range(0, all.len()), range(30, all.len()), range(31, all.len())]);
    // Whoever has the file already, or asks only for its head, needs no part of it.
    assert_eq!(get(&server, "/other", "If-None-Match: \"one\"\r\n").0, 304);
    server.send("HEAD /third HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
    assert_eq!((asked(&origin, "/other"), asked(&origin, "/third")), (vec![range(0, all.len())], vec![range(0, all.len())]));
}

#[test]
fn small_files_are_pages_like_all_others() {
    for size in [0, 1, PART - 1, PART] {
        let all = body(size);
        let held = Held::new("one", LONG, all.clone());
        let origin = Origin::with(&held);
        let server = server(&origin, "");
        assert_eq!(get(&server, "/small", ""), miss(&all));
        assert_eq!(get(&server, "/small", ""), hit(200, &all));
        // There is no part of an empty file, so some refuse to give one.
        let start = format!("0-{}", PART - 1);
        assert_eq!(asked(&origin, "/small"), if size == 0 { vec![start, "-".to_owned()] } else { vec![start] }, "{size} bytes");
    }
}

#[test]
fn an_application_without_parts_answers_as_ever() {
    let all = body(5 * PART);
    let origin = Origin::new({
        let all = all.clone();
        move |head, _, stream| match target(head) {
            // It knows nothing about parts.
            "/whole" => reply(stream, 200, LONG, &all),
            // Nobody could say whether two parts belong together.
            "/nameless" | "/weak" if field(head, "range").is_some() => {
                let name = if target(head) == "/weak" { "ETag: W/\"one\"\r\n" } else { "" };
                reply(stream, 206, &format!("{LONG}{name}Content-Range: bytes 0-{}/{}\r\n", PART - 1, all.len()), &all[..PART]);
            }
            "/nameless" | "/weak" => reply(stream, 200, LONG, &all),
            "/gone" => reply(stream, 404, LONG, b"gone"),
            "/private" => reply(stream, 200, "Cache-Control: private\r\n", &all),
            // Another part than the one that was asked for.
            _ if field(head, "range").is_some() => {
                reply(stream, 206, &format!("{LONG}ETag: \"a\"\r\nContent-Range: bytes 5-9/50\r\n"), b"56789")
            }
            _ => reply(stream, 200, &format!("{LONG}ETag: \"a\"\r\n"), &all),
        }
    });
    let server = server(&origin, "");
    for (path, count) in [("/whole", 1), ("/nameless", 2), ("/weak", 2), ("/strange", 2)] {
        assert_eq!((get(&server, path, ""), get(&server, path, "Range: bytes=9-10\r\n")), (miss(&all), hit(206, &all[9..=10])), "{path}");
        assert_eq!(origin.count(path), count, "{path}");
    }
    assert_eq!(get(&server, "/gone", "").0, 404);
    assert_eq!((get(&server, "/private", ""), get(&server, "/private", "")), (miss(&all), miss(&all)));
    // The next one is asked for as its visitor asks.
    assert_eq!(asked(&origin, "/private"), [range(0, all.len()), "-".to_owned()]);
}

#[test]
fn many_at_once_fetch_each_part_once() {
    let all = body(30 * PART + 7);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::new(move |head, _, stream| {
        thread::sleep(Duration::from_millis(5));
        held.lock().unwrap().clone().serve(head, stream);
    });
    let server = server(&origin, "");
    thread::scope(|scope| {
        let whole = (0..20)
            .map(|_| scope.spawn(|| assert_eq!(parts(&server.send(&request("/film", "Connection: close\r\n"))), (200, all.clone()))));
        let some = (0..20).map(|number: usize| {
            let (server, all, from) = (&server, &all, number * 90_000);
            scope.spawn(move || {
                assert_eq!(get(server, "/film", &format!("Range: bytes={from}-{}\r\n", from + 99_999)).2, all[from..from + 100_000])
            })
        });
        whole.chain(some).collect::<Vec<_>>().into_iter().for_each(|visitor| visitor.join().unwrap());
    });
    let mut all_asked = asked(&origin, "/film");
    all_asked.sort_unstable();
    let mut wanted: Vec<String> = (0..31).map(|place| range(place, all.len())).collect();
    wanted.sort_unstable();
    assert_eq!(all_asked, wanted);
}

#[test]
fn a_new_version_of_the_file_takes_the_place_of_the_old_one() {
    let (old, new) = (body(8 * PART), body(9 * PART + 5).into_iter().map(|byte| byte ^ 0xff).collect::<Vec<u8>>());
    let held = Held::new("old", SHORT, old.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "cache-stale off");
    assert_eq!(get(&server, "/film", "").2, old);
    // The parts are still right after a while, if the file is the same.
    thread::sleep(Duration::from_millis(1100));
    let (status, how, body) = get(&server, "/film", "");
    assert!((status, &how[..]) == (200, "REVALIDATED") && body == old, "{status} {how}");
    assert_eq!(origin.count("/film"), 9);
    let last = origin.asked("/film").pop().unwrap();
    assert!(field(&last, "if-none-match") == Some("\"old\"") && field(&last, "range").is_some(), "{last}");
    *held.lock().unwrap() = Held { name: "new", lines: LONG.to_owned(), body: Arc::new(new.clone()) };
    thread::sleep(Duration::from_millis(1100));
    assert!(get(&server, "/film", "").2 == new && get(&server, "/film", "") == hit(200, &new));
    assert_eq!(origin.count("/film"), 19);
}

#[test]
fn a_file_that_changes_on_the_way_never_looks_complete() {
    let (old, new) = (body(80 * PART), vec![b'n'; 70 * PART]);
    let held = Held::new("old", LONG, old.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "");
    // Somebody wants the start only. The rest is not here when the file changes.
    assert_eq!(get(&server, "/film", "Range: bytes=0-9\r\n").2, old[..10]);
    *held.lock().unwrap() = Held { name: "new", lines: LONG.to_owned(), body: Arc::new(new.clone()) };
    let mut visitor = server.connect();
    visitor.write_all(request("/film", "").as_bytes()).unwrap();
    let mut answer = Vec::new();
    let _ = visitor.read_to_end(&mut answer);
    let (_, got) = parts(&answer);
    assert!(got.len() < old.len() && old.starts_with(&got) && got.len() >= PART, "{} bytes", got.len());
    // From then on everybody gets the new one.
    assert_eq!(get(&server, "/film", ""), miss(&new));

    // Nothing has left yet for somebody who begins with a part that is gone, so that visitor gets the new one at once.
    let other = body(20 * PART);
    *held.lock().unwrap() = Held { name: "third", lines: LONG.to_owned(), body: Arc::new(other.clone()) };
    assert_eq!(get(&server, "/other", "Range: bytes=0-9\r\n").2, other[..10]);
    *held.lock().unwrap() = Held { name: "new", lines: LONG.to_owned(), body: Arc::new(new.clone()) };
    let (status, _, body) = get(&server, "/other", &format!("Range: bytes={}-{}\r\n", 5 * PART, 5 * PART + 9));
    assert_eq!((status, &body[..]), (206, &b"nnnnnnnnnn"[..]));
    assert_eq!(get(&server, "/other", ""), miss(&new));
}

#[test]
fn a_part_that_breaks_off_is_fetched_once_more() {
    let all = body(12 * PART);
    let held = Held::new("one", LONG, all.clone());
    let failures = Arc::new(Mutex::new(Vec::new()));
    let origin = Origin::new({
        let (held, failures) = (held.clone(), failures.clone());
        move |head, _, stream| {
            let held = held.lock().unwrap().clone();
            let part = field(head, "range").map(str::to_owned);
            let is_first = || {
                let mut failures = failures.lock().unwrap();
                let is_new = !failures.contains(&part);
                failures.push(part.clone());
                is_new
            };
            if part.as_deref().is_some_and(|part| part.starts_with(&format!("bytes={}-", 5 * PART))) && is_first() {
                let all = held.body.len();
                let range = format!("Content-Range: bytes {}-{}/{all}\r\n", 5 * PART, 6 * PART - 1);
                let head = format!("HTTP/1.1 206 Fine\r\n{LONG}ETag: \"one\"\r\n{range}Content-Length: {PART}\r\n\r\n");
                let _ = stream.write_all(&[head.as_bytes(), &held.body[5 * PART..5 * PART + 100]].concat());
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return;
            }
            held.serve(head, stream);
        }
    });
    let server = server(&origin, "");
    assert_eq!(get(&server, "/film", ""), miss(&all));
    assert_eq!(get(&server, "/film", ""), hit(200, &all));
}

#[test]
fn a_file_is_larger_than_its_store() {
    let all = body(20 << 20);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "cache 1m in small");
    let start = Instant::now();
    thread::scope(|scope| {
        for number in 0..8 {
            let (server, all) = (&server, &all);
            scope.spawn(move || {
                let from = number * 1_000_003;
                assert!(get(server, "/film", &format!("Range: bytes={from}-\r\n")).2 == all[from..], "{number}");
            });
        }
    });
    println!("8 visitors in {:?}, with {} requests to the application for 320 parts", start.elapsed(), origin.count("/film"));
}

#[test]
fn a_text_in_parts_gets_smaller_for_each_visitor() {
    let line = "a line that comes again and again, with a number: ";
    let text: String = (0..60_000).map(|number| format!("{line}{number}\n")).collect();
    let held = Held::new("one", &format!("{LONG}Content-Type: text/plain\r\n"), text.clone().into_bytes());
    let origin = Origin::with(&held);
    let server = server(&origin, "compress gzip\n/kept/* cache 1m\n/small/* cache 1m in small");
    let unpacked = |target: &str| {
        let answer = server.send(&request(target, "Accept-Encoding: gzip\r\nConnection: close\r\n"));
        let head = String::from_utf8_lossy(&answer[..600]).to_ascii_lowercase();
        assert!(head.contains("content-encoding: gzip\r\n") && head.contains("etag: w/\"one~jet\"\r\n"), "{head}");
        let (status, body) = parts(&answer);
        assert!(status == 200 && body.len() < text.len() / 3);
        assert!(forms::open("gzip", &body) == text.as_bytes(), "{target}");
    };
    // It fits into the large store as a whole, and so does its smaller form, which is made only once.
    (0..2).for_each(|_| unpacked("/kept/log"));
    assert_eq!(asked(&origin, "/kept/log"), [range(0, text.len()), "-".to_owned()]);
    (0..2).for_each(|_| unpacked("/small/log"));
    assert_eq!(asked(&origin, "/small/log").len(), text.len().div_ceil(PART));
    assert_eq!(get(&server, "/small/log", "Range: bytes=100000-100009\r\n").2, text.as_bytes()[100_000..=100_009]);
}

#[test]
fn a_page_with_other_texts_in_it_is_fetched_as_a_whole() {
    let text = "the old word ".repeat(20_000);
    let held = Held::new("one", &format!("{LONG}Content-Type: text/html\r\n"), text.clone().into_bytes());
    let origin = Origin::with(&held);
    let server = server(&origin, "replace old new");
    for _ in 0..2 {
        assert!(get(&server, "/page", "").2 == text.replace("old", "new").as_bytes());
    }
    assert_eq!(asked(&origin, "/page"), [range(0, text.len()), "-".to_owned()]);
}

#[test]
fn servers_that_name_the_same_file_differently_can_share_the_work() {
    let all = body(9 * PART);
    let origins = ["one", "two"].map(|name| Origin::with(&Held::new(name, LONG, all.clone())));
    let site = format!(
        "listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m\ncache-parts 64KB\napp {}, {}",
        origins[0].address, origins[1].address
    );
    let server = Server::with(&format!("example.org {{\n{site}\n}}\n"), &[]);
    assert_eq!(get(&server, "/film", ""), miss(&all));
    let count = || origins.iter().map(|origin| origin.count("/film")).sum::<usize>();
    let known = count();
    assert_eq!(get(&server, "/film", ""), hit(200, &all));
    println!("{known} requests for 9 parts");
    assert_eq!(count(), known);
}

#[test]
fn a_purge_takes_out_a_file_in_parts() {
    let all = body(6 * PART);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::with(&held);
    let server = server(&origin, "cache-purge");
    assert_eq!(get(&server, "/film", ""), miss(&all));
    let answer = server.send("PURGE /film HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
    assert!(answer.ends_with(b"One page was taken out of the cache.\n"), "{}", String::from_utf8_lossy(&answer));
    assert_eq!(get(&server, "/film", ""), miss(&all));
    assert_eq!(origin.count("/film"), 12);
    // Those of before are still there, although nobody finds them any more.
    let (is_done, said) = server.say("purge example.org/f*");
    assert!(is_done && said.contains("13 pages"), "{said}");
    assert_eq!(get(&server, "/film", ""), miss(&all));
    assert_eq!(origin.count("/film"), 18);
}

#[test]
fn the_parts_go_to_the_disk_and_come_back() {
    let all = body(100 * PART);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::with(&held);
    let site =
        format!("listen 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m in large\ncache-parts 64KB\napp {}", origin.address);
    let mut server =
        Server::with(&format!("cache-store large 2MB disk pages 100MB\nexample.org {{\n{site}\n/numbers {{\nmetrics\n}}\n}}\n"), &[]);
    let pages = |server: &Server| {
        let numbers = ask(server, "/numbers", "");
        let line = numbers.lines().find(|line| line.starts_with("jetgate_cache_disk_pages{")).unwrap();
        line.rsplit(' ').next().unwrap().parse::<usize>().unwrap()
    };
    let start = Instant::now();
    assert_eq!(get(&server, "/film", ""), miss(&all));
    // A part that leaves the memory before the disk had time for it is fetched again.
    while pages(&server) < 101 {
        assert!(start.elapsed() < PATIENCE, "{} pages", pages(&server));
        assert_eq!(get(&server, "/film", ""), hit(200, &all));
        thread::sleep(Duration::from_millis(10));
    }
    let known = origin.count("/film");
    assert_eq!((get(&server, "/film", ""), origin.count("/film")), (hit(200, &all), known));
    // A crash changes nothing.
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
    assert_eq!((get(&server, "/film", ""), origin.count("/film")), (hit(200, &all), known));
    assert!(server.restart().0);
    assert_eq!((get(&server, "/film", ""), origin.count("/film")), (hit(200, &all), known));
}

#[test]
fn a_known_file_moves_into_parts_when_it_may() {
    let all = body(30 * PART);
    let held = Held::new("one", LONG, all.clone());
    let origin = Origin::with(&held);
    let site = |more: &str| {
        let address = origin.address;
        format!(
            "cache-store small 4MB\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 1m in small\n{more}app {address}\n}}\n"
        )
    };
    let server = Server::with(&site(""), &[]);
    // It is too large for the store, which remembers that.
    assert_eq!((get(&server, "/film", ""), get(&server, "/film", "")), (miss(&all), miss(&all)));
    assert_eq!(asked(&origin, "/film"), ["-", "-"]);
    let (is_done, said) = server.change(&site("cache-parts 64KB\n"));
    assert!(is_done, "{said}");
    // One more visitor gets it as before. The answer says that there is another way.
    assert_eq!((get(&server, "/film", "Range: bytes=5-9\r\n").2, get(&server, "/film", "")), (all[5..10].to_vec(), miss(&all)));
    assert_eq!(get(&server, "/film", ""), hit(200, &all));
    assert_eq!(origin.count("/film"), 33);
    // And back: what is here in parts is of no use then.
    let (is_done, said) = server.change(&site(""));
    assert!(is_done, "{said}");
    assert!(get(&server, "/film", "").2 == all && get(&server, "/film", "").2 == all);
}

#[test]
fn whatever_range_somebody_wants_it_is_the_right_one() {
    let mut random = Random(41);
    let sizes = [1, 2, PART - 1, PART, PART + 1, 3 * PART - 1, 3 * PART, 3 * PART + 1, 17 * PART + 4321];
    let all: Vec<Vec<u8>> = sizes.iter().map(|&size| body(size)).collect();
    let origin = Origin::new({
        let held: Vec<_> = all.iter().map(|body| Held::new("one", LONG, body.clone())).collect();
        move |head, _, stream| held[target(head)[1..].parse::<usize>().unwrap() % sizes.len()].lock().unwrap().serve(head, stream)
    });
    let servers = [true, false].map(|has_ring| server_with(&origin, "cache 1m in small", has_ring));
    let asked: Vec<(usize, String, usize, usize)> = (0..600)
        .map(|_| {
            let (file, near) = (random.below(4 * sizes.len()), |random: &mut Random, size: usize| {
                let edge = random.below(size / PART + 2) * PART + random.below(3);
                if random.below(3) == 0 { random.below(size) } else { edge.saturating_sub(1).min(size - 1) }
            });
            let size = sizes[file % sizes.len()];
            let (one, other) = (near(&mut random, size), near(&mut random, size));
            let (from, last) = (one.min(other), one.max(other));
            match random.below(4) {
                0 => (file, format!("{from}-"), from, size - 1),
                1 => (file, format!("-{}", size - from), from, size - 1),
                2 => (file, format!("{from}-{}", size + last), from, size - 1),
                _ => (file, format!("{from}-{last}"), from, last),
            }
        })
        .collect();
    thread::scope(|scope| {
        for (number, some) in asked.chunks(60).enumerate() {
            let (server, all) = (&servers[number % 2], &all);
            scope.spawn(move || {
                for (file, range, from, last) in some {
                    let (status, _, body) = get(server, &format!("/{file}"), &format!("Range: bytes={range}\r\n"));
                    let wanted = &all[file % all.len()][*from..=*last];
                    assert!(
                        status == 206 && body == wanted,
                        "{range} of {} bytes: {status} with {}",
                        all[file % all.len()].len(),
                        body.len()
                    );
                }
            });
        }
    });
}

#[test]
fn the_rules_read_the_start_of_a_large_file() {
    let (good, mut bad) = (vec![b'a'; 5 * PART], vec![b'a'; 5 * PART]);
    bad[30_000..30_006].copy_from_slice(b"secret");
    let held = Held::new("one", &format!("{LONG}Content-Type: text/plain\r\n"), bad);
    let origin = Origin::with(&held);
    let rules = "SecRuleEngine On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n\
                 SecRule RESPONSE_BODY \"@contains secret\" \"id:1,phase:4,deny,status:403\"\n";
    let site = format!("listen 127.0.0.1:0\nrules own.conf\nheader X-Cache {{cache}}\ncache 1m\ncache-parts 64KB\napp {}", origin.address);
    let server = Server::with(&format!("example.org {{\n{site}\n}}\n"), &[("own.conf", rules)]);
    // Nothing of it is kept for the others either.
    for _ in 0..2 {
        let (status, _, body) = get(&server, "/log", "");
        assert!(status == 403 && !body.starts_with(b"aaaa"), "{status}");
    }
    held.lock().unwrap().body = Arc::new(good.clone());
    assert!(get(&server, "/log", "").2 == good && get(&server, "/log", "").2 == good);
}

#[test]
fn a_configuration_of_nginx_keeps_its_slices() {
    let all = body(7 * PART + 1);
    let origin = Origin::with(&Held::new("one", "", all.clone()));
    let lines = "slice 64k;\nproxy_cache films;\nproxy_cache_key $host$uri$is_args$args$slice_range;\nproxy_set_header Range $slice_range;\n\
                 proxy_cache_valid 200 206 1h;\nadd_header X-Cache $upstream_cache_status;";
    let site = format!(
        "server {{ listen 127.0.0.1:0; server_name example.org; location / {{\n{lines}\nproxy_pass http://{}; }} }}",
        origin.address
    );
    let config = format!("events {{}}\nhttp {{\nproxy_cache_path films keys_zone=films:1m max_size=64m;\n{site}\n}}\n");
    let server = Server::with(&config, &[]);
    assert_eq!((get(&server, "/film", ""), get(&server, "/film", "")), (miss(&all), hit(200, &all)));
    assert_eq!(get(&server, "/film", "Range: bytes=65536-65537\r\n").2, all[PART..PART + 2]);
    let wanted: Vec<String> = (0..8).map(|place| range(place, all.len())).collect();
    assert_eq!(asked(&origin, "/film"), wanted);
}
