//! Checks that only what is new in an answer gets compressed, once the server knows what the answers of a site have in common.
mod common;

use common::{forms::*, origin::*, visitors::*, *};
use std::{thread, time::Duration};

fn over_http1(server: &Server) -> impl FnMut(&str, &str, &str) -> (String, Vec<u8>) {
    |target, address, wanted| {
        let lines = format!("X-Forwarded-For: {address}, 127.0.0.1\r\nAccept-Encoding: {wanted}\r\nConnection: close\r\n");
        let answer = server.send(&request(target, &lines));
        let end = answer.windows(4).position(|four| four == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(answer[..end].to_vec()).unwrap();
        let coding = head.lines().find_map(|line| line.strip_prefix("content-encoding: ")).unwrap_or_default();
        (coding.to_owned(), parts(&answer).1)
    }
}

fn before(origin: &Origin, lines: &str, has_ring: bool) -> Server {
    Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\napp {}\n}}\n", origin.address), &[], has_ring)
}

#[test]
fn only_what_is_new_gets_compressed() {
    let origin = application();
    thread::scope(|scope| {
        for has_ring in [true, false] {
            let origin = &origin;
            scope.spawn(move || check_learning(&mut over_http1(&before(origin, "", has_ring))));
        }
    });
}

/// Nothing is learned from someone who asks again and again, or if nobody wants it.
#[test]
fn nothing_is_learned_from_one_visitor() {
    let origin = application();
    let server = before(&origin, "", true);
    let mut ask = over_http1(&server);
    let mut check = |round: usize, address: &str| {
        let (coding, body) = ask(&format!("/page/{round}"), address, ALL);
        assert_eq!(coding, "zstd", "{round}");
        assert!(open(&coding, &body) == own_page(round).as_bytes(), "{round}");
    };
    // The addresses that one network has count as one visitor, and so do words that are no address.
    (0..60).for_each(|round| check(round, &format!("203.0.113.{round}")));
    (0..60).for_each(|round| check(round, &format!("2001:db8:7:{round:x}::1")));
    (0..60).for_each(|round| check(round, &format!("visitor-{round}")));
    thread::sleep(Duration::from_millis(500));
    (0..5).for_each(|round| check(round, "198.51.100.7"));

    let server = before(&origin, "compress-learn off", true);
    let mut ask = over_http1(&server);
    for round in 0..100 {
        assert_eq!(ask(&format!("/page/{round}"), &format!("10.0.1.{round}"), ALL).0, "zstd", "{round}");
    }
    thread::sleep(Duration::from_millis(500));
    assert_eq!(ask("/page/7", "10.0.2.1", ALL).0, "zstd");
}
