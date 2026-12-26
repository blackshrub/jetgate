//! A site that has a page of their own for each visitor.
use super::{forms::*, origin::*};
use std::{
    thread,
    time::{Duration, Instant},
};

/// Gets a target, the address of the visitor and the wanted codings, and says how the page came.
pub type Ask<'a> = dyn FnMut(&str, &str, &str) -> (String, Vec<u8>) + 'a;

/// What today's browsers send.
pub const ALL: &str = "gzip, deflate, br, zstd";

/// The page of one visitor: a frame that all of them get, and a few things that only this one does.
pub fn own_page(visitor: usize) -> String {
    let (head, tail) = (page(9000), page(6000));
    let orders = (1..8).map(|n| format!("<li>Order {} of {} bottles</li>\n", visitor * 7919 + n * 104_729, visitor * n % 97));
    format!("<h1>{head}</h1>\n<p>Hello visitor {visitor}</p>\n<ul>{}</ul>\n<footer>{tail}</footer>\n", orders.collect::<String>())
}

/// An application with a page of their own for each visitor.
pub fn application() -> Origin {
    Origin::new(|head, _, stream| {
        let visitor = target(head).rsplit('/').next().unwrap().parse().unwrap_or_default();
        reply(stream, 200, "Content-Type: text/html\r\nCache-Control: private, no-store\r\n", own_page(visitor).as_bytes());
    })
}

/// Lets visitors come, each from an address of their own, until the server has learned from them.
fn teach(ask: &mut Ask) {
    let start = Instant::now();
    for visitor in 1.. {
        let (coding, body) = ask(&format!("/page/{visitor}"), &format!("10.1.{}.{}", visitor / 200, visitor % 200 + 1), ALL);
        assert!(open(&coding, &body) == own_page(visitor).as_bytes(), "{visitor}");
        if coding == "gzip" {
            assert!(visitor > 24, "{visitor}");
            return;
        }
        assert_eq!(coding, "zstd", "{visitor}");
        assert!(start.elapsed() < Duration::from_secs(50), "{visitor} visitors have come");
        if visitor > 24 {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Once it has learned, every page is written from what is known and what is new, whatever the visitor can read besides gzip.
pub fn check_learning(ask: &mut Ask) {
    teach(ask);
    for visitor in 5000..5060 {
        let (target, address) = (format!("/page/{visitor}"), format!("10.2.3.{}", visitor % 200));
        let mut size = |wanted: &str, coding: &str| {
            let (own, body) = ask(&target, &address, wanted);
            assert_eq!(own, coding, "{visitor}");
            assert!(open(&own, &body) == own_page(visitor).as_bytes(), "{visitor} as {coding}");
            body.len()
        };
        let known = size(ALL, "gzip").max(size("gzip", "gzip"));
        // What makes it longer at random is part of both.
        let others = size("zstd", "zstd").min(size("br", "br"));
        assert!(known < others + others / 10 + 100, "{known} bytes against {others}");
    }
}
