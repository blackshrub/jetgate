//! An answer gets only so many bytes in a second. What this means for the others on a connection is in the tests of HTTP/2 and HTTP/3.

mod common;

use common::{origin::*, *};
use std::{ops::Range, time::Instant};

const LARGE: usize = 3 << 20;

/// Starts it with a file of 3 MB in two places.
fn start(config: &str, has_ring: bool) -> Server {
    let large = "x".repeat(LARGE);
    Server::begin(config, &[("www/large", &large), ("www/slow/large", &large)], has_ring)
}

fn site(lines: &str) -> String {
    format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}")
}

/// Fetches 3 MB, which has to take so many seconds. It is never faster. On a busy machine it can be slower, but not every time.
#[track_caller]
fn takes(server: &Server, target: &str, seconds: Range<f64>) {
    let mut last = f64::MAX;
    for _ in 0..10 {
        let start = Instant::now();
        let (status, body) = server.get(target);
        last = start.elapsed().as_secs_f64();
        assert_eq!((status, body.len()), (200, LARGE));
        assert!(last >= seconds.start, "{target} took only {last} s");
        if last < seconds.end {
            return;
        }
    }
    panic!("{target} took {last} s, and never less than {} s", seconds.end);
}

#[test]
fn an_answer_gets_so_many_bytes_in_a_second() {
    // The whole answer may take longer than a client may take for a part of it.
    let server = start(&site(&format!("timeout send 1s\n{LIMITED}")), true);
    takes(&server, "/slow/large", 2.0..4.0);
    takes(&server, "/large", 0.0..1.0);
}

#[test]
fn a_speed_holds_without_io_uring_too() {
    takes(&start(&site(LIMITED), false), "/slow/large", 2.0..4.0);
}

#[test]
fn the_first_bytes_leave_at_full_speed() {
    takes(&start(&site("files www\n/slow/* speed 1MB after 2MB"), true), "/slow/large", 0.5..2.0);
}

#[test]
fn a_configuration_of_nginx_says_it_in_two_lines() {
    let server = start("http { server { listen 127.0.0.1:0; root www; limit_rate_after 2m; location /slow/ { limit_rate 1m; } } }", true);
    takes(&server, "/slow/large", 0.5..2.0);
    takes(&server, "/large", 0.0..1.0);
}

#[test]
fn an_application_can_set_the_speed() {
    let origin = Origin::new(|head, _, stream| {
        let (speed, size) = match target(head) {
            "/slow/free" => (0, LARGE),
            "/small" => (1 << 20, 10),
            _ => (1 << 20, LARGE),
        };
        reply(stream, 200, &format!("x-accel-limit-rate: {speed}\r\n"), &body(size));
    });
    let server = start(&site(&format!("app http://{}\n/slow/* speed 1MB", origin.address)), true);
    takes(&server, "/limited", 2.0..4.0);
    takes(&server, "/slow/free", 0.0..1.0);
    assert!(!ask(&server, "/small", "").contains("x-accel"));
}
