//! What a client of others sees of our server.
mod common;

use common::world::{LONG, Line, MS, QUANTUM, RSA, World, next, settings};
use std::time::Duration;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

fn connected(seed: u64, line: Line) -> World {
    let mut world = World::new(seed, line);
    world.connect();
    world.until(MINUTE, |world| world.clients[0].is_connected);
    world
}

/// Until the server has the last word of the client too.
fn settled(seed: u64) -> World {
    let mut world = connected(seed, Line::default());
    world.run(100 * MS);
    world
}

fn has_done(count: usize) -> impl FnMut(&mut World) -> bool {
    move |world| world.clients.iter().all(|client| client.done == count)
}

#[test]
fn a_small_answer_takes_two_round_trips() {
    let mut world = connected(1, Line::default());
    assert_eq!(world.passed(), 20 * MS);
    assert!(world.ask(0, 0, 1000));
    world.until(MINUTE, has_done(1));
    assert_eq!(world.passed(), 40 * MS);
    // Two for the handshake, one with the answer.
    assert_eq!(world.sent[0].0, 3);
}

#[test]
fn large_bodies_both_ways() {
    let mut world = connected(2, Line::default());
    assert!(world.ask(0, 3 << 20, 100) && world.ask(0, 10, 5 << 20));
    world.until(10 * SECOND, has_done(2));
    assert_eq!((world.longest, world.has_marks), (1452, true));
}

#[test]
fn many_requests_at_once() {
    let mut world = connected(3, Line::default());
    let mut left = 1000;
    while left > 0 {
        while left > 0 && world.ask(0, left % 7 * 100, left * 10) {
            left -= 1;
        }
        assert!(world.step());
    }
    world.until(10 * SECOND, has_done(1000));
}

/// In four parts that run beside each other.
#[test]
fn lines_that_lose_and_mix_and_double_1() {
    difficult_lines(0..10);
}

#[test]
fn lines_that_lose_and_mix_and_double_2() {
    difficult_lines(10..20);
}

#[test]
fn lines_that_lose_and_mix_and_double_3() {
    difficult_lines(20..30);
}

#[test]
fn lines_that_lose_and_mix_and_double_4() {
    difficult_lines(30..40);
}

fn difficult_lines(seeds: std::ops::Range<u64>) {
    for seed in seeds {
        let line = Line { loss: 10 * (seed % 20), jitter: MS * (seed % 7) as u32, doubles: 5 * (seed % 11), ..Line::default() };
        let mut world = World::new(seed, line);
        world.is_retrying = seed % 3 == 0;
        for client in 0..3 {
            world.connect();
            world.until(MINUTE, |world| world.clients[client].is_connected);
        }
        for client in 0..3 {
            assert!(world.ask(client, 60_000, 300_000) && world.ask(client, 0, 0) && world.ask(client, 5, 5));
        }
        world.until(3 * MINUTE, has_done(3));
        world.run(3 * MINUTE);
        world.check_empty();
    }
}

#[test]
fn the_longest_datagrams_that_get_through() {
    for longest in [1228, 1229, 1300, 1400, 1480, 1500] {
        let mut world = connected(4, Line { longest, ..Line::default() });
        assert!(world.ask(0, 0, 3 << 20));
        world.until(10 * SECOND, has_done(1));
        assert!(world.longest <= 1452);
        let before = world.sent[0];
        assert!(world.ask(0, 0, 3 << 20));
        world.until(10 * SECOND, has_done(2));
        let size = (world.sent[0].1 - before.1) / (world.sent[0].0 - before.0);
        assert!(size + 28 <= longest && size + 28 + 40 > longest.min(1480), "{longest}: {size}");
    }
}

#[test]
fn a_line_that_becomes_narrow() {
    let mut world = connected(5, Line::default());
    assert!(world.ask(0, 0, 1 << 20));
    world.until(10 * SECOND, has_done(1));
    world.line.longest = 1300;
    assert!(world.ask(0, 0, 1 << 20));
    world.until(20 * SECOND, has_done(2));
}

#[test]
fn an_idle_connection_leaves_nothing() {
    let mut world = connected(6, Line::default());
    world.run(29 * SECOND);
    assert!(world.served[0].is_some());
    world.run(3 * SECOND);
    world.check_empty();
    assert!(world.clients[0].lost.as_deref() == Some("TimedOut"));
}

#[test]
fn either_side_closes() {
    let mut world = connected(7, Line::default());
    let now = world.now;
    world.clients[0].quic.close(now, 5u32.into(), b"enough"[..].into());
    world.until(SECOND, |world| world.served[0].as_ref().is_some_and(|served| served.is_closed));
    world.run(SECOND);
    world.check_empty();

    let mut world = settled(8);
    let now = world.now;
    world.served[0].as_mut().unwrap().connection.close(now, 0x101, b"no more");
    world.until(SECOND, |world| world.clients[0].lost.is_some());
    let lost = world.clients[0].lost.clone().unwrap();
    assert!(lost.contains("ApplicationClosed") && lost.contains("257") && lost.contains("no more"), "{lost}");
    world.run(SECOND);
    world.check_empty();
}

#[test]
fn a_close_during_the_handshake_says_nothing_to_strangers() {
    let mut world = World::new(9, Line::default());
    world.connect();
    world.until(SECOND, |world| world.served.len() == 1);
    let now = world.now;
    world.served[0].as_mut().unwrap().connection.close(now, 0x101, b"a secret");
    world.until(SECOND, |world| world.clients[0].lost.is_some());
    let lost = world.clients[0].lost.clone().unwrap();
    assert!(lost.contains("ConnectionClosed") && !lost.contains("secret"), "{lost}");
}

#[test]
fn a_client_without_a_place() {
    let mut world = World::new(10, Line::default());
    world.is_refusing = true;
    world.connect();
    world.until(SECOND, |world| world.clients[0].lost.is_some());
    assert!(world.clients[0].lost.as_ref().unwrap().contains("CONNECTION_REFUSED"), "{:?}", world.clients[0].lost);
    // One for each of the two datagrams of the client.
    assert_eq!((world.passed(), world.sent[0].0), (20 * MS, 2));
    world.check_empty();
}

#[test]
fn a_retry_costs_one_round_trip() {
    let mut world = World::new(11, Line::default());
    world.is_retrying = true;
    world.connect();
    world.until(SECOND, |world| world.clients[0].is_connected);
    assert_eq!(world.passed(), 40 * MS);
}

#[test]
fn a_connection_that_the_server_has_forgotten() {
    let mut world = connected(12, Line::default());
    world.run(SECOND);
    let mut served = world.served[0].take().unwrap();
    world.server.forget(&mut served.connection);
    assert_eq!(world.server.known(), 0);
    assert!(world.ask(0, 100, 100));
    world.until(SECOND, |world| world.clients[0].lost.is_some());
    assert_eq!(world.clients[0].lost.as_deref(), Some("Reset"));
}

/// The certificate is longer than three times what the client has sent, so the server has to wait for its answer.
#[test]
fn a_long_certificate_waits_for_the_client() {
    for seed in 0..10 {
        let shows = if seed % 2 == 0 { &LONG } else { &QUANTUM };
        let mut world = World::with(seed, Line { loss: 20 * seed, ..Line::default() }, settings(), shows);
        world.connect();
        world.until(MINUTE, |world| {
            // Up to here nothing has come from the client but its hello.
            assert!(world.passed() >= 30 * MS || world.sent[0].1 <= 3 * world.sent[1].1);
            world.served.iter().flatten().any(|served| served.is_connected)
        });
        assert!(seed > 0 || world.passed() == 50 * MS, "{:?}", world.passed());
        assert!(world.ask(0, 0, 1000));
        world.until(MINUTE, has_done(1));
    }
}

/// The client never answers, and the server does not go on for ever.
#[test]
fn a_client_that_only_says_hello() {
    let mut world = World::with(13, Line::default(), settings(), &LONG);
    world.connect();
    world.until(SECOND, |world| world.served.len() == 1);
    world.line.loss = 1000;
    let came = world.sent[1].1;
    let mut most = 0;
    while world.served[0].is_some() {
        world.step();
        most = most.max(world.sent[0].1);
    }
    assert!(most <= 3 * came, "{most} {came}");
    assert!(world.passed() < 61 * SECOND);
}

#[test]
fn a_client_with_a_new_address() {
    for knows in [false, true] {
        let mut world = connected(14, Line::default());
        assert!(world.ask(0, 2 << 20, 2 << 20));
        for number in 1..20 {
            world.run(30 * MS);
            // Either only another port, or somewhere else altogether.
            world.clients[0].from = if number % 2 == 0 { ([10, 9, 0, number as u8], 5000) } else { ([10, 9, 0, 1], 5000 + number) }.into();
            if knows {
                world.clients[0].quic.local_address_changed();
            }
        }
        world.until(20 * SECOND, has_done(1));
        assert_eq!(world.served[0].as_ref().unwrap().connection.remote(), world.clients[0].from);
    }
}

#[test]
fn a_small_request_from_a_new_address_is_answered_at_once() {
    let mut world = connected(15, Line::default());
    world.run(SECOND);
    for number in 1..100 {
        world.clients[0].from = ([10, 8, 0, number as u8], 5000).into();
        let before = world.now;
        // The answer and the question for the address fit into three times this. A request of HTTP/3 is seldom shorter.
        assert!(world.ask(0, 20, 40));
        world.until(SECOND, has_done(number));
        assert_eq!(world.now - before, 20 * MS, "{number}");
        world.run(50 * MS);
    }
}

#[test]
fn the_client_changes_its_keys() {
    let mut world = connected(16, Line { loss: 20, jitter: 3 * MS, ..Line::default() });
    assert!(world.ask(0, 2 << 20, 2 << 20));
    for _ in 0..10 {
        world.run(200 * MS);
        world.clients[0].quic.force_key_update();
    }
    world.until(MINUTE, has_done(1));
}

/// Whatever comes from strangers changes nothing for the connections that are there.
#[test]
fn noise_from_everywhere() {
    let mut random = 17;
    let mut world = connected(17, Line::default());
    assert!(world.ask(0, 1 << 20, 1 << 20));
    let from = world.clients[0].from;
    for round in 0..3000 {
        let mut datagram: Vec<u8> = (0..next(&mut random) % 1500).map(|_| next(&mut random) as u8).collect();
        if let [first, a, b, c, d, size, ..] = &mut datagram[..]
            && round % 2 == 0
        {
            // One that looks like the first of a client.
            (*first, [*a, *b, *c, *d], *size) = (*first | 0xc0, [0, 0, 0, 1], *size % 24);
        }
        world.inject(if round % 3 == 0 { from } else { ([10, 7, 0, round as u8], 1).into() }, &datagram);
        world.step();
    }
    world.until(20 * SECOND, has_done(1));
    assert_eq!(world.served.len(), 1);
}

/// Its signature takes ten times as long as the others. The key share leaves before it, so that the client can calculate in that time.
#[test]
fn a_slow_signature_does_not_hold_up_the_hello() {
    let mut world = World::with(30, Line::default(), settings(), &RSA);
    world.connect();
    world.until(SECOND, |world| world.clients[0].is_connected);
    assert_eq!(world.passed(), 20 * MS);
    assert_eq!(world.calls[..2], [2, 1]);
    assert!(world.ask(0, 100, 100_000));
    world.until(SECOND, has_done(1));

    // With a quick one all of it leaves together.
    let world = connected(30, Line::default());
    assert_eq!((world.passed(), world.calls[0]), (20 * MS, 2));
}

#[test]
fn a_client_with_another_version() {
    let mut world = World::new(31, Line::default());
    world.trust().version(0xff00_001d);
    world.connect();
    world.until(SECOND, |world| world.clients[0].lost.is_some());
    assert_eq!(world.clients[0].lost.as_deref(), Some("VersionMismatch"));
    // One answer for each datagram of the hello.
    assert_eq!((world.passed(), world.sent[0].0), (20 * MS, world.sent[1].0));
    world.check_empty();
}

/// Each change takes a new id on both sides. None may be left over, and none may run out.
#[test]
fn a_client_that_takes_new_ids() {
    let mut world = connected(32, Line { loss: 10, jitter: 2 * MS, ..Line::default() });
    assert!(world.ask(0, 4 << 20, 4 << 20));
    for number in 0..200 {
        world.run(25 * MS);
        world.clients[0].from.set_port(6000 + number);
        world.clients[0].quic.local_address_changed();
        assert!(world.server.known() <= 6, "{}", world.server.known());
    }
    world.until(MINUTE, has_done(1));
    world.run(SECOND);
    assert_eq!(world.server.known(), 3);
}

/// The server has to give them back in time and go on with the next ones. Nothing is lost here: when this client sends an id once more, it may ask
/// with it for that very id to be retired, which RFC 9000 forbids (section 19.15), and the server has to close the connection.
#[test]
fn a_client_whose_ids_grow_old() {
    let mut world = World::new(33, Line::default());
    world.change_ids_after(100 * MS);
    world.connect();
    for number in 1..100 {
        world.until(MINUTE, |world| world.clients[0].is_connected);
        assert!(world.ask(0, 10_000, 10_000));
        world.until(MINUTE, has_done(number));
        world.run(100 * MS);
    }
    assert_eq!(world.clients[0].lost, None);
    let retired = world.clients[0].quic.stats().frame_rx.retire_connection_id;
    assert!(retired > 50, "{retired}");
}
