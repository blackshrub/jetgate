//! How long a visitor can come back with a ticket. The keys are those of the whole process, so only one test here changes them.
mod common;

use common::*;
use rustls::HandshakeKind::{Full, Resumed};
use std::thread;
use std::time::{Duration, SystemTime};
use tls::*;

const HOUR: u64 = 60 * 60;

#[test]
fn a_ticket_is_good_until_the_time_after_its_own_ends() {
    let second = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    // The next time must not begin in the middle of this.
    while second() % (6 * HOUR) > 6 * HOUR - 20 {
        thread::sleep(Duration::from_secs(1));
    }
    let now = second() / (6 * HOUR);
    let first = ticket_seed().unwrap();
    assert_eq!(first.time + 1, now);

    let application = application(issued(&issuer("Own"), 1), Rules::default());
    // Each name has a ticket of its own.
    let visit = |name| reach(&Client::any(), name, &application).unwrap().1.handshake().unwrap();
    for name in ["a.example", "b.example", "c.example", "d.example"] {
        assert_eq!(visit(name), Full);
    }
    // A server goes on by itself from a seed that is six hours too old. That gives the seeds of the hours to come.
    let after = |seed: Seed| {
        use_ticket_seed(Seed { time: now - 2, ..seed });
        let next = ticket_seed().unwrap();
        assert_eq!(next.time + 1, now);
        Seed { time: seed.time + 1, ..next }
    };
    let second = after(first);
    let third = after(second);
    for (seed, name, expected) in [
        (second, "a.example", Resumed),
        (third, "b.example", Full),
        // A server with another secret is a stranger, at the same time too.
        (Seed { secret: [7; 32], ..first }, "c.example", Full),
        (first, "d.example", Resumed),
    ] {
        use_ticket_seed(seed);
        assert_eq!(visit(name), expected, "{name}");
    }
}

#[test]
fn a_visitor_is_told_to_keep_a_ticket_for_twelve_hours() {
    let application = application(issued(&issuer("Own"), 1), Rules { newest: Version::Tls12, ..Rules::default() });
    let (.., sent) = reach(&Client::any(), "told.example", &application).unwrap();
    // In TLS 1.2 everybody can read this: all records up to the one that changes the cipher.
    let (mut records, mut messages) = (&sent[..], Vec::new());
    while let [22, _, _, high, low, rest @ ..] = records {
        let (text, others) = rest.split_at(u16::from_be_bytes([*high, *low]).into());
        messages.extend_from_slice(text);
        records = others;
    }
    let mut messages = &messages[..];
    let ticket = loop {
        let [kind, high, middle, low, rest @ ..] = messages else { panic!("no ticket") };
        let (message, others) = rest.split_at(u32::from_be_bytes([0, *high, *middle, *low]) as usize);
        if *kind == 4 {
            break message;
        }
        messages = others;
    };
    assert_eq!(u64::from(u32::from_be_bytes(*ticket.first_chunk().unwrap())), 12 * HOUR);
}
