//! What a client does that keeps no rule, and what it can make our server do.
mod common;

use common::raw::{DATA, HANDSHAKE, INITIAL, PING, Raw, Said, crypto, frame, new_id, parameters, stream};
use common::world::{BODY, HEAD, LONG, Line, MS, Maker, World, next, settings};
use quic::{Arrived, Endpoint, Event};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;

thread_local! {
    /// What this test has in memory. Each one has a thread of its own.
    static HELD: Cell<isize> = const { Cell::new(0) };
}

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count(bytes: isize) {
    let _ = HELD.try_with(|held| held.set(held.get() + bytes));
}

// SAFETY: the allocator of the system does everything.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: as the caller has promised.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: as the caller has promised.
        unsafe { System.dealloc(block, layout) }
    }
}

/// What the server's side of this connection has in memory. It is gone afterwards.
fn weigh(world: &mut World, number: usize) -> usize {
    let mut served = world.served[number].take().expect("the connection is over");
    world.server.forget(&mut served.connection);
    let before = HELD.get();
    drop(served);
    (before - HELD.get()) as usize
}

fn at(number: usize) -> SocketAddr {
    ([10, 6, (number >> 8) as u8, number as u8], 6000).into()
}

fn world(seed: u64) -> World {
    World::new(seed, Line::default())
}

/// Somebody with a whole connection.
fn guest(seed: u64) -> (World, Raw) {
    let mut world = world(seed);
    let raw = Raw::connected(&mut world, at(1));
    (world, raw)
}

fn closed(said: &[Said]) -> Option<u64> {
    said.iter().find_map(|said| if let Said::Close(error) = said { Some(*error) } else { None })
}

fn want(id: u64, bytes: u64) -> Vec<u8> {
    stream(id, 0, &bytes.to_be_bytes(), true)
}

fn body(said: &[Said], wanted: u64) -> usize {
    said.iter().map(|said| if let Said::Stream { id, data, .. } = said { usize::from(*id == wanted) * data.len() } else { 0 }).sum()
}

/// A new connection hears this error after these frames.
fn ends_with(error: u64, frames: &[u8]) {
    let (mut world, mut raw) = guest(1);
    assert_eq!(closed(&raw.ask(&mut world, frames)), Some(error), "{frames:x?}");
}

/// Nobody gets more than three times what came from there.
fn check_forged(world: &World, addresses: impl Iterator<Item = SocketAddr>) -> [usize; 2] {
    let mut sum = [0; 2];
    for address in addresses {
        let [sent, came] = world.traffic.get(&address).copied().unwrap_or_default();
        assert!(sent <= 3 * came, "{address}: {sent} for {came}");
        sum = [sum[0] + sent, sum[1] + came];
    }
    sum
}

// Addresses

#[test]
fn questions_from_addresses_that_never_took_part() {
    let (mut world, mut raw) = guest(1);
    for round in 0..200 {
        let datagram = raw.seal(DATA, &frame(0x1a, &[], &[round as u8; 8]));
        world.inject(at(900), &datagram);
        let datagram = raw.seal(DATA, &frame(0x1a, &[], &[round as u8; 8]));
        world.inject(at(1000 + round), &datagram);
        world.run(MS);
    }
    world.run(100 * MS);
    let [sent, _] = check_forged(&world, std::iter::once(900).chain(1000..1200).map(at));
    assert!(sent > 0);
    assert!(world.strangers.iter().filter(|(to, _)| *to != raw.from).all(|(_, datagram)| datagram.len() <= 1200));
    assert_eq!(world.served[0].as_ref().unwrap().connection.remote(), raw.from);
}

#[test]
fn a_whole_question_gets_a_whole_answer() {
    let (mut world, mut raw) = guest(2);
    let datagram = raw.seal_long(DATA, &frame(0x1a, &[], b"whoisit?"), 1200);
    world.inject(at(2), &datagram);
    world.run(30 * MS);
    let sent: Vec<_> = world.strangers.drain(..).filter(|(to, _)| *to == at(2)).collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.len(), 1200);
    assert!(raw.open(sent[0].1.clone()).contains(&Said::Response(*b"whoisit?")));
}

/// The server has much to send, and somebody makes it believe that the client goes from one address to the other and back.
#[test]
fn small_packets_from_two_forged_addresses_in_turns() {
    let (mut world, mut raw) = guest(3);
    raw.ask(&mut world, &want(0, 200_000));
    world.strangers.clear();
    let before = world.traffic[&raw.from];
    for round in 0..500 {
        let datagram = raw.seal(DATA, PING);
        world.inject(at(900 + round % 2), &datagram);
        world.run(MS);
    }
    world.run(5 * MS);
    let forged = [at(900), at(901)];
    check_forged(&world, forged.into_iter());
    assert!(world.strangers.iter().all(|(to, datagram)| !forged.contains(to) || datagram.len() <= 1200));
    // The client is asked now and then whether it is still there, and not for each change.
    let asked = world.traffic[&raw.from][0] - before[0];
    assert!(asked < 20 * 1200, "{asked}");
    // The next packet from its own address brings the connection back.
    raw.hear(&mut world);
    assert!(world.served[0].is_some());
    let said = raw.ask(&mut world, &want(4, 100));
    assert_eq!(body(&said, 4), 100, "{said:?}");
}

/// An answer proves an address only if the server has asked that very question.
#[test]
fn answers_to_questions_that_were_never_asked() {
    for first in [&[][..], PING] {
        let (mut world, mut raw) = guest(3);
        raw.ask(&mut world, &want(0, 200_000));
        for round in 0..200_u64 {
            let guess = if round % 2 == 0 { 0 } else { round }.to_be_bytes();
            let datagram = raw.seal(DATA, &[&frame(0x1b, &[], &guess)[..], first, &frame(0x1b, &[], &guess)].concat());
            world.inject(at(900), &datagram);
            world.run(MS);
        }
        world.run(5 * MS);
        check_forged(&world, std::iter::once(at(900)));
        assert!(world.strangers.iter().all(|(to, datagram)| *to != at(900) || datagram.len() <= 1200));
        // The client goes on, and hears all that it has asked for.
        let mut said = raw.hear(&mut world);
        raw.send(&mut world, DATA, &want(4, 100));
        for _ in 0..100 {
            let frames = raw.ack(DATA);
            said.extend(raw.ask(&mut world, &frames));
        }
        assert_eq!((closed(&said), body(&said, 4)), (None, 100), "{}", first.len());
    }
}

/// A server with much to send may send very little there: each size once, over IPv6 too.
#[test]
fn room_of_every_size_at_a_new_address() {
    let (mut world, mut raw) = guest(3);
    raw.ask(&mut world, &want(0, 200_000));
    let new = |number: u16| SocketAddr::from(([0xfd00, 0, 0, 0, 0, 0, 0, number], 6000));
    for size in 0..500 {
        let datagram = raw.seal(DATA, &[PING, &vec![0; size.into()]].concat());
        world.inject(new(size), &datagram);
        world.run(MS);
    }
    world.run(5 * MS);
    let [sent, _] = check_forged(&world, (0..500).map(new));
    assert!(sent > 0);
    raw.hear(&mut world);
    assert_eq!(body(&raw.ask(&mut world, &want(4, 100)), 4), 100);
}

/// Nobody answers there, so the connection goes back to where the client was.
#[test]
fn an_address_without_an_answer_is_given_up() {
    let (mut world, mut raw) = guest(4);
    let datagram = raw.seal(DATA, PING);
    world.inject(at(900), &datagram);
    world.run(30 * MS);
    assert_eq!(world.served[0].as_ref().unwrap().connection.remote(), at(900));
    world.run(3000 * MS);
    assert_eq!(world.served[0].as_ref().unwrap().connection.remote(), raw.from);
    check_forged(&world, std::iter::once(at(900)));
}

// Ends

/// A door is one address and port of the server. IPv4 and IPv6 are two of them.
#[test]
fn a_door_does_not_say_how_to_end_a_connection_of_another() {
    let (mut world, mut raw) = guest(5);
    let datagram = raw.seal_long(DATA, PING, 200);
    let reset = |server: &Endpoint<Maker>| {
        let mut answer = Vec::new();
        assert!(matches!(server.find(at(7), &datagram, &mut answer), Arrived::Answered));
        answer.split_off(answer.len() - 16)
    };
    let sites = LONG.sites.clone();
    let other = Endpoint::new(&[2; 32], Maker(5), settings(), sites.clone()).unwrap();
    let same = Endpoint::new(&[1; 32], Maker(6), settings(), sites).unwrap();
    let mut served = world.served[0].take().unwrap();
    world.server.forget(&mut served.connection);
    let own = reset(&world.server);
    assert_eq!(own, reset(&same));
    assert_ne!(own, reset(&other));
}

#[test]
fn two_servers_do_not_answer_each_other_for_ever() {
    let world = world(6);
    for size in 0..1500 {
        let mut datagram = vec![0x77; size];
        let mut answer = Vec::new();
        let mut count = 0;
        while let Arrived::Answered = world.server.find(at(8), &datagram, &mut answer) {
            assert!(answer.len() < datagram.len() && answer.len() >= 21);
            std::mem::swap(&mut datagram, &mut answer);
            count += 1;
        }
        assert!(count <= 21 && (count > 0) == (size > 21), "{size}: {count}");
    }
}

#[test]
fn a_closed_connection_says_so_only_now_and_then() {
    let (mut world, mut raw) = guest(7);
    assert_eq!(closed(&raw.ask(&mut world, &frame(0x1e, &[], &[]))), Some(0xa));
    let mut count = 0;
    for _ in 0..1000 {
        raw.send(&mut world, DATA, PING);
        world.run(MS / 50);
    }
    world.run(30 * MS);
    count += raw.hear(&mut world).len();
    assert!((5..=10).contains(&count), "{count}");
    world.run(3000 * MS);
    world.check_empty();
}

// The beginning

#[test]
fn the_same_first_packet_many_times() {
    let mut world = world(8);
    let mut raw = Raw::new(&world, at(1));
    let greeting = raw.greeting();
    for _ in 0..100 {
        greeting.iter().for_each(|datagram| world.inject(at(1), datagram));
        for other in 2..102 {
            world.inject(at(other), &greeting[0]);
        }
    }
    world.run(25 * MS);
    assert_eq!(world.served.len(), 1);
    // The certificate once, and what is sent again in the first moment.
    assert!(world.traffic[&at(1)][0] < 5000, "{:?}", world.traffic[&at(1)]);
    assert!((2..102).all(|other| world.traffic[&at(other)][0] == 0));
}

#[test]
fn what_gets_no_answer_at_all() {
    let mut world = world(9);
    let mut raw = Raw::new(&world, at(1));
    let hello = raw.hello.clone();
    // Too short, though all else is right.
    world.inject(at(1), &raw.seal(INITIAL, &crypto(0, &hello[..20])));
    // Version 0, a version of others in a short datagram, and ids of 255 bytes.
    let other = |version: [u8; 4], ids: u8, size: usize| {
        let id = [&[ids][..], &vec![7; ids.into()]].concat();
        let mut datagram = [&[0xc0][..], &version, &id, &id].concat();
        datagram.resize(size, 0);
        datagram
    };
    world.inject(at(1), &other([0; 4], 8, 1200));
    world.inject(at(1), &other([1, 2, 3, 4], 8, 1199));
    world.inject(at(1), &other([0, 0, 0, 1], 255, 1200));
    world.inject(at(1), &other([0, 0, 0, 1], 21, 1200));
    world.run(100 * MS);
    assert_eq!(world.sent[0].0, 0);
    // Whoever speaks another version hears which one we have.
    world.inject(at(1), &other([1, 2, 3, 4], 8, 1200));
    world.run(30 * MS);
    let (_, answer) = world.strangers.pop().unwrap();
    assert_eq!(answer.len(), 31);
    assert_eq!((&answer[1..5], &answer[27..]), (&[0; 4][..], &[0, 0, 0, 1][..]));
}

/// Only a client is told which versions there are. A server that hears it goes on as before.
#[test]
fn a_list_of_versions_for_a_living_connection() {
    let (mut world, mut raw) = guest(9);
    for version in [[0; 4], [1, 2, 3, 4], [0, 0, 0, 1]] {
        for size in [40, 1200] {
            let mut datagram = [&[0xc0][..], &version, &[raw.to.len() as u8], &raw.to, &[6], b"client", &[0, 0, 0, 1]].concat();
            datagram.resize(size, 0);
            world.inject(raw.from, &datagram);
            world.run(30 * MS);
        }
    }
    world.strangers.clear();
    assert_eq!((world.served.len(), body(&raw.ask(&mut world, &want(0, 100)), 0)), (1, 100));
}

#[test]
fn ids_of_all_lengths() {
    for size in 0..=20 {
        let mut world = world(10);
        let id = b"client".to_vec();
        let mut raw = Raw::with(&world, at(1), vec![9; size], id.clone(), parameters(&id));
        raw.greeting().iter().for_each(|datagram| world.inject(at(1), datagram));
        world.run(30 * MS);
        assert_eq!(world.served.len(), usize::from(size >= 8), "{size}");
    }
    // The client's own one may have any length, also none.
    for size in [0, 1, 20] {
        let mut world = world(10);
        let id = vec![3; size];
        let mut raw = Raw::with(&world, at(1), vec![9; 8], id.clone(), parameters(&id));
        let finished = raw.greet(&mut world);
        raw.send(&mut world, HANDSHAKE, &crypto(0, &finished));
        world.run(30 * MS);
        assert!(raw.hear(&mut world).contains(&Said::Done), "{size}");
    }
}

#[test]
fn a_first_packet_with_the_id_of_somebody_else() {
    let (mut world, mut raw) = guest(11);
    let mut other = Raw::new(&world, at(2));
    other.aim(raw.to.clone());
    other.greeting().iter().for_each(|datagram| world.inject(at(2), datagram));
    world.run(100 * MS);
    assert_eq!((world.served.len(), world.traffic[&at(2)][0]), (1, 0));
    assert_eq!(body(&raw.ask(&mut world, &want(0, 100)), 0), 100);
}

#[test]
fn a_token_belongs_to_one_address() {
    let mut world = world(12);
    world.is_retrying = true;
    let mut raw = Raw::new(&world, at(1));
    raw.greeting().iter().for_each(|datagram| world.inject(at(1), datagram));
    world.run(30 * MS);
    let (_, retry) = world.strangers.pop().unwrap();
    raw.on_retry(&retry);
    let again = raw.greeting();
    let port = SocketAddr::new(at(1).ip(), 6001);
    for from in [port, at(2)] {
        again.iter().for_each(|datagram| world.inject(from, datagram));
        world.run(30 * MS);
        // Another Retry, and no connection.
        assert!(world.served.is_empty() && world.traffic[&from][0] > 0);
    }
    again.iter().for_each(|datagram| world.inject(at(1), datagram));
    world.run(30 * MS);
    assert_eq!(world.served.len(), 1);
    // And it is good for one connection only as long as that is there: the same one again changes nothing.
    again.iter().for_each(|datagram| world.inject(at(1), datagram));
    world.run(30 * MS);
    assert_eq!(world.served.len(), 1);
}

/// Tokens like those of the server, with any time in them.
#[test]
fn a_token_that_comes_too_late() {
    use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, RandomizedNonceKey};
    let key = RandomizedNonceKey::new(&AES_256_GCM_SIV, &[1; 32]).unwrap();
    let clock = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs();
    // Seconds that have passed since the Retry, and what the client hears.
    for (passed, error) in [(0, None), (10, None), (20, Some(0xb)), (3600, Some(0xb)), (-10, Some(0xb))] {
        let mut world = world(13);
        world.is_retrying = true;
        let mut raw = Raw::new(&world, at(1));
        let bound = [&[0; 10][..], &[0xff; 2], &[10, 6, 0, 1], &6000_u16.to_be_bytes(), &[8], &raw.to, &[0; 12]].concat();
        let mut sealed = [&(clock.wrapping_sub_signed(passed)).to_be_bytes()[..], b"thefirst"].concat();
        let nonce = key.seal_in_place_append_tag(Aad::from(bound), &mut sealed).unwrap();
        raw.token = [&nonce.as_ref()[..], &sealed[..]].concat();
        // Each datagram is refused for itself, because the server remembers nothing of the first one.
        let greeting = raw.greeting();
        let count = if error.is_some() { 1 } else { greeting.len() };
        greeting[..count].iter().for_each(|datagram| world.inject(at(1), datagram));
        world.run(30 * MS);
        let said = raw.hear(&mut world);
        assert_eq!((closed(&said), world.served.len()), (error, usize::from(error.is_none())), "{passed}: {said:?}");
        assert!(error.is_none() || world.traffic[&at(1)][0] < 200);
    }
}

/// Tokens of the server that was here before us, or somebody's inventions.
#[test]
fn a_token_of_others_does_no_harm() {
    for size in [1, 50, 60, 61, 700] {
        let mut world = world(13);
        let mut raw = Raw::new(&world, at(1));
        raw.token = vec![5; size];
        // The hello has to fit beside it.
        let hello = raw.hello.clone();
        let mut datagrams = Vec::new();
        for (at, piece) in hello.chunks(300).enumerate() {
            datagrams.push(raw.seal_long(INITIAL, &crypto(at as u64 * 300, piece), 1200));
        }
        datagrams.iter().for_each(|datagram| world.inject(at(1), datagram));
        world.run(30 * MS);
        raw.hear(&mut world);
        assert!(raw.finished().is_some(), "{size}");
    }
}

/// They are thrown away, and the client sends them again.
#[test]
fn a_request_before_the_end_of_the_handshake() {
    let mut world = world(14);
    let mut raw = Raw::new(&world, at(1));
    let finished = raw.greet(&mut world);
    raw.send(&mut world, DATA, &want(0, 100));
    world.run(30 * MS);
    assert_eq!(body(&raw.hear(&mut world), 0), 0);
    raw.send(&mut world, HANDSHAKE, &crypto(0, &finished));
    raw.send(&mut world, DATA, &want(0, 100));
    world.run(30 * MS);
    assert_eq!(body(&raw.hear(&mut world), 0), 100);
}

/// GHSA-6xvm-j4wr-6v98 was one of these.
#[test]
fn parameters_that_are_cut_or_wrong() {
    let id = b"client".to_vec();
    let whole = parameters(&id);
    let mut random = 15;
    for round in 0..2 * whole.len() + 300 {
        let mut changed = whole.clone();
        if round < whole.len() {
            changed.truncate(round);
        } else if round < 2 * whole.len() {
            changed[round - whole.len()] = 0xff;
        } else {
            for _ in 0..1 + next(&mut random) % 4 {
                let at = next(&mut random) as usize % changed.len();
                changed[at] = next(&mut random) as u8;
            }
        }
        let mut world = world(round as u64);
        let mut raw = Raw::with(&world, at(1), vec![9; 8], id.clone(), changed);
        raw.greeting().iter().for_each(|datagram| world.inject(at(1), datagram));
        world.run(30 * MS);
        let said = raw.hear(&mut world);
        assert!(!said.is_empty() && closed(&said).is_none_or(|error| error == 8 || error > 0x100), "{round}: {said:?}");
        assert!(world.traffic[&at(1)][0] <= 3 * world.traffic[&at(1)][1]);
    }
}

// Ids

#[test]
fn new_ids_without_end() {
    // The client never says that it has heard which ones are retired.
    let (mut world, mut raw) = guest(16);
    raw.is_any_id = true;
    let mut error = None;
    let mut count = 0;
    while error.is_none() {
        count += 1;
        raw.send(&mut world, DATA, &new_id(count, count));
        world.run(MS);
        error = closed(&raw.hear(&mut world));
        assert!(count < 100);
    }
    assert_eq!(error, Some(9));

    // It says so each time, and can go on.
    let (mut world, mut raw) = guest(17);
    for sequence in 1..2000 {
        // The packets of the server have a new id each time.
        raw.id = (sequence | 1_u64 << 32).to_be_bytes().to_vec();
        raw.is_any_id = true;
        raw.send(&mut world, DATA, &[new_id(sequence, sequence), raw.ack(DATA)].concat());
        world.run(30 * MS);
        assert_eq!(closed(&raw.hear(&mut world)), None);
    }
    let weight = weigh(&mut world, 0);
    assert!(weight < 20_000, "{weight}");

    // More at once than it may give.
    let ids: Vec<u8> = (1..4).flat_map(|sequence| new_id(sequence, 0)).collect();
    ends_with(9, &ids);
    // Two different ones with one number, and one that wants more retired than there is.
    ends_with(
        0xa,
        &[new_id(1, 0), {
            let mut other = new_id(1, 0);
            other[5] ^= 1;
            other
        }]
        .concat(),
    );
    ends_with(7, &new_id(1, 2));
}

/// GHSA-hmxj-32vh-65vr: each of these is retired as soon as it comes.
#[test]
fn ids_that_were_retired_before_they_came() {
    let (mut world, mut raw) = guest(18);
    raw.is_any_id = true;
    raw.ask(&mut world, &new_id(1 << 20, 1 << 20));
    for sequence in 1..5000 {
        raw.send(&mut world, DATA, &new_id(sequence, 0));
        if sequence % 10 == 0 {
            world.run(MS);
        }
    }
    world.run(30 * MS);
    if world.served[0].as_ref().is_some_and(|served| served.connection.is_open()) {
        let weight = weigh(&mut world, 0);
        assert!(weight < 50_000, "{weight}");
    } else {
        assert_eq!(closed(&raw.hear(&mut world)), Some(9));
    }
}

#[test]
fn all_our_ids_retired_again_and_again() {
    let (mut world, mut raw) = guest(19);
    let mut ids: Vec<(u64, Vec<u8>)> = vec![(0, raw.to.clone())];
    let mut sum = 0;
    let mut said = raw.said.clone();
    for _ in 0..2000 {
        for said in said.drain(..) {
            if let Said::NewId { sequence, id } = said {
                ids.push((sequence, id));
            }
        }
        assert!((2..=3).contains(&ids.len()), "{ids:?}");
        let gone: Vec<_> = ids.drain(..ids.len() - 1).collect();
        raw.to = ids[0].1.clone();
        let retire: Vec<u8> = gone.iter().flat_map(|(sequence, _)| frame(0x19, &[*sequence], &[])).collect();
        sum += gone.len();
        said = raw.ask(&mut world, &[retire, raw.ack(DATA)].concat());
        assert!(world.server.known() <= 3);
    }
    assert!(sum >= 2000);
    let weight = weigh(&mut world, 0);
    assert!(weight < 20_000, "{weight}");
    // One that was never given, and the one that the packet came with.
    ends_with(0xa, &frame(0x19, &[50], &[]));
    ends_with(0xa, &frame(0x19, &[0], &[]));
}

// Acknowledgements

#[test]
fn acknowledgements_of_what_was_never_sent() {
    ends_with(0xa, &frame(2, &[1000, 0, 0, 0], &[]));
    ends_with(7, &frame(2, &[0, 0, 0, 1], &[]));
    // The server leaves out a number now and then, and whoever acknowledges that has not looked.
    let (mut world, mut raw) = guest(20);
    let hole = loop {
        raw.ask(&mut world, PING);
        raw.ask(&mut world, PING);
        let came = raw.came(DATA);
        let last = *came.last().unwrap();
        if came.len() as u64 != last + 1 {
            break last;
        }
        assert!(last < 200);
    };
    assert_eq!(closed(&raw.ask(&mut world, &raw.ack(DATA))), None);
    assert_eq!(closed(&raw.ask(&mut world, &frame(2, &[hole, 0, 0, hole], &[]))), Some(0xa));
}

#[test]
fn packets_that_are_never_acknowledged() {
    let (mut world, mut raw) = guest(21);
    for round in 0..20_000 {
        // With a hole after each one, too.
        raw.numbers[DATA] += round / 10_000;
        raw.send(&mut world, DATA, PING);
        if round % 100 == 0 {
            world.run(MS);
            world.strangers.clear();
        }
    }
    world.run(15 * MS);
    let weight = weigh(&mut world, 0);
    assert!(weight < 40_000, "{weight}");
}

// The handshake

#[test]
fn a_hello_that_begins_too_late() {
    let mut world = world(22);
    let mut raw = Raw::new(&world, at(1));
    let datagram = raw.seal_long(INITIAL, &crypto(17 << 10, &[0; 100]), 1200);
    world.inject(at(1), &datagram);
    world.run(30 * MS);
    assert_eq!(closed(&raw.hear(&mut world)), Some(0xd));
}

/// Single bytes with a hole after each one, and the first one never comes.
#[test]
fn a_hello_with_holes() {
    let mut world = world(23);
    let mut raw = Raw::new(&world, at(1));
    let (mut most, mut error) = (0, None);
    for round in 0..80_u64 {
        let frames: Vec<u8> = (0..200).flat_map(|at| crypto(1 + 2 * (round * 200 + at) % (16 << 10), &[1])).collect();
        let datagram = raw.seal_long(INITIAL, &frames, 1200);
        let before = HELD.get();
        world.inject(at(1), &datagram);
        world.run(10 * MS);
        most = most.max(HELD.get() - before);
        world.run(10 * MS);
        error = error.or(closed(&raw.hear(&mut world)));
    }
    assert!(error == Some(0xd) && most < 60_000, "{error:?} {most}");
    let weight = weigh(&mut world, 0);
    assert!(weight < 40_000, "{weight}");
}

#[test]
fn a_hello_in_any_order() {
    let mut random = 24;
    for seed in 0..50 {
        let mut world = world(seed);
        let mut raw = Raw::new(&world, at(1));
        let hello = raw.hello.clone();
        // Single bytes would leave more holes than the server allows.
        let size = 5 + next(&mut random) as usize % 200;
        let mut pieces: Vec<_> = hello.chunks(size).enumerate().map(|(at, piece)| crypto((at * size) as u64, piece)).collect();
        for at in (1..pieces.len()).rev() {
            pieces.swap(at, next(&mut random) as usize % (at + 1));
        }
        // As many as fit, and some twice.
        for group in pieces.chunks(1000 / (size + 5)) {
            let datagram = raw.seal_long(INITIAL, &group.concat(), 1200);
            world.inject(at(1), &datagram);
            if next(&mut random).is_multiple_of(2) {
                let datagram = raw.seal_long(INITIAL, &group.concat(), 1200);
                world.inject(at(1), &datagram);
            }
        }
        world.run(30 * MS);
        raw.hear(&mut world);
        assert!(raw.finished().is_some(), "{seed}");
    }
}

/// What was on its way when the handshake failed must not begin another one.
#[test]
fn a_hello_that_failed_stays_so() {
    let mut world = world(24);
    let mut raw = Raw::new(&world, at(1));
    let datagram = raw.seal_long(INITIAL, &frame(0x1e, &[], &[]), 1200);
    world.inject(at(1), &datagram);
    raw.greeting().iter().for_each(|datagram| world.inject(at(1), datagram));
    world.run(30 * MS);
    raw.greeting().iter().for_each(|datagram| world.inject(at(1), datagram));
    world.run(30 * MS);
    assert_eq!((closed(&raw.hear(&mut world)), world.served.len()), (Some(0xa), 1));
    world.run(5000 * MS);
    world.check_empty();
}

#[test]
fn words_of_the_handshake_after_its_end() {
    ends_with(0x10a, &crypto(0, &[1, 0, 0, 4, 1, 2, 3, 4]));
}

/// The server never sends more than three times what came, however the hello is cut.
#[test]
fn the_first_answer_is_never_too_long() {
    for count in 1..6 {
        let mut world = World::with(25, Line::default(), settings(), &LONG);
        let mut raw = Raw::new(&world, at(1));
        let hello = raw.hello.clone();
        let size = hello.len().div_ceil(count);
        for (number, piece) in hello.chunks(size).enumerate() {
            let datagram = raw.seal_long(INITIAL, &crypto((number * size) as u64, piece), 1200);
            world.inject(at(1), &datagram);
            world.run(30 * MS);
            check_forged(&world, std::iter::once(at(1)));
        }
        world.run(60_000 * MS);
        check_forged(&world, std::iter::once(at(1)));
        world.check_empty();
    }
}

// Streams

/// The answers to these requests are given up too, so nothing remains.
#[test]
fn streams_opened_and_given_up() {
    let (mut world, mut raw) = guest(26);
    for number in 0..10_000 {
        let id = number * 4;
        let frames = [stream(id, 0, b"half", false), frame(4, &[id, 0x10c, 4], &[]), raw.ack(DATA)].concat();
        raw.send(&mut world, DATA, &frames);
        if number % 20 == 19 {
            world.run(30 * MS);
            assert_eq!(closed(&raw.hear(&mut world)), None, "{number}");
        }
    }
    let weight = weigh(&mut world, 0);
    assert!(weight < 40_000, "{weight}");
}

/// They ask for much and take nothing.
#[test]
fn a_window_that_is_never_opened() {
    let mut world = world(27);
    let id = b"client".to_vec();
    let mut none = Vec::new();
    [(4, 0), (5, 0), (8, 100), (9, 3)].iter().for_each(|&(name, value)| none.extend(frame(name, &[1 + u64::from(value > 63), value], &[])));
    none.extend(frame(0xf, &[6], &id));
    let mut raw = Raw::with(&world, at(1), vec![9; 8], id, none);
    let finished = raw.greet(&mut world);
    raw.send(&mut world, HANDSHAKE, &[crypto(0, &finished), raw.ack(HANDSHAKE)].concat());
    world.run(30 * MS);
    let requests: Vec<u8> = (0..50).flat_map(|number| want(number * 4, 8 << 20)).collect();
    let said = raw.ask(&mut world, &requests);
    assert_eq!((closed(&said), body(&said, 0)), (None, 0));
    let sending = world.served[0].as_mut().unwrap().connection.streams().sending();
    assert!(sending <= settings().send_window, "{sending}");
    // A byte now and then is all that it lets through, and exactly that comes.
    for bytes in 1..50 {
        raw.send(&mut world, DATA, &[frame(0x10, &[bytes], &[]), frame(0x11, &[0, bytes], &[]), raw.ack(DATA)].concat());
        world.run(30 * MS);
        assert_eq!(body(&raw.hear(&mut world), 0), 1);
    }
    // And a little more each time, past the size of a packet.
    let mut window = 49;
    for more in 1..1500 {
        window += more;
        raw.send(&mut world, DATA, &[frame(0x10, &[window], &[]), frame(0x11, &[0, window], &[]), raw.ack(DATA)].concat());
        world.run(30 * MS);
        assert_eq!(body(&raw.hear(&mut world), 0) as u64, more);
    }
}

#[test]
fn bodies_in_single_bytes_with_holes() {
    let (mut world, mut raw) = guest(28);
    let mut most = 0;
    'all: for round in 0..1500_u64 {
        let frames: Vec<u8> = (0..150).flat_map(|at| stream(round % 90 * 4, 1 + 2 * (round / 90 * 150 + at), &[1], false)).collect();
        raw.send(&mut world, DATA, &frames);
        if round % 50 == 49 {
            world.run(15 * MS);
            most = round;
            if !world.served[0].as_ref().unwrap().connection.is_open() {
                break 'all;
            }
        }
    }
    let said = raw.hear(&mut world);
    assert!(closed(&said).is_none_or(|error| error == 1), "{said:?}");
    if closed(&said).is_none() {
        let weight = weigh(&mut world, 0);
        assert!(weight < 1_500_000, "{weight} after {most}");
    }
}

/// No stream holds more than it may, but all of them together do.
#[test]
fn a_little_with_holes_in_every_stream() {
    let (mut world, mut raw) = guest(29);
    let (before, mut most, mut error) = (HELD.get(), 0, None);
    for round in 0..108_u64 {
        let frames: Vec<u8> = (0..150).flat_map(|at| stream(round % 90 * 4, 1 + 2 * (round / 90 * 150 + at), &[1], false)).collect();
        raw.send(&mut world, DATA, &frames);
        world.run(20 * MS);
        most = most.max(HELD.get() - before);
        error = closed(&raw.hear(&mut world));
        if error.is_some() {
            break;
        }
    }
    assert!(error == Some(1) && most < 1_000_000, "{error:?} {most}");
}

#[test]
fn streams_beyond_the_limit() {
    // Those with a number that is too high: GHSA-53rm-773f-4q8c had MAX_STREAM_DATA here.
    ends_with(4, &stream(400, 0, b"a", false));
    ends_with(4, &frame(4, &[400, 0, 0], &[]));
    ends_with(4, &frame(5, &[400, 0], &[]));
    ends_with(4, &frame(0x11, &[400, 5], &[]));
    ends_with(4, &frame(0x15, &[400, 5], &[]));
    ends_with(4, &stream(8 * 4 + 2, 0, b"a", false));
    // The server's own ones, which it never opened, and those on which only one side speaks.
    ends_with(5, &stream(1, 0, b"a", false));
    ends_with(5, &stream(3, 0, b"a", false));
    ends_with(5, &frame(4, &[3, 0, 0], &[]));
    ends_with(5, &frame(5, &[7, 0], &[]));
    ends_with(5, &frame(0x11, &[2, 5], &[]));
    ends_with(5, &frame(0x11, &[7, 5], &[]));
    ends_with(5, &frame(5, &[2, 5], &[]));
    // More than the window, on one stream and on all of them, and an end that moves.
    ends_with(3, &stream(0, 256 << 10, b"a", false));
    let all: Vec<u8> = (0..5).flat_map(|number| stream(number * 4, (256 << 10) - 1, b"a", false)).collect();
    ends_with(3, &all);
    ends_with(6, &[stream(0, 10, b"a", true), stream(0, 20, b"a", false)].concat());
    ends_with(6, &[stream(0, 10, b"a", false), frame(4, &[0, 0, 5], &[])].concat());
}

#[test]
fn frames_that_do_not_belong_here() {
    // DATAGRAM, which we did not offer (GHSA-2hv7-gw8g-gpq5), types that nobody knows, and a type in more bytes than it needs.
    for kind in [0x30, 0x31, 0x1f, 0x21, 0xaf, 1 << 40] {
        ends_with(7, &frame(kind, &[0], &[]));
    }
    ends_with(0xa, &[0x40, 0x01]);
    // Only a server says these.
    ends_with(0xa, &frame(0x1e, &[], &[]));
    ends_with(0xa, &frame(7, &[1], b"a"));
    // Cut off, an empty token, a count of streams above 2^60.
    ends_with(7, &frame(0x1a, &[], b"short"));
    ends_with(7, &frame(0x12, &[(1 << 60) + 1], &[]));
    // Not in a first packet.
    for frames in [stream(0, 0, b"a", false), frame(0x10, &[5], &[]), frame(0x1d, &[0, 0], &[])] {
        let mut world = world(29);
        let mut raw = Raw::new(&world, at(1));
        let datagram = raw.seal_long(INITIAL, &frames, 1200);
        world.inject(at(1), &datagram);
        world.run(30 * MS);
        assert_eq!(closed(&raw.hear(&mut world)), Some(0xa));
    }
}

// Keys

#[test]
fn keys_that_change_too_often() {
    let (mut world, mut raw) = guest(30);
    for number in 0..300 {
        raw.change_keys();
        let said = raw.ask(&mut world, &[want(number * 4, 10), raw.ack(DATA)].concat());
        assert_eq!(body(&said, number * 4), 10, "{number}: {said:?}");
        raw.ask(&mut world, &raw.ack(DATA));
    }
    let weight = weigh(&mut world, 0);
    assert!(weight < 20_000, "{weight}");

    // The second one comes before anybody could have heard of the first.
    let (mut world, mut raw) = guest(31);
    raw.change_keys();
    raw.send(&mut world, DATA, PING);
    raw.change_keys();
    raw.send(&mut world, DATA, PING);
    world.run(30 * MS);
    // Either it ends, or nobody could open the second one. The connection never takes keys from it.
    let served = world.served[0].as_mut().unwrap();
    assert!(served.connection.poll() != Some(Event::Connected));
}

// Everything at random

/// Real packets with frames that say anything. Whatever comes of it: no fault, no more than three times to an address without a proof, and
/// no more memory than a client may use.
fn any_frames(seeds: std::ops::Range<u64>) {
    for seed in seeds {
        let mut random = seed;
        let (mut world, mut raw) = guest(seed);
        raw.is_any_id = true;
        let small = |random: &mut u64| match next(random) % 8 {
            0 => 0,
            1 => next(random) % 4096,
            2 => next(random) % (1 << 19),
            3 => (1 << 62) - 1 - next(random) % 3,
            _ => next(random) % 24,
        };
        let mut ids = 0;
        for _ in 0..60 {
            let mut frames = Vec::new();
            for _ in 0..1 + next(&mut random) % 6 {
                let mut one = || small(&mut random);
                let numbers = [one(), one(), one(), one()];
                let (at, size) = (one() as usize % 3000, one() as usize % 300);
                // The bodies of the first ten streams are all as long as this, so that one frame does not contradict the other.
                let whole = 5000;
                let id = numbers[0] % 10 * 4;
                let one_way = if numbers[1] % 8 == 0 { numbers[0] % 8 * 4 + 2 } else { id };
                let last = raw.came(DATA).last().copied().unwrap_or(0);
                let more = match next(&mut random) % 24 {
                    // What ends a connection is seldom, or the rest would never be reached.
                    _ if next(&mut random).is_multiple_of(300) => {
                        world.served[0].iter_mut().for_each(|served| served.is_any_body = true);
                        frame(numbers[0], &numbers[1..], &BODY[..size])
                    }
                    0..6 => stream(one_way, (HEAD + at) as u64, &BODY[at..at + size], false),
                    6 => stream(one_way, (whole - size) as u64, &BODY[whole - size - HEAD..whole - HEAD], true),
                    7 => stream(one_way, 0, &(numbers[2] % 100_000).to_be_bytes(), false),
                    8 | 9 => want((10 + numbers[0] % 40) * 4, numbers[1] % 100_000),
                    10 if numbers[2] % 4 == 0 => frame(4, &[one_way, numbers[1], whole as u64], &[]),
                    11 => frame(5, &[id, numbers[1]], &[]),
                    12 => frame(0x10, &numbers[..1], &[]),
                    13 => frame(0x11, &[id, numbers[1]], &[]),
                    14 => frame(0x12 + numbers[0] % 2, &[numbers[1] & ((1 << 60) - 1)], &[]),
                    15 => [frame(0x14, &numbers[..1], &[]), frame(0x15, &[id, numbers[1]], &[]), frame(0x16, &[numbers[2] >> 2], &[])]
                        .concat(),
                    16 => {
                        ids += 1;
                        new_id(ids, ids - numbers[0] % 2)
                    }
                    17 => frame(0x19, &[1], &[]),
                    18 | 19 => frame(0x1a + numbers[0] % 2, &[], &[numbers[1] as u8; 8]),
                    20 | 21 => raw.ack(DATA),
                    22 => frame(2, &[last, numbers[1], 0, 0], &[]),
                    _ => vec![0; 30],
                };
                if frames.len() + more.len() > 1300 {
                    break;
                }
                frames.extend(more);
            }
            let from = if next(&mut random).is_multiple_of(6) { at(900 + next(&mut random) as usize % 3) } else { raw.from };
            let datagram = raw.seal(DATA, &frames);
            world.inject(from, &datagram);
            world.run(MS * (next(&mut random) % 30) as u32);
            check_forged(&world, (900..903).map(at));
            raw.hear(&mut world);
        }
        world.run(5 * MS);
        if world.served[0].is_some() {
            let weight = weigh(&mut world, 0);
            assert!(weight < 1 << 20, "{seed}: {weight}");
        }
    }
}

#[test]
fn any_frames_1() {
    any_frames(0..100);
}

#[test]
fn any_frames_2() {
    any_frames(100..200);
}

#[test]
fn any_frames_3() {
    any_frames(200..300);
}

#[test]
fn any_frames_4() {
    any_frames(300..400);
}
