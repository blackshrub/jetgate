//! What the servers of a cluster tell each other about limits and purges: sealed, opened, and sent again until it is answered.
//!
//! It does no input or output: the key, random bytes, the time and the datagrams are handed in.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod message;
mod pending;
mod received;
mod window;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, MAX_TAG_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Prk, Salt};
pub use message::{EVERY_STORE, LONGEST_KEY, Message};
use message::{PLACES, take};
pub use pending::{Due, Pending};
pub use received::Received;
use std::hash::Hasher;
use window::Window;

/// No datagram is longer, so that none is cut into pieces on its way.
pub const LONGEST: usize = 1200;
/// So many senders are remembered. A server that starts again counts as a new one.
pub const MOST_SENDERS: usize = 64;

/// The text of the key file has at least so many bytes.
const SHORTEST_KEY: usize = 32;
/// So far may the time in a message be from the time here.
const APART_MS: u64 = 30_000;
const VERSION: u8 = 1;
/// Version, number and start of the sender, serial number.
const HEAD: usize = 1 + 4 + 16 + 8;
/// What a message has for itself beside the head, the time and the seal.
const ROOM: usize = LONGEST - HEAD - 8 - MAX_TAG_LEN;

/// Who sent a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sender {
    /// The number that this server gave to [`Cluster::new`].
    pub number: u32,
    /// Random, another one each time the server starts.
    pub start: [u8; 16],
}

/// This server among the others: it seals what goes out and opens what comes in.
pub struct Cluster {
    own: Sender,
    key: LessSafeKey,
    /// The serial number of the next datagram.
    serial: u64,
    /// The last number that [`Cluster::number`] gave out.
    number: u64,
    /// So many numbers [`Cluster::purge`] has given out.
    purges: u64,
    /// The random part of these numbers.
    above: u64,
    secret: Secret,
    /// The key of every sender comes out of this.
    root: Prk,
    senders: Vec<Known>,
    /// What was sent before this time may have been here already. It does not count for a sender that is not remembered.
    floor: u64,
}

/// What is remembered of a sender.
struct Known {
    sender: Sender,
    key: LessSafeKey,
    window: Window,
    /// The floor of the cluster when this sender was new.
    floor: u64,
    /// The latest time in its messages.
    newest: u64,
    /// When it was heard last, by the clock of this server.
    heard: u64,
}

impl Cluster {
    /// `key` is the text of the key file. `own` is a number that no other server has. `random` has to be new for each call: the same bytes
    /// twice would break the seal.
    pub fn new(key: &[u8], own: u32, random: [u8; 16], now_ms: u64) -> Result<Self, String> {
        // One of the files may end with a line end that another one lacks.
        let key = key.trim_ascii();
        if key.len() < SHORTEST_KEY {
            let length = key.len();
            return Err(format!(
                "The key of the cluster has {length} bytes and needs at least {SHORTEST_KEY}. `jetgate cluster-key` prints a new one."
            ));
        }
        let root = Salt::new(HKDF_SHA256, b"jetgate cluster").extract(key);
        let own = Sender { number: own, start: random };
        let secret = derive(&root, &[b"hash"]);
        let (parts, _) = secret.as_chunks::<8>();
        let first = u64::from_be_bytes(random.as_chunks::<8>().0[0]);
        Ok(Self {
            own,
            key: key_of(&root, &own),
            serial: 0,
            // Higher than the number of any purge: the lowest ones make room when too many wait, and a proof must not be among them.
            number: (1 << 63) | (first >> 2),
            purges: 0,
            above: (first >> 1) & !PLACES,
            secret: Secret([parts[0], parts[1]].map(u64::from_be_bytes)),
            root,
            senders: Vec::new(),
            floor: now_ms,
        })
    }

    /// For the threads that count: they need it with every request, and the cluster itself belongs to one thread.
    pub fn secret(&self) -> Secret {
        self.secret
    }

    /// For the cookies that say with which application a visitor stays: every server of the cluster has the same key and knows the visitors
    /// of the others.
    pub fn sticky(&self) -> StickyKey {
        StickyKey(derive(&self.root, &[b"sticky"]))
    }

    /// A number for a [`Message::Proof`]. Each start of a server counts from another random number, so that no answer is taken for the answer
    /// to someone else.
    pub fn number(&mut self) -> u64 {
        self.number = self.number.wrapping_add(1);
        self.number
    }

    /// A number for a [`Message::Purge`]. Its lower bits count the purges of this start one by one, so that the others notice which one is
    /// missing. The upper ones are random for the same reason as above.
    pub fn purge(&mut self) -> u64 {
        self.purges += 1;
        self.above | self.purges
    }

    /// So many purges have got a number.
    pub fn purges(&self) -> u64 {
        self.purges
    }

    /// The datagrams for the other servers, the same for each of them: one, several for a long list of keys, none for an empty one.
    ///
    /// What goes out again is sealed again. The others throw away what they have seen before and what is too old.
    pub fn seal(&mut self, message: &Message, now_ms: u64) -> Result<Vec<Vec<u8>>, String> {
        Ok(message.write()?.iter().map(|text| self.seal_one(text, now_ms)).collect())
    }

    fn seal_one(&mut self, text: &[u8], now_ms: u64) -> Vec<u8> {
        let mut datagram = Vec::with_capacity(HEAD + 8 + text.len() + MAX_TAG_LEN);
        datagram.push(VERSION);
        datagram.extend(self.own.number.to_be_bytes());
        datagram.extend(self.own.start);
        datagram.extend(self.serial.to_be_bytes());
        datagram.extend(now_ms.to_be_bytes());
        datagram.extend(text);
        let (head, text) = datagram.split_at_mut(HEAD);
        let seal = self.key.seal_in_place_separate_tag(nonce(self.serial), Aad::from(&*head), text).expect("it is short enough");
        datagram.extend(seal.as_ref());
        self.serial += 1;
        datagram
    }

    /// What another server says. Nothing comes out of what a stranger sent, what was changed, what was here before, and what is more than
    /// 30 seconds older or newer than `now_ms`.
    pub fn open(&mut self, datagram: &[u8], now_ms: u64) -> Option<(Sender, Message)> {
        let (head, sealed) = datagram.split_first_chunk::<HEAD>()?;
        let fields = &mut &head[..];
        let [version] = take::<1>(fields)?;
        let sender = Sender { number: take(fields).map(u32::from_be_bytes)?, start: take(fields)? };
        let serial = take(fields).map(u64::from_be_bytes)?;
        if version != VERSION || sender.number == self.own.number || datagram.len() > LONGEST {
            return None;
        }
        // The clock was put back. Without this nobody would be heard until it shows the old time again.
        if self.floor > now_ms + APART_MS + 1 {
            self.floor = now_ms;
            self.senders.iter_mut().for_each(|known| known.floor = known.floor.min(now_ms));
        }
        let mut new = None;
        let known = match self.senders.iter().position(|known| known.sender == sender) {
            Some(at) => &mut self.senders[at],
            None => new.insert(Known {
                sender,
                key: key_of(&self.root, &sender),
                window: Window::at(serial),
                floor: self.floor,
                newest: 0,
                heard: 0,
            }),
        };
        let mut text = sealed.to_vec();
        let text = &mut &*known.key.open_in_place(nonce(serial), Aad::from(head), &mut text).ok()?;
        let time = take(text).map(u64::from_be_bytes)?;
        if time.abs_diff(now_ms) > APART_MS || time < known.floor || !known.window.takes(serial) {
            return None;
        }
        let message = Message::read(text)?;
        known.newest = known.newest.max(time);
        known.heard = now_ms;
        if let Some(new) = new {
            self.remember(new);
        }
        Some((sender, message))
    }

    fn remember(&mut self, new: Known) {
        if self.senders.len() == MOST_SENDERS
            && let Some(at) = (0..MOST_SENDERS).min_by_key(|&at| self.senders[at].heard)
        {
            // Its window is gone, so what it has said until now must not count again.
            let silent = self.senders.swap_remove(at);
            self.floor = self.floor.max(silent.newest + 1);
        }
        self.senders.push(new);
    }
}

/// Makes a number out of what a limit counts by. It is the same on every server of the cluster and tells nothing to anybody else.
#[derive(Clone, Copy)]
pub struct Secret([u64; 2]);

impl Secret {
    /// SipHash-2-4. Servers with different versions of jetgate have to agree, and the standard library fixes the method only under this
    /// old name.
    #[allow(deprecated)]
    pub fn hash_of(&self, key: &[u8]) -> u64 {
        let mut hasher = std::hash::SipHasher::new_with_keys(self.0[0], self.0[1]);
        hasher.write(key);
        hasher.finish()
    }
}

/// A key for the cookies of sticky sessions. It has no `Debug`, so that it does not get into a log.
pub struct StickyKey([u8; 32]);

impl StickyKey {
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn key_of(root: &Prk, sender: &Sender) -> LessSafeKey {
    let key = derive(root, &[b"message", &sender.number.to_be_bytes(), &sender.start]);
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).expect("the key is as long as the cipher wants it"))
}

/// A secret for this purpose alone.
fn derive(root: &Prk, purpose: &[&[u8]]) -> [u8; 32] {
    let mut secret = [0; 32];
    root.expand(purpose, HKDF_SHA256).and_then(|made| made.fill(&mut secret)).expect("SHA-256 has 32 bytes");
    secret
}

/// None comes twice under one key: a start has a key of its own, and a serial number is used once.
fn nonce(serial: u64) -> Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&serial.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"a key that is long enough for every test";
    const NOW: u64 = 1_800_000_000_000;

    // The caller hands it to a thread.
    const _: () = {
        const fn may_travel<T: Send>() {}
        may_travel::<Cluster>()
    };

    /// SplitMix64: the same numbers in every run.
    pub(crate) struct Random(pub(crate) u64);

    impl Random {
        pub(crate) fn number(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            mixed ^ (mixed >> 31)
        }

        pub(crate) fn bytes(&mut self, most: usize) -> Vec<u8> {
            let length = self.number() as usize % (most + 1);
            (0..length).map(|_| self.number() as u8).collect()
        }
    }

    fn server(own: u32) -> Cluster {
        Cluster::new(KEY, own, [own as u8; 16], NOW).unwrap()
    }

    fn say(server: &mut Cluster, number: u64, now_ms: u64) -> Vec<u8> {
        server.seal(&Message::Heard { number }, now_ms).unwrap().remove(0)
    }

    #[test]
    fn every_kind_arrives_in_at_most_1200_bytes() {
        let (mut one, mut two) = (server(1), server(2));
        assert_ne!(one.number(), two.number());
        for message in [
            Message::Used { counter: 5, keys: (0..94).map(|key| (key, 3)).collect() },
            Message::Proof { number: one.number(), answer: "token.thumb".repeat(10) },
            Message::Purge { number: one.number(), store: 7, key: vec![b'/'; LONGEST_KEY], is_beginning: true },
            Message::Heard { number: 2 },
            Message::Alive { since_ms: NOW },
            Message::Bye,
        ] {
            let datagrams = one.seal(&message, NOW).unwrap();
            assert_eq!(datagrams.len(), 1);
            assert!(datagrams[0].len() <= LONGEST);
            assert_eq!(one.open(&datagrams[0], NOW), None, "a server does not listen to itself");
            assert_eq!(two.open(&datagrams[0], NOW + 20), Some((one.own, message)));
        }
    }

    #[test]
    fn a_single_changed_bit_is_enough_to_throw_it_away() {
        let (mut one, mut two) = (server(1), server(2));
        // First from a sender that is not known yet, then from one that is.
        for known in 0..2 {
            let datagram = say(&mut one, 7, NOW);
            for at in 0..datagram.len() {
                for bit in 0..8 {
                    let mut changed = datagram.clone();
                    changed[at] ^= 1 << bit;
                    assert_eq!(two.open(&changed, NOW), None, "bit {bit} of byte {at}");
                }
                assert_eq!(two.open(&datagram[..at], NOW), None, "only {at} bytes");
            }
            assert_eq!(two.senders.len(), known);
            assert!(two.open(&datagram, NOW).is_some());
        }
    }

    #[test]
    fn each_one_counts_once_in_whatever_order_they_arrive() {
        let (mut one, mut two) = (server(1), server(2));
        let sent: Vec<_> = (0..1100).map(|number| say(&mut one, number, NOW)).collect();
        // The last 1,024 up to 1,099 begin with 76.
        let order = [(5, true), (1099, true), (76, true), (75, false), (600, true), (5, false), (600, false), (1098, true), (1099, false)];
        for (number, counts) in order {
            let expected = counts.then_some(Message::Heard { number: number as u64 });
            assert_eq!(two.open(&sent[number], NOW).map(|(_, message)| message), expected, "number {number}");
        }
    }

    #[test]
    fn what_is_more_than_30_seconds_away_is_thrown_away() {
        let mut one = server(1);
        let mut two = Cluster::new(KEY, 2, [2; 16], NOW - 100_000).unwrap();
        for (sent, counts) in [(NOW - 30_001, false), (NOW - 30_000, true), (NOW + 30_000, true), (NOW + 30_001, false)] {
            assert_eq!(two.open(&say(&mut one, 1, sent), NOW).is_some(), counts, "{sent}");
        }
    }

    #[test]
    fn only_a_server_with_the_same_key_understands() {
        let datagram = say(&mut server(1), 1, NOW);
        let with = |key: &[u8]| Cluster::new(key, 2, [2; 16], NOW);
        assert_eq!(with(b"another key that is long enough, too").unwrap().open(&datagram, NOW), None);
        assert!(with(&[KEY, b"\r\n"].concat()).unwrap().open(&datagram, NOW).is_some());
        assert_eq!(
            with(&[&[b'x'; 31][..], b"\n"].concat()).err().unwrap(),
            "The key of the cluster has 31 bytes and needs at least 32. `jetgate cluster-key` prints a new one."
        );
    }

    #[test]
    fn a_server_that_starts_again_is_heard_at_once() {
        let mut here = server(2);
        let before = say(&mut server(1), 1, NOW);
        let after = say(&mut Cluster::new(KEY, 1, [9; 16], NOW).unwrap(), 1, NOW);
        // The same words at the same time with the same serial number, but under another key.
        assert_ne!(before[HEAD..], after[HEAD..]);
        for counts in [true, false] {
            assert_eq!(here.open(&before, NOW).is_some(), counts);
            assert_eq!(here.open(&after, NOW).is_some(), counts);
        }
    }

    #[test]
    fn what_was_here_before_a_restart_does_not_count_again() {
        let mut one = server(1);
        let recorded = say(&mut one, 1, NOW);
        assert!(server(2).open(&recorded, NOW + 1).is_some());
        let mut again = Cluster::new(KEY, 2, [9; 16], NOW + 2).unwrap();
        assert_eq!(again.open(&recorded, NOW + 3), None);
        assert!(again.open(&say(&mut one, 2, NOW + 3), NOW + 4).is_some());
        assert_eq!(again.open(&recorded, NOW + 5), None, "also not once the sender is known again");
    }

    #[test]
    fn a_clock_that_is_put_back_makes_nobody_deaf() {
        const HOUR: u64 = 3_600_000;
        let (mut one, mut three) = (server(1), server(3));
        let mut two = Cluster::new(KEY, 2, [2; 16], NOW + HOUR).unwrap();
        assert!(two.open(&say(&mut one, 1, NOW + HOUR), NOW + HOUR).is_some());
        assert_eq!(two.open(&say(&mut three, 1, NOW - 1), NOW), None);
        assert!(two.open(&say(&mut one, 2, NOW + 1), NOW + 2).is_some());
        assert!(two.open(&say(&mut three, 2, NOW + 1), NOW + 2).is_some());
    }

    #[test]
    fn the_longest_silent_of_65_senders_leaves_and_nothing_counts_twice() {
        let mut here = server(1000);
        let mut others: Vec<_> = (0..65).map(server).collect();
        let sent: Vec<_> = others.iter_mut().map(|other| say(other, 1, NOW)).collect();
        for (at, datagram) in (0..).zip(&sent) {
            assert!(here.open(datagram, NOW + at).is_some());
        }
        assert_eq!(here.senders.len(), MOST_SENDERS);
        assert!(here.senders.iter().all(|known| known.sender != others[0].own));
        for datagram in &sent {
            assert_eq!(here.open(datagram, NOW + 100), None);
        }
        assert!(here.open(&say(&mut others[0], 2, NOW + 100), NOW + 100).is_some());
        assert_eq!(here.senders.len(), MOST_SENDERS);
    }

    #[test]
    fn random_bytes_are_never_a_message() {
        let (mut here, mut random) = (server(1), Random(1));
        for round in 0..100_000 {
            let mut datagram = random.bytes(LONGEST + 1);
            if round % 2 == 1
                && let Some(version) = datagram.first_mut()
            {
                *version = VERSION;
            }
            assert_eq!(here.open(&datagram, NOW), None);
        }
        assert!(here.senders.is_empty());
    }

    #[test]
    fn the_hash_of_a_key_is_the_same_on_every_server() {
        let hash = server(1).secret().hash_of(b"192.0.2.7");
        assert_eq!(server(2).secret().hash_of(b"192.0.2.7"), hash);
        assert_ne!(server(2).secret().hash_of(b"192.0.2.8"), hash);
        let other = Cluster::new(b"another key that is long enough, too", 1, [1; 16], NOW).unwrap();
        assert_ne!(other.secret().hash_of(b"192.0.2.7"), hash);
        // The example in the paper on SipHash.
        let secret = Secret([0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908]);
        assert_eq!(secret.hash_of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn each_purpose_has_a_secret_of_its_own() {
        let other: &[u8] = b"another key that is long enough for this test";
        let [one, same, other] = [(KEY, 1), (KEY, 2), (other, 1)].map(|(key, own)| Cluster::new(key, own, [0; 16], NOW).unwrap());
        let sticky = *one.sticky().bytes();
        assert_eq!(sticky, *same.sticky().bytes());
        assert_ne!(sticky, *other.sticky().bytes());
        let hash = one.secret().0.map(u64::to_be_bytes).concat();
        assert_ne!(sticky[..16], hash[..]);
    }

    #[test]
    fn purges_are_counted_one_by_one() {
        let mut cluster = Cluster::new(&[b'k'; 32], 1, [0xff; 16], 0).unwrap();
        let (first, second) = (cluster.purge(), cluster.purge());
        assert_eq!(([first, second].map(message::place_of), cluster.purges()), ([1, 2], 2));
        assert!(second > 1 << 60 && second < cluster.number() && cluster.number() < cluster.number());
    }
}
