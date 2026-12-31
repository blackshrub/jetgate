//! A client that keeps no rule by itself: a test says which frames it sends, in which packets and from where. Its keys are those of
//! rustls, so that a mistake in ours cannot hide.
#![allow(dead_code)]
use super::world::{MS, World};
use rustls::Side;
use rustls::quic::{ClientConnection, KeyChange, Keys, PacketKeySet, Secrets, Space, Version};
use std::collections::BTreeSet;
use std::net::SocketAddr;

pub const INITIAL: usize = 0;
pub const HANDSHAKE: usize = 1;
pub const DATA: usize = 2;
const TAG: usize = 16;
const SAMPLE: usize = 16;

pub const PING: &[u8] = &[1];

/// A frame of a type, some numbers and the rest as it is.
pub fn frame(kind: u64, numbers: &[u64], rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    [&[kind], numbers].concat().into_iter().for_each(|value| number(value, &mut out));
    out.extend_from_slice(rest);
    out
}

pub fn number(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend((value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend((value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((value | 3 << 62).to_be_bytes()),
    }
}

pub fn stream(id: u64, offset: u64, data: &[u8], fin: bool) -> Vec<u8> {
    frame(0x0e | u64::from(fin), &[id, offset, data.len() as u64], data)
}

pub fn crypto(offset: u64, data: &[u8]) -> Vec<u8> {
    frame(6, &[offset, data.len() as u64], data)
}

pub fn new_id(sequence: u64, retire_prior_to: u64) -> Vec<u8> {
    let id = (sequence | 1 << 32).to_be_bytes();
    frame(0x18, &[sequence, retire_prior_to], &[&[8], &id[..], &[sequence as u8; TAG]].concat())
}

/// What the server says, as far as a test wants to know it.
#[derive(Clone, Debug, PartialEq)]
pub enum Said {
    Ack(u64),
    Crypto(u64, Vec<u8>),
    Stream {
        id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    },
    Reset {
        id: u64,
        error: u64,
    },
    NewId {
        sequence: u64,
        id: Vec<u8>,
    },
    Retire(u64),
    Challenge([u8; 8]),
    Response([u8; 8]),
    Close(u64),
    Done,
    /// A stateless reset: the server knows nothing of the connection.
    Gone,
    Other(u64),
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn number(&mut self) -> u64 {
        let size = 1 << (self.0[0] >> 6);
        self.bytes(size).iter().enumerate().fold(0, |sum, (at, &byte)| sum << 8 | u64::from(if at == 0 { byte & 0x3f } else { byte }))
    }

    fn bytes(&mut self, size: usize) -> &'a [u8] {
        self.0.split_off(..size).unwrap()
    }

    fn sized(&mut self) -> Vec<u8> {
        let size = self.number() as usize;
        self.bytes(size).to_vec()
    }
}

fn read(payload: &[u8]) -> Vec<Said> {
    let (mut rest, mut all) = (Reader(payload), Vec::new());
    while !rest.0.is_empty() {
        let kind = rest.number();
        all.push(match kind {
            0 => continue,
            2 | 3 => {
                let largest = rest.number();
                rest.number();
                (0..2 * rest.number() + 1 + if kind == 3 { 3 } else { 0 }).for_each(|_| _ = rest.number());
                Said::Ack(largest)
            }
            4 => {
                let (id, error, _) = (rest.number(), rest.number(), rest.number());
                Said::Reset { id, error }
            }
            6 => Said::Crypto(rest.number(), rest.sized()),
            8..=15 => {
                let id = rest.number();
                let offset = if kind & 4 != 0 { rest.number() } else { 0 };
                let data = if kind & 2 != 0 { rest.sized() } else { std::mem::take(&mut rest.0).to_vec() };
                Said::Stream { id, offset, data, fin: kind & 1 != 0 }
            }
            0x18 => {
                let (sequence, _) = (rest.number(), rest.number());
                let id = rest.sized();
                rest.bytes(TAG);
                Said::NewId { sequence, id }
            }
            0x19 => Said::Retire(rest.number()),
            0x1a => Said::Challenge(rest.bytes(8).try_into().unwrap()),
            0x1b => Said::Response(rest.bytes(8).try_into().unwrap()),
            0x1c | 0x1d => {
                let error = rest.number();
                if kind == 0x1c {
                    rest.number();
                }
                rest.sized();
                Said::Close(error)
            }
            0x1e => Said::Done,
            1 => Said::Other(1),
            // With one number, or with two.
            0x10 | 0x12..=0x14 | 0x16 | 0x17 => {
                rest.number();
                Said::Other(kind)
            }
            5 | 0x11 | 0x15 => {
                rest.number();
                rest.number();
                Said::Other(kind)
            }
            _ => panic!("frame {kind:#x}"),
        });
    }
    all
}

/// The parameters of a usual client.
pub fn parameters(id: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in [(4, 1 << 20), (5, 1 << 18), (6, 1 << 18), (7, 1 << 18), (8, 100), (9, 100), (0xe, 4)] {
        let mut bytes = Vec::new();
        number(value, &mut bytes);
        out.extend(frame(name, &[bytes.len() as u64], &bytes));
    }
    out.extend(frame(0xf, &[id.len() as u64], id));
    out
}

pub struct Raw {
    tls: ClientConnection,
    keys: [Option<Keys>; 3],
    /// The packet keys after a change.
    changed: Option<PacketKeySet>,
    secrets: Option<Secrets>,
    phase: bool,
    pub from: SocketAddr,
    /// The id that the packets go to, and the client's own.
    pub to: Vec<u8>,
    pub id: Vec<u8>,
    pub token: Vec<u8>,
    /// The number of the next packet of each kind.
    pub numbers: [u64; 3],
    came: [BTreeSet<u64>; 3],
    /// The part of the handshake that has arrived without a hole, and where the client's own goes on.
    heard: [Vec<u8>; 3],
    read: [usize; 3],
    pub hello: Vec<u8>,
    /// The server may write to any id of the same length.
    pub is_any_id: bool,
    /// Everything that came during the handshake.
    pub said: Vec<Said>,
}

impl Raw {
    pub fn new(world: &World, from: SocketAddr) -> Self {
        let id = [&from.port().to_be_bytes()[..], b"client"].concat();
        Self::with(world, from, b"original".to_vec(), id.clone(), parameters(&id))
    }

    pub fn with(world: &World, from: SocketAddr, to: Vec<u8>, id: Vec<u8>, parameters: Vec<u8>) -> Self {
        let mut tls = ClientConnection::new(world.tls.clone(), Version::V1, "localhost".try_into().unwrap(), parameters).unwrap();
        let mut hello = Vec::new();
        assert!(tls.write_hs(&mut hello).is_none());
        let mut raw = Self {
            tls,
            keys: [None, None, None],
            changed: None,
            secrets: None,
            phase: false,
            from,
            to: Vec::new(),
            id,
            token: Vec::new(),
            numbers: [0; 3],
            came: Default::default(),
            heard: Default::default(),
            read: [0; 3],
            hello,
            is_any_id: false,
            said: Vec::new(),
        };
        raw.aim(to);
        raw
    }

    /// The first packets go to this id, which also gives them their keys.
    pub fn aim(&mut self, to: Vec<u8>) {
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        self.keys[INITIAL] = Some(Keys::initial(Version::V1, suite, suite.quic.unwrap(), &to, Side::Client));
        self.to = to;
    }

    /// The hello in as many datagrams as it needs.
    pub fn greeting(&mut self) -> Vec<Vec<u8>> {
        let hello = self.hello.clone();
        let pieces = hello.chunks(1000).enumerate().map(|(at, piece)| crypto(at as u64 * 1000, piece));
        pieces.map(|frames| self.seal_long(INITIAL, &frames, 1200)).collect()
    }

    /// The server wants to know whether the address is real.
    pub fn on_retry(&mut self, retry: &[u8]) {
        assert_eq!(retry[..5], [0xff, 0, 0, 0, 1]);
        let mut rest = Reader(&retry[5..retry.len() - TAG]);
        assert_eq!(rest.sized(), self.id);
        let to = rest.sized();
        self.token = rest.0.to_vec();
        self.aim(to);
    }

    pub fn seal(&mut self, space: usize, frames: &[u8]) -> Vec<u8> {
        self.seal_long(space, frames, 0)
    }

    /// A datagram with one packet, which gets PADDING up to this length.
    pub fn seal_long(&mut self, space: usize, frames: &[u8], size: usize) -> Vec<u8> {
        let serial = self.numbers[space];
        self.numbers[space] += 1;
        let mut out = Vec::new();
        let head = 1 + if space == DATA { self.to.len() } else { 4 + 2 + self.to.len() + self.id.len() + 2 };
        let token = if space == INITIAL { frame(self.token.len() as u64, &[], &self.token) } else { Vec::new() };
        let text = frames.len().max(4).max(size.saturating_sub(head + token.len() + 4 + TAG));
        if space == DATA {
            out.push(0x43 | u8::from(self.phase) << 2);
            out.extend(&self.to);
        } else {
            out.push(if space == INITIAL { 0xc3 } else { 0xe3 });
            out.extend([0, 0, 0, 1, self.to.len() as u8]);
            out.extend(&self.to);
            out.push(self.id.len() as u8);
            out.extend(&self.id);
            out.extend(token);
            out.extend(((4 + text + TAG) as u16 | 0x4000).to_be_bytes());
        }
        let at = out.len();
        out.extend((serial as u32).to_be_bytes());
        let start = out.len();
        out.extend(frames);
        out.resize(start + text, 0);
        let (head, payload) = out.split_at_mut(start);
        let keys = self.keys[space].as_ref().expect("no keys yet");
        let packet = self.changed.as_ref().filter(|_| space == DATA).map_or(&keys.local.packet, |changed| &changed.local);
        let tag = packet.encrypt_in_place(serial, head, payload).unwrap();
        out.extend(tag.as_ref());
        self.mask(space, &mut out, at, true);
        out
    }

    fn mask(&self, space: usize, packet: &mut [u8], at: usize, is_ours: bool) {
        let (head, sample) = packet.split_at_mut(at + 4);
        let (first, number) = head.split_at_mut(at);
        let keys = self.keys[space].as_ref().unwrap();
        if is_ours {
            keys.local.header.encrypt_in_place(&sample[..SAMPLE], &mut first[0], number).unwrap();
        } else {
            keys.remote.header.decrypt_in_place(&sample[..SAMPLE], &mut first[0], number).unwrap();
        }
    }

    pub fn change_keys(&mut self) {
        self.changed = Some(self.secrets.as_mut().unwrap().next_packet_keys());
        self.phase = !self.phase;
    }

    pub fn send(&mut self, world: &mut World, space: usize, frames: &[u8]) {
        let datagram = self.seal(space, frames);
        world.inject(self.from, &datagram);
    }

    /// A short packet with these frames, and as much time as the server needs for an answer.
    pub fn ask(&mut self, world: &mut World, frames: &[u8]) -> Vec<Said> {
        self.send(world, DATA, frames);
        world.run(2 * world.line.delay + MS);
        self.hear(world)
    }

    /// ACK for everything that has come.
    pub fn ack(&self, space: usize) -> Vec<u8> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &number in self.came[space].iter().rev() {
            match ranges.last_mut() {
                Some((low, _)) if *low == number + 1 => *low = number,
                _ => ranges.push((number, number)),
            }
        }
        let Some(&(low, high)) = ranges.first() else { return Vec::new() };
        let mut numbers = vec![high, 0, ranges.len() as u64 - 1, high - low];
        for pair in ranges.windows(2) {
            numbers.extend([pair[0].0 - pair[1].1 - 2, pair[1].1 - pair[1].0]);
        }
        frame(2, &numbers, &[])
    }

    /// The numbers of the packets that have come.
    pub fn came(&self, space: usize) -> &BTreeSet<u64> {
        &self.came[space]
    }

    /// Reads what has come to this address since the last time.
    pub fn hear(&mut self, world: &mut World) -> Vec<Said> {
        let (mine, others) = std::mem::take(&mut world.strangers).into_iter().partition(|(to, _)| *to == self.from);
        world.strangers = others;
        let mine: Vec<(SocketAddr, Vec<u8>)> = mine;
        mine.into_iter().flat_map(|(_, datagram)| self.open(datagram)).collect()
    }

    pub fn open(&mut self, mut datagram: Vec<u8>) -> Vec<Said> {
        let (mut all, mut start) = (Vec::new(), 0);
        while start < datagram.len() {
            let first = datagram[start];
            let mut rest = Reader(&datagram[start + 1..]);
            let (space, end) = if first & 0x80 == 0 {
                let to = rest.bytes(self.id.len());
                assert!(self.is_any_id || to == self.id);
                (DATA, None)
            } else {
                assert_eq!(rest.bytes(4), [0, 0, 0, 1]);
                let space = usize::from(first >> 4 & 3).min(HANDSHAKE);
                assert_eq!(rest.sized(), self.id);
                let theirs = rest.sized();
                if space == INITIAL {
                    rest.sized();
                }
                let size = rest.number() as usize;
                self.to = theirs;
                (space, Some(size))
            };
            let at = datagram.len() - rest.0.len();
            let end = end.map_or(datagram.len(), |size| at + size);
            let (packet, at) = (&mut datagram[start..end], at - start);
            start = end;
            // Those of the client's own old keys can come late.
            if self.keys[space].is_none() {
                continue;
            }
            let size = {
                let mut copy = packet.to_vec();
                self.mask(space, &mut copy, at, false);
                packet[0] = copy[0];
                let size = usize::from(packet[0] & 3) + 1;
                packet[at..at + size].copy_from_slice(&copy[at..at + size]);
                size
            };
            let short = packet[at..at + size].iter().fold(0, |sum, &byte| sum << 8 | u64::from(byte));
            let expected = self.came[space].last().map_or(0, |last| last + 1);
            let (window, half) = (1 << (8 * size), 1 << (8 * size - 1));
            let mut serial = expected & !(window - 1) | short;
            if serial + half <= expected {
                serial += window;
            } else if serial > expected + half && serial >= window {
                serial -= window;
            }
            let (head, payload) = packet.split_at_mut(at + size);
            let keys = self.keys[space].as_ref().unwrap();
            let is_changed = space == DATA && (head[0] & 4 != 0) == self.phase;
            let key = self.changed.as_ref().filter(|_| is_changed).map_or(&keys.remote.packet, |changed| &changed.remote);
            let is_short = space == DATA && head.len() + payload.len() <= 42;
            let Ok(text) = key.decrypt_in_place(serial, head, payload) else {
                assert!(is_short, "the server has other keys");
                all.push(Said::Gone);
                continue;
            };
            let said = read(text);
            assert!(self.came[space].insert(serial), "packet {serial} of space {space} came twice, now with {said:?}");
            said.iter().for_each(|said| self.learn(space, said));
            all.extend(said);
        }
        all
    }

    fn learn(&mut self, space: usize, said: &Said) {
        let Said::Crypto(offset, data) = said else { return };
        let (heard, offset) = (&mut self.heard[space], *offset as usize);
        assert!(offset <= heard.len(), "a hole in the handshake");
        if offset + data.len() > heard.len() {
            heard.extend_from_slice(&data[heard.len() - offset..]);
        }
        let kind = [Space::Initial, Space::Handshake, Space::ApplicationData][space];
        self.tls.read_hs_in_space(&self.heard[space][self.read[space]..], kind).unwrap();
        self.read[space] = self.heard[space].len();
        if space == INITIAL {
            let Some(KeyChange::Handshake { keys }) = self.tls.write_hs(&mut Vec::new()) else { return };
            self.keys[HANDSHAKE] = Some(keys);
        }
    }

    /// The last message of the client, once the one of the server is there.
    pub fn finished(&mut self) -> Option<Vec<u8>> {
        let mut finished = Vec::new();
        let Some(KeyChange::OneRtt { keys, next }) = self.tls.write_hs(&mut finished) else { return None };
        (self.keys[DATA], self.secrets) = (Some(keys), Some(next));
        Some(finished)
    }

    /// Up to the point where only the last message of the client is missing, and that one.
    pub fn greet(&mut self, world: &mut World) -> Vec<u8> {
        for datagram in self.greeting() {
            world.inject(self.from, &datagram);
        }
        for _ in 0..100 {
            world.run(world.line.delay * 2 + MS);
            self.hear(world);
            if let Some(finished) = self.finished() {
                return finished;
            }
            let ack = if self.keys[HANDSHAKE].is_some() { (HANDSHAKE, self.ack(HANDSHAKE)) } else { (INITIAL, self.ack(INITIAL)) };
            if !ack.1.is_empty() {
                self.send(world, ack.0, &ack.1);
            }
        }
        panic!("no handshake");
    }

    /// A whole handshake.
    pub fn connected(world: &mut World, from: SocketAddr) -> Self {
        let mut raw = Self::new(world, from);
        let finished = raw.greet(world);
        raw.send(world, HANDSHAKE, &[raw.ack(HANDSHAKE), crypto(0, &finished)].concat());
        world.run(2 * world.line.delay + MS);
        let said = raw.hear(world);
        assert!(said.contains(&Said::Done), "{said:?}");
        raw.said = said;
        let ack = raw.ack(DATA);
        raw.send(world, DATA, &ack);
        world.run(2 * world.line.delay + MS);
        raw
    }
}
