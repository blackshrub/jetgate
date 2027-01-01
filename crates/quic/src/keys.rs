//! The protection of packets, RFC 9001 sections 5 and 6.
use crate::{
    error::Error,
    packet::{self, Kind, Protected},
};
use aws_lc_rs::{
    aead::{
        AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
        quic::{CHACHA20, HeaderProtectionKey},
    },
    cipher::{AES_128, AES_256, StreamingEncryptingKey, UnboundCipherKey},
};
use handshake::{Hash, Secret, Suite};
use std::ops::Range;
use zeroize::Zeroizing;

/// What sealing adds to a packet.
pub const TAG: usize = 16;
/// The sample from which the mask for a head comes.
const SAMPLE: usize = 16;
/// As many heads as get their masks at once.
pub const HEADS: usize = 32;
const SALT: [u8; 20] = *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";

pub type Mask = [u8; 5];

/// For the text of packets in one direction.
struct PacketKey {
    key: LessSafeKey,
    iv: [u8; 12],
}

impl PacketKey {
    fn new(suite: Suite, secret: &Secret) -> Self {
        let kind = match suite {
            Suite::Aes128 => &AES_128_GCM,
            Suite::Aes256 => &AES_256_GCM,
            Suite::Chacha20 => &CHACHA20_POLY1305,
        };
        let (expander, mut key, mut iv) = (secret.expander(), Zeroizing::new([0; 32]), [0; 12]);
        let key = &mut key[..suite.key_size()];
        expander.fill("quic key", b"", key);
        expander.fill("quic iv", b"", &mut iv);
        Self { key: LessSafeKey::new(UnboundKey::new(kind, key).expect("the key has the length of its cipher")), iv }
    }

    fn nonce(&self, number: u64) -> Nonce {
        let mut nonce = self.iv;
        nonce[4..].iter_mut().zip(number.to_be_bytes()).for_each(|(byte, other)| *byte ^= other);
        Nonce::assume_unique_for_key(nonce)
    }

    /// The packet has its whole head and room for the tag at its end.
    fn seal(&self, number: u64, packet: &mut [u8], text: usize) -> Result<(), Error> {
        let (head, body) = packet.split_at_mut_checked(text).ok_or(Error::Internal)?;
        let (body, room) = body.split_last_chunk_mut::<TAG>().ok_or(Error::Internal)?;
        let tag = self.key.seal_in_place_separate_tag(self.nonce(number), Aad::from(&*head), body).map_err(|_| Error::Internal)?;
        room.copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// Whether the packet is real. Then its text stands where it was sealed.
    fn open(&self, number: u64, head: &[u8], body: &mut [u8]) -> bool {
        self.key.open_in_place(self.nonce(number), Aad::from(head), body).is_ok()
    }
}

/// For the heads of packets in one direction. It stays the same when the other keys change.
enum HeadKey {
    Aes(Box<StreamingEncryptingKey>),
    Chacha(HeaderProtectionKey),
}

impl HeadKey {
    fn new(suite: Suite, secret: &Secret) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        let key = &mut key[..suite.key_size()];
        secret.expander().fill("quic hp", b"", key);
        let aes = |kind| {
            let key = UnboundCipherKey::new(kind, key).and_then(StreamingEncryptingKey::ecb_pkcs7);
            Self::Aes(Box::new(key.expect("the key has the length of its cipher")))
        };
        match suite {
            Suite::Aes128 => aes(&AES_128),
            Suite::Aes256 => aes(&AES_256),
            Suite::Chacha20 => Self::Chacha(HeaderProtectionKey::new(&CHACHA20, key).expect("the key has the length of its cipher")),
        }
    }

    /// With AES, all masks come out of one call, and the processor works on several blocks at the same time.
    fn masks(&mut self, samples: &[[u8; SAMPLE]], masks: &mut [Mask; HEADS]) -> Result<(), Error> {
        let samples = samples.get(..samples.len().min(HEADS)).unwrap_or_default();
        match self {
            Self::Aes(key) => {
                let mut blocks = [[0; SAMPLE]; HEADS];
                let out = &mut blocks.as_flattened_mut()[..samples.as_flattened().len()];
                key.less_safe_update(samples.as_flattened(), out).map_err(|_| Error::Internal)?;
                for (mask, block) in masks.iter_mut().zip(&blocks[..samples.len()]) {
                    mask.copy_from_slice(&block[..5]);
                }
            }
            Self::Chacha(key) => {
                for (mask, sample) in masks.iter_mut().zip(samples) {
                    *mask = key.new_mask(sample).map_err(|_| Error::Internal)?;
                }
            }
        }
        Ok(())
    }

    fn mask(&mut self, sample: &[u8; SAMPLE]) -> Result<Mask, Error> {
        let mut masks = [Mask::default(); HEADS];
        self.masks(std::slice::from_ref(sample), &mut masks)?;
        Ok(masks[0])
    }
}

/// The bits of the first byte that the mask covers: those of a short head are one more.
fn covered(first: u8) -> u8 {
    if first & 0x80 == 0 { 0x1f } else { 0x0f }
}

/// A packet in a buffer that is written and waits for its protection.
#[derive(Clone, Debug)]
pub struct Written {
    pub packet: Range<usize>,
    /// Where its number starts.
    pub at: usize,
    /// How many bytes the number has here.
    pub size: usize,
    pub number: u64,
}

/// What came out of a packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    pub number: u64,
    /// Where the frames stand in the datagram.
    pub text: Range<usize>,
}

/// Lifts the mask from the head and gives the number of the packet with the place where its text starts.
fn uncover(
    head: &mut HeadKey,
    datagram: &mut [u8],
    start: usize,
    packet: &Protected,
    expected: u64,
) -> Result<Option<(u64, usize)>, Error> {
    let sample = packet.sample().and_then(|sample| datagram.get(sample)?.first_chunk().copied());
    let Some(sample) = sample else { return Ok(None) };
    let mask = head.mask(&sample)?;
    datagram[start] ^= mask[0] & covered(datagram[start]);
    let size = packet::number_size(datagram[start]);
    let shortened = &mut datagram[packet.number..packet.number + size];
    shortened.iter_mut().zip(&mask[1..]).for_each(|(byte, mask)| *byte ^= mask);
    Ok(Some((packet::restore(shortened, expected), packet.number + size)))
}

/// Seals packets in their buffer, and then covers their heads, many at once.
fn protect(key: &PacketKey, head: &mut HeadKey, buffer: &mut [u8], packets: &[Written]) -> Result<(), Error> {
    for some in packets.chunks(HEADS) {
        let (mut samples, mut masks) = ([[0; SAMPLE]; HEADS], [Mask::default(); HEADS]);
        for (one, sample) in some.iter().zip(&mut samples) {
            let packet = buffer.get_mut(one.packet.clone()).ok_or(Error::Internal)?;
            let at = one.at - one.packet.start;
            key.seal(one.number, packet, at + one.size)?;
            *sample = packet.get(at + 4..).and_then(|rest| rest.first_chunk().copied()).ok_or(Error::Internal)?;
        }
        head.masks(&samples[..some.len()], &mut masks)?;
        for (one, mask) in some.iter().zip(&masks) {
            buffer[one.packet.start] ^= mask[0] & covered(buffer[one.packet.start]);
            buffer[one.at..one.at + one.size].iter_mut().zip(&mask[1..]).for_each(|(byte, mask)| *byte ^= mask);
        }
    }
    Ok(())
}

/// The two highest bits of what the mask covers have to be zero, RFC 9000 section 17.2. Nobody can say so before the packet is open.
fn checked(first: u8, opened: Opened) -> Result<Option<Opened>, Error> {
    if packet::has_reserved_bits(first) { Err(Error::ProtocolViolation) } else { Ok(Some(opened)) }
}

/// For the packets of the handshake, whose keys never change.
pub struct Keys {
    ours: (PacketKey, HeadKey),
    theirs: (PacketKey, HeadKey),
}

impl Keys {
    pub fn new(keys: &handshake::Keys) -> Self {
        let side = |secret| (PacketKey::new(keys.suite, secret), HeadKey::new(keys.suite, secret));
        Self { ours: side(&keys.ours), theirs: side(&keys.theirs) }
    }

    /// Those that everybody can make who sees the first packet of a client, from the id that it has chosen for us.
    pub fn initial(id: &[u8]) -> Self {
        let expander = Secret::extract(Hash::Sha256, &SALT, id).expander();
        let (ours, theirs) = (expander.secret("server in", b""), expander.secret("client in", b""));
        Self::new(&handshake::Keys { suite: Suite::Aes128, ours, theirs })
    }

    pub fn protect(&mut self, buffer: &mut [u8], packets: &[Written]) -> Result<(), Error> {
        protect(&self.ours.0, &mut self.ours.1, buffer, packets)
    }

    /// None: it is not from this client, and is dropped without a word. `expected` is the number after the highest one so far.
    pub fn open(&mut self, datagram: &mut [u8], start: usize, packet: &Protected, expected: u64) -> Result<Option<Opened>, Error> {
        let Some((number, text)) = uncover(&mut self.theirs.1, datagram, start, packet, expected)? else { return Ok(None) };
        let (head, body) = datagram[start..packet.end].split_at_mut(text - start);
        if !self.theirs.0.open(number, head, body) {
            return Ok(None);
        }
        checked(datagram[start], Opened { number, text: text..packet.end - TAG })
    }
}

/// For all packets after the handshake. Either side can change these keys, and shows it with a bit in the head: RFC 9001 section 6.
pub struct Changing {
    suite: Suite,
    ours: PacketKey,
    our_head: HeadKey,
    their_head: HeadKey,
    /// Those of the client that are gone, for packets that come late.
    before: Option<PacketKey>,
    theirs: PacketKey,
    /// Made in advance, so that a change takes no longer than any other packet and nobody can see it from outside.
    next: PacketKey,
    /// Those from which the keys after the present ones of ours and after `next` come.
    secrets: [Secret; 2],
    phase: bool,
    /// The lowest number that has come with the present keys.
    first: u64,
    /// Packets sealed with the present key.
    sealed: u64,
    /// The first of our numbers with the present key, once there is one.
    our_first: Option<u64>,
    /// The client has one of these packets, so it knows the present keys.
    is_known: bool,
    /// Nobody has changed the keys yet.
    are_first: bool,
    /// Packets that no key has opened.
    failed: u64,
}

fn following(secret: &Secret) -> Secret {
    secret.expand("quic ku", b"")
}

impl Changing {
    pub fn new(keys: &handshake::Keys) -> Self {
        let handshake::Keys { suite, ours, theirs } = keys;
        let after = following(theirs);
        Self {
            suite: *suite,
            ours: PacketKey::new(*suite, ours),
            our_head: HeadKey::new(*suite, ours),
            their_head: HeadKey::new(*suite, theirs),
            before: None,
            theirs: PacketKey::new(*suite, theirs),
            next: PacketKey::new(*suite, &after),
            secrets: [following(ours), following(&after)],
            phase: false,
            first: u64::MAX,
            sealed: 0,
            our_first: None,
            is_known: false,
            are_first: true,
            failed: 0,
        }
    }

    /// The bit for the heads of our packets.
    pub fn phase(&self) -> bool {
        self.phase
    }

    /// All of these packets have the bit of `phase`.
    pub fn protect(&mut self, buffer: &mut [u8], packets: &[Written]) -> Result<(), Error> {
        // From here on others could tell sealed packets from random bytes: RFC 9001 section 6.6. We change long before.
        if self.suite != Suite::Chacha20 && self.sealed + packets.len() as u64 > 1 << 23 {
            return Err(Error::AeadLimitReached);
        }
        self.sealed += packets.len() as u64;
        self.our_first = self.our_first.or(packets.first().map(|packet| packet.number));
        protect(&self.ours, &mut self.our_head, buffer, packets)
    }

    /// The same as `Keys::open`.
    pub fn open(&mut self, datagram: &mut [u8], start: usize, packet: &Protected, expected: u64) -> Result<Option<Opened>, Error> {
        debug_assert!(packet.kind == Kind::Short);
        let Some((number, text)) = uncover(&mut self.their_head, datagram, start, packet, expected)? else { return Ok(None) };
        let is_other = packet::key_phase(datagram[start]) != self.phase;
        let (head, body) = datagram[start..packet.end].split_at_mut(text - start);
        // If nothing has come with the first keys, it was lost or is still on its way: there are none before them.
        let is_change = is_other && (number > self.first || self.are_first && self.first == u64::MAX);
        let key = match (is_other, is_change) {
            (false, _) => Some(&self.theirs),
            (_, true) => Some(&self.next),
            _ => self.before.as_ref(),
        };
        let Some(key) = key else { return Ok(None) };
        if !key.open(number, head, body) {
            self.failed += 1;
            // Whoever may try more often than this could forge a packet one day: RFC 9001 section 6.6.
            let most = if self.suite == Suite::Chacha20 { 1 << 36 } else { 1 << 52 };
            return if self.failed > most { Err(Error::AeadLimitReached) } else { Ok(None) };
        }
        if is_change {
            // The client may only go on once it has heard from us with the present keys. Otherwise each packet could cost us new ones.
            // The first change may come earlier: some clients change their keys after ten packets, and we may not have sent one by then.
            if self.our_first.is_none() && !self.are_first {
                return Err(Error::KeyUpdate);
            }
            self.change();
        }
        if !is_other || is_change {
            self.first = self.first.min(number);
        }
        checked(datagram[start], Opened { number, text: text..packet.end - TAG })
    }

    /// The client has our packet with this number.
    pub fn acknowledged(&mut self, number: u64) {
        self.is_known |= self.our_first.is_some_and(|first| number >= first);
    }

    /// Whether it is time for new keys, and the client is ready for them. Then `update` comes before the next packets are written.
    pub fn is_worn(&self) -> bool {
        self.suite != Suite::Chacha20 && self.sealed >= 1 << 22 && self.is_known
    }

    pub fn update(&mut self) {
        self.change();
    }

    /// Three probe timeouts after a change, nothing that was sent before it is on its way any more.
    pub fn forget(&mut self) {
        self.before = None;
    }

    #[cfg(test)]
    pub fn has_before(&self) -> bool {
        self.before.is_some()
    }

    fn change(&mut self) {
        let [ours, after] = &mut self.secrets;
        self.ours = PacketKey::new(self.suite, ours);
        let next = std::mem::replace(&mut self.next, PacketKey::new(self.suite, after));
        self.before = Some(std::mem::replace(&mut self.theirs, next));
        (*ours, *after) = (following(ours), following(after));
        self.phase = !self.phase;
        (self.first, self.sealed, self.our_first, self.is_known, self.are_first) = (u64::MAX, 0, None, false, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{ConnectionId, Head};

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2).map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap()).collect()
    }

    fn example(name: &str) -> Vec<u8> {
        let all = include_str!("../tests/rfc9001.txt");
        bytes(all.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).unwrap())
    }

    fn protected(datagram: &[u8], own: usize) -> Protected {
        let Some(Head::Protected(packet)) = packet::read(datagram, 0, own) else { panic!("no packet") };
        packet
    }

    /// RFC 9001 appendix A.
    #[test]
    fn the_first_packets_are_those_of_the_example() {
        let mut keys = Keys::initial(&bytes("8394c8f03e515708"));
        let mut datagram = example("client");
        let packet = protected(&datagram, 0);
        let opened = keys.open(&mut datagram, 0, &packet, 0).unwrap().unwrap();
        let crypto = example("client crypto");
        assert_eq!((opened.number, &datagram[opened.text.clone()][..crypto.len()]), (2, &crypto[..]));
        assert!(datagram[opened.text][crypto.len()..].iter().all(|byte| *byte == 0));

        let mut out = Vec::new();
        let ours = ConnectionId::new(&bytes("f067a5502a4262b5")).unwrap();
        let at = packet::write_initial(&ConnectionId::default(), &ours, 1, 2, &mut out);
        out.extend_from_slice(&example("server payload"));
        packet::fill_length(at, TAG, &mut out);
        out.resize(out.len() + TAG, 0);
        let written = Written { packet: 0..out.len(), at, size: 2, number: 1 };
        keys.protect(&mut out, &[written]).unwrap();
        assert_eq!(out, example("server"));
    }

    /// RFC 9001 appendix A.5.
    #[test]
    fn chacha_is_that_of_the_example() {
        let secret = Secret::new(Hash::Sha256, &bytes("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")).unwrap();
        assert_eq!(following(&secret).bytes(), bytes("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"));
        let mut keys = Changing::new(&handshake::Keys { suite: Suite::Chacha20, ours: secret.clone(), theirs: secret });
        let mut out = Vec::new();
        let at = packet::write_short(&ConnectionId::default(), false, false, 654360564, 3, &mut out);
        out.push(1);
        out.resize(out.len() + TAG, 0);
        let written = Written { packet: 0..out.len(), at, size: 3, number: 654360564 };
        keys.protect(&mut out, &[written]).unwrap();
        assert_eq!(out, bytes("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
        let packet = protected(&out, 0);
        assert_eq!(keys.open(&mut out, 0, &packet, 654360000).unwrap(), Some(Opened { number: 654360564, text: 4..5 }));
        assert_eq!(out[4], 1);
    }

    /// Two ends with the same secrets, as client and server have them.
    fn pair(suite: Suite) -> [Changing; 2] {
        let secret = |byte| Secret::new(suite.hash(), &vec![byte; suite.hash().size()]).unwrap();
        [(1, 2), (2, 1)].map(|(ours, theirs)| Changing::new(&handshake::Keys { suite, ours: secret(ours), theirs: secret(theirs) }))
    }

    fn write(keys: &mut Changing, numbers: Range<u64>) -> Vec<Vec<u8>> {
        let (mut buffer, mut packets) = (Vec::new(), Vec::new());
        for number in numbers {
            let start = buffer.len();
            let at = packet::write_short(&ConnectionId::new(&[7; 8]).unwrap(), false, keys.phase(), number, 2, &mut buffer);
            buffer.extend_from_slice(&number.to_be_bytes());
            buffer.resize(buffer.len() + number as usize % 5 + TAG, 0);
            packets.push(Written { packet: start..buffer.len(), at, size: 2, number });
        }
        keys.protect(&mut buffer, &packets).unwrap();
        packets.into_iter().map(|one| buffer[one.packet].to_vec()).collect()
    }

    fn open(keys: &mut Changing, datagram: &[u8], expected: u64) -> Result<Option<u64>, Error> {
        let mut datagram = datagram.to_vec();
        let packet = protected(&datagram, 8);
        let Some(opened) = keys.open(&mut datagram, 0, &packet, expected)? else { return Ok(None) };
        assert_eq!(datagram[opened.text][..8], opened.number.to_be_bytes());
        Ok(Some(opened.number))
    }

    #[test]
    fn many_heads_at_once_are_the_same_as_one_by_one() {
        for suite in [Suite::Aes128, Suite::Aes256, Suite::Chacha20] {
            let [mut client, mut server] = pair(suite);
            let all = write(&mut client, 0..77);
            let [mut client, _] = pair(suite);
            let each: Vec<_> = (0..77).flat_map(|number| write(&mut client, number..number + 1)).collect();
            assert_eq!(all, each);
            for (number, datagram) in all.iter().enumerate() {
                assert_eq!(open(&mut server, datagram, number as u64), Ok(Some(number as u64)));
            }
        }
    }

    #[test]
    fn a_changed_packet_is_dropped() {
        let [mut client, mut server] = pair(Suite::Aes128);
        let datagram = write(&mut client, 5..6).remove(0);
        for at in (0..datagram.len()).filter(|at| !(1..9).contains(at)) {
            for bit in (0..8).filter(|bit| at > 0 || *bit < 6) {
                let mut other = datagram.clone();
                other[at] ^= 1 << bit;
                assert_eq!(open(&mut server, &other, 5), Ok(None), "{at} {bit}");
            }
        }
        assert_eq!(open(&mut server, &datagram, 5), Ok(Some(5)));
    }

    #[test]
    fn both_sides_change_their_keys() {
        let [mut client, mut server] = pair(Suite::Aes256);
        let late = write(&mut client, 0..3);
        assert_eq!(open(&mut server, &late[0], 0), Ok(Some(0)));
        let answer = write(&mut server, 0..1);
        assert_eq!(open(&mut client, &answer[0], 0), Ok(Some(0)));
        client.update();
        let new = write(&mut client, 3..5);
        assert_eq!(open(&mut server, &new[0], 1), Ok(Some(3)));
        assert!(server.phase() && server.has_before());
        // What was sent before the change comes after it.
        assert_eq!(open(&mut server, &late[2], 4), Ok(Some(2)));
        server.forget();
        assert_eq!(open(&mut server, &late[1], 4), Ok(None));
        // The answer has the new keys, and the client knows them already.
        let answer = write(&mut server, 1..2);
        assert_eq!(open(&mut client, &answer[0], 1), Ok(Some(1)));
        server.acknowledged(0);
        assert!(!server.is_known);
        server.acknowledged(1);
        assert!(server.is_known);
        server.update();
        let answer = write(&mut server, 2..3);
        assert_eq!(open(&mut client, &answer[0], 2), Ok(Some(2)));
        assert!(!client.phase());
    }

    /// Some clients do so after ten packets, and all of these can come before we have sent one.
    #[test]
    fn a_client_changes_its_keys_before_it_hears_from_us() {
        let [mut client, mut server] = pair(Suite::Aes128);
        let first = write(&mut client, 0..10);
        client.update();
        let new = write(&mut client, 10..12);
        for (number, datagram) in first.iter().chain(&new).enumerate() {
            assert_eq!(open(&mut server, datagram, number as u64), Ok(Some(number as u64)));
        }
        client.update();
        assert_eq!(open(&mut server, &write(&mut client, 12..13)[0], 12), Err(Error::KeyUpdate));
        // The same if all packets with the first keys are lost.
        let [_, mut server] = pair(Suite::Aes128);
        assert_eq!(open(&mut server, &new[1], 0), Ok(Some(11)));
        assert_eq!(open(&mut server, &first[9], 12), Ok(Some(9)));
        let answer = write(&mut server, 0..1);
        let [mut client, _] = pair(Suite::Aes128);
        client.update();
        assert_eq!(open(&mut client, &answer[0], 0), Ok(Some(0)));
    }

    #[test]
    fn a_client_cannot_change_keys_without_end() {
        let [mut client, mut server] = pair(Suite::Aes128);
        write(&mut server, 0..1);
        assert_eq!(open(&mut server, &write(&mut client, 0..1)[0], 0), Ok(Some(0)));
        client.update();
        assert_eq!(open(&mut server, &write(&mut client, 1..2)[0], 1), Ok(Some(1)));
        client.update();
        assert_eq!(open(&mut server, &write(&mut client, 2..3)[0], 2), Err(Error::KeyUpdate));
    }

    #[test]
    fn a_key_is_not_used_for_ever() {
        let [_, mut server] = pair(Suite::Aes128);
        server.sealed = 1 << 22;
        assert!(!server.is_worn());
        write(&mut server, 9..10);
        server.acknowledged(9);
        assert!(server.is_worn());
        server.sealed = 1 << 23;
        assert_eq!(server.protect(&mut [], &[Written { packet: 0..0, at: 0, size: 1, number: 10 }]), Err(Error::AeadLimitReached));
    }
}
