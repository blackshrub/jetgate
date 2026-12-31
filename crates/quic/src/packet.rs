//! The heads of packets, RFC 9000 section 17, and what all versions have in common, RFC 8999.
use crate::varint;
use std::fmt;
use std::ops::{Deref, Range};

pub const VERSION: u32 = 1;
const LONG: u8 = 0x80;
/// Set in every packet of version 1. What comes without it is something else that arrived on the same port.
const FIXED: u8 = 0x40;
const SPIN: u8 = 0x20;
const KEY_PHASE: u8 = 0x04;
/// The sample for the protection of the head starts as if the packet number had four bytes, RFC 9001 section 5.4.2.
const SAMPLE: Range<usize> = 4..20;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    size: u8,
    /// Zero after `size`, so that equal ids are equal in all bytes.
    bytes: [u8; Self::LONGEST],
}

impl ConnectionId {
    pub const LONGEST: usize = 20;

    /// None when it is longer than version 1 allows.
    pub fn new(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; Self::LONGEST];
        bytes.get_mut(..id.len())?.copy_from_slice(id);
        Some(Self { size: id.len() as u8, bytes })
    }
}

impl Deref for ConnectionId {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size)]
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The numbers are those of the type in a long head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initial = 0,
    ZeroRtt = 1,
    Handshake = 2,
    Short = 3,
}

/// All places are counted from the start of the datagram.
#[derive(Clone, Debug, PartialEq)]
pub enum Head {
    Protected(Protected),
    /// Only a server sends it, so it is dropped, with the rest of the datagram.
    Retry,
    /// The ids can have up to 255 bytes. Nobody knows where such a packet ends, so it takes the rest of the datagram.
    Other {
        version: u32,
        destination: Range<usize>,
        source: Range<usize>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Protected {
    pub kind: Kind,
    pub destination: ConnectionId,
    /// Empty in a short head, which does not have it.
    pub source: ConnectionId,
    /// Empty in all but Initial packets.
    pub token: Range<usize>,
    /// Where the packet number starts.
    pub number: usize,
    /// Where the packet ends and the next one starts.
    pub end: usize,
}

impl Protected {
    /// None when the packet is too short to be a real one. The next one in the datagram can still be good.
    pub fn sample(&self) -> Option<Range<usize>> {
        let sample = self.number + SAMPLE.start..self.number + SAMPLE.end;
        (sample.end <= self.end).then_some(sample)
    }
}

/// Reads the packet that starts at `start`. `own` is the length of the ids that we give out. None: the rest of the datagram
/// holds no packet for us.
pub fn read(datagram: &[u8], start: usize, own: usize) -> Option<Head> {
    let mut rest = datagram.get(start..)?;
    let first = *rest.split_off_first()?;
    if first & LONG != 0 {
        return read_long(first, datagram.len(), rest);
    }
    let destination = ConnectionId::new(rest.split_off(..own)?)?;
    let (number, end) = (datagram.len() - rest.len(), datagram.len());
    let source = ConnectionId::default();
    (first & FIXED != 0).then_some(Head::Protected(Protected { kind: Kind::Short, destination, source, token: 0..0, number, end }))
}

fn read_long(first: u8, total: usize, mut rest: &[u8]) -> Option<Head> {
    let (version, after) = rest.split_first_chunk()?;
    let version = u32::from_be_bytes(*version);
    rest = after;
    let destination = read_id(&mut rest)?;
    let source = read_id(&mut rest)?;
    // Version 0 is Version Negotiation. Only a server sends it, and an answer could go back and forth for ever.
    if version == 0 {
        return None;
    }
    if version != VERSION {
        let end = total - rest.len();
        let middle = end - source.len();
        return Some(Head::Other { version, destination: middle - 1 - destination.len()..middle - 1, source: middle..end });
    }
    let (destination, source) = (ConnectionId::new(destination)?, ConnectionId::new(source)?);
    if first & FIXED == 0 {
        return None;
    }
    let kind = match first >> 4 & 3 {
        0 => Kind::Initial,
        1 => Kind::ZeroRtt,
        2 => Kind::Handshake,
        _ => return Some(Head::Retry),
    };
    let mut token = 0..0;
    if kind == Kind::Initial {
        let size = varint::read_bytes(&mut rest)?.len();
        let end = total - rest.len();
        token = end - size..end;
    }
    let size = varint::read(&mut rest)?;
    let number = total - rest.len();
    let end = number + usize::try_from(size).ok().filter(|size| *size <= rest.len())?;
    Some(Head::Protected(Protected { kind, destination, source, token, number, end }))
}

fn read_id<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = *bytes.split_off_first()?;
    bytes.split_off(..usize::from(size))
}

/// The size of the packet number, once the first byte has lost its protection.
pub fn number_size(first: u8) -> usize {
    usize::from(first & 3) + 1
}

/// True is a ProtocolViolation, but only in a packet that could be decrypted, RFC 9000 sections 17.2 and 17.3.1.
pub fn has_reserved_bits(first: u8) -> bool {
    first & if first & LONG != 0 { 0x0c } else { 0x18 } != 0
}

/// Of a short head without protection.
pub fn key_phase(first: u8) -> bool {
    first & KEY_PHASE != 0
}

/// How many bytes of the number the client needs, RFC 9000 appendix A.2: twice the span of what it may not have seen.
pub fn shortest(number: u64, acknowledged: Option<u64>) -> usize {
    match acknowledged.map_or(number.saturating_add(1), |acknowledged| number.saturating_sub(acknowledged)) {
        0..=0x80 => 1,
        0x81..=0x8000 => 2,
        0x8001..=0x80_0000 => 3,
        _ => 4,
    }
}

/// The whole number from its last one to four bytes, RFC 9000 appendix A.3: the one nearest to `expected`, which is one more
/// than the highest number received so far, and 0 at the start.
pub fn restore(shortened: &[u8], expected: u64) -> u64 {
    let shortened = shortened.get(..4).unwrap_or(shortened);
    let window = 1u64 << (8 * shortened.len());
    let value = shortened.iter().fold(0, |value, &byte| value << 8 | u64::from(byte));
    let candidate = expected & !(window - 1) | value;
    if candidate.saturating_add(window / 2) <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected.saturating_add(window / 2) && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// Writes the head up to and with the packet number, in `size` bytes as `shortest` says, and returns where the number starts.
/// `fill_length` follows once the frames are written.
pub fn write_initial(destination: &ConnectionId, source: &ConnectionId, number: u64, size: usize, out: &mut Vec<u8>) -> usize {
    write_long(Kind::Initial, destination, source, size, out);
    // A server has no token to send, RFC 9000 section 17.2.2.
    out.push(0);
    out.extend_from_slice(&[0; 2]);
    write_number(number, size, out)
}

/// The same as `write_initial`.
pub fn write_handshake(destination: &ConnectionId, source: &ConnectionId, number: u64, size: usize, out: &mut Vec<u8>) -> usize {
    write_long(Kind::Handshake, destination, source, size, out);
    out.extend_from_slice(&[0; 2]);
    write_number(number, size, out)
}

/// Returns where the packet number starts. A short head has no length.
pub fn write_short(destination: &ConnectionId, spin: bool, key_phase: bool, number: u64, size: usize, out: &mut Vec<u8>) -> usize {
    let spin = if spin { SPIN } else { 0 };
    let key_phase = if key_phase { KEY_PHASE } else { 0 };
    out.push(FIXED | spin | key_phase | (size - 1) as u8);
    out.extend_from_slice(destination);
    write_number(number, size, out)
}

/// The length is part of what gets sealed, so this comes before the `tag` bytes that sealing adds at the end. The packet has
/// to be the last one in `out`, and shorter than 16 KB.
pub fn fill_length(number: usize, tag: usize, out: &mut [u8]) {
    let length = out.len().saturating_sub(number) + tag;
    debug_assert!(length < 0x4000);
    if let Some(place) = number.checked_sub(2).and_then(|start| out.get_mut(start..number)) {
        place.copy_from_slice(&(length as u16 | 0x4000).to_be_bytes());
    }
}

/// Answers a packet of a version that we do not speak. The ids are those of that packet the other way round. Any random
/// number makes a reserved version, which shows clients that unknown versions have to be skipped, RFC 9000 section 6.3.
pub fn write_version_negotiation(destination: &[u8], source: &[u8], random: u32, out: &mut Vec<u8>) {
    out.push(LONG | FIXED);
    out.extend_from_slice(&0u32.to_be_bytes());
    write_id(destination, out);
    write_id(source, out);
    out.extend_from_slice(&(random & 0xf0f0_f0f0 | 0x0a0a_0a0a).to_be_bytes());
    out.extend_from_slice(&VERSION.to_be_bytes());
}

fn write_long(kind: Kind, destination: &ConnectionId, source: &ConnectionId, size: usize, out: &mut Vec<u8>) {
    out.push(LONG | FIXED | (kind as u8) << 4 | (size - 1) as u8);
    out.extend_from_slice(&VERSION.to_be_bytes());
    write_id(destination, out);
    write_id(source, out);
}

fn write_number(number: u64, size: usize, out: &mut Vec<u8>) -> usize {
    let start = out.len();
    out.extend_from_slice(&(number as u32).to_be_bytes()[4 - size..]);
    start
}

fn write_id(id: &[u8], out: &mut Vec<u8>) {
    debug_assert!(id.len() <= 255);
    out.push(id.len() as u8);
    out.extend_from_slice(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::random::Random;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    fn id(text: &str) -> ConnectionId {
        ConnectionId::new(&hex(text)).unwrap()
    }

    fn random_id(random: &mut Random) -> ConnectionId {
        ConnectionId::new(&random.bytes(21)).unwrap()
    }

    fn protected(head: Option<Head>) -> Protected {
        match head {
            Some(Head::Protected(packet)) => packet,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn first_packet_of_a_client() {
        // RFC 9001 appendix A.2.
        let mut datagram = hex("c300000001088394c8f03e5157080000449e00000002");
        datagram.resize(1200, 0);
        let packet = protected(read(&datagram, 0, 8));
        assert_eq!((packet.kind, packet.destination, packet.source), (Kind::Initial, id("8394c8f03e515708"), id("")));
        assert_eq!((packet.token.len(), packet.number, packet.end), (0, 18, 1200));
        assert_eq!(packet.sample(), Some(22..38));
        assert_eq!(number_size(datagram[0]), 4);
        assert_eq!(read(&datagram, packet.end, 8), None);
        assert_eq!(read(&datagram[..1199], 0, 8), None);
    }

    #[test]
    fn heads_of_the_server() {
        // RFC 9001 appendix A.3: 99 bytes of frames and 16 of the seal.
        let mut out = Vec::new();
        let number = write_initial(&id(""), &id("f067a5502a4262b5"), 1, 2, &mut out);
        out.resize(out.len() + 99, 0);
        fill_length(number, 16, &mut out);
        assert_eq!(out[..20], hex("c1000000010008f067a5502a4262b50040750001"));
        // RFC 9001 appendix A.5.
        out.clear();
        assert_eq!(write_short(&id(""), false, false, 654_360_564, 3, &mut out), 1);
        assert_eq!(out, hex("4200bff4"));
    }

    #[test]
    fn bits_under_the_protection() {
        for (first, size, reserved, phase) in
            [(0xc3, 4, false, false), (0xc4, 1, true, true), (0xe8, 1, true, false), (0x65, 2, false, true), (0x48, 1, true, false)]
        {
            assert_eq!((number_size(first), has_reserved_bits(first), key_phase(first)), (size, reserved, phase), "{first:x}");
        }
        let mut out = Vec::new();
        write_short(&id("aa"), true, true, 7, 1, &mut out);
        assert_eq!(out, hex("64aa07"));
    }

    #[test]
    fn what_is_not_for_us() {
        // RFC 9001 appendix A.4, a Retry.
        assert_eq!(read(&hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"), 0, 8), Some(Head::Retry));
        // Version Negotiation, a short and a long head without the fixed bit, an id of 21 bytes, an id that is cut off.
        for bytes in ["8000000000000000000001", "00112233", "80000000010000004001", "c00000000115", "c0000000010500", "c0000000", ""] {
            assert_eq!(read(&hex(bytes), 0, 2), None, "{bytes}");
        }
        assert_eq!(read(&[0xc0, 0, 0, 0, 1].into_iter().chain([21; 64]).collect::<Vec<_>>(), 0, 2), None);
        assert_eq!(read(b"", 1, 0), None);
        // A length of 5 where 4 bytes follow, and a token that is longer than the datagram.
        assert_eq!(read(&hex("e0000000010000050000000000"), 0, 0).map(|head| protected(Some(head)).end), Some(13));
        assert_eq!(read(&hex("e00000000100000500000000"), 0, 0), None);
        assert_eq!(read(&hex("c0000000010000ffffffffffffffff0100"), 0, 0), None);
        let packet = protected(read(&hex("e0000000010000050000000000"), 0, 0));
        assert_eq!(packet.sample(), None);
    }

    #[test]
    fn other_versions() {
        let (destination, source) = (vec![1; 255], vec![2; 30]);
        let mut datagram = vec![0x80, 0x1a, 0x2a, 0x3a, 0x4a];
        write_id(&destination, &mut datagram);
        write_id(&source, &mut datagram);
        datagram.extend_from_slice(b"anything");
        let Some(Head::Other { version, destination: to, source: from }) = read(&datagram, 0, 8) else { panic!() };
        assert_eq!((version, &datagram[to.clone()], &datagram[from.clone()]), (0x1a2a_3a4a, &destination[..], &source[..]));
        let mut out = Vec::new();
        write_version_negotiation(&datagram[from], &datagram[to], 0x1234_5678, &mut out);
        let expected = [&hex("c0000000001e")[..], &source, &[255], &destination, &hex("1a3a5a7a00000001")].concat();
        assert_eq!(out, expected);
        assert_eq!(read(&out, 0, 8), None);
    }

    #[test]
    fn packet_numbers_of_the_rfc() {
        assert_eq!(shortest(0xac5c02, Some(0xabe8b3)), 2);
        assert_eq!(shortest(0xace8fe, Some(0xabe8b3)), 3);
        assert_eq!(restore(&[0x9b, 0x32], 0xa82f_30eb), 0xa82f_9b32);
        assert_eq!((shortest(0, None), shortest(127, None), shortest(128, None)), (1, 1, 2));
        assert_eq!((shortest(1 << 40, None), shortest(5, Some(9))), (4, 1));
        assert_eq!(restore(&[0xff; 4], varint::MAX), varint::MAX);
        assert_eq!((restore(&[0xff], 0), restore(&[0; 9], u64::MAX)), (0xff, u64::MAX - 0xffff_ffff));
    }

    #[test]
    fn the_client_restores_every_number() {
        let mut random = Random(2);
        for _ in 0..200_000 {
            let acknowledged = random.chance().then(|| random.number() >> 1);
            let first = acknowledged.map_or(0, |acknowledged| acknowledged + 1);
            let shift = 33 + random.below(31);
            let number = first + (random.next() >> shift);
            let mut out = Vec::new();
            write_number(number, shortest(number, acknowledged), &mut out);
            // The client has received something between the last acknowledgement and this packet.
            let expected = first + random.below(number - first + 1);
            assert_eq!(restore(&out, expected), number, "{acknowledged:?} {expected}");
        }
    }

    #[test]
    fn restores_the_nearest_number() {
        let mut random = Random(3);
        for _ in 0..20_000 {
            let (expected, last) = (random.number(), random.next() as u8);
            let distance = |number: &u64| number.abs_diff(expected);
            let near = expected.saturating_sub(300)..=(expected + 300).min(varint::MAX);
            let nearest = near.filter(|number| *number as u8 == last).map(|number| distance(&number)).min();
            assert_eq!(Some(distance(&restore(&[last], expected))), nearest);
        }
    }

    #[test]
    fn several_packets_in_a_datagram() {
        let mut random = Random(4);
        for _ in 0..5_000 {
            let (to, from) = (random_id(&mut random), random_id(&mut random));
            let (mut datagram, mut expected) = (Vec::new(), Vec::new());
            for _ in 0..random.below(4) {
                let kind = [Kind::Initial, Kind::ZeroRtt, Kind::Handshake][random.below(3) as usize];
                write_long(kind, &to, &from, 1, &mut datagram);
                let mut token = 0..0;
                if kind == Kind::Initial {
                    let bytes = random.bytes(100);
                    varint::write_bytes(&bytes, &mut datagram);
                    token = datagram.len() - bytes.len()..datagram.len();
                }
                let payload = random.bytes(300);
                varint::write(payload.len() as u64, &mut datagram);
                let number = datagram.len();
                datagram.extend_from_slice(&payload);
                expected.push(Protected { kind, destination: to, source: from, token, number, end: datagram.len() });
            }
            if random.chance() {
                let number = write_short(&to, random.chance(), random.chance(), random.next(), 4, &mut datagram);
                datagram.extend_from_slice(&random.bytes(300));
                let (source, end) = (ConnectionId::default(), datagram.len());
                expected.push(Protected { kind: Kind::Short, destination: to, source, token: 0..0, number, end });
            }
            let mut start = 0;
            for packet in expected {
                assert_eq!(read(&datagram, start, to.len()), Some(Head::Protected(packet.clone())));
                start = packet.end;
            }
            assert_eq!(read(&datagram, start, to.len()), None);
        }
    }

    #[test]
    fn places_of_random_bytes_are_in_order() {
        let mut random = Random(5);
        for _ in 0..100_000 {
            let mut datagram = random.bytes(80);
            if datagram.len() > 6 && random.chance() {
                datagram[..5].copy_from_slice(&[0xc0 | random.next() as u8, 0, 0, 0, 1]);
                datagram[5] %= 22;
            }
            let start = random.below(3) as usize;
            match read(&datagram, start, random.below(24) as usize) {
                Some(Head::Protected(packet)) => {
                    assert!(start < packet.number && packet.number <= packet.end && packet.end <= datagram.len());
                    assert!(packet.token.is_empty() || start < packet.token.start && packet.token.end < packet.number);
                }
                Some(Head::Other { destination, source, .. }) => {
                    assert!(start < destination.start && destination.end < source.start && source.end <= datagram.len());
                }
                Some(Head::Retry) | None => {}
            }
        }
    }
}
