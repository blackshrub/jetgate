//! The PROXY protocol: what a server in front says about a connection, before anything else comes on it.
use config::model::ProxyProtocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The first bytes of the second version. No other protocol begins like this.
const SIGN: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
/// The longest line of the first version, with its end.
const LINE: usize = 107;
/// So much may follow the start of the second version. The addresses need 36 bytes, and the rest is about TLS and the like.
const MORE: usize = 4096;
/// The kind of a field with the checksum of all that is said.
const CHECKSUM: u8 = 3;

/// Between whom the connection is that the server in front has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Told {
    pub from: SocketAddr,
    pub to: SocketAddr,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    /// More has to come first.
    Partial,
    /// How many bytes it was, and what they say. Nothing if the server in front speaks for itself, or does not know.
    Told(usize, Option<Told>),
    Bad,
}

/// Reads what stands at the start of a connection.
pub fn read(bytes: &[u8]) -> Read {
    let start = bytes.len().min(SIGN.len());
    if bytes[..start] == SIGN[..start] {
        return if start < SIGN.len() { Read::Partial } else { second(bytes) };
    }
    let is_first = bytes.starts_with(&b"PROXY "[..bytes.len().min(6)]);
    match bytes.iter().take(LINE).position(|&c| c == b'\n') {
        Some(end) if is_first => {
            let line = bytes[..end].strip_suffix(b"\r").and_then(|line| std::str::from_utf8(line).ok());
            line.and_then(first).map_or(Read::Bad, |told| Read::Told(end + 1, told))
        }
        None if is_first && bytes.len() < LINE => Read::Partial,
        _ => Read::Bad,
    }
}

/// `PROXY TCP4 192.0.2.1 198.51.100.1 50000 443`
fn first(line: &str) -> Option<Option<Told>> {
    let mut words = line.split(' ').skip(1);
    let kind = words.next()?;
    if kind == "UNKNOWN" {
        return Some(None);
    }
    let [from, to, from_port, to_port] = [words.next()?, words.next()?, words.next()?, words.next()?];
    let ip =
        |text: &str| text.parse().ok().filter(|ip: &IpAddr| if kind == "TCP4" { ip.is_ipv4() } else { kind == "TCP6" && ip.is_ipv6() });
    let port = |text: &str| text.parse().ok().filter(|_| text.bytes().all(|c| c.is_ascii_digit()));
    let told = Told { from: SocketAddr::new(ip(from)?, port(from_port)?), to: SocketAddr::new(ip(to)?, port(to_port)?) };
    words.next().is_none().then_some(Some(told))
}

fn second(bytes: &[u8]) -> Read {
    let Some(&[what, family, high, low]) = bytes[SIGN.len()..].first_chunk() else { return Read::Partial };
    let length = usize::from(u16::from_be_bytes([high, low]));
    if what >> 4 != 2 || length > MORE {
        return Read::Bad;
    }
    let from = SIGN.len() + 4;
    let Some(rest) = bytes.get(from..from + length) else { return Read::Partial };
    let used = from + length;
    let addresses = match (what & 15, family) {
        // It only looks whether we are here.
        (0, _) => return Read::Told(used, None),
        (1, 0x11) => 12,
        (1, 0x21) => 36,
        // Local sockets, datagrams, or something new: the connection is good, but nobody is named.
        (1, _) => return Read::Told(used, None),
        _ => return Read::Bad,
    };
    let Some((addresses, fields)) = rest.split_at_checked(addresses) else { return Read::Bad };
    if !is_unhurt(&bytes[..used], used - fields.len()) {
        return Read::Bad;
    }
    let ip = |at: usize| -> Option<IpAddr> {
        if family == 0x11 {
            addresses[at * 4..].first_chunk().map(|ip: &[u8; 4]| Ipv4Addr::from(*ip).into())
        } else {
            addresses[at * 16..].first_chunk().map(|ip: &[u8; 16]| Ipv6Addr::from(*ip).into())
        }
    };
    let ports = &addresses[addresses.len() - 4..];
    let port = |at: usize| u16::from_be_bytes([ports[at * 2], ports[at * 2 + 1]]);
    match (ip(0), ip(1)) {
        (Some(from), Some(to)) => Read::Told(used, Some(Told { from: SocketAddr::new(from, port(0)), to: SocketAddr::new(to, port(1)) })),
        _ => Read::Bad,
    }
}

/// Goes through the fields that begin at `at`, and compares the checksum if there is one.
fn is_unhurt(all: &[u8], mut at: usize) -> bool {
    while at < all.len() {
        let Some(&[kind, high, low]) = all[at..].first_chunk() else { return false };
        let (value, length) = (at + 3, usize::from(u16::from_be_bytes([high, low])));
        let Some(field) = all.get(value..value + length) else { return false };
        if kind == CHECKSUM {
            // It was worked out while zeros stood in its place.
            let sum = checksum(all.iter().enumerate().map(|(n, &c)| if (value..value + length).contains(&n) { 0 } else { c }));
            return field == sum.to_be_bytes();
        }
        at = value + length;
    }
    true
}

/// CRC32c.
fn checksum(bytes: impl Iterator<Item = u8>) -> u32 {
    !bytes.fold(!0, |sum, c| (0..8).fold(sum ^ u32::from(c), |sum, _| sum >> 1 ^ if sum & 1 == 1 { 0x82f6_3b78 } else { 0 }))
}

/// Says between whom a connection is. Without that, it is one of this server itself, such as a check.
pub fn write(told: Option<&Told>, version: ProxyProtocol, out: &mut Vec<u8>) {
    let Some(told) = told else {
        match version {
            ProxyProtocol::V1 => out.extend_from_slice(b"PROXY UNKNOWN\r\n"),
            ProxyProtocol::V2 => [SIGN, &[0x20, 0, 0, 0]].iter().for_each(|part| out.extend_from_slice(part)),
        }
        return;
    };
    let (from, to) = (told.from.ip().to_canonical(), told.to.ip().to_canonical());
    // Both have to be of the same kind.
    let (from, to) = match (from, to) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => (from, to),
        (IpAddr::V4(from), to) => (from.to_ipv6_mapped().into(), to),
        (from, IpAddr::V4(to)) => (from, to.to_ipv6_mapped().into()),
    };
    if version == ProxyProtocol::V1 {
        let kind = if from.is_ipv4() { "TCP4" } else { "TCP6" };
        out.extend_from_slice(format!("PROXY {kind} {from} {to} {} {}\r\n", told.from.port(), told.to.port()).as_bytes());
        return;
    }
    out.extend_from_slice(SIGN);
    out.extend_from_slice(if from.is_ipv4() { &[0x21, 0x11, 0, 12] } else { &[0x21, 0x21, 0, 36] });
    for ip in [from, to] {
        match ip {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
    }
    [told.from, told.to].iter().for_each(|address| out.extend_from_slice(&address.port().to_be_bytes()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(from: &str, to: &str) -> Told {
        Told { from: from.parse().unwrap(), to: to.parse().unwrap() }
    }

    fn sample() -> [Told; 2] {
        [told("192.0.2.1:50000", "198.51.100.1:443"), told("[2001:db8::1]:50000", "[2001:db8::2]:443")]
    }

    /// The second version with these fields behind its addresses.
    fn with(fields: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write(Some(&sample()[0]), ProxyProtocol::V2, &mut out);
        out.extend_from_slice(fields);
        let length = (out.len() - 16) as u16;
        out[14..16].copy_from_slice(&length.to_be_bytes());
        out
    }

    #[test]
    fn reads_what_it_writes_however_it_comes() {
        for (told, version) in sample().into_iter().flat_map(|told| [(told, ProxyProtocol::V1), (told, ProxyProtocol::V2)]) {
            let mut out = Vec::new();
            write(Some(&told), version, &mut out);
            let length = out.len();
            out.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
            assert_eq!(read(&out), Read::Told(length, Some(told)));
            for end in 0..length {
                assert_eq!(read(&out[..end]), Read::Partial, "{version:?} {end}");
            }
        }
    }

    #[test]
    fn mixed_addresses_become_long_ones() {
        let mixed = told("192.0.2.1:1", "[2001:db8::2]:2");
        for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
            let mut out = Vec::new();
            write(Some(&mixed), version, &mut out);
            assert_eq!(read(&out), Read::Told(out.len(), Some(told("[::ffff:192.0.2.1]:1", "[2001:db8::2]:2"))));
        }
        let mut out = Vec::new();
        write(Some(&told("[::ffff:192.0.2.1]:1", "192.0.2.2:2")), ProxyProtocol::V1, &mut out);
        assert_eq!(out, b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n");
    }

    #[test]
    fn the_first_version_is_read_strictly() {
        assert_eq!(read(b"PROXY UNKNOWN\r\n"), Read::Told(15, None));
        assert_eq!(read(b"PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\nGET"), Read::Told(59, None));
        for line in [
            "PROXY TCP4 192.0.2.1 198.51.100.1 50000 443\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 50000\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 50000 443 1\r\n",
            "PROXY TCP4 192.0.2.1  198.51.100.1 50000 443\r\n",
            "PROXY TCP4 2001:db8::1 2001:db8::2 50000 443\r\n",
            "PROXY TCP6 192.0.2.1 198.51.100.1 50000 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 65536 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 +5 443\r\n",
            "PROXY UDP4 192.0.2.1 198.51.100.1 5 443\r\n",
            "PROXYTCP4 192.0.2.1 198.51.100.1 5 443\r\n",
            "PROXY\r\n",
            "GET / HTTP/1.1\r\n",
            "\r\n\r\nGET",
            "\x16\x03\x01",
        ] {
            assert_eq!(read(line.as_bytes()), Read::Bad, "{line:?}");
        }
        assert_eq!(read(&[&b"PROXY TCP4 "[..], &[b'1'; 200]].concat()), Read::Bad);
    }

    #[test]
    fn the_second_version_may_say_more() {
        let addresses = Some(sample()[0]);
        let plain = with(b"");
        for fields in [&b"\x04\0\0"[..], b"\x02\0\x0bexample.org", b"\x20\0\x05\x01\0\0\0\0\x05\0\x02id"] {
            let all = with(fields);
            assert_eq!(read(&all), Read::Told(all.len(), addresses));
        }
        // A field that is longer than what is there.
        for fields in [&b"\x04"[..], b"\x04\0\x01", b"\x04\xff\xff1234"] {
            assert_eq!(read(&with(fields)), Read::Bad);
        }
        let change = |at: usize, byte: u8| {
            let mut all = plain.clone();
            all[at] = byte;
            read(&all)
        };
        assert_eq!(change(12, 0x20), Read::Told(28, None));
        assert_eq!((change(12, 0x22), change(12, 0x11)), (Read::Bad, Read::Bad));
        assert_eq!((change(13, 0x31), change(13, 0)), (Read::Told(28, None), Read::Told(28, None)));
        // The addresses do not fit into it.
        assert_eq!((change(15, 11), change(13, 0x21)), (Read::Bad, Read::Bad));
        // Nobody has to wait for more than it may say.
        assert_eq!((change(14, 0x0f), change(14, 0x10)), (Read::Partial, Read::Bad));
    }

    #[test]
    fn a_checksum_is_compared() {
        // The value from the standard of iSCSI.
        assert_eq!(checksum(std::iter::repeat_n(0, 32)), 0x8a91_36aa);
        assert_eq!(checksum(b"123456789".iter().copied()), 0xe306_9283);
        let mut all = with(b"\x04\0\x01x\x03\0\x04\0\0\0\0\x05\0\x01y");
        let sum = checksum(all.iter().copied());
        all[35..39].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(read(&all), Read::Told(all.len(), Some(sample()[0])));
        // Only the one that says that it is a checksum may change: nobody knows then that there is one.
        for at in (16..all.len()).filter(|&at| at != 32) {
            let mut hurt = all.clone();
            hurt[at] ^= 1;
            assert_eq!(read(&hurt), Read::Bad, "{at}");
        }
    }
}
