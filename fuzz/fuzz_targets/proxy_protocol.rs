//! The PROXY protocol: what anybody can send to a port that waits for a server in front, and what we tell others.
#![no_main]
#[path = "../../crates/jetgate/src/told.rs"]
mod told;

use config::model::ProxyProtocol;
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, SocketAddr};
use told::{Read, Told, read, write};

/// The most that one may say: the start of the second version and what may follow it.
const MOST: usize = 16 + 4096;
/// The longest line of the first version.
const LINE: usize = 107;

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    match kind % 3 {
        0 => stranger(rest),
        1 => stranger(&long(rest)),
        _ => ours(rest),
    }
});

/// The second version with a length that fits, which the fuzzer would rarely hit by itself.
fn long(rest: &[u8]) -> Vec<u8> {
    let rest = &rest[..rest.len().min(MOST + 8)];
    let (head, more) = rest.split_at(rest.len().min(2));
    let mut all = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    all.extend_from_slice(head);
    all.extend_from_slice(&(more.len() as u16).to_be_bytes());
    all.extend_from_slice(more);
    all
}

/// However it comes, the answer is the same, and it never depends on what follows.
fn stranger(bytes: &[u8]) {
    let whole = read(bytes);
    let used = match whole {
        Read::Told(used, _) => used,
        // Nobody waits for more than one may say.
        Read::Partial => {
            let most = if bytes.starts_with(b"P") { LINE } else { MOST };
            return assert!(bytes.len() < most, "waits after {} bytes", bytes.len());
        }
        Read::Bad => return refused(bytes),
    };
    assert!(used <= bytes.len() && used <= MOST, "took {used} of {} bytes", bytes.len());
    assert!((0..used).all(|end| read(&bytes[..end]) == Read::Partial), "an answer before the end");
    assert_eq!(read(&bytes[..used]), whole, "what follows has changed the answer");
    assert_eq!(read(&[&bytes[..used], b"GET / HTTP/1.1\r\n\r\n"].concat()), whole, "the request has changed the answer");
    let Read::Told(_, Some(told)) = whole else { return };
    assert_eq!(told.from.is_ipv4(), told.to.is_ipv4(), "addresses of two kinds");
    if let Some(line) = bytes[..used].strip_prefix(b"PROXY ") {
        // Word by word: nothing is left over, and nobody is named who does not stand there.
        let words: Vec<_> = std::str::from_utf8(line).expect("text").strip_suffix("\r\n").expect("the end of a line").split(' ').collect();
        let [kind, from, to, from_port, to_port] = words[..] else { panic!("{} words", words.len()) };
        assert_eq!(kind, if told.from.is_ipv4() { "TCP4" } else { "TCP6" });
        let says = |ip: &str, port: &str| SocketAddr::new(ip.parse().expect("an address"), port.parse().expect("a port"));
        assert_eq!((told.from, told.to), (says(from, from_port), says(to, to_port)));
    } else {
        let size = if told.from.is_ipv4() { 4 } else { 16 };
        let said = &bytes[16..16 + 2 * size + 4];
        let octets = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let ports = [told.from.port().to_be_bytes(), told.to.port().to_be_bytes()].concat();
        assert_eq!([octets(told.from.ip()), octets(told.to.ip()), ports].concat(), said, "not the addresses that stand there");
        let mut fields = &bytes[16 + said.len()..used];
        while let Some((&[kind, high, low], rest)) = fields.split_first_chunk() {
            if kind == 3 {
                let mut hurt = bytes[..used].to_vec();
                hurt[16] ^= 1;
                assert_eq!(read(&hurt), Read::Bad, "another address with the same checksum");
                break;
            }
            fields = &rest[u16::from_be_bytes([high, low]).into()..];
        }
    }
}

/// What is refused stays refused, whatever comes after it.
fn refused(bytes: &[u8]) {
    let first = (0..=bytes.len()).find(|&end| read(&bytes[..end]) != Read::Partial).expect("it ends");
    assert!((first..=bytes.len()).all(|end| read(&bytes[..end]) == Read::Bad), "refused, and then accepted");
}

/// What we write, we read back.
fn ours(rest: &[u8]) {
    let Some((&[flags, ref ports @ ..], rest)) = rest.split_first_chunk::<5>() else { return };
    let Some((ips, _)) = rest.split_first_chunk::<32>() else { return };
    let ip = |at: usize, short: bool| -> IpAddr {
        let long: [u8; 16] = ips[at..at + 16].try_into().expect("16 bytes");
        if short { IpAddr::from([long[0], long[1], long[2], long[3]]) } else { long.into() }
    };
    let port = |at: usize| u16::from_be_bytes([ports[at], ports[at + 1]]);
    let told = Told { from: SocketAddr::new(ip(0, flags & 1 == 1), port(0)), to: SocketAddr::new(ip(16, flags & 2 == 2), port(2)) };
    for version in [ProxyProtocol::V1, ProxyProtocol::V2] {
        let mut out = Vec::new();
        write((flags & 4 == 0).then_some(&told), version, &mut out);
        stranger(&out);
        let Read::Told(used, back) = read(&out) else { panic!("{version:?}: we do not read what we write: {told:?}") };
        assert_eq!(used, out.len(), "{version:?}: something is left over");
        // The same address can be written in a long and in a short way.
        let plain = |one: Told| [(one.from.ip().to_canonical(), one.from.port()), (one.to.ip().to_canonical(), one.to.port())];
        assert_eq!(back.map(plain), (flags & 4 == 0).then(|| plain(told)), "{version:?}: somebody else");
    }
}
