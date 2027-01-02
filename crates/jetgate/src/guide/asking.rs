//! One request to a web server of this machine, as a visitor would send it.
use super::around::Listener;
use crate::http::{self, Body, Chunks, Fields, Head};
use std::{
    io::{self, Read, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

/// How long a server may take to accept a connection, and for its whole answer.
const CONNECT: Duration = Duration::from_secs(1);
/// More of a page is not compared.
const LONGEST: usize = 8 * 1024 * 1024;

/// Where somebody on this machine reaches a port: a server may only listen on one of its addresses.
pub fn reached(all: &[Listener], port: u16) -> SocketAddr {
    all.iter()
        .filter(|one| one.port == port)
        .map(Listener::destination)
        .min_by_key(|to| !to.ip().is_loopback())
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

/// Sends the request, over TLS if there is a name for it, and gives `take` all that has come so far until that is enough. Its second
/// value says that nothing more will come. `first` goes out before the TLS.
pub fn ask<T>(
    to: SocketAddr,
    patience: Duration,
    first: &[u8],
    name: Option<&str>,
    request: &[u8],
    mut take: impl FnMut(&mut Vec<u8>, bool) -> Option<T>,
) -> Option<T> {
    let mut stream = TcpStream::connect_timeout(&to, CONNECT).ok()?;
    let until = Instant::now() + patience;
    let left = |stream: &TcpStream| {
        let left = until.saturating_duration_since(Instant::now());
        // A time of zero would mean that it waits for good.
        (!left.is_zero()).then(|| stream.set_read_timeout(Some(left)).ok()).flatten()
    };
    stream.set_write_timeout(Some(patience)).ok()?;
    let mut answer = Vec::new();
    let Some(name) = name else {
        stream.write_all(&[first, request].concat()).ok()?;
        let mut part = [0; 16 * 1024];
        loop {
            left(&stream)?;
            let length = read(&mut stream, &mut part).ok()?;
            answer.extend_from_slice(&part[..length]);
            if let Some(found) = take(&mut answer, length == 0) {
                return Some(found);
            }
            if length == 0 {
                return None;
            }
        }
    };
    let mut session = ::tls::Client::any().connect(name).ok()?;
    let (mut input, mut plain, mut out) = (Vec::new(), Vec::new(), first.to_vec());
    let mut is_asked = false;
    session.receive(&mut [], &mut plain, &mut out).ok()?;
    loop {
        stream.write_all(&out).ok()?;
        out.clear();
        if let Some(found) = take(&mut answer, false) {
            return Some(found);
        }
        left(&stream)?;
        let start = input.len();
        input.resize(start + 20_000, 0);
        let length = read(&mut stream, &mut input[start..]).unwrap_or(0);
        if length == 0 {
            return take(&mut answer, true);
        }
        input.truncate(start + length);
        let received = session.receive(&mut input, &mut plain, &mut out).ok()?;
        plain.iter().for_each(|part| answer.extend_from_slice(&input[part.clone()]));
        input.drain(..received.used);
        if received.ready && !is_asked {
            session.send(&[request], &mut out).ok()?;
            is_asked = true;
        }
    }
}

/// A signal interrupts a read that has an end, and says nothing about the server.
fn read(stream: &mut TcpStream, to: &mut [u8]) -> io::Result<usize> {
    loop {
        match stream.read(to) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            done => return done,
        }
    }
}

/// A whole answer. The names of its headers have small letters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Page {
    /// Reads it from what has come so far, if all of it is there.
    pub fn read(bytes: &mut Vec<u8>, is_end: bool) -> Option<Self> {
        let Head::Ok(status) = http::final_status(bytes) else { return None };
        let mut fields = Fields::new();
        let Head::Ok(head) = http::response(bytes, false, &mut fields) else { return None };
        let rest = &bytes[head.head_len..];
        let body = match head.body {
            Body::Length(length) if (rest.len() as u64) < length && !is_end && rest.len() < LONGEST => return None,
            Body::Length(length) => rest[..rest.len().min(length.min(LONGEST as u64) as usize)].to_vec(),
            Body::Chunked => {
                let (mut chunks, mut body) = (Chunks::default(), rest.to_vec());
                let (length, _) = chunks.read(&mut body)?;
                if !chunks.is_done() && !is_end && length < LONGEST {
                    return None;
                }
                body.truncate(length);
                body
            }
            Body::UntilClose if !is_end && rest.len() < LONGEST => return None,
            Body::UntilClose => rest.to_vec(),
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
        let headers = head.headers.iter().map(|(name, value)| (text(name).to_ascii_lowercase(), text(value))).collect();
        Some(Self { status, headers, body })
    }

    pub fn values(&self, name: &str, limit: usize) -> Vec<&str> {
        self.headers.iter().filter(|(known, _)| known == name).take(limit).map(|(_, value)| value.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_read_once_all_of_it_is_there() {
        let whole = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nX-Own:  a b \r\nContent-Length: 4\r\n\r\npage";
        for end in 0..whole.len() {
            assert_eq!(Page::read(&mut whole[..end].to_vec(), false), None, "{end}");
        }
        let page = Page::read(&mut whole.to_vec(), false).unwrap();
        assert_eq!((page.status, page.values("x-own", 1).first().copied(), &*page.body), (200, Some("a b"), &b"page"[..]));
        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".to_vec();
        assert_eq!(Page::read(&mut chunked, false).unwrap().body, b"abcde");
        let mut open = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc".to_vec();
        assert_eq!(Page::read(&mut open, false), None);
        assert_eq!(Page::read(&mut open, true).unwrap().body, b"abc");
        assert_eq!(Page::read(&mut b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec(), false).unwrap().status, 304);
    }

    #[test]
    fn a_server_on_one_address_is_asked_there() {
        let one = |address: &str, port| Listener { address: address.parse().unwrap(), port, process: 1, program: "nginx".to_owned() };
        let all =
            [one("192.0.2.7", 443), one("0.0.0.0", 80), one("192.0.2.7", 80), one("::", 8080), one("127.0.0.2", 3000), one("::1", 3001)];
        assert_eq!(reached(&all, 443), "192.0.2.7:443".parse().unwrap());
        assert_eq!(reached(&all, 80), "127.0.0.1:80".parse().unwrap());
        assert_eq!(reached(&all, 8080), "[::1]:8080".parse().unwrap());
        assert_eq!(reached(&all, 3000), "127.0.0.2:3000".parse().unwrap());
        assert_eq!(reached(&all, 3001), "[::1]:3001".parse().unwrap());
        assert_eq!(reached(&all, 9), "127.0.0.1:9".parse().unwrap());
    }
}
