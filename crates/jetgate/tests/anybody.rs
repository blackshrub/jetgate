//! Clients that send anything: requests cut anywhere and one behind the other, with wrong bytes in them, or frames of HTTP/2 that
//! make no sense. Whoever asks rightly gets every answer, and nobody notices the others.
mod common;

use common::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream},
    thread,
};

const CLIENTS: u64 = 1600;
const THREADS: u64 = 16;

struct Random(u64);

impl Random {
    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % most
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// A right request, and what has to come back.
struct Asked {
    bytes: Vec<u8>,
    status: u16,
    /// Not for HEAD.
    body: Option<Vec<u8>>,
}

fn asked(random: &mut Random, is_last: bool) -> Asked {
    let sent = body(random.one(&[0, 1, 90, 3000, 40_000]));
    let more = random.one(&["", "X-Own:  a b \r\n", "Cookie: a=1\r\nCookie: b=2\r\n", "Accept: */*\r\nx-empty:\r\n"]);
    let more = format!("{more}{}", if is_last { "Connection: close\r\n" } else { "" });
    let get = |target: &str| request(target, &more).into_bytes();
    let post = |more: &str, body: &[u8]| [format!("POST /echo HTTP/1.1\r\nHost: example.org\r\n{more}\r\n").as_bytes(), body].concat();
    match random.below(8) {
        0 | 1 => Asked { bytes: get(&format!("/a/{}?b=c", sent.len())), status: 200, body: Some(sent) },
        2 => Asked { bytes: [&b"HEAD"[..], &get(&format!("/a/{}", sent.len()))[3..]].concat(), status: 200, body: None },
        3 => Asked { bytes: get("/files/a.txt"), status: 200, body: Some(b"a file".to_vec()) },
        4 => Asked { bytes: get(&format!("/chunks/{}", sent.len())), status: 200, body: Some(sent) },
        5 => Asked { bytes: get("/gone/a"), status: 410, body: Some(b"gone".to_vec()) },
        6 => Asked { bytes: post(&format!("{more}Content-Length: {}\r\n", sent.len()), &sent), status: 200, body: Some(sent) },
        _ => {
            let mut body = chunked(&sent, 1 + random.below(sent.len() + 1));
            if random.below(2) == 0 {
                body.truncate(body.len() - 2);
                body.extend_from_slice(b"X-End: yes\r\n\r\n");
            }
            Asked { bytes: post(&format!("{more}Transfer-Encoding: chunked\r\n"), &body), status: 200, body: Some(sent) }
        }
    }
}

/// A request that may look longer or shorter to somebody else, with another one in its body.
fn doubtful(random: &mut Random) -> Vec<u8> {
    let lines = [
        "Content-Length: 5",
        "Content-Length: 60",
        "Content-Length: +5",
        "Content-Length: 5, 5",
        "Transfer-Encoding: chunked",
        "Transfer-Encoding: identity",
        "Transfer-Encoding: chunked, gzip",
        "Transfer-Encoding : chunked",
        "Transfer-Encoding:\tchunked",
        " Transfer-Encoding: chunked",
        "X-Own: a\rTransfer-Encoding: chunked",
        "X-Own: a\nContent-Length: 5",
        "Transfer-Encoding: chunked\0",
        "Connection: Content-Length",
        "Connection: close, Content-Length",
        "Connection: keep-alive, X-Forwarded-For, Transfer-Encoding",
        "Expect: 100-continue",
    ];
    let mut out = format!("{} /echo HTTP/1.{}\r\nHost: example.org\r\n", random.one(&["POST", "GET"]), random.one(b"110") as char);
    for _ in 0..1 + random.below(3) {
        out += random.one(&lines);
        out += random.one(&["\r\n", "\r\n", "\r\n", "\n"]);
    }
    let start = random.one(&["5\r\nhello\r\n0\r\n\r\n", "5;a=\"\r\nhello\r\n0\r\n\r\n", "0\r\n\r\n", "hello", "5\nhello\n0\n\n", "-1\r\n"]);
    (out + "\r\n" + start + &request("/inner", "Content-Length: 3\r\n") + "abc").into_bytes()
}

/// Some frames of HTTP/2. The first ones are right.
fn frames(random: &mut Random) -> Vec<u8> {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    for number in 0..random.below(20) as u8 {
        let head = &b"\x82\x84\x86\x41\x0bexample.org"[..];
        let (kind, flags, stream, payload) = match random.below(3) {
            0 => (1, random.one(&[4, 5]), 2 * number + 1, head.to_vec()),
            1 => (0, random.one(&[0, 1]), 2 * number.saturating_sub(1) + 1, vec![b'x'; random.below(300)]),
            _ => {
                let payload = (0..random.below(40)).map(|_| random.below(256) as u8).collect();
                (random.below(12) as u8, random.below(256) as u8, random.below(9) as u8, payload)
            }
        };
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags, 0, 0, 0, stream]);
        out.extend_from_slice(&payload);
    }
    out
}

fn damage(random: &mut Random, bytes: &mut Vec<u8>) {
    for _ in 0..random.below(4) {
        if bytes.is_empty() {
            return;
        }
        let at = random.below(bytes.len());
        let any = random.one(b"\0\r\n :;,\x7f\xff0a%/.\t");
        match random.below(5) {
            0 => bytes[at] = any,
            1 => bytes.insert(at, any),
            2 => drop(bytes.remove(at)),
            3 => bytes.truncate(at + 1),
            _ => {
                let part = bytes[at..].iter().take(1 + random.below(60)).copied().collect::<Vec<_>>();
                let to = random.below(bytes.len());
                bytes.splice(to..to, part);
            }
        }
    }
}

/// Sends the bytes in pieces of any size.
fn send(random: &mut Random, stream: &TcpStream, mut bytes: &[u8]) {
    let mut stream = stream;
    while !bytes.is_empty() {
        let most = random.one(&[1, 20, 3000, usize::MAX]).min(bytes.len());
        let (piece, rest) = bytes.split_at(1 + random.below(most));
        // The server may have closed the connection for what came before.
        if stream.write_all(piece).is_err() {
            return;
        }
        bytes = rest;
    }
}

fn a_right_client(random: &mut Random, server: &Server) {
    let count = 1 + random.below(8);
    let all: Vec<Asked> = (0..count).map(|number| asked(random, number + 1 == count)).collect();
    let bytes: Vec<u8> = all.iter().flat_map(|asked| asked.bytes.iter().copied()).collect();
    let stream = server.connect();
    thread::scope(|threads| {
        threads.spawn(|| send(random, &stream, &bytes));
        let mut reader = BufReader::new(&stream);
        for asked in &all {
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut head).unwrap() > 0, "the connection ended after {head:?}");
            }
            let line = String::from_utf8_lossy(&asked.bytes[..asked.bytes.len().min(60)]);
            assert_eq!(head[9..12].parse(), Ok(asked.status), "{line:?} {head}");
            if let Some(body) = &asked.body {
                assert!(content(&head, &mut reader).unwrap() == *body, "{line:?} {head}");
            }
        }
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    });
}

fn a_wrong_client(random: &mut Random, server: &Server) {
    let mut bytes = match random.below(5) {
        0 => (0..1 + random.below(2000)).map(|_| random.below(256) as u8).collect(),
        1 => frames(random),
        2 => (0..1 + random.below(3)).flat_map(|_| doubtful(random)).collect(),
        _ => (0..1 + random.below(3)).flat_map(|_| asked(random, false).bytes).collect::<Vec<u8>>(),
    };
    if random.below(4) > 0 {
        damage(random, &mut bytes);
    }
    let mut stream = server.connect();
    if random.below(4) == 0 {
        // This one is gone before anything comes back.
        send(random, &stream, &bytes);
        return;
    }
    let mut answer = Vec::new();
    thread::scope(|threads| {
        let (reader, sender) = (&mut stream.try_clone().unwrap(), &mut stream);
        threads.spawn(|| {
            send(random, sender, &bytes);
            let _ = sender.shutdown(Shutdown::Write);
        });
        // The connection ends in any case, perhaps with a reset.
        if let Err(error) = reader.read_to_end(&mut answer) {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
    });
    let is_answer = [&b"HTTP/1.1 "[..], b"\0\0"].iter().any(|start| answer.starts_with(start));
    assert!(is_answer || answer.is_empty(), "{:?}", String::from_utf8_lossy(&answer[..answer.len().min(100)]));
}

#[test]
fn clients_that_send_anything_harm_nobody() {
    let application = Application::start();
    let lines = format!(
        "app http://{}\ncompress gzip\ncache 1m\ncache in pages\n/files/* {{\nfiles files\n}}\n/gone/* {{\nrespond 410 gone\n}}\n\
         /numbers {{\nmetrics\n}}",
        application.address
    );
    let config = format!("cache-store pages 10MB\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n");
    let server = Server::with(&config, &[("files/a.txt", "a file")]);
    thread::scope(|threads| {
        for number in 0..THREADS {
            let server = &server;
            threads.spawn(move || {
                for client in (number..CLIENTS).step_by(THREADS as usize) {
                    let random = &mut Random((client + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                    if client % 2 == 0 { a_right_client(random, server) } else { a_wrong_client(random, server) }
                }
            });
        }
    });
    // No bytes of a body went on as a request of their own: each one has the line that only the server writes. Another program of this
    // machine may have tried the port of the application, but it does not ask for this name.
    for head in application.seen.lock().unwrap().iter().filter(|head| head.contains("example.org")) {
        assert_eq!(head.to_ascii_lowercase().matches("\r\nx-forwarded-for: 127.0.0.1\r\n").count(), 1, "{head}");
    }
    let numbers = ask(&server, "/numbers", "");
    let faults: Vec<&str> = numbers.lines().filter(|line| line.starts_with("jetgate_faults_total") && !line.ends_with(" 0")).collect();
    assert_eq!(faults, [""; 0], "{}", server.log.lock().unwrap());
}
