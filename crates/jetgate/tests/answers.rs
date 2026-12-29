//! An application that answers over HTTP/1.1 with random answers, good ones and broken ones. Whatever it sends, a visitor gets the
//! answer to the own request or hears that it did not work, and never bytes of another answer.
mod common;

use common::{
    Random, Server, chunked, content,
    origin::{Origin, field, reply, target},
};
use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
};

/// What an application sends after the end of an answer. Nobody has asked for it, so nobody may get it.
const FORGED: &str = "HTTP/1.1 200 OK\r\nX-Case: stolen\r\nContent-Length: 6\r\n\r\nstolen";
const CHUNKED: &str = "Transfer-Encoding: chunked\r\n";

/// What the visitor may get.
#[derive(Clone, Copy, PartialEq)]
enum May {
    /// The answer as it was meant.
    Good,
    /// The same, or that it did not work.
    GoodOrNot,
    /// Any answer that has the number of the request, or that it did not work.
    Own,
    /// Only that it did not work: 502 or a connection that closes too early.
    Not,
}

/// How the application sends it.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// In parts, and the connection stays open.
    Parts,
    /// In one write. What comes after the end of an answer has to be there with it, or it could be the answer to the next request.
    AtOnce,
    /// In parts, and then the connection closes.
    Closes,
}

struct Case {
    kind: &'static str,
    method: &'static str,
    may: May,
    how: How,
    bytes: Vec<u8>,
    status: u16,
    body: Vec<u8>,
}

fn random(index: usize) -> Random {
    Random((index as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// The answer with this number, the same in every run.
fn case(index: usize) -> Case {
    use How::*;
    use May::*;
    let mut random = random(index);
    let size = match random.below(4) {
        0 => random.below(20),
        1 => random.one(&[4096, 8192, 16384]) - random.below(200),
        _ => random.below(3000),
    };
    let mut body = format!("{index}|").into_bytes();
    body.extend((0..size).map(|_| b'a' + random.below(26) as u8));
    let n = body.len();
    let mut status = random.one(&[200, 201, 403, 404]);
    let mut method = "GET";

    let number = format!("X-Case: {index}\r\n");
    let head = format!("HTTP/1.1 {status} Fine\r\n{number}");
    let join = |lines: &str, after: &[u8]| [head.as_bytes(), lines.as_bytes(), b"\r\n", after].concat();
    let with_length = |length: &str| join(&format!("Content-Length: {length}\r\n"), &body);
    let one_chunk = |size: &str, end: &str| {
        let data = [size.as_bytes(), b"\r\n", &body, end.as_bytes(), b"0\r\n\r\n"].concat();
        join(CHUNKED, &data)
    };
    let good = with_length(&n.to_string());
    let pieces = chunked(&body, 1 + random.below(5000));
    let good_chunks = join(CHUNKED, &pieces);
    let more = |mut bytes: Vec<u8>| {
        bytes.extend_from_slice(FORGED.as_bytes());
        bytes
    };

    let (kind, may, how, bytes) = match random.below(30) {
        0 => ("a length", Good, Parts, good),
        1 => ("chunks", Good, Parts, join(random.one(&[CHUNKED, "transfer-encoding: Chunked\r\n"]), &pieces)),
        2 => ("until it closes", Good, Closes, join("", &body)),
        3 => {
            let old = format!("HTTP/1.0 {status} Fine\r\n{number}\r\n");
            ("HTTP/1.0", Good, Closes, [old.as_bytes(), &body].concat())
        }
        4 => {
            let early = random.one(&["100 Continue\r\n", "102 Processing\r\n", "103 Early Hints\r\nLink: </a.css>\r\n", "199 X\r\n"]);
            ("1xx before", Good, Parts, [format!("HTTP/1.1 {early}\r\n").repeat(1 + random.below(3)).as_bytes(), &good].concat())
        }
        5 => ("1xx and no more", Not, Closes, b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
        6 => {
            let early = b"HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\n\r\nearly";
            ("1xx with a body", GoodOrNot, Closes, [&early[..], &good].concat())
        }
        7 => ("more after a length", GoodOrNot, AtOnce, more(good)),
        8 => ("more after chunks", GoodOrNot, AtOnce, more(good_chunks)),
        9 => {
            let less = random.below(n);
            let bytes = more(with_length(&less.to_string()));
            body.truncate(less);
            ("a length that is too small", GoodOrNot, AtOnce, bytes)
        }
        10 => ("a length that is too large", Not, Closes, with_length(&(n + 1 + random.below(5000)).to_string())),
        11 => {
            let other = if random.below(2) == 0 { random.below(n) } else { n + 1 + random.below(FORGED.len()) };
            let (a, b) = random.one(&[(n, other), (other, n)]);
            let between = random.one(&[", ", "\r\nContent-Length: ", "\r\nX-A: a\r\ncontent-length:"]);
            ("two lengths", Not, Closes, more(with_length(&format!("{a}{between}{b}"))))
        }
        12 => {
            let between = random.one(&[", ", "\r\nContent-Length: ", "\r\nX-A: a\r\ncontent-length:"]);
            ("the same length twice", GoodOrNot, Closes, with_length(&format!("{n}{between}{n}")))
        }
        13 => {
            let large = (1u128 << 64) + n as u128;
            let wrong =
                [format!("+{n}"), format!("-{n}"), format!("0x{n:x}"), format!("{n}.0"), format!("{n} a"), format!("{large}"), "".into()];
            ("a length that is no number", Not, Closes, with_length(&wrong[random.below(wrong.len())]))
        }
        14 => {
            let odd = [format!("  {n}  "), format!("\t{n}"), format!("000{n}"), format!("{n:030}")];
            ("an odd length", GoodOrNot, Closes, with_length(&odd[random.below(odd.len())]))
        }
        15 => {
            let length = random.one(&[0, n / 2, n, pieces.len(), n + 9000]);
            let lines = [format!("Content-Length: {length}\r\n{CHUNKED}"), format!("{CHUNKED}Content-Length: {length}\r\n")];
            ("a length and chunks", GoodOrNot, Closes, join(&lines[random.below(2)], &pieces))
        }
        16 => {
            let coding = random.one(&["gzip", "identity", "xchunked", "chunked, gzip", "chunked, chunked", "chun ked", "\x0bchunked", ""]);
            ("an unknown coding", Own, Closes, join(&format!("Transfer-Encoding: {coding}\r\n"), &pieces))
        }
        17 => {
            let size = [format!("{n:x};a=b"), format!("{n:X};a=\"b;c\""), format!("{n:x};a"), format!("{n:08x}")];
            ("a chunk with an extension", Good, Parts, one_chunk(&size[random.below(size.len())], "\r\n"))
        }
        18 => {
            let size =
                [format!("{n:x}  "), format!(" {n:x}"), format!("{n:040x}"), format!("{n:x} ;a"), format!("{n:x};{}", "a".repeat(20_000))];
            ("an odd chunk size", GoodOrNot, Closes, one_chunk(&size[random.below(size.len())], "\r\n"))
        }
        19 => {
            let large = (1u128 << 64) + n as u128;
            let size = [
                format!("+{n:x}"),
                format!("-{n:x}"),
                format!("0x{n:x}"),
                format!("{n:x}g"),
                format!("{n:x}\0"),
                format!("{large:x}"),
                "".into(),
            ];
            ("a chunk size that is no number", Not, Closes, one_chunk(&size[random.below(size.len())], "\r\n"))
        }
        20 => {
            let (size, end) = match random.below(3) {
                0 => (random.below(n - 1) + 1, "\r\n"),
                1 => (n + 1 + random.below(9), "\r\n"),
                _ => (n, random.one(&["", "xx", "\r\r"])),
            };
            ("a chunk that is not as long as it says", Not, Closes, one_chunk(&format!("{size:x}"), end))
        }
        21 => {
            let bytes = if random.below(2) == 0 { good } else { good_chunks };
            let most = if random.below(2) == 0 { 60 } else { bytes.len() };
            let cut = random.below(most.min(bytes.len()));
            // The last chunk may have come, and only the empty line after it is missing.
            let may = if bytes[..cut].ends_with(b"\r\n0\r\n") || bytes[..cut].ends_with(b"\r\n0\r\n\r") { GoodOrNot } else { Not };
            ("an end in the middle", may, Closes, bytes[..cut].to_vec())
        }
        22 => {
            let (may, line) = random.one(&[
                (Good, "X-After: 1\r\n"),
                (GoodOrNot, "X-Case: stolen\r\n"),
                (GoodOrNot, "Content-Length: 3\r\n"),
                (GoodOrNot, "no colon\r\n"),
                (GoodOrNot, "X-After: \0\r\n"),
            ]);
            let end = pieces.len() - 2;
            ("fields after the chunks", may, Closes, join(CHUNKED, &[&pieces[..end], line.as_bytes(), b"\r\n"].concat()))
        }
        23 => {
            let line = if random.below(2) == 0 {
                format!("X-Long: {}\r\n", "a".repeat(random.below(300_000)))
            } else {
                "X-Many: a\r\n".repeat(random.below(9000))
            };
            ("a long head", GoodOrNot, Closes, join(&format!("{line}Content-Length: {n}\r\n"), &body))
        }
        24 => {
            let text = join(&format!("Content-Length: {n}\r\n"), b"");
            let mut text = String::from_utf8(text).unwrap();
            if random.below(2) == 0 {
                text = text.replace("\r\n", "\n");
            } else {
                let at = random.one(&[text.find("\r\n").unwrap(), text.len() - 2, text.len() - 4]);
                text.remove(at);
            }
            ("bare line ends", GoodOrNot, Closes, [text.as_bytes(), &body].concat())
        }
        25 => {
            let line = random.one(&[
                "X-A: a\0b",
                "X-\0A: a",
                "X-A: a\rb",
                "X-A: a\r\n b",
                "X A: a",
                ": a",
                "no colon",
                "X-A : a",
                "\0",
                "X-A: \x7f\x01",
                "Connection: X-Other, close",
                "Upgrade: websocket\r\nConnection: upgrade",
            ]);
            ("an odd field", GoodOrNot, Closes, join(&format!("{line}\r\nContent-Length: {n}\r\n"), &body))
        }
        26 => {
            let (may, line) = random.one(&[
                (Not, "HTTP/1.1 20 OK"),
                (Not, "HTTP/1.1 2000 OK"),
                (Not, "HTTP/1.1 abc OK"),
                (Not, "HTTP/1.1 -20 OK"),
                (Not, "HTTP/1.1 +20 OK"),
                (Not, "HTTP/1.1 000 OK"),
                (Not, "HTTP/1.1"),
                (Not, "200 OK"),
                (Not, "<html>"),
                (Not, "HTTP/1.1 101 Switching Protocols"),
                (Own, "\r\nHTTP/1.1 200 OK"),
                (Own, "HTTP/1.1  200 OK"),
                (Own, "HTTP/1.1 200"),
                (Own, "HTTP/1.1 200 O\0K"),
                (Own, "HTTP/2.0 200 OK"),
                (Own, "http/1.1 200 OK"),
                (Own, "HTTP/1.1 999 X"),
            ]);
            ("an odd first line", may, Closes, [format!("{line}\r\n{number}Content-Length: {n}\r\n\r\n").as_bytes(), &body].concat())
        }
        kind => {
            // None of these has a body, so all that follows the head is too much.
            let framing = random.one(&["", CHUNKED, "Content-Length: 0\r\n", "Content-Length: 77\r\n"]);
            let after = random.one(&["", FORGED, "4d\r\n", "0\r\n\r\n"]);
            let kind = match kind {
                27 => ("204 with a body", 204),
                28 => ("304 with a body", 304),
                _ => ("HEAD with a body", status),
            };
            status = kind.1;
            if kind.0.starts_with("HEAD") {
                method = "HEAD";
            }
            body.clear();
            let head = format!("HTTP/1.1 {status} Fine\r\n{number}{framing}\r\n{after}{FORGED}");
            (kind.0, GoodOrNot, AtOnce, head.into_bytes())
        }
    };
    Case { kind, method, may, how, bytes, status, body }
}

struct Answer {
    status: u16,
    number: Option<String>,
    body: Vec<u8>,
    closes: bool,
}

/// Reads as strictly as a visitor can. Nothing when the connection closes before the end of the answer.
fn read(from: &mut BufReader<TcpStream>, method: &str) -> Result<Option<Answer>, String> {
    let ended = |e: std::io::Error| match e.kind() {
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => Ok(None),
        _ => Err(format!("nothing came: {e}")),
    };
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            match from.read_until(b'\n', &mut head) {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(e) => return ended(e),
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        if head.split("\r\n").any(|line| line.contains(['\r', '\n', '\0'])) {
            return Err(format!("a broken line in {head:?}"));
        }
        let status = head.strip_prefix("HTTP/1.1 ").and_then(|rest| rest.get(..3)?.parse().ok());
        let status: u16 = status.ok_or_else(|| format!("no status in {head:?}"))?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let small = head.to_ascii_lowercase();
        let (lengths, codings) = (small.matches("\r\ncontent-length:").count(), small.matches("\r\ntransfer-encoding:").count());
        if lengths + codings > 1 {
            return Err(format!("two lengths in {head:?}"));
        }
        let has_body = method != "HEAD" && status != 204 && status != 304;
        let closes = small.contains("\r\nconnection: close\r\n") || (has_body && lengths + codings == 0);
        let mut body = Vec::new();
        if has_body {
            if lengths + codings == 0 {
                if let Err(e) = from.read_to_end(&mut body) {
                    return ended(e);
                }
            } else {
                match content(&head, from) {
                    Ok(all) => body = all,
                    Err(e) => return ended(e),
                }
            }
        }
        let number = field(&head, "x-case").map(str::to_owned);
        return Ok(Some(Answer { status, number, body, closes }));
    }
}

/// Asks over the connection that is open, or over a new one.
fn ask(server: &Server, open: &mut Option<BufReader<TcpStream>>, method: &str, path: &str) -> Result<Option<Answer>, String> {
    let mut stream = open.take().unwrap_or_else(|| BufReader::new(server.connect()));
    // When it has closed, the answer says so.
    let _ = stream.get_mut().write_all(format!("{method} /{path} HTTP/1.1\r\nHost: example.org\r\n\r\n").as_bytes());
    let answer = read(&mut stream, method)?;
    if answer.as_ref().is_some_and(|answer| !answer.closes) {
        *open = Some(stream);
    }
    Ok(answer)
}

fn check(case: &Case, path: &str, answer: Option<Answer>) -> Result<(), String> {
    let Some(Answer { status, number, body, .. }) = answer else {
        return if case.may == May::Good { Err("the connection closed".to_owned()) } else { Ok(()) };
    };
    let Some(number) = number else {
        let is_fine = status == 502 && case.may != May::Good;
        return if is_fine { Ok(()) } else { Err(format!("status {status} without a number, {} bytes", body.len())) };
    };
    if number != path {
        return Err(format!("the answer to {number}"));
    }
    match case.may {
        May::Own => Ok(()),
        May::Not => Err(format!("a complete answer with status {status} and {} bytes", body.len())),
        _ if (status, &body) == (case.status, &case.body) => Ok(()),
        _ => Err(format!("status {status} and {} bytes, not {} and {}", body.len(), case.status, case.body.len())),
    }
}

/// `ROUNDS=20000` tries more of them.
#[test]
fn a_visitor_gets_only_the_own_answer() {
    let rounds = std::env::var("ROUNDS").map_or(300, |n| n.parse().unwrap());
    let app = Origin::new(|head, _, stream| {
        let path = &target(head)[1..];
        let Ok(index) = path.parse::<usize>() else {
            return reply(stream, 200, &format!("X-Case: {path}\r\n"), path.as_bytes());
        };
        let case = case(index);
        let part = if case.how == How::AtOnce { case.bytes.len() } else { 1 + random(index).below(case.bytes.len() / 8 + 8) };
        // The server may have closed before it has seen all.
        let _ = case.bytes.chunks(part).try_for_each(|part| stream.write_all(part));
        if case.how == How::Closes {
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n}}\n", app.address);
    for ring in [true, false] {
        let server = Server::begin(&site, &[], ring);
        let (mut open, mut wrong, mut before) = (None, Vec::new(), 0);
        for index in 0..rounds {
            let case = case(index);
            let path = index.to_string();
            let result = ask(&server, &mut open, case.method, &path).and_then(|answer| check(&case, &path, answer));
            if let Err(what) = result {
                let bytes = String::from_utf8_lossy(&case.bytes[..case.bytes.len().min(160)]).into_owned();
                wrong.push(format!("{index}, {}: {what}\n    {bytes:?}", case.kind));
            }
            // Mostly a good answer follows, and sometimes the next broken one.
            if index % 4 != 3 {
                let path = format!("good/{index}");
                match ask(&server, &mut open, "GET", &path) {
                    Ok(Some(answer)) if answer.status == 200 && answer.number.as_ref() == Some(&path) && answer.body == path.as_bytes() => {
                    }
                    Ok(answer) => {
                        let got = answer.map(|answer| (answer.status, answer.number));
                        wrong.push(format!("the good answer after {index}, {}: {got:?}", case.kind));
                    }
                    Err(what) => wrong.push(format!("the good answer after {index}, {}: {what}", case.kind)),
                }
            }
            if index % 100 == 0 {
                app.seen.lock().unwrap().clear();
            }
            if index == rounds / 4 {
                before = server.memory();
            }
        }
        let after = server.memory();
        assert!(wrong.is_empty(), "{} wrong with ring {ring}:\n{}", wrong.len(), wrong[..wrong.len().min(25)].join("\n"));
        assert!(!server.log.lock().unwrap().contains("panicked"));
        assert!(after < before + (8 << 10), "the memory grew from {before} to {after} KB in {rounds} rounds");
    }
}
