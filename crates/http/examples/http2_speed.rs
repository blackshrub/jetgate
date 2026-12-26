//! Measures HTTP/2 without a network: the client is made of prepared bytes, the answers come from memory.
//!
//! `http2_speed` runs every load, `http2_speed LOAD REQUESTS` runs one of them that many times, for `perf`.

use http::Fields;
use http::http2::{Connection, Handler, Limits};
use std::hint::black_box;
use std::time::{Duration, Instant};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const WINDOW_UPDATE: u8 = 8;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;

/// So many different files are asked for in turn.
const FILES: usize = 100;
/// As much as a server reads from its socket at once.
const READ: usize = 65536;

struct Load {
    name: &'static str,
    /// Requests at the same time. The next ones come when all of them are answered.
    at_once: usize,
    upload: usize,
    answer: usize,
    /// The windows of the client: a browser has large ones, many programs keep the 65535 of the start.
    stream_window: u32,
    connection_window: u32,
}

const LOADS: [Load; 4] = [
    Load { name: "a", at_once: 100, upload: 0, answer: 1024, stream_window: 6 << 20, connection_window: 15 << 20 },
    Load { name: "b", at_once: 1, upload: 0, answer: 1024, stream_window: 6 << 20, connection_window: 15 << 20 },
    Load { name: "c", at_once: 10, upload: 0, answer: 65536, stream_window: 65535, connection_window: 65535 },
    Load { name: "d", at_once: 1, upload: 1 << 20, answer: 1024, stream_window: 6 << 20, connection_window: 15 << 20 },
];

fn frame(to: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    to.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    to.extend_from_slice(&[kind, flags]);
    to.extend_from_slice(&stream.to_be_bytes());
    to.extend_from_slice(payload);
}

/// The path of a file in the code of HPACK (RFC 7541, appendix B), as browsers send it.
fn path(file: usize) -> Vec<u8> {
    let (mut code, mut bits) = (0u128, 0);
    for c in format!("/assets/{file:02}.css").bytes() {
        let (one, length) = match c {
            b'0'..=b'2' => (c - b'0', 5),
            b'3'..=b'9' => (c - b'3' + 0b011001, 6),
            b'a' => (0b00011, 5),
            b'c' => (0b00100, 5),
            b'e' => (0b00101, 5),
            b's' => (0b01000, 5),
            b't' => (0b01001, 5),
            b'.' => (0b010111, 6),
            _ => (0b011000, 6),
        };
        code = code << length | u128::from(one);
        bits += length;
    }
    let padding = (8 - bits % 8) % 8;
    code = code << padding | ((1 << padding) - 1);
    let bytes = (bits + padding) / 8;
    let mut text = vec![0x80 | bytes as u8];
    text.extend_from_slice(&code.to_be_bytes()[16 - bytes..]);
    text
}

/// The fields that a browser repeats. They are in the table after the first request.
const REPEATED: [(&str, &str); 11] = [
    (":authority", "www.example.com"),
    ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"),
    ("accept", "text/css,*/*;q=0.1"),
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "no-cors"),
    ("sec-fetch-dest", "style"),
    ("referer", "https://www.example.com/products"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "en-US,en;q=0.9,id;q=0.8"),
    // Browsers send a cookie in its parts.
    ("cookie", "session=4f2a9c7be01d4e6f8a35c2d17b90e8f6"),
    ("cookie", "theme=dark"),
];

/// A request with everything in the table except its path.
fn block(file: usize, upload: usize) -> Vec<u8> {
    let first = 61 + REPEATED.len() as u8;
    let mut block = vec![if upload > 0 { 0x83 } else { 0x82 }, 0x80 | first, 0x87, 0x04];
    block.extend_from_slice(&path(file));
    block.extend((1..REPEATED.len() as u8).map(|i| 0x80 | (first - i)));
    if upload > 0 {
        let length = upload.to_string();
        block.extend_from_slice(&[0x0f, 28 - 15, length.len() as u8]);
        block.extend_from_slice(length.as_bytes());
    }
    block
}

struct Client {
    load: &'static Load,
    /// All requests that come at once, and where the numbers of their streams are.
    requests: Vec<u8>,
    numbers: Vec<(usize, u32)>,
    /// The number of the first stream among them.
    first: u32,
    input: Vec<u8>,
    /// What came since the last WINDOW_UPDATE, on each stream and on all together.
    received: Vec<u32>,
    received_together: u32,
    answered: usize,
}

impl Client {
    fn new(load: &'static Load) -> Self {
        let (mut requests, mut numbers) = (Vec::new(), Vec::new());
        for i in 0..load.at_once {
            let mut add = |kind, flags, payload: &[u8]| {
                numbers.push((requests.len() + 5, 2 * i as u32));
                frame(&mut requests, kind, flags, 0, payload);
            };
            let end = if load.upload > 0 { 0 } else { END_STREAM };
            add(HEADERS, END_HEADERS | end, &block(i % FILES, load.upload));
            for left in (0..load.upload.div_ceil(16384)).rev() {
                add(DATA, if left == 0 { END_STREAM } else { 0 }, &[7; 16384]);
            }
        }
        Self { load, requests, numbers, first: 1, input: Vec::new(), received: vec![0; load.at_once], received_together: 0, answered: 0 }
    }

    /// The start of the connection, with a request that fills the table.
    fn greet(&mut self) {
        self.input.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut settings = vec![0, 2, 0, 0, 0, 0, 0, 4];
        settings.extend_from_slice(&self.load.stream_window.to_be_bytes());
        frame(&mut self.input, SETTINGS, 0, 0, &settings);
        if self.load.connection_window > 65535 {
            frame(&mut self.input, WINDOW_UPDATE, 0, 0, &(self.load.connection_window - 65535).to_be_bytes());
        }
        let mut block = vec![0x82, 0x84, 0x87];
        for (name, value) in REPEATED {
            block.push(0x40);
            for text in [name, value] {
                block.push(text.len() as u8);
                block.extend_from_slice(text.as_bytes());
            }
        }
        frame(&mut self.input, HEADERS, END_HEADERS | END_STREAM, self.first, &block);
        frame(&mut self.input, SETTINGS, 1, 0, &[]);
    }

    fn ask(&mut self) {
        self.first += 2 * self.load.at_once as u32;
        self.received.fill(0);
        self.answered = 0;
        for &(at, number) in &self.numbers {
            self.requests[at..at + 4].copy_from_slice(&(self.first + number).to_be_bytes());
        }
    }

    /// Reads the answers and opens the windows when they are half used, as most clients do.
    fn read(&mut self, mut output: &[u8]) {
        while let Some((&[_, a, b, kind, flags, s, t, u, v], rest)) = output.split_first_chunk() {
            let length = usize::from(a) << 8 | usize::from(b);
            let stream = u32::from_be_bytes([s, t, u, v]);
            if kind == DATA {
                self.received_together += length as u32;
                if self.received_together >= self.load.connection_window / 2 {
                    frame(&mut self.input, WINDOW_UPDATE, 0, 0, &self.received_together.to_be_bytes());
                    self.received_together = 0;
                }
                let received = &mut self.received[(stream - self.first) as usize / 2];
                *received += length as u32;
                if flags & END_STREAM > 0 {
                    self.answered += 1;
                } else if *received >= self.load.stream_window / 2 {
                    frame(&mut self.input, WINDOW_UPDATE, 0, stream, &received.to_be_bytes());
                    *received = 0;
                }
            }
            output = &rest[length..];
        }
    }
}

#[derive(Default)]
struct Server {
    asked: Vec<u32>,
    read: Vec<(u32, usize)>,
    writable: Vec<u32>,
}

impl Handler for Server {
    fn request(&mut self, stream: u32, fields: Fields, _: Option<u64>, end: bool) {
        black_box(&fields);
        if end {
            self.asked.push(stream);
        }
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        self.read.push((stream, black_box(bytes).len()));
        if end {
            self.asked.push(stream);
        }
    }

    fn trailers(&mut self, _: u32, _: Fields) {}

    fn reset(&mut self, stream: u32) {
        panic!("stream {stream} was reset");
    }

    fn writable(&mut self, stream: u32) {
        self.writable.push(stream);
    }
}

/// Makes requests until `done` says that it is enough for their number, and returns this number and the bytes of the answers.
fn run(load: &'static Load, mut done: impl FnMut(usize) -> bool) -> (usize, usize) {
    let limits = Limits { streams: 128, stream_window: 1 << 20, connection_window: 16 << 20, fields: 32768, extended_connect: true };
    let mut connection = Connection::new(limits);
    let mut server = Server::default();
    let mut client = Client::new(load);
    let body = vec![b'x'; load.answer];
    let length = load.answer.to_string();
    let etags: Vec<String> = (0..FILES).map(|file| format!("\"{:016x}\"", (file as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15))).collect();
    // How much of the answer each stream has got.
    let mut sent = vec![0; load.at_once];
    let (mut requests, mut bytes) = (0, 0);
    client.greet();
    client.answered = load.at_once - 1;
    let mut asking = false;
    loop {
        let greeting = client.first == 1;
        for mut input in [&client.input[..], if asking { &client.requests[..] } else { &[] }] {
            while !input.is_empty() {
                let (now, later) = input.split_at(input.len().min(READ));
                connection.receive(now, &mut server).unwrap();
                for (stream, bytes) in server.read.drain(..) {
                    connection.consumed(stream, bytes);
                }
                input = later;
            }
        }
        asking = false;
        client.input.clear();
        for stream in server.asked.drain(..) {
            let file = (stream - client.first) as usize / 2;
            let fields: [(&[u8], &[u8]); 6] = [
                (b"content-type", b"text/css; charset=utf-8"),
                (b"content-length", length.as_bytes()),
                (b"cache-control", b"public, max-age=3600"),
                (b"etag", etags[file % FILES].as_bytes()),
                (b"vary", b"accept-encoding"),
                (b"date", b"Sat, 26 Dec 2026 07:00:00 GMT"),
            ];
            connection.respond(stream, 200, fields, false);
            sent[file] = connection.send(stream, &body, true);
        }
        for stream in server.writable.drain(..) {
            let sent = &mut sent[(stream - client.first) as usize / 2];
            *sent += connection.send(stream, &body[*sent..], true);
        }
        client.read(connection.output());
        bytes += connection.output().len();
        connection.output().clear();
        if client.answered == load.at_once {
            requests += if greeting { 0 } else { load.at_once };
            if done(requests) {
                return (requests, bytes);
            }
            client.ask();
            asking = true;
        }
    }
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    if let (Some(name), Some(number)) = (arguments.next(), arguments.next()) {
        let load = LOADS.iter().find(|load| load.name == name).expect("a load from a to d");
        let number = number.parse().expect("a number of requests");
        run(load, |requests| requests >= number);
        return;
    }
    for load in &LOADS {
        let runs = (0..5).map(|_| {
            let start = Instant::now();
            let mut next = 0;
            let (requests, bytes) = run(load, |requests| {
                // Reading the clock is not free.
                let look = requests >= next;
                next += if look { 100 } else { 0 };
                look && start.elapsed() > Duration::from_secs(2)
            });
            (start.elapsed().as_nanos() as f64 / requests as f64, bytes / requests)
        });
        let (nanoseconds, bytes) = runs.min_by(|a, b| a.0.total_cmp(&b.0)).unwrap();
        println!("{}: {nanoseconds:.0} ns and {bytes} bytes of output for each request", load.name);
    }
}
