//! HTTP/2 with clients and applications that do anything. Whatever they send, the rules between both sides hold.
use http::{
    Fields,
    http2::{Answers, Client, Code, Connection, Handler, Limits},
};
use std::collections::BTreeMap;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
const PRIORITY_UPDATE: u8 = 16;

const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;

const NONE: [(&[u8], &[u8]); 0] = [];

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let [_, a, b, c] = (payload.len() as u32).to_be_bytes();
    [&[a, b, c, kind, flags][..], &stream.to_be_bytes(), payload].concat()
}

/// What the server knows of a request.
#[derive(Default)]
struct Request {
    /// What is missing of its body, if its length is known.
    left: Option<u64>,
    has_ended: bool,
    /// The last `send` did not take everything, and nobody has said yet that there is room.
    is_waiting: bool,
    is_answered: bool,
    /// What we may still send to the client.
    window: i64,
    held: usize,
}

/// The server above the connection. It checks what it hears.
#[derive(Default)]
struct Server {
    open: BTreeMap<u32, Request>,
    first_window: i64,
    /// All that it has heard, the pieces of a body in one.
    log: Vec<String>,
}

impl Server {
    fn say(&mut self, start: String, more: &str) {
        match self.log.last_mut() {
            Some(last) if start.starts_with("data") && last.starts_with(&start) => last.push_str(more),
            _ => self.log.push(start + more),
        }
    }
}

impl Handler for Server {
    fn request(&mut self, stream: u32, fields: Fields, length: Option<u64>, end: bool) {
        let new = Request { left: length, has_ended: end, window: self.first_window, ..Request::default() };
        assert!(self.open.insert(stream, new).is_none(), "{stream} came twice");
        assert!(!end || length.unwrap_or(0) == 0);
        self.say(format!("request {stream} {length:?} {end} "), &fields.iter().count().to_string());
    }
    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        let request = self.open.get_mut(&stream).expect("a body of nobody");
        assert!(!request.has_ended, "{stream} goes on after its end");
        if let Some(left) = &mut request.left {
            *left = left.checked_sub(bytes.len() as u64).expect("a body that is too long");
            assert!(!end || *left == 0, "a body that is too short");
        }
        request.has_ended = end;
        request.held += bytes.len();
        self.say(format!("data {stream} "), &(String::from_utf8_lossy(bytes) + if end { " end" } else { "" }));
    }
    fn trailers(&mut self, stream: u32, _: Fields) {
        let request = self.open.get_mut(&stream).expect("trailers of nobody");
        assert!(!std::mem::replace(&mut request.has_ended, true) && request.left.unwrap_or(0) == 0);
        self.say(format!("trailers {stream}"), "");
    }
    fn reset(&mut self, stream: u32) {
        assert!(self.open.remove(&stream).is_some(), "{stream} is gone already");
        self.say(format!("reset {stream}"), "");
    }
    fn writable(&mut self, stream: u32) {
        let request = self.open.get_mut(&stream).expect("room for nobody");
        assert!(std::mem::take(&mut request.is_waiting), "{stream} has not asked for room");
        self.say(format!("writable {stream}"), "");
    }
}

/// How the client sees a stream.
#[derive(Clone, Copy, PartialEq)]
enum Heard {
    Answer,
    End,
    Reset,
}

struct Anybody {
    connection: Connection,
    server: Server,
    random: u64,
    /// Decides where the bytes are cut. Without it they come as they were sent.
    cuts: Option<u64>,
    next: u32,
    /// This one makes no mistake, so its connection must never end, and both sides agree about the windows.
    is_polite: bool,
    window: i64,
    /// What the client may still send, on all streams and on each.
    credit: i64,
    credits: BTreeMap<u32, i64>,
    /// Requests at the same time.
    streams: usize,
    /// The streams that the server ended while the client was still sending, the last one at the end.
    given_up: Vec<u32>,
    heard: BTreeMap<u32, Heard>,
    /// The stream whose header block goes on.
    unfinished: Option<u32>,
    /// All that the server has sent.
    sent: Vec<u8>,
    has_failed: bool,
}

fn one_of(random: &mut u64, most: u64) -> u64 {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    *random % most
}

impl Anybody {
    fn new(seed: u64, is_cut: bool) -> Self {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let streams = [1, 5, 100][one_of(&mut random, 3) as usize];
        let limits =
            Limits { streams, stream_window: 0, connection_window: 100_000, fields: 4096, extended_connect: seed.is_multiple_of(2) };
        let server = Server { first_window: 65535, ..Server::default() };
        let is_polite = one_of(&mut random, 4) > 0;
        Self {
            connection: Connection::new(limits),
            server,
            random,
            cuts: is_cut.then_some(seed),
            next: 1,
            is_polite,
            window: 65535,
            credit: 65535,
            credits: BTreeMap::new(),
            streams: streams as usize,
            given_up: Vec::new(),
            heard: BTreeMap::new(),
            unfinished: None,
            sent: Vec::new(),
            has_failed: false,
        }
    }

    fn below(&mut self, most: usize) -> usize {
        one_of(&mut self.random, most as u64) as usize
    }

    fn live(mut self) -> (Vec<String>, Vec<u8>) {
        self.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut settings = self.settings();
        if !self.is_polite && self.below(20) == 0 {
            settings.clear();
        }
        self.send(&settings);
        self.read();
        for _ in 0..self.below(200) {
            if self.below(2) == 0 {
                self.ask()
            } else {
                self.answer()
            }
            self.read();
        }
        self.open_all_windows();
        (self.server.log, self.sent)
    }

    /// The server gets bytes, in one piece or in several.
    fn send(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        let before = self.connection.output().len();
        while !rest.is_empty() {
            let most = rest.len() as u64;
            let size = self.cuts.as_mut().map_or(most, |cuts| if one_of(cuts, 3) == 0 { 1 } else { 1 + one_of(cuts, most) });
            let (part, after) = rest.split_at(size as usize);
            let result = self.connection.receive(part, &mut self.server);
            assert!(!self.has_failed || result.is_err(), "it goes on after a mistake");
            if let Err(error) = result {
                // Everybody may be sent away for too many resets.
                assert!(!self.is_polite || error.reason == "too many resets", "{}", error.reason);
                self.has_failed = true;
                self.server.open.clear();
                assert!(self.connection.is_idle() && self.connection.is_finished());
            }
            rest = after;
        }
        // Whoever sends little cannot make the server write much.
        let more = self.connection.output().len() - before;
        assert!(more <= 2 * bytes.len() + 64, "{more} bytes for {}", bytes.len());
    }

    fn settings(&mut self) -> Vec<u8> {
        let mut payload = Vec::new();
        for _ in 0..self.below(4) {
            let (name, value) = match self.below(6) {
                0..=2 => (4, [0, 1, 100, 5000, 65535, 200_000, i32::MAX as u32][self.below(7)]),
                3 => (1, [0, 100, 4096, 1 << 20][self.below(4)]),
                4 => (5, [16384, 16_777_215][self.below(2)]),
                _ => (99, 7),
            };
            if name == 4 {
                let change = i64::from(value) - self.server.first_window;
                if self.is_polite && self.server.open.values().any(|request| request.window + change > i32::MAX.into()) {
                    continue;
                }
                self.server.first_window = value.into();
                self.server.open.values_mut().for_each(|request| request.window += change);
            }
            payload.extend_from_slice(&u16::to_be_bytes(name));
            payload.extend_from_slice(&u32::to_be_bytes(value));
        }
        frame(SETTINGS, 0, 0, &payload)
    }

    fn padded(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        if self.below(4) > 0 {
            return frame(kind, flags, stream, payload);
        }
        let padding = self.below(40);
        frame(kind, flags | PADDED, stream, &[&[padding as u8], payload, &vec![0; padding]].concat())
    }

    /// The client does something.
    fn ask(&mut self) {
        let known: Vec<u32> = (1..self.next).step_by(2).collect();
        let kind = self.below(if self.is_polite { 15 } else { 17 });
        // Those that still take something from the client, and those that the server gave up while it was on the way.
        let is_open = |id: &u32| self.server.open.get(id).is_some_and(|request| !request.has_ended);
        let is_late = |id: &u32| self.given_up.iter().rev().take(self.streams).any(|late| late == id) && self.credits.contains_key(id);
        let fitting: Vec<u32> = known.iter().copied().filter(|id| is_open(id) || kind != 7 && is_late(id)).collect();
        let chosen = if self.is_polite && matches!(kind, 4..=7) { fitting } else { known };
        let any = if chosen.is_empty() { 0 } else { chosen[self.below(chosen.len())] };
        let end = if self.below(4) == 0 { END_STREAM } else { 0 };
        let bytes = match kind {
            0..=3 => {
                let get = &b"\x82\x84\x87\x41\x01a"[..];
                let place = self.below(if self.is_polite { 3 } else { 4 });
                let head = [get, b"\x83\x84\x87\x41\x01b", b"\x83\x84\x87\x41\x01b\x5c\x015", b"\x82\x84\x87"][place];
                let end = if self.is_polite && place == 2 { 0 } else { end };
                let (stream, flags) = (self.next, end | END_HEADERS);
                self.next += 2;
                if end == 0 {
                    self.credits.insert(stream, 65535);
                }
                if self.below(5) > 0 {
                    self.padded(HEADERS, flags, stream, head)
                } else {
                    let (start, rest) = head.split_at(self.below(head.len()));
                    [self.padded(HEADERS, end, stream, start), frame(CONTINUATION, END_HEADERS, stream, rest)].concat()
                }
            }
            _ if any == 0 && (kind < 8 || kind == 11) => return,
            4..=6 => {
                let left = self.server.open.get(&any).and_then(|request| request.left);
                let size = [0, 1, 5, 3000, 16_000][self.below(5)].min(left.unwrap_or(u64::MAX) as usize);
                let end = if left.is_some_and(|left| left > size as u64) && self.is_polite { 0 } else { end };
                let bytes = self.padded(DATA, end, any, &vec![b'x'; size]);
                let used = bytes.len() as i64 - 9;
                let credit = self.credits.entry(any).or_default();
                if self.is_polite && used > self.credit.min(*credit) {
                    return;
                }
                (self.credit, *credit) = (self.credit - used, *credit - used);
                if end > 0 {
                    self.credits.remove(&any);
                }
                bytes
            }
            7 if self.is_polite && self.server.open[&any].left.unwrap_or(0) > 0 => return,
            7 => {
                self.credits.remove(&any);
                frame(HEADERS, END_STREAM | END_HEADERS, any, b"\0\x01t\x011")
            }
            8 | 9 => {
                let step = [1, 100, 70_000, 1 << 30][self.below(4)];
                let stream = if self.below(2) == 0 { 0 } else { any };
                let window = match self.server.open.get_mut(&stream) {
                    Some(request) => &mut request.window,
                    None if stream == 0 => &mut self.window,
                    None => &mut 0,
                };
                if self.is_polite && *window + i64::from(step) > i32::MAX.into() {
                    return;
                }
                *window += i64::from(step);
                frame(WINDOW_UPDATE, 0, stream, &u32::to_be_bytes(step))
            }
            10 | 14 => self.settings(),
            11 => {
                self.credits.remove(&any);
                frame(RST_STREAM, 0, any, &8u32.to_be_bytes())
            }
            12 => frame(PING, self.below(2) as u8, 0, [b"shutdown", b"12345678"][self.below(2)]),
            13 => match self.below(4) {
                0 => frame(PRIORITY, 0, self.next, &[0, 0, 0, 0, 9]),
                1 => frame(PRIORITY_UPDATE, 0, 0, &[&self.next.to_be_bytes()[..], b"u=1, i"].concat()),
                2 => frame(77, 1, 0, b"nobody knows it"),
                _ => frame(GOAWAY, 0, 0, &[0; 8]),
            },
            _ => self.nonsense(),
        };
        self.send(&bytes);
    }

    /// Bytes without a meaning, or a frame with a mistake.
    fn nonsense(&mut self) -> Vec<u8> {
        if self.below(4) == 0 {
            let size = self.below(300);
            return (0..size).map(|_| one_of(&mut self.random, 256) as u8).collect();
        }
        let kind = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 200][self.below(12)];
        let stream = [0, 1, 2, self.next, u32::MAX][self.below(5)];
        let size = [0, 1, 4, 5, 6, 8, 9, 200][self.below(8)];
        let payload: Vec<u8> = (0..size).map(|_| [0, 1, 0x82, 0x84, 0xff][one_of(&mut self.random, 5) as usize]).collect();
        let mut bytes = frame(kind, one_of(&mut self.random, 256) as u8, stream, &payload);
        if self.below(4) == 0 {
            bytes.truncate(self.below(bytes.len()));
        }
        bytes
    }

    /// The server does something with one of its requests, also with one that is gone.
    fn answer(&mut self) {
        if self.next == 1 {
            return;
        }
        let stream = 1 + 2 * self.below(self.next as usize / 2) as u32;
        let is_last = self.below(2) == 0;
        let is_answered = self.server.open.get(&stream).is_some_and(|request| request.is_answered);
        match self.below(12) {
            0..=3 if !is_answered => {
                let long = vec![b'v'; [1, 20_000][self.below(2)]];
                self.connection.respond(stream, 200, [(&b"x-long"[..], &*long)], is_last);
                match self.server.open.get_mut(&stream) {
                    Some(_) if is_last => _ = self.server.open.remove(&stream),
                    Some(request) => request.is_answered = true,
                    None => {}
                }
            }
            4 if !is_answered => self.connection.informational(stream, 103, NONE),
            0..=7 if is_answered => self.pass_on(stream, [0, 1, 500, 40_000, 300_000][stream as usize % 5], is_last),
            8 if is_answered && !self.server.open[&stream].is_waiting => {
                self.connection.trailers(stream, [(&b"t"[..], &b"1"[..])]);
                self.server.open.remove(&stream);
            }
            9 | 10 => {
                let held = self.server.open.get_mut(&stream).map_or(77, |request| std::mem::take(&mut request.held));
                self.connection.consumed(stream, held);
            }
            11 if self.below(4) == 0 => {
                self.connection.reset(stream, Code::Internal);
                self.server.open.remove(&stream);
            }
            11 if self.below(8) == 0 => self.connection.shutdown(),
            _ => {}
        }
    }

    fn pass_on(&mut self, stream: u32, size: usize, is_last: bool) {
        let room = self.connection.capacity(stream);
        let taken = self.connection.send(stream, &vec![b'y'; size], is_last);
        assert_eq!(taken, size.min(room));
        let request = self.server.open.get_mut(&stream).unwrap();
        request.is_waiting = taken < size;
        if is_last && taken == size {
            // The frames are looked at later, so the window is no longer needed then.
            self.window -= taken as i64;
            assert!(!self.is_polite || taken == 0 || request.window >= taken as i64 && self.window >= 0);
            self.server.open.remove(&stream);
        } else {
            self.window -= taken as i64;
            request.window -= taken as i64;
            assert!(!self.is_polite || taken == 0 || request.window >= 0 && self.window >= 0);
        }
    }

    /// The client reads what has come for it.
    fn read(&mut self) {
        let bytes = std::mem::take(self.connection.output());
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let (head, after) = rest.split_at(9);
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let (kind, flags, stream) = (head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]));
            assert!(length <= 16384);
            rest = &after[length..];
            let is_block = matches!(kind, HEADERS | CONTINUATION);
            assert_eq!(self.unfinished, (kind == CONTINUATION).then_some(stream), "a header block is cut");
            if is_block {
                self.unfinished = (flags & END_HEADERS == 0).then_some(stream);
            }
            let heard = self.heard.get(&stream).copied();
            match kind {
                HEADERS | DATA => {
                    assert!(matches!(heard, None | Some(Heard::Answer)), "{stream} goes on after its end");
                    assert!(kind == HEADERS || heard.is_some(), "a body without an answer");
                    self.heard.insert(stream, if flags & END_STREAM == 0 { Heard::Answer } else { Heard::End });
                }
                RST_STREAM => {
                    assert!(self.heard.insert(stream, Heard::Reset) != Some(Heard::Reset), "{stream} ends twice");
                    if self.credits.contains_key(&stream) {
                        self.given_up.push(stream);
                    }
                }
                CONTINUATION => {}
                WINDOW_UPDATE => {
                    let step = i64::from(u32::from_be_bytes(after[..4].try_into().unwrap()));
                    assert!(length == 4 && step > 0);
                    if stream == 0 {
                        self.credit += step
                    } else {
                        self.credits.entry(stream).and_modify(|credit| *credit += step);
                    }
                }
                SETTINGS | PING | GOAWAY => assert_eq!(stream, 0),
                _ => panic!("a frame of the kind {kind}"),
            }
        }
        self.sent.extend_from_slice(&bytes);
    }

    /// Once a polite client takes everything, nobody waits for room any more, and everybody gets all of the answer.
    fn open_all_windows(&mut self) {
        if !self.is_polite || self.has_failed {
            return;
        }
        // Everything that is open gets a window of the same size.
        let wide = 1 << 30;
        let streams: Vec<(u32, i64)> = self.server.open.iter().map(|(id, request)| (*id, request.window)).collect();
        for (stream, window) in [(0, self.window)].into_iter().chain(streams.iter().copied()) {
            if window < wide {
                self.send(&frame(WINDOW_UPDATE, 0, stream, &((wide - window) as u32).to_be_bytes()));
            }
        }
        assert!(self.server.open.values().all(|request| !request.is_waiting), "somebody waits for ever");
        assert_eq!(self.connection.waiting().count(), 0);
        for (stream, _) in streams {
            if !self.server.open[&stream].is_answered {
                self.connection.respond(stream, 200, NONE, false);
            }
            assert_eq!(self.connection.send(stream, &[b'z'; 1000], true), 1000);
        }
        assert!(self.connection.is_idle());
        self.read();
    }
}

#[test]
fn clients_that_do_anything() {
    for seed in 1..=4000 {
        let lives = std::panic::catch_unwind(|| [false, true].map(|is_cut| Anybody::new(seed, is_cut).live()));
        let Ok([(log, sent), (cut_log, cut_sent)]) = lives else { panic!("client {seed}") };
        // It makes no difference where the network has cut the bytes.
        assert_eq!(log, cut_log, "client {seed}");
        assert!(sent == cut_sent, "client {seed}");
    }
}

/// What an application does, and what has come of the requests.
struct Application {
    connection: Client,
    answers: Heads,
    random: u64,
    cuts: Option<u64>,
    /// How far each open request has come: how much of the body is still to come, once the head is there.
    open: BTreeMap<u32, Option<Option<u64>>>,
    /// The windows that the application gave, for the connection and each stream.
    window: i64,
    first_window: i64,
    windows: BTreeMap<u32, i64>,
    is_polite: bool,
    has_failed: bool,
    has_left: bool,
    sent: Vec<u8>,
}

/// Every request gets one head and one end, or is lost once.
#[derive(Default)]
struct Heads {
    /// The requests without an end, and whether the head of the answer has come.
    open: BTreeMap<u32, bool>,
    waiting: BTreeMap<u32, bool>,
    log: Vec<String>,
}

impl Heads {
    fn end(&mut self, stream: u32) {
        assert!(self.open.remove(&stream).is_some(), "{stream} ends twice");
        self.waiting.remove(&stream);
    }
}

impl Answers for Heads {
    fn informational(&mut self, stream: u32, status: u16, _: Fields) {
        assert!(!self.open[&stream] && status < 200);
        self.log.push(format!("informational {stream} {status}"));
    }

    fn head(&mut self, stream: u32, status: u16, fields: Fields, end: bool) {
        assert_eq!(self.open.insert(stream, true), Some(false), "two heads for {stream}");
        self.log.push(format!("head {stream} {status} {} {end}", fields.iter().count()));
        if end {
            self.end(stream);
        }
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        assert!(self.open[&stream], "a body without a head");
        // Pieces of one frame may come one by one.
        if let Some(last) = self.log.last_mut().filter(|last| last.starts_with(&format!("data {stream} ")) && !last.ends_with(" true")) {
            let size: usize = last.split(' ').nth(2).unwrap().parse().unwrap();
            *last = format!("data {stream} {} {end}", size + bytes.len());
        } else {
            self.log.push(format!("data {stream} {} {end}", bytes.len()));
        }
        if end {
            self.end(stream);
        }
    }

    fn trailers(&mut self, stream: u32, _: Fields) {
        assert!(self.open[&stream], "trailers without a head");
        self.log.push(format!("trailers {stream}"));
        self.end(stream);
    }

    fn reset(&mut self, stream: u32, code: Code) {
        self.log.push(format!("reset {stream} {code:?}"));
        self.end(stream);
    }

    fn refused(&mut self, stream: u32) {
        assert!(!self.open[&stream], "a request with an answer is not refused");
        self.log.push(format!("refused {stream}"));
        self.end(stream);
    }

    fn writable(&mut self, stream: u32) {
        assert_eq!(self.waiting.insert(stream, false), Some(true), "nobody waits for {stream}");
        self.log.push(format!("writable {stream}"));
    }
}

impl Application {
    fn new(seed: u64, is_cut: bool) -> Self {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let limits = Limits { streams: 10, stream_window: 0, connection_window: 100_000, fields: 4096, extended_connect: false };
        Self {
            connection: Client::new(limits),
            answers: Heads::default(),
            is_polite: one_of(&mut random, 4) > 0,
            random,
            cuts: is_cut.then_some(seed),
            open: BTreeMap::new(),
            window: 65535,
            first_window: 65535,
            windows: BTreeMap::new(),
            has_failed: false,
            has_left: false,
            sent: Vec::new(),
        }
    }

    fn below(&mut self, most: usize) -> usize {
        one_of(&mut self.random, most as u64) as usize
    }

    fn live(mut self) -> (Vec<String>, Vec<u8>) {
        self.send(&frame(SETTINGS, 0, 0, &[]));
        for _ in 0..self.below(200) {
            match self.below(5) {
                0 => self.request(),
                1 => self.pass_on(),
                _ => self.act(),
            }
            self.take();
        }
        // Whoever still waits for something is told when the connection ends, and nobody twice.
        if !self.has_failed {
            assert_eq!(self.answers.open.len(), self.open.len());
            assert_eq!(self.connection.is_idle(), self.open.is_empty());
            for stream in std::mem::take(&mut self.answers.open).into_keys() {
                self.connection.reset(stream, Code::Cancel);
            }
            assert!(self.connection.is_idle());
        }
        self.take();
        (self.answers.log, self.sent)
    }

    fn request(&mut self) {
        let method = [&b"GET"[..], b"POST"][self.below(2)];
        let fields = [(&b":method"[..], method), (b":scheme", b"http"), (b":authority", b"a"), (b":path", b"/")];
        let (room, end) = (self.connection.room(), method == b"GET");
        let stream = self.connection.request(fields, end);
        assert_eq!(stream.is_some(), room > 0);
        if let Some(stream) = stream {
            self.answers.open.insert(stream, false);
            self.open.insert(stream, None);
            if !end {
                self.windows.insert(stream, self.first_window);
            }
        }
    }

    /// The visitor sends more of a body, takes what has come, or leaves.
    fn pass_on(&mut self) {
        let all: Vec<u32> = self.open.keys().copied().collect();
        if all.is_empty() {
            return;
        }
        let stream = all[self.below(all.len())];
        match self.below(8) {
            0 => {
                self.connection.reset(stream, Code::Cancel);
                self.connection.reset(stream, Code::Cancel);
                self.answers.end(stream);
                self.open.remove(&stream);
            }
            1..=3 => {
                let size = [1, 5000, 1 << 20][self.below(3)];
                self.connection.consumed(stream, size);
            }
            _ if self.windows.contains_key(&stream) => {
                let (size, end) = ([0, 10, 40_000, 200_000][self.below(4)], self.below(4) == 0);
                let taken = self.connection.send(stream, &vec![b'y'; size], end);
                assert!(taken <= size);
                self.answers.waiting.remove(&stream);
                if taken < size {
                    self.answers.waiting.insert(stream, true);
                } else if end {
                    self.windows.remove(&stream);
                }
            }
            _ => {}
        }
    }

    /// The application sends something. Most of it is right.
    fn act(&mut self) {
        let is_wild = !self.is_polite && self.below(8) == 0;
        let all: Vec<u32> = self.open.keys().copied().collect();
        let any = if all.is_empty() { 0 } else { all[self.below(all.len())] };
        let end = if self.below(4) == 0 { END_STREAM } else { 0 };
        let bytes = match self.below(12) {
            _ if is_wild => {
                let kind = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 200][self.below(11)];
                let (size, stream) = ([0, 1, 4, 5, 8, 9, 200][self.below(7)], [any, 0, 1, 2, 999][self.below(5)]);
                let payload: Vec<u8> = (0..size).map(|_| [0, 1, 0x88, 0x84, 0xff][one_of(&mut self.random, 5) as usize]).collect();
                let bytes = frame(kind, one_of(&mut self.random, 256) as u8, stream, &payload);
                self.send(&bytes);
                self.sort_out();
                return;
            }
            0..=6 if any == 0 => return,
            0..=2 if self.open[&any].is_none() => {
                // 200, 200 with five bytes, 304, 103.
                let place = self.below(4);
                let (head, left) = [(&b"\x88"[..], None), (b"\x88\x5c\x015", Some(5)), (b"\x8b", Some(0)), (b"\x08\x03103", None)][place];
                let end = if place == 1 || place == 3 { 0 } else { end };
                if end > 0 {
                    self.open.remove(&any);
                } else if place < 3 {
                    self.open.insert(any, Some(left));
                }
                let (start, rest) = head.split_at(self.below(head.len() + 1));
                [frame(HEADERS, end, any, start), frame(CONTINUATION, END_HEADERS, any, rest)].concat()
            }
            0..=5 if self.open[&any].is_some() => {
                let left = self.open[&any].flatten();
                let size = [0, 1, 5, 3000][self.below(4)].min(left.unwrap_or(3000) as usize);
                let left = left.map(|left| left - size as u64);
                let end = if left.is_some_and(|left| left > 0) { 0 } else { end };
                if end > 0 {
                    self.open.remove(&any);
                } else {
                    self.open.insert(any, Some(left));
                }
                if self.below(4) == 0 && size == 0 && end > 0 {
                    frame(HEADERS, END_STREAM | END_HEADERS, any, b"\0\x0bgrpc-status\x010")
                } else {
                    frame(DATA, end, any, &vec![b'x'; size])
                }
            }
            6 => {
                self.open.remove(&any);
                frame(RST_STREAM, 0, any, &[0u32, 7, 8][self.below(3)].to_be_bytes())
            }
            7 | 8 => {
                let step = [1, 100, 70_000][self.below(3)];
                let stream = if self.below(2) == 0 { 0 } else { any };
                if stream == 0 {
                    self.window += i64::from(step)
                } else if let Some(window) = self.windows.get_mut(&stream) {
                    *window += i64::from(step)
                }
                frame(WINDOW_UPDATE, 0, stream, &u32::to_be_bytes(step))
            }
            9 => {
                let first = [0u32, 100, 65535, 200_000][self.below(4)];
                let change = i64::from(first) - self.first_window;
                self.first_window = first.into();
                self.windows.values_mut().for_each(|window| *window += change);
                frame(SETTINGS, 0, 0, &[&[0, 4][..], &first.to_be_bytes(), &[0, 3], &[0u32, 3, 100][self.below(3)].to_be_bytes()].concat())
            }
            10 => frame(PING, 0, 0, b"12345678"),
            11 if self.below(20) == 0 => {
                self.open.retain(|stream, _| *stream <= any);
                self.has_left = true;
                frame(GOAWAY, 0, 0, &[&any.to_be_bytes()[..], &[0; 4]].concat())
            }
            _ => return,
        };
        self.send(&bytes);
        self.sort_out();
    }

    /// What the connection says about a request counts, and a polite application knows it before.
    fn sort_out(&mut self) {
        let is_open = |stream: &u32| self.answers.open.contains_key(stream);
        assert!(!self.is_polite || self.has_failed || self.open.keys().all(is_open) && self.open.len() == self.answers.open.len());
        self.open.retain(|stream, _| self.answers.open.contains_key(stream));
        self.windows.retain(|stream, _| self.answers.open.contains_key(stream));
        for (stream, has_head) in &self.answers.open {
            let known = self.open.entry(*stream).or_default();
            if *has_head && known.is_none() {
                *known = Some(None);
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let most = rest.len() as u64;
            let size = self.cuts.as_mut().map_or(most, |cuts| if one_of(cuts, 3) == 0 { 1 } else { 1 + one_of(cuts, most) });
            let (part, after) = rest.split_at(size as usize);
            if let Err(error) = self.connection.receive(part, &mut self.answers) {
                // Room comes back only for what the visitor has taken.
                assert!(!self.is_polite || matches!(error.reason, "more DATA than the connection allows"), "{}", error.reason);
                self.has_failed = true;
                self.open.clear();
                self.windows.clear();
                self.answers.open.clear();
                self.answers.waiting.clear();
                assert!(self.connection.is_idle() && self.connection.room() == 0);
            }
            rest = after;
        }
    }

    /// The application reads what the connection has for it. Nobody sends more than the windows allow.
    fn take(&mut self) {
        let output = std::mem::take(self.connection.output());
        let mut rest = output.strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap_or(&output);
        while let Some((head, after)) = rest.split_first_chunk::<9>() {
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let stream = u32::from_be_bytes(head[5..].try_into().unwrap());
            assert!(length <= 16384 && after.len() >= length, "a frame that is too long");
            if head[3] == DATA {
                self.window -= length as i64;
                assert!(!self.is_polite || self.window >= 0, "more than the window of the connection");
                if let Some(window) = self.windows.get_mut(&stream) {
                    *window -= length as i64;
                    assert!(!self.is_polite || length == 0 || *window >= 0, "more than the window of {stream}");
                }
            }
            rest = &after[length..];
        }
        assert!(rest.is_empty());
        self.sent.extend_from_slice(&output);
    }
}

#[test]
fn applications_that_do_anything() {
    for seed in 1..=4000 {
        let lives = std::panic::catch_unwind(|| [false, true].map(|is_cut| Application::new(seed, is_cut).live()));
        let Ok([(log, sent), (cut_log, cut_sent)]) = lives else { panic!("application {seed}") };
        assert_eq!(log, cut_log, "application {seed}");
        assert!(sent == cut_sent, "application {seed}");
    }
}
