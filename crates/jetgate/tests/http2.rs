//! Checks what visitors see who speak HTTP/2. The client writes and reads every frame itself.
mod common;

use common::{
    forms::noise,
    origin::*,
    provider::{HOST, House},
    *,
};
use protocols::http2::hpack::{Decoder, Encoder};
use std::{
    collections::HashMap,
    io::{BufReader, ErrorKind, Read, Write},
    net::TcpStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const LEAVE: u8 = 7;
const WINDOW: u8 = 8;
const MORE: u8 = 9;
const PRIORITY: u8 = 16;

struct Client {
    stream: BufReader<TcpStream>,
    host: String,
    decoder: Decoder,
    encoder: Encoder,
    answers: HashMap<u32, Answer>,
    /// Whose data came, one after the other.
    order: Vec<u32>,
    last: u32,
    /// It says that it has read what came, so that more can come.
    reads: bool,
    /// The error the server left with.
    left: Option<u32>,
}

impl Client {
    fn new(server: &Server) -> Self {
        Self::with_window(server, 65_535)
    }

    /// Each answer may send this much before the client has read some of it.
    fn with_window(server: &Server, window: u32) -> Self {
        let mut client = Self {
            stream: BufReader::new(server.connect()),
            host: "example.org".to_owned(),
            decoder: Decoder::default(),
            encoder: Encoder::default(),
            answers: HashMap::new(),
            order: Vec::new(),
            last: 0,
            reads: true,
            left: None,
        };
        client.stream.get_mut().write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        client.frame(SETTINGS, 0, 0, &[&[0, 4][..], &window.to_be_bytes()].concat());
        client
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, content: &[u8]) {
        let mut frame = (content.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend_from_slice(&[kind, flags]);
        frame.extend_from_slice(&stream.to_be_bytes());
        frame.extend_from_slice(content);
        self.stream.get_mut().write_all(&frame).unwrap();
    }

    fn start(&mut self, fields: &[(&str, &str)], is_whole: bool) -> u32 {
        let mut block = Vec::new();
        self.encoder.start(&mut block);
        fields.iter().for_each(|(name, value)| self.encoder.field(name.as_bytes(), value.as_bytes(), &mut block));
        self.last = if self.last == 0 { 1 } else { self.last + 2 };
        self.answers.insert(self.last, Answer::default());
        let pieces: Vec<&[u8]> = block.chunks(16_384).collect();
        for (number, piece) in pieces.iter().enumerate() {
            let is_last = if number + 1 == pieces.len() { 4 } else { 0 };
            let (kind, flags) = if number == 0 { (HEADERS, is_last | u8::from(is_whole)) } else { (MORE, is_last) };
            self.frame(kind, flags, self.last, piece);
        }
        self.last
    }

    fn ask(&mut self, method: &str, target: &str, more: &[(&str, &str)], is_whole: bool) -> u32 {
        let host = self.host.clone();
        let mut fields = vec![(":method", method), (":scheme", "http"), (":authority", &*host), (":path", target)];
        fields.extend_from_slice(more);
        self.start(&fields, is_whole)
    }

    fn get(&mut self, target: &str) -> u32 {
        self.ask("GET", target, &[], true)
    }

    fn data(&mut self, stream: u32, content: &[u8], is_last: bool) {
        self.frame(DATA, is_last.into(), stream, content);
    }

    fn allow(&mut self, stream: u32, more: u32) {
        self.frame(WINDOW, 0, stream, &more.to_be_bytes());
    }

    /// Reads one frame. Returns whether there was one.
    fn read(&mut self) -> bool {
        let mut head = [0; 9];
        if self.stream.read_exact(&mut head).is_err() {
            return false;
        }
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let (kind, flags, stream) = (head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]));
        let mut content = vec![0; length as usize];
        self.stream.read_exact(&mut content).unwrap();
        let number = |at: usize| u32::from_be_bytes(content[at..at + 4].try_into().unwrap());
        match kind {
            SETTINGS if flags == 0 => self.frame(SETTINGS, 1, 0, &[]),
            PING if flags == 0 => self.frame(PING, 1, 0, &content),
            LEAVE => self.left = Some(number(4)),
            RESET => {
                let answer = self.answers.get_mut(&stream).unwrap();
                (answer.reset, answer.is_over) = (Some(number(0).into()), true);
            }
            HEADERS => {
                assert_eq!(flags & 4, 4, "our heads fit into one frame");
                let fields = self.decoder.decode(&content, 100_000).ok().flatten().unwrap();
                let answer = self.answers.get_mut(&stream).unwrap();
                answer.begin(fields.iter());
                answer.is_over = flags & 1 == 1;
            }
            DATA => {
                let answer = self.answers.get_mut(&stream).unwrap();
                answer.body.extend_from_slice(&content);
                answer.is_over = flags & 1 == 1;
                if self.order.last() != Some(&stream) {
                    self.order.push(stream);
                }
                if self.reads && length > 0 {
                    let is_over = answer.is_over;
                    self.allow(0, length);
                    if !is_over {
                        self.allow(stream, length);
                    }
                }
            }
            _ => {}
        }
        true
    }

    #[track_caller]
    fn until(&mut self, is_enough: impl Fn(&Self) -> bool) {
        while !is_enough(self) {
            let last = self.last;
            assert!(self.read(), "the connection ended, with the error {:?} and {:?}", self.left, self.answers.get(&last));
        }
    }

    /// The whole answer to a request.
    #[track_caller]
    fn answer(&mut self, stream: u32) -> &Answer {
        self.until(|client| client.answers[&stream].is_over);
        &self.answers[&stream]
    }

    /// Has a body sent as fast as the server takes it.
    fn send(&mut self, stream: u32, body: &[u8]) {
        // The server allows this much at once.
        assert!(body.len() <= 1 << 20);
        self.until(|_| true);
        for (number, piece) in body.chunks(16_384).enumerate() {
            self.data(stream, piece, (number + 1) * 16_384 >= body.len());
        }
    }
}

fn start(rules: Option<&str>) -> (Application, Server) {
    let application = Application::start();
    let server = Server::answering(&format!("log access.log\napp http://{}", application.address), rules);
    (application, server)
}

/// The same with a store for answers.
fn start_storing() -> (Application, Server) {
    let application = Application::start();
    let server = Server::answering(&format!("cache 1m\napp http://{}", application.address), None);
    (application, server)
}

#[test]
fn many_requests_share_a_connection() {
    let (application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    let sizes: Vec<usize> = (0..100).map(|i| i * i * 7).collect();
    let asked: Vec<u32> = sizes.iter().map(|size| client.get(&format!("/{}/{size}", ["bytes", "chunks"][size % 2]))).collect();
    for (stream, &size) in asked.into_iter().zip(&sizes) {
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("x-application")), ("200", "yes"));
        assert!(answer.body == body(size), "{size} bytes");
        // What belongs to one connection stays there.
        assert_eq!(answer.field("transfer-encoding").to_owned() + answer.field("connection"), "");
    }
    assert!(application.saw("GET /bytes/0 HTTP/1.1\r\nhost: example.org\r\n"));
    has(&server.written("access.log", "/bytes/0"), &["\"GET /bytes/0 HTTP/2.0\" 200 0 "]);
}

#[test]
fn an_answer_waits_until_the_client_has_room() {
    let (_application, server) = start(None);
    let mut client = Client::new(&server);
    client.reads = false;
    let large = client.get("/bytes/3000000");
    client.until(|client| client.answers[&large].body.len() == 65_535);
    // The others go on meanwhile, as soon as the connection has room.
    let small = client.get("/bytes/10");
    client.allow(0, 1000);
    assert!(client.answer(small).body == body(10));
    client.reads = true;
    client.allow(0, 1 << 20);
    client.allow(large, 1 << 20);
    let answer = client.answer(large);
    assert_eq!(answer.field("content-length"), "3000000");
    assert!(answer.body == body(3_000_000));
}

/// Asks for stored answers, with these priorities, while the connection has no room. Returns their numbers.
fn ask_without_room(client: &mut Client, priorities: &[&str]) -> Vec<u32> {
    let stored = client.get("/bytes/200000");
    client.answer(stored);
    let left: u32 = 65_535;
    client.reads = false;
    let first = client.get(&format!("/bytes/{left}"));
    client.answer(first);
    fn more(priority: &str) -> Vec<(&str, &str)> {
        if priority.is_empty() { vec![] } else { vec![("priority", priority)] }
    }
    let asked: Vec<u32> = priorities.iter().map(|&priority| client.ask("GET", "/bytes/200000", &more(priority), true)).collect();
    client.until(|client| asked.iter().all(|stream| !client.answers[stream].head.is_empty()));
    client.order.clear();
    asked
}

#[test]
fn what_a_page_needs_first_comes_first() {
    let (_application, server) = start_storing();
    let mut client = Client::with_window(&server, 1 << 30);
    let asked = ask_without_room(&mut client, &["i", "i", "u=1", "", "u=0", "", "u=5"]);
    let [picture, other, font, script, style, second, late] = asked[..] else { unreachable!() };
    client.allow(0, 1 << 30);
    asked.iter().for_each(|&stream| assert!(client.answer(stream).body == body(200_000)));
    // Scripts one after the other, pictures in turns.
    assert_eq!(client.order[..6], [style, font, script, second, picture, other]);
    assert!(client.order.len() > 8 && client.order.last() == Some(&late), "{:?}", client.order);
}

#[test]
fn the_first_priority_also_orders_requests_already_waiting() {
    let (_application, server) = start_storing();
    let mut client = Client::with_window(&server, 1 << 30);
    let asked = ask_without_room(&mut client, &["", "", "u=5, i"]);
    client.allow(0, 1 << 30);
    asked.iter().for_each(|&stream| assert!(client.answer(stream).body == body(200_000)));
    assert_eq!(client.order, asked);
}

#[test]
fn a_client_can_want_something_sooner() {
    let (_application, server) = start_storing();
    let mut client = Client::with_window(&server, 1 << 30);
    let asked = ask_without_room(&mut client, &["u=2", "u=4", "u=3", "u=1"]);
    let [script, picture, other, given_up] = asked[..] else { unreachable!() };
    client.frame(PRIORITY, 0, 0, &[&picture.to_be_bytes()[..], b"u=0"].concat());
    // The one that would be next does not hold up the others.
    client.frame(RESET, 0, given_up, &[0, 0, 0, 8]);
    client.allow(0, 1 << 30);
    for stream in [script, picture, other] {
        assert!(client.answer(stream).body == body(200_000));
    }
    assert_eq!(client.order, [picture, script, other]);
}

#[test]
fn who_says_nothing_gets_all_at_once() {
    let (_application, server) = start_storing();
    let mut client = Client::with_window(&server, 1 << 30);
    let stored = client.get("/bytes/200000");
    client.answer(stored);
    client.reads = false;
    let first = client.get("/bytes/65535");
    client.answer(first);
    let asked: Vec<u32> = (0..3).map(|_| client.get("/bytes/200000")).collect();
    client.until(|client| asked.iter().all(|stream| !client.answers[stream].head.is_empty()));
    client.order.clear();
    client.allow(0, 1 << 30);
    asked.iter().for_each(|&stream| assert!(client.answer(stream).body == body(200_000)));
    // Each of them gets a part before one is whole.
    let mut first = client.order[..3].to_vec();
    first.sort_unstable();
    assert!(first == asked && client.order.len() > 6, "{:?}", client.order);
}

/// The end of an answer has no bytes, and can come while the ones before it still wait.
/// The end of an answer comes while another one has filled the connection.
#[test]
fn a_slow_visitor_learns_that_the_answer_is_over() {
    let origin = Origin::new(|head, _, stream| {
        if target(head) == "/large" {
            let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\nContent-Length: {LARGE}\r\n\r\n").as_bytes());
            let _ = stream.write_all(&body(LARGE));
            return;
        }
        let _ = stream.write_all(b"HTTP/1.1 200 Fine\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
        thread::sleep(Duration::from_millis(500));
        let _ = stream.write_all(b"0\r\n\r\n");
    });
    let server = Server::answering(&format!("app {}", origin.address), None);
    let mut client = Client::with_window(&server, 1 << 30);
    client.allow(0, 1 << 30);
    let small = client.get("/small");
    client.until(|client| client.answers[&small].body == b"hello");
    let large = client.get("/large");
    thread::sleep(Duration::from_millis(900));
    client.stream.get_ref().set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(client.answer(large).body == body(LARGE));
    assert_eq!(client.answer(small).body, b"hello");
}

/// Files, an answer from memory and an application, for clients who take the answers slowly or not at all.
fn start_for_slow_clients(more: &str, has_ring: bool) -> (Application, Server) {
    let application = Application::start();
    let lines = format!("listen 127.0.0.1:0\nrules off\n{more}\n/bytes/* app http://{}\nfiles www", application.address);
    let files = [("www/large", &*"x".repeat(1 << 20)), ("www/small", "little")];
    let server = Server::begin(&format!("workers 1\nexample.org {{\n{lines}\n}}"), &files, has_ring);
    (application, server)
}

/// Over HTTP/2 a client says how much it wants of each answer, and could keep one for ever that it does not want.
#[test]
fn an_answer_that_its_client_does_not_take_ends() {
    for has_ring in [true, false] {
        let (_application, server) = start_for_slow_clients("timeout send 1s", has_ring);
        let mut client = Client::with_window(&server, 0);
        let start = Instant::now();
        let asked = ["/large", "/small", "/bytes/100000"].map(|path| client.get(path));
        for stream in asked {
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.body.len(), answer.reset.is_some()), ("200", 0, true));
        }
        assert!(start.elapsed() > Duration::from_millis(900));
        // Only these answers end. The connection goes on.
        client.frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 255, 255]);
        let small = client.get("/small");
        assert_eq!(client.answer(small).body, b"little");
    }
}

#[test]
fn an_answer_that_leaves_byte_by_byte_ends() {
    let (_application, server) = start_for_slow_clients("timeout send 1s", true);
    let mut client = Client::with_window(&server, 1);
    client.reads = false;
    for path in ["/large", "/bytes/100000"] {
        let large = client.get(path);
        client.until(|client| client.answers[&large].body.len() == 1);
        while !client.answers[&large].is_over {
            let length = client.answers[&large].body.len();
            assert!(length < 100);
            thread::sleep(Duration::from_millis(100));
            client.allow(large, 1);
            client.until(|client| client.answers[&large].is_over || client.answers[&large].body.len() > length);
        }
        assert!(client.answers[&large].reset.is_some());
    }
}

/// An answer can wait much longer for others of its connection than for its client.
#[test]
fn an_answer_may_wait_behind_another_one() {
    let (_application, server) = start_for_slow_clients("timeout send 1s", true);
    let mut client = Client::with_window(&server, 1 << 30);
    client.reads = false;
    let asked = ["u=1", "u=5"].map(|priority| client.ask("GET", "/large", &[("priority", priority)], true));
    let length = |client: &Client| asked.iter().map(|stream| client.answers[stream].body.len()).sum::<usize>();
    let is_over = |client: &Client| asked.iter().all(|stream| client.answers[stream].is_over);
    let start = Instant::now();
    while !is_over(&client) {
        let before = length(&client);
        client.allow(0, 40_000);
        client.until(|client| is_over(client) || length(client) >= before + 40_000);
        thread::sleep(Duration::from_millis(100));
    }
    assert!(start.elapsed() > Duration::from_secs(3));
    for stream in asked {
        let answer = &client.answers[&stream];
        assert_eq!((answer.reset, answer.body.len()), (None, 1 << 20));
    }
}

/// A client can ask for many files at once and take none of them.
#[test]
fn answers_that_nobody_takes_hold_little_memory() {
    let (_application, server) = start_for_slow_clients("", true);
    let mut ready = Client::new(&server);
    let large = ready.get("/large");
    ready.answer(large);
    let before = server.memory();
    let all: Vec<Client> = (0..4)
        .map(|_| {
            let mut client = Client::with_window(&server, 0);
            let asked: Vec<u32> = (0..100).map(|_| client.get("/large")).collect();
            client.until(|client| asked.iter().all(|stream| !client.answers[stream].head.is_empty()));
            client
        })
        .collect();
    let held = server.memory() - before;
    assert!(held < 16_000, "{held} KB for {} clients", all.len());
}

/// An application with a long text that gets only a little smaller.
fn long_text(memory: &str, lines: &str) -> (Origin, Server) {
    let text: Vec<u8> = noise(1 << 19).iter().flat_map(|byte| format!("{byte:02x}").into_bytes()).collect();
    let origin = Origin::new(move |_, _, stream| reply(stream, 200, "Content-Type: text/plain\r\n", &text));
    let site = format!("listen 127.0.0.1:0\nrules off\ntimeout send 10m\n{lines}\napp http://{}", origin.address);
    let server = Server::with(&format!("workers 1\n{memory}\nexample.org {{\n{site}\n}}"), &[]);
    (origin, server)
}

/// So many clients that ask for a hundred texts and take nothing of them.
fn ask_in_vain(server: &Server, count: usize) -> Vec<(Client, Vec<u32>)> {
    let begin = |_| {
        let mut client = Client::with_window(server, 0);
        let asked = (0..100).map(|_| client.ask("GET", "/", &[("accept-encoding", "gzip")], true)).collect();
        (client, asked)
    };
    (0..count).map(begin).collect()
}

/// What makes an answer smaller waits for the client too, with everything that it holds.
#[test]
fn smaller_answers_that_nobody_takes_hold_little_memory() {
    let (_origin, server) = long_text("", "buffer off");
    let mut ready = Client::new(&server);
    let text = ready.ask("GET", "/", &[("accept-encoding", "gzip")], true);
    ready.answer(text);
    let before = server.memory();
    let mut all = ask_in_vain(&server, 3);
    for (client, asked) in &mut all {
        client.until(|client| asked.iter().all(|stream| !client.answers[stream].head.is_empty()));
    }
    thread::sleep(Duration::from_secs(1));
    let held = server.memory() - before;
    assert!(held < 45_000, "{held} KB for {} clients", all.len());
}

/// Those that wait behind them go too, instead of taking the memory again.
#[test]
fn answers_that_nobody_takes_end_sooner_when_memory_runs_short() {
    let (origin, server) = long_text("memory 64M", "");
    let all = ask_in_vain(&server, 12);
    assert!(server.logged("Memory runs short: this server uses ") && server.logged("There is enough memory again: "));
    thread::sleep(Duration::from_secs(3));
    let come = origin.count("/");
    assert!(come < 50 * all.len(), "{come} requests were passed on");
}

/// The buffers of the kernel for an answer that nobody has asked to stop can take more memory than there is. So requests wait until there is room for
/// what they could take. A client always gets a few answers at a time, and all of them in the end.
#[test]
fn requests_wait_for_memory() {
    let is_open = Arc::new(AtomicBool::new(false));
    let shut = is_open.clone();
    let origin = Origin::new(move |_, _, stream| {
        while !shut.load(Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
        reply(stream, 200, "", b"done");
    });
    let site = format!("listen 127.0.0.1:0\nrules off\n/here respond 200\napp http://{}", origin.address);
    let server = Server::with(&format!("workers 1\nmemory 64M\nexample.org {{\n{site}\n}}"), &[]);
    let mut all: Vec<_> = (0..4)
        .map(|_| {
            let mut client = Client::new(&server);
            let asked: Vec<_> = (0..100).map(|_| client.ask("GET", "/", &[], true)).collect();
            (client, asked)
        })
        .collect();
    let (mut come, start) = (0, Instant::now());
    while come == 0 || come < origin.count("/") {
        assert!(start.elapsed() < PATIENCE);
        come = origin.count("/");
        // The system tries a connection again after a second when too many come at once.
        thread::sleep(Duration::from_millis(1500));
    }
    assert!((32..300).contains(&come), "{come} of 400 requests were passed on at once");
    let mut other = Client::new(&server);
    let asked = other.ask("GET", "/here", &[], true);
    assert_eq!(other.answer(asked).status(), "200");
    is_open.store(true, Relaxed);
    for (client, asked) in &mut all {
        for &stream in &*asked {
            assert_eq!(client.answer(stream).status(), "200");
        }
    }
}

/// A few bytes of HTTP/2 can say a head of 28 kB, which takes long to judge. Whoever sends many of them has to wait, and nobody else.
#[test]
fn long_heads_made_of_few_bytes_hold_up_nobody_else() {
    const EACH: u32 = 120;
    let lines = "listen 127.0.0.1:0\n/numbers {\nrules off\nmetrics\n}\nrespond 200";
    let server = Server::with(&format!("workers 1\nexample.org {{\n{lines}\n}}"), &[]);
    let cookies: Vec<String> = (0..500).map(|i| format!("{}{}=1", char::from(b'a' + (i % 26) as u8), i)).collect();
    let cookies = cookies.join("; ");
    let mut last = Client::new(&server);
    let mut many: Vec<Client> = (0..4).map(|_| Client::new(&server)).collect();
    for client in &mut many {
        // The first one leaves the cookies in the table of the connection. Each of the others names them seven times.
        let first = client.ask("GET", "/", &[("cookie", &cookies)], true);
        assert_eq!(client.answer(first).status(), "200");
        client.reads = false;
    }
    let mut block = vec![0x82, 0x86, 0x84, 1, 11];
    block.extend_from_slice(b"example.org");
    let mut first = block.clone();
    first.extend_from_slice(&[0x60, 0x7f]);
    let left = cookies.len() - 127;
    first.extend_from_slice(&[(left % 128) as u8 | 128, (left / 128) as u8]);
    first.extend_from_slice(cookies.as_bytes());
    block.extend_from_slice(&[0xbe; 7]);
    for client in &mut many {
        for number in 0..EACH {
            client.last += 2;
            client.answers.insert(client.last, Answer::default());
            client.frame(HEADERS, 5, client.last, if number == 0 { &first } else { &block });
        }
    }
    let numbers = last.get("/numbers");
    let page = String::from_utf8(last.answer(numbers).body.clone()).unwrap();
    let line = page.lines().find(|line| line.starts_with("jetgate_requests_total") && line.contains("\"200\"")).unwrap();
    let done: u32 = line.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(done < 4 * EACH / 2, "{done} of {} went first", 4 * EACH);
    // All of them get their answer.
    for client in &mut many {
        client.until(|client| client.answers.values().all(|answer| answer.is_over));
        assert!(client.answers.values().all(|answer| answer.status() == "200"));
    }
}

/// Each request adds to what waits for it, so it could fill the memory with answers that it never takes.
#[test]
fn a_client_that_never_reads_is_not_listened_to_for_ever() {
    let long = "a".repeat(5000);
    let lines = format!("listen 127.0.0.1:0\nrules off\ntimeout send 1s\nheader X-Long {long}\nrespond 200");
    let server = Server::with(&format!("example.org {{\n{lines}\n}}"), &[]);
    let mut client = Client::new(&server);
    hold_little(client.stream.get_ref(), libc::SO_RCVBUF);
    client.stream.get_ref().set_write_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut block = Vec::new();
    client.encoder.start(&mut block);
    for (name, value) in [(":method", "HEAD"), (":scheme", "http"), (":authority", "example.org"), (":path", "/")] {
        client.encoder.field(name.as_bytes(), value.as_bytes(), &mut block);
    }
    let mut ask = |number: u32| {
        let mut frame = vec![0, 0, block.len() as u8, HEADERS, 5];
        frame.extend_from_slice(&(2 * number + 1).to_be_bytes());
        frame.extend_from_slice(&block);
        client.stream.get_mut().write_all(&frame).err()
    };
    let end = (0..30_000).find_map(&mut ask);
    // What it has sent last waits in the kernel, so the end comes to light later.
    let later = || {
        (30_000..30_200).find_map(|number| {
            thread::sleep(Duration::from_millis(50));
            ask(number)
        })
    };
    let end = end.or_else(later).expect("the server went on");
    assert!(matches!(end.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset), "{end}");
    let mut other = Client::new(&server);
    let asked = other.get("/");
    assert_eq!(other.answer(asked).status(), "200");
}

#[test]
fn an_application_does_not_wait_for_a_visitor_over_http2() {
    let (origin, notes) = large_answers();
    let server = Server::answering(&format!("app {}\nbuffer answers 100MB", origin.address), None);
    for path in ["/length", "/chunks"] {
        let mut client = Client::new(&server);
        client.reads = false;
        let large = client.get(path);
        client.until(|client| client.answers[&large].body.len() == 65_535);
        notes.wait(&format!("{path} is done"));
        client.reads = true;
        client.allow(0, 1 << 30);
        client.allow(large, 1 << 30);
        assert!(client.answer(large).body == body(LARGE), "{path}");
    }
}

#[test]
fn uploads_arrive_whole() {
    let (application, server) = start(None);
    let mut client = Client::new(&server);
    let sent = body(900_000);
    // One says how long it is, the other does not.
    for more in [&[("content-length", "900000")][..], &[]] {
        let stream = client.ask("POST", "/echo", more, false);
        client.send(stream, &sent);
        assert!(client.answer(stream).body == sent);
    }
    assert!(application.saw("\r\ntransfer-encoding: chunked\r\n"));
    // It is told to go on before it sends the body.
    let stream = client.ask("POST", "/echo", &[("content-length", "5"), ("expect", "100-continue"), ("trailer", "x-sum")], false);
    client.until(|client| client.answers[&stream].interim == ["100"]);
    client.data(stream, b"hello", true);
    assert_eq!(client.answer(stream).body, b"hello");
    // The application does not hear of it: one that answers without it would take the body for the next request.
    assert!(!application.saw("\r\nexpect:") && !application.saw("\r\ntrailer:"));
    // An application may answer before it has the whole body.
    let stream = client.ask("POST", "/early", &[], false);
    client.data(stream, b"only the start", false);
    assert_eq!(client.answer(stream).status(), "413");
    let stream = client.get("/bytes/5");
    assert_eq!(client.answer(stream).status(), "200");
}

#[test]
fn rules_and_limits_hold() {
    let (_application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    let mut status = |target: &str| {
        let stream = client.get(target);
        let answer = client.answer(stream);
        (answer.status().to_owned(), answer.field("location").to_owned(), answer.reset)
    };
    assert_eq!(status("/?q=attack").0, "403");
    assert_eq!(status("/old"), ("302".to_owned(), "https://example.org/new".to_owned(), None));
    // Only this request ends, not the connection.
    assert_eq!(status("/drop"), (String::new(), String::new(), Some(2)));
    assert_eq!(status("/status/500").0, "503");
    assert_eq!(status("/bytes/1").0, "200");
    client.host = "nobody.test".to_owned();
    let stream = client.get("/");
    assert_eq!(client.answer(stream).status(), "421");
    client.host = "example.org".to_owned();
    let stream = client.ask("GET", "/", &[("x-long", &"x".repeat(50_000)[..])], true);
    assert_eq!(client.answer(stream).status(), "431");
    // An application may read a form that nobody has called one.
    for (body, status) in [(&b"q=attack"[..], "403"), (b"q=hello", "200")] {
        let stream = client.ask("POST", "/echo", &[], false);
        client.data(stream, body, true);
        assert_eq!(client.answer(stream).status(), status);
    }
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let stream = client.ask("POST", "/echo", &form, false);
    client.data(stream, b"q=attack", true);
    assert_eq!(client.answer(stream).status(), "403");
}

#[test]
fn a_client_can_change_its_mind() {
    let (application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    let held = client.get("/held/one");
    let other = client.get("/slow/100");
    application.wait_for("/held/one");
    client.frame(RESET, 0, held, &8u32.to_be_bytes());
    assert_eq!(client.answer(other).body, b"slow");
    has(&server.written("access.log", "/held/one"), &["\"GET /held/one HTTP/2.0\" 499 "]);
    // It also counts as such when the whole connection is gone.
    client.get("/held/two");
    application.wait_for("/held/two");
    drop(client);
    has(&server.written("access.log", "/held/two"), &["\"GET /held/two HTTP/2.0\" 499 "]);
}

#[test]
fn an_application_may_finish_for_somebody_who_has_left_over_http2() {
    let (origin, notes) = worker();
    let config =
        format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {0}\n/finish/* {{ app {0}; app-finishes on }}\n}}", origin.address);
    let server = Server::with(&config, &[]);
    let mut client = Client::new(&server);
    for path in ["/long", "/finish/long", "/finish/short"] {
        let stream = client.get(path);
        notes.wait(&format!("{path} begins"));
        client.frame(RESET, 0, stream, &8u32.to_be_bytes());
    }
    // Somebody who leaves in the middle of an answer.
    let stream = client.get("/finish/short?hasty");
    while client.answers[&stream].body.is_empty() {
        assert!(client.read());
    }
    drop(client);
    notes.wait("/long was told");
    ["/finish/short", "/finish/long", "/finish/short?hasty"].iter().for_each(|path| notes.wait(&format!("{path} has finished")));
}

#[test]
fn texts_are_replaced_over_http2_too() {
    let origin = Origin::new(|head, _, stream| {
        let text = "<head></head>old ".repeat(if head.contains("/long") { 20_000 } else { 1 });
        reply(stream, 200, "Content-Type: text/html\r\nETag: \"a\"\r\n", text.as_bytes());
    });
    let lines = "replace </head> \"<script></script></head>\" once\nreplace old new";
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\ncompress off\napp {}\n{lines}\n}}", origin.address);
    let server = Server::with(&config, &[]);
    let mut client = Client::new(&server);
    for (path, count) in [("/short", 1), ("/long", 20_000)] {
        let stream = client.get(path);
        let answer = client.answer(stream);
        let wanted = "<head></head>new ".repeat(count).replacen("</head>", "<script></script></head>", 1);
        assert!(answer.body == wanted.as_bytes(), "{path}");
        let length = if count == 1 { wanted.len().to_string() } else { String::new() };
        assert_eq!((answer.status(), answer.field("content-length"), answer.field("etag")), ("200", &*length, ""));
    }
}

#[test]
fn websockets_open_over_http2() {
    let (application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    let fields = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "http"),
        (":authority", "example.org"),
        (":path", "/upgrade"),
        ("sec-websocket-version", "13"),
    ];
    let stream = client.start(&fields, false);
    client.until(|client| client.answers[&stream].body == b"HI");
    assert_eq!(client.answers[&stream].status(), "200");
    client.data(stream, b" there", false);
    client.until(|client| client.answers[&stream].body == b"HI THERE");
    // Another request goes on beside it.
    let other = client.get("/bytes/20");
    assert!(client.answer(other).body == body(20));
    client.data(stream, b", bye", true);
    assert_eq!(client.answer(stream).body, b"HI THERE, BYE");
    assert!(application.saw("GET /upgrade HTTP/1.1\r\n") && application.saw("\r\nupgrade: websocket\r\n"));
    assert!(application.saw("\r\nsec-websocket-key: "));
}

/// The application would take the start of the next request, which is somebody else's, for the body.
#[test]
fn a_websocket_over_http2_has_no_body() {
    let (application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    let fields = [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "http"), (":authority", "example.org")];
    for length in ["0", "28"] {
        let stream = client.start(&[&fields[..], &[(":path", "/upgrade"), ("content-length", length)]].concat(), false);
        // PROTOCOL_ERROR
        assert_eq!(client.answer(stream).reset, Some(1), "{length}");
    }
    let other = client.get("/bytes/20");
    assert!(client.answer(other).body == body(20));
    assert!(!application.saw("/upgrade"));
}

/// A client can ask for something else in the same way. No application may take that for a question over HTTP.
#[test]
fn only_a_websocket_is_spoken_instead_of_http() {
    let (application, server) = start(Some(RULES));
    let mut client = Client::new(&server);
    for protocol in ["h2c", "connect-udp", "webtransport"] {
        let to = [(":scheme", "http"), (":authority", "example.org"), (":path", "/upgrade")];
        let stream = client.start(&[&[(":method", "CONNECT"), (":protocol", protocol)], &to[..]].concat(), true);
        assert_eq!(client.answer(stream).status(), "501", "{protocol}");
    }
    assert!(!application.saw("/upgrade"));
}

#[test]
fn messages_over_http2_pass_the_firewall_first() {
    let (origin, notes) = common::origin::talker();
    let server = Server::answering(&format!("rules websocket on\napp http://{}", origin.address), Some(RULES));
    let mut client = Client::new(&server);
    let mut fields = vec![(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "http"), (":authority", "example.org")];
    fields.extend([(":path", "/chat"), ("sec-websocket-version", "13")]);
    let stream = client.start(&fields, false);
    client.data(stream, &common::origin::frame(0x81, b"hello"), false);
    client.until(|client| client.answers[&stream].body == b"\x81\x02HI\x81\x05hello");
    client.data(stream, &common::origin::frame(0x81, b"{\"text\":\"an attack\"}"), false);
    let answer = client.answer(stream);
    assert!(answer.body.ends_with(b"\x81\x05hello\x88\x11\x03\xf0message refused"), "{}", answer.body.escape_ascii());
    notes.wait("/chat 88 1008 message refused");
    notes.wait("/chat is over");
    // The connection itself goes on.
    let other = client.get("/bytes/20");
    assert_eq!(client.answer(other).status(), "502");
}

#[test]
fn a_tunnel_over_http2_ends_soon_when_only_one_side_is_done() {
    for has_ring in [true, false] {
        let (origin, notes) = common::origin::switcher();
        let lines = common::origin::half_closed(&origin);
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
        let server = Server::begin(&config, &[], has_ring);
        let mut client = Client::new(&server);
        let open = |client: &mut Client, path| {
            let fields = [
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "http"),
                (":authority", "example.org"),
                (":path", path),
                ("sec-websocket-version", "13"),
            ];
            client.start(&fields, false)
        };
        // Once the application is done, nothing more can come in this stream, and nobody has to wait.
        let stream = open(&mut client, "/ends");
        assert_eq!(client.answer(stream).body, b"HI");
        notes.wait("/ends");
        // The visitor is done, and the application does not react.
        let start = std::time::Instant::now();
        let stream = open(&mut client, "/stays");
        client.until(|client| client.answers[&stream].body == b"HI");
        client.data(stream, b"", true);
        assert!(client.answer(stream).reset.is_some());
        let time = start.elapsed().as_millis();
        assert!((500..5000).contains(&time), "{time} ms");
        // As long as the other side speaks, it may finish.
        let stream = open(&mut client, "/counts");
        client.data(stream, b"", true);
        let answer = client.answer(stream);
        assert_eq!((&answer.body[..], answer.reset), (&b"HI0123456789"[..], None));
    }
}

#[test]
fn files_come_over_http2() {
    let text = "0123456789".repeat(50_000);
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\n}\n";
    let server = Server::with(config, &[("www/index.html", "home"), ("www/large.txt", &text)]);
    let mut client = Client::with_window(&server, 1 << 20);
    let stream = client.get("/");
    let answer = client.answer(stream);
    assert_eq!((answer.status(), answer.field("content-type"), &answer.body[..]), ("200", "text/html", &b"home"[..]));
    let tag = answer.field("etag").to_owned();
    let stream = client.ask("GET", "/", &[("if-none-match", &tag)], true);
    let answer = client.answer(stream);
    assert_eq!((answer.status(), answer.body.len()), ("304", 0));
    let stream = client.get("/large.txt");
    assert!(client.answer(stream).body == text.as_bytes());
    let stream = client.ask("GET", "/large.txt", &[("range", "bytes=5-300004")], true);
    let answer = client.answer(stream);
    assert_eq!((answer.status(), answer.field("content-range")), ("206", "bytes 5-300004/500000"));
    assert!(answer.body == text.as_bytes()[5..300_005]);
    let stream = client.ask("HEAD", "/large.txt", &[], true);
    let answer = client.answer(stream);
    assert_eq!((answer.field("content-length"), answer.body.len()), ("500000", 0));
    // One that has room for everything says nothing more, so nothing but the server itself can keep the answer going.
    let mut client = Client::with_window(&server, 1 << 20);
    client.allow(0, 1 << 20);
    client.reads = false;
    for end in [405_263, 65_535, 65_536, 131_071] {
        let stream = client.ask("GET", "/large.txt", &[("range", &format!("bytes=0-{end}"))], true);
        assert!(client.answer(stream).body == text.as_bytes()[..=end], "{end}");
        client.allow(0, 1 << 20);
    }
}

#[test]
fn the_server_says_why_it_leaves() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\ntimeout idle 300ms\nrespond 200 fine\n}\n";
    let server = Server::with(config, &[]);
    let mut client = Client::new(&server);
    let stream = client.get("/");
    assert_eq!(client.answer(stream).body, b"fine");
    while client.read() {}
    assert_eq!(client.left, Some(0), "nothing was wrong, it was only quiet");
    let mut client = Client::new(&server);
    // A window cannot grow by nothing.
    client.allow(0, 0);
    while client.read() {}
    assert_eq!(client.left, Some(1));
}

#[test]
fn a_connection_outlives_a_change_and_ends_with_its_answers() {
    let application = Application::start();
    let app = application.address;
    let site = |doors: &str, word: &str| {
        format!(
            "example.org {{\n{doors}rules off\nrespond 200 {word}\n/slow/* {{\napp {app}\n}}\n/held/* {{\napp {app}\n}}\n/upgrade {{\napp {app}\n}}\n}}\n"
        )
    };
    for has_ring in [true, false] {
        let door = "listen 127.0.0.1:0\n";
        let mut server = Server::begin(&site(door, "one"), &[], has_ring);
        let mut client = Client::new(&server);
        let (first, slow) = (client.get("/"), client.get("/slow/300"));
        assert_eq!(client.answer(first).body, b"one");
        assert!(server.change(&site(door, "two")).0);
        let next = client.get("/");
        assert_eq!(client.answer(next).body, b"two");
        assert_eq!(client.answer(slow).body, b"slow");
        assert_eq!(client.left, None);

        // Its door is closed: it hears that it has to leave, and gets what it has asked for until then.
        let held = client.get(&format!("/held/door-{has_ring}"));
        application.wait_for(&format!("GET /held/door-{has_ring} "));
        assert!(server.change(&site(&format!("listen unix:{}\n", server.folder.join("door.sock").display()), "three")).0);
        client.until(|client| client.left.is_some());
        assert_eq!(client.left, Some(0));
        assert!(!client.answers[&held].is_over);
        application.let_go(&format!("/held/door-{has_ring}"));
        assert_eq!(client.answer(held).body, b"held");
        while client.read() {}

        // The same at the end of the server, which waits for the answers.
        let (is_done, said) = server.change(&site(door, "four"));
        assert!(is_done, "{said}");
        server.address = said.lines().find_map(|line| line.strip_prefix("listening on ")).unwrap().parse().unwrap();
        let (mut client, mut idle) = (Client::new(&server), Client::new(&server));
        let (held, first) = (client.get(&format!("/held/end-{has_ring}")), idle.get("/"));
        let other = client.get(&format!("/held/also-{has_ring}"));
        assert_eq!(idle.answer(first).body, b"four");
        application.wait_for(&format!("GET /held/end-{has_ring} "));
        application.wait_for(&format!("GET /held/also-{has_ring} "));
        server.signal(libc::SIGQUIT);
        while idle.read() {}
        assert_eq!(idle.left, Some(0));
        application.let_go(&format!("/held/also-{has_ring}"));
        assert_eq!(client.answer(other).body, b"held");
        assert!(!client.answers[&held].is_over);
        application.let_go(&format!("/held/end-{has_ring}"));
        assert_eq!(client.answer(held).body, b"held");
        while client.read() {}
        assert_eq!((client.left, server.ended().0), (Some(0), Some(0)));
    }
}

#[test]
fn a_connection_ends_politely_when_another_server_takes_over() {
    for has_ring in [true, false] {
        let application = Application::start();
        let app = application.address;
        let site =
            |word: &str| format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nrespond 200 {word}\n/held/* {{\napp {app}\n}}\n}}\n");
        let mut server = Server::begin(&site("one"), &[], has_ring);
        let (mut client, mut idle) = (Client::new(&server), Client::new(&server));
        let first = idle.get("/");
        assert_eq!(idle.answer(first).body, b"one");
        let held = client.get("/held/one");
        application.wait_for("GET /held/one ");
        server.write(&site("two"));
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        client.until(|client| client.left.is_some());
        assert!(!client.answers[&held].is_over);
        application.let_go("/held/one");
        assert_eq!(client.answer(held).body, b"held");
        while client.read() {}
        assert_eq!(client.left, Some(0));
        // Whoever waits for nothing has to leave as well.
        while idle.read() {}
        assert_eq!(idle.left, Some(0));
        let mut new = Client::new(&server);
        let first = new.get("/");
        assert_eq!(new.answer(first).body, b"two");
    }
}

#[test]
fn pages_from_the_cache_come_over_http2_too() {
    let application = Application::start();
    let lines = format!("cache 1m\nheader X-Cache {{cache}}\napp http://{}", application.address);
    let server = Server::answering(&lines, None);
    let mut client = Client::new(&server);
    let sizes = [("/bytes/0", 0), ("/bytes/500", 500), ("/bytes/900000", 900_000), ("/chunks/300000", 300_000)];
    for (path, size) in sizes {
        for wanted in ["MISS", "HIT"] {
            let stream = client.get(path);
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.field("x-cache"), answer.body.len()), ("200", wanted, size), "{path}");
            assert!(answer.body == body(size) && answer.is_over && answer.reset.is_none());
        }
        let stream = client.ask("HEAD", path, &[], true);
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("content-length"), answer.body.len()), ("200", &*size.to_string(), 0));
        if size > 0 {
            let stream = client.ask("GET", path, &[("range", "bytes=100-299")], true);
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.field("content-length")), ("206", "200"));
            assert!(answer.body == body(size)[100..300]);
        }
    }
    // Something else on this machine may ask it too.
    let count = |path: &str| application.seen.lock().unwrap().iter().filter(|head| head.contains(&format!(" {path} "))).count();
    sizes.iter().for_each(|(path, _)| assert_eq!(count(path), 1, "{path}"));
}

#[test]
fn others_are_asked_and_get_copies_over_http2_too() {
    let gate = Origin::new(|head, _, stream| {
        if head.contains("x-key: yes") {
            return reply(stream, 200, "Remote-User: alice\r\nSet-Cookie: fresh=1\r\n", b"");
        }
        reply(stream, 401, "Content-Type: text/html\r\nSet-Cookie: seen=1\r\n", b"<h1>Who are you?</h1>");
    });
    let (house, second) = [0; 2].map(|_| Origin::new(|head, _, stream| reply(stream, 200, "", target(head).as_bytes()))).into();
    let site = format!("copy {}\nask {}/verify {{ pass Remote-User }}\napp {}", second.address, gate.address, house.address);
    let server = Server::answering(&site, None);
    let mut client = Client::new(&server);
    let sent = String::from_utf8_lossy(&body(200_000)).into_owned();
    for more in [&[("x-key", "yes"), ("content-type", "text/plain")][..], &[("x-key", "yes"), ("expect", "100-continue")]] {
        let stream = client.ask("POST", "/a", more, false);
        client.send(stream, sent.as_bytes());
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("set-cookie"), &answer.body[..]), ("200", "fresh=1", &b"/a"[..]));
    }
    let start = Instant::now();
    while second.count("/a") < 2 {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(2));
    }
    for head in house.asked("/a").iter().chain(&second.asked("/a")) {
        assert!(head.contains("\r\nRemote-User: alice\r\n") && head.ends_with(&sent), "{}", &head[..500]);
    }
    let streams = ["GET", "HEAD", "POST"].map(|method| client.ask(method, "/b", &[], true));
    for (stream, says) in streams.into_iter().zip([&b"<h1>Who are you?</h1>"[..], b"", b"<h1>Who are you?</h1>"]) {
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("content-length"), answer.field("set-cookie")), ("401", "21", "seen=1"));
        assert_eq!(answer.body, says);
    }
    assert_eq!((house.count("/b"), second.count("/b")), (0, 0));
}

#[test]
fn answers_get_smaller_over_http2_too() {
    let application = Application::start();
    let (small, large) = (forms::page(5000), forms::page(1 << 20));
    let address = application.address;
    let lines = format!("/kept/* {{\ncache 1m\napp http://{address}/\n}}\n/app/* {{\napp http://{address}/\n}}\nfiles www");
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\ncompress types text/x-own\n{lines}\n}}\n");
    let server = Server::with(&config, &[("www/index.html", &small), ("www/large.css", &large)]);
    let mut client = Client::new(&server);
    check_forms(&small, &large, |method, path, fields| {
        let stream = client.ask(method, path, fields, true);
        client.answer(stream).clone()
    });
}

#[test]
fn a_large_file_comes_in_parts_over_http2_too() {
    let (origin, lines) = film();
    let server = Server::answering(&lines, None);
    let mut client = Client::new(&server);
    check_film(&origin, &mut |more| {
        let stream = client.ask("GET", "/film", more, true);
        client.answer(stream).clone()
    });
}

#[test]
fn names_that_programs_mix_up_stay_here_over_http2_too() {
    let application = Application::start();
    for (lines, passes, has_ring) in
        [("", false, true), ("", false, false), ("app-underscore on", true, true), ("app-underscore on", true, false)]
    {
        let server = Server::begin(
            &format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n{lines}\n}}\n", application.address),
            &[],
            has_ring,
        );
        let mut client = Client::new(&server);
        // The second time the names come out of the table.
        for _ in 0..2 {
            let forged = [("x_forwarded_for", "10.9.9.9"), ("x.forwarded.for", "10.9.9.9"), ("api_key", "k1")];
            let stream = client.ask("GET", "/head", &forged, true);
            let seen = String::from_utf8(client.answer(stream).body.clone()).unwrap().to_lowercase();
            assert!(seen.contains("x-forwarded-for: 127.0.0.1\r\n") && !seen.contains("10.9.9.9"), "{seen}");
            assert_eq!(seen.contains("api_key: k1\r\n"), passes, "{seen}");
        }
    }
}

#[test]
fn only_what_is_new_gets_compressed_over_http2_too() {
    let origin = visitors::application();
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\n}}\n", origin.address), &[]);
    let mut client = Client::new(&server);
    visitors::check_learning(&mut |target, address, wanted| {
        let stream = client.ask("GET", target, &[("accept-encoding", wanted), ("x-forwarded-for", address)], true);
        let answer = client.answer(stream);
        (answer.field("content-encoding").to_owned(), answer.body.clone())
    });
}

#[test]
fn a_busy_http2_connection_counts_once_even_with_two_answers_in_progress() {
    let server = Server::answering("respond 200 hello\n/short {\nmetrics short\n}\n/numbers {\nmetrics\n}", None);
    let mut idle = Client::new(&server);
    let done = idle.get("/");
    assert_eq!(idle.answer(done).body, b"hello");

    // Stop both answers after one byte, then finish them one at a time.
    let mut busy = Client::with_window(&server, 1);
    busy.reads = false;
    let (first, second) = (busy.get("/a"), busy.get("/b"));
    busy.until(|c| [first, second].iter().all(|id| c.answers[id].body.len() == 1));
    let mut reader = Client::new(&server);
    for (remaining, stream) in [(2, first), (1, second)] {
        let metrics = reader.get("/numbers");
        let page = std::str::from_utf8(&reader.answer(metrics).body).unwrap();
        has(page, &[&format!("\njetgate_requests_in_progress{{site=\"example.org\"}} {}\n", remaining + 1)]);
        let short = reader.get("/short");
        let page = std::str::from_utf8(&reader.answer(short).body).unwrap();
        has(page, &["Active connections: 3 ", "Reading: 0 Writing: 2 Waiting: 1 "]);
        busy.allow(stream, 4);
        assert_eq!(busy.answer(stream).body, b"hello");
    }
    let short = reader.get("/short");
    has(std::str::from_utf8(&reader.answer(short).body).unwrap(), &["Reading: 0 Writing: 1 Waiting: 2 "]);
}

#[test]
fn requests_are_counted_over_http2_too() {
    let server = Server::answering("respond 204\n/numbers {\nmetrics\n}", None);
    let mut client = Client::new(&server);
    let page = check_counts("HTTP/2", &mut |path| {
        let stream = client.get(path);
        client.answer(stream).clone()
    });
    // All of them share one connection.
    has(&page, &["\njetgate_connections 1\n", "\njetgate_connections_total 1\n"]);
}

/// What a browser sends that opens a page.
const OPENS: [(&str, &str); 2] = [("sec-fetch-dest", "document"), ("sec-fetch-mode", "navigate")];

/// An application that names other files on each page, and does so in the middle of a tag.
fn pages() -> Origin {
    Origin::new(|head, _, stream| {
        let path = target(head);
        let (kind, page) = match path {
            "/data" => ("application/json", String::new()),
            // Made for whoever asks, by the cookie or by the address.
            _ if path.starts_with("/account") => {
                let who = head.lines().find_map(|line| line.strip_prefix("cookie: ")).unwrap_or("nobody");
                ("text/html", format!("<link rel=stylesheet href=/of/{who}.css>"))
            }
            _ => ("text/html; charset=utf-8", format!("<link rel=stylesheet href=/own{path}.css>")),
        };
        if path == "/early" {
            let _ = stream.write_all(b"HTTP/1.1 103 Early Hints\r\nX-Secret: 1\r\nLink: </told.css>; rel=preload; as=style\r\n\r\n");
        }
        let page = format!("<html><head><link rel=stylesheet href='/all.css'>{page}</head><body>hello");
        let _ = stream.write_all(format!("HTTP/1.1 200 Fine\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n", page.len()).as_bytes());
        for part in page.as_bytes().chunks(30) {
            let _ = stream.write_all(part);
            thread::sleep(Duration::from_millis(2));
        }
    })
}

#[test]
fn a_browser_hears_early_what_a_page_needs() {
    let origin = pages();
    let server = Server::answering(&format!("app {}\n/off early-hints off", origin.address), None);
    let mut client = Client::new(&server);
    let mut open = |path: &str, more: &[(&str, &str)]| {
        let stream = client.ask("GET", path, &[&OPENS[..], more].concat(), true);
        let answer = client.answer(stream);
        assert_eq!(answer.status(), "200", "{path}");
        assert!(answer.body.ends_with(b"hello"));
        answer.interim.clone()
    };
    let told = |names: &str| {
        vec![format!("103 {}", names.split(' ').map(|name| format!("<{name}>; rel=preload; as=style")).collect::<Vec<_>>().join(", "))]
    };
    // The first two answers teach: an address has to come twice.
    assert_eq!(open("/a", &[]), [""; 0]);
    assert_eq!(open("/a", &[]), [""; 0]);
    assert_eq!(open("/a", &[]), told("/all.css /own/a.css"));
    // Nobody has opened these, but they are of the same host.
    assert_eq!(open("/b", &[]), [""; 0]);
    assert_eq!(open("/c", &[]), told("/all.css"));
    assert_eq!(open("/c", &[]), told("/all.css"));
    assert_eq!(open("/c?page=2", &[("cookie", "a=1")]), told("/all.css /own/c.css"));
    // What somebody who is known gets stays with them.
    for _ in 0..3 {
        assert_eq!(open("/account", &[("cookie", "secret")]), told("/all.css"));
        assert_eq!(open("/account?token=secret", &[]), told("/all.css"));
    }
    assert_eq!(open("/off", &[]), [""; 0]);
    // The application's own word goes on as well, without anything else.
    assert_eq!(open("/early", &[]), [told("/all.css"), told("/told.css")].concat());

    // A program does not have to know what a 103 is.
    for more in [&[][..], &[("sec-fetch-dest", "empty")], &[("sec-fetch-dest", "iframe")]] {
        for path in ["/a", "/early"] {
            let stream = client.ask("GET", path, more, true);
            assert_eq!(client.answer(stream).interim, [""; 0], "{path} {more:?}");
        }
    }
    let stream = client.ask("HEAD", "/a", &OPENS, true);
    assert_eq!(client.answer(stream).interim, [""; 0]);
}

/// What is said before the answer waits for a client that does not read, so an application cannot say as much as it likes.
#[test]
fn an_application_that_hints_for_ever_is_not_passed_on_for_ever() {
    let origin = Origin::new(|_, _, stream| {
        // Each one is new, because HTTP/2 writes a line that it has just sent in a few bytes.
        let hint = |n| format!("HTTP/1.1 103 Early Hints\r\nLink: </{n}{}.css>; rel=preload; as=style\r\n\r\n", "a".repeat(1000));
        let _ = stream.write_all((0..2000).map(hint).collect::<String>().as_bytes());
        let _ = stream.write_all(b"HTTP/1.1 200 Fine\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello");
    });
    let server = Server::answering(&format!("app {}", origin.address), None);
    let mut client = Client::new(&server);
    for _ in 0..2 {
        let stream = client.ask("GET", "/", &OPENS, true);
        let answer = client.answer(stream);
        assert_eq!((answer.status(), &answer.body[..]), ("200", &b"hello"[..]));
        assert!((10..=40).contains(&answer.interim.len()), "{} hints", answer.interim.len());
    }
}

/// Visitors who wait for a page that somebody else has asked for hear it too, and a page out of the store says it itself.
#[test]
fn hints_come_before_a_page_that_is_made_for_many() {
    let origin = Origin::new(|_, _, stream| {
        thread::sleep(Duration::from_millis(300));
        let page = "<link rel=stylesheet href=/a.css><body>hello";
        let _ = stream
            .write_all(format!("HTTP/1.1 200 Fine\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{page}", page.len()).as_bytes());
    });
    let server = Server::answering(&format!("app {}\ncache 1s\ncache-stale off\nheader X-Cache {{cache}}", origin.address), None);
    let mut client = Client::new(&server);
    let open = |client: &mut Client| client.ask("GET", "/", &OPENS, true);
    for _ in 0..2 {
        let stream = open(&mut client);
        assert_eq!(client.answer(stream).interim, [""; 0]);
        thread::sleep(Duration::from_millis(1200));
    }
    let (first, second) = (open(&mut client), open(&mut client));
    for stream in [first, second] {
        assert_eq!(client.answer(stream).interim, ["103 </a.css>; rel=preload; as=style"]);
    }
    let stored = open(&mut client);
    let answer = client.answer(stored);
    assert_eq!((answer.field("x-cache"), &*answer.interim.concat()), ("HIT", "103 </a.css>; rel=preload; as=style"));
}

/// A page that is here already names its files to the first browser that opens it, whoever has asked for the page before.
#[test]
fn a_page_that_is_here_says_what_it_needs() {
    let page = |name: &str| format!("<html><head><link rel=stylesheet href=/{name}.css></head><body>hello").into_bytes();
    let origin = Origin::new(move |head, _, stream| {
        let name = target(head).trim_start_matches('/');
        let (mut body, mut more) = (page(name), "Link: </front.woff2>; rel=preload; as=font; crossorigin\r\n");
        if name.starts_with("zipped") {
            let mut encoder = compress::Encoder::new(compress::Coding::Gzip, 6);
            encoder.begin(None);
            encoder.add(&body.split_off(0), compress::Then::Nothing, &mut body);
            more = "Content-Encoding: gzip\r\n";
        }
        let head = format!("HTTP/1.1 200 Fine\r\nContent-Type: text/html\r\n{more}Content-Length: {}\r\n\r\n", body.len());
        let _ = stream.write_all(&[head.as_bytes(), &body].concat());
    });
    let lines = format!(
        "app {}\nheader X-Cache {{cache}}\ncache 1m\n/zipped-now cache off\n/changed replace .css .new.css\n/file.html files www",
        origin.address
    );
    let server = Server::with(
        &format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"),
        &[("www/file.html", str::from_utf8(&page("file")).unwrap())],
    );
    let mut client = Client::new(&server);
    let mut ask = |path: &str, more: &[(&str, &str)]| {
        let stream = client.ask("GET", path, more, true);
        client.answer(stream).clone()
    };
    let told = |name: &str| format!("103 </{name}.css>; rel=preload; as=style");
    for (path, wanted) in [
        ("/stored", "103 </stored.css>; rel=preload; as=style, </front.woff2>; rel=preload; as=font; crossorigin"),
        ("/zipped", &told("zipped")),
        // What it says is not what the browser gets.
        ("/changed", ""),
    ] {
        assert_eq!((ask(path, &[]).field("x-cache"), &*ask(path, &[]).interim.concat()), ("MISS", ""), "{path}");
        for _ in 0..2 {
            let answer = ask(path, &OPENS);
            assert_eq!((answer.status(), answer.field("x-cache"), &*answer.interim.concat()), ("200", "HIT", wanted), "{path}");
        }
    }
    let answer = ask("/file.html", &OPENS);
    assert_eq!((answer.status(), &*answer.interim.concat()), ("200", &*told("file")));
    // A browser that has the page has its files as well, or finds them in it.
    let again = ask("/file.html", &[&OPENS[..], &[("if-none-match", answer.field("etag"))]].concat());
    assert_eq!((again.status(), again.interim.len()), ("304", 0));
    // The application compresses this one, and nobody keeps it. Two answers teach.
    for wanted in ["", "", &told("zipped-now")] {
        assert_eq!(&*ask("/zipped-now", &OPENS).interim.concat(), wanted);
    }
}

#[test]
fn a_visitor_stays_with_one_application_over_http2_too() {
    let (origins, server) = shop("example.org {\n listen 127.0.0.1:0", &[]);
    check_stays(&origins, "", &|fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", "/stay", fields, true);
        client.answer(stream).clone()
    });
}

#[test]
fn tokens_are_checked_over_http2_too() {
    use common::bearer::{SECRET, check_tokens, house, keys, lines};
    let (house, keys) = (house(), keys(&SECRET));
    let files = [("keys.json", &*keys)];
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\n{}}}\n", lines(&house.address.to_string())), &files);
    check_tokens(&house, &mut |target, fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", target, fields, true);
        let answer = client.answer(stream);
        let how = answer.head.iter().find(|(name, _)| name == "www-authenticate").map_or_else(String::new, |(_, how)| how.clone());
        (answer.status().parse().unwrap(), how)
    });
}

#[test]
fn passwords_are_checked_over_http2_too() {
    use common::{
        bearer::house,
        logins::{USERS, check_logins, lines},
    };
    let house = house();
    let files = [("users", USERS)];
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\n{}}}\n", lines(&house.address.to_string())), &files);
    check_logins(&house, &mut |target, fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", target, fields, true);
        let answer = client.answer(stream);
        let how = answer.head.iter().find(|(name, _)| name == "www-authenticate").map_or_else(String::new, |(_, how)| how.clone());
        (answer.status().parse().unwrap(), how)
    });
}

#[test]
fn a_speed_holds_up_no_other_answer_over_http2() {
    let large = "x".repeat(3 << 20);
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{LIMITED}\n}}");
    let server = Server::with(&config, &[("www/large", &large), ("www/slow/large", &large)]);
    check_speed(&mut Client::new(&server), Client::get, |client, stream| client.answer(stream).body.len());
}

#[test]
fn new_rules_only_watch_over_http2_too() {
    let application = Application::start();
    for (state, status) in [(&*on_trial(), "200"), ("used 4.99.0\n", "403")] {
        let server = newer_rules(application.address, state);
        let mut client = Client::new(&server);
        let stream = client.get("/bytes/10?new-attack");
        assert_eq!(client.answer(stream).status(), status);
        for (form, status) in [("a=new-attack", status), ("file=../../etc/passwd", "403")] {
            let stream = client.ask("POST", "/bytes/10", &[("content-type", "application/x-www-form-urlencoded")], false);
            client.data(stream, form.as_bytes(), true);
            assert_eq!(client.answer(stream).status(), status, "{form}");
        }
    }
}

#[test]
fn a_visitor_signs_in_and_out_over_http2() {
    let house = House::new("http2");
    let server = house.server("");
    let mut client = Client::new(&server);
    house.whole_way(HOST, |method, target, more| {
        let stream = client.ask(method, target, more, true);
        client.answer(stream).clone()
    });
}
