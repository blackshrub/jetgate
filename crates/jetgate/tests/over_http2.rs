//! Applications that speak HTTP/2 are asked like all others, and what works with HTTP/1.1 works with them too.
mod common;
use common::{
    authority::*,
    calls::{Caller, Calls},
    *,
};
use protocols::{
    Fields,
    http2::{Answers, Client, Code, Connection, Handler, Limits},
};
use std::{
    collections::HashMap,
    fs,
    io::{self, BufReader, Read, Write},
    mem,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::Duration,
};

const BIG: usize = 64 << 20;
/// Nobody listens here. A port that was free a moment ago may belong to another test by now.
const AWAY: &str = "127.0.0.9:1";

/// An application that speaks HTTP/2. HTTP/1.1 it speaks only with somebody who begins with that.
struct App {
    address: SocketAddr,
    /// Each connection, and the fields of each request.
    seen: Arc<Mutex<Vec<String>>>,
    /// So much of large answers has left.
    sent: Arc<AtomicUsize>,
}

impl App {
    /// It takes so many requests at the same time on each connection.
    fn start(streams: u32) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let app = Self { address: listener.local_addr().unwrap(), seen: Arc::default(), sent: Arc::default() };
        let (seen, sent) = (app.seen.clone(), app.sent.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (seen, sent) = (seen.clone(), sent.clone());
                thread::spawn(move || _ = talk(stream.unwrap(), &seen, &sent, streams));
            }
        });
        app
    }

    fn count(&self, text: &str) -> usize {
        self.seen.lock().unwrap().iter().filter(|line| line.contains(text)).count()
    }

    fn server(&self, lines: &str) -> Server {
        Server::answering(&format!("app h2c://{}\n{lines}", self.address), None)
    }
}

enum Event {
    Request(Vec<(String, String)>),
    Piece(Vec<u8>),
    End,
    Room,
}

#[derive(Default)]
struct Events(Vec<(u32, Event)>);

impl Handler for Events {
    fn request(&mut self, stream: u32, fields: Fields, _: Option<u64>, end: bool) {
        let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
        self.0.push((stream, Event::Request(fields.iter().map(|(name, value)| (text(name), text(value))).collect())));
        self.0.extend(end.then_some((stream, Event::End)));
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        self.0.push((stream, Event::Piece(bytes.to_vec())));
        self.0.extend(end.then_some((stream, Event::End)));
    }

    fn trailers(&mut self, stream: u32, _: Fields) {
        self.0.push((stream, Event::End));
    }

    fn reset(&mut self, _: u32) {}

    fn writable(&mut self, stream: u32) {
        self.0.push((stream, Event::Room));
    }
}

#[derive(Default)]
struct Open {
    path: String,
    came: usize,
    sum: u64,
    left: Vec<u8>,
    at: usize,
}

fn sum_of(bytes: &[u8]) -> u64 {
    bytes.iter().map(|&byte| u64::from(byte)).sum()
}

fn reply(connection: &mut Connection, number: u32, status: u16, body: &[u8]) {
    let length = body.len().to_string();
    let fields = [(&b"content-type"[..], &b"text/plain"[..]), (b"content-length", length.as_bytes())];
    connection.respond(number, status, fields, false);
    connection.send(number, body, true);
}

fn talk(mut stream: TcpStream, seen: &Mutex<Vec<String>>, sent: &AtomicUsize, streams: u32) -> io::Result<()> {
    let count = |text: &str| seen.lock().unwrap().iter().filter(|line| line.contains(text)).count();
    let mut room = [0; 1 << 14];
    let mut size = stream.read(&mut room)?;
    if room.starts_with(b"PROXY ") {
        // Who the visitor is stands in front of everything else.
        let end = room.iter().position(|&c| c == b'\n').unwrap() + 1;
        seen.lock().unwrap().push(String::from_utf8_lossy(&room[..end]).into_owned());
        room.copy_within(end..size, 0);
        size -= end;
        if size == 0 {
            size = stream.read(&mut room)?;
        }
    }
    if !room[..size].starts_with(b"PRI ") {
        return talk_plainly(stream, String::from_utf8_lossy(&room[..size]).to_lowercase(), seen);
    }
    seen.lock().unwrap().push("a connection".to_owned());
    let limits = Limits { streams, stream_window: 64 << 10, connection_window: 1 << 20, fields: 64 << 10, extended_connect: false };
    let (mut connection, mut all, mut waiting) = (Connection::new(limits), HashMap::<u32, Open>::new(), Vec::new());
    let kind = [(&b"content-type"[..], &b"text/plain"[..])];
    while size > 0 {
        let mut events = Events::default();
        connection.receive(&room[..size], &mut events).map_err(|e| io::Error::other(e.reason))?;
        for (number, event) in events.0 {
            let open = all.entry(number).or_default();
            match event {
                Event::Request(fields) => {
                    let of = |name: &str| fields.iter().find(|(own, _)| own == name).map_or("", |(_, value)| value);
                    seen.lock().unwrap().push(fields.iter().map(|(name, value)| format!("{name}: {value}\n")).collect());
                    open.path = of(":path").to_owned();
                    match &*open.path {
                        "/hello" if of(":method") == "HEAD" => connection.respond(number, 200, [(&b"content-length"[..], &b"5"[..])], true),
                        "/health" => reply(&mut connection, number, 200, b"fine"),
                        "/hello" | "/named" | "/chosen/one" | "/chosen/two" => reply(&mut connection, number, 200, b"hello"),
                        "/text" => reply(&mut connection, number, 200, "The same words again. ".repeat(1000).as_bytes()),
                        "/early" => reply(&mut connection, number, 413, b"too much"),
                        "/told" => {
                            let link = |name: &str| format!("</{name}.css>; rel=preload; as=style");
                            for name in ["one", "two"] {
                                connection.informational(number, 103, [(&b"link"[..], link(name).as_bytes()), (b"x-secret", b"1")]);
                            }
                            reply(&mut connection, number, 200, b"told");
                        }
                        "/ready" => reply(&mut connection, number, 200, b"ready"),
                        "/busy" if count("/ready") == 0 => reply(&mut connection, number, 503, b"busy"),
                        "/busy" => reply(&mut connection, number, 200, b"not busy"),
                        "/page" => {
                            let page = "<html><!--#include virtual=\"/hello\" --> and more";
                            connection.respond(number, 200, [(&b"content-type"[..], &b"text/html"[..])], false);
                            connection.send(number, page.as_bytes(), true);
                        }
                        "/secret" => reply(&mut connection, number, 200, b"it is a secret"),
                        "/empty" => connection.respond(number, 204, [], true),
                        "/same" => connection.respond(number, 304, [(&b"etag"[..], &b"\"one\""[..])], true),
                        "/bare" => connection.respond(number, 200, kind, true),
                        "/pieces" => {
                            connection.respond(number, 200, kind, false);
                            connection.send(number, b"one;", false);
                            connection.send(number, b"two;", false);
                            connection.trailers(number, [(&b"x-after"[..], &b"yes"[..])]);
                        }
                        "/big" => {
                            connection.respond(number, 200, kind, false);
                            open.left = vec![7; BIG];
                            go_on(&mut connection, number, open, sent);
                        }
                        "/none" => {
                            connection.respond(number, 200, kind, false);
                            connection.reset(number, Code::Internal);
                        }
                        path @ ("/half" | "/cut") => {
                            let length = [(&b"content-length"[..], &b"100"[..])];
                            connection.respond(number, 200, if path == "/half" { length } else { kind }, false);
                            connection.send(number, b"half", false);
                            stream.write_all(&mem::take(connection.output()))?;
                            thread::sleep(Duration::from_millis(200));
                            connection.reset(number, Code::Internal);
                        }
                        "/together" => {
                            waiting.push(number);
                            if waiting.len() == 100 {
                                waiting.drain(..).for_each(|number| reply(&mut connection, number, 200, b"hello"));
                            }
                        }
                        "/last" => {
                            connection.shutdown();
                            reply(&mut connection, number, 200, b"last");
                        }
                        // It ends as if it was started again.
                        "/die" => return Ok(()),
                        "/once" if count("/once") == 1 => return Ok(()),
                        "/once" => reply(&mut connection, number, 200, b"again"),
                        _ => {}
                    }
                }
                Event::Piece(_) if open.path == "/early" => {}
                Event::Piece(bytes) => {
                    connection.consumed(number, bytes.len());
                    open.came += bytes.len();
                    open.sum += sum_of(&bytes);
                }
                Event::End if open.path == "/count" => {
                    reply(&mut connection, number, 200, format!("{} {}", open.came, open.sum).as_bytes());
                }
                Event::End => {}
                Event::Room => go_on(&mut connection, number, open, sent),
            }
        }
        stream.write_all(&mem::take(connection.output()))?;
        if connection.is_finished() {
            // What is still on its way must not break what has left.
            stream.shutdown(Shutdown::Write)?;
            while stream.read(&mut room)? > 0 {}
            return Ok(());
        }
        size = stream.read(&mut room)?;
    }
    Ok(())
}

fn go_on(connection: &mut Connection, number: u32, open: &mut Open, sent: &AtomicUsize) {
    while open.at < open.left.len() {
        let end = open.left.len().min(open.at + (64 << 10));
        let taken = connection.send(number, &open.left[open.at..end], end == open.left.len());
        if taken == 0 {
            return;
        }
        open.at += taken;
        sent.fetch_add(taken, Relaxed);
    }
}

/// HTTP/1.1: short answers, or a WebSocket that says hello once.
fn talk_plainly(mut stream: TcpStream, mut head: String, seen: &Mutex<Vec<String>>) -> io::Result<()> {
    let mut room = [0; 1 << 14];
    while !head.is_empty() {
        // A client can check the request log as soon as it receives the reply.
        seen.lock().unwrap().push(format!("plain {head}"));
        if head.contains("upgrade: websocket") {
            let accept = "sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
            write!(stream, "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n{accept}\r\n\r\n")?;
            let _ = stream.read(&mut room)?;
            stream.write_all(b"\x81\x05hello")?;
        } else {
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\nhello")?;
        }
        let size = stream.read(&mut room)?;
        head = String::from_utf8_lossy(&room[..size]).to_lowercase();
    }
    Ok(())
}

/// What somebody hears over HTTP/2: answers before the real one, and the body.
#[derive(Default)]
struct Heard {
    early: Vec<String>,
    body: Vec<u8>,
    is_over: bool,
}

impl Answers for Heard {
    fn informational(&mut self, _: u32, status: u16, fields: Fields) {
        let fields = fields.iter().map(|(name, value)| format!("{}: {}", name.escape_ascii(), value.escape_ascii()));
        self.early.push(format!("{status} {}", fields.collect::<Vec<_>>().join(", ")));
    }

    fn head(&mut self, _: u32, _: u16, _: Fields, end: bool) {
        self.is_over = end;
    }

    fn data(&mut self, _: u32, bytes: &[u8], end: bool) {
        self.body.extend_from_slice(bytes);
        self.is_over = end;
    }

    fn trailers(&mut self, _: u32, _: Fields) {
        self.is_over = true;
    }

    fn reset(&mut self, _: u32, code: Code) {
        panic!("{code:?}");
    }

    fn refused(&mut self, _: u32) {
        panic!("refused");
    }

    fn writable(&mut self, _: u32) {}
}

/// Asks once and returns all that comes, also if it breaks off.
fn once(server: &Server, method: &str, path: &str, more: &str) -> String {
    let mut stream = server.connect();
    let text = request(path, &format!("{more}Connection: close\r\n")).replacen("GET", method, 1);
    stream.write_all(text.as_bytes()).unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

fn post(server: &Server, path: &str, more: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = server.connect();
    let head = request(path, &format!("{more}Connection: close\r\n")).replacen("GET", "POST", 1);
    let (mut writer, all) = (stream.try_clone().unwrap(), [head.as_bytes(), body].concat());
    // An answer may come before all of this is taken.
    thread::spawn(move || _ = writer.write_all(&all));
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    parts(&answer)
}

/// Sends so many requests at the same time over one connection. Returns their streams.
fn ask_together(visitor: &mut Caller, path: &str, count: usize) -> Vec<u32> {
    let fields = [(":method", "GET"), (":scheme", "http"), (":authority", "example.org"), (":path", path)];
    let fields = fields.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let all: Vec<u32> = (0..count).map(|_| visitor.client.request(fields, true).unwrap()).collect();
    // This sends what waits.
    visitor.send(all[0], b"", true);
    all
}

#[test]
fn every_kind_of_request_gets_its_answer() {
    let app = App::start(100);
    let server = app.server("");
    for _ in 0..3 {
        assert_eq!(server.get("/hello"), (200, b"hello".to_vec()));
        assert_eq!(server.get("/pieces"), (200, b"one;two;".to_vec()));
        assert_eq!(server.get("/bare"), (200, Vec::new()));
    }
    let head = once(&server, "HEAD", "/hello", "");
    has(&head, &["HTTP/1.1 200", "content-length: 5\r\n"]);
    assert!(head.ends_with("\r\n\r\n"), "{head}");
    let empty = once(&server, "GET", "/empty", "");
    assert!(empty.starts_with("HTTP/1.1 204") && empty.ends_with("\r\n\r\n") && !empty.contains("chunked"), "{empty}");
    let same = once(&server, "GET", "/same", "If-None-Match: \"one\"\r\n");
    assert!(same.starts_with("HTTP/1.1 304") && same.ends_with("\r\n\r\n") && same.contains("etag: \"one\""), "{same}");
    // Many over one connection, among them some without a body.
    let mut stream = BufReader::new(server.connect());
    for _ in 0..50 {
        stream.get_mut().write_all(request("/hello", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut stream), (200, b"hello".to_vec()));
    }
    assert_eq!(app.count("plain"), 0);
}

#[test]
fn bodies_arrive_whole() {
    let app = App::start(100);
    let server = app.server("");
    for size in [1, 1000, 70_000, 5 << 20] {
        let body = body(size);
        let right = (200, format!("{size} {}", sum_of(&body)).into_bytes());
        assert_eq!(post(&server, "/count", &format!("Content-Length: {size}\r\n"), &body), right);
        assert_eq!(post(&server, "/count", "Transfer-Encoding: chunked\r\n", &chunked(&body, 5000)), right);
    }
    assert_eq!(post(&server, "/count", "Content-Length: 0\r\n", b""), (200, b"0 0".to_vec()));
    assert_eq!(app.count("transfer-encoding"), 0);
    // This one never takes the body.
    let size = 5 << 20;
    assert_eq!(post(&server, "/early", &format!("Content-Length: {size}\r\n"), &body(size)), (413, b"too much".to_vec()));
    assert_eq!(server.get("/hello").0, 200);
}

#[test]
fn many_requests_share_few_connections() {
    let app = App::start(100);
    let server = app.server("");
    let mut visitor = Caller::new(&server);
    for _ in 0..3 {
        // It only answers when all of them are there.
        for stream in ask_together(&mut visitor, "/together", 100) {
            assert_eq!(visitor.end(stream).body, b"hello");
        }
    }
    assert_eq!(app.count("a connection"), 1);
    let app = App::start(10);
    let server = app.server("");
    let mut visitor = Caller::new(&server);
    for stream in ask_together(&mut visitor, "/hello", 100) {
        assert_eq!(visitor.end(stream).status, 200);
    }
    assert!(app.count("a connection") <= 10, "{} connections", app.count("a connection"));
}

/// What the processes of a server hold in memory, in KB.
fn memory(server: &Server) -> u64 {
    let folder = server.folder.to_str().unwrap();
    let all = fs::read_dir("/proc").unwrap().filter_map(|entry| Some(entry.ok()?.path()));
    let own = all.filter(|path| fs::read(path.join("cmdline")).is_ok_and(|line| String::from_utf8_lossy(&line).contains(folder)));
    let of =
        |status: String| status.lines().find_map(|line| line.strip_prefix("RssAnon:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok());
    own.filter_map(|path| of(fs::read_to_string(path.join("status")).ok()?)).sum()
}

#[test]
fn an_answer_waits_for_a_slow_visitor() {
    let app = App::start(100);
    let server = app.server("");
    assert_eq!(server.get("/hello").0, 200);
    let before = memory(&server);
    assert!(before > 0);
    let mut stream = server.connect();
    stream.write_all(request("/big", "Connection: close\r\n").as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(1500));
    let (after, sent) = (memory(&server), app.sent.load(Relaxed));
    assert!(after < before + (8 << 10), "{before} KB before, {after} KB after {sent} bytes");
    assert!(sent < BIG, "the application could send all of it");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    let (status, body) = parts(&answer);
    assert!(status == 200 && body.len() == BIG && body.iter().all(|&byte| byte == 7), "{status}, {} bytes", body.len());
}

#[test]
fn answers_are_stored_and_made_smaller() {
    let app = App::start(100);
    let server = app.server("cache 10m\ncompress gzip");
    let text = "The same words again. ".repeat(1000).into_bytes();
    for _ in 0..3 {
        assert_eq!(server.get("/text"), (200, text.clone()));
        has(&once(&server, "GET", "/text", "Accept-Encoding: gzip\r\n"), &["HTTP/1.1 200", "content-encoding: gzip"]);
    }
    assert_eq!(app.count(":path: /text"), 1);
}

#[test]
fn another_application_answers_if_one_is_away() {
    let app = App::start(100);
    let server = Server::answering(&format!("app h2c://{AWAY}, h2c://{}", app.address), None);
    for _ in 0..4 {
        assert_eq!(server.get("/hello"), (200, b"hello".to_vec()));
        assert_eq!(post(&server, "/count", "Content-Length: 3\r\n", b"abc"), (200, b"3 294".to_vec()));
    }
    let server = Server::answering(&format!("app h2c://{AWAY}"), None);
    assert_eq!(server.get("/hello").0, 502);
}

#[test]
fn a_group_is_checked_over_http2() {
    let app = App::start(100);
    let group = format!("group shop {{\n{AWAY}\n{}\ncheck /health every 60ms within 5s\n}}\n", app.address);
    let server = Server::with(&format!("{group}example.org {{\nlisten 127.0.0.1:0\nrules off\napp h2c://shop\n}}\n"), &[]);
    assert!(server.logged(&format!("{AWAY} in the group shop gets no requests until its checks pass: ")));
    (0..5).for_each(|_| assert_eq!(server.get("/hello").0, 200));
    assert!(app.count(":path: /health") > 0 && app.count("plain") == 0);
}

#[test]
fn applications_behind_tls_are_asked_with_http2_too() {
    let pair = signed_again("calls.test");
    let (calls, old) = (Calls::secured(&pair, &["h2"]), Calls::secured(&pair, &["http/1.1"]));
    let paths = format!("app h2://{}\n/old/* app h2://{}", calls.address, old.address);
    let server = Server::answering(&format!("timeout connect 1m\napp-certificate any\n{paths}"), None);
    (0..3).for_each(|_| assert_eq!(server.get("/page"), (503, b"away".to_vec())));
    assert_eq!(calls.count(":scheme: https\n"), 3);
    assert_eq!(server.get("/old/one").0, 502);
    assert!(server.logged("it does not speak HTTP/2 there, and its address begins with h2://"));
}

#[test]
fn an_application_that_ends_its_connections_loses_no_request() {
    let app = App::start(100);
    let server = app.server("");
    let mut visitor = Caller::new(&server);
    for _ in 0..20 {
        for stream in ask_together(&mut visitor, "/last", 50) {
            let said = visitor.end(stream);
            assert_eq!((said.status, &*said.body), (200, &b"last"[..]));
        }
    }
    assert!(app.count("a connection") >= 20);
    // One that ends without a word may not have seen the request, and asking twice does no harm.
    assert_eq!(server.get("/hello").0, 200);
    assert_eq!(server.get("/once"), (200, b"again".to_vec()));
    // Here it does.
    assert_eq!(server.get("/hello").0, 200);
    assert_eq!(post(&server, "/die", "Content-Length: 3\r\n", b"abc").0, 502);
    assert_eq!(app.count(":path: /die"), 1);
}

#[test]
fn an_answer_that_breaks_off_does_not_look_complete() {
    let app = App::start(100);
    let server = app.server("");
    for _ in 0..3 {
        let half = once(&server, "GET", "/half", "");
        assert!(half.starts_with("HTTP/1.1 200") && half.contains("content-length: 100\r\n") && half.ends_with("half"), "{half}");
        let cut = once(&server, "GET", "/cut", "");
        assert!(cut.starts_with("HTTP/1.1 200") && cut.contains("half") && !cut.contains("0\r\n\r\n"), "{cut}");
        assert_eq!(server.get("/none").0, 502);
        assert_eq!(server.get("/hello"), (200, b"hello".to_vec()));
    }
}

#[test]
fn a_websocket_gets_a_connection_of_its_own() {
    let app = App::start(100);
    let server = app.server("");
    assert_eq!(server.get("/hello").0, 200);
    let mut stream = server.connect();
    let more = "Connection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    stream.write_all(request("/chat", more).as_bytes()).unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        head.extend(byte);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", head.escape_ascii());
    stream.write_all(b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58").unwrap();
    let mut said = [0; 7];
    stream.read_exact(&mut said).unwrap();
    assert_eq!(&said, b"\x81\x05hello");
    assert_eq!((server.get("/hello").0, app.count("plain get /chat")), (200, 1));
}

#[test]
fn an_answer_goes_through_all_that_others_go_through() {
    let (one, two) = (App::start(100), App::start(100));
    let rules = "SecRuleEngine On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n\
                 SecRule RESPONSE_BODY \"@contains secret\" \"id:1,phase:4,deny,status:403\"\n";
    let lines = format!(
        "app h2c://shop\nretry failure 503\nincludes responses on\n/ready app h2c://{two}\n/chosen/* app h2c://{{place}}\n\
         /named {{\napp h2c://{one}\napp-proxy v1\n}}",
        one = one.address,
        two = two.address,
    );
    let config = format!(
        "group shop {{\n{}\n{}\ncheck every 1s\n}}\nmap {{place}} from {{path}} {{\n/chosen/two {}\nelse {}\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules rules.conf\n{lines}\n}}\n",
        one.address, two.address, two.address, one.address,
    );
    let server = Server::with(&config, &[("rules.conf", rules)]);
    // Only the second one is ready.
    assert_eq!(server.get("/ready"), (200, b"ready".to_vec()));
    for _ in 0..4 {
        assert_eq!(server.get("/busy"), (200, b"not busy".to_vec()));
        assert_eq!(server.get("/page"), (200, b"<html>hello and more".to_vec()));
        assert_eq!(server.get("/secret").0, 403);
    }
    assert!(one.count("/busy") > 0);
    // A name says which one it is.
    for path in ["/chosen/one", "/chosen/two", "/chosen/two"] {
        assert_eq!(server.get(path), (200, b"hello".to_vec()));
    }
    assert_eq!([one.count(":path: /chosen/one"), two.count(":path: /chosen/two")], [1, 2]);
    // Who comes is said once for each connection, and each visitor has one.
    let mut visitors = [server.connect(), server.connect()].map(BufReader::new);
    for number in 0..6 {
        let visitor = &mut visitors[number % 2];
        visitor.get_mut().write_all(request("/named", "").as_bytes()).unwrap();
        assert_eq!(next_answer(visitor), (200, b"hello".to_vec()));
    }
    let named = visitors.each_ref().map(|visitor| {
        let port = visitor.get_ref().local_addr().unwrap().port();
        one.count(&format!("PROXY TCP4 127.0.0.1 127.0.0.1 {port} {}\r\n", server.address.port()))
    });
    assert_eq!((named, one.count("PROXY")), ([1, 1], 2));
}

#[test]
fn a_browser_hears_early_what_the_application_says() {
    let app = App::start(100);
    let server = app.server("");
    let ask = |more: &[(&str, &str)]| {
        let limits = Limits { streams: 9, stream_window: 64 << 10, connection_window: 64 << 10, fields: 64 << 10, extended_connect: false };
        let (mut stream, mut client, mut heard) = (server.connect(), Client::new(limits), Heard::default());
        let start = [(":method", "GET"), (":scheme", "http"), (":authority", "example.org"), (":path", "/told")];
        client.request(start.iter().chain(more).map(|(name, value)| (name.as_bytes(), value.as_bytes())), true).unwrap();
        while !heard.is_over {
            stream.write_all(&mem::take(client.output())).unwrap();
            let mut room = [0; 1 << 14];
            let size = stream.read(&mut room).unwrap();
            assert!(size > 0, "the connection was closed");
            client.receive(&room[..size], &mut heard).unwrap();
        }
        assert_eq!(heard.body, b"told");
        heard.early
    };
    let told = ["one", "two"].map(|name| format!("103 link: </{name}.css>; rel=preload; as=style"));
    assert_eq!(ask(&[("sec-fetch-dest", "document"), ("sec-fetch-mode", "navigate")]), told);
    // A program does not have to know what a 103 is.
    assert_eq!(ask(&[]), [""; 0]);
    assert_eq!(server.get("/told").1, b"told");
}

#[test]
fn a_visitor_cannot_change_to_http2_with_the_application() {
    let app = App::start(100);
    let ask = |server: &Server| {
        let mut stream = BufReader::new(server.connect());
        for name in ["h2c", "H2C, websocket"] {
            let more = format!("Connection: upgrade, HTTP2-Settings\r\nUpgrade: {name}\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n");
            stream.get_mut().write_all(request("/hello", &more).as_bytes()).unwrap();
            assert_eq!(next_answer(&mut stream), (200, b"hello".to_vec()));
        }
    };
    ask(&app.server(""));
    assert_eq!((app.count(":path: /hello"), app.count("plain"), app.count("http2-settings")), (2, 0, 0));
    // Nor with one that is asked over HTTP/1.1.
    ask(&Server::answering(&format!("app {}", app.address), None));
    assert_eq!((app.count("plain get /hello"), app.count("h2c"), app.count("http2-settings")), (2, 0, 0));
}
