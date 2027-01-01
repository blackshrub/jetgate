//! An application for calls with gRPC and a visitor who makes them. For a web server that is HTTP/2 with fields after the body.
use super::Server;
use protocols::{
    Fields,
    http2::{Answers, Client, Code, Connection, Handler, Limits},
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    mem,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering::Relaxed},
    },
    thread,
    time::Duration,
};

const LIMITS: Limits =
    Limits { streams: 250, stream_window: 1 << 16, connection_window: 1 << 20, fields: 1 << 16, extended_connect: false };
const KIND: (&[u8], &[u8]) = (b"content-type", b"application/grpc");

fn shown(fields: &Fields) -> String {
    fields.iter().map(|(name, value)| format!("{}: {}\n", name.escape_ascii(), value.escape_ascii())).collect()
}

/// What the application does depends on the path.
pub struct Calls {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    /// What it says when it is asked for its health. 1: it is well. 0: it does not know such a service.
    health: Arc<AtomicU8>,
}

impl Calls {
    pub fn start() -> Self {
        Self::with(None)
    }

    /// Behind TLS, with this certificate and its key. It speaks one of these protocols there.
    pub fn secured((chain, key): &(String, String), protocols: &[&str]) -> Self {
        let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let builder = ServerConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions();
        let mut config = builder.unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        config.alpn_protocols = protocols.iter().map(|name| name.as_bytes().to_vec()).collect();
        Self::with(Some(Arc::new(config)))
    }

    fn with(secured: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (address, seen) = (listener.local_addr().unwrap(), Arc::<Mutex<Vec<String>>>::default());
        let (notes, health) = (seen.clone(), Arc::new(AtomicU8::new(1)));
        let is_well = health.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, notes, health, secured) = (stream.unwrap(), notes.clone(), health.clone(), secured.clone());
                thread::spawn(move || match secured {
                    None => drop(serve(stream, &notes, &health)),
                    Some(config) => drop(serve(StreamOwned::new(ServerConnection::new(config).unwrap(), stream), &notes, &health)),
                });
            }
        });
        Self { address, seen, health: is_well }
    }

    pub fn is_now(&self, health: u8) {
        self.health.store(health, Relaxed);
    }

    pub fn count(&self, text: &str) -> usize {
        self.seen.lock().unwrap().iter().filter(|line| line.contains(text)).count()
    }

    pub fn saw(&self, text: &str) -> bool {
        (0..200).any(|_| {
            self.count(text) > 0 || {
                thread::sleep(Duration::from_millis(20));
                false
            }
        })
    }
}

enum Event {
    Request(String, String),
    Piece(Vec<u8>),
    End,
    Gone,
    Room,
}

#[derive(Default)]
struct Events(Vec<(u32, Event)>);

impl Handler for Events {
    fn request(&mut self, stream: u32, fields: Fields, _: Option<u64>, end: bool) {
        let path = String::from_utf8_lossy(fields.get(b":path").unwrap_or_default()).into_owned();
        self.0.push((stream, Event::Request(path, shown(&fields))));
        self.0.extend(end.then_some((stream, Event::End)));
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        self.0.push((stream, Event::Piece(bytes.to_vec())));
        self.0.extend(end.then_some((stream, Event::End)));
    }

    fn trailers(&mut self, stream: u32, _: Fields) {
        self.0.push((stream, Event::End));
    }

    fn reset(&mut self, stream: u32) {
        self.0.push((stream, Event::Gone));
    }

    fn writable(&mut self, stream: u32) {
        self.0.push((stream, Event::Room));
    }
}

#[derive(Default)]
struct Open {
    path: String,
    came: usize,
    left: Vec<u8>,
}

fn serve(mut stream: impl Read + Write, seen: &Mutex<Vec<String>>, health: &AtomicU8) -> io::Result<()> {
    let note = |text: String| seen.lock().unwrap().push(text);
    note("a connection".to_owned());
    let (mut connection, mut calls, mut room) = (Connection::new(LIMITS), HashMap::<u32, Open>::new(), [0; 1 << 14]);
    loop {
        stream.write_all(&mem::take(connection.output()))?;
        stream.flush()?;
        let size = stream.read(&mut room)?;
        if size == 0 {
            note("the end of a connection".to_owned());
            return Ok(());
        }
        if room[..size].windows(8).any(|bytes| bytes == b"jetgate?") {
            note("a ping".to_owned());
        }
        let mut events = Events::default();
        connection.receive(&room[..size], &mut events).map_err(|e| io::Error::other(e.reason))?;
        for (number, event) in events.0 {
            let call = calls.entry(number).or_default();
            match event {
                Event::Request(path, fields) => {
                    note(fields);
                    match &*path {
                        "/none" => connection.respond(number, 200, [KIND, (b"grpc-status", b"5")], true),
                        "/page" => {
                            connection.respond(number, 503, [(&b"content-type"[..], &b"text/plain"[..]), (b"content-length", b"4")], false);
                            connection.send(number, b"away", true);
                        }
                        "/silent" | "/collect" => {}
                        _ => connection.respond(number, 200, [KIND], false),
                    }
                    call.path = path;
                }
                Event::Piece(bytes) => {
                    connection.consumed(number, bytes.len());
                    call.came += bytes.len();
                    if call.path.ends_with("/Check") {
                        note(format!("health {}", bytes.escape_ascii()));
                        call.left = [0, 0, 0, 0, 2, 8, health.load(Relaxed)].to_vec();
                    } else if call.path.starts_with("/talk") {
                        connection.send(number, &bytes, false);
                    } else if call.path == "/first" {
                        connection.send(number, b"first", false);
                    } else if call.path == "/die" {
                        connection.send(number, b"half", false);
                        return stream.write_all(connection.output());
                    }
                }
                Event::End if matches!(&*call.path, "/none" | "/silent" | "/first" | "/page") => {}
                Event::End if call.path.ends_with("/Check") && health.load(Relaxed) == 0 => {
                    connection.trailers(number, [(&b"grpc-status"[..], &b"5"[..])]);
                }
                Event::End => {
                    match &*call.path {
                        "/many" => {
                            for piece in 0..5 {
                                connection.send(number, format!("piece {piece};").as_bytes(), false);
                            }
                        }
                        "/collect" => {
                            connection.respond(number, 200, [KIND], false);
                            connection.send(number, call.came.to_string().as_bytes(), false);
                        }
                        "/big" => call.left = vec![7; 1 << 20],
                        "/leave" => connection.shutdown(),
                        _ => {}
                    }
                    go_on(&mut connection, number, &mut call.left);
                }
                Event::Room => go_on(&mut connection, number, &mut call.left),
                Event::Gone => note(format!("gone {}", call.path)),
            }
        }
    }
}

fn go_on(connection: &mut Connection, number: u32, left: &mut Vec<u8>) {
    let taken = connection.send(number, left, false);
    left.drain(..taken);
    if left.is_empty() {
        connection.trailers(number, [(&b"grpc-status"[..], &b"0"[..])]);
    }
}

/// What a visitor has heard of one call.
#[derive(Clone, Debug, Default)]
pub struct Said {
    pub status: u16,
    pub fields: String,
    pub body: Vec<u8>,
    pub is_over: bool,
    pub is_reset: bool,
}

#[derive(Default)]
struct Ears {
    calls: HashMap<u32, Said>,
    taken: Vec<(u32, usize)>,
}

impl Ears {
    fn of(&mut self, stream: u32) -> &mut Said {
        self.calls.entry(stream).or_default()
    }
}

impl Answers for Ears {
    fn informational(&mut self, _: u32, _: u16, _: Fields) {}

    fn head(&mut self, stream: u32, status: u16, fields: Fields, end: bool) {
        *self.of(stream) = Said { status, fields: shown(&fields), is_over: end, ..Said::default() };
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        self.taken.push((stream, bytes.len()));
        let said = self.of(stream);
        said.body.extend_from_slice(bytes);
        said.is_over = end;
    }

    fn trailers(&mut self, stream: u32, fields: Fields) {
        let said = self.of(stream);
        said.fields += &shown(&fields);
        said.is_over = true;
    }

    fn reset(&mut self, stream: u32, _: Code) {
        (self.of(stream).is_over, self.of(stream).is_reset) = (true, true);
    }

    fn refused(&mut self, stream: u32) {
        self.reset(stream, Code::Cancel);
    }

    fn writable(&mut self, _: u32) {}
}

pub struct Caller {
    stream: TcpStream,
    pub client: Client,
    ears: Ears,
}

impl Caller {
    pub fn new(server: &Server) -> Self {
        let stream = server.connect();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        Self { stream, client: Client::new(LIMITS), ears: Ears::default() }
    }

    /// Where it comes from, as the server sees it.
    pub fn address(&self) -> SocketAddr {
        self.stream.local_addr().unwrap()
    }

    pub fn call(&mut self, path: &str, more: &[(&str, &str)]) -> u32 {
        self.call_of(path, "application/grpc", more)
    }

    pub fn call_of(&mut self, path: &str, kind: &str, more: &[(&str, &str)]) -> u32 {
        let start = [(":method", "POST"), (":scheme", "http"), (":authority", "example.org"), (":path", path), ("content-type", kind)];
        let fields = start.iter().chain(&[("te", "trailers")]).chain(more);
        let number = self.client.request(fields.map(|(name, value)| (name.as_bytes(), value.as_bytes())), false).unwrap();
        self.flush();
        number
    }

    fn flush(&mut self) {
        self.stream.write_all(&mem::take(self.client.output())).unwrap();
    }

    fn read(&mut self) {
        let mut room = [0; 1 << 14];
        let size = self.stream.read(&mut room).expect("nothing came for 20 seconds");
        assert!(size > 0, "the connection was closed");
        self.client.receive(&room[..size], &mut self.ears).unwrap();
        for (stream, size) in mem::take(&mut self.ears.taken) {
            self.client.consumed(stream, size);
        }
        self.flush();
    }

    pub fn send(&mut self, stream: u32, mut bytes: &[u8], is_last: bool) {
        loop {
            bytes = &bytes[self.client.send(stream, bytes, is_last)..];
            self.flush();
            if bytes.is_empty() {
                return;
            }
            self.read();
        }
    }

    /// Ends the call with a field behind its body, which no library for gRPC does.
    pub fn end_with(&mut self, stream: u32, name: &str, value: &str) {
        self.client.trailers(stream, [(name.as_bytes(), value.as_bytes())]);
        self.flush();
    }

    pub fn leave(&mut self, stream: u32) {
        self.client.reset(stream, Code::Cancel);
        self.flush();
    }

    pub fn until(&mut self, stream: u32, is_enough: impl Fn(&Said) -> bool) -> Said {
        while !is_enough(self.ears.of(stream)) {
            self.read();
        }
        self.ears.of(stream).clone()
    }

    pub fn end(&mut self, stream: u32) -> Said {
        self.until(stream, |said| said.is_over)
    }

    /// One call with one message, up to its end.
    pub fn ask(&mut self, path: &str, body: &[u8]) -> Said {
        let call = self.call(path, &[]);
        self.send(call, body, true);
        self.end(call)
    }
}
