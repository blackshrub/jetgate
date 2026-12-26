//! A small server to try HTTP/2 with other clients, without TLS: `cargo run --example http2 -- 127.0.0.1:8080`, then
//! `curl --http2-prior-knowledge http://127.0.0.1:8080/`.
use http::{
    Fields,
    http2::{Connection, Handler, Limits},
};
use std::{
    collections::HashMap,
    env,
    error::Error,
    io::{self, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::LazyLock,
    thread,
    time::Duration,
};

/// The answer to `/big`: 5 MB that count from 0 to 250 again and again.
static BIG: LazyLock<Vec<u8>> = LazyLock::new(|| (0..5_000_000).map(|i| (i % 251) as u8).collect());

/// The most that one answer may add before it is the turn of the next one.
const PIECE: usize = 64 << 10;

const LIMITS: Limits =
    Limits { streams: 100, stream_window: 256 << 10, connection_window: 1 << 20, fields: 32 << 10, extended_connect: false };

struct Request {
    fields: Fields,
    answered: bool,
    /// What came of the body and was not sent back yet.
    body: Vec<u8>,
    ended: bool,
    sent: usize,
}

#[derive(Default)]
struct App {
    requests: HashMap<u32, Request>,
    /// The requests that can go on.
    ready: Vec<u32>,
}

impl Handler for App {
    fn request(&mut self, stream: u32, fields: Fields, _: Option<u64>, end: bool) {
        self.requests.insert(stream, Request { fields, answered: false, body: Vec::new(), ended: end, sent: 0 });
        self.ready.push(stream);
    }
    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        if let Some(request) = self.requests.get_mut(&stream) {
            request.body.extend_from_slice(bytes);
            request.ended = end;
            self.ready.push(stream);
        }
    }
    fn trailers(&mut self, stream: u32, _: Fields) {
        self.data(stream, &[], true);
    }
    fn reset(&mut self, stream: u32) {
        self.requests.remove(&stream);
    }
    fn writable(&mut self, stream: u32) {
        self.ready.push(stream);
    }
}

impl App {
    /// Goes on with every request that can, one piece each.
    fn work(&mut self, connection: &mut Connection) {
        let mut ready = std::mem::take(&mut self.ready);
        ready.sort_unstable();
        ready.dedup();
        for stream in ready {
            let Some(request) = self.requests.get_mut(&stream) else { continue };
            if answer(connection, stream, request, &mut self.ready) {
                self.requests.remove(&stream);
            }
        }
    }
}

/// Sends the next piece of an answer. True if it was the last one. Only `/echo` and `/early` do not wait for the whole request.
fn answer(connection: &mut Connection, stream: u32, request: &mut Request, ready: &mut Vec<u32>) -> bool {
    let path = request.fields.get(b":path").unwrap_or_default();
    let echo = path == b"/echo";
    if !(request.ended || echo || path == b"/early") {
        connection.consumed(stream, request.body.len());
        request.body.clear();
        return false;
    }
    let status = path.strip_prefix(b"/status/").and_then(|code| std::str::from_utf8(code).ok()?.parse().ok());
    let status = status.filter(|code| (200..600).contains(code)).unwrap_or(200);
    let text = format!("hello {}\n", String::from_utf8_lossy(path));
    let body = if path == b"/big" { &BIG[..] } else { text.as_bytes() };
    let no_body = request.fields.get(b":method") == Some(b"HEAD") || matches!(status, 204 | 304);

    if !request.answered {
        request.answered = true;
        let length = body.len().to_string();
        let kind = (&b"content-type"[..], &b"text/plain"[..]);
        let length = (&b"content-length"[..], length.as_bytes());
        // Clients take a 204 with a length for a broken answer.
        connection.respond(stream, status, [kind, length].into_iter().take(if echo || status == 204 { 1 } else { 2 }), no_body);
    }
    if no_body {
        return true;
    }
    if echo {
        let sent = connection.send(stream, &request.body, request.ended);
        request.body.drain(..sent);
        connection.consumed(stream, sent);
        return request.ended && request.body.is_empty();
    }
    let rest = &body[request.sent..];
    let piece = &rest[..rest.len().min(PIECE)];
    let sent = connection.send(stream, piece, piece.len() == rest.len());
    request.sent += sent;
    // If the window is full, there comes a `writable`.
    if sent == piece.len() && sent < rest.len() {
        ready.push(stream);
    }
    sent == rest.len()
}

fn serve(mut client: TcpStream) -> io::Result<()> {
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut connection = Connection::new(LIMITS);
    let mut app = App::default();
    let mut buffer = [0; 32 << 10];
    loop {
        while !app.ready.is_empty() {
            app.work(&mut connection);
            flush(&mut connection, &mut client)?;
        }
        flush(&mut connection, &mut client)?;
        if connection.is_finished() {
            break;
        }
        let size = client.read(&mut buffer)?;
        if size == 0 {
            return Ok(());
        }
        if let Err(error) = connection.receive(&buffer[..size], &mut app) {
            println!("connection ended: {:?}: {}", error.code, error.reason);
            flush(&mut connection, &mut client)?;
            break;
        }
    }
    // Input that nobody reads would make the system drop the last output, so wait until the client closes too.
    client.shutdown(Shutdown::Write)?;
    client.set_read_timeout(Some(Duration::from_secs(1)))?;
    while client.read(&mut buffer).is_ok_and(|size| size > 0) {}
    Ok(())
}

fn flush(connection: &mut Connection, client: &mut TcpStream) -> io::Result<()> {
    client.write_all(connection.output())?;
    connection.output().clear();
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let address = env::args().nth(1).ok_or("usage: http2 ADDRESS")?;
    let listener = TcpListener::bind(address)?;
    println!("listening on {}", listener.local_addr()?);
    for client in listener.incoming() {
        let client = client?;
        thread::spawn(move || serve(client));
    }
    Ok(())
}
