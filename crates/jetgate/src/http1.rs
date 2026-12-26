//! A client that speaks HTTP/1.1, or 1.0.
use crate::{
    exchange::{self, Plan, Setup},
    http::{self, Body, Chunks, Head},
    part::{Part, Text},
    runtime::here,
    socket::{self, Socket},
};
use std::{io, mem, net::SocketAddr, rc::Rc, time::Duration};

/// The head of a request may be this long.
const REQUEST_HEAD: usize = 8 * 1024;
/// A body up to this size is copied behind its head and leaves with it.
const SMALL: usize = 16 * 1024;
/// A client has to take this much in the time of one step.
const STEP: usize = 256 * 1024;
/// So much of a body that nobody wants is read, so that the connection can go on.
const DRAINED: u64 = 64 * 1024;

/// How long a client may take.
pub const IDLE: Duration = Duration::from_secs(60);
const HEAD_TIME: Duration = Duration::from_secs(15);
pub const STEP_TIME: Duration = Duration::from_secs(60);
/// How long an answer has time to arrive before the connection is cut.
const LINGER: Duration = Duration::from_secs(2);

/// What is still to come of a request's body.
enum Coming {
    Left(u64),
    Chunked(Chunks),
}

impl Coming {
    fn is_over(&self) -> bool {
        match self {
            Self::Left(left) => *left == 0,
            Self::Chunked(chunks) => chunks.is_done(),
        }
    }
}

pub struct Client {
    pub socket: Socket,
    /// What came in and was not used yet.
    held: Part,
    coming: Coming,
    expects: bool,
    http11: bool,
    keep_alive: bool,
    /// The client may still be sending when the connection ends.
    lingers: bool,
    /// The answer goes out in chunks, and whether there was one already.
    chunked: Option<bool>,
}

/// Answers the requests of a client until it leaves.
pub async fn serve(socket: Socket, address: SocketAddr, server: SocketAddr, setup: Rc<Setup>) {
    let mut client = Client {
        socket,
        held: Part::EMPTY,
        coming: Coming::Left(0),
        expects: false,
        http11: true,
        keep_alive: true,
        lingers: false,
        chunked: None,
    };
    while client.keep_alive {
        let Ok(Some(plan)) = client.next(&setup, address, server).await else { return };
        if exchange::run(&setup, &mut exchange::Client::One(&mut client), plan, address).await.is_err() {
            // An answer that ends early must not look complete.
            return;
        }
    }
    let _ = client.leave().await;
}

impl Client {
    /// Waits for the next request, and has it judged.
    async fn next(&mut self, setup: &Setup, address: SocketAddr, server: SocketAddr) -> io::Result<Option<Plan>> {
        here().limit(IDLE);
        let mut length = 0;
        loop {
            if self.held.len() > length {
                if let Some(plan) = self.read_head(setup, address, server) {
                    return Ok(Some(plan));
                }
                if mem::replace(&mut length, self.held.len()) == 0 {
                    here().limit(HEAD_TIME);
                }
            }
            let part = self.socket.receive().await?;
            if part.is_empty() {
                return Ok(None);
            }
            if self.held.is_empty() {
                self.held = part;
            } else {
                self.held.append(&part);
            }
        }
    }

    /// Reads a head if it is complete.
    fn read_head(&mut self, setup: &Setup, address: SocketAddr, server: SocketAddr) -> Option<Plan> {
        let mut fields = http::Fields::new();
        let status = match http::request(&self.held, &mut fields) {
            Head::Ok(r) if r.used <= REQUEST_HEAD => {
                self.coming = match r.body {
                    Body::Length(length) => Coming::Left(length),
                    _ => Coming::Chunked(Chunks::default()),
                };
                (self.expects, self.http11, self.keep_alive, self.chunked) = (r.expects, r.version == b"HTTP/1.1", r.keep_alive, None);
                let (plan, used) = (exchange::prepare(setup, &r, address, server), r.used);
                self.held.skip(used);
                return Some(plan);
            }
            Head::Partial if self.held.len() < REQUEST_HEAD => return None,
            Head::Bad => 400,
            _ => 431,
        };
        // Nobody knows where the next request would start.
        (self.held, self.coming, self.chunked) = (Part::EMPTY, Coming::Left(0), None);
        (self.keep_alive, self.lingers) = (false, true);
        Some(Plan::refuse(status))
    }

    /// The next part of the request's body, or none at the end.
    pub async fn body(&mut self) -> io::Result<Part> {
        while !self.coming.is_over() {
            if self.held.is_empty() {
                if mem::take(&mut self.expects) {
                    self.socket.send(Part::fixed(b"HTTP/1.1 100 Continue\r\n\r\n"), false).await?;
                }
                self.held = self.socket.receive().await?;
                if self.held.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            let mut part = mem::replace(&mut self.held, Part::EMPTY);
            let (content, used) = match &mut self.coming {
                Coming::Left(left) => {
                    let take = (*left).min(part.len() as u64) as usize;
                    *left -= take as u64;
                    (take, take)
                }
                Coming::Chunked(chunks) => {
                    if part.bytes_mut().is_none() {
                        part = Text::from(part.to_vec()).into();
                    }
                    let bytes = part.bytes_mut().unwrap_or_default();
                    chunks.read(bytes).ok_or(io::ErrorKind::InvalidData)?
                }
            };
            if used < part.len() {
                self.held = Text::from(part[used..].to_vec()).into();
            }
            part.shorten(content);
            if content > 0 {
                return Ok(part);
            }
        }
        Ok(Part::EMPTY)
    }

    /// Starts the answer. The head lacks the lines about the connection and the empty one at the end. `last` says that the whole
    /// body is here.
    pub async fn answer(&mut self, mut head: Text, body: Body, mut first: Part, last: bool) -> io::Result<()> {
        if body != Body::NONE && !matches!(body, Body::Length(_)) {
            if self.http11 {
                head.extend_from_slice(b"transfer-encoding: chunked\r\n");
                self.chunked = Some(false);
            } else {
                self.keep_alive = false;
            }
        }
        self.end_head(&mut head);
        self.frame(&mut head, &mut first, last);
        here().limit(STEP_TIME);
        if first.len() <= SMALL || first.has_room(head.len()) {
            first.prepend(&head);
            return self.socket.send(first, false).await;
        }
        self.socket.send(head.into(), true).await?;
        self.push(first).await
    }

    /// Sends more of the answer's body.
    pub async fn send(&mut self, mut part: Part, last: bool) -> io::Result<()> {
        let mut line = Text::new();
        self.frame(&mut line, &mut part, last);
        if !line.is_empty() {
            part.prepend(&line);
        }
        self.push(part).await
    }

    /// Adds what stands around a chunk. The line that ends it is written with the next one, right before which there is room.
    fn frame(&mut self, before: &mut Text, part: &mut Part, last: bool) {
        let Some(started) = &mut self.chunked else { return };
        if !part.is_empty() {
            let line = if *started { "\r\n" } else { "" };
            before.extend_from_slice(format!("{line}{:x}\r\n", part.len()).as_bytes());
            *started = true;
        }
        if last {
            part.append(if *started { b"\r\n0\r\n\r\n" } else { b"0\r\n\r\n" });
            self.chunked = None;
        }
    }

    async fn push(&mut self, mut part: Part) -> io::Result<()> {
        while part.len() > STEP {
            let (piece, rest) = part.split(STEP);
            here().limit(STEP_TIME);
            self.socket.send(piece, true).await?;
            part = rest;
        }
        here().limit(STEP_TIME);
        self.socket.send(part, false).await
    }

    /// Agrees to speak something else than HTTP. Returns what the client has already sent in it.
    pub async fn start_tunnel(&mut self, mut head: Text, mut first: Part) -> io::Result<Part> {
        self.keep_alive = false;
        head.extend_from_slice(b"\r\n");
        first.prepend(&head);
        self.socket.send(first, false).await?;
        Ok(mem::replace(&mut self.held, Part::EMPTY))
    }

    /// Whether the rest of the body can come straight from another connection.
    pub fn takes_a_pipe(&self) -> bool {
        self.chunked.is_none()
    }

    /// Sends the start of a long answer, and the rest right from the connection it comes from.
    pub async fn pump(&mut self, mut head: Text, mut start: Part, from: &Socket, left: u64) -> io::Result<()> {
        self.end_head(&mut head);
        start.prepend(&head);
        drop(head);
        self.socket.flush().await?;
        self.socket.send_now(start);
        socket::pump(from, &self.socket, &mut Some(left), || here().limit(STEP_TIME)).await
    }

    /// Writes what the client has to know about the connection, and the empty line.
    fn end_head(&mut self, head: &mut Text) {
        // What nobody wanted of the request's body is read afterwards if it is short, and ends the connection if it is not.
        let is_short = !self.expects && matches!(self.coming, Coming::Left(left) if left <= DRAINED);
        self.lingers |= !self.coming.is_over() && !is_short;
        self.keep_alive &= !self.lingers;
        if !self.keep_alive {
            head.extend_from_slice(b"connection: close\r\n");
        } else if !self.http11 {
            head.extend_from_slice(b"connection: keep-alive\r\n");
        }
        head.extend_from_slice(b"\r\n");
    }

    /// Reads what nobody wanted of the request's body, so that the connection can go on.
    pub async fn finish(&mut self) -> io::Result<()> {
        here().limit(STEP_TIME);
        while self.keep_alive && !self.body().await?.is_empty() {}
        Ok(())
    }

    /// Ends the connection, after the client had time to read the answer. Whoever still sends would otherwise lose it.
    async fn leave(&mut self) -> io::Result<()> {
        here().limit(STEP_TIME);
        self.socket.flush().await?;
        if !self.lingers {
            return Ok(());
        }
        self.socket.end();
        self.held = Part::EMPTY;
        here().limit(LINGER);
        while !self.socket.receive().await?.is_empty() {}
        Ok(())
    }
}
