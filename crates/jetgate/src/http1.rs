//! A client that speaks HTTP/1.1, or 1.0.
use crate::{
    exchange::{self, Plan},
    http::{self, Body, Chunks, Head},
    http2,
    known::Visitor,
    pace::Pace,
    part::{Part, Text},
    reuse::Reused,
    runtime::{Turn, here, sleep},
    server::{self, Counted},
    setup::Setup,
    socket::{self, MUCH, Patience, Socket},
};
use config::model::{self, REQUEST_HEAD};
use std::{
    fs::File,
    future::{pending, poll_fn},
    io::{self, Write},
    mem,
    ops::Range,
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

/// What a client says first that speaks HTTP/2.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n";
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
/// A client has to take this much in the time of one step.
const STEP: usize = 256 * 1024;
/// So much of a body that nobody wants is read, so that the connection can go on.
const DRAINED: u64 = 64 * 1024;

/// How long an answer has time to arrive before the connection is cut.
pub const LINGER: Duration = Duration::from_secs(2);
/// And how long if the client still sends its request meanwhile. Firefox shows the answer only after it has sent everything.
const UNWANTED: Duration = Duration::from_secs(30);
/// How long somebody who has only just come may take to say something when the server ends, and how long an application may work for
/// somebody who may have left.
const MOMENT: Duration = Duration::from_secs(1);

/// How long a client may take, in thousandths of a second.
#[derive(Default)]
struct Times {
    idle: u32,
    head: u32,
    body: u32,
    send: u32,
}

impl Times {
    fn new(times: &model::Times) -> Self {
        let short = |time: Duration| time.as_millis().min(u32::MAX.into()) as u32;
        Self { idle: short(times.idle), head: short(times.head), body: short(times.body), send: short(times.send) }
    }
}

fn limit(time: u32) {
    here().limit(Duration::from_millis(time.into()));
}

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
    /// The application finishes its answer, whether somebody waits for it or not.
    pub is_held: bool,
    /// The answer gets only so many bytes in a second.
    pub pace: Option<Box<Pace>>,
    times: Times,
    /// The bytes of the last answer, and those of its head.
    pub sent: (u64, u64),
}

/// Answers the requests of a client until it leaves. The start of the first one may have come already.
pub fn serve(socket: Socket, visitor: Visitor, held: Part, counted: Counted) -> impl Future<Output = ()> {
    let mut client = Client {
        socket,
        held,
        coming: Coming::Left(0),
        expects: false,
        http11: true,
        keep_alive: true,
        lingers: false,
        chunked: None,
        is_held: false,
        pace: None,
        times: server::current().map_or_else(Times::default, |setup| Times::new(setup.times_for(&visitor))),
        sent: (0, 0),
    };
    // There may be very many who only wait, so this holds just what has to last from one request to the next.
    async move {
        // Whether the start of a head is here that is not whole yet.
        let mut seen = false;
        limit(client.times.idle.max(client.times.head));
        while client.keep_alive {
            if seen || client.held.is_empty() {
                match poll_fn(|_| client.poll_next(&visitor)).await {
                    Ok(part) if part.is_empty() && !client.socket.is_sending() => return,
                    // It sends nothing more, but has not taken everything yet.
                    Ok(part) if part.is_empty() => break,
                    Ok(part) if client.held.is_empty() => client.held = part,
                    Ok(part) => client.held.append(&part),
                    Err(_) => break,
                }
            }
            Turn::to_begin().await;
            if client.held.starts_with(PREFACE) && visitor.requests.get() == 0 {
                // It speaks HTTP/2 without having asked.
                here().spawn(http2::serve(client.socket, visitor, client.held, counted));
                return;
            }
            // Whoever waits for a request does not hold on to an old configuration.
            let Some(setup) = server::current() else { return };
            let Some(plan) = client.read_head(&setup, &visitor) else {
                if !mem::replace(&mut seen, !client.held.is_empty()) {
                    limit(client.times.head);
                }
                continue;
            };
            seen = false;
            if Reused::room().fill(exchange::run(&setup, &mut exchange::Client::One(&mut client), plan)).await.is_err() {
                // An answer that ends early must not look complete.
                return;
            }
            limit(client.times.idle);
        }
        let _ = Reused::room().fill(client.leave()).await;
    }
}

impl Client {
    /// What a client sends that nobody waits for in a hurry. When its door closes, one that has its answers has to leave.
    fn poll_next(&mut self, visitor: &Visitor) -> Poll<io::Result<Part>> {
        let came = self.socket.poll_receive();
        if came.is_pending() && self.held.is_empty() && server::is_over(visitor) {
            if visitor.requests.get() > 0 {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            here().limit(MOMENT);
        }
        came
    }

    /// Reads a head if it is complete, and has it judged. In a call of its own: the list of its lines is large, and nobody needs it while
    /// the request is answered.
    #[inline(never)]
    fn read_head<'s>(&mut self, setup: &'s Rc<Setup>, visitor: &'s Visitor) -> Option<Reused<Plan<'s>>> {
        visitor.requests.set(visitor.requests.get() + 1);
        // Some clients send an empty line behind a body. It waits for the start of the next request, so that it gives nobody more time.
        if self.held.len() > 2 && self.held.starts_with(b"\r\n") {
            self.held.skip(2);
        }
        let mut fields = http::Fields::new();
        let status = match http::request(&self.held, &mut fields) {
            Head::Ok(r) if r.used <= REQUEST_HEAD => {
                self.coming = match r.body {
                    Body::Length(length) => Coming::Left(length),
                    _ => Coming::Chunked(Chunks::default()),
                };
                (self.expects, self.http11, self.chunked) = (r.expects, r.version == b"HTTP/1.1", None);
                let (plan, used) = (exchange::prepare(setup, visitor, &r), r.used);
                self.times = Times::new(&plan.settings().times);
                self.keep_alive = r.keep_alive && self.times.idle > 0 && (server::is_leaving() || !server::is_over(visitor));
                self.held.skip(used);
                return Some(plan);
            }
            Head::Partial if self.held.len() < REQUEST_HEAD => {
                visitor.requests.set(visitor.requests.get() - 1);
                return None;
            }
            Head::Bad => 400,
            // Not even its first line has an end, and that is the address.
            _ if !self.held.contains(&b'\n') => 414,
            _ => 431,
        };
        // Nobody knows where the next request would start.
        (self.held, self.coming, self.chunked) = (Part::EMPTY, Coming::Left(0), None);
        (self.keep_alive, self.lingers) = (false, true);
        Some(Plan::refuse(setup, visitor, status))
    }

    /// The next part of the request's body, or none at the end.
    pub async fn body(&mut self) -> io::Result<Part> {
        while !self.coming.is_over() {
            if self.held.is_empty() {
                if mem::take(&mut self.expects) {
                    self.socket.send(Part::fixed(CONTINUE), false).await?;
                }
                if !matches!(self.coming, Coming::Left(left) if left < MUCH) {
                    self.socket.expect_much();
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
        if self.takes_a_pipe()
            && matches!(body, Body::Length(_))
            && let Some((file, range)) = first.file()
        {
            return self.send_file(head, &file, range).await;
        }
        self.end_head(&mut head);
        let length = head.len() as u64;
        self.frame(&mut head, &mut first, last);
        self.sent = ((head.len() + first.len()) as u64, length);
        let step = self.step(first.len()).await;
        self.socket.limit_client(self.patience());
        if first.len() <= step {
            return self.socket.send_both(head, first, false).await;
        }
        let (start, rest) = first.split(step);
        self.socket.send_both(head, start, self.pace.is_none()).await?;
        self.push(rest).await
    }

    /// Ends if a client who sends nothing more has left altogether. One who still waits skips this answer before the answer, and the
    /// system of one who has left refuses it.
    pub async fn has_left(&mut self) {
        // Most answers come before anybody has to know.
        sleep(MOMENT).await;
        if !self.http11 {
            // It would take this for the answer.
            return pending().await;
        }
        if self.socket.send(Part::fixed(CONTINUE), false).await.is_ok() && self.socket.flush().await.is_ok() {
            while !self.socket.is_broken() {
                sleep(MOMENT).await;
            }
        }
    }

    /// Sends more of the answer's body.
    pub async fn send(&mut self, mut part: Part, last: bool) -> io::Result<()> {
        if self.chunked.is_some() {
            let mut line = Text::new();
            self.frame(&mut line, &mut part, last);
            if !line.is_empty() {
                part.prepend(&line);
            }
        }
        self.sent.0 += part.len() as u64;
        if self.takes_a_pipe()
            && let Some((file, range)) = part.file()
        {
            return socket::send_file(&file, range, &self.socket, self.patience()).await;
        }
        self.push(part).await
    }

    /// Adds what stands around a chunk. The line that ends it is written with the next one, right before which there is room.
    fn frame(&mut self, before: &mut Text, part: &mut Part, last: bool) {
        let Some(started) = &mut self.chunked else { return };
        if !part.is_empty() {
            let line = if *started { "\r\n" } else { "" };
            let _ = write!(before, "{line}{:x}\r\n", part.len());
            *started = true;
        }
        if last {
            part.append(if *started { b"\r\n0\r\n\r\n" } else { b"0\r\n\r\n" });
            self.chunked = None;
        }
    }

    async fn push(&mut self, mut part: Part) -> io::Result<()> {
        loop {
            let step = self.step(part.len()).await;
            self.socket.limit_client(self.patience());
            if part.len() <= step {
                return self.socket.send(part, false).await;
            }
            let (piece, rest) = part.split(step);
            self.socket.send(piece, self.pace.is_none()).await?;
            part = rest;
        }
    }

    /// How much of this may leave now. An answer with a speed waits here until some of it is due.
    async fn step(&mut self, length: usize) -> usize {
        let Some(pace) = &mut self.pace else { return STEP };
        Reused::room().fill(pace.next(length.min(STEP), Duration::from_millis(self.times.send.into()))).await
    }

    /// Agrees to speak something else than HTTP. Returns what the client has already sent in it.
    pub async fn start_tunnel(&mut self, mut head: Text, first: Part) -> io::Result<Part> {
        self.keep_alive = false;
        head.extend_from_slice(b"\r\n");
        self.sent = ((head.len() + first.len()) as u64, head.len() as u64);
        self.socket.send_both(head, first, false).await?;
        Ok(mem::replace(&mut self.held, Part::EMPTY))
    }

    pub fn is_secure(&self) -> bool {
        self.socket.is_secure()
    }

    /// Whether the rest of the body can come straight from another connection.
    pub fn takes_a_pipe(&self) -> bool {
        self.chunked.is_none() && !self.socket.is_secure() && self.pace.is_none()
    }

    /// Sends the start of a long answer, and the rest right from the connection it comes from, which may be silent for so long. If the
    /// client is too slow for somebody, this returns what is to be sent next.
    pub async fn pump(
        &mut self,
        mut head: Text,
        mut start: Part,
        from: &Socket,
        left: &mut u64,
        silence: Duration,
        patience: Option<&mut Patience>,
    ) -> io::Result<Option<Part>> {
        self.end_head(&mut head);
        self.sent = ((head.len() + start.len()) as u64 + *left, head.len() as u64);
        start.prepend(&head);
        drop(head);
        self.socket.flush().await?;
        self.socket.send_now(start);
        let rest = socket::pump(from, &self.socket, left, (silence, self.patience()), patience).await?;
        if let Some(rest) = &rest {
            self.sent.0 -= *left + rest.len() as u64;
        }
        Ok(rest.map(Part::from))
    }

    /// Sends the head of an answer, and a part of a file.
    pub async fn send_file(&mut self, mut head: Text, file: &Arc<File>, range: Range<u64>) -> io::Result<()> {
        if self.pace.is_some() {
            return Reused::beside(|| self.send_slowly(head, file, range)).await;
        }
        self.end_head(&mut head);
        let left = range.end - range.start;
        self.sent = (head.len() as u64 + left, head.len() as u64);
        if !self.socket.is_secure() {
            self.socket.flush().await?;
            self.socket.send_now(head.into());
            return socket::send_file(file, range, &self.socket, self.patience()).await;
        }
        let (mut at, mut head) = (range.start, Some(head));
        while at < range.end {
            // The next piece is read while the last one leaves.
            let part = socket::read(file, at..range.end).await?;
            at += part.len() as u64;
            self.socket.limit_client(self.patience());
            match head.take() {
                Some(head) => self.socket.send_both(head, part, at < range.end).await?,
                None => self.socket.send(part, at < range.end).await?,
            }
        }
        Ok(())
    }

    /// The same for an answer with a speed, which leaves in small steps.
    async fn send_slowly(&mut self, head: Text, file: &Arc<File>, range: Range<u64>) -> io::Result<()> {
        let (mut at, mut head) = (range.start, Some(head));
        while at < range.end {
            let part = socket::read(file, at..range.end).await?;
            at += part.len() as u64;
            match head.take() {
                Some(head) => self.answer(head, Body::Length(range.end - range.start), part, at == range.end).await?,
                None => self.send(part, at == range.end).await?,
            }
        }
        Ok(())
    }

    /// So long the client may take nothing.
    fn patience(&self) -> Duration {
        Duration::from_millis(self.times.send.into())
    }

    /// During a graceful stop, finish requests already read without waiting for any more input.
    #[inline(never)]
    fn has_next(&self) -> bool {
        let bytes = match &self.coming {
            Coming::Left(left) if *left < self.held.len() as u64 => &self.held[*left as usize..],
            Coming::Chunked(chunks) if chunks.is_done() => &self.held[..],
            _ => return false,
        };
        let mut fields = http::Fields::new();
        let Head::Ok(request) = http::request(bytes, &mut fields) else { return false };
        if request.used > REQUEST_HEAD {
            return false;
        }
        let body = &bytes[request.used..];
        match request.body {
            Body::Length(length) => length <= body.len() as u64,
            Body::Chunked => {
                let mut chunks = Chunks::default();
                chunks.read(&mut body.to_vec()).is_some() && chunks.is_done()
            }
            Body::UntilClose => false,
        }
    }

    /// Writes what the client has to know about the connection, and the empty line.
    fn end_head(&mut self, head: &mut Text) {
        // What nobody wanted of the request's body is read afterwards if it is short, and ends the connection if it is not.
        let is_short = !self.expects && matches!(self.coming, Coming::Left(left) if left <= DRAINED);
        self.lingers |= !self.coming.is_over() && !is_short;
        self.keep_alive = self.keep_alive && !self.lingers && (!server::is_leaving() || self.has_next());
        if !self.keep_alive {
            head.extend_from_slice(b"connection: close\r\n");
        } else if !self.http11 {
            head.extend_from_slice(b"connection: keep-alive\r\n");
        }
        head.extend_from_slice(b"\r\n");
    }

    /// Reads what nobody wanted of the request's body, so that the connection can go on.
    pub async fn finish(&mut self) -> io::Result<()> {
        limit(self.times.body);
        while self.keep_alive && !self.body().await?.is_empty() {}
        Ok(())
    }

    /// Ends the connection, after the client had time to read the answer. Whoever still sends would otherwise lose it.
    async fn leave(&mut self) -> io::Result<()> {
        self.socket.limit_client(self.patience());
        self.socket.finish().await?;
        if !self.lingers {
            return Ok(());
        }
        self.socket.end();
        self.held = Part::EMPTY;
        let end = Instant::now() + UNWANTED;
        loop {
            here().limit(LINGER.min(end.saturating_duration_since(Instant::now())));
            if self.socket.receive().await?.is_empty() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_that_waits_is_small() {
        fn size<F: Future>(_: impl Fn(Socket, Visitor, Part, Counted) -> F) -> usize {
            size_of::<F>()
        }
        assert!(size(serve) <= 352, "{}", size(serve));
    }
}
