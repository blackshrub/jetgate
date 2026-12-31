//! Clients that ask for many things at once over one connection, with HTTP/2 or HTTP/3. Every request has a task of its own.
use crate::{
    exchange::{self, Crawl, Plan},
    http::{self, Body},
    known::Visitor,
    memory,
    pace::Pace,
    part::{Part, Text},
    reuse::Reused,
    runtime::{Bell, Turn, here},
    server,
    socket::{self, End, PIECE},
};
use protocols::Fields;
use std::{
    cell::{Cell, LazyCell, RefCell},
    collections::VecDeque,
    fs::File,
    future::poll_fn,
    hash::{BuildHasher, RandomState},
    io::{self, ErrorKind},
    mem,
    ops::Range,
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

/// Heads of one connection may have so many bytes together while they wait for their turn among all others. A single one may be longer.
const MOST_WAITING: usize = 32 * 1024;
/// It can take as long to judge a head with more bytes than this as to answer many requests.
const LONG: usize = 4 * 1024;
/// So many bytes of answers may wait in memory for a client before it has taken anything, and so few more of each further file.
const TRUST: u64 = 256 * 1024;
const LITTLE: u64 = 4 * 1024;
/// So many requests of one connection at the same time are nothing special.
const FEW: usize = 8;
/// A request can take so much memory while an application answers it and the client takes nothing. Most of that is in the buffers of the kernel.
const COST: usize = 128 * 1024;
/// How often the first request that waits for memory looks whether there is some, and how long it does so at most. Those before it may have no end,
/// or wait for just this one. The next one then waits as long again, or all of them would take the memory at once.
const AGAIN: Duration = Duration::from_millis(250);
const LONGEST: Duration = Duration::from_secs(5);

thread_local! {
    /// The requests of all connections that run in this worker.
    static RUNNING: Cell<usize> = const { Cell::new(0) };
}

/// Shared by all the streams of one HTTP/2 or HTTP/3 connection.
pub struct Connection {
    pub visitor: Visitor,
    active: Cell<u32>,
    line: Line,
    /// Its requests that run, and do not wait in the line.
    running: Cell<usize>,
    /// The bytes that the client has taken of all bodies, and those that wait in memory until it does.
    moved: Cell<u64>,
    held: Cell<u64>,
}

impl Connection {
    pub fn new(visitor: Visitor) -> Rc<Self> {
        Rc::new(Self {
            visitor,
            active: Cell::new(0),
            line: Line::default(),
            running: Cell::new(0),
            moved: Cell::new(0),
            held: Cell::new(0),
        })
    }

    /// Whether more may wait for the client. It can ask for much at once and take none of it, so all its answers together get no more memory than it
    /// has taken bytes before.
    fn has_room(&self) -> bool {
        !memory::is_short() && !self.is_behind()
    }

    /// Whether as much waits for the client as may do so.
    fn is_behind(&self) -> bool {
        self.held.get() >= self.moved.get().max(TRUST)
    }

    /// Whether it needs much more memory than others.
    fn is_large(self: &Rc<Self>) -> bool {
        Rc::strong_count(self) > FEW || self.is_behind()
    }

    /// Whether there is memory for one more of its requests. A few always may run, and when it is short, a single one. Further ones do if the client has
    /// taken as many bytes before, or if there is room for all that run.
    fn may_run(&self) -> bool {
        let (running, takes) = (self.running.get(), |requests: usize| requests.saturating_mul(COST));
        running < if memory::is_short() { 1 } else { FEW }
            || takes(running) as u64 <= self.moved.get()
            || takes(RUNNING.get() + 1) <= memory::room_here()
    }

    /// Takes memory for the next piece of a file.
    fn hold(&self, wanted: u64) -> Waiting<'_> {
        self.count(wanted.min(if self.has_room() { PIECE } else { LITTLE }))
    }

    fn count(&self, size: u64) -> Waiting<'_> {
        self.held.set(self.held.get() + size);
        Waiting { connection: self, size }
    }
}

/// What is in memory until the client has taken it.
pub struct Waiting<'a> {
    connection: &'a Connection,
    size: u64,
}

impl Waiting<'_> {
    pub fn grow(&mut self, bytes: usize) {
        self.connection.held.set(self.connection.held.get() + bytes as u64);
        self.size += bytes as u64;
    }

    /// Whether the connection has room for more than this.
    pub fn has_room(&self) -> bool {
        self.connection.has_room()
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.connection.held.set(self.connection.held.get() - self.size);
    }
}

/// The requests of one connection that wait until few enough others of it wait for their turn, and until there is memory for them. HTTP/2 can say a
/// long head in a few bytes, so without this one connection could put seconds of work in front of everybody else with a single packet.
#[derive(Default)]
struct Line {
    /// The bytes of the heads that wait for their turn.
    ahead: Cell<usize>,
    /// The tasks that wait here.
    behind: RefCell<VecDeque<u32>>,
}

/// The place of a request among those that wait for their turn. The next one of its connection gets it afterwards.
struct Place<'a> {
    line: &'a Line,
    size: usize,
}

/// A request that runs. When it ends, the next one of its connection may do so.
struct Running<'a>(&'a Connection);

impl<'a> Running<'a> {
    fn new(connection: &'a Connection) -> Self {
        connection.running.set(connection.running.get() + 1);
        RUNNING.set(RUNNING.get() + 1);
        Self(connection)
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let Self(connection) = self;
        let could_run = connection.may_run();
        connection.running.set(connection.running.get() - 1);
        RUNNING.set(RUNNING.get() - 1);
        if !could_run && connection.may_run() {
            connection.line.call();
        }
    }
}

impl Connection {
    /// Waits for a place for a head with so many bytes, and for memory. None if the client has taken back the request while there was none, or takes
    /// nothing of the answers before it.
    async fn enter(&self, stream: &Stream, size: usize) -> Option<(Place<'_>, Running<'_>)> {
        let line = &self.line;
        let (mut has_come, mut since) = (false, None);
        let has_place = poll_fn(|_| {
            let mut behind = line.behind.borrow_mut();
            let own = here().current();
            if has_come && !behind.contains(&own) {
                return Poll::Ready(false);
            }
            let is_first = if has_come { behind.front() == Some(&own) } else { behind.is_empty() };
            let (ahead, may_run) = (line.ahead.get(), self.may_run());
            let has_waited = || since.is_some_and(|since: Instant| since.elapsed() >= LONGEST);
            if is_first && (may_run || has_waited()) && (ahead == 0 || ahead + size <= MOST_WAITING) {
                if has_come {
                    behind.pop_front();
                }
                line.ahead.set(ahead + size);
                return Poll::Ready(true);
            }
            if !may_run && stream.is_gone.get() {
                behind.retain(|&task| task != own);
                return Poll::Ready(false);
            }
            if !mem::replace(&mut has_come, true) {
                behind.push_back(own);
            }
            // The end of a request of another connection calls nobody here.
            if is_first && !may_run {
                since.get_or_insert_with(Instant::now);
                here().remind(AGAIN);
            }
            Poll::Pending
        })
        .await;
        let place = has_place.then(|| (Place { line, size }, Running::new(self)));
        // There may be room for one more.
        line.call();
        place
    }
}

impl Line {
    /// Sends everybody away who waits here.
    fn clear(&self) {
        self.behind.take().into_iter().for_each(|task| here().wake(task));
    }

    fn call(&self) {
        if let Some(&next) = self.behind.borrow().front() {
            here().wake(next);
        }
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.line.ahead.set(self.line.ahead.get() - self.size);
        self.line.call();
    }
}

/// One request, as its own task and that of its connection see it.
#[derive(Default)]
pub struct Stream {
    /// What has come of the body and was not used yet, and whether that is the end of it.
    body: RefCell<Vec<u8>>,
    is_whole: Cell<bool>,
    /// How much of it is still to come, if the client has said how long it is.
    left: Cell<Option<u64>>,
    /// The fields that came after it.
    after: RefCell<Option<Fields>>,
    /// The client does not want an answer any more, or has left.
    is_gone: Cell<bool>,
    /// Somebody else wants it all the same.
    is_held: Cell<bool>,
    /// Rings when there is more of the body, or room for more of the answer.
    pub bell: Bell,
    task: Cell<u32>,
    /// Its place in the row of the answers that wait for the connection. The smallest is next.
    pub place: Cell<u32>,
}

impl Stream {
    /// Takes a piece of the request's body. The protocol has seen to it that the length is right. If it ever has not, the request ends here: an
    /// application would take the next one for the rest of this body, or the rest of this body for the next one.
    pub fn add(&self, bytes: &[u8], is_last: bool) {
        if let Some(left) = self.left.get() {
            match left.checked_sub(bytes.len() as u64).filter(|&left| left == 0 || !is_last) {
                Some(left) => self.left.set(Some(left)),
                None => return self.give_up(),
            }
        }
        self.body.borrow_mut().extend_from_slice(bytes);
        self.is_whole.set(self.is_whole.get() || is_last);
        self.bell.ring();
    }

    /// Takes the fields after the request's body, which end it.
    pub fn end_with(&self, fields: Fields) {
        self.after.replace(Some(fields));
        self.add(b"", true);
    }

    /// How much of the body waits to be used.
    pub fn waiting(&self) -> usize {
        self.body.borrow().len()
    }

    /// Nobody waits for the answer any more.
    pub fn give_up(&self) {
        self.is_gone.set(true);
        here().wake(self.task.get());
    }
}

/// What a connection does for its requests. They are known by their numbers.
pub trait Carrier {
    /// Starts an answer, whose head is written as in HTTP/1.1. Returns how many bytes that takes.
    fn begin(&self, number: u128, status: u16, head: &[u8], is_last: bool) -> usize;
    /// Takes what it can of a body. If that is not all, the bell of the stream rings when it is worth to try again.
    fn send(&self, number: u128, stream: &Rc<Stream>, bytes: &[u8], is_last: bool) -> usize;
    /// Whether it is known that the client wants no more of this body at the moment, however much it takes of others.
    fn is_shut(&self, _number: u128) -> bool {
        false
    }
    /// Ends an answer with fields after its body, all of which has been taken. Returns how many bytes that takes.
    fn trailers(&self, number: u128, lines: &[u8]) -> usize;
    /// It will not come back with the rest.
    fn leave(&self, _number: u128) {}
    /// Ends a stream whose request has to come again over HTTP/1.1. Returns whether the protocol can say that.
    fn send_back(&self, _number: u128) -> bool {
        false
    }
    /// Brings what has come of the request's body, if that has not happened by itself.
    fn fetch(&self, number: u128, stream: &Stream);
    /// Both sides may be silent for hours, so somebody has to find out whether the client is still there. Returns after which time this has to
    /// be called again, if it does not go on by itself.
    fn may_be_silent(&self, number: u128) -> Option<Duration>;
    /// So much of the request's body is used up.
    fn used(&self, number: u128, count: usize);
    /// The task of a request has ended.
    fn end(&self, number: u128, is_answered: bool);
}

/// A request that has just come.
pub struct Incoming {
    pub fields: Fields,
    pub version: &'static [u8],
    pub length: Option<u64>,
    /// There is no body.
    pub is_whole: bool,
}

/// Whoever waits for the answer to one request.
pub struct Client {
    carrier: Rc<dyn Carrier>,
    connection: Rc<Connection>,
    number: u128,
    stream: Rc<Stream>,
    /// It waits for permission before it sends the body.
    expects: Cell<bool>,
    is_answered: Cell<bool>,
    /// The answer may be finished for nobody.
    pub may_stay: Cell<bool>,
    /// How long it may take to accept a part of the answer.
    patience: Cell<Duration>,
    /// The answer gets only so many bytes in a second.
    pub pace: Cell<Option<Box<Pace>>>,
    /// The bytes of the answer, and those of its head.
    pub sent: Cell<(u64, u64)>,
}

/// More requests than one connection can have open, and some that go on although nobody waits for them. One that has given up so many gets no
/// more work done for nobody.
const MOST_RUNNING: usize = 256;

/// Has a request answered.
pub fn start(carrier: Rc<dyn Carrier>, connection: Rc<Connection>, number: u128, request: Incoming) -> Rc<Stream> {
    let stream = Rc::new(Stream::default());
    stream.is_whole.set(request.is_whole);
    stream.left.set(request.length.filter(|_| !request.is_whole));
    let client = Client::new(carrier, connection, number, stream.clone());
    stream.task.set(here().spawn(answer(client, request)));
    stream
}

/// What it is given lies in it once. In an `async fn` there would be two places for each of these.
#[expect(clippy::manual_async_fn, reason = "see above")]
fn answer(client: Client, request: Incoming) -> impl Future<Output = ()> {
    async move {
        let connection = &*client.connection;
        let size = request.fields.size();
        let Some((place, _running)) = connection.enter(&client.stream, size).await else { return };
        if size > LONG { Turn::to_begin_long() } else { Turn::to_begin() }.await;
        drop(place);
        let Some(setup) = server::current() else { return };
        memory::watch();
        // Every request of a connection that is not done yet has the visitor.
        client.may_stay.set(Rc::strong_count(&client.connection) <= MOST_RUNNING);
        let visitor = &connection.visitor;
        let mut plan = {
            visitor.requests.set(visitor.requests.get() + 1);
            let body = match request.length {
                _ if request.is_whole => Body::NONE,
                Some(length) => Body::Length(length),
                None => Body::Chunked,
            };
            let (key, mut room) = (LazyCell::new(websocket_key), http::Fields::new());
            match http::request_of(request.fields.iter(), request.fields.has_odd, request.version, body, || &*key, &mut room) {
                Ok(_) if memory::is_used_up() && client.connection.is_large() => Plan::refuse(&setup, visitor, 503),
                Ok(r) => {
                    client.expects.set(r.expects);
                    exchange::prepare(&setup, visitor, &r)
                }
                Err(status) => Plan::refuse(&setup, visitor, status),
            }
        };
        drop(request);
        plan.share_connection(&connection.active);
        client.patience.set(plan.settings().times.send);
        // After an error the client learns from the end of the stream that this was not the whole answer.
        let _ = exchange::run(&setup, &mut exchange::Client::Many(&client), plan).await;
    }
}

/// WebSocket needs no key in these protocols, but applications that speak HTTP/1.1 want one. Any 16 bytes do.
fn websocket_key() -> [u8; 24] {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key = *b"AAAAAAAAAAAAAAAAAAAAAA==";
    let state = RandomState::new();
    for (part, digits) in key[..21].chunks_mut(10).enumerate() {
        let random = state.hash_one(part);
        for (place, digit) in digits.iter_mut().enumerate() {
            *digit = DIGITS[(random >> (6 * place)) as usize & 63];
        }
    }
    key
}

impl Client {
    pub fn new(carrier: Rc<dyn Carrier>, connection: Rc<Connection>, number: u128, stream: Rc<Stream>) -> Self {
        Self {
            carrier,
            connection,
            number,
            stream,
            expects: Cell::new(false),
            is_answered: Cell::new(false),
            may_stay: Cell::new(true),
            patience: Cell::default(),
            pace: Cell::default(),
            sent: Cell::default(),
        }
    }

    fn is_here(&self) -> io::Result<()> {
        if self.stream.is_gone.get() { Err(ErrorKind::ConnectionAborted.into()) } else { Ok(()) }
    }

    /// The next part of the request's body, or none at the end.
    pub async fn body(&self) -> io::Result<Part> {
        if self.expects.take() {
            self.carrier.begin(self.number, 100, b"", false);
        }
        let look = || {
            if self.stream.body.borrow().is_empty() && !self.stream.is_whole.get() {
                self.carrier.fetch(self.number, &self.stream);
            }
            let bytes = mem::take(&mut *self.stream.body.borrow_mut());
            let is_here = self.is_here();
            (!bytes.is_empty() || self.stream.is_whole.get() || is_here.is_err()).then(|| is_here.map(|()| bytes))
        };
        let bytes = self.stream.bell.wait(look).await??;
        if !bytes.is_empty() {
            self.carrier.used(self.number, bytes.len());
        }
        Ok(Text::from(bytes).into())
    }

    pub fn may_be_silent(&self) -> Option<Duration> {
        self.carrier.may_be_silent(self.number)
    }

    /// Starts the answer. The head lacks the empty line at the end. `is_last` says that the whole body is here.
    pub async fn answer(&self, head: Text, first: Part, is_last: bool) -> io::Result<()> {
        let status = http::status_of(&head);
        self.begin(status, &head, is_last && first.is_empty())?;
        if first.is_empty() { Ok(()) } else { self.send(first, is_last).await }
    }

    /// Says something about the answer before it comes.
    pub fn hint(&self, lines: &[u8]) {
        self.carrier.begin(self.number, 103, lines, false);
    }

    fn begin(&self, status: u16, head: &[u8], is_last: bool) -> io::Result<()> {
        self.is_here()?;
        let size = self.carrier.begin(self.number, status, head, is_last) as u64;
        self.sent.set((size, size));
        self.is_answered.set(is_last);
        Ok(())
    }

    /// The place of what is gathered for this answer before it is sent.
    pub fn place(&self) -> Waiting<'_> {
        self.connection.count(0)
    }

    /// Sends more of the answer's body.
    pub async fn send(&self, mut part: Part, is_last: bool) -> io::Result<()> {
        let unfinished = Unfinished(self);
        let _held = self.connection.count(if part.is_shared() { 0 } else { part.len() as u64 });
        let mut open = self.step(part.len()).await;
        let (mut wait, mut is_late) = (Wait::default(), false);
        loop {
            self.is_here()?;
            let taken = self.carrier.send(self.number, &self.stream, &part[..open], is_last && open == part.len());
            let (all, head) = self.sent.get();
            self.sent.set((all + taken as u64, head));
            self.connection.moved.set(self.connection.moved.get() + taken as u64);
            if taken == part.len() {
                self.is_answered.set(is_last);
                mem::forget(unfinished);
                return Ok(());
            }
            part.skip(taken);
            open -= taken;
            let slow = wait.end(self, taken, is_late);
            if slow.is_err() && memory::is_short() {
                // Those that still wait would only take the memory again.
                self.connection.line.clear();
            }
            slow?;
            if open == 0 {
                open = self.step(part.len()).await;
                continue;
            }
            wait.begin(self);
            is_late = self.stream.bell.next().await.is_err();
        }
    }

    /// The fields that came after the request's body. They are here as soon as `body` has said that it is over.
    pub fn after_body(&self) -> Option<Fields> {
        self.stream.after.take()
    }

    /// Ends the answer with these lines instead of a last piece. Everything before them has to be sent.
    pub fn trailers(&self, lines: &[u8]) -> io::Result<()> {
        self.is_here()?;
        let size = self.carrier.trailers(self.number, lines) as u64;
        let (all, head) = self.sent.get();
        self.sent.set((all + size, head));
        self.is_answered.set(true);
        Ok(())
    }

    /// How much of this may leave now. An answer with a speed waits here until some of it is due.
    async fn step(&self, length: usize) -> usize {
        let Some(mut pace) = self.pace.take() else { return length };
        let step = Reused::room().fill(pace.next(length, self.patience.get())).await;
        self.pace.set(Some(pace));
        step
    }

    /// Sends the head of an answer, and a part of a file.
    pub async fn send_file(&self, head: Text, file: &Arc<File>, range: Range<u64>) -> io::Result<()> {
        let (mut at, mut head) = (range.start, Some(head));
        while at < range.end {
            // The next piece is read while the last one leaves.
            let piece = self.connection.hold(range.end - at);
            let part = socket::read(file, at..at + piece.size).await?;
            at += part.len() as u64;
            // From now on it counts as a part that is sent.
            drop(piece);
            match head.take() {
                Some(head) => self.answer(head, part, at == range.end).await?,
                None => self.send(part, at == range.end).await?,
            }
        }
        Ok(())
    }

    /// Agrees to speak WebSocket. From now on the bodies in both directions carry it.
    pub async fn start_tunnel(&self, head: Text, first: Part, silence: Duration) -> io::Result<()> {
        self.patience.set(silence);
        // What passes from now on is no answer.
        self.pace.take();
        // The key was ours, and so is the answer to it.
        let ours = b"sec-websocket-accept:";
        let is_ours = |line: &&[u8]| line.get(..ours.len()).is_some_and(|name| name.eq_ignore_ascii_case(ours));
        let head: Vec<&[u8]> = head.split_inclusive(|&c| c == b'\n').skip(1).filter(|line| !is_ours(line)).collect();
        self.begin(200, &head.concat(), false)?;
        if first.is_empty() { Ok(()) } else { self.send(first, false).await }
    }

    pub fn stream(&self) -> Rc<Stream> {
        self.stream.clone()
    }
}

impl Stream {
    /// Whether nobody waits for the answer any more, so that its application can stop.
    pub fn is_over(&self) -> bool {
        self.is_gone.get() && !self.is_held.get()
    }

    /// The application finishes its answer, whether somebody waits for it or not.
    pub fn hold(&self, is_held: bool) {
        self.is_held.set(is_held);
    }
}

impl End for Client {
    async fn next(&self) -> io::Result<Part> {
        self.body().await
    }

    async fn pass(&self, part: Part) -> io::Result<()> {
        self.send(part, false).await
    }

    async fn close(&self) -> io::Result<bool> {
        // An answer that is complete ends its stream in both directions.
        self.send(Part::EMPTY, true).await.map(|()| false)
    }

    fn hurry(&self, time: Duration) {
        self.patience.set(time);
    }
}

impl Client {
    /// Has the visitor ask again over HTTP/1.1, where a connection carries one request at a time. Returns whether that can be said here.
    pub fn send_back(&self) -> bool {
        self.carrier.send_back(self.number)
    }
}

/// How long a part of an answer waits for the client. It has its time anew when some of it was taken.
#[derive(Default)]
struct Wait {
    crawl: Crawl,
    /// When this time began, and what the client had taken over the connection by then.
    since: Option<(u64, u64)>,
}

impl Wait {
    /// Begins to wait, or goes on with the time that is left. A ring may bring no room, and then it gives no time either.
    fn begin(&mut self, client: &Client) {
        if self.since.is_none() {
            here().limit_client(client.patience.get(), None, client.connection.is_large());
            self.since = Some((here().now(), client.connection.moved.get()));
        }
    }

    /// So much was taken after a wait. An error if that is too little for all the time.
    fn end(&mut self, client: &Client, taken: usize, is_late: bool) -> io::Result<()> {
        let Some((from, moved)) = self.since else { return Ok(()) };
        // Another answer may go first, for as long as it leaves.
        let is_behind =
            client.connection.moved.get() - moved > memory::least(here().now() - from) && !client.carrier.is_shut(client.number);
        if !is_behind && taken > 0 {
            self.crawl.note(from, taken, client.patience.get())?;
        } else if !is_behind {
            return if is_late { Err(ErrorKind::TimedOut.into()) } else { Ok(()) };
        }
        self.since = None;
        Ok(())
    }
}

/// A part of an answer that has not left whole. If it is dropped, nobody waits for the rest.
struct Unfinished<'a>(&'a Client);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        self.0.carrier.leave(self.0.number);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.carrier.end(self.number, self.is_answered.get());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{give_way, sleep, tests::in_both};
    use std::{net::SocketAddr, pin::pin};

    impl Connection {
        pub fn stand_in() -> Rc<Self> {
            let nobody = SocketAddr::from(([127, 0, 0, 1], 1));
            Self::new(Visitor::new(nobody, nobody))
        }
    }

    /// Takes as much of an answer as there is room for.
    #[derive(Default)]
    struct Narrow(Cell<usize>);

    impl Carrier for Narrow {
        fn may_be_silent(&self, _: u128) -> Option<Duration> {
            None
        }

        fn begin(&self, _: u128, _: u16, _: &[u8], _: bool) -> usize {
            0
        }

        fn send(&self, _: u128, _: &Rc<Stream>, bytes: &[u8], _: bool) -> usize {
            let taken = self.0.get().min(bytes.len());
            self.0.set(self.0.get() - taken);
            taken
        }

        fn trailers(&self, _: u128, _: &[u8]) -> usize {
            0
        }

        fn fetch(&self, _: u128, _: &Stream) {}

        fn used(&self, _: u128, _: usize) {}

        fn end(&self, _: u128, _: bool) {}
    }

    /// Waits for more of a request and for room for its answer at once. Returns which of them were over, after each change.
    async fn wait_for_both() -> Vec<(bool, bool)> {
        let mut seen = Vec::new();
        for is_body_first in [true, false] {
            let (carrier, stream) = (Rc::new(Narrow::default()), Rc::new(Stream::default()));
            let client = Client::new(carrier.clone(), Connection::stand_in(), 1, stream.clone());
            client.hurry(Duration::from_secs(20));
            let (asked, calls) = (Rc::new(Cell::new(0)), Rc::new(Bell::default()));
            let (mine, own) = (asked.clone(), calls.clone());
            here().spawn(async move {
                for turn in 0..2 {
                    own.wait(|| (mine.get() > turn).then_some(())).await.unwrap();
                    if is_body_first == (turn == 0) {
                        stream.add(b"more", false);
                    } else {
                        carrier.0.set(6);
                        stream.bell.ring();
                    }
                }
            });
            let (mut body, mut send) = (pin!(client.body()), pin!(client.send(Text::from(b"answer".to_vec()).into(), true)));
            let (mut has_come, mut has_left) = (false, false);
            poll_fn(|context| {
                has_come = has_come || body.as_mut().poll(context).is_ready();
                has_left = has_left || send.as_mut().poll(context).is_ready();
                if seen.last() != Some(&(has_come, has_left)) {
                    seen.push((has_come, has_left));
                    asked.set(asked.get() + 1);
                    calls.ring();
                }
                if has_come && has_left { Poll::Ready(()) } else { Poll::Pending }
            })
            .await;
        }
        seen
    }

    /// The requests that have not ended as they should. Each has a length that was announced, pieces of a body, and says whether that is right.
    async fn wrong_ends() -> Vec<String> {
        let mut wrong = Vec::new();
        for (length, pieces, is_right) in [
            (Some(5), &["hello"][..], true),
            (Some(5), &["he", "llo"], true),
            (Some(0), &[""], true),
            (None, &["hello", "again"], true),
            (Some(6), &["hello"], false),
            (Some(4), &["hello"], false),
            (Some(4), &["he", "llo"], false),
            (Some(1), &[""], false),
        ] {
            for has_fields in [false, true] {
                let stream = Rc::new(Stream::default());
                stream.left.set(length);
                let client = Client::new(Rc::new(Narrow::default()), Connection::stand_in(), 1, stream.clone());
                for (number, piece) in pieces.iter().enumerate() {
                    stream.add(piece.as_bytes(), !has_fields && number + 1 == pieces.len());
                }
                if has_fields {
                    stream.end_with(Fields::default());
                }
                let is_whole = match client.body().await {
                    Ok(whole) => {
                        *whole == *pieces.concat().as_bytes() && (whole.is_empty() || client.body().await.is_ok_and(|end| end.is_empty()))
                    }
                    Err(_) => false,
                };
                if is_whole != is_right {
                    wrong.push(format!("{length:?} {pieces:?} {has_fields}"));
                }
            }
        }
        wrong
    }

    /// Heads of these sizes wait for their turn. Returns which of them went on in each step.
    async fn wait_in_line() -> Vec<Vec<usize>> {
        let (connection, steps) = (Connection::stand_in(), Rc::new(RefCell::new(vec![Vec::new()])));
        let places = Rc::new(RefCell::new(VecDeque::new()));
        for size in [100, MOST_WAITING - 100, 1, 2 * MOST_WAITING, 5, 6] {
            let (connection, steps, places) = (connection.clone(), steps.clone(), places.clone());
            here().spawn(async move {
                let place = connection.enter(&Stream::default(), size).await;
                steps.borrow_mut().last_mut().unwrap().push(size);
                let turn = Rc::new(Bell::default());
                places.borrow_mut().push_back(turn.clone());
                turn.next().await.unwrap();
                drop(place);
            });
        }
        loop {
            for _ in 0..20 {
                give_way().await;
            }
            // Those who have a place have their turn, one after the other.
            let Some(turn) = places.borrow_mut().pop_front() else { return steps.take() };
            steps.borrow_mut().push(Vec::new());
            turn.ring();
        }
    }

    /// Requests of one connection while there is no memory for more than a few. Returns which of them ran, in this order.
    async fn wait_for_memory() -> Vec<usize> {
        // As if other connections had so many.
        RUNNING.set(usize::MAX / COST);
        let (connection, begun) = (Connection::stand_in(), Rc::new(RefCell::new(Vec::new())));
        let begin = |number| {
            let stream = Rc::new(Stream::default());
            let (connection, begun, own) = (connection.clone(), begun.clone(), stream.clone());
            stream.task.set(here().spawn(async move {
                let Some((place, _running)) = connection.enter(&own, 100).await else { return };
                drop(place);
                begun.borrow_mut().push(number);
                own.bell.wait(|| own.is_whole.get().then_some(())).await.unwrap();
            }));
            stream
        };
        let settle = async |running| {
            for _ in 0..20 {
                give_way().await;
            }
            assert_eq!(connection.running.get(), running);
        };
        // The clock that reminds them is not exact, and the machine may be busy.
        let wait_for = async |running| {
            let start = Instant::now();
            while connection.running.get() != running && start.elapsed() < 4 * LONGEST {
                sleep(AGAIN).await;
            }
            assert_eq!(connection.running.get(), running);
        };
        let requests: Vec<_> = (0..FEW + 4).map(begin).collect();
        settle(FEW).await;
        // Its client does not want these any more: the next one, and one behind it.
        requests[FEW].give_up();
        requests[FEW + 2].give_up();
        settle(FEW).await;
        assert_eq!(connection.line.behind.borrow().len(), 2);
        // One ends, and another one takes its place.
        requests[3].add(b"", true);
        settle(FEW).await;
        // The others have ended. Nobody says so here.
        RUNNING.set(FEW);
        wait_for(FEW + 1).await;
        assert!(connection.line.behind.borrow().is_empty());
        // The client takes nothing of its answers.
        RUNNING.set(usize::MAX / COST);
        let _first = begin(FEW + 4);
        let last = begin(FEW + 5);
        settle(FEW + 1).await;
        // There is still no memory: one of them begins all the same, and the other one has to wait as long again.
        wait_for(FEW + 2).await;
        assert_eq!(connection.line.behind.borrow().len(), 1);
        connection.line.clear();
        settle(FEW + 2).await;
        assert_eq!(Rc::strong_count(&last), 1);
        begun.take()
    }

    #[test]
    fn requests_wait_while_there_is_no_memory_for_them() {
        let ran = (0..FEW).chain([FEW + 1, FEW + 3, FEW + 4]).collect();
        assert_eq!(in_both(wait_for_memory), [&ran; 2].map(Vec::clone));
    }

    #[test]
    fn heads_of_one_connection_wait_in_a_line() {
        let long = 2 * MOST_WAITING;
        let steps = [vec![100, MOST_WAITING - 100], vec![1], vec![], vec![long], vec![5, 6], vec![], vec![]];
        for seen in in_both(wait_in_line) {
            assert_eq!(seen, steps);
        }
    }

    #[test]
    fn a_body_of_another_length_ends_its_request() {
        assert_eq!(in_both(wrong_ends), [const { Vec::<String>::new() }; 2]);
    }

    #[test]
    fn a_request_and_its_answer_go_on_at_once() {
        let (none, both) = ((false, false), (true, true));
        for seen in in_both(wait_for_both) {
            assert_eq!(seen, [none, (true, false), both, none, (false, true), both]);
        }
    }
}
