//! A client that speaks HTTP/2.
use crate::{
    http,
    http1::LINGER,
    known::Visitor,
    part::Part,
    runtime::{Bell, here, keep_text},
    server::{self, Counted},
    socket::{MUCH, Socket},
    streams::{self, Carrier, Incoming, Stream},
};
use config::model::REQUEST_HEAD;
use protocols::{
    Fields, Priority, Row,
    http2::{Code, Connection, Handler, Limits},
};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io::{self, ErrorKind},
    mem,
    rc::Rc,
    task::Poll,
    time::Duration,
};

const LIMITS: Limits = Limits {
    streams: 128,
    stream_window: 1024 * 1024,
    connection_window: 1024 * 1024,
    fields: REQUEST_HEAD as u32,
    extended_connect: true,
};
/// Once so much waits for the piece before it to leave, no answer adds more.
const AHEAD: usize = 64 * 1024;
/// More than this waits until it is known who else has something to send, if the client says what it needs first.
const LITTLE: usize = 4096;

struct Shared {
    http: RefCell<Connection>,
    streams: RefCell<Vec<(u32, Rc<Stream>)>>,
    /// Rings when there is something to send.
    bell: Bell,
    /// Those that wait for their turn to send. Whoever has waited longest comes first.
    crowd: RefCell<Vec<(u32, Rc<Stream>)>>,
    /// Whose turn it is, or 0.
    called: Cell<u32>,
    row: Cell<Row>,
    /// No request is open.
    is_idle: Cell<bool>,
    /// The client was asked to leave.
    is_leaving: Cell<bool>,
    /// A long body is about to come.
    has_much: Cell<bool>,
}

/// Answers the requests of a client until it leaves. What it has said so far has come already.
pub async fn serve(socket: Socket, visitor: Visitor, came: Part, _counted: Counted) {
    let Some(times) = server::current().map(|setup| setup.times_for(&visitor).clone()) else { return };
    let shared = Rc::new(Shared {
        http: RefCell::new(Connection::new(LIMITS)),
        streams: RefCell::default(),
        bell: Bell::default(),
        crowd: RefCell::default(),
        called: Cell::new(0),
        row: Cell::default(),
        is_idle: Cell::new(true),
        is_leaving: Cell::new(false),
        has_much: Cell::new(false),
    });
    here().limit(times.idle.max(times.head));
    let result = shared.serve(&socket, &Rc::new(visitor), came, times.idle).await;
    // The others end by themselves, and write down that nobody has waited for them.
    shared.streams.take().iter().for_each(|(_, stream)| stream.give_up());
    if result.is_ok() || result.is_err_and(|e| matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::InvalidData)) {
        let _ = shared.leave(&socket, times.send).await;
    }
}

impl Shared {
    async fn serve(self: &Rc<Self>, socket: &Socket, visitor: &Rc<Visitor>, mut came: Part, idle: Duration) -> io::Result<()> {
        loop {
            if !came.is_empty() {
                let result = self.http.borrow_mut().receive(&came, &mut News { shared: self, visitor });
                result.map_err(|_| ErrorKind::InvalidData)?;
            }
            came = poll_fn(|_| self.look(socket, visitor, idle)).await?;
            if came.is_empty() {
                return Ok(());
            }
        }
    }

    /// Sends what waits, and returns what has come. Nothing is the end.
    fn look(&self, socket: &Socket, visitor: &Visitor, idle: Duration) -> Poll<io::Result<Part>> {
        self.bell.listen();
        let is_idle = self.streams.borrow().is_empty();
        let has_to_leave = !self.is_leaving.get() && server::is_last(visitor);
        if has_to_leave {
            self.is_leaving.set(true);
            self.http.borrow_mut().shutdown();
        }
        while let Poll::Ready(result) = socket.poll_flush() {
            result?;
            let mut http = self.http.borrow_mut();
            if http.output().is_empty() {
                if http.is_finished() {
                    return Poll::Ready(Ok(Part::EMPTY));
                }
                if is_idle {
                    // Whoever only waits should not hold memory.
                    keep_text(mem::take(http.output()));
                }
                drop(http);
                self.call();
                break;
            }
            socket.send_all(http.output())?;
        }
        if is_idle != self.is_idle.replace(is_idle) || has_to_leave {
            // The requests have limits of their own.
            match (is_idle, self.is_leaving.get()) {
                (true, false) => here().limit(idle),
                (true, true) => here().limit(LINGER),
                (false, _) => here().unlimited(),
            }
        }
        if self.has_much.take() {
            socket.expect_much();
        }
        socket.poll_receive()
    }

    /// Says that nothing follows, and gives the client time to read it.
    async fn leave(&self, socket: &Socket, time: Duration) -> io::Result<()> {
        here().limit(time);
        socket.flush().await?;
        let mut last = {
            let mut http = self.http.borrow_mut();
            http.shutdown();
            mem::take(http.output())
        };
        if !last.is_empty() {
            socket.send_all(&mut last)?;
        }
        socket.finish().await?;
        socket.end();
        here().limit(LINGER);
        while !socket.receive().await?.is_empty() {}
        Ok(())
    }

    /// Tells the one that is wanted first that there is room.
    fn call(&self) {
        let mut crowd = self.crowd.borrow_mut();
        if crowd.is_empty() || self.called.get() != 0 || self.http.borrow_mut().output().len() >= AHEAD {
            return;
        }
        let next = (0..crowd.len()).min_by_key(|&i| crowd[i].1.place.get()).unwrap_or(0);
        let (number, stream) = crowd.remove(next);
        self.called.set(number);
        stream.bell.ring();
    }

    /// Whether somebody else may want to send something that is needed sooner.
    fn has_to_wait(&self, size: usize) -> bool {
        size > LITTLE && self.row.get().is_wanted && self.streams.borrow().len() > 1
    }

    fn place(&self, number: u32, priority: Option<Priority>) -> u32 {
        let mut row = self.row.get();
        let place = row.place(number.into(), priority);
        self.row.set(row);
        place
    }

    fn with_stream(&self, number: u32, what: impl FnOnce(&Stream)) {
        // Most often it is one of the last.
        if let Some((_, stream)) = self.streams.borrow().iter().rev().find(|(own, _)| *own == number) {
            what(stream);
        }
    }
}

/// Gets what the client says.
struct News<'a> {
    shared: &'a Rc<Shared>,
    visitor: &'a Rc<Visitor>,
}

impl Handler for News<'_> {
    fn request(&mut self, number: u32, fields: Fields, length: Option<u64>, end: bool) {
        if !end && length.is_none_or(|length| length >= MUCH) {
            self.shared.has_much.set(true);
        }
        let place = self.shared.place(number, fields.priority);
        let request = Incoming { fields, version: b"HTTP/2.0", length, is_whole: end };
        let stream = streams::start(self.shared.clone(), self.visitor.clone(), number.into(), request);
        stream.place.set(place);
        self.shared.streams.borrow_mut().push((number, stream));
    }

    fn data(&mut self, number: u32, bytes: &[u8], end: bool) {
        self.shared.with_stream(number, |stream| stream.add(bytes, end));
    }

    fn trailers(&mut self, number: u32, _: Fields) {
        self.shared.with_stream(number, |stream| stream.add(b"", true));
    }

    fn reset(&mut self, number: u32) {
        self.shared.with_stream(number, Stream::give_up);
    }

    fn writable(&mut self, number: u32) {
        self.shared.with_stream(number, |stream| stream.bell.ring());
    }

    fn prioritized(&mut self, number: u32, priority: Priority) {
        let place = self.shared.place(number, Some(priority));
        self.shared.with_stream(number, |stream| stream.place.set(place));
    }
}

impl Carrier for Shared {
    fn begin(&self, number: u128, status: u16, head: &[u8], is_last: bool) -> usize {
        self.bell.ring();
        let (mut http, number) = (self.http.borrow_mut(), number as u32);
        let before = http.output().len();
        if status < 200 {
            http.informational(number, status, http::lines(head));
        } else {
            http.respond(number, status, http::lines(head), is_last);
        }
        http.output().len() - before
    }

    fn send(&self, number: u128, stream: &Rc<Stream>, bytes: &[u8], is_last: bool) -> usize {
        let number = number as u32;
        let is_called = self.called.get() == number;
        if is_called {
            self.called.set(0);
        }
        let mut http = self.http.borrow_mut();
        let (mut piece, mut taken) = (0, 0);
        // The end alone always leaves, as nobody would come back with it.
        if bytes.is_empty() || http.output().len() < AHEAD && (is_called || !self.has_to_wait(bytes.len())) {
            piece = bytes.len().min(AHEAD);
            taken = http.send(number, &bytes[..piece], is_last && piece == bytes.len());
        }
        drop(http);
        // Without room at the client it hears from there when to go on.
        if taken == piece && piece < bytes.len() {
            let mut crowd = self.crowd.borrow_mut();
            if crowd.iter().all(|(own, _)| *own != number) {
                crowd.push((number, stream.clone()));
            }
        }
        // The next part of this answer may be on its way. If it comes before this one has left, it goes first again.
        if is_called && (is_last || taken < bytes.len()) {
            self.call();
        }
        self.bell.ring();
        taken
    }

    fn leave(&self, number: u128) {
        let number = number as u32;
        self.crowd.borrow_mut().retain(|(own, _)| *own != number);
        if self.called.get() == number {
            self.called.set(0);
            self.bell.ring();
        }
    }

    /// It comes by itself.
    fn fetch(&self, _: u128, _: &Stream) {}

    fn used(&self, number: u128, count: usize) {
        self.http.borrow_mut().consumed(number as u32, count);
        self.bell.ring();
    }

    fn end(&self, number: u128, is_answered: bool) {
        let number = number as u32;
        self.streams.borrow_mut().retain(|(own, _)| *own != number);
        if !is_answered {
            self.http.borrow_mut().reset(number, Code::Internal);
        }
        self.bell.ring();
    }
}
