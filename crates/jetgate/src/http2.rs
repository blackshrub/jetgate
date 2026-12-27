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
    Fields,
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

struct Shared {
    http: RefCell<Connection>,
    streams: RefCell<Vec<(u32, Rc<Stream>)>>,
    /// Rings when there is something to send.
    bell: Bell,
    /// Those that wait until something has left.
    crowd: RefCell<Vec<Rc<Stream>>>,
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
                break;
            }
            socket.send_all(http.output())?;
            drop(http);
            self.crowd.take().iter().for_each(|stream| stream.bell.ring());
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
        let request = Incoming { fields, version: b"HTTP/2.0", length, is_whole: end };
        let stream = streams::start(self.shared.clone(), self.visitor.clone(), number.into(), request);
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
}

impl Carrier for Shared {
    fn begin(&self, number: u128, status: u16, head: &[u8], is_last: bool) -> usize {
        self.bell.ring();
        let (mut http, number) = (self.http.borrow_mut(), number as u32);
        let before = http.output().len();
        if status == 100 {
            http.informational(number, status, []);
        } else {
            http.respond(number, status, http::lines(head), is_last);
        }
        http.output().len() - before
    }

    fn send(&self, number: u128, stream: &Rc<Stream>, bytes: &[u8], is_last: bool) -> usize {
        let mut http = self.http.borrow_mut();
        if http.output().len() >= AHEAD {
            self.crowd.borrow_mut().push(stream.clone());
            return 0;
        }
        self.bell.ring();
        let piece = bytes.len().min(AHEAD);
        let taken = http.send(number as u32, &bytes[..piece], is_last && piece == bytes.len());
        if taken == piece && piece < bytes.len() {
            // It has room for more, but the others get their turn first.
            self.crowd.borrow_mut().push(stream.clone());
        }
        taken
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
