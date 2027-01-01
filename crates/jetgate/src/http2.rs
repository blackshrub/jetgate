//! A client that speaks HTTP/2.
use crate::{
    http,
    http1::LINGER,
    known::Visitor,
    net,
    part::Part,
    runtime::{Bell, here, keep_text, spare_text},
    server::{self, Counted},
    socket::{MUCH, Socket},
    streams::{self, Carrier, Incoming, Stream},
};
use config::model::{REQUEST_HEAD, Times};
use protocols::{
    Fields, Priority, Row,
    http2::{Code, Connection, Handler, Limits},
};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io::{self, ErrorKind},
    mem,
    os::fd::{AsRawFd, RawFd},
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
/// Nothing more is read while so much waits, because each request and each question would add to it: whoever never takes an answer could
/// fill the memory with them.
const FULL: usize = 256 * 1024;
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
    is_full: Cell<bool>,
    /// The client was asked to leave.
    is_leaving: Cell<bool>,
    /// A long body is about to come.
    has_much: Cell<bool>,
    /// The connection, as long as nobody has asked the kernel to watch over it.
    unwatched: Cell<Option<RawFd>>,
}

/// Answers the requests of a client until it leaves. What it has said so far has come already.
pub async fn serve(socket: Socket, visitor: Visitor, came: Part, _counted: Counted) {
    let Some(times) = server::current().map(|setup| setup.times_for(&visitor).clone()) else { return };
    let shared = Rc::new(Shared::new());
    shared.unwatched.set(Some(socket.as_raw_fd()));
    here().limit(times.idle.max(times.head));
    let result = shared.serve(&socket, &streams::Connection::new(visitor), came, &times).await;
    shared.unwatched.take();
    // The others end by themselves, and write down that nobody has waited for them.
    shared.streams.take().iter().for_each(|(_, stream)| stream.give_up());
    let says_why = result.map_or_else(
        // Somebody who takes nothing would not hear it.
        |e| e.kind() == ErrorKind::InvalidData || e.kind() == ErrorKind::TimedOut && !socket.is_sending(),
        |()| true,
    );
    if says_why {
        let _ = shared.leave(&socket, times.send).await;
    }
}

impl Shared {
    fn new() -> Self {
        Self {
            http: RefCell::new(Connection::new(LIMITS)),
            streams: RefCell::default(),
            bell: Bell::default(),
            crowd: RefCell::default(),
            called: Cell::new(0),
            row: Cell::default(),
            is_idle: Cell::new(true),
            is_full: Cell::new(false),
            is_leaving: Cell::new(false),
            has_much: Cell::new(false),
            unwatched: Cell::default(),
        }
    }

    async fn serve(
        self: &Rc<Self>,
        socket: &Socket,
        connection: &Rc<streams::Connection>,
        mut came: Part,
        times: &Times,
    ) -> io::Result<()> {
        loop {
            if !came.is_empty() {
                let result = self.http.borrow_mut().receive(&came, &mut News { shared: self, connection });
                result.map_err(|_| ErrorKind::InvalidData)?;
            }
            came = poll_fn(|_| self.look(socket, &connection.visitor, times)).await?;
            if came.is_empty() {
                return Ok(());
            }
        }
    }

    /// Sends what waits, and returns what has come. Nothing is the end.
    fn look(&self, socket: &Socket, visitor: &Visitor, times: &Times) -> Poll<io::Result<Part>> {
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
                drop(http);
                self.call();
                break;
            }
            socket.send_all(http.output())?;
            // Whoever has said everything holds no memory, and the next one finds it in the cache of the processor.
            keep_text(mem::take(http.output()));
        }
        let is_full = self.http.borrow_mut().output().len() >= FULL;
        if is_full != self.is_full.replace(is_full) || is_idle != self.is_idle.replace(is_idle) || has_to_leave {
            // The requests have limits of their own.
            match (is_full, is_idle, self.is_leaving.get()) {
                (true, ..) => socket.limit_client(times.send),
                (_, true, false) => here().limit(times.idle),
                (_, true, true) => here().limit(LINGER),
                (_, false, _) => here().unlimited(),
            }
        }
        if is_full {
            return Poll::Pending;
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
        let (mut crowd, mut http) = (self.crowd.borrow_mut(), self.http.borrow_mut());
        // As long as the client takes nothing at all, nobody has a turn. Otherwise it could be that of the least important one when it does again.
        if crowd.is_empty() || self.called.get() != 0 || http.output().len() >= AHEAD || !http.has_room() {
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
        let first = !row.is_wanted && priority.is_some();
        let place = row.place(number.into(), priority);
        if first {
            // These requests had been taking turns while the client had expressed no preference.
            for (id, stream) in self.streams.borrow().iter() {
                stream.place.set(row.place((*id).into(), None));
            }
        }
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
    connection: &'a Rc<streams::Connection>,
}

impl Handler for News<'_> {
    fn request(&mut self, number: u32, fields: Fields, length: Option<u64>, end: bool) {
        if !end && length.is_none_or(|length| length >= MUCH) {
            self.shared.has_much.set(true);
        }
        let place = self.shared.place(number, fields.priority);
        let request = Incoming { fields, version: b"HTTP/2.0", length, is_whole: end };
        let stream = streams::start(self.shared.clone(), self.connection.clone(), number.into(), request);
        stream.place.set(place);
        self.shared.streams.borrow_mut().push((number, stream));
    }

    fn data(&mut self, number: u32, bytes: &[u8], end: bool) {
        self.shared.with_stream(number, |stream| stream.add(bytes, end));
    }

    /// Nobody needs the fields after a body. They only end it.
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
    /// The kernel does it, for the whole connection.
    fn may_be_silent(&self, _: u128) -> Option<Duration> {
        self.unwatched.take().into_iter().for_each(net::keep_alive);
        None
    }

    fn begin(&self, number: u128, status: u16, head: &[u8], is_last: bool) -> usize {
        self.bell.ring();
        let (mut http, number) = (self.http.borrow_mut(), number as u32);
        if http.output().capacity() == 0 {
            *http.output() = spare_text();
        }
        let before = http.output().len();
        if status < 200 {
            http.informational(number, status, http::lines(head));
        } else {
            http.respond(number, status, http::lines(head), is_last);
        }
        http.output().len() - before
    }

    fn is_shut(&self, number: u128) -> bool {
        self.http.borrow().is_shut(number as u32)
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
        let has_room = http.output().len() < AHEAD && http.has_room();
        if bytes.is_empty() || has_room && (is_called || !self.has_to_wait(bytes.len())) {
            piece = bytes.len().min(AHEAD);
            taken = http.send(number, &bytes[..piece], is_last && piece == bytes.len());
        }
        drop(http);
        // If the client takes nothing more of this one, it hears from there when to go on.
        if taken == piece && piece < bytes.len() {
            let mut crowd = self.crowd.borrow_mut();
            if crowd.iter().all(|(own, _)| *own != number) {
                crowd.push((number, stream.clone()));
            }
        } else if taken == bytes.len() {
            // A piece of the request rings the same bell, so it may have come back without being called. Nobody may call it now:
            // it would not answer, and all others would wait.
            self.crowd.borrow_mut().retain(|(own, _)| *own != number);
        }
        // The next part of this answer may be on its way. If it comes before this one has left, it goes first again.
        if is_called && (is_last || taken < bytes.len()) {
            self.call();
        }
        self.bell.ring();
        taken
    }

    fn trailers(&self, number: u128, lines: &[u8]) -> usize {
        self.bell.ring();
        let mut http = self.http.borrow_mut();
        let before = http.output().len();
        http.trailers(number as u32, http::lines(lines));
        http.output().len() - before
    }

    fn send_back(&self, number: u128) -> bool {
        self.http.borrow_mut().reset(number as u32, Code::Http11Required);
        self.bell.ring();
        true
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{part::Text, runtime::tests::in_both, socket::End, streams::Client};
    use protocols::http2::{Answers, Client as Visiting};

    const CALL: [(&[u8], &[u8]); 5] =
        [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a"), (b":path", b"/service/method"), (b"te", b"trailers")];

    /// Leaves the answer to the test.
    struct Quiet<'a>(&'a Stream);

    impl Handler for Quiet<'_> {
        fn request(&mut self, _: u32, _: Fields, _: Option<u64>, _: bool) {}

        fn data(&mut self, _: u32, bytes: &[u8], end: bool) {
            self.0.add(bytes, end);
        }

        fn trailers(&mut self, _: u32, _: Fields) {
            self.0.add(b"", true);
        }

        fn reset(&mut self, _: u32) {
            self.0.give_up();
        }

        fn writable(&mut self, _: u32) {
            self.0.bell.ring();
        }

        fn prioritized(&mut self, _: u32, _: Priority) {}
    }

    /// How much of a body has come, and what came after it.
    #[derive(Default)]
    struct Heard(usize, Option<String>);

    impl Answers for Heard {
        fn informational(&mut self, _: u32, _: u16, _: Fields) {}

        fn head(&mut self, _: u32, _: u16, _: Fields, _: bool) {}

        fn data(&mut self, _: u32, bytes: &[u8], _: bool) {
            assert!(self.1.is_none(), "nothing comes after the last fields");
            self.0 += bytes.len();
        }

        fn trailers(&mut self, _: u32, fields: Fields) {
            self.1 = Some(written(&fields));
        }

        fn reset(&mut self, _: u32, _: Code) {}

        fn refused(&mut self, _: u32) {}

        fn writable(&mut self, _: u32) {}
    }

    fn written(fields: &Fields) -> String {
        let all: Vec<_> = fields.iter().map(|(name, value)| [name, value].map(String::from_utf8_lossy).join("=")).collect();
        all.join(" ")
    }

    /// Answers a visitor who has room for 1000 bytes at a time. Returns what came of the request and of the answer.
    async fn answer_slowly() -> (String, usize, String) {
        let (shared, stream) = (Rc::new(Shared::new()), Rc::new(Stream::default()));
        let (heard, news) = (Rc::new(RefCell::new(Heard::default())), Rc::new(Bell::default()));
        let mut visitor = Visiting::new(Limits { stream_window: 1000, ..LIMITS });
        let number = visitor.request(CALL, false).unwrap();
        visitor.send(number, b"question", false);
        visitor.trailers(number, [(&b"sum"[..], &b"1"[..])]);
        let client = Client::new(shared.clone(), streams::Connection::stand_in(), number.into(), stream.clone());
        client.hurry(Duration::from_secs(20));
        let (all, ring) = (heard.clone(), news.clone());
        here().spawn(async move {
            while all.borrow().1.is_none() {
                let (asked, said) = (mem::take(visitor.output()), mem::take(shared.http.borrow_mut().output()));
                if asked.is_empty() && said.is_empty() {
                    shared.bell.next().await.unwrap();
                    continue;
                }
                shared.http.borrow_mut().receive(&asked, &mut Quiet(&stream)).unwrap();
                let mut all = all.borrow_mut();
                let before = all.0;
                visitor.receive(&said, &mut *all).unwrap();
                visitor.consumed(number, all.0 - before);
            }
            ring.ring();
        });
        let mut question = Vec::new();
        loop {
            let part = client.body().await.unwrap();
            if part.is_empty() {
                break;
            }
            question.extend_from_slice(&part);
        }
        client.answer(Text::from(b"HTTP/1.1 200 OK\r\n".to_vec()), Part::EMPTY, false).await.unwrap();
        client.send(Text::from(vec![b'x'; 100_000]).into(), false).await.unwrap();
        client.trailers(b"grpc-status: 0\r\n").unwrap();
        news.wait(|| heard.borrow().1.is_some().then_some(())).await.unwrap();
        let Heard(length, last) = heard.take();
        (String::from_utf8(question).unwrap(), length, last.unwrap_or_default())
    }

    #[test]
    fn fields_after_a_body_wait_for_a_slow_visitor() {
        for (question, length, last) in in_both(answer_slowly) {
            assert_eq!((&*question, length, &*last), ("question", 100_000, "grpc-status=0"));
        }
    }

    #[test]
    fn who_has_sent_everything_is_not_called() {
        let (shared, mut visitor) = (Shared::new(), Visiting::new(LIMITS));
        let (first, second) = (Rc::new(Stream::default()), Rc::new(Stream::default()));
        assert_eq!([visitor.request(CALL, true), visitor.request(CALL, true)], [Some(1), Some(3)]);
        let asked = mem::take(visitor.output());
        shared.http.borrow_mut().receive(&asked, &mut Quiet(&first)).unwrap();
        // The connection is full, so both have to wait.
        shared.http.borrow_mut().output().resize(AHEAD, 0);
        assert_eq!([shared.send(1, &first, b"one", false), shared.send(3, &second, b"two", false)], [0, 0]);
        shared.http.borrow_mut().output().clear();
        // A piece of its request brings the first one back before it is called.
        assert_eq!(shared.send(1, &first, b"one", false), 3);
        shared.call();
        assert_eq!(shared.called.get(), 3);
    }
}
