//! Connections, to clients and to applications.
use crate::{
    buffers::Kind,
    net::{self, Address, Pipe},
    part::{Part, Text},
    runtime::{Ask, Asked, Keep, give_way, here, received},
};
use io_uring::cqueue;
use std::{
    cell::{Cell, RefCell},
    error::Error,
    fmt,
    fs::File,
    future::{Future, poll_fn},
    io::{self, ErrorKind},
    mem,
    net::IpAddr,
    ops::Range,
    os::fd::{AsRawFd, IntoRawFd, RawFd},
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
    time::Duration,
};

/// How much of a body moves before the others get their turn.
const TURN: usize = 1024 * 1024;
/// How many pipes are kept for later.
const KEPT: usize = 64;
/// With at least this much still to come, larger buffers are worth asking the kernel once more.
pub const MUCH: u64 = 8 * 1024;
/// So long an application waits for a visitor, all in all. If that is most of the time that an answer takes, somebody else waits.
const SLOW: u64 = 250;
/// A body up to this size is copied behind its head and leaves with it.
const SMALL: usize = 16 * 1024;
/// This much of a file is read at once when it has to be encrypted: a few records.
pub const PIECE: u64 = 64 * 1024;

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
    /// Where the text lies in what was received last.
    static PLACES: RefCell<Vec<Range<usize>>> = const { RefCell::new(Vec::new()) };
}

/// The encryption of a connection.
struct Secure {
    connection: tls::Connection,
    /// The start of a record that has not come completely.
    pending: Vec<u8>,
    /// Records that have to leave before all others.
    waiting: Vec<u8>,
    /// The other side does not go on without them.
    is_urgent: bool,
}

impl Secure {
    /// Decrypts what has come. The text stays where it is, as far as possible. Also returns whether it was the last.
    fn open(&mut self, mut part: Part) -> io::Result<(Part, bool)> {
        let mut joined = mem::take(&mut self.pending);
        let is_joined = !joined.is_empty();
        if is_joined {
            joined.extend_from_slice(&part);
            part = Part::EMPTY;
        }
        PLACES.with_borrow_mut(|places| {
            let bytes = if is_joined { &mut joined[..] } else { part.bytes_mut().unwrap_or_default() };
            let result = self.connection.receive(bytes, places, &mut self.waiting);
            let received = result.map_err(|e| {
                self.is_urgent = true;
                io::Error::new(ErrorKind::InvalidData, e)
            })?;
            // The first ticket can leave with the first answer. All else is waited for.
            self.is_urgent |= !(received.ready && self.connection.version_name() == "TLSv1.3");
            let Some(first) = places.first().cloned() else {
                if received.used == 0 && is_joined {
                    self.pending = joined;
                } else {
                    self.pending.extend_from_slice(&bytes[received.used..]);
                }
                return Ok((Part::EMPTY, received.closed));
            };
            let mut end = first.end;
            for place in &places[1..] {
                bytes.copy_within(place.clone(), end);
                end += place.len();
            }
            self.pending.extend_from_slice(&bytes[received.used..]);
            if is_joined {
                part = Text::from(joined).into();
            }
            part.shorten(end);
            part.skip(first.start);
            Ok((part, received.closed))
        })
    }

    /// Encrypts these, behind what waits.
    fn seal(&mut self, parts: &[&[u8]]) -> io::Result<Part> {
        let mut text = Text::new();
        text.append(&mut self.waiting);
        self.connection.send(parts, &mut text).map_err(|e| io::Error::new(ErrorKind::BrokenPipe, e))?;
        Ok(text.into())
    }
}

pub struct Socket {
    descriptor: RawFd,
    receiving: RefCell<Option<Asked>>,
    /// The last thing that was sent may still be on its way.
    sending: RefCell<Option<(Asked, usize)>>,
    /// The buffer for what comes in next.
    pub kind: Cell<Kind>,
    /// The kernel receives without being asked each time.
    always: bool,
    /// Slow connections have all buffers. The kernel only says when something has come, and memory is found for it then.
    is_alone: Cell<bool>,
    /// More has come than was received so far.
    more: Cell<bool>,
    ended: Cell<bool>,
    /// Leads to an application over TCP. Of a visitor this is not noted.
    over_tcp: bool,
    secure: Option<Box<RefCell<Secure>>>,
}

impl Socket {
    /// A connection from a client, which this takes over.
    pub fn accepted(descriptor: RawFd) -> Self {
        Self::new(descriptor, true)
    }

    /// Two ends of a connection that never leaves this process.
    pub fn pair() -> io::Result<(Self, Self)> {
        let (one, other) = std::os::unix::net::UnixStream::pair()?;
        one.set_nonblocking(true)?;
        other.set_nonblocking(true)?;
        Ok((Self::new(one.into_raw_fd(), false), Self::new(other.into_raw_fd(), false)))
    }

    fn new(descriptor: RawFd, always: bool) -> Self {
        Self {
            descriptor,
            receiving: RefCell::default(),
            sending: RefCell::default(),
            kind: Cell::new(Kind::Short),
            always,
            is_alone: Cell::new(false),
            more: Cell::new(false),
            ended: Cell::new(false),
            over_tcp: false,
            secure: None,
        }
    }

    /// Goes through the handshake of TLS, whose first bytes have come already. Returns what has come with its end.
    pub async fn encrypt(&mut self, connection: tls::Connection, mut came: Part) -> io::Result<Part> {
        let secure = Secure { connection, pending: Vec::new(), waiting: Vec::new(), is_urgent: false };
        self.secure = Some(Box::new(RefCell::new(secure)));
        loop {
            let (part, is_last) = self.open(came)?;
            if self.with_tls(tls::Connection::ready) == Some(true) {
                // All that the other side has to say may come in one piece with the end of the handshake.
                self.ended.set(is_last);
                // The last word of a client leaves with its first request.
                if part.is_empty() && self.with_tls(tls::Connection::is_client) == Some(false) {
                    self.say_tickets();
                }
                return Ok(part);
            }
            if is_last {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            came = poll_fn(|_| {
                self.say_waiting();
                self.poll_bytes()
            })
            .await?;
            if came.is_empty() {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Decrypts what has come, and answers what TLS itself has asked.
    fn open(&self, part: Part) -> io::Result<(Part, bool)> {
        let Some(secure) = &self.secure else { return Ok((part, false)) };
        let opened = secure.borrow_mut().open(part);
        self.say_waiting();
        opened
    }

    pub fn is_secure(&self) -> bool {
        self.secure.is_some()
    }

    /// Looks at the encryption, if there is any.
    pub fn with_tls<T>(&self, look: impl FnOnce(&tls::Connection) -> T) -> Option<T> {
        self.secure.as_ref().map(|secure| look(&secure.borrow().connection))
    }

    /// Sends what the other side waits for, once nothing else is on its way.
    fn say_waiting(&self) {
        let Some(mut secure) = self.secure.as_ref().map(|secure| secure.borrow_mut()) else { return };
        if !secure.is_urgent || secure.waiting.is_empty() {
            return;
        }
        if self.sending.borrow().as_ref().is_some_and(|(asked, _)| asked.next().is_none()) {
            return;
        }
        secure.is_urgent = false;
        self.start(Text::from(mem::take(&mut secure.waiting)).into(), false);
    }

    /// Sends the tickets now instead of with the first answer, unless the request is here already. A visitor who sends small pieces
    /// only once the last one has arrived would wait for a sign of it, and the kernel gives one by itself only after 40 ms.
    fn say_tickets(&self) {
        if net::more_has_come(self.descriptor) {
            return;
        }
        if let Some(secure) = &self.secure {
            secure.borrow_mut().is_urgent = true;
        }
        self.say_waiting();
    }

    /// Connects to an address, from this one of the machine if it is given.
    pub async fn connect(address: &Address, from: Option<IpAddr>) -> io::Result<Self> {
        let mut socket = Self::new(net::socket(address)?.into_raw_fd(), false);
        socket.over_tcp = address.family() != libc::AF_UNIX;
        if let Some(from) = from.filter(|_| socket.over_tcp) {
            net::come_from(&socket.descriptor, from, address)?;
        }
        let copy = address.copy();
        let ask = Ask::Connect { socket: socket.descriptor, address: (&raw const *copy).cast(), length: address.raw().1 };
        here().ask(ask, Keep::Address(copy)).once().await?;
        Ok(socket)
    }

    /// Confirms at once what has come of an answer that is not complete. An application that writes in small pieces holds back the next
    /// one until then (Nagle's algorithm), and the kernel would wait 40 ms for something to send along.
    pub fn confirm(&self) {
        if self.over_tcp {
            net::confirm(self.descriptor);
        }
    }

    /// Much is about to come in, so the next buffers are larger. What is here already can still be taken.
    pub fn expect_much(&self) {
        if self.kind.replace(Kind::Long) != Kind::Long {
            self.receiving.borrow().iter().for_each(Asked::stop);
        }
    }

    /// Lets the kernel receive before anybody waits for it. Nothing can be there yet, and what was sent is not wanted any more.
    pub fn receive_later(&self) {
        self.sending.take();
        let mut receiving = self.receiving.borrow_mut();
        if receiving.is_none() {
            *receiving = Some(self.ask_to_receive(true));
        }
    }

    fn ask_to_receive(&self, later: bool) -> Asked {
        if here().has_no_buffers() {
            self.is_alone.set(true);
            return here().ask(Ask::Ready { descriptor: self.descriptor, events: libc::POLLIN }, Keep::Nothing);
        }
        here().ask(Ask::Receive { from: self.descriptor, kind: self.kind.get(), always: self.always, later }, Keep::Nothing)
    }

    /// The next bytes that come in, or none at the end.
    pub fn poll_receive(&self) -> Poll<io::Result<Part>> {
        if self.secure.is_none() {
            return self.poll_bytes();
        }
        loop {
            self.say_waiting();
            let part = match self.poll_bytes() {
                Poll::Ready(Ok(part)) if !part.is_empty() => part,
                other => return other,
            };
            let opened = self.open(part);
            self.ended.set(!matches!(opened, Ok((_, false))));
            match opened {
                Ok((part, _)) if part.is_empty() => {}
                opened => return Poll::Ready(opened.map(|(part, _)| part)),
            }
        }
    }

    /// The next bytes as they come in.
    fn poll_bytes(&self) -> Poll<io::Result<Part>> {
        let mut receiving = self.receiving.borrow_mut();
        while !self.ended.get() {
            let asked = receiving.get_or_insert_with(|| self.ask_to_receive(false));
            let Some((result, flags)) = asked.next() else {
                return if here().is_late() { Poll::Ready(Err(ErrorKind::TimedOut.into())) } else { Poll::Pending };
            };
            if asked.is_over() {
                *receiving = None;
            }
            if self.is_alone.take() && result >= 0 {
                let (mut text, room) = (Text::new(), self.kind.get().size());
                match net::receive(self.descriptor, &mut text, room) {
                    Ok(0) => self.ended.set(true),
                    Ok(count) => {
                        self.more.set(count == room);
                        return Poll::Ready(Ok(text.into()));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                continue;
            }
            self.more.set(cqueue::sock_nonempty(flags));
            let part = received(result, flags);
            match -result {
                0 => self.ended.set(true),
                ..0 => return Poll::Ready(Ok(part)),
                libc::ENOBUFS => {
                    here().starve(self.kind.get());
                    return Poll::Pending;
                }
                // It had to stop because nobody took what came.
                libc::ECANCELED => {}
                error => return Poll::Ready(Err(io::Error::from_raw_os_error(error))),
            }
        }
        Poll::Ready(Ok(Part::EMPTY))
    }

    pub async fn receive(&self) -> io::Result<Part> {
        poll_fn(|_| self.poll_receive()).await
    }

    /// Whether a part of an encrypted record waits for its rest.
    pub fn is_cut(&self) -> bool {
        self.secure.as_ref().is_some_and(|secure| !secure.borrow().pending.is_empty())
    }

    /// Whether something has come that nobody asked for, or the other side has closed.
    pub fn is_disturbed(&self) -> bool {
        self.ended.get() || self.receiving.borrow().as_ref().is_some_and(Asked::has_result)
    }

    /// Whether nothing more will come. Otherwise the current task is called when something does.
    pub fn has_ended(&self) -> bool {
        self.ended.get() || self.receiving.borrow().as_ref().is_some_and(Asked::has_ended)
    }

    /// Whether the other side has refused what was sent last.
    pub fn is_broken(&self) -> bool {
        net::is_broken(self.descriptor)
    }

    /// Has a task called when something comes.
    pub fn call(&self, task: u32) {
        self.receiving.borrow().iter().for_each(|asked| asked.call(task));
    }

    /// Waits until what was sent before has left, then starts to send this. `more` says that something follows at once.
    pub async fn send(&self, part: Part, more: bool) -> io::Result<()> {
        self.flush().await?;
        if let Some(secure) = &self.secure {
            if !part.is_empty() {
                let sealed = secure.borrow_mut().seal(&[&part])?;
                self.start(sealed, more);
            }
        } else {
            self.start(part, more);
        }
        Ok(())
    }

    /// Sends the head of an answer and the start of its body, in as few packets as possible.
    pub async fn send_both(&self, mut head: Text, mut part: Part, more: bool) -> io::Result<()> {
        self.flush().await?;
        if let Some(secure) = &self.secure {
            let sealed = secure.borrow_mut().seal(&[&head, &part])?;
            self.start(sealed, more);
        } else if part.has_room(head.len()) {
            part.prepend(&head);
            self.start(part, more);
        } else if part.len() <= SMALL {
            head.extend_from_slice(&part);
            self.start(head.into(), more);
        } else {
            self.start(head.into(), true);
            self.flush().await?;
            self.start(part, more);
        }
        Ok(())
    }

    /// Starts to send this, when nothing else is being sent.
    pub fn start_to_send(&self, part: Part, more: bool) {
        let Some(secure) = &self.secure else { return self.start(part, more) };
        let sealed = secure.borrow_mut().seal(&[&part]);
        match sealed {
            Ok(sealed) => self.start(sealed, more),
            // Whoever waits for an answer learns that none will come.
            Err(_) => net::shut(self.descriptor, true),
        }
    }

    /// Has the kernel send this.
    fn start(&self, part: Part, more: bool) {
        let length = part.len();
        if length > 0 {
            let ask = Ask::Send { to: self.descriptor, bytes: part.as_ptr(), length, more };
            // Only requests to applications may have to go again.
            let keep = if self.always || part.is_lent() { Keep::Part(part) } else { Keep::Request(part) };
            *self.sending.borrow_mut() = Some((here().ask(ask, keep), length));
        }
    }

    /// Starts to send all of these bytes, when nothing else is being sent.
    pub fn send_all(&self, bytes: &mut Vec<u8>) -> io::Result<()> {
        let part = if let Some(secure) = &self.secure {
            let sealed = secure.borrow_mut().seal(&[bytes])?;
            bytes.clear();
            sealed
        } else {
            Text::from(mem::take(bytes)).into()
        };
        self.start(part, false);
        Ok(())
    }

    /// Whatever this task waits for fails when this client takes nothing for so long, or less long if others need the memory.
    pub fn limit_client(&self, time: Duration) {
        here().limit_client(time, Some(self.descriptor), false);
    }

    /// Waits until everything has left. An error says that it could not, or not completely.
    pub async fn flush(&self) -> io::Result<()> {
        poll_fn(|_| self.poll_flush()).await
    }

    pub fn poll_flush(&self) -> Poll<io::Result<()>> {
        let mut sending = self.sending.borrow_mut();
        let Some((asked, length)) = &*sending else { return Poll::Ready(Ok(())) };
        let Some((result, _)) = asked.next() else {
            if !here().is_late() {
                return Poll::Pending;
            }
            // Otherwise the kernel would keep for minutes what the other side has not taken in all this time.
            net::reset(self.descriptor);
            return Poll::Ready(Err(ErrorKind::TimedOut.into()));
        };
        let whole = result == *length as i32;
        *sending = None;
        Poll::Ready(if whole { Ok(()) } else { Err(ErrorKind::BrokenPipe.into()) })
    }

    /// The request that was sent last, once the kernel is done with it.
    pub async fn take_back(&self) -> Part {
        let Some((asked, _)) = self.sending.take() else { return Part::EMPTY };
        let _ = poll_fn(|_| if asked.next().is_some() { Poll::Ready(()) } else { Poll::Pending }).await;
        asked.take_back()
    }

    /// Whether something is still being sent, as far as is known.
    pub fn is_sending(&self) -> bool {
        self.sending.borrow().as_ref().is_some_and(|(asked, _)| !asked.has_result())
    }

    async fn ready(&self, events: i16) -> io::Result<()> {
        here().ask(Ask::Ready { descriptor: self.descriptor, events }, Keep::Nothing).once().await.map(|_| ())
    }

    /// Waits until the other side takes more. If it does not, the kernel will not keep what waits for it either.
    async fn has_room(&self) -> io::Result<()> {
        let result = self.ready(libc::POLLOUT).await;
        if result.is_err() {
            net::reset(self.descriptor);
        }
        result
    }

    /// Waits until everything has left, and says that nothing follows if that has to be said.
    pub async fn finish(&self) -> io::Result<()> {
        self.flush().await?;
        if let Some(secure) = &self.secure {
            let mut text = Text::new();
            {
                let mut secure = secure.borrow_mut();
                text.append(&mut secure.waiting);
                secure.connection.close(&mut text);
            }
            self.start(text.into(), false);
            self.flush().await?;
        }
        Ok(())
    }

    /// Closes the way out.
    pub fn end(&self) {
        net::shut(self.descriptor, false);
    }

    /// Whether nothing waits to be received.
    pub fn is_empty(&self) -> bool {
        !net::more_has_come(self.descriptor)
    }

    /// Sends what goes out at once, when nothing else is being sent, and the rest later. More follows at once.
    pub fn send_now(&self, mut part: Part) {
        if self.secure.is_none() {
            part.skip(net::send_start(self.descriptor, &part).unwrap_or(0));
        }
        self.start_to_send(part, true);
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.descriptor
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // What the kernel works on keeps the connection open.
        self.receiving.take();
        self.sending.take();
        here().close(self.descriptor);
    }
}

/// Reads a part of a file into memory, as much of it as is sent at once.
pub async fn read(file: &Arc<File>, range: Range<u64>) -> io::Result<Part> {
    let length = (range.end - range.start).min(PIECE) as usize;
    let mut text = Text::new();
    text.reserve(length);
    let ask = Ask::Read { file: file.as_raw_fd(), at: range.start, room: text.as_mut_ptr(), length };
    let asked = here().ask(ask, Keep::Room(text, file.clone()));
    let (result, _) = poll_fn(|_| asked.next().map_or(Poll::Pending, Poll::Ready)).await;
    match result {
        0 => Err(ErrorKind::UnexpectedEof.into()),
        1.. => Ok(asked.take_text(result as usize).into()),
        error => Err(io::Error::from_raw_os_error(-error)),
    }
}

/// An error on the side that something comes from.
#[derive(Debug)]
struct OfSource(io::Error);

impl fmt::Display for OfSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for OfSource {}

fn of_source(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), OfSource(error))
}

/// Whether `pump` has failed because of where it takes from. Otherwise it was the side that gets it.
pub fn is_of_source(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|error| error.is::<OfSource>())
}

/// Notices that an application waits for its visitor most of the time.
pub struct Patience {
    since: u64,
    waited: u64,
    /// So much could wait somewhere else. With more than that left, the application has to wait in any case.
    most: u64,
}

impl Patience {
    pub fn new(most: u64) -> Self {
        Self { since: here().now(), waited: 0, most }
    }

    /// Waits for something that the visitor has to do first, while the application still has this much to send. Returns nothing when it has
    /// waited long enough.
    pub async fn wait<T>(&mut self, mut what: Pin<&mut impl Future<Output = T>>, left: u64) -> Option<T> {
        let mut start = None;
        poll_fn(|context| {
            let done = what.as_mut().poll(context);
            let now = here().now();
            let waited = self.waited + now - *start.get_or_insert(now);
            if let Poll::Ready(result) = done {
                self.waited = waited;
                return Poll::Ready(Some(result));
            }
            if left <= self.most {
                if waited >= SLOW && waited * 4 >= (now - self.since) * 3 {
                    return Poll::Ready(None);
                }
                here().remind(Duration::from_millis(SLOW));
            }
            Poll::Pending
        })
        .await
    }
}

/// Waits for the side that gets something, but not for ever if somebody else waits too.
async fn wait_for(to: impl Future<Output = io::Result<()>>, patience: &mut Option<&mut Patience>, left: u64) -> io::Result<bool> {
    match patience {
        Some(patience) => patience.wait(pin!(to), left).await.map_or(Ok(false), |done| done.map(|()| true)),
        None => to.await.map(|()| true),
    }
}

/// Moves this much to a connection without taking it out of the kernel. Each side may be silent for so long. If somebody else loses
/// patience, this returns what was on its way.
pub async fn pump(
    from: &Socket,
    to: &Socket,
    left: &mut u64,
    times: (Duration, Duration),
    mut patience: Option<&mut Patience>,
) -> io::Result<Option<Text>> {
    to.limit_client(times.1);
    if !wait_for(to.flush(), &mut patience, *left).await? {
        return Ok(Some(Text::new()));
    }
    let pipe = PIPES.with_borrow_mut(Vec::pop).map_or_else(Pipe::new, Ok)?;
    let (mut inside, mut moved, mut corked) = (0, 0, false);
    let mut rest = None;
    while inside > 0 || *left > 0 {
        if inside == 0 {
            let most = (*left).min(TURN as u64) as usize;
            match pipe.fill(from.descriptor, most) {
                Ok(0) => return Err(of_source(ErrorKind::UnexpectedEof.into())),
                Ok(came) => {
                    inside = came;
                    *left -= came as u64;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if corked {
                        net::uncork(to.descriptor);
                    }
                    here().limit(times.0);
                    from.ready(libc::POLLIN | libc::POLLRDHUP).await.map_err(of_source)?;
                    continue;
                }
                Err(e) => return Err(of_source(e)),
            }
        }
        corked = *left > 0;
        match pipe.drain(to.descriptor, inside, corked) {
            Ok(0) => return Err(ErrorKind::BrokenPipe.into()),
            Ok(went) => (inside, moved) = (inside - went, moved + went),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                to.limit_client(times.1);
                if !wait_for(to.has_room(), &mut patience, *left + inside as u64).await? {
                    let mut text = Text::new();
                    pipe.take(inside, &mut text)?;
                    (rest, inside) = (Some(text), 0);
                    break;
                }
            }
            Err(e) => return Err(e),
        }
        if moved >= TURN {
            moved = 0;
            give_way().await;
        }
    }
    here().note_sent(to.descriptor);
    // Nothing is left in it that could come out in another body.
    debug_assert_eq!(inside, 0);
    PIPES.with_borrow_mut(|pipes| {
        if pipes.len() < KEPT {
            pipes.push(pipe);
        }
    });
    Ok(rest)
}

/// Sends a part of a file, once everything before it has left. The client may be silent for so long.
pub async fn send_file(file: &File, range: Range<u64>, to: &Socket, silence: Duration) -> io::Result<()> {
    to.limit_client(silence);
    to.flush().await?;
    let (mut at, mut moved) = (range.start, 0);
    while at < range.end {
        match net::send_file(to.descriptor, file.as_raw_fd(), at, (range.end - at).min(TURN as u64) as usize) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(went) => (at, moved) = (at + went as u64, moved + went),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                to.limit_client(silence);
                to.has_room().await?;
            }
            Err(e) => return Err(e),
        }
        if moved >= TURN {
            moved = 0;
            give_way().await;
        }
    }
    here().note_sent(to.descriptor);
    Ok(())
}

pub enum Either<A, B> {
    First(A),
    Second(B),
}

/// Waits for whichever comes first. Neither may lose anything when it is given up.
pub async fn first_of<A, B>(mut a: Pin<&mut impl Future<Output = A>>, mut b: Pin<&mut impl Future<Output = B>>) -> Either<A, B> {
    poll_fn(|context| {
        if let Poll::Ready(result) = a.as_mut().poll(context) {
            return Poll::Ready(Either::First(result));
        }
        b.as_mut().poll(context).map(Either::Second)
    })
    .await
}

/// One end of a tunnel.
pub trait End {
    /// What comes in next, or nothing once the other side is done.
    async fn next(&self) -> io::Result<Part>;
    async fn pass(&self, part: Part) -> io::Result<()>;
    /// Nothing follows. Returns whether something may still come from there.
    async fn close(&self) -> io::Result<bool>;
    /// From now on it has only so much time to take a part.
    fn hurry(&self, _time: Duration) {}
}

impl End for Socket {
    async fn next(&self) -> io::Result<Part> {
        self.receive().await
    }

    async fn pass(&self, part: Part) -> io::Result<()> {
        self.send(part, false).await
    }

    async fn close(&self) -> io::Result<bool> {
        self.finish().await?;
        self.end();
        Ok(true)
    }
}

/// Passes on what comes in at one end until its other side is done. Both directions count as life. Returns whether the other direction
/// may go on after that.
async fn pass_on(from: &impl End, to: &impl End, silence: &Cell<Duration>, after: Duration, is_passing: &Cell<bool>) -> io::Result<bool> {
    loop {
        let part = from.next().await?;
        if part.is_empty() {
            // The other side may finish what it has to say. One that does not answer any more, like a phone that sleeps, would hold the
            // connection for as long as two sides that are well may be silent.
            silence.set(after);
            from.hurry(after);
            to.hurry(after);
            here().limit(after);
            return to.close().await;
        }
        here().limit(silence.get());
        is_passing.set(true);
        to.pass(part).await?;
        is_passing.set(false);
    }
}

/// Connects two ends with each other until both sides are done, or nothing has come for the first of these times. Once one side is done,
/// the second one counts.
pub async fn pump_both(a: &impl End, b: &impl End, times: (Duration, Duration)) -> io::Result<()> {
    here().limit(times.0);
    let silence = Cell::new(times.0);
    let (to_b, to_a) = (Cell::new(false), Cell::new(false));
    let mut there = pin!(pass_on(a, b, &silence, times.1, &to_b));
    let mut back = pin!(pass_on(b, a, &silence, times.1, &to_a));
    // Whether a direction is done, and whether nothing more can come in it. What is on its way then still arrives.
    let (mut there_done, mut back_done) = (false, false);
    let (mut there_dry, mut back_dry) = (false, false);
    poll_fn(|context| {
        if !there_done && let Poll::Ready(result) = there.as_mut().poll(context) {
            (there_done, back_dry) = (true, !result?);
        }
        if !back_done && let Poll::Ready(result) = back.as_mut().poll(context) {
            (back_done, there_dry) = (true, !result?);
        }
        let is_over = there_done || there_dry && !to_b.get();
        if is_over && (back_done || back_dry && !to_a.get()) { Poll::Ready(Ok(())) } else { Poll::Pending }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{sleep, tests::in_both};

    /// Otherwise its number could belong to a new connection before the kernel looks at it, and what came there would be lost.
    #[test]
    fn a_file_stays_open_until_the_kernel_has_read_it() {
        let both = in_both(|| async {
            let file = Arc::new(File::open("/proc/self/exe").unwrap());
            let left = Arc::downgrade(&file);
            let mut reading = Box::pin(read(&file, 0..4));
            assert!(poll_fn(|context| Poll::Ready(reading.as_mut().poll(context).is_pending())).await);
            drop(reading);
            drop(file);
            let is_kept = left.strong_count() == 1;
            sleep(Duration::from_millis(200)).await;
            (is_kept, left.strong_count())
        });
        assert_eq!(both, [(true, 0), (true, 0)]);
    }
}
