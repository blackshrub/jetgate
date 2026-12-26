//! Connections, to clients and to applications.
use crate::{
    buffers::Kind,
    net::{self, Address, Pipe},
    part::Part,
    runtime::{Ask, Asked, Keep, give_way, here, received},
};
use io_uring::cqueue;
use std::{
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    io::{self, ErrorKind},
    os::fd::{AsRawFd, IntoRawFd, RawFd},
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

/// How much of a body moves before the others get their turn.
const TURN: usize = 1024 * 1024;
/// How many pipes are kept for later.
const KEPT: usize = 64;

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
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
    /// More has come than was received so far.
    more: Cell<bool>,
    ended: Cell<bool>,
}

impl Socket {
    /// A connection from a client, which this takes over.
    pub fn accepted(descriptor: RawFd) -> Self {
        Self::new(descriptor, true)
    }

    fn new(descriptor: RawFd, always: bool) -> Self {
        Self {
            descriptor,
            receiving: RefCell::default(),
            sending: RefCell::default(),
            kind: Cell::new(Kind::Short),
            always,
            more: Cell::new(false),
            ended: Cell::new(false),
        }
    }

    pub async fn connect(address: &Address) -> io::Result<Self> {
        let socket = Self::new(net::socket(address)?.into_raw_fd(), false);
        let copy = address.copy();
        let ask = Ask::Connect { socket: socket.descriptor, address: (&raw const *copy).cast(), length: address.raw().1 };
        here().ask(ask, Keep::Address(copy)).once().await?;
        Ok(socket)
    }

    /// Lets the kernel receive before anybody waits for it. Nothing can be there yet.
    pub fn receive_later(&self) {
        let mut receiving = self.receiving.borrow_mut();
        if receiving.is_none() {
            *receiving = Some(self.ask_to_receive(true));
        }
    }

    fn ask_to_receive(&self, later: bool) -> Asked {
        here().ask(Ask::Receive { from: self.descriptor, kind: self.kind.get(), always: self.always, later }, Keep::Nothing)
    }

    /// The next bytes that come in, or none at the end.
    pub fn poll_receive(&self) -> Poll<io::Result<Part>> {
        let mut receiving = self.receiving.borrow_mut();
        while !self.ended.get() {
            let asked = receiving.get_or_insert_with(|| self.ask_to_receive(false));
            let Some((result, flags)) = asked.next() else {
                return if here().is_late() { Poll::Ready(Err(ErrorKind::TimedOut.into())) } else { Poll::Pending };
            };
            if asked.is_over() {
                *receiving = None;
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

    /// Whether something has come that nobody asked for, or the other side has closed.
    pub fn is_disturbed(&self) -> bool {
        self.ended.get() || self.receiving.borrow().as_ref().is_some_and(Asked::has_result)
    }

    /// Has a task called when something comes.
    pub fn call(&self, task: u32) {
        self.receiving.borrow().iter().for_each(|asked| asked.call(task));
    }

    /// Waits until what was sent before has left, then starts to send this. `more` says that something follows at once.
    pub async fn send(&self, part: Part, more: bool) -> io::Result<()> {
        self.flush().await?;
        self.start_to_send(part, more);
        Ok(())
    }

    /// Starts to send, when nothing else is being sent.
    pub fn start_to_send(&self, part: Part, more: bool) {
        let length = part.len();
        if length > 0 {
            let ask = Ask::Send { to: self.descriptor, bytes: part.as_ptr(), length, more };
            *self.sending.borrow_mut() = Some((here().ask(ask, Keep::Part(part)), length));
        }
    }

    /// Waits until everything has left. An error says that it could not, or not completely.
    pub async fn flush(&self) -> io::Result<()> {
        poll_fn(|_| {
            let mut sending = self.sending.borrow_mut();
            let Some((asked, length)) = &*sending else { return Poll::Ready(Ok(())) };
            let Some((result, _)) = asked.next() else {
                return if here().is_late() { Poll::Ready(Err(ErrorKind::TimedOut.into())) } else { Poll::Pending };
            };
            let whole = result == *length as i32;
            *sending = None;
            Poll::Ready(if whole { Ok(()) } else { Err(ErrorKind::BrokenPipe.into()) })
        })
        .await
    }

    /// What was sent last, once the kernel is done with it.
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

    /// Tells the other side that nothing more comes.
    pub fn end(&self) {
        net::shut(self.descriptor, false);
    }

    /// Whether nothing waits to be received.
    pub fn is_empty(&self) -> bool {
        !net::more_has_come(self.descriptor)
    }

    /// Sends what goes out at once, when nothing else is being sent, and the rest later. More follows at once.
    pub fn send_now(&self, mut part: Part) {
        part.skip(net::send_start(self.descriptor, &part).unwrap_or(0));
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

/// Where a long body comes from.
pub enum Source<'a> {
    Socket(&'a Socket),
    /// An open file, and the place where it goes on.
    File(RawFd, u64),
}

/// Moves this much to a connection, or all there is, without taking it out of the kernel. `each` is called whenever something has
/// moved.
pub async fn pump(mut from: Source<'_>, to: &Socket, left: &mut Option<u64>, each: impl Fn()) -> io::Result<()> {
    to.flush().await?;
    let pipe = PIPES.with_borrow_mut(Vec::pop).map_or_else(Pipe::new, Ok)?;
    let (mut inside, mut moved, mut corked) = (0, 0, false);
    while inside > 0 || *left != Some(0) {
        if inside == 0 {
            let most = left.map_or(TURN, |left| left.min(TURN as u64) as usize);
            let filled = match &from {
                Source::Socket(socket) => pipe.fill(socket.descriptor, None, most),
                Source::File(file, at) => pipe.fill(*file, Some(*at as i64), most),
            };
            match filled {
                Ok(0) if left.is_none() => break,
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(came) => {
                    inside = came;
                    if let Source::File(_, at) = &mut from {
                        *at += came as u64;
                    }
                    *left = left.map(|left| left - came as u64);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if corked {
                        net::uncork(to.descriptor);
                    }
                    match &from {
                        Source::Socket(socket) => socket.ready(libc::POLLIN | libc::POLLRDHUP).await?,
                        Source::File(..) => return Err(e),
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        corked = left.is_some_and(|left| left > 0);
        match pipe.drain(to.descriptor, inside, corked) {
            Ok(0) => return Err(ErrorKind::BrokenPipe.into()),
            Ok(went) => (inside, moved) = (inside - went, moved + went),
            Err(e) if e.kind() == ErrorKind::WouldBlock => to.ready(libc::POLLOUT).await?,
            Err(e) => return Err(e),
        }
        each();
        if moved >= TURN {
            moved = 0;
            give_way().await;
        }
    }
    // Nothing is left in it that could come out in another body.
    PIPES.with_borrow_mut(|pipes| {
        if pipes.len() < KEPT {
            pipes.push(pipe);
        }
    });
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

/// Passes on what comes in at one connection until its other side is done. Both directions count as life.
async fn pass_on(from: &Socket, to: &Socket, silence: Duration) -> io::Result<()> {
    loop {
        let part = from.receive().await?;
        here().limit(silence);
        if part.is_empty() {
            to.flush().await?;
            to.end();
            return Ok(());
        }
        to.send(part, false).await?;
    }
}

/// Connects two connections with each other until both sides are done, or nothing has come for this long.
pub async fn pump_both(a: &Socket, b: &Socket, silence: Duration) -> io::Result<()> {
    here().limit(silence);
    let (mut there, mut back) = (pin!(pass_on(a, b, silence)), pin!(pass_on(b, a, silence)));
    let (mut there_done, mut back_done) = (false, false);
    poll_fn(|context| {
        if !there_done && let Poll::Ready(result) = there.as_mut().poll(context) {
            result?;
            there_done = true;
        }
        if !back_done && let Poll::Ready(result) = back.as_mut().poll(context) {
            result?;
            back_done = true;
        }
        if there_done && back_done { Poll::Ready(Ok(())) } else { Poll::Pending }
    })
    .await
}
