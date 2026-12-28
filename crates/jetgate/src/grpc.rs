//! Connections for calls with gRPC. They speak HTTP/2, so many calls share one: each worker has one for each member of a group, and a
//! second one only when the first takes no more calls.
use crate::{
    application::{Contact, Member},
    part::{Part, Text},
    runtime::{Bell, here},
    socket::Socket,
};
use protocols::{
    Fields,
    http2::{Answers, Client, Code, Limits},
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

/// So many calls share a connection, if the application allows it.
const CALLS: u32 = 100;
/// So much of an answer waits here for its visitor.
const WINDOW: u32 = 256 << 10;
/// Nothing more is read or taken while so much waits for the application.
const MOST_WAITING: usize = 1 << 20;
/// A connection without calls is closed after so many milliseconds.
const IDLE: u64 = 60_000;
/// One that serves a single visitor is closed earlier, because they may be gone.
const IDLE_FOR_ONE: u64 = 5_000;
/// An application with open calls that is silent for so long is asked whether it is still there.
const SILENCE: u64 = 20_000;
/// If that is all it says, it is asked again after this time. Common servers end a connection that asks them more often than every five
/// minutes.
const LONG_SILENCE: u64 = 310_000;
/// So long it may take to say so.
const PATIENCE: u64 = 10_000;
const PING: [u8; 17] = *b"\0\0\x08\x06\0\0\0\0\0jetgate?";

/// How a call ended.
#[derive(Clone)]
pub enum End {
    /// The answer is complete.
    Whole,
    /// There is no connection, so the application knows nothing of the call.
    Away(Rc<io::Error>),
    /// The application has not worked on the call and never will.
    Refused,
    /// The application gave up this call.
    Reset(Code),
    /// The connection broke.
    Lost(Rc<io::Error>),
    /// It took too long.
    Late,
    /// The request is longer than it may be.
    TooLong,
}

impl End {
    pub fn why(&self) -> Rc<io::Error> {
        match self {
            Self::Away(e) | Self::Lost(e) => e.clone(),
            Self::Late => Rc::new(ErrorKind::TimedOut.into()),
            Self::Refused | Self::Whole => Rc::new(io::Error::other("it refused the call")),
            Self::TooLong => Rc::new(io::Error::other("the request is too long")),
            Self::Reset(code) => Rc::new(io::Error::other(format!("it gave up the call with {code:?}"))),
        }
    }
}

/// The start of an answer: its status, its fields, and whether that is all.
pub type Start = (u16, Fields, bool);

/// What comes after the start of an answer.
pub enum Piece {
    Body(Part),
    /// The fields at the end, such as `grpc-status`.
    After(Fields),
    End,
}

#[derive(Default)]
struct Came {
    start: Option<Start>,
    body: Vec<u8>,
    after: Option<Fields>,
    end: Option<End>,
}

/// The place of one call on its connection.
struct Line {
    stream: u32,
    bell: Bell,
    came: RefCell<Came>,
    /// It has more to send than there was room for.
    waits: Cell<bool>,
}

/// One connection to an application.
pub struct Link {
    client: RefCell<Client>,
    /// In the order of their streams.
    lines: RefCell<Vec<Rc<Line>>>,
    contact: Rc<Contact>,
    /// Calls whoever owns the socket.
    bell: Bell,
    is_up: Cell<bool>,
    is_over: Cell<bool>,
}

struct Ears<'a>(&'a [Rc<Line>]);

impl Ears<'_> {
    fn tell(&self, stream: u32, what: impl FnOnce(&mut Came)) {
        if let Ok(at) = self.0.binary_search_by_key(&stream, |line| line.stream) {
            what(&mut self.0[at].came.borrow_mut());
            self.0[at].bell.ring();
        }
    }
}

impl Answers for Ears<'_> {
    fn informational(&mut self, _: u32, _: u16, _: Fields) {}

    fn head(&mut self, stream: u32, status: u16, fields: Fields, end: bool) {
        self.tell(stream, |came| (came.start, came.end) = (Some((status, fields, end)), end.then_some(End::Whole)));
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        self.tell(stream, |came| {
            came.body.extend_from_slice(bytes);
            came.end = end.then_some(End::Whole);
        });
    }

    fn trailers(&mut self, stream: u32, fields: Fields) {
        self.tell(stream, |came| (came.after, came.end) = (Some(fields), Some(End::Whole)));
    }

    fn reset(&mut self, stream: u32, code: Code) {
        self.tell(stream, |came| came.end = Some(End::Reset(code)));
    }

    fn refused(&mut self, stream: u32) {
        self.tell(stream, |came| came.end = Some(End::Refused));
    }

    fn writable(&mut self, stream: u32) {
        self.tell(stream, |_| {});
    }
}

impl Link {
    /// Calls can start here at once. They leave as soon as there is a connection.
    fn start(member: &Rc<Member>, time: Duration, contact: Rc<Contact>) -> Rc<Self> {
        let limits =
            Limits { streams: CALLS, stream_window: WINDOW, connection_window: CALLS * WINDOW, fields: 64 << 10, extended_connect: false };
        let link = Rc::new(Self {
            client: RefCell::new(Client::new(limits)),
            lines: RefCell::default(),
            contact,
            bell: Bell::default(),
            is_up: Cell::new(false),
            is_over: Cell::new(false),
        });
        let (own, member) = (link.clone(), member.clone());
        here().spawn(async move {
            let opened = member.open(time, &own.contact).await;
            drop(member);
            let end = match opened {
                Ok((socket, came)) => {
                    own.is_up.set(true);
                    own.lines.borrow().iter().for_each(|line| line.bell.ring());
                    End::Lost(Rc::new(own.carry(&socket, came).await.err().unwrap_or_else(|| ErrorKind::ConnectionAborted.into())))
                }
                Err(e) => End::Away(Rc::new(e)),
            };
            own.is_over.set(true);
            for line in own.lines.borrow().iter() {
                line.came.borrow_mut().end.get_or_insert_with(|| end.clone());
                line.bell.ring();
            }
        });
        link
    }

    /// Everything between the application and its calls goes through here, until the connection is of no more use.
    async fn carry(&self, socket: &Socket, came: Part) -> io::Result<()> {
        let (mut heard, mut asked, mut pause) = (here().now(), None, SILENCE);
        if !came.is_empty() {
            self.hear(socket, &came)?;
        }
        poll_fn(|_| {
            // What is due shows by the clock.
            let _ = here().is_late();
            loop {
                let waiting = self.client.borrow_mut().output().len();
                if socket.poll_flush()?.is_ready() && waiting > 0 {
                    socket.send_all(self.client.borrow_mut().output())?;
                    self.lines.borrow().iter().filter(|line| line.waits.take()).for_each(|line| line.bell.ring());
                    continue;
                }
                if waiting < MOST_WAITING
                    && let Poll::Ready(part) = socket.poll_receive()?
                {
                    if part.is_empty() {
                        return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
                    }
                    let is_echo = asked.is_some() && part.len() == PING.len() && part[9..] == PING[9..];
                    pause = if is_echo { LONG_SILENCE } else { SILENCE };
                    (heard, asked) = (here().now(), None);
                    self.hear(socket, &part)?;
                    continue;
                }
                let (is_idle, is_leaving) = (self.client.borrow().is_idle(), self.client.borrow().is_leaving());
                let due = match asked {
                    _ if is_idle && is_leaving => heard,
                    _ if is_idle => heard + if self.contact.told.is_some() { IDLE_FOR_ONE } else { IDLE },
                    Some(asked) => asked + PATIENCE,
                    None => heard + pause,
                };
                let now = here().now();
                if now < due {
                    here().limit(Duration::from_millis(due - now));
                    self.bell.listen();
                    return Poll::Pending;
                }
                if is_idle {
                    return Poll::Ready(Ok(()));
                }
                if asked.is_some() {
                    return Poll::Ready(Err(ErrorKind::TimedOut.into()));
                }
                asked = Some(now);
                self.client.borrow_mut().output().extend_from_slice(&PING);
            }
        })
        .await
    }

    fn hear(&self, socket: &Socket, bytes: &[u8]) -> io::Result<()> {
        let mut client = self.client.borrow_mut();
        client.receive(bytes, &mut Ears(&self.lines.borrow())).map_err(|e| {
            // The application learns why.
            if !socket.is_sending() {
                let _ = socket.send_all(client.output());
            }
            io::Error::new(ErrorKind::InvalidData, e.reason)
        })
    }
}

/// One call. Without it the application need not go on.
pub struct Call {
    link: Rc<Link>,
    line: Rc<Line>,
}

/// Starts a call at a member of a group. `is_whole` says that the request has no body.
pub fn call(member: &Rc<Member>, time: Duration, contact: &Rc<Contact>, fields: &[(&[u8], &[u8])], is_whole: bool) -> Option<Call> {
    let mut links = member.links.borrow_mut();
    links.retain(|link| !link.is_over.get() && !link.client.borrow().is_leaving());
    let has_place = |link: &&Rc<Link>| link.contact.is_same(contact) && link.client.borrow().room() > 0;
    let found = links.iter().find(has_place).cloned();
    let link = found.unwrap_or_else(|| {
        let link = Link::start(member, time, contact.clone());
        links.push(link.clone());
        link
    });
    let stream = link.client.borrow_mut().request(fields.iter().copied(), is_whole)?;
    let line = Rc::new(Line { stream, bell: Bell::default(), came: RefCell::default(), waits: Cell::new(false) });
    link.lines.borrow_mut().push(line.clone());
    link.bell.ring();
    Some(Call { link, line })
}

impl Call {
    /// There is a connection.
    pub fn is_up(&self) -> bool {
        self.link.is_up.get()
    }

    /// Takes as much of the request's body as there is room for, at least one byte.
    pub async fn send(&self, bytes: &[u8]) -> usize {
        poll_fn(|_| {
            let mut client = self.link.client.borrow_mut();
            let taken = if client.output().len() < MOST_WAITING { client.send(self.line.stream, bytes, false) } else { 0 };
            if taken > 0 {
                self.link.bell.ring();
                return Poll::Ready(taken);
            }
            self.line.waits.set(true);
            self.line.bell.listen();
            Poll::Pending
        })
        .await
    }

    /// Ends the request, with the fields that come after its body.
    pub fn finish(&self, after: Option<&Fields>) {
        let mut client = self.link.client.borrow_mut();
        match after.filter(|fields| !fields.is_empty()) {
            Some(fields) => client.trailers(self.line.stream, fields.iter()),
            None => drop(client.send(self.line.stream, b"", true)),
        }
        self.link.bell.ring();
    }

    pub async fn start(&self) -> Result<Start, End> {
        self.wait(|came| came.start.take().map(Ok).or_else(|| came.end.clone().map(Err))).await
    }

    pub async fn next(&self) -> Result<Piece, End> {
        self.wait(|came| {
            if !came.body.is_empty() {
                return Some(Ok(Piece::Body(Text::from(mem::take(&mut came.body)).into())));
            }
            Some(match came.end.clone()? {
                End::Whole => Ok(came.after.take().map_or(Piece::End, Piece::After)),
                end => Err(end),
            })
        })
        .await
    }

    /// The visitor has taken so much of the answer.
    pub fn consumed(&self, bytes: usize) {
        self.link.client.borrow_mut().consumed(self.line.stream, bytes);
        self.link.bell.ring();
    }

    async fn wait<T>(&self, mut look: impl FnMut(&mut Came) -> Option<T>) -> T {
        poll_fn(|_| match look(&mut self.line.came.borrow_mut()) {
            Some(found) => Poll::Ready(found),
            None => {
                self.line.bell.listen();
                Poll::Pending
            }
        })
        .await
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        // Nothing happens to a call that is complete.
        self.link.client.borrow_mut().reset(self.line.stream, Code::Cancel);
        self.link.lines.borrow_mut().retain(|line| line.stream != self.line.stream);
        self.link.bell.ring();
    }
}
