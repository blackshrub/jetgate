//! Clients that speak HTTP/3. All those of a worker come in through one socket, which four tasks look after: one takes the
//! datagrams, one reads them, one goes on with the handshakes, and one sends what the answers and the protocol have made of them.
use crate::{
    buffers::Kind,
    datagram::{self, Message},
    doors::Ways,
    faults, http,
    runtime::{Ask, Asked, Bell, Keep, Turn, give_way, here, received, sleep},
    say,
    server::{self, Guest},
    streams::{self, Carrier, Incoming},
};
use config::model::{REQUEST_HEAD, Times};
use io_uring::types::Timespec;
use protocols::{
    Fields,
    bytes::BytesMut,
    http3::{Arrival, Body, Endpoint, Handler, Home, Limits, Map, Stream, home, is_handshake},
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::poll_fn,
    mem,
    net::{IpAddr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd},
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};
use tls::QuicSites;

/// So many messages may be on their way, and so many datagrams go into one of them.
const MESSAGES: usize = 32;
const DATAGRAMS: usize = 40;
/// Calls that are this much too late do no harm, and spare many others.
const SLACK: Duration = Duration::from_millis(1);
/// So much of a request's body is brought at once.
const PIECE: usize = 64 * 1024;

/// So many bytes may wait for their turn, and as many of handshakes. A kernel with its usual settings has room for a tenth of that.
const WAITING: usize = 4 * 1024 * 1024;
/// What one that waits needs beside its bytes, more or less.
const PLACE: usize = 128;
/// Datagrams are read for so long in one turn, and handshakes go on for so long. One alone may take longer.
const TURN: Duration = Duration::from_micros(250);
/// Handshakes get a third of the time while others are at work, but no more than this in one turn.
const LONGEST: Duration = Duration::from_millis(2);
/// With fewer that wait, the kernel has none that did not come along with them.
const MANY: usize = 8;

/// What takes and sends the datagrams of a door.
pub struct Shared {
    http: RefCell<Endpoint<Guest>>,
    streams: RefCell<Map<Stream, Rc<streams::Stream>>>,
    /// Rings when there may be something to send.
    bell: Bell,
    /// What has come and is not read yet.
    arrived: RefCell<Waiting>,
    /// Rings when something waits there.
    arrives: Bell,
    /// What belongs to clients whose handshake is not over yet.
    waiting: RefCell<Waiting>,
    /// Rings when something waits there.
    waits: Bell,
    state: Cell<State>,
    /// The task that takes the datagrams.
    receiver: Cell<u32>,
    /// Another server has taken over. If it takes the datagrams too, those for this one come on a way of their own.
    is_left: Cell<bool>,
    way: RefCell<Option<Arc<OwnedFd>>>,
    /// They come in somewhere else from now on, and the task has not seen it yet.
    is_moving: Cell<bool>,
    /// To the servers before this one, whose clients still send to this door.
    ways: RefCell<Ways>,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Open,
    /// Nobody new gets in, and the others leave when they have their answers.
    Leaving,
    /// All of them have left.
    Over,
}

fn limits(times: &Times) -> Limits {
    Limits { fields: REQUEST_HEAD as u32, extended_connect: true, idle: times.idle, head: times.head, ..Limits::default() }
}

/// Serves everybody who comes in through this socket, until its door is closed.
pub fn start(
    socket: Arc<OwnedFd>,
    ways: Ways,
    door: usize,
    sites: Arc<dyn QuicSites>,
    times: &Times,
    home: Home,
    secret: [u8; 32],
) -> Option<Rc<Shared>> {
    if let Err(e) = here().make_buffers(Kind::Wide) {
        say::warning!("a worker goes without HTTP/3, because there is no memory for it: {e}");
        return None;
    }
    // It only fails without the cipher that the first packets need, and ours always has that one.
    let http = Endpoint::new(sites, limits(times), home, secret)?;
    let shared = Rc::new(Shared {
        http: RefCell::new(http),
        streams: RefCell::default(),
        bell: Bell::default(),
        arrived: RefCell::default(),
        arrives: Bell::default(),
        waiting: RefCell::default(),
        waits: Bell::default(),
        state: Cell::new(State::Open),
        receiver: Cell::default(),
        is_left: Cell::default(),
        way: RefCell::default(),
        is_moving: Cell::default(),
        ways: RefCell::new(ways),
    });
    let (own, from) = (shared.clone(), socket.clone());
    shared.receiver.set(here().spawn(faults::ever(move || receive(own.clone(), from.clone()))));
    let (own, from) = (shared.clone(), socket.clone());
    here().spawn(faults::ever(move || read(own.clone(), from.clone(), News::new(door))));
    let own = shared.clone();
    here().spawn(faults::ever(move || shake_hands(own.clone(), News::new(door))));
    let own = shared.clone();
    here().spawn(faults::ever(move || send(own.clone(), socket.clone(), News::new(door))));
    Some(shared)
}

/// Datagrams that wait for their turn. The kernel keeps few of them and throws away the others. Whoever loses one waits until it tries again,
/// and with its first one that takes a second.
#[derive(Default)]
struct Waiting {
    datagrams: VecDeque<Datagram>,
    bytes: usize,
}

/// One, or several of one client that came together.
struct Datagram {
    from: SocketAddr,
    to: Option<IpAddr>,
    mark: Option<u8>,
    segment: usize,
    bytes: BytesMut,
}

impl Waiting {
    fn add(&mut self, datagram: Datagram) {
        let size = datagram.bytes.len() + PLACE;
        if self.bytes + size <= WAITING {
            self.bytes += size;
            self.datagrams.push_back(datagram);
        }
    }

    fn next(&mut self) -> Option<Datagram> {
        let Some(next) = self.datagrams.pop_front() else {
            // After thousands of them, their places would stay for ever.
            self.datagrams.shrink_to(64);
            return None;
        };
        self.bytes -= next.bytes.len() + PLACE;
        Some(next)
    }
}

/// What the endpoint has to tell while nobody else can use it.
struct News {
    door: usize,
    asked: Vec<(Stream, Rc<streams::Connection>, Incoming)>,
    rung: Vec<Stream>,
    gone: Vec<Stream>,
}

impl News {
    fn new(door: usize) -> Self {
        Self { door, asked: Vec::new(), rung: Vec::new(), gone: Vec::new() }
    }
}

impl Handler for News {
    type Visitor = Guest;

    fn visitor(&mut self, arrival: Arrival) -> Guest {
        server::guest(self.door, arrival)
    }

    fn request(&mut self, guest: &Guest, stream: Stream, fields: Fields, length: Option<u64>, end: bool) {
        self.asked.push((stream, guest.connection.clone(), Incoming { fields, version: b"HTTP/3.0", length, is_whole: end }));
    }

    fn readable(&mut self, stream: Stream) {
        self.rung.push(stream);
    }

    fn writable(&mut self, stream: Stream) {
        self.rung.push(stream);
    }

    fn reset(&mut self, stream: Stream) {
        self.gone.push(stream);
    }
}

/// Takes in datagrams until all clients have left.
async fn receive(shared: Rc<Shared>, socket: Arc<OwnedFd>) {
    while !shared.is_over() {
        let way = shared.way.borrow().clone();
        if shared.is_moving.replace(false) {
            // Whoever has come in until now is known, so the others can be sent away.
            shared.bell.ring();
        }
        let from = way.as_ref().unwrap_or(&socket);
        let asked = here().ask(Ask::Datagrams(from.as_raw_fd(), datagram::shape()), Keep::Nothing);
        let error = loop {
            let (result, flags) = poll_fn(|_| {
                if shared.is_over() || shared.is_moving.get() {
                    asked.stop();
                }
                asked.next().map_or(Poll::Pending, Poll::Ready)
            })
            .await;
            let buffer = received(result, flags);
            if let Some(batch) = datagram::read(if way.is_some() { datagram::inner(&buffer) } else { &buffer }) {
                shared.arrive(&batch);
            }
            if asked.is_over() {
                break -result.min(0);
            }
        };
        recover(error).await;
    }
}

/// Reads what has arrived, a part of it in each round, so that the kernel is asked again before it has to throw something away.
async fn read(shared: Rc<Shared>, socket: Arc<OwnedFd>, mut news: News) {
    let mut room = Vec::new();
    loop {
        let is_called = || (shared.is_over() || !shared.arrived.borrow().datagrams.is_empty()).then_some(());
        let _ = shared.arrives.wait(is_called).await;
        if shared.is_over() {
            return;
        }
        // What the kernel has handed over is there by now, so what it still has comes after it.
        if shared.arrived.borrow().datagrams.len() >= MANY && shared.way.borrow().is_none() {
            shared.empty(&socket, &mut room);
        } else {
            room = Vec::new();
        }
        let start = Instant::now();
        while start.elapsed() < TURN {
            let Some(next) = shared.arrived.borrow_mut().next() else { break };
            // Otherwise one client could stop the door for all others.
            faults::only(|| shared.take(next, &mut news));
        }
        if !shared.arrived.borrow().datagrams.is_empty() {
            give_way().await;
        }
    }
}

/// Goes on with the handshakes that wait, a few in each round. In between those who have a connection are served.
async fn shake_hands(shared: Rc<Shared>, mut news: News) {
    loop {
        let is_called = || (shared.is_over() || !shared.waiting.borrow().datagrams.is_empty()).then_some(());
        let _ = shared.waits.wait(is_called).await;
        let start = Instant::now();
        Turn::to_begin_heavy().await;
        if shared.is_over() {
            return;
        }
        let turn = (start.elapsed() / 2).clamp(TURN, LONGEST);
        faults::only(|| shared.go_on(turn, &mut news));
    }
}

/// Waits until datagrams can come in again after this error.
pub async fn recover(error: i32) {
    match error {
        libc::ENOBUFS => {
            let mut has_waited = false;
            poll_fn(|_| {
                if mem::replace(&mut has_waited, true) {
                    return Poll::Ready(());
                }
                here().starve(Kind::Wide);
                Poll::Pending
            })
            .await;
            // All of them are in use, and nothing can come in without one.
            if here().has_no_buffers() {
                sleep(Duration::from_millis(1)).await;
            }
        }
        0 | libc::ECANCELED => {}
        // Trying again at once would only spin.
        _ => sleep(Duration::from_millis(10)).await,
    }
}

/// Sends what the endpoint has to say, and calls it when a time is up.
async fn send(shared: Rc<Shared>, socket: Arc<OwnedFd>, news: News) {
    let mut sender =
        Sender { shared, socket, news, under_way: VecDeque::new(), spare: Vec::new(), most: DATAGRAMS, call: None, is_last_turn: false };
    poll_fn(|_| sender.go_on()).await
}

struct Sender {
    shared: Rc<Shared>,
    socket: Arc<OwnedFd>,
    news: News,
    under_way: VecDeque<Asked>,
    /// Messages that have left, for the next ones.
    #[expect(clippy::vec_box, reason = "the kernel has pointers into them")]
    spare: Vec<Box<Message>>,
    /// How many datagrams the kernel takes with one message.
    most: usize,
    /// The time at which the kernel calls.
    call: Option<(Instant, Asked)>,
    /// The other tasks have had their turn.
    is_last_turn: bool,
}

impl Sender {
    fn go_on(&mut self) -> Poll<()> {
        // First the requests are answered that came together, so that their answers leave together.
        if !mem::replace(&mut self.is_last_turn, true) {
            here().wake(here().current());
            return Poll::Pending;
        }
        self.is_last_turn = false;
        let now = Instant::now();
        let is_left = self.shared.is_left.get() && !self.shared.is_moving.get();
        let is_closed = is_left || server::is_closed_for_quic(self.news.door);
        if is_closed && self.shared.state.get() == State::Open {
            self.shared.state.set(State::Leaving);
            self.shared.http.borrow_mut().shutdown(now);
        }
        let is_called = self.call.as_ref().is_some_and(|(_, asked)| asked.has_result());
        if is_called {
            self.call = None;
        }
        if self.shared.http.borrow_mut().deadline().is_some_and(|at| at <= now) {
            self.shared.http.borrow_mut().tick(now, &mut self.news);
            self.shared.spread(&mut self.news);
        }
        self.collect();
        self.dispatch(now);
        // Clients of the servers before this one may still need it.
        let is_done = self.under_way.is_empty() && self.shared.http.borrow().is_idle() && self.shared.ways.borrow().is_empty();
        if is_closed && is_done {
            self.shared.state.set(State::Over);
            // Nobody calls it any more. Visitors who are known to it would count as if they were here.
            self.shared.http.borrow_mut().clear();
            here().wake(self.shared.receiver.get());
            self.shared.arrives.ring();
            self.shared.waits.ring();
            return Poll::Ready(());
        }
        self.look_later(now);
        if self.under_way.is_empty() && (is_called || self.call.is_none()) {
            // It has been quiet for a while.
            self.spare = Vec::new();
        }
        self.shared.bell.listen();
        Poll::Pending
    }

    /// Takes back the messages that have left.
    fn collect(&mut self) {
        while self.under_way.front().is_some_and(Asked::has_result) {
            let Some(asked) = self.under_way.pop_front() else { return };
            if asked.next().is_some_and(|(result, _)| cannot_cut(-result)) {
                self.most = 1;
            }
            if let Some(message) = asked.take_message() {
                self.spare.push(message);
            }
        }
    }

    fn dispatch(&mut self, now: Instant) {
        let mut http = self.shared.http.borrow_mut();
        let mut sent = 0;
        while self.under_way.len() < MESSAGES && sent < MESSAGES {
            let mut message = self.spare.pop().unwrap_or_default();
            let Some(about) = http.transmit(now, self.most, &mut message.bytes) else {
                self.spare.push(message);
                break;
            };
            message.direct(about.to, about.from, about.segment, about.ecn);
            // The report of io_uring about each message would wake this worker again before much has come in, so that every round is short.
            if self.under_way.is_empty()
                && let Some(result) = datagram::give(&*self.socket, &mut message)
            {
                if result.is_err_and(|error| cannot_cut(error.raw_os_error().unwrap_or(0))) {
                    self.most = 1;
                }
                self.spare.push(message);
                sent += 1;
                continue;
            }
            let ask = Ask::Message(self.socket.as_raw_fd(), message.raw());
            self.under_way.push_back(here().ask(ask, Keep::Message(message)));
        }
        if sent == MESSAGES {
            // The others get their turn, and then there may be more to send.
            here().wake(here().current());
        }
        // When the first has left, there is room for more. When the last has, there may be nothing left to do.
        let is_full = self.under_way.len() == MESSAGES;
        if let Some(next) = if is_full { self.under_way.front() } else { self.under_way.back() } {
            next.call(here().current());
        }
    }

    /// Has the kernel call when the endpoint wants to look again.
    fn look_later(&mut self, now: Instant) {
        let Some(due) = self.shared.http.borrow_mut().deadline() else { return self.call = None };
        if self.call.as_ref().is_none_or(|(at, _)| due + SLACK < *at) {
            let time = Box::new(Timespec::from(due.saturating_duration_since(now)));
            let asked = here().ask(Ask::Pass(&raw const *time), Keep::Time(time));
            asked.call(here().current());
            self.call = Some((due, asked));
        }
    }
}

/// Some networks cannot cut messages into datagrams. What is lost now is sent again.
fn cannot_cut(error: i32) -> bool {
    matches!(error, libc::EIO | libc::EINVAL)
}

impl Shared {
    /// Those who come from now on get these certificates and times.
    pub fn renew(&self, sites: Arc<dyn QuicSites>, times: &Times) {
        self.http.borrow_mut().reload(sites, limits(times));
        self.state.set(State::Open);
    }

    /// Another server has taken over. If it takes the datagrams too, those for this one come on this way.
    pub fn leave(&self, way: Option<Arc<OwnedFd>>) {
        self.is_left.set(true);
        self.is_moving.set(way.is_some());
        *self.way.borrow_mut() = way;
        here().wake(self.receiver.get());
        self.bell.ring();
    }

    /// The other server is gone, so all datagrams are for this one again.
    pub fn come_back(&self) {
        self.is_left.set(false);
        self.is_moving.set(self.way.take().is_some());
        here().wake(self.receiver.get());
    }

    /// The server with this generation has ended.
    pub fn forget(&self, generation: u8) {
        self.ways.borrow_mut().retain(|(of, _)| *of != generation);
        self.bell.ring();
    }

    /// Whether this datagram was for a server before this one, and is on its way there.
    fn pass_on(&self, batch: &datagram::Batch, one: &[u8]) -> bool {
        let ways = self.ways.borrow();
        let home = if ways.is_empty() { None } else { home(one) };
        let way = home.and_then(|home| ways.iter().find(|(generation, _)| *generation == home.generation));
        let Some((_, way)) = way else { return false };
        // Whatever goes wrong with it, the client sends it again.
        let _ = datagram::pass_on(&**way, batch, one);
        true
    }

    /// Has it see whether its door is still open.
    pub fn ring(&self) {
        self.bell.ring();
    }

    pub fn is_over(&self) -> bool {
        self.state.get() == State::Over
    }

    /// Has this wait until it is read, unless it is for a server before this one.
    fn arrive(&self, batch: &datagram::Batch) {
        let datagram::Batch { from, to, mark, segment, bytes, .. } = *batch;
        let size = if self.ways.borrow().is_empty() { bytes.len() } else { segment };
        for part in bytes.chunks(size.max(1)).filter(|part| !self.pass_on(batch, part)) {
            self.arrived.borrow_mut().add(Datagram { from, to, mark, segment, bytes: part.into() });
        }
        self.arrives.ring();
    }

    /// Takes in what one client has sent.
    fn take(self: &Rc<Self>, datagram: Datagram, news: &mut News) {
        let now = Instant::now();
        let Datagram { from, to, mark, segment, bytes: mut rest } = datagram;
        let mut http = self.http.borrow_mut();
        while !rest.is_empty() {
            let one = rest.split_to(segment.min(rest.len()));
            let mut waiting = self.waiting.borrow_mut();
            // What comes after a part of its handshake must not overtake it.
            if is_handshake(&one) || !waiting.datagrams.is_empty() && http.is_shaking_hands(&one) {
                waiting.add(Datagram { from, to, mark, segment: one.len(), bytes: one });
                self.waits.ring();
                continue;
            }
            http.receive(now, from, to, mark, one, news);
        }
        drop(http);
        self.spread(news);
        self.bell.ring();
    }

    /// Goes on with handshakes until the turn is over.
    fn go_on(self: &Rc<Self>, turn: Duration, news: &mut News) {
        let start = Instant::now();
        let mut now = start;
        while now - start < turn {
            let Some(Datagram { from, to, mark, bytes, .. }) = self.waiting.borrow_mut().next() else { break };
            self.http.borrow_mut().receive(now, from, to, mark, bytes, news);
            now = Instant::now();
        }
        self.spread(news);
        self.bell.ring();
    }

    /// Takes what the kernel has at this moment.
    fn empty(&self, socket: &OwnedFd, room: &mut Vec<u8>) {
        room.resize(Kind::Wide.size(), 0);
        while self.arrived.borrow().bytes < WAITING {
            // SAFETY: the bytes are ours, and there are so many of them.
            let length = unsafe { datagram::receive(socket.as_raw_fd(), room.as_mut_ptr(), room.len()) };
            let Some(batch) = usize::try_from(length).ok().and_then(|length| datagram::read(&room[..length])) else { break };
            self.arrive(&batch);
        }
    }

    /// Has the requests hear what is new.
    fn spread(self: &Rc<Self>, news: &mut News) {
        for (stream, connection, request) in news.asked.drain(..) {
            let own = streams::start(self.clone(), connection, stream.into(), request);
            self.streams.borrow_mut().insert(stream, own);
        }
        let streams = self.streams.borrow();
        news.rung.drain(..).filter_map(|stream| streams.get(&stream)).for_each(|stream| stream.bell.ring());
        news.gone.drain(..).filter_map(|stream| streams.get(&stream)).for_each(|stream| stream.give_up());
    }
}

impl Carrier for Shared {
    fn begin(&self, number: u128, status: u16, head: &[u8], is_last: bool) -> usize {
        self.bell.ring();
        let is_last = is_last && status >= 200;
        self.http.borrow_mut().respond(number.into(), status, http::lines(head), is_last)
    }

    fn send(&self, number: u128, _: &Rc<streams::Stream>, bytes: &[u8], is_last: bool) -> usize {
        self.bell.ring();
        self.http.borrow_mut().send(number.into(), bytes, is_last)
    }

    fn trailers(&self, number: u128, lines: &[u8]) -> usize {
        self.bell.ring();
        self.http.borrow_mut().trailers(number.into(), http::lines(lines))
    }

    fn may_be_silent(&self, number: u128) -> Option<Duration> {
        self.bell.ring();
        Some(self.http.borrow_mut().ping(number.into()))
    }

    fn fetch(&self, number: u128, stream: &streams::Stream) {
        let mut http = self.http.borrow_mut();
        while stream.waiting() < PIECE {
            match http.body(number.into()) {
                Body::Data(bytes) => stream.add(&bytes, false),
                Body::Trailers(fields) => return stream.end_with(fields),
                Body::End => return stream.add(b"", true),
                Body::Nothing => return,
                Body::Reset => return stream.give_up(),
            }
        }
    }

    /// The client may send more as soon as something is fetched.
    fn used(&self, _: u128, _: usize) {
        self.bell.ring();
    }

    fn end(&self, number: u128, is_answered: bool) {
        self.streams.borrow_mut().remove(&number.into());
        if !is_answered {
            self.http.borrow_mut().reset(number.into());
        }
        self.bell.ring();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_that_wait_take_no_more_room_than_they_may() {
        let bytes = || BytesMut::zeroed(1200);
        let datagram = || Datagram { from: ([10, 0, 0, 1], 5000).into(), to: None, mark: None, segment: 1200, bytes: bytes() };
        let mut waiting = Waiting::default();
        (0..5000).for_each(|_| waiting.add(datagram()));
        let most = WAITING / (1200 + PLACE);
        assert_eq!((waiting.datagrams.len(), waiting.bytes), (most, most * (1200 + PLACE)));
        // As soon as one has had its turn, there is room for another one.
        assert!(waiting.next().is_some());
        waiting.add(datagram());
        assert_eq!(waiting.datagrams.len(), most);
        while waiting.next().is_some() {}
        assert_eq!(waiting.bytes, 0);
    }
}
