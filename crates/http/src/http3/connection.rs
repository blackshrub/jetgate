//! One client: its requests, and the frames of their streams.
use super::{
    Code, Fault, Limits,
    frame::{self, DATA, HEADERS, Incoming, Reader},
    qpack,
};
use crate::{Fields, Priority, Row, check_request, check_trailers};
use bytes::{Buf, Bytes};
use handshake::Found;
use quic::{Event, Piece, StreamEvent, StreamId};
use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasherDefault, Hasher},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

/// A request and its answer. Calls for one that is gone do nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stream {
    pub(super) connection: u32,
    /// Numbers of connections are used again, this one is not.
    pub(super) serial: u32,
    pub(super) id: StreamId,
}

impl From<Stream> for u128 {
    fn from(stream: Stream) -> Self {
        u128::from(stream.connection) << 96 | u128::from(stream.serial) << 64 | u128::from(stream.id.0)
    }
}

impl From<u128> for Stream {
    fn from(number: u128) -> Self {
        Self { connection: (number >> 96) as u32, serial: (number >> 64) as u32, id: StreamId(number as u64) }
    }
}

/// A client that asks for the first time.
#[derive(Clone, Debug)]
pub struct Arrival {
    pub from: SocketAddr,
    /// Which of our addresses it has reached, if the server knows.
    pub to: Option<IpAddr>,
    pub handshake: Found,
}

/// What the server hears of its clients.
pub trait Handler {
    /// What the server keeps for each connection until it is closed.
    type Visitor;
    /// Comes before the first request of a connection, and again when its client has changed its address.
    fn visitor(&mut self, arrival: Arrival) -> Self::Visitor;
    /// `end` means that no body follows, as far as one can tell yet.
    fn request(&mut self, visitor: &Self::Visitor, stream: Stream, fields: Fields, length: Option<u64>, end: bool);
    /// `body` had nothing, and now it has something new or the end.
    fn readable(&mut self, stream: Stream);
    /// `send` took less than it got, and now there is room.
    fn writable(&mut self, stream: Stream);
    /// The client gave up, or broke the rules.
    fn reset(&mut self, stream: Stream);
}

#[derive(Debug, PartialEq)]
pub enum Body {
    Data(Bytes),
    Trailers(Fields),
    End,
    /// `readable` tells when there is more.
    Nothing,
    Reset,
}

/// A client may have only a few streams open, so it gains nothing from numbers that collide.
#[derive(Default)]
pub struct Mix(u64);

impl Hasher for Mix {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&byte| self.write_u64(byte.into()));
    }
    fn write_u32(&mut self, number: u32) {
        self.write_u64(number.into());
    }
    fn write_u64(&mut self, number: u64) {
        self.0 = (self.0 ^ number).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    }
}

pub type Map<K, V> = HashMap<K, V, BuildHasherDefault<Mix>>;

#[derive(Clone, Copy, Default, PartialEq)]
enum Reading {
    #[default]
    Header,
    Data,
    Fields,
    Skipped,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Phase {
    #[default]
    Head,
    Body,
    Trailers,
}

#[derive(Default)]
struct Request {
    /// What came and was not looked at yet, at most one chunk.
    rest: Bytes,
    ended: bool,
    header: [u8; 16],
    filled: usize,
    /// The part of a HEADERS frame that is there, when it came in pieces. It counts in the window of the connection.
    block: Vec<u8>,
    reading: Reading,
    /// Bytes of the frame that still have to come.
    left: u64,
    phase: Phase,
    /// Bytes of the body that still have to come, if the client told.
    length: Option<u64>,
    /// Bytes that brought nothing.
    ignored: u64,
    told: bool,
    /// When the head began to come.
    since: Option<Instant>,
    /// The server has seen that there is nothing, and waits for `readable`.
    pub reads: bool,
    /// Heads of the answer and of frames that had no room yet.
    unsent: Vec<u8>,
    /// Bytes missing in the DATA frame that was started.
    owed: u64,
    /// The server waits for `writable`.
    pub writes: bool,
    finishing: bool,
}

pub enum Item {
    Head(Fields, Option<u64>),
    Body(Body),
}

/// Whether the client has to go.
#[derive(PartialEq)]
enum Leaving {
    No,
    /// It is told so, and what it has asked before it hears that counts until then.
    Soon(Instant),
    /// It knows which of its requests is the last.
    Yes,
}

/// So long after an answer the rest of its request is thrown away as it comes, before the client is told to stop. Chromium does not show the
/// answer if it is told that while it sends.
const UNWANTED: Duration = Duration::from_secs(30);

/// The largest number of a request that there can be.
const MOST: u64 = (1 << 62) - 4;

pub struct Connection<V> {
    pub quic: quic::Connection,
    /// What the server keeps, and the address of the client that it is about.
    visitor: Option<(SocketAddr, V)>,
    pub number: u32,
    pub serial: u32,
    pub handshaking: bool,
    requests: Map<StreamId, Request>,
    /// What the client may send before we take it, less the blocks of all requests, which QUIC does not know of.
    window: i64,
    /// Streams with heads that have to leave although nothing more was sent.
    unflushed: Vec<StreamId>,
    /// The buffer of an answer that has left, for the next one. The endpoint drops it when there is nothing to send.
    pub spare: Vec<u8>,
    /// Requests that have their answer although not all of them has come, and when the client is told to stop, the first one first.
    unwanted: VecDeque<(StreamId, Instant)>,
    row: Row,
    readers: Vec<(StreamId, Reader)>,
    incoming: Incoming,
    control: Option<StreamId>,
    unsent: Vec<u8>,
    /// Requests that were given up, less those that were answered.
    cancelled: u32,
    /// Whose it was when it began.
    pub block: IpAddr,
    /// The one after the last request that came.
    next: u64,
    leaving: Leaving,
    /// When the oldest head has to be complete.
    pub heads: Option<Instant>,
    /// Closed by us or by the client. It stays for a while to answer what is still on the way.
    pub closed: bool,
    /// When the endpoint looks at the timers next.
    pub due: Option<Instant>,
    pub queued: bool,
}

impl<V> Connection<V> {
    pub fn new(quic: quic::Connection, block: IpAddr, number: u32, serial: u32, limits: &Limits) -> Self {
        Self {
            quic,
            visitor: None,
            number,
            serial,
            handshaking: true,
            requests: Map::default(),
            window: limits.connection_window.into(),
            unflushed: Vec::new(),
            spare: Vec::new(),
            unwanted: VecDeque::new(),
            row: Row::default(),
            readers: Vec::new(),
            incoming: Incoming::default(),
            control: None,
            unsent: Vec::new(),
            cancelled: 0,
            block,
            next: 0,
            leaving: Leaving::No,
            heads: None,
            closed: false,
            due: None,
            queued: false,
        }
    }

    /// Opens our control stream.
    fn greet(&mut self, limits: &Limits) {
        self.control = self.quic.streams().open();
        let mut settings = vec![0x06];
        frame::write_varint(limits.fields.into(), &mut settings);
        if limits.extended_connect {
            settings.extend_from_slice(&[0x08, 1]);
        }
        // These come first, also when GOAWAY waits already.
        let head = [0, frame::SETTINGS as u8, settings.len() as u8];
        self.unsent.splice(..0, head.into_iter().chain(settings));
    }

    pub fn go_away(&mut self, now: Instant) {
        if self.leaving == Leaving::No {
            self.write_goaway(MOST);
            self.leaving = Leaving::Soon(self.last_call(now));
        }
    }

    /// When everything has come that the client had sent before it knew.
    fn last_call(&self, now: Instant) -> Instant {
        now + self.quic.round_trip() * 2 + Duration::from_millis(1)
    }

    /// When the client hears which of its requests is the last.
    pub fn leaves_at(&self) -> Option<Instant> {
        if let Leaving::Soon(at) = self.leaving { (!self.handshaking).then_some(at) } else { None }
    }

    pub fn end_requests(&mut self) {
        self.leaving = Leaving::Yes;
        self.write_goaway(self.next);
    }

    fn write_goaway(&mut self, id: u64) {
        let mut bytes = Vec::new();
        frame::write_varint(id, &mut bytes);
        self.unsent.extend_from_slice(&[frame::GOAWAY as u8, bytes.len() as u8]);
        self.unsent.append(&mut bytes);
    }

    /// When the next client is told to stop.
    pub fn stops_at(&self) -> Option<Instant> {
        self.unwanted.front().map(|(_, at)| *at)
    }

    /// Tells the client to stop what nobody has wanted for too long.
    pub fn stop_unwanted(&mut self, now: Instant) {
        while let Some(&(id, at)) = self.unwanted.front()
            && at <= now
        {
            self.unwanted.pop_front();
            self.quic.streams().stop(id, Code::NoError as u64);
        }
    }

    /// Throws away what has come of a request that has its answer.
    fn throw_away(&mut self, id: StreamId) {
        let Some(at) = self.unwanted.iter().position(|(unwanted, _)| *unwanted == id) else { return };
        loop {
            match self.quic.streams().read(id, PIECE) {
                Piece::Bytes(_) => {}
                Piece::Nothing => return,
                Piece::End | Piece::Reset => break,
            }
        }
        self.unwanted.remove(at);
    }

    pub fn flush(&mut self, now: Instant) {
        if let Some(control) = self.control.filter(|_| !self.unsent.is_empty()) {
            let taken = self.quic.streams().write_copy(control, &self.unsent);
            self.unsent.drain(..taken);
        }
        while let Some(id) = self.unflushed.pop() {
            self.write(now, id, &[]);
        }
    }

    /// Tells the server what came. An error ends the connection.
    pub fn settle(&mut self, now: Instant, limits: &Limits, handler: &mut impl Handler<Visitor = V>) -> Result<(), Code> {
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Connected => {
                    self.handshaking = false;
                    self.greet(limits);
                    if let Leaving::Soon(_) = self.leaving {
                        self.leaving = Leaving::Soon(self.last_call(now));
                    }
                }
                Event::Closed => self.close(handler),
                Event::Stream(StreamEvent::Opened(id)) if id.is_one_way() => {
                    self.readers.push((id, Reader::default()));
                    self.read_one_way(id)?;
                }
                // The client knows from this code that it can ask again on another connection.
                Event::Stream(StreamEvent::Opened(id)) if self.leaving == Leaving::Yes => _ = self.abort(id, Code::RequestRejected),
                Event::Stream(StreamEvent::Opened(id)) => {
                    self.next = id.0 + 4;
                    self.requests.insert(id, Request { since: Some(now), ..Request::default() });
                    self.read_head(id, limits, handler)?;
                    if self.requests.get(&id).is_some_and(|request| request.phase == Phase::Head) {
                        self.heads.get_or_insert(now + limits.head);
                    }
                }
                Event::Stream(StreamEvent::Readable(id)) if id.is_one_way() => self.read_one_way(id)?,
                Event::Stream(StreamEvent::Readable(id)) => {
                    let Some(request) = self.requests.get_mut(&id) else {
                        self.throw_away(id);
                        continue;
                    };
                    if self.quic.streams().has_given_up(id) {
                        self.cancel(id, limits, handler)?;
                    } else if request.phase == Phase::Head {
                        // After 431 the rest has no meaning.
                        if !request.finishing {
                            self.read_head(id, limits, handler)?;
                        }
                    } else if std::mem::take(&mut request.reads) {
                        handler.readable(self.stream(id));
                    }
                }
                // Whoever hears it first gets the room, and that is the one whose turn it is.
                Event::Stream(StreamEvent::Writable(id)) => {
                    self.write(now, id, &[]);
                    if self.requests.get_mut(&id).is_some_and(|request| std::mem::take(&mut request.writes)) {
                        handler.writable(self.stream(id));
                    }
                }
                // The only stream of this kind that we have opened is our control stream, which nobody may stop.
                Event::Stream(StreamEvent::Stopped(id)) if id.is_one_way() => return Err(Code::ClosedCriticalStream),
                Event::Stream(StreamEvent::Stopped(id)) => self.cancel(id, limits, handler)?,
            }
        }
        Ok(())
    }

    fn stream(&self, id: StreamId) -> Stream {
        Stream { connection: self.number, serial: self.serial, id }
    }

    fn read_head(&mut self, id: StreamId, limits: &Limits, handler: &mut impl Handler<Visitor = V>) -> Result<(), Code> {
        match self.read(id, limits) {
            Ok(Item::Head(fields, length)) => {
                let end = self.has_ended(id);
                if let Some(request) = self.requests.get_mut(&id) {
                    request.told = true;
                    // Up to here only we waited, for the rest of the head.
                    request.reads = false;
                }
                self.prioritize(id, fields.priority);
                let (from, stream) = (self.quic.remote(), self.stream(id));
                if self.visitor.as_ref().is_none_or(|(known, _)| *known != from) {
                    let handshake = self.quic.found().cloned().unwrap_or_default();
                    let arrival = Arrival { from, to: self.quic.local(), handshake };
                    self.visitor = Some((from, handler.visitor(arrival)));
                }
                if let Some((_, visitor)) = &self.visitor {
                    handler.request(visitor, stream, fields, length, end);
                }
            }
            Ok(Item::Body(Body::Reset)) => return self.cancel(id, limits, handler),
            Ok(Item::Body(_)) => {}
            // In a head, only fields that are too large give this code.
            Err(Fault::Stream(Code::ExcessiveLoad)) => _ = self.answer(id, Some(431), std::iter::empty(), true),
            Err(Fault::Stream(code)) => {
                self.abort(id, code);
                return self.count_cancelled(limits);
            }
            Err(Fault::Connection(code)) => return Err(code),
        }
        Ok(())
    }

    fn prioritize(&mut self, id: StreamId, priority: Option<Priority>) {
        let first = !self.row.is_wanted && priority.is_some();
        let place = self.row.place(id.index(), priority);
        if first {
            // Even a finished response can still be waiting for its turn in QUIC.
            let shared = Row::default().place(0, None);
            self.quic.streams().split_place(shared, |earlier| Row::default().place(earlier.index(), Some(Priority::default())));
        }
        self.quic.streams().set_place(id, place);
    }

    /// The client gave up a request. One that does little else only wants to make work.
    fn cancel(&mut self, id: StreamId, limits: &Limits, handler: &mut impl Handler<Visitor = V>) -> Result<(), Code> {
        let is_open = self.requests.contains_key(&id);
        if self.abort(id, Code::RequestCancelled) {
            handler.reset(self.stream(id));
        }
        if is_open { self.count_cancelled(limits) } else { Ok(()) }
    }

    /// The same whether the client gives up a request or has the server give it up.
    pub fn count_cancelled(&mut self, limits: &Limits) -> Result<(), Code> {
        self.cancelled += 1;
        if self.cancelled > 2 * limits.streams { Err(Code::ExcessiveLoad) } else { Ok(()) }
    }

    /// Ends the requests whose heads take too long, also those that got 431 and leave no room for it. Without this, a
    /// client could keep them open for ever with a few bytes.
    pub fn end_slow_heads(&mut self, now: Instant, limits: &Limits) {
        self.heads = None;
        let slow = self.requests.iter().filter(|(_, request)| request.phase == Phase::Head);
        let slow: Vec<_> = slow.filter_map(|(&id, request)| Some((id, request.since? + limits.head))).collect();
        for (id, end) in slow {
            if end <= now {
                self.abort(id, Code::ExcessiveLoad);
            } else {
                self.heads = Some(self.heads.map_or(end, |heads| heads.min(end)));
            }
        }
    }

    /// Tells the server that all requests are gone.
    pub fn close(&mut self, handler: &mut impl Handler<Visitor = V>) {
        self.closed = true;
        for (id, request) in std::mem::take(&mut self.requests) {
            if request.told {
                handler.reset(self.stream(id));
            }
        }
        self.unwanted.clear();
        self.visitor = None;
    }

    /// Whether the client got all answers after it heard that it should leave. Our control stream stays open to the end.
    pub fn has_left(&mut self) -> bool {
        let is_quiet = self.unsent.is_empty() && self.requests.is_empty() && self.unwanted.is_empty();
        self.leaving == Leaving::Yes && is_quiet && self.quic.streams().sending() <= 1
    }

    /// Reads a stream on which only the client sends.
    fn read_one_way(&mut self, id: StreamId) -> Result<(), Code> {
        let Some(at) = self.readers.iter().position(|(reader, _)| *reader == id) else { return Ok(()) };
        loop {
            let reader = &mut self.readers[at].1;
            match self.quic.streams().read(id, PIECE) {
                Piece::Bytes(bytes) => {
                    let result = self.incoming.read(reader, &bytes);
                    // What is wrong at the very end may only be cut off.
                    if result.is_err() && Incoming::is_critical(reader) && self.quic.streams().read(id, PIECE) == Piece::End {
                        return Err(Code::ClosedCriticalStream);
                    }
                    if !result? {
                        self.quic.streams().stop(id, Code::StreamCreation as u64);
                        break;
                    }
                    for (number, priority) in std::mem::take(&mut self.incoming.changed) {
                        // The answer may be under way already. A request that has not come yet says it by itself.
                        self.prioritize(StreamId(number), Some(priority));
                    }
                }
                Piece::Nothing => return Ok(()),
                Piece::End | Piece::Reset if Incoming::is_critical(reader) => return Err(Code::ClosedCriticalStream),
                Piece::End | Piece::Reset => break,
            }
        }
        self.readers.swap_remove(at);
        Ok(())
    }

    /// The next part of a request.
    pub fn read(&mut self, id: StreamId, limits: &Limits) -> Result<Item, Fault> {
        let Some(request) = self.requests.get_mut(&id) else { return Ok(Item::Body(Body::Reset)) };
        loop {
            if request.rest.is_empty() && !request.ended {
                match self.quic.streams().read(id, PIECE) {
                    Piece::Bytes(bytes) => request.rest = bytes,
                    Piece::Nothing => {
                        request.reads = true;
                        return Ok(Item::Body(Body::Nothing));
                    }
                    Piece::Reset => return Ok(Item::Body(Body::Reset)),
                    Piece::End => request.ended = true,
                }
            }
            if request.rest.is_empty() {
                return match request.phase {
                    _ if request.reading != Reading::Header || request.filled > 0 => Err(Fault::Connection(Code::Frame)),
                    Phase::Head => Err(Fault::Stream(Code::RequestIncomplete)),
                    _ if request.length.is_some_and(|missing| missing > 0) => Err(Fault::Stream(Code::Message)),
                    _ => Ok(Item::Body(Body::End)),
                };
            }
            let here = request.rest.len().min(usize::try_from(request.left).unwrap_or(usize::MAX));
            match request.reading {
                Reading::Header => {
                    request.header[request.filled] = request.rest.get_u8();
                    request.filled += 1;
                    if let Some((kind, size, _)) = frame::header(&request.header[..request.filled]) {
                        request.filled = 0;
                        request.start(kind, size, limits)?;
                    }
                }
                Reading::Data => {
                    request.took(here);
                    return Ok(Item::Body(Body::Data(request.rest.split_to(here))));
                }
                Reading::Skipped => {
                    request.took(here);
                    request.rest.advance(here);
                }
                Reading::Fields => {
                    let part = request.rest.split_to(here);
                    request.took(here);
                    let whole = request.reading == Reading::Header;
                    if whole && request.block.is_empty() {
                        return request.fields(qpack::decode(&part, limits.fields as usize)?, limits);
                    }
                    request.block.extend_from_slice(&part);
                    if whole {
                        let block = std::mem::take(&mut request.block);
                        resize(&mut self.quic, &mut self.window, (block.len() - part.len()) as i64);
                        return request.fields(qpack::decode(&block, limits.fields as usize)?, limits);
                    }
                    resize(&mut self.quic, &mut self.window, -(part.len() as i64));
                }
            }
        }
    }

    /// Whether the client has said all, as far as one can tell without taking more of a body.
    fn has_ended(&mut self, id: StreamId) -> bool {
        let Some(request) = self.requests.get_mut(&id) else { return true };
        if request.rest.is_empty() && !request.ended {
            match self.quic.streams().read(id, PIECE) {
                Piece::Bytes(bytes) => request.rest = bytes,
                Piece::End => request.ended = true,
                Piece::Nothing | Piece::Reset => {}
            }
        }
        request.rest.is_empty() && request.ended && request.length.unwrap_or(0) == 0
    }

    /// Adds the frame with the head or the trailers of an answer. Returns its size.
    pub fn answer<'a>(
        &mut self,
        id: StreamId,
        status: Option<u16>,
        fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
        end: bool,
    ) -> usize {
        let Some(request) = self.requests.get_mut(&id).filter(|request| !request.finishing) else { return 0 };
        if request.unsent.capacity() == 0 {
            request.unsent = std::mem::take(&mut self.spare);
            // Enough for the head and a small body.
            request.unsent.reserve(2048);
        }
        // The length is not known yet, so it gets four bytes whatever it is.
        let start = request.unsent.len();
        request.unsent.extend_from_slice(&[HEADERS as u8, 0, 0, 0, 0]);
        qpack::encode(status, fields, &mut request.unsent);
        let length = (request.unsent.len() - start - 5) as u32 | 0x8000_0000;
        request.unsent[start + 1..start + 5].copy_from_slice(&length.to_be_bytes());
        request.finishing = end;
        self.unflushed.push(id);
        request.unsent.len() - start
    }

    pub fn send(&mut self, now: Instant, id: StreamId, bytes: &[u8], end: bool) -> usize {
        let mut taken = 0;
        loop {
            let Some(request) = self.requests.get_mut(&id).filter(|request| !request.finishing) else { return taken };
            let rest = &bytes[taken..];
            if rest.is_empty() {
                if end {
                    request.finishing = true;
                    self.write(now, id, &[]);
                }
                return taken;
            }
            if request.owed == 0 {
                request.owed = rest.len() as u64;
                frame::write_varint(DATA, &mut request.unsent);
                frame::write_varint(request.owed, &mut request.unsent);
            }
            let part = &rest[..rest.len().min(usize::try_from(request.owed).unwrap_or(usize::MAX))];
            let written = self.write(now, id, part);
            taken += written;
            if written < part.len() {
                if let Some(request) = self.requests.get_mut(&id) {
                    request.writes = true;
                }
                return taken;
            }
        }
    }

    /// Writes what waits and then this. Together if it is little, so that there is one piece less to keep.
    fn write(&mut self, now: Instant, id: StreamId, bytes: &[u8]) -> usize {
        let Some(request) = self.requests.get_mut(&id) else { return 0 };
        let streams = self.quic.streams();
        let mut taken = 0;
        let head = request.unsent.len();
        if head > 0 {
            request.unsent.extend_from_slice(if bytes.len() <= 4096 { bytes } else { &[] });
            let written = streams.write_copy(id, &request.unsent);
            request.unsent.truncate(head);
            request.unsent.drain(..written.min(head));
            taken = written.saturating_sub(head);
            if request.unsent.is_empty() {
                self.spare = std::mem::take(&mut request.unsent);
            }
        }
        if request.unsent.is_empty() && taken < bytes.len() {
            taken += streams.write_copy(id, &bytes[taken..]);
        }
        request.owed -= taken as u64;
        if request.finishing && request.unsent.is_empty() {
            // A frame that is not full would make the client wait for ever.
            if request.owed > 0 {
                streams.reset(id, Code::InternalError as u64);
            } else {
                streams.finish(id);
                // A 431 does not pay for a request that was given up.
                self.cancelled = self.cancelled.saturating_sub(u32::from(request.told));
            }
            let has_ended = request.ended;
            self.forget(id);
            if !has_ended {
                self.unwanted.push_back((id, now + UNWANTED));
                self.throw_away(id);
            }
        }
        taken
    }

    /// Ends a stream in both directions. Whether the server knew the request.
    pub fn abort(&mut self, id: StreamId, code: Code) -> bool {
        self.quic.streams().reset(id, code as u64);
        self.quic.streams().stop(id, code as u64);
        self.unwanted.retain(|(unwanted, _)| *unwanted != id);
        self.forget(id).is_some_and(|request| request.told)
    }

    /// The only way for a request to go, so that its part of the window comes back.
    fn forget(&mut self, id: StreamId) -> Option<Request> {
        let request = self.requests.remove(&id)?;
        if !request.block.is_empty() {
            resize(&mut self.quic, &mut self.window, request.block.len() as i64);
        }
        Some(request)
    }
}

impl Request {
    fn start(&mut self, kind: u64, size: u64, limits: &Limits) -> Result<(), Fault> {
        self.left = size;
        self.reading = match (kind, self.phase) {
            (DATA, Phase::Body) => {
                if let Some(length) = &mut self.length {
                    *length = length.checked_sub(size).ok_or(Fault::Stream(Code::Message))?;
                }
                Reading::Data
            }
            (HEADERS, Phase::Head | Phase::Body) if size > limits.fields.into() => return Err(Fault::Stream(Code::ExcessiveLoad)),
            (HEADERS, Phase::Head | Phase::Body) if size > 0 => Reading::Fields,
            (HEADERS, Phase::Head | Phase::Body) => return Err(Fault::Connection(Code::Decompression)),
            (DATA | HEADERS, _) => return Err(Fault::Connection(Code::FrameUnexpected)),
            _ if frame::is_misplaced(kind) => return Err(Fault::Connection(Code::FrameUnexpected)),
            _ => Reading::Skipped,
        };
        if self.reading == Reading::Skipped || size == 0 {
            self.ignored = self.ignored.saturating_add(size + 2);
            if self.ignored > limits.fields.into() {
                return Err(Fault::Connection(Code::ExcessiveLoad));
            }
        }
        self.took(0);
        Ok(())
    }

    fn took(&mut self, bytes: usize) {
        self.left -= bytes as u64;
        if self.left == 0 {
            self.reading = Reading::Header;
        }
    }

    fn fields(&mut self, mut fields: Fields, limits: &Limits) -> Result<Item, Fault> {
        if self.phase == Phase::Head {
            self.phase = Phase::Body;
            self.length = check_request(&mut fields, limits.extended_connect).map_err(|_| Fault::Stream(Code::Message))?;
            return Ok(Item::Head(fields, self.length));
        }
        self.phase = Phase::Trailers;
        // Nothing of the body can follow. An application would take the next request for the rest of a body that is too short.
        if self.length.is_some_and(|missing| missing > 0) {
            return Err(Fault::Stream(Code::Message));
        }
        check_trailers(&fields).map_err(|_| Fault::Stream(Code::Message))?;
        Ok(Item::Body(Body::Trailers(fields)))
    }
}

fn resize(quic: &mut quic::Connection, window: &mut i64, by: i64) {
    *window += by;
    // The last piece can be larger than the room that was left.
    quic.streams().set_window((*window).max(0) as u64);
}

/// The most that is taken from a stream at once. What waits here is no longer in its window.
const PIECE: usize = 4096;
