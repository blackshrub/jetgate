//! One connection: its frames, streams and windows. What the client sends goes to a `Handler`, what it gets waits in a buffer.

use super::hpack::{Decoder, Encoder};
use crate::fields::is_about_connection;
use crate::{Fields, Invalid, Priority, check_request, check_trailers};
use std::collections::VecDeque;
use std::mem;

pub(super) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Every frame starts with its length, kind, flags and stream.
pub(super) const HEAD: usize = 9;
/// The longest frame in both directions. Every client takes this much, and we do not ask for more.
pub(super) const MAX_FRAME: usize = 16384;
pub(super) const MAX_WINDOW: u32 = (1 << 31) - 1;
/// What a window has until the other side says something else.
pub(super) const FIRST_WINDOW: u32 = 65535;

pub(super) const DATA: u8 = 0;
pub(super) const HEADERS: u8 = 1;
pub(super) const PRIORITY: u8 = 2;
pub(super) const RST_STREAM: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
pub(super) const PUSH_PROMISE: u8 = 5;
pub(super) const PING: u8 = 6;
pub(super) const GOAWAY: u8 = 7;
pub(super) const WINDOW_UPDATE: u8 = 8;
pub(super) const CONTINUATION: u8 = 9;
pub(super) const PRIORITY_UPDATE: u8 = 16;

pub(super) const ACK: u8 = 1;
pub(super) const END_STREAM: u8 = 1;
pub(super) const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const WITH_PRIORITY: u8 = 0x20;

const HEADER_TABLE_SIZE: u16 = 1;
pub(super) const ENABLE_PUSH: u16 = 2;
pub(super) const MAX_CONCURRENT_STREAMS: u16 = 3;
pub(super) const INITIAL_WINDOW_SIZE: u16 = 4;
const MAX_FRAME_SIZE: u16 = 5;
pub(super) const MAX_HEADER_LIST_SIZE: u16 = 6;
const ENABLE_CONNECT_PROTOCOL: u16 = 8;
const NO_RFC7540_PRIORITIES: u16 = 9;

/// How many frames of no use a client may send before it has earned more of them. The most it can earn also limits how many
/// answers to its PING frames can wait in the output.
pub(super) const PATIENCE: usize = 1000;
pub(super) const MAX_PATIENCE: usize = 50_000;

/// The server may hold as many pieces of bodies as if each had this many bytes, however small they are.
const SMALL_PIECE: u32 = 32;

/// The PING that finds out when the client has seen that we shut down.
const SHUTDOWN: [u8; 8] = *b"shutdown";

/// What one client may use.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Requests at the same time.
    pub streams: u32,
    /// How much of one body may wait for `consumed`. Never less than 65535, which a client may send before it knows our settings.
    pub stream_window: u32,
    /// The same for all bodies together.
    pub connection_window: u32,
    /// The size of the fields of a request, counted like `Fields::size`.
    pub fields: u32,
    /// Allows CONNECT with a `:protocol`, which WebSocket needs (RFC 8441).
    pub extended_connect: bool,
}

impl Limits {
    pub(super) fn clamped(self) -> Self {
        let clamp = |window: u32| window.clamp(FIRST_WINDOW, MAX_WINDOW);
        Self { stream_window: clamp(self.stream_window), connection_window: clamp(self.connection_window), ..self }
    }
}

/// Gets what the client sends.
pub trait Handler {
    /// `length` is the `content-length`. The body is never longer or shorter. With `end` there is no body.
    fn request(&mut self, stream: u32, fields: Fields, length: Option<u64>, end: bool);
    /// A piece of a body, which may be empty at the `end`. Report it with `Connection::consumed` once it takes no more memory.
    fn data(&mut self, stream: u32, bytes: &[u8], end: bool);
    /// Fields after the body. They end the request.
    fn trailers(&mut self, stream: u32, fields: Fields);
    /// The client gave up or broke the rules. The stream is gone.
    fn reset(&mut self, stream: u32);
    /// The last `send` did not take everything, and now there is room. Those who have waited longest come first.
    fn writable(&mut self, stream: u32);
    /// The client has changed its mind about how soon it wants the answer.
    fn prioritized(&mut self, _stream: u32, _priority: Priority) {}
}

/// Why a stream or a connection ends, as RFC 9113 numbers it.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u32)]
pub enum Code {
    NoError = 0,
    Protocol = 1,
    Internal = 2,
    FlowControl = 3,
    StreamClosed = 5,
    FrameSize = 6,
    Refused = 7,
    Cancel = 8,
    Compression = 9,
    Connect = 10,
    EnhanceYourCalm = 11,
    Http11Required = 13,
}

impl Code {
    /// What the other side says. A number that we do not use ourselves is `Internal`.
    pub(super) fn of(number: u32) -> Self {
        use Code::*;
        let known = [NoError, Protocol, FlowControl, StreamClosed, FrameSize, Refused, Cancel, Compression, Connect, EnhanceYourCalm];
        known.into_iter().find(|&code| code as u32 == number).unwrap_or(Internal)
    }
}

/// Why a connection cannot go on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Error {
    pub code: Code,
    /// For the log.
    pub reason: &'static str,
}

pub(super) fn error(code: Code, reason: &'static str) -> Error {
    Error { code, reason }
}

pub(super) fn protocol(reason: &'static str) -> Error {
    error(Code::Protocol, reason)
}

/// What the other side may send, on one stream or on all together. What is neither open nor free waits for its reader.
pub(super) struct Credit {
    pub(super) open: u32,
    /// Used and read. The other side hears of it in large steps.
    pub(super) free: u32,
}

impl Credit {
    /// How much has come and was not given back.
    pub(super) fn held(&self, window: u32) -> u32 {
        window - self.open - self.free
    }

    pub(super) fn give_back(&mut self, bytes: u32, window: u32, stream: u32, output: &mut Vec<u8>) {
        self.free += bytes;
        if self.free >= window / 2 {
            output.extend_from_slice(&head(4, WINDOW_UPDATE, 0, stream));
            output.extend_from_slice(&self.free.to_be_bytes());
            self.open += mem::take(&mut self.free);
        }
    }
}

/// Whether a stream has more to send than the other side takes.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Wait {
    No,
    Blocked,
    /// There is room again, and the one who sends knows it.
    Told,
}

impl Wait {
    /// Whether the one who sends has to hear now that there is room again.
    pub(super) fn ends(&mut self, room: i32) -> bool {
        let ends = *self == Self::Blocked && room > 0;
        if ends {
            *self = Self::Told;
        }
        ends
    }
}

struct Stream {
    id: u32,
    credit: Credit,
    /// What we may send. Below zero if the client made its windows smaller.
    window: i32,
    /// What is missing of the body, if the client gave its length.
    left: Option<u64>,
    /// The client has sent everything.
    ended: bool,
    wait: Wait,
    /// Pieces of the body that the server has not read yet.
    pieces: u32,
}

impl Stream {
    fn wake(&mut self, connection_window: i32, handler: &mut impl Handler) {
        if self.wait.ends(self.window.min(connection_window)) {
            handler.writable(self.id);
        }
    }
}

/// The rest of a DATA frame. It is passed on as it comes.
#[derive(Default)]
pub(super) struct Body {
    pub(super) stream: u32,
    pub(super) left: usize,
    pub(super) padding: usize,
    pub(super) end: bool,
}

#[derive(PartialEq)]
enum Closing {
    No,
    /// The client was asked to open no more streams, but may not know it yet.
    Asked,
    /// Streams after the last one are dropped.
    Last,
}

/// The server side of a connection. Send what is in `output` after every call. A call for a stream that is gone does nothing.
pub struct Connection {
    limits: Limits,
    decoder: Decoder,
    encoder: Encoder,
    output: Vec<u8>,
    /// How much of the preface has come.
    preface: usize,
    /// The first frame has come.
    greeted: bool,
    /// The start of a frame whose rest has not come yet.
    partial: Vec<u8>,
    body: Body,
    /// The stream of a header block that goes on in the next frame, whether it ends the request, and what has come of it.
    unfinished: Option<(u32, bool)>,
    block: Vec<u8>,
    /// The open streams in the order of their numbers.
    streams: Vec<Stream>,
    /// The highest number of a stream so far.
    last: u32,
    /// Streams that we ended while the client was still sending. What it sends until it knows is dropped.
    dropped: VecDeque<u32>,
    credit: Credit,
    /// What we may send on all streams together, and on a new one.
    window: i32,
    first_window: i32,
    /// The streams that wait for room. Those who have waited longest come first.
    queue: Vec<u32>,
    /// The unread pieces of all bodies together.
    pieces: u32,
    /// Less than nothing is left if one frame led to more work than the client had earned. The next one of no use then ends the connection.
    patience: isize,
    /// How many more streams may end by a reset that the client sent or caused.
    resets: u32,
    closing: Closing,
    /// So many streams were opened since the client was asked to open no more.
    late: u32,
    /// The client is going to close the connection.
    leaving: bool,
    failed: Option<Error>,
}

impl Connection {
    pub fn new(limits: Limits) -> Self {
        let limits = limits.clamped();
        let settings = [
            (MAX_CONCURRENT_STREAMS, limits.streams),
            (INITIAL_WINDOW_SIZE, limits.stream_window),
            (MAX_HEADER_LIST_SIZE, limits.fields),
            (NO_RFC7540_PRIORITIES, 1),
            (ENABLE_CONNECT_PROTOCOL, 1),
        ];
        let settings = &settings[..if limits.extended_connect { 5 } else { 4 }];
        let mut output = Vec::new();
        write_settings(settings, limits.connection_window, &mut output);
        Self {
            decoder: Decoder::default(),
            encoder: Encoder::default(),
            output,
            preface: 0,
            greeted: false,
            partial: Vec::new(),
            body: Body::default(),
            unfinished: None,
            block: Vec::new(),
            streams: Vec::new(),
            last: 0,
            dropped: VecDeque::new(),
            credit: Credit { open: limits.connection_window, free: 0 },
            window: FIRST_WINDOW as i32,
            first_window: FIRST_WINDOW as i32,
            queue: Vec::new(),
            pieces: 0,
            patience: PATIENCE as isize,
            resets: limits.streams.saturating_mul(4),
            closing: Closing::No,
            late: 0,
            leaving: false,
            failed: None,
            limits,
        }
    }

    /// Reads what came from the client. After an error all streams are gone without a `reset`, and the output says why: send it
    /// and close the connection.
    pub fn receive(&mut self, bytes: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        self.earn(4);
        let result = self.read(bytes, handler);
        self.shrink();
        result.inspect_err(|&error| {
            self.streams.clear();
            self.queue.clear();
            write_goaway(&mut self.output, self.last, error.code);
            self.failed = Some(error);
        })
    }

    /// The server is done with this much of a body, so more of it may come.
    pub fn consumed(&mut self, stream: u32, bytes: usize) {
        if let Some(index) = self.find(stream) {
            let held = self.held(&self.streams[index]);
            let bytes = bytes.min(held as usize) as u32;
            // Nobody counts the pieces that were read, so take their share.
            let stream = &mut self.streams[index];
            let read = (stream.pieces as u64 * bytes as u64).div_ceil(held.max(1) as u64) as u32;
            stream.pieces -= read;
            self.pieces -= read;
            self.give_back(index, bytes);
        }
    }

    /// Sends an answer like 103 that comes before the real one.
    pub fn informational<'a>(&mut self, stream: u32, status: u16, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) {
        if self.find(stream).is_some() {
            self.write_fields(stream, Some(status), fields, false);
        }
    }

    /// Starts the answer. Names may have capital letters, and fields that are about an HTTP/1.1 connection are left out. If the
    /// answer ends before the request, the client is told to stop, and no more comes of that stream.
    pub fn respond<'a>(&mut self, stream: u32, status: u16, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, end: bool) {
        if let Some(index) = self.find(stream) {
            self.write_fields(stream, Some(status), fields, end);
            if end {
                self.finish(index);
            }
        }
    }

    /// How much of a body `send` would take now. If it is 0, only a `send` that finds no room brings a `writable`.
    pub fn capacity(&self, stream: u32) -> usize {
        self.find(stream).map_or(usize::MAX, |index| self.room(index))
    }

    /// Whether the client has no room for more of this body, whatever it has for others.
    pub fn is_shut(&self, stream: u32) -> bool {
        self.find(stream).is_some_and(|index| self.streams[index].window <= 0)
    }

    /// Whether the client takes anything at all at the moment.
    pub fn has_room(&self) -> bool {
        self.window > 0
    }

    /// Sends a part of the body and returns how much of it fits into the windows of the client. If that is not all, there comes a
    /// `writable` for the rest. `end` counts only if everything was taken. A stream that is gone takes everything.
    pub fn send(&mut self, stream: u32, bytes: &[u8], end: bool) -> usize {
        let Some(index) = self.find(stream) else { return bytes.len() };
        let taken = self.room(index).min(bytes.len());
        let all = taken == bytes.len();
        let end = end && all;
        if taken > 0 || end {
            write_data(stream, &bytes[..taken], end, &mut self.output);
        }
        self.window -= taken as i32;
        self.streams[index].window -= taken as i32;
        // Not for a part, or a client that opens its window byte by byte would never tire us. One frame of it can do so for all streams.
        self.earn(taken / 512 + if all { 2 } else { 0 });
        self.patience -= isize::from(!all && (1..512).contains(&taken));
        if end {
            self.finish(index);
            return taken;
        }
        requeue(&mut self.queue, &mut self.streams[index].wait, stream, taken, all);
        taken
    }

    /// Ends the answer with fields after the body. `send` has to have taken all of it.
    pub fn trailers<'a>(&mut self, stream: u32, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) {
        if let Some(index) = self.find(stream) {
            self.write_fields(stream, None, fields, true);
            self.finish(index);
        }
    }

    /// Gives up a stream.
    pub fn reset(&mut self, stream: u32, code: Code) {
        if let Some(index) = self.find(stream) {
            let ended = self.remove(index).ended;
            self.stop(stream, ended, code);
        }
    }

    /// Asks the client to open no more streams. Those that are open or on the way go on until `is_finished`.
    pub fn shutdown(&mut self) {
        if self.closing == Closing::No && self.failed.is_none() {
            self.closing = Closing::Asked;
            write_goaway(&mut self.output, MAX_WINDOW, Code::NoError);
            self.output.extend_from_slice(&head(8, PING, 0, 0));
            self.output.extend_from_slice(&SHUTDOWN);
        }
    }

    /// The streams that cannot go on because the client opens no window, so that the server can limit the time.
    pub fn waiting(&self) -> impl Iterator<Item = u32> {
        self.queue.iter().copied().filter(|&id| self.capacity(id) == 0)
    }

    /// No request is open.
    pub fn is_idle(&self) -> bool {
        self.streams.is_empty()
    }

    /// Nothing more will come: send the output and close the connection.
    pub fn is_finished(&self) -> bool {
        self.streams.is_empty() && (self.leaving || self.closing == Closing::Last || self.failed.is_some())
    }

    /// What has to go to the client. The caller takes out what it has sent.
    pub fn output(&mut self) -> &mut Vec<u8> {
        &mut self.output
    }

    /// A connection that waits for its next request holds no buffer for a frame.
    fn shrink(&mut self) {
        if self.streams.is_empty() && self.partial.is_empty() {
            self.partial = Vec::new();
        }
    }

    fn find(&self, id: u32) -> Option<usize> {
        find(&self.streams, id, |stream| stream.id)
    }

    fn room(&self, index: usize) -> usize {
        self.streams[index].window.min(self.window).max(0) as usize
    }

    /// Splits the input into frames. All but DATA are handled in one piece, in place if they came in one.
    fn read(&mut self, mut bytes: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        let missing = &PREFACE[self.preface..];
        let (start, rest) = bytes.split_at(missing.len().min(bytes.len()));
        if !missing.starts_with(start) {
            return Err(protocol("no HTTP/2 preface"));
        }
        self.preface += start.len();
        bytes = rest;
        while !bytes.is_empty() {
            if self.body.left + self.body.padding > 0 {
                bytes = self.piece(bytes, handler)?;
            } else if self.partial.is_empty() {
                let needed = needed(bytes)?;
                if bytes.len() < needed {
                    self.partial.extend_from_slice(bytes);
                    break;
                }
                let (frame, rest) = bytes.split_at(needed);
                self.frame(frame, handler)?;
                bytes = rest;
            } else if collect(&mut self.partial, &mut bytes)? {
                let mut frame = mem::take(&mut self.partial);
                self.frame(&frame, handler)?;
                frame.clear();
                self.partial = frame;
            }
        }
        Ok(())
    }

    /// Passes on what has come of a DATA frame and returns what follows it.
    fn piece<'a>(&mut self, bytes: &'a [u8], handler: &mut impl Handler) -> Result<&'a [u8], Error> {
        let (data, rest) = bytes.split_at(self.body.left.min(bytes.len()));
        self.body.left -= data.len();
        // The stream may be gone since the frame began. Its room was given back then.
        if let Some(index) = self.find(self.body.stream).filter(|_| !data.is_empty()) {
            self.streams[index].pieces += 1;
            self.pieces += 1;
            if self.pieces > self.limits.connection_window / SMALL_PIECE {
                return Err(error(Code::EnhanceYourCalm, "too many small pieces of bodies"));
            }
            handler.data(self.body.stream, data, self.body.end && self.body.left == 0);
        }
        let padding = self.body.padding.min(rest.len());
        self.body.padding -= padding;
        Ok(&rest[padding..])
    }

    fn frame(&mut self, frame: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        let (start, payload) = frame.split_at(HEAD);
        let (kind, flags) = (start[3], start[4]);
        let id = u32::from_be_bytes([start[5], start[6], start[7], start[8]]) & MAX_WINDOW;
        if !mem::replace(&mut self.greeted, true) && (kind != SETTINGS || flags & ACK != 0) {
            return Err(protocol("the first frame is not SETTINGS"));
        }
        if let Some((stream, end)) = self.unfinished {
            if (kind, id) != (CONTINUATION, stream) {
                return Err(protocol("a frame inside of a header block"));
            }
            self.tire()?;
            return self.fragment(id, end, flags, payload, handler);
        }
        match (kind, id) {
            (DATA | HEADERS | PRIORITY | RST_STREAM, 0) | (SETTINGS | PING | GOAWAY | PRIORITY_UPDATE, 1..) => {
                Err(protocol("a frame on the wrong stream"))
            }
            (DATA, _) => {
                let length = u32::from_be_bytes([0, start[0], start[1], start[2]]) as usize;
                self.data(id, flags, length, payload.first().map_or(0, |&padding| usize::from(padding) + 1), handler)
            }
            (HEADERS, _) => self.fragment(id, flags & END_STREAM != 0, flags, header_block(id, flags, payload)?, handler),
            (PRIORITY, _) => {
                check_priority(id, &exact(payload)?)?;
                self.tire()
            }
            (RST_STREAM, _) => {
                exact::<4>(payload)?;
                match self.find(id) {
                    Some(index) => {
                        self.remove(index);
                        handler.reset(id);
                        self.count_reset()
                    }
                    None => self.check_opened(id),
                }
            }
            (SETTINGS, _) if flags & ACK != 0 => {
                exact::<0>(payload)?;
                self.tire()
            }
            (SETTINGS, _) => self.settings(payload, handler),
            (PING, _) => {
                let data: [u8; 8] = exact(payload)?;
                if flags & ACK == 0 {
                    self.output.extend_from_slice(&head(8, PING, ACK, 0));
                    self.output.extend_from_slice(&data);
                } else if data == SHUTDOWN && self.closing == Closing::Asked {
                    self.closing = Closing::Last;
                    write_goaway(&mut self.output, self.last, Code::NoError);
                }
                self.tire()
            }
            (GOAWAY, _) => {
                payload.first_chunk::<8>().ok_or(error(Code::FrameSize, "GOAWAY that is too short"))?;
                self.leaving = true;
                self.tire()
            }
            (WINDOW_UPDATE, _) => {
                let step = u32::from_be_bytes(exact(payload)?) & MAX_WINDOW;
                self.window_update(id, step as i32, handler)
            }
            (PUSH_PROMISE | CONTINUATION, _) => Err(protocol("a frame that a client must not send here")),
            (PRIORITY_UPDATE, _) => {
                let (stream, value) = payload.split_first_chunk().ok_or(error(Code::FrameSize, "PRIORITY_UPDATE that is too short"))?;
                let stream = u32::from_be_bytes(*stream) & MAX_WINDOW;
                if stream == 0 {
                    return Err(protocol("PRIORITY_UPDATE for no stream"));
                }
                // For a request that has not come yet it does not count.
                if self.find(stream).is_some() {
                    handler.prioritized(stream, Priority::default().read(value));
                }
                self.tire()
            }
            _ => self.tire(),
        }
    }

    /// The head of a DATA frame. `padding` includes the byte with its length.
    fn data(&mut self, id: u32, flags: u8, length: usize, padding: usize, handler: &mut impl Handler) -> Result<(), Error> {
        let end = flags & END_STREAM != 0;
        let left = length.checked_sub(padding).ok_or(protocol("more padding than the frame has"))?;
        let size = length as u32;
        self.credit.open = self.credit.open.checked_sub(size).ok_or(error(Code::FlowControl, "more DATA than the connection allows"))?;
        if left == 0 && !end {
            self.tire()?;
        }
        self.body = Body { stream: id, left, padding: padding.saturating_sub(1), end };
        let Some(index) = self.find(id) else {
            if !self.is_dropped(id) {
                self.check_opened(id)?;
                return Err(error(Code::StreamClosed, "DATA on a closed stream"));
            }
            self.credit.give_back(size, self.limits.connection_window, 0, &mut self.output);
            return Ok(());
        };
        let stream = &mut self.streams[index];
        if stream.ended {
            return Err(error(Code::StreamClosed, "DATA after the end of a request"));
        }
        let code = if size > stream.credit.open { Code::FlowControl } else { Code::Protocol };
        if code == Code::FlowControl || !count(&mut stream.left, left, end) {
            self.credit.give_back(size, self.limits.connection_window, 0, &mut self.output);
            self.remove(index);
            handler.reset(id);
            return self.refuse(id, end, code);
        }
        stream.credit.open -= size;
        stream.ended = end;
        self.give_back(index, padding as u32);
        if left == 0 && end {
            handler.data(id, &[], true);
        }
        Ok(())
    }

    /// A header block or a part of it.
    fn fragment(&mut self, id: u32, end: bool, flags: u8, part: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        if self.unfinished.is_none() && flags & END_HEADERS != 0 {
            return self.fields(id, end, part, handler);
        }
        let block = gather(&mut self.block, part, flags, self.limits.fields)?;
        self.unfinished = block.is_none().then_some((id, end));
        block.map_or(Ok(()), |block| self.fields(id, end, &block, handler))
    }

    /// The fields of a request, or those after its body.
    fn fields(&mut self, id: u32, end: bool, block: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        let open = if id > self.last { None } else { self.find(id) };
        let dropped = open.is_none() && self.is_dropped(id);
        if let Some(index) = open {
            if self.streams[index].ended {
                return Err(error(Code::StreamClosed, "HEADERS after the end of a request"));
            }
        } else if !dropped && id == self.last {
            return Err(error(Code::StreamClosed, "HEADERS on a closed stream"));
        } else if !dropped && (id < self.last || id.is_multiple_of(2)) {
            return Err(protocol("a wrong number for a new stream"));
        }
        // Also for a stream that nobody wants: later blocks build on this one.
        let fields = self.decoder.decode(block, self.limits.fields as usize);
        let fields = fields.map_err(|Invalid(reason)| error(Code::Compression, reason))?;
        if dropped {
            return self.tire();
        }

        if let Some(index) = open {
            let complete = end && count(&mut self.streams[index].left, 0, true);
            if let Some(fields) = fields.filter(|fields| complete && check_trailers(fields).is_ok()) {
                self.streams[index].ended = true;
                handler.trailers(id, fields);
                return Ok(());
            }
            self.remove(index);
            handler.reset(id);
            return self.refuse(id, end, Code::Protocol);
        }

        self.last = id;
        if self.closing == Closing::Asked {
            // It may not know yet that it was asked to leave, but not for ever.
            self.late += 1;
            if self.late > self.limits.streams {
                self.closing = Closing::Last;
                write_goaway(&mut self.output, id, Code::NoError);
            }
        }
        if self.streams.len() >= self.limits.streams as usize {
            return self.refuse(id, end, Code::Refused);
        }
        let Some(mut fields) = fields else {
            self.write_fields(id, Some(431), [], true);
            if !end {
                self.stop(id, false, Code::NoError);
            }
            return self.tire();
        };
        let left = match check_request(&mut fields, self.limits.extended_connect) {
            Ok(length) if !end || length.unwrap_or(0) == 0 => length,
            _ => return self.refuse(id, end, Code::Protocol),
        };
        self.earn(4);
        let credit = Credit { open: self.limits.stream_window, free: 0 };
        self.streams.push(Stream { id, credit, window: self.first_window, left, ended: end, wait: Wait::No, pieces: 0 });
        handler.request(id, fields, left, end);
        Ok(())
    }

    fn settings(&mut self, payload: &[u8], handler: &mut impl Handler) -> Result<(), Error> {
        let first_window = read_settings(payload, self.first_window, &mut self.encoder, |_, _| Ok(()))?;
        // Only the last value counts, or one frame could go through all streams thousands of times.
        let change = first_window - self.first_window;
        self.first_window = first_window;
        for stream in &mut self.streams {
            stream.window = widen(stream.window, change)?;
        }
        self.output.extend_from_slice(&head(0, SETTINGS, ACK, 0));
        self.wake(handler);
        self.tire()
    }

    fn window_update(&mut self, id: u32, step: i32, handler: &mut impl Handler) -> Result<(), Error> {
        if step == 0 {
            return Err(protocol("WINDOW_UPDATE with nothing in it"));
        }
        if id == 0 {
            self.window = widen(self.window, step)?;
            self.wake(handler);
        } else if let Some(index) = self.find(id) {
            let stream = &mut self.streams[index];
            let Ok(window) = widen(stream.window, step) else {
                let ended = self.remove(index).ended;
                handler.reset(id);
                return self.refuse(id, ended, Code::FlowControl);
            };
            stream.window = window;
            stream.wake(self.window, handler);
        } else {
            return self.check_opened(id);
        }
        self.tire()
    }

    fn wake(&mut self, handler: &mut impl Handler) {
        for place in 0..self.queue.len() {
            if let Some(index) = self.find(self.queue[place]) {
                self.streams[index].wake(self.window, handler);
            }
        }
    }

    /// Whether the client could not know yet that nobody reads this stream.
    fn is_dropped(&self, id: u32) -> bool {
        self.closing == Closing::Last && id > self.last && id % 2 == 1 || self.dropped.contains(&id)
    }

    /// A frame about a stream that is gone has no use, but may have been on the way. One that never was is an error.
    fn check_opened(&mut self, id: u32) -> Result<(), Error> {
        if (id.is_multiple_of(2) || id > self.last) && !self.is_dropped(id) {
            return Err(protocol("a frame on a stream that was never opened"));
        }
        self.tire()
    }

    /// Takes a frame that is of no use for a request or an answer. A flood of them ends the connection.
    fn tire(&mut self) -> Result<(), Error> {
        self.patience -= 1;
        if self.patience < 0 { Err(error(Code::EnhanceYourCalm, "too many frames without use")) } else { Ok(()) }
    }

    fn earn(&mut self, patience: usize) {
        self.patience = (self.patience + patience as isize).min(MAX_PATIENCE as isize);
    }

    /// Every reset may leave work behind in the server, so there cannot be many more of them than answers.
    fn count_reset(&mut self) -> Result<(), Error> {
        self.resets = self.resets.checked_sub(1).ok_or(error(Code::EnhanceYourCalm, "too many resets"))?;
        Ok(())
    }

    /// Resets a stream that is not in the list, because of what the client did.
    fn refuse(&mut self, id: u32, ended: bool, code: Code) -> Result<(), Error> {
        self.stop(id, ended, code);
        self.count_reset()
    }

    fn stop(&mut self, id: u32, ended: bool, code: Code) {
        write_reset(&mut self.output, id, code);
        if !ended {
            if self.dropped.len() >= 2 * self.limits.streams as usize {
                self.dropped.pop_front();
            }
            self.dropped.push_back(id);
        }
    }

    /// The answer is complete.
    fn finish(&mut self, index: usize) {
        self.resets = self.resets.saturating_add(1).min(self.limits.streams.saturating_mul(4));
        let Stream { id, ended, .. } = self.remove(index);
        if !ended {
            self.stop(id, false, Code::NoError);
        }
    }

    fn remove(&mut self, index: usize) -> Stream {
        let stream = self.streams.remove(index);
        // The room that its body took would be lost for the others.
        self.credit.give_back(self.held(&stream), self.limits.connection_window, 0, &mut self.output);
        self.pieces -= stream.pieces;
        if stream.wait != Wait::No {
            self.queue.retain(|&id| id != stream.id);
        }
        self.shrink();
        stream
    }

    /// How much of the body the server has not consumed.
    fn held(&self, stream: &Stream) -> u32 {
        stream.credit.held(self.limits.stream_window)
    }

    fn give_back(&mut self, index: usize, bytes: u32) {
        let Stream { id, credit, ended, .. } = &mut self.streams[index];
        if *ended {
            credit.free += bytes;
        } else {
            credit.give_back(bytes, self.limits.stream_window, *id, &mut self.output);
        }
        self.credit.give_back(bytes, self.limits.connection_window, 0, &mut self.output);
    }

    fn write_fields<'a>(&mut self, id: u32, status: Option<u16>, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, end: bool) {
        write_fields(&mut self.encoder, &mut self.output, id, status, fields, end);
    }
}

pub(super) fn head(length: usize, kind: u8, flags: u8, stream: u32) -> [u8; HEAD] {
    let [_, a, b, c] = (length as u32).to_be_bytes();
    let [d, e, f, g] = stream.to_be_bytes();
    [a, b, c, kind, flags, d, e, f, g]
}

/// How much of a frame has to be there before it can be handled: all of it, but of DATA only the start.
pub(super) fn needed(start: &[u8]) -> Result<usize, Error> {
    let Some(&[a, b, c, kind, flags, ..]) = start.first_chunk::<HEAD>() else { return Ok(HEAD) };
    let length = u32::from_be_bytes([0, a, b, c]) as usize;
    let needed = if kind == DATA { usize::from(flags & PADDED != 0) } else { length };
    if length > MAX_FRAME || length < needed {
        return Err(error(Code::FrameSize, "a frame with a wrong length"));
    }
    Ok(HEAD + needed)
}

pub(super) fn exact<const N: usize>(payload: &[u8]) -> Result<[u8; N], Error> {
    payload.try_into().map_err(|_| error(Code::FrameSize, "a frame with a wrong length"))
}

/// Priorities have no effect, but a wrong one shows a broken client.
fn check_priority(id: u32, &[a, b, c, d, _]: &[u8; 5]) -> Result<(), Error> {
    if u32::from_be_bytes([a, b, c, d]) & MAX_WINDOW == id {
        return Err(protocol("a stream that depends on itself"));
    }
    Ok(())
}

pub(super) fn widen(window: i32, change: i32) -> Result<i32, Error> {
    window.checked_add(change).ok_or(error(Code::FlowControl, "a window that is too large"))
}

/// Adds to the start of a frame what has come of the rest. True once there is enough of it.
pub(super) fn collect(partial: &mut Vec<u8>, bytes: &mut &[u8]) -> Result<bool, Error> {
    let missing = needed(partial)? - partial.len();
    let (start, rest) = bytes.split_at(missing.min(bytes.len()));
    partial.extend_from_slice(start);
    *bytes = rest;
    // With the head complete, more may be needed.
    Ok(needed(partial)? == partial.len())
}

/// The numbers of streams go up by two, so the distance to the first one says where a stream is.
pub(super) fn find<S>(streams: &[S], id: u32, number: impl Fn(&S) -> u32) -> Option<usize> {
    let guess = id.checked_sub(number(streams.first()?))? as usize / 2;
    if streams.get(guess).is_some_and(|stream| number(stream) == id) {
        return Some(guess);
    }
    // With gaps between the numbers it is further to the front.
    streams[..guess.min(streams.len())].binary_search_by_key(&id, number).ok()
}

/// Counts a part of a body. False if it does not fit the length that was given.
pub(super) fn count(left: &mut Option<u64>, size: usize, end: bool) -> bool {
    let Some(left) = left else { return true };
    let fits = size as u64 <= *left;
    *left = left.saturating_sub(size as u64);
    fits && (!end || *left == 0)
}

/// Remembers after a `send` who waits for room.
pub(super) fn requeue(queue: &mut Vec<u32>, wait: &mut Wait, stream: u32, taken: usize, all: bool) {
    let before = mem::replace(wait, if all { Wait::No } else { Wait::Blocked });
    // Who got nothing keeps its place, or the first one would take all the room each time.
    if before != Wait::No && (all || taken > 0) {
        queue.retain(|&id| id != stream);
    }
    if !all && (before == Wait::No || taken > 0) {
        queue.push(stream);
    }
}

/// The header block in a HEADERS frame, without the padding and the priority.
pub(super) fn header_block(id: u32, flags: u8, payload: &[u8]) -> Result<&[u8], Error> {
    let mut block = payload;
    if flags & PADDED != 0 {
        let (&padding, rest) = payload.split_first().ok_or(error(Code::FrameSize, "HEADERS that are too short"))?;
        let length = rest.len().checked_sub(padding.into()).ok_or(protocol("more padding than the frame has"))?;
        block = &rest[..length];
    }
    if flags & WITH_PRIORITY != 0 {
        let (priority, rest) = block.split_first_chunk().ok_or(error(Code::FrameSize, "HEADERS that are too short"))?;
        check_priority(id, priority)?;
        block = rest;
    }
    Ok(block)
}

/// Adds a part to a header block and returns the block once it is complete.
pub(super) fn gather(block: &mut Vec<u8>, part: &[u8], flags: u8, limit: u32) -> Result<Option<Vec<u8>>, Error> {
    // What is over the limit is still read, as later blocks build on it. But not without end.
    if block.len() + part.len() > (limit as usize).saturating_mul(4) {
        return Err(error(Code::EnhanceYourCalm, "a header block without end"));
    }
    block.extend_from_slice(part);
    Ok((flags & END_HEADERS != 0).then(|| mem::take(block)))
}

/// Reads the settings of the other side and returns how much it takes on a new stream. `other` gets what only one side needs.
pub(super) fn read_settings(
    payload: &[u8],
    mut first_window: i32,
    encoder: &mut Encoder,
    mut other: impl FnMut(u16, u32) -> Result<(), Error>,
) -> Result<i32, Error> {
    let (settings, []) = payload.as_chunks::<6>() else { return Err(error(Code::FrameSize, "a frame with a wrong length")) };
    for &[high, low, ref value @ ..] in settings {
        let (name, value) = (u16::from_be_bytes([high, low]), u32::from_be_bytes(*value));
        match name {
            HEADER_TABLE_SIZE => encoder.resize(value as usize),
            ENABLE_PUSH | NO_RFC7540_PRIORITIES if value > 1 => return Err(protocol("a setting that is neither 0 nor 1")),
            INITIAL_WINDOW_SIZE => {
                first_window = i32::try_from(value).map_err(|_| error(Code::FlowControl, "a window that is too large"))?
            }
            MAX_FRAME_SIZE if !(1 << 14..1 << 24).contains(&value) => return Err(protocol("a wrong size for frames")),
            _ => other(name, value)?,
        }
    }
    Ok(first_window)
}

/// The first frames of a side: its settings, and the window of the connection if that is larger than every one is at first.
pub(super) fn write_settings(settings: &[(u16, u32)], connection_window: u32, output: &mut Vec<u8>) {
    output.extend_from_slice(&head(settings.len() * 6, SETTINGS, 0, 0));
    for (name, value) in settings {
        output.extend_from_slice(&name.to_be_bytes());
        output.extend_from_slice(&value.to_be_bytes());
    }
    if connection_window > FIRST_WINDOW {
        output.extend_from_slice(&head(4, WINDOW_UPDATE, 0, 0));
        output.extend_from_slice(&(connection_window - FIRST_WINDOW).to_be_bytes());
    }
}

/// A part of a body in as many frames as it needs.
pub(super) fn write_data(stream: u32, bytes: &[u8], end: bool, output: &mut Vec<u8>) {
    output.reserve(bytes.len() + (bytes.len() / MAX_FRAME + 1) * HEAD);
    let mut rest = bytes;
    loop {
        let (part, after) = rest.split_at(rest.len().min(MAX_FRAME));
        let flags = if end && after.is_empty() { END_STREAM } else { 0 };
        output.extend_from_slice(&head(part.len(), DATA, flags, stream));
        output.extend_from_slice(part);
        rest = after;
        if rest.is_empty() {
            break;
        }
    }
}

pub(super) fn write_reset(output: &mut Vec<u8>, stream: u32, code: Code) {
    output.extend_from_slice(&head(4, RST_STREAM, 0, stream));
    output.extend_from_slice(&(code as u32).to_be_bytes());
}

pub(super) fn write_goaway(output: &mut Vec<u8>, last: u32, code: Code) {
    output.extend_from_slice(&head(8, GOAWAY, 0, 0));
    output.extend_from_slice(&last.to_be_bytes());
    output.extend_from_slice(&(code as u32).to_be_bytes());
}

/// A header block in as many frames as it needs, without the fields that are about an HTTP/1.1 connection.
pub(super) fn write_fields<'a>(
    encoder: &mut Encoder,
    output: &mut Vec<u8>,
    id: u32,
    status: Option<u16>,
    fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    end: bool,
) {
    let start = output.len();
    let block = start + HEAD;
    output.extend_from_slice(&[0; HEAD]);
    encoder.start(output);
    if let Some(status) = status {
        encoder.status(status, output);
    }
    for (name, value) in fields {
        if !is_about_connection(name) {
            encoder.field(name, value, output);
        }
    }
    let flags = if end { END_STREAM } else { 0 };
    let length = output.len() - block;
    if length <= MAX_FRAME {
        output[start..block].copy_from_slice(&head(length, HEADERS, flags | END_HEADERS, id));
        return;
    }
    let rest = output.split_off(block + MAX_FRAME);
    output[start..block].copy_from_slice(&head(MAX_FRAME, HEADERS, flags, id));
    let mut parts = rest.chunks(MAX_FRAME).peekable();
    while let Some(part) = parts.next() {
        let flags = if parts.peek().is_none() { END_HEADERS } else { 0 };
        output.extend_from_slice(&head(part.len(), CONTINUATION, flags, id));
        output.extend_from_slice(part);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const LIMITS: Limits = Limits { streams: 10, stream_window: 0, connection_window: 100_000, fields: 4096, extended_connect: false };
    const NONE: [(&[u8], &[u8]); 0] = [];

    /// Every event as a line, with the pieces of a body in one.
    #[derive(Default)]
    pub struct Log(pub Vec<String>);

    impl Handler for Log {
        fn request(&mut self, stream: u32, fields: Fields, length: Option<u64>, end: bool) {
            self.0.push(format!("request {stream} {} {length:?} {end}", String::from_utf8_lossy(fields.get(b":method").unwrap())));
        }
        fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
            let start = format!("data {stream} ");
            if !self.0.last().is_some_and(|last| last.starts_with(&start)) {
                self.0.push(start);
            }
            let line = self.0.last_mut().unwrap();
            line.push_str(&String::from_utf8_lossy(bytes));
            line.push_str(if end { " end" } else { "" });
        }
        fn trailers(&mut self, stream: u32, fields: Fields) {
            self.0.push(format!("trailers {stream} {}", show(&fields)));
        }
        fn reset(&mut self, stream: u32) {
            self.0.push(format!("reset {stream}"));
        }
        fn writable(&mut self, stream: u32) {
            self.0.push(format!("writable {stream}"));
        }
    }

    pub fn show(fields: &Fields) -> String {
        let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
        fields.iter().map(|(name, value)| text(name) + "=" + &text(value)).collect::<Vec<_>>().join(" ")
    }

    pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        [&head(payload.len(), kind, flags, stream)[..], payload].concat()
    }

    pub fn window_update(stream: u32, step: u32) -> Vec<u8> {
        frame(WINDOW_UPDATE, 0, stream, &step.to_be_bytes())
    }

    pub fn setting(name: u16, value: u32) -> Vec<u8> {
        frame(SETTINGS, 0, 0, &[&name.to_be_bytes()[..], &value.to_be_bytes()].concat())
    }

    /// The other side, with a server that has seen its first SETTINGS.
    struct Client {
        server: Connection,
        log: Log,
        encoder: Encoder,
        decoder: Decoder,
    }

    impl Client {
        fn new(limits: Limits) -> Self {
            let (encoder, decoder) = (Encoder::default(), Decoder::default());
            let mut client = Self { server: Connection::new(limits), log: Log::default(), encoder, decoder };
            client.give(&[PREFACE, &frame(SETTINGS, 0, 0, &[])].concat());
            assert_eq!(client.output().last().unwrap(), "SETTINGS 0 1");
            client
        }

        fn receive(&mut self, bytes: &[u8]) -> Result<(), Error> {
            self.server.receive(bytes, &mut self.log)
        }

        fn give(&mut self, bytes: &[u8]) {
            self.receive(bytes).unwrap();
        }

        fn block(&mut self, fields: &[(&str, &str)]) -> Vec<u8> {
            let mut block = Vec::new();
            self.encoder.start(&mut block);
            fields.iter().for_each(|(name, value)| self.encoder.field(name.as_bytes(), value.as_bytes(), &mut block));
            block
        }

        /// The frame of a request. A GET has no body.
        fn request(&mut self, stream: u32, method: &str, more: &[(&str, &str)]) -> Vec<u8> {
            let first = [(":method", method), (":scheme", "https"), (":authority", "a.example"), (":path", "/")];
            let block = self.block(&[&first, more].concat());
            frame(HEADERS, END_HEADERS | if method == "GET" { END_STREAM } else { 0 }, stream, &block)
        }

        fn open(&mut self, stream: u32, method: &str, more: &[(&str, &str)]) {
            let request = self.request(stream, method, more);
            self.give(&request);
        }

        fn events(&mut self) -> Vec<String> {
            mem::take(&mut self.log.0)
        }

        /// Every frame as a line: its kind, stream, flags, and then the fields, the length of DATA, or numbers.
        fn output(&mut self) -> Vec<String> {
            const KINDS: [&str; 10] =
                ["DATA", "HEADERS", "", "RST_STREAM", "SETTINGS", "", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"];
            let (output, mut rest) = (mem::take(self.server.output()), 0);
            let (mut lines, mut block) = (Vec::new(), Vec::new());
            while rest < output.len() {
                let start = &output[rest..];
                let length = u32::from_be_bytes([0, start[0], start[1], start[2]]) as usize;
                let (kind, flags, payload) = (start[3], start[4], &start[HEAD..HEAD + length]);
                assert!(length <= MAX_FRAME);
                rest += HEAD + length;
                let mut line =
                    format!("{} {} {flags}", KINDS[usize::from(kind)], u32::from_be_bytes([start[5], start[6], start[7], start[8]]));
                match kind {
                    DATA => line += &format!(" {length}"),
                    HEADERS | CONTINUATION => {
                        block.extend_from_slice(payload);
                        if flags & END_HEADERS != 0 {
                            line = line + " " + &show(&self.decoder.decode(&mem::take(&mut block), 100_000).unwrap().unwrap());
                        }
                    }
                    _ => payload.as_chunks().0.iter().for_each(|number| line += &format!(" {}", u32::from_be_bytes(*number))),
                }
                lines.push(line);
            }
            lines
        }

        /// What the client may send now or once it hears of it.
        fn credit(&self) -> u32 {
            self.server.credit.open + self.server.credit.free
        }
    }

    #[test]
    fn starts_with_settings() {
        let mut server = Connection::new(Limits { extended_connect: true, ..LIMITS });
        let settings = [[0, 3, 0, 0, 0, 10], [0, 4, 0, 0, 255, 255], [0, 6, 0, 0, 16, 0], [0, 9, 0, 0, 0, 1], [0, 8, 0, 0, 0, 1]];
        assert_eq!(*server.output(), [frame(SETTINGS, 0, 0, &settings.concat()), window_update(0, 100_000 - 65535)].concat());
        assert_eq!(server.receive(b"PRI * HTTP/1", &mut Log::default()).unwrap_err().code, Code::Protocol);
        let first = [PREFACE, &frame(PING, 0, 0, &[0; 8])].concat();
        assert_eq!(Connection::new(LIMITS).receive(&first, &mut Log::default()).unwrap_err().code, Code::Protocol);
    }

    #[test]
    fn answers() {
        let mut client = Client::new(LIMITS);
        client.open(1, "GET", &[]);
        client.open(3, "POST", &[("content-length", "3")]);
        assert_eq!(client.events(), ["request 1 GET None true", "request 3 POST Some(3) false"]);
        client.server.informational(1, 103, [(&b"link"[..], &b"</a.css>"[..])]);
        client.server.respond(1, 200, [(&b"Content-Type"[..], &b"text/html"[..]), (b"Connection", b"close")], false);
        assert_eq!(client.server.send(1, &[b'a'; 20_000], false), 20_000);
        assert_eq!(client.server.send(1, b"", true), 0);
        let expected = [
            "HEADERS 1 4 :status=103 link=</a.css>",
            "HEADERS 1 4 :status=200 content-type=text/html",
            "DATA 1 0 16384",
            "DATA 1 0 3616",
            "DATA 1 1 0",
        ];
        assert_eq!(client.output(), expected);

        let long = [b'~'; 40_000];
        client.give(&frame(DATA, END_STREAM, 3, b"abc"));
        client.server.respond(3, 404, [(&b"x"[..], &long[..])], false);
        client.server.trailers(3, [(&b"sum"[..], &b"1"[..])]);
        let output = client.output();
        assert_eq!((output[0].as_str(), output.last().unwrap().as_str()), ("HEADERS 3 0", "HEADERS 3 5 sum=1"));
        assert_eq!(output[output.len() - 2].len(), "CONTINUATION 3 4 :status=404 x=".len() + 40_000);
        assert!(client.server.is_idle() && !client.server.is_finished());

        client.server.respond(1, 200, NONE, true);
        client.server.reset(3, Code::Cancel);
        client.server.consumed(3, 3);
        assert_eq!((client.server.send(1, b"abc", true), client.output()), (3, vec![]));
        client.give(&frame(GOAWAY, 0, 0, &[0; 8]));
        assert!(client.server.is_finished());
    }

    /// Frames of all kinds that are correct, and then one that is not.
    fn mixed(client: &mut Client) -> Vec<u8> {
        let block = client.request(1, "POST", &[("content-length", "11"), ("cookie", "a=1"), ("cookie", "b=2")]).split_off(HEAD);
        let start = [&[3, 0, 0, 0, 0, 9][..], &block[..5], &[0; 3]].concat();
        // Blocks are written in the order in which they are sent, because each builds on those before.
        let (get, put) = (client.request(3, "GET", &[("accept", "*/*")]), client.request(5, "PUT", &[]));
        let end = client.block(&[("sum", "1")]);
        [
            frame(HEADERS, PADDED | WITH_PRIORITY, 1, &start),
            frame(CONTINUATION, 0, 1, &block[5..6]),
            frame(CONTINUATION, END_HEADERS, 1, &block[6..]),
            frame(DATA, PADDED, 1, b"\x04hello \0\0\0\0"),
            get,
            frame(0xaa, 0xff, 9, b"unknown"),
            frame(PRIORITY, 0, 7, &[0; 5]),
            // For a request that is there, and for one that is not.
            frame(PRIORITY_UPDATE, 0, 0, &[0, 0, 0, 1, b'u', b'=', b'0']),
            frame(PRIORITY_UPDATE, 0, 0, &[0, 0, 0, 99]),
            put,
            frame(DATA, 0, 1, b"world"),
            frame(PING, 0, 0, b"\0\0\0\x01\0\0\0\x02"),
            frame(HEADERS, END_HEADERS | END_STREAM, 1, &end),
            frame(DATA, END_STREAM | PADDED, 5, &[2, 0, 0]),
            frame(RST_STREAM, 0, 3, &[0; 4]),
            setting(MAX_FRAME_SIZE, 1),
        ]
        .concat()
    }

    #[test]
    fn reads_the_same_however_the_input_is_cut() {
        for size in [1, 2, 3, 7, 100, usize::MAX] {
            let mut client = Client::new(LIMITS);
            let result = mixed(&mut client).chunks(size).try_for_each(|part| client.receive(part));
            assert_eq!(result.unwrap_err().code, Code::Protocol);
            let events = ["request 1 POST Some(11) false", "data 1 hello ", "request 3 GET None true", "request 5 PUT None false"];
            assert_eq!(client.events(), [&events[..], &["data 1 world", "trailers 1 sum=1", "data 5  end", "reset 3"]].concat(), "{size}");
            assert_eq!(client.output(), ["PING 0 1 1 2", "GOAWAY 0 0 5 1"]);
        }
    }

    #[test]
    fn sends_what_the_windows_allow() {
        let mut client = Client::new(LIMITS);
        client.give(&setting(INITIAL_WINDOW_SIZE, 10));
        for stream in [1, 3, 5] {
            client.open(stream, "GET", &[]);
            client.server.respond(stream, 200, NONE, false);
        }
        client.events();
        assert_eq!([1, 3, 1].map(|stream| client.server.send(stream, &[0; 30], true)), [10, 10, 0]);
        assert_eq!(client.server.waiting().collect::<Vec<_>>(), [1, 3]);
        client.give(&window_update(3, 5));
        client.give(&window_update(3, 5));
        assert_eq!((client.events(), client.server.capacity(3)), (vec!["writable 3".to_string()], 10));
        client.give(&setting(INITIAL_WINDOW_SIZE, 0));
        assert_eq!((client.server.capacity(1), client.server.send(3, &[0; 20], true)), (0, 0));

        // The connection is the limit now. Who got something goes to the back.
        client.give(&setting(INITIAL_WINDOW_SIZE, 1_000_000));
        assert_eq!(client.events(), ["writable 1", "writable 3"]);
        assert_eq!([1, 3, 5].map(|stream| client.server.send(stream, &[0; 70_000], true)), [65515, 0, 0]);
        client.give(&window_update(0, 7));
        assert_eq!(client.events(), ["writable 3", "writable 1", "writable 5"]);
        client.output();
        assert_eq!([3, 1, 5].map(|stream| client.server.send(stream, &[0; 7], true)), [7, 0, 0]);
        assert_eq!(client.output(), ["DATA 3 1 7"]);
        client.give(&frame(RST_STREAM, 0, 1, &[0; 4]));
        client.give(&window_update(0, 1));
        assert_eq!(client.events(), ["reset 1", "writable 5"]);
    }

    #[test]
    fn opens_the_windows_again() {
        let mut client = Client::new(LIMITS);
        client.open(1, "POST", &[]);
        (0..3).for_each(|_| client.give(&frame(DATA, 0, 1, &[0; 16_000])));
        client.server.consumed(1, 30_000);
        assert!(client.output().is_empty());
        client.server.consumed(1, 10_000);
        assert_eq!((client.output(), client.credit()), (vec!["WINDOW_UPDATE 1 0 40000".to_string()], 92_000));
        client.server.consumed(1, 1_000_000);
        assert_eq!((client.output(), client.credit()), (vec![], 100_000));

        // What the server still has when a stream ends, what comes after that, and padding are not lost.
        client.give(&frame(DATA, PADDED, 1, &[200; 1000]));
        assert_eq!(client.credit(), 100_000 - 799);
        client.give(&frame(DATA, 0, 1, &[0; 500])[..200]);
        client.events();
        client.server.reset(1, Code::Cancel);
        assert_eq!((client.output(), client.credit()), (vec!["RST_STREAM 1 0 8".to_string()], 100_000));
        client.give(&[0; 309]);
        client.give(&[frame(DATA, 0, 1, &[0; 500]), window_update(1, 1), frame(RST_STREAM, 0, 1, &[0; 4])].concat());
        assert_eq!((client.events(), client.credit()), (vec![], 100_000));

        // An answer before the end of the request.
        client.open(3, "POST", &[]);
        client.give(&frame(DATA, 0, 3, b"abc"));
        client.server.respond(3, 413, NONE, true);
        client.give(&frame(DATA, END_STREAM, 3, b"def"));
        assert_eq!(client.events(), ["request 3 POST None false", "data 3 abc"]);
        let expected = ["WINDOW_UPDATE 0 0 50000", "HEADERS 3 5 :status=413", "RST_STREAM 3 0 0"];
        assert_eq!((client.output(), client.credit()), (expected.map(String::from).to_vec(), 100_000));
    }

    #[test]
    fn shuts_down() {
        let mut client = Client::new(LIMITS);
        client.open(1, "GET", &[]);
        client.server.shutdown();
        client.server.shutdown();
        let [first, second] = [&SHUTDOWN[..4], &SHUTDOWN[4..]].map(|half| u32::from_be_bytes(half.try_into().unwrap()));
        assert_eq!(client.output(), ["GOAWAY 0 0 2147483647 0".to_string(), format!("PING 0 0 {first} {second}")]);
        client.open(3, "GET", &[]);
        client.give(&frame(PING, ACK, 0, &SHUTDOWN));
        client.open(5, "POST", &[]);
        client.give(&frame(DATA, END_STREAM, 5, b"abc"));
        assert_eq!((client.events().len(), client.output(), client.credit()), (2, vec!["GOAWAY 0 0 3 0".to_string()], 100_000));
        client.server.respond(1, 200, NONE, true);
        assert!(!client.server.is_finished());
        client.server.respond(3, 200, NONE, true);
        assert!(client.server.is_finished());
    }

    #[test]
    fn ends_the_connection_after_an_error() {
        let mut headers = Client::new(LIMITS).request(7, "GET", &[]);
        headers[4] = 0;
        use Code::*;
        let cases = [
            (frame(DATA, 0, 0, b"a"), Protocol),
            (frame(DATA, 0, 7, b"a"), Protocol),
            (frame(DATA, 0, 3, b"a"), StreamClosed),
            (frame(DATA, 0, 5, b"a"), StreamClosed),
            (frame(DATA, PADDED, 1, &[1]), Protocol),
            (frame(DATA, PADDED, 1, &[]), FrameSize),
            (frame(DATA, 0, 1, &[0; MAX_FRAME + 1]), FrameSize),
            (frame(HEADERS, 5, 0, &[0x82]), Protocol),
            (frame(HEADERS, 5, 2, &[0x82]), Protocol),
            (frame(HEADERS, 5, 3, &[0x82]), StreamClosed),
            (frame(HEADERS, 5, 5, &[0x82]), StreamClosed),
            (frame(HEADERS, 5, 7, &[0x80]), Compression),
            (frame(HEADERS, 5 | PADDED, 7, &[]), FrameSize),
            (frame(HEADERS, 5 | PADDED, 7, &[2, 0x82]), Protocol),
            (frame(HEADERS, 5 | WITH_PRIORITY, 7, &[0; 4]), FrameSize),
            (frame(HEADERS, 5 | WITH_PRIORITY, 7, &[0, 0, 0, 7, 0]), Protocol),
            ([headers.clone(), frame(PING, 0, 0, &[0; 8])].concat(), Protocol),
            ([headers, frame(CONTINUATION, END_HEADERS, 9, &[])].concat(), Protocol),
            (frame(CONTINUATION, END_HEADERS, 1, &[]), Protocol),
            (frame(PRIORITY, 0, 7, &[0; 4]), FrameSize),
            (frame(PRIORITY, 0, 7, &[0, 0, 0, 7, 0]), Protocol),
            (frame(PRIORITY_UPDATE, 0, 1, &[0, 0, 0, 1]), Protocol),
            (frame(PRIORITY_UPDATE, 0, 0, &[0, 0, 0, 0, b'i']), Protocol),
            (frame(PRIORITY_UPDATE, 0, 0, &[0, 0, 1]), FrameSize),
            (frame(RST_STREAM, 0, 1, &[0; 3]), FrameSize),
            (frame(RST_STREAM, 0, 7, &[0; 4]), Protocol),
            (frame(SETTINGS, 0, 1, &[]), Protocol),
            (frame(SETTINGS, 0, 0, &[0; 5]), FrameSize),
            (frame(SETTINGS, ACK, 0, &[0; 6]), FrameSize),
            (setting(ENABLE_PUSH, 2), Protocol),
            (setting(INITIAL_WINDOW_SIZE, MAX_WINDOW + 1), FlowControl),
            (setting(MAX_FRAME_SIZE, 1 << 24), Protocol),
            (frame(PUSH_PROMISE, 4, 1, &[0; 5]), Protocol),
            (frame(PING, 0, 0, &[0; 7]), FrameSize),
            (frame(PING, 0, 1, &[0; 8]), Protocol),
            (frame(GOAWAY, 0, 0, &[0; 7]), FrameSize),
            (frame(WINDOW_UPDATE, 0, 1, &[0; 3]), FrameSize),
            (window_update(1, 0), Protocol),
            (window_update(7, 1), Protocol),
            (window_update(0, MAX_WINDOW), FlowControl),
            ([window_update(1, MAX_WINDOW - FIRST_WINDOW), setting(INITIAL_WINDOW_SIZE, FIRST_WINDOW + 1)].concat(), FlowControl),
        ];
        for (number, (input, code)) in cases.into_iter().enumerate() {
            let mut client = Client::new(LIMITS);
            client.open(1, "POST", &[]);
            client.open(3, "GET", &[]);
            client.open(5, "GET", &[]);
            client.server.respond(5, 200, NONE, true);
            let error = client.receive(&input).unwrap_err();
            assert_eq!(error.code, code, "case {number}: {}", error.reason);
            assert!(client.output().last().unwrap().ends_with(&format!(" {}", code as u32)));
            assert_eq!((client.receive(&input), client.server.is_finished(), client.output()), (Err(error), true, vec![]));
        }
    }

    #[test]
    fn resets_broken_requests() {
        let mut client = Client::new(Limits { streams: 3, ..LIMITS });
        client.give(&frame(HEADERS, 5, 1, &[0x82]));
        client.open(3, "GET", &[("content-length", "3")]);
        assert!(client.events().is_empty());
        let cases = [
            frame(DATA, 0, 5, b"abcd"),
            frame(DATA, END_STREAM, 7, b"ab"),
            [frame(DATA, 0, 9, b"abc"), frame(HEADERS, END_HEADERS, 9, &[])].concat(),
            [frame(DATA, 0, 11, b"abc"), frame(HEADERS, 5, 11, &[0x82])].concat(),
        ];
        for (rest, stream) in cases.iter().zip([5, 7, 9, 11]) {
            client.open(stream, "POST", &[("content-length", "3")]);
            client.give(rest);
            assert_eq!(*client.events().last().unwrap(), format!("reset {stream}"));
        }
        assert_eq!(client.output(), [1, 3, 5, 7, 9, 11].map(|stream| format!("RST_STREAM {stream} 0 1")));

        client.open(13, "POST", &[]);
        client.give(&frame(DATA, 0, 13, &[0; 16_000]).repeat(5));
        // All that these streams took goes back to the connection.
        assert_eq!(client.output(), ["WINDOW_UPDATE 0 0 80012", "RST_STREAM 13 0 3"]);
        assert_eq!(client.credit(), 100_000);
        (15..=19).step_by(2).for_each(|stream| client.open(stream, "GET", &[]));
        client.events();
        client.open(21, "GET", &[]);
        assert_eq!((client.output(), client.events()), (vec!["RST_STREAM 21 0 7".to_string()], vec![]));
        client.server.respond(15, 200, NONE, true);
        client.output();
        client.open(23, "POST", &[("x", &"~".repeat(5000))]);
        assert_eq!(
            (client.output(), client.events()),
            (vec!["HEADERS 23 5 :status=431".to_string(), "RST_STREAM 23 0 0".to_string()], vec![])
        );
    }

    #[test]
    fn a_flood_ends_the_connection() {
        let frames = [
            frame(DATA, 0, 1, &[]),
            frame(DATA, PADDED, 1, &[0]),
            frame(PRIORITY, 0, 1, &[0; 5]),
            frame(RST_STREAM, 0, 3, &[0; 4]),
            frame(SETTINGS, 0, 0, &[]),
            frame(SETTINGS, ACK, 0, &[]),
            frame(PING, 0, 0, &[0; 8]),
            frame(PING, ACK, 0, &[0; 8]),
            frame(GOAWAY, 0, 0, &[0; 8]),
            window_update(0, 1),
            window_update(1, 1),
            frame(0xaa, 0, 0, &[]),
        ];
        for bytes in frames {
            let mut client = Client::new(LIMITS);
            client.open(1, "POST", &[]);
            client.open(3, "GET", &[]);
            client.server.respond(3, 200, NONE, true);
            client.give(&bytes.repeat(900));
            assert_eq!(client.receive(&bytes.repeat(200)).unwrap_err().code, Code::EnhanceYourCalm, "{bytes:?}");
        }
        for (part, times) in [(&[0x82; 1000][..], 20), (&[], 2000)] {
            let mut client = Client::new(LIMITS);
            client.give(&frame(HEADERS, END_STREAM, 1, &[0x82]));
            assert_eq!(client.receive(&frame(CONTINUATION, 0, 1, part).repeat(times)).unwrap_err().code, Code::EnhanceYourCalm);
        }

        // Updates are fine while they let much through, and not if they open a window byte by byte.
        for (step, fine) in [(2000, true), (1, false)] {
            let mut client = Client::new(LIMITS);
            client.give(&[setting(INITIAL_WINDOW_SIZE, 0), window_update(0, 1 << 30)].concat());
            client.open(1, "GET", &[]);
            client.server.respond(1, 200, NONE, false);
            let mut updates = (0..1000).map(|_| {
                client.server.send(1, &[0; 50_000], false);
                client.receive(&window_update(1, step).repeat(10))
            });
            assert_eq!(updates.all(|result| result.is_ok()), fine);
        }
    }

    #[test]
    fn a_frame_that_moves_all_answers_by_a_byte_tires() {
        for (width, step, fine) in [(100, 1, false), (1, 100, true), (100, 1000, true)] {
            let mut client = Client::new(Limits { streams: width, ..LIMITS });
            client.give(&[setting(INITIAL_WINDOW_SIZE, 0), window_update(0, 1 << 30)].concat());
            let streams: Vec<_> = (0..width).map(|number| 2 * number + 1).collect();
            for &stream in &streams {
                client.open(stream, "GET", &[]);
                client.server.respond(stream, 200, NONE, false);
            }
            let mut frames = (1..=1000).map(|time| {
                streams.iter().for_each(|&stream| _ = client.server.send(stream, &[0; 50_000], false));
                client.receive(&setting(INITIAL_WINDOW_SIZE, time * step))
            });
            assert_eq!(frames.all(|result| result.is_ok()), fine, "{width} answers, {step} bytes");
        }
    }

    #[test]
    fn many_resets_end_the_connection() {
        let mut client = Client::new(LIMITS);
        let mut reset = |stream, answered: bool| {
            client.open(stream, "GET", &[]);
            if answered {
                client.server.respond(stream, 200, NONE, true);
            }
            client.receive(&frame(RST_STREAM, 0, stream, &[0; 4])).map_err(|error| error.code)
        };
        // An answer allows one more.
        (1..80).step_by(2).for_each(|stream| assert_eq!(reset(stream, false), Ok(())));
        assert_eq!(
            [(81, true), (83, false), (85, false)].map(|(stream, answered)| reset(stream, answered)),
            [Ok(()), Ok(()), Err(Code::EnhanceYourCalm)]
        );
        // The same if the client makes us reset them.
        let mut client = Client::new(LIMITS);
        let failed = (1..999).step_by(2).find(|&stream| client.receive(&frame(HEADERS, 5, stream, &[0x82])).is_err());
        assert_eq!(failed, Some(81));
    }

    #[test]
    fn a_client_that_does_not_leave_is_not_heard() {
        let mut client = Client::new(Limits { streams: 3, ..LIMITS });
        client.server.shutdown();
        client.output();
        let mut heard = |stream| {
            client.open(stream, "GET", &[]);
            client.server.respond(stream, 200, NONE, true);
            client.events().len()
        };
        assert_eq!([1, 3, 5, 7, 9, 11].map(|stream| heard(stream) > 0), [true, true, true, true, false, false]);
        assert!(client.server.is_finished());
    }

    #[test]
    fn a_window_that_is_too_large_ends_its_stream() {
        let mut client = Client::new(LIMITS);
        client.open(1, "GET", &[]);
        client.open(3, "GET", &[]);
        client.give(&window_update(1, MAX_WINDOW));
        assert_eq!(client.log.0.last().unwrap(), "reset 1");
        assert!(client.server.output().ends_with(&frame(RST_STREAM, 0, 1, &(Code::FlowControl as u32).to_be_bytes())));
        assert!(client.server.find(3).is_some());
    }

    #[test]
    fn refuses_long_fields_in_many_frames() {
        let mut client = Client::new(LIMITS);
        let values: Vec<String> = ('a'..='j').map(|letter| letter.to_string().repeat(1000)).collect();
        let mut fields = vec![(":method", "GET"), (":scheme", "https"), (":authority", "a.example"), (":path", "/")];
        fields.extend(values.iter().map(|value| ("x-long", value.as_str())));
        let block = client.block(&fields);
        client.give(&frame(HEADERS, END_STREAM, 1, &block[..3000]));
        client.give(&frame(CONTINUATION, 0, 1, &block[3000..6000]));
        client.give(&frame(CONTINUATION, END_HEADERS, 1, &block[6000..]));
        assert!(client.output().concat().contains("431"));
        assert!(client.log.0.is_empty());
        // The last of the fields is in the table now, so this block only names its place.
        client.open(3, "GET", &fields[13..]);
        assert_eq!(client.log.0, ["request 3 GET None true"]);
    }

    #[test]
    fn small_pieces_have_to_be_read() {
        let piece = frame(DATA, 0, 1, b"hello");
        let mut client = Client::new(LIMITS);
        client.open(1, "POST", &[]);
        for together in [1, 100] {
            for _ in 0..10_000 / together {
                client.give(&piece.repeat(together));
                client.server.consumed(1, 5 * together);
            }
        }
        assert_eq!(client.server.pieces, 0);
        client.give(&piece.repeat(3000));
        client.give(&frame(RST_STREAM, 0, 1, &(Code::Cancel as u32).to_be_bytes()));
        assert_eq!(client.server.pieces, 0);

        client.open(3, "POST", &[]);
        let error = client.receive(&frame(DATA, 0, 3, b"hello").repeat(10_000)).unwrap_err();
        assert_eq!(error, super::error(Code::EnhanceYourCalm, "too many small pieces of bodies"));
    }

    #[test]
    fn an_idle_connection_keeps_no_buffer() {
        let mut client = Client::new(LIMITS);
        let request = client.request(1, "GET", &[]);
        client.give(&request[..20]);
        client.give(&request[20..]);
        client.server.respond(1, 200, NONE, true);
        assert_eq!(client.server.partial.capacity(), 0);
    }

    #[test]
    fn no_input_is_a_problem() {
        let mut state = 1u32;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as usize % below
        };
        for _ in 0..20_000 {
            let mut client = Client::new(LIMITS);
            let mut input = mixed(&mut client);
            for _ in 0..=random(4) {
                let place = random(input.len());
                input[place] = random(256) as u8;
            }
            for part in input.chunks(random(60) + 1) {
                if client.receive(part).is_err() {
                    break;
                }
                let stream = random(4) as u32 * 2 + 1;
                match random(6) {
                    0 => client.server.respond(stream, 200, NONE, random(4) == 0),
                    1 => _ = client.server.send(stream, &[0; 40_000], random(2) == 0),
                    2 => client.server.consumed(stream, random(20)),
                    3 => client.server.reset(stream, Code::Internal),
                    _ => {}
                }
                // No room gets lost.
                let held: u32 = client.server.streams.iter().map(|stream| client.server.held(stream)).sum();
                assert_eq!(client.credit() + held, 100_000);
            }
        }
    }
}
