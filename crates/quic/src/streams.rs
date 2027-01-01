//! All streams of a connection: who may send how much, whose turn it is, and what the server hears of it, RFC 9000 sections 2 to 4.
//!
//! A stream is in the list from its first frame until both sides have ended it. A frame for one that is gone came late and says nothing.
use crate::Error;
use crate::arriving::Arriving;
use crate::frame::{self, Frame};
use crate::items::{Item, Items};
use crate::parameters::Limits;
use crate::sending::{self, OVERHEAD, Part, Sending};
use crate::varint;
use bytes::Bytes;
use std::collections::binary_heap::PeekMut;
use std::collections::{BinaryHeap, VecDeque};
use std::ops::Range;

/// A window is told again when this part of it has been used, so that a client far away does not have to wait for it.
const PARTS: u64 = 8;
/// Bodies are cut into pieces of this size, because room comes back only for a whole one.
const PIECE: usize = 32 * 1024;
/// With less room than this nobody is asked to write. Otherwise a body would leave in crumbs.
const LEAST_ROOM: usize = 4096;
/// The largest frame that is not STREAM: a type and three numbers.
const LARGEST_FRAME: usize = 25;
/// With less space than this left in a packet no new STREAM frame begins.
const LEAST_SPACE: usize = 40;
/// What bodies in pieces may take in all streams together, for each byte that was not read, and besides.
const TIMES: u64 = 3;
const BESIDES: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

impl StreamId {
    pub fn is_one_way(self) -> bool {
        self.0 & 2 != 0
    }

    fn is_ours(self) -> bool {
        self.0 & 1 != 0
    }

    /// How many streams of its kind came before it.
    pub fn index(self) -> u64 {
        self.0 >> 2
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Opened(StreamId),
    /// There is something to read again after a read that gave nothing, or the client has given up.
    Readable(StreamId),
    /// There is room again after a write that took less than everything. Comes for one stream after the other while the room lasts.
    Writable(StreamId),
    /// The client does not want the rest, and has been told that nothing more comes.
    Stopped(StreamId),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    Bytes(Bytes),
    Nothing,
    End,
    /// The client has given up, or the server has.
    Reset,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Receives {
    Open,
    /// The server does not want the rest, and has said this error. The stream stays until the client has told how long it was.
    Stopped(u64),
    /// The client has given up.
    Reset,
    Over,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Sends {
    Open,
    /// Given up, with the final size.
    Reset {
        error: u64,
        size: u64,
    },
    Over,
}

#[derive(Debug)]
struct Stream {
    arriving: Arriving,
    receives: Receives,
    /// How far the client may go.
    told: u64,
    /// The last read gave nothing.
    is_hungry: bool,
    sending: Sending,
    sends: Sends,
    place: u32,
    is_in_row: bool,
    /// Frames that have to leave.
    stop_due: bool,
    reset_due: bool,
    window_due: bool,
}

impl Stream {
    fn is_due(&self) -> bool {
        self.stop_due || self.reset_due || self.window_due
    }

    fn can_write(&self) -> bool {
        self.sends == Sends::Open && self.sending.is_open()
    }
}

/// Streams that the client opens, of one kind.
#[derive(Debug, Default)]
struct Kind {
    opened: u64,
    ended: u64,
    /// At the same time.
    most: u64,
    /// Since the beginning, as the client knows it.
    told: u64,
    is_due: bool,
}

/// What the client sends in all streams together.
#[derive(Debug, Default)]
struct Window {
    size: u64,
    told: u64,
    received: u64,
    read: u64,
    is_due: bool,
}

impl Window {
    fn count_read(&mut self, bytes: u64) {
        self.read += bytes;
        self.is_due |= is_worth_telling(self.told, self.read + self.size, self.size);
    }
}

fn is_worth_telling(told: u64, new: u64, size: u64) -> bool {
    new > told && new - told >= size / PARTS
}

/// The smallest place is next, and those with the same one take turns.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Waiting {
    place: u32,
    turn: u64,
    id: StreamId,
}

#[derive(Debug)]
pub struct Streams {
    /// By id. A sorted list, because there are few, and new ones come at its end.
    all: Vec<(StreamId, Box<Stream>)>,
    /// What each new stream of the client may send at first.
    windows: [u64; 2],
    /// Streams in both directions, and those in one.
    kinds: [Kind; 2],
    window: Window,
    /// The memory of bodies that nobody has read.
    held: usize,
    client: Limits,
    /// How many streams we have opened.
    ours: u64,
    /// Counts against `client.data`.
    sent: u64,
    /// What answers may take that the client does not have yet, and what they take.
    send_window: usize,
    waiting: usize,
    least_room: usize,
    row: BinaryHeap<std::cmp::Reverse<Waiting>>,
    turn: u64,
    /// These have only new data, and the window of the connection is used up.
    blocked: Vec<StreamId>,
    /// These could not write everything.
    wanting: Vec<StreamId>,
    /// These have frames that have to leave.
    due: Vec<StreamId>,
    events: VecDeque<Event>,
}

fn find(all: &[(StreamId, Box<Stream>)], id: StreamId) -> Option<usize> {
    all.binary_search_by_key(&id, |stream| stream.0).ok()
}

impl Streams {
    pub fn new(own: &Limits, send_window: usize) -> Self {
        let kind = |most| Kind { most, told: most, ..Kind::default() };
        Self {
            all: Vec::new(),
            windows: [own.stream_data_bidi_remote, own.stream_data_uni],
            kinds: [kind(own.streams_bidi), kind(own.streams_uni)],
            window: Window { size: own.data, told: own.data, ..Window::default() },
            held: 0,
            client: Limits::default(),
            ours: 0,
            sent: 0,
            send_window,
            waiting: 0,
            least_room: LEAST_ROOM.min(send_window / 2).max(1),
            row: BinaryHeap::new(),
            turn: 0,
            blocked: Vec::new(),
            wanting: Vec::new(),
            due: Vec::new(),
            events: VecDeque::new(),
        }
    }

    /// The parameters of the client. Before them there are no streams.
    pub fn set_client(&mut self, limits: &Limits) {
        self.client = *limits;
    }

    pub fn poll(&mut self) -> Option<Event> {
        let event = self.events.pop_front();
        if event.is_some() {
            return event;
        }
        if self.send_window.saturating_sub(self.waiting) < self.least_room {
            return None;
        }
        let (mut best, all) = (None, &self.all);
        // Whoever waits for its own client is passed over, and MAX_STREAM_DATA changes that.
        self.wanting.retain(|&id| {
            let Some(stream) = find(all, id).map(|at| &all[at].1).filter(|stream| stream.can_write()) else { return false };
            if stream.sending.room() > 0 && best.is_none_or(|(place, _)| stream.place < place) {
                best = Some((stream.place, id));
            }
            true
        });
        let (_, id) = best?;
        self.wanting.retain(|&other| other != id);
        Some(Event::Writable(id))
    }

    /// A stream of our own, on which only we send. None: the client allows no more.
    pub fn open(&mut self) -> Option<StreamId> {
        let id = StreamId(self.ours << 2 | 3);
        (self.ours < self.client.streams_uni).then(|| {
            self.ours += 1;
            self.insert(id);
            id
        })
    }

    fn insert(&mut self, id: StreamId) {
        let (receives, told) =
            if id.is_ours() { (Receives::Over, 0) } else { (Receives::Open, self.windows[usize::from(id.is_one_way())]) };
        let (sends, limit) = match (id.is_ours(), id.is_one_way()) {
            (false, true) => (Sends::Over, 0),
            // "Local" streams are those that the client opens.
            (false, false) => (Sends::Open, self.client.stream_data_bidi_local),
            (true, _) => (Sends::Open, self.client.stream_data_uni),
        };
        let stream = Stream {
            arriving: Arriving::default(),
            receives,
            told,
            is_hungry: false,
            sending: Sending::new(limit),
            sends,
            place: 0,
            is_in_row: false,
            stop_due: false,
            reset_due: false,
            window_due: false,
        };
        let at = self.all.partition_point(|other| other.0 < id);
        self.all.insert(at, (id, Box::new(stream)));
    }

    /// The stream that a frame of the client names, opened if it is new, and all before it, RFC 9000 section 3.2. None: it has ended.
    fn named(&mut self, id: StreamId) -> Result<Option<usize>, Error> {
        if let Some(at) = find(&self.all, id) {
            return Ok(Some(at));
        }
        if id.is_ours() {
            return if id.is_one_way() && id.index() < self.ours { Ok(None) } else { Err(Error::StreamState) };
        }
        let kind = usize::from(id.is_one_way());
        if id.index() >= self.kinds[kind].told {
            return Err(Error::StreamLimit);
        }
        while self.kinds[kind].opened <= id.index() {
            let new = StreamId(self.kinds[kind].opened << 2 | id.0 & 3);
            self.kinds[kind].opened += 1;
            self.insert(new);
            self.events.push_back(Event::Opened(new));
        }
        Ok(find(&self.all, id))
    }

    /// STREAM
    pub fn on_data(&mut self, id: StreamId, offset: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        if id.is_ours() {
            return Err(Error::StreamState);
        }
        let Some(at) = self.named(id)? else { return Ok(()) };
        let end = offset.saturating_add(data.len() as u64);
        self.count(at, end)?;
        let stream = &mut self.all[at].1;
        if stream.receives != Receives::Open {
            stream.arriving.insert(end, &[], fin)?;
            if fin && matches!(stream.receives, Receives::Stopped(_)) {
                self.stop_receiving(at, Receives::Over);
            }
            return Ok(());
        }
        let before = stream.arriving.held();
        stream.arriving.insert(offset, data, fin)?;
        self.held = self.held + stream.arriving.held() - before;
        if self.held as u64 > TIMES * (self.window.received - self.window.read) + BESIDES {
            return Err(Error::Internal);
        }
        if stream.is_hungry && stream.arriving.is_readable() {
            stream.is_hungry = false;
            self.events.push_back(Event::Readable(id));
        }
        Ok(())
    }

    /// Both windows, RFC 9000 section 4.1. What nobody reads any more counts as read at once.
    fn count(&mut self, at: usize, end: u64) -> Result<(), Error> {
        let stream = &self.all[at].1;
        let more = end.saturating_sub(stream.arriving.highest());
        if more > 0 {
            if end > stream.told || more > self.window.told - self.window.received {
                return Err(Error::FlowControl);
            }
            self.window.received += more;
            if stream.receives != Receives::Open {
                self.window.count_read(more);
            }
        }
        Ok(())
    }

    /// RESET_STREAM
    pub fn on_reset(&mut self, id: StreamId, final_size: u64) -> Result<(), Error> {
        if id.is_ours() {
            return Err(Error::StreamState);
        }
        let Some(at) = self.named(id)? else { return Ok(()) };
        self.count(at, final_size)?;
        let stream = &mut self.all[at].1;
        stream.arriving.finish(final_size)?;
        match stream.receives {
            Receives::Open => {
                self.events.push_back(Event::Readable(id));
                self.stop_receiving(at, Receives::Reset);
            }
            Receives::Stopped(_) => self.stop_receiving(at, Receives::Over),
            Receives::Reset | Receives::Over => {}
        }
        Ok(())
    }

    /// STOP_SENDING, answered with RESET_STREAM, RFC 9000 section 3.5.
    pub fn on_stop(&mut self, id: StreamId, error: u64) -> Result<(), Error> {
        if let Some(at) = self.named_as_sender(id)?
            && self.all[at].1.sends == Sends::Open
        {
            self.reset(id, error);
            self.events.push_back(Event::Stopped(id));
        }
        Ok(())
    }

    fn named_as_sender(&mut self, id: StreamId) -> Result<Option<usize>, Error> {
        if id.is_one_way() && !id.is_ours() { Err(Error::StreamState) } else { self.named(id) }
    }

    /// MAX_DATA
    pub fn on_window(&mut self, limit: u64) {
        if limit > self.client.data {
            self.client.data = limit;
            for id in std::mem::take(&mut self.blocked) {
                self.queue(id);
            }
        }
    }

    /// MAX_STREAM_DATA
    pub fn on_stream_window(&mut self, id: StreamId, limit: u64) -> Result<(), Error> {
        if let Some(at) = self.named_as_sender(id)? {
            self.all[at].1.sending.allow(limit);
            self.queue(id);
        }
        Ok(())
    }

    /// MAX_STREAMS. The other kind, both ways, would be streams that a server opens, and there are none.
    pub fn on_count(&mut self, one_way: bool, limit: u64) {
        if one_way {
            self.client.streams_uni = self.client.streams_uni.max(limit);
        }
    }

    /// STREAM_DATA_BLOCKED. It changes nothing: a window is told again as soon as somebody has read.
    pub fn on_blocked(&mut self, id: StreamId) -> Result<(), Error> {
        if id.is_ours() { Err(Error::StreamState) } else { self.named(id).map(|_| ()) }
    }

    /// How much the client may send before the server has read it. A smaller window takes nothing back that was told.
    pub fn set_window(&mut self, size: u64) {
        self.window.size = size;
        self.window.count_read(0);
    }

    pub fn read(&mut self, id: StreamId, most: usize) -> Piece {
        let Some(at) = find(&self.all, id) else { return Piece::Reset };
        let stream = &mut self.all[at].1;
        match stream.receives {
            Receives::Open => {}
            Receives::Over => return Piece::End,
            Receives::Stopped(_) | Receives::Reset => return Piece::Reset,
        }
        let before = stream.arriving.held();
        let Some(data) = stream.arriving.read(most) else {
            if stream.arriving.is_at_end() {
                self.stop_receiving(at, Receives::Over);
                return Piece::End;
            }
            stream.is_hungry = true;
            return Piece::Nothing;
        };
        self.held = self.held + stream.arriving.held() - before;
        let window = self.windows[usize::from(id.is_one_way())];
        let is_due = !stream.arriving.has_size() && is_worth_telling(stream.told, stream.arriving.consumed() + window, window);
        self.window.count_read(data.len() as u64);
        if is_due {
            self.make_due(at, |stream| stream.window_due = true);
        }
        Piece::Bytes(data)
    }

    /// Whether the client has taken back what it was sending.
    pub fn has_given_up(&self, id: StreamId) -> bool {
        find(&self.all, id).is_some_and(|at| self.all[at].1.receives == Receives::Reset)
    }

    /// The server does not want the rest.
    pub fn stop(&mut self, id: StreamId, error: u64) {
        let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.receives == Receives::Open) else { return };
        if self.all[at].1.arriving.has_size() {
            self.stop_receiving(at, Receives::Over);
        } else {
            self.make_due(at, |stream| stream.stop_due = true);
            self.stop_receiving(at, Receives::Stopped(error));
        }
    }

    fn stop_receiving(&mut self, at: usize, receives: Receives) {
        let stream = &mut self.all[at].1;
        self.held -= stream.arriving.held();
        let was_open = std::mem::replace(&mut stream.receives, receives) == Receives::Open;
        stream.window_due = false;
        stream.stop_due &= matches!(receives, Receives::Stopped(_));
        if was_open {
            // From here on `count` takes everything as read when it comes.
            let unread = stream.arriving.give_up();
            self.window.count_read(unread);
        }
        self.leave(at);
    }

    /// Takes what there is room for. If that is not everything, `Writable` comes.
    pub fn write(&mut self, id: StreamId, data: &Bytes) -> usize {
        self.take(id, data.len(), |range| data.slice(range))
    }

    pub fn write_copy(&mut self, id: StreamId, data: &[u8]) -> usize {
        self.take(id, data.len(), |range| Bytes::copy_from_slice(&data[range]))
    }

    fn take(&mut self, id: StreamId, length: usize, piece: impl Fn(Range<usize>) -> Bytes) -> usize {
        let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.can_write()) else { return 0 };
        let sending = &mut self.all[at].1.sending;
        let mut taken = 0;
        while taken < length {
            let room = self.send_window.saturating_sub(self.waiting);
            let allowed = sending.room().min(PIECE as u64) as usize;
            if allowed == 0 || room < self.least_room {
                break;
            }
            let size = (length - taken).min(allowed).min(room.saturating_sub(OVERHEAD).max(1));
            let piece = piece(taken..taken + size);
            taken += piece.len();
            self.waiting += sending::cost(&piece);
            sending.write(piece);
        }
        if taken < length && !self.wanting.contains(&id) {
            self.wanting.push(id);
        }
        self.queue(id);
        taken
    }

    /// Nothing more comes, and the client has to have everything before it.
    pub fn finish(&mut self, id: StreamId) {
        if let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.can_write()) {
            self.all[at].1.sending.finish();
            self.queue(id);
        }
    }

    /// Nothing more comes, and what is still on its way has no meaning.
    pub fn reset(&mut self, id: StreamId, error: u64) {
        let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.sends == Sends::Open) else { return };
        let stream = &mut self.all[at].1;
        self.waiting -= stream.sending.held();
        stream.sends = Sends::Reset { error, size: stream.sending.sent() };
        stream.sending = Sending::default();
        self.make_due(at, |stream| stream.reset_due = true);
    }

    /// Its turn among the others: the smallest place is first, and those with the same one share, packet by packet.
    pub fn set_place(&mut self, id: StreamId, place: u32) {
        let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.place != place) else { return };
        let stream = &mut self.all[at].1;
        stream.place = place;
        if std::mem::take(&mut stream.is_in_row) {
            self.row.retain(|waiting| waiting.0.id != id);
            self.queue(id);
        }
    }

    /// Gives each stream at a shared place a place of its own. Rebuild the queue just once, keeping the order of turns.
    pub fn split_place(&mut self, shared: u32, place: impl Fn(StreamId) -> u32) {
        for (id, stream) in &mut self.all {
            if stream.place == shared {
                stream.place = place(*id);
            }
        }
        if self.row.is_empty() {
            return;
        }
        let mut row = std::mem::take(&mut self.row).into_vec();
        for std::cmp::Reverse(waiting) in &mut row {
            if waiting.place == shared {
                waiting.place = place(waiting.id);
            }
        }
        self.row = row.into();
    }

    /// How many streams have something that the client does not have yet, or may still get more.
    pub fn sending(&self) -> usize {
        self.all.iter().filter(|stream| stream.1.sends != Sends::Over).count()
    }

    fn queue(&mut self, id: StreamId) {
        let Some(at) = find(&self.all, id) else { return };
        let stream = &mut self.all[at].1;
        if stream.sends == Sends::Open && !stream.is_in_row && stream.sending.is_ready(u64::MAX) {
            stream.is_in_row = true;
            self.turn += 1;
            self.row.push(std::cmp::Reverse(Waiting { place: stream.place, turn: self.turn, id }));
        }
    }

    fn make_due(&mut self, at: usize, change: impl FnOnce(&mut Stream)) {
        let (id, stream) = &mut self.all[at];
        if !stream.is_due() {
            self.due.push(*id);
        }
        change(stream);
    }

    /// Lets the stream go when both sides have ended it.
    fn leave(&mut self, at: usize) {
        let (id, stream) = &self.all[at];
        if stream.sends != Sends::Over || !matches!(stream.receives, Receives::Over | Receives::Reset) {
            return;
        }
        if !id.is_ours() {
            let kind = &mut self.kinds[usize::from(id.is_one_way())];
            kind.ended += 1;
            // One that has used up all streams waits for the next one already.
            kind.is_due |= kind.opened == kind.told || is_worth_telling(kind.told, kind.ended + kind.most, kind.most);
        }
        self.all.remove(at);
    }

    /// Whether `write_frames` has something, if there is room for it.
    pub fn is_ready(&self) -> bool {
        !self.row.is_empty() || !self.due.is_empty() || self.window.is_due || self.kinds.iter().any(|kind| kind.is_due)
    }

    /// Fills a packet up to `end` with what has to leave.
    pub fn write_frames(&mut self, end: usize, out: &mut Vec<u8>, items: &mut Items) {
        let end = end.min(out.len() + frame::MOST_IN_TWO_BYTES);
        if out.len() + LARGEST_FRAME <= end && self.window.is_due {
            self.window.is_due = false;
            self.window.told = self.window.told.max(self.window.read + self.window.size);
            Frame::MaxData { limit: self.window.told }.write(out);
            items.push(Item::Window);
        }
        for one_way in [false, true] {
            let kind = &mut self.kinds[usize::from(one_way)];
            if out.len() + LARGEST_FRAME <= end && std::mem::take(&mut kind.is_due) {
                kind.told = kind.ended + kind.most;
                Frame::MaxStreams { one_way, limit: kind.told }.write(out);
                items.push(Item::Count(one_way));
            }
        }
        while out.len() + LARGEST_FRAME <= end
            && let Some(&id) = self.due.last()
        {
            if !self.write_due(id, out, items) {
                self.due.pop();
            }
        }
        while self.write_data(end, out, items) {}
    }

    /// One frame of the stream that is not data. False: there is none left.
    fn write_due(&mut self, id: StreamId, out: &mut Vec<u8>, items: &mut Items) -> bool {
        let Some(at) = find(&self.all, id) else { return false };
        let stream = &mut self.all[at].1;
        if std::mem::take(&mut stream.stop_due)
            && let Receives::Stopped(error) = stream.receives
        {
            Frame::StopSending { stream: id.0, error }.write(out);
            items.push(Item::Stop(id));
        } else if std::mem::take(&mut stream.window_due) {
            stream.told = stream.told.max(stream.arriving.consumed() + self.windows[usize::from(id.is_one_way())]);
            Frame::MaxStreamData { stream: id.0, limit: stream.told }.write(out);
            items.push(Item::StreamWindow(id));
        } else if std::mem::take(&mut stream.reset_due)
            && let Sends::Reset { error, size } = stream.sends
        {
            Frame::ResetStream { stream: id.0, error, final_size: size }.write(out);
            items.push(Item::Reset(id));
        }
        stream.is_due()
    }

    /// One STREAM frame of whoever is next. False: the packet is full, or nobody has anything.
    fn write_data(&mut self, end: usize, out: &mut Vec<u8>, items: &mut Items) -> bool {
        let Some(mut next) = self.row.peek_mut() else { return false };
        let id = next.0.id;
        let Some(stream) = find(&self.all, id).map(|at| &mut self.all[at].1).filter(|stream| stream.sends == Sends::Open) else {
            PeekMut::pop(next);
            return true;
        };
        let sending = &mut stream.sending;
        if out.len() + LEAST_SPACE <= end {
            let before = sending.sent();
            if let Some(part) = write_part(id, sending, self.client.data - self.sent, end, out) {
                items.push(Item::Part(id, part));
            }
            self.sent += sending.sent() - before;
            // The next packet is for the next one with the same place.
            self.turn += 1;
            next.0.turn = self.turn;
        }
        if !sending.is_ready(self.client.data - self.sent) {
            stream.is_in_row = false;
            if sending.is_ready(u64::MAX) && !self.blocked.contains(&id) {
                self.blocked.push(id);
            }
            PeekMut::pop(next);
            return true;
        }
        out.len() + LEAST_SPACE <= end
    }

    /// The client has what a packet took along.
    pub fn arrived(&mut self, item: Item) {
        let (Item::Part(id, _) | Item::Reset(id)) = item else { return };
        let Some(at) = find(&self.all, id) else { return };
        let stream = &mut self.all[at].1;
        let is_over = match (item, stream.sends) {
            (Item::Part(_, part), Sends::Open) => {
                self.waiting -= stream.sending.arrived(part);
                stream.sending.is_done()
            }
            (Item::Reset(_), Sends::Reset { .. }) => true,
            _ => false,
        };
        if is_over {
            stream.sends = Sends::Over;
            stream.reset_due = false;
            self.leave(at);
        }
    }

    /// It has to leave again, if it still means something.
    pub fn lost(&mut self, item: Item) {
        match item {
            Item::Window => self.window.is_due = true,
            Item::Count(one_way) => self.kinds[usize::from(one_way)].is_due = true,
            Item::Part(id, part) => {
                if let Some(at) = find(&self.all, id).filter(|&at| self.all[at].1.sends == Sends::Open) {
                    self.all[at].1.sending.lost(part);
                    self.queue(id);
                }
            }
            Item::Reset(id) | Item::Stop(id) | Item::StreamWindow(id) => {
                let Some(at) = find(&self.all, id) else { return };
                self.make_due(at, |stream| match item {
                    Item::Reset(_) => stream.reset_due = matches!(stream.sends, Sends::Reset { .. }),
                    Item::Stop(_) => stream.stop_due = matches!(stream.receives, Receives::Stopped(_)),
                    _ => stream.window_due = stream.receives == Receives::Open && !stream.arriving.has_size(),
                });
            }
            _ => {}
        }
    }
}

/// One frame, with as many pieces as follow each other. A head and the body behind it then cost the client one frame.
fn write_part(id: StreamId, sending: &mut Sending, fresh: u64, end: usize, out: &mut Vec<u8>) -> Option<Part> {
    let (start, sent) = (sending.next_start(), sending.sent());
    let space = end - out.len() - 1 - varint::size(id.0) - if start > 0 { varint::size(start) } else { 0 };
    let (mut part, data) = sending.next(space, fresh)?;
    if data.len() + 2 > space {
        // There is no place for a length, so the data goes on to the end of the packet. PADDING can only come before it.
        out.resize(out.len() + space - data.len(), 0);
        frame::write_stream(id.0, start, data, part.fin, true, out);
        return Some(part);
    }
    let first = out.len();
    let from = frame::open_stream(id.0, start, out);
    out.extend_from_slice(data);
    while !part.fin
        && sending.next_start() == part.end
        && let Some((next, data)) = sending.next(end - out.len(), fresh - (sending.sent() - sent))
    {
        out.extend_from_slice(data);
        (part.end, part.fin) = (next.end, next.fin);
    }
    frame::close_stream(first, from, part.fin, out);
    Some(part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Kind;
    use crate::varint::random::Random;
    use std::collections::BTreeMap;

    const OWN: Limits = Limits {
        data: 1000,
        stream_data_bidi_local: 0,
        stream_data_bidi_remote: 400,
        stream_data_uni: 100,
        streams_bidi: 4,
        streams_uni: 2,
    };
    const CLIENT: Limits = Limits {
        data: 100_000,
        stream_data_bidi_local: 50_000,
        stream_data_bidi_remote: 0,
        stream_data_uni: 1000,
        streams_bidi: 0,
        streams_uni: 1,
    };

    fn streams() -> Streams {
        with(&OWN, &CLIENT)
    }

    fn with(own: &Limits, client: &Limits) -> Streams {
        let mut streams = Streams::new(own, 1 << 20);
        streams.set_client(client);
        streams
    }

    fn events(streams: &mut Streams) -> Vec<Event> {
        std::iter::from_fn(|| streams.poll()).collect()
    }

    /// A packet, and its frames with the data left out.
    fn packet(streams: &mut Streams, room: usize) -> (Items, Vec<u8>) {
        let (mut out, mut items) = (Vec::new(), Items::default());
        streams.write_frames(room, &mut out, &mut items);
        assert!(out.len() <= room);
        assert_eq!(items.is_empty(), out.is_empty());
        (items, out)
    }

    fn read(packet: &[u8]) -> Vec<Frame<'_>> {
        frame::frames(Kind::Short, packet).unwrap().map(Result::unwrap).filter(|frame| *frame != Frame::Padding).collect()
    }

    fn sent(streams: &mut Streams, room: usize) -> Vec<(u64, u64, usize, bool)> {
        let (_, bytes) = packet(streams, room);
        let part = |frame: &Frame| match *frame {
            Frame::Stream { stream, offset, data, fin } => (stream, offset, data.len(), fin),
            ref other => panic!("{other:?}"),
        };
        read(&bytes).iter().map(part).collect()
    }

    fn id(number: u64) -> StreamId {
        StreamId(number)
    }

    #[test]
    fn a_new_stream_opens_all_before_it() {
        let mut it = streams();
        it.on_data(id(8), 0, b"x", false).unwrap();
        it.on_data(id(2), 0, b"y", true).unwrap();
        assert_eq!(events(&mut it), [0, 4, 8, 2].map(|number| Event::Opened(id(number))));
        assert_eq!(it.on_data(id(16), 0, b"x", false), Err(Error::StreamLimit));
        assert_eq!(it.on_reset(id(10), 0), Err(Error::StreamLimit));
        assert_eq!(it.read(id(4), 9), Piece::Nothing);
        it.on_data(id(4), 1, b"b", true).unwrap();
        assert_eq!(events(&mut it), []);
        it.on_data(id(4), 0, b"a", false).unwrap();
        assert_eq!(events(&mut it), [Event::Readable(id(4))]);
        assert_eq!(it.read(id(4), 9), Piece::Bytes("a".into()));
        assert_eq!(it.read(id(2), 9), Piece::Bytes("y".into()));
        assert_eq!(it.read(id(2), 9), Piece::End);
        // It is gone, and its number does not come back.
        assert_eq!(it.all.len(), 3);
        it.on_data(id(2), 0, b"y", true).unwrap();
        assert_eq!((events(&mut it), it.all.len()), (vec![], 3));
    }

    #[test]
    fn frames_that_no_client_may_send() {
        let mut it = streams();
        assert_eq!(it.open(), Some(id(3)));
        assert_eq!(it.open(), None);
        it.on_count(false, 100);
        assert_eq!(it.open(), None);
        for ours in [1, 3, 7] {
            assert_eq!(it.on_data(id(ours), 0, b"", false), Err(Error::StreamState));
            assert_eq!(it.on_reset(id(ours), 0), Err(Error::StreamState));
            assert_eq!(it.on_blocked(id(ours)), Err(Error::StreamState));
        }
        for wrong in [1, 2, 7] {
            assert_eq!(it.on_stop(id(wrong), 0), Err(Error::StreamState));
            assert_eq!(it.on_stream_window(id(wrong), 9), Err(Error::StreamState));
        }
        it.on_stream_window(id(3), 9).unwrap();
        assert_eq!(events(&mut it), []);
        it.on_count(true, 2);
        assert_eq!(it.open(), Some(id(7)));
    }

    #[test]
    fn both_windows_hold_the_client_and_are_told_again() {
        let mut it = streams();
        it.on_data(id(0), 300, &[0; 100], false).unwrap();
        assert_eq!(it.on_data(id(0), 400, b"x", false), Err(Error::FlowControl));
        assert_eq!(it.on_data(id(2), 0, &[0; 101], false), Err(Error::FlowControl));
        it.on_data(id(4), 0, &[0; 400], false).unwrap();
        it.on_data(id(8), 0, &[0; 200], false).unwrap();
        assert_eq!(it.on_data(id(8), 200, b"x", false), Err(Error::FlowControl));
        assert_eq!(it.on_reset(id(8), 201), Err(Error::FlowControl));
        assert!(!it.is_ready());
        // Reading a little is not worth a frame.
        assert_eq!(it.read(id(4), 49), Piece::Bytes(vec![0; 49].into()));
        assert!(!it.is_ready());
        it.read(id(4), 1);
        let (items, bytes) = packet(&mut it, 1200);
        assert_eq!(read(&bytes), [Frame::MaxStreamData { stream: 4, limit: 450 }]);
        it.read(id(4), 100);
        let (_, bytes) = packet(&mut it, 1200);
        assert_eq!(read(&bytes), [Frame::MaxData { limit: 1150 }, Frame::MaxStreamData { stream: 4, limit: 550 }]);
        it.on_data(id(8), 200, &[0; 150], false).unwrap();
        // A lost frame leaves with the number of today, and with none when the client has nothing more to send.
        items.iter().for_each(|item| it.lost(item));
        assert_eq!(read(&packet(&mut it, 1200).1), [Frame::MaxStreamData { stream: 4, limit: 550 }]);
        it.on_data(id(4), 400, b"", true).unwrap();
        items.iter().for_each(|item| it.lost(item));
        assert_eq!(packet(&mut it, 1200).1, []);
        // A smaller window first uses up what was told.
        it.set_window(100);
        it.read(id(4), 250);
        assert!(!it.is_ready());
        it.set_window(2000);
        assert_eq!(read(&packet(&mut it, 1200).1), [Frame::MaxData { limit: 2400 }]);
    }

    #[test]
    fn a_smaller_place_goes_first_and_equal_ones_share() {
        let mut it = streams();
        it.on_data(id(12), 0, b"", false).unwrap();
        for (stream, place, size) in [(0, 5, 3000), (4, 5, 1500), (8, 7, 900), (12, 1, 800)] {
            it.set_place(id(stream), place);
            assert_eq!(it.write(id(stream), &vec![0; size].into()), size);
            it.finish(id(stream));
        }
        let mut order = Vec::new();
        while it.is_ready() {
            order.extend(sent(&mut it, 1000).into_iter().map(|(stream, _, size, fin)| (stream, size, fin)));
        }
        assert_eq!(
            order,
            [
                (12, 800, true),
                (0, 194, false),
                (4, 998, false),
                (0, 996, false),
                (4, 502, true),
                (0, 488, false),
                (0, 996, false),
                (0, 326, true),
                (8, 666, false),
                (8, 234, true)
            ]
        );
    }

    #[test]
    fn a_shared_place_can_split_with_data_already_queued() {
        let mut it = streams();
        it.on_data(id(8), 0, b"", false).unwrap();
        for stream in [0, 4, 8] {
            it.set_place(id(stream), if stream == 8 { 3 } else { 9 });
            it.write(id(stream), &vec![0; 5000].into());
        }
        it.split_place(9, |stream| if stream == id(4) { 1 } else { 2 });
        assert_eq!((sent(&mut it, 1000)[0].0, sent(&mut it, 1000)[0].0, it.row.len()), (4, 4, 3));
    }

    #[test]
    fn a_new_place_counts_at_once() {
        let mut it = streams();
        it.on_data(id(4), 0, b"", false).unwrap();
        for stream in [0, 4] {
            it.set_place(id(stream), 9);
            it.write(id(stream), &vec![0; 5000].into());
        }
        assert_eq!(sent(&mut it, 1000)[0].0, 0);
        it.set_place(id(4), 3);
        assert_eq!((sent(&mut it, 1000)[0].0, sent(&mut it, 1000)[0].0), (4, 4));
        it.set_place(id(4), 10);
        assert_eq!((sent(&mut it, 1000)[0].0, it.row.len()), (0, 2));
    }

    #[test]
    fn frames_fill_a_packet_to_its_last_byte() {
        for size in 1..200 {
            let mut it = streams();
            it.on_data(id(0), 0, b"", false).unwrap();
            it.write(id(0), &"head".into());
            it.write(id(0), &vec![7; size].into());
            it.finish(id(0));
            let mut whole = Vec::new();
            while it.is_ready() {
                let (_, bytes) = packet(&mut it, 100);
                for frame in read(&bytes) {
                    let Frame::Stream { offset, data, fin, .. } = frame else { panic!("{frame:?}") };
                    assert_eq!(offset, whole.len() as u64);
                    whole.extend_from_slice(data);
                    assert_eq!(fin, whole.len() == size + 4);
                }
                assert!(bytes.len() == 100 || !it.is_ready(), "{size}");
            }
            assert_eq!(whole.len(), size + 4);
        }
    }

    #[test]
    fn the_window_of_the_connection_holds_only_what_is_new() {
        let mut it = with(&OWN, &Limits { data: 500, ..CLIENT });
        it.on_data(id(4), 0, b"", false).unwrap();
        it.write(id(0), &vec![0; 400].into());
        it.write(id(4), &vec![0; 400].into());
        let (first, _) = packet(&mut it, 1000);
        assert_eq!(first.iter().count(), 2);
        assert!(!it.is_ready() && it.blocked == [id(4)]);
        it.lost(first.iter().next().unwrap());
        assert_eq!(sent(&mut it, 1000), [(0, 0, 400, false)]);
        it.lost(first.iter().nth(1).unwrap());
        assert_eq!(sent(&mut it, 1000), [(4, 0, 100, false)]);
        assert_eq!((it.blocked.len(), it.row.len()), (1, 0));
        it.on_window(400);
        assert!(!it.is_ready());
        it.on_window(550);
        assert_eq!(sent(&mut it, 1000), [(4, 100, 50, false)]);
        it.on_window(5000);
        assert_eq!(sent(&mut it, 1000), [(4, 150, 250, false)]);
    }

    #[test]
    fn whoever_waits_for_room_gets_it_by_place() {
        let mut it = Streams::new(&OWN, 10_000);
        it.set_client(&Limits { stream_data_bidi_local: 8000, ..CLIENT });
        it.on_data(id(12), 0, b"", false).unwrap();
        events(&mut it);
        for (stream, place) in [(0, 4), (4, 2), (8, 1), (12, 3)] {
            it.set_place(id(stream), place);
        }
        // The client itself holds up the first one, whatever room there is.
        assert_eq!(it.write(id(8), &vec![0; 9000].into()), 8000);
        assert_eq!(it.write(id(8), &"x".into()), 0);
        for stream in [0, 4, 12] {
            assert_eq!(it.write_copy(id(stream), &[0; 5000]), 0);
        }
        assert_eq!(events(&mut it), []);
        while it.is_ready() {
            packet(&mut it, 1200).0.iter().for_each(|item| it.arrived(item));
        }
        assert_eq!(it.waiting, 0);
        assert_eq!(it.poll(), Some(Event::Writable(id(4))));
        assert_eq!(it.write_copy(id(4), &[0; 5000]), 5000);
        assert_eq!(it.poll(), Some(Event::Writable(id(12))));
        assert_eq!(it.write_copy(id(12), &[0; 5000]), 10_000 - 5000 - 2 * OVERHEAD);
        assert_eq!(it.poll(), None);
        it.on_stream_window(id(8), 8001).unwrap();
        it.reset(id(4), 0);
        assert_eq!(it.poll(), Some(Event::Writable(id(8))));
        assert_eq!(it.poll(), Some(Event::Writable(id(12))));
        it.reset(id(0), 0);
        assert_eq!(it.poll(), None);
        assert!(it.wanting.is_empty());
    }

    #[test]
    fn a_client_that_gives_up_an_answer_gets_a_reset() {
        let mut it = streams();
        it.on_data(id(0), 0, b"request", true).unwrap();
        it.read(id(0), 99);
        assert_eq!(it.read(id(0), 99), Piece::End);
        it.write(id(0), &vec![0; 3000].into());
        let (items, _) = packet(&mut it, 1000);
        events(&mut it);
        it.on_stop(id(0), 77).unwrap();
        it.on_stop(id(0), 78).unwrap();
        assert_eq!((events(&mut it), it.waiting), (vec![Event::Stopped(id(0))], 0));
        assert_eq!(it.write(id(0), &"more".into()), 0);
        it.reset(id(0), 5);
        items.iter().for_each(|item| it.lost(item));
        let (items, bytes) = packet(&mut it, 1000);
        assert_eq!(read(&bytes), [Frame::ResetStream { stream: 0, error: 77, final_size: 998 }]);
        items.iter().for_each(|item| it.lost(item));
        let (again, _) = packet(&mut it, 1000);
        assert!(items.iter().eq(again.iter()));
        assert_eq!((it.sending(), it.all.len()), (1, 1));
        items.iter().for_each(|item| it.arrived(item));
        assert_eq!((it.sending(), it.all.len()), (0, 0));
        again.iter().for_each(|item| it.lost(item));
        assert!(!it.is_ready() || it.kinds[0].is_due);
    }

    #[test]
    fn a_client_that_gives_up_a_request_gives_back_its_window() {
        let mut it = streams();
        it.on_data(id(0), 0, &[1; 50], false).unwrap();
        it.on_reset(id(0), 300).unwrap();
        assert_eq!(events(&mut it), [Event::Opened(id(0)), Event::Readable(id(0))]);
        it.on_reset(id(0), 300).unwrap();
        assert_eq!((it.read(id(0), 99), it.held, events(&mut it)), (Piece::Reset, 0, vec![]));
        assert_eq!(read(&packet(&mut it, 1000).1), [Frame::MaxData { limit: 1300 }]);
        assert_eq!(it.on_data(id(0), 0, &[1; 301], false), Err(Error::FinalSize));
        assert_eq!(it.on_reset(id(0), 299), Err(Error::FinalSize));
    }

    #[test]
    fn a_request_that_nobody_wants_stays_until_its_size_is_known() {
        let mut it = streams();
        it.on_data(id(0), 0, &[1; 50], false).unwrap();
        it.stop(id(0), 9);
        it.stop(id(0), 10);
        it.reset(id(0), 8);
        assert_eq!((it.read(id(0), 9), it.held, it.window.read), (Piece::Reset, 0, 50));
        let (items, bytes) = packet(&mut it, 1000);
        let mut frames = read(&bytes);
        frames.sort_by_key(|frame| matches!(frame, Frame::ResetStream { .. }));
        assert_eq!(frames, [Frame::StopSending { stream: 0, error: 9 }, Frame::ResetStream { stream: 0, error: 8, final_size: 0 }]);
        items.iter().for_each(|item| it.arrived(item));
        // What was on its way counts as read, and the windows still hold.
        it.on_data(id(0), 50, &[1; 350], false).unwrap();
        assert_eq!(it.on_data(id(0), 400, b"x", false), Err(Error::FlowControl));
        assert_eq!((it.all.len(), it.window.read, it.held), (1, 400, 0));
        it.on_reset(id(0), 400).unwrap();
        assert_eq!((it.all.len(), it.kinds[0].ended), (0, 1));
        // Known before anybody asked: there is nothing to stop.
        it.on_data(id(4), 0, b"all", true).unwrap();
        packet(&mut it, 1000);
        it.stop(id(4), 9);
        assert!(!it.is_ready());
    }

    #[test]
    fn a_client_without_streams_left_hears_of_every_one_that_ends() {
        let mut it = with(&Limits { streams_bidi: 100, ..OWN }, &CLIENT);
        let end = |it: &mut Streams, number: u64| {
            it.on_data(id(number), 0, b"", true).unwrap();
            assert_eq!(it.read(id(number), 9), Piece::End);
            it.finish(id(number));
            let (items, _) = packet(it, 1000);
            items.iter().for_each(|item| it.arrived(item));
        };
        (0..11).for_each(|index| end(&mut it, index * 4));
        assert!(!it.is_ready());
        end(&mut it, 11 * 4);
        assert_eq!(read(&packet(&mut it, 1000).1), [Frame::MaxStreams { one_way: false, limit: 112 }]);
        it.on_data(id(111 * 4), 0, b"", false).unwrap();
        end(&mut it, 50 * 4);
        assert_eq!(read(&packet(&mut it, 1000).1), [Frame::MaxStreams { one_way: false, limit: 113 }]);
    }

    /// Tiny pieces with holes, in as many streams as there are.
    #[test]
    fn holes_in_many_streams_have_one_limit() {
        const MANY: u64 = 1000;
        let own = Limits { data: 1 << 20, stream_data_bidi_remote: 1 << 20, streams_bidi: MANY, ..OWN };
        let mut it = with(&own, &CLIENT);
        let mut pieces = 0;
        let error = 'all: loop {
            for index in 0..MANY {
                if let Err(error) = it.on_data(id(index * 4), 2 * (pieces / MANY) + 1, b"x", false) {
                    break 'all error;
                }
                pieces += 1;
            }
        };
        assert_eq!(error, Error::Internal);
        assert!((1500..2500).contains(&pieces), "{pieces}");
    }

    /// What a client has of one stream.
    #[derive(Default)]
    struct Answer {
        bytes: BTreeMap<u64, u8>,
        size: Option<u64>,
        is_reset: bool,
    }

    /// Echoes of random bodies over a line that loses, doubles and delays, with streams given up by either side.
    #[test]
    fn any_line_brings_all_answers() {
        for seed in 1..60 {
            let mut random = Random(seed * 0x9e37_79b9);
            let own = Limits { data: 3000, stream_data_bidi_remote: 900, streams_bidi: 5, ..OWN };
            let mut client = Limits { data: 2000, stream_data_bidi_local: 700, ..CLIENT };
            let mut it = Streams::new(&own, 6000);
            it.set_client(&client);
            let count = 30;
            let bodies: Vec<Vec<u8>> = (0..count).map(|_| random.bytes(3000)).collect();
            // For the client: what it has sent, how far it may go, and the answers.
            let (mut sent, mut ended) = (vec![0usize; count], vec![false; count]);
            let mut windows = vec![own.stream_data_bidi_remote; count];
            let (mut all_sent, mut most, mut allowed) = (0u64, own.data, own.streams_bidi);
            let mut answers: Vec<Answer> = (0..count).map(|_| Answer::default()).collect();
            let mut stopped = vec![false; count];
            // For the server: what it has read and not written, and which requests are at their end.
            let mut echoes: BTreeMap<u64, (Vec<u8>, bool)> = BTreeMap::new();
            let mut to_server: Vec<(u64, usize, usize, bool)> = Vec::new();
            let mut under_way: Vec<(Items, Vec<u8>)> = Vec::new();
            for _ in 0..100_000 {
                match random.below(9) {
                    0 | 1 => {
                        let at = random.below(count as u64) as usize;
                        let room = (most - all_sent).min(windows[at] - sent[at] as u64) as usize;
                        let size = room.min(bodies[at].len() - sent[at]).min(random.below(500) as usize);
                        let fin = sent[at] + size == bodies[at].len();
                        if (at as u64) < allowed && !ended[at] && (size > 0 || fin) {
                            to_server.push((at as u64 * 4, sent[at], size, fin));
                            (sent[at], ended[at]) = (sent[at] + size, fin);
                            all_sent += size as u64;
                        }
                    }
                    2 | 3 if !to_server.is_empty() => {
                        let at = random.below(to_server.len() as u64) as usize;
                        let (number, start, size, fin) = if random.below(5) == 0 { to_server[at] } else { to_server.swap_remove(at) };
                        let body = &bodies[number as usize / 4][start..start + size];
                        it.on_data(id(number), start as u64, body, fin).unwrap();
                    }
                    4 | 5 => {
                        let (items, bytes) = packet(&mut it, 60 + random.below(1300) as usize);
                        if !bytes.is_empty() {
                            under_way.push((items, bytes));
                        }
                    }
                    6 if !under_way.is_empty() => {
                        let at = random.below(under_way.len() as u64) as usize;
                        let (items, bytes) = under_way.swap_remove(at);
                        // One of three is lost, or only seems to be.
                        let (is_lost, arrives) = (random.below(3) == 0, random.below(5) > 0);
                        if is_lost {
                            items.iter().for_each(|item| it.lost(item));
                        }
                        for frame in if is_lost && arrives { Vec::new() } else { read(&bytes) } {
                            match frame {
                                Frame::Stream { stream, offset, data, fin } => {
                                    let answer = &mut answers[stream as usize / 4];
                                    let end = offset + data.len() as u64;
                                    answer.bytes.extend((offset..).zip(data.iter().copied()));
                                    if fin {
                                        assert!(answer.size.is_none_or(|size| size == end));
                                        answer.size = Some(end);
                                    }
                                }
                                Frame::ResetStream { stream, .. } => answers[stream as usize / 4].is_reset = true,
                                Frame::MaxData { limit } => most = most.max(limit),
                                Frame::MaxStreamData { stream, limit } => {
                                    let window = &mut windows[stream as usize / 4];
                                    *window = limit.max(*window);
                                }
                                Frame::MaxStreams { one_way: false, limit } => allowed = allowed.max(limit),
                                other => panic!("{other:?}"),
                            }
                        }
                        if !is_lost {
                            items.iter().for_each(|item| it.arrived(item));
                        }
                    }
                    7 => {
                        client.data += random.below(600);
                        it.on_window(client.data);
                        let at = random.below(allowed.min(count as u64));
                        let has = answers[at as usize].bytes.len() as u64;
                        it.on_stream_window(id(at * 4), has + random.below(800)).unwrap();
                        if random.below(200) == 0 && !stopped[at as usize] {
                            stopped[at as usize] = true;
                            it.on_stop(id(at * 4), 1).unwrap();
                        }
                    }
                    _ => {}
                }
                while let Some(event) = it.poll() {
                    match event {
                        Event::Opened(number) => _ = echoes.insert(number.0, (Vec::new(), false)),
                        Event::Stopped(number) => echoes.get_mut(&number.0).unwrap().0.clear(),
                        Event::Readable(_) | Event::Writable(_) => {}
                    }
                    let (Event::Opened(number) | Event::Readable(number) | Event::Writable(number) | Event::Stopped(number)) = event;
                    let (echo, is_ended) = echoes.get_mut(&number.0).unwrap();
                    while !*is_ended {
                        match it.read(number, 1 + random.below(700) as usize) {
                            Piece::Bytes(bytes) => echo.extend_from_slice(&bytes),
                            Piece::Nothing => break,
                            Piece::End => *is_ended = true,
                            Piece::Reset => panic!("nobody gives up a request"),
                        }
                    }
                    let taken = it.write_copy(number, echo);
                    echo.drain(..taken);
                    if *is_ended && echo.is_empty() {
                        it.finish(number);
                    }
                }
                assert!(it.waiting <= 6000 + OVERHEAD && it.sent <= client.data);
                assert_eq!(it.waiting, it.all.iter().map(|stream| stream.1.sending.held()).sum::<usize>());
                assert_eq!(it.held, it.all.iter().map(|stream| stream.1.arriving.held()).sum::<usize>());
                if it.kinds[0].ended == count as u64 {
                    break;
                }
            }
            assert_eq!((it.kinds[0].ended, it.all.len(), it.waiting, it.held), (count as u64, 0, 0, 0), "seed {seed}");
            assert_eq!(it.window.read, all_sent);
            for ((answer, body), stopped) in answers.iter().zip(&bodies).zip(stopped) {
                assert!(stopped || !answer.is_reset);
                if !answer.is_reset {
                    assert!(answer.size == Some(body.len() as u64) && answer.bytes.values().eq(body), "seed {seed}");
                }
            }
        }
    }
}
