//! One connection. What arrives goes to the parts that understand it, and what leaves is written and counted in one place, so that
//! nothing goes past the two brakes: the window, and three times what came from an address that is not proven.
use crate::acks::Acks;
use crate::address::{Change, Paths};
use crate::arriving::Arriving;
use crate::congestion::Congestion;
use crate::error::Error;
use crate::frame::{self, Ack, Frame};
use crate::ids::{self, Ids, Token};
use crate::items::{Item, Items};
use crate::keys::{Changing, Keys, TAG, Written};
use crate::packet::{self, ConnectionId, Head, Kind, Protected};
use crate::parameters::{Client, Limits, Server};
use crate::recovery::{Expired, Fate, Outcome, Packet, Recovery, Space};
use crate::search::{SMALLEST, Search};
use crate::sending::Sending;
use crate::streams::{self, StreamId, Streams};
use crate::varint;
use handshake::{Alert, Found, Level, Sites, Step};
use std::mem::take;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SPACES: [Space; 3] = [Space::Initial, Space::Handshake, Space::Data];
/// So far may the messages of the handshake run ahead of a part that is missing, RFC 9000 section 7.5.
const MOST_AHEAD: u64 = 16 << 10;
/// The head of a short packet, a frame of a few bytes and the tag.
const LEAST: usize = 64;
/// A head as long as it can be, CONNECTION_CLOSE without a reason, and the tag.
const LEAST_CLOSE: usize = 54 + 18 + TAG;
/// The kernel cuts so much into datagrams with one call.
const MOST_BYTES: usize = 65_000;
/// After so many packets it is worth the while to look for longer datagrams. Most connections end before.
const SHORT: u64 = 12;
const PROBES: u8 = 2;
/// So many probes without an answer can mean that long datagrams no longer get through.
const SILENT: u32 = 3;
/// What our sockets take.
const MAX_UDP_PAYLOAD_SIZE: u64 = 1472;
/// ECT(0), RFC 3168.
const ECT0: u8 = 2;

/// Where the datagrams in the buffer go. All have `segment` bytes, only the last one may have less.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Transmit {
    pub to: SocketAddr,
    pub from: Option<IpAddr>,
    pub segment: Option<usize>,
    pub ecn: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The handshake is over.
    Connected,
    Stream(streams::Event),
    /// It has ended, and not because of `close`.
    Closed,
}

/// For all connections of a server.
#[derive(Clone, Debug)]
pub struct Settings {
    pub limits: Limits,
    /// How much of the answers on one connection may wait for the client.
    pub send_window: usize,
    pub idle: Duration,
}

/// How a connection begins.
pub struct Start {
    pub now: Instant,
    pub from: SocketAddr,
    /// The destination in the first packet of the client.
    pub original: ConnectionId,
    /// The source of our Retry, after which the client has sent a second first packet.
    pub retry: Option<ConnectionId>,
    pub ours: ConnectionId,
    pub theirs: ConnectionId,
    pub token: Token,
    pub random: u64,
    /// Seconds since 1970.
    pub clock: u64,
}

/// The packets that are in the buffer and not sealed yet. One for all connections.
#[derive(Default)]
pub struct Scratch(Vec<Written>);

/// The number that the client gets in CONNECTION_CLOSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reason(u64);

impl From<Error> for Reason {
    fn from(error: Error) -> Self {
        Self(error as u64)
    }
}

/// RFC 9001 section 4.8.
impl From<Alert> for Reason {
    fn from(alert: Alert) -> Self {
        Self(0x100 | alert as u64)
    }
}

enum State {
    Open,
    /// The client still gets an answer from time to time, in case it has not heard of the end.
    Closing(Box<Closing>),
    /// The client has closed.
    Draining(Instant),
    Over,
}

struct Closing {
    until: Instant,
    error: u64,
    frame: Option<u64>,
    reason: Box<[u8]>,
    heard: u32,
    is_due: bool,
}

/// What each of the three kinds of packets has for itself.
#[derive(Default)]
struct Stage {
    acks: Acks,
    incoming: Arriving,
    outgoing: Sending,
}

impl Stage {
    fn new() -> Self {
        Self { outgoing: Sending::new(varint::MAX), ..Self::default() }
    }
}

/// What a packet had in it.
#[derive(Default)]
struct Carried {
    items: Items,
    /// The highest number that its ACK acknowledged.
    acknowledged: Option<u64>,
}

/// All that packets take along.
struct Content {
    stages: [Stage; 3],
    streams: Streams,
    ids: Ids,
    search: Search,
    /// HANDSHAKE_DONE
    done_due: bool,
    ping_due: bool,
}

/// A packet that is written, but not sealed, and not yet counted.
struct Draft {
    written: Written,
    asks: bool,
    carried: Carried,
}

/// The datagram that a packet came in.
#[derive(Clone, Copy)]
struct Arrival {
    now: Instant,
    from: SocketAddr,
    ecn: Option<u8>,
    size: usize,
}

pub struct Connection {
    state: State,
    /// None once the handshake is over.
    tls: Option<Box<handshake::Server>>,
    found: Option<Box<Found>>,
    early: [Option<Box<Keys>>; 2],
    keys: Option<Box<Changing>>,
    /// When the keys from before a change go away.
    forget: Option<Instant>,
    content: Content,
    recovery: Recovery<Carried>,
    congestion: Congestion,
    paths: Paths,
    /// Our address where the client is.
    local: Option<IpAddr>,
    /// Our id in the newest packet of the client.
    used: ConnectionId,
    source: ConnectionId,
    /// The id that the client has made up, for the endpoint to forget.
    first: Option<ConnectionId>,
    /// When the pace lets the next packet go.
    wait: Option<Instant>,
    /// How many packets may leave in spite of the window, and in which space the client was silent.
    probes: u8,
    silent: Space,
    exponent: u32,
    idle: Duration,
    /// Since when nothing happens.
    quiet: Instant,
    has_heard: bool,
    has_asked: bool,
    spin: bool,
    random: u64,
    /// The next packet number to be left out.
    leave_at: u64,
    is_connected_due: bool,
    is_closed_due: bool,
}

fn level(space: Space) -> Level {
    match space {
        Space::Initial => Level::Initial,
        Space::Handshake => Level::Handshake,
        Space::Data => Level::Application,
    }
}

impl Connection {
    pub fn new(start: Start, settings: &Settings, sites: Arc<dyn Sites>) -> Self {
        let Start { now, from, original, retry, ours, theirs, token, mut random, clock } = start;
        let mut parameters = Vec::with_capacity(160);
        let reserved = (31 * (next(&mut random) >> 40) + 27, &next(&mut random).to_be_bytes()[..(random % 8) as usize]);
        Server {
            original_destination: original,
            initial_source: ours,
            retry_source: retry,
            reset_token: token,
            max_idle_timeout: settings.idle.as_millis() as u64,
            max_udp_payload_size: MAX_UDP_PAYLOAD_SIZE,
            limits: settings.limits,
            active_connection_id_limit: ids::THEIRS as u64,
            reserved,
        }
        .write(&mut parameters);
        let mut paths = Paths::new(from);
        if retry.is_some() {
            paths.prove(from);
        }
        Self {
            state: State::Open,
            tls: Some(Box::new(handshake::Server::new(sites, Some(parameters.into()), clock))),
            found: None,
            early: [Some(Box::new(Keys::initial(&retry.unwrap_or(original)))), None],
            keys: None,
            forget: None,
            content: Content {
                stages: [Stage::new(), Stage::new(), Stage::new()],
                streams: Streams::new(&settings.limits, settings.send_window),
                ids: Ids::new(ours, theirs),
                search: Search::new(),
                done_due: false,
                ping_due: false,
            },
            recovery: Recovery::new(),
            congestion: Congestion::new(SMALLEST.into()),
            paths,
            local: None,
            used: ours,
            source: ours,
            first: Some(retry.unwrap_or(original)),
            wait: None,
            probes: 0,
            silent: Space::Initial,
            exponent: 0,
            idle: settings.idle,
            quiet: now,
            has_heard: false,
            has_asked: false,
            spin: next(&mut random) & 1 == 1,
            leave_at: next(&mut random) % 64,
            random,
            is_connected_due: false,
            is_closed_due: false,
        }
    }

    /// What has happened. To be asked until there is nothing more, and `Writable` has to be followed by the write at once.
    pub fn poll(&mut self) -> Option<Event> {
        if take(&mut self.is_connected_due) {
            return Some(Event::Connected);
        }
        let event = self.content.streams.poll().map(Event::Stream);
        event.or_else(|| take(&mut self.is_closed_due).then_some(Event::Closed))
    }

    pub fn streams(&mut self) -> &mut Streams {
        &mut self.content.streams
    }

    /// What the two sides have agreed on, once they are connected.
    pub fn found(&self) -> Option<&Found> {
        self.found.as_deref()
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open)
    }

    /// Nothing more can come of it, and nobody has to know its ids.
    pub fn is_over(&self) -> bool {
        matches!(self.state, State::Over)
    }

    /// Whether at least one packet was real.
    pub fn has_heard(&self) -> bool {
        self.has_heard
    }

    pub fn is_shaking(&self) -> bool {
        self.tls.is_some()
    }

    pub fn round_trip(&self) -> Duration {
        self.recovery.round_trip().smoothed()
    }

    pub fn remote(&self) -> SocketAddr {
        self.paths.current()
    }

    pub fn local(&self) -> Option<IpAddr> {
        self.local
    }

    pub fn ids(&mut self) -> &mut Ids {
        &mut self.content.ids
    }

    /// The id in the first packet of the client. Nobody uses it after the handshake.
    pub fn take_first(&mut self) -> Option<ConnectionId> {
        self.first.take()
    }

    /// Asks the client whether it is still there.
    pub fn ping(&mut self) {
        self.content.ping_due = self.is_open();
    }

    pub fn close(&mut self, now: Instant, error: u64, reason: &[u8]) {
        self.shut(now, error, None, reason);
    }

    fn fail(&mut self, now: Instant, reason: Reason) {
        self.is_closed_due |= self.is_open();
        self.shut(now, reason.0, Some(0), &[]);
    }

    fn shut(&mut self, now: Instant, error: u64, frame: Option<u64>, reason: &[u8]) {
        if self.is_open() {
            let until = now + self.recovery.probe_timeout() * 3;
            self.state = State::Closing(Box::new(Closing { until, error, frame, reason: reason.into(), heard: 0, is_due: true }));
            self.let_go();
        }
    }

    /// The client is gone, or has said that it goes.
    fn end(&mut self, state: State) {
        self.is_closed_due |= self.is_open();
        self.state = state;
        self.let_go();
    }

    /// Nobody asks for the streams any more.
    fn let_go(&mut self) {
        self.content.streams = Streams::new(&Limits::default(), 0);
        self.tls = None;
    }

    // Receiving

    pub fn receive(&mut self, now: Instant, from: SocketAddr, local: Option<IpAddr>, ecn: Option<u8>, datagram: &mut [u8]) {
        // Nobody moves before the handshake is over, RFC 9000 section 9.
        if self.tls.is_some() && from != self.paths.current() {
            return;
        }
        self.paths.received(from, datagram.len());
        match &mut self.state {
            State::Open => {
                let arrival = Arrival { now, from, ecn, size: datagram.len() };
                self.local = self.local.or(local);
                if let Err(reason) = self.read(arrival, local, datagram) {
                    self.fail(now, reason);
                }
            }
            State::Closing(closing) => {
                closing.heard += 1;
                closing.is_due |= closing.heard.is_power_of_two();
            }
            State::Draining(_) | State::Over => {}
        }
    }

    fn read(&mut self, arrival: Arrival, local: Option<IpAddr>, datagram: &mut [u8]) -> Result<(), Reason> {
        // Whoever tries to open a packet leaves nothing of it.
        let token = datagram.last_chunk::<16>().copied();
        let (mut start, mut first) = (0, None);
        while let Some(Head::Protected(packet)) = packet::read(datagram, start, ids::SIZE) {
            let end = packet.end;
            // Two connections never share a datagram, RFC 9000 section 12.2.
            if *first.get_or_insert(packet.destination) == packet.destination {
                let is_real = self.open(arrival, local, datagram, start, &packet)?;
                if !is_real && packet.kind == Kind::Short && token.is_some_and(|token| self.content.ids.is_reset(&token)) {
                    self.end(State::Over);
                }
                if !self.is_open() {
                    break;
                }
            }
            start = end;
        }
        Ok(())
    }

    /// False: no key opens it.
    fn open(
        &mut self,
        arrival: Arrival,
        local: Option<IpAddr>,
        datagram: &mut [u8],
        start: usize,
        packet: &Protected,
    ) -> Result<bool, Reason> {
        let space = match packet.kind {
            // Shorter ones could make us send more than came, RFC 9000 section 14.1.
            Kind::Initial if arrival.size >= SMALLEST.into() => Space::Initial,
            Kind::Handshake => Space::Handshake,
            // The client has not proven yet who it is, RFC 9001 section 5.7.
            Kind::Short if self.tls.is_none() => Space::Data,
            _ => return Ok(true),
        };
        let expected = self.stage(space).acks.expected();
        let opened = match (space, &mut self.early, &mut self.keys) {
            (Space::Initial, [Some(keys), _], _) | (Space::Handshake, [_, Some(keys)], _) => {
                keys.open(datagram, start, packet, expected)?
            }
            (Space::Data, _, Some(keys)) => {
                let phase = keys.phase();
                let opened = keys.open(datagram, start, packet, expected)?;
                if keys.phase() != phase {
                    self.forget = Some(arrival.now + self.recovery.probe_timeout() * 3);
                }
                opened
            }
            _ => return Ok(true),
        };
        let Some(opened) = opened else { return Ok(false) };
        if !self.stage(space).acks.insert(opened.number) {
            return Ok(true);
        }
        if space == Space::Handshake {
            // Only the client at this address could read our first packet, RFC 9000 section 8.1.
            self.paths.prove(arrival.from);
            self.discard(Space::Initial);
        }
        (self.quiet, self.has_heard, self.has_asked) = (arrival.now, true, false);
        let (mut asks, mut is_probing) = (false, true);
        for frame in frame::frames(packet.kind, &datagram[opened.text])? {
            let frame = frame?;
            asks |= frame.asks_for_ack();
            is_probing &= frame.is_probing();
            self.on_frame(arrival, space, &packet.destination, frame)?;
            if !self.is_open() {
                return Ok(true);
            }
        }
        if !self.has_keys(space) {
            return Ok(true);
        }
        let acks = &mut self.stage(space).acks;
        let is_newest = acks.came(arrival.now, opened.number, expected, asks, arrival.ecn, space != Space::Data);
        if is_newest && !is_probing && space == Space::Data {
            self.follow(arrival, local, packet.destination)?;
        }
        Ok(true)
    }

    /// The newest packet shows where the client is, RFC 9000 section 9.3.
    fn follow(&mut self, arrival: Arrival, local: Option<IpAddr>, used: ConnectionId) -> Result<(), Reason> {
        self.local = local.or(self.local);
        let is_other = std::mem::replace(&mut self.used, used) != used;
        if arrival.from != self.paths.current() {
            let change = self.paths.moved(arrival.from, arrival.now, self.recovery.probe_timeout());
            // A client that takes another id of ours for its new address does not want to be recognized there. If only a box on
            // the way has changed the address, it knows nothing of it, and keeps its id.
            if change != Change::No && is_other {
                self.content.ids.switch()?;
            }
            self.moved(change);
        }
        Ok(())
    }

    fn moved(&mut self, change: Change) {
        match change {
            Change::No | Change::SameHost => {}
            Change::Elsewhere => {
                self.recovery.start_over();
                self.shrink();
                self.congestion.start_over();
            }
            Change::Lost => self.end(State::Over),
        }
    }

    /// Back to datagrams that get through everywhere.
    fn shrink(&mut self) {
        self.content.search.start_over();
        self.congestion.set_datagram(SMALLEST.into());
    }

    fn on_frame(&mut self, arrival: Arrival, space: Space, used: &ConnectionId, frame: Frame) -> Result<(), Reason> {
        let streams = &mut self.content.streams;
        match frame {
            Frame::Padding | Frame::Ping | Frame::DataBlocked { .. } | Frame::StreamsBlocked { .. } => {}
            Frame::Stream { stream, offset, data, fin } => streams.on_data(StreamId(stream), offset, data, fin)?,
            Frame::Ack(ack) => self.on_ack(arrival.now, space, &ack)?,
            Frame::Crypto { offset, data } => self.on_crypto(space, offset, data)?,
            Frame::ResetStream { stream, final_size, .. } => streams.on_reset(StreamId(stream), final_size)?,
            Frame::StopSending { stream, error } => streams.on_stop(StreamId(stream), error)?,
            Frame::MaxData { limit } => streams.on_window(limit),
            Frame::MaxStreamData { stream, limit } => streams.on_stream_window(StreamId(stream), limit)?,
            Frame::MaxStreams { one_way, limit } => streams.on_count(one_way, limit),
            Frame::StreamDataBlocked { stream, .. } => streams.on_blocked(StreamId(stream))?,
            Frame::NewConnectionId { sequence, retire_prior_to, id, reset_token } => {
                self.content.ids.on_new(sequence, retire_prior_to, id, reset_token)?;
            }
            Frame::RetireConnectionId { sequence } => self.content.ids.on_retire(sequence, used)?,
            Frame::PathChallenge { data } => self.paths.answer_later(arrival.from, data),
            Frame::PathResponse { data } => _ = self.paths.answered(data),
            Frame::Close { .. } => {
                let until = arrival.now + self.recovery.probe_timeout() * 3;
                self.end(State::Draining(until));
            }
            Frame::NewToken { .. } | Frame::HandshakeDone => return Err(Error::ProtocolViolation.into()),
        }
        Ok(())
    }

    fn on_ack(&mut self, now: Instant, space: Space, ack: &Ack) -> Result<(), Reason> {
        let delay = Duration::from_micros(ack.delay.saturating_mul(1 << self.exponent));
        let marks = ack.ecn.map(|ecn| [ecn.ect0, ecn.ect1, ecn.ce]);
        let (content, congestion) = (&mut self.content, &mut self.congestion);
        let mut each = |fate, packet| content.learn(congestion, space, fate, packet);
        let outcome = self.recovery.on_ack(now, space, ack.ranges(), delay, marks, &mut each)?;
        let round_trip = self.recovery.round_trip();
        self.congestion.end_of_ack(now, self.recovery.under_way(), round_trip.smoothed(), round_trip.latest());
        if let (Space::Data, Some(newest), Some(keys)) = (space, outcome.newest, &mut self.keys) {
            keys.acknowledged(newest);
        }
        self.congested(now, outcome);
        self.congestion.set_datagram(self.content.search.size());
        Ok(())
    }

    fn congested(&mut self, now: Instant, outcome: Outcome) {
        if let Some(sent) = outcome.congested {
            self.congestion.lost(now, sent, outcome.is_persistent);
        }
    }

    // The handshake

    fn on_crypto(&mut self, space: Space, offset: u64, data: &[u8]) -> Result<(), Reason> {
        self.stage(space).incoming.insert_crypto(offset, data, MOST_AHEAD)?;
        while let Some(piece) = self.stage(space).incoming.read(usize::MAX) {
            // After the handshake a client has nothing to say with these frames.
            self.tls.as_mut().ok_or(Alert::UnexpectedMessage)?.read(level(space), &piece)?;
            self.shake(false)?;
        }
        Ok(())
    }

    /// Takes the handshake as far as it goes. A slow signature waits until all that comes before it has left.
    fn shake(&mut self, may_be_slow: bool) -> Result<(), Reason> {
        while let Some(tls) = self.tls.as_mut().filter(|tls| may_be_slow || !tls.is_slow_next()) {
            match tls.step()? {
                Some(Step::Send(level, message)) => self.content.stages[level as usize].outgoing.write(message.into()),
                Some(Step::Keys(Level::Handshake, keys)) => {
                    self.early[1] = Some(Box::new(Keys::new(&keys)));
                    self.on_parameters()?;
                }
                Some(Step::Keys(Level::Application, keys)) => self.keys = Some(Box::new(Changing::new(&keys))),
                Some(Step::Keys(Level::Initial, _)) => {}
                None if tls.is_over() => self.on_connected(),
                None => break,
            }
        }
        Ok(())
    }

    fn on_parameters(&mut self) -> Result<(), Reason> {
        let bytes = self.tls.as_ref().and_then(|tls| tls.found().quic.as_deref()).ok_or(Alert::MissingExtension)?;
        let client = Client::read(bytes)?;
        // Somebody on the way could have changed the head of the first packet, but not this, RFC 9000 section 7.3.
        if client.initial_source != *self.content.ids.current() {
            return Err(Error::TransportParameter.into());
        }
        if client.max_idle_timeout > 0 {
            self.idle = self.idle.min(Duration::from_millis(client.max_idle_timeout));
        }
        self.exponent = client.ack_delay_exponent;
        self.recovery.set_client(Duration::from_millis(client.max_ack_delay));
        self.content.search.set_client(client.max_udp_payload_size);
        self.content.ids.set_client(client.active_connection_id_limit);
        self.content.streams.set_client(&client.limits);
        Ok(())
    }

    fn on_connected(&mut self) {
        self.found = self.tls.take().map(|tls| Box::new(tls.into_found()));
        self.recovery.confirm();
        self.discard(Space::Handshake);
        self.content.done_due = true;
        self.is_connected_due = true;
    }

    /// The keys of this space have done their work, RFC 9001 section 4.9.
    fn discard(&mut self, space: Space) {
        if self.early[space as usize].take().is_some() {
            self.recovery.discard(space);
            *self.stage(space) = Stage::default();
        }
    }

    fn has_keys(&self, space: Space) -> bool {
        match space {
            Space::Data => self.keys.is_some(),
            _ => self.early[space as usize].is_some(),
        }
    }

    fn stage(&mut self, space: Space) -> &mut Stage {
        &mut self.content.stages[space as usize]
    }

    // Time

    pub fn timeout(&self) -> Option<Instant> {
        match &self.state {
            State::Over => return None,
            State::Closing(closing) => return Some(closing.until),
            State::Draining(until) => return Some(*until),
            State::Open => {}
        }
        // As long as nothing may leave, there is nothing to wait for but the client, RFC 9002 section 6.2.2.1.
        let sending = self.size().is_some().then(|| {
            let acks =
                SPACES.iter().filter(|&&space| self.has_keys(space)).filter_map(|&space| self.content.stages[space as usize].acks.due());
            acks.chain(self.recovery.timeout()).chain(self.wait).min()
        });
        [Some(self.idle_until()), self.forget, self.paths.timeout(), sending.flatten()].into_iter().flatten().min()
    }

    /// RFC 9000 section 10.1. Nobody stays much longer only because its answers are slow.
    fn idle_until(&self) -> Instant {
        self.quiet + self.idle.max((self.recovery.probe_timeout() * 3).min(self.idle * 2))
    }

    /// `transmit` has to be asked afterwards.
    pub fn on_timeout(&mut self, now: Instant) {
        let until = match &self.state {
            State::Over => return,
            State::Closing(closing) => closing.until,
            State::Draining(until) => *until,
            State::Open => self.idle_until(),
        };
        if until <= now {
            return self.end(State::Over);
        }
        if !self.is_open() {
            return;
        }
        if self.forget.take_if(|at| *at <= now).is_some()
            && let Some(keys) = &mut self.keys
        {
            keys.forget();
        }
        let change = self.paths.on_timeout(now);
        self.moved(change);
        if self.size().is_none() || self.recovery.timeout().is_none_or(|at| at > now) {
            return;
        }
        let (content, congestion) = (&mut self.content, &mut self.congestion);
        let mut each = |space, fate, packet| content.learn(congestion, space, fate, packet);
        match self.recovery.on_timeout(now, &mut each) {
            Expired::Nothing => {}
            Expired::Lost(outcome) => {
                self.congested(now, outcome);
                self.congestion.set_datagram(self.content.search.size());
            }
            Expired::Probe(space) => self.probe(space),
        }
    }

    /// The client is silent. What it has not acknowledged for the longest time leaves again, because that is what it misses if a packet
    /// was lost, RFC 9002 section 6.2.4.
    fn probe(&mut self, silent: Space) {
        (self.probes, self.silent) = (PROBES, silent);
        for space in SPACES.into_iter().filter(|&space| (space == Space::Data) == (silent == Space::Data)) {
            for carried in self.recovery.waiting(space).take(PROBES.into()) {
                self.content.repeat(space, carried);
            }
        }
        if self.recovery.probes() == SILENT && self.content.search.size() > SMALLEST.into() {
            self.shrink();
        }
    }

    // Sending

    /// The longest datagram that may go to the client now. None: its address is not proven, and has had three times what came from it.
    fn size(&self) -> Option<usize> {
        let size = self.content.search.size().min(self.paths.room(self.paths.current()));
        let least = if self.tls.is_some() { SMALLEST.into() } else { LEAST };
        (size >= least).then_some(size)
    }

    /// Writes up to `most` datagrams for the client into the buffer. To be asked until there are none.
    pub fn transmit(&mut self, now: Instant, most: usize, buffer: &mut Vec<u8>, scratch: &mut Scratch) -> Option<Transmit> {
        let written = &mut scratch.0;
        buffer.clear();
        written.clear();
        if self.is_open() {
            match self.write(now, most, buffer, written) {
                Ok(transmit) => return transmit,
                Err(reason) => self.fail(now, reason),
            }
            buffer.clear();
        }
        let transmit = self.write_close(now, buffer).unwrap_or_default();
        if transmit.is_none() {
            buffer.clear();
        }
        transmit
    }

    fn write(&mut self, now: Instant, most: usize, buffer: &mut Vec<u8>, written: &mut Vec<Written>) -> Result<Option<Transmit>, Reason> {
        if self.tls.is_none() {
            if let Some(keys) = self.keys.as_mut().filter(|keys| keys.is_worn()) {
                keys.update();
                self.forget = Some(now + self.recovery.probe_timeout() * 3);
            }
            if self.paths.is_ready()
                && let Some(transmit) = self.write_path(now, buffer, written)?
            {
                return Ok(Some(transmit));
            }
            if self.recovery.next(Space::Data) >= SHORT
                && let Some(transmit) = self.write_search(now, buffer, written)?
            {
                return Ok(Some(transmit));
            }
        }
        loop {
            let transmit = self.write_batch(now, most, buffer, written)?;
            if transmit.is_some() {
                return Ok(transmit);
            }
            self.probes = 0;
            // The signature is not worth its time as long as it could not leave.
            if self.size().is_none() || !self.tls.as_ref().is_some_and(|tls| tls.is_slow_next()) {
                return Ok(None);
            }
            self.shake(true)?;
        }
    }

    fn write_batch(
        &mut self,
        now: Instant,
        most: usize,
        buffer: &mut Vec<u8>,
        written: &mut Vec<Written>,
    ) -> Result<Option<Transmit>, Reason> {
        let Some(size) = self.size() else { return Ok(None) };
        let (to, mut room) = (self.paths.current(), self.room(now));
        let most = most.min(MOST_BYTES / size).min(self.paths.room(to) / size);
        let is_marked = self.recovery.uses_marks();
        let mut sent = 0;
        for left in (0..most).rev() {
            let start = buffer.len();
            let is_free = room >= size;
            let is_followed = left > 0 && room >= 2 * size;
            let bytes = self.write_datagram(now, start + size, is_free || self.probes > 0, is_followed, buffer, written)?;
            if bytes > 0 {
                self.probes = self.probes.saturating_sub(1);
            }
            sent += bytes;
            room = room.saturating_sub(bytes);
            if buffer.len() < start + size {
                break;
            }
        }
        self.leave(now, to, sent, buffer, written)?;
        let segment = (buffer.len() > size).then_some(size);
        Ok((!buffer.is_empty()).then(|| Transmit { to, from: self.local, segment, ecn: is_marked.then_some(ECT0) }))
    }

    /// What the window and the pace allow.
    fn room(&mut self, now: Instant) -> usize {
        self.wait = None;
        if !self.content.is_ready() {
            return 0;
        }
        match self.congestion.room(now, self.recovery.under_way(), self.recovery.round_trip().smoothed()) {
            Ok(room) => room,
            Err(wait) => {
                self.wait = wait;
                0
            }
        }
    }

    /// Seals the packets and counts them. Whatever leaves goes through here, only CONNECTION_CLOSE has its own way.
    fn leave(&mut self, now: Instant, to: SocketAddr, sent: usize, buffer: &mut [u8], written: &[Written]) -> Result<(), Reason> {
        if let Some(keys) = self.keys.as_mut().filter(|_| !written.is_empty()) {
            keys.protect(buffer, written)?;
        }
        if sent > 0 {
            self.congestion.sent(now, sent, self.recovery.under_way());
            if !std::mem::replace(&mut self.has_asked, true) {
                self.quiet = now;
            }
        }
        if self.paths.spend(to, buffer.len()) { Ok(()) } else { Err(Error::Internal.into()) }
    }

    /// One datagram up to `end`, with a packet for each kind of keys that has something to say. Returns how many of its bytes the client
    /// has to acknowledge.
    fn write_datagram(
        &mut self,
        now: Instant,
        end: usize,
        may_fill: bool,
        is_followed: bool,
        buffer: &mut Vec<u8>,
        written: &mut Vec<Written>,
    ) -> Result<usize, Reason> {
        let mut drafts = SPACES.map(|space| {
            let has_room = self.has_keys(space) && buffer.len() + LEAST <= end;
            has_room.then(|| self.write_packet(now, space, end - TAG, may_fill, buffer)).flatten()
        });
        let is_first = matches!(&drafts[0], Some(draft) if draft.asks);
        let Some(last) = drafts.iter_mut().flatten().next_back() else { return Ok(0) };
        // Zeros before the tag are PADDING. All datagrams of one call have the same size, and with the first ones the client sees
        // whether the way is good for 1200 bytes, RFC 9000 section 14.1.
        if is_first || is_followed && self.content.is_ready() {
            buffer.resize(end, 0);
            last.written.packet.end = end;
        }
        let mut bytes = 0;
        for (space, draft) in SPACES.into_iter().zip(drafts) {
            if let Some(draft) = draft {
                bytes += self.count(now, space, draft, buffer, written)?;
            }
        }
        Ok(bytes)
    }

    /// A packet has its final size.
    fn count(&mut self, now: Instant, space: Space, draft: Draft, buffer: &mut [u8], written: &mut Vec<Written>) -> Result<usize, Reason> {
        let Draft { written: one, asks, carried } = draft;
        let bytes = if asks { one.packet.len() } else { 0 };
        self.recovery.sent(space, one.number, now, asks, bytes as u16, carried);
        match self.early.get_mut(space as usize) {
            Some(keys) => {
                packet::fill_length(one.at, TAG, &mut buffer[..one.packet.end - TAG]);
                keys.as_mut().ok_or(Error::Internal)?.protect(buffer, &[one])?;
            }
            None => written.push(one),
        }
        Ok(bytes)
    }

    /// The head of the next packet. Returns the packet, which still has to get its end.
    fn write_head(&mut self, space: Space, buffer: &mut Vec<u8>) -> Written {
        let mut number = self.recovery.next(space);
        if space == Space::Data && number >= self.leave_at {
            self.recovery.leave_out();
            self.leave_at = 2 * number + 64 + next(&mut self.random) % (number + 64);
            number += 1;
        }
        let size = packet::shortest(number, self.recovery.acknowledged(space));
        let (start, theirs) = (buffer.len(), self.content.ids.current());
        let at = match space {
            Space::Initial => packet::write_initial(theirs, &self.source, number, size, buffer),
            Space::Handshake => packet::write_handshake(theirs, &self.source, number, size, buffer),
            Space::Data => {
                let phase = self.keys.as_ref().is_some_and(|keys| keys.phase());
                packet::write_short(theirs, self.spin, phase, number, size, buffer)
            }
        };
        Written { packet: start..start, at, size, number }
    }

    /// Makes room for the tag. The sample for the head has to lie inside the packet, RFC 9001 section 5.4.2.
    fn end_packet(written: &mut Written, buffer: &mut Vec<u8>) {
        buffer.resize(buffer.len().max(written.at + 4) + TAG, 0);
        written.packet.end = buffer.len();
    }

    /// None: there is nothing to say, and nothing is written.
    fn write_packet(&mut self, now: Instant, space: Space, end: usize, may_fill: bool, buffer: &mut Vec<u8>) -> Option<Draft> {
        let is_silent = self.probes == PROBES && self.silent == space;
        let acks = &self.content.stages[space as usize].acks;
        if !acks.is_due(now) && !is_silent && !(may_fill && self.content.has(space)) {
            return None;
        }
        let mut written = self.write_head(space, buffer);
        let mut carried = Carried::default();
        let acks = &self.content.stages[space as usize].acks;
        carried.acknowledged = acks.write(now, end.saturating_sub(buffer.len()), buffer);
        let start = buffer.len();
        if may_fill {
            self.content.write_frames(space, end, buffer, &mut carried.items);
        }
        if buffer.len() == start && is_silent {
            Frame::Ping.write(buffer);
        }
        let asks = buffer.len() > start;
        if !asks && carried.acknowledged.is_none() {
            buffer.truncate(written.packet.start);
            return None;
        }
        if carried.acknowledged.is_some() {
            self.stage(space).acks.written();
        }
        Self::end_packet(&mut written, buffer);
        Some(Draft { written, asks, carried })
    }

    /// Questions and answers that prove an address have a datagram of their own, because it may go to another one.
    fn write_path(&mut self, now: Instant, buffer: &mut Vec<u8>, written: &mut Vec<Written>) -> Result<Option<Transmit>, Reason> {
        let round_trip = self.recovery.round_trip().smoothed();
        if let Err(wait) = self.congestion.room(now, self.recovery.under_way(), round_trip) {
            self.wait = wait;
            return Ok(None);
        }
        let (to, frame) = if let Some((to, data)) = self.paths.challenge_due(now, LEAST) {
            (to, Frame::PathChallenge { data })
        } else if let Some((to, data)) = self.paths.next_answer(LEAST) {
            (to, Frame::PathResponse { data })
        } else {
            return Ok(None);
        };
        let size = if self.paths.room(to) >= SMALLEST.into() { SMALLEST.into() } else { 0 };
        self.write_alone(now, to, frame, size, true, Carried::default(), buffer, written).map(Some)
    }

    /// Tries whether longer datagrams get through. A loss says nothing about the line, so it does not count in the window.
    fn write_search(&mut self, now: Instant, buffer: &mut Vec<u8>, written: &mut Vec<Written>) -> Result<Option<Transmit>, Reason> {
        let to = self.paths.current();
        let Some(size) = self.content.search.next().filter(|_| self.paths.is_proven(to)) else { return Ok(None) };
        self.content.search.sent();
        let mut carried = Carried::default();
        carried.items.push(Item::Size(size));
        self.write_alone(now, to, Frame::Ping, size.into(), false, carried, buffer, written).map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_alone(
        &mut self,
        now: Instant,
        to: SocketAddr,
        frame: Frame,
        size: usize,
        is_counted: bool,
        carried: Carried,
        buffer: &mut Vec<u8>,
        written: &mut Vec<Written>,
    ) -> Result<Transmit, Reason> {
        let is_marked = self.recovery.uses_marks();
        let mut one = self.write_head(Space::Data, buffer);
        frame.write(buffer);
        Self::end_packet(&mut one, buffer);
        buffer.resize(buffer.len().max(size), 0);
        one.packet.end = buffer.len();
        let bytes = if is_counted { buffer.len() } else { 0 };
        self.recovery.sent(Space::Data, one.number, now, true, bytes as u16, carried);
        if to != self.paths.current() {
            self.recovery.went_elsewhere(Space::Data);
        }
        written.push(one);
        self.leave(now, to, bytes, buffer, written)?;
        Ok(Transmit { to, from: self.local, segment: None, ecn: is_marked.then_some(ECT0) })
    }

    /// The window does not hold up the last word, but three times what came does.
    fn write_close(&mut self, now: Instant, buffer: &mut Vec<u8>) -> Result<Option<Transmit>, Reason> {
        let to = self.paths.current();
        let end = self.paths.room(to).min(SMALLEST.into());
        for space in SPACES {
            if !self.has_keys(space) || buffer.len() + LEAST_CLOSE > end {
                continue;
            }
            let State::Closing(closing) = &self.state else { return Ok(None) };
            if !closing.is_due {
                return Ok(None);
            }
            let (error, frame, reason) = match closing.frame {
                // During the handshake others can read along, RFC 9000 section 10.2.3.
                None if space != Space::Data => (Error::Application as u64, Some(0), Box::default()),
                frame => (closing.error, frame, closing.reason.clone()),
            };
            let mut written = self.write_head(space, buffer);
            frame::write_close(error, frame, &reason, end - TAG - buffer.len(), buffer);
            Self::end_packet(&mut written, buffer);
            let mut all = Vec::new();
            self.count(now, space, Draft { written, asks: false, carried: Carried::default() }, buffer, &mut all)?;
            if let Some(keys) = &mut self.keys {
                keys.protect(buffer, &all)?;
            }
        }
        if buffer.is_empty() || !self.paths.spend(to, buffer.len()) {
            return Ok(None);
        }
        if let State::Closing(closing) = &mut self.state {
            closing.is_due = false;
        }
        Ok(Some(Transmit { to, from: self.local, segment: None, ecn: None }))
    }
}

/// xorshift64*. Nobody sees these numbers, only what they decide.
fn next(random: &mut u64) -> u64 {
    *random |= u64::from(*random == 0);
    *random ^= *random >> 12;
    *random ^= *random << 25;
    *random ^= *random >> 27;
    random.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

impl Content {
    /// Whether the next packet of this space has something to take along.
    fn has(&self, space: Space) -> bool {
        self.stages[space as usize].outgoing.is_ready(u64::MAX)
            || space == Space::Data && (self.done_due || self.ping_due || self.ids.is_ready() || self.streams.is_ready())
    }

    fn is_ready(&self) -> bool {
        SPACES.iter().any(|&space| self.has(space))
    }

    /// All of these ask for an ACK.
    fn write_frames(&mut self, space: Space, end: usize, out: &mut Vec<u8>, items: &mut Items) {
        while let outgoing = &mut self.stages[space as usize].outgoing
            && let head = 1 + varint::size(outgoing.next_start()) + 2
            && out.len() + head + 1 < end
            && let offset = outgoing.next_start()
            && let Some((part, data)) = outgoing.next(end - out.len() - head, u64::MAX)
        {
            Frame::Crypto { offset, data }.write(out);
            items.push(Item::Crypto(part));
        }
        if space != Space::Data {
            return;
        }
        if out.len() < end && take(&mut self.done_due) {
            Frame::HandshakeDone.write(out);
            items.push(Item::Done);
        }
        if out.len() < end && take(&mut self.ping_due) {
            Frame::Ping.write(out);
        }
        self.ids.write_frames(end, out, items);
        // A STREAM frame can take all the rest, so nothing comes after these.
        self.streams.write_frames(end, out, items);
    }

    fn learn(&mut self, congestion: &mut Congestion, space: Space, fate: Fate, packet: Packet<Carried>) {
        let Packet { time, bytes, content } = packet;
        if fate == Fate::Lost {
            content.items.iter().for_each(|item| self.lost(space, item));
            return;
        }
        if bytes > 0 {
            congestion.arrived(time, bytes.into());
        }
        if let Some(highest) = content.acknowledged {
            self.stages[space as usize].acks.arrived(highest);
        }
        for item in content.items.iter() {
            match item {
                Item::Crypto(part) => _ = self.stages[space as usize].outgoing.arrived(part),
                Item::Done => {}
                Item::Size(size) => self.search.arrived(size),
                Item::NewId(_) | Item::Retired(_) => self.ids.arrived(item),
                _ => self.streams.arrived(item),
            }
        }
    }

    fn lost(&mut self, space: Space, item: Item) {
        match item {
            Item::Crypto(part) => self.stages[space as usize].outgoing.lost(part),
            Item::Done => self.done_due = true,
            Item::Size(size) => self.search.lost(size),
            Item::NewId(_) | Item::Retired(_) => self.ids.lost(item),
            _ => self.streams.lost(item),
        }
    }

    /// Sends again what may be lost. Nobody knows yet, so a try for longer datagrams goes on.
    fn repeat(&mut self, space: Space, carried: &Carried) {
        carried.items.iter().filter(|item| !matches!(item, Item::Size(_))).for_each(|item| self.lost(space, item));
    }
}
