//! All clients of one worker.
use super::{
    Code, Fault, Limits,
    connection::{Body, Connection, Handler, Item, Stream},
    pace::{Pace, datagrams},
    session::{Tls, VERSION},
};
use aws_lc_rs::{hkdf, hmac, rand};
use bytes::{Bytes, BytesMut};
use quinn_proto::{
    ConnectionHandle, ConnectionId, ConnectionIdGenerator, DatagramEvent, EcnCodepoint, EndpointConfig, EndpointEvent, Incoming,
    InvalidCid, ServerConfig, TransportConfig, VarInt, crypto::rustls::NoInitialCipherSuite,
};
use std::{
    collections::{BTreeSet, HashMap, VecDeque, hash_map::Entry},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::{Duration, Instant},
};

/// Its home, a check of the rest in two bytes, and 8 random bytes.
const ID: usize = 12;
/// Answers to clients without a connection that may wait to be sent. More are dropped, as the network would do.
const REPLIES: usize = 256;

/// Where a connection is at home. All its ids say so, and so its datagrams get there from every address and through every process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Home {
    /// The first byte of the id, by which the kernel can choose a worker.
    pub worker: u8,
    /// A server that takes over from another one has the next number.
    pub generation: u8,
}

/// Where a datagram belongs. None for a new connection: the id that a client makes up for its first datagrams is mostly shorter than
/// ours or longer, and looks like one of them by chance less than once in ten million times.
pub fn home(datagram: &[u8]) -> Option<Home> {
    let id = match datagram.first()? {
        0x80.. if *datagram.get(5)? as usize == ID => datagram.get(6..6 + ID)?,
        0x80.. => return None,
        _ => datagram.get(1..1 + ID)?,
    };
    let id = id.first_chunk()?;
    (id[2..4] == check(id)).then_some(Home { worker: id[0], generation: id[1] })
}

fn check(id: &[u8; ID]) -> [u8; 2] {
    let [worker, generation, _, _, random @ ..] = *id;
    let home = u64::from(u16::from_le_bytes([worker, generation])).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mixed = (u64::from_le_bytes(random) ^ home).wrapping_mul(0xd6e8_feb8_6659_fd93);
    ((mixed >> 48) as u16).to_le_bytes()
}

struct Ids(Home);

impl ConnectionIdGenerator for Ids {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut id = [0; ID];
        // It fails only if the system has no random numbers, and then no handshake works either.
        let _ = rand::fill(&mut id[4..]);
        (id[0], id[1]) = (self.0.worker, self.0.generation);
        let check = check(&id);
        id[2..4].copy_from_slice(&check);
        ConnectionId::new(&id)
    }

    /// Those of a server that has ended since then are fine too: only so does their client hear that the connection is gone.
    fn validate(&self, id: &ConnectionId) -> Result<(), InvalidCid> {
        let id: Option<&[u8; ID]> = id.first_chunk().filter(|_| id.len() == ID);
        if id.is_some_and(|id| id[0] == self.0.worker && id[2..4] == check(id)) { Ok(()) } else { Err(InvalidCid) }
    }

    fn cid_len(&self) -> usize {
        ID
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Where the datagrams in the buffer go. All have `segment` bytes, only the last one may have less.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Transmit {
    pub to: SocketAddr,
    pub from: Option<IpAddr>,
    pub segment: Option<usize>,
    pub ecn: Option<u8>,
}

impl From<quinn_proto::Transmit> for Transmit {
    fn from(transmit: quinn_proto::Transmit) -> Self {
        Self { to: transmit.destination, from: transmit.src_ip, segment: transmit.segment_size, ecn: transmit.ecn.map(|ecn| ecn as u8) }
    }
}

/// The server hands in datagrams and the time. After each round it calls `transmit` until there is nothing left. `V` is what the
/// server keeps for each connection.
pub struct Endpoint<V> {
    quic: quinn_proto::Endpoint,
    limits: Limits,
    secret: [u8; 32],
    /// The place of each is the number that quinn gave it.
    connections: Vec<Option<Box<Connection<V>>>>,
    serial: u32,
    open: usize,
    /// How many of them each address has. With IPv6, everybody has a whole network of them.
    blocks: HashMap<IpAddr, usize>,
    handshakes: usize,
    /// Those that may have something to send.
    queued: VecDeque<usize>,
    /// When to look at a connection again, one entry for each.
    due: BTreeSet<(Instant, usize)>,
    /// Closed while the server read a body, when nobody could be told about the other requests.
    broken: Vec<(Stream, Code)>,
    /// Those that a fault of ours has left in pieces.
    faulty: Vec<usize>,
    replies: VecDeque<(Transmit, Vec<u8>)>,
    /// The last time that the server gave.
    now: Instant,
    leaving: bool,
}

/// The addresses that one client can have as it likes.
fn block(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

fn leave(blocks: &mut HashMap<IpAddr, usize>, block: IpAddr) {
    if let Entry::Occupied(mut open) = blocks.entry(block) {
        *open.get_mut() -= 1;
        if *open.get() == 0 {
            open.remove();
        }
    }
}

impl<V> Endpoint<V> {
    /// `secret` is the same for all workers, and best also after a restart: clients then hear at once that their connection is gone.
    /// The socket may not let the network split datagrams.
    pub fn new(tls: Arc<rustls::ServerConfig>, limits: Limits, home: Home, secret: [u8; 32]) -> Result<Self, NoInitialCipherSuite> {
        let limits = limits.widened();
        let reset = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), b"stateless reset");
        let mut config = EndpointConfig::new(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, reset.as_ref())));
        config.supported_versions(vec![VERSION]).cid_generator(move || Box::new(Ids(home)));
        let server = server_config(&tls, &limits, &secret)?;
        Ok(Self {
            quic: quinn_proto::Endpoint::new(Arc::new(config), Some(server), true, None),
            limits,
            secret,
            connections: Vec::new(),
            serial: 0,
            open: 0,
            blocks: HashMap::new(),
            handshakes: 0,
            queued: VecDeque::new(),
            due: BTreeSet::new(),
            broken: Vec::new(),
            faulty: Vec::new(),
            replies: VecDeque::new(),
            now: Instant::now(),
            leaving: false,
        })
    }

    /// New connections get this configuration, also after `shutdown`. The old one stays if this one does not work.
    pub fn reload(&mut self, tls: Arc<rustls::ServerConfig>, limits: Limits) -> Result<(), NoInitialCipherSuite> {
        let limits = limits.widened();
        self.quic.set_server_config(Some(server_config(&tls, &limits, &self.secret)?));
        (self.limits, self.leaving) = (limits, false);
        Ok(())
    }

    pub fn receive(
        &mut self,
        now: Instant,
        from: SocketAddr,
        to: Option<IpAddr>,
        ecn: Option<u8>,
        datagram: BytesMut,
        handler: &mut impl Handler<Visitor = V>,
    ) {
        self.now = now;
        let (mut reply, size) = (Vec::new(), datagram.len());
        match self.quic.handle(now, from, to, ecn.and_then(EcnCodepoint::from_bits), datagram, &mut reply) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                self.guard(handle.0, |endpoint| {
                    if let Some(Some(connection)) = endpoint.connections.get_mut(handle.0) {
                        connection.take(now, from, size, event);
                        endpoint.settle(handle.0, handler);
                    }
                });
            }
            Some(DatagramEvent::NewConnection(incoming)) => self.admit(incoming, handler),
            Some(DatagramEvent::Response(transmit)) => self.reply(transmit, reply),
            None => {}
        }
    }

    fn admit(&mut self, incoming: Incoming, handler: &mut impl Handler<Visitor = V>) {
        let mut reply = Vec::new();
        let block = block(incoming.remote_address().ip());
        // Nobody takes the places of all others. Whoever gets none comes with TCP.
        let share = (self.limits.connections / 8).max(16);
        let has_enough = self.blocks.get(&block).is_some_and(|&open| open >= share);
        if self.leaving || self.open >= self.limits.connections || has_enough {
            let transmit = self.quic.refuse(incoming, &mut reply);
            return self.reply(transmit, reply);
        }
        // From here on a flood costs the sender a round trip with its true address.
        if self.handshakes >= self.limits.handshakes && !incoming.remote_address_validated() {
            if let Ok(transmit) = self.quic.retry(incoming, &mut reply) {
                self.reply(transmit, reply);
            }
            return;
        }
        match self.quic.accept(incoming, self.now, &mut reply, None) {
            Ok((ConnectionHandle(number), quic)) => {
                self.serial = self.serial.wrapping_add(1);
                self.open += 1;
                *self.blocks.entry(block).or_default() += 1;
                self.handshakes += 1;
                if number >= self.connections.len() {
                    self.connections.resize_with(number + 1, || None);
                }
                self.connections[number] = Some(Box::new(Connection::new(quic, block, number as u32, self.serial, &self.limits)));
                self.guard(number, |endpoint| endpoint.settle(number, handler));
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    self.reply(transmit, reply);
                }
            }
        }
    }

    fn reply(&mut self, transmit: quinn_proto::Transmit, mut datagram: Vec<u8>) {
        if self.replies.len() < REPLIES {
            datagram.truncate(transmit.size);
            self.replies.push_back((transmit.into(), datagram));
        }
    }

    /// Works on a connection. A fault that nobody thought of ends this one alone, with the next `tick`, and the others never hear of it.
    fn guard<T>(&mut self, number: usize, work: impl FnOnce(&mut Self) -> T) -> Option<T> {
        let result = catch_unwind(AssertUnwindSafe(|| work(self)));
        if result.is_err() {
            self.faulty.push(number);
        }
        result.ok()
    }

    /// Forgets a connection after a fault. Its client hears that it is gone as soon as it says something, and comes again.
    fn lose(&mut self, number: usize, handler: &mut impl Handler<Visitor = V>) {
        let Some(mut connection) = self.connections.get_mut(number).and_then(Option::take) else { return };
        connection.close(handler);
        self.due.retain(|&(_, other)| other != number);
        self.queued.retain(|&other| other != number);
        // What happened just before the fault may not have been counted.
        let left = || self.connections.iter().flatten();
        let (open, handshakes) = (left().filter(|one| !one.closed).count(), left().filter(|one| one.handshaking).count());
        let mut blocks = HashMap::new();
        left().filter(|one| !one.closed).for_each(|one| *blocks.entry(one.block).or_default() += 1);
        (self.open, self.handshakes, self.blocks) = (open, handshakes, blocks);
        self.quic.handle_event(ConnectionHandle(number), EndpointEvent::drained());
    }

    /// Tells the server what happened on a connection, and puts it where it is found again.
    fn settle(&mut self, number: usize, handler: &mut impl Handler<Visitor = V>) {
        let Some(Some(connection)) = self.connections.get_mut(number) else { return };
        let (was_closed, was_handshaking) = (connection.closed, connection.handshaking);
        if let Err(code) = connection.settle(self.now, &self.limits, handler) {
            connection.quic.close(self.now, code.into(), Bytes::new());
            connection.close(handler);
        } else if !connection.closed && connection.has_left() {
            connection.quic.close(self.now, Code::NoError.into(), Bytes::new());
            connection.closed = true;
        }
        if connection.closed && !was_closed {
            self.open -= 1;
            leave(&mut self.blocks, connection.block);
        }
        connection.handshaking &= !connection.closed;
        self.handshakes -= usize::from(was_handshaking && !connection.handshaking);
        self.queue(number);
        self.look_later(number);
    }

    fn queue(&mut self, number: usize) {
        if let Some(Some(connection)) = self.connections.get_mut(number)
            && !std::mem::replace(&mut connection.queued, true)
        {
            self.queued.push_back(number);
        }
    }

    /// Hands on what quinn's connection has for its endpoint, and sees to it that `tick` comes back in time.
    fn look_later(&mut self, number: usize) {
        let Some(Some(connection)) = self.connections.get_mut(number) else { return };
        while let Some(event) = connection.quic.poll_endpoint_events() {
            if let Some(event) = self.quic.handle_event(ConnectionHandle(number), event) {
                connection.quic.handle_event(event);
            }
        }
        let ours = connection.heads.into_iter().chain(connection.leaves_at()).chain(connection.stops_at());
        let next = ours.chain(connection.quic.poll_timeout()).min();
        if connection.quic.is_drained() {
            // quinn has forgotten it and gives its number to the next one.
            if let Some(due) = connection.due {
                self.due.remove(&(due, number));
            }
            if connection.queued {
                self.queued.retain(|&queued| queued != number);
            }
            self.connections[number] = None;
        } else if let Some(next) = next
            && connection.due.is_none_or(|due| next < due)
        {
            // A time that moved back is left alone. Most do with every packet, and one look too early costs less.
            if let Some(due) = connection.due.replace(next) {
                self.due.remove(&(due, number));
            }
            self.due.insert((next, number));
        }
    }

    /// When to call `tick`, if nothing comes before.
    pub fn deadline(&mut self) -> Option<Instant> {
        let is_quiet = self.broken.is_empty() && self.faulty.is_empty();
        if is_quiet { self.due.first().map(|due| due.0) } else { Some(self.now) }
    }

    pub fn tick(&mut self, now: Instant, handler: &mut impl Handler<Visitor = V>) {
        self.now = now;
        std::mem::take(&mut self.faulty).into_iter().for_each(|number| self.lose(number, handler));
        for (stream, code) in std::mem::take(&mut self.broken) {
            self.guard(stream.connection as usize, |endpoint| {
                if let Some(connection) = endpoint.connection(stream)
                    && !connection.closed
                {
                    connection.quic.close(now, code.into(), Bytes::new());
                    connection.close(handler);
                    let block = connection.block;
                    endpoint.open -= 1;
                    leave(&mut endpoint.blocks, block);
                    endpoint.settle(stream.connection as usize, handler);
                }
            });
        }
        // Each one once: what is due again has to send something first.
        let later = self.due.split_off(&(now, usize::MAX));
        for (_, number) in std::mem::replace(&mut self.due, later) {
            self.guard(number, |endpoint| endpoint.call(number, handler));
        }
    }

    /// The time that a connection has waited for has come.
    fn call(&mut self, number: usize, handler: &mut impl Handler<Visitor = V>) {
        let Some(Some(connection)) = self.connections.get_mut(number) else { return };
        let now = self.now;
        connection.due = None;
        if connection.quic.poll_timeout().is_some_and(|at| at <= now) {
            connection.quic.handle_timeout(now);
        }
        if connection.heads.is_some_and(|at| at <= now) {
            connection.end_slow_heads(now, &self.limits);
        }
        if connection.leaves_at().is_some_and(|at| at <= now) {
            connection.end_requests();
        }
        connection.stop_unwanted(now);
        self.settle(number, handler);
    }

    /// Fills the buffer with up to `most` datagrams for one client.
    pub fn transmit(&mut self, now: Instant, most: usize, buffer: &mut Vec<u8>) -> Option<Transmit> {
        self.now = now;
        buffer.clear();
        if let Some((transmit, datagram)) = self.replies.pop_front() {
            buffer.extend_from_slice(&datagram);
            return Some(transmit);
        }
        while let Some(number) = self.queued.pop_front() {
            if let Some(Some(transmit)) = self.guard(number, |endpoint| endpoint.transmit_for(number, most, buffer)) {
                return Some(transmit);
            }
            // After a fault there may be half a datagram.
            buffer.clear();
        }
        None
    }

    fn transmit_for(&mut self, number: usize, most: usize, buffer: &mut Vec<u8>) -> Option<Transmit> {
        let Some(Some(connection)) = self.connections.get_mut(number) else { return None };
        connection.flush(self.now);
        while let Some(transmit) = connection.quic.poll_transmit(self.now, datagrams(&connection.quic, most), buffer) {
            if connection.may_send(self.now, &transmit) {
                // The others come first now, so that a large answer does not hold them up.
                self.queued.push_back(number);
                return Some(transmit.into());
            }
            buffer.clear();
        }
        connection.queued = false;
        connection.spare = Vec::new();
        self.look_later(number);
        None
    }

    fn connection(&mut self, stream: Stream) -> Option<&mut Connection<V>> {
        self.connections.get_mut(stream.connection as usize)?.as_deref_mut().filter(|connection| connection.serial == stream.serial)
    }

    /// The next part of a body. The client may send more only as it is taken.
    pub fn body(&mut self, stream: Stream) -> Body {
        let number = stream.connection as usize;
        let Some(Some(connection)) = self.connections.get_mut(number) else { return Body::Reset };
        if connection.serial != stream.serial {
            return Body::Reset;
        }
        let body = match connection.read(stream.id, &self.limits) {
            Ok(Item::Body(body)) => body,
            Ok(Item::Head(..)) => Body::Reset,
            Err(Fault::Stream(code)) => {
                connection.abort(stream.id, code);
                if let Err(code) = connection.count_cancelled(&self.limits) {
                    self.broken.push((stream, code));
                }
                Body::Reset
            }
            Err(Fault::Connection(code)) => {
                connection.abort(stream.id, code);
                self.broken.push((stream, code));
                Body::Reset
            }
        };
        if body != Body::Nothing {
            self.queue(number);
        }
        body
    }

    /// An answer before the answer, such as 103.
    pub fn informational<'a>(&mut self, stream: Stream, status: u16, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) {
        let _ = self.respond(stream, status, fields, false);
    }

    /// Names may have capital letters, and fields about the connection are left out. Returns how many bytes the head takes.
    pub fn respond<'a>(&mut self, stream: Stream, status: u16, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, end: bool) -> usize {
        let size = self.connection(stream).map_or(0, |connection| connection.answer(stream.id, Some(status), fields, end));
        self.queue(stream.connection as usize);
        size
    }

    /// Returns how many bytes it took. If that is not all, `writable` tells when to come back, and the rest has to come before
    /// anything else: the client already knows the length.
    pub fn send(&mut self, stream: Stream, bytes: &[u8], end: bool) -> usize {
        let now = self.now;
        let taken = self.connection(stream).map_or(0, |connection| connection.send(now, stream.id, bytes, end));
        self.queue(stream.connection as usize);
        taken
    }

    /// Ends the answer with these fields. Returns how many bytes they take.
    pub fn trailers<'a>(&mut self, stream: Stream, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> usize {
        let size = self.connection(stream).map_or(0, |connection| connection.answer(stream.id, None, fields, true));
        self.queue(stream.connection as usize);
        size
    }

    /// Asks the client of this request whether it is still there. Its answer keeps the connection, although nobody says anything. Returns when
    /// to ask again: many clients leave after half a minute without a word.
    pub fn ping(&mut self, stream: Stream) -> Duration {
        if let Some(connection) = self.connection(stream) {
            connection.quic.ping();
            self.queue(stream.connection as usize);
        }
        (self.limits.idle / 3).min(Duration::from_secs(10))
    }

    /// Gives up a request, in both directions.
    pub fn reset(&mut self, stream: Stream) {
        if let Some(connection) = self.connection(stream) {
            connection.abort(stream.id, Code::InternalError);
            self.queue(stream.connection as usize);
        }
    }

    /// Takes no new clients, and soon no new requests. Connections close when their answers have arrived.
    pub fn shutdown(&mut self, now: Instant) {
        (self.leaving, self.now) = (true, now);
        for number in 0..self.connections.len() {
            self.guard(number, |endpoint| {
                if let Some(connection) = &mut endpoint.connections[number] {
                    connection.go_away(now);
                    endpoint.queue(number);
                    endpoint.look_later(number);
                }
            });
        }
    }

    /// Whether all connections are closed and nothing waits to be sent.
    pub fn is_idle(&self) -> bool {
        self.open == 0 && self.queued.is_empty() && self.replies.is_empty()
    }

    /// Forgets everybody at once. Otherwise closed connections stay a little, for what is still on its way, until `tick` lets them go.
    pub fn clear(&mut self) {
        self.connections.clear();
        self.due.clear();
        self.faulty.clear();
        (self.open, self.handshakes) = (0, 0);
        self.blocks.clear();
    }
}

impl Limits {
    /// Otherwise a head in pieces could wait for room that only its own end gives back.
    fn widened(mut self) -> Self {
        self.connection_window = self.connection_window.max(self.fields);
        self
    }
}

fn server_config(tls: &rustls::ServerConfig, limits: &Limits, secret: &[u8]) -> Result<Arc<ServerConfig>, NoInitialCipherSuite> {
    let mut transport = TransportConfig::default();
    let idle = u32::try_from(limits.idle.as_millis()).unwrap_or(u32::MAX);
    transport
        .max_concurrent_bidi_streams(limits.streams.into())
        // Three are for HTTP/3, the others for what clients make up to keep servers tolerant.
        .max_concurrent_uni_streams(8u32.into())
        .stream_receive_window(limits.stream_window.into())
        .receive_window(limits.connection_window.into())
        .send_window(limits.send_window.into())
        .congestion_controller_factory(Arc::new(Pace::default()))
        .max_idle_timeout(Some(VarInt::from_u32(idle).into()))
        .datagram_receive_buffer_size(None);
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // What comes with the first datagram could be a copy that somebody else sends again.
    tls.max_early_data_size = 0;
    let token = hkdf::Salt::new(hkdf::HKDF_SHA256, b"retry token").extract(secret);
    let mut config = ServerConfig::new(Arc::new(Tls::new(Arc::new(tls))?), Arc::new(token));
    config.transport_config(Arc::new(transport));
    Ok(Arc::new(config))
}
