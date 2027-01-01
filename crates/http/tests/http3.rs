//! A client on quinn-proto talks to the endpoint in memory. The network between them can lose, double and swap datagrams.
use bytes::{Bytes, BytesMut};
use handshake::{Identity, Key, One, Site};
use http::{
    Fields,
    http3::{Arrival, Body, Endpoint, Handler, Home, Limits, Stream, home},
};
use quinn_proto::{
    ClientConfig, Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, EndpointConfig, Event, ReadError, StreamId,
    TransportErrorCode, VarInt, WriteError,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

const HOME: Home = Home { worker: 7, generation: 3 };
const GET: &[u8] = b"\x01\x10\0\0\xd1\xd7\x50\x09localhost\xc1";
/// With `content-length: 9`.
const POST: &[u8] = b"\x01\x13\0\0\xd4\xd7\x50\x09localhost\xc1\x54\x019";
const NONE: std::iter::Empty<(&[u8], &[u8])> = std::iter::empty();
/// The length of a body with which `App` fails.
const FAULT: u64 = 7;

thread_local! {
    /// What this thread holds in memory.
    static HELD: Cell<isize> = const { Cell::new(0) };
}

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count(bytes: isize) {
    let _ = HELD.try_with(|held| held.set(held.get() + bytes));
}

// SAFETY: the allocator of the system does everything.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(at, layout) }
    }
}

#[derive(Debug, PartialEq)]
enum Heard {
    Request(Stream, Fields, Option<u64>, bool),
    Readable(Stream),
    Writable(Stream),
    Reset(Stream),
}

#[derive(Default)]
struct App(Vec<Heard>);

impl Handler for App {
    type Visitor = Arrival;
    fn visitor(&mut self, arrival: Arrival) -> Arrival {
        arrival
    }
    fn request(&mut self, _: &Arrival, stream: Stream, fields: Fields, length: Option<u64>, end: bool) {
        // No request is known that brings a fault to light, so this one stands for all of them.
        assert_ne!(length, Some(FAULT), "a fault for this test");
        self.0.push(Heard::Request(stream, fields, length, end));
    }
    fn readable(&mut self, stream: Stream) {
        self.0.push(Heard::Readable(stream));
    }
    fn writable(&mut self, stream: Stream) {
        self.0.push(Heard::Writable(stream));
    }
    fn reset(&mut self, stream: Stream) {
        self.0.push(Heard::Reset(stream));
    }
}

/// The same certificate for all tests, so that a client can go to the server of another one.
static TLS: LazyLock<(Arc<One>, ClientConfig)> = LazyLock::new(|| {
    let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let key = Key::from_der(&made.signing_key.serialize_der()).unwrap();
    let identity = Identity::new(&[made.cert.der()], key, &[]).unwrap();
    let site = One(Arc::new(Site::new(vec![Arc::new(identity)], b"h3")));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions = &[&rustls::version::TLS13];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let trust = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(versions).unwrap();
    let mut trust = trust.with_root_certificates(roots).with_no_client_auth();
    trust.alpn_protocols = vec![b"h3".to_vec()];
    let trust = quinn_proto::crypto::rustls::QuicClientConfig::try_from(trust).unwrap();
    (Arc::new(site), ClientConfig::new(Arc::new(trust)))
});

struct Pair {
    server: Endpoint<Arrival>,
    app: App,
    client: quinn_proto::Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
    lost: Option<ConnectionError>,
    /// What came on each stream, and whether that was all.
    got: HashMap<StreamId, (Vec<u8>, bool)>,
    /// The codes of streams that the server gave up.
    resets: HashMap<StreamId, u64>,
    now: Instant,
    /// State of the random numbers, 0 for a network without faults.
    faults: u64,
    /// Where the client is, and how many bytes went to other addresses.
    from: SocketAddr,
    elsewhere: usize,
}

impl Pair {
    /// A client that has its connection.
    fn new(limits: Limits, faults: u64) -> Self {
        let mut pair = Self::connect(limits, faults);
        pair.run();
        assert!(!pair.quic.is_handshaking());
        // The control stream with empty settings.
        let control = pair.quic.streams().open(Dir::Uni).unwrap();
        pair.quic.send_stream(control).write(&[0, 4, 0]).unwrap();
        pair
    }

    /// A client that is about to send its first datagram.
    fn connect(limits: Limits, faults: u64) -> Self {
        let (tls, trust) = &*TLS;
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"client");
        let mut client = quinn_proto::Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(key))), None, true, None);
        let now = Instant::now();
        let (handle, quic) = client.connect(now, trust.clone(), server_address(), "localhost").unwrap();
        let server = Endpoint::new(tls.clone(), limits, HOME, [1; 32]).unwrap();
        let (app, got, resets, from) = (App::default(), HashMap::new(), HashMap::new(), client_address());
        Self { server, app, client, handle, quic, lost: None, got, resets, now, faults, from, elsewhere: 0 }
    }

    /// Talks to the server of another client. What the server hears meanwhile is in `self`.
    fn visit(&mut self, host: &mut Pair) {
        self.now = host.now;
        std::mem::swap(&mut self.server, &mut host.server);
        self.run();
        std::mem::swap(&mut self.server, &mut host.server);
        host.now = self.now;
    }

    fn chance(&mut self, one_in: u64) -> bool {
        if self.faults == 0 {
            return false;
        }
        self.faults ^= self.faults << 13;
        self.faults ^= self.faults >> 7;
        self.faults ^= self.faults << 17;
        self.faults.is_multiple_of(one_in)
    }

    /// Loses, doubles and swaps.
    fn network(&mut self, sent: Vec<BytesMut>) -> Vec<BytesMut> {
        let mut arrived = Vec::new();
        for datagram in sent {
            if self.chance(10) {
                continue;
            }
            if self.chance(10) {
                arrived.push(datagram.clone());
            }
            let place = if self.chance(5) { arrived.len().saturating_sub(2) } else { arrived.len() };
            arrived.insert(place, datagram);
        }
        arrived
    }

    /// Lets both sides talk until neither has something to say, and the time go on while something is still under way.
    fn run(&mut self) {
        let mut quiet = 0;
        // Two quiet rounds bring the acknowledgements that wait, and many bring what was lost.
        while quiet < if self.faults == 0 { 2 } else { 60 } {
            quiet = if self.round(if quiet == 0 { 1 } else { 100 }) { 0 } else { quiet + 1 };
        }
    }

    /// After a pause in milliseconds, both sides send what they have. Whether the server had something.
    fn round(&mut self, pause: u64) -> bool {
        // The timers come first, so that what they set off is sent before this ends.
        self.now += Duration::from_millis(pause);
        if self.quic.poll_timeout().is_some_and(|at| at <= self.now) {
            self.quic.handle_timeout(self.now);
        }
        if self.server.deadline().is_some_and(|at| at <= self.now) {
            self.server.tick(self.now, &mut self.app);
        }
        let (mut buffer, mut sent) = (Vec::new(), Vec::new());
        while let Some(transmit) = self.quic.poll_transmit(self.now, 10, &mut buffer) {
            sent.extend(buffer.chunks(transmit.segment_size.unwrap_or(buffer.len())).map(BytesMut::from));
            buffer.clear();
        }
        let mut answers = Vec::new();
        for datagram in self.network(sent) {
            self.server.receive(self.now, self.from, None, None, datagram, &mut self.app);
        }
        while let Some(transmit) = self.server.transmit(self.now, 10, &mut buffer) {
            if transmit.to == self.from {
                answers.extend(buffer.chunks(transmit.segment.unwrap_or(buffer.len())).map(BytesMut::from));
            } else {
                assert_ne!(self.from, client_address());
                self.elsewhere += buffer.len();
            }
        }
        let answered = !answers.is_empty();
        for datagram in self.network(answers) {
            self.deliver(datagram);
        }
        self.listen();
        answered
    }

    /// Brings the client a datagram of the server.
    fn deliver(&mut self, datagram: BytesMut) {
        let mut reset = Vec::new();
        match self.client.handle(self.now, server_address(), None, None, datagram, &mut reset) {
            Some(DatagramEvent::ConnectionEvent(_, event)) => self.quic.handle_event(event),
            // The client has ended its connection, and the network lost what says so. This tells the server (RFC 9000, section 10.3).
            Some(DatagramEvent::Response(_)) if self.quic.is_drained() => {
                self.server.receive(self.now, self.from, None, None, BytesMut::from(&reset[..]), &mut self.app);
            }
            other => assert!(other.is_none()),
        }
    }

    fn listen(&mut self) {
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.client.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            if let Event::ConnectionLost { reason } = event {
                self.lost = Some(reason);
            }
        }
        while let Some(id) = self.quic.streams().accept(Dir::Uni) {
            self.got.insert(id, Default::default());
        }
        for (id, (bytes, ended)) in &mut self.got {
            let mut stream = self.quic.recv_stream(*id);
            let Ok(mut chunks) = stream.read(true) else { continue };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => bytes.extend_from_slice(&chunk.bytes),
                    Ok(None) => break *ended = true,
                    Err(ReadError::Reset(code)) => {
                        self.resets.insert(*id, code.into_inner());
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                }
            }
        }
    }

    /// Opens a stream and writes to it.
    fn ask(&mut self, bytes: &[u8], end: bool) -> StreamId {
        let id = self.quic.streams().open(Dir::Bi).unwrap();
        self.got.insert(id, Default::default());
        self.say(id, bytes, end);
        id
    }

    fn say(&mut self, id: StreamId, bytes: &[u8], end: bool) {
        assert_eq!(self.quic.send_stream(id).write(bytes).unwrap(), bytes.len());
        if end {
            self.quic.send_stream(id).finish().unwrap();
        }
    }

    fn heard(&mut self) -> Vec<Heard> {
        std::mem::take(&mut self.app.0)
    }

    /// The only thing that the server heard: a request.
    fn request(&mut self) -> (Stream, Fields, Option<u64>, bool) {
        self.run();
        let mut heard = self.heard();
        match (heard.pop(), heard.pop()) {
            (Some(Heard::Request(stream, fields, length, end)), None) => (stream, fields, length, end),
            other => panic!("{other:?}"),
        }
    }

    /// The frames of an answer that is complete.
    fn frames(&self, id: StreamId) -> Vec<(u64, Vec<u8>)> {
        let (bytes, ended) = &self.got[&id];
        assert!(ended);
        let (mut rest, mut frames) = (&bytes[..], Vec::new());
        while !rest.is_empty() {
            let (kind, size) = (varint(&mut rest), varint(&mut rest));
            let (payload, after) = rest.split_at(size as usize);
            frames.push((kind, payload.to_vec()));
            rest = after;
        }
        frames
    }

    fn is_connected(&self) -> bool {
        self.lost.is_none() && !self.quic.is_handshaking()
    }

    fn is_refused(&self) -> bool {
        matches!(&self.lost, Some(ConnectionError::ConnectionClosed(close)) if close.error_code == TransportErrorCode::CONNECTION_REFUSED)
    }

    fn code(&self) -> Option<u64> {
        match self.lost.as_ref()? {
            ConnectionError::ApplicationClosed(close) => Some(close.error_code.into_inner()),
            other => panic!("{other}"),
        }
    }
}

fn varint(from: &mut &[u8]) -> u64 {
    let size = 1 << (from[0] >> 6);
    let (number, rest) = from.split_at(size);
    *from = rest;
    number.iter().fold(0, |value, &byte| value << 8 | u64::from(byte)) & ((1 << (8 * size - 2)) - 1)
}

fn client_address() -> SocketAddr {
    ([10, 0, 0, 1], 5000).into()
}

fn server_address() -> SocketAddr {
    ([10, 0, 0, 2], 443).into()
}

#[test]
fn get() {
    let mut pair = Pair::new(Limits::default(), 0);
    let id = pair.ask(GET, true);
    let (stream, fields, length, end) = pair.request();
    assert_eq!((fields.get(b":method"), fields.get(b":path"), length, end), (Some(&b"GET"[..]), Some(&b"/"[..]), None, true));
    assert_eq!(pair.server.body(stream), Body::End);
    pair.server.informational(stream, 103, [(&b"Link"[..], &b"</a.css>"[..])].into_iter());
    pair.server.respond(stream, 200, [(&b"Connection"[..], &b"close"[..])].into_iter(), false);
    assert_eq!(pair.server.send(stream, b"hello", true), 5);
    pair.run();
    let frames = pair.frames(id);
    assert_eq!(frames.iter().map(|frame| frame.0).collect::<Vec<_>>(), [1, 1, 0]);
    assert_eq!(frames[0].1[2], 0xc0 | 24);
    assert_eq!(frames[1..], [(1, vec![0, 0, 0xc0 | 25]), (0, b"hello".to_vec())]);
    // The first stream of the server has its settings: the size of the fields, 32 KiB.
    assert!(pair.got.values().any(|(bytes, _)| bytes == &[0, 4, 5, 6, 0x80, 0, 0x80, 0]));
    // The stream is gone, and calls for it do nothing.
    assert_eq!((pair.server.body(stream), pair.server.send(stream, b"more", true)), (Body::Reset, 0));
}

#[test]
fn body_in_pieces() {
    let mut pair = Pair::new(Limits::default(), 0);
    let id = pair.ask(&POST[..7], false);
    pair.run();
    assert_eq!(pair.heard(), []);
    pair.say(id, &[&POST[7..], b"\0\x06abc"].concat(), false);
    let (stream, _, length, end) = pair.request();
    assert_eq!((length, end), (Some(9), false));
    assert_eq!(pair.server.body(stream), Body::Data(Bytes::from_static(b"abc")));
    assert_eq!(pair.server.body(stream), Body::Nothing);
    // A frame that nobody knows is skipped, then come the last data and a trailer.
    pair.say(id, b"def\x21\x02xy\0\x03ghi\x01\x07\0\0\x23abc\0", true);
    pair.run();
    assert_eq!(pair.heard(), [Heard::Readable(stream)]);
    assert_eq!(pair.server.body(stream), Body::Data(Bytes::from_static(b"def")));
    assert_eq!(pair.server.body(stream), Body::Data(Bytes::from_static(b"ghi")));
    let mut trailers = Fields::default();
    trailers.push(b"abc", b"");
    assert_eq!(pair.server.body(stream), Body::Trailers(trailers));
    assert_eq!(pair.server.body(stream), Body::End);
    pair.server.respond(stream, 204, NONE, true);
    pair.run();
    assert_eq!(pair.frames(id), [(1, vec![0, 0, 0xff, 1])]);
}

#[test]
fn small_bodies() {
    for (size, data) in [(0, &b""[..]), (0, b"\0\0"), (1, b"\0\x01x")] {
        for ends_later in [false, true] {
            let mut pair = Pair::new(Limits::default(), 0);
            let head = [&POST[..POST.len() - 1], &[b'0' + size]].concat();
            let id = pair.ask(&[&head, data].concat(), !ends_later);
            let (stream, _, length, end) = pair.request();
            assert_eq!((length, end), (Some(size.into()), data.is_empty() && !ends_later));
            if size > 0 {
                assert_eq!(pair.server.body(stream), Body::Data(Bytes::from_static(b"x")));
            }
            if ends_later {
                assert_eq!(pair.server.body(stream), Body::Nothing);
                pair.quic.send_stream(id).finish().unwrap();
                pair.run();
                assert_eq!(pair.heard(), [Heard::Readable(stream)]);
            }
            assert_eq!(pair.server.body(stream), Body::End);
            pair.server.respond(stream, 200, NONE, true);
            pair.run();
            assert_eq!((pair.frames(id).len(), pair.code(), pair.heard()), (1, None, vec![]));
        }
    }
    // The client told of one byte and sent none.
    let mut pair = Pair::new(Limits::default(), 0);
    let id = pair.ask(&[&POST[..POST.len() - 1], b"1"].concat(), true);
    let (stream, _, _, end) = pair.request();
    assert_eq!((end, pair.server.body(stream)), (false, Body::Reset));
    pair.run();
    assert_eq!((pair.resets.get(&id), pair.code()), (Some(&0x10e), None));
    // The same if fields come after what there is of the body, at once or later, with or without the end of the stream.
    for (says, ends, comes_later) in [(true, true, false), (true, false, false), (true, true, true), (false, true, false)] {
        let mut pair = Pair::new(Limits::default(), 0);
        let head = if says { POST.to_vec() } else { [&POST[..POST.len() - 1], b"3"].concat() };
        let (body, trailers) = (&b"\0\x03abc"[..], &b"\x01\x07\0\0\x23abc\0"[..]);
        let id = pair.ask(&if comes_later { [&head, body].concat() } else { [&head, body, trailers].concat() }, ends && !comes_later);
        let stream = pair.request().0;
        assert_eq!(pair.server.body(stream), Body::Data(Bytes::from_static(b"abc")));
        if comes_later {
            assert_eq!(pair.server.body(stream), Body::Nothing);
            pair.say(id, trailers, ends);
            pair.run();
        }
        // Whoever has said how much comes, and has sent all of it, may send fields too.
        let is_whole = matches!(pair.server.body(stream), Body::Trailers(_));
        pair.run();
        assert_eq!((is_whole, pair.resets.get(&id), pair.code()), (!says, says.then_some(&0x10e), None), "{ends} {comes_later}");
    }
}

/// The server reads the body as soon as it is told, also while pieces are missing. The client has to wait for room, because
/// the body is larger than the window of the stream.
fn large_body(faults: u64) {
    let mut pair = Pair::new(Limits::default(), faults);
    let whole: Vec<u8> = (0..300_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
    let id = pair.ask(b"\x01\x18\0\0\xd4\xd7\x50\x09localhost\xc1\x54\x06300000", false);
    let (stream, _, length, _) = pair.request();
    assert_eq!(length, Some(300_000));
    let frame = [&b"\0\x80\x04\x93\xe0"[..], &whole].concat();
    let (mut sent, mut got, mut waits) = (0, Vec::new(), 0);
    loop {
        match pair.server.body(stream) {
            Body::Data(bytes) => got.extend_from_slice(&bytes),
            Body::Nothing => {
                while pair.heard() != [Heard::Readable(stream)] {
                    assert_eq!(pair.code(), None);
                    if sent < frame.len() {
                        sent += pair.quic.send_stream(id).write(&frame[sent..]).unwrap_or(0);
                        if sent == frame.len() {
                            pair.quic.send_stream(id).finish().unwrap();
                        }
                    }
                    pair.round(50);
                }
                waits += 1;
            }
            other => break assert_eq!(other, Body::End),
        }
    }
    assert!(waits > 1 && got == whole);
    pair.server.respond(stream, 200, NONE, true);
    pair.run();
    assert_eq!((pair.frames(id).len(), pair.code()), (1, None));
}

/// Chromium shows an answer only after it has sent the whole request, and never if it is told to stop.
#[test]
fn a_client_may_finish_what_nobody_wants() {
    for faults in [0, 1] {
        // Two of these bodies do not fit into the window of the connection.
        let limits = Limits { connection_window: 100_000, stream_window: 100_000, ..Limits::default() };
        let mut pair = Pair::new(limits, faults);
        for _ in 0..3 {
            let id = pair.ask(b"\x01\x18\0\0\xd4\xd7\x50\x09localhost\xc1\x54\x06300000\0\x80\x04\x93\xe0", false);
            let stream = pair.request().0;
            pair.server.respond(stream, 413, NONE, true);
            let mut left = 300_000;
            while left > 0 {
                match pair.quic.send_stream(id).write(&vec![b'a'; left]) {
                    Err(WriteError::Blocked) => {}
                    taken => left -= taken.unwrap(),
                }
                pair.round(50);
            }
            pair.quic.send_stream(id).finish().unwrap();
            pair.run();
            assert_eq!((pair.frames(id).len(), pair.resets.get(&id), pair.code()), (1, None, None));
            assert_eq!(pair.heard(), []);
        }
        // Nothing is left of them that could keep the connection.
        pair.server.shutdown(pair.now);
        pair.run();
        assert!(pair.code() == Some(0x100) && pair.server.is_idle());
    }
}

#[test]
fn a_client_may_not_go_on_for_ever() {
    for leaves in [false, true] {
        let mut pair = Pair::new(Limits::default(), 0);
        let id = pair.ask(POST, false);
        let stream = pair.request().0;
        pair.server.respond(stream, 413, NONE, true);
        pair.run();
        if leaves {
            pair.server.shutdown(pair.now);
        }
        for _ in 0..29 {
            // A frame that nobody knows. The connection stays as well, or the answer could be lost.
            assert_eq!((pair.quic.send_stream(id).write(b"\x21\x02xy"), pair.code()), (Ok(4), None));
            (0..10).for_each(|_| _ = pair.round(100));
        }
        (0..10).for_each(|_| _ = pair.round(100));
        let stopped = Err(WriteError::Stopped(VarInt::from_u32(0x100)));
        assert!(if leaves {
            pair.code() == Some(0x100)
        } else {
            pair.quic.send_stream(id).write(b"a") == stopped && pair.code().is_none()
        });
    }
}

/// The answer is larger than every window, so the server has to wait for the client many times.
fn large_answer(limits: Limits, faults: u64) {
    let mut pair = Pair::new(limits, faults);
    let whole: Vec<u8> = (0..3_000_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
    let id = pair.ask(GET, true);
    let stream = pair.request().0;
    pair.server.respond(stream, 200, NONE, false);
    let mut sent = pair.server.send(stream, &whole, false);
    let mut waits = 0;
    while sent < whole.len() {
        pair.run();
        assert_eq!(pair.heard(), [Heard::Writable(stream)]);
        sent += pair.server.send(stream, &whole[sent..], false);
        waits += 1;
    }
    assert!(waits > 1);
    pair.server.trailers(stream, [(&b"etag"[..], &b"a"[..])].into_iter());
    pair.run();
    let frames = pair.frames(id);
    assert_eq!(frames.iter().map(|frame| frame.0).collect::<Vec<_>>(), [1, 0, 1]);
    assert!(frames[1].1 == whole);
}

/// A request that says how soon its answer is wanted, unless this is empty.
fn wanted(priority: &str) -> Vec<u8> {
    let mut block = GET[2..].to_vec();
    if !priority.is_empty() {
        block.extend_from_slice(b"\x27\x01priority");
        block.push(priority.len() as u8);
        block.extend_from_slice(priority.as_bytes());
    }
    [&[1, block.len() as u8][..], &block].concat()
}

/// A client that has asked for these, and what the server knows them by.
fn asked<const N: usize>(priorities: [&str; N]) -> (Pair, [StreamId; N], [Stream; N]) {
    let mut pair = Pair::new(Limits::default(), 0);
    let ids = priorities.map(|priority| pair.ask(&wanted(priority), true));
    pair.run();
    let mut heard = pair.heard().into_iter();
    let streams = priorities.map(|_| match heard.next() {
        Some(Heard::Request(stream, _, _, true)) => stream,
        other => panic!("{other:?}"),
    });
    for stream in streams {
        pair.server.respond(stream, 200, NONE, false);
    }
    (pair, ids, streams)
}

/// As before, and the server has already said everything.
fn answered<const N: usize>(priorities: [&str; N]) -> (Pair, [StreamId; N]) {
    let (mut pair, ids, streams) = asked(priorities);
    let page = vec![7; 900_000 / N];
    for stream in streams {
        assert_eq!(pair.server.send(stream, &page, true), page.len());
    }
    (pair, ids)
}

#[test]
fn answers_come_as_soon_as_they_are_wanted() {
    let (mut pair, ids) = answered(["u=4", "u=1", "i", "u=0, i", "u=1"]);
    let row = [3, 1, 4, 2, 0].map(|i| ids[i]);
    while !row.iter().all(|id| pair.got[id].1) {
        assert!(pair.round(1) || pair.round(100));
        let open = row.iter().position(|id| !pair.got[id].1).unwrap_or(row.len());
        // The last packet of one has room for the start of the next.
        let sizes = row.map(|id| pair.got[&id].0.len());
        assert!(sizes.iter().skip(open + 1).all(|&size| size == 0), "{sizes:?}");
    }
}

#[test]
fn the_first_priority_also_orders_requests_already_waiting() {
    let (mut pair, ids) = answered(["", "", "u=5, i"]);
    while !pair.got[&ids[0]].1 {
        assert!(ids[1..].iter().all(|id| pair.got[id].0.is_empty()));
        assert!(pair.round(1) || pair.round(100));
    }
    // The last packet can also contain the start of the next response.
    assert!(!pair.got[&ids[1]].1);
    assert!(pair.got[&ids[2]].0.is_empty());
}

#[test]
fn answers_that_help_in_parts_take_turns() {
    // So do all of a client that says nothing.
    for priorities in [["u=5, i"; 3], [""; 3]] {
        let (mut pair, ids) = answered(priorities);
        while !ids.iter().any(|id| pair.got[id].1) {
            assert!(pair.round(1) || pair.round(100));
        }
        let sizes = ids.map(|id| pair.got[&id].0.len());
        assert!(sizes.iter().all(|&size| size > 250_000), "{sizes:?}");
    }
}

#[test]
fn a_client_can_want_an_answer_sooner() {
    let (mut pair, ids) = answered(["u=4, i"; 3]);
    while pair.got[&ids[0]].0.is_empty() {
        pair.round(1);
    }
    // It says so on its control stream, also about a request that has not come yet.
    let control = StreamId::from(VarInt::from_u32(2));
    for id in [40, 8] {
        pair.say(control, &[0x80, 0x0f, 7, 0, 7, id, b'u', b'=', b'2', b',', b' ', b'i'], false);
    }
    while !pair.got[&ids[2]].1 {
        // The others only get what was on its way, until this one is whole.
        let sizes = ids.map(|id| pair.got[&id].0.len());
        assert!(sizes[..2].iter().all(|&size| size < 40_000), "{sizes:?}");
        assert!(pair.round(1) || pair.round(100));
    }
    pair.run();
    assert!(pair.is_connected() && ids.iter().all(|id| pair.got[id].1));
}

/// All of them wait for room, and the server only keeps so much.
#[test]
fn the_answer_that_is_wanted_first_gets_the_room() {
    let (mut pair, ids, streams) = asked(["u=6", "u=1", "u=3"]);
    let whole = vec![7; 2_000_000];
    let (mut left, mut ends) = ([whole.len(); 3], Vec::new());
    let mut told = vec![0, 1, 2];
    while ends.len() < 3 {
        assert!(told.is_sorted_by_key(|&i| [2, 0, 1][i]) || left == [whole.len(); 3], "{told:?}");
        for i in std::mem::take(&mut told) {
            left[i] -= pair.server.send(streams[i], &whole[..left[i]], true);
        }
        assert!(pair.round(1) || pair.round(100));
        for heard in pair.heard() {
            let Heard::Writable(stream) = heard else { panic!("{heard:?}") };
            told.extend(streams.iter().position(|own| *own == stream));
        }
        ends.extend((0..3).filter(|&i| pair.got[&ids[i]].1 && !ends.contains(&i)).collect::<Vec<_>>());
    }
    assert_eq!(ends, [1, 2, 0]);
}

#[test]
fn answer_larger_than_the_window() {
    large_answer(Limits::default(), 0);
}

/// How much of an answer leaves at once, while the client says nothing.
fn at_once(pair: &mut Pair, size: usize) -> usize {
    pair.ask(GET, true);
    let stream = pair.request().0;
    pair.server.respond(stream, 200, NONE, false);
    let taken = pair.server.send(stream, &vec![7; size], true);
    assert!(taken == size || size > 100_000, "{taken} of {size}");
    let (mut buffer, mut sent) = (Vec::new(), 0);
    while pair.server.transmit(pair.now, 10, &mut buffer).is_some() {
        sent += buffer.len();
    }
    // These are lost, and come again.
    pair.now += Duration::from_secs(1);
    pair.run();
    sent
}

#[test]
fn a_page_leaves_at_once() {
    let mut pair = Pair::new(Limits::default(), 0);
    let sent = at_once(&mut pair, 36_000);
    assert!(sent > 36_000, "only {sent}");
    // Never more than a first window, whatever there is, and one try whether longer datagrams get through.
    let mut pair = Pair::new(Limits::default(), 0);
    let sent = at_once(&mut pair, 300_000);
    assert!((37_000..=38_400 + 1452).contains(&sent), "{sent}");
}

#[test]
fn the_window_grows_with_pages_that_do_not_fill_it() {
    let mut pair = Pair::new(Limits::default(), 0);
    for size in [30_000, 60_000] {
        pair.ask(GET, true);
        let stream = pair.request().0;
        pair.server.respond(stream, 200, NONE, false);
        assert_eq!(pair.server.send(stream, &vec![7; size], true), size);
        let (mut buffer, mut answers, mut sent) = (Vec::new(), Vec::new(), 0);
        while let Some(transmit) = pair.server.transmit(pair.now, 10, &mut buffer) {
            sent += buffer.len();
            answers.extend(buffer.chunks(transmit.segment.unwrap_or(buffer.len())).map(BytesMut::from));
        }
        assert!(sent > size, "{sent} of {size}");
        for datagram in answers {
            pair.deliver(datagram);
        }
        pair.run();
    }
}

#[test]
fn bad_network() {
    large_body(0);
    for seed in 1..=8 {
        large_answer(Limits::default(), seed * 0x9e37_79b9);
        large_body(seed * 0x9e37_79b9);
    }
}

/// Sends a small datagram of the client from this address, which may not be its own. Returns its length, and what the server sends where.
fn ping_from(pair: &mut Pair, from: SocketAddr) -> (usize, Vec<(SocketAddr, usize)>) {
    let (mut buffer, mut answers) = (Vec::new(), Vec::new());
    pair.now += Duration::from_millis(10);
    pair.quic.ping();
    assert!(pair.quic.poll_transmit(pair.now, 1, &mut buffer).is_some());
    pair.server.receive(pair.now, from, None, None, BytesMut::from(&buffer[..]), &mut pair.app);
    let sent = buffer.len();
    while let Some(transmit) = pair.server.transmit(pair.now, 10, &mut buffer) {
        answers.push((transmit.to, buffer.len()));
    }
    (sent, answers)
}

/// Whoever sends may name any address as its own. Little goes there until it has answered.
#[test]
fn an_address_of_somebody_else_gets_little() {
    for addresses in [1, 2, 200] {
        let mut pair = Pair::new(Limits::default(), 0);
        let (mut sent, mut got) = (0, 0);
        for number in 0..200 {
            let victim = SocketAddr::from(([10, 1, 0, (number % addresses) as u8], 53));
            let (size, answers) = ping_from(&mut pair, victim);
            sent += size;
            got += answers.iter().filter(|(to, _)| *to != client_address()).map(|(_, size)| size).sum::<usize>();
        }
        assert!(got <= 3 * sent + 6000, "{addresses} addresses: {sent} bytes brought them {got}");
    }
}

/// The address of a client can change without its knowledge, such as behind a router. A small request may be all that comes from there.
#[test]
fn a_client_may_move() {
    let mut pair = Pair::new(Limits::default(), 0);
    let mut longest = 0;
    for number in 0..100 {
        pair.now += Duration::from_secs(20);
        pair.from = ([10, 2, 0, number], 5000).into();
        let start = pair.now;
        let id = pair.ask(GET, true);
        let stream = loop {
            pair.round(1);
            if let Some(Heard::Request(stream, ..)) = pair.heard().pop() {
                break stream;
            }
        };
        pair.server.respond(stream, 200, NONE, false);
        pair.server.send(stream, &[b'x'; 5000], true);
        while !pair.got[&id].1 {
            pair.round(1);
        }
        longest = longest.max((pair.now - start).as_millis());
        assert_eq!(pair.frames(id)[1].1.len(), 5000);
        pair.run();
    }
    assert!(longest < 10, "{longest} ms");
}

#[test]
fn a_client_may_move_during_a_large_answer() {
    let mut pair = Pair::new(Limits::default(), 0);
    let whole = vec![b'x'; 3_000_000];
    let id = pair.ask(GET, true);
    let stream = pair.request().0;
    pair.server.respond(stream, 200, NONE, false);
    let (start, mut sent, mut rounds) = (pair.now, pair.server.send(stream, &whole, true), 0);
    while !pair.got[&id].1 {
        rounds += 1;
        assert!(rounds < 10_000, "{sent} bytes");
        if rounds % 4 == 0 {
            pair.from = ([10, 2, 0, 1], 5000 + rounds).into();
        }
        pair.round(5);
        if !pair.heard().is_empty() {
            sent += pair.server.send(stream, &whole[sent..], true);
        }
    }
    assert!((pair.now - start).as_millis() < 200, "{rounds} rounds");
    assert!(pair.from != client_address());
    assert_eq!(pair.frames(id)[1].1.len(), whole.len());
}

#[test]
fn many_handshakes_need_a_retry() {
    large_answer(Limits { handshakes: 0, ..Limits::default() }, 0);
}

/// Everything that the server sends now: how many datagrams, how many bytes.
fn drain(server: &mut Endpoint<Arrival>, now: Instant) -> (usize, usize) {
    let (mut buffer, mut count, mut bytes) = (Vec::new(), 0, 0);
    while let Some(transmit) = server.transmit(now, 10, &mut buffer) {
        count += buffer.len().div_ceil(transmit.segment.unwrap_or(buffer.len()));
        bytes += buffer.len();
    }
    (count, bytes)
}

/// Whether it comes from one address or from thousands, a flood of first datagrams takes little memory, and others get in meanwhile.
#[test]
fn a_flood_of_hellos_keeps_nobody_out() {
    // Each is the first datagram of a client that never says anything else.
    let hello = |_| {
        let (mut pair, mut buffer) = (Pair::connect(Limits::default(), 0), Vec::new());
        assert!(pair.quic.poll_transmit(pair.now, 1, &mut buffer).is_some());
        buffer
    };
    let flood: Vec<_> = (0..5000).map(hello).collect();
    for addresses in [1, 5000] {
        let mut host = Pair::new(Limits::default(), 0);
        let (before, mut most, mut sent, mut got) = (HELD.get(), 0, 0, 0);
        for (number, hello) in flood.iter().enumerate() {
            let [high, low] = ((number % addresses) as u16).to_be_bytes();
            let from = ([10, 3, high, low], 5000).into();
            host.server.receive(host.now, from, None, None, BytesMut::from(&hello[..]), &mut host.app);
            sent += hello.len();
            if number % 50 == 0 {
                got += drain(&mut host.server, host.now).1;
                host.now += Duration::from_millis(1);
                host.server.tick(host.now, &mut host.app);
            }
            most = most.max(HELD.get() - before);
            if number % 1000 == 999 {
                let mut honest = Pair::connect(Limits::default(), 0);
                (honest.from, honest.now) = (([10, 4, 0, 1], 5000).into(), host.now);
                std::mem::swap(&mut honest.server, &mut host.server);
                let rounds = (0..10).take_while(|_| honest.quic.is_handshaking() && honest.round(1)).count();
                std::mem::swap(&mut honest.server, &mut host.server);
                // One round more than without a flood, because it has to show its address first.
                assert!(honest.is_connected() && rounds <= 3, "{addresses} addresses, after {number}: {rounds} rounds, {:?}", honest.lost);
                honest.quic.close(honest.now, VarInt::from_u32(0x100), Bytes::new());
                honest.visit(&mut host);
            }
        }
        assert!(most < 2_000_000 && got * 10 < sent, "{addresses} addresses: {most} bytes held, {sent} came and {got} went");
        // They are given up in time, and nothing of them is left.
        for _ in 0..60 {
            host.now += Duration::from_secs(1);
            host.server.tick(host.now, &mut host.app);
            drain(&mut host.server, host.now);
        }
        let left = HELD.get() - before;
        assert!(left < 50_000, "{left} bytes are left");
    }
}

/// Many answers may be needed at once after a restart, when all clients hear that their connections are gone. One address that asks for
/// them without end does not use up what the others need.
#[test]
fn one_address_does_not_get_all_answers() {
    let mut pair = Pair::new(Limits::default(), 0);
    let mut buffer = Vec::new();
    pair.quic.ping();
    assert!(pair.quic.poll_transmit(pair.now, 1, &mut buffer).is_some());
    buffer.resize(200, 0);
    // The same server after a restart.
    pair.server = Endpoint::new(TLS.0.clone(), Limits::default(), HOME, [1; 32]).unwrap();
    let ask = |pair: &mut Pair, from: [u8; 4], times: usize| {
        for _ in 0..times {
            pair.server.receive(pair.now, (from, 5000).into(), None, None, BytesMut::from(&buffer[..]), &mut pair.app);
        }
        drain(&mut pair.server, pair.now).0
    };
    for _ in 0..3 {
        assert_eq!(ask(&mut pair, [10, 5, 0, 1], 1000), 32);
        assert_eq!(ask(&mut pair, [10, 5, 0, 1], 1000), 0);
        // Only those hear nothing that share its place by chance, one in 256.
        let heard = (0..200).filter(|&other| ask(&mut pair, [10, 6, 0, other], 1) == 1).count();
        assert!(heard > 180, "{heard} of 200");
        pair.now += Duration::from_millis(100);
    }
}

#[test]
fn resets() {
    let mut pair = Pair::new(Limits::default(), 0);
    let id = pair.ask(POST, false);
    let stream = pair.request().0;
    pair.quic.send_stream(id).reset(VarInt::from_u32(0x10c)).unwrap();
    pair.run();
    assert_eq!(pair.heard(), [Heard::Reset(stream)]);
    assert_eq!(pair.server.body(stream), Body::Reset);
    // One that has the whole request and does not want the answer any more.
    let id = pair.ask(GET, true);
    let stream = pair.request().0;
    pair.quic.recv_stream(id).stop(VarInt::from_u32(0x10c)).unwrap();
    pair.run();
    assert_eq!(pair.heard(), [Heard::Reset(stream)]);
    assert_eq!(pair.code(), None);
    // A client that does nothing else is sent away. Requests that get 431 do not help it.
    for _ in 0..250 {
        if pair.lost.is_none() {
            pair.ask(&too_large()[1], true);
            let id = pair.ask(GET, false);
            pair.run();
            let _ = pair.quic.send_stream(id).reset(VarInt::from_u32(0x10c));
            pair.run();
        }
    }
    assert_eq!(pair.code(), Some(0x107));
}

#[test]
fn nobody_may_stop_the_control_stream() {
    let mut pair = Pair::new(Limits::default(), 0);
    pair.run();
    let control = *pair.got.keys().next().unwrap();
    pair.quic.recv_stream(control).stop(VarInt::from_u32(0x100)).unwrap();
    pair.run();
    assert_eq!((pair.code(), pair.heard()), (Some(0x104), vec![]));
}

#[test]
fn a_fault_ends_one_connection_only() {
    let mut pair = Pair::new(Limits::default(), 0);
    let first = pair.ask(GET, true);
    let stream = pair.request().0;
    let mut other = Pair::connect(Limits::default(), 0);
    other.visit(&mut pair);
    let own = other.ask(GET, true);
    other.visit(&mut pair);
    assert!(matches!(other.heard()[..], [Heard::Request(..)]));
    // Both of its requests are given up with the connection, and the client hears that it is gone.
    let mut bad = POST.to_vec();
    *bad.last_mut().unwrap() = b'0' + FAULT as u8;
    other.ask(&bad, false);
    other.visit(&mut pair);
    assert!(matches!(other.heard()[..], [Heard::Reset(_), Heard::Reset(_)]));
    other.quic.ping();
    other.visit(&mut pair);
    assert!(matches!(other.lost, Some(ConnectionError::Reset)), "{:?}", other.lost);
    assert!(!other.got[&own].1);
    // The one beside it gets its answer, somebody new gets in, and nothing of the lost one is left.
    pair.server.respond(stream, 204, NONE, true);
    pair.run();
    assert!(pair.got[&first].1);
    let mut new = Pair::connect(Limits::default(), 0);
    new.visit(&mut pair);
    new.ask(GET, true);
    new.visit(&mut pair);
    let [Heard::Request(stream, ..)] = new.heard()[..] else { panic!("it does not get in") };
    pair.server.respond(stream, 204, NONE, true);
    pair.quic.close(pair.now, VarInt::from_u32(0x100), Bytes::new());
    pair.run();
    pair.server.shutdown(pair.now);
    new.visit(&mut pair);
    assert!(pair.server.is_idle());
}

/// Whatever a client does and whatever comes of it, it must not bring a fault of ours to light. The server answers as it likes too.
#[test]
fn clients_that_do_anything() {
    let faults = Arc::new(Mutex::new(Vec::new()));
    let (hook, seen) = (std::panic::take_hook(), faults.clone());
    std::panic::set_hook(Box::new(move |fault| {
        // The other tests have threads with names.
        if std::thread::current().name().is_none() {
            seen.lock().unwrap().push(fault.to_string());
        }
        hook(fault);
    }));
    std::thread::scope(|scope| {
        for part in 0..6 {
            let faults = &faults;
            scope.spawn(move || {
                for seed in (1..=3000).filter(|seed| seed % 6 == part) {
                    Anybody::new(seed).live();
                    // Taken out first: the hook wants the list too when this fails.
                    let seen = std::mem::take(&mut *faults.lock().unwrap());
                    assert!(seen.is_empty(), "client {seed} or one beside it: {seen:?}");
                }
            });
        }
    });
}

struct Anybody {
    pair: Pair,
    random: u64,
    streams: Vec<StreamId>,
    asked: Vec<Stream>,
}

impl Anybody {
    fn new(seed: u64) -> Self {
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let small = Limits { streams: 5, stream_window: 3000, connection_window: 9000, send_window: 5000, ..Limits::default() };
        let faults = if one_of(&mut random, 4) == 0 { random | 1 } else { 0 };
        let mut pair = Pair::connect(if one_of(&mut random, 2) == 0 { small } else { Limits::default() }, faults);
        // Some begin to talk while they do not know yet that somebody is there.
        if one_of(&mut random, 8) > 0 {
            pair.run();
        }
        Self { pair, random, streams: Vec::new(), asked: Vec::new() }
    }

    fn below(&mut self, most: usize) -> usize {
        one_of(&mut self.random, most as u64) as usize
    }

    fn live(&mut self) {
        for _ in 0..self.below(60) {
            let kind = self.below(18);
            self.step(kind);
            match self.below(4) {
                0 => {}
                1 => _ = self.pair.round(1),
                _ => self.pair.run(),
            }
            let heard = self.pair.heard();
            self.asked
                .extend(heard.into_iter().filter_map(|heard| if let Heard::Request(stream, ..) = heard { Some(stream) } else { None }));
            if self.pair.lost.is_some() {
                break;
            }
        }
        // The server lives on, whatever is left of this one.
        for pause in [1, 100, 5000, 60_000] {
            self.pair.now += Duration::from_millis(pause);
            self.pair.server.tick(self.pair.now, &mut self.pair.app);
            while self.pair.server.transmit(self.pair.now, 10, &mut Vec::new()).is_some() {}
        }
    }

    fn step(&mut self, kind: usize) {
        let known: Vec<_> = self.streams.iter().chain(self.pair.got.keys()).copied().collect();
        let any = (!known.is_empty()).then(|| known[self.below(known.len())]);
        let is_ours = |id: &StreamId| id.initiator() == quinn_proto::Side::Client;
        let sends = any.filter(is_ours);
        let receives = any.filter(|id| id.dir() == Dir::Bi || !is_ours(id));
        let code = VarInt::from_u32([0, 0x100, 0x104, 0x10c, u32::MAX >> 2][self.below(5)]);
        let bytes = self.bytes();
        match kind {
            0..=2 => {
                let dir = if self.below(3) == 0 { Dir::Uni } else { Dir::Bi };
                let Some(id) = self.pair.quic.streams().open(dir) else { return };
                self.streams.push(id);
                if dir == Dir::Bi {
                    self.pair.got.insert(id, Default::default());
                }
                let _ = self.pair.quic.send_stream(id).write(&bytes);
                if self.below(2) == 0 {
                    let _ = self.pair.quic.send_stream(id).finish();
                }
            }
            3 | 4 => _ = sends.map(|id| self.pair.quic.send_stream(id).write(&bytes).map(drop)),
            5 => _ = sends.map(|id| self.pair.quic.send_stream(id).finish().map(drop)),
            6 => _ = sends.map(|id| self.pair.quic.send_stream(id).reset(code).map(drop)),
            7 | 8 => _ = receives.map(|id| self.pair.quic.recv_stream(id).stop(code).map(drop)),
            9 => {
                let pause = [1, 50, 3000, 40_000][self.below(4)];
                self.pair.now += Duration::from_millis(pause);
            }
            10 => {
                self.pair.quic.ping();
            }
            11 => {
                if self.below(20) == 0 {
                    self.pair.quic.close(self.pair.now, code, Bytes::new());
                }
            }
            _ => self.answer(kind, &bytes),
        }
    }

    /// The server does something with one of the requests, also with those that are long gone.
    fn answer(&mut self, kind: usize, bytes: &[u8]) {
        if self.asked.is_empty() {
            return;
        }
        let place = self.below(self.asked.len());
        let stream = self.asked[place];
        let is_last = self.below(2) == 0;
        let server = &mut self.pair.server;
        match kind {
            12 => _ = server.body(stream),
            13 => server.informational(stream, 103, NONE),
            14 => _ = server.respond(stream, 200, [(&b"content-length"[..], &b"20"[..])].into_iter(), is_last),
            15 => _ = server.send(stream, bytes, is_last),
            16 => _ = server.trailers(stream, NONE),
            _ if is_last => server.reset(stream),
            _ => _ = server.ping(stream),
        }
    }

    /// Something that HTTP/3 knows, whole or cut off or with a mistake, or nothing that anybody knows.
    fn bytes(&mut self) -> Vec<u8> {
        let known: [&[u8]; 16] = [
            GET,
            POST,
            b"\0\x05abcde",
            b"\0\x09abcdefghi",
            b"\x01\x07\0\0\x23abc\0",
            b"\x01\x03\0\0\x80",
            &[0, 4, 0],
            &[0, 4, 2, 6, 9],
            &[0, 4, 0, 7, 1, 4, 3, 1, 0, 13, 1, 9],
            &[0, 4, 0, 0x80, 0x0f, 7, 0, 4, 0, b'u', b'=', b'1'],
            &[0, 4, 0, 0x80, 0x0f, 7, 0, 4, 2, b'u', b'=', b'1'],
            &[2, 0x20, 0x20],
            &[3, 0x44, 0x7f],
            &[1, 0],
            &[0x21, 1, 2],
            &[0x80, 0xff, 0xff, 0xff],
        ];
        let mut bytes = Vec::new();
        for _ in 0..=self.below(3) {
            match self.below(10) {
                0 => {
                    let size = self.below(6000);
                    bytes.extend((0..size).map(|_| one_of(&mut self.random, 256) as u8));
                }
                1 => bytes.extend_from_slice(&long_get([200, 4000, 70_000][self.below(3)])),
                _ => bytes.extend_from_slice(known[self.below(known.len())]),
            }
        }
        match self.below(6) {
            0 => bytes.truncate(self.below(bytes.len() + 1)),
            1 if !bytes.is_empty() => {
                let place = self.below(bytes.len());
                bytes[place] ^= 1 << self.below(8);
            }
            _ => {}
        }
        bytes
    }
}

fn one_of(random: &mut u64, most: u64) -> u64 {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    *random % most
}

#[test]
fn broken_rules() {
    // DATA before the head, a frame of HTTP/2, a field from the dynamic table: the connection ends.
    for (bytes, code) in [(&b"\0\x01a"[..], 0x105), (b"\x02\0", 0x105), (b"\x01\x03\0\0\x80", 0x200)] {
        let mut pair = Pair::new(Limits::default(), 0);
        pair.ask(bytes, false);
        pair.run();
        assert_eq!((pair.code(), pair.heard()), (Some(code), vec![]));
    }
    // The stream for the table of fields: a wrong instruction, and one that is cut off by the end.
    for (end, code) in [(false, 0x201), (true, 0x104)] {
        let mut pair = Pair::new(Limits::default(), 0);
        let id = pair.quic.streams().open(Dir::Uni).unwrap();
        pair.say(id, &[2, 0x3f], end);
        pair.run();
        assert_eq!((pair.code(), pair.heard()), (Some(code), vec![]));
    }
    // More than the client told: only this request ends. DATA after the trailers ends the others too, although nobody calls.
    let mut pair = Pair::new(Limits::default(), 0);
    pair.ask(GET, false);
    let other = pair.request().0;
    pair.ask(&[POST, b"\0\x0aabcdefghij"].concat(), true);
    let stream = pair.request().0;
    assert_eq!(pair.server.body(stream), Body::Reset);
    pair.run();
    assert_eq!((pair.code(), pair.heard()), (None, vec![]));
    pair.ask(&[GET, b"\x01\x07\0\0\x23abc\0\0\x01a"].concat(), true);
    let stream = pair.request().0;
    assert!(matches!(pair.server.body(stream), Body::Trailers(_)));
    assert_eq!(pair.server.body(stream), Body::Reset);
    pair.run();
    assert_eq!((pair.code(), pair.heard()), (Some(0x105), vec![Heard::Reset(other)]));
}

/// A GET with a long cookie. The whole frame has `size` bytes and four more.
fn long_get(size: usize) -> Vec<u8> {
    let cookie = size - 16 - 5;
    let mut head = vec![1, 0x80, (size >> 16) as u8, (size >> 8) as u8, size as u8];
    head.extend_from_slice(&GET[2..]);
    // Index 5 is the name `cookie`, and the length follows in base 128 from the part that did not fit into 7 bits.
    head.extend_from_slice(&[0x55, 0x7f, (cookie - 127) as u8 | 0x80, ((cookie - 127) >> 7) as u8 | 0x80, ((cookie - 127) >> 14) as u8]);
    head.resize(size + 5, b'a');
    head
}

/// Heads with more fields than allowed: a frame that is too long, and a short one with 1100 times `:method`.
fn too_large() -> [Vec<u8>; 2] {
    [long_get(40_000), [&b"\x01\x44\x4e\0\0"[..], &[0xd1; 1100]].concat()]
}

/// The whole answer to them.
fn frame_431() -> Vec<(u64, Vec<u8>)> {
    vec![(1, b"\0\0\x5f\x09\x03431".to_vec())]
}

#[test]
fn heads_that_are_too_large() {
    // Together they are far larger than the window of the connection, so it has to come back.
    let mut pair = Pair::new(Limits { connection_window: 50_000, ..Limits::default() }, 0);
    for head in too_large().iter().cycle().take(40) {
        let id = pair.ask(&[&head[..], b"\0\x02ab"].concat(), true);
        let good = pair.ask(GET, true);
        let stream = pair.request().0;
        assert_eq!(pair.frames(id), frame_431());
        pair.server.respond(stream, 200, NONE, true);
        pair.run();
        assert_eq!(pair.frames(good).len(), 1);
    }
    assert_eq!((pair.code(), pair.heard()), (None, vec![]));
}

#[test]
fn heads_that_are_too_large_in_pieces() {
    // Also when the answer needs many steps, while the rest of the request still comes.
    for send_window in [1 << 20, 3] {
        let mut pair = Pair::new(Limits { send_window, ..Limits::default() }, 0);
        // The first piece ends in the size of the frame or in the fields.
        for (head, cut) in too_large().iter().zip([3, 500]) {
            let id = pair.ask(&head[..cut], false);
            pair.run();
            assert_eq!(pair.got[&id], (vec![], false));
            pair.say(id, &[&head[cut..], b"\0\x80\x01\0\0", &[b'a'; 0x10000]].concat(), false);
            pair.run();
            assert_eq!(pair.frames(id), frame_431());
            assert_eq!(pair.quic.send_stream(id).write(b"a"), Ok(1));
        }
        assert_eq!((pair.code(), pair.heard()), (None, vec![]));
    }
}

#[test]
fn heads_in_pieces_count_in_the_window() {
    let limits = Limits { connection_window: 100_000, head: Duration::from_secs(3), ..Limits::default() };
    let mut pair = Pair::new(limits, 0);
    let head = long_get(20_000);
    let mut open: Vec<_> = (0..50).map(|_| (pair.ask(b"", false), 0)).collect();
    let mut total = 0;
    for _ in 0..5 {
        for (id, sent) in &mut open {
            let taken = pair.quic.send_stream(*id).write(&head[*sent..15_000]).unwrap_or(0);
            *sent += taken;
            total += taken;
        }
        pair.run();
    }
    // The first bytes of each frame are not kept, and one piece may come on top.
    assert!((100_000..102_000).contains(&total), "{total}");
    assert_eq!((pair.heard(), pair.code()), (vec![], None));
    // The server gives them up after a while. Then there is room again, and a head may still come in pieces.
    for _ in 0..40 {
        pair.now += Duration::from_millis(100);
        pair.quic.ping();
        pair.run();
    }
    assert_eq!(pair.resets.get(&open[0].0), Some(&0x107));
    for _ in 0..20 {
        let id = pair.ask(&head[..15_000], false);
        pair.run();
        pair.say(id, &head[15_000..], true);
        let (stream, fields, ..) = pair.request();
        assert_eq!(fields.get(b"cookie").map(<[u8]>::len), Some(20_000 - 21));
        pair.server.respond(stream, 204, NONE, true);
    }
}

#[test]
fn one_head_always_fits_into_the_window() {
    let mut pair = Pair::new(Limits { connection_window: 1000, ..Limits::default() }, 0);
    let head = long_get(30_000);
    let id = pair.ask(&head[..29_000], false);
    pair.run();
    pair.say(id, &head[29_000..], true);
    assert_eq!(pair.request().1.get(b"cookie").map(<[u8]>::len), Some(30_000 - 21));
}

#[test]
fn many_heads_at_once() {
    // As a browser does for a page with many parts, also when the network is bad.
    for faults in 0..=8 {
        let mut pair = Pair::new(Limits::default(), faults * 0x9e37_79b9);
        let ids: Vec<_> = (0..100).map(|_| pair.ask(&long_get(4_000), true)).collect();
        pair.run();
        let heard = pair.heard();
        assert_eq!(heard.len(), 100);
        for event in heard {
            let Heard::Request(stream, ..) = event else { panic!("{event:?}") };
            pair.server.respond(stream, 204, NONE, true);
        }
        pair.run();
        assert!(ids.iter().all(|&id| pair.frames(id) == [(1, vec![0, 0, 0xff, 1])]));
    }
}

#[test]
fn slow_heads_end() {
    // One that never gets complete, and one whose 431 finds no room.
    for (head, send_window) in [(&GET[..5], 1 << 20), (&too_large()[1], 0)] {
        let mut pair = Pair::new(Limits { head: Duration::from_secs(2), send_window, ..Limits::default() }, 0);
        let id = pair.ask(head, false);
        pair.run();
        assert_eq!(pair.resets.get(&id), None);
        for _ in 0..30 {
            pair.now += Duration::from_millis(100);
            pair.quic.ping();
            pair.run();
        }
        assert_eq!(pair.resets.get(&id), Some(&0x107));
        assert_eq!((pair.code(), pair.heard()), (None, vec![]));
    }
}

#[test]
fn one_client_too_many() {
    let limits = Limits { connections: 2, ..Limits::default() };
    let mut first = Pair::new(limits.clone(), 0);
    let id = first.ask(GET, true);
    let stream = first.request().0;
    let client = || Pair::connect(limits.clone(), 0);
    let (mut second, mut third, mut fourth) = (client(), client(), client());
    second.visit(&mut first);
    third.visit(&mut first);
    assert!(second.is_connected() && third.is_refused());
    // The others go on, also with a request that was already open.
    first.server.respond(stream, 200, NONE, true);
    first.run();
    assert_eq!((first.frames(id).len(), first.code(), first.heard()), (1, None, vec![]));
    second.ask(GET, true);
    second.visit(&mut first);
    assert!(matches!(second.heard()[..], [Heard::Request(..)]));
    // When one leaves, there is room again.
    second.quic.close(second.now, VarInt::from_u32(0x100), Bytes::new());
    second.visit(&mut first);
    fourth.visit(&mut first);
    assert!(fourth.is_connected() && first.lost.is_none());
}

#[test]
fn nobody_takes_the_places_of_all_others() {
    let limits = Limits { connections: 64, ..Limits::default() };
    let mut first = Pair::new(limits.clone(), 0);
    let mut more: Vec<_> = (0..16).map(|_| Pair::connect(limits.clone(), 0)).collect();
    more.iter_mut().for_each(|one| one.visit(&mut first));
    assert!(more[..15].iter().all(Pair::is_connected) && more[15].is_refused());
    // When one leaves, there is room again.
    let one = &mut more[0];
    one.ask(GET, true);
    one.visit(&mut first);
    one.quic.close(one.now, VarInt::from_u32(0x100), Bytes::new());
    one.visit(&mut first);
    let mut last = Pair::connect(limits, 0);
    last.visit(&mut first);
    assert!(last.is_connected(), "{:?}", last.lost);
}

/// The server gives up these requests, but it is the client that has it do so.
#[test]
fn bodies_that_are_too_long_count_as_resets() {
    let mut pair = Pair::new(Limits::default(), 0);
    for _ in 0..250 {
        if pair.lost.is_none() {
            let id = pair.ask(POST, false);
            let stream = pair.request().0;
            // It has said that there are nine bytes.
            pair.say(id, b"\x00\x0a0123456789", false);
            pair.run();
            while pair.lost.is_none() && matches!(pair.server.body(stream), Body::Data(_)) {}
            pair.run();
            let _ = pair.quic.send_stream(id).reset(VarInt::from_u32(0x10c));
            pair.run();
        }
    }
    assert_eq!(pair.code(), Some(0x107));
}

#[test]
fn shutdown() {
    let mut pair = Pair::new(Limits::default(), 0);
    let id = pair.ask(GET, true);
    let stream = pair.request().0;
    pair.server.shutdown(pair.now);
    // What the client asks before it hears of it gets an answer.
    let soon = pair.ask(GET, true);
    let next = pair.request().0;
    pair.server.respond(next, 204, NONE, true);
    pair.run();
    assert_eq!((pair.frames(soon).len(), pair.resets.get(&soon)), (1, None));
    let said = |pair: &Pair, last: &[u8]| pair.got.values().any(|(bytes, _)| bytes.ends_with(last));
    let first = [&[7, 8][..], &0xffff_ffff_ffff_fffc_u64.to_be_bytes()].concat();
    assert!(said(&pair, &[&first[..], &[7, 1, 8]].concat()));
    let late = pair.ask(GET, true);
    pair.run();
    assert_eq!(pair.heard(), []);
    assert_eq!(pair.resets.get(&late), Some(&0x10b));
    let mut other = Pair::connect(Limits::default(), 0);
    other.visit(&mut pair);
    assert!(other.is_refused() && !pair.server.is_idle());
    // The answer that was open still arrives as a whole.
    pair.server.respond(stream, 200, NONE, false);
    assert_eq!(pair.server.send(stream, &[b'x'; 100_000], true), 100_000);
    pair.run();
    assert_eq!(pair.frames(id)[1].1.len(), 100_000);
    assert_eq!(pair.code(), Some(0x100));
    assert!(pair.server.is_idle());
}

#[test]
fn ids_say_where_a_connection_is_at_home() {
    let mut pair = Pair::new(Limits::default(), 0);
    pair.ask(GET, true);
    let mut buffer = Vec::new();
    assert!(pair.quic.poll_transmit(pair.now, 1, &mut buffer).is_some());
    assert_eq!(home(&buffer), Some(HOME));
    buffer[5] ^= 1;
    assert_eq!(home(&buffer), None);
    assert_eq!((home(b""), home(b"\xc0\0\0\0\x01\x0c123"), home(b"\x40abc")), (None, None, None));
}
