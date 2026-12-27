//! What the server's side of HTTP/3 costs, without sockets: `cargo run --release --example http3_speed -- [abcde]`.
//! The server has a thread of its own, so `perf record -e instructions:u` and `perf report --comm server` show it alone.
use bytes::BytesMut;
use http::{
    Fields,
    http3::{Arrival, Body, Endpoint, Handler, Home, Limits, Stream},
};
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, EndpointConfig, Event, StreamEvent, StreamId, VarInt};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

/// Name, requests in all, requests at once, bytes of the request's body, bytes of the answer. No requests: only handshakes.
type Load = (&'static str, usize, usize, usize, usize);
const LOADS: [Load; 5] = [
    ("a: 1 KB, 100 at once", 200_000, 100, 0, 1 << 10),
    ("b: 1 KB, one at a time", 40_000, 1, 0, 1 << 10),
    ("c: 1 MB answers", 800, 1, 0, 1 << 20),
    ("d: 1 MB uploads", 800, 1, 1 << 20, 0),
    ("e: handshakes", 2_000, 0, 0, 0),
];
/// As many as fit into one call with segmentation offload.
const BATCH: usize = 44;
const SLICES: usize = 20;
static BODY: [u8; 1 << 20] = [b'x'; 1 << 20];

/// What the two sides hand to each other in turn.
struct Round {
    now: Instant,
    asked: Vec<BytesMut>,
    /// Buffers with the size of their datagrams. Only the first `used` are new.
    answers: Vec<(Vec<u8>, usize)>,
    used: usize,
    spent: Duration,
}

/// A channel would spin while it waits, and that would count as work.
struct Slot(Mutex<Option<Round>>, Condvar);

impl Slot {
    fn put(&self, round: Round) {
        *self.0.lock().unwrap() = Some(round);
        self.1.notify_one();
    }
    fn take(&self) -> Round {
        self.1.wait_while(self.0.lock().unwrap(), |slot| slot.is_none()).unwrap().take().unwrap()
    }
}

#[derive(Default)]
struct App {
    asked: Vec<(Stream, bool)>,
    readable: Vec<Stream>,
    writable: Vec<Stream>,
}

impl Handler for App {
    type Visitor = ();
    fn visitor(&mut self, _: Arrival) {}
    fn request(&mut self, (): &(), stream: Stream, _: Fields, _: Option<u64>, end: bool) {
        self.asked.push((stream, end));
    }
    fn readable(&mut self, stream: Stream) {
        self.readable.push(stream);
    }
    fn writable(&mut self, stream: Stream) {
        self.writable.push(stream);
    }
    fn reset(&mut self, _: Stream) {
        panic!("a request was given up");
    }
}

fn serve(mut server: Endpoint<()>, size: usize, inbox: &Slot, outbox: &Slot) {
    let (mut app, mut sent) = (App::default(), HashMap::new());
    let length = size.to_string();
    let fields: [(&[u8], &[u8]); 5] = [
        (b"content-type", b"text/html; charset=utf-8"),
        (b"content-length", length.as_bytes()),
        (b"date", b"Sat, 26 Dec 2026 10:00:00 GMT"),
        (b"cache-control", b"public, max-age=3600"),
        (b"etag", b"\"5f3a-61b2c9d4\""),
    ];
    loop {
        let mut round = inbox.take();
        if round.asked.is_empty() && round.used == usize::MAX {
            return;
        }
        let start = Instant::now();
        if server.deadline().is_some_and(|at| at <= round.now) {
            server.tick(round.now, &mut app);
        }
        for datagram in round.asked.drain(..) {
            server.receive(round.now, ([10, 0, 0, 1], 5000).into(), None, None, datagram, &mut app);
        }
        for (stream, end) in app.asked.drain(..) {
            if end {
                server.respond(stream, 200, fields.into_iter(), false);
                sent.insert(stream, 0);
                app.writable.push(stream);
            } else {
                app.readable.push(stream);
            }
        }
        for stream in app.readable.drain(..) {
            loop {
                match server.body(stream) {
                    Body::Data(_) => {}
                    Body::End => {
                        server.respond(stream, 200, fields.into_iter(), true);
                        break;
                    }
                    Body::Nothing => break,
                    other => panic!("{other:?}"),
                }
            }
        }
        for stream in app.writable.drain(..) {
            let at = sent.get_mut(&stream).unwrap();
            *at += server.send(stream, &BODY[*at..size], true);
            if *at == size {
                sent.remove(&stream);
            }
        }
        round.used = 0;
        loop {
            if round.used == round.answers.len() {
                round.answers.push((Vec::with_capacity(1 << 16), 0));
            }
            let (buffer, segment) = &mut round.answers[round.used];
            let Some(transmit) = server.transmit(round.now, BATCH, buffer) else { break };
            *segment = transmit.segment.unwrap_or(buffer.len());
            round.used += 1;
        }
        round.spent = start.elapsed();
        outbox.put(round);
    }
}

struct Client<'a> {
    endpoint: quinn_proto::Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
    slots: &'a [Slot; 2],
    round: Option<Round>,
    /// Bytes of the body that wait to be sent and bytes that came, for each open request.
    open: HashMap<StreamId, (usize, usize)>,
    spent: Duration,
    packets: [usize; 2],
}

impl Client<'_> {
    /// One round trip. Returns how many answers got complete.
    fn turn(&mut self) -> usize {
        let mut round = self.round.take().unwrap();
        round.now += Duration::from_millis(1);
        if self.quic.poll_timeout().is_some_and(|at| at <= round.now) {
            self.quic.handle_timeout(round.now);
        }
        let mut buffer = Vec::new();
        while let Some(transmit) = self.quic.poll_transmit(round.now, BATCH, &mut buffer) {
            round.asked.extend(buffer.chunks(transmit.segment_size.unwrap_or(buffer.len())).map(BytesMut::from));
            buffer.clear();
        }
        self.packets[0] += round.asked.len();
        self.slots[0].put(round);
        let round = self.slots[1].take();
        self.spent += round.spent;
        for (buffer, segment) in &round.answers[..round.used] {
            for datagram in buffer.chunks(*segment) {
                self.packets[1] += 1;
                let event = self.endpoint.handle(round.now, address(), None, None, datagram.into(), &mut Vec::new());
                if let Some(DatagramEvent::ConnectionEvent(handle, event)) = event
                    && handle == self.handle
                {
                    self.quic.handle_event(event);
                }
            }
        }
        self.round = Some(round);
        self.listen()
    }

    fn listen(&mut self) -> usize {
        let mut complete = 0;
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Stream(StreamEvent::Readable { id }) if id.dir() == Dir::Bi => {
                    let mut stream = self.quic.recv_stream(id);
                    let Ok(mut chunks) = stream.read(true) else { continue };
                    while let Ok(chunk) = chunks.next(usize::MAX) {
                        let Some(chunk) = chunk else {
                            self.open.remove(&id);
                            complete += 1;
                            break;
                        };
                        self.open.get_mut(&id).unwrap().1 += chunk.bytes.len();
                    }
                }
                Event::Stream(StreamEvent::Writable { id }) => self.write(id),
                Event::ConnectionLost { reason } if self.quic.is_drained() || !self.open.is_empty() => panic!("{reason}"),
                _ => {}
            }
        }
        complete
    }

    fn ask(&mut self, head: &[u8], body: usize) -> bool {
        let Some(id) = self.quic.streams().open(Dir::Bi) else { return false };
        assert_eq!(self.quic.send_stream(id).write(head), Ok(head.len()));
        self.open.insert(id, (body, 0));
        self.write(id);
        true
    }

    fn write(&mut self, id: StreamId) {
        let Some((left, _)) = self.open.get_mut(&id) else { return };
        let mut stream = self.quic.send_stream(id);
        while *left > 0
            && let Ok(taken) = stream.write(&BODY[..*left])
        {
            *left -= taken;
        }
        if *left == 0 {
            let _ = stream.finish();
        }
    }
}

fn address() -> SocketAddr {
    ([10, 0, 0, 2], 443).into()
}

/// The frame with the head of a request as a browser sends it, and that of the body.
fn head(body: usize) -> Vec<u8> {
    let agent = b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    let method = if body == 0 { 0xd1 } else { 0xd4 };
    let names = b"\xd7\x50\x0fwww.example.com\x51\x14/articles/index.html\xdd\xdf\x5f\x50";
    let mut block = [&[0, 0, method], &names[..], &[agent.len() as u8], agent].concat();
    if body == 0 {
        return [&[1, 0x40, block.len() as u8], &block[..]].concat();
    }
    let length = body.to_string();
    block.extend_from_slice(&[0x54, length.len() as u8]);
    block.extend_from_slice(length.as_bytes());
    [&[1, 0x40, block.len() as u8], &block[..], &[0], &(body as u32 | 0x8000_0000).to_be_bytes()].concat()
}

fn main() {
    let chosen = std::env::args().nth(1).unwrap_or("abcde".to_owned());
    let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let key = made.signing_key.serialize_der().try_into().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions = &[&rustls::version::TLS13];
    let tls = rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions).unwrap();
    let tls = Arc::new(tls.with_no_client_auth().with_single_cert(vec![made.cert.der().clone()], key).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let trust = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(versions).unwrap();
    let mut trust = trust.with_root_certificates(roots).with_no_client_auth();
    trust.alpn_protocols = vec![b"h3".to_vec()];
    let trust = ClientConfig::new(Arc::new(quinn_proto::crypto::rustls::QuicClientConfig::try_from(trust).unwrap()));
    println!("{:24}{:>12}{:>12}{:>12}{:>12}", "", "ns each", "packets in", "packets out", "MB/s");
    for load in LOADS.into_iter().filter(|load| chosen.contains(&load.0[..1])) {
        let server = Endpoint::new(tls.clone(), Limits::default(), Home { worker: 7, generation: 0 }, [1; 32]).unwrap();
        let slots = [Slot(Mutex::new(None), Condvar::new()), Slot(Mutex::new(None), Condvar::new())];
        thread::scope(|scope| {
            thread::Builder::new().name("server".to_owned()).spawn_scoped(scope, || serve(server, load.4, &slots[0], &slots[1])).unwrap();
            measure(load, &trust, &slots);
        });
    }
}

fn measure((name, count, at_once, up, down): Load, trust: &ClientConfig, slots: &[Slot; 2]) {
    let key = Arc::new(aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"client"));
    let mut endpoint = quinn_proto::Endpoint::new(Arc::new(EndpointConfig::new(key)), None, true, None);
    let now = Instant::now();
    let (handle, quic) = endpoint.connect(now, trust.clone(), address(), "localhost").unwrap();
    let round = Some(Round { now, asked: Vec::new(), answers: Vec::new(), used: 0, spent: Duration::ZERO });
    let mut client = Client { endpoint, handle, quic, slots, round, open: HashMap::new(), spent: Duration::ZERO, packets: [0; 2] };
    let (head, mut slices) = (head(up), Vec::new());
    if at_once > 0 {
        while client.quic.is_handshaking() {
            client.turn();
        }
        let control = client.quic.streams().open(Dir::Uni).unwrap();
        client.quic.send_stream(control).write(&[0, 4, 0]).unwrap();
    }
    client.packets = [0; 2];
    let mut left = count;
    // Other work on the machine disturbs some slices, and the one in the middle not.
    for slice in 1..=SLICES {
        client.spent = Duration::ZERO;
        let (goal, before) = (count - count * slice / SLICES, left);
        while left > goal {
            if at_once > 0 {
                while client.open.len() < at_once.min(left) && client.ask(&head, up) {}
                left -= client.turn();
            } else {
                while client.quic.is_handshaking() {
                    client.turn();
                }
                // The round that brings the end of the handshake to the server.
                client.turn();
                let now = client.round.as_ref().unwrap().now;
                client.quic.close(now, VarInt::from_u32(0x100), Default::default());
                client.turn();
                (client.handle, client.quic) = client.endpoint.connect(now, trust.clone(), address(), "localhost").unwrap();
                left -= 1;
            }
        }
        slices.push(client.spent.as_nanos() as usize / (before - left));
    }
    slices.sort_unstable();
    let each = slices[SLICES / 2];
    let packets = client.packets.map(|packets| packets as f64 / count as f64);
    println!("{name:24}{each:>12}{:>12.2}{:>12.2}{:>12}", packets[0], packets[1], (up + down) * 1000 / each);
    let mut last = client.round.take().unwrap();
    last.used = usize::MAX;
    slots[0].put(last);
}
