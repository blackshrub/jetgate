//! A line between our server and clients that we have not written, those of quinn-proto. Its time is made up, so an hour takes no longer
//! than the work in it, and the same seed always brings the same losses.
#![allow(dead_code)]
use bytes::{Bytes, BytesMut};
use handshake::{Identity, Key, One, Site, Sites};
use quic::{Arrived, Connection, Endpoint, Event, Ids, Limits, Piece, Scratch, Settings, StreamEvent, StreamId};
use quinn_proto::{ConnectionHandle, DatagramEvent, Dir, EndpointConfig, Transmit};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub const MS: Duration = Duration::from_millis(1);
/// The first bytes of a request say how long the answer has to be.
pub const HEAD: usize = 8;

pub struct Maker(pub u64);

impl Ids for Maker {
    fn make(&mut self) -> [u8; 12] {
        let mut id = [0x77; 12];
        id[1..9].copy_from_slice(&next(&mut self.0).to_le_bytes());
        id
    }
    fn is_ours(&self, id: &[u8; 12]) -> bool {
        id[0] == 0x77
    }
}

pub fn next(random: &mut u64) -> u64 {
    *random = random.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mixed = (*random ^ *random >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ mixed >> 31
}

/// A server and what its clients trust.
pub struct Identified {
    pub sites: Arc<dyn Sites>,
    tls: Arc<rustls::ClientConfig>,
}

/// The certificate is sent so many times. Clients look at the first one, and the others are only there to be long.
fn identified(times: usize, kind: &'static rcgen::SignatureAlgorithm) -> Identified {
    let key = rcgen::KeyPair::generate_for(kind).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap().self_signed(&key).unwrap();
    let key = Key::from_der(&key.serialize_der()).unwrap();
    let site = Site::new(vec![Arc::new(Identity::new(&vec![certificate.der(); times], key, &[]).unwrap())], b"h3");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let trust = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut trust = trust.with_root_certificates(roots).with_no_client_auth();
    trust.alpn_protocols = vec![b"h3".to_vec()];
    Identified { sites: Arc::new(One(Arc::new(site))), tls: Arc::new(trust) }
}

pub static SHORT: LazyLock<Identified> = LazyLock::new(|| identified(1, &rcgen::PKCS_ECDSA_P256_SHA256));
pub static LONG: LazyLock<Identified> = LazyLock::new(|| identified(20, &rcgen::PKCS_ECDSA_P256_SHA256));
pub static QUANTUM: LazyLock<Identified> = LazyLock::new(|| identified(1, &rcgen::PKCS_ML_DSA_65));
pub static RSA: LazyLock<Identified> = LazyLock::new(|| identified(1, &rcgen::PKCS_RSA_SHA256));

/// What the line does to datagrams.
#[derive(Clone, Copy)]
pub struct Line {
    pub delay: Duration,
    /// Up to this much is added, so that datagrams overtake each other.
    pub jitter: Duration,
    /// Out of 1000.
    pub loss: u64,
    pub doubles: u64,
    pub longest: usize,
}

impl Default for Line {
    fn default() -> Self {
        Self { delay: 10 * MS, jitter: Duration::ZERO, loss: 0, doubles: 0, longest: 1500 }
    }
}

struct Flight {
    is_to_server: bool,
    client: SocketAddr,
    ecn: Option<u8>,
    datagram: Vec<u8>,
}

/// A connection with the answers that still have to leave.
pub struct Served {
    pub connection: Connection,
    asked: HashMap<StreamId, (Vec<u8>, usize)>,
    left: HashMap<StreamId, (usize, usize)>,
    pub is_connected: bool,
    pub is_closed: bool,
    /// The client may send something else than `BODY`.
    pub is_any_body: bool,
}

pub struct Client {
    pub handle: ConnectionHandle,
    pub quic: quinn_proto::Connection,
    pub from: SocketAddr,
    pub is_connected: bool,
    pub lost: Option<String>,
    /// For each open request: what is left to send, what has been sent, what the answer has to be, and what has come.
    open: HashMap<quinn_proto::StreamId, [usize; 4]>,
    pub done: usize,
}

/// The byte at this place of every body.
fn byte(at: usize) -> u8 {
    (at ^ at >> 8 ^ at >> 16) as u8
}

pub static BODY: LazyLock<Bytes> = LazyLock::new(|| (0..8 << 20).map(byte).collect::<Vec<_>>().into());

pub struct World {
    pub start: Instant,
    pub now: Instant,
    pub line: Line,
    random: u64,
    serial: u64,
    wire: BTreeMap<(Instant, u64), Flight>,
    pub server: Endpoint<Maker>,
    pub served: Vec<Option<Served>>,
    client: quinn_proto::Endpoint,
    trust: quinn_proto::ClientConfig,
    pub tls: Arc<rustls::ClientConfig>,
    pub clients: Vec<Client>,
    pub is_retrying: bool,
    pub is_refusing: bool,
    /// Datagrams and bytes that the server and the clients have sent, and the longest datagram of the server.
    pub sent: [(usize, usize); 2],
    pub longest: usize,
    pub has_marks: bool,
    /// The same bytes for each address of a client.
    pub traffic: HashMap<SocketAddr, [usize; 2]>,
    /// How many datagrams the server has written with each call.
    pub calls: Vec<usize>,
    /// What has come to addresses where none of these clients is.
    pub strangers: Vec<(SocketAddr, Vec<u8>)>,
    scratch: Scratch,
}

pub fn settings() -> Settings {
    let stream = 256 << 10;
    let limits = Limits {
        data: 1 << 20,
        stream_data_bidi_local: 0,
        stream_data_bidi_remote: stream,
        stream_data_uni: stream,
        streams_bidi: 100,
        streams_uni: 8,
    };
    Settings { limits, send_window: 1 << 20, idle: Duration::from_secs(30) }
}

impl World {
    pub fn new(seed: u64, line: Line) -> Self {
        Self::with(seed, line, settings(), &SHORT)
    }

    pub fn with(seed: u64, line: Line, settings: Settings, Identified { sites, tls }: &Identified) -> Self {
        let key = Arc::new(aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"client"));
        let mut config = [0; 32];
        config[..8].copy_from_slice(&seed.to_le_bytes());
        let trust = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls.clone()).unwrap();
        let now = Instant::now();
        Self {
            start: now,
            now,
            line,
            random: seed,
            serial: 0,
            wire: BTreeMap::new(),
            server: Endpoint::new(&[1; 32], Maker(seed ^ 0xabcd), settings, sites.clone()).unwrap(),
            served: Vec::new(),
            client: quinn_proto::Endpoint::new(Arc::new(EndpointConfig::new(key)), None, true, Some(config)),
            trust: quinn_proto::ClientConfig::new(Arc::new(trust)),
            tls: tls.clone(),
            clients: Vec::new(),
            is_retrying: false,
            is_refusing: false,
            sent: [(0, 0); 2],
            longest: 0,
            has_marks: false,
            traffic: HashMap::new(),
            calls: Vec::new(),
            strangers: Vec::new(),
            scratch: Scratch::default(),
        }
    }

    /// Clients that begin from now on use each of their ids for this long only.
    pub fn change_ids_after(&mut self, lifetime: Duration) {
        let key = Arc::new(aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"client"));
        let mut config = EndpointConfig::new(key);
        config.cid_generator(move || {
            let mut maker = quinn_proto::RandomConnectionIdGenerator::new(8);
            maker.set_lifetime(lifetime);
            Box::new(maker)
        });
        self.client = quinn_proto::Endpoint::new(Arc::new(config), None, true, Some([7; 32]));
    }

    pub fn trust(&mut self) -> &mut quinn_proto::ClientConfig {
        &mut self.trust
    }

    pub fn passed(&self) -> Duration {
        self.now - self.start
    }

    pub fn connect(&mut self) -> usize {
        let number = self.clients.len();
        let (handle, quic) = self.client.connect(self.now, self.trust.clone(), ([10, 0, 0, 2], 443).into(), "localhost").unwrap();
        let from = ([10, 0, (number >> 8) as u8 + 1, number as u8], 5000).into();
        self.clients.push(Client { handle, quic, from, is_connected: false, lost: None, open: HashMap::new(), done: 0 });
        number
    }

    /// A request with a body of `up` bytes that wants `down` bytes. False: no stream is free.
    pub fn ask(&mut self, client: usize, up: usize, down: usize) -> bool {
        let client = &mut self.clients[client];
        let Some(id) = client.quic.streams().open(Dir::Bi) else { return false };
        assert_eq!(client.quic.send_stream(id).write(&(down as u64).to_be_bytes()), Ok(HEAD));
        client.open.insert(id, [up, 0, down, 0]);
        client.write(id);
        true
    }

    fn fly(&mut self, is_to_server: bool, client: SocketAddr, ecn: Option<u8>, datagram: &[u8]) {
        let count = &mut self.sent[usize::from(is_to_server)];
        *count = (count.0 + 1, count.1 + datagram.len());
        self.traffic.entry(client).or_default()[usize::from(is_to_server)] += datagram.len();
        if !is_to_server {
            self.longest = self.longest.max(datagram.len());
            self.has_marks |= ecn == Some(2);
        }
        let line = self.line;
        let copies = 1 + usize::from(next(&mut self.random) % 1000 < line.doubles);
        for _ in 0..copies {
            let is_lost = next(&mut self.random) % 1000 < line.loss || datagram.len() + 28 > line.longest;
            let extra = line.jitter.mul_f64((next(&mut self.random) % 1000) as f64 / 1000.0);
            if !is_lost {
                self.serial += 1;
                let flight = Flight { is_to_server, client, ecn, datagram: datagram.to_vec() };
                self.wire.insert((self.now + line.delay + extra, self.serial), flight);
            }
        }
    }

    /// Somebody sends this to the server from any address.
    pub fn inject(&mut self, from: SocketAddr, datagram: &[u8]) {
        self.fly(true, from, None, datagram);
    }

    pub fn is_quiet(&self) -> bool {
        self.wire.is_empty()
    }

    /// Everything that can leave leaves.
    fn pump(&mut self) {
        let mut buffer = Vec::new();
        for at in 0..self.clients.len() {
            let mut all = Vec::new();
            let client = &mut self.clients[at];
            while let Some(transmit) = client.quic.poll_transmit(self.now, 10, &mut buffer) {
                let Transmit { ecn, segment_size, .. } = transmit;
                let ecn = ecn.map(|ecn| ecn as u8);
                all.extend(buffer.chunks(segment_size.unwrap_or(buffer.len())).map(|datagram| (ecn, datagram.to_vec())));
                buffer.clear();
            }
            let from = client.from;
            all.into_iter().for_each(|(ecn, datagram)| self.fly(true, from, ecn, &datagram));
        }
        for at in 0..self.served.len() {
            while let Some(served) = &mut self.served[at] {
                let Some(transmit) = served.connection.transmit(self.now, 32, &mut buffer, &mut self.scratch) else { break };
                assert!(!buffer.is_empty() && buffer.len() <= 65_507);
                self.calls.push(buffer.len().div_ceil(transmit.segment.unwrap_or(buffer.len())));
                for datagram in buffer.chunks(transmit.segment.unwrap_or(buffer.len())) {
                    self.fly(false, transmit.to, transmit.ecn, datagram);
                }
            }
        }
    }

    /// Goes to the next moment at which something happens. False: nothing ever happens again.
    pub fn step(&mut self) -> bool {
        self.step_to(None)
    }

    fn step_to(&mut self, end: Option<Instant>) -> bool {
        self.pump();
        let arrival = self.wire.keys().next().map(|key| key.0);
        let clients = self.clients.iter_mut().filter_map(|client| client.quic.poll_timeout());
        let served = self.served.iter().flatten().filter_map(|served| served.connection.timeout());
        let Some(time) = arrival.into_iter().chain(clients).chain(served).min() else { return false };
        if let Some(end) = end.filter(|end| *end < time) {
            self.now = end;
            return false;
        }
        self.now = self.now.max(time);
        while let Some(entry) = self.wire.first_entry().filter(|entry| entry.key().0 <= self.now) {
            let flight = entry.remove();
            if flight.is_to_server { self.arrive(flight) } else { self.answer(flight) }
        }
        for client in &mut self.clients {
            if client.quic.poll_timeout().is_some_and(|at| at <= self.now) {
                client.quic.handle_timeout(self.now);
            }
        }
        for at in 0..self.served.len() {
            let Some(served) = &mut self.served[at] else { continue };
            if served.connection.timeout().is_some_and(|at| at <= self.now) {
                served.connection.on_timeout(self.now);
            }
            self.settle(at);
        }
        for at in 0..self.clients.len() {
            self.listen(at);
        }
        true
    }

    /// Runs until it is so, or fails after `most`.
    pub fn until(&mut self, most: Duration, mut is_so: impl FnMut(&mut Self) -> bool) {
        let (end, mut steps, mut before) = (self.now + most, 0, self.now);
        while !is_so(self) {
            assert!(
                self.step() && self.now <= end,
                "after {:?}: {:?}",
                self.passed(),
                self.clients.iter().map(|c| &c.lost).collect::<Vec<_>>()
            );
            steps = if self.now == before { steps + 1 } else { 0 };
            before = self.now;
            assert!(steps < 1000, "a timer stays in the past");
        }
    }

    pub fn run(&mut self, time: Duration) {
        let end = self.now + time;
        while self.step_to(Some(end)) {}
    }

    fn arrive(&mut self, flight: Flight) {
        let Flight { client, ecn, mut datagram, .. } = flight;
        let mut answer = Vec::new();
        match self.server.find(client, &datagram, &mut answer) {
            Arrived::At(number) => {
                let served = self.served[number].as_mut().unwrap();
                served.connection.receive(self.now, client, None, ecn, &mut datagram);
                self.settle(number);
            }
            Arrived::New(incoming) if self.is_refusing => {
                assert!(self.server.refuse(&incoming, &mut answer));
                self.fly(false, client, None, &answer);
            }
            Arrived::New(incoming) if self.is_retrying && !incoming.is_proven() => {
                assert!(self.server.retry(&incoming, &mut answer));
                self.fly(false, client, None, &answer);
            }
            Arrived::New(incoming) => {
                let number = self.served.len();
                if let Some(connection) = self.server.accept(incoming, number, self.now, None, ecn, &mut datagram) {
                    let (asked, left) = (HashMap::new(), HashMap::new());
                    self.served.push(Some(Served { connection, asked, left, is_connected: false, is_closed: false, is_any_body: false }));
                    self.settle(number);
                }
            }
            Arrived::Answered => self.fly(false, client, None, &answer),
            Arrived::Nobody => {}
        }
    }

    fn settle(&mut self, number: usize) {
        let Some(served) = &mut self.served[number] else { return };
        while let Some(event) = served.connection.poll() {
            match event {
                Event::Connected => served.is_connected = true,
                Event::Closed => served.is_closed = true,
                Event::Stream(StreamEvent::Opened(id) | StreamEvent::Readable(id)) => served.read(id),
                Event::Stream(StreamEvent::Writable(id)) => served.write(id),
                Event::Stream(_) => {}
            }
        }
        self.server.settle(number, &mut served.connection);
        if served.connection.is_over() {
            self.server.forget(&mut served.connection);
            self.served[number] = None;
        }
    }

    fn answer(&mut self, flight: Flight) {
        if self.clients.iter().all(|client| client.from != flight.client) {
            return self.strangers.push((flight.client, flight.datagram));
        }
        let server = ([10, 0, 0, 2], 443).into();
        let ecn = flight.ecn.and_then(quinn_proto::EcnCodepoint::from_bits);
        let datagram = BytesMut::from(&flight.datagram[..]);
        let mut answer = Vec::new();
        let event = self.client.handle(self.now, server, None, ecn, datagram, &mut answer);
        if let Some(DatagramEvent::ConnectionEvent(handle, event)) = event
            && let Some(client) = self.clients.iter_mut().find(|client| client.handle == handle && client.lost.is_none())
            && client.from == flight.client
        {
            client.quic.handle_event(event);
        }
    }

    fn listen(&mut self, at: usize) {
        let client = &mut self.clients[at];
        while let Some(event) = client.quic.poll_endpoint_events() {
            if let Some(event) = self.client.handle_event(client.handle, event) {
                client.quic.handle_event(event);
            }
        }
        while let Some(event) = client.quic.poll() {
            match event {
                quinn_proto::Event::Connected => client.is_connected = true,
                quinn_proto::Event::ConnectionLost { reason } => client.lost = Some(format!("{reason:?}")),
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Readable { id }) => client.read(id),
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Writable { id }) => client.write(id),
                _ => {}
            }
        }
    }

    /// Nothing may be left of connections that are over.
    pub fn check_empty(&mut self) {
        assert!(self.served.iter().all(Option::is_none));
        assert_eq!(self.server.known(), 0);
    }
}

impl Served {
    fn read(&mut self, id: StreamId) {
        let (head, count) = self.asked.entry(id).or_default();
        loop {
            match self.connection.streams().read(id, 4096) {
                Piece::Bytes(bytes) => {
                    let (first, rest) = bytes.split_at(bytes.len().min(HEAD - head.len()));
                    head.extend_from_slice(first);
                    assert!(self.is_any_body || *rest == BODY[*count..*count + rest.len()]);
                    *count += rest.len();
                    if self.is_any_body {
                        // It may ask for more than there is.
                        head.iter_mut().take(6).for_each(|byte| *byte = 0);
                    }
                }
                Piece::Nothing => return,
                Piece::Reset => {
                    self.asked.remove(&id);
                    return self.connection.streams().reset(id, 0x10c);
                }
                Piece::End => {
                    if self.is_any_body {
                        head.resize(HEAD, 0);
                    }
                    let wanted = u64::from_be_bytes(head[..].try_into().unwrap()) as usize;
                    self.asked.remove(&id);
                    self.left.insert(id, (0, wanted));
                    return self.write(id);
                }
            }
        }
    }

    fn write(&mut self, id: StreamId) {
        let Some((at, end)) = self.left.get_mut(&id) else { return };
        while at < end {
            let taken = self.connection.streams().write(id, &BODY.slice(*at..*end));
            if taken == 0 {
                return;
            }
            *at += taken;
        }
        self.connection.streams().finish(id);
        self.left.remove(&id);
    }
}

impl Client {
    fn write(&mut self, id: quinn_proto::StreamId) {
        let Some([left, sent, ..]) = self.open.get_mut(&id) else { return };
        let mut stream = self.quic.send_stream(id);
        while *left > 0
            && let Ok(taken) = stream.write(&BODY[*sent..*sent + *left])
        {
            (*left, *sent) = (*left - taken, *sent + taken);
        }
        if *left == 0 {
            let _ = stream.finish();
        }
    }

    fn read(&mut self, id: quinn_proto::StreamId) {
        let Some([_, _, wanted, came]) = self.open.get_mut(&id) else { return };
        let mut stream = self.quic.recv_stream(id);
        let Ok(mut chunks) = stream.read(true) else { return };
        let mut is_over = false;
        loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => {
                    assert_eq!(chunk.bytes, BODY[*came..*came + chunk.bytes.len()]);
                    *came += chunk.bytes.len();
                }
                Ok(None) => {
                    assert_eq!(came, wanted);
                    is_over = true;
                    break;
                }
                Err(_) => break,
            }
        }
        let _ = chunks.finalize();
        if is_over {
            self.open.remove(&id);
            self.done += 1;
        }
    }
}
