//! What a connection over HTTP/3 holds in memory on the server's side: `cargo run --release --example http3_memory`.
//! Counted is what was asked for while the server had its turn and has not been given back since, whoever gives it back.
use bytes::BytesMut;
use handshake::{Identity, Key, One, Site};
use http::{
    Fields,
    http3::{Arrival, Endpoint, Handler, Home, Limits, Stream},
};
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, EndpointConfig};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

const CONNECTIONS: usize = 1000;
/// In front of each block, so that a block keeps its alignment.
const MARK: usize = 64;
static IS_SERVER: AtomicBool = AtomicBool::new(false);
static HELD: AtomicUsize = AtomicUsize::new(0);
static BLOCKS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: every block is one of the system's allocator, with `MARK` bytes in front that say whether it is the server's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        assert!(layout.align() <= MARK);
        let is_server = IS_SERVER.load(Relaxed);
        // SAFETY: the size is not zero, and what is written lies in the block.
        unsafe {
            let block = System.alloc(Layout::from_size_align_unchecked(layout.size() + MARK, MARK));
            block.cast::<bool>().write(is_server);
            if is_server {
                HELD.fetch_add(layout.size(), Relaxed);
                BLOCKS.fetch_add(1, Relaxed);
            }
            block.add(MARK)
        }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: `alloc` gave this block and wrote its mark.
        unsafe {
            let block = at.sub(MARK);
            if block.cast::<bool>().read() {
                HELD.fetch_sub(layout.size(), Relaxed);
                BLOCKS.fetch_sub(1, Relaxed);
            }
            System.dealloc(block, Layout::from_size_align_unchecked(layout.size() + MARK, MARK));
        }
    }
}

#[derive(Default)]
struct App(Vec<Stream>);

impl Handler for App {
    type Visitor = ();
    fn visitor(&mut self, _: Arrival) {}
    fn request(&mut self, (): &(), stream: Stream, _: Fields, _: Option<u64>, _: bool) {
        self.0.push(stream);
    }
    fn readable(&mut self, _: Stream) {}
    fn writable(&mut self, _: Stream) {}
    fn reset(&mut self, _: Stream) {}
}

struct Both {
    server: Endpoint<()>,
    app: App,
    client: quinn_proto::Endpoint,
    quic: Vec<(ConnectionHandle, Connection, SocketAddr)>,
    now: Instant,
}

impl Both {
    /// One round trip of one connection.
    fn turn(&mut self, number: usize) {
        self.now += Duration::from_micros(200);
        let (handle, quic, from) = &mut self.quic[number];
        if quic.poll_timeout().is_some_and(|at| at <= self.now) {
            quic.handle_timeout(self.now);
        }
        let mut buffer = Vec::new();
        let mut asked = Vec::new();
        while let Some(transmit) = quic.poll_transmit(self.now, 10, &mut buffer) {
            asked.extend(buffer.chunks(transmit.segment_size.unwrap_or(buffer.len())).map(<[u8]>::to_vec));
            buffer.clear();
        }
        let mut answers = Vec::new();
        IS_SERVER.store(true, Relaxed);
        if self.server.deadline().is_some_and(|at| at <= self.now) {
            self.server.tick(self.now, &mut self.app);
        }
        for datagram in &asked {
            self.server.receive(self.now, *from, None, None, BytesMut::from(&datagram[..]), &mut self.app);
        }
        for stream in self.app.0.drain(..) {
            self.server.respond(stream, 200, [(&b"content-length"[..], &b"1024"[..])].into_iter(), false);
            assert_eq!(self.server.send(stream, &[b'x'; 1024], true), 1024);
        }
        while let Some(transmit) = self.server.transmit(self.now, 10, &mut buffer) {
            let size = transmit.segment.unwrap_or(buffer.len());
            IS_SERVER.store(false, Relaxed);
            answers.extend(buffer.chunks(size).map(<[u8]>::to_vec));
            IS_SERVER.store(true, Relaxed);
            buffer.clear();
        }
        drop(buffer);
        IS_SERVER.store(false, Relaxed);
        for datagram in answers {
            let event = self.client.handle(self.now, ([10, 0, 0, 2], 443).into(), None, None, datagram[..].into(), &mut Vec::new());
            if let Some(DatagramEvent::ConnectionEvent(to, event)) = event
                && to == *handle
            {
                quic.handle_event(event);
            }
        }
        while let Some(event) = quic.poll_endpoint_events() {
            if let Some(event) = self.client.handle_event(*handle, event) {
                quic.handle_event(event);
            }
        }
        while quic.poll().is_some() {}
    }
}

fn say(what: &str, before: (usize, usize)) {
    let each = |now: usize, before| now.saturating_sub(before) / CONNECTIONS;
    println!("{what:44}{:>8} bytes in {:>3} blocks", each(HELD.load(Relaxed), before.0), each(BLOCKS.load(Relaxed), before.1));
}

fn main() {
    let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let key = Key::from_der(&made.signing_key.serialize_der()).unwrap();
    let identity = Identity::new(&[made.cert.der()], key, &[]).unwrap();
    let tls = Arc::new(One(Arc::new(Site::new(vec![Arc::new(identity)], b"h3"))));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let trust = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut trust = trust.with_root_certificates(roots).with_no_client_auth();
    trust.alpn_protocols = vec![b"h3".to_vec()];
    let trust = ClientConfig::new(Arc::new(quinn_proto::crypto::rustls::QuicClientConfig::try_from(trust).unwrap()));

    let server = Endpoint::new(tls, Limits::default(), Home { worker: 7, generation: 0 }, [1; 32]).unwrap();
    let key = Arc::new(aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"client"));
    let client = quinn_proto::Endpoint::new(Arc::new(EndpointConfig::new(key)), None, true, None);
    let mut both = Both { server, app: App::default(), client, quic: Vec::new(), now: Instant::now() };
    // The first one brings what belongs to the endpoint and not to a connection.
    let mut before = (0, 0);
    for number in 0..=CONNECTIONS {
        let (handle, quic) = both.client.connect(both.now, trust.clone(), ([10, 0, 0, 2], 443).into(), "localhost").unwrap();
        both.quic.push((handle, quic, ([10, 0, (number >> 8) as u8 + 1, number as u8], 5000).into()));
        for _ in 0..8 {
            both.turn(number);
        }
        assert!(!both.quic[number].1.is_handshaking());
        if number == 0 {
            before = (HELD.load(Relaxed), BLOCKS.load(Relaxed));
        }
    }
    say("after the handshake", before);
    // The head of GET / without a table: the four names are in the static one, only the host is written out.
    let head = [&b"\x01\x14\x00\x00\xd1\xd7\xc1\x50\x0dwww.host.test"[..]].concat();
    let head = {
        let mut head = head;
        head[1] = (head.len() - 2) as u8;
        head
    };
    for number in 0..=CONNECTIONS {
        let quic = &mut both.quic[number].1;
        let control = quic.streams().open(Dir::Uni).unwrap();
        quic.send_stream(control).write(&[0, 4, 0]).unwrap();
        let id = quic.streams().open(Dir::Bi).unwrap();
        quic.send_stream(id).write(&head).unwrap();
        quic.send_stream(id).finish().unwrap();
        for _ in 0..4 {
            both.turn(number);
        }
        let mut stream = both.quic[number].1.recv_stream(id);
        let (mut chunks, mut size) = (stream.read(true).unwrap(), 0);
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            size += chunk.bytes.len();
        }
        assert!(size > 1024, "no answer");
    }
    say("after one request", before);
    both.now += Duration::from_secs(5);
    for number in 0..=CONNECTIONS {
        for _ in 0..3 {
            both.turn(number);
        }
    }
    say("after five quiet seconds", before);
}
