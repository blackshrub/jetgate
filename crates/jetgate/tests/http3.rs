//! Checks what visitors see who speak HTTP/3. They come over a real socket, and once each to a server with io_uring and without.
mod common;

use common::{authority::*, calls::Calls, origin::*, provider::House, *};
use protocols::http3::qpack;
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, ReadError, StreamId,
    TransportConfig, VarInt, WriteError, crypto::rustls::QuicClientConfig,
};
use rustls::{
    ClientConfig, ClientConnection, StreamOwned,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{cipher_suite, default_provider, kx_group},
    },
    pki_types::ServerName,
};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const DATA: u64 = 0;
const HEADERS: u64 = 1;

struct Client {
    socket: UdpSocket,
    to: SocketAddr,
    host: String,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
    answers: HashMap<StreamId, Answer>,
    /// What has come of each stream and is not a whole frame yet.
    rest: HashMap<StreamId, Vec<u8>>,
    /// It takes what has come, so that more can come.
    reads: bool,
    left: Option<ConnectionError>,
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(false).unwrap();
    socket
}

/// The first number of these bytes, and how long it is.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let length = 1 << (bytes.first()? >> 6);
    let number = bytes.get(..length)?.iter().fold(0, |number, &byte| number << 8 | u64::from(byte));
    Some((number & (u64::MAX >> (66 - 8 * length)), length))
}

fn frame(kind: u8, content: &[u8]) -> Vec<u8> {
    let mut frame = vec![kind];
    frame.extend_from_slice(&(content.len() as u32 | 0x8000_0000).to_be_bytes());
    frame.extend_from_slice(content);
    frame
}

impl Client {
    fn new(server: &Server) -> Self {
        Self::with(server, &client(false, false))
    }

    fn with(server: &Server, tls: &Arc<ClientConfig>) -> Self {
        Self::with_window(server, tls, 1_250_000)
    }

    /// One that has its connection. Each answer may send this much before the client has read some of it.
    fn with_window(server: &Server, tls: &Arc<ClientConfig>, window: u32) -> Self {
        let mut client = Self::coming(server, tls, window);
        client.until(|client| !client.quic.is_handshaking());
        // Its control stream, with settings that say nothing.
        let control = client.quic.streams().open(Dir::Uni).unwrap();
        client.quic.send_stream(control).write(&[0, 4, 0]).unwrap();
        client
    }

    /// One that has not said anything yet.
    fn coming(server: &Server, tls: &Arc<ClientConfig>, window: u32) -> Self {
        let mut tls = ClientConfig::clone(tls);
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = quinn_proto::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut transport = TransportConfig::default();
        transport.stream_receive_window(window.into());
        config.transport_config(Arc::new(transport));
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, quic) = endpoint.connect(Instant::now(), config, server.address, "site.test").unwrap();
        let (answers, rest) = (HashMap::new(), HashMap::new());
        let host = "site.test".to_owned();
        Self { socket: socket(), to: server.address, host, endpoint, handle, quic, answers, rest, reads: true, left: None }
    }

    /// Sends what there is to send.
    fn send(&mut self) {
        let mut buffer = Vec::new();
        while let Some(transmit) = self.quic.poll_transmit(Instant::now(), 1, &mut buffer) {
            self.socket.send_to(&buffer, transmit.destination).unwrap();
            buffer.clear();
        }
    }

    /// Sends what there is to send, and waits a little for the server.
    fn step(&mut self) {
        self.send();
        let due = self.quic.poll_timeout().map_or(Duration::MAX, |at| at.saturating_duration_since(Instant::now()));
        self.socket.set_read_timeout(Some(due.clamp(Duration::from_micros(100), Duration::from_millis(5)))).unwrap();
        let mut datagram = vec![0; 2000];
        match self.socket.recv_from(&mut datagram) {
            // The port may have been that of a client of another server a moment ago.
            Ok((_, from)) if from != self.to => {}
            Ok((length, from)) => {
                let datagram = datagram[..length].into();
                match self.endpoint.handle(Instant::now(), from, None, None, datagram, &mut Vec::new()) {
                    Some(DatagramEvent::ConnectionEvent(_, event)) => self.quic.handle_event(event),
                    other => assert!(other.is_none()),
                }
            }
            Err(e) => assert!(matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{e}"),
        }
        if self.quic.poll_timeout().is_some_and(|at| at <= Instant::now()) {
            self.quic.handle_timeout(Instant::now());
        }
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            if let Event::ConnectionLost { reason } = event {
                self.left = Some(reason);
            }
        }
        while let Some(stream) = self.quic.streams().accept(Dir::Uni) {
            self.rest.insert(stream, Vec::new());
        }
        if self.reads {
            self.read();
        }
    }

    fn read(&mut self) {
        for (&stream, rest) in &mut self.rest {
            let (mut is_over, mut reset) = (false, None);
            {
                let mut from = self.quic.recv_stream(stream);
                let Ok(mut chunks) = from.read(true) else { continue };
                loop {
                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => rest.extend_from_slice(&chunk.bytes),
                        Ok(None) => break is_over = true,
                        Err(ReadError::Reset(code)) => break reset = Some(code.into_inner()),
                        Err(ReadError::Blocked) => break,
                    }
                }
            }
            let Some(answer) = self.answers.get_mut(&stream) else { continue };
            let mut used = 0;
            loop {
                let left = &rest[used..];
                let Some((kind, first)) = varint(left) else { break };
                let Some((length, second)) = varint(&left[first..]) else { break };
                let Some(content) = left[first + second..].get(..length as usize) else { break };
                match kind {
                    HEADERS => answer.begin(qpack::decode(content, 100_000).unwrap().iter()),
                    DATA => answer.body.extend_from_slice(content),
                    _ => {}
                }
                used += first + second + length as usize;
            }
            rest.drain(..used);
            assert!(!is_over || rest.is_empty(), "the answer ends inside a frame");
            (answer.reset, answer.is_over) = (reset, is_over || reset.is_some());
        }
    }

    #[track_caller]
    fn until(&mut self, is_enough: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !is_enough(self) {
            assert!(self.left.is_none(), "the connection ended: {:?}", self.left);
            assert!(start.elapsed() < PATIENCE, "nothing comes any more: {:?}", self.answers);
            self.step();
        }
    }

    /// Waits until the server has ended the connection, because nobody is served any more, and for no other reason.
    #[track_caller]
    fn end(&mut self) {
        let start = Instant::now();
        while self.left.is_none() {
            assert!(start.elapsed() < PATIENCE, "the connection stays");
            self.step();
        }
        // H3_NO_ERROR
        let is_fine = matches!(&self.left, Some(ConnectionError::ApplicationClosed(close)) if close.error_code == VarInt::from_u32(0x100));
        assert!(is_fine, "{:?}", self.left);
    }

    fn start(&mut self, fields: &[(&str, &str)], is_whole: bool) -> StreamId {
        let stream = self.quic.streams().open(Dir::Bi).unwrap();
        let mut block = Vec::new();
        qpack::encode(None, fields.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())), &mut block);
        self.answers.insert(stream, Answer::default());
        self.rest.insert(stream, Vec::new());
        self.write(stream, &frame(HEADERS as u8, &block), is_whole);
        stream
    }

    fn ask(&mut self, method: &str, target: &str, more: &[(&str, &str)], is_whole: bool) -> StreamId {
        let host = self.host.clone();
        let mut fields = vec![(":method", method), (":scheme", "https"), (":authority", &*host), (":path", target)];
        fields.extend_from_slice(more);
        self.start(&fields, is_whole)
    }

    fn get(&mut self, target: &str) -> StreamId {
        self.ask("GET", target, &[], true)
    }

    /// Writes as fast as the server takes it.
    #[track_caller]
    fn write(&mut self, stream: StreamId, mut bytes: &[u8], is_last: bool) {
        let start = Instant::now();
        while !bytes.is_empty() {
            match self.quic.send_stream(stream).write(bytes) {
                Ok(count) => bytes = &bytes[count..],
                Err(WriteError::Blocked) => {
                    // A closed connection also returns Blocked, but it will never take another byte.
                    assert!(!self.quic.is_closed(), "the connection ended with {} bytes left on {stream:?}: {:?}", bytes.len(), self.left);
                    self.step();
                }
                // The server has heard enough.
                Err(WriteError::Stopped(_)) => return,
                Err(e) => panic!("{e}"),
            }
            assert!(start.elapsed() < PATIENCE, "the server takes no more, {} bytes left on {stream:?}", bytes.len());
        }
        if is_last {
            self.quic.send_stream(stream).finish().unwrap();
        }
    }

    #[track_caller]
    fn data(&mut self, stream: StreamId, content: &[u8], is_last: bool) {
        self.write(stream, &frame(DATA as u8, content), is_last);
    }

    /// The whole answer to a request.
    #[track_caller]
    fn answer(&mut self, stream: StreamId) -> &Answer {
        self.until(|client| client.answers[&stream].is_over);
        &self.answers[&stream]
    }

    #[track_caller]
    fn text(&mut self, target: &str) -> String {
        let stream = self.get(target);
        String::from_utf8(self.answer(stream).body.clone()).unwrap()
    }
}

impl Drop for Client {
    /// Says good-bye, as browsers do.
    fn drop(&mut self) {
        self.quic.close(Instant::now(), VarInt::from_u32(0x100), Default::default());
        let mut buffer = Vec::new();
        if self.quic.poll_transmit(Instant::now(), 1, &mut buffer).is_some() {
            let _ = self.socket.send_to(&buffer, self.to);
        }
    }
}

#[test]
fn everything_works_over_http3_too() {
    let application = Application::start();
    let big = "0123456789abcde\n".repeat(200_000);
    let lines = format!("log access.log\n files www\n /app/* app http://{}/", application.address);
    for has_ring in [true, false] {
        let server = two_sites(&lines, "respond 200", &[("www/index.html", "home"), ("www/big.txt", &big)], has_ring);
        let mut client = Client::new(&server);
        let stream = client.get("/");
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("content-type"), &answer.body[..]), ("200", "text/html", &b"home"[..]));
        let tag = answer.field("etag").to_owned();
        let stream = client.ask("GET", "/", &[("if-none-match", &tag)], true);
        assert_eq!(client.answer(stream).status(), "304");
        let stream = client.get("/big.txt");
        assert!(client.answer(stream).body == big.as_bytes());
        let stream = client.ask("GET", "/big.txt", &[("range", "bytes=100000-299999")], true);
        let answer = client.answer(stream);
        assert!(answer.status() == "206" && answer.body == big.as_bytes()[100_000..300_000]);
        let stream = client.ask("HEAD", "/big.txt", &[], true);
        let answer = client.answer(stream);
        assert_eq!((answer.field("content-length"), answer.body.len()), ("3200000", 0));
        for (path, size) in [("bytes", 3_000_000), ("chunks", 200_000)] {
            let stream = client.get(&format!("/app/{path}/{size}"));
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.field("x-application"), answer.field("transfer-encoding")), ("200", "yes", ""));
            assert!(answer.body == body(size), "{path}");
        }
        let sent = body(2_000_000);
        for more in [&[("content-length", "2000000")][..], &[]] {
            let stream = client.ask("POST", "/app/echo", more, false);
            client.data(stream, &sent[..700_000], false);
            client.data(stream, &sent[700_000..], true);
            assert!(client.answer(stream).body == sent);
        }
        // It is told to go on before it sends the body.
        let stream = client.ask("POST", "/app/echo", &[("content-length", "5"), ("expect", "100-continue"), ("trailer", "x-sum")], false);
        client.until(|client| client.answers[&stream].interim == ["100"]);
        client.data(stream, b"hello", true);
        assert_eq!(client.answer(stream).body, b"hello");
        // The application does not hear of it: one that answers without it would take the body for the next request.
        assert!(!application.saw("\r\nexpect:") && !application.saw("\r\ntrailer:"));
        // An application may answer before it has the whole body.
        let stream = client.ask("POST", "/app/early", &[], false);
        client.data(stream, b"only the start", false);
        assert_eq!(client.answer(stream).status(), "413");
        // The application knows how the visitor came.
        assert!(application.saw("X-Forwarded-Proto: https"));
        has(&server.written("access.log", "/app/early"), &["\"GET /big.txt HTTP/3.0\" 200 3200", "\"POST /app/echo HTTP/3.0\" 200 "]);
    }
}

#[test]
fn many_requests_share_a_connection() {
    common::room_for_sockets();
    let application = Application::start();
    for has_ring in [true, false] {
        let server = two_sites(&format!("app http://{}", application.address), "respond 200", &[], has_ring);
        let sizes: Vec<usize> = (0..100).map(|i| i * i * 7).collect();
        let visitors: Vec<_> = (0..20)
            .map(|_| {
                let (mut client, sizes) = (Client::new(&server), sizes.clone());
                thread::spawn(move || {
                    let asked: Vec<_> =
                        sizes.iter().map(|size| client.get(&format!("/{}/{size}", ["bytes", "chunks"][size % 2]))).collect();
                    for (stream, &size) in asked.into_iter().zip(&sizes) {
                        assert!(client.answer(stream).body == body(size), "{size} bytes");
                    }
                })
            })
            .collect();
        visitors.into_iter().for_each(|visitor| visitor.join().unwrap());
    }
}

#[test]
fn an_application_does_not_wait_for_a_visitor_over_http3() {
    let (origin, notes) = large_answers();
    let server = two_sites(&format!("app {}\nbuffer answers 100MB", origin.address), "respond 200", &[], true);
    for path in ["/length", "/chunks"] {
        let mut client = Client::new(&server);
        client.reads = false;
        let large = client.get(path);
        client.until(|_| notes.has(&format!("{path} is done")));
        client.reads = true;
        // In parts, because each has only a while.
        for part in 1..8 {
            client.until(|client| client.answers[&large].is_over || client.answers[&large].body.len() > part * LARGE / 8);
        }
        assert!(client.answer(large).body == body(LARGE), "{path}");
    }
}

/// A client says how much it wants of each answer, and could keep one for ever that it does not want.
#[test]
fn an_answer_that_its_client_does_not_take_ends_over_http3() {
    let files = [("www/large", &*"x".repeat(1 << 20)), ("www/small", "little")];
    for has_ring in [true, false] {
        let server = two_sites("files www\ntimeout send 1s", "respond 200", &files, has_ring);
        let mut client = Client::with_window(&server, &client(false, false), 1000);
        client.reads = false;
        let large = client.get("/large");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(4) {
            client.step();
        }
        client.reads = true;
        assert!(client.answer(large).reset.is_some());
        // Only this answer has ended. The connection goes on.
        assert_eq!(client.text("/small"), "little");
    }
}

/// A visitor whose packets are as small as those from the internet. The kernel keeps little for such a connection, so the server soon
/// has to wait when nobody reads.
fn far_visitor(to: SocketAddr) -> TcpStream {
    let SocketAddr::V4(to) = to else { panic!("{to}") };
    // SAFETY: the calls only read what is given to them, and the new descriptor belongs to nobody else.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(socket >= 0);
        let stream = TcpStream::from_raw_fd(socket);
        let size: libc::c_int = 1400;
        assert_eq!(libc::setsockopt(socket, libc::IPPROTO_TCP, libc::TCP_MAXSEG, (&raw const size).cast(), 4), 0);
        hold_little(&stream, libc::SO_RCVBUF);
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: to.port().to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(*to.ip()).to_be() },
            sin_zero: [0; 8],
        };
        assert_eq!(libc::connect(socket, (&raw const address).cast(), size_of_val(&address) as u32), 0);
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream
    }
}

/// Long answers to visitors who read nothing hold many buffers. Datagrams need some too, and those who send them are not to wait.
#[test]
fn slow_visitors_over_tls_hold_up_nobody_over_http3() {
    common::room_for_sockets();
    const SIZE: usize = 3_000_000;
    let whole = Arc::new(body(SIZE));
    let text = whole.clone();
    let origin = Origin::new(move |_, _, stream| {
        hold_little(stream, libc::SO_SNDBUF);
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").and_then(|()| stream.write_all(&text));
    });
    let check = &|has_ring: bool, more: &str| {
        let server =
            two_sites(&format!("files www\n /app/* app {}{more}", origin.address), "respond 200", &[("www/index.html", "here")], has_ring);
        // Enough that each of the two workers has more of them than there are buffers of any kind.
        let slow: Vec<_> = (0..360)
            .map(|_| {
                let connection = ClientConnection::new(client(false, false), ServerName::try_from("site.test").unwrap()).unwrap();
                let mut stream = StreamOwned::new(connection, far_visitor(server.address));
                stream.write_all(b"GET /app/ HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
                stream
            })
            .collect();
        thread::sleep(Duration::from_secs(1));
        for _ in 0..8 {
            assert_eq!(Client::new(&server).text("/"), "here", "with io_uring: {has_ring}{more}");
        }
        // One who begins to read gets all of it.
        let (status, came) = next_answer(&mut BufReader::new(slow.into_iter().next().unwrap()));
        assert!(status == 200 && came == *whole, "{status} with {} bytes", came.len());
    };
    thread::scope(|scope| {
        for (has_ring, more) in [(true, ""), (false, ""), (true, "\n buffer answers off"), (false, "\n buffer answers off")] {
            scope.spawn(move || check(has_ring, more));
        }
    });
}

/// When the kernel got the datagram that was read last. The first question only makes it take notes.
fn came(socket: &UdpSocket) -> Duration {
    const SIOCGSTAMPNS: libc::c_ulong = 0x8907;
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: the call writes one time there.
    unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGSTAMPNS as _, &raw mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// When many clients begin at once, their handshakes take long. Nobody who has a connection waits for all of them.
#[test]
fn visitors_go_before_the_handshakes_of_others_over_http3() {
    const MANY: usize = 400;
    for has_ring in [true, false] {
        let server = two_sites("respond 200 here", "respond 200", &[], has_ring);
        let (mut visitor, tls) = (Client::new(&server), client(false, false));
        assert_eq!(visitor.text("/"), "here");
        let mut others: Vec<_> = (0..MANY).map(|_| Client::coming(&server, &tls, 100_000)).collect();
        came(&visitor.socket);
        others.iter().for_each(|other| _ = came(&other.socket));
        // They all come before the visitor asks, while the server cannot do anything.
        server.signal(libc::SIGSTOP);
        others.iter_mut().for_each(Client::send);
        let stream = visitor.get("/");
        visitor.send();
        server.signal(libc::SIGCONT);
        assert_eq!(visitor.answer(stream).body, b"here");
        let answered = came(&visitor.socket);
        assert!(!answered.is_zero());
        let mut before = 0;
        for other in &mut others {
            // Drive the QUIC timers until the first datagram arrives, even if the first transmission was lost.
            other.until(|client| !came(&client.socket).is_zero());
            before += usize::from(came(&other.socket) < answered);
        }
        assert!(before < MANY / 2, "{before} of {MANY} were served first, with io_uring: {has_ring}");
    }
}

#[test]
fn a_connection_holds_when_the_address_changes() {
    let big = "0123456789abcde\n".repeat(100_000);
    for has_ring in [true, false] {
        // Enough visitors that both workers have some.
        let server = two_sites("files www\n /who respond 200 \"{client.port}\"", "respond 200", &[("www/big.txt", &big)], has_ring);
        let mut clients: Vec<_> = (0..8).map(|_| Client::new(&server)).collect();
        for client in &mut clients {
            assert_eq!(client.text("/who"), client.socket.local_addr().unwrap().port().to_string());
            let stream = client.get("/big.txt");
            client.until(|client| client.answers[&stream].body.len() > 100_000);
            // From the wireless network at home to the one of the phone.
            client.socket = socket();
            assert!(client.answer(stream).body == big.as_bytes());
            assert_eq!(client.text("/who"), client.socket.local_addr().unwrap().port().to_string());
        }
    }
}

#[test]
fn the_key_exchange_is_safe_from_quantum_computers() {
    let said = "respond 200 \"{tls} {tls.group} {tls.quantum} {tls.cipher} {tls.name} {tls.resumed} {scheme} {protocol}\"";
    let server = two_sites(said, "respond 200", &[], true);
    let safe = client_with(&[kx_group::X25519MLKEM768], false, false);
    assert_eq!(Client::with(&server, &safe).text("/"), "TLSv1.3 X25519MLKEM768 yes TLS_AES_128_GCM_SHA256 site.test . https HTTP/3.0");
    // The visitor goes on where it stopped, without another full handshake.
    let mut again = Client::with(&server, &safe);
    assert_eq!(again.text("/"), "TLSv1.3 X25519MLKEM768 yes TLS_AES_128_GCM_SHA256 site.test r https HTTP/3.0");
    let old = client_with(&[kx_group::X25519], false, false);
    has(&Client::with(&server, &old).text("/"), &["TLSv1.3 X25519 no "]);
    // A phone without hardware for AES gets the cipher that it is quick with.
    let suites = [cipher_suite::TLS13_CHACHA20_POLY1305_SHA256, cipher_suite::TLS13_AES_128_GCM_SHA256];
    let phone = client_from(CryptoProvider { cipher_suites: suites.to_vec(), ..default_provider() }, false, false);
    has(&Client::with(&server, &phone).text("/"), &["TLSv1.3 X25519MLKEM768 yes TLS_CHACHA20_POLY1305_SHA256 "]);
}

/// Whoever has seen the id of a connection can ask for it at another door, and hears that it is not there. This may not be what ends it.
#[test]
fn a_door_does_not_say_how_to_end_a_connection_of_another() {
    for has_ring in [true, false] {
        let config =
            "site.test {\nlisten 127.0.0.1:0 tls\nlisten 127.0.0.2:0 tls\nrules off\ncertificate a.pem a.key\nrespond 200 fine\n}\n";
        let server = Server::begin(config, &certificates(), has_ring);
        let start = Instant::now();
        let other: SocketAddr = loop {
            let log = server.log.lock().unwrap().clone();
            if let Some((_, address)) = log.split_once("listening on 127.0.0.2") {
                break format!("127.0.0.2{}", address.split(',').next().unwrap()).parse().unwrap();
            }
            assert!(start.elapsed() < PATIENCE, "{log}");
            thread::sleep(Duration::from_millis(5));
        };
        let mut client = Client::new(&server);
        assert_eq!(client.text("/"), "fine");
        let mut datagram = Vec::new();
        client.quic.ping();
        assert!(client.quic.poll_transmit(Instant::now(), 1, &mut datagram).is_some());
        // The first byte and the id are the same, and the rest is nothing that anybody could read.
        datagram.truncate(13);
        datagram.resize(200, 7);
        let (stranger, mut answer) = (socket(), vec![0; 2000]);
        stranger.set_read_timeout(Some(PATIENCE)).unwrap();
        stranger.send_to(&datagram, other).unwrap();
        let (length, from) = stranger.recv_from(&mut answer).unwrap();
        assert!(from == other && length < 200, "{length} bytes from {from}");
        let answer = answer[..length].into();
        if let Some(DatagramEvent::ConnectionEvent(_, event)) =
            client.endpoint.handle(Instant::now(), server.address, None, None, answer, &mut Vec::new())
        {
            client.quic.handle_event(event);
        }
        assert!(!client.quic.is_closed(), "the answer has ended the connection: {:?}", client.quic.poll());
        assert_eq!(client.text("/"), "fine");
    }
}

#[test]
fn rules_and_limits_hold() {
    let application = Application::start();
    let lines = format!("log access.log\n rules rules.conf\n app http://{}", application.address);
    let files = [("rules.conf", RULES)];
    let config = |listen: &str| format!("site.test {{\n listen {listen} tls\n certificate a.pem a.key\n {lines}\n}}\n");
    for has_ring in [true, false] {
        let own: Vec<_> = certificates().into_iter().chain(files).collect();
        let server = Server::begin(&config("127.0.0.1:0"), &own, has_ring);
        let mut client = Client::new(&server);
        let mut status = |target: &str| {
            let stream = client.get(target);
            let answer = client.answer(stream);
            (answer.status().to_owned(), answer.field("location").to_owned(), answer.reset)
        };
        assert_eq!(status("/?q=attack").0, "403");
        assert_eq!(status("/old"), ("302".to_owned(), "https://example.org/new".to_owned(), None));
        // Only this request ends, not the connection.
        assert_eq!(status("/drop"), (String::new(), String::new(), Some(0x102)));
        assert_eq!(status("/status/500").0, "503");
        assert_eq!(status("/bytes/1").0, "200");
        client.host = "nobody.test".to_owned();
        let stream = client.get("/");
        assert_eq!(client.answer(stream).status(), "421");
        client.host = "site.test".to_owned();
        let stream = client.ask("GET", "/", &[("x-long", &"x".repeat(50_000)[..])], true);
        assert_eq!(client.answer(stream).status(), "431");
        let form = [("content-type", "application/x-www-form-urlencoded")];
        let stream = client.ask("POST", "/echo", &form, false);
        client.data(stream, b"q=attack", true);
        assert_eq!(client.answer(stream).status(), "403");
        // Somebody who does not want the answer any more, and somebody who leaves.
        let held = client.get("/held/one");
        let other = client.get("/slow/100");
        client.until(|_| application.saw("/held/one"));
        let _ = client.quic.recv_stream(held).stop(VarInt::from_u32(0x10c));
        client.quic.send_stream(held).reset(VarInt::from_u32(0x10c)).unwrap_or_default();
        assert_eq!(client.answer(other).body, b"slow");
        client.get("/held/two");
        client.until(|_| application.saw("/held/two"));
        drop(client);
        for path in ["/held/one", "/held/two"] {
            has(&server.written("access.log", path), &[&format!("\"GET {path} HTTP/3.0\" 499 ")]);
        }
        application.seen.lock().unwrap().clear();
    }
}

/// Some clients do so after a few packets, and do not wait until they have heard from the server.
#[test]
fn a_client_may_change_its_keys_at_once() {
    for (has_ring, has_sent) in [(true, false), (true, true), (false, false), (false, true)] {
        let site = "site.test {\nlisten 127.0.0.1:0 tls\ncertificate a.pem a.key\nrespond 200 here\n}\n";
        let server = Server::begin(&format!("workers 1\n{site}"), &certificates(), has_ring);
        let mut client = Client::new(&server);
        if has_sent {
            client.send();
        }
        client.quic.force_key_update();
        for _ in 0..2 {
            assert_eq!(client.text("/"), "here", "{has_ring} {has_sent}");
        }
    }
}

/// An application that answers before it reads the body, as many do, and keeps the connection. Returns the first line of whatever it takes for a
/// request.
fn hasty() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (address, all) = (listener.local_addr().unwrap(), Arc::<Mutex<Vec<String>>>::default());
    let lines = all.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, lines) = (stream.unwrap(), lines.clone());
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if !matches!(reader.read_line(&mut head), Ok(1..)) {
                            return;
                        }
                    }
                    lines.lock().unwrap().push(head.lines().next().unwrap().to_owned());
                    reply(&mut stream, 200, "", b"in time");
                    if content(&head, &mut reader).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, all)
}

/// The application would take the start of the next request for the rest of a body, and the rest of that request for one that nobody has checked.
#[test]
fn a_body_that_is_too_short_puts_no_request_out_of_step() {
    let mut trailers = Vec::new();
    qpack::encode(None, [(&b"x-end"[..], &b"1"[..])].into_iter(), &mut trailers);
    let trailers = frame(HEADERS as u8, &trailers);
    let form = ("content-type", "application/x-www-form-urlencoded");
    for (rules, kind, has_ring) in
        [("rules off", ("x-kind", "none"), true), ("rules off", form, false), ("", form, true), ("", form, false)]
    {
        for size in [7, 400_000] {
            let (address, seen) = hasty();
            let site = format!("listen 127.0.0.1:0 tls\ncertificate a.pem a.key\n{rules}\napp http://{address}");
            let server = Server::begin(&format!("workers 1\nsite.test {{\n{site}\n}}\n"), &certificates(), has_ring);
            let sent = [&b"a="[..], &vec![b'b'; size - 2]].concat();
            let length = (size + 4).to_string();
            let mut client = Client::new(&server);
            let stream = client.ask("POST", "/first", &[("content-length", &length), kind], false);
            client.data(stream, &sent, false);
            client.write(stream, &trailers, true);
            // H3_MESSAGE_ERROR
            assert_eq!(client.answer(stream).reset, Some(0x10e), "{size}");
            // Whoever comes next has a connection to the application that is in order.
            for path in ["/second", "/third"] {
                assert_eq!(Client::new(&server).text(path), "in time");
            }
            let mut seen = seen.lock().unwrap().clone();
            // The server of another test may still look for its application, which had this port before.
            seen.retain(|line| line != "GET / HTTP/1.1");
            if size > 7 {
                // It may have heard of a large one before the end was known.
                seen.retain(|line| line != "POST /first HTTP/1.1");
            }
            assert_eq!(seen, ["GET /second HTTP/1.1", "GET /third HTTP/1.1"], "{size}");
            // With as many bytes as it says, or without a word about them, the same request is fine.
            let length = size.to_string();
            for more in [&[("content-length", &*length), kind][..], &[kind]] {
                let stream = client.ask("POST", "/fine", more, false);
                client.data(stream, &sent, false);
                client.write(stream, &trailers, true);
                assert_eq!(client.answer(stream).body, b"in time");
            }
        }
    }
}

#[test]
fn websockets_open_over_http3() {
    let application = Application::start();
    for has_ring in [true, false] {
        let server = two_sites(&format!("app http://{}", application.address), "respond 200", &[], has_ring);
        let mut client = Client::new(&server);
        let fields = [
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "site.test"),
            (":path", "/upgrade"),
            ("sec-websocket-version", "13"),
        ];
        let stream = client.start(&fields, false);
        client.until(|client| client.answers[&stream].body == b"HI");
        assert_eq!(client.answers[&stream].status(), "200");
        client.data(stream, b" there", false);
        client.until(|client| client.answers[&stream].body == b"HI THERE");
        // Another request goes on beside it.
        let other = client.get("/bytes/20");
        assert!(client.answer(other).body == body(20));
        client.data(stream, b", bye", true);
        assert_eq!(client.answer(stream).body, b"HI THERE, BYE");
        assert!(application.saw("GET /upgrade HTTP/1.1\r\n") && application.saw("\r\nupgrade: websocket\r\n"));
    }
}

/// The application would take the start of the next request, which is somebody else's, for the body.
#[test]
fn a_websocket_over_http3_has_no_body() {
    let application = Application::start();
    let server = two_sites(&format!("app http://{}", application.address), "respond 200", &[], true);
    let mut client = Client::new(&server);
    let fields = [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":authority", "site.test")];
    for length in ["0", "28"] {
        let stream = client.start(&[&fields[..], &[(":path", "/upgrade"), ("content-length", length)]].concat(), false);
        // H3_MESSAGE_ERROR
        assert_eq!(client.answer(stream).reset, Some(0x10e), "{length}");
    }
    let other = client.get("/bytes/20");
    assert!(client.answer(other).body == body(20));
    assert!(!application.saw("/upgrade"));
}

#[test]
fn messages_over_http3_pass_the_firewall_first() {
    let (origin, notes) = common::origin::talker();
    let server = two_sites(
        &format!("rules websocket on\nrules own.conf\napp http://{}", origin.address),
        "respond 200",
        &[("own.conf", RULES)],
        true,
    );
    let mut client = Client::new(&server);
    let mut fields = vec![(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":authority", "site.test")];
    fields.extend([(":path", "/chat"), ("sec-websocket-version", "13")]);
    let stream = client.start(&fields, false);
    client.data(stream, &common::origin::frame(0x81, b"hello"), false);
    client.until(|client| client.answers[&stream].body == b"\x81\x02HI\x81\x05hello");
    client.data(stream, &common::origin::frame(0x81, b"{\"text\":\"an attack\"}"), false);
    let answer = client.answer(stream);
    assert!(answer.body.ends_with(b"\x81\x05hello\x88\x11\x03\xf0message refused"), "{}", answer.body.escape_ascii());
    notes.wait("/chat 88 1008 message refused");
    notes.wait("/chat is over");
}

#[test]
fn a_tunnel_over_http3_ends_soon_when_only_one_side_is_done() {
    for has_ring in [true, false] {
        let (origin, notes) = common::origin::switcher();
        let lines = common::origin::half_closed(&origin);
        let server = two_sites(&lines, "respond 200", &[], has_ring);
        let mut client = Client::new(&server);
        let open = |client: &mut Client, path| {
            let fields = [
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "site.test"),
                (":path", path),
                ("sec-websocket-version", "13"),
            ];
            client.start(&fields, false)
        };
        // Once the application is done, nothing more can come in this stream, and nobody has to wait.
        let stream = open(&mut client, "/ends");
        assert_eq!(client.answer(stream).body, b"HI");
        notes.wait("/ends");
        // The visitor is done, and the application does not react.
        let start = std::time::Instant::now();
        let stream = open(&mut client, "/stays");
        client.until(|client| client.answers[&stream].body == b"HI");
        client.data(stream, b"", true);
        assert!(client.answer(stream).reset.is_some());
        let time = start.elapsed().as_millis();
        assert!((500..5000).contains(&time), "{time} ms");
        // As long as the other side speaks, it may finish.
        let stream = open(&mut client, "/counts");
        client.data(stream, b"", true);
        let answer = client.answer(stream);
        assert_eq!((&answer.body[..], answer.reset), (&b"HI0123456789"[..], None));
    }
}

/// What a site says about HTTP/3 to a visitor who comes over TCP, once for each request on one connection.
fn told(server: &Server, name: &str, hosts: &[&str]) -> Vec<Option<String>> {
    let tls = ClientConnection::new(client(false, false), ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut stream: BufReader<StreamOwned<_, TcpStream>> = BufReader::new(StreamOwned::new(tls, server.connect()));
    let mut ask = |host: &&str| {
        write!(stream.get_mut(), "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        let (head, _) = next_head(&mut stream);
        head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("alt-svc: ").map(str::to_owned))
    };
    hosts.iter().map(&mut ask).collect()
}

#[test]
fn browsers_hear_that_there_is_http3() {
    let server = two_sites("respond 200 a", "respond 200 b", &[], true);
    // Once for each connection, with the port that the visitor knows.
    let offer = |port: &str| Some(format!("h3=\":{port}\"; ma=86400"));
    assert_eq!(told(&server, "site.test", &["site.test:8443", "site.test:8443"]), [offer("8443"), None]);
    assert_eq!(told(&server, "site.test", &["site.test", "other.test", "other.test"]), [offer("443"), offer("443"), None]);
    // Also those who are there with HTTP/3, or they forget it after a day.
    let mut client = Client::new(&server);
    for said in ["h3=\":443\"; ma=86400", ""] {
        let stream = client.get("/");
        assert_eq!(client.answer(stream).field("alt-svc"), said);
    }
    // A site that wants none is not there for those who come with HTTP/3, also not over the connection of another site.
    for lines in ["http3 off\n respond 200 b", "tls 1.2\n respond 200 b", "client-certificates root.pem optional\n respond 200 b"] {
        let server = two_sites("respond 200 a", lines, &[], true);
        assert_eq!(told(&server, "site.test", &["site.test"]), [offer("443")]);
        if lines.starts_with("http3") {
            assert_eq!(told(&server, "other.test", &["other.test"]), [None]);
        }
        let mut client = Client::new(&server);
        client.host = "other.test".to_owned();
        let stream = client.get("/");
        assert_eq!(client.answer(stream).status(), "421", "{lines}");
    }
    // The administrator knows better.
    let server = two_sites("header Alt-Svc \"clear\"\n respond 200 a", "respond 200 b", &[], true);
    assert_eq!(told(&server, "site.test", &["site.test"]), [Some("clear".to_owned())]);
    // An application knows its own ports, and not those of this server.
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "Alt-Svc: h3=\":9443\"\r\n", b"a"));
    let site = |more: &str| format!("{more}\n app {}", origin.address);
    let server = two_sites(&site(""), &site("http3 off"), &[], true);
    assert_eq!(told(&server, "site.test", &["site.test", "site.test"]), [offer("443"), None]);
    assert_eq!(told(&server, "other.test", &["other.test"]), [Some("h3=\":9443\"".to_owned())]);
    let server = two_sites(&site("hide Alt-Svc"), &site("header -Alt-Svc"), &[], true);
    assert_eq!(told(&server, "site.test", &["site.test"]), [offer("443")]);
    assert_eq!(told(&server, "other.test", &["other.test"]), [None]);
}

#[test]
fn without_the_port_there_is_no_http3() {
    // Nobody else uses this address, so that the port is free for TCP and stays so.
    let taken = UdpSocket::bind("127.0.0.5:0").unwrap();
    let address = taken.local_addr().unwrap();
    let config = format!("site.test {{\n listen {address} tls\n rules off\n certificate a.pem a.key\n respond 200\n}}\n");
    let server = Server::with(&config, &certificates());
    let port = address.port();
    let said = server.log.lock().unwrap().clone();
    let line = format!(
        "{address} goes without HTTP/3, and visitors get HTTP/2 there. Another program has UDP port {port}. See which one with: ss -lunp 'sport = :{port}'\n"
    );
    has(&said, &[&line, &format!("listening on {address}\n")]);
    assert_eq!(told(&server, "site.test", &["site.test"]), [None]);
}

#[test]
fn a_connection_outlives_a_change_and_ends_with_its_answers() {
    let application = Application::start();
    let app = application.address;
    let site = |more: &str, word: &str| {
        format!(
            "site.test {{\nlisten 127.0.0.1:0 tls\nrules off\ncertificate a.pem a.key\n{more}\nrespond 200 {word}\n/slow/* {{\napp {app}\n}}\n/held/* {{\napp {app}\n}}\n}}\n"
        )
    };
    for has_ring in [true, false] {
        let mut server = Server::begin(&site("", "one"), &certificates(), has_ring);
        // Several, so that each worker has some.
        let mut clients: Vec<_> = (0..6).map(|_| Client::new(&server)).collect();
        let slow: Vec<_> = clients.iter_mut().map(|client| client.get("/slow/300")).collect();
        clients.iter_mut().for_each(|client| assert_eq!(client.text("/"), "one"));
        assert!(server.change(&site("", "two")).0);
        for (client, slow) in clients.iter_mut().zip(slow) {
            assert_eq!(client.text("/"), "two");
            assert_eq!(client.answer(slow).body, b"slow");
        }
        assert_eq!(Client::new(&server).text("/"), "two");

        // Without HTTP/3 everybody leaves, after the answers.
        let slow: Vec<_> = clients.iter_mut().map(|client| client.get("/slow/200")).collect();
        clients.iter_mut().for_each(|client| assert_eq!(client.text("/"), "two"));
        assert!(server.change(&site("http3 off", "three")).0);
        for (client, slow) in clients.iter_mut().zip(slow) {
            assert_eq!(client.answer(slow).body, b"slow");
            client.end();
        }
        assert_eq!(told(&server, "site.test", &["site.test"]), [None]);

        // It comes back at the same port.
        let (is_done, said) = server.change(&site("", "four"));
        assert!(is_done, "{said}");
        // Another program may have taken the free port for a moment.
        let mut left = 200;
        while told(&server, "site.test", &["site.test"])[0].is_none() {
            assert!(left > 0, "the port does not come back");
            left -= 1;
            std::thread::sleep(Duration::from_millis(50));
            assert!(server.change(&site("", "four")).0);
        }
        let (mut client, mut idle) = (Client::new(&server), Client::new(&server));
        assert_eq!((client.text("/"), idle.text("/")), ("four".to_owned(), "four".to_owned()));

        // At the end of the server, whoever has asked for something gets it.
        let held = client.get(&format!("/held/end-{has_ring}"));
        let other = client.get(&format!("/held/also-{has_ring}"));
        client.until(|_| application.saw(&format!("GET /held/end-{has_ring} ")) && application.saw(&format!("GET /held/also-{has_ring} ")));
        server.signal(libc::SIGQUIT);
        idle.end();
        application.let_go(&format!("/held/also-{has_ring}"));
        assert_eq!(client.answer(other).body, b"held");
        assert!(!client.answers[&held].is_over);
        application.let_go(&format!("/held/end-{has_ring}"));
        assert_eq!(client.answer(held).body, b"held");
        client.end();
        assert_eq!(server.ended().0, Some(0));
    }
}

#[test]
fn uploads_go_on_while_other_servers_take_over() {
    let application = Application::start();
    let app = application.address;
    let site = |word: &str| {
        format!(
            "site.test {{\nlisten 127.0.0.1:0 tls\nrules off\ncertificate a.pem a.key\nrespond 200 {word}\n/echo/* {{\napp {app}\n}}\n}}\n"
        )
    };
    for has_ring in [true, false] {
        let mut server = Server::begin(&site("one"), &certificates(), has_ring);
        let first = server.number;
        // Several, so that each worker has some, for each of the three servers.
        let begin = |server: &Server| -> Vec<_> {
            let come = |_| {
                let mut client = Client::new(server);
                let stream = client.ask("POST", "/echo/all", &[], false);
                client.write(stream, &frame(DATA as u8, &body(5000)), false);
                client.step();
                (client, stream)
            };
            (0..6).map(come).collect()
        };
        let mut clients = begin(&server);
        for word in ["two", "three"] {
            server.write(&site(word));
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
            assert_eq!(Client::new(&server).text("/"), word);
            clients.extend(begin(&server));
        }
        // Everything comes in at the last server now, and has to find the one that it is for.
        for (client, stream) in &mut clients {
            client.write(*stream, &frame(DATA as u8, &body(90_000)), false);
        }
        for (client, stream) in &mut clients {
            client.write(*stream, &[], true);
            let answer = client.answer(*stream);
            assert_eq!((answer.status(), answer.body.len()), ("200", 95_000));
            assert!(answer.body[..5000] == body(5000) && answer.body[5000..] == body(90_000));
        }
        for (client, _) in &mut clients[..12] {
            client.end();
        }
        assert_eq!(clients[17].0.text("/"), "three");
        drop(clients);
        assert!(server.say("status").0);

        // The last one falls over at once: whoever comes then gets the one before, which has let everybody go already.
        let before = server.number;
        server.write(&site("four"));
        assert!(server.restart().0);
        let mut lost = Client::new(&server);
        assert_eq!(lost.text("/"), "four");
        server.signal(libc::SIGKILL);
        server.number = before;
        assert!(server.logged("The new server has fallen over, and the one before goes on."));
        assert_eq!(Client::new(&server).text("/"), "three");
        // Whoever was at the one that is gone hears that at once, and does not wait for a time limit.
        let start = Instant::now();
        let stream = lost.get("/");
        while lost.left.is_none() {
            lost.step();
            assert!(start.elapsed() < Duration::from_secs(20), "{:?}", lost.answers[&stream]);
        }
        assert!(matches!(lost.left, Some(ConnectionError::Reset)), "{:?}", lost.left);
        let _ = first;
    }
}

#[test]
fn another_number_of_workers_harms_nobody() {
    let application = Application::start();
    let site = |more: &str| {
        let app = application.address;
        format!(
            "site.test {{\nlisten 127.0.0.1:0 tls\n{more}\nrules off\ncertificate a.pem a.key\nrespond 200 fine\n/echo/* {{\napp {app}\n}}\n}}\n"
        )
    };
    let mut server = Server::with(&site(""), &certificates());
    let site = site(&format!("listen unix:{}", server.folder.join("door.sock").display()));
    assert!(server.change(&site).0);
    let open = |port: u16, kind: &str| {
        // While others open and close sockets, the kernel leaves lines out of this list or has them twice. The tenth word is the socket.
        let lists: Vec<_> = (0..3).map(|_| std::fs::read_to_string(format!("/proc/net/{kind}")).unwrap()).collect();
        // Only sockets that wait for others have no port on the other side.
        let own = lists.iter().flat_map(|all| all.lines()).filter(|line| line.contains(&format!(" 0100007F:{port:04X} 00000000:0000 ")));
        own.filter_map(|line| line.split_ascii_whitespace().nth(9)).collect::<std::collections::HashSet<_>>().len()
    };
    let port = server.address.port();
    assert_eq!((open(port, "tcp"), open(port, "udp")), (2, 2));
    let mut waiting: Vec<_> = (0..6)
        .map(|_| {
            let mut client = Client::new(&server);
            let stream = client.ask("POST", "/echo/all", &[], false);
            client.write(stream, &frame(DATA as u8, b"first "), false);
            client.step();
            (client, stream)
        })
        .collect();
    let mut most = 2;
    for workers in [5, 1, 7] {
        std::fs::write(server.folder.join("jetgate.conf"), format!("workers {workers}\n{site}")).unwrap();
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        has(&server.say("status").1, &[&format!("Workers        {workers}, ")]);
        most = most.max(workers);
        assert_eq!((open(port, "tcp"), open(port, "udp")), (most, most));
        // With so many, each of the workers has some.
        let mut clients: Vec<_> = (0..40).map(|_| Client::new(&server)).collect();
        clients.iter_mut().for_each(|client| assert_eq!(client.text("/"), "fine"));
        for _ in 0..20 {
            let mut local = std::os::unix::net::UnixStream::connect(server.folder.join("door.sock")).unwrap();
            local.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n").unwrap();
            let mut said = String::new();
            std::io::Read::read_to_string(&mut local, &mut said).unwrap();
            has(&said, &["HTTP/1.1 200", "fine"]);
        }
        assert!(told(&server, "site.test", &["site.test"])[0].is_some());
        // A client gives up a connection on which nobody has said anything for half a minute.
        for (client, stream) in &mut waiting {
            client.write(*stream, &frame(DATA as u8, b"more "), false);
            client.step();
        }
    }
    for (client, stream) in &mut waiting {
        client.write(*stream, &frame(DATA as u8, b"last"), true);
        assert_eq!(client.answer(*stream).body, b"first more more more last");
    }
}

#[test]
fn pages_from_the_cache_come_over_http3_too() {
    let application = Application::start();
    let lines = format!("cache 1m\nheader X-Cache {{cache}}\napp http://{}", application.address);
    let server = two_sites(&lines, "respond 200", &[], true);
    let mut client = Client::new(&server);
    let sizes = [("/bytes/0", 0), ("/bytes/500", 500), ("/bytes/900000", 900_000), ("/chunks/300000", 300_000)];
    for (path, size) in sizes {
        for wanted in ["MISS", "HIT"] {
            let stream = client.get(path);
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.field("x-cache"), answer.body.len()), ("200", wanted, size), "{path}");
            assert!(answer.body == body(size) && answer.is_over && answer.reset.is_none());
        }
        let stream = client.ask("HEAD", path, &[], true);
        let answer = client.answer(stream);
        assert_eq!((answer.status(), answer.field("content-length"), answer.body.len()), ("200", &*size.to_string(), 0));
        if size > 0 {
            let stream = client.ask("GET", path, &[("range", "bytes=100-299")], true);
            let answer = client.answer(stream);
            assert_eq!((answer.status(), answer.field("content-length")), ("206", "200"));
            assert!(answer.body == body(size)[100..300]);
        }
    }
    // Something else on this machine may ask it too.
    let count = |path: &str| application.seen.lock().unwrap().iter().filter(|head| head.contains(&format!(" {path} "))).count();
    sizes.iter().for_each(|(path, _)| assert_eq!(count(path), 1, "{path}"));
}

#[test]
fn a_browser_hears_early_what_a_page_needs_over_http3_too() {
    let page = "<link rel=stylesheet href=/a.css><body>hello";
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "Content-Type: text/html\r\n", page.as_bytes()));
    let server = two_sites(&format!("app {}", origin.address), "respond 200", &[], true);
    let mut client = Client::new(&server);
    for told in [&[][..], &[], &["103 </a.css>; rel=preload; as=style"]] {
        let stream = client.ask("GET", "/", &[("sec-fetch-dest", "document")], true);
        let answer = client.answer(stream);
        assert_eq!((answer.status(), &answer.body[..]), ("200", page.as_bytes()));
        assert_eq!(answer.interim, *told);
    }
}

#[test]
fn others_are_asked_and_get_copies_over_http3_too() {
    let gate = Origin::new(|head, _, stream| {
        if head.contains("x-key: yes") {
            return reply(stream, 200, "Remote-User: alice\r\nSet-Cookie: fresh=1\r\n", b"");
        }
        reply(stream, 401, "Content-Type: text/html\r\nSet-Cookie: seen=1\r\n", b"<h1>Who are you?</h1>");
    });
    let (house, second) = [0; 2].map(|_| Origin::new(|head, _, stream| reply(stream, 200, "", target(head).as_bytes()))).into();
    let lines = format!("copy {}\nask {}/verify {{ pass Remote-User }}\napp {}", second.address, gate.address, house.address);
    let server = two_sites(&lines, "respond 200", &[], true);
    let mut client = Client::new(&server);
    let sent = String::from_utf8_lossy(&body(200_000)).into_owned();
    let stream = client.ask("POST", "/a", &[("x-key", "yes"), ("content-type", "text/plain")], false);
    client.data(stream, sent.as_bytes(), true);
    let answer = client.answer(stream);
    assert_eq!((answer.status(), answer.field("set-cookie"), &answer.body[..]), ("200", "fresh=1", &b"/a"[..]));
    let start = Instant::now();
    while second.count("/a") < 1 {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(2));
    }
    for head in house.asked("/a").iter().chain(&second.asked("/a")) {
        assert!(head.contains("\r\nRemote-User: alice\r\n") && head.ends_with(&sent), "{}", &head[..500]);
    }
    let stream = client.get("/b");
    let answer = client.answer(stream);
    assert_eq!((answer.status(), answer.field("set-cookie"), &answer.body[..]), ("401", "seen=1", &b"<h1>Who are you?</h1>"[..]));
    assert_eq!((house.count("/b"), second.count("/b")), (0, 0));
}

#[test]
fn answers_get_smaller_over_http3_too() {
    let application = Application::start();
    let (small, large) = (forms::page(5000), forms::page(1 << 20));
    let address = application.address;
    let lines = format!("/kept/* {{\ncache 1m\napp http://{address}/\n}}\n/app/* {{\napp http://{address}/\n}}\nfiles www");
    let files = [("www/index.html", &*small), ("www/large.css", &*large)];
    let server = two_sites(&format!("compress types text/x-own\n{lines}"), "respond 200", &files, true);
    let mut client = Client::new(&server);
    check_forms(&small, &large, |method, path, fields| {
        let stream = client.ask(method, path, fields, true);
        client.answer(stream).clone()
    });
}

#[test]
fn a_large_file_comes_in_parts_over_http3_too() {
    let (origin, lines) = film();
    let server = two_sites(&lines, "respond 200", &[], true);
    let mut client = Client::new(&server);
    check_film(&origin, &mut |more| {
        let stream = client.ask("GET", "/film", more, true);
        client.answer(stream).clone()
    });
}

#[test]
fn names_that_programs_mix_up_stay_here_over_http3_too() {
    let application = Application::start();
    for (lines, passes, has_ring) in
        [("", false, true), ("", false, false), ("app-underscore on", true, true), ("app-underscore on", true, false)]
    {
        let server = two_sites(&format!("app http://{}\n{lines}", application.address), "respond 200", &[], has_ring);
        let mut client = Client::new(&server);
        // The second time the names come out of the table.
        for _ in 0..2 {
            let forged = [("x_forwarded_for", "10.9.9.9"), ("x.forwarded.for", "10.9.9.9"), ("api_key", "k1")];
            let stream = client.ask("GET", "/head", &forged, true);
            let seen = String::from_utf8(client.answer(stream).body.clone()).unwrap().to_lowercase();
            assert!(seen.contains("x-forwarded-for: 127.0.0.1\r\n") && !seen.contains("10.9.9.9"), "{seen}");
            assert_eq!(seen.contains("api_key: k1\r\n"), passes, "{seen}");
        }
    }
}

#[test]
fn only_what_is_new_gets_compressed_over_http3_too() {
    let origin = visitors::application();
    let server = two_sites(&format!("app {}", origin.address), "respond 200", &[], true);
    let mut client = Client::new(&server);
    visitors::check_learning(&mut |target, address, wanted| {
        let stream = client.ask("GET", target, &[("accept-encoding", wanted), ("x-forwarded-for", address)], true);
        let answer = client.answer(stream);
        (answer.field("content-encoding").to_owned(), answer.body.clone())
    });
}

#[test]
fn the_short_form_counts_http3_connections_even_when_the_reader_is_uploading() {
    let app = Application::start();
    let lines = format!("respond 204\n/echo app http://{}\n/short {{\nmetrics short\n}}", app.address);
    for has_ring in [true, false] {
        let server = two_sites(&lines, "respond 200", &[], has_ring);
        let mut idle = Client::new(&server);
        let done = idle.get("/");
        assert_eq!(idle.answer(done).status(), "204");
        let mut client = Client::new(&server);
        let upload = client.ask("POST", "/echo", &[("content-length", "5"), ("expect", "100-continue")], false);
        client.until(|c| c.answers[&upload].interim == ["100"]);
        let short = client.get("/short");
        let page = std::str::from_utf8(&client.answer(short).body).unwrap();
        has(page, &["Active connections: 2 ", " 2 2 3 ", "Reading: 0 Writing: 1 Waiting: 1 "]);
        client.data(upload, b"hello", true);
        assert_eq!(client.answer(upload).body, b"hello");
    }
}

#[test]
fn requests_are_counted_over_http3_too() {
    for has_ring in [true, false] {
        let server = two_sites("respond 204\n/numbers {\nmetrics\n}", "respond 200", &[], has_ring);
        let mut client = Client::new(&server);
        let page = check_counts("HTTP/3", &mut |path| {
            let stream = client.get(path);
            client.answer(stream).clone()
        });
        has(&page, &["\njetgate_connections 1\n", "\njetgate_tls_handshakes_total{version=\"TLSv1.3\",resumed=\"no\"} 1\n"]);
    }
}

#[test]
fn a_visitor_stays_with_one_application_over_http3_too() {
    let (origins, server) = shop("site.test {\n listen 127.0.0.1:0 tls\n certificate a.pem a.key", &certificates());
    check_stays(&origins, "; Secure", &|fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", "/stay", fields, true);
        client.answer(stream).clone()
    });
}

#[test]
fn tokens_are_checked_over_http3_too() {
    use common::bearer::{SECRET, check_tokens, house, keys, lines};
    let (house, keys) = (house(), keys(&SECRET));
    let mut files: Vec<(&str, &str)> = certificates().to_vec();
    files.push(("keys.json", &keys));
    let server = Server::with(
        &format!("site.test {{\nlisten 127.0.0.1:0 tls\ncertificate a.pem a.key\n{}}}\n", lines(&house.address.to_string())),
        &files,
    );
    check_tokens(&house, &mut |target, fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", target, fields, true);
        let answer = client.answer(stream);
        let how = answer.head.iter().find(|(name, _)| name == "www-authenticate").map_or_else(String::new, |(_, how)| how.clone());
        (answer.status().parse().unwrap(), how)
    });
}

#[test]
fn passwords_are_checked_over_http3_too() {
    use common::{
        bearer::house,
        logins::{USERS, check_logins, lines},
    };
    let house = house();
    let mut files: Vec<(&str, &str)> = certificates().to_vec();
    files.push(("users", USERS));
    let server = Server::with(
        &format!("site.test {{\nlisten 127.0.0.1:0 tls\ncertificate a.pem a.key\n{}}}\n", lines(&house.address.to_string())),
        &files,
    );
    check_logins(&house, &mut |target, fields| {
        let mut client = Client::new(&server);
        let stream = client.ask("GET", target, fields, true);
        let answer = client.answer(stream);
        let how = answer.head.iter().find(|(name, _)| name == "www-authenticate").map_or_else(String::new, |(_, how)| how.clone());
        (answer.status().parse().unwrap(), how)
    });
}

#[test]
fn a_speed_holds_up_no_other_answer_over_http3() {
    let large = "x".repeat(3 << 20);
    let server = two_sites(LIMITED, "respond 200", &[("www/large", &large), ("www/slow/large", &large)], true);
    check_speed(&mut Client::new(&server), Client::get, |client, stream| client.answer(stream).body.len());
}

#[test]
fn calls_with_grpc_come_over_http3_too() {
    let calls = Calls::start();
    let server = two_sites(&format!("rules off\napp grpc://{}", calls.address), "", &[], true);
    let mut client = Client::new(&server);
    let more = [("content-type", "application/grpc"), ("te", "trailers")];
    let call = client.ask("POST", "/talk", &more, false);
    for piece in ["<1>", "<2>", "<3>"] {
        client.data(call, piece.as_bytes(), false);
        client.until(|client| client.answers[&call].body.ends_with(piece.as_bytes()));
    }
    client.data(call, b"", true);
    let said = client.answer(call);
    assert!(said.status() == "200" && said.field("grpc-status") == "0" && said.body == b"<1><2><3>", "{said:?}");
    let call = client.ask("POST", "/big", &more, false);
    client.data(call, b"hello", true);
    let said = client.answer(call);
    assert!(said.field("grpc-status") == "0" && said.body.len() == 1 << 20, "{:?}", said.head);
    let call = client.ask("POST", "/die", &more, false);
    client.data(call, b"hello", false);
    let said = client.answer(call);
    assert!(said.field("grpc-status") == "14" && said.body == b"half", "{said:?}");
}

/// Without calls the connection would end after half a second.
#[test]
fn a_call_over_http3_may_be_silent() {
    let calls = Calls::start();
    let server = two_sites(&format!("rules off\ntimeout idle 500ms\napp grpc://{}", calls.address), "timeout idle 500ms", &[], true);
    let mut client = Client::new(&server);
    let call = client.ask("POST", "/talk", &[("content-type", "application/grpc"), ("te", "trailers")], false);
    let start = Instant::now();
    client.until(|_| start.elapsed() > Duration::from_secs(2));
    client.data(call, b"still here", true);
    let said = client.answer(call);
    assert!(said.field("grpc-status") == "0" && said.body == b"still here", "{said:?}");
    let start = Instant::now();
    // Where answers are slow, a client waits for three of its own time limits instead (RFC 9000, 10.1).
    while client.left.is_none() && start.elapsed() < PATIENCE {
        client.step();
    }
    assert!(client.left.is_some());
}

#[test]
fn a_visitor_signs_in_and_out_over_http3() {
    let house = House::new("http3");
    let lines = house.lines(&house.address(), &house.with_key(""));
    for has_ring in [true, false] {
        let server = two_sites(&lines, "respond 200", &[], has_ring);
        let mut client = Client::new(&server);
        house.whole_way("site.test", |method, target, more| {
            let stream = client.ask(method, target, more, true);
            client.answer(stream).clone()
        });
    }
}
