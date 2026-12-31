//! Checks connections that are sent on: by the name in their TLS greeting, or all that come to a port. As they came, or without the
//! encryption.
mod common;

use common::{authority::*, *};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    mem,
    net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, net::UnixListener},
    },
    path::Path,
    process,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering::Relaxed},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Everything has to work with io_uring and without it.
fn both(test: impl Fn(bool)) {
    [true, false].into_iter().for_each(test);
}

/// The block of a name whose connections are sent on.
fn sent_on(name: &str, lines: &str) -> String {
    format!("tcp://{name} {{\n listen 127.0.0.1:0\n {lines}\n}}\n")
}

/// A server that sends everybody on who comes to this address.
fn for_all(lines: &str, has_ring: bool) -> (Server, SocketAddr) {
    let free = nobody();
    (Server::begin(&format!("tcp://:{} {{\n {lines}\n}}\n", free.port()), &[], has_ring), free)
}

/// An address where nobody listens. The system could give one that it has chosen to somebody else a moment later, but not these.
fn nobody() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 61_000 + (process::id() as u16 % 40 * 100 + NEXT.fetch_add(1, Relaxed)) % 4_000;
        // Other tests that run at the same time see this mark, and take another port until this process ends.
        let Ok(mark) = UdpSocket::bind(("127.0.0.9", port)) else { continue };
        if is_free(("127.0.0.1", port)) {
            mem::forget(mark);
            return SocketAddr::from(([127, 0, 0, 1], port));
        }
    }
}

/// The same in IPv6, where somebody else may have the port.
fn nobody_in_ipv6() -> SocketAddr {
    loop {
        let address = SocketAddr::from((Ipv6Addr::LOCALHOST, nobody().port()));
        if is_free(address) {
            return address;
        }
    }
}

/// A server behind jetgate that does this with every connection.
fn behind(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let serve = serve.clone();
            thread::spawn(move || serve(stream.unwrap()));
        }
    });
    address
}

/// One that sends back what it gets.
fn echo() -> SocketAddr {
    behind(|stream| {
        let _ = io::copy(&mut &stream, &mut &stream);
    })
}

fn visit(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream
}

/// Sends this, says that nothing follows, and returns all that comes back.
fn exchange(mut stream: TcpStream, bytes: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(bytes)?;
    stream.shutdown(Shutdown::Write)?;
    let mut all = Vec::new();
    stream.read_to_end(&mut all).map(|_| all)
}

fn tls(name: &str) -> ClientConnection {
    ClientConnection::new(client(false, false), ServerName::try_from(name.to_owned()).unwrap()).unwrap()
}

/// The first bytes of a client that asks for this name.
fn greeting(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    tls(name).write_tls(&mut bytes).unwrap();
    bytes
}

/// The page of this name. The client only takes it from a server with the right certificate.
fn page(server: &Server, name: &str) -> io::Result<String> {
    let mut stream = StreamOwned::new(tls(name), server.connect());
    stream.write_all(format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).map(|_| answer)
}

#[test]
fn a_name_goes_to_its_own_server_and_a_website_stays_beside_it() {
    both(|has_ring| {
        let back = two_sites("respond 200 \"from behind\"", "respond 200 \"wrong\"", &[], has_ring);
        let website = "other.test {\n listen 127.0.0.1:0 tls\n rules off\n certificate b.pem b.key\n respond 200 \"a website\"\n}\n";
        let config = sent_on("site.test", &format!("app {}", back.address)) + website;
        // This one has no certificate for site.test, so it must be that of the server behind it.
        let front = Server::begin(&config, &certificates(), has_ring);
        for _ in 0..3 {
            assert!(page(&front, "site.test").unwrap().ends_with("from behind"));
            assert!(page(&front, "other.test").unwrap().ends_with("a website"));
        }
        // Whoever speaks HTTP there is told where to go, as at any port for HTTPS.
        assert!(front.send("GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n").starts_with(b"HTTP/1.1 "));
    });
}

#[test]
fn two_names_share_a_port_and_nobody_else_gets_in() {
    both(|has_ring| {
        let one = two_sites("respond 200 \"one\"", "respond 200 \"wrong\"", &[], has_ring);
        let two = two_sites("respond 200 \"wrong\"", "respond 200 \"two\"", &[], has_ring);
        let config = sent_on("site.test", &format!("app {}", one.address)) + &sent_on("other.test", &format!("app {}", two.address));
        let front = Server::begin(&config, &[], has_ring);
        assert!(page(&front, "site.test").unwrap().ends_with("one"));
        assert!(page(&front, "other.test").unwrap().ends_with("two"));
        assert!(page(&front, "third.test").is_err());
        assert!(exchange(front.connect(), b"GET / HTTP/1.1\r\n\r\n").unwrap_or_default().is_empty());
    });
}

#[test]
fn a_greeting_may_come_in_small_pieces_but_not_forever() {
    both(|has_ring| {
        let front = Server::begin(&sent_on("site.test", &format!("app {}", echo())), &[], has_ring);
        let (bytes, mut stream) = (greeting("site.test"), front.connect());
        stream.set_nodelay(true).unwrap();
        for piece in bytes.chunks(bytes.len() / 20) {
            stream.write_all(piece).unwrap();
            thread::sleep(Duration::from_millis(3));
        }
        assert!(exchange(stream, b"more").unwrap() == [&bytes[..], b"more"].concat(), "it has to arrive as it was sent");
        let (start, mut silent) = (Instant::now(), front.connect());
        silent.write_all(&bytes[..20]).unwrap();
        assert!(!matches!(silent.read(&mut [0]), Ok(1..)));
        assert!((4..30).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
        // All of it is read again with each piece, so nobody waits for hundreds of them.
        let (start, mut crumbs) = (Instant::now(), front.connect());
        crumbs.set_nodelay(true).unwrap();
        let is_open = bytes.chunks(1).take(300).all(|piece| {
            thread::sleep(Duration::from_millis(3));
            crumbs.write_all(piece).is_ok()
        });
        assert!(!is_open || !matches!(crumbs.read(&mut [0]), Ok(1..)));
        assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
    });
}

#[test]
fn whoever_is_silent_belongs_to_the_one_who_takes_everybody() {
    both(|has_ring| {
        let back = behind(|mut stream| stream.write_all(b"220 ready\r\n").unwrap());
        let others = sent_on("other.test", &format!("app {back}")).replace(":0\n", ":0 default\n");
        let front = Server::begin(&(sent_on("site.test", &format!("app {}", echo())) + &others), &[], has_ring);
        let (start, mut all) = (Instant::now(), String::new());
        front.connect().read_to_string(&mut all).unwrap();
        assert_eq!(all, "220 ready\r\n");
        assert!((4..30).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
        // Nobody waits for more of what cannot be a greeting.
        let (start, mut stream) = (Instant::now(), front.connect());
        stream.write_all(b"EHLO example.com\r\n").unwrap();
        assert_eq!(stream.read(&mut [0; 99]).unwrap(), 11);
        assert!(start.elapsed() < Duration::from_secs(4));
        let bytes = greeting("site.test");
        assert!(exchange(front.connect(), &bytes).unwrap() == bytes);
    });
}

#[test]
fn a_server_may_speak_first_on_a_port_of_its_own() {
    both(|has_ring| {
        let back = behind(|mut stream| stream.write_all(b"220 ready\r\n").unwrap());
        let (_front, address) = for_all(&format!("app {back}"), has_ring);
        let (start, mut all) = (Instant::now(), String::new());
        visit(address).read_to_string(&mut all).unwrap();
        assert_eq!(all, "220 ready\r\n");
        assert!(start.elapsed() < Duration::from_secs(4));
    });
}

#[test]
fn much_goes_both_ways_at_once() {
    both(|has_ring| {
        let (_front, address) = for_all(&format!("app {}", echo()), has_ring);
        let sent = Arc::new(body(48 * 1024 * 1024));
        let (stream, own) = (visit(address), sent.clone());
        let mut out = stream.try_clone().unwrap();
        let writer = thread::spawn(move || {
            out.write_all(&own).unwrap();
            out.shutdown(Shutdown::Write).unwrap();
        });
        let mut came = Vec::new();
        (&stream).read_to_end(&mut came).unwrap();
        writer.join().unwrap();
        assert!(came == *sent, "{} of {} bytes", came.len(), sent.len());
    });
}

#[test]
fn one_side_may_go_on_when_the_other_is_done() {
    both(|has_ring| {
        // The visitor is done first.
        let slow = behind(|mut stream| {
            let count = io::copy(&mut stream, &mut io::sink()).unwrap();
            thread::sleep(Duration::from_millis(300));
            write!(stream, "{count} bytes").unwrap();
        });
        let (_front, address) = for_all(&format!("app {slow}"), has_ring);
        assert_eq!(exchange(visit(address), &[7; 100_000]).unwrap(), b"100000 bytes");
        // The application is.
        let (say, hear) = mpsc::channel();
        let quick = behind(move |mut stream| {
            stream.write_all(b"enough").unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            say.send(io::copy(&mut stream, &mut io::sink()).unwrap()).unwrap();
        });
        let (_front, address) = for_all(&format!("app {quick}"), has_ring);
        let (mut stream, mut all) = (visit(address), String::new());
        stream.read_to_string(&mut all).unwrap();
        assert_eq!(all, "enough");
        stream.write_all(&[7; 100_000]).unwrap();
        drop(stream);
        assert_eq!(hear.recv_timeout(PATIENCE).unwrap(), 100_000);
    });
}

#[test]
fn another_server_steps_in_for_one_that_is_down() {
    both(|has_ring| {
        let (front, address) = for_all(&format!("app {}, {}\n log streams.log", nobody(), echo()), has_ring);
        for _ in 0..6 {
            assert_eq!(exchange(visit(address), b"hello").unwrap(), b"hello");
        }
        assert!(front.logged("has not taken a connection: nobody listens there. Start the application, or correct its address"));
        let (front, address) = for_all(&format!("app {}\n log streams.log", nobody()), has_ring);
        assert!(exchange(visit(address), b"hello").unwrap_or_default().is_empty());
        has(&front.written("streams.log", "end="), &["127.0.0.1 - - [", "] \"-\" - in=0 out=0 time=0.0", " end=unreachable\n"]);
    });
}

/// One that says who it is and can go away: once the value is dropped, nobody listens there any more.
struct Leaves {
    address: SocketAddr,
    is_gone: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Leaves {
    fn begin(address: SocketAddr, name: &'static str) -> Self {
        let (listener, is_gone) = (TcpListener::bind(address).unwrap(), Arc::new(AtomicBool::new(false)));
        let seen = is_gone.clone();
        let serve = move || {
            for stream in listener.incoming().take_while(|_| !seen.load(Relaxed)) {
                thread::spawn(move || say_who(stream.unwrap(), name));
            }
        };
        Self { address, is_gone, thread: Some(thread::spawn(serve)) }
    }
}

impl Drop for Leaves {
    fn drop(&mut self) {
        self.is_gone.store(true, Relaxed);
        // It looks when somebody comes.
        let _ = TcpStream::connect(self.address);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn a_check_finds_out_who_is_away_before_a_visitor_does() {
    both(|has_ring| {
        // At an address of its own, or another test gets the port while it is away.
        let alone = SocketAddr::from(([127, 0, 0, 4], nobody().port()));
        let (first, second, free) = (Leaves::begin(alone, "first "), Leaves::begin(nobody(), "second "), nobody());
        let away = first.address;
        let group = format!("group rooms {{\n {away}\n {}\n check every 1s\n}}\n", second.address);
        let front = Server::begin(&format!("{group}tcp://:{} {{\n app rooms\n}}\n", free.port()), &[], has_ring);
        let who = || String::from_utf8(exchange(visit(free), b"hello").unwrap()).unwrap();
        wait_until("visitors of the first", || who() == "first hello");
        wait_until("visitors of the second", || who() == "second hello");
        drop(first);
        // Nobody listens there any more, or a check was waiting at that moment and is thrown out.
        assert!(front.logged(&format!("{away} in the group rooms gets no requests until its checks pass: ")));
        for _ in 0..10 {
            assert_eq!(who(), "second hello");
        }
        let _first = Leaves::begin(away, "first ");
        assert!(front.logged(&format!("{away} in the group rooms is back after ")));
        wait_until("visitors of the first again", || who() == "first hello");
        // Nobody was sent to the one that was away.
        assert!(!front.log.lock().unwrap().contains("has not taken a connection"));
    });
}

#[test]
fn the_application_hears_who_the_visitor_is() {
    both(|has_ring| {
        let (_front, address) = for_all(&format!("app {}\n app-proxy v1", echo()), has_ring);
        let stream = visit(address);
        let port = stream.local_addr().unwrap().port();
        let line = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {port} {}\r\nhello", address.port());
        assert_eq!(String::from_utf8(exchange(stream, b"hello").unwrap()).unwrap(), line);
        let (_front, address) = for_all(&format!("app {}\n app-proxy v2", echo()), has_ring);
        let stream = visit(address);
        let ports = [stream.local_addr().unwrap().port().to_be_bytes(), address.port().to_be_bytes()].concat();
        let start = [&b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x01"[..], &ports].concat();
        // Also to a server that is waiting for it before the visitor has said anything.
        let mut first = vec![0; start.len()];
        (&stream).read_exact(&mut first).unwrap();
        assert_eq!(first, start);
        assert_eq!(exchange(stream, b"hello").unwrap(), b"hello");
        // One who came through another server keeps the address from there.
        let config = sent_on("site.test", &format!("app {}\n app-proxy v1", echo())).replace(":0\n", ":0 proxy\n");
        let front = Server::begin(&config, &[], has_ring);
        let all = [&b"PROXY TCP4 192.0.2.7 198.51.100.1 50007 443\r\n"[..], &greeting("site.test")].concat();
        assert!(exchange(front.connect(), &all).unwrap() == all);
    });
}

#[test]
fn only_those_who_are_trusted_say_who_the_visitor_is() {
    let said = &b"PROXY TCP4 192.0.2.7 198.51.100.1 50007 443\r\nhello"[..];
    let (nobody_here, here) = ("trust 10.0.0.0/8 from proxy", "trust 127.0.0.0/8 from proxy");
    both(|has_ring| {
        // What a stranger gets who says to come from the office, and between whom the connection really is.
        let ask = |above: &str, lines: &str| {
            let port = nobody().port();
            let config = format!("{above}\ntcp://:{port} {{\n listen 127.0.0.1:{port} proxy\n app {}\n {lines}\n}}\n", echo());
            let _front = Server::begin(&config, &[], has_ring);
            let stream = visit(([127, 0, 0, 1], port).into());
            let real = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {port}\r\nhello", stream.local_addr().unwrap().port());
            (String::from_utf8(exchange(stream, said).unwrap_or_default()).unwrap(), real)
        };
        for (above, inside) in [(nobody_here, ""), ("", nobody_here), (here, nobody_here), (here, "trust none from proxy")] {
            assert_eq!(ask(above, &format!("{inside}\nallow 192.0.2.0/24")).0, "", "{above}, {inside}");
            let (heard, real) = ask(above, &format!("{inside}\napp-proxy v1"));
            assert_eq!(heard, real, "{above}, {inside}");
        }
        for (above, inside) in [(here, ""), (nobody_here, here), ("", "")] {
            assert_eq!(ask(above, &format!("{inside}\nallow 192.0.2.0/24")).0, "hello", "{above}, {inside}");
            assert_eq!(ask(above, &format!("{inside}\napp-proxy v1")).0.as_bytes(), said, "{above}, {inside}");
        }
    });
}

#[test]
fn visitors_may_come_over_ipv6() {
    both(|has_ring| {
        let (say, hear) = mpsc::channel();
        let back = behind(move |stream| say.send(io::copy(&mut &stream, &mut &stream).map_err(|e| e.kind())).unwrap());
        let address = nobody_in_ipv6();
        let lines = format!("listen {address}\n app {back}\n app-proxy v1\n log streams.log");
        let front = Server::begin(&format!("tcp://:{} {{\n {lines}\n}}\n", address.port()), &[], has_ring);
        let stream = visit(address);
        let all = format!("PROXY TCP6 ::1 ::1 {} {}\r\nhello", stream.local_addr().unwrap().port(), address.port());
        assert_eq!(String::from_utf8(exchange(stream, b"hello").unwrap()).unwrap(), all);
        // Others who test on this machine may have come to the same port.
        let mut results = std::iter::from_fn(|| hear.recv_timeout(PATIENCE).ok());
        assert!(results.any(|result| result == Ok(all.len() as u64)));
        has(&front.written("streams.log", "end="), &["::1 - - [", &format!("] \"-\" {back} in=5 out={} ", all.len()), " end=visitor\n"]);
    });
}

#[test]
fn an_application_may_have_a_local_socket() {
    both(|has_ring| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tcp-{}-{has_ring}.sock", process::id()));
        let _ = fs::remove_file(&path);
        let (listener, (say, hear)) = (UnixListener::bind(&path).unwrap(), mpsc::channel());
        // The server may run as another user than the test.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().map(Result::unwrap) {
                say.send(io::copy(&mut &stream, &mut &stream).map_err(|e| e.kind())).unwrap();
            }
        });
        let back = format!("unix:{}", path.display());
        let (front, address) = for_all(&format!("app {back}\n log streams.log"), has_ring);
        assert_eq!(exchange(visit(address), b"hello").unwrap(), b"hello");
        let mut results = std::iter::from_fn(|| hear.recv_timeout(PATIENCE).ok());
        assert!(results.any(|result| result == Ok(5)));
        has(&front.written("streams.log", "end="), &["127.0.0.1 - - [", &format!("] \"-\" {back} in=5 out=5 "), " end=visitor\n"]);
        fs::remove_file(&path).unwrap();
    });
}

#[test]
fn only_who_is_allowed_gets_in_and_a_line_says_how_it_went() {
    both(|has_ring| {
        let back = echo();
        let config = sent_on("site.test", &format!("app {back}\n log streams.log"))
            + &sent_on("other.test", &format!("app {back}\n deny 127.0.0.1\n log streams.log"));
        let front = Server::begin(&config, &[], has_ring);
        let bytes = greeting("site.test");
        assert!(exchange(front.connect(), &bytes).unwrap() == bytes);
        let went = format!("] \"site.test\" {back} in={0} out={0} time=0.", bytes.len());
        // Each connection writes its own line when it ends, so the second one waits for the first.
        has(&front.written("streams.log", "end="), &["127.0.0.1 - - [", &went, " end=visitor\n"]);
        assert!(exchange(front.connect(), &greeting("other.test")).unwrap_or_default().is_empty());
        has(&front.written("streams.log", "end=denied"), &["] \"other.test\" - in=0 out=0"]);
    });
}

#[test]
fn a_connection_ends_when_nothing_moves_on_it() {
    both(|has_ring| {
        let (say, hear) = mpsc::channel();
        let back = behind(move |stream| say.send(io::copy(&mut &stream, &mut &stream).map_err(|e| e.kind())).unwrap());
        let (front, address) = for_all(&format!("app {back}\n idle 2s\n log streams.log"), has_ring);
        let mut stream = visit(address);
        // As long as something does, it stays.
        for _ in 0..6 {
            thread::sleep(Duration::from_millis(500));
            stream.write_all(b"x").unwrap();
            stream.read_exact(&mut [0]).unwrap();
        }
        let start = Instant::now();
        // Neither of them takes it for a normal end.
        assert_eq!(stream.read(&mut [0]).unwrap_err().kind(), ErrorKind::ConnectionReset);
        assert!((1500..30_000).contains(&start.elapsed().as_millis()), "{:?}", start.elapsed());
        // Others who test on this machine may have come to the same port.
        let mut results = std::iter::from_fn(|| hear.recv_timeout(PATIENCE).ok());
        assert!(results.any(|result| result == Err(ErrorKind::ConnectionReset)));
        has(&front.written("streams.log", "end="), &[" in=6 out=6 ", " end=idle\n"]);
    });
}

/// More than what somebody who reads slowly has got when all of it is sent.
const MUCH: usize = 1_000_000;

/// Waits until the other side has got all that was sent on this connection.
fn wait_for_all(stream: &TcpStream) {
    let mut left = 1;
    while left > 0 {
        thread::sleep(Duration::from_millis(1));
        // SAFETY: the kernel writes one number there.
        assert_eq!(unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &raw mut left) }, 0);
    }
}

/// Breaks a connection off, as the kernel does it for a program that is gone all at once.
fn break_off(stream: TcpStream) {
    wait_for_all(&stream);
    let now = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: the value has the size that is passed.
    let result = unsafe {
        libc::setsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const now).cast(), size_of_val(&now) as u32)
    };
    assert_eq!(result, 0);
}

/// Reads until the end, and says how much came and how it ended.
fn heard(from: &mut (impl Read + ?Sized)) -> (usize, Result<(), ErrorKind>) {
    let mut all = Vec::new();
    let result = from.read_to_end(&mut all);
    (all.len(), result.map(|_| ()).map_err(|e| e.kind()))
}

#[test]
fn what_breaks_off_does_not_look_complete() {
    both(|has_ring| {
        let (say, hear) = mpsc::channel();
        let breaking = behind(move |mut stream| {
            stream.read_exact(&mut [0; 5]).unwrap();
            stream.write_all(&[7; MUCH]).unwrap();
            break_off(stream);
            say.send(()).unwrap();
        });
        // This visitor still has much to read when the application is gone.
        let ask_slowly = |visitor: &mut dyn Stays| {
            visitor.write_all(b"hello").unwrap();
            let mut first = 0;
            while hear.try_recv().is_err() {
                match visitor.read(&mut [0; 10_000]) {
                    Ok(count @ 1..) => first += count,
                    other => return (first, other.map(|_| ()).map_err(|e| e.kind())),
                }
                thread::sleep(Duration::from_millis(1));
            }
            thread::sleep(Duration::from_millis(100));
            let (rest, result) = heard(visitor);
            (first + rest, result)
        };
        let broken = (MUCH, Err(ErrorKind::ConnectionReset));
        let (front, address) = for_all(&format!("app {breaking}\n log streams.log"), has_ring);
        assert_eq!(ask_slowly(&mut visit(address)), broken);
        has(&front.written("streams.log", "end="), &[&format!(" in=5 out={MUCH} "), " end=application-lost\n"]);
        // Where jetgate takes the encryption off, it does not say within it that this is the end either.
        let front = Server::begin(&opened("site.test", "a.pem a.key", &format!("app {breaking}")), &certificates(), has_ring);
        assert_eq!(ask_slowly(&mut StreamOwned::new(tls("site.test"), visit(front.address))), broken);

        let (say, hear) = mpsc::channel();
        let hearing = behind(move |mut stream| say.send(heard(&mut stream)).unwrap());
        let (front, address) = for_all(&format!("app {hearing}\n log streams.log"), has_ring);
        let mut visitor = visit(address);
        visitor.write_all(&[7; MUCH]).unwrap();
        break_off(visitor);
        assert_eq!(hear.recv_timeout(PATIENCE).unwrap(), broken);
        has(&front.written("streams.log", "end="), &[&format!(" in={MUCH} out=0 "), " end=visitor-lost\n"]);
    });
}

#[test]
fn an_early_answer_arrives_while_the_visitor_goes_on() {
    both(|has_ring| {
        // The first one says that nothing follows. The other one just closes, and leaves so much unread that the kernel breaks it off.
        for says_so in [true, false] {
            let early = behind(move |mut stream| {
                stream.read_exact(&mut [0; 5]).unwrap();
                stream.write_all(&[7; MUCH]).unwrap();
                if says_so {
                    stream.shutdown(Shutdown::Write).unwrap();
                }
                wait_for_all(&stream);
            });
            let (_front, address) = for_all(&format!("app {early}"), has_ring);
            let mut visitor = visit(address);
            let mut going_on = visitor.try_clone().unwrap();
            going_on.write_all(b"hello").unwrap();
            let sender = thread::spawn(move || while going_on.write_all(&[1; 10_000]).is_ok() {});
            thread::sleep(Duration::from_millis(100));
            let (length, result) = heard(&mut visitor);
            assert_eq!(length, MUCH, "{says_so} {result:?}");
            assert!(result.is_ok() || !says_so, "{result:?}");
            let _ = visitor.shutdown(Shutdown::Both);
            sender.join().unwrap();
        }
    });
}

/// The block of a name whose TLS ends at jetgate.
fn opened(name: &str, files: &str, lines: &str) -> String {
    format!("tls://{name} {{\n listen 127.0.0.1:0\n certificate {files}\n {lines}\n}}\n")
}

/// Sends this within TLS, says that nothing follows, and returns all that comes back until the server says the same. The client only
/// takes the certificate of this name.
fn talk(address: SocketAddr, name: &str, is_old: bool, text: &[u8]) -> io::Result<Vec<u8>> {
    let connection = ClientConnection::new(client(is_old, false), ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut stream = StreamOwned::new(connection, visit(address));
    stream.write_all(text)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    let mut all = Vec::new();
    stream.read_to_end(&mut all).map(|_| all)
}

/// An application that hears everything first, and answers with its own name before it.
fn named(name: &'static str) -> SocketAddr {
    behind(move |stream| say_who(stream, name))
}

fn say_who(mut stream: TcpStream, name: &str) {
    let mut all = name.as_bytes().to_vec();
    let _ = stream.read_to_end(&mut all);
    let _ = stream.write_all(&all);
}

#[test]
fn each_name_gets_its_certificate_and_its_application_the_text() {
    both(|has_ring| {
        let config = opened("site.test", "a.pem a.key", &format!("app {}", named("one ")))
            + &opened("other.test", "b.pem b.key", &format!("app {}", named("two ")));
        let front = Server::begin(&config, &certificates(), has_ring);
        let much: Vec<u8> = (0..3_000_000u32).map(|number| (number / 7) as u8).collect();
        for is_old in [false, true] {
            // The application only answers once it has heard that the visitor is done.
            assert_eq!(talk(front.address, "site.test", is_old, b"hello").unwrap(), b"one hello");
            assert_eq!(talk(front.address, "other.test", is_old, b"hello").unwrap(), b"two hello");
            assert!(talk(front.address, "site.test", is_old, &much).unwrap() == [b"one ", &much[..]].concat());
        }
        // Nobody else gets as much as a certificate, and what is not encrypted goes nowhere.
        for bytes in [&greeting("third.test")[..], b"GET / HTTP/1.1\r\n\r\n"] {
            assert!(exchange(front.connect(), bytes).unwrap_or_default().is_empty());
        }
    });
}

/// Sends the end of the handshake, the text and the word that nothing follows in one piece, and returns all that comes back.
fn talk_at_once(address: SocketAddr, name: &str, text: &[u8]) -> io::Result<Vec<u8>> {
    let (mut connection, mut stream) = (tls(name), visit(address));
    connection.write_tls(&mut stream)?;
    while connection.is_handshaking() {
        if connection.read_tls(&mut stream)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        connection.process_new_packets().map_err(io::Error::other)?;
    }
    connection.writer().write_all(text)?;
    connection.send_close_notify();
    let (mut piece, mut all) = (Vec::new(), Vec::new());
    while connection.wants_write() {
        connection.write_tls(&mut piece)?;
    }
    stream.write_all(&piece)?;
    StreamOwned::new(connection, stream).read_to_end(&mut all).map(|_| all)
}

#[test]
fn all_that_a_visitor_says_may_come_with_the_end_of_the_handshake() {
    both(|has_ring| {
        let config = opened("site.test", "a.pem a.key", &format!("app {}", named("it heard ")));
        let front = Server::begin(&config, &certificates(), has_ring);
        assert_eq!(talk_at_once(front.address, "site.test", b"hello").unwrap(), b"it heard hello");
    });
}

#[test]
fn an_application_may_speak_first_and_close_first() {
    both(|has_ring| {
        let back = behind(|mut stream| stream.write_all(b"welcome").unwrap());
        let free = nobody();
        let config = format!("tls://:{} {{\n certificate a.pem a.key\n app {back}\n}}\n", free.port());
        let _front = Server::begin(&config, &certificates(), has_ring);
        // Some programs do not say for whom they come.
        for has_name in [true, false] {
            let mut config = (*client(false, false)).clone();
            config.enable_sni = has_name;
            let connection = ClientConnection::new(config.into(), ServerName::try_from("site.test").unwrap()).unwrap();
            let mut all = String::new();
            // Without a goodbye within TLS, this would be an error.
            StreamOwned::new(connection, visit(free)).read_to_string(&mut all).unwrap();
            assert_eq!(all, "welcome");
        }
        let answer = exchange(visit(free), b"not encrypted").unwrap_or_default();
        assert!(!String::from_utf8_lossy(&answer).contains("welcome"));
    });
}

#[test]
fn websites_and_both_ways_to_send_on_share_a_port() {
    both(|has_ring| {
        let website = "other.test {\n listen 127.0.0.1:0 tls\n rules off\n certificate b.pem b.key\n respond 200 \"a website\"\n}\n";
        let config = opened("site.test", "a.pem a.key", &format!("app {}", named("text ")))
            + &sent_on("third.test", &format!("app {}", echo()))
            + website;
        let front = Server::begin(&config, &certificates(), has_ring);
        for _ in 0..3 {
            assert_eq!(talk(front.address, "site.test", false, b"hello").unwrap(), b"text hello");
            assert!(page(&front, "other.test").unwrap().ends_with("a website"));
            let bytes = greeting("third.test");
            assert!(exchange(front.connect(), &bytes).unwrap() == bytes);
        }
    });
}

#[test]
fn the_log_counts_the_text_and_says_when_a_handshake_fails() {
    both(|has_ring| {
        let back = named("");
        let config = opened("site.test", "a.pem a.key", &format!("app {back}\n log streams.log"))
            + &opened("other.test", "b.pem b.key", &format!("app {back}\n deny 127.0.0.1\n log streams.log"));
        let front = Server::begin(&config, &certificates(), has_ring);
        assert_eq!(talk(front.address, "site.test", false, b"hello").unwrap(), b"hello");
        front.written("streams.log", "end=visitor");
        // This one leaves as soon as it has seen the certificate. The other one does not get to see any.
        assert!(!exchange(front.connect(), &greeting("site.test")).unwrap().is_empty());
        front.written("streams.log", "end=handshake");
        assert!(exchange(front.connect(), &greeting("other.test")).unwrap_or_default().is_empty());
        let log = front.written("streams.log", "end=denied");
        has(
            &log,
            &[&format!("] \"site.test\" {back} in=5 out=5 time=0."), "] \"site.test\" - in=0 out=0", "] \"other.test\" - in=0 out=0"],
        );
        assert_eq!(log.lines().count(), 3, "{log}");
    });
}

#[test]
fn a_new_certificate_in_the_files_needs_no_reload() {
    let front = Server::begin(&opened("site.test", "a.pem a.key", &format!("app {}", echo())), &certificates(), true);
    let shown = || {
        let mut stream = StreamOwned::new(tls("site.test"), front.connect());
        stream.write_all(b"x").unwrap();
        stream.read_exact(&mut [0]).unwrap();
        stream.conn.peer_certificates().unwrap()[0].to_vec()
    };
    let first = shown();
    let (chain, key) = signed_again("site.test");
    std::fs::write(front.folder.join("a.pem"), chain).unwrap();
    std::fs::write(front.folder.join("a.key"), key).unwrap();
    // With this command the server looks at once, and not only when it is time to.
    front.say("certificates");
    assert!(shown() != first);
}

#[test]
fn nobody_gets_in_until_the_certificate_is_there() {
    let good = signed_between("a.example.com", -1, 60);
    let ended = signed_between("c.example.com", -90, -1);
    let site = |name: &str, back: &str, lines: &str| {
        format!(
            "tls://{name}.example.com {{\n listen 127.0.0.1:0\n app {}\n log streams.log\n {lines}\n}}\n",
            named(back.to_owned().leak())
        )
    };
    let issuer = nobody();
    let config = format!("certificates https://{issuer}/dir\n")
        + &site("a", "one ", "certificate a.pem a.key renew")
        + &site("b", "two ", "")
        + &site("c", "three ", "certificate c.pem c.key renew");
    let files = [("a.pem", &*good.0), ("a.key", &*good.1), ("c.pem", &*ended.0), ("c.key", &*ended.1)];
    let front = Server::with(&config, &files);
    // What another program got is used at once.
    assert_eq!(talk(front.address, "a.example.com", false, b"hello").unwrap(), b"one hello");
    for name in ["b.example.com", "c.example.com"] {
        assert!(talk(front.address, name, false, b"hello").is_err());
        let log = front.written("streams.log", &format!("\"{name}\""));
        has(&log, &[&format!("\"{name}\" - in=0 out=0 time=0."), " end=handshake\n"]);
        assert!(front.logged(&format!("{name}: waiting for the certificate from {issuer}. Until it is here, nobody gets in.\n")));
    }
    assert!(front.logged("jetgate orders a new one when it starts. Until that is here, nobody gets in with these names."));
    // Without port 80 or 443 it would wait forever, and whoever starts it hears what to write.
    assert!(
        front.logged("the certificate cannot come, because the proof for it is looked for at port 80 or 443, and nobody listens there")
    );
    assert!(front.logged("Write a line \"http://b.example.com respond 404\" beside this site, and jetgate opens port 80."));
    let (is_fine, list) = front.say("certificates");
    assert!(!is_fine, "{list}");
    has(&list, &["a.example.com", "b.example.com", "c.example.com", "\n2 of 3 names without a good certificate."]);
}

/// A visitor who stays for a while.
trait Stays: Read + Write {}

impl<T: Read + Write> Stays for T {}

/// Says something, and hears the application with this name repeat it.
#[track_caller]
fn hears(visitor: &mut Box<dyn Stays>, name: &str, text: &str) {
    visitor.write_all(text.as_bytes()).unwrap();
    visitor.flush().unwrap();
    let mut all = vec![0; name.len() + text.len()];
    visitor.read_exact(&mut all).unwrap();
    assert_eq!(String::from_utf8_lossy(&all), format!("{name}{text}"));
}

/// An application that puts its name before each piece that comes.
fn repeating(name: &'static str) -> SocketAddr {
    behind(move |mut stream| {
        let mut part = [0; 4096];
        while let Ok(1..) = stream.peek(&mut part) {
            let length = stream.read(&mut part).unwrap();
            stream.write_all(&[name.as_bytes(), &part[..length]].concat()).unwrap();
        }
    })
}

/// How many threads a process has, if it is still there.
fn threads(process: u32) -> Option<usize> {
    std::fs::read_dir(format!("/proc/{process}/task")).ok().map(Iterator::count)
}

#[track_caller]
fn wait_until(what: &str, is_so: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < PATIENCE, "{what}: this has not come");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn open_connections_outlive_a_reload_and_a_restart() {
    both(|has_ring| {
        let (free, address, one, two) = (nobody(), nobody(), repeating("one "), repeating("two "));
        let config = |app: SocketAddr, more: &str| {
            let named = opened("site.test", "a.pem a.key", &format!("app {app}\n log streams.log"))
                + &sent_on("other.test", &format!("app {app}\n log streams.log"));
            let named = named.replace("127.0.0.1:0", &address.to_string());
            format!("{named}tcp://:{} {{\n app {app}\n log streams.log\n {more}\n}}\n", free.port())
        };
        let mut server = Server::begin(&config(one, ""), &certificates(), has_ring);
        let first = server.number;
        let encrypted = |app: &str| {
            let mut visitor: Box<dyn Stays> = Box::new(StreamOwned::new(tls("site.test"), visit(address)));
            hears(&mut visitor, app, "hello");
            visitor
        };
        let plain = |app: &str| {
            let mut visitor: Box<dyn Stays> = Box::new(visit(free));
            hears(&mut visitor, app, "hello");
            visitor
        };
        // What is in this greeting is for the application, and it hears it as it is.
        let with_name = |app: &str| {
            let (bytes, mut stream) = (greeting("other.test"), visit(address));
            stream.write_all(&bytes).unwrap();
            let mut all = vec![0; app.len() + bytes.len()];
            stream.read_exact(&mut all).unwrap();
            assert!(all == [app.as_bytes(), &bytes].concat());
            Box::new(stream) as Box<dyn Stays>
        };
        let all = |app: &str| [encrypted(app), plain(app), with_name(app)];
        let talk = |visitors: &mut [Box<dyn Stays>], app: &str| {
            for text in ["how", "are you"] {
                visitors.iter_mut().for_each(|visitor| hears(visitor, app, text));
            }
        };

        let mut old = all("one ");
        let (is_done, said) = server.change(&config(two, "idle 2h"));
        assert!(is_done && said.contains(" is in use as it is now: 3 sites on "), "{said}");
        talk(&mut old, "one ");
        let mut new = all("two ");
        // Nobody has to leave either when the line that let them in is gone.
        let (is_done, said) = server.change(&opened("third.test", "a.pem a.key", &format!("app {two}")));
        assert!(is_done, "{said}");
        [(&mut old, "one "), (&mut new, "two ")].into_iter().for_each(|(visitors, app)| talk(visitors, app));

        server.write(&config(two, ""));
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        let second = server.number;
        assert_ne!(second, first);
        [(&mut old, "one "), (&mut new, "two ")].into_iter().for_each(|(visitors, app)| talk(visitors, app));
        let mut later = all("two ");
        assert!(server.say("reload").0);
        let line = format!("Process {first}, the server before this one, still has ");
        // It says how many they are a moment after the next one has begun.
        wait_until("the first server has said how many visitors it has", || {
            let status = server.say("status").1;
            assert!(status.contains(&line) && !status.contains(&format!("{line}0 ")), "{status}");
            status.contains(&format!("{line}6 visitors."))
        });
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        [(&mut old, "one "), (&mut new, "two "), (&mut later, "two ")].into_iter().for_each(|(visitors, app)| talk(visitors, app));

        // Each server is gone with its last visitor, once the next one is known to be well. The first one leaves somebody small behind for
        // whoever has started it.
        assert!(server.say("reload").0);
        assert!(threads(first) > Some(1) && threads(second) > Some(1));
        drop(later);
        wait_until("the server between them has ended", || threads(second).is_none());
        drop((old, new));
        wait_until("somebody small stands in", || threads(first) == Some(1));
        // Every server has written its lines, the first two into a file that a new configuration has taken over from them.
        wait_until("nine lines", || server.written("streams.log", " end=visitor\n").lines().count() >= 9);
        let log = server.written("streams.log", "");
        assert_eq!((log.lines().count(), log.matches(" end=visitor\n").count()), (9, 9), "{log}");
        all("two ");
    });
}

/// A server that reads a greeting of TLS and says who it is.
fn greeted_by(name: &'static str) -> SocketAddr {
    behind(move |mut stream| {
        let mut head = [0; 5];
        stream.read_exact(&mut head).unwrap();
        let mut rest = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        stream.read_exact(&mut rest).unwrap();
        stream.write_all(name.as_bytes()).unwrap();
    })
}

#[test]
fn a_file_of_nginx_chooses_by_the_name() {
    both(|has_ring| {
        let (one, two, three) = (greeted_by("one"), greeted_by("two"), greeted_by("three"));
        let front = nobody();
        let text = format!(
            "events {{ worker_connections 1024; }}
            stream {{
                map $ssl_preread_server_name $to {{
                    hostnames;
                    a.example.com one;
                    *.example.com two;
                    default {three};
                }}
                upstream one {{ server {one}; }}
                upstream two {{ server {two}; }}
                server {{
                    listen {front};
                    ssl_preread on;
                    proxy_pass $to;
                }}
            }}"
        );
        let _server = Server::begin(&text, &[], has_ring);
        for (name, wanted) in [("a.example.com", "one"), ("b.example.com", "two"), ("c.b.example.com", "two"), ("example.net", "three")] {
            let said = exchange(visit(front), &greeting(name)).unwrap();
            assert_eq!(String::from_utf8_lossy(&said), wanted, "{name}");
        }
    });
}

#[test]
fn a_file_of_haproxy_sends_connections_on_by_name_and_by_port() {
    both(|has_ring| {
        let (names, everybody, closed) = (nobody(), nobody(), nobody());
        let (shop, apps, back) = (named("shop"), named("apps"), echo());
        let config = format!(
            "defaults\nmode tcp\nfrontend names\nbind :{}\ntcp-request inspect-delay 5s\n\
             tcp-request content accept if {{ req_ssl_hello_type 1 }}\nuse_backend shop if {{ req_ssl_sni -i shop.test }}\n\
             use_backend apps if {{ req.ssl_sni -m end .apps.test }}\nbackend shop\nserver a {shop}\nbackend apps\nserver a {apps}\n\
             listen db\nbind :{}\nserver a {back} check\n\
             listen closed\nbind :{}\ntcp-request connection reject if {{ src 127.0.0.0/8 }}\nserver a {back}\n",
            names.port(),
            everybody.port(),
            closed.port()
        );
        let _front = Server::begin(&config, &[], has_ring);
        for (name, server) in [("shop.test", "shop"), ("a.apps.test", "apps")] {
            let bytes = greeting(name);
            assert!(exchange(visit(names), &bytes).unwrap() == [server.as_bytes(), &bytes].concat(), "{name}");
        }
        assert_eq!(exchange(visit(names), &greeting("other.test")).unwrap_or_default(), b"");
        assert_eq!(exchange(visit(everybody), b"select 1").unwrap(), b"select 1");
        assert_eq!(exchange(visit(closed), b"select 1").unwrap_or_default(), b"");
    });
}
