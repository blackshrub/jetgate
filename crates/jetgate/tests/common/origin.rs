//! An application that answers as a test says.
use super::{Answer, Server, body, content};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

pub fn target(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

/// An application that answers as the test says, and remembers what it was asked.
pub struct Origin {
    pub address: SocketAddr,
    pub seen: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    /// The test gets the head of a request and how many came before it for the same target.
    pub fn new(reply: impl Fn(&str, usize, &mut TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Self { address: listener.local_addr().unwrap(), seen: Arc::default() };
        let (all, reply) = (origin.seen.clone(), Arc::new(reply));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, all, reply) = (stream.unwrap(), all.clone(), reply.clone());
                thread::spawn(move || {
                    stream.set_nodelay(true).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if !matches!(reader.read_line(&mut head), Ok(1..)) {
                                return;
                            }
                        }
                        let Ok(body) = content(&head, &mut reader) else { return };
                        let count = {
                            let mut all = all.lock().unwrap();
                            all.push(format!("{head}{}", String::from_utf8_lossy(&body)));
                            all.iter().filter(|other| target(other) == target(&head)).count() - 1
                        };
                        reply(&head, count, &mut stream);
                    }
                });
            }
        });
        origin
    }

    /// The requests it got for a target.
    pub fn asked(&self, what: &str) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|head| target(head) == what).cloned().collect()
    }

    pub fn count(&self, what: &str) -> usize {
        self.asked(what).len()
    }
}

pub fn reply(stream: &mut TcpStream, status: u16, lines: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {status} Fine\r\n{lines}Content-Length: {}\r\n\r\n", body.len());
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}

/// What an application says about its work.
#[derive(Clone, Default)]
pub struct Notes(Arc<Mutex<Vec<String>>>);

impl Notes {
    pub fn add(&self, text: &str) {
        self.0.lock().unwrap().push(text.to_owned());
    }

    pub fn has(&self, text: &str) -> bool {
        self.0.lock().unwrap().iter().any(|line| line == text)
    }

    #[track_caller]
    pub fn wait(&self, text: &str) {
        let start = Instant::now();
        while !self.has(text) {
            assert!(start.elapsed() < Duration::from_secs(12), "no {text:?} in {:?}", self.0.lock().unwrap());
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until an application has begun to send this, and gets rid of no more of it.
    pub fn wait_until_stuck(&self, path: &str) {
        let count = || self.0.lock().unwrap().iter().filter(|line| line.strip_prefix("a part of ") == Some(path)).count();
        let mut known = 0;
        while known == 0 || count() != known {
            known = count();
            thread::sleep(Duration::from_millis(700));
        }
    }
}

/// An application that works on its answer for a while, and says how somebody has left it alone meanwhile. The second time it answers at
/// once.
pub fn worker() -> (Origin, Notes) {
    let notes = Notes::default();
    let all = notes.clone();
    let origin = Origin::new(move |head, count, stream| {
        let path = target(head).to_owned();
        let note = |what: &str| all.add(&format!("{path} {what}"));
        if count > 0 {
            return reply(stream, 200, "", b"again");
        }
        note("begins");
        stream.set_read_timeout(Some(Duration::from_millis(if path.contains("short") { 300 } else { 4000 }))).unwrap();
        // Nothing comes unless the server ends the connection.
        if stream.read(&mut [0]).is_ok() {
            return note("was told");
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let is_whole = (0..20).all(|_| {
            thread::sleep(Duration::from_millis(20));
            stream.write_all(format!("8000\r\n{}\r\n", "x".repeat(0x8000)).as_bytes()).is_ok()
        });
        note(if is_whole && stream.write_all(b"0\r\n\r\n").is_ok() { "has finished" } else { "was cut off" });
        stream.set_read_timeout(None).unwrap();
    });
    (origin, notes)
}

/// More than all the systems between an application and a visitor hold.
pub const LARGE: usize = 24_000_000;

/// The kernel holds less than usual for this side.
pub fn hold_little(stream: &TcpStream, option: i32) {
    let bytes = 32 * 1024;
    // SAFETY: the call only reads the number.
    let result = unsafe { libc::setsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, option, (&raw const bytes).cast(), 4) };
    assert_eq!(result, 0);
}

/// An application that sends large answers, and notes each part that it got rid of, and when it is done.
pub fn large_answers() -> (Origin, Notes) {
    let notes = Notes::default();
    let all = notes.clone();
    let origin = Origin::new(move |head, _, stream| {
        hold_little(stream, libc::SO_SNDBUF);
        let path = target(head).to_owned();
        // The kernel may hold one, on the way to jetgate and from there, but not two.
        let times = [("/two", 2), ("/ten", 10)].into_iter().find(|(start, _)| path.starts_with(start)).map_or(1, |(_, times)| times);
        let body = body(LARGE);
        let more = head.lines().find_map(|line| line.strip_prefix("X-Lines: ")).map(|line| format!("{line}\r\n")).unwrap_or_default();
        let is_chunked = path.contains("chunks");
        let length = if is_chunked { "Transfer-Encoding: chunked".to_owned() } else { format!("Content-Length: {}", times * body.len()) };
        let _ = write!(stream, "HTTP/1.1 200 OK\r\n{more}{length}\r\n\r\n");
        let is_whole = (0..times).flat_map(|_| body.chunks(100_000)).all(|piece| {
            let piece = if is_chunked { [format!("{:x}\r\n", piece.len()).as_bytes(), piece, b"\r\n"].concat() } else { piece.to_vec() };
            all.add(&format!("a part of {path}"));
            stream.write_all(&piece).is_ok()
        });
        let is_whole = is_whole && (!is_chunked || stream.write_all(b"0\r\n\r\n").is_ok());
        all.add(&format!("{path} {}", if is_whole { "is done" } else { "was cut off" }));
    });
    (origin, notes)
}

/// Two applications that say their name, and a site whose visitors stay with one of them. `site` is how the block of the site begins.
pub fn shop(site: &str, files: &[(&str, &str)]) -> ([Origin; 2], Server) {
    let origins = ["first", "second"].map(|name| Origin::new(move |_, _, stream| reply(stream, 200, "", name.as_bytes())));
    let [one, two] = origins.each_ref().map(|origin| origin.address);
    let config = format!("{site}\n rules off\n app shop\n}}\ngroup shop {{\n {one}\n {two}\n sticky shop-server\n}}\n");
    (origins, Server::with(&config, files))
}

/// Names and values.
pub type Fields<'a> = [(&'a str, &'a str)];

/// Checks that a visitor stays with the application that answered first, and gets the cookie once. `ask` sends a request for `/stay` with
/// these fields on a connection of its own, and `end` is how the line with the cookie ends.
pub fn check_stays(origins: &[Origin; 2], end: &str, ask: &dyn Fn(&Fields<'_>) -> Answer) {
    let first = ask(&[]);
    let (cookie, rest) = first.field("set-cookie").split_once(';').expect("a new visitor gets a cookie");
    assert_eq!(rest, format!(" Path=/; HttpOnly; SameSite=Lax{end}"));
    for _ in 0..20 {
        // Over HTTP/2 and HTTP/3, browsers send each cookie in a field of its own.
        let answer = ask(&[("cookie", "a=1"), ("cookie", cookie), ("cookie", "b=2")]);
        assert_eq!((answer.status(), &answer.body, answer.field("set-cookie")), ("200", &first.body, ""));
    }
    let mut counts = origins.each_ref().map(|origin| origin.count("/stay"));
    counts.sort_unstable();
    assert_eq!(counts, [0, 21]);
    let seen = origins.each_ref().map(|origin| origin.asked("/stay").concat().to_lowercase()).concat();
    assert_eq!(seen.matches("cookie: a=1; b=2\r\n").count(), 20, "{seen}");
    assert!(!seen.contains("shop-server"), "{seen}");
}

/// An application that speaks something else than HTTP. After `/ends` it is done and only listens, after `/stays` it is silent also when
/// its visitor is done, and after `/counts` it still has ten things to say then. It notes when it hears that a visitor is done.
pub fn switcher() -> (Origin, Notes) {
    let notes = Notes::default();
    let own = notes.clone();
    let origin = Origin::new(move |head, _, stream| {
        let path = target(head);
        let _ = stream.write_all(b"HTTP/1.1 101 Go\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nHI");
        if path == "/ends" {
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        }
        while matches!(stream.read(&mut [0; 100]), Ok(1..)) {}
        own.add(path);
        match path {
            "/stays" => thread::sleep(Duration::from_secs(6)),
            "/counts" => (0..10).for_each(|number| {
                thread::sleep(Duration::from_millis(100));
                let _ = stream.write_all(number.to_string().as_bytes());
            }),
            _ => {}
        }
    });
    (origin, notes)
}

/// The lines of a site for `switcher`, where a tunnel with only one side left soon ends. After `/ends` it would take an hour.
pub fn half_closed(origin: &Origin) -> String {
    format!("app http://{0}\ntimeout half-closed 600ms\n/ends {{ app http://{0}; timeout half-closed 1h }}", origin.address)
}
