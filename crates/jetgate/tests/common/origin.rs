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
        super::room_for_sockets();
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
                        // Another program on the machine may ask every new port who is there. That is no part of a test.
                        if head.contains("\r\nUser-Agent: Go-http-client/") {
                            return;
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

    /// It has this file, whatever it is asked for.
    pub fn with(held: &Arc<Mutex<Held>>) -> Self {
        let held = held.clone();
        Self::new(move |head, _, stream| {
            let now = held.lock().unwrap().clone();
            now.serve(head, stream);
        })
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

/// So large are the parts that `film` is kept in.
pub const PART: usize = 64 << 10;

/// A file as an application has it.
#[derive(Clone)]
pub struct Held {
    pub name: &'static str,
    pub lines: String,
    pub body: Arc<Vec<u8>>,
}

impl Held {
    pub fn new(name: &'static str, lines: &str, body: Vec<u8>) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self { name, lines: lines.to_owned(), body: Arc::new(body) }))
    }

    /// Answers with it, or with the part that is asked for, as every server for files does.
    pub fn serve(&self, head: &str, stream: &mut TcpStream) {
        let tag = format!("\"{}\"", self.name);
        let lines = format!("{}ETag: {tag}\r\nAccept-Ranges: bytes\r\n", self.lines);
        if field(head, "if-none-match").is_some_and(|known| known == tag) {
            return reply(stream, 304, &lines, b"");
        }
        let total = self.body.len();
        match field(head, "range").filter(|_| field(head, "if-range").is_none_or(|known| known == tag)) {
            None => reply(stream, 200, &lines, &self.body),
            Some(range) => {
                let (from, last) = range.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let from: usize = from.parse().unwrap_or_else(|_| total - last.parse::<usize>().unwrap());
                if from >= total {
                    return reply(stream, 416, &format!("Content-Range: bytes */{total}\r\n"), b"no such part");
                }
                let end = last.parse().map_or(total, |last: usize| (last + 1).min(total));
                reply(stream, 206, &format!("{lines}Content-Range: bytes {from}-{}/{total}\r\n", end - 1), &self.body[from..end]);
            }
        }
    }
}

/// A line of a head.
pub fn field<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    head.lines().filter_map(|line| line.split_once(": ")).find(|(name, _)| name.eq_ignore_ascii_case(wanted)).map(|(_, value)| value)
}

/// A site with a large file that the cache keeps in parts.
pub fn film() -> (Origin, String) {
    let origin = Origin::with(&Held::new("one", "Cache-Control: max-age=600\r\n", body(20 * PART + 9)));
    let lines = format!("cache 1m\ncache-parts 64KB\napp {}", origin.address);
    (origin, lines)
}

/// Asks for all of that file and for ranges of it, over HTTP/2 or HTTP/3.
pub fn check_film(origin: &Origin, get: &mut impl FnMut(&[(&str, &str)]) -> Answer) {
    let all = body(20 * PART + 9);
    for _ in 0..2 {
        let answer = get(&[]);
        assert_eq!((answer.status(), answer.field("content-length")), ("200", &*all.len().to_string()));
        assert!(answer.is_over && answer.reset.is_none() && answer.body == all);
    }
    for (range, from, end) in [("bytes=65530-65540", 65_530, 65_541), ("bytes=-3", all.len() - 3, all.len()), ("bytes=9-", 9, all.len())] {
        let answer = get(&[("range", range)]);
        assert!(answer.status() == "206" && answer.body == all[from..end], "{range}");
    }
    assert_eq!(get(&[("if-none-match", "\"one\"")]).status(), "304");
    assert_eq!(origin.count("/film"), 21);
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
            assert!(start.elapsed() < super::PATIENCE, "no {text:?} in {:?}", self.0.lock().unwrap());
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until an application has begun to send this, and gets rid of no more of it.
    #[track_caller]
    pub fn wait_until_stuck(&self, path: &str) {
        let start = Instant::now();
        let count = || self.0.lock().unwrap().iter().filter(|line| line.strip_prefix("a part of ") == Some(path)).count();
        let mut known = 0;
        while known == 0 || count() != known {
            assert!(start.elapsed() < super::PATIENCE, "still waiting for {path} to stall after {known} parts");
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
        let times = [("/two", 2), ("/ten", 10)].into_iter().find(|(part, _)| path.contains(part)).map_or(1, |(_, times)| times);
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

/// A frame of WebSocket as a visitor sends it, with this first byte: 0x81 is a whole text, 0x82 whole binary content.
pub fn frame(first: u8, content: &[u8]) -> Vec<u8> {
    let mask = [7, 99, 0, 250];
    let mut frame = vec![first];
    match content.len() {
        length @ ..126 => frame.push(0x80 | length as u8),
        length @ 126..65_536 => {
            frame.push(0x80 | 126);
            frame.extend((length as u16).to_be_bytes());
        }
        length => {
            frame.push(0x80 | 127);
            frame.extend((length as u64).to_be_bytes());
        }
    }
    frame.extend(mask);
    frame.extend(content.iter().zip(mask.iter().cycle()).map(|(byte, mask)| byte ^ mask));
    frame
}

/// Reads a frame of WebSocket from either side: its first byte, and its content without the mask. Nothing at the end of the connection.
pub fn next_frame(from: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut head = [0; 2];
    from.read_exact(&mut head).ok()?;
    let length = match head[1] & 0x7f {
        126 => {
            let mut long = [0; 2];
            from.read_exact(&mut long).ok()?;
            usize::from(u16::from_be_bytes(long))
        }
        127 => {
            let mut long = [0; 8];
            from.read_exact(&mut long).ok()?;
            u64::from_be_bytes(long) as usize
        }
        short => usize::from(short),
    };
    let mut mask = [0; 4];
    if head[1] & 0x80 != 0 {
        from.read_exact(&mut mask).ok()?;
    }
    let mut content = vec![0; length];
    from.read_exact(&mut content).ok()?;
    content.iter_mut().zip(mask.iter().cycle()).for_each(|(byte, mask)| *byte ^= mask);
    Some((head[0], content))
}

/// How a test writes down a frame: its first byte, the number in a close frame, and the content, or its length if it is long.
pub fn noted((first, content): &(u8, Vec<u8>)) -> String {
    match content[..] {
        [high, low, ref reason @ ..] if first & 15 == 8 => {
            format!("{first:x} {} {}", u16::from_be_bytes([high, low]), reason.escape_ascii())
        }
        _ if content.len() > 200 => format!("{first:x} {} bytes", content.len()),
        _ => format!("{first:x} {}", content.escape_ascii()),
    }
}

/// An application that speaks WebSocket. It notes every frame that comes and says each message back. After `/packed` it packs messages,
/// after `/strange` it has agreed on something that nobody knows, and after `/half` it has begun to say something and never ends it.
pub fn talker() -> (Origin, Notes) {
    let notes = Notes::default();
    let own = notes.clone();
    let origin = Origin::new(move |head, _, stream| {
        let path = target(head);
        let more = match path {
            "/packed" => "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=15\r\n",
            "/strange" => "Sec-WebSocket-Extensions: x-own\r\n",
            _ => "",
        };
        let head = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n{more}\r\n");
        let start = if path == "/half" { &b"\x81\x0ahello"[..] } else { b"\x81\x02HI" };
        stream.write_all(&[head.as_bytes(), start].concat()).unwrap();
        let mut from = BufReader::new(stream.try_clone().unwrap());
        while let Some(frame) = next_frame(&mut from) {
            own.add(&format!("{path} {}", noted(&frame)));
            if let (first, content @ [_, ..]) = (frame.0, &frame.1[..])
                && first & 15 < 8
                && content.len() < 126
            {
                let _ = stream.write_all(&[&[first, content.len() as u8], content].concat());
            }
        }
        own.add(&format!("{path} is over"));
    });
    (origin, notes)
}
