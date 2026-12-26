//! Runs the server in front of a small application and checks what clients, the application and the log get.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const RULES: &str = r#"
SecRuleEngine On
SecRule ARGS "@contains attack" "id:1,phase:2,deny,status:403,log,msg:'An attack'"
SecRule REQUEST_FILENAME "@streq /old" "id:2,phase:1,redirect:https://example.org/new,status:302,nolog"
SecRule REQUEST_FILENAME "@streq /drop" "id:3,phase:1,drop,nolog"
SecRule RESPONSE_STATUS "@streq 500" "id:4,phase:3,deny,status:503,log,msg:'A broken application'"
"#;

/// The body the application sends for a size. Two bodies differ from their first bytes on.
fn body(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 31 + size) as u8).collect()
}

/// An application that keeps its connections open. The path says what it answers.
struct Application {
    address: SocketAddr,
    /// The request heads it got.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Application {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let application = Self { address: listener.local_addr().unwrap(), seen: Arc::default() };
        let seen = application.seen.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let seen = seen.clone();
                thread::spawn(move || serve(stream.unwrap(), &seen));
            }
        });
        application
    }

    fn saw(&self, text: &str) -> bool {
        self.seen.lock().unwrap().iter().any(|head| head.contains(text))
    }
}

/// The body that follows this head.
fn content(head: &str, from: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let small = head.to_ascii_lowercase();
    let mut body = Vec::new();
    if let Some(length) = small.lines().find_map(|line| line.strip_prefix("content-length: ")) {
        body.resize(length.parse().unwrap(), 0);
        from.read_exact(&mut body)?;
    } else if small.contains("\r\ntransfer-encoding: chunked\r\n") {
        loop {
            let mut line = String::new();
            from.read_line(&mut line)?;
            let length = usize::from_str_radix(line.trim_end(), 16).unwrap_or_else(|_| panic!("{line:?} is no length"));
            let mut chunk = vec![0; length + 2];
            from.read_exact(&mut chunk)?;
            assert!(chunk.ends_with(b"\r\n"));
            body.extend_from_slice(&chunk[..length]);
            if length == 0 {
                break;
            }
        }
    }
    Ok(body)
}

fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn serve(mut stream: TcpStream, seen: &Mutex<Vec<String>>) {
    stream.set_nodelay(true).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if !matches!(reader.read_line(&mut head), Ok(1..)) {
                return;
            }
        }
        let path = head.split(' ').nth(1).unwrap().split('?').next().unwrap().to_owned();
        let (kind, number) = path[1..].split_once('/').unwrap_or((&path[1..], ""));
        let size = number.parse().unwrap_or(0);
        if kind == "early" {
            // It does not wait for a body that it will not take.
            let _ = stream.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 3\r\n\r\nno!");
            seen.lock().unwrap().push(head);
            thread::sleep(Duration::from_millis(300));
            return;
        }
        if kind == "upgrade" {
            stream.write_all(b"HTTP/1.1 101 Go\r\nConnection: Upgrade\r\nUpgrade: shout\r\n\r\nHI").unwrap();
            seen.lock().unwrap().push(head);
            let mut heard = [0; 1000];
            while let Ok(count @ 1..) = reader.read(&mut heard) {
                heard[..count].make_ascii_uppercase();
                stream.write_all(&heard[..count]).unwrap();
            }
            return;
        }
        let Ok(sent) = content(&head, &mut reader) else { return };
        let (status, length, content) = match kind {
            "status" => (number.to_owned(), Some(0), Vec::new()),
            "head" => ("200".to_owned(), Some(head.len()), head.clone().into_bytes()),
            "echo" => ("200".to_owned(), Some(sent.len()), sent),
            "chunks" => ("200".to_owned(), None, chunked(&body(size), 1 + size / 7)),
            "until-close" => ("200".to_owned(), None, body(size)),
            "cut" => ("200".to_owned(), Some(size), body(size)[..size / 2].to_vec()),
            "more" => ("200".to_owned(), Some(size), body(size + 100)),
            _ => ("200".to_owned(), Some(size), body(size)),
        };
        let mut answer = format!("HTTP/1.1 {status} Fine\r\nX-Application: yes\r\n").into_bytes();
        if let Some(length) = length {
            answer.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        } else if kind == "chunks" {
            answer.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        answer.extend_from_slice(b"\r\n");
        if !head.starts_with("HEAD ") {
            answer.extend_from_slice(&content);
        }
        seen.lock().unwrap().push(head);
        let sent = if kind == "pieces" {
            // Some end within the head, and some right after it.
            let (head, content) = answer.split_at(answer.len() - content.len());
            let mut pieces = head.chunks(20).chain(content.chunks(1 + size / 5));
            pieces.try_for_each(|piece| {
                thread::sleep(Duration::from_micros(300));
                stream.write_all(piece)
            })
        } else {
            stream.write_all(&answer)
        };
        // `last` closes without a warning, as applications do when they restart.
        if sent.is_err() || matches!(kind, "last" | "cut" | "until-close") {
            return;
        }
    }
}

struct Server {
    address: SocketAddr,
    process: Child,
    log: Arc<Mutex<String>>,
    guarded: bool,
}

impl Server {
    fn start(application: &Application, rules: Option<&str>) -> Self {
        Self::answering(&application.address.to_string(), rules)
    }

    /// Starts it in front of an address or a folder.
    fn answering(origin: &str, rules: Option<&str>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_jetgate"));
        command.args(["127.0.0.1:0", origin, "2"]);
        if let Some(rules) = rules {
            let file = format!("{}/{}.conf", env!("CARGO_TARGET_TMPDIR"), origin.replace(['/', ':'], "-"));
            fs::write(&file, rules).unwrap();
            command.arg(file);
        }
        let mut process = command.stderr(Stdio::piped()).spawn().unwrap();
        let mut stderr = BufReader::new(process.stderr.take().unwrap());
        let mut first = String::new();
        while !first.starts_with("listening") {
            first.clear();
            assert!(stderr.read_line(&mut first).unwrap() > 0, "the server ended before it listened");
        }
        let address = first.trim().strip_prefix("listening on ").and_then(|a| a.parse().ok()).expect(&first);
        let log = Arc::new(Mutex::new(String::new()));
        let lines = log.clone();
        thread::spawn(move || stderr.lines().for_each(|l| *lines.lock().unwrap() += &(l.unwrap() + "\n")));
        Self { address, process, log, guarded: rules.is_some() }
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    }

    /// Sends this and returns all that comes back until the server closes.
    fn send(&self, raw: &str) -> Vec<u8> {
        let mut stream = self.connect();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut answer = Vec::new();
        if let Err(e) = stream.read_to_end(&mut answer) {
            panic!("{e} after {} bytes of the answer to {:?}", answer.len(), raw.lines().next());
        }
        answer
    }

    /// The status and the body of the answer to one request.
    fn get(&self, target: &str) -> (u16, Vec<u8>) {
        parts(&self.send(&request(target, "Connection: close\r\n")))
    }

    fn logged(&self, text: &str) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if self.log.lock().unwrap().contains(text) {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let ended = self.process.try_wait().unwrap();
        if thread::panicking() {
            eprintln!("the server ended: {ended:?}, its log:\n{}", self.log.lock().unwrap_or_else(|e| e.into_inner()));
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
        assert!(ended.is_none() || thread::panicking(), "the server ended by itself: {ended:?}");
    }
}

fn request(target: &str, more: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: example.org\r\n{more}\r\n")
}

/// Reads the answer that comes next, which has a length.
fn next_answer(from: &mut impl BufRead) -> (u16, Vec<u8>) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(from.read_line(&mut head).unwrap() > 0, "the connection ended after {head:?}");
    }
    let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: ")).expect(&head);
    let mut body = vec![0; length.parse().unwrap()];
    from.read_exact(&mut body).unwrap();
    (head[9..12].parse().unwrap(), body)
}

fn parts(answer: &[u8]) -> (u16, Vec<u8>) {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").expect("an answer with a head") + 4;
    let (head, mut body) = (std::str::from_utf8(&answer[..end]).unwrap(), &answer[end..]);
    let body = if head.contains("\r\ntransfer-encoding: chunked\r\n") { content(head, &mut body).unwrap() } else { body.to_vec() };
    (head[9..12].parse().unwrap(), body)
}

#[test]
fn bodies_arrive_unchanged() {
    let application = Application::start();
    let server = Server::start(&application, None);
    for size in [0, 1, 1000, 65_536, 131_072, 3_000_000] {
        assert!(server.get(&format!("/bytes/{size}")) == (200, body(size)), "{size} bytes");
        assert!(server.get(&format!("/until-close/{size}")) == (200, body(size)), "{size} bytes without a length");
    }
}

#[test]
fn answers_of_every_length_share_a_connection() {
    let application = Application::start();
    let server = Server::start(&application, None);
    // Where the server changes the way it passes an answer on: around the sizes of its buffers, and where a pipe starts.
    let limits = [0, 3_500, 13_800, 20_000, 20_480, 30_000, 65_536, 300_000];
    let sizes = limits.iter().flat_map(|&limit| (0..12).map(move |n| limit + n * 17));
    // One size after another in this order would only seldom follow one that is very different.
    let mut sizes: Vec<usize> = sizes.collect();
    sizes.sort_by_key(|size| size * 7919 % 101);
    for kind in ["bytes", "pieces"] {
        let stream = server.connect();
        let mut answers = BufReader::new(stream.try_clone().unwrap());
        for size in &sizes {
            (&stream).write_all(request(&format!("/{kind}/{size}"), "").as_bytes()).unwrap();
            assert!(next_answer(&mut answers) == (200, body(*size)), "{size} {kind}");
        }
    }
}

#[test]
fn an_answer_longer_than_announced_harms_no_other() {
    let application = Application::start();
    let server = Server::start(&application, None);
    for size in [10, 5_000, 25_000, 100_000] {
        let answer = server.send(&(request(&format!("/more/{size}"), "") + &request("/bytes/9", "Connection: close\r\n")));
        let (_, rest) = parts(&answer);
        assert!(rest.starts_with(&body(size + 100)[..size]) && parts(&rest[size..]) == (200, body(9)), "{size} bytes");
        assert!(server.get("/bytes/8") == (200, body(8)));
    }
}

#[test]
fn a_client_may_send_ahead_and_stop_sending() {
    let application = Application::start();
    let server = Server::start(&application, None);
    // Far more than the server reads ahead.
    let count = 10_000;
    let stream = server.connect();
    thread::scope(|scope| {
        scope.spawn(|| {
            let requests: String = (0..count).map(|n| request(&format!("/bytes/{}", n % 300), "")).collect();
            (&stream).write_all(requests.as_bytes()).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let mut answers = BufReader::new(&stream);
        (0..count).for_each(|n| assert!(next_answer(&mut answers) == (200, body(n % 300)), "answer {n}"));
        assert_eq!(answers.read_to_end(&mut Vec::new()).unwrap(), 0);
    });
}

#[test]
fn slow_clients_hold_up_nobody() {
    let application = Application::start();
    let server = Server::start(&application, None);
    // More than a socket takes at once.
    let size = 6_000_000;
    let slow: Vec<TcpStream> = (0..16).map(|_| server.connect()).collect();
    slow.iter().for_each(|mut stream| stream.write_all(request(&format!("/bytes/{size}"), "").as_bytes()).unwrap());
    let waiting: Vec<TcpStream> = (0..300).map(|_| server.connect()).collect();
    let start = Instant::now();
    for size in 0..300 {
        assert!(server.get(&format!("/bytes/{size}")) == (200, body(size)));
    }
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    let expected = body(size);
    for stream in &slow {
        assert!(next_answer(&mut BufReader::new(stream)) == (200, expected.clone()));
    }
    for mut stream in waiting {
        stream.write_all(request("/bytes/5", "").as_bytes()).unwrap();
        assert!(next_answer(&mut BufReader::new(stream)) == (200, body(5)));
    }
}

#[test]
fn requests_may_come_together_or_in_pieces() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let sizes = [1000, 65_536, 0, 7];
    let all: String = sizes.iter().map(|size| request(&format!("/bytes/{size}"), "")).collect();
    let mut answer = &server.send(&(all + &request("/bytes/5", "Connection: close\r\n")))[..];
    for size in sizes.into_iter().chain([5]) {
        let (status, rest) = parts(answer);
        assert!(status == 200 && rest.starts_with(&body(size)), "{size} bytes in the row");
        answer = &answer[answer.len() - rest.len() + size..];
    }
    assert!(answer.is_empty());

    let mut stream = server.connect();
    for byte in request("/bytes/1000", "Connection: close\r\n").bytes() {
        stream.write_all(&[byte]).unwrap();
    }
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    assert!(parts(&answer) == (200, body(1000)));
}

#[test]
fn heads_follow_the_rules() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let end = "Host: example.org\r\nConnection: close\r\n\r\n";
    assert_eq!(parts(&server.send(&format!("HEAD /bytes/1000 HTTP/1.1\r\n{end}"))), (200, Vec::new()));
    for status in [204, 304, 404] {
        assert_eq!(server.get(&format!("/status/{status}")), (status, Vec::new()));
    }
    let (_, seen) = parts(&server.send(&request("/head", "Connection: close, X-Secret\r\nX-Secret: 1\r\nAccept: a/b\r\n")));
    assert_eq!(String::from_utf8(seen).unwrap(), "GET /head HTTP/1.1\r\nHost: example.org\r\nAccept: a/b\r\n\r\n");
    let two_lengths = "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n";
    assert_eq!(parts(&server.send(&request("/smuggled", two_lengths))).0, 400);
    let endless = format!("GET /long HTTP/1.1\r\nX: {}", "x".repeat(8 << 10));
    assert_eq!(parts(&server.send(&endless[..8 << 10])).0, 431);
    assert!(!application.saw("/smuggled") && !application.saw("/long"));
}

#[test]
fn an_application_may_close_its_connections() {
    let application = Application::start();
    let server = Server::start(&application, None);
    for _ in 0..50 {
        assert!(server.get("/last/1000") == (200, body(1000)));
    }
    let answer = server.send(&request("/cut/1000", ""));
    assert!(parts(&answer) == (200, body(1000)[..500].to_vec()), "a response that was cut off must not look complete");
    assert!(server.get("/bytes/9") == (200, body(9)));
}

/// Many clients at once, some of which hang up early, and with a firewall also attackers.
fn crowd(server: &Server) {
    let requests = std::env::var("REQUESTS").ok().map_or(20, |n| n.parse().unwrap());
    thread::scope(|scope| {
        for client in 0..32 {
            scope.spawn(move || {
                for n in 0..requests {
                    let size = 1 + (client * 977 + n * 6007) % 100_000;
                    if n % 5 == 4 {
                        server.connect().write_all(request(&format!("/bytes/{size}"), "").as_bytes()).unwrap();
                    } else if !server.guarded || n % 3 > 0 {
                        assert!(server.get(&format!("/bytes/{size}?n={n}")) == (200, body(size)), "{size} bytes");
                    } else {
                        assert_eq!(server.get(&format!("/bytes/{size}?n=attack")), (403, Vec::new()));
                    }
                }
            });
        }
    });
}

#[test]
fn clients_never_get_the_answer_of_another() {
    let application = Application::start();
    crowd(&Server::start(&application, None));
}

#[test]
fn the_firewall_stops_attacks_and_says_why() {
    let application = Application::start();
    let server = Server::start(&application, Some(RULES));
    assert!(server.get("/bytes/1000?q=hello") == (200, body(1000)));
    assert_eq!(server.get("/bytes/1000?q=an%20attack"), (403, Vec::new()));
    assert!(server.logged("client 127.0.0.1") && server.logged("An attack"), "{}", server.log.lock().unwrap());
    let redirect = String::from_utf8(server.send(&request("/old", "Connection: close\r\n"))).unwrap();
    assert!(redirect.starts_with("HTTP/1.1 302") && redirect.contains("\r\nlocation: https://example.org/new\r\n"), "{redirect}");
    assert_eq!(server.send(&request("/drop", "")), b"");
    assert!(!application.saw("attack") && !application.saw("/old") && !application.saw("/drop"));
    assert_eq!(server.get("/status/500"), (503, Vec::new()));
    assert!(server.logged("A broken application"));
    crowd(&server);
}

#[test]
fn a_folder_answers_like_an_application() {
    let folder = format!("{}/folder", env!("CARGO_TARGET_TMPDIR"));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    // One that leaves with its head, one that does not, and one that no socket takes at once.
    let sizes = [9, 16_385, 3_000_000];
    sizes.iter().for_each(|size| fs::write(format!("{folder}/{size}.bin"), body(*size)).unwrap());
    fs::write(format!("{folder}/403.html"), "refused").unwrap();
    let server = Server::answering(&folder, Some(RULES));

    let all: String = sizes.iter().map(|size| request(&format!("/{size}.bin"), "")).collect();
    let mut answer = &server.send(&(all + &request("/none", "Connection: close\r\n")))[..];
    for size in sizes {
        let (status, rest) = parts(answer);
        assert!(status == 200 && rest.starts_with(&body(size)), "{size} bytes in the row");
        let head = String::from_utf8_lossy(&answer[..answer.len() - rest.len()]).into_owned();
        assert!(head.contains(&format!("\r\ncontent-length: {size}\r\n")) && head.contains(" GMT\r\n"), "{head}");
        answer = &answer[answer.len() - rest.len() + size..];
    }
    assert_eq!(parts(answer), (404, Vec::new()));
    let end = "Host: example.org\r\nConnection: close\r\n\r\n";
    assert_eq!(parts(&server.send(&format!("HEAD /3000000.bin HTTP/1.1\r\n{end}"))), (200, Vec::new()));
    assert_eq!(server.get("/9.bin?q=an%20attack"), (403, b"refused".to_vec()));
    assert!(server.logged("An attack"));
}

fn post(target: &str, more: &str, body: &[u8]) -> Vec<u8> {
    let mut raw = format!("POST {target} HTTP/1.1\r\nHost: example.org\r\n{more}\r\n").into_bytes();
    raw.extend_from_slice(body);
    raw
}

/// Sends a request in two halves, so that what is cut comes in more than one piece, and returns the answer.
fn send_in_halves(server: &Server, raw: &[u8], cut: usize) -> (u16, Vec<u8>) {
    let mut stream = server.connect();
    let mut from = stream.try_clone().unwrap();
    let (first, second) = raw.split_at(cut.min(raw.len()));
    let answer = thread::scope(|scope| {
        let reading = scope.spawn(move || {
            let mut answer = Vec::new();
            from.read_to_end(&mut answer).map(|_| answer)
        });
        stream.write_all(first).unwrap();
        thread::sleep(Duration::from_millis(5));
        // Whoever refuses a body need not read it.
        let _ = stream.write_all(second);
        reading.join().unwrap()
    });
    parts(&answer.unwrap())
}

#[test]
fn bodies_reach_the_application() {
    let application = Application::start();
    for rules in [None, Some(RULES)] {
        let server = Server::start(&application, rules);
        for size in [0, 1, 1000, 3500, 5000, 100_000, 3_000_000] {
            let sent = body(size);
            let end = "Connection: close\r\n";
            let plain = post("/echo", &format!("{end}Content-Length: {size}\r\n"), &sent);
            for cut in [60, 100, 150, 2000] {
                assert!(send_in_halves(&server, &plain, cut) == (200, sent.clone()), "{size} bytes, cut at {cut}");
            }
            for chunk in [7, 1000, 70_000].into_iter().filter(|chunk| size / chunk < 20_000) {
                let raw = post("/echo", &format!("{end}Transfer-Encoding: chunked\r\n"), &chunked(&sent, chunk));
                assert!(send_in_halves(&server, &raw, 130) == (200, sent.clone()), "{size} bytes in chunks of {chunk}");
            }
        }
        // A connection goes on after a body, also after one that nobody read.
        let mut stream = server.connect();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        for size in [10, 4000, 0, 50_000, 10] {
            stream.write_all(&post("/echo", &format!("Content-Length: {size}\r\n"), &body(size))).unwrap();
            stream.write_all(request("/bytes/20", "").as_bytes()).unwrap();
            assert!(next_answer(&mut reader) == (200, body(size)));
            assert!(next_answer(&mut reader) == (200, body(20)));
        }
    }
}

#[test]
fn the_firewall_reads_bodies() {
    let application = Application::start();
    let server = Server::start(&application, Some(RULES));
    let form = "Connection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    let send = |body: &[u8]| {
        let plain = post("/echo", &format!("{form}Content-Length: {}\r\n", body.len()), body);
        let in_chunks = post("/echo", &format!("{form}Transfer-Encoding: chunked\r\n"), &chunked(body, 3));
        let answers = [send_in_halves(&server, &plain, 160), send_in_halves(&server, &in_chunks, 160)];
        assert!(answers[0] == answers[1]);
        answers.into_iter().next().unwrap()
    };
    assert_eq!(send(b"q=hello"), (200, b"q=hello".to_vec()));
    assert_eq!(send(b"q=an+attack"), (403, Vec::new()));
    assert!(!application.saw("attack"));
}

#[test]
fn clients_may_ask_before_they_send() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let mut stream = server.connect();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    for _ in 0..2 {
        stream.write_all(&post("/echo", "Expect: 100-continue\r\nContent-Length: 5\r\n", b"")).unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "HTTP/1.1 100 Continue\r\n");
        reader.read_line(&mut line).unwrap();
        stream.write_all(b"hello").unwrap();
        assert_eq!(next_answer(&mut reader), (200, b"hello".to_vec()));
    }
    assert!(!application.saw("Expect"));
}

#[test]
fn an_application_may_answer_before_it_has_the_body() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let size = 20_000_000;
    let raw = post("/early", &format!("Content-Length: {size}\r\n"), &body(size));
    assert_eq!(send_in_halves(&server, &raw, 1000), (413, b"no!".to_vec()));
}

#[test]
fn answers_come_in_chunks() {
    let application = Application::start();
    let server = Server::start(&application, None);
    for size in [0, 1, 100, 5000, 40_000, 2_000_000] {
        for kind in ["chunks", "until-close"] {
            assert!(server.get(&format!("/{kind}/{size}")) == (200, body(size)), "{kind}/{size}");
            let old = format!("GET /{kind}/{size} HTTP/1.0\r\n\r\n");
            let answer = server.send(&old);
            assert!(!String::from_utf8_lossy(&answer).contains("chunked") && parts(&answer) == (200, body(size)), "{kind}/{size}");
        }
    }
}

#[test]
fn a_connection_can_change_its_protocol() {
    let application = Application::start();
    for rules in [None, Some(RULES)] {
        let server = Server::start(&application, rules);
        let mut stream = server.connect();
        // The first words may come together with the request.
        stream.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: shout\r\n").as_bytes()).unwrap();
        stream.write_all(b"one ").unwrap();
        let (mut heard, from) = (Vec::new(), stream.try_clone().unwrap());
        let mut hear = |text: &str| {
            while !heard.ends_with(text.as_bytes()) {
                let mut more = [0; 100];
                let count = (&from).read(&mut more).unwrap();
                assert!(count > 0, "{:?}", String::from_utf8_lossy(&heard));
                heard.extend_from_slice(&more[..count]);
            }
            String::from_utf8_lossy(&heard).into_owned()
        };
        let head = hear("\r\n\r\nHIONE ");
        assert!(head.starts_with("HTTP/1.1 101 ") && head.contains("\r\nupgrade: shout\r\n"), "{head}");
        stream.write_all(b"two").unwrap();
        hear("TWO");
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0; 10]).unwrap(), 0);
        // Whoever does not ask for it gets nothing of the kind.
        assert_eq!(server.get("/upgrade").0, 502);
    }
}
