//! Checks how the server finds out which applications are well, and how one of them is taken out for a while.
mod common;

use common::{
    PATIENCE, Server, has, next_answer,
    origin::{Origin, reply, target},
    request,
};
use std::{
    collections::HashSet,
    env, fs,
    io::{BufReader, ErrorKind, Read, Write},
    net::TcpStream,
    path::PathBuf,
    process::{self, Command},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

/// An application with a health that the test decides about. It says its port, and `/slow` takes until the test lets it go on.
struct Backend {
    origin: Origin,
    /// The status of `/health`.
    health: Arc<AtomicU32>,
    is_free: Arc<AtomicU32>,
}

impl Backend {
    fn new() -> Self {
        let (health, is_free) = (Arc::new(AtomicU32::new(200)), Arc::new(AtomicU32::new(0)));
        let (now, free) = (health.clone(), is_free.clone());
        let origin = Origin::new(move |head, _, stream| {
            let port = stream.local_addr().unwrap().port().to_string();
            match target(head) {
                "/health" => reply(stream, now.load(SeqCst) as u16, "", b"I am as I am"),
                "/upgrade" => {
                    let _ = stream.write_all(b"HTTP/1.1 101 Go\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nHI");
                    while matches!(stream.read(&mut [0; 100]), Ok(1..)) {}
                }
                "/events" => {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(head).and_then(|()| stream.write_all(b"a\r\ndata: HI\n\n\r\n"));
                    while matches!(stream.read(&mut [0; 100]), Ok(1..)) {}
                }
                path => {
                    while path == "/slow" && free.load(SeqCst) == 0 {
                        thread::sleep(Duration::from_millis(5));
                    }
                    reply(stream, 200, "", port.as_bytes());
                }
            }
        });
        Self { origin, health, is_free }
    }

    fn port(&self) -> String {
        self.origin.address.port().to_string()
    }

    fn address(&self) -> String {
        self.origin.address.to_string()
    }
}

/// A folder for what the server has to know after a restart, which is gone after the test.
struct State(PathBuf);

impl State {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("apps-state-{}-{}", process::id(), COUNT.fetch_add(1, SeqCst));
        Self(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name))
    }

    fn launch(&self, config: &str, has_ring: bool) -> Server {
        let mut variables = vec![("JETGATE_STATE", self.0.to_str().unwrap())];
        variables.extend((!has_ring).then_some(("JETGATE_WITHOUT_IO_URING", "1")));
        Server::launch(config, &[], &variables)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn site(lines: &str) -> String {
    format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp shop\n}}\ngroup shop {{\n{lines}\n}}\n")
}

/// Runs a command for this server: its answer, and what it says.
fn run(server: &Server, words: &[&str]) -> (i32, String) {
    // The process stands before the options.
    let (words, options) = words.split_at(words.iter().position(|word| word.starts_with("--")).unwrap_or(words.len()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_jetgate"));
    let run = command.args(words).arg(server.number.to_string()).args(options).output().unwrap();
    (run.status.code().unwrap(), String::from_utf8_lossy(&[run.stdout, run.stderr].concat()).into_owned())
}

/// How many requests are under way for each application, as scripts read it.
fn counted(server: &Server) -> Vec<u32> {
    let all = run(server, &["apps", "--json"]).1;
    all.split("\"requests\":").skip(1).map(|rest| rest.split('}').next().unwrap().parse().unwrap()).collect()
}

/// The ports of the applications that have answered so many requests, each on a connection of its own.
fn who(server: &Server, count: usize) -> Vec<String> {
    let mut all: Vec<String> = (0..count).map(|_| String::from_utf8(server.get("/").1).unwrap()).collect();
    all.sort();
    all.dedup();
    all
}

#[track_caller]
fn until(what: &str, is_so: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < PATIENCE, "{what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The value of a number that the server says about itself.
fn number(server: &Server, name: &str) -> f64 {
    let all = String::from_utf8(server.get("/numbers").1).unwrap();
    let line = all.lines().find(|line| line.starts_with(name)).unwrap_or_else(|| panic!("no {name} in\n{all}"));
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

#[test]
fn what_one_worker_finds_out_all_of_them_know() {
    let good = Backend::new();
    let closed = "127.0.0.1:1";
    let lines = format!("{closed} failures 1 pause 60s\n{}", good.address());
    let config = site(&lines).replace("app shop", "/numbers metrics\napp shop");
    let server = Server::with(&config, &[]);
    assert_eq!(who(&server, 40), [good.port()]);
    let name = format!("jetgate_application_failures_total{{application=\"shop\",member=\"{closed}\",reason=\"unreachable\"}}");
    assert_eq!(number(&server, &name), 1.0, "both workers have tried it");
    let (code, said) = run(&server, &["apps"]);
    has(&said, &[closed, "shop", "left out", "more: nobody listens there", &good.address(), "well"]);
    assert_eq!(code, 0, "the other one can answer: {said}");
}

#[test]
fn a_backup_gets_the_next_request_but_never_repeats_an_order() {
    for has_ring in [true, false] {
        let first = Origin::new(|_, _, stream| {
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let backup = Backend::new();
        let lines = format!("{} failures 1 pause 60s\n{} backup", first.address, backup.address());
        let server = Server::begin(&site(&lines), &[], has_ring);
        let order = "POST /order HTTP/1.1\r\nHost: example.org\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbuy";
        assert_eq!(common::parts(&server.send(order)).0, 502);
        assert_eq!(server.get("/status"), (200, backup.port().into_bytes()));
        let received = first.asked("/order");
        assert_eq!(received.len(), 1);
        assert!(received[0].starts_with("POST /order ") && received[0].ends_with("\r\n\r\nbuy"));
        assert_eq!(backup.origin.count("/order"), 0);
        assert_eq!(first.count("/status"), 0);
    }
}

/// One that does not have a page is well: it is asked again for the next one, over the same connection.
#[test]
fn a_page_that_is_missing_is_no_failure() {
    let (connections, good) = (Arc::new(Mutex::new(HashSet::new())), Backend::new());
    let seen = connections.clone();
    let poor = Origin::new(move |head, _, stream| {
        seen.lock().unwrap().insert(thread::current().id());
        reply(stream, if target(head) == "/late" { 504 } else { 404 }, "", b"nothing here");
    });
    let lines = format!("{} failures 1 pause 60s\n{} backup", poor.address, good.address());
    let server = Server::with(&site(&lines).replace("app shop", "app shop\nretry 404 504"), &[]);
    let mut client = BufReader::new(server.connect());
    let mut ask = |path: &str| {
        client.get_mut().write_all(request(path, "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut client), (200, good.port().into_bytes()), "{path}");
    };
    (0..10).for_each(|_| ask("/page"));
    assert_eq!((poor.count("/page"), connections.lock().unwrap().len()), (10, 1));
    // This one is a failure.
    ["/late", "/page"].into_iter().for_each(&mut ask);
    assert_eq!((poor.count("/late"), poor.count("/page")), (1, 10));
}

#[test]
fn a_final_failure_reaches_the_visitor_and_counts_against_the_member() {
    for limit in ["tries 1", "within 10ms"] {
        let first = Origin::new(move |_, _, stream| {
            if limit.starts_with("within") {
                thread::sleep(Duration::from_millis(50));
            }
            reply(stream, 503, "Retry-After: 30\r\n", b"back soon");
        });
        let backup = Backend::new();
        let lines = format!("{} failures 1 pause 60s\n{} backup", first.address, backup.address());
        let config = site(&lines).replace("app shop", &format!("app shop\nretry 503 {limit}"));
        let server = Server::with(&config, &[]);
        let answer = common::ask(&server, "/shop", "");
        has(&answer.to_ascii_lowercase(), &["http/1.1 503 ", "retry-after: 30\r\n", "\r\n\r\nback soon"]);
        assert_eq!(backup.origin.count("/shop"), 0);
        assert_eq!(server.get("/status"), (200, backup.port().into_bytes()), "{limit}");
        assert_eq!(first.count("/status"), 0);
    }
}

#[test]
fn checks_say_who_gets_requests() {
    for has_ring in [true, false] {
        let (first, second) = (Backend::new(), Backend::new());
        first.health.store(503, SeqCst);
        let check = "check /health every 60ms within 5s host shop.test fails 2 passes 3";
        let state = State::new();
        let server = state.launch(&site(&format!("{}\n{}\n{check}", first.address(), second.address())), has_ring);
        assert!(server.logged(&format!("{} in the group shop gets no requests until its checks pass: ", first.address())));
        assert_eq!(who(&server, 10), [second.port()]);
        let (code, said) = run(&server, &["apps"]);
        has(&said, &["left out", "until its checks pass: ", "503"]);
        assert_eq!(code, 0, "{said}");
        let asked = &first.origin.asked("/health")[0];
        has(&asked.to_ascii_lowercase(), &["get /health http/1.1\r\n", "host: shop.test\r\n", "user-agent: jetgate-check\r\n"]);

        first.health.store(204, SeqCst);
        assert!(server.logged(&format!("{} in the group shop is back after ", first.address())));
        assert_eq!(who(&server, 10).len(), 2);

        // Nobody is well now. An answer of theirs is still better than none.
        first.health.store(500, SeqCst);
        second.health.store(500, SeqCst);
        until("one of them still counts as well", || run(&server, &["apps"]).0 == 1);
        has(&run(&server, &["apps"]).1, &["Nobody can answer for shop, so visitors get an error there."]);
        assert_eq!(server.get("/").0, 200);
    }
}

#[test]
fn reloading_keeps_consecutive_checks_of_the_same_member() {
    use std::sync::mpsc;

    // Hold each check until the last result is visible. A new configuration begins with a new request.
    let (tx, rx) = mpsc::channel();
    let origin = Origin::new(move |_, _, stream| {
        let (send, answer) = mpsc::channel();
        if tx.send(send).is_ok()
            && let Ok(status) = answer.recv_timeout(PATIENCE)
        {
            reply(stream, status, "", b"");
        }
    });
    let other = Backend::new();
    let config = site(&format!("{}\n{}\ncheck /health every 100ms within 10s fails 2 passes 2", origin.address, other.address()));
    let state = State::new();
    let server = state.launch(&config, true);
    let next = || rx.recv_timeout(PATIENCE).expect("a health check");
    let out = || run(&server, &["apps"]).1.contains("left out");
    let mut check = next();
    check.send(204).unwrap();
    check = next();
    for (status, was_out) in [(503, false), (204, true)] {
        check.send(status).unwrap();
        let old = next();
        assert_eq!(out(), was_out);
        let (ok, said) = server.change(&config.replace("rules off", &format!("rules off\nheader X-Test {status}")));
        assert!(ok, "{said}");
        check = next();
        drop(old);
        check.send(status).unwrap();
        check = next();
        assert_eq!(out(), !was_out);
    }
    let _ = check.send(204);
}

#[test]
fn a_check_without_a_path_only_opens_a_connection() {
    // At an address of its own, or another test gets the port as soon as it is free, and answers.
    let (listener, good) = (std::net::TcpListener::bind("127.0.0.3:0").unwrap(), Backend::new());
    let address = listener.local_addr().unwrap();
    let server = Server::with(&site(&format!("{address} backup\n{}\ncheck every 50ms fails 1 passes 1", good.address())), &[]);
    until("it does not count as well", || run(&server, &["apps"]).1.matches("  well").count() == 2);
    drop(listener);
    // Nobody listens there any more, or a check was waiting at that moment and is thrown out.
    assert!(server.logged(&format!("{address} in the group shop gets no requests until its checks pass: ")));
    assert_eq!(who(&server, 4), [good.port()]);
}

#[test]
fn an_answer_in_two_small_pieces_comes_at_once() {
    // Many programs write like this. Their kernel holds back the second piece until the first has been confirmed.
    let origin = Origin::new(|head, _, stream| {
        stream.set_nodelay(false).unwrap();
        let pieces = match target(head) {
            "/body" => ["HTTP/1.1 200 Fine\r\nContent-Length: 2\r\n\r\n", "HI"],
            _ => ["HTTP/1.1 200 Fine\r\n", "Content-Length: 2\r\n\r\nHI"],
        };
        let _ = pieces.iter().try_for_each(|piece| stream.write_all(piece.as_bytes()));
    });
    let server = Server::with(&site(&origin.address.to_string()), &[]);
    let mut visitor = BufReader::new(server.connect());
    let mut slowest_of_20 = |path| {
        let times = (0..20).map(|_| {
            let start = Instant::now();
            visitor.get_mut().write_all(request(path, "").as_bytes()).unwrap();
            assert_eq!(next_answer(&mut visitor), (200, b"HI".to_vec()));
            start.elapsed()
        });
        times.max().unwrap()
    };
    for path in ["/body", "/head"] {
        // By itself the kernel confirms after 40 ms. A busy machine may hold up a request as well, but not in each of five rounds.
        assert!((0..5).any(|_| slowest_of_20(path) < Duration::from_millis(30)), "{path} waits");
    }
}

#[test]
fn one_that_is_paused_finishes_what_it_has_begun() {
    for has_ring in [true, false] {
        let (first, second) = (Backend::new(), Backend::new());
        let state = State::new();
        let server = state.launch(&site(&format!("{}\n{} backup", first.address(), second.address())), has_ring);
        let mut slow = server.connect();
        slow.write_all(request("/slow", "Connection: close\r\n").as_bytes()).unwrap();
        let mut socket = server.connect();
        socket.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
        until("it has not got both", || first.origin.count("/slow") + first.origin.count("/upgrade") == 2);
        until("they are not counted", || run(&server, &["apps", "--json"]).1.contains("\"requests\":2"));

        // Its port is enough.
        let (code, said) = run(&server, &["pause", &first.port(), "--wait", "200ms"]);
        has(&said, &[&format!("{} gets no new requests.", first.address()), "It still works on 2 requests."]);
        has(&said, &["The 0.2 seconds are over. Still under way there: 2 requests."]);
        assert_eq!(code, 1, "{said}");
        assert_eq!(who(&server, 6), [second.port()]);
        has(&run(&server, &["apps"]).1, &["paused", "Send requests to one that is paused again with: jetgate resume ADDRESS"]);
        has(&run(&server, &["status"]).1, &[&format!("{} is paused.", first.address())]);

        first.is_free.store(1, SeqCst);
        let mut answer = String::new();
        slow.read_to_string(&mut answer).unwrap();
        has(&answer, &["HTTP/1.1 200", &first.port()]);
        assert_eq!(run(&server, &["pause", &first.port(), "--wait", "200ms"]).0, 1, "the other one still talks");
        drop(socket);
        let (code, said) = run(&server, &["pause", &first.port(), "--wait", "10s"]);
        assert_eq!(code, 0, "{said}");
        has(&said, &["Nothing is under way there any more."]);

        let (code, said) = run(&server, &["resume", &first.address(), "--wait"]);
        has(&said, &[&format!("{} gets requests again.", first.address()), "It is well."]);
        assert_eq!((code, who(&server, 6)), (0, vec![first.port()]));
    }
}

#[test]
fn what_the_server_before_still_works_on_is_counted() {
    for has_ring in [true, false] {
        let (first, second) = (Backend::new(), Backend::new());
        let state = State::new();
        let mut server = state.launch(&site(&format!("{}\n{} backup", first.address(), second.address())), has_ring);
        let mut slow = server.connect();
        slow.write_all(request("/slow", "Connection: close\r\n").as_bytes()).unwrap();
        let mut socket = server.connect();
        socket.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
        until("it has not got both", || first.origin.count("/slow") + first.origin.count("/upgrade") == 2);
        until("they are not counted", || counted(&server) == [2, 0]);

        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        // Whoever has said "restart" does not have to wait for the right number.
        assert_eq!(counted(&server), [2, 0]);
        let mut own = server.connect();
        own.write_all(request("/slow", "Connection: close\r\n").as_bytes()).unwrap();
        until("the one of the new server is not counted", || counted(&server) == [3, 0]);
        let list = run(&server, &["apps"]).1;
        let row = list.lines().find(|line| line.contains(&first.address())).unwrap();
        assert_eq!(row.split_whitespace().collect::<Vec<_>>(), [&first.address(), "shop", "well", "3"], "{list}");
        // It stays right while the server before has not said yet that it has heard of this.
        assert_eq!(run(&server, &["pause", &first.port()]).0, 0);
        assert_eq!(counted(&server), [3, 0]);

        first.is_free.store(1, SeqCst);
        for stream in [&mut slow, &mut own] {
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            has(&answer, &["HTTP/1.1 200", &first.port()]);
        }
        until("only the connection that stays is left", || counted(&server) == [1, 0]);
        drop(socket);
        until("nothing is left", || counted(&server) == [0, 0]);
        let (code, said) = run(&server, &["pause", &first.port(), "--wait", "10s"]);
        assert_eq!(code, 0, "{said}");
    }
}

/// Asks for something that stays open, and waits until the start of it is here.
fn opened(server: &Server, path: &str, more: &str) -> TcpStream {
    let mut stream = server.connect();
    stream.write_all(request(path, more).as_bytes()).unwrap();
    let (mut came, mut some) = (Vec::new(), [0; 1000]);
    while !came.windows(2).any(|two| two == b"HI") {
        let length = stream.read(&mut some).unwrap();
        assert!(length > 0, "{}", String::from_utf8_lossy(&came));
        came.extend_from_slice(&some[..length]);
    }
    stream
}

/// Whether nothing follows and the connection stays, for this long.
fn stays(stream: &mut TcpStream, time: Duration) -> bool {
    stream.set_read_timeout(Some(time)).unwrap();
    matches!(stream.read(&mut [0; 100]), Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
}

const SOCKET: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\n";

#[test]
fn what_is_left_on_a_paused_server_ends() {
    for (has_ring, is_restarted) in [(true, false), (false, false), (true, true), (false, true)] {
        let (first, second) = (Backend::new(), Backend::new());
        let state = State::new();
        let mut server = state.launch(&site(&format!("{}\n{}", first.address(), second.address())), has_ring);
        assert_eq!(run(&server, &["pause", &second.port()]).0, 0);
        let mut held = [opened(&server, "/upgrade", SOCKET), opened(&server, "/events", "")];
        let mut slow = server.connect();
        slow.write_all(request("/slow", "Connection: close\r\n").as_bytes()).unwrap();
        until("the slow one is not there", || first.origin.count("/slow") == 1);
        assert_eq!(run(&server, &["resume", &second.port()]).0, 0);
        assert_eq!(run(&server, &["pause", &first.port()]).0, 0);
        let mut other = [opened(&server, "/upgrade", SOCKET), opened(&server, "/events", "")];
        if is_restarted {
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
        }
        // Without the word, nothing ends. The server before this one says once a second what it still does there.
        until("nobody says what is under way", || {
            let (code, said) = run(&server, &["pause", &first.port(), "--wait", "200ms"]);
            assert_eq!(code, 1, "{said}");
            said.contains("Still under way there: 3 requests")
        });
        assert!(held.iter_mut().all(|stream| stays(stream, Duration::from_millis(50))));

        second.is_free.store(1, SeqCst);
        let more: &[&str] = if has_ring { &["--end"] } else { &["--wait", "200ms", "--end"] };
        let since = Instant::now();
        let (code, said) = run(&server, &[&["pause", &first.port()], more].concat());
        assert_eq!(code, 0, "{said}");
        has(&said, &["Ended there: 3 requests.", "Nothing is under way there any more."]);
        for stream in &mut held {
            assert!(!stays(stream, PATIENCE), "it is still open");
        }
        assert!(since.elapsed() < Duration::from_secs(4), "{:?}", since.elapsed());
        // One without an answer gets it from the other server.
        let mut answer = String::new();
        slow.read_to_string(&mut answer).unwrap();
        has(&answer, &["HTTP/1.1 200", &second.port()]);
        assert!(other.iter_mut().all(|stream| stays(stream, Duration::from_millis(100))), "those on the other server stay");
        until("the count is wrong", || counted(&server) == [0, 2]);

        let (code, said) = run(&server, &["pause", &first.port(), "--end"]);
        assert_eq!(code, 0, "{said}");
        has(&said, &["Ended there: 0 requests."]);
        // Once it gets requests again, nothing ends there.
        assert_eq!(run(&server, &["resume", &first.port()]).0, 0);
        assert_eq!(run(&server, &["pause", &second.port()]).0, 0);
        let mut again = opened(&server, "/upgrade", SOCKET);
        assert!(stays(&mut again, Duration::from_millis(100)));
        assert_eq!(counted(&server), [1, 2]);
    }
    let server = Server::with(&site("127.0.0.1:9"), &[]);
    let (code, said) = run(&server, &["pause", "9", "--wait", "--end"]);
    assert_ne!(code, 0);
    has(&said, &["Say how long to wait before the rest is ended", "jetgate pause 9 --wait 30s --end"]);
}

#[test]
fn nobody_stays_with_a_server_that_has_ended() {
    for has_ring in [true, false] {
        let backends = [Backend::new(), Backend::new()];
        let state = State::new();
        let config = site(&format!("{}\n{}\nsticky shop-server 1h", backends[0].address(), backends[1].address()));
        let mut server = state.launch(&config, has_ring);
        let ask = |server: &Server, cookie: &str| {
            let mut stream = server.connect();
            stream.write_all(request("/", &format!("Connection: close\r\n{cookie}")).as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            let new = answer.lines().find_map(|line| line.strip_prefix("set-cookie: ")).and_then(|line| line.split(';').next());
            (answer.lines().last().unwrap().to_owned(), new.map(|new| format!("Cookie: {new}\r\n")))
        };
        let (own, cookie) = ask(&server, "");
        let cookie = cookie.unwrap();
        let other = backends.iter().map(Backend::port).find(|port| *port != own).unwrap();
        assert_eq!(run(&server, &["pause", &own]).0, 0);
        assert_eq!(ask(&server, &cookie), (own.clone(), None), "one that is only paused goes on with its visitors");
        assert_eq!(run(&server, &["pause", &own, "--end"]).0, 0);
        let (port, new) = ask(&server, &cookie);
        assert_eq!(port, other);
        assert_eq!(ask(&server, &new.unwrap()), (other.clone(), None), "they stay with the other one");

        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        assert_eq!(ask(&server, &cookie).0, other, "after a restart");
        assert_eq!(run(&server, &["resume", &own]).0, 0);
        assert_eq!(ask(&server, &cookie), (own, None));
    }
}

#[test]
fn the_last_one_is_not_paused_by_mistake() {
    let (first, second) = (Backend::new(), Backend::new());
    let state = State::new();
    let server = state.launch(&site(&format!("{}\n{}\ncheck /health every 60ms within 5s", first.address(), second.address())), true);
    second.health.store(500, SeqCst);
    until("it still counts as well", || run(&server, &["apps"]).1.contains("left out"));
    let (code, said) = run(&server, &["pause", &first.address()]);
    has(&said, &["Nobody else in the group shop can answer now", &format!("jetgate pause {} --force", first.address())]);
    assert_eq!((code, server.get("/").0), (1, 200));

    // One that is not well comes back when its checks say so.
    assert_eq!(run(&server, &["pause", &second.address()]).0, 0);
    let (code, said) = run(&server, &["resume", &second.address(), "--wait", "200ms"]);
    has(&said, &["as soon as its checks pass. At the moment they do not: ", "The 0.2 seconds are over. ", "is left out, for "]);
    assert_eq!(code, 1, "{said}");
    second.health.store(200, SeqCst);
    assert_eq!(run(&server, &["resume", &second.address(), "--wait", "10s"]).0, 0);
    assert_eq!(run(&server, &["pause", &first.address(), "--wait"]).0, 0);

    assert_eq!(run(&server, &["apps", "--json"]).0, 0);
    let (code, _) = run(&server, &["pause", &second.address(), "--force"]);
    assert_eq!(run(&server, &["apps"]).0, 1);
    let (exit, json) = run(&server, &["apps", "--json"]);
    assert_eq!(exit, 1, "{json}");
    assert!(json.starts_with("{\"applications\":[") && json.ends_with("]}\n"), "{json}");
    let (status, page) = server.get("/");
    assert_eq!((code, status), (0, 503));
    assert!(!String::from_utf8_lossy(&page).contains("resume"), "visitors cannot do anything about it");
    assert!(server.logged("all of them are paused, so nobody answers. To send requests again: jetgate resume "));

    for (words, wanted) in [
        (&["pause", "10.0.0.9:80"][..], &["No application here has the address 10.0.0.9:80. These are there:", &first.address()][..]),
        (&["resume", "10.0.0.9:80"], &["No application here has the address 10.0.0.9:80."]),
    ] {
        let (code, said) = run(&server, words);
        has(&said, wanted);
        assert_eq!(code, 1, "{said}");
    }
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("pause").output().unwrap();
    assert_eq!(run.status.code(), Some(2));
    has(&String::from_utf8_lossy(&run.stderr), &["Which application?"]);
}

#[test]
fn a_pause_or_resume_that_cannot_be_saved_can_be_repeated() {
    let (first, second) = (Backend::new(), Backend::new());
    let state = State::new();
    let server = state.launch(&site(&format!("{}\n{}", first.address(), second.address())), true);
    let folder = state.0.join("paused");
    let aside = state.0.join("aside");
    fs::create_dir_all(&state.0).unwrap();
    for command in ["pause", "resume"] {
        if command == "resume" {
            fs::rename(&folder, &aside).unwrap();
        }
        fs::write(&folder, "").unwrap();
        let change = || run(&server, &[command, &first.address()]);
        let (code, said) = change();
        assert_eq!(code, 1, "{said}");
        has(&said, &["cannot be written", "again"]);
        fs::remove_file(&folder).unwrap();
        if command == "resume" {
            fs::rename(&aside, &folder).unwrap();
        }
        assert_eq!(change().0, 0);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), usize::from(command == "pause"));
    }
}

#[test]
fn a_pause_outlives_the_server() {
    let (first, second) = (Backend::new(), Backend::new());
    let state = State::new();
    let config = site(&format!("{}\n{}", first.address(), second.address()));
    let mut server = state.launch(&config, true);
    // This one alone gets the connection that stays.
    assert_eq!(run(&server, &["pause", &second.address()]).0, 0);
    let mut socket = server.connect();
    socket.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
    until("nobody has got it", || first.origin.count("/upgrade") == 1);
    assert_eq!(run(&server, &["resume", &second.address()]).0, 0);
    assert_eq!(run(&server, &["pause", &first.address()]).0, 0);

    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    assert_eq!(who(&server, 6), [second.port()]);
    // The server before this one still holds the connection that nobody has closed.
    let (code, said) = run(&server, &["pause", &first.address(), "--wait", "1s"]);
    has(&said, &["The 1 seconds are over. Still under way there: 1 request."]);
    assert_eq!(code, 1, "{said}");
    drop(socket);
    let (code, said) = run(&server, &["pause", &first.address(), "--wait", "10s"]);
    assert_eq!(code, 0, "{said}");

    // Both servers hear it, and the next one knows it too.
    assert_eq!(run(&server, &["resume", &first.address()]).0, 0);
    assert_eq!(run(&server, &["pause", &second.address()]).0, 0);
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    assert_eq!(who(&server, 6), [first.port()]);

    // It is forgotten once it is gone from the configuration.
    let (is_done, said) = server.change(&site(&first.address()));
    assert!(is_done, "{said}");
    has(&said, &[&format!("{} was paused. It is no longer in the configuration, so that is forgotten.", second.address())]);
    let (is_done, said) = server.change(&config);
    assert!(is_done && !said.contains("paused"), "{said}");
    assert_eq!(who(&server, 6).len(), 2);
    assert_eq!(fs::read_dir(state.0.join("paused")).unwrap().count(), 0, "nothing is left to remember");
}

#[test]
fn a_folder_with_or_without_its_last_slash_keeps_a_pause() {
    let (first, second) = (Backend::new(), Backend::new());
    let state = State::new();
    let mut server = state.launch(&site(&format!("{}\n{}", first.address(), second.address())), true);
    assert_eq!(run(&server, &["pause", &first.address()]).0, 0);
    assert!(server.say("stop").0);
    assert_eq!(server.ended().0, Some(0));
    server.folder.as_mut_os_string().push("/");
    server.again();
    assert_eq!(who(&server, 6), [second.port()]);
    assert!(server.say("stop").0);
    assert_eq!(server.ended().0, Some(0));

    // An older server that was started with the slash kept the pause here.
    let file = fs::read_dir(state.0.join("paused")).unwrap().next().unwrap().unwrap().path();
    let mut old = file.as_os_str().to_owned();
    old.push("%2f");
    fs::rename(&file, &old).unwrap();
    server.folder = server.folder.components().collect();
    server.again();
    assert_eq!(who(&server, 6), [second.port()]);
    assert_eq!(run(&server, &["resume", &first.address()]).0, 0);
    assert_eq!(fs::read_dir(state.0.join("paused")).unwrap().count(), 0);
}

#[test]
fn a_new_start_knows_who_was_paused() {
    let (first, second) = (Backend::new(), Backend::new());
    let state = State::new();
    let config = format!("{}{}", "workers 2\n", site(&format!("{}\n{}", first.address(), second.address())));
    let folder = State::new();
    fs::create_dir_all(&folder.0).unwrap();
    let file = folder.0.join("a strange name.conf");
    fs::write(&file, config).unwrap();
    let begin = || {
        let errors = fs::File::create(folder.0.join("log")).unwrap();
        Command::new(env!("CARGO_BIN_EXE_jetgate")).arg(&file).env("JETGATE_STATE", &state.0).stderr(errors).spawn().unwrap()
    };
    let say = |words: &[&str]| {
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(words).arg(&file).output().unwrap();
        (run.status.code().unwrap(), String::from_utf8_lossy(&[run.stdout, run.stderr].concat()).into_owned())
    };
    let mut server = begin();
    until("it does not answer", || say(&["status"]).0 == 0);
    let (code, said) = say(&["pause", &first.address(), "--end"]);
    assert_eq!(code, 0, "{said}");
    assert_eq!(say(&["stop"]).0, 0);
    server.wait().unwrap();
    let mut server = begin();
    until("it does not answer", || say(&["status"]).0 == 0);
    let (_, said) = say(&["apps"]);
    let log = fs::read_to_string(folder.0.join("log")).unwrap();
    // The configuration next to this one might be called "a strange name.new".
    let other = fs::read_dir(state.0.join("paused")).unwrap().next().unwrap().unwrap().path().with_extension("new");
    fs::write(&other, "other configuration\n").unwrap();
    // This writes the list of the new server, with what it has read.
    assert_eq!(say(&["pause", &first.address()]).0, 0);
    let list =
        fs::read_dir(state.0.join("paused")).unwrap().map(|file| fs::read_to_string(file.unwrap().path()).unwrap()).collect::<String>();
    assert_eq!(say(&["stop"]).0, 0);
    server.wait().unwrap();
    has(&said, &["paused", "well"]);
    has(&list, &[&format!("{} ended\n", first.address()), "other configuration\n"]);
    has(&log, &[&format!("{} is still paused, for ", first.address()), &format!("jetgate resume {}", first.address())]);
}

#[test]
fn one_that_is_back_gets_few_requests_at_first() {
    let all: Vec<_> = (0..2).map(|_| Backend::new()).collect();
    let lines: Vec<_> = all.iter().map(|one| format!("{} slow-start 2s", one.origin.address)).collect();
    let server = Server::with(&format!("workers 1\n{}", site(&lines.join("\n"))), &[]);
    let first = all[0].origin.address.to_string();
    let count = |count: usize| (0..count).filter(|_| server.get("/").1 == all[0].port().as_bytes()).count();
    assert_eq!(count(20), 10, "nobody was away");
    assert_eq!(run(&server, &["pause", &first]).0, 0);
    assert_eq!(count(20), 0);
    assert_eq!(run(&server, &["resume", &first]).0, 0);
    let start = Instant::now();
    let few = count(40);
    assert!(few < 16 || start.elapsed() > Duration::from_millis(800), "{few} of 40 right after its return");
    thread::sleep(Duration::from_secs(2).saturating_sub(start.elapsed()));
    assert_eq!(count(20), 10, "it has all of its share again");
}

#[test]
fn messages_may_be_json() {
    let config = |more: &str| format!("messages json\nexample.org {{\nlisten 127.0.0.1:0\napp 127.0.0.1:1\n{more}\n}}\n");
    let server = Server::with(&config(""), &[]);
    assert_eq!(server.get("/hello?secret=1").0, 502);
    assert_eq!(server.get("/?file=../../../../etc/passwd").0, 403);
    assert!(server.change(&config("copy 127.0.0.1:1")).0);
    assert_eq!(server.get("/again").0, 502);
    let copied = "\"request\":\"GET /again\",\"copy\":\"yes\",\"text\":\"127.0.0.1:1: ";
    let refused = "\"client\":\"127.0.0.1\",\"site\":\"example.org\",\"request\":\"GET /\",\"firewall\":\"refused\",\"text\":\"firewall: client 127.0.0.1 refused at example.org GET /: [file ";
    let away = "\"level\":\"error\",\"client\":\"127.0.0.1\",\"site\":\"example.org\",\"request\":\"GET /hello\",\"text\":\"127.0.0.1:1: ";
    for text in [refused, away, copied, "\"level\":\"info\",\"text\":\"listening on ", " is in use as it is now: "] {
        assert!(server.logged(text), "{text}\n{}", server.log.lock().unwrap());
    }
    let log = server.log.lock().unwrap();
    let is_json = |line: &str| line.starts_with("{\"time\":\"20") && line.ends_with("\"}");
    assert!(log.lines().all(is_json) && !log.contains("secret"), "{log}");
}

#[test]
fn many_requests_at_a_time_do_not_need_new_connections_again_and_again() {
    const VISITORS: usize = 100;
    for has_ring in [true, false] {
        let (all_are_here, used) = (Barrier::new(VISITORS), Arc::new(Mutex::new(HashSet::new())));
        let connections = used.clone();
        let origin = Origin::new(move |_, _, stream| {
            // Each connection has a thread. The port of a closed one may come again with a new one.
            connections.lock().unwrap().insert(thread::current().id());
            // Nobody gets an answer before each of them has a connection.
            all_are_here.wait();
            reply(stream, 200, "", b"Yes");
        });
        let server = Server::begin(
            &format!("workers 1\nrules off\n* {{\n listen 127.0.0.1:0\n /numbers metrics\n app {}\n}}\n", origin.address),
            &[],
            has_ring,
        );
        let mut visitors: Vec<_> = (0..VISITORS).map(|_| BufReader::new(server.connect())).collect();
        let mut ask = || {
            visitors.iter_mut().for_each(|visitor| visitor.get_mut().write_all(request("/", "").as_bytes()).unwrap());
            visitors.iter_mut().for_each(|visitor| assert_eq!(next_answer(visitor), (200, b"Yes".to_vec())));
            used.lock().unwrap().len()
        };
        assert_eq!([(); 5].map(|()| ask()), [VISITORS; 5]);
        // Then only as many stay as should be kept.
        until("the worker still holds extra connections", || number(&server, "jetgate_application_idle_connections{") == 64.0);
        assert_eq!(ask(), VISITORS + VISITORS - 64);
    }
}
