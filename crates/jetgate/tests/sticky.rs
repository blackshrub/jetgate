//! Checks that visitors stay with the application that answered them first, and that their cookie does not tell where that is.
mod common;

use common::{PATIENCE, Server, ask};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::PermissionsExt,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

/// An application that answers with its name. `/hold` takes until somebody lets go.
#[derive(Default)]
struct App {
    seen: Mutex<Vec<String>>,
    may_end: AtomicBool,
    is_ill: AtomicBool,
}

impl App {
    fn start(name: &'static str) -> (Arc<Self>, String) {
        let app = Arc::new(Self::default());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let all = app.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let app = all.clone();
                thread::spawn(move || app.answer(stream, name));
            }
        });
        (app, address)
    }

    fn answer(&self, mut stream: TcpStream, name: &str) -> Option<()> {
        let mut from = BufReader::new(stream.try_clone().ok()?);
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                (from.read_until(b'\n', &mut head).ok()? > 0).then_some(())?;
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            self.seen.lock().unwrap().push(head.clone());
            if self.is_ill.load(SeqCst) {
                return None;
            }
            while head.starts_with("get /hold") && !self.may_end.load(SeqCst) {
                thread::sleep(Duration::from_millis(2));
            }
            let more = if head.starts_with("get /shared") { "cache-control: public, max-age=60\r\n" } else { "" };
            write!(stream, "HTTP/1.1 200 OK\r\n{more}content-length: {}\r\n\r\n{name}", name.len()).ok()?;
        }
    }
}

/// The site of a test. Programs that ask every new port of a machine what it is get an answer from the server itself.
fn site(lines: &str) -> String {
    let strangers = "localhost 127.0.0.1 {\nlisten 127.0.0.1:0\nrules off\nrespond 404\n}";
    format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp shop\n}}\n{strangers}\ngroup shop {{\n{lines}\n}}\n")
}

/// Who answers, and the line with a new cookie if there is one.
fn visit(server: &Server, path: &str, cookie: &str) -> (String, Option<String>) {
    let answer = ask(server, path, &if cookie.is_empty() { String::new() } else { format!("cookie: {cookie}\r\n") });
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let new = answer.lines().find_map(|line| line.strip_prefix("set-cookie: ")).map(str::to_owned);
    (answer.rsplit("\r\n\r\n").next().unwrap().to_owned(), new)
}

/// The cookie of a visitor who stays with this one.
fn cookie_of(server: &Server, name: &str) -> String {
    let mut all = (0..10).map(|_| visit(server, "/", ""));
    let line = all.find(|(who, _)| who == name).and_then(|(_, new)| new).expect("a new visitor gets a cookie");
    line.split(';').next().unwrap().to_owned()
}

#[test]
fn a_visitor_stays_and_gets_the_cookie_once() {
    let [(first, one), (second, two)] = ["first", "second"].map(App::start);
    let mut server = Server::with(&site(&format!("{one}\n{two}\nsticky shop-server 1h")), &[]);
    let (who, new) = visit(&server, "/", "");
    let new = new.expect("a new visitor gets a cookie");
    let (cookie, rest) = new.split_once(';').unwrap();
    assert_eq!(rest, " Path=/; HttpOnly; SameSite=Lax; Max-Age=3600");
    let value = cookie.strip_prefix("shop-server=").unwrap();
    assert!(value.len() == 16 && value.bytes().all(|c| c.is_ascii_hexdigit()), "{value}");
    let stays = |server: &Server| {
        // Each on a connection of its own, so all workers get some.
        for _ in 0..30 {
            assert_eq!(visit(server, "/", &format!("a=1; {cookie}; b=2")), (who.clone(), None));
        }
    };
    stays(&server);
    let others: Vec<_> = (0..10).map(|_| visit(&server, "/", "shop-server=0123456789abcdef")).collect();
    assert!(others.iter().any(|(other, _)| *other != who) && others.iter().all(|(_, new)| new.is_some()), "{others:?}");
    assert!(server.restart().0);
    stays(&server);
    let seen = [first.seen.lock().unwrap().concat(), second.seen.lock().unwrap().concat()].concat();
    assert!(seen.contains("cookie: a=1; b=2\r\n") && !seen.contains("shop-server"), "{seen}");
}

#[test]
fn a_paused_one_keeps_its_visitors_and_one_that_fails_does_not() {
    let [(first, one), (_second, two)] = ["first", "second"].map(App::start);
    let server = Server::with(&site(&format!("{one}\n{two}\nsticky shop-server")), &[]);
    let cookie = cookie_of(&server, "first");
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["pause", &one, &server.first().to_string()]).output().unwrap();
    assert!(run.status.success(), "{run:?}");
    for _ in 0..6 {
        assert_eq!(visit(&server, "/", &cookie), ("first".to_owned(), None));
        assert_eq!(visit(&server, "/", "").0, "second");
    }
    first.is_ill.store(true, SeqCst);
    let (who, new) = visit(&server, "/", &cookie);
    assert_eq!(who, "second");
    assert!(new.is_some_and(|new| new.ends_with("; Path=/; HttpOnly; SameSite=Lax") && !new.starts_with(&cookie)));
    assert!(server.change(&site(&format!("{two}\nsticky shop-server"))).0);
    assert!(visit(&server, "/", &cookie).1.is_some(), "it is gone from the group");
}

#[test]
fn whoever_finds_no_room_comes_back() {
    for (queue, waits) in [("", false), ("queue 10 600ms", true), ("queue 10 20s", true)] {
        let [(first, one), (_second, two)] = ["first", "second"].map(App::start);
        let server = Server::with(&site(&format!("{one} limit 1\n{two} limit 1\nsticky shop-server\n{queue}")), &[]);
        let cookie = cookie_of(&server, "first");
        thread::scope(|scope| {
            scope.spawn(|| assert_eq!(visit(&server, "/hold", &cookie).0, "first"));
            while !first.seen.lock().unwrap().iter().any(|head| head.starts_with("get /hold")) {
                thread::sleep(Duration::from_millis(1));
            }
            let own = scope.spawn(|| {
                let start = Instant::now();
                (visit(&server, "/", &cookie), start.elapsed())
            });
            if queue.ends_with("20s") {
                // It waits by now. Whoever waits for one does not hold up the others.
                thread::sleep(Duration::from_millis(100));
                let start = Instant::now();
                assert_eq!(visit(&server, "/", "").0, "second");
                assert!(start.elapsed() < PATIENCE && !own.is_finished(), "{:?}", start.elapsed());
                first.may_end.store(true, SeqCst);
                assert_eq!(own.join().unwrap().0, ("first".to_owned(), None));
            } else {
                let (answer, time) = own.join().unwrap();
                assert_eq!((answer, time > Duration::from_millis(500)), (("second".to_owned(), None), waits), "{queue} {time:?}");
                first.may_end.store(true, SeqCst);
            }
        });
        assert_eq!(visit(&server, "/", &cookie), ("first".to_owned(), None));
    }
}

#[test]
fn an_answer_for_everybody_has_no_cookie() {
    let [(_first, one), (_second, two)] = ["first", "second"].map(App::start);
    let server = Server::with(&site(&format!("{one}\n{two}\nsticky shop-server")), &[]);
    assert_eq!(visit(&server, "/shared", "").1, None);
    assert!(visit(&server, "/", "").1.is_some());
    let kept = Server::with(&site(&format!("{one}\n{two}\nsticky shop-server")).replace("app shop", "cache 1m\napp shop"), &[]);
    let (who, new) = visit(&kept, "/", "");
    assert_eq!(new, None, "the page is in the cache now");
    for cookie in ["", "shop-server=0123456789abcdef", ""] {
        assert_eq!(visit(&kept, "/", cookie), (who.clone(), None));
    }
}

#[test]
fn all_workers_know_all_visitors() {
    let [(_first, one), (_second, two)] = ["first", "second"].map(App::start);
    let site = site(&format!("{one}\n{two}\nsticky shop-server"));
    let mut server = Server::with(&site, &[]);
    let visitors = ["first", "second"].map(|name| (name, cookie_of(&server, name)));
    let key = fs::metadata(server.folder.join("state/sticky.key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o600);
    for workers in [1, 8] {
        fs::write(server.folder.join("jetgate.conf"), format!("workers {workers}\n{site}")).unwrap();
        let (is_fine, said) = server.restart();
        assert!(is_fine, "{said}");
        // Each on a connection of its own. That one of eight workers gets none of them happens once in ten million times.
        for _ in 0..70 {
            for (name, cookie) in &visitors {
                assert_eq!(visit(&server, "/", cookie), ((*name).to_owned(), None));
            }
        }
    }
}

/// The workers could not write the key then, so the next start had another one.
#[test]
fn a_change_that_brings_it_keeps_the_key() {
    let [(_first, one), (_second, two)] = ["first", "second"].map(App::start);
    let mut server = Server::with(&site(&format!("{one}\n{two}")), &[]);
    assert!(!server.folder.join("state/sticky.key").exists(), "nobody needs it yet");
    assert!(server.change(&site(&format!("{one}\n{two}\nsticky shop-server"))).0);
    let visitors = ["first", "second"].map(|name| (name, cookie_of(&server, name)));
    assert!(!server.log.lock().unwrap().contains("sticky.key"), "{}", server.log.lock().unwrap());
    let (is_fine, said) = server.restart();
    assert!(is_fine, "{said}");
    for (name, cookie) in visitors {
        assert_eq!(visit(&server, "/", &cookie), (name.to_owned(), None));
    }
}

#[test]
fn every_server_of_a_cluster_knows_the_visitors() {
    let [one, two] = ["first", "second"].map(|name| App::start(name).1);
    // Nobody else gets this port, because it is held at an address that no server has.
    let held = UdpSocket::bind("127.0.0.3:0").unwrap();
    let cluster = format!("cluster 127.0.0.1 127.0.0.2 {{\nkey cluster.key\nport {}\n}}\n", held.local_addr().unwrap().port());
    // The second server names the applications in another order.
    let alone = [(1, [&one, &two]), (2, [&two, &one])].map(|(number, [one, two])| {
        site(&format!("{one}\n{two}\nsticky shop-server")).replace("listen 127.0.0.1:", &format!("listen 127.0.0.{number}:"))
    });
    let mut servers = alone.each_ref().map(|config| Server::with(config, &[]));
    let own_key = |server: &Server| server.folder.join("state/sticky.key");
    let old = cookie_of(&servers[0], "first");
    assert!(visit(&servers[1], "/", &old).1.is_some(), "each of them has a key of its own");

    for (server, config) in servers.iter().zip(&alone) {
        let key = server.folder.join("cluster.key");
        fs::write(&key, "key".repeat(20)).unwrap();
        fs::set_permissions(&key, PermissionsExt::from_mode(0o600)).unwrap();
        let (is_done, said) = server.change(&format!("{cluster}{config}"));
        assert!(is_done, "{said}");
    }
    let [first, second] = ["first", "second"].map(|name| (name.to_owned(), cookie_of(&servers[0], name)));
    for (name, cookie) in [&first, &second] {
        for _ in 0..20 {
            assert_eq!(visit(&servers[1], "/", cookie), (name.clone(), None));
        }
    }
    assert!(visit(&servers[0], "/", &old).1.is_some(), "a cookie from before the reload says nothing any more");

    // A server that starts with the line makes no key of its own.
    fs::remove_file(own_key(&servers[1])).unwrap();
    assert!(servers[1].restart().0);
    assert_eq!(visit(&servers[1], "/", &first.1), (first.0.clone(), None));
    assert!(!own_key(&servers[1]).exists());

    // Without the line its own key counts again.
    assert!(servers[0].change(&alone[0]).0);
    assert_eq!(visit(&servers[0], "/", &old), (first.0, None));
    // One that has never had a key of its own makes it then, and keeps it.
    assert!(servers[1].change(&alone[1]).0);
    let own = cookie_of(&servers[1], "second");
    assert!(own_key(&servers[1]).exists() && servers[1].restart().0);
    assert_eq!(visit(&servers[1], "/", &own), ("second".to_owned(), None));
}

#[test]
fn it_says_so_when_the_key_cannot_be_kept() {
    let [(_first, one), (_second, two)] = ["first", "second"].map(App::start);
    let server = Server::launch(&site(&format!("{one}\n{two}\nsticky shop-server")), &[], &[("JETGATE_STATE", "/proc/none")]);
    let cookie = cookie_of(&server, "second");
    assert_eq!(visit(&server, "/", &cookie), ("second".to_owned(), None));
    assert!(server.logged("because the key for their cookies cannot be kept in /proc/none/sticky.key: "));
}
