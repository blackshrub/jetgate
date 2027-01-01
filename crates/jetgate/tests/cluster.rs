//! Several servers as one: what a visitor has used up at the first, the others do not give out again, a page goes from all caches, and an
//! issuer of certificates may ask any of them.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{self, Command},
    thread,
    time::{Duration, Instant, SystemTime},
};

use cluster::{Cluster, Message};
use common::{
    Server, ask,
    provider::{House, anna, sign_out},
};

/// More than enough for what one has counted to arrive at the others.
const TOLD: Duration = Duration::from_secs(1);
const ALL: &str = "127.0.0.1 127.0.0.2 127.0.0.3";

/// The servers of one test, with a port of their own and two keys, of which one does not belong to them.
struct Meeting {
    /// Holds the port at an address that no server has, so that no other test gets the same one.
    _held: UdpSocket,
    port: u16,
    folder: PathBuf,
}

impl Meeting {
    fn new() -> Self {
        let held = UdpSocket::bind("127.0.0.4:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cluster-{}-{port}", process::id()));
        fs::create_dir_all(&folder).unwrap();
        for name in ["key", "other"] {
            fs::write(folder.join(name), name.repeat(20)).unwrap();
            fs::set_permissions(folder.join(name), PermissionsExt::from_mode(0o600)).unwrap();
        }
        Self { _held: held, port, folder }
    }

    /// The configuration of the server with this number.
    fn lines(&self, number: u8, members: &str, key: &str) -> String {
        let limits = |paths: &str, limit: &str| -> String {
            paths.chars().map(|path| format!("/{path}/* {{ limit {limit}; respond 200 ok }}\n")).collect()
        };
        let (fast, slow) = (limits("abc", "20/s per client burst 50"), limits("123", "1/m per client burst 4"));
        self.site(number, members, key, &format!("{fast}{slow}"))
    }

    /// The same for a server that keeps the pages of this application.
    fn caching(&self, number: u8, members: &str, application: SocketAddr) -> String {
        self.site(number, members, "key", &format!("cache 10m\ncache-purge from 127.0.0.0/8\napp {application}\n"))
    }

    fn site(&self, number: u8, members: &str, key: &str, lines: &str) -> String {
        let (port, key) = (self.port, self.folder.join(key));
        format!(
            "cluster {members} {{\nkey {}\nport {port}\n}}\nexample.org {{\nlisten 127.0.0.{number}:0\nrules off\n/numbers {{ metrics }}\n{lines}}}\n",
            key.display()
        )
    }
}

impl Drop for Meeting {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.folder);
    }
}

fn is_let_in(server: &Server, path: &str) -> bool {
    let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"));
    answer.starts_with(b"HTTP/1.1 200")
}

/// Asks until nobody is let in any more, and says how many were.
fn use_up(server: &Server, path: &str) -> usize {
    (0..20).take_while(|_| is_let_in(server, path)).count()
}

#[test]
fn a_limit_holds_for_all_servers_together() {
    let meeting = Meeting::new();
    let start = |number| Server::with(&meeting.lines(number, ALL, "key"), &[]);
    let (one, two, three) = (start(1), start(2), start(3));
    thread::sleep(TOLD);
    let share = |path: &&str| {
        let (begin, mut passed) = (Instant::now(), 0);
        for round in 1..=100 {
            passed += [&one, &two, &three].iter().map(|server| u32::from(is_let_in(server, path))).sum::<u32>();
            thread::sleep((begin + Duration::from_millis(10) * round).saturating_duration_since(Instant::now()));
        }
        let alone = 50.0 + 20.0 * begin.elapsed().as_secs_f64();
        println!("{passed} of 300 were let in within {:?}, one server alone lets in {alone:.0}", begin.elapsed());
        f64::from(passed) / alone
    };
    // A busy machine can hold up what they tell each other, so there are three tries, each with a limit of its own.
    assert!(["/a/", "/b/", "/c/"].iter().any(|path| (0.85..=1.15).contains(&share(path))));

    drop(two);
    let most = use_up(&one, "/1/");
    thread::sleep(TOLD);
    assert!(most > 0 && !is_let_in(&three, "/1/"), "without the second one, the others still hear each other");
    let two = start(2);
    thread::sleep(TOLD);
    assert_eq!(use_up(&three, "/2/"), most, "another limit of the same kind has its own counts");
    thread::sleep(TOLD);
    assert!(!is_let_in(&two, "/2/"), "the second one is back and hears the others");
    assert_eq!(use_up(&two, "/3/"), most);
    thread::sleep(TOLD);
    assert!(!is_let_in(&one, "/3/") && !is_let_in(&three, "/3/"), "and they hear it");
}

#[test]
fn only_servers_with_the_key_take_part() {
    let meeting = Meeting::new();
    let lines = meeting.lines(1, ALL, "key");
    let (one, two) = (Server::with(&lines, &[]), Server::with(&meeting.lines(2, ALL, "key"), &[]));
    let stranger = Server::with(&meeting.lines(3, ALL, "other"), &[]);
    thread::sleep(TOLD);
    let most = use_up(&one, "/1/");
    assert_eq!(use_up(&stranger, "/2/"), most);
    thread::sleep(TOLD);
    assert!(!is_let_in(&two, "/1/"));
    let numbers = String::from_utf8(get(&one, "/numbers")).unwrap();
    let number = |name: &str| numbers.lines().find_map(|line| line.strip_prefix(name)?.trim().parse::<u32>().ok());
    let is_up = |member: &str| number(&format!("jetgate_cluster_member_up{{member=\"{member}\"}}"));
    assert_eq!([is_up("127.0.0.1"), is_up("127.0.0.2"), is_up("127.0.0.3")], [None, Some(1), Some(0)], "{numbers}");
    assert!(number("jetgate_cluster_messages_refused_total").is_some_and(|refused| refused > 0), "{numbers}");
    assert_eq!(use_up(&stranger, "/1/"), most, "with another key it hears nothing");
    assert_eq!(use_up(&two, "/2/"), most, "and nobody hears it");

    let (is_done, said) = one.change(&lines.replace("200 ok", "200 yes"));
    assert!(is_done, "{said}");
    assert!(!is_let_in(&one, "/1/"), "a new configuration with the same cluster keeps what was counted");
    assert_eq!(use_up(&two, "/3/"), most);
    thread::sleep(TOLD);
    assert!(!is_let_in(&one, "/3/"), "and goes on to hear the others");

    let (is_done, said) = one.change(&meeting.lines(1, "192.0.2.1 192.0.2.2", "key"));
    assert!(!is_done && said.contains("none of the addresses 192.0.2.1, 192.0.2.2"), "{said}");
    assert!(said.contains("goes on as before") && !is_let_in(&one, "/1/"), "{said}");
}

/// An application that gives everybody another number.
fn application() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let answer = |number: String, mut stream: TcpStream| {
        let mut lines = BufReader::new(stream.try_clone().unwrap()).lines().map_while(Result::ok);
        if lines.any(|line| line.is_empty()) {
            _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{number}", number.len());
        }
    };
    thread::spawn(move || {
        for (number, stream) in listener.incoming().flatten().enumerate() {
            thread::spawn(move || answer(number.to_string(), stream));
        }
    });
    address
}

fn get(server: &Server, path: &str) -> Vec<u8> {
    let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"));
    let (status, page) = common::parts(&answer);
    assert_eq!(status, 200);
    page
}

/// What the command says.
fn purge(server: &Server, page: &str) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["purge", page, &server.first().to_string()]).output().unwrap();
    String::from_utf8([run.stdout, run.stderr].concat()).unwrap()
}

#[test]
fn a_purge_goes_to_all_servers() {
    let (meeting, application) = (Meeting::new(), application());
    let start = |number| Server::with(&meeting.caching(number, ALL, application), &[]);
    let (one, two, three) = (start(1), start(2), start(3));
    thread::sleep(TOLD);
    let ask = |path: &str| [&one, &two, &three].map(|server| get(server, path));
    let keep = |path: &str| {
        let pages = ask(path);
        assert_eq!(ask(path), pages, "each of them keeps the page");
        pages
    };
    let are_new = |path: &str, before: &[Vec<u8>]| ask(path).iter().zip(before).all(|(now, before)| now != before);

    let (command, method, other) = (keep("/command"), keep("/method"), keep("/other"));
    let far = get(&three, "/far/away");
    let told = "The other servers of the cluster are told as well.\n";
    assert_eq!(purge(&one, "example.org/command"), format!("One page was taken out of the cache.\n{told}"));
    assert_eq!(purge(&one, "example.org/far/*"), format!("Nothing was kept for it.\n{told}"));
    let answer = two.send("PURGE /method HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
    assert!(answer.ends_with(b"\r\n\r\nOne page was taken out of the cache.\n"), "{}", String::from_utf8_lossy(&answer));
    thread::sleep(TOLD);
    assert!(are_new("/command", &command) && are_new("/method", &method));
    assert_ne!(get(&three, "/far/away"), far, "the others hear it too if nothing was kept here");
    assert_eq!(ask("/other"), other, "what nobody has named stays");

    // One of them ends, and another one stands still and has all its pages when it goes on.
    let before = keep("/late");
    drop(two);
    three.signal(libc::SIGSTOP);
    purge(&one, "example.org/late");
    thread::sleep(Duration::from_secs(3));
    three.signal(libc::SIGCONT);
    let two = start(2);
    thread::sleep(TOLD);
    for (server, before) in [&one, &two, &three].into_iter().zip(&before) {
        assert_ne!(get(server, "/late"), *before);
    }
}

#[test]
fn a_new_server_hears_the_others_while_the_one_before_still_works() {
    let (meeting, application) = (Meeting::new(), application());
    let start = |number| Server::with(&meeting.caching(number, "127.0.0.1 127.0.0.2", application), &[]);
    let (mut one, two) = (start(1), start(2));
    // This visitor has asked for half of a page, and the server before waits for the rest.
    let mut visitor = one.connect();
    visitor.write_all(b"GET /held HTTP/1.1\r\nHost: example.org\r\n").unwrap();
    thread::sleep(TOLD);
    let before = one.number;
    for round in 0..2 {
        let page = get(&one, "/page");
        assert_eq!(get(&one, "/page"), page);
        assert!(one.restart().0);
        thread::sleep(TOLD);
        assert_eq!(get(&one, "/page"), page, "the next server has it too");
        purge(&two, "example.org/page");
        thread::sleep(TOLD);
        assert_ne!(get(&one, "/page"), page, "round {round}");
        assert!(one.say("reload").0);
    }
    assert!(Path::new(&format!("/proc/{before}")).exists(), "the first one is still there");
    // If the next one falls over, the one before hears the others again.
    let second = one.number;
    let page = get(&one, "/page");
    assert!(one.restart().0);
    one.signal(libc::SIGKILL);
    one.number = second;
    assert!(one.logged("The new server has fallen over"));
    thread::sleep(TOLD);
    assert_eq!(get(&one, "/page"), page);
    purge(&two, "example.org/page");
    thread::sleep(TOLD);
    assert_ne!(get(&one, "/page"), page);
}

#[test]
fn who_was_away_hears_who_is_blocked() {
    let meeting = Meeting::new();
    let start = |number| Server::with(&meeting.lines(number, "127.0.0.1 127.0.0.2", "key"), &[]);
    let (one, two) = (start(1), start(2));
    thread::sleep(TOLD);
    drop(two);
    let most = use_up(&one, "/1/");
    // Longer than a count is on its way.
    thread::sleep(TOLD);
    let two = start(2);
    thread::sleep(TOLD * 3 / 2);
    assert!(!is_let_in(&two, "/1/"), "it was not there when this visitor used up the limit");
    assert_eq!(use_up(&two, "/2/"), most, "and nobody has used up this one");
}

#[test]
fn who_signs_out_at_one_server_is_signed_out_at_all() {
    let (meeting, house) = (Meeting::new(), House::new("cluster"));
    let lines = house.lines(&house.address(), &house.with_key(""));
    let start = |number| Server::with(&meeting.site(number, "127.0.0.1 127.0.0.2", "key", &format!("{lines}\n")), &[]);
    let (one, two) = (start(1), start(2));
    let all: Vec<_> = (0..40).map(|number| house.cookie(&anna(99_999_999_999 - number))).collect();
    let come_in = |server: &Server| all.iter().filter(|own| ask(server, "/", own).starts_with("HTTP/1.1 200 ")).count();
    assert_eq!((come_in(&one), come_in(&two)), (40, 40));
    thread::sleep(TOLD);
    let leave = |number: usize| assert!(sign_out(&one, "GET", &all[number]).starts_with("HTTP/1.1 200 "));
    leave(0);
    thread::sleep(TOLD);
    assert_eq!((come_in(&one), come_in(&two)), (39, 39));
    // One that was away asks for them, and they are too many for one message.
    drop(two);
    (1..39).for_each(leave);
    thread::sleep(TOLD);
    let two = start(2);
    thread::sleep(TOLD * 3 / 2);
    assert_eq!((come_in(&one), come_in(&two)), (1, 1));
}

/// The server 127.0.0.3, which the test plays itself.
struct Played {
    cluster: Cluster,
    socket: UdpSocket,
    port: u16,
}

impl Played {
    fn new(meeting: &Meeting) -> Self {
        let (ip, port) = (Ipv4Addr::new(127, 0, 0, 3), meeting.port);
        let socket = UdpSocket::bind((ip, port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        Self { cluster: Cluster::new("key".repeat(20).as_bytes(), ip.into(), [3; 16], since_1970()).unwrap(), socket, port }
    }

    /// The same server with a new process.
    fn start_again(&mut self) {
        let ip = Ipv4Addr::new(127, 0, 0, 3);
        self.cluster = Cluster::new("key".repeat(20).as_bytes(), ip.into(), [4; 16], since_1970()).unwrap();
    }

    fn say(&mut self, message: &Message) {
        let datagrams = self.cluster.seal(message, since_1970()).unwrap();
        self.socket.send_to(&datagrams[0], ("127.0.0.1", self.port)).unwrap();
    }

    fn receive(&mut self) -> Option<Message> {
        let mut datagram = [0; 1500];
        let length = self.socket.recv(&mut datagram).ok()?;
        self.cluster.open(&datagram[..length], since_1970()).map(|(_, message)| message)
    }

    #[track_caller]
    fn expect(&mut self, wanted: impl Fn(&Message) -> bool) {
        let begin = Instant::now();
        while begin.elapsed() < TOLD * 5 {
            let Some(message) = self.receive() else { continue };
            if wanted(&message) {
                return;
            }
            assert!(is_usual(&message), "unexpected message: {message:?}");
        }
        panic!("no reply from the other server");
    }

    /// What the first server says within this time, except that it is there and that it asks what it has missed.
    fn hear(&mut self, time: Duration) -> Vec<Message> {
        let (begin, mut said) = (Instant::now(), Vec::new());
        while begin.elapsed() < time {
            said.extend(self.receive().filter(|message| !is_usual(message)));
        }
        said
    }
}

/// That a server is there, and that it asks what it has missed.
fn is_usual(message: &Message) -> bool {
    matches!(message, Message::Told { .. } | Message::Ask)
}

/// What a server says every second, as it stands in the message: so many purges it has sent, and whether it ends.
fn told(purges: u64, ends: bool) -> Message {
    Message::Alive { since_ms: (1 << 63) | (u64::from(ends) << 62) | purges }
}

fn since_1970() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64
}

#[test]
fn a_purge_is_repeated_until_it_is_heard() {
    let (meeting, application) = (Meeting::new(), application());
    let mut played = Played::new(&meeting);
    let one = Server::with(&meeting.caching(1, "127.0.0.1 127.0.0.3", application), &[]);
    purge(&one, "http://example.org/a/*");
    let said = played.hear(TOLD);
    let Message::Purge { number, store: 0, key, is_beginning: true } = &said[0] else { panic!("{said:?}") };
    assert_eq!(key, b"http://example.org/a/");
    assert!(said.len() > 2 && said.iter().all(|message| *message == said[0]), "{said:?}");
    played.say(&Message::Heard { number: *number });
    played.hear(TOLD / 4);
    assert_eq!(played.hear(TOLD * 3 / 2), [], "nobody repeats what was heard");

    let page = get(&one, "/b");
    let purge = |number, store| Message::Purge { number, store, key: b"http://example.org/b".to_vec(), is_beginning: true };
    played.say(&purge(1, 1));
    assert_eq!(played.hear(TOLD / 4), [Message::Heard { number: 1 }]);
    assert_eq!(get(&one, "/b"), page, "it was about a cache that this server does not have");
    (0..2).for_each(|_| played.say(&purge(2, 0)));
    assert_eq!(played.hear(TOLD / 2), [2, 2].map(|number| Message::Heard { number }), "it answers each time, and passes nothing on");
    assert_ne!(get(&one, "/b"), page);
}

#[test]
fn an_issuer_may_ask_another_server_than_the_one_that_has_ordered() {
    let meeting = Meeting::new();
    let mut played = Played::new(&meeting);
    let mut one = Server::with(&meeting.lines(1, "127.0.0.1 127.0.0.3", "key"), &[]);
    let request = "GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n";
    assert_eq!(common::parts(&one.send(request)).0, 404);
    // The HTTP worker can answer before the cluster thread has opened its socket.
    played.expect(is_usual);
    played.say(&Message::Proof { number: 7, answer: "token.thumb".to_owned() });
    played.expect(|message| matches!(message, Message::Heard { number: 7 }));
    assert_eq!(common::parts(&one.send(request)), (200, b"token.thumb".to_vec()));

    // Whoever has heard everything hears that it ends, and keeps its cache however long it is away.
    one.signal(libc::SIGTERM);
    assert_eq!(played.hear(TOLD), [Message::Bye]);
    assert_eq!(one.ended().0, Some(0));
}

#[test]
fn who_lacks_a_purge_for_good_empties_its_cache() {
    let (meeting, application) = (Meeting::new(), application());
    let mut played = Played::new(&meeting);
    let one = Server::with(&meeting.caching(1, "127.0.0.1 127.0.0.3", application), &[]);
    played.expect(is_usual);
    let page = get(&one, "/a");
    // Four purges were over before the first word. The fifth gets lost, and somebody passes on the farewell to a server that has it.
    for message in [told(4, false), told(5, false), Message::Bye] {
        played.say(&message);
    }
    thread::sleep(TOLD / 4);
    assert_eq!(get(&one, "/a"), page, "the fifth may still come");
    played.start_again();
    played.say(&told(0, false));
    thread::sleep(TOLD / 4);
    let next = get(&one, "/a");
    assert_ne!(next, page, "nobody repeats the fifth purge after a new start");
    played.say(&told(1, true));
    thread::sleep(TOLD / 4);
    assert_ne!(get(&one, "/a"), next, "nobody repeats a purge after the end");
}

#[test]
fn a_message_from_a_foreign_address_is_not_even_opened() {
    let (meeting, application) = (Meeting::new(), application());
    let mut played = Played::new(&meeting);
    let one = Server::with(&meeting.caching(1, "127.0.0.1 127.0.0.3", application), &[]);
    played.expect(is_usual);
    let page = get(&one, "/a");
    let purge = Message::Purge { number: 1, store: 0, key: b"http://example.org/a".to_vec(), is_beginning: true };
    let (datagram, to) = (played.cluster.seal(&purge, since_1970()).unwrap().remove(0), ("127.0.0.1", meeting.port));
    UdpSocket::bind("127.0.0.99:0").unwrap().send_to(&datagram, to).unwrap();
    thread::sleep(TOLD / 4);
    assert_eq!(get(&one, "/a"), page, "a stranger has sent it");
    let numbers = String::from_utf8(get(&one, "/numbers")).unwrap();
    assert!(numbers.contains("jetgate_cluster_messages_refused_total 1\n"), "{numbers}");
    // It would be refused the second time if somebody had looked into it.
    played.socket.send_to(&datagram, to).unwrap();
    assert_eq!(played.hear(TOLD / 4), [Message::Heard { number: 1 }]);
    assert_ne!(get(&one, "/a"), page);
}
