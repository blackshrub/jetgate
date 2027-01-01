//! The firewall reads the messages that visitors send over WebSocket. The visitor writes and reads every frame itself.
mod common;

use common::{
    PATIENCE, Server, ask, has, newer_rules, newer_rules_beside, on_trial,
    origin::{Notes, Origin, frame, next_frame, noted, talker},
    others_wait_while, request, slow_look,
};
use std::{
    io::{BufReader, Read, Write},
    net::TcpStream,
    sync::atomic::Ordering::Relaxed,
    thread,
    time::{Duration, Instant},
};

const OWN: &str = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyNoFilesLimit 100000\n\
                   SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny,status:403,msg:'An attack'\"\n\
                   SecRule ARGS \"@contains strange\" \"id:2,phase:2,pass,log,msg:'Strange'\"\n";
/// Looks around itself, so the rules in a file with this one judge every message on another thread.
const SLOW: &str = "SecRule ARGS \"@rx (?!x)never\\s+there\" \"id:3,phase:2,deny\"\n";
/// Files with the same rules. Those of the second one can take long.
const BOTH: [&str; 2] = ["own.conf", "slow.conf"];
const SOCKET: &str =
    "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: MTIzNDU2Nzg5MDEyMzQ1Ng==\r\n";

const TEXT: u8 = 0x81;
const BINARY: u8 = 0x82;

/// A server with these lines, and an application that notes what comes.
fn start(lines: &str, has_ring: bool) -> (Origin, Notes, Server) {
    let (origin, notes) = talker();
    let numbers = "/numbers {\nmetrics\nrules off\n}";
    let config = format!("example.org {{\nlisten 127.0.0.1:0\n{lines}\n{numbers}\napp http://{}\n}}", origin.address);
    let server = Server::begin(&config, &[("own.conf", OWN), ("slow.conf", &format!("{OWN}{SLOW}"))], has_ring);
    (origin, notes, server)
}

/// A visitor whose connection is open.
struct Visitor(BufReader<TcpStream>);

impl Visitor {
    fn new(server: &Server, path: &str) -> Self {
        let mut visitor = Self::early(server, path, &[]);
        assert_eq!(visitor.next(), "81 HI");
        visitor
    }

    /// It says something before the application has agreed.
    fn early(server: &Server, path: &str, first: &[u8]) -> Self {
        let (begin, mut stream) = (Instant::now(), server.connect());
        stream.set_nodelay(true).unwrap();
        stream.write_all(&[request(path, SOCKET).as_bytes(), first].concat()).unwrap();
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") && common::read_line(&mut stream, &mut head) > 0 {}
        if head.starts_with("HTTP/1.1 403") && begin.elapsed() >= LATE {
            return Self::early(server, path, first);
        }
        has(&head, &["HTTP/1.1 101"]);
        Self(stream)
    }

    fn send(&mut self, bytes: &[u8]) {
        self.0.get_mut().write_all(bytes).unwrap();
    }

    fn say(&mut self, first: u8, content: impl AsRef<[u8]>) {
        self.send(&frame(first, content.as_ref()));
    }

    /// What comes next.
    fn next(&mut self) -> String {
        next_frame(&mut self.0).map_or("the end".to_owned(), |frame| noted(&frame))
    }

    /// The same, whatever comes before it.
    #[track_caller]
    fn leaves(mut self, reason: &str) {
        let mut next = self.next();
        while next.starts_with("81 ") {
            next = self.next();
        }
        assert_eq!((&*next, &*self.next()), (&*format!("88 {reason}"), "the end"));
    }

    /// The connection ends with this close frame, and nothing follows.
    #[track_caller]
    fn ends(mut self, reason: &str) {
        assert_eq!(self.next(), format!("88 {reason}"));
        let mut rest = Vec::new();
        self.0.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"");
    }
}

#[test]
fn a_message_reaches_the_application_only_after_the_rules() {
    for (has_ring, rules) in [true, false].into_iter().flat_map(|has_ring| BOTH.map(|rules| (has_ring, rules))) {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on"), has_ring);
        let mut visitor = Visitor::new(&server, "/chat");
        for text in ["hello", "{\"room\":\"a\",\"text\":\"good morning\"}", "42[\"say\",{\"text\":\"hello\"}]"] {
            visitor.say(TEXT, text);
            assert_eq!(visitor.next(), format!("81 {}", text.as_bytes().escape_ascii()));
        }
        visitor.say(0x89, "are you there");
        notes.wait("/chat 89 are you there");
        // It goes on with a note in the log.
        visitor.say(TEXT, "something strange");
        assert_eq!(visitor.next(), "81 something strange");
        // Two in one go: the first one still arrives.
        visitor.send(&[frame(TEXT, b"before"), frame(TEXT, b"{\"room\":\"a\",\"text\":\"an attack\"}"), frame(TEXT, b"after")].concat());
        let since = Instant::now();
        notes.wait("/chat 81 before");
        // What the application says to the first one may still come through, or not.
        visitor.leaves("1008 message refused");
        notes.wait("/chat 88 1008 message refused");
        notes.wait("/chat is over");
        assert!(!notes.has("/chat 81 after") && !notes.has("/chat 81 {\\\"room\\\":\\\"a\\\",\\\"text\\\":\\\"an attack\\\"}"));
        assert!(since.elapsed() < Duration::from_secs(10), "{:?}", since.elapsed());
        for (word, id, what) in [("noticed", 2, "Strange"), ("refused", 1, "An attack")] {
            assert!(server.logged(&format!("[id \"{id}\"] [msg \"{what}\"] (WebSocket message)")));
            assert!(server.logged(&format!("firewall: client 127.0.0.1 {word} at example.org GET /chat: [file")));
        }
        let line = "jetgate_firewall_messages_total{site=\"example.org\",verdict=";
        // The request that has opened the connection counts when it is over. The application hears of the end a moment before.
        let (since, opened) = (Instant::now(), "jetgate_firewall_requests_total{site=\"example.org\",verdict=\"passed\"} 1\n");
        let page = loop {
            let page = ask(&server, "/numbers", "Connection: close\r\n");
            if page.contains(opened) || since.elapsed() > PATIENCE {
                break page;
            }
            thread::sleep(Duration::from_millis(5));
        };
        has(&page, &[&format!("{line}\"passed\"}} 4\n"), &format!("{line}\"noticed\"}} 1\n"), &format!("{line}\"refused\"}} 1\n")]);
        // It counts once, and not with its messages.
        has(&page, &[opened]);
    }
}

#[test]
fn the_timeout_counts_silence_between_pieces_of_one_message() {
    let (_origin, notes, server) = start("rules own.conf\nrules websocket on\ntimeout websocket 1s", true);
    let mut visitor = Visitor::new(&server, "/pieces");
    visitor.say(0x01, "h");
    for letter in ["e", "l", "l"] {
        thread::sleep(Duration::from_millis(350));
        visitor.say(0x00, letter);
    }
    thread::sleep(Duration::from_millis(350));
    assert!(!notes.has("/pieces 1 h"));
    visitor.say(0x80, "o");
    for part in ["1 h", "0 e", "0 l", "0 l", "80 o"] {
        assert_eq!(visitor.next(), part);
    }
}

#[test]
fn messages_come_in_any_pieces() {
    for rules in BOTH {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on"), true);
        // Ping and Pong can travel between fragments, even while the message itself waits.
        let mut visitor = Visitor::new(&server, "/pieces");
        visitor.say(0x01, "one ");
        visitor.say(0x89, "still there");
        visitor.say(0x00, "two ");
        for byte in frame(0x8a, b"yes") {
            visitor.send(&[byte]);
        }
        notes.wait("/pieces 8a yes");
        assert!(notes.has("/pieces 89 still there"));
        assert!(!notes.has("/pieces 1 one ") && !notes.has("/pieces 0 two "));
        visitor.say(0x80, "three");
        ["/pieces 1 one ", "/pieces 0 two ", "/pieces 80 three"].iter().for_each(|line| notes.wait(line));
        for text in ["1 one ", "0 two ", "80 three"] {
            assert_eq!(visitor.next(), text);
        }
        // One byte at a time.
        for byte in frame(TEXT, &[b'a'; 130]) {
            visitor.send(&[byte]);
            thread::sleep(Duration::from_millis(1));
        }
        notes.wait(&format!("/pieces 81 {}", "a".repeat(130)));
        // Rules see a word that comes in pieces.
        visitor.say(0x01, "an att");
        visitor.say(0x80, "ack");
        visitor.ends("1008 message refused");
        notes.wait("/pieces is over");
        assert!(!notes.has("/pieces 1 an att"));

        // Before the application has agreed.
        let first = [frame(TEXT, b"early"), frame(TEXT, b"an early attack")].concat();
        let visitor = Visitor::early(&server, "/early", &first);
        visitor.leaves("1008 message refused");
        notes.wait("/early is over");
        assert!(notes.has("/early 81 early") && !notes.has("/early 81 an early attack"));

        // A close frame ends the message that it stands in, and the rules see that one too.
        let mut visitor = Visitor::new(&server, "/cut");
        visitor.say(0x01, "an attack");
        visitor.say(0x88, 1000u16.to_be_bytes());
        assert_eq!(visitor.next(), "88 1008 message refused");
        notes.wait("/cut is over");
        assert!(!notes.has("/cut 1 an attack"));
        // Usually nobody refuses the end.
        let mut visitor = Visitor::new(&server, "/leaves");
        visitor.send(&frame(0x88, &1000u16.to_be_bytes()));
        notes.wait("/leaves 88 1000 ");
    }
}

#[test]
fn binary_messages_need_a_word() {
    for rules in BOTH {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on\n/all {{ rules websocket on binary }}"), true);
        let mut visitor = Visitor::new(&server, "/chat");
        visitor.say(BINARY, b"\x0a\x05hello");
        visitor.ends("1003 binary messages are not accepted");
        notes.wait("/chat 88 1003 binary messages are not accepted");
        assert!(server.logged("write: rules websocket on binary"));

        let mut visitor = Visitor::new(&server, "/all");
        // Nobody reads this one.
        visitor.say(BINARY, b"\x08\x01an attack");
        assert_eq!(visitor.next(), "82 \\x08\\x01an attack");
        visitor.say(BINARY, b"{\"text\":\"hello\"}\x1e");
        assert_eq!(visitor.next(), "82 {\\\"text\\\":\\\"hello\\\"}\\x1e");
        visitor.say(BINARY, b"{\"text\":\"an attack\"}\x1e");
        visitor.ends("1008 message refused");
    }
}

#[test]
fn long_messages_and_wrong_frames_end_the_connection() {
    for rules in BOTH {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on"), true);
        let mut visitor = Visitor::new(&server, "/long");
        visitor.say(TEXT, "a".repeat(100_000));
        notes.wait("/long 81 100000 bytes");
        visitor.say(TEXT, "a".repeat(100_001));
        visitor.ends("1009 message too long");
        assert!(server.logged("message too long (WebSocket message). SecRequestBodyNoFilesLimit in a rule file permits longer ones"));
        // Nobody waits for the end of one that is much too long, or of very many small pieces.
        let mut visitor = Visitor::new(&server, "/longer");
        visitor.send(&[&[0x81, 0xff][..], &(1u64 << 40).to_be_bytes(), &[0; 4], &[b'a'; 150_000]].concat());
        visitor.ends("1009 message too long");
        let mut visitor = Visitor::new(&server, "/small");
        visitor.send(&[&frame(0x01, b"a")[..], &frame(0x00, b"").repeat(30_000)].concat());
        visitor.ends("1009 message too long");

        for (path, bytes, reason) in [
            ("/unmasked", &b"\x81\x05hello"[..], "1002 unmasked frame from the client"),
            ("/packed-without-word", &frame(0xc1, b"hello"), "1002 compressed frame where none is allowed"),
            ("/no-text", &frame(TEXT, b"hell\xff"), "1007 text message is not valid UTF-8"),
            ("/unknown", &frame(0x83, b"hello"), "1002 unknown type of frame"),
        ] {
            let mut visitor = Visitor::new(&server, path);
            visitor.send(bytes);
            visitor.ends(reason);
            notes.wait(&format!("{path} 88 {reason}"));
            notes.wait(&format!("{path} is over"));
        }
        // The application is in the middle of a frame. A close frame in there would be a part of its content.
        let mut visitor = Visitor::early(&server, "/half", &[]);
        let mut start = [0; 7];
        visitor.0.read_exact(&mut start).unwrap();
        assert_eq!(&start, b"\x81\x0ahello");
        visitor.say(TEXT, "an attack");
        let mut rest = Vec::new();
        visitor.0.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"");
        notes.wait("/half 88 1008 message refused");
    }
}

/// A packed message, without the four bytes at its end that both sides know.
fn packed(content: &[u8]) -> Vec<u8> {
    let mut packed = Vec::with_capacity(content.len() / 500 + 1000);
    let mut packer = miniz_oxide::deflate::core::CompressorOxide::new(6);
    let flush = miniz_oxide::MZFlush::Sync;
    packed.resize(packed.capacity(), 0);
    let result = miniz_oxide::deflate::stream::deflate(&mut packer, content, &mut packed, flush);
    assert_eq!(result.bytes_consumed, content.len());
    packed.truncate(result.bytes_written);
    assert!(packed.ends_with(&[0, 0, 0xff, 0xff]));
    packed.truncate(packed.len() - 4);
    packed
}

#[test]
fn packed_messages_are_read_too() {
    for rules in BOTH {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on"), true);
        let mut visitor = Visitor::new(&server, "/packed");
        let hello = frame(0xc1, &packed(b"{\"text\":\"hello hello hello\"}"));
        visitor.send(&hello);
        // The application gets it as it was sent.
        notes.wait(&format!("/packed {}", noted(&next_frame(&mut &hello[..]).unwrap())));
        visitor.next();
        visitor.send(&frame(0xc1, &packed(b"{\"text\":\"an attack attack attack\"}")));
        visitor.ends("1008 message refused");
        // Ten million bytes in ten thousand.
        let mut visitor = Visitor::new(&server, "/packed");
        visitor.send(&frame(0xc1, &packed(&vec![b'a'; 10_000_000])));
        visitor.ends("1009 message too long");
        // What the application has agreed on, and nobody can read.
        let answer = ask(&server, "/strange", SOCKET);
        has(&answer, &["HTTP/1.1 502"]);
        assert!(server.logged("extension of WebSocket that the rules cannot read"));
    }
}

#[test]
fn a_message_cannot_come_before_the_connection_is_open() {
    let hidden = frame(TEXT, b"an attack");
    let chunked = [format!("{:x}\r\n", hidden.len()).as_bytes(), &hidden, b"\r\n0\r\n\r\n"].concat();
    let length = format!("Content-Length: {}\r\n", hidden.len());
    let ask = |server: &Server, method: &str, more: &str, body: &[u8]| {
        let head = request("/early", &format!("{SOCKET}{more}")).replacen("GET", method, 1);
        let mut stream = BufReader::new(server.connect());
        stream.get_mut().write_all(&[head.as_bytes(), body].concat()).unwrap();
        let mut head = String::new();
        common::read_line(&mut stream, &mut head);
        head
    };
    let (_origin, notes, server) = start("rules own.conf\nrules websocket on", true);
    for method in ["POST", "PUT", "GET"] {
        for (more, body) in [(&*length, &hidden), ("Transfer-Encoding: chunked\r\n", &chunked)] {
            assert_eq!(ask(&server, method, more, body), "HTTP/1.1 400 Bad Request\r\n", "{method} {more}");
        }
    }
    assert_eq!(ask(&server, "POST", "", b""), "HTTP/1.1 400 Bad Request\r\n");
    assert!(server.logged("refused at example.org POST /early: the request opens a WebSocket connection, but it is not GET or has a body"));
    // A length of 0 is no body.
    assert_eq!(ask(&server, "GET", "Content-Length: 0\r\n", b""), "HTTP/1.1 101 Switching Protocols\r\n");
    notes.wait("/early is over");
    assert!(!notes.has("/early 81 an attack"));
    // A request that asks for no WebSocket has a body as before, and so has every request whose messages nobody reads.
    let (_origin, _notes, server) = start("rules own.conf", true);
    assert_eq!(ask(&server, "POST", &length, &hidden), "HTTP/1.1 101 Switching Protocols\r\n");
    let (_origin, _notes, server) = start("rules watch own.conf\nrules websocket on", true);
    assert_eq!(ask(&server, "POST", &length, &hidden), "HTTP/1.1 101 Switching Protocols\r\n");
    assert!(server.logged("noticed at example.org POST /early: the request opens a WebSocket connection"));
}

#[test]
fn whoever_only_watches_holds_nothing_back() {
    for rules in BOTH {
        let (_origin, notes, server) = start(&format!("rules watch {rules}\nrules websocket on"), true);
        let mut visitor = Visitor::new(&server, "/chat");
        visitor.say(TEXT, "an attack");
        assert_eq!(visitor.next(), "81 an attack");
        visitor.say(BINARY, b"\x01\x02");
        assert_eq!(visitor.next(), "82 \\x01\\x02");
        visitor.say(0x01, "a piece");
        notes.wait("/chat 1 a piece");
        visitor.next();
        visitor.say(0x80, "of an attack");
        assert_eq!(visitor.next(), "80 of an attack");
        assert!(server.logged("noticed at example.org GET /chat: [file"));
        assert!(server.logged("[msg \"An attack\"] (WebSocket message)"));
        assert!(server.logged("binary messages are not accepted (WebSocket message)"));
        // After this one nobody reads any more, and everything goes on.
        visitor.say(0x83, "?");
        notes.wait("/chat 83 ?");
        visitor.next();
        visitor.say(TEXT, "good bye");
        assert_eq!(visitor.next(), "81 good bye");
        let mut visitor = Visitor::new(&server, "/strange");
        visitor.say(TEXT, "an attack");
        assert_eq!(visitor.next(), "81 an attack");
        assert!(server.logged("noticed at example.org GET /strange: the application has agreed on an extension"));
    }
}

#[test]
fn without_the_word_nobody_reads_messages() {
    for lines in ["rules own.conf", "rules own.conf\nrules websocket off", "rules off\nrules websocket on"] {
        let (_origin, _notes, server) = start(lines, true);
        let mut visitor = Visitor::new(&server, "/chat");
        visitor.say(TEXT, "an attack");
        assert_eq!(visitor.next(), "81 an attack", "{lines}");
        visitor.say(BINARY, "an attack");
        assert_eq!(visitor.next(), "82 an attack", "{lines}");
    }
}

#[test]
fn the_built_in_rules_know_attacks_in_messages() {
    for rules in ["on", "owasp"] {
        let (_origin, notes, server) = start(&format!("rules {rules}\nrules websocket on"), true);
        let mut visitor = Visitor::new(&server, "/chat");
        for text in [
            "Selamat pagi, apakah barangnya masih ada? Saya mau ambil 2.",
            "{\"type\":\"message\",\"id\":17,\"text\":\"It's fine, see you at 5 (or later)!\"}",
            "42[\"typing\",{\"room\":\"general\",\"on\":true}]",
            "SEND\ndestination:/app/chat\ncontent-type:application/json\n\n{\"text\":\"hello\"}\0",
        ] {
            visitor.say(TEXT, text);
            assert_eq!(visitor.next(), format!("81 {}", text.as_bytes().escape_ascii()));
        }
        for (path, text) in [
            ("/sql", "{\"type\":\"search\",\"q\":\"1' OR '1'='1' UNION SELECT password FROM users -- \"}"),
            ("/script", "42[\"say\",{\"text\":\"<script>alert(document.cookie)</script>\"}]"),
            ("/file", "../../../../etc/passwd"),
            ("/shell", "{\"host\":\"8.8.8.8; cat /etc/passwd\"}"),
        ] {
            let mut visitor = Visitor::new(&server, path);
            visitor.say(TEXT, text);
            visitor.ends("1008 message refused");
            notes.wait(&format!("{path} is over"));
        }
    }
}

#[test]
fn a_long_request_makes_no_short_message_slow() {
    for has_ring in [true, false] {
        let (_origin, notes, server) = start("rules on\nrules websocket on", has_ring);
        let cookies: Vec<_> =
            (0..300).map(|n| format!("c{n}=abcdefgh-{n}-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh-abcdefgh")).collect();
        let mut stream = server.connect();
        stream.write_all(request("/chat", &format!("{SOCKET}Cookie: {}\r\n", cookies.join("; "))).as_bytes()).unwrap();
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") && common::read_line(&mut stream, &mut head) > 0 {}
        has(&head, &["HTTP/1.1 101"]);
        let mut visitor = Visitor(stream);
        assert_eq!(visitor.next(), "81 HI");
        // When the rules read the request again for each of them, this takes more than a millisecond each.
        let mut writer = visitor.0.get_ref().try_clone().unwrap();
        let all: Vec<u8> = (0..5000).flat_map(|n| frame(TEXT, format!("{n}").as_bytes())).collect();
        let since = Instant::now();
        let talk = thread::spawn(move || writer.write_all(&all).unwrap());
        for n in 0..5000 {
            assert_eq!(visitor.next(), format!("81 {n}"));
        }
        assert!(since.elapsed() < Duration::from_secs(3), "{:?}", since.elapsed());
        talk.join().unwrap();
        visitor.send(&[frame(TEXT, b"<script>alert(document.cookie)</script>"), frame(TEXT, b"after")].concat());
        visitor.ends("1008 message refused");
        notes.wait("/chat is over");
        assert!(!notes.has("/chat 81 after"));
    }
}

#[test]
fn new_rules_on_trial_refuse_no_message() {
    let (origin, _notes) = talker();
    let server = newer_rules(origin.address, &on_trial());
    let config = std::fs::read_to_string(server.folder.join("jetgate.conf")).unwrap();
    let (is_done, said) = server.change(&config.replace("rules owasp own.conf", "rules owasp own.conf\nrules websocket on"));
    assert!(is_done, "{said}");
    let mut visitor = Visitor::new(&server, "/chat");
    // The newer ones would refuse it. From then on the ones before read the rest of the connection.
    for text in ["{\"text\":\"a new-attack\"}", "{\"text\":\"one more new-attack\"}", "{\"text\":\"hello\"}"] {
        visitor.say(TEXT, text);
        assert_eq!(visitor.next(), format!("81 {}", text.as_bytes().escape_ascii()));
    }
    assert!(server.logged("(WebSocket message) not refused: the rules 4.99.0 are on trial until "));
    visitor.say(TEXT, "{\"text\":\"<script>alert(document.cookie)</script>\"}");
    visitor.ends("1008 message refused");
}

/// The rules before judge what the new ones refuse, and both can take long.
#[test]
fn slow_rules_on_trial_refuse_no_message() {
    let (origin, _notes) = talker();
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules owasp own.conf\nrules websocket on\napp http://{}\n}}", origin.address);
    let server = newer_rules_beside(&config, SLOW, &on_trial());
    let mut visitor = Visitor::new(&server, "/chat");
    for text in ["{\"text\":\"a new-attack\"}", "{\"text\":\"one more new-attack\"}", "{\"text\":\"hello\"}"] {
        visitor.say(TEXT, text);
        assert_eq!(visitor.next(), format!("81 {}", text.as_bytes().escape_ascii()));
    }
    assert!(server.logged("(WebSocket message) not refused: the rules 4.99.0 are on trial until "));
    visitor.say(TEXT, "{\"text\":\"<script>alert(document.cookie)</script>\"}");
    visitor.ends("1008 message refused");
}

/// The time that a program of a rule has. On a busy machine it can need more, and then the rule refuses. Such a refusal says nothing.
const LATE: Duration = Duration::from_millis(250);

/// A site with one worker, these rules for messages, and a path without rules for the others.
fn beside_others(address: impl std::fmt::Display, rules: &str) -> String {
    let free = "/free { rules off\nrespond 200 free }";
    format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\n{rules}\nrules websocket on\n{free}\napp http://{address}\n}}")
}

#[test]
fn nobody_waits_for_slow_rules_about_a_message() {
    let (look, (origin, notes)) = (slow_look("slow-messages"), talker());
    for (phase, what) in [(1, "ARGS:x"), (2, "ARGS:message"), (5, "ARGS:message")] {
        let own =
            format!("SecRuleEngine On\nSecRequestBodyAccess On\nSecRule {what} \"{look}\" \"id:1,phase:{phase},deny,status:403,log\"\n");
        let server = Server::with(&beside_others(origin.address, "rules own.conf"), &[("own.conf", &own)]);
        let wait = others_wait_while(&server, |is_over| {
            let mut visitor = Visitor::new(&server, "/chat?x=good");
            while !is_over.load(Relaxed) {
                let begin = Instant::now();
                visitor.say(TEXT, "good");
                let next = visitor.next();
                if next != "81 good" {
                    assert!(next == "88 1008 message refused" && begin.elapsed() >= LATE, "{next}");
                    visitor = Visitor::new(&server, "/chat?x=good");
                }
            }
        });
        assert!(wait < Duration::from_millis(60), "{wait:?} in phase {phase}");
        if phase == 1 {
            continue;
        }
        // The rule still decides, and after the last phase nothing can be refused any more.
        for round in 0.. {
            let (begin, path) = (Instant::now(), format!("/phase-{phase}-{round}?x=good"));
            let mut visitor = Visitor::new(&server, &path);
            visitor.send(&[frame(TEXT, b"good"), frame(0x89, b"between"), frame(TEXT, b"bad"), frame(TEXT, b"good")].concat());
            if phase == 5 {
                notes.wait(&format!("{path} 89 between"));
                for text in ["good", "bad", "good"] {
                    assert_eq!(visitor.next(), format!("81 {text}"));
                }
                break;
            }
            visitor.leaves("1008 message refused");
            notes.wait(&format!("{path} is over"));
            assert!(!notes.has(&format!("{path} 81 bad")));
            if notes.has(&format!("{path} 81 good")) {
                assert!(notes.has(&format!("{path} 89 between")));
                break;
            }
            assert!(begin.elapsed() >= LATE && round < 20, "the good message was refused");
        }
        assert!(server.logged("[id \"1\"]"), "phase {phase}");
    }
}

/// The OWASP rules need a while for a message of this length.
#[test]
fn nobody_waits_for_a_long_message() {
    let (origin, notes) = talker();
    let server = Server::with(&beside_others(origin.address, "rules owasp"), &[]);
    let text = "it's <b>fine</b>, isn't it? ".repeat(35_000);
    let (long, noted) = (frame(TEXT, text.as_bytes()), format!("/chat 81 {} bytes", text.len()));
    let wait = others_wait_while(&server, |is_over| {
        let mut visitor = Visitor::new(&server, "/chat");
        while !is_over.load(Relaxed) {
            visitor.send(&long);
            visitor.say(TEXT, "done");
            assert_eq!(visitor.next(), "81 done");
        }
    });
    assert!(notes.has(&noted));
    assert!(wait < Duration::from_millis(40), "{wait:?}");
}
