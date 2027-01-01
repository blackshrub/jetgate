//! Calls with gRPC go to the application and come back, in both directions at once.
mod common;
use common::{authority::*, calls::*, *};
use std::io::{Read, Write};

fn start(rules: Option<&str>) -> (Calls, Server) {
    let calls = Calls::start();
    let server = Server::answering(&format!("log access.log\napp grpc://{}", calls.address), rules);
    (calls, server)
}

fn has(said: &Said, status: u8) -> bool {
    said.status == 200 && !said.is_reset && said.fields.contains(&format!("grpc-status: {status}\n"))
}

#[test]
fn a_call_comes_back_with_its_status() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let said = caller.ask("/one", b"hello");
    assert!(has(&said, 0) && said.fields.contains("content-type: application/grpc\n"), "{said:?}");
    assert!(calls.count("te: trailers\n") == 1 && calls.count(":authority: ") == 1 && calls.count(":path: /one\n") == 1);
    assert!(has(&caller.ask("/none", b"hello"), 5));
}

#[test]
fn pieces_go_on_in_either_direction() {
    let (_calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let said = caller.ask("/many", b"hello");
    assert!(has(&said, 0) && said.body == b"piece 0;piece 1;piece 2;piece 3;piece 4;", "{said:?}");
    let call = caller.call("/collect", &[]);
    (0..3).for_each(|_| caller.send(call, b"hello", false));
    caller.send(call, b"", true);
    let said = caller.end(call);
    assert!(has(&said, 0) && said.body == b"15", "{said:?}");
}

/// The library for Go takes such a field for a broken connection, and closes it with the calls of everybody else.
#[test]
fn a_field_behind_a_request_stays_here() {
    let (calls, server) = start(None);
    let (mut other, mut caller) = (Caller::new(&server), Caller::new(&server));
    let waiting = other.call("/collect", &[]);
    other.send(waiting, b"hello", false);
    for field in ["x-checksum", "x-real-ip", "x-remote-user"] {
        let call = caller.call("/collect", &[]);
        caller.send(call, b"hello", false);
        caller.end_with(call, field, "one");
        let said = caller.end(call);
        assert!(has(&said, 0) && said.body == b"5", "{field}: {said:?}");
        assert_eq!(calls.count(&format!("{field}: ")), 0);
    }
    other.send(waiting, b"", true);
    assert!(has(&other.end(waiting), 0));
}

/// The answer to each piece comes before the next one is sent. A firewall does not wait for the end either, and still sees the address.
#[test]
fn both_sides_talk_at_once() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS:bad \"@streq 1\" \"id:1,phase:2,deny,status:403\"";
    for rules in [None, Some(rules)] {
        let (_calls, server) = start(rules);
        let mut caller = Caller::new(&server);
        let call = caller.call("/talk", &[]);
        for piece in 0..10 {
            let piece = format!("<{piece}>");
            caller.send(call, piece.as_bytes(), false);
            caller.until(call, |said| said.body.ends_with(piece.as_bytes()));
        }
        caller.send(call, b"", true);
        assert!(has(&caller.end(call), 0));
        let call = caller.call("/talk?bad=1", &[]);
        caller.send(call, b"hello", true);
        assert_eq!(caller.end(call).status, if rules.is_some() { 403 } else { 200 });
    }
}

#[test]
fn large_messages_wait_for_room() {
    let (_calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let said = caller.ask("/collect", &vec![7; 3 << 20]);
    assert!(has(&said, 0) && said.body == (3 << 20).to_string().as_bytes(), "{} {}", said.fields, said.body.len());
    let said = caller.ask("/big", b"hello");
    assert!(has(&said, 0) && said.body == vec![7; 1 << 20], "{} {}", said.fields, said.body.len());
}

/// All of them are open at once.
#[test]
fn many_calls_share_a_connection() {
    let (calls, server) = start(None);
    let mut callers: Vec<_> = (0..4).map(|_| Caller::new(&server)).collect();
    let open: Vec<Vec<u32>> = callers.iter_mut().map(|caller| (0..50).map(|_| caller.call("/talk", &[])).collect()).collect();
    for (caller, open) in callers.iter_mut().zip(&open) {
        open.iter().for_each(|&call| caller.send(call, format!("<{call}>").as_bytes(), false));
        for &call in open {
            caller.until(call, |said| said.body == format!("<{call}>").as_bytes());
        }
    }
    for (caller, open) in callers.iter_mut().zip(&open) {
        open.iter().for_each(|&call| caller.send(call, b"", true));
        assert!(open.iter().all(|&call| has(&caller.end(call), 0)));
    }
    // Four visitors meet at most four workers.
    assert!((1..=4).contains(&calls.count("a connection")), "{}", calls.count("a connection"));
}

#[test]
fn an_application_learns_that_a_visitor_has_left() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let call = caller.call("/silent", &[]);
    assert!(calls.saw(":path: /silent\n"));
    caller.leave(call);
    assert!(calls.saw("gone /silent"));
    let call = caller.call("/talk", &[]);
    caller.send(call, b"hello", false);
    caller.until(call, |said| said.body == b"hello");
    drop(caller);
    assert!(calls.saw("gone /talk"));
}

#[test]
fn faults_are_told_in_words_of_grpc() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let call = caller.call("/die", &[]);
    caller.send(call, b"hello", false);
    let said = caller.end(call);
    assert!(has(&said, 14) && said.body == b"half", "{said:?}");
    let call = caller.call("/silent", &[("grpc-timeout", "300m")]);
    let said = caller.end(call);
    assert!(has(&said, 4) && calls.saw("gone /silent"), "{said:?}");
    assert!(server.written("access.log", " 504 ").contains("\"POST /silent HTTP/2.0\" 504 "));
    let away = Server::answering("log access.log\napp grpc://127.0.0.1:1", None);
    let said = Caller::new(&away).ask("/one", b"hello");
    assert!(
        has(&said, 14) && said.fields.contains("grpc-message: ") && said.fields.contains("content-type: application/grpc\n"),
        "{said:?}"
    );
    assert!(away.written("access.log", " 502 ").contains("\"POST /one HTTP/2.0\" 502 "));
    let old = away.send("POST /one HTTP/1.1\r\nhost: example.org\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    assert!(old.starts_with(b"HTTP/1.1 505 "), "{}", old.escape_ascii());
}

#[test]
fn an_application_that_leaves_gets_no_new_calls() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let open = caller.call("/talk", &[]);
    caller.send(open, b"one", false);
    caller.until(open, |said| said.body == b"one");
    assert!(has(&caller.ask("/leave", b"hello"), 0));
    assert!(has(&caller.ask("/one", b"hello"), 0));
    assert_eq!(calls.count("a connection"), 2);
    caller.send(open, b"two", true);
    let said = caller.end(open);
    assert!(has(&said, 0) && said.body == b"onetwo", "{said:?}");
}

#[test]
fn another_member_gets_what_nobody_has_worked_on() {
    let calls = Calls::start();
    let site = "example.org {\nlisten 127.0.0.1:0\nrules off\napp grpc://shop\n}\n";
    let server = Server::with(&format!("{site}group shop {{\n127.0.0.1:1\n{}\n}}\n", calls.address), &[]);
    let mut caller = Caller::new(&server);
    for _ in 0..3 {
        let said = caller.ask("/collect", b"hello");
        assert!(has(&said, 0) && said.body == b"5", "{said:?}");
    }
    // A request without a single byte has to end there too.
    for _ in 0..3 {
        let said = caller.ask("/collect", b"");
        assert!(has(&said, 0) && said.body == b"0", "{said:?}");
    }
    assert!(server.logged("127.0.0.1:1"));
}

#[test]
fn limits_that_somebody_has_chosen_hold() {
    let calls = Calls::start();
    let server = Server::answering(&format!("log access.log\ntimeout answer 1s\nupload 1MB\napp grpc://{}", calls.address), None);
    let mut caller = Caller::new(&server);
    let said = caller.ask("/silent", b"hello");
    assert!(has(&said, 4) && calls.saw("gone /silent"), "{said:?}");
    let call = caller.call("/collect", &[]);
    caller.send(call, &vec![7; 1 << 20], false);
    caller.send(call, b"more", false);
    let said = caller.end(call);
    assert!(has(&said, 8) && calls.saw("gone /collect"), "{said:?}");
    assert!(has(&caller.ask("/collect", b"hello"), 0));
    assert!(server.written("access.log", "/collect HTTP/2.0\" 200 ").contains("\"POST /collect HTTP/2.0\" 413 "));
    assert!(server.logged("timeout answer 5s"));
}

/// The rules of the OWASP project do not have this kind of content in their list. Only a path that leads to gRPC takes it, and everything
/// else in the head is looked at as always.
#[test]
fn the_built_in_rules_let_calls_pass_and_refuse_attacks() {
    // The engine reads what is no JSON as a text.
    for (rules, unreadable) in [("on", 200), ("owasp", 400)] {
        check_calls(rules, unreadable);
    }
}

fn check_calls(rules: &str, unreadable: u16) {
    let (calls, application) = (Calls::start(), Application::start());
    let site = format!("http://example.org {{\nlisten 127.0.0.1:0\nrules {rules}\n");
    let server = Server::with(&format!("{site}app http://{}\n/shop.Cart/* app grpc://{}\n}}\n", application.address, calls.address), &[]);
    let mut caller = Caller::new(&server);
    let web = ["application/grpc-web", "application/grpc-web+proto", "Application/GRPC-web-text"];
    for kind in ["application/grpc", "application/grpc+proto", "Application/GRPC+json"].iter().chain(&web) {
        let call = caller.call_of("/shop.Cart/Get", kind, &[("user-agent", "grpc-go/1.80.0"), ("grpc-accept-encoding", "gzip")]);
        let message = b"\0\0\0\0\x02\x08\x01";
        caller.send(call, if kind.ends_with("text") { b"AAAAAAIIAQ==" } else { message }, true);
        let said = caller.end(call);
        assert!(said.status == 200 && (web.contains(kind) || has(&said, 0)), "{kind}: {said:?}");
    }
    let refused = [
        ("/shop.Cart/Get", "application/grpc-web", ("x-note", "() { :; }; /bin/bash -c id")),
        ("/shop.Cart/Get", "application/grpc", ("x-note", "() { :; }; /bin/bash -c id")),
        ("/shop.Cart/Get?q=%3Cscript%3Ealert(1)%3C/script%3E", "application/grpc", ("x-note", "1")),
    ];
    for (path, kind, more) in refused {
        let call = caller.call_of(path, kind, &[more]);
        caller.send(call, b"\0\0\0\0\x02\x08\x01", true);
        assert_eq!(caller.end(call).status, 403, "{path} {kind} {more:?}");
    }
    // What only looks like a call passes like any other kind of content, and the rules read it if it is JSON.
    for (path, kind) in [
        ("/shop.Cart/Get", "application/evil"),
        ("/shop.Cart/Get", "application/grpc-webs"),
        ("/shop.Cart/Get", "application/grpc-web; boundary=1"),
        ("/shop.Cart/Get", "application/grpc+proto; boundary=1"),
        ("/upload", "application/grpc"),
    ] {
        for (message, is_refused) in [(&b"\0\0\0\0\x02\x08\x01"[..], false), (br#"{"q":"<script>alert(1)</script>"}"#, true)] {
            let call = caller.call_of(path, kind, &[("x-note", "1")]);
            caller.send(call, message, true);
            assert_eq!(caller.end(call).status == 403, is_refused, "{path} {kind}");
        }
    }
    // What is no call is read like the body of any other request.
    for (kind, body, wanted) in [
        ("application/json", &br#"{"q":"<script>alert(1)</script>"}"#[..], 403),
        ("application/json", b"{", unreadable),
        ("application/x-www-form-urlencoded", b"q=<script>alert(1)</script>", 403),
    ] {
        let call = caller.call_of("/shop.Cart/Get", kind, &[("user-agent", "test"), ("accept", "*/*")]);
        caller.send(call, body, true);
        assert_eq!(caller.end(call).status, wanted, "rules {rules} {kind}");
    }
    assert_eq!(calls.count(":path: "), 10 + usize::from(unreadable == 200));
}

/// What a browser gets of a call: the head of the answer, the messages, and the fields that a call has at its end.
struct Heard {
    head: String,
    messages: Vec<u8>,
    end: String,
}

/// Unpacks the body of an answer. The application of these tests sends what it likes instead of messages, so only the last piece has a head.
fn heard(head: String, body: &[u8]) -> Heard {
    let mut text = Vec::new();
    if head.to_ascii_lowercase().contains("grpc-web-text") {
        // Each piece may have an end of its own.
        body.chunks(4).for_each(|group| {
            let value = |c: u8| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|&sign| sign == c);
            let bits = group.iter().fold(0, |bits, &c| bits << 6 | value(c).unwrap_or(0));
            text.extend_from_slice(&bits.to_be_bytes()[5..][..3 - group.iter().filter(|&&c| c == b'=').count()]);
        });
    } else {
        text = body.to_vec();
    }
    let is_end =
        |at: &usize| text[*at] == 0x80 && text.get(at + 1..at + 5).is_some_and(|size| size == ((text.len() - at - 5) as u32).to_be_bytes());
    let at = (0..text.len()).rev().find(is_end).unwrap_or(text.len());
    let end = String::from_utf8_lossy(text.get(at + 5..).unwrap_or_default()).into_owned();
    Heard { head, messages: text[..at].to_vec(), end }
}

/// Reads one answer with HTTP/1.1.
fn read_one(stream: &mut (impl Read + ?Sized)) -> Heard {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut byte).unwrap();
            line.push(byte[0]);
        }
        let size = usize::from_str_radix(str::from_utf8(&line).unwrap().trim_end(), 16).unwrap();
        let mut piece = vec![0; size + 2];
        stream.read_exact(&mut piece).unwrap();
        body.extend_from_slice(&piece[..size]);
        if size == 0 {
            return heard(head, &body);
        }
    }
}

fn from_browser(path: &str, kind: &str, more: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("POST {path} HTTP/1.1\r\nhost: example.org\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n{more}\r\n", body.len());
    [head.as_bytes(), body].concat()
}

const BINARY: &str = "application/grpc-web+proto";
const TEXT: &str = "application/grpc-web-text";

#[test]
fn a_browser_calls_over_any_protocol() {
    let (calls, server) = start(None);
    let mut stream = server.connect();
    for (kind, body) in [(BINARY, &b"hello"[..]), (TEXT, b"aGVsbG8="), (TEXT, b"aGU=bGxv")] {
        stream
            .write_all(&from_browser("/talk", kind, "x-grpc-web: 1\r\nx-user-agent: grpc-web-javascript/0.1\r\nte: gzip\r\n", body))
            .unwrap();
        let said = read_one(&mut stream);
        assert!(
            said.head.starts_with("HTTP/1.1 200 ") && said.messages == b"hello" && said.end == "grpc-status: 0\r\n",
            "{} {}",
            said.head,
            said.end
        );
        assert!(said.head.contains(if kind == TEXT {
            "content-type: application/grpc-web-text+proto\r\n"
        } else {
            "content-type: application/grpc-web+proto\r\n"
        }));
    }
    let mut caller = Caller::new(&server);
    for (kind, body) in [(BINARY, &b"hello"[..]), (TEXT, b"aGVsbG8")] {
        let call = caller.call_of("/many", kind, &[("x-grpc-web", "1")]);
        caller.send(call, body, true);
        let said = caller.end(call);
        let said = heard(said.fields, &said.body);
        assert_eq!(
            (&*said.messages, &*said.end),
            (&b"piece 0;piece 1;piece 2;piece 3;piece 4;"[..], "grpc-status: 0\r\n"),
            "{}",
            said.head
        );
    }
    // The application sees calls like all others.
    assert_eq!((calls.count("content-type: application/grpc+proto\n"), calls.count("content-type: application/grpc\n")), (2, 3));
    assert_eq!((calls.count("te: trailers\n"), calls.count("x-user-agent: ")), (5, 3));
    assert_eq!(["x-grpc-web", "content-length", "connection: k", "te: gzip"].map(|name| calls.count(name)), [0; 4]);
    // The browser may want the answer in the other form.
    stream.write_all(&from_browser("/talk", BINARY, &format!("accept: {TEXT}\r\n"), b"hello")).unwrap();
    let said = read_one(&mut stream);
    assert!(said.head.contains(TEXT) && said.messages == b"hello", "{}", said.head);
    let accept = format!("accept: {TEXT};q=0.5\r\naccept: {BINARY}\r\n");
    stream.write_all(&from_browser("/talk", BINARY, &accept, b"hello")).unwrap();
    let said = read_one(&mut stream);
    assert!(said.head.contains(BINARY) && said.messages == b"hello", "{}", said.head);
}

#[test]
fn a_browser_learns_how_its_call_went() {
    let (calls, server) = start(None);
    let ask = |path: &str, kind: &str, more: &str, body: &[u8]| {
        let mut stream = server.connect();
        stream.write_all(&from_browser(path, kind, more, body)).unwrap();
        read_one(&mut stream)
    };
    for kind in [BINARY, TEXT] {
        let said = ask("/none", kind, "", b"");
        assert!(said.head.contains("grpc-status: 5\r\n") && said.messages.is_empty() && said.end.is_empty(), "{} {}", said.head, said.end);
        let said = ask("/die", kind, "", b"aGVsbG8=");
        assert!(said.messages == b"half" && said.end.starts_with("grpc-status: 14\r\ngrpc-message: "), "{} {}", said.head, said.end);
        let said = ask("/silent", kind, "grpc-timeout: 300m\r\n", b"");
        assert!(said.head.contains("grpc-status: 4\r\n") && said.head.contains("content-type: application/grpc-web"), "{}", said.head);
    }
    // What is no answer to a call goes to the browser as it is.
    let said = ask("/page", TEXT, "", b"");
    assert!(said.head.starts_with("HTTP/1.1 503 ") && said.head.contains("text/plain") && said.messages == b"away", "{}", said.head);
    for wrong in ["aGVsbG8=!", "aGVsb", "a=bc"] {
        let mut stream = server.connect();
        stream.write_all(&from_browser("/wrong", TEXT, "connection: close\r\n", wrong.as_bytes())).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 400 "), "{wrong}: {answer}");
    }
    assert_eq!(calls.count("/wrong"), 0);
    let away = Server::answering("log access.log\napp grpc://127.0.0.1:1", None);
    let mut stream = away.connect();
    stream.write_all(&from_browser("/one", BINARY, "", b"hello")).unwrap();
    let said = read_one(&mut stream);
    assert!(said.head.starts_with("HTTP/1.1 200 ") && said.head.contains("grpc-status: 14\r\n"), "{}", said.head);
    assert!(away.written("access.log", " 502 ").contains("\"POST /one HTTP/1.1\" 502 "));
}

#[test]
fn large_messages_of_a_browser_need_no_memory() {
    let calls = Calls::start();
    let server = Server::answering(&format!("log access.log\nupload 9MB\napp grpc://{}", calls.address), None);
    let mut stream = server.connect();
    let large: Vec<u8> = (0..6u32 << 18).flat_map(|number| number.to_be_bytes()[1..].to_vec()).collect();
    stream.write_all(&from_browser("/collect", BINARY, "", &large)).unwrap();
    assert_eq!(read_one(&mut stream).messages, large.len().to_string().as_bytes());
    stream.write_all(&from_browser("/collect", TEXT, "", &[b'A'; 8 << 20])).unwrap();
    assert_eq!(read_one(&mut stream).messages, (6 << 20).to_string().as_bytes());
    for kind in [BINARY, TEXT] {
        stream.write_all(&from_browser("/big", kind, "", b"aGVsbG8=")).unwrap();
        let said = read_one(&mut stream);
        assert!(said.messages == vec![7; 1 << 20] && said.end == "grpc-status: 0\r\n", "{} {}", said.messages.len(), said.end);
    }
    let mut chunks = String::from(
        "POST /collect HTTP/1.1\r\nhost: example.org\r\ncontent-type: application/grpc-web\r\ntransfer-encoding: chunked\r\n\r\n",
    );
    (0..10).for_each(|_| chunks += &format!("100000\r\n{}\r\n", "x".repeat(1 << 20)));
    let mut stream = server.connect();
    // It may end the connection before all of this has left.
    let _ = stream.write_all(chunks.as_bytes());
    let said = read_one(&mut stream);
    assert!(said.head.contains("grpc-status: 8\r\n"), "{}", said.head);
    assert!(server.written("access.log", " 413 ").contains("\"POST /collect HTTP/1.1\" 413 "));
}

#[test]
fn an_application_learns_that_a_browser_has_left() {
    let (calls, server) = start(None);
    for path in ["/silent", "/first"] {
        let mut stream = server.connect();
        stream.write_all(&from_browser(path, BINARY, "", b"hello")).unwrap();
        assert!(calls.saw(&format!(":path: {path}\n")));
        if path == "/first" {
            let mut some = [0; 512];
            while !some.windows(5).any(|some| some == b"first") {
                assert!(stream.read(&mut some).unwrap() > 0);
            }
        }
        drop(stream);
        assert!(calls.saw(&format!("gone {path}")), "{path}");
    }
    // One that only says that it sends nothing more still gets its answer.
    let mut stream = server.connect();
    stream.write_all(&from_browser("/talk", BINARY, "", b"hello")).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(read_one(&mut stream).messages, b"hello");
}

#[test]
fn a_group_asks_for_the_health_of_a_service() {
    let (first, second) = (Calls::start(), Calls::start());
    second.is_now(2);
    let group = |check: &str| {
        let site = "example.org {\nlisten 127.0.0.1:0\nrules off\napp grpc://shop\n}\n";
        format!("{site}group shop {{\n{}\n{}\ncheck {check} every 100ms within 5s\n}}\n", first.address, second.address)
    };
    let server = Server::with(&group("grpc shop.Cart"), &[]);
    let count = |calls: &Calls| calls.count(":path: /one\n");
    let ask = |server: &Server| (0..6).for_each(|_| assert!(has(&Caller::new(server).ask("/one", b"hello"), 0)));
    assert!(server.logged("it says about \"shop.Cart\" that it is not ready"));
    assert!(second.saw("health \\x00\\x00\\x00\\x00\\x0b\\n\\tshop.Cart") && second.saw(":path: /grpc.health.v1.Health/Check\n"));
    ask(&server);
    assert!(count(&first) == 6 && count(&second) == 0);
    second.is_now(1);
    assert!(server.logged(&format!("{} in the group shop is back after ", second.address)));
    ask(&server);
    assert!(count(&second) > 0);
    // One that does not know the service is out as well, unless somebody says that this is enough.
    first.is_now(0);
    assert!(server.logged("it does not know a service \"shop.Cart\""));
    drop(server);
    let before = count(&first);
    first.is_now(2);
    let server = Server::with(&group("grpc shop.Cart status 5"), &[]);
    assert!(server.logged("it says about \"shop.Cart\" that it is not ready"));
    first.is_now(0);
    assert!(server.logged(&format!("{} in the group shop is back after ", first.address)));
    ask(&server);
    assert!(count(&first) > before);
}

#[test]
fn applications_behind_tls_get_calls_too() {
    let pair = signed_again("calls.test");
    let (calls, old) = (Calls::secured(&pair, &["h2"]), Calls::secured(&pair, &["http/1.1"]));
    let lines = format!("app-certificate any\napp grpcs://{}\n/old/* app grpcs://{}", calls.address, old.address);
    let server = Server::answering(&lines, None);
    let mut caller = Caller::new(&server);
    let said = caller.ask("/many", b"hello");
    assert!(has(&said, 0) && said.body.starts_with(b"piece 0;"), "{said:?}");
    assert!(has(&caller.ask("/collect", &vec![7; 3 << 20]), 0) && calls.count(":scheme: https\n") == 2);
    let said = caller.ask("/old/one", b"hello");
    assert!(has(&said, 14) && server.logged("it does not speak HTTP/2 there"), "{said:?}");
}

#[test]
fn a_hundred_calls_share_a_connection_and_more_get_another() {
    let calls = Calls::start();
    let site = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\napp grpc://{}\n}}\n", calls.address);
    let server = Server::with(&site, &[]);
    let mut callers: Vec<_> = (0..2).map(|_| Caller::new(&server)).collect();
    let open: Vec<Vec<u32>> = callers.iter_mut().map(|caller| (0..75).map(|_| caller.call("/talk", &[])).collect()).collect();
    // Each call has to be at the application before the first one ends. Otherwise another one could take its place.
    for (caller, open) in callers.iter_mut().zip(&open) {
        open.iter().for_each(|&call| caller.send(call, b"hello", false));
        open.iter().for_each(|&call| drop(caller.until(call, |said| said.body == b"hello")));
    }
    for (caller, open) in callers.iter_mut().zip(&open) {
        open.iter().for_each(|&call| caller.send(call, b"", true));
        assert!(open.iter().all(|&call| has(&caller.end(call), 0)));
    }
    assert_eq!(calls.count("a connection"), 2);
}

/// The answer that somebody has written for this case comes instead of ours.
#[test]
fn a_page_of_ones_own_tells_about_a_fault() {
    let own = "errors 502 as 200 @away\n@away {\nheader content-type application/grpc\nheader grpc-status 14\nheader grpc-message closed\nrespond 200\n}";
    let server = Server::answering(&format!("app grpc://127.0.0.1:1\n{own}"), None);
    let said = Caller::new(&server).ask("/one", b"hello");
    assert!(said.fields.contains("grpc-message: closed\n"), "{said:?}");
}

#[test]
#[ignore = "takes a minute, because a connection has to be silent for so long"]
fn silent_connections_are_watched() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let (call, quiet) = (caller.call("/talk", &[]), caller.call("/silent", &[]));
    caller.send(quiet, b"", true);
    std::thread::sleep(std::time::Duration::from_secs(25));
    assert_eq!(calls.count("a ping"), 1);
    // More than the 60 seconds that others have for an answer.
    std::thread::sleep(std::time::Duration::from_secs(40));
    caller.send(call, b"hello", true);
    assert!(has(&caller.end(call), 0));
    caller.leave(quiet);
    assert!(calls.saw("gone /silent") && calls.count("the end of a connection") == 0);
}

#[test]
#[ignore = "takes a minute, because a connection has to be without a call for so long"]
fn connections_without_a_call_are_closed() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let call = caller.call("/talk", &[]);
    caller.send(call, b"hello", true);
    assert!(has(&caller.end(call), 0) && calls.count("the end of a connection") == 0);
    std::thread::sleep(std::time::Duration::from_secs(63));
    assert_eq!(calls.count("the end of a connection"), 1);
}
