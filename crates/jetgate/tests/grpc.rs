//! Calls with gRPC go to the application and come back, in both directions at once.
mod common;
use common::{authority::*, calls::*, *};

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
    let (calls, application) = (Calls::start(), Application::start());
    let site = "http://example.org {\nlisten 127.0.0.1:0\nrules on\n";
    let server = Server::with(&format!("{site}app http://{}\n/shop.Cart/* app grpc://{}\n}}\n", application.address, calls.address), &[]);
    let mut caller = Caller::new(&server);
    for kind in ["application/grpc", "application/grpc+proto", "Application/GRPC+json"] {
        let call = caller.call_of("/shop.Cart/Get", kind, &[("user-agent", "grpc-go/1.80.0"), ("grpc-accept-encoding", "gzip")]);
        caller.send(call, b"\0\0\0\0\x02\x08\x01", true);
        let said = caller.end(call);
        assert!(has(&said, 0), "{kind}: {said:?}");
    }
    let refused = [
        ("/shop.Cart/Get", "application/evil", ("x-note", "1")),
        ("/shop.Cart/Get", "application/grpc-web", ("x-note", "1")),
        ("/shop.Cart/Get", "application/grpc+proto; boundary=1", ("x-note", "1")),
        ("/shop.Cart/Get", "application/grpc", ("x-note", "() { :; }; /bin/bash -c id")),
        ("/shop.Cart/Get?q=%3Cscript%3Ealert(1)%3C/script%3E", "application/grpc", ("x-note", "1")),
        ("/upload", "application/grpc", ("x-note", "1")),
    ];
    for (path, kind, more) in refused {
        let call = caller.call_of(path, kind, &[more]);
        caller.send(call, b"\0\0\0\0\x02\x08\x01", true);
        assert_eq!(caller.end(call).status, 403, "{path} {kind} {more:?}");
    }
    assert_eq!(calls.count(":path: "), 3);
}

#[test]
fn a_group_asks_for_the_health_of_a_service() {
    let (first, second) = (Calls::start(), Calls::start());
    second.is_now(2);
    let group = |check: &str| {
        let site = "example.org {\nlisten 127.0.0.1:0\nrules off\napp grpc://shop\n}\n";
        format!("{site}group shop {{\n{}\n{}\ncheck {check} every 100ms\n}}\n", first.address, second.address)
    };
    let server = Server::with(&group("grpc shop.Cart"), &[]);
    let count = |calls: &Calls| calls.count(":path: /one\n");
    let ask = |server: &Server| (0..6).for_each(|_| assert!(has(&Caller::new(server).ask("/one", b"hello"), 0)));
    assert!(server.logged("it says about \"shop.Cart\" that it is not ready"));
    assert!(second.saw("health \\x00\\x00\\x00\\x00\\x0b\\n\\tshop.Cart") && second.saw(":path: /grpc.health.v1.Health/Check\n"));
    ask(&server);
    assert!(count(&first) == 6 && count(&second) == 0);
    second.is_now(1);
    assert!(server.logged("is back after"));
    ask(&server);
    assert!(count(&second) > 0);
    // One that does not know the service is out as well, unless somebody says that this is enough.
    first.is_now(0);
    assert!(server.logged("it does not know a service \"shop.Cart\""));
    let before = count(&first);
    let server = Server::with(&group("grpc shop.Cart status 5"), &[]);
    std::thread::sleep(std::time::Duration::from_millis(500));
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
    for (caller, open) in callers.iter_mut().zip(&open) {
        open.iter().for_each(|&call| caller.send(call, b"hello", true));
        assert!(open.iter().all(|&call| caller.end(call).body == b"hello"));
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
#[ignore = "takes two minutes, because a connection has to be silent for so long"]
fn silent_connections_are_watched_and_closed() {
    let (calls, server) = start(None);
    let mut caller = Caller::new(&server);
    let call = caller.call("/talk", &[]);
    std::thread::sleep(std::time::Duration::from_secs(25));
    assert_eq!(calls.count("a ping"), 1);
    // More than the 60 seconds that others have for an answer.
    let quiet = caller.call("/silent", &[]);
    caller.send(quiet, b"", true);
    std::thread::sleep(std::time::Duration::from_secs(65));
    caller.send(call, b"hello", true);
    assert!(has(&caller.end(call), 0));
    caller.leave(quiet);
    assert!(calls.saw("gone /silent") && calls.count("the end of a connection") == 0);
    std::thread::sleep(std::time::Duration::from_secs(63));
    assert_eq!(calls.count("the end of a connection"), 1);
}
