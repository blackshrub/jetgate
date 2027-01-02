//! Checks what goes out beside the request of a visitor: the question whether it may pass, and copies of it.
mod common;

use common::{origin::*, *};
use std::{
    io::{BufReader, Read, Write},
    thread,
    time::{Duration, Instant},
};

/// The value of a header in a request, if it is there.
fn value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = head.split("\r\n").filter_map(|line| line.split_once(": "));
    lines.find(|(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value)
}

/// It lets in whoever has the right key.
fn gate() -> Origin {
    Origin::new(|head, _, stream| match value(head, "x-key") {
        Some("yes") => reply(stream, 200, "Remote-User: alice\r\nSet-Cookie: fresh=1\r\nSet-Cookie: other=2\r\n", b"Come in"),
        Some("nameless") => reply(stream, 204, "", b""),
        Some("login") => reply(stream, 302, "Location: https://login.test/?to=a\r\nSet-Cookie: back=a\r\n", b""),
        Some("basic") => reply(stream, 401, "WWW-Authenticate: Basic realm=\"House\"\r\nSet-Cookie: seen=1\r\n", b""),
        Some("no") => reply(stream, 403, "Content-Type: text/x-no\r\n", b"Go away"),
        Some("large") => reply(stream, 403, "", &body(1_100_000)),
        Some("broken") => reply(stream, 500, "", b""),
        _ => reply(stream, 401, "Content-Type: text/html\r\n", b"<h1>Who are you?</h1>"),
    })
}

fn house() -> Origin {
    Origin::new(|head, _, stream| reply(stream, 200, "", format!("house {}", target(head)).as_bytes()))
}

fn post(target: &str, more: &str, body: &str) -> String {
    let length = body.len();
    format!(
        "POST {target} HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\nConnection: close\r\n{more}\r\n{body}"
    )
}

#[test]
fn nobody_comes_in_without_a_yes() {
    for has_ring in [true, false] {
        let (gate, house) = (gate(), house());
        let site = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nask {}/verify {{ pass Remote-User X-Role }}\napp {}\n/open/* {{\nask off\n}}
            /away/* ask 127.0.0.1:1/verify\n/said respond 200 said\n/own/* errors 401 https://login.test/?rd={{uri}}
            /chosen {{ if {{method}} is GET {{ respond 200 chosen }} }}
            /shown/* errors 401 /open/login\n}}\n",
            gate.address, house.address
        );
        let server = Server::begin(&site, &[], has_ring);

        let answer = ask(&server, "/a?b=1", "X-Key: yes\r\nRemote-User: mallory\r\nX-Role: admin\r\nX-Forwarded-Uri: /open/x\r\n");
        has(&answer, &["HTTP/1.1 200 ", "\r\nSet-Cookie: fresh=1\r\nSet-Cookie: other=2\r\n", "\r\n\r\nhouse /a?b=1"]);
        let asked = &house.asked("/a?b=1")[0];
        assert_eq!((value(asked, "remote-user"), value(asked, "x-role")), (Some("alice"), None), "{asked}");
        let question = &gate.asked("/verify")[0];
        has(question, &["GET /verify HTTP/1.1\r\n", "\r\nX-Key: yes\r\n", "\r\nHost: example.org\r\n"]);
        let told = ["x-original-method", "x-original-url", "x-forwarded-method", "x-forwarded-uri", "x-forwarded-for", "remote-user"];
        let told = told.map(|name| value(question, name));
        assert_eq!(
            told,
            [Some("GET"), Some("http://example.org/a?b=1"), Some("GET"), Some("/a?b=1"), Some("127.0.0.1"), None],
            "{question}"
        );
        assert_eq!(question.matches("orwarded-Uri").count() + question.matches("orwarded-uri").count(), 1, "{question}");

        let raw = post("/b", "X-Key: nameless\r\nIf-None-Match: \"x\"\r\nExpect: 100-continue\r\nRemote-User: mallory\r\n", "a body");
        has(&String::from_utf8_lossy(&server.send(&raw)), &["HTTP/1.1 200 ", "house /b"]);
        has(&house.asked("/b")[0], &["POST /b ", "\r\n\r\na body"]);
        assert_eq!(value(&house.asked("/b")[0], "remote-user"), None);
        let question = gate.asked("/verify").pop().unwrap();
        has(&question, &["GET /verify ", "x-original-method: POST\r\n"]);
        assert!(["content-length", "if-none-match", "expect"].iter().all(|name| value(&question, name).is_none()), "{question}");

        // What it says goes to the visitor as it is.
        let before = house.seen.lock().unwrap().len();
        let answer = ask(&server, "/c", "X-Key: login\r\n");
        has(
            &answer,
            &["HTTP/1.1 302 ", "\r\nLocation: https://login.test/?to=a\r\n", "\r\nSet-Cookie: back=a\r\n", "content-length: 0\r\n"],
        );
        has(&ask(&server, "/c", "X-Key: no\r\n"), &["HTTP/1.1 403 ", "Content-Type: text/x-no\r\n", "\r\n\r\nGo away"]);
        has(&ask(&server, "/c", ""), &["HTTP/1.1 401 ", "\r\n\r\n<h1>Who are you?</h1>"]);
        let answer = ask(&server, "/c", "X-Key: basic\r\n");
        has(&answer, &["HTTP/1.1 401 ", "WWW-Authenticate: Basic realm=\"House\"\r\n", "Set-Cookie: seen=1\r\n"]);
        assert_eq!(answer.matches("Set-Cookie").count(), 1, "{answer}");
        let answer = server.send("HEAD /c HTTP/1.1\r\nHost: example.org\r\nX-Key: no\r\nConnection: close\r\n\r\n");
        assert!(answer.starts_with(b"HTTP/1.1 403 ") && answer.ends_with(b"\r\n\r\n"), "{}", String::from_utf8_lossy(&answer));
        // If it cannot say yes, that is a no.
        has(&ask(&server, "/c", "X-Key: broken\r\n"), &["HTTP/1.1 500 "]);
        assert!(server.logged("asked whether a request may pass, it answered with 500. A yes is 200 to 299, and a no is 401 or 403"));
        has(&ask(&server, "/c", "X-Key: large\r\n"), &["HTTP/1.1 502 "]);
        assert!(server.logged("its answer is larger than 1 MB"));
        has(&ask(&server, "/away/c", "X-Key: yes\r\n"), &["HTTP/1.1 502 "]);
        assert!(server.logged("127.0.0.1:1: "));
        // A page of the site itself comes before what the other one says.
        has(&ask(&server, "/own/c?d=1", ""), &["HTTP/1.1 302 ", "location: https://login.test/?rd=/own/c?d=1\r\n"]);
        has(&ask(&server, "/own/c", "X-Key: no\r\n"), &["HTTP/1.1 403 ", "\r\n\r\nGo away"]);
        assert_eq!(house.seen.lock().unwrap().len(), before);
        has(&ask(&server, "/shown/c", ""), &["HTTP/1.1 401 ", "\r\n\r\nhouse /open/login"]);
        // What the server says itself is for those who may pass, too.
        has(&ask(&server, "/said", ""), &["HTTP/1.1 401 "]);
        has(&ask(&server, "/said", "X-Key: yes\r\n"), &["HTTP/1.1 200 ", "\r\n\r\nsaid"]);
        has(&ask(&server, "/chosen", ""), &["HTTP/1.1 401 "]);
        has(&ask(&server, "/chosen", "X-Key: yes\r\n"), &["HTTP/1.1 200 ", "\r\n\r\nchosen"]);

        let count = gate.count("/verify");
        has(&ask(&server, "/open/x", "Remote-User: mallory\r\n"), &["HTTP/1.1 200 "]);
        assert_eq!((value(&house.asked("/open/x")[0], "remote-user"), gate.count("/verify")), (None, count));
    }
}

/// Whoever decides by the address of the visitor must not hear it from the visitor.
#[test]
fn a_service_that_is_asked_learns_the_address_from_nobody_else() {
    // It lets in people from the own network without a login, as such services do.
    let gate = Origin::new(|head, _, stream| {
        let first = value(head, "x-forwarded-for").and_then(|list| list.split(',').next()).unwrap_or_default();
        reply(stream, if first.starts_with("192.168.") { 200 } else { 401 }, "", b"")
    });
    let house = house();
    let site = |lines: &str| {
        let lines = format!("listen 127.0.0.1:0\nrules off\nask {}/verify\napp {}\n{lines}", gate.address, house.address);
        Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[])
    };
    let (plain, front) = (site(""), site("trust 127.0.0.0/8 from X-Forwarded-For"));
    for forged in ["X-Forwarded-For: 192.168.1.2\r\n", "X-Forwarded-For: 192.168.1.2\r\nx-forwarded-for: 192.168.1.3\r\n"] {
        assert!(ask(&plain, "/a", forged).starts_with("HTTP/1.1 401 "), "{forged}");
    }
    let heads = [gate.asked("/verify"), house.asked("/a")].concat();
    assert!(!heads.is_empty() && heads.iter().all(|head| value(head, "x-forwarded-for") == Some("127.0.0.1")), "{heads:?}");
    assert!(plain.logged("write into the site: trust 127.0.0.1 from X-Forwarded-For"));
    // A server in front that is trusted says who it is.
    for (said, status) in [("192.168.1.2", "200"), ("203.0.113.9", "401"), ("192.168.1.2, 203.0.113.9", "401")] {
        assert!(ask(&front, "/b", &format!("X-Forwarded-For: {said}\r\n")).starts_with(&format!("HTTP/1.1 {status} ")), "{said}");
    }
    assert!(!front.log.lock().unwrap().contains("write into the site"));
}

/// The same path can be written in many ways. The service judges the one that the file is found by.
#[test]
fn a_service_that_is_asked_learns_the_path_that_counts() {
    let judge = |is_open: fn(&str) -> bool| {
        Origin::new(move |head, _, stream| {
            let (url, uri) = (value(head, "x-original-url").unwrap(), value(head, "x-forwarded-uri").unwrap());
            assert_eq!(url, format!("http://example.org{uri}"));
            reply(stream, if is_open(uri) { 204 } else { 403 }, "", b"");
        })
    };
    let judges = [judge(|uri| !uri.starts_with("/ask/")), judge(|uri| uri.starts_with("/public/"))];
    for (number, judge) in judges.iter().enumerate() {
        let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nask {}/verify\n}}\n", judge.address);
        let server =
            Server::with(&site, &[("www/ask/secret.txt", "secret"), ("www/public/a b.txt", "open"), ("www/public/\u{e9}.txt", "open")]);
        for path in [
            "/ask/secret.txt",
            "//ask/secret.txt",
            "/./ask/secret.txt",
            "/%61sk/secret.txt",
            "/ask%2fsecret.txt",
            "/x/../ask/secret.txt",
            "/public/../ask/secret.txt",
            "/public/..%2fask/secret.txt",
            "/public/%2e%2e/ask/secret.txt",
            "/public/%2e%2e%2fask//secret.txt",
        ] {
            assert_eq!(server.get(path).0, 403, "{number} {path}");
        }
        for (path, told) in [
            ("/public/a%20b.txt?q=%2e%2e/x&b=//", "/public/a%20b.txt?q=%2e%2e/x&b=//"),
            ("/public//a%20b.txt?q=1", "/public/a%20b.txt?q=1"),
            ("/public/%c3%a9.txt", "/public/%C3%A9.txt"),
        ] {
            assert_eq!(server.get(path), (200, b"open".to_vec()), "{number} {path}");
            let last = judge.asked("/verify").pop().unwrap();
            assert_eq!(value(&last, "x-forwarded-uri"), Some(told), "{number} {path}");
        }
    }
}

/// A page for an error is a page like any other: whoever may not see it does not get it in place of the error.
#[test]
fn a_page_for_an_error_is_asked_about_as_well() {
    let (gate, house) = (gate(), house());
    let (app, word) = (house.address, format!("ask {}/verify", gate.address));
    let site = |name: &str, lines: &str| format!("http://{name}.test {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n");
    let all = [
        site("page", &format!("files www\nerrors 404 /lost/page\n/lost/* {{\n{word}\napp {app}\n}}")),
        site("whole", &format!("{word}\ndeny all\nerrors 403 /any\napp {app}\n/any allow all")),
        site("both", &format!("{word}\nerrors 401 /any\napp {app}")),
    ];
    let server = Server::with(&all.concat(), &[("www/a.txt", "a")]);
    let get = |site: &str, target: &str, key: &str| {
        let answer = server.send(&format!("GET {target} HTTP/1.1\r\nHost: {site}.test\r\nConnection: close\r\n{key}\r\n"));
        let (status, text) = parts(&answer);
        (status, String::from_utf8_lossy(&text).contains("house"))
    };
    let key = "X-Key: yes\r\n";
    assert_eq!([get("page", "/nothing", ""), get("page", "/nothing", key)], [(401, false), (404, true)]);
    assert_eq!([get("whole", "/x", ""), get("whole", "/x", key)], [(403, false), (403, true)]);
    // The page that tells a stranger to log in stands behind the same question, which has been answered already.
    assert_eq!([get("both", "/x", ""), get("both", "/x", key)], [(401, true), (200, true)]);
}

#[test]
fn files_of_nginx_ask_their_way() {
    let (gate, house) = (gate(), house());
    let site = format!(
        "events {{}}
        http {{ server {{
            listen 127.0.0.1:0; server_name example.org; modsecurity off;
            auth_request /gate;
            auth_request_set $who $upstream_http_remote_user;
            proxy_set_header Remote-User $who;
            location / {{ proxy_pass http://{house}; }}
            location = /gate {{
                internal; proxy_pass http://{gate}/check; proxy_pass_request_body off;
                proxy_set_header Content-Length \"\"; proxy_set_header X-From $request_uri; proxy_set_header X-Key $http_x_key;
            }}
            location /own/ {{ error_page 401 = @login; proxy_pass http://{house}; }}
            location @login {{ auth_request off; return 302 /login; }}
            location /near/ {{ satisfy any; allow 127.0.0.0/8; deny all; proxy_pass http://{house}; }}
            location /far/ {{ satisfy any; allow 192.0.2.0/24; deny all; proxy_pass http://{house}; }}
            location /both/ {{ allow 192.0.2.0/24; deny all; proxy_pass http://{house}; }}
            location /typo/ {{ auth_request /gaet; proxy_pass http://{house}; }}
            location = /gaet {{ return 404; }}
            location /open/ {{ auth_request off; proxy_pass http://{house}; }}
            location /read/ {{ auth_request off; limit_except GET {{ allow 192.0.2.0/24; deny all; }} proxy_pass http://{house}; }}
            location /loose/ {{ auth_request off; limit_except GET {{ allow 192.0.2.0/24; }} proxy_pass http://{house}; }}
        }} }}\n",
        gate = gate.address,
        house = house.address
    );
    let server = Server::with(&site, &[]);
    let answer = ask(&server, "/a?b=1", "X-Key: yes\r\nRemote-User: mallory\r\n");
    has(&answer, &["HTTP/1.1 200 ", "house /a?b=1"]);
    assert!(!answer.contains("fresh=1"), "{answer}");
    assert_eq!(value(&house.asked("/a?b=1")[0], "remote-user"), Some("alice"));
    let question = &gate.asked("/check")[0];
    assert_eq!((value(question, "x-from"), value(question, "x-original-url")), (Some("/a?b=1"), None), "{question}");
    let before = house.seen.lock().unwrap().len();
    let answer = ask(&server, "/a", "X-Key: basic\r\n");
    has(&answer, &["HTTP/1.1 401 ", "WWW-Authenticate: Basic realm=\"House\"\r\n"]);
    assert!(!answer.contains("seen=1"), "{answer}");
    // The page for people knows whether the browser is going to ask for the password.
    has(&ask(&server, "/a", "X-Key: basic\r\nAccept: text/html\r\n"), &["Try again, and enter your user name", "<a href=\"\">"]);
    has(&ask(&server, "/a", "Accept: text/html\r\n"), &["HTTP/1.1 401 ", "Log in to the site first", "<a href=\"/\">"]);
    let answer = ask(&server, "/a", "X-Key: no\r\n");
    assert!(answer.starts_with("HTTP/1.1 403 ") && !answer.contains("Go away"), "{answer}");
    has(&ask(&server, "/a", "X-Key: login\r\n"), &["HTTP/1.1 500 "]);
    assert!(server.logged("/gate: asked whether a request may pass, it answered with 302. A yes is 200 to 299, and a no is 401 or 403"));
    has(&ask(&server, "/typo/a", "X-Key: yes\r\n"), &["HTTP/1.1 500 "]);
    assert!(server.logged("/gaet: asked whether a request may pass, it answered with 404"));
    has(&ask(&server, "/own/a", ""), &["HTTP/1.1 302 ", "location: /login\r\n"]);
    has(&ask(&server, "/gate", "X-Key: yes\r\n"), &["HTTP/1.1 404 "]);
    has(&ask(&server, "/far/a", ""), &["HTTP/1.1 401 "]);
    has(&ask(&server, "/both/a", "X-Key: yes\r\n"), &["HTTP/1.1 403 "]);
    assert_eq!(house.seen.lock().unwrap().len(), before);
    let count = gate.count("/check");
    for path in ["/near/a", "/open/a", "/read/a"] {
        has(&ask(&server, path, ""), &["HTTP/1.1 200 "]);
    }
    for (path, status) in [("/read/a", 403), ("/loose/a", 200)] {
        assert_eq!(parts(&server.send(&post(path, "", "x"))).0, status, "{path}");
    }
    assert_eq!(gate.count("/check"), count);
    has(&ask(&server, "/far/a", "X-Key: yes\r\n"), &["HTTP/1.1 200 "]);
}

#[test]
fn a_request_is_asked_about_once() {
    let (gate, house) = (gate(), house());
    let site = |ask: &str| {
        format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\n{ask}\nfiles www\nerrors 404 /lost.html\ntry {{path}} /all/x\n/all/* app {}\n}}\n",
            house.address
        )
    };
    let files = [("www/there.txt", "There"), ("www/lost.html", "<p>Lost"), ("www/sub/index.html", "<p>Index")];
    let server = Server::with(&site(&format!("ask {}/verify {{ pass Remote-User }}", gate.address)), &files);
    for (target, says) in [("/there.txt", "There"), ("/not/there", "house /all/x"), ("/sub/", "<p>Index")] {
        let count = gate.count("/verify");
        has(&ask(&server, target, "X-Key: yes\r\n"), &["HTTP/1.1 200 ", says]);
        assert_eq!(gate.count("/verify"), count + 1, "{target}");
        has(&ask(&server, target, ""), &["HTTP/1.1 401 "]);
    }
    assert_eq!(value(&house.asked("/all/x")[0], "remote-user"), Some("alice"));
    // The path of the page is no way past the question.
    has(&ask(&server, "/lost.html", ""), &["HTTP/1.1 401 "]);
    has(&ask(&server, "/../there.txt", ""), &["HTTP/1.1 40"]);
}

#[test]
fn pages_that_are_kept_are_only_for_those_who_may_pass() {
    let (gate, house) = (gate(), house());
    let site = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nask {}/verify\ncache 1m\nheader X-Cache {{cache}}\napp {}\n}}\n",
        gate.address, house.address
    );
    let server = Server::with(&site, &[]);
    has(&ask(&server, "/a", "X-Key: yes\r\n"), &["HTTP/1.1 200 ", "house /a"]);
    let answer = ask(&server, "/a", "X-Key: yes\r\n");
    has(&answer, &["HTTP/1.1 200 ", "X-Cache: HIT\r\n", "house /a", "Set-Cookie: fresh=1\r\n"]);
    has(&ask(&server, "/a", ""), &["HTTP/1.1 401 "]);
    let answer = ask(&server, "/a", "X-Key: nameless\r\n");
    has(&answer, &["X-Cache: HIT\r\n", "house /a"]);
    assert!(!answer.contains("fresh=1"), "the cookie of somebody else: {answer}");
    assert_eq!((house.count("/a"), gate.count("/verify")), (1, 4));
}

#[test]
fn a_websocket_opens_after_a_yes() {
    let (gate, application) = (gate(), Application::start());
    let site = format!("ask {}/verify\ncopy 127.0.0.1:1\napp {}", gate.address, application.address);
    let server = Server::answering(&site, None);
    let upgrade = "Connection: Upgrade\r\nUpgrade: shout\r\n";
    let mut stream = server.connect();
    stream.write_all(request("/upgrade", &format!("{upgrade}X-Key: yes\r\n")).as_bytes()).unwrap();
    let mut head = [0; 13];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 101 ");
    let mut rest = Vec::new();
    while !rest.ends_with(b"HI") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        rest.push(byte[0]);
    }
    has(&ask(&server, "/upgrade", upgrade), &["HTTP/1.1 401 "]);
}

/// Waits until an application has got so many requests for a target.
#[track_caller]
fn came(origin: &Origin, target: &str, count: usize) -> Vec<String> {
    let start = Instant::now();
    loop {
        let all = origin.asked(target);
        if all.len() >= count {
            assert_eq!(all.len(), count, "{all:?}");
            return all;
        }
        assert!(start.elapsed() < PATIENCE, "{target}: {} of {count}", all.len());
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_second_application_gets_copies_and_nobody_waits_for_it() {
    for has_ring in [true, false] {
        // The second one takes its time, and says something else.
        let second = Origin::new(|_, _, stream| {
            thread::sleep(Duration::from_secs(20));
            reply(stream, 500, "Set-Cookie: second=1\r\n", b"second");
        });
        let headers = house();
        let (gate, house) = (gate(), house());
        let site = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\ncopy {second}\napp {house}\n/short/* {{\ncopy 127.0.0.1:1 without body
            copy {headers} without body\n}}
            /none/* copy off\n/said respond 200 said\n/closed/* deny all\n/ask/* ask {gate}/verify {{ pass Remote-User }}
            /other/* {{\ncopy off\ncopy /new/place\n}}\n/new/* {{\ninternal\napp {second}/moved/\n}}\n}}\n",
            second = second.address,
            headers = headers.address,
            house = house.address,
            gate = gate.address
        );
        let server = Server::begin(&site, &[], has_ring);
        let start = Instant::now();
        let answer = String::from_utf8_lossy(&server.send(&post("/a?b=1", "X-Own: 1\r\n", "a body"))).into_owned();
        has(&answer, &["HTTP/1.1 200 ", "house /a?b=1"]);
        assert!(!answer.contains("second"), "{answer}");
        let copy = came(&second, "/a?b=1", 1).remove(0);
        has(&copy, &["POST /a?b=1 HTTP/1.1\r\n", "\r\nX-Own: 1\r\n", "\r\nHost: example.org\r\n", "\r\n\r\na body"]);
        assert_eq!((value(&copy, "x-forwarded-for"), copy.to_lowercase().matches("content-length").count()), (Some("127.0.0.1"), 1));
        has(&house.asked("/a?b=1")[0], &["\r\n\r\na body"]);

        // Nobody has said how long this body is.
        let mut stream = server.connect();
        let head = "POST /chunks HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
        stream.write_all(&[head.as_bytes(), &chunked(&body(300_000), 7000)].concat()).unwrap();
        assert_eq!(next_answer(&mut BufReader::new(&stream)).0, 200);
        let wanted = String::from_utf8_lossy(&body(300_000)).into_owned();
        assert!(came(&second, "/chunks", 1)[0].ends_with(&wanted) && house.asked("/chunks")[0].ends_with(&wanted));

        has(&String::from_utf8_lossy(&server.send(&post("/short/a", "", "a body"))), &["HTTP/1.1 200 ", "house /short/a"]);
        let copy = came(&second, "/short/a", 1).remove(0);
        has(&copy, &["\r\n\r\na body"]);
        let short = came(&headers, "/short/a", 1).remove(0);
        assert!(short.starts_with("POST /short/a HTTP/1.1\r\n") && short.ends_with("\r\n\r\n"), "{short}");
        assert!(house.asked("/short/a")[0].ends_with("\r\n\r\na body"));
        assert!(server.logged("127.0.0.1:1: nobody listens there"));
        assert!(server.logged("(a copy of POST example.org/short/a)"));

        has(&ask(&server, "/other/a?b=1", ""), &["HTTP/1.1 200 ", "house /other/a?b=1"]);
        came(&second, "/moved/place?b=1", 1);
        has(&ask(&server, "/ask/a", "X-Key: yes\r\n"), &["HTTP/1.1 200 "]);
        assert_eq!(value(&came(&second, "/ask/a", 1)[0], "remote-user"), Some("alice"));

        // These have no copy.
        let before = second.seen.lock().unwrap().len();
        for (target, status) in [("/none/a", 200), ("/said", 200), ("/closed/a", 403), ("/ask/b", 401), ("/new/place", 404)] {
            assert_eq!(server.get(target).0, status, "{target}");
        }
        has(&ask(&server, "/last", ""), &["HTTP/1.1 200 "]);
        came(&second, "/last", 1);
        assert_eq!(second.seen.lock().unwrap().len(), before + 1);
        assert!(start.elapsed() < PATIENCE, "somebody has waited for a copy");
    }
}

#[test]
fn a_second_application_that_hangs_takes_no_memory() {
    let second = Origin::new(|_, _, _| thread::sleep(Duration::from_secs(60)));
    let house = house();
    let site = format!(
        "workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nupload 100M\ncopy {}\napp {}\n}}\n",
        second.address, house.address
    );
    let server = Server::with(&site, &[]);
    let large = "x".repeat(25 << 20);
    for number in 0..3 {
        let answer = server.send(&post(&format!("/{number}"), "", &large));
        assert!(answer.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&answer));
    }
    assert!(server.logged("a copy for it was left out: too many others are still on their way"));
    // One that is too large for a copy goes on as it comes.
    let larger = "x".repeat(65 << 20);
    let answer = server.send(&post("/larger", "", &larger));
    has(&String::from_utf8_lossy(&answer), &["HTTP/1.1 200 ", "house /larger"]);
    assert_eq!(house.asked("/larger")[0].split("\r\n\r\n").nth(1).unwrap().len(), larger.len());
    assert!(server.logged("a copy for it was left out: its body is larger than 64 MB. To send copies without bodies, write: without body"));
    has(&ask(&server, "/small", ""), &["HTTP/1.1 200 "]);
    came(&second, "/small", 1);
    assert_eq!((second.count("/2"), second.count("/larger")), (0, 0));
}

#[test]
fn unfinished_uploads_count_for_the_limit_of_all_copies() {
    let (second, house) = (house(), house());
    let site = format!(
        "workers 1\ntemporary-files nowhere\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nupload 100M\nbuffer requests 100M\ncopy {}\napp {}\n}}\n",
        second.address, house.address
    );
    let server = Server::with(&site, &[]);
    has(&ask(&server, "/warm", ""), &["HTTP/1.1 200 "]);
    let (before, size) = (server.memory(), 20 << 20);
    let most = vec![b'x'; size - 1];
    let uploads: Vec<_> = (0..6)
        .map(|number| {
            let mut stream = server.connect();
            let head = format!("POST /{number} HTTP/1.1\r\nHost: example.org\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&most).unwrap();
            stream
        })
        .collect();
    // All six are 120 MB. The copies of a worker may take 64 MB, so some are left out. Three always have room, but which ones depends on
    // the order in which the server reads the parts.
    assert!(server.logged("a copy for it was left out: too many others are still on their way"));
    let held = server.memory().saturating_sub(before);
    assert!(held < 90 << 10, "{held} KB for uploads that are not complete");
    for mut stream in uploads {
        stream.write_all(b"x").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        has(&answer, &["HTTP/1.1 200 "]);
    }
    let start = Instant::now();
    loop {
        let seen = second.seen.lock().unwrap();
        let copies: Vec<_> = seen.iter().filter(|request| request.starts_with("POST /")).collect();
        assert!(copies.iter().all(|copy| copy.split("\r\n\r\n").nth(1).unwrap().len() == size));
        assert!(copies.len() < 6, "the limit has left none out");
        if copies.len() >= 3 {
            break;
        }
        assert!(start.elapsed() < PATIENCE, "{} copies", copies.len());
        drop(copies);
        drop(seen);
        thread::sleep(Duration::from_millis(20));
    }
}

/// Answers with the name of whoever asks, and says that everybody may have the page.
fn personal() -> Origin {
    Origin::new(|head, _, stream| {
        let who = ["remote-user", "x-role"].map(|name| value(head, name).unwrap_or("nobody"));
        reply(stream, 200, "Cache-Control: public, max-age=600\r\n", format!("for {} {}", who[0], who[1]).as_bytes());
    })
}

/// It knows everybody by the key.
fn names() -> Origin {
    Origin::new(|head, _, stream| match value(head, "x-key") {
        Some("nameless") => reply(stream, 200, "", b""),
        Some(name) => reply(stream, 200, &format!("Remote-User: {name}\r\nX-Role: cook\r\n"), b""),
        None => reply(stream, 401, "", b""),
    })
}

#[test]
fn a_page_for_somebody_with_a_name_is_not_for_the_next_one() {
    // The lines of the site, and whether alice, bob and a visitor without a name get the page of the one before with the same name.
    let cases = [
        ("ask GATE { pass Remote-User }", false),
        ("ask GATE { set {who} {app.header.remote-user} }\napp-header Remote-User {who}", false),
        ("ask GATE { pass Remote-User }\ncache-key {host}{uri}", false),
        ("ask GATE { pass Remote-User }\ncache-key {host}{uri}{ask.remote-user}", true),
        ("cache-key {host}{uri}{ask.remote-user}\nask GATE { pass Remote-User X-Role }", true),
        ("login ./users\napp-header Remote-User {user}", false),
        ("login ./users\napp-header Remote-User {user}\ncache-key {host}{uri}{user}", true),
    ];
    for (lines, is_kept) in cases {
        let (gate, house) = (names(), personal());
        let lines = lines.replace("GATE", &format!("{}/verify", gate.address));
        let site = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\ncache 10m\nheader X-Cache {{cache}}\napp {}\n}}\n",
            house.address
        );
        let server = Server::with(&site, &[("users", "alice:{PLAIN}a\nbob:{PLAIN}b\n")]);
        let get = |name: &str, password: &str| ask(&server, "/me", &format!("X-Key: {name}\r\nAuthorization: Basic {password}\r\n"));
        for (name, password) in [("alice", "YWxpY2U6YQ=="), ("bob", "Ym9iOmI=")] {
            for is_second in [false, true] {
                let answer = get(name, password);
                has(&answer, &["HTTP/1.1 200 ", &format!("for {name} ")]);
                assert_eq!(answer.contains("X-Cache: HIT\r\n"), is_kept && is_second, "{lines}: {answer}");
            }
        }
        if lines.starts_with("ask") {
            // Where the service names nobody, the application answers to all of them in the same way.
            has(&ask(&server, "/me", "X-Key: nameless\r\n"), &["for nobody "]);
            has(&ask(&server, "/me", "X-Key: nameless\r\n"), &["X-Cache: HIT\r\n", "for nobody "]);
            has(&get("alice", "YWxpY2U6YQ=="), &["for alice "]);
        }
    }
}

/// Version 1.0.0 kept the pages of everybody, and an update takes the cache over.
#[test]
fn a_page_kept_by_an_older_version_goes_to_nobody() {
    let (gate, house) = (names(), personal());
    for key in ["", "cache-key {host}{uri}"] {
        let site = |lines: &str| {
            format!(
                "example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n{key}\ncache 10m\ncache-purge\nheader X-Cache {{cache}}\napp {}\n}}\n",
                house.address
            )
        };
        let server = Server::with(&site("app-header Remote-User alice"), &[]);
        let get = || ask(&server, "/me", "X-Key: nameless\r\n");
        has(&get(), &["for alice "]);
        has(&get(), &["X-Cache: HIT\r\n", "for alice "]);
        let after = site(&format!("ask {}/verify {{ pass Remote-User }}", gate.address));
        assert!(server.change(&after).0);
        for _ in 0..2 {
            has(&get(), &["X-Cache: MISS\r\n", "for nobody "]);
            has(&get(), &["X-Cache: HIT\r\n", "for nobody "]);
            // Both pages are under the same address, so both go.
            assert!(server.say("purge http://example.org/me").1.contains("taken out") || !key.is_empty());
            if !key.is_empty() {
                assert!(server.say("purge example.org/me").1.contains("taken out"));
            }
        }
    }
}

#[test]
fn a_site_like_nginx_keeps_no_page_of_somebody_for_others() {
    let (gate, house) = (names(), personal());
    let place = |path: &str, lines: &str| {
        format!(
            "location {path} {{ auth_request /verify; auth_request_set $who $upstream_http_remote_user; {lines} \
             proxy_cache pages; proxy_cache_valid 200 10m; add_header X-Cache $upstream_cache_status; proxy_pass http://{}; }}\n",
            house.address
        )
    };
    let places = [
        place("/told/", "proxy_set_header Remote-User $who;"),
        place("/kept/", "proxy_set_header Remote-User $who; proxy_cache_key $host$uri$who;"),
        place("/same/", "add_header X-Who $who;"),
    ];
    let config = format!(
        "events {{}}\nhttp {{\nproxy_cache_path ./pages keys_zone=pages:1m;\nserver {{\nlisten 127.0.0.1:0;\nserver_name example.org; modsecurity off;\n{}\
         location = /verify {{ internal; proxy_pass http://{}; }}\n}}\n}}\n",
        places.concat(),
        gate.address
    );
    let server = Server::with(&config, &[]);
    for (path, name, is_hit) in [
        ("/told/", "alice", false),
        ("/told/", "alice", false),
        ("/told/", "bob", false),
        ("/kept/", "alice", false),
        ("/kept/", "alice", true),
        ("/kept/", "bob", false),
        ("/kept/", "bob", true),
        // The application does not learn who it is, so its page is for all of them.
        ("/same/", "alice", false),
        ("/same/", "bob", true),
    ] {
        let answer = ask(&server, path, &format!("X-Key: {name}\r\n"));
        let named = if path == "/same/" { "nobody" } else { name };
        has(&answer, &["HTTP/1.1 200 ", &format!("for {named} ")]);
        assert_eq!(answer.contains("X-Cache: HIT\r\n"), is_hit, "{path} {name}: {answer}");
    }
}
