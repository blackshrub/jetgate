//! Checks that the server does what its configuration says.
mod common;

use common::{origin::*, *};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    thread,
    time::{Duration, Instant},
};

fn site(lines: &str) -> Server {
    Server::answering(lines, None)
}

#[test]
fn responses_without_content_end_after_the_headers() {
    let server = Server::answering("/empty { respond 204 unused }\n/reset { respond 205 unused }\n/same { respond 304 unused }", None);
    for (path, status) in [("/empty", 204), ("/reset", 205), ("/same", 304)] {
        let answer = ask(&server, path, "");
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")) && answer.ends_with("\r\n\r\n"), "{answer}");
        assert_eq!(answer.contains("content-length: "), status == 205, "{answer}");
        assert!(!answer.contains("content-type: "), "{answer}");
    }
}

#[test]
fn files_come_as_browsers_want_them() {
    let files = [
        ("www/index.html", "<h1>home"),
        ("www/sub/index.html", "sub"),
        ("www/a.txt", "0123456789"),
        ("www/a.txt.gz", "small"),
        ("www/.env", "secret"),
        ("www/x.own", "own"),
        ("www/app/index.html", "one page"),
        ("outside.txt", "outside"),
    ];
    let lines = "files www\nready-made on\ntype text/x-own own\n/app/* { try {path} /app/index.html }\n*.own { expires 1h }";
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &files);
    has(&ask(&server, "/", ""), &["200 OK", "content-type: text/html", "last-modified: ", "\r\n\r\n<h1>home"]);
    has(&ask(&server, "/sub?a=1", ""), &["301 ", "location: /sub/?a=1\r\n"]);
    has(&ask(&server, "/sub/", ""), &["200 OK", "\r\n\r\nsub"]);
    has(&ask(&server, "/x.own", ""), &["content-type: text/x-own", "cache-control: max-age=3600", "expires: "]);
    has(&ask(&server, "/app/some/page", ""), &["200 OK", "one page"]);
    let whole = ask(&server, "/a.txt", "");
    has(&whole, &["accept-ranges: bytes", "\r\n\r\n0123456789"]);
    has(&ask(&server, "/a.txt", "Accept-Encoding: br, gzip\r\n"), &["content-encoding: gzip", "vary: accept-encoding", "\r\n\r\nsmall"]);
    has(&ask(&server, "/a.txt", "Range: bytes=2-4\r\n"), &["206 ", "content-range: bytes 2-4/10", "\r\n\r\n234"]);
    has(&ask(&server, "/a.txt", "Range: bytes=-3\r\n"), &["206 ", "\r\n\r\n789"]);
    has(&ask(&server, "/a.txt", "Range: bytes=10-\r\n"), &["416 ", "content-range: bytes */10"]);
    let tag = whole.lines().find_map(|line| line.strip_prefix("etag: ")).unwrap();
    let same = ask(&server, "/a.txt", &format!("If-None-Match: {tag}\r\n"));
    has(&same, &["304 ", "etag: "]);
    assert!(same.ends_with("\r\n\r\n") && !same.contains("content-length"), "{same}");
    has(&ask(&server, "/a.txt", &format!("If-Range: {tag}\r\nRange: bytes=0-0\r\n")), &["206 "]);
    has(&ask(&server, "/a.txt", "If-Range: \"other\"\r\nRange: bytes=0-0\r\n"), &["200 "]);
    for hidden in ["/.env", "/%2eenv", "/../outside.txt", "/%2e%2e/outside.txt", "/sub/..%2f..%2foutside.txt", "/nothing"] {
        let answer = ask(&server, hidden, "");
        assert!(
            ["400", "403", "404"].contains(&&answer[9..12]) && !answer.contains("secret") && !answer.contains("outside"),
            "{hidden}: {answer}"
        );
    }
    let post = server.send("POST /a.txt HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    has(&String::from_utf8(post).unwrap(), &["405 ", "allow: GET, HEAD"]);
    // A file that changes is not kept as it was.
    fs::write(server.folder.join("www/a.txt"), "new").unwrap();
    let start = Instant::now();
    while !ask(&server, "/a.txt", "").ends_with("\r\n\r\nnew") {
        assert!(start.elapsed() < PATIENCE, "the old file is still shown");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_absolute_index_follows_its_path_even_in_the_same_block() {
    let config = r#"example.org {
        listen 127.0.0.1:0
        rules off
        files www
        index /welcome.html
        /guide/ { index /start }
        /start { respond 200 "page {query.id}" }
        /loop/ { index /loop/ }
    }"#;
    let files = [("www/welcome.html", "abc"), ("www/guide/a.txt", "guide"), ("www/loop/a.txt", "loop")];
    let server = Server::with(config, &files);
    has(&ask(&server, "/", ""), &["200 OK", "\r\n\r\nabc"]);
    has(&ask(&server, "/", "Range: bytes=-1\r\n"), &["206 ", "content-range: bytes 2-2/3", "\r\n\r\nc"]);
    has(&ask(&server, "/guide/?id=42", ""), &["200 OK", "\r\n\r\npage 42"]);
    has(&ask(&server, "/loop/", ""), &["404 "]);
}

#[test]
fn an_equal_size_edit_in_the_same_second_changes_the_tag() {
    let config = "workers 1\nexample.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\n}";
    let server = Server::with(config, &[("www/a.txt", "first")]);
    let path = server.folder.join("www/a.txt");
    let update = |millis: u32| {
        let time = std::time::UNIX_EPOCH + Duration::new(1_700_000_000, millis * 1_000_000);
        fs::File::open(&path).unwrap().set_modified(time).unwrap();
    };
    update(100);
    let first = ask(&server, "/a.txt", "");
    let tag = first.lines().find_map(|line| line.strip_prefix("etag: ")).unwrap();
    fs::write(&path, "other").unwrap();
    update(800);
    let start = Instant::now();
    while server.get("/a.txt").1 != b"other" {
        assert!(start.elapsed() < PATIENCE, "the old file is still shown");
        thread::sleep(Duration::from_millis(20));
    }
    for test in [format!("If-None-Match: {tag}\r\n"), format!("If-Range: {tag}\r\nRange: bytes=2-\r\n")] {
        has(&ask(&server, "/a.txt", &test), &["200 OK", "\r\n\r\nother"]);
    }
}

#[test]
fn errors_have_pages() {
    let application = Application::start();
    let files = [("www/404.html", "gone"), ("www/index.html", "home"), ("www/late.html", "late")];
    let lines = format!(
        "files www\nerrors 404 /404.html\n/new/* {{ errors 404 as 200 /index.html }}\n/away/* {{ errors 404 https://example.com/ }}
        /app/* {{ app http://{0}/; errors 404 418 /404.html; errors-from-app on }}\n/plain/* {{ app http://{0}/; errors 404 /404.html }}
        /down/* {{ app http://127.0.0.1:1; errors 502 @down }}\n@down {{ respond 503 \"back soon\" }}\n/loop {{ errors 404 /loop; respond 404 }}",
        application.address
    );
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &files);
    has(&ask(&server, "/nothing", ""), &["404 Not Found", "\r\n\r\ngone"]);
    has(&ask(&server, "/new/nothing", ""), &["200 OK", "\r\n\r\nhome"]);
    has(&ask(&server, "/away/nothing", ""), &["302 ", "location: https://example.com/\r\n"]);
    has(&ask(&server, "/app/status/418", ""), &["418 ", "\r\n\r\ngone"]);
    assert!(ask(&server, "/plain/status/404", "").ends_with("\r\n\r\n"), "the application has said it itself");
    has(&ask(&server, "/down/x", ""), &["503 ", "back soon"]);
    has(&ask(&server, "/loop", ""), &["404 "]);
}

#[test]
fn an_error_page_speaks_the_language_the_browser_asks_for() {
    let server = Server::with("example.org {\nlisten 127.0.0.1:0\nrules off\n/as/404 { respond 404 }\n}", &[("www/a.txt", "a")]);
    let page = |language: &str| ask(&server, "/as/404", &format!("Accept: text/html\r\nAccept-Language: {language}\r\n"));
    let german = page("de-DE,de;q=0.9,en;q=0.8");
    has(
        &german,
        &[
            "404 Not Found",
            "content-type: text/html; charset=utf-8",
            "<html lang=\"de\" dir=\"ltr\">",
            "<title>An dieser Adresse gibt es keine Seite</title>",
            "<a href=\"/\">Zur Startseite</a>",
            ">Fehler 404<",
            "vary: accept, accept-language\r\n",
        ],
    );
    has(&page("en;q=0, *;q=1"), &["<html lang=\"de\"", "An dieser Adresse gibt es keine Seite"]);
    has(&page("de;q=0.1, *;q=1"), &["<html lang=\"en\"", "There is no page at this address"]);
    has(&page("fr;q=1, de;q=0.8"), &["<html lang=\"de\" dir=\"ltr\">", "An dieser Adresse gibt es keine Seite"]);
    has(&page("de;q=0.2, en;q=0.9"), &["<html lang=\"en\" dir=\"ltr\">", "There is no page at this address", "Go to the home page"]);
    has(&page("fr, es;q=0.9"), &["<html lang=\"en\" dir=\"ltr\">", "There is no page at this address"]);
    has(&page("de;q=0, en;q=0.5"), &["<html lang=\"en\"", "There is no page at this address"]);
    for (accept, kind) in [
        ("text/html;q=0, application/json", "application/problem+json"),
        ("text/html;q=0.4, application/problem+json;q=0.6", "application/problem+json"),
        ("text/plain, application/json;q=0.3", "text/plain"),
        ("application/json;q=0", "text/plain"),
        ("application/json, application/problem+json;q=0, text/html;q=0.5", "text/html"),
    ] {
        has(&ask(&server, "/as/404", &format!("Accept: {accept}\r\n")), &[&format!("content-type: {kind}")]);
    }
    // Programs get the same answer in every language.
    has(
        &ask(&server, "/as/404", "Accept: application/json\r\nAccept-Language: de\r\n"),
        &["content-type: application/problem+json", "vary: accept\r\n", "{\"title\":\"Not Found\",\"status\":404}\n"],
    );
    has(
        &ask(&server, "/as/404", "Accept: */*\r\nAccept-Language: de\r\n"),
        &["content-type: text/plain", "vary: accept\r\n", "404 Not Found\n"],
    );
}

#[test]
fn an_error_without_a_page_says_what_to_do() {
    let lines = "files www\nerrors 410 /gone.html\n/gone { respond 410 }\n/down { app http://127.0.0.1:1 }\n/old { respond 404 \"\" }
        /as/404 { respond 404 }\n/as/401 { respond 401 }\n/as/403 { respond 403 }\n/as/405 { respond 405 }\n/as/429 { respond 429 }\n/as/418 { respond 418 }\n/as/451 { respond 451 }";
    let server = Server::with(
        &format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-All yes\n{lines}\n}}"),
        &[("www/a.txt", "a"), ("www/gone.html", "own page")],
    );
    let browser = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n";
    let page = ask(&server, "/style.css", browser);
    has(&page, &["404 Not Found\r\n", "content-type: text/html; charset=utf-8", "vary: accept", "X-All: yes", "\r\n\r\n<!doctype html>"]);
    let home = "<a href=\"/\">Go to the home page</a>";
    has(&page, &["<title>There is no page at this address</title>", home, ">Error 404<"]);
    // Nobody is sent to where they are.
    assert!(!ask(&server, "/", browser).contains("<a "));
    has(&ask(&server, "/?a=1", browser), &[home]);
    has(&ask(&server, "/down", browser), &["502 Bad Gateway", "The site did not answer.", "<a href=\"\">Try again</a>"]);
    // Whoever has sent something hears whether it has arrived, and gets no link that would open the same page without it.
    let send = |path: &str| {
        let head = format!("POST {path} HTTP/1.1\r\nHost: example.org\r\n{browser}Content-Length: 0\r\nConnection: close\r\n\r\n");
        String::from_utf8(server.send(&head)).unwrap()
    };
    has(
        &send("/down"),
        &["The site did not answer.", "may or may not have arrived. Before you send it again, look for a confirmation", home],
    );
    for (status, words) in [
        (401, "You have to log in first."),
        (403, "A safety check may have stopped it by mistake."),
        (404, "What you sent was not accepted, and that is not your fault."),
        (405, "The site cannot take what you sent."),
        (429, "What you sent was not accepted. Wait a few minutes"),
        (418, "Go back and check what you filled in."),
        (451, "The reason is a legal one."),
    ] {
        let path = format!("/as/{status}");
        let (opened, sent) = (ask(&server, &path, browser), send(&path));
        has(&sent, &[words, home, &format!(">Error {status}<")]);
        assert!(!opened.contains("ou sent") && opened.contains("<a "), "{opened}");
        assert!([&opened, &sent].iter().all(|page| !["{title}", "{what}", "{now}", "{link}", "{number}"].iter().any(|n| page.contains(n))));
    }
    // Programs do not read pages.
    let answer = ask(&server, "/none", "Accept: application/json\r\n");
    has(&answer, &["content-type: application/problem+json", "\r\n\r\n{\"title\":\"Not Found\",\"status\":404}\n"]);
    has(&ask(&server, "/none", "Accept: */*\r\n"), &["content-type: text/plain", "\r\n\r\n404 Not Found\n"]);
    // What the configuration says comes first, also if it says nothing.
    has(&ask(&server, "/gone", browser), &["410 Gone", "\r\n\r\nown page"]);
    assert!(ask(&server, "/old", browser).ends_with("\r\n\r\n"));
    let head = String::from_utf8(server.send("HEAD /none HTTP/1.1\r\nHost: example.org\r\nAccept: text/html\r\nConnection: close\r\n\r\n"))
        .unwrap();
    assert!(head.ends_with("\r\n\r\n") && !head.contains("content-length: 0"), "{head}");
    // Behind this there is a browser whose cookies have become too large.
    let large = format!("GET / HTTP/1.1\r\nHost: example.org\r\nCookie: {}\r\n\r\n", "a".repeat(200_000));
    let answer = String::from_utf8(server.send(&large)).unwrap();
    has(&answer, &["431 ", "Your browser sent more than the site accepts.", "delete the cookies of this site", home]);
    let long = format!("GET /{} HTTP/1.1\r\nHost: example.org\r\n\r\n", "a".repeat(200_000));
    has(&String::from_utf8(server.send(&long)).unwrap(), &["414 ", "This address is too long.", home]);
}

#[test]
fn steps_change_where_a_request_goes() {
    let application = Application::start();
    let lines = format!(
        "rewrite ^/old/(.*)$ /head/{{1}} stop\nrewrite ^/moved/(?<rest>.*)$ /to/{{rest}} 301
        if {{method}} is POST PATCH {{ respond 405 }}\nif {{query.go}} ~ ^b(.)d$ {{ set {{found}} {{1}} }}\nif {{kind}} is phone {{ redirect 302 /small{{uri}} }}
        if not {{header.x-key}} is \"\" {{ respond 200 \"key {{header.x-key}}\" }}
        /read {{ if {{method}} is not GET HEAD {{ respond 403 }}\nrespond 204 }}
        /head/* {{ app http://{} }}\n/found {{ respond 200 \"found {{found}}\" }}\n/ {{ respond 200 \"home of {{host}}\" }}",
        application.address
    );
    let config = format!(
        "map {{kind}} from {{header.user-agent}} {{ ~*phone phone; else big }}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"
    );
    let server = Server::with(&config, &[]);
    has(&ask(&server, "/old/a%20b?c=1", ""), &["200 ", "GET /head/a%20b?c=1 HTTP/1.1\r\n"]);
    has(&ask(&server, "/moved/here", ""), &["301 ", "location: /to/here\r\n"]);
    has(&ask(&server, "/found?go=bad", ""), &["\r\n\r\nfound a"]);
    has(&ask(&server, "/found?go=no", ""), &["\r\n\r\nfound "]);
    has(&ask(&server, "/", "User-Agent: My Phone\r\n"), &["302 ", "location: /small/\r\n"]);
    has(&ask(&server, "/", "X-Key: 7\r\n"), &["\r\n\r\nkey 7"]);
    has(&ask(&server, "/", ""), &["\r\n\r\nhome of example.org"]);
    // An old client that names no host gets the first site.
    has(&String::from_utf8_lossy(&server.send("GET / HTTP/1.0\r\n\r\n")), &["200 ", "\r\n\r\nhome of example.org"]);
    for (method, path, status) in [
        ("POST", "/", 405),
        ("PATCH", "/", 405),
        ("PUT", "/", 200),
        ("GET", "/read", 204),
        ("HEAD", "/read", 204),
        ("PUT", "/read", 403),
        ("DELETE", "/read", 403),
    ] {
        let request = format!("{method} {path} HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(parts(&server.send(&request)).0, status, "{method} {path}");
    }
}

#[test]
fn a_log_can_be_for_some_answers_only() {
    let logs = "log lost.log if {status} is 404\nlog bad.log if {status} ~ ^([45]) and {path} is not /quiet\nlog parts.log \"{path} {1}\"";
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n~ ^/([a-z]+) {{\n{logs}\n}}\n}}");
    let server = Server::with(&config, &[("www/start", "start")]);
    has(&ask(&server, "/start", ""), &["200 "]);
    has(&ask(&server, "/quiet", ""), &["404 "]);
    has(&ask(&server, "/gone", ""), &["404 "]);
    // The brackets in a condition leave alone what the block has found.
    let all = ["/start start\n", "/quiet quiet\n", "/gone gone\n"].map(|line| (line, server.written("parts.log", line)));
    all.iter().for_each(|(line, text)| assert!(text.contains(line), "{text}"));
    server.written("lost.log", "/quiet");
    let lost = server.written("lost.log", "/gone");
    assert!(lost.contains("/quiet") && lost.contains("/gone") && !lost.contains("/start"), "{lost}");
    let bad = server.written("bad.log", "/gone");
    assert!(bad.contains("/gone") && !bad.contains("/quiet") && !bad.contains("/start"), "{bad}");
}

#[test]
fn a_block_that_follows_an_answer_can_ask_for_it() {
    let lines = "files www\nerrors 404 /gone.html\nerrors 403 @no\n\
                 /gone.html { if {status} is 404 { header X-Was lost } }\n\
                 @no { if {status} is 403 { header X-Was refused } }\n\
                 /inner { internal\nif {status} ~ ^5 { header X-Was broken } }";
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
    let server = Server::with(&config, &[("www/gone.html", "gone")]);
    has(&ask(&server, "/nothing", ""), &["404 ", "X-Was: lost\r\n", "\r\n\r\ngone"]);
    let direct = ask(&server, "/gone.html", "");
    assert!(direct.contains("200 ") && !direct.contains("X-Was"), "{direct}");
}

/// `{path}` is the file that was found by the time the answer goes out. What Apache's lines say about addresses relies on this.
#[test]
fn a_site_can_keep_the_address_that_was_asked_for() {
    let files = [("www/index.html", "start"), ("www/404.html", "gone")];
    let lines = "set {asked} {path}\nfiles www\nerrors 404 /404.html\nheader X-Asked {asked}\nheader X-Is {is}\nlog start.log if {is}";
    let config = format!("map {{is}} from {{asked}} {{ ~ ^/$ start }}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
    let server = Server::with(&config, &files);
    has(&ask(&server, "/lost", ""), &["404 ", "X-Asked: /lost\r\n", "\r\n\r\ngone"]);
    has(&ask(&server, "/?a=1", ""), &["200 ", "X-Asked: /\r\n", "X-Is: start\r\n", "\r\n\r\nstart"]);
    let log = server.written("start.log", "a=1");
    assert!(log.contains("\"GET /?a=1 HTTP/1.1\" 200") && !log.contains("lost"), "{log}");
}

#[test]
fn limits_hold() {
    let lines = "/few/* { limit 1/m per client burst 2; respond 200 ok }\n/wait/* { limit 20/s per client burst 5 wait 5; respond 200 ok }
        /key/* { limit 1/m per {header.x-key} as keys; respond 200 ok }\n/one/* { limit 1 connections per client; app http://ADDRESS/ }
        /none/* { limit none; respond 200 ok }\nlimit-status 503";
    let application = Application::start();
    let server = site(&lines.replace("ADDRESS", &application.address.to_string()));
    let count = |target: &str, more: &str| (0..6).filter(|_| ask(&server, target, more).starts_with("HTTP/1.1 200")).count();
    assert_eq!(count("/few/x", ""), 3, "one, and two more at once");
    let start = Instant::now();
    assert_eq!(count("/wait/x", ""), 6);
    assert!(start.elapsed() > Duration::from_millis(200), "they should have waited for each other");
    // Without a burst, as many as the number says may come at once, and one more.
    assert_eq!((count("/key/x", "X-Key: a\r\n"), count("/key/x", "X-Key: b\r\n"), count("/key/x", "")), (2, 2, 6));
    assert_eq!(count("/none/x", ""), 6);
    let mut long = server.connect();
    long.write_all(request("/one/held/long", "Connection: close\r\n").as_bytes()).unwrap();
    application.wait_for("/held/long");
    has(&ask(&server, "/one/bytes/1", ""), &["503 "]);
    application.let_go("/held/long");
    let mut answer = String::new();
    long.read_to_string(&mut answer).unwrap();
    has(&answer, &["200 ", "held"]);
    has(&ask(&server, "/one/bytes/1", ""), &["200 "]);
}

#[test]
fn a_network_of_ipv6_counts_as_one_visitor() {
    let server = site(
        "trust 127.0.0.0/8 from X-Forwarded-For\nrespond 200 {client.network}\n/all/* { limit 1/m per client; respond 200 ok }\n\
         /each/* { limit 1/m per {client}; respond 200 ok }",
    );
    let ask = |target: &str, from: &str| ask(&server, target, &format!("X-Forwarded-For: {from}\r\n"));
    for (from, network) in [
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"),
        ("203.0.113.7", "203.0.113.7"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
        // Nobody comes from there but those of the own house.
        ("fd00::1:2:3:4", "fd00::1:2:3:4"),
    ] {
        assert!(ask("/", from).ends_with(&format!("\r\n\r\n{network}")), "{from}");
    }
    // Two may come at once.
    let is_good = |target: &str, from: &str| ask(target, from).starts_with("HTTP/1.1 200");
    let many = ["2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::1", "2001:db8:1:3::1", "203.0.113.7"];
    assert_eq!(many.map(|from| is_good("/all/x", from)), [true, true, false, false, true, true]);
    assert_eq!(many.map(|from| is_good("/each/x", from)), [true; 6]);
}

/// The numbers of the answers to so many forms that are sent at once.
fn forms(server: &Server, target: &str, count: usize) -> Vec<String> {
    let text = request(target, "Content-Length: 0\r\nConnection: close\r\n").replacen("GET", "POST", 1);
    let send = || {
        let (mut client, mut answer) = (server.connect(), String::new());
        client.write_all(text.as_bytes()).unwrap();
        client.read_to_string(&mut answer).unwrap();
        answer[9..12].to_string()
    };
    let mut all: Vec<String> = thread::scope(|scope| {
        let threads: Vec<_> = (0..count).map(|_| scope.spawn(send)).collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).collect()
    });
    all.sort();
    all
}

#[test]
fn only_bad_ends_count() {
    let lines = "/bad { limit 5/m per client for 401 403 as login; respond 401 }\n/good { limit 5/m per client for 401 403 as login; respond 200 ok }
        /gone { limit 2/m per client for 400-499; respond 404 }\n/guess/* { limit 2/m per client for 200; app http://ADDRESS/ }
        /fine/* { limit 2/m per client for 500; app http://ADDRESS/ }\n/left/* { limit 1/m per client for 200; app http://ADDRESS/ }";
    let application = Application::start();
    let server = site(&lines.replace("ADDRESS", &application.address.to_string()));
    let one = |target: &str| forms(&server, target, 1).remove(0);
    // Good ones cost nothing. After five bad ones, nobody is asked any more.
    (0..20).for_each(|_| assert_eq!(one("/good"), "200"));
    (0..5).for_each(|_| assert_eq!(one("/bad"), "401"));
    assert_eq!((one("/bad"), one("/good")), ("429".into(), "429".into()));
    let gone: Vec<bool> = (0..4).map(|_| ask(&server, "/gone", "").starts_with("HTTP/1.1 404")).collect();
    assert_eq!(gone, [true, true, false, false]);
    // Many guesses at once get no further than one after the other, and good ones wait for each other instead of being refused.
    assert_eq!(forms(&server, "/guess/slow/300", 8), ["200", "200", "429", "429", "429", "429", "429", "429"]);
    assert_eq!(forms(&server, "/fine/slow/100", 8), ["200"; 8]);
    // Hanging up before the answer does not save the only try.
    let mut client = server.connect();
    client.write_all(request("/left/slow/400", "Content-Length: 0\r\n").replacen("GET", "POST", 1).as_bytes()).unwrap();
    application.wait_for("/slow/400");
    drop(client);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(one("/left/bytes/1"), "429");
}

#[test]
fn a_limit_holds_whatever_way_leads_to_its_block() {
    let house = Origin::new(|_, _, stream| reply(stream, 200, "X-Accel-Redirect: /few-d/a.txt\r\n", b""));
    let few = |name: &str| format!("/few-{name}/* limit 1/h per client burst 1\n");
    let lines = format!(
        "files www\nlimit 1/h per {{header.x-key}} burst 3\n{}
        /a/* try {{path}} /few-a/a.txt
        /b/* try {{path}} @few
        @few {{ limit 1/h per client burst 1; respond 200 ours }}
        /c/index.html limit 1/h per client burst 1
        /d/* app {}
        /e/* errors 404 /few-e/a.txt
        /f/* try {{path}} @bad
        @bad {{ limit 2/m per client for 404; respond 404 }}
        /g {{ limit 2/m per client for 401; errors 401 /few-g/a.txt; respond 401 }}
        /once/* try {{path}} /plain.txt
        /free/* {{ limit none; try {{path}} /plain.txt }}",
        ["a", "d", "e", "g"].map(few).concat(),
        house.address
    );
    let names = ["few-a/a.txt", "few-d/a.txt", "few-e/a.txt", "few-g/a.txt", "c/index.html", "plain.txt"].map(|name| format!("www/{name}"));
    let files: Vec<_> = names.iter().map(|name| (&**name, "ours")).collect();
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &files);
    let ask_often = |server: &Server, target: &str, more: &str, count: usize| -> Vec<(u16, bool)> {
        let one = |_| parts(ask(server, target, more).as_bytes());
        (0..count).map(one).map(|(status, body)| (status, body == b"ours")).collect()
    };
    let (good, over) = ((200, true), (429, false));
    for target in ["/a/x", "/b/x", "/c/", "/d/x"] {
        assert_eq!(ask_often(&server, target, "", 4), [good, good, over, over], "{target}");
    }
    // The page for an error stays away, and the error is still the same.
    assert_eq!(ask_often(&server, "/e/x", "", 4), [(404, true), (404, true), (404, false), (404, false)]);
    // What ends badly counts where it does, and also if nobody gets to see the page for it any more.
    assert_eq!(ask_often(&server, "/f/x", "", 4), [(404, false), (404, false), over, over]);
    assert_eq!(ask_often(&server, "/g", "", 4), [(401, true), (401, true), over, over]);
    // The limit of the site counts a request once, and not at all where the first block does without it.
    assert_eq!(ask_often(&server, "/once/x", "X-Key: a\r\n", 6), [good, good, good, good, over, over]);
    assert_eq!(ask_often(&server, "/free/x", "X-Key: a\r\n", 6), [good; 6]);

    // With nginx, only the first location with a limit counts.
    let zone = |name: &str| format!("limit_req_zone $binary_remote_addr zone={name}:1m rate=1r/m;\n");
    let nginx = format!(
        "http {{\n{}{}server {{\nlisten 127.0.0.1:0;\nserver_name example.org;\nroot www;
        location /none/ {{ try_files $uri /few/a.txt; }}
        location /own/ {{ limit_req zone=two burst=2 nodelay; try_files $uri /few/a.txt; }}
        location /few/ {{ limit_req zone=one burst=1 nodelay; }}\n}}\n}}\n",
        zone("one"),
        zone("two")
    );
    let server = Server::with(&nginx, &[("www/few/a.txt", "ours")]);
    let over = (503, false);
    assert_eq!(ask_often(&server, "/none/x", "", 4), [good, good, over, over]);
    assert_eq!(ask_often(&server, "/own/x", "", 4), [good, good, good, over]);
}

#[test]
fn applications_share_the_work() {
    let [one, two, spare] = [0; 3].map(|_| Application::start());
    let port = |application: &Application| application.address.port().to_string();
    // Nobody listens there.
    let gone = "127.0.0.1:1";
    let groups = format!(
        "group two {{ {0}; {1} }}\ngroup most {{ {0} weight 3; {1} }}\ngroup broken {{ {gone}; {1} }}\ngroup saved {{ {gone}; {2} backup }}
        group same {{ {0}; {1}; pick by {{query.id}} }}\ngroup none {{ {gone} }}",
        one.address, two.address, spare.address
    );
    let names = ["two", "most", "broken", "saved", "same", "none"];
    let blocks: String = names.iter().map(|name| format!("/{name}/* {{ app http://{name}/ }}\n")).collect();
    let server = Server::with(&format!("{groups}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{blocks}}}"), &[]);
    let who = |target: &str| ask(&server, target, "").rsplit("\r\n\r\n").next().unwrap().to_owned();
    let count = |target: &str, whom: &Application| (0..16).filter(|_| who(target) == port(whom)).count();
    assert!((4..=12).contains(&count("/two/who", &one)));
    assert!((10..=14).contains(&count("/most/who", &one)));
    assert_eq!(count("/broken/who", &two), 16, "nobody should notice that one is gone");
    assert_eq!(count("/saved/who", &spare), 16);
    for id in 0..5 {
        let first = who(&format!("/same/who?id={id}"));
        assert!((0..5).all(|_| who(&format!("/same/who?id={id}")) == first), "a visitor should stay where it is");
    }
    has(&ask(&server, "/none/who", ""), &["502 "]);
    // What may have been done already is not done again, and what never left is.
    let post = "POST /broken/echo HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
    for _ in 0..8 {
        assert_eq!(parts(&server.send(post)), (200, b"hi".to_vec()));
    }
}

#[test]
fn cookies_of_an_application_fit_the_names_that_visitors_use() {
    let application = Application::start();
    let at = application.address;
    let lines = format!(
        "app {at}
        app-cookie domain shop.internal {{host}}\napp-cookie domain gone.internal \"\"\napp-cookie path /app/ /\napp-cookie path ~* ^/u([0-9]+)(/.*) /user/{{1}}{{2}}
        app-cookie flags session secure http-only same-site lax\napp-cookie flags ~ ^a -secure -same-site
        header X-Seen {{answer.set-cookie}}
        ~ ^/v(1)/says/ {{ rewrite ^/v1(.*) {{1}} stop; app {at}; header X-Group {{1}} }}
        /raw/* {{ app http://{at}/; app-cookie off }}
        /own/* {{ app http://{at}/; app-cookie path / \"/; Secure\" }}
        /asked/* {{ files .; ask /check }}\n/check {{ app http://{at}/says/200?Set-Cookie:%20asked=1;%20Path=/app/ }}",
    );
    let server = Server::answering(&lines, None);
    let cookie = |path: &str, cookie: &str| {
        let answer = ask(&server, &format!("{path}/says/200?Set-Cookie:%20{}", cookie.replace(' ', "%20")), "");
        let lines: Vec<_> = answer.lines().filter_map(|line| line.strip_prefix("Set-Cookie: ")).map(str::to_owned).collect();
        assert_eq!(lines.len(), 1, "{answer}");
        assert!(answer.contains(&format!("X-Seen: {}\r\n", lines[0])), "{answer}");
        lines[0].clone()
    };
    for (sent, seen) in [
        // Domains, with a dot or without, in any letters. One that is another name stays.
        ("a=1; Domain=shop.internal", "a=1; Domain=example.org"),
        ("b=1; domain=.SHOP.internal; Path=/", "b=1; domain=example.org; Path=/"),
        ("b=1;Domain=my.shop.internal", "b=1;Domain=my.shop.internal"),
        ("b=1; Domain=gone.internal; Max-Age=5", "b=1; Max-Age=5"),
        // The start of a path, or a pattern with a part of it.
        ("b=1; Path=/app/x/", "b=1; Path=/x/"),
        ("b=1; Path=/app", "b=1; Path=/"),
        ("b=1; Path=/U17/x", "b=1; Path=/user/17/x"),
        ("b=1; Path=/apple", "b=1; Path=/apple"),
        // Flags of one name, or of those that a pattern fits.
        ("session=x=y; SameSite=None", "session=x=y; Secure; HttpOnly; SameSite=Lax"),
        ("session=; secure; httponly; Path=/app/", "session=; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ("abc=1; Secure; SameSite=Strict; HttpOnly", "abc=1; HttpOnly"),
        ("Session=1", "Session=1; Secure; HttpOnly; SameSite=Lax"),
        ("sessions=1;Path=/x;Secure", "sessions=1;Path=/x;Secure"),
        // What nobody has asked for stays as it is.
        ("b=\"q; uoted\"; Expires=Wed, 21 Oct 2037 07:28:00 GMT", "b=\"q; uoted\"; Expires=Wed, 21 Oct 2037 07:28:00 GMT"),
        ("session", "session"),
        ("; Path=/app/", "; Path=/app/"),
    ] {
        assert_eq!(cookie("", sent), seen);
    }
    assert_eq!(cookie("/raw", "b=1; Path=/app/x"), "b=1; Path=/app/x");
    // The lines of a block replace those around it, and what comes instead may bring more with it.
    assert_eq!(cookie("/own", "session=1; Path=/; Domain=shop.internal"), "session=1; Path=/; Secure; Domain=shop.internal");
    // What the pattern of a cookie has found is gone again for the lines behind it.
    let answer = ask(&server, "/v1/says/200?Set-Cookie:%20b=1;%20Path=/u5/", "");
    has(&answer, &["Set-Cookie: b=1; Path=/user/5/\r\n"]);
    assert!(!answer.contains("X-Group: 5"), "{answer}");
    // An application that is asked whether somebody may pass has cookies too.
    has(&ask(&server, "/asked/none", ""), &["404 ", "Set-Cookie: asked=1; Path=/\r\n"]);
}

/// An application believes whoever stands in front of it, and that is not the visitor.
#[test]
fn only_a_server_in_front_says_who_asks_for_what() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", head.to_ascii_lowercase().as_bytes()));
    let tricks = "X-Real-IP: evil\r\nForwarded: for=evil\r\nX-Original-URL: /evil\r\nX-Rewrite-URL: /evil\r\nRemote-User: evil\r\n\
                  X-Forwarded-User: evil\r\nX-Forwarded-Port: evil\r\nTrue-Client-IP: evil\r\nClient-IP: evil\r\n\
                  X-Originating-IP: evil\r\nCF-IPCountry: evil\r\nRemote-Groups: evil\r\nX-Good: yes\r\n";
    for (lines, count) in [
        ("", 0),
        ("trust 192.0.2.0/24 from X-Forwarded-For", 0),
        ("trust 127.0.0.0/8 from X-Forwarded-For", 12),
        ("app-header X-Real-IP {header.x-real-ip}", 1),
    ] {
        let app = origin.address;
        let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {app}\n{lines}\n}}"), &[]);
        let answer = ask(&server, "/", tricks);
        has(&answer, &["x-good: yes"]);
        assert_eq!(answer.matches("evil").count(), count, "{lines}: {answer}");
    }
}

/// What an application learns from this server about the visitor in one block, it believes in every block, and in every site that leads to it.
#[test]
fn a_visitor_says_nothing_that_this_server_tells_elsewhere() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "X-Role: of-service\r\n", head.to_ascii_lowercase().as_bytes()));
    let other = Origin::new(|head, _, stream| reply(stream, 200, "", head.to_ascii_lowercase().as_bytes()));
    let (app, far) = (origin.address, other.address);
    let config = format!(
        "map {{kind}} from {{user}} {{\n\"\" nobody\n* person\n}}
        example.org {{\nlisten 127.0.0.1:0\nrules off\ntrust 127.0.0.0/8 from X-Forwarded-For\napp {app}
        /admin/* {{\nlogin Staff {{\nuser alice {{PLAIN}}geheim\n}}\napp-header X-User {{user}}\napp-header X-Kind {{kind}}
        app-header X-From {{client}}\napp-header Authorization {{user}}\napp-header X-Fixed yes\napp-header X-Shop {{cookie.shop}}\n}}
        /files/* {{\nask /may-i {{ pass X-Role }}\n}}\n}}
        shop.example {{\nlisten 127.0.0.1:0\nrules off\napp http://{app}/shop\n}}
        other.example {{\nlisten 127.0.0.1:0\nrules off\napp {far}\n}}"
    );
    let server = Server::with(&config, &[]);
    let told = ["x-user: evil", "x-kind: evil", "x-from: evil", "x-role: evil"];
    // What is no word about the visitor belongs to whoever sends it, and so does what every client says for itself.
    let own = ["authorization: evil", "x-fixed: evil", "x-shop: evil", "cookie: evil"];
    let evil: String = told.iter().chain(&own).map(|line| format!("{line}\r\n")).collect();
    for (host, path) in [("example.org", "/"), ("example.org", "/files/a"), ("shop.example", "/")] {
        let answer =
            String::from_utf8_lossy(&server.send(&format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{evil}\r\n")))
                .into_owned();
        has(&answer, &own);
        told.iter().for_each(|line| assert!(!answer.contains(line), "{host}{path}: {answer}"));
    }
    has(&ask(&server, "/files/a", &evil), &["x-role: of-service"]);
    // The application that is asked believes its headers too.
    let asked = origin.asked("/may-i");
    assert!(!asked.is_empty() && told.iter().all(|line| asked.iter().all(|head| !head.to_ascii_lowercase().contains(line))), "{asked:?}");
    // An application that learns nothing from this server gets what its visitors say.
    let answer =
        String::from_utf8_lossy(&server.send(&format!("GET / HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n{evil}\r\n")))
            .into_owned();
    has(&answer, &told);
    // A fixed text is taken away for the rest of the site by a line.
    let lines = "app-header -X-Role\n/admin/* { app-header X-Role admin }";
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {app}\n{lines}\n}}"), &[]);
    assert!(!ask(&server, "/", "X-Role: admin\r\n").contains("x-role"));
    let answer = ask(&server, "/admin/", "X-Role: evil\r\n");
    assert!(answer.contains("x-role: admin") && !answer.contains("evil"), "{answer}");
}

#[test]
fn headers_and_paths_are_translated() {
    let application = Application::start();
    let at = application.address;
    let lines = format!(
        "header X-Frame-Options DENY\nheader X-Seen \"{{client}} {{status}}\"\nheader -X-Application
        /v1/* {{ app http://{at}/head/; app-header X-Real-IP {{client}}; app-header -Accept; app-header Host inner.example }}
        /as-it-is/* {{ app http://{at} }}\n/fixed {{ app http://{at}/head/fixed?a={{query.b}} }}
        /to/* {{ app http://{at}/; app-redirect http://inner.example/ /outer/
        app-redirect ~* ^http://INNER([0-9])[.]example(/.*) /by/{{1}}{{2}}; hide X-Hidden }}\n/files/* {{ internal; files files }}
        /shown/* {{ app http://{at}/; hide -Server -X-Powered-By }}",
    );
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
    let server = Server::with(&config, &[("files/a.txt", "a file")]);
    let answer = ask(&server, "/v1/x%20y?z=1", "Accept: a/b\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\n");
    has(
        &answer,
        &["GET /head/x%20y?z=1 HTTP/1.1\r\n", "Host: inner.example\r\n", "X-Real-IP: 127.0.0.1\r\n", "X-Forwarded-For: 127.0.0.1\r\n"],
    );
    // Many applications take the first address of the list, which would be the one that a visitor has written.
    assert!(!answer.contains("a/b") && !answer.contains("6.6.6.6"), "{answer}");
    let (head, _) = answer.split_once("\r\n\r\n").unwrap();
    has(head, &["X-Frame-Options: DENY", "X-Seen: 127.0.0.1 200"]);
    assert!(!head.contains("X-Application"), "{head}");
    has(&ask(&server, "/fixed?b=2", ""), &["GET /head/fixed?a=2 HTTP/1.1\r\n"]);
    assert!(ask(&server, "/as-it-is/x", "").starts_with("HTTP/1.1 200") && application.saw("GET /as-it-is/x HTTP/1.1\r\n"));
    has(&ask(&server, &format!("/to/says/302?Location:%20http://{at}/next"), ""), &["302 ", "location: /to/next\r\n"]);
    has(&ask(&server, "/to/says/302?Location:%20http://inner.example/a", ""), &["location: /outer/a\r\n"]);
    has(&ask(&server, "/to/says/302?Location:%20http://inner7.example/a%2Fb?c=%3F", ""), &["location: /by/7/a%2Fb?c=%3F\r\n"]);
    has(&ask(&server, "/to/says/302?Location:%20https://other.example/", ""), &["Location: https://other.example/\r\n"]);
    assert!(!ask(&server, "/to/says/200?X-Hidden:%201", "").contains("X-Hidden"));
    // What it says about itself and to the server in front of it is nothing for visitors, until a line says so.
    for (name, is_shown) in [("Server", true), ("X-Powered-By", true), ("X-Runtime", false), ("X-Accel-Expires", false)] {
        assert!(!ask(&server, &format!("/to/says/200?{name}:%201"), "").contains(name), "{name}");
        assert_eq!(ask(&server, &format!("/shown/says/200?{name}:%201"), "").contains(&format!("\r\n{name}: 1\r\n")), is_shown, "{name}");
    }
    // The application may name a file that nobody else can ask for.
    has(&ask(&server, "/files/a.txt", ""), &["404 "]);
    has(&ask(&server, "/to/says/200?X-Accel-Redirect:%20/files/a.txt", ""), &["200 ", "content-type: text/plain", "\r\n\r\na file"]);
}

#[test]
fn an_answer_names_jetgate_without_its_version() {
    let application = Application::start();
    let at = application.address;
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n/app/* app http://{at}/\n/to redirect /a.txt
        /shown/* {{ app http://{at}/; hide -Server -X-Powered-By }}\n/own/* {{ app http://{at}/; header Server shop; header X-Powered-By shop }}
        /silent/* {{ app http://{at}/; header -Server; header -X-Powered-By }}\n}}"
    );
    let server = Server::with(&config, &[("www/a.txt", "a file")]);
    let named = |path: &str| -> Vec<String> {
        let answer = ask(&server, path, "").to_ascii_lowercase();
        let (head, _) = answer.split_once("\r\n\r\n").unwrap();
        assert!(!head.contains(env!("CARGO_PKG_VERSION")), "{head}");
        let mut lines: Vec<_> =
            head.lines().filter(|line| ["server: ", "x-powered-by: "].iter().any(|name| line.starts_with(name))).collect();
        lines.sort_unstable();
        lines.into_iter().map(str::to_owned).collect()
    };
    for path in
        ["/a.txt", "/missing", "/to", "/app/says/200", "/app/says/200?Server:%20other/1.2", "/app/says/200?X-Powered-By:%20other/1.2"]
    {
        assert_eq!(named(path), ["server: jetgate", "x-powered-by: jetgate"], "{path}");
    }
    for (name, line) in [("Server", "server: "), ("X-Powered-By", "x-powered-by: ")] {
        assert_eq!(named(&format!("/shown/says/200?{name}:%20other")), [format!("{line}other")]);
        assert_eq!(named(&format!("/own/says/200?{name}:%20other")), ["server: shop", "x-powered-by: shop"]);
        assert!(named(&format!("/silent/says/200?{name}:%20other")).is_empty());
    }
}

#[test]
fn an_application_leads_inside_only_where_it_may() {
    const TO: [&str; 7] = [
        "/files/a.txt",
        "/files/a.txt?from=../b",
        "/files/a..txt",
        "/files/../secret/b.txt",
        "/files/%2e%2E/secret/b.txt",
        "/files/..%2Fsecret/b.txt",
        "/secret/x/..",
    ];
    let application = Origin::new(|head, _, stream| {
        let number: usize = target(head).rsplit('/').next().unwrap().parse().unwrap();
        reply(stream, 200, &format!("X-Accel-Limit-Rate: 2\r\nX-Accel-Redirect: {}\r\n", TO[number]), b"its own");
    });
    let at = application.address;
    let files = [("www/files/a.txt", "a"), ("www/files/a..txt", "dots"), ("www/secret/b.txt", "secret")];
    let ours = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n/files/* internal\n/app/* app {at}
        /own/* {{ app {at}; cache-ignore X-Accel-Redirect X-Accel-Limit-Rate }}\n}}"
    );
    let nginx = format!(
        "events {{}}\nhttp {{ server {{ listen 127.0.0.1:0; root www; location /files/ {{ internal; }}
        location /app/ {{ proxy_pass http://{at}; }}
        location /own/ {{ proxy_pass http://{at}; proxy_ignore_headers X-Accel-Redirect X-Accel-Limit-Rate; }} }} }}"
    );
    for config in [ours, nginx] {
        let server = Server::with(&config, &files);
        let get = |target: String| {
            let (status, body) = server.get(&target);
            (status, if status == 200 { String::from_utf8(body).unwrap() } else { String::new() })
        };
        let found = |text: &str| (200, text.to_owned());
        assert_eq!(get("/files/a.txt".to_owned()).0, 404);
        assert_eq!([0, 1, 2].map(|n| get(format!("/app/{n}"))), ["a", "a", "dots"].map(found));
        // A name that a visitor has sent may be in the path, so nobody follows it out of its folder.
        assert_eq!([3, 4, 5, 6].map(|n| get(format!("/app/{n}"))), [(); 4].map(|()| (404, String::new())));
        // Whoever does not trust an application gets what it says itself, and at full speed.
        let start = Instant::now();
        assert_eq!([0, 3].map(|n| get(format!("/own/{n}"))), ["its own"; 2].map(found));
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

/// What a request fills into an address does not say which machine or which socket it leads to.
#[test]
fn a_value_of_the_request_leads_only_where_the_address_says() {
    let application = Origin::new(|head, _, stream| reply(stream, 200, "", target(head).as_bytes()));
    let (at, port) = (application.address, application.address.port());
    let folder = std::env::temp_dir().join(format!("jetgate-led-{}", std::process::id()));
    fs::create_dir_all(folder.join("apps")).unwrap();
    for name in ["apps/one.sock", "other.sock"] {
        let socket = UnixListener::bind(folder.join(name)).unwrap();
        // The server gives up its rights, so everybody has to be let in.
        fs::set_permissions(folder.join(name), PermissionsExt::from_mode(0o666)).unwrap();
        thread::spawn(move || {
            for stream in socket.incoming() {
                let mut stream = stream.unwrap();
                _ = stream.read(&mut [0; 4096]);
                let text = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{name}", name.len());
                _ = stream.write_all(text.as_bytes());
            }
        });
    }
    let sockets = folder.display();
    let ours = format!(
        "map {{chosen}} from {{query.x}} {{\n~^(.+)$ {{1}}.internal:{port}\nelse {at}\n}}
        example.org {{\nlisten 127.0.0.1:0\nrules off
        /end/* app {{query.x}}.internal:{port}
        /set/* {{ set {{to}} {{query.x}}.internal:{port}; app {{to}} }}
        /map/* app {{chosen}}
        /middle/* app 127.0.0.1-{{query.x}}.internal:{port}
        ~ ^/found/(?<name>[^/]+)$ app {{name}}.internal:{port}
        ~ ^/rest(.*)$ app {at}{{1}}{{?query}}
        ~ ^/bare(.*)$ app 127.0.0.1{{1}}
        /socket/* app unix:{sockets}/apps/{{query.x}}.sock\n}}"
    );
    let nginx = format!(
        "events {{}}\nhttp {{ server {{ listen 127.0.0.1:0;
        location /end/ {{ proxy_pass http://$arg_x.internal:{port}; }}
        location /set/ {{ set $to $arg_x.internal:{port}; proxy_pass http://$to; }}
        location /whole/ {{ proxy_pass http://$arg_x; }}
        location ~ ^/found/(?<name>[^/]+)$ {{ proxy_pass http://$name.internal:{port}; }}
        location ~ ^/rest(.*)$ {{ proxy_pass http://{at}$1$is_args$args; }}
        location ~ ^/bare(.*)$ {{ proxy_pass http://127.0.0.1$1; }}
        location /socket/ {{ proxy_pass http://unix:{sockets}/apps/$arg_x.sock; }} }} }}"
    );
    for (config, is_ours) in [(ours, true), (nginx, false)] {
        let server = Server::with(&config, &[]);
        let get = |target: &str| {
            let (status, body) = server.get(target);
            (status, if status == 200 { String::from_utf8(body).unwrap() } else { String::new() })
        };
        let found = |text: &str| (200, text.to_owned());
        assert_eq!(get("/rest/a%20b?c=1"), found("/a%20b?c=1"));
        assert_eq!(get(&format!("/bare:{port}/a")), (502, String::new()));
        assert_eq!(get("/socket/?x=one"), found("apps/one.sock"));
        if !is_ours {
            // Such a line has a note, and is used as nginx uses it.
            assert_eq!(get(&format!("/whole/?x={at}/a")), found("/a"));
        }
        for target in ["/rest.evil/a", "/rest0", "/socket/?x=../other", "/socket/?x=one.sock%00"] {
            assert_eq!(get(target).0, 502, "{target}, ours: {is_ours}");
        }
        for start in
            ["/end/?x=", "/set/?x=", "/map/?x=", "/middle/?x="].iter().filter(|start| is_ours || matches!(start.as_bytes()[1], b'e' | b's'))
        {
            for end in ["/", "?", "/?"] {
                assert_eq!(get(&format!("{start}{at}{end}")).0, 502, "{start}{at}{end}, ours: {is_ours}");
            }
        }
        for end in ["%3F", "%3Fa"] {
            assert_eq!(get(&format!("/found/{at}{end}")).0, 502, "/found/{at}{end}, ours: {is_ours}");
        }
        assert!(server.logged("would change which machine or socket this leads to"));
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn redirects_to_the_root_of_an_application() {
    let origin = Origin::new(|head, _, stream| {
        let own = format!("http://{}", stream.local_addr().unwrap());
        let to = match target(head) {
            "/query" => "http://shop?lang=en#items",
            "/fragment" => "http://shop#items",
            "/other" => "http://shop.example/",
            _ => &own,
        };
        reply(stream, 302, &format!("Location: {to}\r\nCache-Control: max-age=60\r\n"), b"moved");
    });
    let config = format!(
        "group shop {{ {} }}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}
        app shop\n/to/* {{ app http://shop/; cache 1m }}\n}}",
        origin.address
    );
    let server = Server::with(&config, &[]);
    assert_eq!(field(&ask(&server, "/item", ""), "location"), Some("/"));
    assert_eq!(field(&ask(&server, "/query", ""), "location"), Some("/?lang=en#items"));
    for (path, expected) in
        [("/to/item", "/to/"), ("/to/query", "/to/?lang=en#items"), ("/to/fragment", "/to/#items"), ("/to/other", "http://shop.example/")]
    {
        for cache in ["MISS", "HIT"] {
            let answer = ask(&server, path, "");
            assert_eq!(field(&answer, "location"), Some(expected), "{answer}");
            assert_eq!(field(&answer, "x-cache"), Some(cache), "{answer}");
        }
    }
}

/// For a browser, `//name` and `/\name` are addresses of another host.
#[test]
fn a_redirect_leaves_the_site_only_if_the_configuration_says_so() {
    let origin = Origin::new(|head, _, stream| {
        let to = format!("http://{}{}/", stream.local_addr().unwrap(), target(head));
        reply(stream, 301, &format!("Location: {to}\r\n"), b"");
    });
    let at = origin.address;
    let config = format!(
        "map {{new}} from {{path}} {{\n/map //cdn.example/x\n/map2 /{{path}}\nelse /\n}}
        example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{at}
        /rule/* {{ app http://{at}; app-redirect http://{at}/rule / }}
        /pattern/* {{ app http://{at}; app-redirect ~ ^http://[^/]+/pattern(/.*) {{1}} }}
        /cdn/* {{ app http://{at}; app-redirect http://{at}/cdn/ //cdn.example/ }}
        /value {{ redirect /{{query.to}} }}\n/whole {{ redirect {{query.to}} }}\n/fixed {{ redirect //cdn.example/x }}
        /map* {{ redirect {{new}} }}\n}}"
    );
    let server = Server::with(&config, &[]);
    for (path, expected) in [
        ("/shop", "/shop/"),
        ("//evil.example", "/.//evil.example/"),
        ("/\\evil.example", "/./\\evil.example/"),
        ("/rule/a", "/.//a/"),
        ("/rule//evil.example", "/.///evil.example/"),
        ("/pattern//evil.example", "/.//evil.example/"),
        ("/pattern/a", "/a/"),
        ("/cdn/a", "//cdn.example/a/"),
        ("/value?to=/evil.example", "/.//evil.example"),
        ("/value?to=a", "/a"),
        ("/whole?to=//evil.example", "/.//evil.example"),
        ("/fixed", "//cdn.example/x"),
        ("/map", "//cdn.example/x"),
        ("/map2", "/.//map2"),
    ] {
        let answer = ask(&server, path, "");
        assert_eq!(field(&answer, "location"), Some(expected), "{path}: {answer}");
    }
}

/// An application that lets another one answer has said something to the visitor too.
#[test]
fn headers_stay_when_an_application_leads_to_another_answer() {
    let inner = Origin::new(|head, _, stream| {
        let own = match target(head) {
            "/own" => "Cache-Control: public, max-age=5\r\nSet-Cookie: inner=1\r\n",
            "/next" => "Cache-Control: max-age=7\r\nX-Accel-Redirect: /inner/own\r\n",
            _ => "",
        };
        reply(stream, if target(head) == "/none" { 404 } else { 200 }, own, b"inside")
    });
    let outer = Origin::new(|head, _, stream| {
        let said = "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nCache-Control: no-store\r\nContent-Disposition: attachment\r\nX-Other: yes\r\n";
        reply(stream, 200, &format!("{said}X-Accel-Redirect: {}\r\n", target(head).strip_prefix("/to").unwrap()), b"");
    });
    let (to, app) = (outer.address, inner.address);
    let server = Server::with(
        &format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\n/to/* app {to}\n/inner/* {{ internal; app http://{app}/ }}
            /files/* {{ internal; files files }}\n}}"
        ),
        &[("files/a.txt", "a file")],
    );
    let lines = |target: &str| -> Vec<String> {
        let answer = ask(&server, target, "");
        let wanted = ["set-cookie:", "cache-control:", "content-disposition:", "x-other:"];
        let mut lines: Vec<_> = answer.lines().map(str::to_ascii_lowercase).collect();
        lines.retain(|line| wanted.iter().any(|name| line.starts_with(name)));
        lines.sort();
        lines
    };
    let cookies = ["set-cookie: a=1", "set-cookie: b=2"];
    for target in ["/to/inner/a", "/to/files/a.txt"] {
        assert_eq!(lines(target), [&["cache-control: no-store", "content-disposition: attachment"][..], &cookies].concat(), "{target}");
    }
    // What the second one says comes beside it, also a cookie. No cache may keep what the first has given to one visitor.
    let own = ["cache-control: no-store", "cache-control: public, max-age=5", "content-disposition: attachment"];
    let own = [&own[..], &cookies, &["set-cookie: inner=1"]].concat();
    assert_eq!(lines("/to/inner/own"), own);
    assert_eq!(lines("/to/inner/next")[..2], own[..2]);
    // An error is no download.
    assert_eq!(lines("/to/inner/none"), cookies);
}

#[test]
fn header_lines_also_decide_about_a_file_that_an_application_leads_to() {
    let app = Origin::new(|head, _, stream| {
        let (file, cache) = target(head).strip_prefix("/to").unwrap().split_once('?').unwrap();
        let said = "Content-Type: application/pdf\r\nContent-Disposition: attachment\r\n";
        reply(stream, 200, &format!("{said}Cache-Control: {cache}\r\nX-Accel-Redirect: {file}\r\n"), b"");
    });
    let (there, missing) = ("/to/files/a.txt?max-age=5", "/to/files/none.txt?max-age=5");
    let own = "text/plain; charset=utf-8";
    for (line, target, [kind, disposition, cache]) in [
        ("", there, ["application/pdf", "attachment", "max-age=5"]),
        // An error page is no download, and nobody keeps it as long as the file.
        ("", missing, [own, "", ""]),
        ("header Content-Type text/csv", there, ["text/csv", "attachment", "max-age=5"]),
        ("header Content-Type text/csv", missing, ["text/csv", "", ""]),
        ("header Content-Type text/csv ok", missing, [own, "", ""]),
        ("header -Content-Type", there, ["", "attachment", "max-age=5"]),
        ("header +Content-Type application/pdf", there, ["application/pdf", "attachment", "max-age=5"]),
        ("header -Content-Disposition", there, ["application/pdf", "", "max-age=5"]),
        ("hide Content-Type", there, ["application/pdf", "attachment", "max-age=5"]),
        ("hide Content-Type", missing, [own, "", ""]),
        ("header Cache-Control public", there, ["application/pdf", "attachment", "public"]),
        // A line for all files does not open what the application has closed.
        (
            "header Cache-Control public",
            "/to/files/a.txt?Private,no-store",
            ["application/pdf", "attachment", "Private,no-store and public"],
        ),
        ("header Cache-Control public", "/to/files/a.txt?no-store", ["application/pdf", "attachment", "no-store and public"]),
        ("header -Cache-Control", "/to/files/a.txt?no-cache", ["application/pdf", "attachment", "no-cache"]),
    ] {
        let text = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\n/to/* app {}\n/files/* {{\ninternal\nfiles files\n{line}\n}}\n}}",
            app.address
        );
        let server = Server::with(&text, &[("files/a.txt", "a file")]);
        let answer = ask(&server, target, "");
        let values = |name: &str| -> String {
            let fields = answer.lines().filter_map(|line| line.split_once(": ")).filter(|(key, _)| key.eq_ignore_ascii_case(name));
            fields.map(|(_, value)| value).collect::<Vec<_>>().join(" and ")
        };
        let found = ["content-type", "content-disposition", "cache-control"].map(values);
        assert_eq!(found, [kind, disposition, cache], "{line} on {target}");
    }
}

/// Who shares fonts writes these two lines, into the site or into a section for the files.
#[test]
fn a_header_of_apache_names_the_site_that_asked() {
    let folder = format!("{}/apache-fonts", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&folder).unwrap();
    ["a.woff2", "a.txt"].iter().for_each(|name| fs::write(format!("{folder}/{name}"), "text").unwrap());
    let form = r#"SetEnvIf Origin "^https://(a|b)\.example\.com$" ORIGIN=$0
        SetEnvIf Origin "^https://(shop)\.example\.net$" ORIGIN=$0
        Header set Access-Control-Allow-Origin "%{ORIGIN}e" env=ORIGIN"#;
    let fonts = format!("<FilesMatch \"\\.(woff2?|ttf)$\">\n{form}\n</FilesMatch>");
    for (lines, is_for_all) in [(form, true), (&*fonts, false)] {
        let server = Server::with(&format!("Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}\n{lines}\n"), &[]);
        for (target, origin, is_there) in [
            ("/a.woff2", "https://a.example.com", true),
            ("/a.txt", "https://b.example.com", is_for_all),
            ("/a.woff2", "https://shop.example.net", true),
            ("/a.woff2", "https://c.example.com", false),
        ] {
            let answer = ask(&server, target, &format!("Origin: {origin}\r\n"));
            has(&answer, &["200 "]);
            let named: Vec<_> = answer.lines().filter_map(|line| line.strip_prefix("Access-Control-Allow-Origin: ")).collect();
            assert_eq!(named, if is_there { vec![origin] } else { vec![] }, "{target}");
        }
    }
}

#[test]
fn a_variable_of_apache_decides_who_gets_in() {
    let folder = format!("{}/apache-doors", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(format!("{folder}/club")).unwrap();
    ["a.txt", "club/a.txt", "club/a.pdf"].iter().for_each(|name| fs::write(format!("{folder}/{name}"), "text").unwrap());
    let (bad, key) = ("User-Agent: BadBot/1.0\r\n", "X-Key: open\r\n");
    let not = |name: &str| format!("<RequireAll>\nRequire all granted\nRequire not env {name}\n</RequireAll>");
    let both = |net: &str| format!("<RequireAll>\nRequire ip {net}\nRequire not env bad\n</RequireAll>");
    let one = |net: &str| format!("Require ip {net}\nRequire env good");
    let old = |order: &str, allow: &str, deny: &str| format!("Order {order}\nAllow from {allow}\nDeny from {deny}");
    let both_of = format!("{bad}{key}");
    let (club, mut wrong) = (format!("Directory {folder}/club"), Vec::new());
    let cases = [
        ("Location /", not("bad"), &[("/a.txt", bad, "403"), ("/a.txt", "", "200"), ("/club/a.pdf", bad, "403")][..]),
        ("Location /", not("inside"), &[("/club/a.txt", "", "403"), ("/a.txt", "", "200")]),
        (
            &*club,
            not("bad other"),
            &[("/club/a.txt", bad, "403"), ("/club/a.pdf", bad, "403"), ("/club/a.txt", "", "200"), ("/a.txt", bad, "200")],
        ),
        (&*club, "Require env good".to_owned(), &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200"), ("/a.txt", "", "200")]),
        (
            "Location /also",
            "Require env good".to_owned(),
            &[("/also/a.txt", "", "403"), ("/also/a.txt", key, "200"), ("/club/a.txt", "", "200")],
        ),
        (
            "FilesMatch \"\\.pdf$\"",
            "Require env good".to_owned(),
            &[("/club/a.pdf", "", "403"), ("/club/a.pdf", key, "200"), ("/a.txt", "", "200")],
        ),
        ("Location /club", one("192.0.2.7"), &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200")]),
        ("Location /club", one("127.0.0.1"), &[("/club/a.txt", "", "200")]),
        ("Location /club", both("127.0.0.1"), &[("/club/a.txt", bad, "403"), ("/club/a.txt", "", "200")]),
        ("Location /club", both("192.0.2.7"), &[("/club/a.txt", "", "403")]),
        (
            "Location /club",
            "<RequireAny>\nRequire ip 192.0.2.7\nRequire env good\n</RequireAny>".to_owned(),
            &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200")],
        ),
        (
            "Location /club",
            "<RequireAll>\nRequire all granted\n<RequireNone>\nRequire env bad\n</RequireNone>\n</RequireAll>".to_owned(),
            &[("/club/a.txt", bad, "403"), ("/club/a.txt", "", "200")],
        ),
        ("Location /club", "Order deny,allow\nDeny from 127.0.0.0/8\nAllow from 127.0.0.1".to_owned(), &[("/club/a.txt", "", "200")]),
        ("Location /club", "Order deny,allow\nDeny from 127.0.0.0/8\nAllow from 127.0.0.9".to_owned(), &[("/club/a.txt", "", "403")]),
        // Apache comes to `SetEnv` too late.
        ("Location /club", "Require env late".to_owned(), &[("/club/a.txt", "", "403"), ("/a.txt", "", "200")]),
        // The old words. The first one is how most sites keep a robot out.
        ("Location /", old("allow,deny", "all", "env=bad"), &[("/a.txt", bad, "403"), ("/a.txt", "", "200"), ("/club/a.pdf", bad, "403")]),
        (&*club, old("Allow,Deny", "all", "env=bad"), &[("/club/a.pdf", bad, "403"), ("/club/a.txt", "", "200"), ("/a.txt", bad, "200")]),
        (
            "FilesMatch \"\\.pdf$\"",
            old("allow,deny", "all", "env=other env=bad"),
            &[("/club/a.pdf", bad, "403"), ("/club/a.pdf", "X-Other: 1\r\n", "403"), ("/club/a.pdf", "", "200"), ("/a.txt", bad, "200")],
        ),
        ("Location /club", "Deny from env=bad".to_owned(), &[("/club/a.txt", bad, "403"), ("/club/a.txt", "", "200")]),
        ("Location /club", old("deny,allow", "env=good", "all"), &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200")]),
        ("Location /club", old("deny,allow", "192.0.2.7 env=good", "all"), &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200")]),
        ("Location /club", old("allow,deny", "env=!bad", "192.0.2.7"), &[("/club/a.txt", bad, "403"), ("/club/a.txt", "", "200")]),
        ("Location /club", old("allow,deny", "all", "env=!good"), &[("/club/a.txt", "", "403"), ("/club/a.txt", key, "200")]),
        // Who fits both lists: the word that comes last counts.
        (
            "Location /club",
            old("deny,allow", "env=good", "env=bad"),
            &[("/club/a.txt", bad, "403"), ("/club/a.txt", &both_of, "200"), ("/club/a.txt", "", "200")],
        ),
        (
            "Location /club",
            old("allow,deny", "env=good", "env=bad"),
            &[("/club/a.txt", key, "200"), ("/club/a.txt", &both_of, "403"), ("/club/a.txt", "", "403")],
        ),
    ];
    // Each rule has its own site. All sites can share one listener and one copy of the default firewall.
    let mut config = "Listen 127.0.0.1:0\n".to_owned();
    for (n, (section, rule, _)) in cases.iter().enumerate() {
        let sets = [
            ("bad", "BrowserMatch BadBot bad\n"),
            ("other", "SetEnvIf X-Other . other\n"),
            ("good", "SetEnvIf X-Key ^open$ good\n"),
            ("inside", "SetEnvIf Request_URI ^/club/ inside\n"),
            ("late", "SetEnv late 1\n"),
        ];
        let sets: String = sets.iter().filter(|(name, _)| rule.contains(name)).map(|(_, line)| *line).collect();
        config.push_str(&format!(
            "<VirtualHost *:0>\nServerName case{n}.example.org\nDocumentRoot {folder}\nAlias /also {folder}/club\n{sets}\
             <FilesMatch \"\\.pdf$\">\nHeader set X-Kind pdf\n</FilesMatch>\n<{section}>\n{rule}\n</{}>\n</VirtualHost>\n",
            section.split(' ').next().unwrap()
        ));
    }
    let server = Server::with(&config, &[]);
    for (n, (section, rule, requests)) in cases.into_iter().enumerate() {
        for (target, header, status) in requests {
            let answer = server.send(&format!("GET {target} HTTP/1.1\r\nHost: case{n}.example.org\r\n{header}Connection: close\r\n\r\n"));
            if parts(&answer).0 != status.parse::<u16>().unwrap() {
                wrong.push(format!("{section} {rule}: {target} {header} is not {status}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Outside of all sections Apache compares a pattern with the address as it was typed, before it has decoded and tidied it.
#[test]
fn a_pattern_of_apache_sees_the_address_as_it_was_typed() {
    let folder = format!("{}/apache-typed", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(format!("{folder}/private")).unwrap();
    ["a.txt", "a b.txt", "a..txt", "private/a.txt"].iter().for_each(|name| fs::write(format!("{folder}/{name}"), "text").unwrap());
    // Apache has no word for `rules off`. The firewall refuses `/../` by itself, and here only the rule may.
    let alone = |lines: &str| {
        let path = format!("{folder}.conf");
        fs::write(&path, lines).unwrap();
        let mut sources = config::tree::Sources::default();
        let Ok(lines) = config::apache::read(&mut sources, std::path::Path::new(&path)) else { panic!("{path} cannot be read") };
        let text = config::tree::write(&config::apache::translate(&sources, &lines).lines);
        assert!(text.contains("\n    files "), "{text}");
        text.replacen("\n    files ", "\n    rules off\n    files ", 1)
    };
    let mut wrong = Vec::new();
    for (pattern, refused, let_in) in [
        ("%2e", &["/a%2etxt", "/%2e/a.txt", "/private/%2e%2e/a.txt"][..], &["/a.txt", "/a.txt?b=%2e"][..]),
        ("%2f", &["/private%2fa.txt"], &["/private/a.txt", "/a.txt?b=%2f"]),
        ("//", &["/private//a.txt", "/private/..//a.txt"], &["/a.txt", "/a.txt?b=//", "//a.txt", "http://example.org/a.txt"]),
        ("\\.\\.", &["/private/../a.txt", "/a..txt"], &["/a.txt", "/a.txt?b=.."]),
        ("%", &["/a%20b.txt", "/%61.txt"], &["/a.txt?b=%20"]),
        ("^/private", &["/private/a.txt", "//private/a.txt", "/private//a.txt", "/%70rivate/a.txt"], &["/a.txt", "/a.txt?/private"]),
        // Without a rule that fits, each of them is let in.
        (
            "^/none",
            &[],
            &[
                "/a%2etxt",
                "/%2e/a.txt",
                "/private/%2e%2e/a.txt",
                "/private%2fa.txt",
                "/private//a.txt",
                "/private/..//a.txt",
                "/private/../a.txt",
                "/a..txt",
                "/a%20b.txt",
                "/%61.txt",
                "/%70rivate/a.txt",
            ],
        ),
    ] {
        let lines = format!(
            "Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}\nSetEnvIf Request_URI {pattern} bad\n\
             <Location />\nOrder allow,deny\nAllow from all\nDeny from env=bad\n</Location>\n"
        );
        let server = Server::with(&alone(&lines), &[]);
        for (targets, status) in [(refused, "403"), (let_in, "200")] {
            for target in targets {
                let answer = ask(&server, target, "");
                if answer.split(' ').nth(1) != Some(status) {
                    wrong.push(format!("{pattern}: {target} is not {status}: {}", answer.lines().next().unwrap_or_default()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn headers_also_apply_to_generated_answers() {
    for (line, name, listing, error, numbers) in [
        ("hide Vary", "vary", "accept", "accept, accept-language", ""),
        ("hide Vary\nheader Vary Origin ok", "vary", "Origin", "accept, accept-language", "Origin"),
        ("hide Content-Type\nheader Content-Type text/csv ok", "content-type", "text/csv", "text/html; charset=utf-8", "text/csv"),
        ("header -Vary", "vary", "", "", ""),
        ("header Vary *", "vary", "*", "*", "*"),
        ("header Vary Origin ok", "vary", "Origin", "accept, accept-language", "Origin"),
        ("header +Vary accept", "vary", "accept", "accept, accept-language and accept", "accept"),
        ("header Content-Type text/plain", "content-type", "text/plain", "text/plain", "text/plain"),
        ("header Content-Type text/csv ok", "content-type", "text/csv", "text/html; charset=utf-8", "text/csv"),
        ("header -Content-Type", "content-type", "", "", ""),
    ] {
        let config = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nlist on\n{line}\n/missing {{ respond 404 }}\n/numbers {{ metrics }}\n}}"
        );
        let server = Server::with(&config, &[("www/pub/news.txt", "news")]);
        for (path, expected, status) in [("/pub/", listing, 200), ("/missing", error, 404), ("/numbers", numbers, 200)] {
            let answer = ask(&server, path, "Accept: text/html\r\n");
            let (head, _) = answer.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
            let fields = head.lines().filter_map(|line| line.split_once(": "));
            let values: Vec<_> = fields.filter(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value).collect();
            assert_eq!(values, expected.split(" and ").filter(|v| !v.is_empty()).collect::<Vec<_>>(), "{line} on {path}");
        }
    }
}

#[test]
fn an_added_header_stands_beside_that_of_the_application() {
    // The path says which status, type and header the application answers with.
    let origin = Origin::new(|head, _, stream| {
        let mut words = target(head)[1..].split('/');
        let mut next = || words.next().unwrap_or_default().replace('_', "/");
        let (status, kind, frames) = (next().parse().unwrap(), next(), next());
        let lines = format!("Content-Type: {kind}\r\nX-Frame-Options: {frames}\r\nCache-Control: max-age=60\r\n");
        reply(stream, status, &lines, b"text");
    });
    let at = origin.address;
    let config = format!(
        "events {{}}
        http {{
            charset utf-8;
            proxy_cache_path cache keys_zone=pages:1m;
            server {{
                listen 127.0.0.1:0;
                add_header X-Frame-Options SAMEORIGIN;
                add_header Cache-Control max-age=60 always;
                location / {{ proxy_pass http://{at}; }}
                location /kept/ {{ proxy_pass http://{at}/; proxy_cache pages; }}
                location /new/ {{ proxy_pass http://{at}/; expires 1h; }}
                location = /own {{ add_header Content-Type text/css; return 200 text; }}
            }}
        }}"
    );
    let server = Server::with(&config, &[]);
    let values = |target: &str, name: &str| {
        let answer = ask(&server, target, "");
        let lines = answer.lines().filter_map(|line| line.split_once(": "));
        lines.filter(|line| line.0.eq_ignore_ascii_case(name)).map(|line| line.1.to_owned()).collect::<Vec<_>>().join(" and ")
    };
    // Out of the cache it is the same as from the application.
    for start in ["", "/kept", "/kept"] {
        for (target, name, expected) in [
            ("/200/text_html/DENY", "x-frame-options", "DENY and SAMEORIGIN"),
            ("/200/text_html/SAMEORIGIN", "x-frame-options", "SAMEORIGIN"),
            ("/404/text_html/SAMEORIGIN", "x-frame-options", "SAMEORIGIN"),
            ("/404/text_html/DENY", "x-frame-options", "DENY"),
            ("/200/text_html/DENY", "cache-control", "max-age=60"),
            ("/404/text_html/DENY", "cache-control", "max-age=60"),
            ("/200/text_html/DENY", "content-type", "text/html; charset=utf-8"),
            ("/404/application_javascript/DENY", "content-type", "application/javascript; charset=utf-8"),
            ("/200/text_plain;Charset=latin1/DENY", "content-type", "text/plain;Charset=latin1"),
            ("/200/application_json/DENY", "content-type", "application/json"),
        ] {
            assert_eq!(values(&format!("{start}{target}"), name), expected, "{start}{target}");
        }
    }
    // A time is only for what is there: what the application says about its error counts.
    assert_eq!(values("/new/200/text_html/DENY", "cache-control"), "max-age=60 and max-age=3600");
    assert_eq!(values("/new/404/text_html/DENY", "cache-control"), "max-age=60");
    assert_eq!(values("/own", "content-type"), "text/css");
}

#[test]
fn only_those_who_may_get_in() {
    let lines = "trust 127.0.0.0/8 from X-Forwarded-For\nrespond 200 \"{client}\"\n/in/* { allow 10.0.0.0/8 }\n/out/* { deny 10.1.0.0/16 }
        /get/* { except GET { deny all } }\n/some/* { except GET { allow 10.0.0.0/8 } }\nlog who.log \"{client} {method} {path} {status}\" if {query.log}";
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[]);
    let from = |target: &str, client: &str| ask(&server, target, &format!("X-Forwarded-For: {client}\r\n"));
    has(&from("/", "6.6.6.6, 10.2.3.4"), &["200 ", "\r\n\r\n10.2.3.4"]);
    has(&from("/in/x", "10.2.3.4"), &["200 "]);
    has(&from("/in/x", "11.2.3.4"), &["403 "]);
    has(&from("/out/x", "10.1.3.4"), &["403 "]);
    has(&from("/out/x", "10.2.3.4"), &["200 "]);
    has(&ask(&server, "/get/x", ""), &["200 "]);
    let post = server.send("POST /get/x HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert_eq!(parts(&post).0, 403);
    has(&from("/some/x", "11.2.3.4"), &["200 "]);
    for (client, status) in [("10.2.3.4", 200), ("11.2.3.4", 403)] {
        let line = format!("X-Forwarded-For: {client}\r\n");
        let raw = format!("POST /some/x HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n{line}\r\n");
        assert_eq!(parts(&server.send(&raw)).0, status, "{client}");
    }
    has(&from("/in/logged?log=1", "11.2.3.4"), &["403 "]);
    assert_eq!(server.written("who.log", "logged"), "11.2.3.4 GET /in/logged 403\n");
}

#[test]
fn nobody_may_take_forever() {
    let application = Application::start();
    // Only one time is short in each case, so a busy machine cannot make another one run out.
    let until_closed = |line: &str, raw: &str| {
        let server = site(&format!("{line}\napp http://{}", application.address));
        let start = Instant::now();
        let answer = server.send(raw);
        (parts_or_none(&answer), start.elapsed())
    };
    let (answer, time) = until_closed("timeout head 300ms", "GET / HTTP/1.1\r\nHost: exam");
    assert!(matches!(answer, None | Some(408)) && time > Duration::from_millis(250) && time < PATIENCE, "{answer:?} {time:?}");
    let (answer, time) = until_closed("timeout idle 400ms", &request("/bytes/5", ""));
    assert!(answer == Some(200) && time > Duration::from_millis(350) && time < PATIENCE, "{answer:?} {time:?}");
    let (answer, _) = until_closed("timeout body 300ms", "POST /echo HTTP/1.1\r\nHost: example.org\r\nContent-Length: 5\r\n\r\nab");
    assert_eq!(answer, Some(408));
    let server =
        site(&format!("app http://{0}\ntimeout answer 300ms\n/patient/* {{ app http://{0}/; timeout answer 1m }}", application.address));
    has(&ask(&server, "/slow/1000", ""), &["504 "]);
    has(&ask(&server, "/patient/slow/600", ""), &["200 ", "slow"]);
}

#[test]
fn what_is_too_much_is_said_before_it_is_read_or_as_soon_as_it_shows() {
    let application = Application::start();
    let server = site(&format!("timeout body 1s\ntimeout idle 1s\napp http://{}\nupload 10B", application.address));
    has(&String::from_utf8_lossy(&server.send("POST /echo HTTP/1.1\r\nHost: example.org\r\nContent-Length: 11\r\n\r\n")), &["413 "]);
    let chunks = "POST /echo HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n";
    has(&String::from_utf8_lossy(&server.send(chunks)), &["413 "]);
}

fn parts_or_none(answer: &[u8]) -> Option<u16> {
    (!answer.is_empty()).then(|| parts(answer).0)
}

#[test]
fn it_listens_wherever_it_should() {
    let config = "example.org {\nlisten [::1]:0\nlisten unix:SOCKET\nrespond 200 \"one {client}\"\n}
        *.example.net {\nlisten [::1]:0\nrespond 200 \"two {host}\"\n}\nrules off";
    let socket = format!("/tmp/jetgate-test-{}.sock", std::process::id());
    let server = Server::with(&config.replace("SOCKET", &socket), &[]);
    let mut stream = TcpStream::connect(server.address).unwrap();
    let hosts =
        [("example.org", "200 OK"), ("EXAMPLE.org.:80", "one ::1"), ("a.example.net", "two a.example.net"), ("other.example", "421 ")];
    for (host, expected) in hosts {
        stream.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).unwrap();
        let mut some = [0; 1000];
        let mut answer = String::new();
        while !answer.contains(expected) || !answer.contains("\r\n\r\n") {
            let count = stream.read(&mut some).unwrap();
            assert!(count > 0, "{host}: {answer}");
            answer.push_str(&String::from_utf8_lossy(&some[..count]));
        }
    }
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream.write_all(request("/", "Connection: close\r\n").as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    has(&answer, &["200 ", "one 127.0.0.1"]);
    drop(server);
    fs::remove_file(socket).unwrap();
}

#[test]
fn it_says_why_it_does_not_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let cases = [
        ("example.org {\n    fils /var/www\n}\n".to_owned(), vec!["jetgate.conf:2:5: ", "fils", "files", "jetgate check"]),
        (format!("example.org {{ listen 127.0.0.1:{port}; respond 200 }}"), vec!["127.0.0.1", "Another program has this port"]),
    ];
    for (number, (config, expected)) in cases.into_iter().enumerate() {
        let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("start-{}-{number}/jetgate.conf", std::process::id()));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, &config).unwrap();
        let ended = std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).arg(&file).output().unwrap();
        assert_eq!(ended.status.code(), Some(1), "{config}");
        has(&String::from_utf8_lossy(&ended.stderr), &expected);
        fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
}

#[test]
fn an_application_is_told_what_nginx_tells_it() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", head.as_bytes()));
    let at = origin.address;
    let config = format!(
        r#"events {{}}
        http {{
            upstream shop {{ server {at}; }}
            server {{
                listen 127.0.0.1:0;
                location /plain/ {{ proxy_set_header X-Parent only; proxy_pass http://{at}; location /plain/in/ {{ proxy_set_header Host $host;
                    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme;
                    proxy_pass http://{at}; }} }}
                location /group/ {{ proxy_set_header X-A "$proxy_host $proxy_port"; proxy_pass http://shop; }}
                location /own/ {{ proxy_set_header Host $proxy_host; proxy_set_header X-A https://$proxy_host; proxy_pass http://shop/a/; }}
                location /bare/ {{ proxy_set_header Host $host; proxy_pass http://{at}; }}
                location /both/ {{ proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Host $host; proxy_pass http://{at}; }}
                location /name/ {{ proxy_set_header Host $http_host; proxy_pass http://{at}; }}
                location /for/ {{ proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_pass http://{at}; }}
                location /later/ {{ set $to {at}; proxy_set_header X-A "$proxy_host"; proxy_pass http://$to; }}
            }}
        }}"#
    );
    let server = Server::with(&config, &[]);
    let told = |path: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: Example.ORG:8443\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n");
        let answer = server.send(&request);
        let answer = String::from_utf8_lossy(&answer);
        let headers = answer.split_once("\r\n\r\n").unwrap().1.lines().skip(1);
        let mut lines = Vec::new();
        for line in headers.filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(": ").unwrap();
            lines.push(format!("{}: {value}", name.to_ascii_lowercase()));
        }
        lines.sort();
        lines.join("\n")
    };
    let port = at.port();
    assert_eq!(told("/plain/"), format!("host: {at}\nx-forwarded-proto: https\nx-parent: only"));
    assert_eq!(told("/plain/in/"), "host: example.org\nx-forwarded-for: 127.0.0.1\nx-forwarded-proto: http");
    assert_eq!(told("/group/"), "host: shop\nx-a: shop 80\nx-forwarded-proto: https");
    assert_eq!(told("/own/"), "host: shop\nx-a: https://shop\nx-forwarded-proto: https");
    assert_eq!(told("/bare/"), "host: example.org\nx-forwarded-proto: https");
    assert_eq!(told("/both/"), "host: Example.ORG:8443\nx-forwarded-host: example.org\nx-forwarded-proto: https");
    assert_eq!(told("/name/"), "host: Example.ORG:8443\nx-forwarded-proto: https");
    assert_eq!(told("/for/"), format!("host: {at}\nx-forwarded-for: 127.0.0.1\nx-forwarded-proto: https"));
    assert_eq!(told("/later/"), format!("host: {at}\nx-a: 127.0.0.1:{port}\nx-forwarded-proto: https"));
}

#[test]
fn a_variable_in_the_address_makes_its_path_the_only_one() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", head.lines().next().unwrap_or_default().as_bytes()));
    let at = origin.address;
    let config = format!(
        r#"events {{}}
        http {{
            server {{
                listen 127.0.0.1:0;
                location = /health {{ set $to {at}; proxy_pass http://$to/live; }}
                location /all/ {{ proxy_pass http://$to/one?b=2; set $to {at}; if ($arg_no) {{ return 403; }} }}
                location /asked/ {{ set $to {at}; proxy_pass http://$to$request_uri; }}
                location ~ ^/like/ {{ set $to {at}; proxy_pass http://$to/; }}
                location /bare/ {{ rewrite ^/bare/(.*)$ /new/$1? break; proxy_pass http://{at}; }}
                location /kept/ {{ rewrite ^/kept/(.*)$ /new/$1?b=2 break; proxy_pass http://{at}; }}
            }}
        }}"#
    );
    let server = Server::with(&config, &[]);
    let got = |path: &str| ask(&server, path, "").split("\r\n\r\n").nth(1).unwrap_or_default().trim().to_owned();
    assert_eq!(got("/health?a=1"), "GET /live HTTP/1.1");
    assert_eq!(got("/all/of/them?a=1"), "GET /one?b=2 HTTP/1.1");
    assert!(ask(&server, "/all/?no=1", "").starts_with("HTTP/1.1 403"), "a step that stands behind the address counts too");
    assert_eq!(got("/asked/a%20b?a=1"), "GET /asked/a%20b?a=1 HTTP/1.1");
    assert_eq!(got("/like/x?a=1"), "GET / HTTP/1.1");
    assert_eq!(got("/bare/x?a=1"), "GET /new/x HTTP/1.1", "a question mark at the end leaves the query out");
    assert_eq!(got("/kept/x?a=1"), "GET /new/x?b=2&a=1 HTTP/1.1");
}

#[test]
fn a_question_mark_in_a_name_begins_no_query() {
    let origin = Origin::new(|head, _, stream| {
        let line = head.lines().next().unwrap_or_default();
        reply(stream, if line.contains("/lost") { 404 } else { 200 }, "", line.as_bytes());
    });
    let at = origin.address;
    let config = format!(
        r#"events {{}}
        http {{
            server {{
                listen 127.0.0.1:0;
                proxy_intercept_errors on;
                location /old/ {{ rewrite ^/old/(.*)$ /new/$1 break; proxy_pass http://{at}; }}
                location /item/ {{ rewrite ^/item/(?<id>.*)$ /index?a=b&id=$1 break; proxy_pass http://{at}; }}
                location /moved/ {{ rewrite ^/moved/(.*)$ /new/$1 permanent; }}
                location /far/ {{ rewrite ^/far/(?<rest>.*)$ https://other.test/$rest?id=$1 redirect; }}
                location /files/ {{ root /nowhere; try_files $uri /tried$uri; }}
                location /php/ {{ root /nowhere; try_files $uri /tried?q=$uri&$args; }}
                location /tried {{ proxy_pass http://{at}; }}
                location /lost/ {{ error_page 404 /page; proxy_pass http://{at}; }}
                location /asking/ {{ error_page 404 /page?of=$arg_a; proxy_pass http://{at}/lost; }}
                location /page {{ proxy_pass http://{at}; }}
            }}
        }}"#
    );
    let server = Server::with(&config, &[]);
    let got = |path: &str| {
        let answer = ask(&server, path, "");
        let to = answer.lines().find_map(|line| line.strip_prefix("location: ").map(str::to_owned));
        to.unwrap_or_else(|| answer.split("\r\n\r\n").nth(1).unwrap().trim().replace("GET ", "").replace(" HTTP/1.1", ""))
    };
    for (path, wanted) in [
        ("/old/a%3Fb?c=1", "/new/a%3Fb?c=1"),
        ("/old/a%3f", "/new/a%3F"),
        ("/old/a%23b%25%20c", "/new/a%23b%25%20c"),
        // In a query, a name cannot begin another field.
        ("/item/a%26b=c+d?e=1", "/index?a=b&id=a%26b=c%2Bd&e=1"),
        ("/moved/a%3Fb%23%20c?d=1", "/new/a%3Fb%23%20c?d=1"),
        ("/moved/a%0D%0Ab", "/new/a%0D%0Ab"),
        ("/far/a%20%26b", "https://other.test/a%20&b?id=a%20%26b"),
        ("/files/a%3Fb?c=1", "/tried/files/a%3Fb"),
        ("/php/a?c=1", "/tried?q=/php/a&c=1"),
        // A page for an error gets what the configuration gives to it, and nothing else.
        ("/lost/x?c=1", "/page"),
        ("/asking/x?a=7", "/page?of=7"),
    ] {
        assert_eq!(got(path), wanted, "{path}");
    }
}

#[test]
fn what_nginx_never_sends_stays_here() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", format!("app {}", target(head)).as_bytes()));
    // Nobody listens for scripts, so 502 says that one would have been asked.
    let config = r#"events {}
        http {
            server { listen 127.0.0.1:0; server_name gone.test; root FOLDER; index index.php; return 410 "gone"; }
            server { listen 127.0.0.1:0; server_name app.test; root FOLDER; location / { proxy_pass http://ADDRESS; } }
            server { listen 127.0.0.1:0; server_name beside.test; location / { root FOLDER; index index.html; proxy_pass http://ADDRESS; } }
            server { listen 127.0.0.1:0; server_name alias.test; location /a/ { alias FOLDER/; proxy_pass http://ADDRESS; } }
            server { listen 127.0.0.1:0; server_name php.test; location / { root FOLDER; index index.html; fastcgi_pass 127.0.0.1:1; } }
            server { listen 127.0.0.1:0; server_name named.test; root FOLDER;
                location / { try_files $uri @php; } location @php { fastcgi_pass 127.0.0.1:1; } }
            server { listen 127.0.0.1:0; server_name tilde.test; root FOLDER; index index.html; location ~* ~$ { return 404; } }
            server { listen 127.0.0.1:0; server_name look.test;
                location / { root FOLDER; try_files $uri /other; proxy_pass http://ADDRESS; } location = /other { return 200 "other"; } }
            server { listen 127.0.0.1:0; server_name wp.test; root FOLDER; index index.html;
                location / { try_files $uri $uri/ /index.php?$args; } location ~ \.php$ { fastcgi_pass 127.0.0.1:1; } }
        }"#;
    let files = [("www/index.html", "home"), ("www/index.php", "<?php secret();"), ("www/a~", "old"), ("www/empty/x.txt", "x")];
    let folder = std::env::temp_dir().join(format!("jetgate-beside-{}", std::process::id()));
    for (name, text) in files {
        fs::create_dir_all(folder.join(name).parent().unwrap()).unwrap();
        fs::write(folder.join(name), text).unwrap();
    }
    let config = config.replace("ADDRESS", &origin.address.to_string()).replace("FOLDER", folder.join("www").to_str().unwrap());
    let server = Server::with(&config, &[]);
    // The answers of nginx.
    for (host, path, status, text) in [
        ("gone.test", "/", 410, "gone"),
        ("gone.test", "/index.php", 410, "gone"),
        ("app.test", "/index.php", 200, "app /index.php"),
        ("beside.test", "/", 200, "app /"),
        ("beside.test", "/index.php", 200, "app /index.php"),
        ("alias.test", "/a/index.php", 200, "app /a/index.php"),
        ("php.test", "/index.html", 502, "502 Bad Gateway\n"),
        ("php.test", "/index.php", 502, "502 Bad Gateway\n"),
        ("named.test", "/index.html", 200, "home"),
        ("named.test", "/", 502, "502 Bad Gateway\n"),
        ("tilde.test", "/", 200, "home"),
        ("tilde.test", "/a~", 404, "404 Not Found\n"),
        ("look.test", "/", 200, "other"),
        ("look.test", "/empty", 200, "other"),
        ("look.test", "/index.html", 200, "app /index.html"),
        ("wp.test", "/", 200, "home"),
        ("wp.test", "/empty/", 403, "403 Forbidden\n"),
        ("wp.test", "/empty/x.txt", 200, "x"),
        ("wp.test", "/none", 502, "502 Bad Gateway\n"),
    ] {
        let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
        let (is, body) = parts(&answer);
        // The number of a refusal may follow.
        let body = String::from_utf8_lossy(&body);
        let body = body.split_inclusive('\n').filter(|line| !line.starts_with("Reference number: ")).collect::<String>();
        assert_eq!((is, &*body), (status, text), "{host}{path}");
    }
    let _ = fs::remove_dir_all(folder);
}

#[test]
fn an_access_log_can_hold_a_json_array() {
    let config = r#"events {}
        http {
            log_format row escape=json '["$http_x_title",$status]';
            access_log row.log row;
            server { listen 127.0.0.1:0; server_name one.test;
                location / { return 200 "ok"; } }
        }"#;
    let server = Server::with(config, &[]);
    let answer = server.send("GET / HTTP/1.1\r\nHost: one.test\r\nX-Title: The \"Plan\"\r\nConnection: close\r\n\r\n");
    assert!(answer.starts_with(b"HTTP/1.1 200"));
    assert_eq!(server.written("row.log", "\n").trim_end(), r#"["The \"Plan\"",200]"#);
}

#[test]
fn the_time_of_a_log_entry_is_the_same_in_each_field() {
    let config = r#"events {}
        http {
            log_format stamps '$msec $time_iso8601 $uri $msec';
            access_log timing.log stamps;
            server { listen 127.0.0.1:0; server_name one.test;
                location / { return 200 ok; } }
        }"#;
    let server = Server::with(config, &[]);
    let answer = server.send("GET /item HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n\r\n");
    assert!(answer.starts_with(b"HTTP/1.1 200"));
    let line = server.written("timing.log", "/item ");
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    assert_eq!(fields.len(), 4);
    assert!(fields[0].parse::<f64>().is_ok(), "{line}");
    assert_eq!(fields[0], fields[3]);
}

#[test]
fn logs_keep_empty_values_distinct_from_missing_ones() {
    let config = r#"events {}
        http {
            map $arg_mode $label { default ""; full ok; }
            underscores_in_headers on;
            log_format mine 'seen $uri <$label> <$local> <$arg_q> <$http_x_absent> <$http_x_label>';
            access_log empty.log mine;
            server { listen 127.0.0.1:0; server_name one.test;
                location / { return 200 "ok"; }
                location = /set { set $local ""; return 200 "ok"; } }
        }"#;
    let server = Server::with(config, &[]);
    for (path, field) in [("/?mode=full", ""), ("/set?q=", "X_Label:\r\n"), ("/title", "X_Label: Book\r\n")] {
        let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: one.test\r\n{field}Connection: close\r\n\r\n"));
        assert!(answer.starts_with(b"HTTP/1.1 200"));
    }
    server.written("empty.log", "seen / ");
    server.written("empty.log", "seen /set ");
    let lines = server.written("empty.log", "seen /title ");
    assert!(lines.lines().any(|line| line == "seen / <ok> <-> <-> <-> <->"), "{lines}");
    assert!(lines.lines().any(|line| line == "seen /set <> <> <> <-> <>"), "{lines}");
    assert!(lines.lines().any(|line| line == "seen /title <> <-> <-> <-> <Book>"), "{lines}");
}

#[test]
fn a_set_in_one_place_leaves_the_map_to_all_others() {
    let origin = Origin::new(|head, _, stream| {
        let more = if target(head) == "/own" { "X-Policy: a\r\n" } else { "" };
        reply(stream, 200, more, b"app");
    });
    let config = r#"events {}
        http {
            map $upstream_http_x_policy $policy { "" usual; default "from the app"; }
            map $policy $twice { usual "again usual"; default "other"; }
            geo $near { default far; 127.0.0.0/8 near; }
            map $arg_b $kind { default plain; 1 one; }
            map $arg_c $kind_set { default first; 1 second; }
            log_format mine 'seen $host$uri <$policy>';
            access_log LOG mine;
            server { listen 127.0.0.1:0; server_name one.test; add_header X-Is "<$policy>" always; add_header X-Twice $twice always;
                add_header X-Near "<$near>" always;
                location / { proxy_pass http://ADDRESS; }
                location = /special { set $policy special; return 200 "ok"; }
                location = /nothing { set $policy ""; set $near ""; return 200 "ok"; }
                location = /more { set $policy a; set $policy "$policy b"; return 200 "ok"; }
                location ~ ^/name/(?<policy>.*)$ { return 200 "ok"; }
                location /asks { auth_request /ask; auth_request_set $policy $upstream_http_x_policy; proxy_pass http://ADDRESS; }
                location = /ask { proxy_pass http://ADDRESS/own; }
                location = /if { if ($arg_a) { set $policy asked; } return 200 "ok"; } }
            server { listen 127.0.0.1:0; server_name two.test; add_header X-Is "<$policy>" always; location / { return 200 "ok"; } }
            server { listen 127.0.0.1:0; server_name three.test; set $policy all; add_header X-Is "<$policy>" always;
                location / { return 200 "ok"; } }
            server { listen 127.0.0.1:0; server_name four.test; set $kind_here mine; add_header X-Is "<$kind $kind_set $kind_here>" always;
                location / { return 200 "ok"; }
                location = /kind { set $kind changed; return 200 "ok"; }
                location = /both { set $kind changed; set $kind_set too; return 200 "ok"; } }
        }"#;
    let log = std::env::temp_dir().join(format!("jetgate-map-and-set-{}.log", std::process::id()));
    let _ = fs::remove_file(&log);
    let config = config.replace("ADDRESS", &origin.address.to_string()).replace("LOG", log.to_str().unwrap());
    let server = Server::with(&config, &[]);
    for (host, path, is, twice) in [
        ("one.test", "/", "<usual>", "again usual"),
        ("one.test", "/own", "<from the app>", "other"),
        ("one.test", "/special", "<special>", "other"),
        ("one.test", "/nothing", "<>", "other"),
        ("one.test", "/more", "<a b>", "other"),
        ("one.test", "/name/of-it", "<of-it>", "other"),
        ("one.test", "/name/", "<>", "other"),
        ("one.test", "/asks", "<a>", "other"),
        ("one.test", "/if", "<usual>", "again usual"),
        ("one.test", "/if?a=1", "<asked>", "other"),
        ("two.test", "/special", "<usual>", ""),
        ("three.test", "/", "<all>", ""),
        ("four.test", "/", "<plain first mine>", ""),
        ("four.test", "/?b=1&c=1", "<one second mine>", ""),
        ("four.test", "/kind", "<changed first mine>", ""),
        ("four.test", "/both", "<changed too mine>", ""),
    ] {
        let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
        let answer = String::from_utf8_lossy(&answer);
        let field = |name: &str| answer.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default().trim().to_owned();
        assert_eq!((&*field("X-Is:"), &*field("X-Twice:")), (is, twice), "{host}{path}\n{answer}");
        if host == "one.test" {
            assert_eq!(field("X-Near:"), if path == "/nothing" { "<>" } else { "<near>" }, "{path}");
        }
    }
    // The log knows as well what a location changed.
    let wanted = ["one.test/ <usual>", "one.test/special <special>", "one.test/name/of-it <of-it>", "two.test/special <usual>"];
    let has_all = || fs::read_to_string(&log).is_ok_and(|text| wanted.iter().all(|line| text.contains(&format!("seen {line}\n"))));
    let start = std::time::Instant::now();
    while !has_all() && start.elapsed() < PATIENCE {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(has_all(), "{}", fs::read_to_string(&log).unwrap_or_default());
    let _ = fs::remove_file(log);
}

#[test]
fn nested_matches_precede_outer_patterns_but_an_ordinary_prefix_does_not() {
    let server = Server::with(
        r#"events {}
        http { server { listen 127.0.0.1:0;
            location /docs/ {
                location = /docs/one { return 200 exact; }
                location ~ /(two)$ { return 200 "inner-$1"; }
                location ^~ /docs/files/ { return 200 files; }
            }
            location ^~ /books/ { location ~ two$ { return 200 book; } return 200 books; }
            location ~ ^/(docs|books)/ { return 200 "outer-$1"; }
        } }"#,
        &[],
    );
    for (path, expected) in [
        ("/docs/one", "exact"),
        ("/docs/two", "inner-two"),
        ("/docs/other", "outer-docs"),
        ("/docs/files/one", "outer-docs"),
        ("/books/one", "books"),
        ("/books/two", "book"),
    ] {
        let answer = ask(&server, path, "");
        assert_eq!(answer.split_once("\r\n\r\n").unwrap().1, expected, "{path}");
    }
}

#[test]
fn inherited_response_headers_can_be_merged_or_switched_off() {
    let server = Server::with(
        r#"events {}
        http { add_header X-From global;
            server { listen 127.0.0.1:0;
                add_header_inherit merge;
                add_header X-From site;
                location /docs/ {
                    add_header X-From docs;
                    location /docs/own { add_header_inherit on; add_header X-From own; return 200 ok; }
                    location /docs/all { return 200 ok; }
                }
                location /off/ {
                    add_header_inherit off;
                    add_header X-From local;
                    location /off/sub { return 200 ok; }
                    location /off/on { add_header_inherit on; return 200 ok; }
                }
                location /none { add_header_inherit off; return 200 ok; }
            }
        }"#,
        &[],
    );
    for (path, expected) in [("/docs/all", "docs site global"), ("/docs/own", "own"), ("/off/sub", ""), ("/off/on", "local"), ("/none", "")]
    {
        let answer = ask(&server, path, "");
        let values = answer.lines().filter_map(|line| line.strip_prefix("X-From: ")).collect::<Vec<_>>();
        assert_eq!(values.join(" "), expected, "{path}: {answer}");
    }
}

#[test]
fn paths_and_folders_lead_where_nginx_leads() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", format!("app {}", target(head)).as_bytes()));
    let config = r#"events {}
        http {
            server {
                listen 127.0.0.1:0; server_name example.org;
                location / { return 200 "all"; }
                location /shop/ { proxy_pass http://ADDRESS; }
                location ~ ^/shop$ { return 403; }
                location /own/ { proxy_pass http://ADDRESS; }
                location = /own { return 200 "own"; }
                location ~ ^(\/welcome\/.*)$ { alias FOLDER$1; index page.html; }
            }
        }"#;
    let folder = std::env::temp_dir().join(format!("jetgate-paths-{}", std::process::id()));
    for (name, text) in [("welcome/page.html", "welcome"), ("welcome/more/page.html", "more"), ("welcome/none/x.txt", "x")] {
        fs::create_dir_all(folder.join(name).parent().unwrap()).unwrap();
        fs::write(folder.join(name), text).unwrap();
    }
    let config = config.replace("ADDRESS", &origin.address.to_string()).replace("FOLDER", folder.to_str().unwrap());
    let server = Server::with(&config, &[]);
    for (path, status, says) in [
        ("/shop?a=1", 301, "/shop/?a=1\r\n"),
        ("/shop/?a=1", 200, "\r\n\r\napp /shop/?a=1"),
        ("/own", 200, "\r\n\r\nown"),
        ("/welcome/", 200, "\r\n\r\nwelcome"),
        ("/welcome/", 200, "text/html"),
        ("/welcome/more", 301, "/welcome/more/\r\n"),
        ("/welcome/more/", 200, "\r\n\r\nmore"),
        ("/welcome/none/", 403, "403 Forbidden"),
    ] {
        let answer = ask(&server, path, "");
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")) && answer.contains(says), "{path}: {answer}");
    }
    let _ = fs::remove_dir_all(folder);
}

/// The configuration looks at a path that is decoded. In an address, all its signs have to mean what they meant before.
#[test]
fn a_path_in_an_address_keeps_its_meaning() {
    let origin = Origin::new(|head, _, stream| reply(stream, 200, "", target(head).as_bytes()));
    let application = origin.address.to_string();
    let nginx = r#"events {}
        http {
            map $uri $new { ~^/table/(.*)$ /now/$1; ~^/named/(?<tail>.*)$ /now/$tail; default none; }
            server {
                listen 127.0.0.1:0; server_name example.org;
                location /whole/ { return 302 https://new.example.com$uri; }
                location /asked/ { return 302 https://new.example.com$request_uri; }
                location ~ ^/part/(.*)$ { return 301 https://new.example.com/$1?from=$1; }
                location ~ ^/name/(?<rest>.*)$ { set $to $rest; return 301 /now/$to; }
                location /table/ { return 301 $new; }
                location /named/ { return 301 $new; }
                location /raw/ { if ($request_uri ~ ^/raw/(.*)$) { return 301 /now/$1; } }
                location /text/ { return 200 $uri; }
                location ~ ^/app/(.*)$ { proxy_pass http://ADDRESS/to/$1; }
            }
        }"#;
    let own = "/whole/* { redirect 302 https://new.example.com{path} }\n/set/* { set {to} {path}\nredirect 302 https://new.example.com{to}?a={to} }\n\
               /app/* { app http://ADDRESS/to{path} }\n/gone/* { errors 404 https://new.example.com/search?for={path}\nrespond 404 }";
    let nginx = Server::with(&nginx.replace("ADDRESS", &application), &[]);
    let own = site(&own.replace("ADDRESS", &application));
    let odd = "a%20b/%C3%A9%25/c%3Fd%23e";
    for (server, path, leads) in [
        (&nginx, format!("/whole/{odd}?x=1"), format!("https://new.example.com/whole/{odd}")),
        (&nginx, format!("/asked/{odd}?x=1"), format!("https://new.example.com/asked/{odd}?x=1")),
        (&nginx, "/part/a&b+c%3F".to_owned(), "https://new.example.com/a&b+c%3F?from=a%26b%2Bc%3F".to_owned()),
        (&nginx, "/name/a%0D%0ASet-Cookie:%20a=b%25".to_owned(), "/now/a%0D%0ASet-Cookie:%20a=b%25".to_owned()),
        (&nginx, format!("/table/{odd}"), format!("/now/{odd}")),
        (&nginx, format!("/named/{odd}"), format!("/now/{odd}")),
        // What was sent is as it should be already.
        (&nginx, format!("/raw/{odd}"), format!("/now/{odd}")),
        (&own, format!("/whole/{odd}?x=1"), format!("https://new.example.com/whole/{odd}")),
        (&own, format!("/set/{odd}&f"), format!("https://new.example.com/set/{odd}&f?a=/set/{odd}%26f")),
        (&own, "/gone/a&b%20c".to_owned(), "https://new.example.com/search?for=/gone/a%26b%20c".to_owned()),
    ] {
        let answer = ask(server, &path, "");
        assert!(answer.starts_with("HTTP/1.1 30"), "{path}: {answer}");
        let lead = answer.lines().find_map(|line| line.strip_prefix("location: "));
        assert_eq!(lead.map(|lead| lead.strip_prefix("http://example.org").unwrap_or(lead)), Some(&*leads), "{path}: {answer}");
    }
    has(&ask(&nginx, "/text/a%20b%25", ""), &["\r\n\r\n/text/a b%"]);
    has(&ask(&nginx, &format!("/app/{odd}"), ""), &[&format!("\r\n\r\n/to/{odd}")]);
    has(&ask(&own, &format!("/app/{odd}"), ""), &[&format!("\r\n\r\n/to/app/{odd}")]);
}

#[test]
fn the_name_of_a_site_is_only_its_name() {
    let server = Server::with("http://Example.org {\nlisten 127.0.0.1:0\nrules off\nrespond 200 \"{site}\"\n}\n", &[]);
    let answer = ask(&server, "/", "");
    assert!(answer.ends_with("\r\n\r\nexample.org"), "{answer}");
}

#[test]
fn an_application_that_is_made_of_itself_does_no_harm() {
    let site = "listen 127.0.0.1:0\nrules off\nheader X-App \"<{app}>\"\napp {there}";
    let server = Server::with(&format!("map {{there}} from {{app}} {{ else {{app}}{{app}} }}\nexample.org {{\n{site}\n}}\n"), &[]);
    let answer = ask(&server, "/", "");
    assert!(answer.starts_with("HTTP/1.1 50"), "{answer}");
}

/// A block with a condition has everything that stands around it, also behind it, and who answers there.
#[test]
fn a_condition_takes_nothing_away() {
    let application = Application::start();
    let to = application.address;
    let files = [("www/index.html", "home")];
    let nginx = format!(
        "events {{}}\nhttp {{ server {{\nlisten 127.0.0.1:0;\nroot www;\n\
         location / {{ if ($arg_a) {{ add_header X-If 1; }} }}\n\
         location /before {{ if ($arg_a) {{ add_header X-If 1; }} proxy_pass http://{to}/first; proxy_set_header X-App 1; }}\n\
         location /behind {{ proxy_pass http://{to}/second; if ($arg_a) {{ add_header X-If 1; }} add_header X-Out 1; }}\n\
         location /time {{ if ($arg_a) {{ set $x 1; expires 1h; }} proxy_pass http://{to}; }}\n}} }}"
    );
    let server = Server::with(&nginx, &files);
    let head = |target: &str| ask(&server, target, "").to_ascii_lowercase();
    has(&head("/index.html?a=1"), &["http/1.1 200 ", "\r\nx-if: 1\r\n", "\r\n\r\nhome"]);
    has(&head("/before?a=1"), &["http/1.1 200 ", "\r\nx-if: 1\r\n"]);
    assert!(application.seen.lock().unwrap().iter().any(|head| head.starts_with("GET /first?a=1 ") && head.contains("\r\nX-App: 1\r\n")));
    // As in nginx, one line for a header takes the place of all those around it.
    let behind = head("/behind?a=1");
    has(&behind, &["http/1.1 200 ", "\r\nx-if: 1\r\n"]);
    assert!(application.saw("GET /second?a=1 ") && !behind.contains("x-out"));
    assert!(head("/behind").contains("\r\nx-out: 1\r\n"));
    has(&head("/time?a=1"), &["http/1.1 200 ", "\r\ncache-control: max-age=3600\r\n"]);

    let lines = format!(
        "if {{query.a}} {{ header X-If 1 }}\napp {to}\nheader X-Late 1\n\
         /to/* {{\nif {{query.a}} {{ header X-In 1 }}\napp {to}/third\nheader X-Block 1\n}}"
    );
    let server = Server::answering(&lines, None);
    let head = |target: &str| ask(&server, target, "").to_ascii_lowercase();
    has(&head("/any?a=1"), &["http/1.1 200 ", "\r\nx-if: 1\r\n", "\r\nx-late: 1\r\n"]);
    has(&head("/to/x?a=1"), &["http/1.1 200 ", "\r\nx-in: 1\r\n", "\r\nx-block: 1\r\n", "\r\nx-late: 1\r\n"]);
    assert!(application.saw("GET /third"));
}

#[test]
fn what_a_pattern_has_found_can_be_filled_in() {
    let server = Server::with(
        r#"events {}
        http {
            map $uri $new { ~^/old/(.*)/(.*)$ /new/$2/$1; ~^/(?<first>[a-z]+)/named$ yes; default none; }
            server {
                listen 127.0.0.1:0;
                server_name ~^(www\.)?(?<brand>.+)\.test$;
                add_header X-Brand "$brand $2" always;
                add_header X-New "$new $first";
                location / { return 200 "$1|$brand"; }
                location ~ ^/a/(.*)\.(png|jpg)$ { return 200 "$2 of $1"; }
                location ~ ^/b/(?<kind>[^/]+)/ {
                    location ~ /(\d+)$ { return 200 "$kind $1 $2"; }
                    if ($arg_a) { return 201 "$kind <$1>"; }
                    return 200 "$kind";
                }
                location ~ ^/c/(.*)$ { set $x $1; rewrite ^/c/(.)(.*)$ /d/$2$1 last; }
                location ~ ^/d/(.*)$ { return 200 "$x to $1"; }
                location ~ ^/old/([a-z]+) { return 200 "$new $1"; }
                location ~ ^/e/(a)?(.*)$ { return 200 "<$1><$2><$3>"; }
            }
        }"#,
        &[],
    );
    let say = |host: &str, target: &str| {
        let answer = server.send(&format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
        let head = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        let line = |name: &str| head.split(name).nth(1).unwrap_or("").split("\r\n").next().unwrap().to_owned();
        (String::from_utf8(parts(&answer).1).unwrap(), line("x-brand: "), line("x-new: "))
    };
    let body = |target: &str| say("www.shop.test", target).0;
    // The name of the site has parts too, and they count until a block finds others.
    assert_eq!(body("/x"), "www.|shop");
    assert_eq!(say("shop.test", "/x"), ("|shop".to_owned(), "shop shop".to_owned(), "none ".to_owned()));
    assert_eq!(say("www.shop.test", "/a/b/c.png"), ("png of b/c".to_owned(), "shop png".to_owned(), "none ".to_owned()));
    assert_eq!(body("/b/sofa/12"), "sofa 12 ");
    assert_eq!(body("/b/sofa/"), "sofa");
    assert_eq!(body("/b/sofa/?a=1"), "sofa <sofa>");
    assert_eq!(body("/c/xyz"), "xyz to yzx");
    // A table has its own, and those of the block count again behind it.
    assert_eq!(body("/old/one/two"), "/new/two/one one");
    assert_eq!(say("www.shop.test", "/shoes/named").2, "yes shoes");
    assert_eq!([body("/e/ab"), body("/e/b")], ["<a><b><>", "<><b><>"]);
}

#[test]
fn a_block_knows_the_parts_of_its_own_pattern() {
    let application = Application::start();
    let lines = format!(
        "map {{size}} from {{path}} {{\n    ~ /(?<width>[0-9]+)x(?<height>[0-9]+)/ \"{{width}} by {{height}}\"\n    ~ /(.)$ \"one {{1}}\"\n    else none\n}}
example.org {{
    listen 127.0.0.1:0
    rules off
    header X-Size \"{{size}} {{1}}\"
    ~ ^/user/([a-z]+)/(?<page>.*)$ {{ respond 200 \"{{1}} {{page}} {{2}} {{size}}\" }}
    ~ ^/image/(.+)-(.+)$ {{ app http://{}/head/{{2}}/{{1}} }}
    ~ ^/file/(.+)$ {{ file {{1}}.txt }}
    ~ ^/go/(.+)$ {{ redirect /to/{{1}}?{{query}} }}
    respond 200 \"<{{1}}>\"
}}\n",
        application.address
    );
    let server = Server::with(&lines, &[("a/b.txt", "a file")]);
    let answer = ask(&server, "/user/ann/a%20b?c=d", "");
    has(&answer, &["X-Size: none ann\r\n", "\r\n\r\nann a b a b none"]);
    has(&ask(&server, "/user/ann/20x30/a", ""), &["X-Size: 20 by 30 ann\r\n", "\r\n\r\nann 20x30/a 20x30/a 20 by 30"]);
    has(&ask(&server, "/image/one%20-two", ""), &["GET /head/two/one%20 HTTP/1.1\r\n"]);
    has(&ask(&server, "/file/a/b", ""), &["200 ", "\r\n\r\na file"]);
    has(&ask(&server, "/go/there?a=b", ""), &["301 ", "location: /to/there?a=b\r\n"]);
    // Nothing was looked for here, so there is nothing to fill in, and the one of the table stays there.
    has(&ask(&server, "/x", ""), &["X-Size: one x \r\n", "\r\n\r\n<>"]);
}

/// The answers of a real Apache 2.4 to the same sections. Here a file refuses POST and PUT with 405, so `in` stands for both.
#[test]
fn rules_of_apache_for_some_methods_answer_the_same() {
    let folder = format!("{}/apache-methods", env!("CARGO_TARGET_TMPDIR"));
    let _ = fs::remove_dir_all(&folder);
    let login = format!("AuthType Basic\nAuthName a\nAuthUserFile {folder}/users\n");
    let except = |rule: &str| format!("<LimitExcept GET>\n{rule}\n</LimitExcept>");
    let (denied, granted, user) = ("Require all denied", "Require all granted", "Require valid-user");
    let old = "Order deny,allow\nDeny from 192.0.2.7";
    let mut rules = String::new();
    // GET, HEAD, POST and PUT without a login, then GET and POST with one.
    let cases = [
        ("a", format!("{granted}\n<LimitExcept GET POST>\n{denied}\n</LimitExcept>"), "in in in in in in"),
        ("b", format!("<Limit POST>\n{denied}\n</Limit>"), "in in 403 in in 403"),
        ("d", format!("{login}{}", except(user)), "in in 401 401 in in"),
        ("g", format!("{}\n<Limit GET>\n{granted}\n</Limit>", except(denied)), "in in 403 403 in 403"),
        ("h", format!("{granted}\nAllowMethods GET POST"), "in in in 405 in in"),
        ("h2", format!("{granted}\nAllowMethods POST"), "405 405 in 405 405 in"),
        ("i", format!("{login}{user}\n<Limit GET>\n{granted}\n</Limit>"), "in in 401 401 in in"),
        // What a folder says stays so in the folders inside, also where these have rules of their own.
        ("d/in", old.to_owned(), "in in 401 401 in in"),
        ("d/shut", denied.to_owned(), "403 403 403 403 403 403"),
        ("g/in", old.to_owned(), "in in 403 403 in 403"),
        ("g/list", "Options +Indexes".to_owned(), "in in 403 403 in 403"),
        ("g/names", format!("<Files a.txt>\n{old}\n</Files>"), "in in 403 403 in 403"),
        ("s/list", "Options +Indexes".to_owned(), "403 403 403 403 403 403"),
        ("h2/in", old.to_owned(), "405 405 in 405 405 in"),
        ("n", format!("{login}{user}\n{}", except("Order deny,allow\nDeny from all")), "401 401 403 403 in 403"),
        ("m", format!("{login}{user}"), "401 401 401 401 in in"),
        ("m/in", except(user), "in in 401 401 in in"),
        ("s", format!("{granted}\nSSLRequireSSL"), "403 403 403 403 403 403"),
        ("s/in", old.to_owned(), "403 403 403 403 403 403"),
    ];
    for (name, lines, _) in &cases {
        fs::create_dir_all(format!("{folder}/www/{name}")).unwrap();
        fs::write(format!("{folder}/www/{name}/a.txt"), "inside").unwrap();
        rules += &format!("<Directory {folder}/www/{name}>\n{lines}\n</Directory>\n");
    }
    fs::write(format!("{folder}/users"), "anna:$apr1$jetgate1$piw/zx7Fdix8Jjwl2D217/\n").unwrap();
    let main = format!("Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}/www\n{rules}");
    let server = Server::with(&main, &[]);
    let anna = "Authorization: Basic YW5uYTpzZWNyZXQ=\r\n";
    let mut wrong = String::new();
    for (name, _, expected) in &cases {
        let is_allowed = name.starts_with('h');
        let asked = [("GET", ""), ("HEAD", ""), ("POST", ""), ("PUT", ""), ("GET", anna), ("POST", anna)];
        let answers = asked.map(|(method, login)| {
            let head = format!("{method} /{name}/a.txt HTTP/1.1\r\nHost: example.org\r\n{login}");
            let answer =
                String::from_utf8_lossy(&server.send(&format!("{head}Content-Length: 0\r\nConnection: close\r\n\r\n"))).into_owned();
            let status = answer.split(' ').nth(1).unwrap_or_default().to_owned();
            let is_in = status == "200" || status == "405" && !(is_allowed && method != "POST");
            if is_in { "in".to_owned() } else { status }
        });
        if answers.join(" ") != *expected {
            wrong += &format!("{name}: {} instead of {expected}\n", answers.join(" "));
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn a_file_htaccess_closes_its_folder_and_is_never_sent() {
    let folder = format!("{}/apache-htaccess", env!("CARGO_TARGET_TMPDIR"));
    let _ = fs::remove_dir_all(&folder);
    for (name, text) in [
        ("www/a.txt", "open"),
        ("www/club/deep/a.txt", "inside"),
        ("www/club/.htaccess", "Require ip 192.0.2.7\n"),
        ("www/club/open/a.txt", "open"),
        ("www/club/open/.htaccess", "Require all granted\n"),
        ("www/staff/a.txt", "inside"),
        ("www/staff/.htaccess", &format!("AuthType Basic\nAuthName Staff\nAuthUserFile {folder}/users\nRequire valid-user\n")),
        ("users", "anna:$apr1$jetgate1$piw/zx7Fdix8Jjwl2D217/\n"),
        ("www/x/.git/config", "inside"),
        ("www/x/private/a.txt", "inside"),
        ("www/x/private/open/a.txt", "open"),
    ] {
        let path = format!("{folder}/{name}");
        fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let rule = format!(
        "<Directory {folder}/www>\nAllowOverride AuthConfig\nRequire all granted\n</Directory>\n\
         <DirectoryMatch \"/\\.git\">\nRequire all denied\n</DirectoryMatch>\n\
         <Directory ~ \"^{folder}/www/.*/private/\">\nRequire all denied\n</Directory>\n\
         <DirectoryMatch \"/private/open/\">\nRequire all granted\n</DirectoryMatch>"
    );
    let server = Server::with(&format!("Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}/www\n{rule}\n"), &[]);
    for (target, status) in [
        ("/a.txt", "200 "),
        ("/club/deep/a.txt", "403 "),
        ("/club/open/a.txt", "200 "),
        ("/club/.htaccess", "403 "),
        ("/club/open/.htaccess", "403 "),
        ("/.htaccess", "403 "),
        ("/staff/a.txt", "401 "),
        ("/staff/.htaccess", "403 "),
        ("/x/.git/config", "403 "),
        ("/x/private/a.txt", "403 "),
        ("/x/private/open/a.txt", "200 "),
    ] {
        has(&ask(&server, target, ""), &[status]);
    }
    // anna:secret and anna:wrong
    for (login, status) in [("YW5uYTpzZWNyZXQ=", "200 "), ("YW5uYTp3cm9uZw==", "401 ")] {
        has(&ask(&server, "/staff/a.txt", &format!("Authorization: Basic {login}\r\n")), &[status]);
    }
}

#[test]
fn rules_of_apache_lead_to_the_same_files() {
    let folder = format!("{}/apache-rewrite", env!("CARGO_TARGET_TMPDIR"));
    let _ = fs::remove_dir_all(&folder);
    for (name, text) in [
        (
            "www/.htaccess",
            "RewriteEngine On\nRewriteCond %{QUERY_STRING} ^go=([a-z]+)$\nRewriteRule ^jump$ /landing/%1? [R=302,L]\n\
             RewriteCond %{QUERY_STRING} ^to=([a-z]+)$\nRewriteRule ^both/(.*)$ /$1/%1? [R=301,L]\n\
             RewriteRule ^secret/ - [F]\nRewriteRule ^other/(.*)$ secret/$1 [L]\nRewriteRule ^gone$ - [G]\n\
             RewriteRule ^x-(.*)$ $1\nRewriteRule \\.old$ - [R=404]\nRewriteRule ^(.*)$ public/$1 [L]\n",
        ),
        (
            "www/public/.htaccess",
            "RewriteEngine On\nRewriteCond %{HTTP:Authorization} .\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n\
             RewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_URI} (.+)/$\nRewriteRule ^ %1 [L,R=301]\n\
             RewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.html [L]\n",
        ),
        ("www/secret/a.txt", "inside"),
        ("www/public/a.txt", "a file"),
        ("www/public/index.html", "the front"),
        ("away/.htaccess", "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^(.*)$ start.html [L]\n"),
        ("away/start.html", "behind"),
        ("away/a.txt", "a file away"),
    ] {
        let path = format!("{folder}/{name}");
        fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let rule = format!(
        "Alias /away/ {folder}/away/\nRedirect /moved /a.txt\n<Directory {folder}>\nAllowOverride FileInfo\nRequire all granted\n</Directory>"
    );
    let server = Server::with(&format!("Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}/www\n{rule}\n"), &[]);
    for (target, said) in [
        ("/jump?go=home", &["302 ", "/landing/home\r"][..]),
        ("/both/x?to=y", &["301 ", "/x/y\r"]),
        ("/secret/a.txt", &["403 "]),
        ("/other/a.txt", &["403 "]),
        ("/gone", &["410 "]),
        ("/page.old", &["404 "]),
        ("/x-a.txt", &["200 ", "a file"]),
        ("/a.txt", &["200 ", "a file"]),
        ("/shop/7", &["200 ", "the front"]),
        ("/moved", &["302 ", "/a.txt\r"]),
        ("/away/a.txt", &["200 ", "a file away"]),
        ("/away/none", &["200 ", "behind"]),
    ] {
        has(&ask(&server, target, ""), said);
    }
}

#[test]
fn a_configuration_of_apache_refuses_attacks_when_it_says_so() {
    let start = |lines: &str, files: &[(&str, &str)]| {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common");
        Server::with(&format!("Listen 127.0.0.1:0\nServerName example.org\nDocumentRoot {folder}\n{lines}"), files)
    };
    let attack = "/mod.rs?file=../../../../etc/passwd";
    let server = start("", &[]);
    assert_eq!(server.get(attack).0, 200);
    assert!(server.logged("noticed at example.org"));
    assert_eq!(start("SecRuleEngine On\n", &[]).get(attack).0, 403);
    let own = [("own.conf", "SecRuleEngine On\nSecRule ARGS:word \"@streq secret\" \"id:1,phase:1,deny,status:406\"\n")];
    let server = start("Include own.conf\n", &own);
    assert_eq!([attack, "/mod.rs?word=secret"].map(|target| server.get(target).0), [200, 406]);
}

#[test]
fn a_file_of_haproxy_limits_its_visitors() {
    let (shop, api) = (Application::start(), Application::start());
    let held = TcpListener::bind("127.0.0.7:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let start = |lines: &str| {
        let backends = format!("backend shop\nserver a {}\nbackend api\nserver a {}\n", shop.address, api.address);
        Server::with(&format!("defaults\nmode http\nfrontend web\nbind 127.0.0.6:{port}\n{lines}{backends}"), &[])
    };
    let server = start(
        "stick-table type ip size 100k expire 2h store http_req_rate(1h)\n\
         http-request redirect location /new if { path /early }\nhttp-request track-sc0 src\n\
         http-request deny deny_status 429 if { sc_http_req_rate(0) gt 3 }\nhttp-after-response set-header X-After 1\n\
         http-request redirect location /new if { path /old }\nuse_backend api if { path_beg /api }\ndefault_backend shop\n",
    );
    // What stands above the line that counts is not counted, and never refused.
    let early = |server: &Server| (0..5).for_each(|_| has(&ask(server, "/early", ""), &["HTTP/1.1 302 "]));
    early(&server);
    has(&ask(&server, "/", "").to_ascii_lowercase(), &["http/1.1 200 ", "\r\nx-after: 1\r\n"]);
    has(&ask(&server, "/old", "").to_ascii_lowercase(), &["http/1.1 302 ", "\r\nx-after: 1\r\n"]);
    has(&ask(&server, "/api/1", ""), &["HTTP/1.1 200 "]);
    // The frontend counts both applications and the redirect.
    for path in ["/", "/api/1", "/old"] {
        has(&ask(&server, path, ""), &["HTTP/1.1 429 "]);
    }
    early(&server);
    drop(server);
    let server = start(
        "http-after-response add-header X-After 1\nhttp-request redirect location /new if { path /old }\n\
         use_backend api if { path_beg /api }\n",
    );
    for (path, status) in [("/", "503"), ("/old", "302"), ("/api/1", "200")] {
        let answer = ask(&server, path, "").to_ascii_lowercase();
        has(&answer, &[&format!("http/1.1 {status} ")]);
        assert_eq!(answer.matches("\r\nx-after: 1\r\n").count(), 1, "{answer}");
    }
    drop(server);
    let server = start(
        "tcp-request connection reject if { src 127.0.0.0/8 }\nhttp-request redirect location /new if { path /old }\n\
         use_backend api if { path_beg /api }\ndefault_backend shop\n",
    );
    for path in ["/", "/api/1", "/old"] {
        has(&ask(&server, path, ""), &["HTTP/1.1 403 "]);
    }
}

#[test]
fn haproxy_compares_the_path_and_host_as_received() {
    let shop = Origin::new(|head, _, stream| reply(stream, 200, "", head.as_bytes()));
    let held = TcpListener::bind("127.0.0.7:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let lines = format!(
        "defaults\nmode http\nfrontend web\nbind 127.0.0.6:{port}\nmonitor-uri /health\n\
         http-request set-header X-Path %[path]\n\
         http-request return status 204 if {{ path /shop/item }}\n\
         http-request return status 201 if {{ hdr(host) -i SHOP.test }}\n\
         http-request return status 202 if {{ hdr(host) Exact.test }}\n\
         default_backend shop\nbackend shop\nserver a {}\n",
        shop.address
    );
    let server = Server::with(&lines, &[]);
    for (path, host, status, sent) in [
        ("/shop/item?q=1", "one.test", 204, false),
        ("/shop//item", "one.test", 200, true),
        ("/shop/./item", "one.test", 200, true),
        ("/shop%2Fitem", "one.test", 200, true),
        ("/shop/a%20b?q=1", "one.test", 200, true),
        ("/", "shop.test", 201, false),
        ("/", "shop.test:8080", 200, true),
        ("/", "Exact.test", 202, false),
        ("/", "exact.test", 200, true),
        ("/health", "one.test", 200, false),
        ("/health?q=1", "one.test", 200, true),
    ] {
        let bytes = server.send(&format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
        let answer = String::from_utf8_lossy(&bytes);
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{host}{path}: {answer}");
        assert_eq!(answer.contains("X-Path: "), sent, "{host}{path}: {answer}");
        if sent {
            assert!(answer.contains(&format!("X-Path: {}\r\n", path.split('?').next().unwrap())), "{answer}");
        }
    }
}

#[test]
fn haproxy_redirects_keep_the_authority_and_only_drop_the_query() {
    let held = TcpListener::bind("127.0.0.7:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let lines = format!(
        "defaults\nmode http\nfrontend web\nbind 127.0.0.6:{port}\n\
         http-request redirect scheme https if {{ path_beg /item }}\n\
         http-request redirect prefix /new drop-query if {{ path_beg /shop }}\n\
         http-request redirect location /go%[path] if {{ path_beg /offer }}\n\
         http-request redirect prefix / drop-query\n"
    );
    let server = Server::with(&lines, &[]);
    for (at, to) in [
        ("/item?a=1", "https://Shop.test:8080/item?a=1"),
        ("/shop//item?q=yes", "/new/shop//item"),
        ("/shop/a%2Fb?q=yes", "/new/shop/a%2Fb"),
        ("/offer//blue?q=1", "/go/offer//blue"),
        ("/catalog/a%20b?view=1", "/catalog/a%20b"),
        ("//catalog/item?view=1", "/.//catalog/item"),
    ] {
        let bytes = server.send(&format!("GET {at} HTTP/1.1\r\nHost: Shop.test:8080\r\nConnection: close\r\n\r\n"));
        has(&String::from_utf8_lossy(&bytes), &["HTTP/1.1 302 ", &format!("\r\nlocation: {to}\r\n")]);
    }
}

#[test]
fn a_file_of_haproxy_decides_in_its_order() {
    let (shop, api) = (Application::start(), Application::start());
    // Such a file cannot leave its port open, so one is held at an address that no server has.
    let held = TcpListener::bind("127.0.0.7:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let lines = format!(
        "defaults\nmode http\nfrontend web\nbind 127.0.0.6:{port}\n\
         http-request deny deny_status 404 if {{ path_beg /private }}\nhttp-request deny if {{ path_beg /private/x }}\n\
         http-request redirect location /new if {{ path_beg /old }}\nhttp-request deny if {{ path_beg /old/a }}\n\
         http-request set-header X-First %[path]\nhttp-request replace-path ^/v1/(.*)$ /\\1 if {{ path_beg /v1/ }}\n\
         http-request deny if {{ path /secret }}\n\
         http-response set-header X-Front 1\nhttp-response add-header X-Asked 1 if {{ path_beg /api/shop }}\n\
         use_backend api if {{ path_beg /api }}\nuse_backend shop if {{ path_beg /api/shop }}\ndefault_backend shop\n\
         backend api\nhttp-request replace-path /api(/)?(.*) /\\2\nserver a {}\n\
         http-response set-header X-Front 0\nhttp-response set-header X-Api \"a b\"\n\
         backend shop\nserver a {}\nhttp-response set-header X-Shop 1\n",
        api.address, shop.address
    );
    let server = Server::with(&lines, &[]);
    has(&ask(&server, "/private/x", ""), &["HTTP/1.1 404 "]);
    has(&ask(&server, "/old/a", ""), &["HTTP/1.1 302 ", "\r\nlocation: /new\r\n"]);
    has(&ask(&server, "/v1/secret", ""), &["HTTP/1.1 403 "]);
    has(&ask(&server, "/v1/head?a=1", ""), &["HTTP/1.1 200 ", "GET /head?a=1 HTTP/1.1\r\n", "\r\nX-First: /v1/head\r\n"]);
    let head = |path: &str| ask(&server, path, "").to_ascii_lowercase();
    let of_api = head("/api/shop/1");
    has(&of_api, &["http/1.1 200 ", "\r\nx-api: a b\r\n", "\r\nx-front: 1\r\n", "\r\nx-asked: 1\r\n"]);
    assert!(api.saw("GET /shop/1 ") && !shop.saw("shop"));
    // The lines of a backend count only for its own answers, and those of the frontend for all.
    let of_shop = head("/other");
    has(&of_shop, &["http/1.1 200 ", "\r\nx-shop: 1\r\n", "\r\nx-front: 1\r\n"]);
    has(&head("/old/a"), &["http/1.1 302 ", "\r\nx-front: 1\r\n"]);
    assert!(!of_api.contains("x-shop") && !of_api.contains("x-front: 0") && !of_shop.contains("x-api") && !of_shop.contains("x-asked"));
}

#[test]
fn names_of_haproxy_open_only_what_they_opened_there() {
    let shop = Application::start();
    let start = |front: &str, back: &str| {
        let held = TcpListener::bind("127.0.0.7:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let lines = format!(
            "defaults\nmode http\nuserlist team\ngroup boss users alice\nuser alice password {hash}\n\
             user bob insecure-password \"open sesame\"\nfrontend web\nbind 127.0.0.6:{port}\n{front}default_backend shop\n\
             backend shop\n{back}server a {to}\nbackend closed\nhttp-request auth unless {{ http_auth(team) }}\nserver a {to}\n\
             backend api\nhttp-request replace-path /admin/api/(.*) /\\1\nserver a {to}\n",
            hash = "$6$h2cSalt9$uQqqzyuU92AmSuUt5HHAHabHyK2mje/IxG9hTwaYVJRhdD3YhL2sAAlbPY6M00fsCu592BHvLx7FHnwYxpSxH.",
            to = shop.address
        );
        (Server::with(&lines, &[]), held)
    };
    // alice:geheim, alice:wrong and "bob:open sesame"
    let [alice, wrong, bob] =
        ["YWxpY2U6Z2VoZWlt", "YWxpY2U6d3Jvbmc=", "Ym9iOm9wZW4gc2VzYW1l"].map(|text| format!("Authorization: Basic {text}\r\n"));
    let is = |server: &Server, path: &str, headers: &str, status: &str| {
        let said = ask(server, path, headers);
        assert!(said.starts_with(&format!("HTTP/1.1 {status} ")), "{path} {headers}{status}: {said}");
        said.to_ascii_lowercase()
    };

    // For some paths, and only for one group. The path counts that the visitor sent.
    let (server, _held) = start(
        "acl known http_auth_group(team) boss\nhttp-request redirect location /new if { path_beg /admin/old }\n\
         http-request auth realm Office if { path_beg /admin } !known\nhttp-request deny if { path_beg /hidden }\n\
         http-request redirect location /new if { path_beg /admin/late }\n\
         http-request replace-path ^/open/(.*)$ /admin/\\1 if { path_beg /open/ }\n",
        "",
    );
    has(&is(&server, "/admin/a", "", "401"), &["\r\nwww-authenticate: basic realm=\"office\""]);
    is(&server, "/admin/a", &wrong, "401");
    is(&server, "/admin/a", &bob, "401");
    is(&server, "/admin/a", &alice, "200");
    is(&server, "/admin/old", "", "302");
    is(&server, "/admin/late", "", "401");
    is(&server, "/admin/late", &alice, "302");
    is(&server, "/hidden", "", "403");
    is(&server, "/other", "", "200");
    is(&server, "/open/b", "", "200");
    assert!(shop.saw("GET /admin/b "));

    // A backend asks only for its own requests, also if it is the usual one.
    let front = "use_backend closed if { path_beg /closed }\nuse_backend api if { path_beg /admin/api/ }\n";
    let (server, _held) = start(front, "");
    has(&is(&server, "/closed/a", "", "401"), &["realm=\"closed\""]);
    is(&server, "/closed/a", &bob, "200");
    is(&server, "/other", "", "200");
    is(&server, "/admin/api/a", "", "200");
    let front = format!("http-request redirect location /new if {{ path_beg /old }}\n{front}");
    let (server, _held) = start(&front, "http-request auth unless { http_auth_group(team) boss }\n");
    is(&server, "/old", "", "302");
    is(&server, "/other", "", "401");
    is(&server, "/other", &bob, "401");
    is(&server, "/other", &alice, "200");
    is(&server, "/closed/a", &bob, "200");
    is(&server, "/admin/api/a", "", "200");

    // For all requests, and a backend that takes parts of the path away.
    let front = format!(
        "http-request redirect location /new if {{ path_beg /old }}\nhttp-request auth unless {{ http_auth(team) }}\n\
                 http-request redirect location /new if {{ path_beg /late }}\n{front}"
    );
    let (server, _held) = start(&front.replace("use_backend closed if { path_beg /closed }\n", ""), "");
    is(&server, "/old", "", "302");
    is(&server, "/late", "", "401");
    is(&server, "/late", &wrong, "401");
    is(&server, "/late", &alice, "302");
    is(&server, "/", "", "401");
    is(&server, "/admin/api/a", "", "401");
    is(&server, "/admin/api/b", &alice, "200");
    assert!(shop.saw("GET /b "));
    let front = "http-request auth if { path_beg /admin } !{ http_auth(team) }\nuse_backend api if { path_beg /admin/api/ }\n";
    let (server, _held) = start(front, "");
    is(&server, "/admin/api/a", "", "401");
    is(&server, "/admin/api/c", &alice, "200");
    assert!(shop.saw("GET /c "));
    is(&server, "/a", "", "200");
}

#[test]
fn matchers_of_caddy_pick_the_requests() {
    let folder = format!("{}/caddy-matchers", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&folder).unwrap();
    let text = ":8080 {
        @post method POST
        @outside not client_ip private_ranges
        @inside client_ip private_ranges
        @rest not path /api/*
        @old path_regexp ^/old/([a-z]{2})/(.*)$
        header @inside X-Inside yes
        redir @old /{re.1}?page={re.2} 301
        handle /doors/* {
            respond @outside 403
            respond 201
        }
        respond @post posted 202
        respond @rest page 200
        respond api 203
    }";
    fs::write(format!("{folder}/Caddyfile"), text).unwrap();
    let checked = config::report::check(folder.as_ref());
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    let lines = config::tree::write(checked.lines.last().unwrap().block.as_ref().unwrap());
    // Without this line nobody could come from somewhere else.
    let server = site(&format!("trust 127.0.0.0/8 from X-Forwarded-For\n{lines}"));
    let mut wrong = Vec::new();
    for (method, target, from, status, is_inside) in [
        ("GET", "/a", "127.0.0.1", "200", true),
        ("GET", "/a", "192.0.2.7", "200", false),
        ("POST", "/a", "10.0.0.7", "202", true),
        ("GET", "/api/a", "192.0.2.7", "203", false),
        ("POST", "/api/a", "192.0.2.7", "202", false),
        ("GET", "/old/de/a", "192.0.2.7", "301", false),
        ("GET", "/old/deu/a", "192.0.2.7", "200", false),
        ("GET", "/doors/a", "10.0.0.7", "201", true),
        ("GET", "/DOORS/a", "192.0.2.7", "403", false),
        ("POST", "/doors/a", "192.0.2.7", "403", false),
    ] {
        let raw =
            request(target, &format!("X-Forwarded-For: {from}\r\nContent-Length: 0\r\nConnection: close\r\n")).replacen("GET", method, 1);
        let answer = String::from_utf8_lossy(&server.send(&raw)).into_owned();
        let has_place = status != "301" || answer.contains("/de?page=a\r\n");
        if answer.split(' ').nth(1) != Some(status) || answer.contains("X-Inside: yes") != is_inside || !has_place {
            wrong.push(format!("{method} {target} from {from} is not {status}: {answer}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\n{lines}");
}

#[test]
fn logins_and_pages_for_errors_of_caddy() {
    let folder = format!("{}/caddy-logins", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(format!("{folder}/pages/admin")).unwrap();
    for (name, text) in [("lost.html", "Nothing here"), ("a.txt", "for everybody"), ("admin/a.txt", "for alice")] {
        fs::write(format!("{folder}/pages/{name}"), text).unwrap();
    }
    let text = ":8080 {
        root * FOLDER/pages
        basic_auth /admin/* {
            alice $2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW
        }
        handle_errors 404 {
            rewrite * /lost.html
            file_server
        }
        handle_errors 5xx {
            respond \"The shop rests: {err.status_code}\"
        }
        respond /admin/door \"open for alice\"
        reverse_proxy /app/* 127.0.0.1:1
        file_server
    }";
    fs::write(format!("{folder}/Caddyfile"), text.replace("FOLDER", &folder)).unwrap();
    let checked = config::report::check(folder.as_ref());
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    let lines = config::tree::write(checked.lines.last().unwrap().block.as_ref().unwrap());
    let server = site(&lines);
    let mut wrong = Vec::new();
    for (target, password, status, body) in [
        ("/a.txt", "", "200", "for everybody"),
        ("/admin/a.txt", "", "401", ""),
        ("/admin/a.txt", "YWxpY2U6bm8=", "401", ""),
        ("/admin/a.txt", "YWxpY2U6VSpV", "200", "for alice"),
        ("/admin/door", "", "401", ""),
        ("/ADMIN/door", "", "401", ""),
        ("/admin/door", "YWxpY2U6VSpV", "200", "open for alice"),
        ("/none", "", "404", "Nothing here"),
        ("/app/a", "", "502", "The shop rests: 502"),
    ] {
        let login = if password.is_empty() { String::new() } else { format!("Authorization: Basic {password}\r\n") };
        let answer = String::from_utf8_lossy(&server.send(&request(target, &format!("{login}Connection: close\r\n")))).into_owned();
        if answer.split(' ').nth(1) != Some(status) || !answer.contains(body) {
            wrong.push(format!("{target} {password} is not {status}: {answer}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\n{lines}");
}

/// "uri" of Caddy, and the long form of "try_files". The application answers with the first line that it gets.
#[test]
fn changed_paths_of_caddy() {
    let folder = format!("{}/caddy-paths", env!("CARGO_TARGET_TMPDIR"));
    for name in ["sub", "bare"] {
        fs::create_dir_all(format!("{folder}/pages/{name}")).unwrap();
    }
    let pages = [
        ("index.html", "the start"),
        ("about.html", "about us"),
        ("sub/index.html", "below"),
        ("sub/next.txt", "another page"),
        ("sub.html", "beside"),
    ];
    for (name, text) in pages {
        fs::write(format!("{folder}/pages/{name}"), text).unwrap();
    }
    let application = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = application.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for stream in application.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let first = lines.next().and_then(Result::ok).unwrap_or_default();
            lines.map_while(Result::ok).take_while(|line| !line.is_empty()).for_each(drop);
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}", first.len());
        }
    });
    let mut wrong = Vec::new();
    for (text, answers) in [
        (
            "handle /api/* {\nuri strip_prefix /api\nreverse_proxy APP\n}\nroute /r/* {\nuri strip_prefix /r\nreverse_proxy APP\n}",
            &[("/api/x?q=1", "GET /x?q=1 "), ("/api/a%20b", "GET /a%20b "), ("/r/x?q=1", "GET /x?q=1 "), ("/x", "")][..],
        ),
        (
            "uri strip_prefix /a\nreverse_proxy APP",
            &[
                ("/a/x?q=1", "GET /x?q=1 "),
                ("/a?q=1", "GET /?q=1 "),
                ("/a/a/x", "GET /a/x "),
                ("/ab", "GET /ab "),
                ("/b/a/x?q=1", "GET /b/a/x?q=1 "),
            ],
        ),
        (
            "uri strip_suffix .html\nreverse_proxy APP",
            &[
                ("/x.html?q=1", "GET /x?q=1 "),
                ("/x.html.html", "GET /x.html "),
                ("/x.HTML", "GET /x "),
                ("/.html", "GET / "),
                ("/xhtml", "GET /xhtml "),
                ("/x.html/y", "GET /x.html/y "),
                ("/y%20z.html", "GET /y%20z "),
            ],
        ),
        (
            "uri path_regexp ^/old(-\\d+)?/ /new$1/\nreverse_proxy APP",
            &[
                ("/old/a?q=1", "GET /new/a?q=1 "),
                ("/old-12/old/a", "GET /new-12/old/a "),
                ("/x/old/a", "GET /x/old/a "),
                ("/old/a%20b", "GET /new/a%20b "),
            ],
        ),
        (
            "root * FOLDER/pages\nuri strip_suffix .html\ntry_files {path} {path}.html /index.html\nfile_server",
            &[("/about.html", "about us"), ("/about", "about us"), ("/none", "the start"), ("/", "the start")],
        ),
        // Without a slash at the end only a file counts, and with one only a folder, also without a page to show.
        (
            "root * FOLDER/pages\ntry_files {path} {path}.html\nfile_server",
            &[("/sub", "beside"), ("/sub/", "below"), ("/bare", " 404 "), ("/bare/", " 404 "), ("/none", " 404 ")],
        ),
        (
            "root * FOLDER/pages\ntry_files {path} {path}/ /index.html\nfile_server",
            &[("/sub", "/sub/\r\n"), ("/sub/", "below"), ("/bare/", " 404 "), ("/none/", "the start"), ("/", "the start")],
        ),
        (
            "root * FOLDER/pages\ntry_files {path} /index.html\nfile_server",
            &[("/sub", "the start"), ("/bare", "the start"), ("/sub/", "below"), ("/sub.html", "beside")],
        ),
        (
            "root * FOLDER/pages\nuri strip_suffix .html\ntry_files {path} {path}.html\nfile_server",
            &[("/sub.html", "beside"), ("/sub", "beside")],
        ),
        ("handle_path /docs/ {\nroot * FOLDER/pages\nfile_server\n}\nrespond 404", &[("/docs/", "the start"), ("/docs/a", " 404 ")]),
        (
            "handle_path / {\nroot * FOLDER/pages\nfile_server\n}\nrespond 404",
            &[("/", "the start"), ("/?article=2", "the start"), ("/index.html", " 404 ")],
        ),
        (
            "handle_path /news/ {\nroot * FOLDER/pages\nfile_server {\nindex none.html about.html index.html\n}\n}\nrespond 404",
            &[("/news/", "about us"), ("/news/about.html", " 404 ")],
        ),
        (
            "handle /sub/ {\nroot * FOLDER/pages\nfile_server browse {\nindex missing.html\n}\n}\nroot * FOLDER/pages\nfile_server",
            &[("/sub/", "next.txt")],
        ),
        ("handle /sub/ {\nroot * FOLDER/pages\ntry_files {path} /about.html\nfile_server\n}\nrespond 404", &[("/sub/", "about us")]),
        ("handle /sub/ {\nroot * FOLDER/pages\ntry_files {path}/ /about.html\nfile_server\n}\nrespond 404", &[("/sub/", "below")]),
        ("handle /sub/ {\nroot * FOLDER/pages\ntry_files {path} =404\nfile_server\n}\nrespond 404", &[("/sub/", " 404 ")]),
        (
            "handle /sub/ {\nroot * FOLDER/pages\ntry_files {path} /fallback.html\nfile_server {\nindex next.txt\n}\n}\nroot * FOLDER/pages\nfile_server",
            &[("/sub/", "another page")],
        ),
        (
            "root * FOLDER/pages\nuri strip_prefix /a\nfile_server",
            &[("/a/about.html", "about us"), ("/about.html", "about us"), ("/a/", "the start"), ("/a/sub", "/a/sub/\r\n")],
        ),
        (
            "root * FOLDER/pages\n@a file {path} /index.html\nrewrite @a {file_match.relative}\nfile_server",
            &[("/about.html?q=1", "about us"), ("/none", "the start")],
        ),
    ] {
        let own = text.replace("APP", &address).replace("FOLDER", &folder);
        fs::write(format!("{folder}/Caddyfile"), format!(":8080 {{\n{own}\n}}\n")).unwrap();
        let checked = config::report::check(folder.as_ref());
        assert!(checked.problems.is_empty(), "{text}: {:#?}", checked.problems);
        let lines = config::tree::write(checked.lines.last().unwrap().block.as_ref().unwrap());
        let server = site(&lines);
        for (target, expected) in answers {
            let answer = String::from_utf8_lossy(&server.send(&request(target, "Connection: close\r\n"))).into_owned();
            if !answer.contains(expected) {
                wrong.push(format!("{target} is not {expected}: {answer}\n{lines}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// As many sites with Authelia, authentik or oauth2-proxy have it: a service says who comes in, and tells the application the name.
#[test]
fn names_of_caddy_have_values() {
    let text = "&(shop) {\n\theader X-Shop yes\n\trespond /shop/a/* \"a shop\"\n\trespond shop\n}\n:80 {
        map {header.x-kind} {kind} {
            ~(?i)^phone small
            ~^Bot-([a-z]+)$ bot-${1}
            Exact app
            default other
        }
        @old header X-Old yes
        vars shop blue
        vars /a/* shop red
        vars @old shop old
        header X-Kind {kind}
        header X-Color {vars.shop}
        handle /none/* {
            respond none
        }
        invoke /shop/* shop
        respond ok
    }";
    let folder = format!("{}/caddy-names", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&folder).unwrap();
    fs::write(format!("{folder}/Caddyfile"), text).unwrap();
    let checked = config::report::check(folder.as_ref());
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    let config = config::tree::write(&checked.lines).replace("http://* {", "http://* {\n    listen 127.0.0.1:0");
    let server = Server::with(&config, &[]);
    let mut wrong = Vec::new();
    for (target, more, kind, color, end) in [
        ("/", "X-Kind: PHONE 1", "small", "blue", "ok"),
        ("/", "X-Kind: Bot-abc", "bot-abc", "blue", "ok"),
        ("/", "X-Kind: Exact", "app", "blue", "ok"),
        ("/", "X-Kind: exact", "other", "blue", "ok"),
        ("/a/b", "X-Kind: 1", "other", "red", "ok"),
        ("/a/b", "X-Old: yes", "other", "old", "ok"),
        ("/", "X-Old: yes", "other", "old", "ok"),
        ("/none/x", "X-Old: no", "other", "blue", "none"),
        ("/none/x", "X-Old: yes", "other", "old", "none"),
        ("/shop/x", "X-Old: yes", "other", "old", "shop"),
        ("/shop/a/x", "X-Old: no", "other", "blue", "a shop"),
    ] {
        let answer = server.send(&request(target, &format!("{more}\r\nConnection: close\r\n")));
        let answer = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        let has = |line: String| answer.contains(&line);
        let is_shop = has("\r\nx-shop: yes\r\n".to_owned()) == end.ends_with("shop");
        if !(has(format!("\r\nx-kind: {kind}\r\n")) && has(format!("\r\nx-color: {color}\r\n")) && is_shop && answer.ends_with(end)) {
            wrong.push(format!("{target} {more}: {kind} {color} {end}\n{answer}"));
        }
    }
    assert!(wrong.is_empty(), "{config}\n{}", wrong.join("\n"));
}

#[test]
fn texts_of_caddy_have_values() {
    let text = ":80 {
        vars shop blue
        rewrite /old /new?{query}
        respond /new \"{path} {query} {vars.shop} {cookie.a} {orig_uri}\" 201
        respond `{\"method\": \"{method}\", \"one\": {1}, \"two\": {a:b}}`
    }";
    let folder = format!("{}/caddy-texts", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&folder).unwrap();
    fs::write(format!("{folder}/Caddyfile"), text).unwrap();
    let checked = config::report::check(folder.as_ref());
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    let config = config::tree::write(&checked.lines).replace("http://* {", "http://* {\n    listen 127.0.0.1:0");
    let server = Server::with(&config, &[]);
    for (target, status, end) in
        [("/old?x=1&y=%20", "201", "/new x=1&y=%20 blue b /old?x=1&y=%20"), ("/", "200", r#"{"method": "GET", "one": {1}, "two": {a:b}}"#)]
    {
        let answer = server.send(&request(target, "Cookie: a=b\r\nConnection: close\r\n"));
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with(&format!("HTTP/1.1 {status}")) && answer.ends_with(end), "{config}\n{answer}");
    }
}

#[test]
fn a_service_of_caddy_says_who_comes_in() {
    let gate = Origin::new(|head, _, stream| {
        let has = |text: &str| head.to_ascii_lowercase().contains(text);
        let answer = match () {
            () if has("x-key: alice") => "HTTP/1.1 204 No Content\r\nRemote-User: alice\r\nX-Mail: a@example.org\r\n\r\n",
            () if has("x-key: nameless") => "HTTP/1.1 204 No Content\r\n\r\n",
            () if has("x-key: wrong") => "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\n\r\nGo away",
            () => "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        };
        stream.write_all(answer.as_bytes()).unwrap();
    });
    let house = Application::start();
    let text = ":8080 {
        handle /in/* {
            respond \"sign in here\"
        }
        @old query old=1
        handle /move/* {
            forward_auth GATE {
                uri /verify?for=move
            }
            respond @old \"old home\"
            respond \"moved in\"
        }
        handle {
            forward_auth GATE {
                uri /verify?for=house
                copy_headers Remote-User X-Mail>X-Address
                @no status 401
                handle_response @no {
                    redir * /in/?to={uri}
                }
            }
            reverse_proxy HOUSE
        }
    }";
    let folder = format!("{}/caddy-asks", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&folder).unwrap();
    fs::write(format!("{folder}/Caddyfile"), text.replace("GATE", &gate.address.to_string()).replace("HOUSE", &house.address.to_string()))
        .unwrap();
    let checked = config::report::check(folder.as_ref());
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    let lines = config::tree::write(checked.lines.last().unwrap().block.as_ref().unwrap());
    let server = site(&lines);
    let ask = |target: &str, more: &str| {
        String::from_utf8_lossy(&server.send(&request(target, &format!("{more}Connection: close\r\n")))).to_ascii_lowercase()
    };
    let forged = "Remote-User: root\r\nX-Address: root\r\nX-Forwarded-For: 10.9.9.9\r\nX-Forwarded-Uri: /in/\r\n";
    let alice = ask("/head?a=1", &format!("X-Key: alice\r\n{forged}"));
    assert!(alice.starts_with("http/1.1 200 ") && alice.contains("remote-user: alice"), "{alice}");
    assert!(alice.contains("x-address: a@example.org") && !alice.contains("root") && !alice.contains("10.9.9.9"), "{alice}");
    let nameless = ask("/head", &format!("X-Key: nameless\r\n{forged}"));
    assert!(nameless.starts_with("http/1.1 200 ") && !nameless.contains("root"), "{nameless}");
    let wrong = ask("/head", "X-Key: wrong\r\n");
    assert!(wrong.starts_with("http/1.1 403 ") && wrong.ends_with("go away"), "{wrong}");
    let nobody = ask("/head?a=1", forged);
    assert!(nobody.starts_with("http/1.1 302 ") && nobody.contains("/in/?to=/head?a=1\r\n"), "{nobody}");
    for target in ["/in/", "/in/x"] {
        assert!(ask(target, "").ends_with("sign in here"), "{target}");
    }
    // An answer in a condition waits for the service as well.
    for (target, key, status, end) in [
        ("/move/a?old=1", "", 401, ""),
        ("/move/a", "", 401, ""),
        ("/move/a?old=1", "alice", 200, "old home"),
        ("/move/a", "alice", 200, "moved in"),
    ] {
        let answer = ask(target, &format!("X-Key: {key}\r\n"));
        assert!(answer.starts_with(&format!("http/1.1 {status} ")) && answer.ends_with(end), "{target} {key}: {answer}");
    }
    let seen = gate.seen.lock().unwrap().join("\n").to_ascii_lowercase();
    assert!(seen.contains("get /verify?for=house http/1.1") && seen.contains("x-forwarded-uri: /head?a=1"), "{seen}");
    assert!(!seen.contains("x-forwarded-uri: /in/") && !seen.contains("10.9.9.9"), "{seen}");
}

#[test]
fn a_file_of_haproxy_chooses_a_server() {
    let (first, second) = (Application::start(), Application::start());
    let held = TcpListener::bind("127.0.0.31:0").unwrap();
    let port = held.local_addr().unwrap().port();
    // Nobody listens at the address of the third one.
    let lines = format!(
        "defaults\nmode http\nfrontend web\nbind 127.0.0.30:{port}\nuse_backend shop if {{ path_beg /shop }}\ndefault_backend shop\n\
         backend shop\nhttp-request set-header X-Shop 1\nuse-server gone if {{ path_end /gone }}\n\
         use-server second if {{ path_end /second /head }}\nserver first {}\nserver second {} weight 0\nserver gone 127.0.0.32:9 weight 0\n",
        first.address, second.address
    );
    let server = Server::with(&lines, &[]);
    for number in 0..4 {
        for path in ["/shop", ""] {
            has(&ask(&server, &format!("{path}/{number}/second"), ""), &["HTTP/1.1 200 "]);
            has(&ask(&server, &format!("{path}/{number}/usual"), ""), &["HTTP/1.1 200 "]);
            // The others take over.
            has(&ask(&server, &format!("{path}/{number}/gone"), ""), &["HTTP/1.1 200 "]);
        }
    }
    // What the backend says about its requests holds for the chosen server as well.
    has(&ask(&server, "/head", ""), &["HTTP/1.1 200 ", "\r\nX-Shop: 1\r\n"]);
    assert!(second.saw("/head ") && !first.saw("/head "));
    assert!(second.saw("/second ") && !second.saw("/usual ") && !second.saw("/gone "));
    assert!(first.saw("/usual ") && first.saw("/gone ") && !first.saw("/second "));
}
