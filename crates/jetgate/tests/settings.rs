//! Checks that the server does what its configuration says.
mod common;

use common::*;
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

fn site(lines: &str) -> Server {
    Server::answering(lines, None)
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
        assert!(start.elapsed() < Duration::from_secs(5), "the old file is still shown");
        thread::sleep(Duration::from_millis(20));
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
fn steps_change_where_a_request_goes() {
    let application = Application::start();
    let lines = format!(
        "rewrite ^/old/(.*)$ /head/{{1}} stop\nrewrite ^/moved/(?<rest>.*)$ /to/{{rest}} 301
        if {{method}} is POST {{ respond 405 }}\nif {{query.go}} ~ ^b(.)d$ {{ set {{found}} {{1}} }}\nif {{kind}} is phone {{ redirect 302 /small{{uri}} }}
        if not {{header.x-key}} is \"\" {{ respond 200 \"key {{header.x-key}}\" }}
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
    let post = server.send("POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert_eq!(parts(&post).0, 405);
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
    long.write_all(request("/one/slow/400", "Connection: close\r\n").as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(100));
    has(&ask(&server, "/one/bytes/1", ""), &["503 "]);
    let mut answer = String::new();
    long.read_to_string(&mut answer).unwrap();
    has(&answer, &["200 ", "slow"]);
    has(&ask(&server, "/one/bytes/1", ""), &["200 "]);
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
fn headers_and_paths_are_translated() {
    let application = Application::start();
    let at = application.address;
    let lines = format!(
        "header X-Frame-Options DENY\nheader X-Seen \"{{client}} {{status}}\"\nheader -X-Application
        /v1/* {{ app http://{at}/head/; app-header X-Real-IP {{client}}; app-header -Accept; app-header Host inner.example }}
        /as-it-is/* {{ app http://{at} }}\n/fixed {{ app http://{at}/head/fixed?a={{query.b}} }}
        /to/* {{ app http://{at}/; app-redirect http://inner.example/ /outer/; hide X-Hidden }}\n/files/* {{ internal; files files }}",
    );
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}");
    let server = Server::with(&config, &[("files/a.txt", "a file")]);
    let answer = ask(&server, "/v1/x%20y?z=1", "Accept: a/b\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\n");
    has(
        &answer,
        &[
            "GET /head/x%20y?z=1 HTTP/1.1\r\n",
            "Host: inner.example\r\n",
            "X-Real-IP: 127.0.0.1\r\n",
            "X-Forwarded-For: 6.6.6.6, 127.0.0.1\r\n",
        ],
    );
    assert!(!answer.contains("a/b") && !answer.contains("X-Real-IP: 6"), "{answer}");
    let (head, _) = answer.split_once("\r\n\r\n").unwrap();
    has(head, &["X-Frame-Options: DENY", "X-Seen: 127.0.0.1 200"]);
    assert!(!head.contains("X-Application"), "{head}");
    has(&ask(&server, "/fixed?b=2", ""), &["GET /head/fixed?a=2 HTTP/1.1\r\n"]);
    assert!(ask(&server, "/as-it-is/x", "").starts_with("HTTP/1.1 200") && application.saw("GET /as-it-is/x HTTP/1.1\r\n"));
    has(&ask(&server, &format!("/to/says/302?Location:%20http://{at}/next"), ""), &["302 ", "location: /to/next\r\n"]);
    has(&ask(&server, "/to/says/302?Location:%20http://inner.example/a", ""), &["location: /outer/a\r\n"]);
    has(&ask(&server, "/to/says/302?Location:%20https://other.example/", ""), &["Location: https://other.example/\r\n"]);
    assert!(!ask(&server, "/to/says/200?X-Hidden:%201", "").contains("X-Hidden"));
    // The application may name a file that nobody else can ask for.
    has(&ask(&server, "/files/a.txt", ""), &["404 "]);
    has(&ask(&server, "/to/says/200?X-Accel-Redirect:%20/files/a.txt", ""), &["200 ", "content-type: text/plain", "\r\n\r\na file"]);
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
    let lines = format!(
        "timeout head 300ms\ntimeout idle 400ms\ntimeout body 300ms\napp http://{}\ntimeout answer 300ms\nupload 10B
        /patient/* {{ app http://{0}/; timeout answer 5s }}",
        application.address
    );
    let server = site(&lines);
    let until_closed = |raw: &str| {
        let start = Instant::now();
        let answer = server.send(raw);
        (parts_or_none(&answer), start.elapsed())
    };
    let (answer, time) = until_closed("GET / HTTP/1.1\r\nHost: exam");
    assert!(
        matches!(answer, None | Some(408)) && time > Duration::from_millis(250) && time < Duration::from_secs(3),
        "{answer:?} {time:?}"
    );
    let (answer, time) = until_closed(&request("/bytes/5", ""));
    assert!(answer == Some(200) && time > Duration::from_millis(350) && time < Duration::from_secs(3), "{answer:?} {time:?}");
    let (answer, _) = until_closed("POST /echo HTTP/1.1\r\nHost: example.org\r\nContent-Length: 5\r\n\r\nab");
    assert_eq!(answer, Some(408));
    has(&ask(&server, "/slow/1000", ""), &["504 "]);
    has(&ask(&server, "/patient/slow/600", ""), &["200 ", "slow"]);
    // What is too much is said before it is read, or as soon as it shows.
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
