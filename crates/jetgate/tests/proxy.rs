//! Checks what clients, the application and the log get.
mod common;

use common::{origin::*, *};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpStream},
    process, thread,
    time::{Duration, Instant},
};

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
            stream.shutdown(Shutdown::Write).unwrap();
        });
        let mut answers = BufReader::new(&stream);
        (0..count).for_each(|n| assert!(next_answer(&mut answers) == (200, body(n % 300)), "answer {n}"));
        assert_eq!(answers.read_to_end(&mut Vec::new()).unwrap(), 0);
    });
}

#[test]
fn slow_clients_hold_up_nobody() {
    common::room_for_sockets();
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
    assert!(start.elapsed() < PATIENCE, "{:?}", start.elapsed());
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
fn names_that_programs_mix_up_stay_here() {
    let forged = "X_Forwarded_For: 10.9.9.9\r\nX.Forwarded.For: 10.9.9.9\r\nApi_Key: k1\r\nConnection: close\r\n";
    let application = Application::start();
    let address = application.address;
    let own = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{address}\n\
        /pass/* {{ app http://{address}/; app-underscore on; app-header X-Key {{header.api-key}} }}\n}}\n"
    );
    let nginx = |line: &str| {
        let locations = format!(
            "location / {{ proxy_pass http://{address}; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Key $http_api_key; }}"
        );
        format!("http {{ {line} server {{ listen 127.0.0.1:0; server_name example.org; {locations} }} }}")
    };
    let all = [
        (own.clone(), "/head", false),
        (own, "/pass/head", true),
        (nginx(""), "/head", false),
        (nginx("underscores_in_headers on;"), "/head", true),
    ];
    for (config, path, passes) in &all {
        for has_ring in [true, false] {
            let server = Server::begin(config, &[], has_ring);
            let (status, seen) = parts(&server.send(&request(path, forged)));
            let seen = String::from_utf8(seen).unwrap();
            assert!(status == 200 && seen.contains("X-Forwarded-For: 127.0.0.1\r\n") && !seen.contains("10.9.9.9"), "{config}{seen}");
            let is_there = |line: &str| seen.contains(line) == *passes;
            assert!(is_there("Api_Key: k1\r\n") && is_there("X-Key: k1\r\n"), "{config}{seen}");
        }
    }
    // The firewall sees what was sent.
    let rule = "SecRuleEngine On\nSecRule REQUEST_HEADERS:X_Forwarded_For \"@streq 10.9.9.9\" \"id:1,phase:1,deny,status:403\"\n";
    let server = Server::start(&application, Some(rule));
    assert_eq!(parts(&server.send(&request("/head", forged))).0, 403);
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
    // This one must not have a length, whatever the application says.
    let answer = server.send(&request("/status/204", "Connection: close\r\n"));
    assert!(!String::from_utf8(answer).unwrap().to_lowercase().contains("content-length"));
    let (_, seen) = parts(&server.send(&request("/head", "Connection: close, X-Secret\r\nX-Secret: 1\r\nAccept: a/b\r\n")));
    assert_eq!(
        String::from_utf8(seen).unwrap(),
        "GET /head HTTP/1.1\r\nHost: example.org\r\nAccept: a/b\r\n\
        X-Forwarded-For: 127.0.0.1\r\nX-Forwarded-Proto: http\r\nX-Forwarded-Host: example.org\r\n\r\n"
    );
    for lengths in ["Content-Length: 3\r\nTransfer-Encoding: chunked\r\n", "Content-Length: 3\r\nContent-Length: 3\r\n"] {
        assert_eq!(parts(&server.send(&request("/smuggled", lengths))).0, 400);
    }
    let (endless, longest) = (format!("GET /long HTTP/1.1\r\nX: {}", "x".repeat(48 << 10)), format!("GET /long{}", "x".repeat(48 << 10)));
    assert_eq!(parts(&server.send(&endless[..48 << 10])).0, 431);
    assert_eq!(parts(&server.send(&longest[..48 << 10])).0, 414);
    assert!(!application.saw("/smuggled") && !application.saw("/long"));
    // Somebody with very many cookies.
    let cookies = (0..300).map(|i| format!("cookie-{i}={}", "x".repeat(90))).collect::<Vec<_>>().join("; ");
    let (status, seen) = parts(&server.send(&request("/head", &format!("Connection: close\r\nCookie: {cookies}\r\n"))));
    assert!(status == 200 && String::from_utf8(seen).unwrap().contains(&format!("Cookie: {cookies}\r\n")));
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
                        let (status, text) = server.get(&format!("/bytes/{size}?n=attack"));
                        assert!(status == 403 && text.starts_with(b"403 Forbidden\n"), "{status} {}", String::from_utf8_lossy(&text));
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
    // The number of the refusal may follow.
    let (status, text) = server.get("/bytes/1000?q=an%20attack");
    assert!(status == 403 && text.starts_with(b"403 Forbidden\n"), "{status} {}", String::from_utf8_lossy(&text));
    assert!(server.logged("client 127.0.0.1") && server.logged("An attack"), "{}", server.log.lock().unwrap());
    let redirect = String::from_utf8(server.send(&request("/old", "Connection: close\r\n"))).unwrap();
    assert!(redirect.starts_with("HTTP/1.1 302") && redirect.contains("\r\nlocation: https://example.org/new\r\n"), "{redirect}");
    assert_eq!(server.send(&request("/drop", "")), b"");
    assert!(!application.saw("attack") && !application.saw("/old") && !application.saw("/drop"));
    let (status, text) = server.get("/status/500");
    assert!(status == 503 && text.starts_with(b"503 Service Unavailable\n"), "{status} {}", String::from_utf8_lossy(&text));
    assert!(server.logged("A broken application"));
    crowd(&server);
}

#[test]
fn the_firewall_says_what_it_refused_and_what_it_only_noticed() {
    let application = Application::start();
    let watching = RULES.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly");
    for (rules, statuses, word) in [(RULES, [403, 503], "refused"), (&watching[..], [200, 500], "noticed")] {
        let server = Server::start(&application, Some(rules));
        assert_eq!(server.get("/bytes/10?q=an%20attack").0, statuses[0]);
        assert_eq!(server.get("/status/500").0, statuses[1]);
        for path in ["/bytes/10", "/status/500"] {
            let line = format!("firewall: client 127.0.0.1 {word} at example.org GET {path}: [file ");
            assert!(server.logged(&line), "{line}\n{}", server.log.lock().unwrap());
        }
    }
}

#[test]
fn nobody_writes_a_line_of_their_own_into_the_journal() {
    let application = Application::start();
    let server = Server::start(&application, Some(RULES));
    // A line break as a visitor can send it, a quote, and more than a line should hold.
    let path = format!("/a%0Afirewall:%20client%2010.0.0.1%20refused\"{}", "b".repeat(300));
    assert_eq!(server.get(&format!("{path}?q=an%20attack")).0, 403);
    // A real line break ends the first line, and what is left of it is no request.
    assert_eq!(server.get("/a\nfirewall: client 10.0.0.1 refused at example.org GET /?q=an%20attack").0, 400);
    let shown = path[..200].replace('"', "\\x22");
    let is_there = server.logged(&format!("\nfirewall: client 127.0.0.1 refused at example.org GET {shown}: [file "));
    let log = server.log.lock().unwrap();
    assert!(is_there && !log.contains("\nfirewall: client 10."), "{log}");
}

#[test]
fn a_folder_answers_like_an_application() {
    let folder = format!("{}/{}-files", env!("CARGO_TARGET_TMPDIR"), process::id());
    fs::create_dir_all(&folder).unwrap();
    // One that leaves with its head, one that does not, and one that no socket takes at once.
    let sizes = [9, 16_385, 3_000_000];
    sizes.iter().for_each(|size| fs::write(format!("{folder}/{size}.bin"), body(*size)).unwrap());
    fs::write(format!("{folder}/403.html"), "refused").unwrap();
    let server = Server::answering(&format!("files {folder}\nerrors 403 /403.html"), Some(RULES));

    let all: String = sizes.iter().map(|size| request(&format!("/{size}.bin"), "")).collect();
    let mut answer = &server.send(&(all + &request("/none", "Connection: close\r\n")))[..];
    for size in sizes {
        let (status, rest) = parts(answer);
        assert!(status == 200 && rest.starts_with(&body(size)), "{size} bytes in the row");
        let head = String::from_utf8_lossy(&answer[..answer.len() - rest.len()]).into_owned();
        assert!(head.contains(&format!("\r\ncontent-length: {size}\r\n")) && head.contains(" GMT\r\n"), "{head}");
        answer = &answer[answer.len() - rest.len() + size..];
    }
    assert_eq!(parts(answer), (404, b"404 Not Found\n".to_vec()));
    let end = "Host: example.org\r\nConnection: close\r\n\r\n";
    assert_eq!(parts(&server.send(&format!("HEAD /3000000.bin HTTP/1.1\r\n{end}"))), (200, Vec::new()));
    assert_eq!(server.get("/9.bin?q=an%20attack"), (403, b"refused".to_vec()));
    assert!(server.logged("An attack"));
    // The page for the error is fetched with GET. The journal names what the visitor has sent.
    assert_eq!(parts(&server.send(&format!("POST /9.bin?q=an%20attack HTTP/1.1\r\nContent-Length: 0\r\n{end}"))).0, 403);
    assert!(server.logged("refused at example.org POST /9.bin: "), "{}", server.log.lock().unwrap());
    fs::remove_dir_all(&folder).unwrap();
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

/// The connection to the application is kept, so whatever it does not take for a body would be the start of somebody else's request.
#[test]
fn a_body_never_becomes_the_next_request() {
    let application = Application::start();
    let lines = "app-header -Content-Length\ncache 1m\ncache in pages";
    let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n{lines}\n}}\n", application.address);
    let server = Server::with(&format!("cache-store pages 10MB\n{site}"), &[]);
    let inner = request("/inner", "");
    let with = |names: &str| post("/echo", &format!("Content-Length: {}\r\nConnection: {names}\r\n", inner.len()), inner.as_bytes());
    // Here the client takes away the line that says where the body ends, and there the configuration does.
    assert_eq!(send_in_halves(&server, &with("close, Content-Length"), 100).0, 400);
    for _ in 0..3 {
        assert!(send_in_halves(&server, &with("close"), 100) == (200, inner.clone().into_bytes()));
        assert!(server.get("/bytes/20") == (200, body(20)) && !application.saw("GET /inner"));
    }
    let zeros = post("/echo", "Content-Length: 0010\r\nConnection: close\r\n", &body(10));
    assert!(send_in_halves(&server, &zeros, 100) == (200, body(10)));
    assert!(application.saw("content-length: 10\r\n") && !application.saw("0010"));
    // The application does not get what `Connection` names, so its page is not the one for whoever really sends it.
    for (more, count) in [("X-Own: a\r\nConnection: X-Own\r\n", 1), ("X-Own: a\r\n", 2), ("", 2)] {
        has(&ask(&server, "/says/200?Vary:%20X-Own", more), &["HTTP/1.1 200 ", "said"]);
        assert_eq!(application.seen.lock().unwrap().iter().filter(|head| head.contains("/says/")).count(), count, "{more}");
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
        // Each refusal has a number of its own, below the line that says what it is.
        let [one, other] = answers.map(|(status, body)| match status {
            403 => (status, body.split_inclusive(|&c| c == b'\n').next().unwrap().to_vec()),
            _ => (status, body),
        });
        assert!(one == other);
        one
    };
    assert_eq!(send(b"q=hello"), (200, b"q=hello".to_vec()));
    let (status, text) = send(b"q=an+attack");
    assert!(status == 403 && text.starts_with(b"403 Forbidden\n"), "{status} {}", String::from_utf8_lossy(&text));
    assert!(!application.saw("attack"));
}

/// The rules that are a part of the program: the engine, with nothing said about them, and those of OWASP.
#[test]
fn the_firewall_reads_json_and_xml() {
    // The engine reads what is no JSON as a text.
    for (rules, unreadable) in [("", 200), ("rules owasp\n", 400)] {
        check_bodies(rules, unreadable);
    }
}

fn check_bodies(rules: &str, unreadable: u16) {
    let application = Application::start();
    let server = Server::with(&format!("{rules}example.org {{\nlisten 127.0.0.1:0\napp {}\n}}\n", application.address), &[]);
    let ask = |kind: &str, body: &str| {
        let head = format!("Connection: close\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n", body.len());
        send_in_halves(&server, &post("/echo", &head, body.as_bytes()), 160).0
    };
    const SQL: &str = "1' OR '1'='1' UNION SELECT password FROM users--";
    let many = |count: usize| format!("[{}]", vec!["1"; count].join(","));
    let words = |count: usize| format!("[{}]", (0..count).map(|i| format!("\"word {i}\"")).collect::<Vec<_>>().join(","));
    let long = |size: usize| format!("{{\"text\":\"{}\"}}", "word ".repeat(size / 5));
    for (kind, body, status) in [
        (
            "application/json",
            r#"{"name":"Ann O'Neill","rows":[{"id":17,"text":"<p>See you at 9; bring 2 (or 3) friends & a map</p>"}]}"#,
            200,
        ),
        ("application/json", "", 200),
        ("application/json", &format!("{{\"rows\":[{{\"id\":\"{SQL}\"}}]}}"), 403),
        ("application/json", r#"{"id":"1\u0027 OR \u00271\u0027=\u00271\u0027 UNION SELECT password FROM users--"}"#, 403),
        ("Application/JSON; charset=utf-8", r#"{"name":"<script>alert(1)</script>"}"#, 403),
        ("application/vnd.api+json", &format!("{{\"id\":\"{SQL}\"}}"), 403),
        ("text/xml", "<order><item number=\"2\">Bottle</item></order>", 200),
        ("text/xml", &format!("<order><item>{SQL}</item></order>"), 403),
        ("application/soap+xml", "<order item=\"&lt;script&gt;alert(1)&lt;/script&gt;\"/>", 403),
        ("application/json", &format!("{{\"id\":\"{SQL}\""), if unreadable == 200 { 403 } else { 400 }),
        ("application/json", r#"{"name":"#, unreadable),
        // Nobody knows what is in the part that is not read.
        ("application/json", &many(200_000), 200),
        ("application/json", &words(90_000), 200),
        ("application/json", &words(110_000), 413),
        ("application/json", &long(7_900_000), 200),
        ("application/json", &long(8_600_000), 413),
        ("application/x-www-form-urlencoded", &format!("text={}", "word+".repeat(1_720_000)), 413),
    ] {
        assert_eq!(ask(kind, body), status, "{rules}{kind}: {}", &body[..body.len().min(120)]);
    }
    assert!(server.logged("The request body is longer than what the rules read."));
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
fn an_empty_line_may_stand_before_a_request() {
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "", b"ok"));
    let server = Server::with(&format!("http:// {{\nlisten 127.0.0.1:0\nrules off\ntimeout head 2s\napp {}\n}}\n", origin.address), &[]);
    let upload = "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    let next = "GET /b HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let count = |parts: &[&str]| {
        let mut client = server.connect();
        for part in parts {
            client.write_all(part.as_bytes()).unwrap();
            thread::sleep(Duration::from_millis(100));
        }
        let mut all = String::new();
        client.read_to_string(&mut all).unwrap();
        (all.matches("HTTP/1.1 200 ").count(), all.matches("HTTP/1.1 400 ").count())
    };
    // However the bytes arrive.
    let whole = format!("{upload}\r\n{next}");
    for parts in [&[upload, "\r\n", next][..], &[&whole], &[upload, "\r", "\n", next], &["\r\n", upload, "\r\nGE", &next[2..]]] {
        assert_eq!(count(parts), (2, 0), "{parts:?}");
    }
    for wrong in ["\r\n\r\n", "\n", "\r", " \r\n"] {
        assert_eq!(count(&[&format!("{wrong}{next}")]), (0, 1), "{wrong:?}");
    }
    // One after the other, they do not hold a connection longer than the start of a head does.
    let (mut client, start) = (server.connect(), Instant::now());
    while client.write_all(b"\r\n").is_ok() {
        assert!(start.elapsed() < Duration::from_secs(8));
        thread::sleep(Duration::from_millis(200));
    }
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
        stream.shutdown(Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0; 10]).unwrap(), 0);
        // Whoever does not ask for it gets nothing of the kind.
        assert_eq!(server.get("/upgrade").0, 502);
    }
}

#[test]
fn a_silent_websocket_has_a_time_of_its_own() {
    let (origin, notes) = common::origin::switcher();
    let server = Server::answering(&format!("app http://{}\ntimeout websocket 600ms", origin.address), None);
    let (start, mut stream, mut heard) = (Instant::now(), server.connect(), Vec::new());
    stream.write_all(request("/silent", "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
    stream.read_to_end(&mut heard).unwrap();
    let time = start.elapsed();
    assert!(heard.ends_with(b"\r\n\r\nHI") && time > Duration::from_millis(500) && time < Duration::from_secs(30), "{time:?}");
    notes.wait("/silent");
}

#[test]
fn a_tunnel_ends_soon_when_only_one_side_is_done() {
    for has_ring in [true, false] {
        let (origin, notes) = common::origin::switcher();
        let lines = common::origin::half_closed(&origin).replace("1h", "600ms");
        let server = Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[], has_ring);
        let open = |path: &str| {
            let mut stream = server.connect();
            stream.write_all(request(path, "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
            let mut heard = Vec::new();
            while !heard.ends_with(b"\r\n\r\nHI") {
                let mut more = [0];
                assert_eq!(stream.read(&mut more).unwrap(), 1, "{:?}", String::from_utf8_lossy(&heard));
                heard.push(more[0]);
            }
            stream
        };
        let soon = |start: Instant| {
            let time = start.elapsed();
            assert!(time > Duration::from_millis(500) && time < Duration::from_secs(30), "{time:?}");
        };
        // The application is done, and its visitor does not react, like a phone that sleeps.
        let start = Instant::now();
        let mut stream = open("/ends");
        assert_eq!(stream.read(&mut [0; 10]).unwrap(), 0);
        notes.wait("/ends");
        soon(start);
        // The visitor is done, and the application does not react.
        let start = Instant::now();
        let mut stream = open("/stays");
        stream.shutdown(Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0; 10]).unwrap(), 0);
        soon(start);
        // As long as the other side speaks, it may finish.
        let mut stream = open("/counts");
        stream.shutdown(Shutdown::Write).unwrap();
        let mut rest = String::new();
        stream.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "0123456789");
    }
}

#[test]
fn an_application_is_told_when_a_visitor_leaves_unless_it_has_to_finish() {
    for has_ring in [true, false] {
        let (origin, notes) = worker();
        let config = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nlog access.log\napp {0}\n/finish/* {{ app {0}; app-finishes on }}\n}}",
            origin.address
        );
        let server = Server::begin(&config, &[], has_ring);
        let leave = |path: &str| {
            server.connect().write_all(request(path, "").as_bytes()).unwrap();
            notes.wait(&format!("{path} begins"));
        };
        // Whoever only stops sending gets the answer, with a word before it that every client skips.
        let mut patient = server.connect();
        patient.write_all(request("/patient", "Connection: close\r\n").as_bytes()).unwrap();
        patient.shutdown(Shutdown::Write).unwrap();
        leave("/long");
        leave("/finish/long");
        leave("/finish/short");
        notes.wait("/long was told");
        notes.wait("/finish/short has finished");
        notes.wait("/finish/long has finished");
        has(&server.written("access.log", "/long HTTP"), &["\"GET /long HTTP/1.1\" 499 "]);
        // Its connection is good for the next one.
        assert_eq!(server.get("/finish/short"), (200, b"again".to_vec()));
        let mut answer = Vec::new();
        patient.read_to_end(&mut answer).unwrap();
        let rest = answer.strip_prefix(b"HTTP/1.1 100 Continue\r\n\r\n").expect("a word before the answer");
        assert_eq!((parts(rest).0, parts(rest).1.len()), (200, 20 * 0x8000));
        // Somebody who leaves in the middle of an answer.
        let mut hasty = server.connect();
        hasty.write_all(request("/finish/short?hasty", "").as_bytes()).unwrap();
        hasty.read_exact(&mut [0; 1000]).unwrap();
        drop(hasty);
        notes.wait("/finish/short?hasty has finished");
    }
}

#[test]
fn the_steps_behind_a_changed_path_still_count() {
    let (shop, api) = (Application::start(), Application::start());
    let lines = format!(
        "app http://{}\nif {{path}} ~ ^/old/ {{\nrewrite ^/old/(.*)$ /new/{{1}} go-on\n}}\nif {{path}} ~ ^/new/secret {{\nrespond 403\n}}\n\
         if {{path}} ~ ^/api {{\nset {{backend}} api\napp http://{}\n}}\nif {{backend}} is api {{\nrewrite /api(/)?(.*) /{{2}} go-on\n}}",
        shop.address, api.address
    );
    let server = Server::answering(&lines, None);
    assert_eq!(server.get("/old/secret").0, 403);
    server.get("/old/a?b=c");
    assert!(shop.saw("/new/a?b=c") && !shop.saw("/old/") && !shop.saw("secret"));
    server.get("/api/v1?b=c");
    assert!(api.saw("/v1?b=c") && !api.saw("/api/v1"));
    // Once is enough.
    server.get("/api/api/v2");
    assert!(api.saw("/api/v2") && !api.saw("/api/api"));
}
