//! Checks the numbers that the server gives about itself.
mod common;

use common::{authority::*, origin::*, *};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    io::{self, BufReader, Read, Write},
    mem,
    net::{SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

/// All series of a page with their numbers. Each belongs to a name that was explained before it, and comes once.
#[track_caller]
fn read(page: &str) -> BTreeMap<String, f64> {
    let (mut all, mut names, mut kind) = (BTreeMap::new(), HashSet::new(), ("", ""));
    for line in page.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').unwrap();
            assert!(help.ends_with('.') || help.contains(": jetgate "), "{line}");
            assert!(names.insert(name), "{name} comes twice");
            kind = (name, "");
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, what) = rest.split_once(' ').unwrap();
            assert_eq!(name, kind.0);
            assert!(["counter", "gauge", "histogram"].contains(&what), "{line}");
            assert_eq!(what == "counter", name.ends_with("_total"), "{line}");
            kind.1 = what;
        } else {
            let (series, number) = line.rsplit_once(' ').unwrap();
            let name = series.split('{').next().unwrap();
            let ends: &[&str] = if kind.1 == "histogram" { &["_bucket", "_sum", "_count"] } else { &[""] };
            assert!(ends.iter().any(|end| name.strip_suffix(end) == Some(kind.0)), "{line} stands below {kind:?}");
            assert!(all.insert(series.to_owned(), number.parse().unwrap()).is_none(), "{series} comes twice");
        }
    }
    all
}

fn numbers(server: &Server) -> BTreeMap<String, f64> {
    let answer = ask(server, "/numbers", "");
    has(&answer, &["HTTP/1.1 200 ", "\r\ncontent-type: text/plain; version=0.0.4; charset=utf-8\r\n", "\r\ncache-control: no-store\r\n"]);
    read(answer.split_once("\r\n\r\n").unwrap().1)
}

/// Waits until a number is what it should be: what a request has done is counted once its answer has left.
#[track_caller]
fn wait(server: &Server, series: &str, wanted: f64) -> BTreeMap<String, f64> {
    let start = Instant::now();
    loop {
        let all = numbers(server);
        if all.get(series) == Some(&wanted) {
            return all;
        }
        let alike: Vec<_> = all.iter().filter(|(name, _)| name.split('{').next() == series.split('{').next()).collect();
        assert!(start.elapsed() < PATIENCE, "{series} is not {wanted}: {alike:#?}");
        thread::sleep(Duration::from_millis(10));
    }
}

#[track_caller]
fn check(all: &BTreeMap<String, f64>, wanted: &[(&str, f64)]) {
    for (series, number) in wanted {
        let name = series.split('{').next();
        let alike = || all.iter().filter(|(other, _)| other.split('{').next() == name).collect::<Vec<_>>();
        assert_eq!(all.get(*series), Some(number), "{series} in {:#?}", alike());
    }
}

fn config(lines: &str) -> String {
    format!("cache-store pages 10MB\nexample.org {{\nlisten 127.0.0.1:0\n{lines}\n/numbers {{\nmetrics\n}}\n}}\n")
}

#[test]
fn every_request_is_counted_once() {
    let application = Application::start();
    let lines = format!("rules own.conf\nfiles .\n/app/* {{\napp http://{}/\ncache 1m\ncache in pages\n}}", application.address);
    let rules = "SecRuleEngine On\nSecRule ARGS:x \"@streq bad\" \"id:1,phase:1,deny,status:403\"\n\
                 SecRule ARGS:x \"@streq odd\" \"id:2,phase:1,pass,log,msg:'odd'\"\n";
    let server = Server::with(&config(&lines), &[("own.conf", rules), ("a.txt", "twelve bytes")]);
    for (target, status) in [
        ("/a.txt", 200),
        ("/a.txt?x=odd", 200),
        ("/a.txt?x=bad", 403),
        ("/none.txt", 404),
        ("/app/200", 200),
        ("/app/200", 200),
        ("/app/status/503", 503),
    ] {
        assert_eq!(server.get(target).0, status, "{target}");
    }
    let member = format!("application=\"{0}\",member=\"{0}\"", application.address);
    let site = "site=\"example.org\"";
    let all = wait(&server, &format!("jetgate_requests_total{{{site},protocol=\"HTTP/1.1\",code=\"200\"}}"), 4.0);
    check(
        &all,
        &[
            (concat!("jetgate_info{version=\"", env!("CARGO_PKG_VERSION"), "\"}"), 1.0),
            ("jetgate_workers", 2.0),
            ("jetgate_configuration_accepted", 1.0),
            (&format!("jetgate_requests_total{{{site},protocol=\"HTTP/1.1\",code=\"403\"}}"), 1.0),
            (&format!("jetgate_requests_total{{{site},protocol=\"HTTP/1.1\",code=\"404\"}}"), 1.0),
            (&format!("jetgate_requests_total{{{site},protocol=\"HTTP/1.1\",code=\"503\"}}"), 1.0),
            // This one asks for the numbers.
            (&format!("jetgate_requests_in_progress{{{site}}}"), 1.0),
            (&format!("jetgate_request_duration_seconds_count{{{site}}}"), 7.0),
            (&format!("jetgate_request_duration_seconds_bucket{{{site},le=\"+Inf\"}}"), 7.0),
            (&format!("jetgate_cache_requests_total{{{site},cache=\"pages\",result=\"hit\"}}"), 1.0),
            (&format!("jetgate_cache_requests_total{{{site},cache=\"pages\",result=\"miss\"}}"), 2.0),
            ("jetgate_cache_pages{cache=\"pages\"}", 1.0),
            ("jetgate_cache_limit_bytes{cache=\"pages\"}", 10.0 * 1024.0 * 1024.0),
            (&format!("jetgate_firewall_requests_total{{{site},verdict=\"passed\"}}"), 5.0),
            (&format!("jetgate_firewall_requests_total{{{site},verdict=\"noticed\"}}"), 1.0),
            (&format!("jetgate_firewall_requests_total{{{site},verdict=\"refused\"}}"), 1.0),
            (&format!("jetgate_application_requests_total{{{member},code=\"200\"}}"), 1.0),
            (&format!("jetgate_application_requests_total{{{member},code=\"503\"}}"), 1.0),
            (&format!("jetgate_application_answer_seconds_count{{{member}}}"), 2.0),
            (&format!("jetgate_application_failures_total{{{member},reason=\"unreachable\"}}"), 0.0),
            (&format!("jetgate_application_busy{{{member}}}"), 0.0),
            (&format!("jetgate_application_up{{{member}}}"), 1.0),
        ],
    );
    let bytes = |name: &str| all[&format!("{name}{{{site}}}")];
    assert!(bytes("jetgate_received_bytes_total") > 7.0 * 50.0 && bytes("jetgate_sent_bytes_total") > 24.0 + 200.0, "{all:#?}");
    assert!(bytes("jetgate_request_duration_seconds_sum") > 0.0);
    // Whatever the machine says about the process.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let started = all["process_start_time_seconds"];
    assert!(started > now - 60.0 && started <= now + 1.0, "{started}");
    assert!(all["jetgate_configuration_timestamp_seconds"] >= started);
    assert!(all["process_resident_memory_bytes"] > 1e6 && all["process_max_fds"] >= 1024.0 && all["process_threads"] >= 4.0, "{all:#?}");
    // Kernels before 6.2 do not say it.
    assert!(all.get("process_open_fds").is_none_or(|&number| (10.0..1000.0).contains(&number)), "{all:#?}");
}

#[test]
fn request_duration_includes_event_logs_but_not_event_streams() {
    let origin = Origin::new(|head, _, stream| {
        let kind = match target(head) {
            "/events" => "Text/Event-Stream ; charset=utf-8",
            "/log" => "text/event-stream-log",
            _ => "text/plain",
        };
        reply(stream, 200, &format!("Content-Type: {kind}\r\n"), b"data: hello\n\n");
    });
    let server = Server::with(&config(&format!("rules off\napp http://{}", origin.address)), &[]);
    // On the same connection, the server has counted each answer before it reads the next request.
    let mut stream = BufReader::new(server.connect());
    let mut get = |path: &str| {
        stream.get_mut().write_all(request(path, "").as_bytes()).unwrap();
        next_answer(&mut stream)
    };
    for path in ["/plain", "/log", "/events"] {
        assert_eq!(get(path).0, 200, "{path}");
    }
    let (status, body) = get("/numbers");
    assert_eq!(status, 200);
    let all = read(std::str::from_utf8(&body).unwrap());
    assert_eq!(all["jetgate_requests_total{site=\"example.org\",protocol=\"HTTP/1.1\",code=\"200\"}"], 3.0);
    assert_eq!(all["jetgate_request_duration_seconds_count{site=\"example.org\"}"], 2.0);
}

/// What kind of number belongs to a name, which labels it has, and what it says.
type Said = BTreeMap<String, (String, BTreeSet<String>, String)>;

/// The page of the documentation has every number, and nothing that is not there.
#[test]
fn the_documentation_has_all_of_them() {
    let application = Application::start();
    let (talker, notes) = talker();
    // Its port is held at an address that no server has, so that no other test gets the same one.
    let (held, key) = (UdpSocket::bind("127.0.0.4:0").unwrap(), Path::new(env!("CARGO_TARGET_TMPDIR")).join("numbers.key"));
    fs::write(&key, "key".repeat(20)).unwrap();
    fs::set_permissions(&key, PermissionsExt::from_mode(0o600)).unwrap();
    let (port, key) = (held.local_addr().unwrap().port(), key.display());
    let config = format!(
        "cluster 127.0.0.1 127.0.0.2 {{\nkey {key}\nport {port}\n}}\ncache-store pages 10MB disk pages 10MB\ntcp://other.test {{\nlisten 127.0.0.1:0\napp 127.0.66.9:9\n}}\nsite.test {{\nlisten 127.0.0.1:0 tls\ncertificate a.pem a.key\nrules owasp own.conf\n\
         app http://{0}\ncopy {0}\ncache 1m\ncache in pages\n/numbers {{\nmetrics\n}}\n/chat {{\nrules websocket on\napp http://{1}\n}}\n}}\n",
        application.address, talker.address
    );
    let files: Vec<_> =
        certificates().into_iter().chain([("own.conf", "SecRuleEngine On\n"), ("state/rules/state", "asked 1000\n")]).collect();
    let server = Server::with(&config, &files);
    let name = ServerName::try_from("site.test").unwrap();
    let connect = || StreamOwned::new(ClientConnection::new(client(false, false), name.clone()).unwrap(), server.connect());
    let mut chat = connect();
    chat.write_all(b"GET /chat HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
    chat.write_all(&frame(0x81, b"hello")).unwrap();
    notes.wait("/chat 81 hello");
    let mut stream = BufReader::new(connect());
    let mut page = String::new();
    for target in ["/10", "/numbers", "/numbers"] {
        write!(stream.get_mut(), "GET {target} HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
        page = String::from_utf8(next_answer(&mut stream).1).unwrap();
        // What a request has done is counted once its answer has left.
        thread::sleep(Duration::from_millis(100));
    }
    let mut there = Said::new();
    for series in read(&page).keys() {
        let (name, labels) = series.split_once('{').unwrap_or((series, ""));
        let name = ["_bucket", "_sum", "_count"].iter().find_map(|end| name.strip_suffix(end)).unwrap_or(name);
        let line = |what: &str| page.lines().find_map(|line| line.strip_prefix(&format!("# {what} {name} "))).unwrap().to_owned();
        let said = there.entry(name.to_owned()).or_insert_with(|| (line("TYPE"), BTreeSet::new(), line("HELP")));
        let labels = labels.split(['{', ',', '}']).filter_map(|label| label.split_once("=\"")).map(|(label, _)| label);
        said.1.extend(labels.filter(|&label| label != "le").map(str::to_owned));
    }
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/metrics.md")).unwrap();
    let plain = |cell: &str| cell.trim().trim_matches('`').to_owned();
    let mut told = Said::new();
    for row in text.lines().filter(|line| line.starts_with("| `jetgate_") || line.starts_with("| `process_")) {
        let cells: Vec<&str> = row.trim_matches('|').split('|').collect();
        let [name, kind, labels, help] = cells[..] else { panic!("{row}") };
        let labels = labels.split(',').map(plain).filter(|label| !label.is_empty()).collect();
        assert!(told.insert(plain(name), (plain(kind), labels, help.trim().to_owned())).is_none(), "{name} stands there twice");
    }
    if !there.contains_key("process_open_fds") {
        // Kernels before 6.2 do not say it.
        told.remove("process_open_fds");
    }
    assert_eq!(there, told);
}

#[test]
fn a_body_counts_and_so_does_whoever_has_left() {
    let (origin, notes) = worker();
    let server = Server::with(&config(&format!("rules off\napp http://{}", origin.address)), &[]);
    let body = "y".repeat(5000);
    let more = format!("Connection: close\r\nContent-Length: 5000\r\nContent-Type: text/plain\r\n\r\n{body}");
    let mut stream = server.connect();
    stream.write_all(format!("POST /work HTTP/1.1\r\nHost: example.org\r\n{more}").as_bytes()).unwrap();
    notes.wait("/work begins");
    // Whoever closes with something unread breaks the connection.
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    let size = mem::size_of_val(&linger) as u32;
    // SAFETY: the call reads one value of this size.
    let done = unsafe {
        let stream = std::os::fd::AsRawFd::as_raw_fd(&stream);
        libc::setsockopt(stream, libc::SOL_SOCKET, libc::SO_LINGER, (&raw const linger).cast(), size)
    };
    assert_eq!(done, 0);
    drop(stream);
    let all = wait(&server, "jetgate_requests_total{site=\"example.org\",protocol=\"HTTP/1.1\",code=\"499\"}", 1.0);
    assert!(all["jetgate_received_bytes_total{site=\"example.org\"}"] > 5000.0, "{all:#?}");
    // The application cannot help it.
    let name = format!("jetgate_application_failures_total{{application=\"{0}\",member=\"{0}\"", origin.address);
    assert!(all.iter().filter(|(series, _)| series.starts_with(&name)).all(|(_, &number)| number == 0.0), "{all:#?}");
}

#[test]
fn an_application_that_fails_is_counted_by_the_reason() {
    let origin = Origin::new(|head, _, stream| match target(head) {
        "/closed" => stream.shutdown(std::net::Shutdown::Both).unwrap(),
        "/invalid" => _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n\r\n"),
        "/late" => thread::sleep(Duration::from_millis(1500)),
        "/twice" => reply(stream, 502, "", b"no"),
        "/switched" => _ = stream.write_all(b"HTTP/1.1 101 Go\r\nConnection: upgrade\r\nUpgrade: other\r\n\r\n"),
        "/cut" | "/kept" => {
            let _ = stream.write_all(b"HTTP/1.1 200 Fine\r\nContent-Length: 100000\r\n\r\nonly this");
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        }
        "/wrong" => {
            let _ = stream.write_all(b"HTTP/1.1 200 Fine\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nno number\r\n");
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        }
        _ => reply(stream, 200, "", b"fine"),
    });
    // Nobody listens there.
    let closed: SocketAddr = "127.0.66.9:9".parse().unwrap();
    let lines = format!(
        "rules off\napp http://{0}\ntimeout answer 300ms\n/kept {{\napp http://{0}\ncache 1m\n}}\n\
         /twice {{\napp two\nretry failure 502\n}}\n/away {{\napp http://{closed}\n}}\n\
         /copied {{\napp http://{0}\ncopy {closed}\ncopy {0}\n}}",
        origin.address
    );
    let other = Application::start();
    let group = format!("group two {{\n{}\n{} backup\n}}\n", origin.address, other.address);
    let server = Server::with(&format!("{group}{}", config(&lines)), &[]);
    for (path, status) in [("/closed", 502), ("/invalid", 502), ("/late", 504), ("/switched", 502), ("/away", 502), ("/fine", 200)] {
        assert_eq!(server.get(path).0, status, "{path}");
    }
    // The other one answers in its place.
    assert_eq!(server.get("/twice").0, 200);
    let in_group = |name: &str, member, more: &str| format!("jetgate_application_{name}{{application=\"two\",member=\"{member}\"{more}}}");
    for path in ["/cut", "/kept", "/wrong"] {
        let answer = ask(&server, path, "");
        assert!(answer.starts_with("HTTP/1.1 200 ") || answer.starts_with("HTTP/1.1 502 "), "{path}: {answer}");
    }
    let failures = |address, reason| {
        format!("jetgate_application_failures_total{{application=\"{address}\",member=\"{address}\",reason=\"{reason}\"}}")
    };
    let all = wait(&server, &failures(origin.address, "cut"), 3.0);
    // What goes wrong with a copy is no failure of a request.
    assert_eq!(server.get("/copied").0, 200);
    let of_copies = |address, more: &str| format!("jetgate_application_copy_{more}{{application=\"{address}\",member=\"{address}\"");
    let after = wait(&server, &format!("{},code=\"200\"}}", of_copies(origin.address, "requests_total")), 1.0);
    let copies = format!("{}}}", of_copies(origin.address, "answer_seconds_count"));
    let direct = copies.replace("_copy_", "_");
    assert_eq!(after[&copies], 1.0);
    assert_eq!(after[&direct], all[&direct] + 1.0);
    let lost = format!("{},reason=\"unreachable\"}}", of_copies(closed, "failures_total"));
    assert_eq!(wait(&server, &lost, 1.0)[&failures(closed, "unreachable")], 1.0);
    check(
        &all,
        &[
            (&failures(origin.address, "closed"), 1.0),
            (&failures(origin.address, "timeout"), 1.0),
            (&failures(origin.address, "invalid"), 2.0),
            (&failures(origin.address, "unreachable"), 0.0),
            (&failures(closed, "unreachable"), 1.0),
            (&format!("jetgate_application_up{{application=\"{closed}\",member=\"{closed}\"}}"), 0.0),
            (&in_group("failures_total", origin.address, ",reason=\"status\""), 1.0),
            (&in_group("requests_total", origin.address, ",code=\"502\""), 1.0),
            (&in_group("requests_total", other.address, ",code=\"200\""), 1.0),
            (&in_group("up", origin.address, ""), 0.0),
            (&in_group("up", other.address, ""), 1.0),
        ],
    );
    for said in ["it closed the connection in the middle of its answer", "(GET example.org/cut)", "nobody has asked for that"] {
        assert!(server.logged(said), "no {said:?}");
    }
}

#[test]
fn only_who_may_reads_the_numbers() {
    let come = |server: &Server, from: &str, more: &str| {
        let mut stream = server.connect();
        let start = format!("PROXY TCP4 {from} 198.51.100.1 50007 80\r\n");
        stream.write_all(format!("{start}{}", request("/numbers", &format!("Connection: close\r\n{more}"))).as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    };
    let site = |lines: &str| {
        let config = format!("example.org {{\nlisten 127.0.0.1:0 proxy\nrules off\n/numbers {{\nmetrics\n{lines}\n}}\n}}\n");
        Server::with(&config, &[])
    };
    let server = site("");
    has(&come(&server, "192.0.2.7", ""), &["HTTP/1.1 403 ", "This line lets 192.0.2.7 read them too: allow 192.0.2.7\n"]);
    // Whoever says so in the first line comes from this machine, but not whoever adds that somebody else has asked.
    has(&come(&server, "127.0.0.1", ""), &["HTTP/1.1 200 ", "\njetgate_workers 2\n"]);
    has(
        &come(&server, "127.0.0.1", "X-Forwarded-For: 192.0.2.7\r\n"),
        &["HTTP/1.1 403 ", "You come through 127.0.0.1. Say with \"trust\""],
    );
    has(&come(&server, "127.0.0.1", "Forwarded: for=192.0.2.7\r\n"), &["HTTP/1.1 403 "]);
    // What was not forbidden is not allowed yet.
    has(&come(&site("deny 192.0.2.9"), "192.0.2.7", ""), &["HTTP/1.1 403 ", "This line lets 192.0.2.7"]);
    let server = site("allow 192.0.2.0/24");
    has(&come(&server, "192.0.2.7", ""), &["HTTP/1.1 200 "]);
    let answer = come(&server, "198.51.100.7", "");
    has(&answer, &["HTTP/1.1 403 "]);
    assert!(!answer.contains("numbers of the server"), "{answer}");
}

/// Readers can ask together, share a snapshot, and read it in a different order.
#[test]
fn simultaneous_readers_receive_their_own_format() {
    let server = Server::answering("/short {\nmetrics short\n}\n/long {\nmetrics\n}\nrespond 200 hello", None);
    let mut clients: Vec<_> = (0..16).map(|_| BufReader::new(server.connect())).collect();
    for round in 0..4 {
        let short = |i: usize| (i + round).is_multiple_of(2);
        for (i, client) in clients.iter_mut().enumerate() {
            let path = if short(i) { "/short" } else { "/long" };
            client.get_mut().write_all(request(path, "").as_bytes()).unwrap();
        }
        for (i, client) in clients.iter_mut().enumerate().rev() {
            let (head, body) = next_head(client);
            has(&head, &["HTTP/1.1 200 ", "\r\ncache-control: no-store\r\n"]);
            let text = String::from_utf8(body).unwrap();
            if short(i) {
                assert!(text.starts_with("Active connections: ") && text.lines().count() == 4);
            } else {
                assert!(read(&text).contains_key("jetgate_workers"));
            }
        }
    }
}

#[test]
fn the_short_form_is_that_of_nginx() {
    let server = Server::answering("/short {\nmetrics short\n}\n/long {\nmetrics\n}\nrespond 200 hello", None);
    (0..3).for_each(|_| assert_eq!(server.get("/").0, 200));
    let mut stream = BufReader::new(server.connect());
    let mut last = String::new();
    // The numbers of the other connections come once they have ended.
    for _ in 0..2 {
        stream.get_mut().write_all(request("/short", "").as_bytes()).unwrap();
        let (head, body) = next_head(&mut stream);
        has(&head, &["HTTP/1.1 200 ", "\r\ncontent-type: text/plain\r\n", "\r\ncache-control: no-store\r\n"]);
        last = String::from_utf8(body).unwrap();
        thread::sleep(Duration::from_millis(200));
    }
    let wanted = "Active connections: 1 \nserver accepts handled requests\n 4 4 5 \nReading: 0 Writing: 1 Waiting: 0 \n";
    assert_eq!(last, wanted);
    let head = String::from_utf8(server.send("HEAD /long HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 ") && head.ends_with("\r\n\r\n") && !head.contains("\r\ncontent-length: 0\r\n"), "{head}");
    let answer = server.send("POST /long HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert_eq!(parts(&answer).0, 405);
}

#[test]
fn nginx_shows_them_to_everybody_and_check_says_so() {
    let block = |lines: &str| {
        format!(
            "events {{}}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nserver_name example.org;\nlocation = /status {{ {lines} }}\n}}\n}}\n"
        )
    };
    let server = Server::with(&block("stub_status;"), &[]);
    let answer = ask(&server, "/status", "X-Forwarded-For: 192.0.2.7\r\n");
    has(&answer, &["HTTP/1.1 200 ", "Active connections: "]);
    let look = |lines: &str, address: &str| {
        server.written("other.conf", "");
        fs::write(server.folder.join("other.conf"), block(lines).replace("127.0.0.1:0", address)).unwrap();
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(server.folder.join("other.conf")).output();
        String::from_utf8(run.unwrap().stdout).unwrap()
    };
    let hint = "everybody can read the numbers of the server here";
    has(&look("stub_status;", "80"), &["is valid", "other.conf:6:", hint]);
    has(&look("stub_status; deny 192.0.2.1;", "80"), &[hint]);
    for (lines, address) in [
        ("stub_status; allow 192.0.2.1; deny all;", "80"),
        ("stub_status;", "127.0.0.1:80"),
        ("stub_status; internal;", "80"),
        ("return 204;", "80"),
    ] {
        let said = look(lines, address);
        assert!(said.contains("is valid") && !said.contains(hint), "{lines}: {said}");
    }
    has(&look("api /status/; allow 127.0.0.1; deny all;", "80"), &["is valid", "\"api\" gives JSON in Angie"]);
}

/// A server that sends back what it gets.
fn echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || io::copy(&mut &stream, &mut &stream));
        }
    });
    address
}

#[test]
fn where_tls_ends_here_the_text_is_counted() {
    // A port that the system gives to nobody, at an address that no other test has.
    let address = format!("127.0.91.{}:61443", std::process::id() % 250 + 1);
    let text =
        config("rules off\nrespond 200") + &format!("tls://site.test {{\nlisten {address}\ncertificate a.pem a.key\napp {}\n}}\n", echo());
    let server = Server::with(&text, &common::authority::certificates());
    let of = |what: &str| format!("jetgate_stream_{what}{{site=\"tls://site.test\"}}");
    let ended = |end: &str| format!("jetgate_stream_connections_total{{site=\"tls://site.test\",end=\"{end}\"}}");
    let visit = || std::net::TcpStream::connect(&address).unwrap();
    let begin = || ClientConnection::new(client(false, false), ServerName::try_from("site.test").unwrap()).unwrap();

    let mut stream = rustls::StreamOwned::new(begin(), visit());
    stream.write_all(b"hello").unwrap();
    stream.read_exact(&mut [0; 5]).unwrap();
    let all = wait(&server, &of("sent_bytes_total"), 5.0);
    check(&all, &[(&of("connections"), 1.0), (&of("received_bytes_total"), 5.0), (&ended("handshake"), 0.0)]);
    stream.conn.send_close_notify();
    stream.flush().unwrap();
    check(&wait(&server, &ended("visitor"), 1.0), &[(&of("connections"), 0.0), (&ended("handshake"), 0.0)]);

    // This one leaves in the middle of the handshake.
    begin().write_tls(&mut visit()).unwrap();
    check(&wait(&server, &ended("handshake"), 1.0), &[(&of("connections"), 0.0), (&of("received_bytes_total"), 5.0)]);
}

#[test]
fn sessions_over_udp_are_counted_while_they_last() {
    let app = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = free();
    let site = format!("udp://{address}");
    let text = format!("{site} {{\napp {}\ntimeout idle 1s\ndeny 127.0.0.3\n}}\n", app.local_addr().unwrap());
    let server = Server::with(&(config("rules off\nrespond 200") + &text), &[]);
    let of = |what: &str| format!("jetgate_stream_{what}{{site=\"{site}\"}}");
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(address).unwrap();
    for socket in [&client, &app] {
        socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    }
    for _ in 0..5 {
        client.send(b"hello").unwrap();
        let (length, from) = app.recv_from(&mut [0; 9]).unwrap();
        app.send_to(b"answer", from).unwrap();
        assert_eq!((length, client.recv(&mut [0; 9]).unwrap()), (5, 6));
    }
    let all = wait(&server, &of("sent_bytes_total"), 30.0);
    check(&all, &[(&of("connections"), 1.0), (&of("received_bytes_total"), 25.0)]);
    let ended = |end: &str| format!("jetgate_stream_connections_total{{site=\"{site}\",end=\"{end}\"}}");
    // The application gets nothing from whoever is denied.
    std::net::UdpSocket::bind("127.0.0.3:0").unwrap().send_to(b"hello", address).unwrap();
    check(&wait(&server, &ended("denied"), 1.0), &[(&of("received_bytes_total"), 25.0)]);
    check(&wait(&server, &ended("idle"), 1.0), &[(&of("connections"), 0.0)]);
}

#[test]
fn connections_that_are_sent_on_are_counted_while_they_last() {
    let echo = echo();
    let sent_on = |name: &str, lines: &str| format!("tcp://{name} {{\nlisten 127.0.0.1:0\n{lines}\n}}\n");
    // Nobody listens at the second one.
    let text = config("rules off\nrespond 200 \"before\"")
        + &sent_on("open.test", &format!("app {echo}"))
        + &sent_on("away.test", "app 127.0.66.9:9")
        + &sent_on("private.test", &format!("app {echo}\ndeny 127.0.0.1"));
    let server = Server::with(&text, &[]);
    let greeting = |name: &str| {
        let (mut bytes, name) = (Vec::new(), ServerName::try_from(name.to_owned()).unwrap());
        ClientConnection::new(client(false, false), name).unwrap().write_tls(&mut bytes).unwrap();
        bytes
    };
    let ended = |name: &str, end: &str| format!("jetgate_stream_connections_total{{site=\"tcp://{name}\",end=\"{end}\"}}");
    let of = |name: &str, what: &str| format!("jetgate_stream_{what}{{site=\"tcp://{name}\"}}");
    let [open, there, back] = ["connections", "received_bytes_total", "sent_bytes_total"].map(|what| of("open.test", what));

    // What has moved is known while the connection is open.
    let bytes = greeting("open.test");
    let mut stream = server.connect();
    stream.write_all(&bytes).unwrap();
    stream.read_exact(&mut vec![0; bytes.len()]).unwrap();
    let length = bytes.len() as f64;
    let all = wait(&server, &back, length);
    check(&all, &[(&open, 1.0), (&there, length), (&ended("open.test", "visitor"), 0.0), (&ended("away.test", "unreachable"), 0.0)]);

    // A change of the configuration goes on with the same numbers, also for a connection from before.
    let (is_done, said) = server.change(&text.replace("before", "after"));
    assert!(is_done, "{said}");
    check(&numbers(&server), &[(&open, 1.0), (&there, length)]);
    stream.write_all(b"more").unwrap();
    stream.read_exact(&mut [0; 4]).unwrap();
    drop(stream);
    let all = wait(&server, &ended("open.test", "visitor"), 1.0);
    check(&all, &[(&open, 0.0), (&there, length + 4.0), (&back, length + 4.0)]);

    for (name, end) in [("away.test", "unreachable"), ("private.test", "denied")] {
        let mut stream = server.connect();
        stream.write_all(&greeting(name)).unwrap();
        assert!(!matches!(stream.read(&mut [0]), Ok(1..)));
        let all = wait(&server, &ended(name, end), 1.0);
        check(&all, &[(&of(name, "connections"), 0.0), (&of(name, "received_bytes_total"), 0.0), (&of(name, "sent_bytes_total"), 0.0)]);
    }
}

#[test]
fn numbers_outlive_a_change_but_not_the_server() {
    let application = Application::start();
    let lines = |more: &str| config(&format!("rules off\napp http://{}\n{more}", application.address));
    let mut server = Server::with(&lines(""), &[]);
    (0..5).for_each(|_| assert_eq!(server.get("/10").0, 200));
    let (site, member) =
        ("site=\"example.org\",protocol=\"HTTP/1.1\",code=\"200\"", format!("application=\"{0}\",member=\"{0}\"", application.address));
    let requests = format!("jetgate_requests_total{{{site}}}");
    let answers = format!("jetgate_application_requests_total{{{member},code=\"200\"}}");
    let before = wait(&server, &requests, 5.0);
    check(&before, &[(&answers, 5.0)]);
    let (is_done, said) = server.change(&lines("header X-New yes"));
    assert!(is_done, "{said}");
    has(&ask(&server, "/10", ""), &["\r\nX-New: yes\r\n"]);
    let after = wait(&server, &answers, 6.0);
    assert!(after[&requests] >= 7.0, "{after:#?}");
    assert!(after["jetgate_configuration_timestamp_seconds"] >= before["jetgate_configuration_timestamp_seconds"]);
    // One that is refused changes nothing but this.
    assert!(!server.change(&lines("nonsense yes")).0);
    let refused = numbers(&server);
    check(&refused, &[("jetgate_configuration_accepted", 0.0)]);
    assert!(refused[&requests] > after[&requests], "{refused:#?}");
    assert!(server.change(&lines("")).0);
    check(&numbers(&server), &[("jetgate_configuration_accepted", 1.0)]);
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    let new = numbers(&server);
    assert!(new.get(&requests).is_none_or(|&number| number <= 1.0) && !new.contains_key(&answers), "{new:#?}");
}

/// The cores that each thread of a process may use, by its name.
fn cores(process: u32) -> BTreeMap<String, BTreeSet<String>> {
    let mut all: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in fs::read_dir(format!("/proc/{process}/task")).unwrap().flatten() {
        // One that has ended since its name was read has no cores any more.
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else { continue };
        let line = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default().trim().to_owned();
        all.entry(line("Name:")).or_default().insert(line("Cpus_allowed_list:"));
    }
    all
}

/// A worker has a core of its own if there are as many as cores. What it has others do for it may use all of them.
#[test]
fn helpers_are_not_bound_to_the_core_of_a_worker() {
    // SAFETY: the set is made of numbers, for which zeros are valid, and the calls write and read no more than its size. Only this thread is
    // bound, and what it starts.
    let is_bound = unsafe {
        let (mut own, mut two): (libc::cpu_set_t, libc::cpu_set_t) = (mem::zeroed(), mem::zeroed());
        let size = mem::size_of::<libc::cpu_set_t>();
        assert_eq!(libc::sched_getaffinity(0, size, &raw mut own), 0);
        let some = (0..libc::CPU_SETSIZE as usize).filter(|&core| libc::CPU_ISSET(core, &own)).take(2);
        some.for_each(|core| libc::CPU_SET(core, &mut two));
        libc::CPU_COUNT(&two) == 2 && libc::sched_setaffinity(0, size, &raw const two) == 0
    };
    if !is_bound {
        return;
    }
    let server = Server::with(&config("rules off\nfiles ."), &[("a.html", &"<p>One more line of a page.</p>\n".repeat(400))]);
    // Several visitors make a smaller form, and the best one after that.
    (0..40)
        .for_each(|_| has(&ask(&server, "/a.html", "Accept-Encoding: br, gzip, zstd\r\n"), &["HTTP/1.1 200 ", "\r\ncontent-encoding: "]));
    numbers(&server);
    let start = Instant::now();
    let all = loop {
        let all = cores(server.serving());
        if all.contains_key("numbers") && all.contains_key("smallest") || start.elapsed() > PATIENCE {
            break all;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let whole = &all["jetgate"];
    let bound: Vec<_> = all.iter().filter(|(name, cores)| !name.starts_with("worker") && *cores != whole).collect();
    assert!(bound.is_empty() && all.contains_key("numbers") && all.contains_key("smallest"), "{all:?}");
    assert!(
        all.iter().filter(|(name, _)| name.starts_with("worker")).flat_map(|(_, cores)| cores).all(|cores| !cores.contains(['-', ',']))
    );
}
