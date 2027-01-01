//! Checks what becomes of visitors who come through another server, which says who they are with the PROXY protocol.
mod common;

use common::{authority::*, *};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{BufReader, Read, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

const FIRST: &[u8] = b"PROXY TCP4 192.0.2.7 198.51.100.1 50007 443\r\n";
/// The same for visitors with IPv6, in the second version, with a field that says for which name they came.
const SECOND: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x21\x21\0\x2e\
    \x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x07\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x08\xc3\x57\x01\xbb\x02\0\x07example";
const SAYS: &str = "respond 200 \"{client} {client.port} {peer} {front.address} {front.port}\"";

fn start(lines: &str) -> Server {
    Server::with(&format!("example.org {{\nlisten 127.0.0.1:0 proxy\nrules off\n{lines}\n}}"), &[])
}

/// What somebody gets who begins with this.
fn come(server: &Server, start: &[u8], more: &str) -> String {
    go(server, start, "/", more)
}

fn go(server: &Server, start: &[u8], path: &str, more: &str) -> String {
    let mut stream = server.connect();
    stream.write_all(&[start, request(path, &format!("Connection: close\r\n{more}")).as_bytes()].concat()).unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    String::from_utf8(answer).unwrap()
}

#[test]
fn the_server_in_front_says_who_comes() {
    let server = start(&format!("{SAYS}\nlog who.log \"{{client}}\""));
    has(&come(&server, FIRST, ""), &["200 ", "\r\n\r\n192.0.2.7 50007 127.0.0.1 198.51.100.1 443"]);
    has(&come(&server, SECOND, ""), &["200 ", "\r\n\r\n2001:db8::7 50007 127.0.0.1 2001:db8::8 443"]);
    // It only wants to know whether somebody is there, or it does not know who comes.
    let itself = [&SECOND[..12], b"\x20\0\0\0"].concat();
    for start in [&itself[..], b"PROXY UNKNOWN\r\n"] {
        let answer = come(&server, start, "");
        has(&answer, &["200 ", "\r\n\r\n127.0.0.1 ", " 127.0.0.1 127.0.0.1 "]);
    }
    // What cannot be read is written down with the right address too.
    let mut stream = server.connect();
    stream.write_all(&[FIRST, b"GET\r\n\r\n"].concat()).unwrap();
    assert_eq!(next_head(&mut BufReader::new(stream)).0[9..12], *"400");
    let addresses = ["127.0.0.1", "127.0.0.1", "192.0.2.7", "192.0.2.7", "2001:db8::7"];
    let start = Instant::now();
    loop {
        // The workers write one after the other.
        let written = server.written("who.log", "");
        let mut lines: Vec<&str> = written.lines().collect();
        lines.sort_unstable();
        if lines == addresses {
            break;
        }
        assert!(start.elapsed() < PATIENCE, "{lines:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn it_may_come_in_pieces() {
    let server = start(SAYS);
    let mut stream = server.connect();
    stream.set_nodelay(true).unwrap();
    for piece in [&FIRST[..3], &FIRST[3..40], &FIRST[40..]] {
        stream.write_all(piece).unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    let mut stream = BufReader::new(stream);
    // It holds for all requests of the connection.
    for _ in 0..3 {
        stream.get_mut().write_all(request("/", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut stream), (200, b"192.0.2.7 50007 127.0.0.1 198.51.100.1 443".to_vec()));
    }
}

#[test]
fn nobody_gets_in_without_it() {
    let server = start("respond 200");
    for start in [&b""[..], b"PROXY TCP4 192.0.2.7 198.51.100.1 50007\r\n", b"\r\n\r\n\0\r\nQUIT\n\x31\x11\0\0"] {
        assert_eq!(come(&server, start, ""), "");
    }
    let line = format!("{}: 127.0.0.1 did not begin with the PROXY protocol, so its connection was closed. Have", server.address);
    assert!(server.logged(&line), "{}", server.log.lock().unwrap());
    assert_eq!(server.log.lock().unwrap().matches("did not begin with").count(), 1);
    has(&come(&server, FIRST, ""), &["200 "]);
}

#[test]
fn only_those_who_are_trusted_are_believed() {
    let says = "respond 200 \"{client}\"";
    let trusted = start(&format!("trust 127.0.0.0/8 from proxy\n{says}\n/in/* {{ allow 192.0.2.0/24 }}"));
    has(&come(&trusted, FIRST, ""), &["200 ", "\r\n\r\n192.0.2.7"]);
    for nobody in ["trust 10.0.0.0/8 from proxy", "trust none from proxy", "trust none"] {
        has(&come(&start(&format!("{nobody}\n{says}")), FIRST, ""), &["200 ", "\r\n\r\n127.0.0.1"]);
    }
    // The address that a stranger says to have reached counts as little as the one to come from.
    let reached = start("trust 10.0.0.0/8 from proxy\nrespond 200 \"{front.address} {front.port} {front.client}\"");
    has(&come(&reached, FIRST, ""), &["200 ", &format!("\r\n\r\n127.0.0.1 {} 192.0.2.7", reached.address.port())]);
    // Two servers stand in front. The outer one uses a header, and the inner one names the outer one.
    let both = start(&format!("trust 192.0.2.7 from X-Forwarded-For\n{says}"));
    has(&come(&both, FIRST, "X-Forwarded-For: 6.6.6.6, 203.0.113.9\r\n"), &["200 ", "\r\n\r\n203.0.113.9"]);
    has(&come(&both, SECOND, "X-Forwarded-For: 203.0.113.9\r\n"), &["200 ", "\r\n\r\n2001:db8::7"]);
    // Both kinds of the line hold beside each other, in any order. Nobody else may name the outer one.
    for (inner, client) in [("127.0.0.0/8", "203.0.113.9"), ("10.0.0.0/8", "127.0.0.1")] {
        let (front, header) = (format!("trust {inner} from proxy"), "trust 192.0.2.7 from X-Forwarded-For");
        for lines in [[&*front, header], [header, &*front]] {
            let server = start(&format!("{}\n{says}", lines.join("\n")));
            let answer = come(&server, FIRST, "X-Forwarded-For: 6.6.6.6, 203.0.113.9\r\n");
            has(&answer, &["200 ", &format!("\r\n\r\n{client}")]);
        }
    }
}

#[test]
fn it_stands_before_tls_and_before_http2() {
    let config = format!("site.test {{\nlisten 127.0.0.1:0 tls proxy\ncertificate a.pem a.key\nrules off\n{SAYS}\n}}");
    let server = Server::with(&config, &certificates());
    let visit = |start: &[u8], protocol: Option<&[u8]>| {
        let mut plain = client(false, false).as_ref().clone();
        plain.alpn_protocols = protocol.into_iter().map(<[u8]>::to_vec).collect();
        let name = ServerName::try_from("site.test").unwrap();
        let mut stream: TcpStream = server.connect();
        stream.write_all(start).unwrap();
        StreamOwned::new(ClientConnection::new(plain.into(), name).unwrap(), stream)
    };
    let mut stream = visit(SECOND, None);
    stream.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
    assert_eq!(next_answer(&mut BufReader::new(stream)).1, b"2001:db8::7 50007 127.0.0.1 2001:db8::8 443");
    // HTTP/2: its preface, no settings, and a request with fields from the static table.
    let mut stream = visit(FIRST, Some(b"h2"));
    let request =
        [&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\x0e\x01\x05\0\0\0\x01\x82\x87\x84\x41\x09site.test"[..]].concat();
    stream.write_all(&request).unwrap();
    let (mut all, wanted) = (Vec::new(), b"192.0.2.7 50007 127.0.0.1 198.51.100.1 443");
    while !all.windows(wanted.len()).any(|part| part == wanted) {
        let mut part = [0; 4096];
        let length = stream.read(&mut part).unwrap();
        assert!(length > 0, "{:?}", String::from_utf8_lossy(&all));
        all.extend_from_slice(&part[..length]);
    }
    // Who speaks HTTP at such a door is sent to the port of the server in front.
    let mut stream = server.connect();
    stream.write_all(&[FIRST, b"GET /a HTTP/1.1\r\nHost: site.test\r\n\r\n"].concat()).unwrap();
    let (head, _) = next_head(&mut BufReader::new(stream));
    assert!(head.contains(" 301 ") && head.contains("\r\nlocation: https://site.test/a\r\n"), "{head}");
}

#[test]
fn files_of_nginx_say_it_their_way() {
    let site = |lines: &str, says: &str| {
        let site = format!("listen 127.0.0.1:0 proxy_protocol; server_name example.org; modsecurity off; {lines} return 200 \"{says}\";");
        Server::with(&format!("events {{}}\nhttp {{\nserver {{ {site} }}\n}}\n"), &[])
    };
    let says = "$remote_addr $proxy_protocol_addr $proxy_protocol_port $realip_remote_addr $proxy_protocol_server_addr $proxy_protocol_server_port";
    let server = site("set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;", says);
    has(&come(&server, FIRST, ""), &["200 ", "\r\n\r\n192.0.2.7 192.0.2.7 50007 127.0.0.1 198.51.100.1 443"]);
    // A header counts as soon as the server that the connection comes from is trusted, whoever the PROXY protocol names.
    let server = site("set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;", "$remote_addr $proxy_protocol_addr");
    has(&come(&server, FIRST, "X-Forwarded-For: 6.6.6.6, 203.0.113.9\r\n"), &["200 ", "\r\n\r\n203.0.113.9 192.0.2.7"]);
    // Whom nobody trusts is taken for what they are, whatever they say. That decides about "allow" too.
    let application = Application::start();
    for lines in
        ["", "set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For;", "set_real_ip_from 10.0.0.0/8; real_ip_header proxy_protocol;"]
    {
        let server = site(lines, "$remote_addr $proxy_protocol_addr");
        has(&come(&server, FIRST, "X-Forwarded-For: 203.0.113.9\r\n"), &["200 ", "\r\n\r\n127.0.0.1 192.0.2.7"]);
        let inner = format!("allow 192.0.2.0/24; deny all; proxy_pass http://{};", application.address);
        let own = format!("listen 127.0.0.1:0 proxy_protocol; server_name example.org; modsecurity off; {lines} location / {{ {inner} }}");
        has(&come(&Server::with(&format!("events {{}}\nhttp {{\nserver {{ {own} }}\n}}\n"), &[]), FIRST, ""), &["403 "]);
    }
}

/// The address of the visitor may itself be one of those that are trusted, for example in the network of a company. What such a visitor has
/// written into the header stands before the address that the server in front has added.
#[test]
fn nobody_in_a_trusted_network_chooses_another_address() {
    let two = |said: &str| format!("X-Forwarded-For: {said}\r\n");
    let invented = [two("192.0.2.7, 10.0.0.5"), two("192.0.2.7") + &two("10.0.0.5")];
    let from = "set_real_ip_from 10.0.0.0/8; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;";
    for (word, is_let_in) in [("", false), ("real_ip_recursive off;", false), ("real_ip_recursive on;", true)] {
        let own = format!("listen 127.0.0.1:0; server_name example.org; modsecurity off; {from} {word}");
        let inner = "location / { allow 192.0.2.7; deny all; try_files /none =404; } location /who { return 200 \"$remote_addr.\"; }";
        let server = Server::with(&format!("events {{}}\nhttp {{\nserver {{ {own} {inner} }}\n}}\n"), &[]);
        for said in &invented {
            has(&ask(&server, "/", said), &[if is_let_in { "HTTP/1.1 404 " } else { "HTTP/1.1 403 " }]);
            has(&ask(&server, "/who", said), &["200 ", if is_let_in { "\r\n\r\n192.0.2.7." } else { "\r\n\r\n10.0.0.5." }]);
        }
        // One address is the last one too.
        has(&ask(&server, "/", &two("192.0.2.7")), &["HTTP/1.1 404 "]);
        has(&ask(&server, "/", &two("192.0.2.7, no address")), &["HTTP/1.1 403 "]);
    }
    // The own language goes on until somebody is not trusted, unless the line says otherwise.
    for (word, address) in [("", "192.0.2.7"), (" last", "10.0.0.5")] {
        let own = format!("trust 10.0.0.0/8 127.0.0.0/8 from X-Forwarded-For{word}\nrespond 200 {{client}}.");
        let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{own}\n}}"), &[]);
        invented.iter().for_each(|said| has(&ask(&server, "/", said), &["200 ", &format!("\r\n\r\n{address}.")]));
    }
}

/// A server that is trusted for public addresses only cannot make a visitor look like one from inside. The client is then the server that
/// has named the address.
#[test]
fn private_addresses_do_not_count_where_only_public_ones_are_trusted() {
    let says = "respond 200 {client}.";
    let inner = format!("/inside/* {{\ntrust 127.0.0.0/8 from X-Forwarded-For\n{says}\n}}");
    let start = |line: &str| Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{line}\n{says}\n{inner}\n}}"), &[]);
    let check = |line: &str, all: &[(&str, &str)]| {
        let server = start(line);
        for (said, client) in all {
            let answer = ask(&server, "/", &format!("X-Forwarded-For: {said}\r\n"));
            has(&answer, &["200 ", &format!("\r\n\r\n{client}.")]);
        }
        // Another line in a block inside has the word there.
        has(&ask(&server, "/inside/", "X-Forwarded-For: 10.1.2.3\r\n"), &["200 ", "\r\n\r\n10.1.2.3."]);
    };
    let all = [
        ("192.0.2.7", "192.0.2.7"),
        ("172.32.0.1", "172.32.0.1"),
        ("2001:db8::7", "2001:db8::7"),
        ("10.1.2.3", "127.0.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("169.254.169.254", "127.0.0.1"),
        ("172.16.0.1", "127.0.0.1"),
        ("192.168.1.1", "127.0.0.1"),
        ("::1", "127.0.0.1"),
        ("fd00::7", "127.0.0.1"),
        ("fe80::7", "127.0.0.1"),
        ("::ffff:10.1.2.3", "127.0.0.1"),
        ("192.0.2.7, 10.1.2.3", "127.0.0.1"),
        ("10.1.2.3, 192.0.2.7", "192.0.2.7"),
    ];
    check("trust 127.0.0.0/8 from X-Forwarded-For public", &all);
    check("trust 127.0.0.0/8 from X-Forwarded-For last public", &all);
    // The own load balancer may name visitors from inside, and the servers outside may not.
    let both = [
        ("10.1.2.3", "10.1.2.3"),
        ("10.1.2.3, 203.0.113.9", "203.0.113.9"),
        ("192.0.2.7, 203.0.113.9", "192.0.2.7"),
        ("192.0.2.7, 10.1.2.3", "10.1.2.3"),
    ];
    check("trust 203.0.113.0/24 from X-Forwarded-For public except 127.0.0.1", &both);
    // Whom a server outside has named may be invented, so the exception does not hold for it.
    let second = [("10.1.2.3, 198.51.100.5", "10.1.2.3"), ("10.1.2.3, 198.51.100.5, 203.0.113.9", "198.51.100.5")];
    check("trust 203.0.113.0/24 from X-Forwarded-For public except 127.0.0.1 198.51.100.5", &second);
    // The smaller network decides.
    check("trust 127.0.0.0/8 203.0.113.0/24 from X-Forwarded-For public except 127.0.0.1", &both);
    check("trust 127.0.0.1 from X-Forwarded-For public except 127.0.0.0/8 203.0.113.0/24", &all);
}

#[test]
fn a_trusted_server_says_which_protocol_the_visitor_uses() {
    let application = Application::start();
    let start = |lines: &str| {
        let own = format!("listen 127.0.0.1:0\nrules off\n{lines}\nheader X-Scheme {{scheme}}\napp {}", application.address);
        Server::with(&format!("example.org {{\n{own}\n}}"), &[])
    };
    // The address may stand in any header.
    for (trust, is_trusted) in [
        ("trust 127.0.0.0/8 from X-Forwarded-For", true),
        ("trust 127.0.0.0/8 from X-Real-IP", true),
        ("trust 10.0.0.0/8 from X-Forwarded-For", false),
        ("", false),
    ] {
        let server = start(trust);
        for (said, scheme) in [
            ("", "http"),
            ("X-Forwarded-Proto: https\r\n", "https"),
            ("X-Forwarded-Proto: HTTPS , http\r\n", "https"),
            ("X-Forwarded-Proto: http, https\r\n", "http"),
            ("X-Forwarded-Proto: https\r\nX-Forwarded-Proto: http\r\n", "https"),
            ("X-Forwarded-Proto: ftp, https\r\n", "http"),
            ("X-Forwarded-Proto: https://\r\n", "http"),
            ("X-Forwarded-Proto: \r\nX-Forwarded-Proto: https\r\n", "http"),
        ] {
            let scheme = if is_trusted { scheme } else { "http" };
            let answer = ask(&server, "/head", said).to_lowercase();
            has(&answer, &[&format!("x-scheme: {scheme}\r\n"), &format!("x-forwarded-proto: {scheme}\r\n")]);
            assert_eq!(answer.matches("x-forwarded-proto: ").count(), 1, "{answer}");
        }
    }
    // Whoever is asked whether a visitor may come in learns the same.
    let server = start(&format!("trust 127.0.0.0/8 from X-Forwarded-For\nask {}/status/200", application.address));
    has(&ask(&server, "/head", "X-Forwarded-Proto: https\r\n"), &["HTTP/1.1 200 "]);
    let heads = application.seen.lock().unwrap().clone();
    let asked = heads.iter().find(|head| head.starts_with("GET /status/200 ")).unwrap().to_lowercase();
    has(&asked, &["x-forwarded-proto: https\r\n", ": https://example.org/head\r\n"]);
}

/// The PROXY protocol also comes from servers that send the bytes of a visitor on as they are, with all that is said in them.
#[test]
fn only_the_line_for_a_header_is_about_the_protocol() {
    let https = "X-Forwarded-Proto: https\r\n";
    let alone = start("trust 127.0.0.0/8 from proxy\nrespond 200 {scheme}");
    has(&come(&alone, FIRST, https), &["200 ", "\r\n\r\nhttp"]);
    assert!(!come(&alone, FIRST, https).ends_with("https"));
    // With nginx, the line for the address says nothing about the protocol.
    let own = "listen 127.0.0.1:0;\nserver_name example.org;\nset_real_ip_from 127.0.0.0/8;\nreal_ip_header X-Forwarded-For;";
    let nginx = Server::with(&format!("http {{\nserver {{\n{own}\nreturn 200 \"$remote_addr $scheme.\";\n}}\n}}"), &[]);
    has(&ask(&nginx, "/", &format!("X-Forwarded-For: 192.0.2.7\r\n{https}")), &["200 ", "\r\n\r\n192.0.2.7 http."]);
}

#[test]
fn the_cache_keeps_what_was_said_for_another_protocol_apart() {
    let application = Application::start();
    let lines = "trust 192.0.2.7 from X-Forwarded-For\ncache 1m\nheader X-Cache {cache}";
    let server = start(&format!("{lines}\napp {}", application.address));
    let stranger = &b"PROXY TCP4 192.0.2.8 198.51.100.1 50007 443\r\n"[..];
    let https = "X-Forwarded-Proto: https\r\n";
    for (who, more, scheme) in [(stranger, https, "http"), (FIRST, https, "https"), (FIRST, "", "http"), (stranger, https, "http")] {
        let is_kept = (0..200).any(|_| {
            let answer = go(&server, who, "/head", more).to_lowercase();
            has(&answer, &["200 ", &format!("x-forwarded-proto: {scheme}\r\n")]);
            thread::sleep(Duration::from_millis(5));
            answer.contains("x-cache: hit\r\n")
        });
        assert!(is_kept, "{scheme}");
    }
    // Two pages are kept, and each was asked for with its own protocol.
    let heads = application.seen.lock().unwrap().clone();
    let count =
        |scheme: &str| heads.iter().filter(|head| head.to_lowercase().contains(&format!("x-forwarded-proto: {scheme}\r\n"))).count();
    assert_eq!((count("http"), count("https")), (1, 1), "{heads:?}");
}

#[test]
fn whoever_has_tls_in_front_is_not_sent_in_a_circle() {
    let start = |lines: &str| {
        let own = "listen 127.0.0.1:0 tls\nrules off\ncertificate a.pem a.key\ntrust 127.0.0.0/8 from X-Forwarded-For";
        Server::with(&format!("site.test {{\n{own}\n{lines}\nrespond 200 {{scheme}}\n}}"), &certificates())
    };
    let ask = |server: &Server, more: &str| {
        let head = format!("GET /a?b HTTP/1.1\r\nHost: site.test\r\n{more}Connection: close\r\n\r\n");
        String::from_utf8(server.send(&head)).unwrap()
    };
    // They speak http at a port for https, and are sent to the same address there.
    let server = start("");
    let place = format!("\r\nlocation: https://site.test:{}/a?b\r\n", server.address.port());
    for more in ["", "X-Forwarded-Proto: http\r\n"] {
        has(&ask(&server, more), &["HTTP/1.1 301 ", &place]);
    }
    has(&ask(&server, "X-Forwarded-Proto: https\r\n"), &["HTTP/1.1 200 ", "\r\n\r\nhttps"]);
    // The certificate of a visitor has stayed at the server in front, so nobody gets past the need for one.
    let strict = start("client-certificates a.pem");
    has(&ask(&strict, ""), &["HTTP/1.1 301 "]);
    has(&ask(&strict, "X-Forwarded-Proto: https\r\n"), &["HTTP/1.1 403 "]);
}
