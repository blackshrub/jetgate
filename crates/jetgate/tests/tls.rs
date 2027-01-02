//! Checks what visitors see who come over TLS. A small authority of our own signs the certificates, so clients check them for real.
mod common;

use common::{
    authority::*,
    origin::{Origin, check_stays, reply, shop, target},
    *,
};
use rustls::{
    ClientConfig, ClientConnection, StreamOwned,
    crypto::aws_lc_rs::{self, kx_group},
    pki_types::ServerName,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Stream = BufReader<StreamOwned<ClientConnection, TcpStream>>;

fn visit(server: &Server, name: &str, client: &Arc<ClientConfig>) -> Stream {
    let name = ServerName::try_from(name.to_owned()).unwrap();
    BufReader::new(StreamOwned::new(ClientConnection::new(client.clone(), name).unwrap(), server.connect()))
}

fn ask(stream: &mut Stream, target: &str, more: &str) -> (u16, String, Vec<u8>) {
    write!(stream.get_mut(), "GET {target} HTTP/1.1\r\nHost: site.test\r\n{more}\r\n").unwrap();
    answer(stream)
}

fn answer(stream: &mut impl BufRead) -> (u16, String, Vec<u8>) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(stream.read_line(&mut head).unwrap() > 0, "the connection ended inside a head: {head:?}");
    }
    let body = content(&head, stream).unwrap();
    (head[9..12].parse().unwrap(), head, body)
}

fn start(lines: &str, other: &str, files: &[(&str, &str)]) -> Server {
    two_sites(lines, other, files, true)
}

#[test]
fn everything_works_over_tls_too() {
    let application = Application::start();
    let big = "0123456789abcde\n".repeat(20_000);
    let lines = format!("files www\n /app/* app http://{}/", application.address);
    let server = start(&lines, "respond 200", &[("www/index.html", "home"), ("www/big.txt", &big)]);
    for is_old in [true, false] {
        let mut stream = visit(&server, "site.test", &client(is_old, false));
        // All on one connection.
        assert_eq!(ask(&mut stream, "/", "").2, b"home");
        assert!(ask(&mut stream, "/big.txt", "").2 == big.as_bytes());
        let (status, _, part) = ask(&mut stream, "/big.txt", "Range: bytes=100000-299999\r\n");
        assert!(status == 206 && part == big.as_bytes()[100_000..300_000]);
        assert!(ask(&mut stream, "/app/bytes/3000000", "").2 == body(3_000_000));
        assert!(ask(&mut stream, "/app/chunks/200000", "").2 == body(200_000));
        let sent = body(2_000_000);
        write!(stream.get_mut(), "POST /app/echo HTTP/1.1\r\nHost: site.test\r\nContent-Length: {}\r\n\r\n", sent.len()).unwrap();
        stream.get_mut().write_all(&sent).unwrap();
        assert!(answer(&mut stream).2 == sent);
        stream.get_mut().write_all(b"POST /app/echo HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        stream.get_mut().write_all(&chunked(&sent, 9_000)).unwrap();
        assert!(answer(&mut stream).2 == sent);
        // The application knows how the visitor came.
        assert!(application.saw("X-Forwarded-Proto: https"));
        // Two requests in one record.
        let two = "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n".repeat(2);
        stream.get_mut().write_all(two.as_bytes()).unwrap();
        assert_eq!((answer(&mut stream).2, answer(&mut stream).2), (b"home".to_vec(), b"home".to_vec()));
        // The server says that it ends the connection, so nobody can cut an answer short without being noticed.
        assert_eq!(ask(&mut stream, "/", "Connection: close\r\n").2, b"home");
        assert_eq!(stream.read(&mut [0; 9]).unwrap(), 0);
    }
}

/// Many programs send a small piece only once the one before has arrived. After the handshake they need a sign of that, or their
/// request waits 40 ms for the kernel to give one.
#[test]
fn a_visitor_hears_something_right_after_the_handshake() {
    let server = start("respond 200 hello", "", &[]);
    let name = ServerName::try_from("site.test").unwrap();
    let mut visitor = ClientConnection::new(client(false, false), name).unwrap();
    let mut socket = server.connect();
    while visitor.is_handshaking() {
        visitor.complete_io(&mut socket).unwrap();
    }
    visitor.write_tls(&mut socket).unwrap();
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    let count = visitor.read_tls(&mut socket).expect("the server says nothing before the first request");
    assert!(count > 0, "the server has closed the connection");

    let mut stream = BufReader::new(StreamOwned::new(visitor, socket));
    assert_eq!(ask(&mut stream, "/", "").0, 200);
}

/// A long answer is taken from the application in one large piece, a short one in a small piece, and one connection has all of them.
#[test]
fn answers_of_every_length_arrive_whole() {
    let size = |target: &str| target.rsplit('/').next().unwrap().parse().unwrap();
    let origin = Origin::new(move |head, _, stream| reply(stream, 200, "", &body(size(target(head)))));
    let sizes = [1, 70_000, 3_000, 19_968, 20_481, 65_536, 65_537, 69_000, 69_120, 500, 300_000, 1_000_000, 32_768];
    let texts = sizes.map(|size| (format!("www/{size}"), "0123456789abcde\n".repeat(size / 16 + 1)[..size].to_owned()));
    let files: Vec<_> = texts.iter().map(|(name, text)| (&name[..], &text[..])).collect();
    let server = start(&format!("/file/* files www\n /* app http://{}/", origin.address), "respond 200", &files);
    let mut stream = visit(&server, "site.test", &client(false, false));
    for _ in 0..3 {
        for (size, (_, text)) in sizes.iter().zip(&texts) {
            let (status, _, came) = ask(&mut stream, &format!("/app/{size}"), "");
            assert!(status == 200 && came == body(*size), "{size} from the application: {status}, {} bytes", came.len());
            let (status, _, came) = ask(&mut stream, &format!("/file/{size}"), "");
            assert!(status == 200 && came == text.as_bytes(), "{size} from a file: {status}, {} bytes", came.len());
        }
    }
}

#[test]
fn a_tunnel_goes_through_tls() {
    let application = Application::start();
    let server = start(&format!("app {}", application.address), "respond 200", &[]);
    let mut stream = visit(&server, "site.test", &client(false, false));
    stream.get_mut().write_all(b"GET /upgrade HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: own\r\n\r\n").unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(stream.read_line(&mut head).unwrap() > 0);
    }
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    let mut said = Vec::new();
    stream.get_mut().write_all(b"over tls").unwrap();
    stream.get_mut().conn.send_close_notify();
    stream.get_mut().flush().unwrap();
    stream.read_to_end(&mut said).unwrap();
    assert!(said.windows(8).any(|part| part == b"OVER TLS"), "{:?}", String::from_utf8_lossy(&said));
}

#[test]
fn each_site_has_its_own_certificate_and_rules() {
    let lines = "respond 200 \"{tls} {tls.cipher} {tls.name} {tls.resumed} {tls.client} {scheme}\"";
    let server = start(lines, "client-certificates root.pem\n respond 200 \"{tls.client} {tls.client.name} {tls.client.issuer}\"", &[]);
    let plain = client(false, false);
    let mut stream = visit(&server, "site.test", &plain);
    let (_, _, said) = ask(&mut stream, "/", "");
    assert_eq!(String::from_utf8(said).unwrap(), "TLSv1.3 TLS_AES_128_GCM_SHA256 site.test . NONE https");
    // The visitor goes on where it stopped, without another full handshake.
    let mut again = visit(&server, "site.test", &plain);
    assert_eq!(String::from_utf8(ask(&mut again, "/", "").2).unwrap(), "TLSv1.3 TLS_AES_128_GCM_SHA256 site.test r NONE https");
    let mut old = visit(&server, "site.test", &client(true, false));
    assert_eq!(String::from_utf8(ask(&mut old, "/", "").2).unwrap(), "TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256 site.test . NONE https");
    // The other site wants to know who comes. Nobody gets in through the door of the first one.
    let to_other = "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n";
    stream.get_mut().write_all(to_other.as_bytes()).unwrap();
    assert_eq!(answer(&mut stream).0, 421);
    let mut unknown = visit(&server, "other.test", &plain);
    let sent = unknown.get_mut().write_all(to_other.as_bytes()).and_then(|()| unknown.read_line(&mut String::new()));
    assert!(sent.is_err(), "{sent:?}");
    let mut known = visit(&server, "other.test", &client(false, true));
    known.get_mut().write_all(to_other.as_bytes()).unwrap();
    let (status, _, said) = answer(&mut known);
    assert_eq!((status, &*said), (200, &b"SUCCESS CN=visitor CN=Middle"[..]));
}

#[test]
fn a_page_for_a_certificate_is_not_for_visitors_without_one() {
    let house = Origin::new(|head, _, stream| {
        let is_known = head.contains("X-Client: SUCCESS CN=visitor\r\n");
        reply(stream, 200, "Cache-Control: public, max-age=600\r\n", if is_known { b"secret" } else { b"public" });
    });
    for (key, is_kept) in [("", false), ("cache-key {host}{uri}{tls.client.print}", true)] {
        let app = format!(
            "app-header X-Client \"{{tls.client}} {{tls.client.name}}\"\ncache 10m\nheader X-Cache {{cache}}\napp {}",
            house.address
        );
        let server = start("respond 200 a", &format!("client-certificates root.pem optional\n{key}\n{app}"), &[]);
        let (known, unknown) = (client(false, true), client(false, false));
        for (who, said, is_hit) in [
            (&known, "secret", false),
            (&known, "secret", is_kept),
            (&unknown, "public", false),
            (&unknown, "public", true),
            (&known, "secret", is_kept),
        ] {
            let mut stream = visit(&server, "other.test", who);
            stream.get_mut().write_all(b"GET /me HTTP/1.1\r\nHost: other.test\r\n\r\n").unwrap();
            let (status, head, body) = answer(&mut stream);
            assert_eq!((status, &*String::from_utf8(body).unwrap()), (200, said), "{key}");
            assert_eq!(head.contains("X-Cache: HIT\r\n"), is_hit, "{key} {said}: {head}");
        }
    }
}

#[test]
fn a_new_list_of_revoked_certificates_needs_no_reload() {
    let list = list_of_revoked(&[]);
    let files = [("middle.pem", &*authority().middle.0), ("revoked.pem", &*list)];
    let server = start("respond 200 a", "client-certificates middle.pem revoked revoked.pem\n respond 200 b", &files);
    let own = client(false, true);
    let ask = || {
        let mut stream = visit(&server, "other.test", &own);
        let sent = stream.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
        sent.and_then(|()| stream.read_line(&mut String::new()))
    };
    let put = |list: &str| fs::write(server.folder.join("revoked.pem"), list).unwrap();
    assert!(ask().is_ok_and(|length| length > 0));
    put(&list_of_revoked(&["visitor"]));
    // Otherwise the server looks once a minute.
    server.say("certificates");
    assert!(server.logged("revoked.pem is in use."));
    // The visitor has a ticket from before, which does not help.
    assert!(ask().is_err());
    put("nothing");
    server.say("certificates");
    // Somebody could still be writing.
    assert!(!server.log.lock().unwrap().contains("revoked.pem cannot be used"));
    server.say("certificates");
    assert!(server.logged("revoked.pem cannot be used, so what was there before still counts"));
    assert!(ask().is_err());
    let (is_done, said) = server.say("reload");
    assert!(!is_done && said.contains("There is no list of revoked certificates in the file "), "{said}");
}

#[test]
fn a_certificate_of_a_visitor_lets_nobody_in_after_its_end() {
    let server = start("respond 200 a", "client-certificates root.pem\n respond 200 \"{tls.client.name}{tls.resumed}\"", &[]);
    let second = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let get = |stream: &mut Stream| {
        stream.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n").unwrap();
        answer(stream)
    };
    for is_old in [false, true] {
        // A busy machine may need longer for two visits than the certificate is good.
        let (own, mut open, end) = [3, 20, 90]
            .into_iter()
            .find_map(|seconds| {
                let begin = second();
                let shown = signed_for(&["visitor"], -60, seconds);
                let end = second() + seconds as u64;
                let own = client_showing(aws_lc_rs::default_provider(), is_old, Some(&shown));
                let said = ["CN=visitor.", "CN=visitorr"].map(|wanted| {
                    let mut stream = visit(&server, "other.test", &own);
                    let sent = stream.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
                    sent.is_ok().then(|| (answer(&mut stream), wanted, stream))
                });
                if second() > begin + seconds as u64 {
                    return None;
                }
                let [_, last] = said.map(|visit| {
                    let ((status, head, body), wanted, stream) = visit.unwrap();
                    assert_eq!((status, &*String::from_utf8(body).unwrap()), (200, wanted));
                    assert!(!head.to_lowercase().contains("connection: close"), "{head}");
                    stream
                });
                Some((own, last, end))
            })
            .unwrap();
        while second() <= end {
            thread::sleep(Duration::from_millis(50));
        }
        // The server takes the time from a clock of the kernel that can be a few milliseconds behind.
        thread::sleep(Duration::from_millis(50));
        // The visitor has a ticket from before, which does not help.
        let mut late = visit(&server, "other.test", &own);
        let sent = late.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
        assert!(sent.and_then(|()| late.read_line(&mut String::new())).is_err(), "{is_old}");
        // An open connection gets one more answer at most.
        let (status, head, _) = get(&mut open);
        assert!(status == 200 && head.to_lowercase().contains("connection: close"), "{head}");
        assert_eq!(open.read_to_end(&mut Vec::new()).unwrap(), 0);
    }
}

#[test]
fn a_new_certificate_is_used_after_a_change() {
    let config =
        |word: &str| format!("site.test {{\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200 {word}\n}}\n");
    let trusting = client(false, false);
    let shown = |stream: &Stream| stream.get_ref().conn.peer_certificates().unwrap()[0].as_ref().to_vec();
    let mut server = Server::with(&config("one"), &certificates());
    let mut before = visit(&server, "site.test", &trusting);
    assert_eq!(ask(&mut before, "/", "").2, b"one");
    // Another certificate for the same name is in the same files now.
    let (chain, key) = signed_again("site.test");
    fs::write(server.folder.join("a.pem"), chain).unwrap();
    assert!(!server.change(&config("two")).0, "the key belongs to the certificate before");
    assert_eq!(ask(&mut before, "/", "").2, b"one");
    fs::write(server.folder.join("a.key"), key).unwrap();
    assert_eq!(server.change(&config("two")), (true, server.say("reload").1));
    let mut after = visit(&server, "site.test", &client(false, false));
    assert_eq!((ask(&mut after, "/", "").2, ask(&mut before, "/", "").2), (b"two".to_vec(), b"two".to_vec()));
    assert_ne!(shown(&before), shown(&after));
    // Whoever knows the server from before goes on without another whole handshake.
    let mut again = visit(&server, "site.test", &trusting);
    assert_eq!(ask(&mut again, "/", "").2, b"two");
    assert_eq!(again.get_ref().conn.handshake_kind(), Some(rustls::HandshakeKind::Resumed));

    // Each of them gets its answer at the end, and a word that it is over.
    server.signal(libc::SIGTERM);
    for mut stream in [before, after, again] {
        assert_eq!(stream.read(&mut [0; 9]).unwrap(), 0);
    }
    assert_eq!(server.ended().0, Some(0));
}

#[test]
fn visitors_come_back_quickly_after_a_restart() {
    let config = |word: &str| {
        format!(
            "site.test {{\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200 \"{word} {{tls.resumed}}\"\n}}\n"
        )
    };
    let text = |stream: &mut Stream| String::from_utf8(ask(stream, "/", "").2).unwrap();
    for is_old in [false, true] {
        let mut server = Server::with(&config("one"), &certificates());
        let known = client(is_old, false);
        let mut before = visit(&server, "site.test", &known);
        assert_eq!(text(&mut before), "one .");
        for word in ["two", "three"] {
            server.write(&config(word));
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
            // No other server has the keys, so this one has to have got them.
            assert_eq!(text(&mut visit(&server, "site.test", &known)), format!("{word} r"));
        }
        assert_eq!(text(&mut before), "one .");
        assert_eq!(before.read(&mut [0; 9]).unwrap(), 0);
    }
}

#[test]
fn an_old_line_of_nginx_does_not_take_the_safe_key_exchange_away() {
    let authority = authority();
    let site = "listen 127.0.0.1:0 ssl; ssl_certificate a.pem; ssl_certificate_key a.key; return 200 \"$ssl_curve $ssl_protocol\";";
    let file =
        format!("events {{}}\nhttp {{\n server {{\n server_name site.test; ssl_ecdh_curve X25519:prime256v1:secp384r1; {site}\n }}\n}}\n");
    let own = [("a.pem", &*authority.signed[0].0), ("a.key", &*authority.signed[0].1)];
    let server = Server::with(&file, &own);
    // As a browser of today does it: first the safe one, then the curves.
    let mut stream = visit(&server, "site.test", &client_with(&[kx_group::X25519MLKEM768, kx_group::X25519], false, false));
    assert_eq!(String::from_utf8(ask(&mut stream, "/", "").2).unwrap(), "X25519MLKEM768 TLSv1.3");
    let mut stream = visit(&server, "site.test", &client_with(&[kx_group::X25519], false, false));
    assert_eq!(String::from_utf8(ask(&mut stream, "/", "").2).unwrap(), "X25519 TLSv1.3");
}

#[test]
fn a_site_can_demand_the_safe_key_exchange() {
    let server = start("tls quantum-safe\n respond 200 \"{tls.group} {tls.quantum}\"", "respond 200 \"{tls.group} {tls.quantum}\"", &[]);
    let today = client_with(&[kx_group::X25519MLKEM768, kx_group::X25519], false, false);
    let strongest = client_with(&[kx_group::SECP384R1MLKEM1024], false, false);
    let old = client_with(&[kx_group::X25519], false, false);
    let ask_other = |name: &str, client: &Arc<ClientConfig>| {
        let mut stream = visit(&server, name, client);
        write!(stream.get_mut(), "GET / HTTP/1.1\r\nHost: {name}\r\n\r\n").ok()?;
        stream.fill_buf().ok()?;
        Some(String::from_utf8(answer(&mut stream).2).unwrap())
    };
    assert_eq!(ask_other("site.test", &today).unwrap(), "X25519MLKEM768 yes");
    assert_eq!(ask_other("site.test", &strongest).unwrap(), "SecP384r1MLKEM1024 yes");
    assert_eq!(ask_other("site.test", &old), None);
    assert_eq!(ask_other("other.test", &old).unwrap(), "X25519 no");
    assert_eq!(ask_other("other.test", &client(true, false)).unwrap().split(' ').next_back(), Some("no"));
}

#[test]
fn whoever_speaks_http_at_a_port_for_https_is_told_where_to_go() {
    let server = start("header Strict-Transport-Security max-age=63072000\n respond 200", "respond 200", &[]);
    let head = String::from_utf8(server.send("GET /a?b HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")).unwrap();
    let place = format!("https://site.test:{}/a?b", server.address.port());
    assert!(head.starts_with("HTTP/1.1 301 ") && head.contains(&format!("\r\nlocation: {place}\r\n")), "{head}");
    // What the site says about its answers is for those over TLS.
    assert!(!head.contains("trict-"), "{head}");
}

#[test]
fn a_handshake_may_come_in_small_pieces_but_not_forever() {
    let server = start("timeout head 1s\n respond 200 slow", "respond 200", &[]);
    let mut connection = ClientConnection::new(client(false, false), ServerName::try_from("site.test").unwrap()).unwrap();
    let mut stream = server.connect();
    stream.set_nodelay(true).unwrap();
    connection.writer().write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
    let mut said = Vec::new();
    while !said.ends_with(b"slow") {
        let mut out = Vec::new();
        while connection.wants_write() {
            connection.write_tls(&mut out).unwrap();
        }
        out.chunks(7).for_each(|piece| stream.write_all(piece).unwrap());
        assert!(connection.read_tls(&mut stream).unwrap() > 0);
        connection.process_new_packets().unwrap();
        let _ = connection.reader().read_to_end(&mut said);
    }
    // Whoever says nothing, or only the start of a greeting, has to leave.
    for start in [&b""[..], b"\x16\x03\x01\x02\x00\x01"] {
        let (mut stream, since) = (server.connect(), Instant::now());
        stream.write_all(start).unwrap();
        let _ = stream.read(&mut [0; 9]);
        assert!(since.elapsed() < Duration::from_secs(8), "{start:?}");
    }
    // What is no greeting at all gets an alert.
    let mut stream = server.connect();
    stream.write_all(b"\x17\x03\x03\x00\x05hello").unwrap();
    let mut alert = Vec::new();
    let _ = stream.read_to_end(&mut alert);
    assert_eq!(alert.first(), Some(&0x15), "{alert:?}");
}

#[test]
fn many_visitors_come_at_once() {
    let server = start("files www", "respond 200", &[("www/page", &"page ".repeat(9_000))]);
    let clients = [client(false, false), client(true, false)];
    thread::scope(|scope| {
        for number in 0..24 {
            let (server, client) = (&server, &clients[number % 2]);
            scope.spawn(move || {
                for _ in 0..10 {
                    let mut stream = visit(server, "site.test", client);
                    (0..3).for_each(|_| assert!(ask(&mut stream, "/page", "").2 == "page ".repeat(9_000).as_bytes()));
                }
            });
        }
    });
}

#[test]
fn mistakes_name_the_line_and_the_file() {
    let authority = authority();
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mistakes-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let [a, b, _] = &authority.signed[..] else { unreachable!() };
    for (name, text) in [("a.pem", &a.0), ("b.key", &b.1)] {
        fs::write(folder.join(name), text).unwrap();
    }
    let place = folder.join("jetgate.conf");
    for (files, wanted) in [("a.pem a.key", "a.key"), ("a.pem b.key", "b.key"), ("b.key a.pem", "b.key")] {
        fs::write(&place, format!("site.test {{\n    listen 127.0.0.1:0 tls\n    certificate {files}\n    respond 200\n}}\n")).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg(&place).output().unwrap();
        let said = String::from_utf8(result.stderr).unwrap();
        println!("{said}");
        assert!(!result.status.success() && said.contains("jetgate.conf:3") && said.contains(wanted), "{said}");
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_visitor_stays_with_one_application_over_tls_too() {
    let (origins, server) = shop("site.test {\n listen 127.0.0.1:0 tls\n certificate a.pem a.key", &certificates());
    let client = client(false, false);
    check_stays(&origins, "; Secure", &|fields| {
        let lines: String = fields.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
        let (status, head, body) = ask(&mut visit(&server, "site.test", &client), "/stay", &lines);
        let status = (":status".to_owned(), status.to_string());
        let fields = head.lines().filter_map(|line| line.split_once(": ")).map(|(name, value)| (name.to_lowercase(), value.to_owned()));
        Answer { head: [status].into_iter().chain(fields).collect(), body, ..Answer::default() }
    });
}

/// What visitors get from both sites, or nothing where they do not get in. Everybody asks over a connection of their own.
fn both(server: &Server, client: &Arc<ClientConfig>) -> [Option<u16>; 2] {
    ["site.test", "other.test"].map(|name| {
        let (mut stream, mut line) = (visit(server, name, client), String::new());
        write!(stream.get_mut(), "GET / HTTP/1.1\r\nHost: {name}\r\n\r\n").ok()?;
        stream.read_line(&mut line).ok().filter(|length| *length > 0).map(|_| line[9..12].parse().unwrap())
    })
}

fn start_again(server: &mut Server) {
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
}

#[test]
fn a_start_goes_on_without_the_certificate_of_one_site() {
    let mut server = start("respond 200 a", "respond 200 b", &[]);
    let plain = client(false, false);
    let (all, one) = ([Some(200); 2], [Some(200), None]);
    assert_eq!(both(&server, &plain), all);
    let key = server.folder.join("b.key");
    let good = fs::read(&key).unwrap();
    // A hole takes no place on the disk. Nothing of it gets into the memory of the server.
    fs::File::create(&key).unwrap().set_len(1 << 40).unwrap();
    let (is_done, said) = server.say("reload");
    assert!(!is_done && said.contains("b.key cannot be read: it has more than 4 MB"), "{said}");
    fs::remove_file(&key).unwrap();
    assert!(Command::new("mkfifo").arg(&key).status().unwrap().success());
    // A running server has the key, so nothing takes its place that has not. Nobody waits for the pipe.
    for (is_done, said) in [server.say("reload"), server.restart()] {
        assert!(!is_done && said.contains("b.key cannot be read: it is not a plain file"), "{said}");
    }
    assert_eq!(both(&server, &plain), all);

    // Without this server, the one site that lacks something is no reason to have none.
    start_again(&mut server);
    let then = "b.key cannot be read: it is not a plain file. Put the file itself there, and no folder, pipe or device. \
                Until that is right, visitors do not get this certificate, and a site without another one lets nobody in.";
    assert!(server.logged(then), "{}", server.log.lock().unwrap());
    assert_eq!(both(&server, &plain), one);
    let check = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(server.folder.join("jetgate.conf")).output().unwrap();
    assert!(!check.status.success());
    // It had no key before this either.
    let (is_done, said) = server.say("reload");
    assert!(is_done && said.contains("lets nobody in."), "{said}");
    assert_eq!(both(&server, &plain), one);

    // The right key needs no reload. From then on the server has it, and does not give it away.
    fs::remove_file(&key).unwrap();
    fs::write(&key, good).unwrap();
    server.say("certificates");
    assert!(server.logged("There is a new certificate in "));
    assert_eq!(both(&server, &plain), all);
    fs::remove_file(&key).unwrap();
    assert!(!server.say("reload").0);
    assert_eq!(both(&server, &plain), all);
}

#[test]
fn nobody_comes_in_while_the_authorities_of_visitors_are_missing() {
    let mut server = start("respond 200 a", "client-certificates root.pem\n respond 200 b", &[]);
    let (known, plain) = (client(false, true), client(false, false));
    let (all, one) = ([Some(200); 2], [Some(200), None]);
    assert_eq!((both(&server, &known), both(&server, &plain)), (all, one));
    let roots = server.folder.join("root.pem");
    let good = fs::read(&roots).unwrap();
    // It looks like a certificate, and only what reads it notices.
    fs::write(&roots, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
    assert!(!server.say("reload").0);
    start_again(&mut server);
    assert!(server.logged("Until that is right, nobody gets in here."), "{}", server.log.lock().unwrap());
    for _ in 0..2 {
        assert_eq!((both(&server, &known), both(&server, &plain)), (one, one));
        // The door of the other site is none for this one.
        let mut stream = visit(&server, "site.test", &known);
        stream.get_mut().write_all(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n").unwrap();
        assert_eq!(answer(&mut stream).0, 421);
        // The certificate of the site itself is good, and is looked at again. That opens nothing.
        server.say("certificates");
        assert!(server.say("reload").0);
    }
    fs::write(&roots, "nothing else").unwrap();
    server.say("certificates");
    assert!(server.logged("root.pem cannot be used either."), "{}", server.log.lock().unwrap());
    fs::write(&roots, good).unwrap();
    server.say("certificates");
    assert!(server.logged("root.pem is in use."), "{}", server.log.lock().unwrap());
    assert_eq!((both(&server, &known), both(&server, &plain)), (all, one));
}
