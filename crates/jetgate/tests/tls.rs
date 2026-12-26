//! Checks what visitors see who come over TLS. A small authority of our own signs the certificates, so clients check them for real.
mod common;

use common::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs, aws_lc_rs::kx_group},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    version::{TLS12, TLS13},
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::Command,
    sync::{Arc, OnceLock},
    thread,
    time::{Duration, Instant},
};

const NAMES: [&str; 3] = ["site.test", "other.test", "visitor"];

/// Our own authority.
struct Authority {
    root: String,
    /// A chain and a key for each name.
    signed: Vec<(String, String)>,
}

fn authority() -> &'static Authority {
    static MADE: OnceLock<Authority> = OnceLock::new();
    MADE.get_or_init(|| {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("authority-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let openssl = |line: &str| {
            let result =
                Command::new("openssl").current_dir(&folder).args(line.split(' ')).output().expect("openssl is needed for this test");
            assert!(result.status.success(), "openssl {line}: {}", String::from_utf8_lossy(&result.stderr));
        };
        fs::write(folder.join("conf"), "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
        fs::write(folder.join("ca"), "basicConstraints=critical,CA:TRUE\n").unwrap();
        let new = "req -config conf -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256";
        openssl(&format!("{new} -x509 -days 30 -subj /CN=Root -addext basicConstraints=critical,CA:TRUE -keyout root.key -out root"));
        openssl(&format!("{new} -subj /CN=Middle -keyout middle.key -out middle.csr"));
        openssl("x509 -req -in middle.csr -CA root -CAkey root.key -CAcreateserial -days 30 -extfile ca -out middle");
        let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap();
        let sign = |name: &&str| {
            fs::write(folder.join("names"), format!("subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\n")).unwrap();
            openssl(&format!("{new} -subj /CN={name} -keyout {name}.key -out {name}.csr"));
            openssl(&format!("x509 -req -in {name}.csr -CA middle -CAkey middle.key -CAcreateserial -days 30 -extfile names -out {name}"));
            (read(name) + &read("middle"), read(&format!("{name}.key")))
        };
        let made = Authority { signed: NAMES.iter().map(sign).collect(), root: read("root") };
        fs::remove_dir_all(folder).unwrap();
        made
    })
}

/// A client that trusts our authority. It can have a certificate of its own.
fn client(is_old: bool, own: bool) -> Arc<ClientConfig> {
    client_with(aws_lc_rs::DEFAULT_KX_GROUPS, is_old, own)
}

/// The same with these groups for the key exchange.
fn client_with(groups: &[&'static dyn SupportedKxGroup], is_old: bool, own: bool) -> Arc<ClientConfig> {
    let authority = authority();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(authority.root.as_bytes()).unwrap()).unwrap();
    let provider = CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider));
    let builder = builder.with_protocol_versions(&[if is_old { &TLS12 } else { &TLS13 }]).unwrap();
    let config = builder.with_root_certificates(roots);
    let (chain, key) = &authority.signed[2];
    let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    Arc::new(if own { config.with_client_auth_cert(chain, key).unwrap() } else { config.with_no_client_auth() })
}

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

/// A server with a certificate for each of the two sites.
fn start(lines: &str, other: &str, files: &[(&str, &str)]) -> Server {
    let authority = authority();
    let listen = "listen 127.0.0.1:0 tls\n rules off";
    let config = format!(
        "site.test {{\n {listen}\n certificate a.pem a.key\n {lines}\n}}\nother.test {{\n {listen}\n certificate b.pem b.key\n {other}\n}}\n"
    );
    let [a, b, _] = &authority.signed[..] else { unreachable!() };
    let own = [("a.pem", &*a.0), ("a.key", &*a.1), ("b.pem", &*b.0), ("b.key", &*b.1), ("root.pem", &*authority.root)];
    Server::with(&config, &own.iter().chain(files).copied().collect::<Vec<_>>())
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
    let server = start("respond 200", "respond 200", &[]);
    let head = String::from_utf8(server.send("GET /a?b HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")).unwrap();
    let place = format!("https://site.test:{}/a?b", server.address.port());
    assert!(head.starts_with("HTTP/1.1 301 ") && head.contains(&format!("\r\nlocation: {place}\r\n")), "{head}");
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
        assert!(since.elapsed() < Duration::from_secs(4), "{start:?}");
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
