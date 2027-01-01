//! Checks applications behind https, against a TLS server of the test's own.
mod common;

use common::{
    authority::{authority, list_of_revoked, two_sites},
    *,
};
use rustls::{
    HandshakeKind, ServerConfig, ServerConnection, StreamOwned,
    crypto::aws_lc_rs::{default_provider, sign::any_supported_type},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::{CertifiedKey, SingleCertAndKey},
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

const LARGE: usize = 20_000_000;
const UPLOAD: usize = 5_000_000;

type Visitor = BufReader<TcpStream>;

/// Answers with what `about` says of the connection, unless the end of the path asks for something else.
fn serve<S: Read + Write>(stream: S, about: impl Fn(&S) -> String) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if stream.read_line(&mut head)? == 0 {
                return Ok(());
            }
        }
        let has_body = ["content-length:", "transfer-encoding:"].iter().any(|name| head.to_ascii_lowercase().contains(name));
        let came = if has_body { content(&head, &mut stream)? } else { Vec::new() };
        let about = about(stream.get_ref()).into_bytes();
        let (more, answer) = match head.split(' ').nth(1).and_then(|target| target.rsplit('/').next()) {
            Some("large") => ("", body(LARGE)),
            Some("upload") => ("", (came == body(UPLOAD)).to_string().into_bytes()),
            Some("last") => ("Connection: close\r\n", about),
            Some("socket") => {
                stream.get_mut().write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")?;
                let mut line = String::new();
                while stream.read_line(&mut line)? > 0 {
                    stream.get_mut().write_all(line.to_uppercase().as_bytes())?;
                    line.clear();
                }
                return Ok(());
            }
            _ => ("", about),
        };
        let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{more}\r\n", answer.len()).into_bytes();
        out.extend(answer);
        stream.get_mut().write_all(&out)?;
        if !more.is_empty() {
            return Ok(());
        }
    }
}

/// An application that speaks TLS if it gets a certificate.
fn application(pair: Option<&(String, String)>) -> String {
    let config = pair.map(|(chain, key)| {
        let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let builder = ServerConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions();
        // It does not matter here whether they fit.
        let pair = SingleCertAndKey::from(CertifiedKey::new(chain, any_supported_type(&key).unwrap()));
        let mut config = builder.unwrap().with_no_client_auth().with_cert_resolver(Arc::new(pair));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            let (stream, config) = (stream.unwrap(), config.clone());
            stream.set_nodelay(true).unwrap();
            thread::spawn(move || match config {
                None => serve(stream, |_| format!("connection {number}")),
                Some(config) => serve(StreamOwned::new(ServerConnection::new(config).unwrap(), stream), |stream| {
                    let name = stream.conn.server_name().unwrap_or("nobody");
                    let is_resumed = stream.conn.handshake_kind() == Some(HandshakeKind::Resumed);
                    let protocol = String::from_utf8_lossy(stream.conn.alpn_protocol().unwrap_or_default()).into_owned();
                    format!("connection {number} for {name}, {}, {protocol}", if is_resumed { "resumed" } else { "new" })
                }),
            });
        }
    });
    address
}

/// Something that listens and does not know TLS.
fn no_tls() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        }
    });
    address
}

/// A certificate that an application has made for itself, as many do.
fn self_made(name: &str) -> (String, String) {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("self-made-{}-{:?}", std::process::id(), thread::current().id()));
    fs::create_dir_all(&folder).unwrap();
    let line = format!(
        "req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 30 -subj /CN={name} -addext subjectAltName=DNS:{name} \
         -keyout key -out chain"
    );
    let made = Command::new("openssl").current_dir(&folder).args(line.split_whitespace()).output().unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let read = |name| fs::read_to_string(folder.join(name)).unwrap();
    let pair = (read("chain"), read("key"));
    let _ = fs::remove_dir_all(&folder);
    pair
}

/// The same in the form of 1988, which older tools and scripts still write.
fn self_made_in_the_old_form(name: &str) -> (String, String) {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("old-form-{}-{:?}", std::process::id(), thread::current().id()));
    fs::create_dir_all(&folder).unwrap();
    let asked = format!("req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj /CN={name} -keyout key -out asked");
    for line in [&*asked, "x509 -req -in asked -signkey key -days 30 -out chain"] {
        let made = Command::new("openssl").current_dir(&folder).args(line.split_whitespace()).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    }
    let read = |name| fs::read_to_string(folder.join(name)).unwrap();
    let pair = (read("chain"), read("key"));
    let _ = fs::remove_dir_all(&folder);
    pair
}

#[test]
fn any_certificate_is_really_any() {
    let address = application(Some(&self_made_in_the_old_form("old.test")));
    let server = Server::answering(&format!("app https://{address}\napp-certificate any"), None);
    let (status, body) = ask(&mut visitor(&server), "/");
    assert!(status == 200 && body.contains("connection 0"), "{status} {body}");
}

/// The file with our own authority.
fn root() -> String {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("root-{}-{:?}.pem", std::process::id(), thread::current().id()));
    fs::write(&path, &authority().root).unwrap();
    path.display().to_string()
}

fn visitor(server: &Server) -> Visitor {
    BufReader::new(server.connect())
}

fn ask(visitor: &mut Visitor, target: &str) -> (u16, String) {
    visitor.get_mut().write_all(request(target, "").as_bytes()).unwrap();
    let (status, body) = next_answer(visitor);
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn block(path: &str, address: &str, certificate: &str) -> String {
    format!("{path}/* {{\n  app https://{address}/\n  app-certificate {certificate}\n}}\n")
}

#[test]
fn everything_goes_through_over_a_kept_connection() {
    let address = application(Some(&self_made("self.test")));
    let server = Server::answering(&format!("app https://{address}\napp-certificate any"), None);
    let mut visitor = visitor(&server);
    // An address is not sent along as a name.
    let first = "connection 0 for nobody, new, http/1.1";
    assert_eq!(ask(&mut visitor, "/"), (200, first.to_owned()));
    visitor.get_mut().write_all(request("/large", "").as_bytes()).unwrap();
    let (status, large) = next_answer(&mut visitor);
    assert!(status == 200 && large == body(LARGE), "{status} with {} bytes", large.len());
    let head = request("/upload", &format!("Content-Length: {UPLOAD}\r\n")).replacen("GET", "POST", 1);
    visitor.get_mut().write_all(head.as_bytes()).unwrap();
    visitor.get_mut().write_all(&body(UPLOAD)).unwrap();
    assert_eq!(next_answer(&mut visitor), (200, b"true".to_vec()));
    assert_eq!(ask(&mut visitor, "/last"), (200, first.to_owned()));
    // A new connection goes on with the session of the one before.
    assert_eq!(ask(&mut visitor, "/"), (200, "connection 1 for nobody, resumed, http/1.1".to_owned()));
}

#[test]
fn a_websocket_goes_through() {
    let address = application(Some(&self_made("self.test")));
    let server = Server::answering(&format!("app https://{address}\napp-certificate any"), None);
    let mut visitor = visitor(&server);
    visitor.get_mut().write_all(request("/socket", "Connection: Upgrade\r\nUpgrade: websocket\r\n").as_bytes()).unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(visitor.read_line(&mut head).unwrap() > 0, "it ended after {head:?}");
    }
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    for word in ["one\n", "two\n"] {
        visitor.get_mut().write_all(word.as_bytes()).unwrap();
        let mut line = String::new();
        visitor.read_line(&mut line).unwrap();
        assert_eq!(line, word.to_uppercase());
    }
}

#[test]
fn a_certificate_is_checked_as_the_line_says() {
    let root = root();
    // Each has its own application, so that each failure is one of its own.
    let signed = || application(Some(&authority().signed[0]));
    let made = || application(Some(&self_made("self.test")));
    let lines = [
        block("/any", &made(), "any"),
        block("/file", &signed(), &format!("{root} as site.test")),
        block("/made", &made(), "checked as self.test"),
        block("/unknown", &signed(), "checked as site.test"),
        block("/wrong", &signed(), &format!("{root} as other.test")),
        block("/address", &signed(), &root),
        block("/plain", &no_tls(), "any"),
        // Nobody has to ask for the check.
        format!("/unsaid/* app https://{}/\n", made()),
        // An address that is filled in is checked in the same way.
        format!("/asked/* {{ set {{to}} {}; app https://{{to}}/ }}\n", made()),
        format!("/asked/any/* {{ set {{to}} {}; app https://{{to}}/; app-certificate any }}\n", made()),
    ];
    let server = Server::answering(&lines.concat(), None);
    let mut visitor = visitor(&server);
    assert_eq!(ask(&mut visitor, "/any/").0, 200);
    assert_eq!(ask(&mut visitor, "/file/"), (200, "connection 0 for site.test, new, http/1.1".to_owned()));
    assert_eq!(ask(&mut visitor, "/asked/any/").0, 200);
    let mut unsaid = Vec::new();
    for (target, why) in [
        ("/made/", "it has a self-signed certificate"),
        ("/unsaid/", "it has a self-signed certificate"),
        ("/asked/", "it has a self-signed certificate"),
        ("/unknown/", "its certificate comes from an authority that is not known here"),
        ("/wrong/", "its certificate is not for other.test"),
        ("/address/", "its certificate is not for 127.0.0.1"),
        ("/plain/", "it does not speak TLS there"),
    ] {
        assert_eq!(ask(&mut visitor, target).0, 502, "{target}");
        if !server.logged(why) {
            unsaid.push((target, why));
        }
    }
    assert!(unsaid.is_empty(), "the log does not say {unsaid:?}");
}

#[test]
fn a_site_like_nginx_checks_a_certificate_when_a_line_says_so() {
    let (address, root) = (application(Some(&self_made("self.test"))), root());
    let config = format!(
        "http {{ server {{\nlisten 127.0.0.1:0; server_name example.org;
        location / {{ proxy_pass https://{address}/; }}
        location /checked/ {{ proxy_pass https://{address}/; proxy_ssl_verify on; proxy_ssl_trusted_certificate {root}; proxy_ssl_name self.test; }}\n}}\n}}\n"
    );
    let server = Server::with(&config, &[]);
    let mut visitor = visitor(&server);
    assert_eq!(ask(&mut visitor, "/").0, 200);
    assert_eq!(ask(&mut visitor, "/checked/").0, 502);
}

#[test]
fn a_revoked_certificate_of_an_application_is_refused_without_a_reload() {
    let address = application(Some(&authority().signed[0]));
    let lines = format!("app https://{address}\napp-certificate middle.pem as site.test revoked revoked.pem");
    let files = [("middle.pem", &*authority().middle.0), ("revoked.pem", &*list_of_revoked(&["other.test"]))];
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &files);
    let put = |list: &str| {
        fs::write(server.folder.join("revoked.pem"), list).unwrap();
        server.say("certificates");
    };
    let mut visitor = visitor(&server);
    assert_eq!(ask(&mut visitor, "/"), (200, "connection 0 for site.test, new, http/1.1".to_owned()));
    put(&list_of_revoked(&["site.test"]));
    // Neither the open connection nor its session is of use any more.
    assert_eq!(ask(&mut visitor, "/").0, 502);
    assert!(server.logged("its authority has revoked its certificate"));
    put(&list_of_revoked(&[]));
    assert_eq!(ask(&mut visitor, "/").0, 200);
}

#[test]
fn an_application_is_not_trusted_while_its_authority_is_missing() {
    let address = application(authority().signed.first());
    let lines = format!("/a {{\napp https://{address}\napp-certificate root.pem as site.test\n}}\nrespond 200 b");
    let mut server =
        Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[("root.pem", &*authority().root)]);
    assert_eq!((server.get("/a").0, server.get("/b").0), (200, 200));
    let roots = server.folder.join("root.pem");
    fs::remove_file(&roots).unwrap();
    assert!(!server.say("reload").0);
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
    assert!(server.logged("Until that is right, there is no connection to this application."));
    assert_eq!((server.get("/a").0, server.get("/b").0), (502, 200));
    fs::write(&roots, &authority().root).unwrap();
    server.say("certificates");
    assert!(server.logged("root.pem is in use."), "{}", server.log.lock().unwrap());
    assert_eq!((server.get("/a").0, server.get("/b").0), (200, 200));
}

#[test]
fn a_kept_connection_belongs_to_its_name_and_its_check() {
    let address = application(Some(&authority().signed[0]));
    let lines = [
        block("/one", &address, "any as site.test"),
        block("/two", &address, "any as other.test"),
        block("/strict", &address, &format!("{} as site.test", root())),
    ];
    let server = Server::answering(&lines.concat(), None);
    let mut visitor = visitor(&server);
    for _ in 0..2 {
        assert_eq!(ask(&mut visitor, "/one/").1, "connection 0 for site.test, new, http/1.1");
        assert_eq!(ask(&mut visitor, "/two/").1, "connection 1 for other.test, new, http/1.1");
        // It takes neither the connection nor the session of the one that checks nothing.
        assert_eq!(ask(&mut visitor, "/strict/").1, "connection 2 for site.test, new, http/1.1");
    }
}

/// A server with one site, and the group `pair` beside it.
fn with_group(lines: &str, members: &str) -> Server {
    Server::with(
        &format!("group pair {{\n{members}\n}}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\ntimeout connect 1m\n{lines}\n}}\n"),
        &[],
    )
}

#[test]
fn the_next_one_is_asked_if_the_encryption_fails() {
    let (plain, address) = (no_tls(), application(Some(&self_made("self.test"))));
    let server = with_group("app https://pair\napp-certificate any", &format!("{plain}\n{address}"));
    let mut visitor = visitor(&server);
    for _ in 0..4 {
        // A group is asked for by its name.
        let (status, text) = ask(&mut visitor, "/");
        assert!(status == 200 && text.contains(" for pair, "), "{status}: {text}");
    }
    assert!(server.logged("it does not speak TLS there"));
}

#[test]
fn a_group_that_only_gets_https_is_checked_with_it() {
    let address = application(Some(&authority().signed[0]));
    let lines = format!("app https://pair\napp-certificate {} as site.test", root());
    let server = with_group(&lines, &format!("{address}\n{}\ncheck /health every 1s within 5s", no_tls()));
    assert!(server.logged("gets no requests until its checks pass: it does not speak TLS there"));
    assert!(!server.log.lock().unwrap().contains(&format!("{address} in the group pair gets no requests")));
    let mut visitor = visitor(&server);
    for _ in 0..4 {
        assert_eq!(ask(&mut visitor, "/").0, 200);
    }
}

#[test]
fn time_of_a_request() {
    let (plain, secured) = (application(None), application(Some(&self_made("self.test"))));
    let server =
        Server::answering(&format!("/plain/* app http://{plain}/\n/secured/* {{ app https://{secured}/; app-certificate any }}"), None);
    let mut visitor = visitor(&server);
    for target in ["/plain/", "/secured/", "/plain/", "/secured/"] {
        if std::env::var_os("JETGATE_MEASURE").is_none() {
            for _ in 0..5000 {
                let (status, body) = ask(&mut visitor, target);
                assert_eq!(status, 200);
                assert!(body.starts_with("connection "), "{body}");
                assert_eq!(body.contains(" for "), target == "/secured/", "{body}");
            }
            continue;
        }
        let mut times: Vec<Duration> = (0..5000)
            .map(|_| {
                let start = Instant::now();
                assert_eq!(ask(&mut visitor, target).0, 200);
                start.elapsed()
            })
            .collect();
        times.sort();
        println!("{target}: half of all requests within {:?}, 99 of 100 within {:?}", times[2500], times[4950]);
    }
}

/// Two applications behind one address. The second lets nobody in without a certificate of our authority, and says who came.
fn strict() -> Server {
    let lines = "client-certificates root.pem\n respond 200 \"{tls.client} {tls.client.name}\"";
    two_sites("respond 200 open", lines, &[], false)
}

#[test]
fn an_application_learns_who_jetgate_is() {
    let (application, authority) = (strict(), authority());
    let (chain, key) = &authority.signed[2];
    let app = format!("app https://{}/", application.address);
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp-header host other.test\napp-certificate root.pem as other.test\n\
         app-client-certificate visitor.pem visitor.key\n/known/* {app}\n/one-file/* {{\n{app}\napp-client-certificate both.pem\n}}\n\
         /nobody/* {{\n{app}\napp-client-certificate off\n}}\n}}\n"
    );
    let both = format!("{key}{chain}");
    let files = [("root.pem", &*authority.root), ("visitor.pem", chain), ("visitor.key", key), ("both.pem", &both)];
    let server = Server::with(&config, &files);
    let mut visitor = visitor(&server);
    for _ in 0..2 {
        let (status, body) = ask(&mut visitor, "/known/");
        assert!(status == 200 && body.starts_with("SUCCESS ") && body.contains("visitor"), "{status} {body}");
        // Neither the open connection nor the session of the others lets anybody in who shows nothing.
        assert_eq!(ask(&mut visitor, "/nobody/").0, 502);
        assert_eq!(ask(&mut visitor, "/one-file/").0, 200);
    }
}

#[test]
fn a_site_like_nginx_shows_its_certificate_to_an_application() {
    let (application, authority) = (strict(), authority());
    let (chain, key) = &authority.signed[2];
    let to = format!(
        "proxy_pass https://{}/; proxy_set_header Host other.test; proxy_ssl_name other.test; proxy_ssl_server_name on;",
        application.address
    );
    let config = format!(
        "http {{ server {{\nlisten 127.0.0.1:0; server_name example.org;
        proxy_ssl_certificate visitor.pem; proxy_ssl_certificate_key visitor.key;
        location / {{ {to} }}
        location /nobody/ {{ {to} proxy_ssl_certificate \"\"; }}\n}}\n}}\n"
    );
    let server = Server::with(&config, &[("visitor.pem", chain), ("visitor.key", key)]);
    let mut visitor = visitor(&server);
    assert_eq!((ask(&mut visitor, "/").0, ask(&mut visitor, "/nobody/").0), (200, 502));
}
