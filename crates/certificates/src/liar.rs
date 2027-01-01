//! Orders at an issuer that lies or has gone wrong. What it says must change nothing here but the certificate that was ordered.
use super::*;
use crate::{
    dns::{Dns, Way},
    store::tests::{Folder, issued},
};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::CertificateDer};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicU64, AtomicUsize},
        mpsc,
    },
    thread,
    time::SystemTime,
};

const START: u64 = 1_800_000_000;
const DAY: u64 = 86400;

#[derive(Clone, Copy, PartialEq)]
enum Lie {
    /// The certificate belongs to another key.
    Key,
    /// The proof is for this name.
    Name(&'static str),
    /// Each order is about a name that has not been there yet, and each is refused.
    Endless,
    /// More proofs than names.
    Many,
    /// Never says that it is done.
    Never,
}

/// Such an issuer. Returns its address and the authority to trust for the connection.
fn liar(lie: Lie) -> (String, CertificateDer<'static>) {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let own = issued("127.0.0.1", now);
    let root = CertificateDer::from(own.chain[0].clone());
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = config.with_safe_default_protocol_versions().unwrap().with_no_client_auth();
    let config = Arc::new(config.with_single_cert(vec![root.clone()], own.key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let place = format!("https://{}", listener.local_addr().unwrap());
    let (base, orders) = (place.clone(), Arc::new(AtomicUsize::new(0)));
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let (config, base, orders) = (config.clone(), base.clone(), orders.clone());
            thread::spawn(move || {
                let mut stream = BufReader::new(StreamOwned::new(ServerConnection::new(config).unwrap(), socket));
                loop {
                    let head: Vec<_> = stream.by_ref().lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
                    let Some(path) = head.first().and_then(|line| line.split(' ').nth(1)) else { return };
                    let length = head.iter().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length: ")?.parse().ok());
                    let _ = stream.read_exact(&mut vec![0; length.unwrap_or(0)]);
                    let (place, body) = answer(lie, &base, path, &orders);
                    let body = if head[0].starts_with("HEAD") { String::new() } else { body };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nReplay-Nonce: abc\r\nLocation: {base}{place}\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    if stream.get_mut().write_all(format!("{head}{body}").as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (place, root)
}

fn answer(lie: Lie, base: &str, path: &str, orders: &AtomicUsize) -> (&'static str, String) {
    let count = || orders.load(Ordering::SeqCst);
    let checks = |names: usize| (0..names).map(|_| format!("\"{base}/check\"")).collect::<Vec<_>>().join(",");
    match path {
        "/dir" => ("", format!(r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/account","newOrder":"{base}/new"}}"#)),
        "/account" => ("/account/1", "{}".into()),
        "/new" => {
            orders.fetch_add(1, Ordering::SeqCst);
            let checks = checks(match lie {
                Lie::Key | Lie::Never => 0,
                Lie::Many => 2,
                _ => 1,
            });
            ("/order", format!(r#"{{"status":"pending","authorizations":[{checks}]}}"#))
        }
        "/order" if lie == Lie::Never => ("", r#"{"status":"processing"}"#.into()),
        "/order" => ("", format!(r#"{{"status":"valid","certificate":"{base}/certificate"}}"#)),
        "/certificate" => ("", text::to_pem("CERTIFICATE", &issued("a.example", START + 4 * DAY).chain[0])),
        "/check" => {
            let name = if let Lie::Name(name) = lie { name.to_string() } else { format!("n{}.example", count()) };
            let way = |kind: &str| format!(r#"{{"type":"{kind}","token":"t","url":"{base}/prove"}}"#);
            let ways = ["http-01", "tls-alpn-01", "dns-01"].map(way).join(",");
            ("", format!(r#"{{"status":"invalid","identifier":{{"type":"dns","value":"{name}"}},"wildcard":false,"challenges":[{ways}]}}"#))
        }
        _ => ("", "{}".into()),
    }
}

fn wanted(name: &str, place: &str) -> Wanted {
    let issuer = Issuer { directory: format!("{place}/dir"), staging: None, email: None, binding: None, dns: None };
    Wanted { names: vec![name.into()], issuer, profile: None, files: Vec::new() }
}

/// What happens while this is wanted, until there are so many events. The clock can be moved on the way.
fn events(folder: &Folder, time: &Arc<AtomicU64>, root: CertificateDer<'static>, wanted: Vec<Wanted>, count: usize) -> Vec<Event> {
    let (control, clock) = (Arc::new(Control::default()), time.clone());
    let clock = Box::new(move || clock.load(Ordering::SeqCst));
    let settings = Settings { folder: folder.0.clone(), roots: vec![root], control: control.clone(), clock };
    let (send, events) = mpsc::channel();
    let thread = thread::spawn(move || {
        run(&settings, &wanted, &Answers::default(), |_, event| {
            if !matches!(event, Event::Proof(_)) {
                let _ = send.send(event);
            }
        });
    });
    let all = (0..count).map(|_| events.recv_timeout(Duration::from_secs(20)).expect("nothing more happens")).collect();
    control.stop();
    thread.join().unwrap();
    all
}

fn failure(event: &Event) -> (&str, u64) {
    match event {
        Event::Failed { why, again, .. } => (why, *again),
        other => panic!("no failure: {other:?}"),
    }
}

#[test]
fn a_certificate_for_another_key_does_not_replace_the_good_one() {
    let (folder, time) = (Folder::new("other-key"), Arc::new(AtomicU64::new(START + 4 * DAY + 1)));
    let (place, root) = liar(Lie::Key);
    let wanted = wanted("a.example", &place);
    let entry = Task::new(&wanted).entry;
    store::save(&folder.0, &entry, &issued("a.example", START)).unwrap();
    let files = || ["key.pem", "chain.pem"].map(|name| fs::read(folder.0.join(&entry).join(name)).unwrap());
    let before = files();
    let all = events(&folder, &time, root, vec![wanted], 2);
    assert!(matches!(all[0], Event::Ready { until, .. } if until == START + 6 * DAY));
    let (why, again) = failure(&all[1]);
    assert!(why.contains("does not fit the key that it was ordered for"), "{why}");
    assert_eq!((again, files() == before), (START + 4 * DAY + 61, true));
}

#[test]
fn a_proof_for_a_name_that_was_not_ordered_reaches_nobody() {
    for (name, own) in [("other.example/../../servers/1?x", "a.example"), ("example", "a.example"), ("b.example", "*.b.example")] {
        let (folder, time) = (Folder::new("other-name"), Arc::new(AtomicU64::new(START)));
        let (place, root) = liar(Lie::Name(name));
        fs::create_dir_all(&folder.0).unwrap();
        let (program, called) = (folder.0.join("dns.sh"), folder.0.join("called"));
        fs::write(&program, format!("#!/bin/sh\necho \"$@\" >> {}\n", called.display())).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut wanted = wanted(own, &place);
        wanted.issuer.dns = Some(Dns { way: Way::Run(program), seen_at: None });
        let all = events(&folder, &time, root, vec![wanted], 1);
        let why = failure(&all[0]).0;
        assert!(why.contains(&format!("wants a proof for \"{name}\", which was not ordered")), "{why}");
        assert!(!called.exists(), "{name}");
    }
}

/// Most issuers leave `wildcard` out for a plain name. step-ca and the issuer of Caddy say that it is false.
#[test]
fn a_plain_name_may_be_called_no_wildcard() {
    let (folder, time) = (Folder::new("no-wildcard"), Arc::new(AtomicU64::new(START)));
    let (place, root) = liar(Lie::Name("A.example"));
    let all = events(&folder, &time, root, vec![wanted("a.example", &place)], 1);
    let why = failure(&all[0]).0;
    assert!(why.contains("a.example") && why.contains("no reason given"), "{why}");
}

#[test]
fn no_issuer_holds_up_the_certificates_of_others() {
    for lie in [Lie::Endless, Lie::Many, Lie::Never] {
        let (folder, time) = (Folder::new("held-up"), Arc::new(AtomicU64::new(START)));
        let (place, root) = liar(lie);
        let all = events(&folder, &time, root, vec![wanted("a.example", &place), wanted("b.example", "https://127.0.0.1:1")], 2);
        let why = failure(&all[0]).0;
        assert!(["which was not ordered", "2 proofs for 1 names", "did not finish within"].iter().any(|text| why.contains(text)), "{why}");
        assert!(failure(&all[1]).0.starts_with("No connection to 127.0.0.1."));
    }
}

#[test]
fn a_start_with_a_wrong_clock_finds_the_stored_certificate_later() {
    let (folder, time) = (Folder::new("wrong-clock"), Arc::new(AtomicU64::new(1000)));
    let wanted = wanted("a.example", "https://127.0.0.1:1");
    store::save(&folder.0, &Task::new(&wanted).entry, &issued("a.example", START)).unwrap();
    let control = Arc::new(Control::default());
    let clock = time.clone();
    let clock = Box::new(move || clock.load(Ordering::SeqCst));
    let settings = Settings { folder: folder.0.clone(), roots: Vec::new(), control: control.clone(), clock };
    let (send, events) = mpsc::channel();
    let thread = thread::spawn(move || run(&settings, &[wanted], &Answers::default(), |_, event| send.send(event).unwrap()));
    let next = || events.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(failure(&next()).1, 1060);
    time.store(START, Ordering::SeqCst);
    control.wake();
    assert!(matches!(next(), Event::Ready { until, .. } if until == START + 6 * DAY));
    control.stop();
    thread.join().unwrap();
    assert!(events.try_recv().is_err(), "nothing is ordered");
}
