//! Real orders at Pebble, the test server of Let's Encrypt. Nothing leaves this machine.
//!
//! `PEBBLE` is a folder with the programs `pebble` and `pebble-challtestsrv` of a release of github.com/letsencrypt/pebble, and with
//! `pebble.minica.pem`, `cert.pem` and `key.pem` from `test/certs` there. It also takes `curl`, `openssl` and `setpriv`.
//! Run it with `PEBBLE=/the/folder cargo test -p certificates --test pebble -- --ignored`.
use certificates::{Answers, Control, Dns, Event, Issuer, Settings, Wanted, Way, run};
use rustls::{
    ServerConfig, ServerConnection,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::os::unix::fs::PermissionsExt;
use std::{
    fmt, fs,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU64, Ordering},
        mpsc::{Receiver, channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

const HOME: &str = "127.0.0.1";
const DAY: u64 = 86400;
/// An account for issuers that want one from their website. Everybody knows it from the documentation of Pebble.
const BINDING: (&str, &str) = ("kid-1", "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W");

/// Pebble, the DNS that it asks, and the server that it checks. All of it is gone after the test.
struct Lab {
    programs: PathBuf,
    folder: PathBuf,
    running: Vec<Child>,
    issuer: u16,
    /// Where the test may change what Pebble and the DNS say.
    pebble: u16,
    dns: u16,
    questions: u16,
    answers: Arc<Answers>,
}

impl Lab {
    /// `more` is added to the configuration of Pebble. Without `http` nobody answers on the port for HTTP.
    fn new(http: bool, more: &str) -> Self {
        let programs = PathBuf::from(std::env::var_os("PEBBLE").expect("PEBBLE is not set. The top of this file says what it is."));
        let [issuer, pebble, dns, questions, http_port, tls_port] = std::array::from_fn(|_| port());
        let folder = std::env::temp_dir().join(format!("jetgate-pebble-{issuer}"));
        fs::create_dir(&folder).unwrap();
        let [certificate, key] = ["cert.pem", "key.pem"].map(|name| programs.join(name));
        let config = format!(
            r#"{{"pebble": {{"listenAddress": "{HOME}:{issuer}", "managementListenAddress": "{HOME}:{pebble}",
            "certificate": {certificate:?}, "privateKey": {key:?}, "httpPort": {http_port}, "tlsPort": {tls_port},
            "retryAfter": {{"authz": 1, "order": 1}}, "profiles": {{
            "default": {{"description": "Usual", "validityPeriod": {}}},
            "shortlived": {{"description": "Short", "validityPeriod": {}}}}}{more}}}}}"#,
            90 * DAY,
            6 * DAY
        );
        fs::write(folder.join("pebble.json"), config).unwrap();
        let mut lab = Self { programs, folder, running: Vec::new(), issuer, pebble, dns, questions, answers: Arc::default() };
        let (config, questions, dns) = (lab.folder.join("pebble.json"), format!("{HOME}:{questions}"), format!("{HOME}:{dns}"));
        // A name without an address of its own has none at all.
        let none = ["-defaultIPv4", "", "-defaultIPv6", "", "-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""];
        lab.start("pebble-challtestsrv", &[&none[..], &["-dnsserver", &questions, "-management", &dns]].concat());
        lab.start("pebble", &["-strict", "-config", config.to_str().unwrap(), "-dnsserver", &questions]);
        [lab.dns, lab.issuer, lab.pebble].iter().for_each(|port| lab.wait_for(*port));
        if http {
            answer_http(TcpListener::bind((HOME, http_port)).unwrap(), lab.answers.clone());
        }
        answer_tls(TcpListener::bind((HOME, tls_port)).unwrap(), lab.answers.clone());
        lab
    }

    /// The programs come from the network: they get no rights, and they end with this test.
    fn start(&mut self, program: &str, arguments: &[&str]) {
        let log = fs::File::create(self.folder.join(program)).unwrap();
        let mut command = Command::new("setpriv");
        command.args(["--no-new-privs", "--pdeathsig", "KILL"]);
        if fs::metadata("/proc/self").unwrap().uid() == 0 {
            command.args(["--reuid=65534", "--regid=65534", "--clear-groups"]);
        }
        command.arg(self.programs.join(program)).args(arguments).stdin(Stdio::null());
        command.env_clear().envs([("PEBBLE_VA_NOSLEEP", "1"), ("PEBBLE_WFE_NONCEREJECT", "20"), ("PEBBLE_AUTHZREUSE", "0")]);
        self.running.push(command.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
    }

    fn wait_for(&self, port: u16) {
        let end = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect((HOME, port)).is_err() {
            assert!(Instant::now() < end, "Nobody listens on port {port}.");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) {
        for mut program in self.running.drain(..) {
            program.kill().unwrap();
            program.wait().unwrap();
        }
    }

    fn address(&self, name: &str, address: &str) {
        let wish = format!(r#"{{"host": "{name}", "addresses": ["{address}"]}}"#);
        said(Command::new("curl").args(["-sSf", "-d", &wish, &format!("http://{HOME}:{}/add-a", self.dns)]));
    }

    /// Talks to the side of Pebble that is there for tests.
    fn ask(&self, path: &str, more: &[&str]) -> String {
        let url = format!("https://{HOME}:{}{path}", self.pebble);
        said(Command::new("curl").args(["-sSf", "--cacert"]).arg(self.programs.join("pebble.minica.pem")).args(more).arg(url))
    }

    fn wanted(&self, names: &[&str]) -> Wanted {
        let directory = format!("https://{HOME}:{}/dir", self.issuer);
        let issuer =
            Issuer { staging: Some(directory.clone()), directory, email: Some("owner@a.example".into()), binding: None, dns: None };
        Wanted { names: names.iter().map(ToString::to_string).collect(), issuer, profile: None, files: Vec::new() }
    }

    fn run(&self, wanted: Wanted, start: u64) -> Server {
        let (time, control, answers) = (Arc::new(AtomicU64::new(start)), Arc::new(Control::default()), self.answers.clone());
        let clock = time.clone();
        let settings = Settings {
            folder: self.folder.join("store"),
            roots: vec![CertificateDer::from_pem_file(self.programs.join("pebble.minica.pem")).unwrap()],
            control: control.clone(),
            // The issuer uses real time. Keep pace with it until the test advances to a renewal date.
            clock: Box::new(move || clock.load(Ordering::SeqCst).max(now())),
        };
        let (send, events) = channel();
        let thread = thread::spawn(move || run(&settings, &[wanted], &answers, |_, event| send.send(event).unwrap()));
        Server { events, control, time, thread: Some(thread) }
    }

    /// Waits for a certificate and lets openssl say whether it comes from Pebble and has just these names.
    fn check(&self, server: &Server, names: &str) -> (CertificateDer<'static>, u64) {
        let event = server.next();
        let Event::Ready { chain, key, until, .. } = event else { panic!("No certificate: {event:?}") };
        // Refuses a key that does not belong to the certificate.
        CertifiedKey::from_der(chain.clone(), key, &default_provider()).unwrap();
        let file = |name: &str| self.folder.join(name);
        fs::write(file("root.pem"), self.ask("/roots/0", &[])).unwrap();
        let mut verify = Command::new("openssl");
        verify.args(["verify", "-purpose", "sslserver", "-CAfile"]).arg(file("root.pem"));
        for (at, between) in chain.iter().enumerate().skip(1) {
            fs::write(file(&at.to_string()), between).unwrap();
            verify.arg("-untrusted").arg(file(&at.to_string()));
        }
        fs::write(file("certificate"), &chain[0]).unwrap();
        said(verify.arg(file("certificate")));
        let has = said(openssl(&file("certificate")).args(["-noout", "-ext", "subjectAltName"]));
        assert_eq!(has.lines().last().unwrap().trim(), names);
        (chain[0].clone(), until)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.stop();
        if thread::panicking() {
            let log = fs::read_to_string(self.folder.join("pebble")).unwrap_or_default();
            let lines: Vec<_> = log.lines().rev().take(12).collect();
            eprintln!("The end of what Pebble said:");
            lines.iter().rev().for_each(|line| eprintln!("  {line}"));
        }
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// A free port. They are counted, so that two tests never find the same one.
fn port() -> u16 {
    static COUNT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 20_000 + (std::process::id() % 50 * 200) as u16 + COUNT.fetch_add(1, Ordering::Relaxed);
        // Asked from outside: a socket just to try the port would live on for a moment in a program that another test starts.
        let udp = UdpSocket::bind((HOME, 0)).unwrap();
        udp.connect((HOME, port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let is_refused = udp.send(b"x").and_then(|_| udp.recv(&mut [0; 1])).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused);
        if is_refused && TcpStream::connect((HOME, port)).is_err() {
            return port;
        }
    }
}

/// What a program says. It has to succeed.
fn said(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?} says: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn openssl(certificate: &Path) -> Command {
    let mut command = Command::new("openssl");
    command.args(["x509", "-inform", "DER", "-in"]).arg(certificate);
    command
}

/// Does over HTTP what the server does with `Answers`.
fn answer_http(listener: TcpListener, answers: Arc<Answers>) {
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            let head: Vec<_> = BufReader::new(&socket).lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let path = head.first().and_then(|line| line.split(' ').nth(1)).unwrap_or_default();
            let answer = path.strip_prefix("/.well-known/acme-challenge/").and_then(|token| answers.token(token));
            let (status, body) = answer.map_or(("404 Not Found", String::new()), |answer| ("200 OK", answer));
            let _ = write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
}

struct Names(Arc<Answers>);

impl fmt::Debug for Names {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Names")
    }
}

impl ResolvesServerCert for Names {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        self.0.name(hello.server_name()?)
    }
}

/// Does over TLS what the server does with `Answers`. The handshake is all that the issuer wants to see.
fn answer_tls(listener: TcpListener, answers: Arc<Answers>) {
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions().unwrap();
    let mut config = config.with_no_client_auth().with_cert_resolver(Arc::new(Names(answers)));
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let config = Arc::new(config);
    thread::spawn(move || {
        for mut socket in listener.incoming().flatten() {
            let mut connection = ServerConnection::new(config.clone()).unwrap();
            while connection.is_handshaking() && connection.complete_io(&mut socket).is_ok() {}
        }
    });
}

/// The crate at work, with a clock that the test moves.
struct Server {
    events: Receiver<Event>,
    control: Arc<Control>,
    time: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// The proofs on the way are left out: here nobody else has to show them.
    fn next(&self) -> Event {
        let mut events = std::iter::repeat_with(|| self.events.recv_timeout(Duration::from_secs(40)).expect("Nothing happened."));
        events.find(|event| !matches!(event, Event::Proof(_))).unwrap()
    }

    /// The names that failed, why, and when they are tried again.
    fn failure(&self) -> (Vec<String>, String, u64) {
        let event = self.next();
        let Event::Failed { names, why, again } = event else { panic!("No failure: {event:?}") };
        (names, why, again)
    }

    fn move_to(&self, time: u64) {
        self.time.store(time, Ordering::SeqCst);
        self.control.wake();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.control.stop();
        let ended = self.thread.take().unwrap().join();
        assert!(ended.is_ok() || thread::panicking());
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
}

#[test]
#[ignore = "needs Pebble"]
fn two_names_over_http() {
    let lab = Lab::new(true, "");
    ["a.example", "b.example"].iter().for_each(|name| lab.address(name, HOME));
    let server = lab.run(lab.wanted(&["B.example", "a.example"]), now());
    lab.check(&server, "DNS:b.example, DNS:a.example");
}

#[test]
#[ignore = "needs Pebble"]
fn a_name_with_a_star_over_dns() {
    let lab = Lab::new(false, "");
    let (program, calls) = (lab.folder.join("my-dns"), lab.folder.join("calls"));
    let script = format!(
        r#"#!/bin/sh
echo "$1 $2 $3" >> {}
[ "$1" = add ] && way=set-txt || way=clear-txt
exec curl -sSf -d "{{\"host\": \"$2.\", \"value\": \"$3\"}}" http://{HOME}:{}/$way
"#,
        calls.display(),
        lab.dns
    );
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    // The star stands for the last one, and issuers refuse both in one order.
    let mut wanted = lab.wanted(&["*.b.example", "b.example", "www.b.example"]);
    wanted.issuer.dns = Some(Dns { way: Way::Run(program), seen_at: Some(format!("{HOME}:{}", lab.questions).parse().unwrap()) });
    lab.check(&lab.run(wanted, now()), "DNS:*.b.example, DNS:b.example");
    let calls = fs::read_to_string(calls).unwrap();
    let of = |what: &str| calls.lines().filter_map(|line| line.strip_prefix(what)).collect::<Vec<_>>();
    assert_eq!(of("add ").len(), 2, "{calls}");
    assert!(of("add ").iter().all(|record| record.starts_with("_acme-challenge.b.example ")), "{calls}");
    assert_eq!(of("add "), of("remove "));
}

#[test]
#[ignore = "needs Pebble"]
fn a_name_over_tls_when_nobody_answers_over_http() {
    let lab = Lab::new(false, "");
    lab.address("a.example", HOME);
    lab.check(&lab.run(lab.wanted(&["a.example"]), now()), "DNS:a.example");
}

#[test]
#[ignore = "needs Pebble"]
fn an_address_over_http_and_over_tls() {
    for http in [true, false] {
        let lab = Lab::new(http, "");
        let (_, until) = lab.check(&lab.run(lab.wanted(&[HOME]), now()), "IP Address:127.0.0.1");
        assert!(until < now() + 7 * DAY, "The issuer gives addresses only its short-lived kind.");
    }
}

#[test]
#[ignore = "needs Pebble"]
fn a_name_that_fails_does_not_hold_up_the_others() {
    let lab = Lab::new(true, "");
    ["a.example", "b.example"].iter().for_each(|name| lab.address(name, HOME));
    let server = lab.run(lab.wanted(&["a.example", "b.example", "new.example"]), now());
    lab.check(&server, "DNS:a.example, DNS:b.example");
    let (names, why, again) = server.failure();
    assert_eq!(names, ["new.example"]);
    assert_eq!(why, "new.example has no address in DNS yet. Add an A or AAAA record that points to this server.");
    // The owner adds the record. The next attempt goes through the test server first and brings all three.
    lab.address("new.example", HOME);
    server.move_to(again);
    lab.check(&server, "DNS:a.example, DNS:b.example, DNS:new.example");
}

#[test]
#[ignore = "needs Pebble"]
fn a_name_that_leads_elsewhere_gets_nothing() {
    let lab = Lab::new(true, "");
    lab.address("a.example", "127.0.0.2");
    let (names, why, _) = lab.run(lab.wanted(&["a.example"]), now()).failure();
    assert_eq!(names, ["a.example"]);
    let end = "could not reach a.example on port 80 or 443. Is the port open, and is that the address of this server?";
    assert_eq!(why, format!("{HOME}:{} {end}", lab.issuer));
}

#[test]
#[ignore = "needs Pebble"]
fn a_renewal_after_two_thirds_of_the_lifetime() {
    let lab = Lab::new(true, "");
    lab.address("a.example", HOME);
    let start = now();
    let mut wanted = lab.wanted(&["a.example"]);
    // Without a wish, Pebble takes any kind, also the short-lived one.
    wanted.profile = Some("default".into());
    let server = lab.run(wanted, start);
    let (first, _) = lab.check(&server, "DNS:a.example");
    server.move_to(start + 58 * DAY);
    thread::sleep(Duration::from_secs(1));
    assert!(server.events.try_recv().is_err(), "It is too early to renew.");
    server.move_to(start + 62 * DAY);
    assert!(lab.check(&server, "DNS:a.example").0 != first);
}

#[test]
#[ignore = "needs Pebble"]
fn what_another_program_got_is_renewed_here_and_no_name_is_lost() {
    let lab = Lab::new(true, "");
    lab.address("a.example", HOME);
    let start = now();
    let [chain, key] = ["other.pem", "other.key"].map(|name| lab.folder.join(name));
    let mut make = Command::new("openssl");
    make.args(
        "req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=a.example -addext subjectAltName=DNS:a.example,DNS:b.example".split(' '),
    );
    said(make.arg("-keyout").arg(&key).arg("-out").arg(&chain));
    let mut wanted = lab.wanted(&["a.example", "b.example"]);
    wanted.profile = Some("default".into());
    wanted.files = vec![(chain.clone(), key, None)];
    let server = lab.run(wanted, start);
    let Event::Ready { chain: used, .. } = server.next() else { panic!("the certificate that is there is not used") };
    assert_eq!(used[0], CertificateDer::from_pem_file(chain).unwrap());
    server.move_to(start + 58 * DAY);
    thread::sleep(Duration::from_secs(1));
    assert!(server.events.try_recv().is_err(), "It is too early to renew.");
    // One of the names leads nowhere any more. The old certificate is good for both, so nobody gets one with less.
    server.move_to(start + 62 * DAY);
    assert_eq!(server.failure().0, ["b.example"]);
    // Before it ends, the others get theirs.
    server.move_to(start + 80 * DAY);
    lab.check(&server, "DNS:a.example");
    let (names, _, again) = server.failure();
    assert_eq!(names, ["b.example"]);
    lab.address("b.example", HOME);
    server.move_to(again);
    let (certificate, _) = lab.check(&server, "DNS:a.example, DNS:b.example");
    thread::sleep(Duration::from_millis(200));
    // Other programs find the new one at the same place, under each name.
    for name in ["a.example", "b.example"] {
        assert_eq!(CertificateDer::from_pem_file(lab.folder.join("store/live").join(name).join("chain.pem")).unwrap(), certificate);
    }
}

#[test]
#[ignore = "needs Pebble"]
fn a_renewal_when_the_issuer_wants_it() {
    let lab = Lab::new(true, "");
    lab.address("a.example", HOME);
    let start = now();
    let server = lab.run(lab.wanted(&["a.example"]), start);
    let (first, _) = lab.check(&server, "DNS:a.example");
    let pem = said(&mut openssl(&lab.folder.join("certificate"))).replace('\n', "\\n");
    let window = r#"{\"suggestedWindow\": {\"start\": \"2026-01-01T00:00:00Z\", \"end\": \"2026-01-02T00:00:00Z\"}}"#;
    lab.ask("/set-renewal-info/", &["-d", &format!(r#"{{"certificate": "{pem}", "ariResponse": "{window}"}}"#)]);
    // It asks once a day.
    server.move_to(start + DAY + 60);
    assert!(lab.check(&server, "DNS:a.example").0 != first);
}

#[test]
#[ignore = "needs Pebble"]
fn a_restart_asks_nobody() {
    let mut lab = Lab::new(true, "");
    lab.address("a.example", HOME);
    let (first, _) = lab.check(&lab.run(lab.wanted(&["a.example"]), now()), "DNS:a.example");
    lab.stop();
    let issuer = TcpListener::bind((HOME, lab.issuer)).unwrap();
    issuer.set_nonblocking(true).unwrap();
    let server = lab.run(lab.wanted(&["a.example"]), now());
    let Event::Ready { names, chain, .. } = server.next() else { panic!("The certificate is not in the store.") };
    assert_eq!((names, &chain[0]), (vec!["a.example".to_string()], &first));
    thread::sleep(Duration::from_millis(500));
    assert_eq!(issuer.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "It asked the issuer.");
    assert!(server.events.try_recv().is_err());
}

#[test]
#[ignore = "needs Pebble"]
fn an_account_from_the_website_of_the_issuer() {
    let (id, key) = BINDING;
    let lab = Lab::new(true, &format!(r#", "externalAccountBindingRequired": true, "externalAccountMACKeys": {{"{id}": "{key}"}}"#));
    lab.address("a.example", HOME);
    let mut wanted = lab.wanted(&["a.example"]);
    let (_, why, _) = lab.run(wanted.clone(), now()).failure();
    let end = "wants an account that was made on its website. Add the ID and the key that it shows there.";
    assert_eq!(why, format!("{HOME}:{} {end}", lab.issuer));
    wanted.issuer.binding = Some((id.into(), key.into()));
    // The account counts only at the issuer itself, not at its test server.
    wanted.issuer.staging = None;
    // The pause after the failure outlives the restart.
    lab.check(&lab.run(wanted, now() + 60), "DNS:a.example");
}
