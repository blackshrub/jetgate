//! Checks that a site gets its certificate by itself. Nothing leaves this machine.
//!
//! The tests with Pebble want what `crates/certificates/tests/pebble.rs` says at its top, and run with
//! `PEBBLE=/the/folder cargo test -p jetgate --test certificates -- --ignored`.
mod common;

use common::{authority::*, *};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    env, fs,
    io::{BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const HOME: &str = "127.0.0.1";

type Stream = StreamOwned<ClientConnection, TcpStream>;

fn said(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn ask(stream: &mut Stream, name: &str) -> (u16, Vec<u8>) {
    write!(stream, "GET / HTTP/1.1\r\nHost: {name}\r\n\r\n").unwrap();
    next_answer(&mut BufReader::new(stream))
}

/// Runs a server at the usual ports, in a network of its own that leads nowhere, and there these commands. Nothing if this is not allowed.
fn alone(folder: &Path, commands: &str) -> Option<String> {
    let works =
        |flag: &&str| Command::new("unshare").args([flag, "true"]).stderr(Stdio::null()).status().is_ok_and(|status| status.success());
    let flag = ["-n", "-rn"].into_iter().find(works)?;
    let script = format!(
        "ip link set lo up\n\"$1\" \"$2\" 2> \"$2/log\" &\nserver=$!\n\
         for n in $(seq 200); do curl -s -o /dev/null http://{HOME}/ && break; sleep 0.05; done\n{commands}\nkill $server\n"
    );
    let mut command = Command::new("unshare");
    command.args([flag, "bash", "-c", &script, "bash", env!("CARGO_BIN_EXE_jetgate")]).arg(folder);
    Some(said(command.env("JETGATE_STATE", folder.join("state"))))
}

#[test]
fn the_site_is_there_before_its_certificate_and_a_stored_one_is_used_at_once() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("certificates-{}", process::id()));
    let own = folder.join("www/.well-known/acme-challenge");
    fs::create_dir_all(&own).unwrap();
    fs::write(folder.join("www/index.html"), "home").unwrap();
    fs::write(own.join("other"), "from another program").unwrap();
    // Nobody is there who could give a certificate.
    let config = format!("workers 2\ncertificates https://{HOME}:1/dir\nexample.com {{\n rules off\n files www\n}}\n");
    fs::write(folder.join("jetgate.conf"), config).unwrap();
    let ask = |more: &str| {
        let resolve = format!("--resolve example.com:80:{HOME} --resolve example.com:443:{HOME}");
        format!("curl -s -m 5 {resolve} -w ' %{{http_code}} %{{redirect_url}} %{{exitcode}}\\n' {more}\n")
    };
    let commands = [
        ask("http://example.com/"),
        ask("http://example.com/.well-known/acme-challenge/other"),
        ask("-k https://example.com/"),
        "for n in $(seq 1200); do grep -q 'Next try' \"$2/log\" && break; sleep 0.05; done".to_owned(),
    ];
    let Some(all) = alone(&folder, &commands.concat()) else { return eprintln!("skipped: no network of its own is allowed here") };
    assert_eq!(all, "home 200  0\nfrom another program 200  0\n 000  35\n");
    let log = fs::read_to_string(folder.join("log")).unwrap();
    assert!(log.contains("example.com: waiting for the certificate from 127.0.0.1:1.") && log.matches("Next try").count() == 1, "{log}");

    let mut stored = fs::read_dir(folder.join("state/certificates")).unwrap().map(|entry| entry.unwrap().path());
    let stored = stored.find(|path| path.is_dir()).unwrap();
    let mut make = Command::new("openssl");
    make.args("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=example.com".split(' '));
    make.args(["-addext", "subjectAltName=DNS:example.com", "-keyout"]).arg(stored.join("key.pem"));
    said(make.arg("-out").arg(stored.join("chain.pem")));
    fs::copy(stored.join("chain.pem"), folder.join("root.pem")).unwrap();
    let commands = [ask("--cacert \"$2/root.pem\" https://example.com/"), ask("-o /dev/null http://example.com/a?b")];
    let all = alone(&folder, &commands.concat()).unwrap();
    assert_eq!(all, "home 200  0\n 301 https://example.com/a?b 0\n");
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_folder_that_cannot_be_written_stops_no_other_site() {
    let listen = "listen 127.0.0.1:0 tls\n rules off";
    let config = format!(
        "certificates https://{HOME}:1/dir\nsite.test {{\n {listen}\n certificate a.pem a.key\n respond 200\n}}\n\
         example.com {{\n {listen}\n respond 200\n}}\n"
    );
    let server = Server::launch(&config, &certificates(), &[("JETGATE_STATE", "/proc/nowhere")]);
    assert!(server.logged("or with JETGATE_STATE=FOLDER"));
    let name = ServerName::try_from("site.test").unwrap();
    let mut stream = StreamOwned::new(ClientConnection::new(client(false, false), name).unwrap(), server.connect());
    assert_eq!(ask(&mut stream, "site.test").0, 200);
}

/// A free port. They are counted, so that two tests never find the same one, and lie below those that the system gives to anybody.
fn port() -> u16 {
    static COUNT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + (process::id() % 1_000) as u16 * 10;
    let mut ports = std::iter::repeat_with(|| first + COUNT.fetch_add(1, Ordering::Relaxed));
    ports.find(|&port| TcpListener::bind((HOME, port)).is_ok()).unwrap()
}

/// Pebble, and the DNS that it asks. Both end with the test.
struct Lab {
    folder: PathBuf,
    running: Vec<Child>,
    root: PathBuf,
    config: String,
    tls: u16,
}

impl Lab {
    /// The certificates are good for so many seconds. Without `http`, the issuer finds nobody at the port for HTTP.
    fn new(http: bool, seconds: u32) -> Self {
        let programs = PathBuf::from(env::var_os("PEBBLE").expect("PEBBLE is not set. The top of this file says where to read on."));
        let [issuer, pebble, dns, questions, plain, tls, nobody] = std::array::from_fn(|_| port());
        let folder = env::temp_dir().join(format!("jetgate-lab-{issuer}"));
        fs::create_dir(&folder).unwrap();
        let [certificate, key, root] = ["cert.pem", "key.pem", "pebble.minica.pem"].map(|name| programs.join(name));
        let settings = format!(
            r#"{{"pebble": {{"listenAddress": "{HOME}:{issuer}", "managementListenAddress": "{HOME}:{pebble}",
            "certificate": {certificate:?}, "privateKey": {key:?}, "httpPort": {}, "tlsPort": {tls},
            "retryAfter": {{"authz": 1, "order": 1}},
            "profiles": {{"default": {{"description": "Usual", "validityPeriod": {seconds}}}}}}}}}"#,
            if http { plain } else { nobody }
        );
        fs::write(folder.join("pebble.json"), settings).unwrap();
        let listen = format!("listen {HOME}:{plain}\n listen {HOME}:{tls} tls\n rules off");
        let config = format!("certificates https://{HOME}:{issuer}/dir\na.example.com {{\n {listen}\n files www\n}}\n");
        let mut lab = Self { folder, running: Vec::new(), root: root.clone(), config, tls };
        let (questions, dns) = (format!("{HOME}:{questions}"), format!("{HOME}:{dns}"));
        let none = ["-defaultIPv4", HOME, "-defaultIPv6", "", "-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""];
        lab.start(&programs.join("pebble-challtestsrv"), &[&none[..], &["-dnsserver", &questions, "-management", &dns]].concat());
        let settings = lab.folder.join("pebble.json");
        lab.start(&programs.join("pebble"), &["-strict", "-config", settings.to_str().unwrap(), "-dnsserver", &questions]);
        let end = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect((HOME, pebble)).is_err() || TcpStream::connect((HOME, issuer)).is_err() {
            assert!(Instant::now() < end, "Pebble does not start.");
            thread::sleep(Duration::from_millis(20));
        }
        let url = format!("https://{HOME}:{pebble}/roots/0");
        fs::write(lab.folder.join("root.pem"), said(Command::new("curl").args(["-sSf", "--cacert"]).arg(root).arg(url))).unwrap();
        lab
    }

    /// The programs come from the network: they get no rights, and they end with this test.
    fn start(&mut self, program: &Path, arguments: &[&str]) {
        let mut command = Command::new("setpriv");
        command.args(["--no-new-privs", "--pdeathsig", "KILL"]);
        if fs::metadata("/proc/self").unwrap().uid() == 0 {
            command.args(["--reuid=65534", "--regid=65534", "--clear-groups"]);
        }
        command.arg(program).args(arguments).env_clear().env("PEBBLE_VA_NOSLEEP", "1");
        self.running.push(command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    }

    fn server(&self) -> Server {
        let state = self.folder.join("state");
        let variables = [("JETGATE_STATE", state.to_str().unwrap()), ("SSL_CERT_FILE", self.root.to_str().unwrap())];
        Server::launch(&self.config, &[("www/index.html", "home")], &variables)
    }

    /// A connection whose certificate comes from Pebble, and the certificate.
    fn visit(&self) -> Option<(Stream, CertificateDer<'static>)> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(self.folder.join("root.pem")).unwrap()).unwrap();
        let config = ClientConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().unwrap();
        let config = Arc::new(config.with_root_certificates(roots).with_no_client_auth());
        let mut connection = ClientConnection::new(config, ServerName::try_from("a.example.com").unwrap()).unwrap();
        let mut socket = TcpStream::connect((HOME, self.tls)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).ok()?;
        }
        let certificate = connection.peer_certificates()?[0].clone().into_owned();
        Some((StreamOwned::new(connection, socket), certificate))
    }

    /// Waits for a certificate that is not this one.
    fn wait(&self, old: Option<&CertificateDer>, seconds: u64) -> (Stream, CertificateDer<'static>) {
        let end = Instant::now() + Duration::from_secs(seconds);
        loop {
            match self.visit().filter(|(_, new)| Some(new) != old) {
                Some(found) => return found,
                None => assert!(Instant::now() < end, "no new certificate has come"),
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for program in &mut self.running {
            let _ = program.kill();
            let _ = program.wait();
        }
        let _ = fs::remove_dir_all(&self.folder);
    }
}

#[test]
#[ignore = "needs Pebble"]
fn a_certificate_comes_stays_over_a_restart_and_is_renewed() {
    let lab = Lab::new(true, 90);
    let server = lab.server();
    let (mut stream, first) = lab.wait(None, 30);
    assert_eq!(ask(&mut stream, "a.example.com"), (200, b"home".to_vec()));
    assert!(server.logged("a.example.com: the certificate is here"));
    drop((stream, server));

    let server = lab.server();
    let (mut stream, second) = lab.visit().expect("the stored certificate is used at once");
    assert!(second == first && !server.log.lock().unwrap().contains("the certificate is here"));
    // It is renewed after two thirds of its time, and who is there already does not notice.
    let (mut new, _) = lab.wait(Some(&first), 100);
    assert_eq!(ask(&mut new, "a.example.com").0, 200);
    assert_eq!(ask(&mut stream, "a.example.com"), (200, b"home".to_vec()));
}

#[test]
#[ignore = "needs Pebble"]
fn a_certificate_comes_without_the_port_for_http() {
    let lab = Lab::new(false, 7_776_000);
    let _server = lab.server();
    assert_eq!(ask(&mut lab.wait(None, 90).0, "a.example.com").0, 200);
}
