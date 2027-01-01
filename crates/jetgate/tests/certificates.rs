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
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{MetadataExt, PermissionsExt},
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
         for n in $(seq 1200); do curl -s -o /dev/null http://{HOME}/ && break; sleep 0.05; done\n{commands}\nkill $server\n"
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
        format!("curl -s -m 60 {resolve} -w ' %{{http_code}} %{{redirect_url}} %{{exitcode}}\\n' {more}\n")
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
fn a_proof_that_is_handed_on_reaches_the_other_program() {
    let other = "location / { return 200 \"proof $request_uri\"; }";
    let way = |to: &str| {
        let proofs = format!("location ^~ /.well-known/acme-challenge/ {{ proxy_pass http://{to}; }}");
        format!("{proofs} location / {{ return 301 https://$host$request_uri; }}")
    };
    let site = |lines: &str| Server::with(&format!("events {{}} http {{ server {{ listen {HOME}:0; {lines} }} }}\n"), &[]);
    let origin = site(other);
    let server = site(&format!("server_name example.org; {}", way(&origin.address.to_string())));
    let proof = "/.well-known/acme-challenge/abc";
    has(&common::ask(&server, proof, ""), &["HTTP/1.1 200 ", &format!("proof {proof}")]);
    for path in ["/", "/a?b=1", "/.well-known/other"] {
        has(&common::ask(&server, path, ""), &["HTTP/1.1 301 ", &format!("https://example.org{path}\r\n")]);
    }

    // At the usual ports. The second name only has HTTPS, and the default server answers for it at port 80.
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("handed-on-{}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let [chain, key] = ["chain.pem", "key.pem"].map(|name| folder.join(name).display().to_string());
    let mut make = Command::new("openssl");
    make.args("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=example.com".split(' '));
    said(make.args([
        "-addext",
        "subjectAltName=DNS:example.com,DNS:www.example.com,DNS:temp.example.com",
        "-keyout",
        &key,
        "-out",
        &chain,
    ]));
    let config = format!(
        "worker_processes 2;\nevents {{}} http {{
            server {{ listen {HOME}:8888; {other} }}
            server {{ listen 80 default_server; server_name example.com; {} }}
            server {{ listen 80; server_name temp.example.com; return 302 https://$host$request_uri; }}
            server {{
                listen 443 ssl; server_name example.com www.example.com temp.example.com; ssl_certificate {chain}; ssl_certificate_key {key};
                location / {{ return 200 home; }}
            }}
        }}\n",
        way(&format!("{HOME}:8888"))
    );
    fs::write(folder.join("jetgate.conf"), config).unwrap();
    let names = ["example.com", "www.example.com"];
    let ask = |name: &str, more: &str| {
        let resolve = format!("--resolve {name}:80:{HOME} --resolve {name}:443:{HOME}");
        format!("curl -s -m 60 {resolve} -w ' %{{http_code}} %{{redirect_url}}\\n' {more}\n")
    };
    let commands = names.map(|name| {
        let all = [format!("http://{name}{proof}"), format!("-o /dev/null http://{name}/a?b"), format!("-k https://{name}/")];
        all.map(|more| ask(name, &more)).concat()
    });
    let temporary = ask("temp.example.com", "-o /dev/null http://temp.example.com/a?b=1");
    let Some(all) = alone(&folder, &(commands.concat() + &temporary)) else {
        return eprintln!("skipped: no network of its own is allowed here");
    };
    let wanted = names.map(|name| format!("proof {proof} 200 \n 301 https://{name}/a?b\nhome 200 \n"));
    assert_eq!(all, wanted.concat() + " 302 https://temp.example.com/a?b=1\n", "{}", fs::read_to_string(folder.join("log")).unwrap());
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn what_another_program_got_is_used_at_once_and_kept() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("others-{}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    // The keys that programs write: today's, and both that OpenSSL had before.
    let make = r#"cd "$1"; for kind in new ec rsa; do
        case $kind in rsa) key=rsa:2048;; *) key="ec -pkeyopt ec_paramgen_curve:P-256";; esac
        openssl req -x509 -newkey $key -nodes -days 30 -subj /CN=$kind -addext subjectAltName=DNS:$kind.example.com \
            -addext basicConstraints=critical,CA:FALSE -keyout $kind.key -out $kind.pem || exit 1
    done 2> log; openssl ec -in ec.key -out ec.old 2>> log && mv ec.old ec.key && openssl rsa -in rsa.key -traditional -out rsa.old 2>> log && mv rsa.old rsa.key"#;
    said(Command::new("bash").args(["-c", make, "bash"]).arg(&folder));
    let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap();
    assert!(read("ec.key").contains("BEGIN EC PRIVATE KEY") && read("rsa.key").contains("BEGIN RSA PRIVATE KEY"));
    let kinds = ["new", "ec", "rsa"];
    let site = |kind: &str| {
        let lines = format!("listen {HOME}:0 tls\n rules off\n certificate {kind}.pem {kind}.key renew\n respond 200 {kind}");
        format!("{kind}.example.com {{\n {lines}\n}}\n")
    };
    let config = format!("certificates https://{HOME}:1/dir\n{}", kinds.map(site).concat());
    let names: Vec<_> = kinds.iter().flat_map(|kind| [format!("{kind}.pem"), format!("{kind}.key")]).collect();
    let texts: Vec<_> = names.iter().map(|name| read(name)).collect();
    let files: Vec<_> = names.iter().zip(&texts).map(|(name, text)| (&**name, &**text)).collect();
    let state = folder.join("state");
    let mut roots = RootCertStore::empty();
    kinds.iter().for_each(|kind| roots.add(CertificateDer::from_pem_file(folder.join(format!("{kind}.pem"))).unwrap()).unwrap());
    let client = ClientConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().unwrap();
    let client = Arc::new(client.with_root_certificates(roots).with_no_client_auth());
    // The second time the other program is gone with its files.
    for files in [&files[..], &[]] {
        let server = Server::launch(&config, files, &[("JETGATE_STATE", state.to_str().unwrap())]);
        for kind in kinds {
            let name = format!("{kind}.example.com");
            let connection = ClientConnection::new(client.clone(), ServerName::try_from(name.clone()).unwrap()).unwrap();
            assert_eq!(ask(&mut StreamOwned::new(connection, server.connect()), &name), (200, kind.into()));
            let live = state.join("certificates/live").join(&name);
            let end = Instant::now() + PATIENCE;
            while !live.join("key.pem").exists() {
                assert!(Instant::now() < end, "other programs do not find {name}");
                thread::sleep(Duration::from_millis(20));
            }
            let [kept, brought] =
                [live.join("chain.pem"), folder.join(format!("{kind}.pem"))].map(|path| fs::read_to_string(path).unwrap());
            assert_eq!(kept, brought);
            assert_eq!(fs::metadata(live.join("key.pem")).unwrap().mode() & 0o777, 0o600);
        }
        let (is_fine, list) = server.say("certificates");
        assert!(is_fine && list.matches("  by jetgate, about 20").count() == 3, "{list}");
        let log = server.log.lock().unwrap().clone();
        assert!(!log.contains("waiting for the certificate") && !log.contains("Next try"), "{log}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// The certificate that a visitor gets for this name.
fn shown(server: &Server, name: &str) -> CertificateDer<'static> {
    let connection = ClientConnection::new(client(false, false), ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut stream = StreamOwned::new(connection, server.connect());
    assert_eq!(ask(&mut stream, name).0, 200);
    stream.conn.peer_certificates().unwrap()[0].clone().into_owned()
}

/// A website and its "www", each in a block of its own, as most configurations of nginx have it.
#[test]
fn sites_that_share_a_certificate_of_another_program_all_use_it() {
    let names = ["example.com", "www.example.com", "api.example.com"];
    let (chain, key) = signed_for(&names, -86_400, 30 * 86_400);
    let site =
        |name: &str| format!("{name} {{\n listen {HOME}:0 tls\n rules off\n certificate a.pem a.key renew\n respond 200 {name}\n}}\n");
    let config = format!("certificates https://{HOME}:1/dir\n{}", names.map(site).concat());
    let server = Server::with(&config, &[("a.pem", &chain), ("a.key", &key)]);
    let brought = CertificateDer::from_pem_slice(chain.as_bytes()).unwrap();
    for name in names {
        assert!(shown(&server, name) == brought, "{name}");
    }
    let (is_fine, list) = server.say("certificates");
    assert!(is_fine && list.matches("  by jetgate, about 20").count() == 3, "{list}");
    let log = server.log.lock().unwrap().clone();
    assert!(!log.contains("waiting for the certificate") && !log.contains("Next try"), "{log}");
}

#[test]
fn a_repaired_chain_with_the_same_site_certificate_takes_effect() {
    let (chain, key) = &authority().signed[0];
    let leaf = chain.strip_suffix(&authority().middle.0).unwrap();
    let config = "site.test {\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200\n}\n";
    let server = Server::with(config, &[("a.pem", leaf), ("a.key", key)]);
    // The client trusts the root and needs the server to send the intermediate.
    fs::write(server.folder.join("a.pem"), chain).unwrap();
    assert!(server.say("certificates").0);
    assert!(shown(&server, "site.test") == CertificateDer::from_pem_slice(leaf.as_bytes()).unwrap());
}

#[test]
fn a_certificate_that_starts_tomorrow_is_reported_at_startup() {
    let (chain, key) = signed_between("site.test", 1, 90);
    let config = "site.test {\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200\n}\n";
    let server = Server::with(config, &[("a.pem", &chain), ("a.key", &key)]);
    let (is_fine, list) = server.say("certificates");
    assert!(!is_fine && list.contains("the certificate in a.pem is not valid until") && list.contains("1 of 1 name without"), "{list}");
}

#[test]
fn a_new_certificate_in_the_files_needs_no_reload() {
    let server = two_sites("respond 200", "respond 200", &[], true);
    let put = |(chain, key): (String, String)| {
        fs::write(server.folder.join("a.pem"), chain).unwrap();
        fs::write(server.folder.join("a.key"), key).unwrap();
    };
    let look = || server.say("certificates");
    let (first, other) = (shown(&server, "site.test"), shown(&server, "other.test"));
    let (is_fine, list) = look();
    assert!(is_fine && list.contains("\n2 names with a good certificate.") && list.contains("not by jetgate, in a.pem"), "{list}");

    put(signed_again("site.test"));
    let (is_fine, list) = look();
    let second = shown(&server, "site.test");
    assert!(is_fine && second != first && shown(&server, "other.test") == other, "{list}");
    assert!(server.logged("a.pem, and it is in use. It is good until "));

    // What is worse than the one in use does not take its place, and the owner hears why.
    let (chain, key) = signed_again("site.test");
    let others = certificates();
    for (files, why) in [
        ((others[2].1.to_owned(), others[3].1.to_owned()), "a.pem is not for site.test, and the one in use is. Put another one there, or"),
        ((chain.clone(), "nothing".to_owned()), "a.key"),
        ((chain.clone(), others[3].1.to_owned()), "does not belong to the certificate"),
        (signed_between("site.test", 1, 90), "a.pem is not valid until"),
        (signed_between("site.test", -90, -1), "a.pem ended on 20"),
    ] {
        put(files);
        let (is_fine, list) = look();
        assert!(!is_fine && list.contains(why) && list.contains("\n1 of 2 names without a good certificate."), "{list}");
        assert!(shown(&server, "site.test") == second, "{why}");
    }
    // It says so in the log too, but not before somebody had the time to write both files.
    assert!(!server.log.lock().unwrap().contains("ended on"));
    look();
    assert!(server.logged("Put another one there. Until then, visitors get the one from before."));
    put((chain, key));
    assert!(look().0 && shown(&server, "site.test") != second);
}

#[test]
fn a_certificate_with_fewer_names_is_better_than_one_that_has_ended() {
    // It has to be good until the first questions have an answer, and nobody knows how busy the machine is.
    assert!([10, 40].into_iter().any(replace_one_that_ends), "this machine is too busy to try it");
}

/// Tries it with a certificate that is good for so many seconds. False if that was not enough.
fn replace_one_that_ends(seconds: i64) -> bool {
    let start = Instant::now();
    let (chain, key) = signed_for(&["site.test", "www.site.test", "gone.test"], -86_400, seconds);
    let end = Instant::now() + Duration::from_secs(seconds as u64 + 2);
    let config = "site.test, www.site.test {\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200\n}\n";
    let server = Server::with(config, &[("a.pem", &chain), ("a.key", &key)]);
    let put = |(chain, key): (String, String)| {
        fs::write(server.folder.join("a.pem"), chain).unwrap();
        fs::write(server.folder.join("a.key"), key).unwrap();
    };
    let first = shown(&server, "site.test");
    put(signed_again("site.test"));
    let (is_fine, list) = server.say("certificates");
    let is_first = shown(&server, "site.test") == first;
    if start.elapsed() > Duration::from_secs(seconds as u64 - 1) {
        return false;
    }
    assert!(!is_fine && list.contains("a.pem is not for www.site.test, and the one in use is.") && is_first, "{list}");
    thread::sleep(end.saturating_duration_since(Instant::now()));
    let (_, list) = server.say("certificates");
    assert!(
        shown(&server, "site.test") != first && list.contains("\nwww.site.test: the certificate in a.pem is for other names"),
        "{list}"
    );
    // Nobody asks for the third name here, so nobody misses it.
    put(signed_for(&["site.test", "www.site.test", "gone.test"], -86_400, 86_400 * 30));
    assert!(server.say("certificates").0);
    put(signed_for(&["site.test", "www.site.test"], -86_400, 86_400 * 30));
    let before = shown(&server, "site.test");
    assert!(server.say("certificates").0 && shown(&server, "www.site.test") != before);
    true
}

#[test]
fn certificates_are_listed_with_what_to_do() {
    let [soon, over] = [signed_between("soon.test", -80, 10), signed_between("over.test", -90, -1)];
    let files = [("soon.pem", &*soon.0), ("soon.key", &soon.1), ("over.pem", &over.0), ("over.key", &over.1)];
    let site = |names: &str, line: &str| format!("{names} {{\n listen 127.0.0.1:0 tls\n rules off\n {line}\n respond 200\n}}\n");
    let config = [
        site("site.test, www.site.test", "certificate a.pem a.key"),
        site("soon.test", "certificate soon.pem soon.key"),
        site("over.test", "certificate over.pem over.key"),
        site("example.com, example.org", ""),
    ];
    let state = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("listed-{}", process::id()));
    let config = format!("certificates https://{HOME}:1/dir\n{}", config.concat());
    let server = Server::launch(&config, &[&certificates()[..], &files].concat(), &[("JETGATE_STATE", state.to_str().unwrap())]);
    assert!(server.logged("Next try"));
    let (is_fine, list) = server.say("certificates");
    let lines: Vec<Vec<_>> = list.lines().map(|line| line.split_whitespace().collect()).collect();
    let row = |name: &str| lines.iter().find(|line| line.first() == Some(&name)).unwrap()[1..4].join(" ");
    // A second later it is a day less.
    let has = |name: &str, days: u64| [days, days - 1].iter().any(|days| row(name).starts_with(&format!("{days} 20")));
    assert!(!is_fine && row("example.com") == "- not there" && row("www.site.test") == "- not there", "{list}");
    assert!(row("over.test").starts_with("0 20") && has("soon.test", 10) && has("site.test", 30), "{list}");
    for text in [
        "\nexample.com, example.org: No connection to 127.0.0.1. ",
        "\nover.test: the certificate has ended, so browsers warn their users. Put a new one into over.pem, and it is in use within a minute.",
        "\nsoon.test: the certificate ends soon. Put a new one into soon.pem",
        "\nwww.site.test: the certificate in a.pem is for other names, so browsers warn their users.",
        "\n5 of 6 names without a good certificate.\n",
    ] {
        assert!(list.contains(text), "{text} is not in\n{list}");
    }
    let _ = fs::remove_dir_all(state);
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
    shown(&server, "site.test");
    let (is_fine, list) = server.say("certificates");
    assert!(!is_fine && list.contains("\nexample.com: No certificate can be ordered, because ") && !list.contains("Next try"), "{list}");
}

/// A free port. They are counted, so that two tests never find the same one, and lie below those that the system gives to anybody.
fn port() -> u16 {
    static COUNT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + (process::id() % 1_000) as u16 * 10;
    let mut ports = std::iter::repeat_with(|| first + COUNT.fetch_add(1, Ordering::Relaxed));
    ports.find(|&port| is_free((HOME, port))).unwrap()
}

/// Pebble, and the DNS that it asks. Both end with the test.
struct Lab {
    folder: PathBuf,
    running: Vec<Child>,
    root: PathBuf,
    config: String,
    /// Where the server listens that orders.
    at: &'static str,
    plain: u16,
    tls: u16,
}

impl Lab {
    /// The certificates are good for so many seconds. Without `http`, the issuer finds nobody at the port for HTTP.
    fn new(http: bool, seconds: u32) -> Self {
        Self::asked_at(seconds, |plain, tls, nobody| [if http { plain } else { nobody }, tls])
    }

    /// The same with the ports where the issuer looks for proofs, from those of the server and one where nobody is.
    fn asked_at(seconds: u32, ports: impl FnOnce(u16, u16, u16) -> [u16; 2]) -> Self {
        let programs = PathBuf::from(env::var_os("PEBBLE").expect("PEBBLE is not set. The top of this file says where to read on."));
        let [issuer, pebble, dns, questions, plain, tls, nobody] = std::array::from_fn(|_| port());
        let folder = env::temp_dir().join(format!("jetgate-lab-{issuer}"));
        fs::create_dir(&folder).unwrap();
        let [at_http, at_tls] = ports(plain, tls, nobody);
        let [certificate, key, root] = ["cert.pem", "key.pem", "pebble.minica.pem"].map(|name| programs.join(name));
        let settings = format!(
            r#"{{"pebble": {{"listenAddress": "{HOME}:{issuer}", "managementListenAddress": "{HOME}:{pebble}",
            "certificate": {certificate:?}, "privateKey": {key:?}, "httpPort": {at_http}, "tlsPort": {at_tls},
            "retryAfter": {{"authz": 1, "order": 1}},
            "profiles": {{"default": {{"description": "Usual", "validityPeriod": {seconds}}}}}}}}}"#
        );
        fs::write(folder.join("pebble.json"), settings).unwrap();
        // The renewal test can wait 100 seconds on an open connection, longer than the usual idle minute.
        let listen = format!("listen {HOME}:{plain}\n listen {HOME}:{tls} tls\n timeout idle 120s\n rules off");
        let config = format!("certificates https://{HOME}:{issuer}/dir\na.example.com {{\n {listen}\n files www\n}}\n");
        let mut lab = Self { folder, running: Vec::new(), root: root.clone(), config, at: HOME, plain, tls };
        let (questions, dns) = (format!("{HOME}:{questions}"), format!("{HOME}:{dns}"));
        let none = ["-defaultIPv4", HOME, "-defaultIPv6", "", "-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""];
        lab.start(&programs.join("pebble-challtestsrv"), &[&none[..], &["-dnsserver", &questions, "-management", &dns]].concat());
        let settings = lab.folder.join("pebble.json");
        lab.start(&programs.join("pebble"), &["-strict", "-config", settings.to_str().unwrap(), "-dnsserver", &questions]);
        let end = Instant::now() + PATIENCE;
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
        let mut socket = TcpStream::connect((self.at, self.tls)).unwrap();
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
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
    assert_eq!(ask(&mut stream, "a.example.com"), (200, b"home".to_vec()));
    // It is renewed after two thirds of its time, and who is there already does not notice.
    let (mut new, _) = lab.wait(Some(&first), 100);
    assert_eq!(ask(&mut new, "a.example.com"), (200, b"home".to_vec()));
    assert_eq!(ask(&mut stream, "a.example.com"), (200, b"home".to_vec()));
}

/// A CDN in front asks over HTTPS for what the issuer wanted over HTTP. Here a redirect does the same.
#[test]
#[ignore = "needs Pebble"]
fn a_proof_is_shown_over_https_too() {
    let front = TcpListener::bind((HOME, 0)).unwrap();
    let mut lab = Lab::asked_at(7_776_000, |_, _, nobody| [front.local_addr().unwrap().port(), nobody]);
    let tls = lab.tls;
    thread::spawn(move || {
        for mut socket in front.incoming().flatten() {
            let head: Vec<_> = BufReader::new(&socket).lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let path = head.first().and_then(|line| line.split(' ').nth(1)).unwrap_or_default();
            let to = format!("https://b.example.com:{tls}{path}");
            let _ = write!(socket, "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let [chain, key] = ["b.pem", "b.key"].map(|name| lab.folder.join(name).display().to_string());
    let mut make = Command::new("openssl");
    make.args("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=b.example.com".split(' '));
    said(make.args(["-addext", "subjectAltName=DNS:b.example.com", "-keyout", &key, "-out", &chain]));
    lab.config.push_str(&format!("b.example.com {{\n listen {HOME}:{tls} tls\n certificate {chain} {key}\n respond 200\n}}\n"));
    let _server = lab.server();
    lab.wait(None, 30);
}

#[test]
#[ignore = "needs Pebble"]
fn a_certificate_comes_without_the_port_for_http() {
    let lab = Lab::new(false, 7_776_000);
    let _server = lab.server();
    assert_eq!(ask(&mut lab.wait(None, 90).0, "a.example.com").0, 200);
}

/// Whoever stops the server while it orders finds nothing of it in the DNS later.
#[test]
#[ignore = "needs Pebble"]
fn a_server_that_stops_takes_its_records_out_of_the_dns() {
    let mut lab = Lab::new(true, 7_776_000);
    let [program, list] = ["dns.sh", "list"].map(|name| lab.folder.join(name));
    // It takes a while, as with a company that hosts the DNS.
    let script = format!("#!/bin/sh\n[ $1 = add ] || sleep 0.5\necho $1 $3 >> {}\n", list.display());
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    lab.config = lab.config.replacen("/dir\n", &format!("/dir dns run {}\n", program.display()), 1);
    let mut server = lab.server();
    let lines = || fs::read_to_string(&list).unwrap_or_default();
    let end = Instant::now() + PATIENCE;
    while lines().is_empty() {
        assert!(Instant::now() < end, "no record is set");
        thread::sleep(Duration::from_millis(5));
    }
    server.signal(libc::SIGTERM);
    assert_eq!(server.ended().0, Some(0));
    let lines = lines();
    let (added, removed) = lines.trim_end().split_once('\n').expect("the record is still in the DNS");
    assert_eq!((added.strip_prefix("add "), removed.lines().count()), (removed.strip_prefix("remove "), 1));
}

/// The names of a cluster lead to all of its servers. Here the issuer only ever asks the one that has not ordered.
#[test]
#[ignore = "needs Pebble"]
fn a_certificate_comes_when_the_issuer_asks_another_server() {
    let mut lab = Lab::new(true, 7_776_000);
    let key = lab.folder.join("cluster.key");
    fs::write(&key, "key".repeat(20)).unwrap();
    fs::set_permissions(&key, PermissionsExt::from_mode(0o600)).unwrap();
    lab.at = "127.0.0.2";
    let cluster = format!("cluster {HOME} {} {{\n key {}\n port {}\n}}\n", lab.at, key.display(), port());
    let site = format!("http://a.example.com {{\n listen {HOME}:{}\n rules off\n respond 200 other\n}}\n", lab.plain);
    let _asked = Server::with(&format!("{cluster}{site}"), &[]);
    lab.config = format!("{cluster}{}", lab.config.replace(&format!("listen {HOME}:"), &format!("listen {}:", lab.at)));
    let server = lab.server();
    assert_eq!(ask(&mut lab.wait(None, 30).0, "a.example.com"), (200, b"home".to_vec()));
    assert!(!server.log.lock().unwrap().contains("Next try"), "the first order was good");
}

/// Those that are sent on have no page for an issuer: it only gets to see the certificate that is made for it.
#[test]
#[ignore = "needs Pebble"]
fn connections_that_are_sent_on_get_their_certificate_over_their_own_port() {
    let mut lab = Lab::new(false, 7_776_000);
    let back = TcpListener::bind((HOME, 0)).unwrap();
    let address = back.local_addr().unwrap();
    let visits = Arc::new(AtomicU16::new(0));
    let counted = visits.clone();
    thread::spawn(move || {
        for mut stream in back.incoming().flatten() {
            counted.fetch_add(1, Ordering::Relaxed);
            let _ = stream.write_all(b"welcome");
        }
    });
    let site = |name: &str, lines: &str| {
        format!("tls://{name}.example.com {{\n listen {HOME}:{}\n app {address}\n log streams.log\n {lines}\n}}\n", lab.tls)
    };
    // The issuer comes from an address that nobody knows before, so no rule holds it up.
    let sites = site("a", "") + &site("b", "deny all");
    lab.config = format!("{}\n{sites}", lab.config.lines().next().unwrap());
    let server = lab.server();
    let mut all = String::new();
    BufReader::new(lab.wait(None, 90).0).read_line(&mut all).unwrap();
    assert_eq!(all, "welcome");
    let end = Instant::now() + Duration::from_secs(60);
    while !server.logged("b.example.com: the certificate is here") {
        assert!(Instant::now() < end, "There is no certificate for the second one.");
    }
    let log = server.written("streams.log", " end=application");
    assert!(!log.contains("b.example.com") && visits.load(Ordering::Relaxed) == 1, "{log}");
}

/// "jetgate check" refuses such a file. A server goes on, because its other sites need no token, but it says so.
#[test]
fn a_start_and_a_reload_say_that_a_token_is_missing_or_open_to_all() {
    let config = |token: &str| {
        format!(
            "site.test {{\n listen 127.0.0.1:0 tls\n rules off\n certificate a.pem a.key\n respond 200\n}}\n\
             *.example.com {{\n listen 127.0.0.1:0 tls\n rules off\n certificates https://{HOME}:1/dir dns cloudflare {token}\n respond 200\n}}\n"
        )
    };
    let server = Server::with(&config("no.token"), &certificates());
    assert!(server.logged("certificates over DNS: the token ") && server.logged("no.token cannot be read: No such file or directory"));
    shown(&server, "site.test");
    for (name, mode) in [("open.token", 0o644), ("good.token", 0o600)] {
        fs::write(server.folder.join(name), "top-secret").unwrap();
        fs::set_permissions(server.folder.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    let (is_done, said) = server.change(&config("open.token"));
    assert!(is_done && said.contains("every user of this machine can open the token ") && !said.contains("top-secret"), "{said}");
    let (is_done, said) = server.change(&config("good.token"));
    assert!(is_done && !said.contains("over DNS"), "{said}");
}
