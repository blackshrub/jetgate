//! A rustls client talks to the crate in memory. The certificates are made with openssl for each run.
use handshake::{Alert, Group, Level, Server, Step};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, DnType, IsCa, KeyIdMethod, KeyPair,
    RevokedCertParams, SerialNumber, date_time_ymd,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group::*};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, HandshakeKind, SignatureScheme};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use std::{env, fs, path::PathBuf, process, thread};
use tls::*;

fn folder() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let folder = env::temp_dir().join(format!("tls-test-{}-{}", process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    fs::create_dir_all(&folder).unwrap();
    folder
}

/// A certificate that signs itself, and its key, both as PEM.
fn made(kind: &str) -> (Vec<u8>, Vec<u8>) {
    // The openssl of this system may be too old for a key against quantum computers.
    if kind == "ML-DSA-65" {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let made = CertificateParams::new(vec!["example.com".to_owned()]).unwrap().self_signed(&key).unwrap();
        let pem = |kind: &str, bytes: &[u8]| {
            let file = folder().join("bytes");
            fs::write(&file, bytes).unwrap();
            let text = process::Command::new("openssl").args(["base64", "-in"]).arg(&file).output().unwrap().stdout;
            fs::remove_dir_all(file.parent().unwrap()).unwrap();
            format!("-----BEGIN {kind}-----\n{}-----END {kind}-----\n", String::from_utf8(text).unwrap()).into_bytes()
        };
        return (pem("CERTIFICATE", made.der()), pem("PRIVATE KEY", &key.serialize_der()));
    }
    made_for("DNS:example.com,DNS:*.example.net", kind)
}

fn made_for(names: &str, kind: &str) -> (Vec<u8>, Vec<u8>) {
    let folder = folder();
    fs::write(folder.join("conf"), "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
    let mut command = process::Command::new("openssl");
    command.current_dir(&folder).args([
        "req",
        "-x509",
        "-nodes",
        "-config",
        "conf",
        "-days",
        "30",
        "-subj",
        "/O=Example Ltd/CN=example.com",
    ]);
    command.args(["-addext", "basicConstraints=critical,CA:FALSE", "-addext", &format!("subjectAltName={names}")]);
    command.args(["-keyout", "key", "-out", "certificate", "-newkey"]);
    match kind.strip_prefix("P-") {
        Some(_) => command.args(["ec", "-pkeyopt", &format!("ec_paramgen_curve:{kind}")]),
        None => command.arg(kind),
    };
    let result = command.output().expect("openssl is needed for this test");
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let files = (fs::read(folder.join("certificate")).unwrap(), fs::read(folder.join("key")).unwrap());
    fs::remove_dir_all(folder).unwrap();
    files
}

/// The same as PEM. The kind is "x509" for a certificate, and "pkey" for a key.
fn pem(kind: &str, bytes: &[u8]) -> Vec<u8> {
    let file = folder().join("bytes");
    fs::write(&file, bytes).unwrap();
    let result = process::Command::new("openssl").args([kind, "-inform", "DER", "-in"]).arg(&file).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    fs::remove_dir_all(file.parent().unwrap()).unwrap();
    result.stdout
}

fn certificate(kind: &str) -> Certificate {
    let (chain, key) = made(kind);
    Certificate::from_pem(&chain, &key).unwrap()
}

fn site(names: &[&str], certificate: Certificate, rules: Rules) -> (Vec<String>, Site) {
    (names.iter().map(|name| name.to_string()).collect(), Site { certificates: vec![certificate], rules })
}

/// Finds a name as it is written, or the longest one with a star.
fn sites(list: Vec<(Vec<String>, Site)>) -> Result<Sites, (usize, Problem)> {
    let (names, sites): (Vec<_>, Vec<_>) = list.into_iter().unzip();
    Sites::new(sites, move |name| {
        let has = |wanted: &str| names.iter().position(|names| names.iter().any(|name| name == wanted));
        let above = |name: &str| Some(format!("*{}", &name[name.find('.')?..]));
        has(name).or_else(|| std::iter::successors(above(name), |last| above(&last[2..])).find_map(|star| has(&star)))
    })
}

fn server(list: Vec<(Vec<String>, Site)>) -> Tls {
    Tls::new(sites(list).unwrap())
}

/// Takes any certificate, but checks the signatures.
#[derive(Debug)]
struct Trusting(CryptoProvider);

impl ServerCertVerifier for Trusting {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signed, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signed, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client(groups: &[&'static dyn SupportedKxGroup], identity: Option<&(Vec<u8>, Vec<u8>)>, protocols: &[&str]) -> ClientConfig {
    let mut provider = default_provider();
    if !groups.is_empty() {
        provider.kx_groups = groups.to_vec();
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap();
    let builder = builder.dangerous().with_custom_certificate_verifier(Arc::new(Trusting(default_provider())));
    let mut config = match identity {
        Some((chain, key)) => {
            let chain = CertificateDer::pem_slice_iter(chain).collect::<Result<_, _>>().unwrap();
            builder.with_client_auth_cert(chain, PrivateKeyDer::from_pem_slice(key).unwrap()).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.as_bytes().to_vec()).collect();
    config
}

struct Link {
    client: ClientConnection,
    server: Connection,
    step: usize,
    inbox: Vec<u8>,
    received: Vec<u8>,
    answer: Vec<u8>,
    flights: Vec<usize>,
    fault: Option<rustls::Error>,
}

impl Link {
    fn new(config: &Arc<ClientConfig>, name: &str, tls: &Tls) -> Self {
        let mut client = ClientConnection::new(config.clone(), name.to_string().try_into().unwrap()).unwrap();
        client.set_buffer_limit(None);
        let (inbox, received, answer, flights) = Default::default();
        Self { client, server: tls.connection(None), step: usize::MAX, inbox, received, answer, flights, fault: None }
    }

    /// Carries bytes in both directions until nobody has more to say.
    fn run(&mut self) -> Result<(), Error> {
        loop {
            let (mut wire, mut output, mut plain) = (Vec::new(), Vec::new(), Vec::new());
            while self.client.wants_write() {
                self.client.write_tls(&mut wire).unwrap();
            }
            let mut result = Ok(());
            for piece in wire.chunks(self.step) {
                self.inbox.extend_from_slice(piece);
                match self.server.receive(&mut self.inbox, &mut plain, &mut output) {
                    Ok(received) => {
                        plain.drain(..).for_each(|range| self.received.extend_from_slice(&self.inbox[range]));
                        self.inbox.drain(..received.used);
                    }
                    Err(error) => {
                        result = Err(error);
                        break;
                    }
                }
            }
            self.flights.push(output.len());
            self.deliver(&output);
            result?;
            if wire.is_empty() && output.is_empty() {
                return Ok(());
            }
        }
    }

    fn deliver(&mut self, mut output: &[u8]) {
        while !output.is_empty() && self.fault.is_none() {
            self.client.read_tls(&mut output).unwrap();
            self.fault = self.client.process_new_packets().err();
            let _ = self.client.reader().read_to_end(&mut self.answer);
        }
    }

    fn shown(&self) -> &[u8] {
        &self.client.peer_certificates().unwrap()[0]
    }
}

fn der(pem: &[u8]) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem).unwrap().to_vec()
}

#[test]
fn every_key_version_and_cipher_carries_a_megabyte_both_ways() {
    let text: Vec<u8> = (0..1_000_000u32).map(|number| ((number * 7) >> 3) as u8).collect();
    let (mut tried, all) = (0, rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES);
    for kind in ["P-256", "P-384", "rsa:2048", "ed25519", "ML-DSA-65"] {
        let certificate = certificate(kind);
        for suite in all {
            let name = format!("{:?}", suite.suite()).replace("TLS13_", "TLS_");
            let newest = if suite.tls13().is_some() { Version::Tls13 } else { Version::Tls12 };
            if newest == Version::Tls12 && (name.contains("RSA") != kind.starts_with("rsa") || kind == "ML-DSA-65") {
                continue;
            }
            let rules = Rules { oldest: newest, newest, ciphers: vec![name], ..Rules::default() };
            let mut link = Link::new(
                &Arc::new(client(&[], None, &["h2", "http/1.1"])),
                "example.com",
                &server(vec![site(&[], certificate.clone(), rules)]),
            );
            link.client.writer().write_all(&text).unwrap();
            link.run().unwrap();
            assert!(link.received == text && link.server.ready());
            let mut output = Vec::new();
            link.server.send(&[&text[..300], &text[300..]], &mut output).unwrap();
            link.server.close(&mut output);
            assert_eq!(link.server.send(&[b"late"], &mut output), Err(Error::NotReady));
            link.deliver(&output);
            assert!(link.answer == text && link.fault.is_none());
            assert_eq!((link.server.cipher(), link.server.version()), (Some(suite.suite()), Some(suite.version().version)));
            assert_eq!((link.server.alpn(), link.server.server_name()), (Some(&b"h2"[..]), Some("example.com")));
            assert!(link.server.into_kernel().is_ok());
            tried += 1;
        }
    }
    assert_eq!(tried, 5 * 3 + 4 * 3);
}

#[test]
fn messages_may_arrive_in_any_pieces() {
    let tls = server(vec![site(&[], certificate("P-256"), Rules::default())]);
    for (step, fragment) in [(1, None), (usize::MAX, Some(64)), (1, Some(64)), (7, Some(100))] {
        let mut config = client(&[], None, &["http/1.1"]);
        config.max_fragment_size = fragment;
        let mut link = Link::new(&Arc::new(config), "example.com", &tls);
        link.step = step;
        link.client.writer().write_all(&[b'x'; 1_000]).unwrap();
        link.run().unwrap();
        link.client.send_close_notify();
        link.run().unwrap();
        assert_eq!((link.received.len(), link.inbox.len(), link.server.alpn()), (1_000, 0, Some(&b"http/1.1"[..])));
    }
}

#[test]
fn a_greeting_may_fill_a_whole_record() {
    let tls = server(vec![site(&[], certificate("P-256"), Rules::default())]);
    let greeting = |names: &[usize]| {
        let mut config = client(&[], None, &[]);
        config.alpn_protocols = names.iter().map(|length| vec![b'a'; *length]).chain([b"h2".to_vec()]).collect();
        let (config, mut wire) = (Arc::new(config), Vec::new());
        ClientConnection::new(config.clone(), "example.com".try_into().unwrap()).unwrap().write_tls(&mut wire).unwrap();
        (Link::new(&config, "example.com", &tls), wire.len() - 5)
    };
    let mut names = vec![250; 50];
    while 16_384 - greeting(&names).1 > 256 {
        names.push(250);
    }
    names.push(16_384 - greeting(&names).1 - 1);
    let (mut link, length) = greeting(&names);
    assert_eq!(length, 16_384);
    link.run().unwrap();
    assert!(link.server.ready() && link.server.alpn() == Some(b"h2"));
}

#[test]
fn an_answer_goes_on_after_the_visitor_has_changed_the_keys() {
    let tls = server(vec![site(&[], certificate("P-256"), Rules::default())]);
    let mut link = Link::new(&Arc::new(client(&[], None, &[])), "example.com", &tls);
    link.run().unwrap();
    for text in [&b"x"[..], &[b'y'; 1_390], &[b'z'; 40_000]] {
        // The other side has to answer with new keys of its own, in front of its text.
        link.client.refresh_traffic_keys().unwrap();
        link.run().unwrap();
        let mut output = Vec::new();
        link.server.send(&[text], &mut output).unwrap();
        // A message of five bytes, one for its kind and sixteen that protect it.
        assert_eq!(output[..5], [23, 3, 3, 0, 22]);
        link.deliver(&output);
        assert!(link.fault.is_none() && std::mem::take(&mut link.answer) == text);
    }
}

#[test]
fn what_is_no_record_is_refused_at_once() {
    let tls = server(vec![site(&[], certificate("P-256"), Rules::default())]);
    // The first has a version that does not exist, the second is longer than any record, the third is HTTP.
    for bytes in [&b"\x16\0\x02\0\x1d\0\x0d\x01\0\x02"[..], b"\x16\x03\x01\xff\xff\x01\0", b"GET / HTTP/1.1\r\n\r\n"] {
        for end in 5..=bytes.len() {
            let (mut connection, mut output) = (tls.connection(None), Vec::new());
            assert!(connection.receive(&mut bytes[..end].to_vec(), &mut Vec::new(), &mut output).is_err(), "{end} bytes of {bytes:?}");
            assert_eq!(output, [21, 3, 3, 0, 2, 2, 10]);
        }
    }
}

#[test]
fn a_site_with_one_certificate_for_each_name_shows_the_right_one() {
    let made = ["DNS:example.com", "DNS:www.example.com", "DNS:*.example.com"].map(|name| made_for(name, "P-256"));
    let one = |index: usize| Certificate::from_pem(&made[index].0, &made[index].1).unwrap();
    let tls = server(vec![site(&["example.com", "www.example.com", "*.example.com"], one(0), Rules::default())]);
    let shown = |name: &str| {
        let mut link = Link::new(&Arc::new(client(&[], None, &[])), name, &tls);
        link.run().unwrap();
        let place = |shown: &[u8]| made.iter().position(|made| shown == der(&made.0));
        let quic = shake(&tls.quic(), name, &client(&[], None, &["h3"])).unwrap().certificate;
        assert_eq!(place(link.shown()), place(&quic), "{name}");
        place(&quic)
    };
    assert_eq!(["example.com", "www.example.com"].map(shown), [Some(0); 2]);
    tls.renew(0, vec![one(0), one(1), one(2)]);
    let all = ["example.com", "www.example.com", "a.example.com", "other.example", "192.0.2.1"];
    assert_eq!(all.map(shown), [Some(0), Some(1), Some(2), Some(0), Some(0)]);
}

#[test]
fn a_name_chooses_certificate_and_rules() {
    let made: Vec<_> = (0..4).map(|_| made("P-256")).collect();
    let one = |index: usize| Certificate::from_pem(&made[index].0, &made[index].1).unwrap();
    let old = Rules { newest: Version::Tls12, ..Rules::default() };
    let tls = server(vec![
        site(&["first.example"], one(0), Rules::default()),
        site(&["example.com"], one(1), old),
        site(&["*.example.net"], one(2), Rules::default()),
        site(&["*.deep.example.net"], one(3), Rules::default()),
    ]);
    let config = Arc::new(client(&[], None, &[]));
    let cases = [
        ("example.com", 1),
        ("a.example.net", 2),
        ("a.b.example.net", 2),
        ("a.deep.example.net", 3),
        ("example.net", 0),
        ("other.example", 0),
        ("192.0.2.1", 0),
    ];
    for (name, index) in cases {
        let mut link = Link::new(&config, name, &tls);
        link.run().unwrap();
        assert!(link.shown() == der(&made[index].0), "{name}");
        let version = if index == 1 { rustls::ProtocolVersion::TLSv1_2 } else { rustls::ProtocolVersion::TLSv1_3 };
        assert_eq!(link.server.version(), Some(version));
    }

    // A challenge answers only visitors with its protocol, until it ends.
    let key = PrivateKeyDer::from_pem_slice(&made[3].1).unwrap().secret_der().to_vec();
    tls.challenge("example.com", der(&made[3].0), key).unwrap();
    let asking = Arc::new(client(&[], None, &["acme-tls/1"]));
    let mut link = Link::new(&asking, "example.com", &tls);
    link.run().unwrap();
    assert!(link.shown() == der(&made[3].0) && link.server.alpn() == Some(b"acme-tls/1"));
    tls.end_challenge("example.com");
    let mut link = Link::new(&asking, "example.com", &tls);
    assert!(link.run().is_err() && matches!(link.fault, Some(rustls::Error::AlertReceived(_))));

    // New sites are for new visitors. The others go on.
    let mut old = Link::new(&config, "other.example", &tls);
    old.run().unwrap();
    tls.replace(sites(vec![site(&[], one(2), Rules::default())]).unwrap());
    let mut new = Link::new(&Arc::new(client(&[], None, &[])), "other.example", &tls);
    new.run().unwrap();
    old.client.writer().write_all(b"still here").unwrap();
    old.run().unwrap();
    assert!(old.received == b"still here" && old.shown() == der(&made[0].0) && new.shown() == der(&made[2].0));

    // The same goes for a new certificate of one site, also where HTTP/3 has shown the one before.
    let quic = tls.quic();
    let shown = |quic: &Arc<dyn QuicSites>| shake(quic, "other.example", &client(&[], None, &["h3"])).unwrap().certificate;
    assert!(shown(&quic) == der(&made[2].0));
    tls.renew(0, vec![one(0)]);
    let mut newest = Link::new(&Arc::new(client(&[], None, &[])), "other.example", &tls);
    newest.run().unwrap();
    new.client.writer().write_all(b"still here").unwrap();
    new.run().unwrap();
    assert!(new.received == b"still here" && newest.shown() == der(&made[0].0) && shown(&quic) == der(&made[0].0));
}

struct Shaken {
    certificate: Vec<u8>,
    kind: HandshakeKind,
    found: handshake::Found,
}

fn shake(sites: &Arc<dyn QuicSites>, name: &str, config: &ClientConfig) -> Result<Shaken, handshake::Alert> {
    shake_at(1_000_000, sites, name, config)
}

/// A handshake as in HTTP/3, at this second: only the messages, without records.
fn shake_at(now: u64, sites: &Arc<dyn QuicSites>, name: &str, config: &ClientConfig) -> Result<Shaken, handshake::Alert> {
    use rustls::quic::{ClientConnection, KeyChange, Space, Version};
    let mut config = config.clone();
    config.enable_sni = name != "-";
    let to = ServerName::try_from(if name == "-" { "nobody.example" } else { name }.to_owned()).unwrap();
    let mut client = ClientConnection::new(Arc::new(config), Version::V1, to, Vec::new()).unwrap();
    let mut server = Server::new(sites.clone(), Some(Box::default()), now);
    let mut level = Level::Initial;
    // Two rounds are enough, and the third brings the ticket.
    for _ in 0..3 {
        let mut said = Vec::new();
        let mut heard = |client: &mut ClientConnection, said: &mut Vec<_>| {
            let mut bytes = Vec::new();
            let next = client.write_hs(&mut bytes);
            said.push((level, bytes));
            match next {
                Some(KeyChange::Handshake { .. }) => level = Level::Handshake,
                Some(KeyChange::OneRtt { .. }) => level = Level::Application,
                None => {}
            }
        };
        heard(&mut client, &mut said);
        while let Some(step) = server.step()? {
            if let Step::Send(at, bytes) = step {
                client.read_hs_in_space(&bytes, [Space::Initial, Space::Handshake, Space::ApplicationData][at as usize]).unwrap();
                // Its keys have to be fetched before it reads what they open.
                heard(&mut client, &mut said);
            }
        }
        for (level, bytes) in said.into_iter().filter(|(_, bytes)| !bytes.is_empty()) {
            server.read(level, &bytes)?;
        }
    }
    assert!(server.is_over() && !client.is_handshaking());
    let certificate = client.peer_certificates().unwrap()[0].to_vec();
    Ok(Shaken { certificate, kind: client.handshake_kind().unwrap(), found: server.into_found() })
}

#[test]
fn http3_shows_the_same_certificates_as_tcp() {
    let made: Vec<_> = ["P-256", "P-384", "rsa:2048", "ed25519", "ML-DSA-65"].into_iter().map(made).collect();
    let one = |index: usize| Certificate::from_pem(&made[index].0, &made[index].1).unwrap();
    let strict = Rules { quantum_safe: true, ..Rules::default() };
    let closed = [
        Rules { newest: Version::Tls12, ..Rules::default() },
        Rules { protocols: vec!["h2".into()], ..Rules::default() },
        Rules { ciphers: vec!["TLS_AES_256_GCM_SHA384".into()], ..Rules::default() },
        Rules { clients: Clients::Required(vec![der(&made[0].0).into()]), ..Rules::default() },
    ];
    let mut list = vec![
        site(&["first.example"], one(0), Rules::default()),
        site(&["*.example.net"], one(1), Rules::default()),
        site(&["rsa.example"], one(2), Rules::default()),
        site(&["strict.example"], one(3), strict),
        site(&["quantum.example"], one(4), Rules::default()),
    ];
    let names = ["old.example", "h2.example", "cipher.example", "asks.example"];
    list.extend(names.iter().zip(closed).map(|(name, rules)| site(&[name], one(0), rules)));
    let tls = server(list);
    let (quic, usual) = (tls.quic(), client(&[], None, &["h3"]));
    let first = [("first.example", 0), ("other.example", 0), ("-", 0)];
    let others = [("a.example.net", 1), ("rsa.example", 2), ("strict.example", 3), ("quantum.example", 4)];
    for (name, index) in first.into_iter().chain(others) {
        let shaken = shake(&quic, name, &usual).unwrap();
        assert!(shaken.certificate == der(&made[index].0), "{name}");
        assert_eq!((shaken.found.name.as_deref(), tls.quic_site(shaken.found.name.as_deref())), ((name != "-").then_some(name), index));
        assert_eq!(shaken.found.group, Some(Group::X25519MlKem768));
        assert!(tls.has_quic(index));
    }
    for (name, index) in names.into_iter().zip(5..) {
        assert_eq!(shake(&quic, name, &usual).err(), Some(Alert::UnrecognizedName), "{name}");
        assert!(!tls.has_quic(index));
    }
    // A client without a group that is safe from quantum computers gets in, except where that is not allowed.
    for (group, number) in [(X25519, Group::X25519), (SECP384R1, Group::P384)] {
        let simple = client(&[group], None, &["h3"]);
        assert_eq!(shake(&quic, "first.example", &simple).unwrap().found.group, Some(number));
        assert_eq!(shake(&quic, "strict.example", &simple).err(), Some(Alert::HandshakeFailure));
    }
}

#[test]
fn a_visitor_with_http3_resumes_too() {
    let (first, second) = (certificate("P-256"), certificate("P-256"));
    let new =
        || server(vec![site(&["a.example"], first.clone(), Rules::default()), site(&["b.example"], second.clone(), Rules::default())]);
    let (usual, one, two) = (client(&[], None, &["h3"]), new().quic(), new().quic());
    // The keys are those of the whole process, so another set of the same sites knows the ticket too.
    for (name, sites, expected) in [
        ("a.example", &one, HandshakeKind::Full),
        ("a.example", &two, HandshakeKind::Resumed),
        ("b.example", &one, HandshakeKind::Full),
        ("b.example", &one, HandshakeKind::Resumed),
    ] {
        let shaken = shake(sites, name, &usual).unwrap();
        assert_eq!((shaken.kind, shaken.found.is_resumed), (expected, expected == HandshakeKind::Resumed), "{name}");
    }
    // One from a visit over TCP does not count here, and brings nobody down.
    let (tls, mut both) = (new(), client(&[], None, &["http/1.1"]));
    Link::new(&Arc::new(both.clone()), "a.example", &tls).run().unwrap();
    both.alpn_protocols = vec![b"h3".to_vec()];
    assert_eq!(shake(&tls.quic(), "a.example", &both).unwrap().kind, HandshakeKind::Full);
}

#[test]
fn a_ticket_for_http3_is_good_for_twelve_hours() {
    let (usual, sites) = (client(&[], None, &["h3"]), server(vec![site(&[], certificate("P-256"), Rules::default())]).quic());
    let hours = 12 * 60 * 60;
    // Each visit brings a new ticket, which counts from then on.
    for (now, expected) in [(0, HandshakeKind::Full), (hours - 1, HandshakeKind::Resumed), (2 * hours - 1, HandshakeKind::Full)] {
        assert_eq!(shake_at(now, &sites, "example.com", &usual).unwrap().kind, expected, "{now}");
    }
}

#[test]
fn a_visitor_resumes_on_another_worker() {
    let certificate = certificate("P-256");
    for newest in [Version::Tls12, Version::Tls13] {
        let rules = Rules { newest, ..Rules::default() };
        let config = Arc::new(client(&[], None, &[]));
        for expected in [HandshakeKind::Full, HandshakeKind::Resumed, HandshakeKind::Resumed] {
            let (config, certificate, rules) = (config.clone(), certificate.clone(), rules.clone());
            let worker = move || {
                let mut link = Link::new(&config, "example.com", &server(vec![site(&[], certificate, rules)]));
                link.run().unwrap();
                assert_eq!(link.server.handshake(), Some(expected));
                assert_eq!(link.client.tls13_tickets_received(), (newest == Version::Tls13) as u32);
                println!("{newest:?} {expected:?}: first flight {} bytes", link.flights[0]);
            };
            thread::spawn(worker).join().unwrap();
        }
    }
}

#[test]
fn browsers_need_no_second_round() {
    let tls = server(vec![site(&[], certificate("P-256"), Rules::default())]);
    let run = |groups: &[&'static dyn SupportedKxGroup]| {
        let mut link = Link::new(&Arc::new(client(groups, None, &[])), "example.com", &tls);
        link.run().unwrap();
        link.server.handshake()
    };
    // Browsers of today, those from before ML-KEM, and clients that only know the curves of NIST.
    assert_eq!(run(&[X25519MLKEM768, X25519, SECP256R1, SECP384R1]), Some(HandshakeKind::Full));
    assert_eq!(run(&[X25519, SECP256R1, SECP384R1]), Some(HandshakeKind::Full));
    assert_eq!(run(&[SECP256R1, SECP384R1]), Some(HandshakeKind::Full));
    // For which group the client sends its key is its own choice, so these two are only shown.
    println!("P-256, X25519, X25519MLKEM768 listed: {:?}", run(&[SECP256R1, X25519, X25519MLKEM768]));
    println!("P-384, P-256 listed: {:?}", run(&[SECP384R1, SECP256R1]));
}

/// Sends a key for the first group only, although it knows more.
#[derive(Debug)]
struct OnlyFirst;

impl KeyShareSelector for OnlyFirst {
    fn select_key_shares(&self, _: Option<usize>, _: &[&'static dyn SupportedKxGroup]) -> KeyShareSelection {
        KeyShareSelection::new().with(0)
    }
}

#[test]
fn the_key_exchange_holds_against_a_quantum_computer_whenever_the_visitor_knows_one() {
    use rustls::HandshakeKind::{Full, FullWithHelloRetryRequest as Twice};
    let strict = Rules { oldest: Version::Tls13, quantum_safe: true, ..Rules::default() };
    let certificate = certificate("P-256");
    let tls = server(vec![site(&["example.com"], certificate.clone(), Rules::default()), site(&["strict.test"], certificate, strict)]);
    let run = |name: &str, groups: &[&'static dyn SupportedKxGroup]| {
        let mut config = client(groups, None, &[]);
        config.kx_selector = &OnlyFirst;
        let mut link = Link::new(&Arc::new(config), name, &tls);
        link.run().ok()?;
        let group = link.server.group()?;
        Some((link.server.handshake()?, tls::group_name(group), tls::is_quantum_safe(group)))
    };
    let new: [(&'static dyn SupportedKxGroup, _); 3] =
        [(X25519MLKEM768, "X25519MLKEM768"), (SECP384R1MLKEM1024, "SecP384r1MLKEM1024"), (SECP256R1MLKEM768, "SecP256r1MLKEM768")];
    for (group, name) in new {
        assert_eq!(run("example.com", &[group]), Some((Full, name, true)));
        // This visitor only sends a key for a curve. It is asked again, because safety is worth a round trip.
        assert_eq!(run("example.com", &[X25519, group]), Some((Twice, name, true)));
        assert_eq!(run("strict.test", &[group]), Some((Full, name, true)));
        assert_eq!(run("strict.test", &[X25519, group]), Some((Twice, name, true)));
    }
    assert_eq!(run("example.com", &[X25519]), Some((Full, "X25519", false)));
    assert_eq!(run("example.com", &[SECP256R1]), Some((Full, "prime256v1", false)));
    assert_eq!(run("strict.test", &[X25519, SECP256R1, SECP384R1]), None);
}

#[test]
fn a_compressed_certificate_makes_the_first_flight_smaller() {
    for kind in ["P-256", "rsa:2048"] {
        let tls = server(vec![site(&[], certificate(kind), Rules::default())]);
        let with = client(&[], None, &[]);
        let mut without = client(&[], None, &[]);
        without.cert_decompressors = Vec::new();
        let [with, without] = [with, without].map(|config| {
            let mut link = Link::new(&Arc::new(config), "example.com", &tls);
            link.run().unwrap();
            link.flights[0]
        });
        println!("{kind}: first flight {with} bytes compressed, {without} plain");
        assert!(with < without);
    }
}

#[test]
fn certificates_of_visitors_are_checked() {
    let (own, other) = (made("P-256"), made("P-256"));
    let roots = vec![der(&own.0).into()];
    let certificate = certificate("P-256");
    let with = |clients| server(vec![site(&[], certificate.clone(), Rules { clients, ..Rules::default() })]);
    let (open, optional, required) = (with(Clients::NotAsked), with(Clients::Optional(roots.clone())), with(Clients::Required(roots)));
    let run = |config: &Arc<ClientConfig>, tls: &Tls| {
        let mut link = Link::new(config, "example.com", tls);
        link.run().map(|()| (link.server.client_certificate().map(|shown| shown.to_vec()), link.server.handshake().unwrap()))
    };
    let (nobody, known) = (Arc::new(client(&[], None, &[])), Arc::new(client(&[], Some(&own), &[])));
    assert_eq!(run(&nobody, &open), Ok((None, HandshakeKind::Full)));
    // The ticket of a site that does not ask is worth nothing where one is required.
    assert!(run(&nobody, &required).is_err());
    assert_eq!(run(&nobody, &optional), Ok((None, HandshakeKind::Full)));
    assert!(run(&nobody, &required).is_err());
    assert_eq!(run(&known, &required), Ok((Some(der(&own.0)), HandshakeKind::Full)));
    assert_eq!(run(&known, &required), Ok((Some(der(&own.0)), HandshakeKind::Resumed)));
    assert!(run(&Arc::new(client(&[], Some(&other), &[])), &optional).is_err());
}

#[test]
fn a_ticket_ends_with_the_certificate_of_the_visitor() {
    let second = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let certificate = certificate("P-256");
    let run = |config: &Arc<ClientConfig>, name: &str, tls: &Tls| {
        let mut link = Link::new(config, name, tls);
        link.run().map(|()| link.server.handshake().unwrap())
    };
    for newest in [Version::Tls12, Version::Tls13] {
        // Without a name, the ticket is written in another way.
        for name in ["example.com", "192.0.2.1"] {
            // A busy machine may need longer for two visits than the certificate is good.
            let (config, tls, end) = [2, 20, 90]
                .into_iter()
                .find_map(|seconds| {
                    let (end, key) = (second() + seconds, KeyPair::generate().unwrap());
                    let mut params = CertificateParams::default();
                    params.not_after = date_time_ymd(1970, 1, 1) + Duration::from_secs(end);
                    let shown = params.self_signed(&key).unwrap().der().clone();
                    let clients = Clients::Required(vec![shown.clone()]);
                    let tls = server(vec![site(&[], certificate.clone(), Rules { clients, newest, ..Rules::default() })]);
                    let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
                    let key = default_provider().key_provider.load_private_key(key).unwrap();
                    let mut config = client(&[], None, &[]);
                    config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![shown], key)));
                    let config = Arc::new(config);
                    let kinds = [(); 3].map(|()| run(&config, name, &tls));
                    (second() <= end).then(|| {
                        assert_eq!(kinds, [Ok(HandshakeKind::Full), Ok(HandshakeKind::Resumed), Ok(HandshakeKind::Resumed)]);
                        (config, tls, end)
                    })
                })
                .unwrap();
            while second() <= end {
                thread::sleep(Duration::from_millis(50));
            }
            assert!(run(&config, name, &tls).is_err(), "{newest:?} {name}");
        }
    }
}

type Issuer = CertifiedIssuer<'static, KeyPair>;

fn issuer(name: &str) -> Issuer {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// The list of revoked certificates with these numbers. It ends with the beginning of the year.
fn list_by(issuer: &Issuer, numbers: &[u64], year: i32) -> CertificateRevocationListDer<'static> {
    let revoked = |&number: &u64| RevokedCertParams {
        serial_number: SerialNumber::from(number),
        revocation_time: date_time_ymd(2020, 1, 1),
        reason_code: None,
        invalidity_date: None,
    };
    let list = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(year, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: numbers.iter().map(revoked).collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    list.signed_by(issuer).unwrap().der().clone()
}

#[test]
fn a_revoked_certificate_is_refused() {
    let (issuer, certificate) = (issuer("Own"), certificate("P-256"));
    let visitor = |number: u64| {
        let (key, mut params) = (KeyPair::generate().unwrap(), CertificateParams::default());
        params.serial_number = Some(SerialNumber::from(number));
        let shown = params.signed_by(&key, &issuer).unwrap().der().clone();
        let key = default_provider().key_provider.load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into())).unwrap();
        let mut config = client(&[], None, &[]);
        config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![shown], key)));
        Arc::new(config)
    };
    let with = |numbers: &[u64], year| {
        let (clients, revoked) = (Clients::Required(vec![issuer.der().clone()]), vec![list_by(&issuer, numbers, year)]);
        server(vec![site(&[], certificate.clone(), Rules { clients, revoked, ..Rules::default() })])
    };
    let run = |config: &Arc<ClientConfig>, tls: &Tls| {
        let mut link = Link::new(config, "example.com", tls);
        link.run().map(|()| link.server.handshake().unwrap())
    };
    let (kept, lost, before, after) = (visitor(1), visitor(2), with(&[], 2100), with(&[2], 2100));
    assert_eq!(run(&lost, &before), Ok(HandshakeKind::Full));
    assert_eq!(run(&lost, &before), Ok(HandshakeKind::Resumed));
    // A ticket from before the new list does not help.
    assert!(run(&lost, &after).is_err());
    assert_eq!(run(&kept, &after), Ok(HandshakeKind::Full));
    assert_eq!(run(&kept, &after), Ok(HandshakeKind::Resumed));
    // Nobody knows what has been taken back since this list ended.
    assert!(run(&kept, &with(&[2], 2021)).is_err());
}

#[test]
fn a_revoked_certificate_of_an_application_is_refused() {
    let issuer = issuer("Own");
    let application = |number: u64| {
        let (key, mut params) = (KeyPair::generate().unwrap(), CertificateParams::new(vec!["example.com".to_owned()]).unwrap());
        params.serial_number = Some(SerialNumber::from(number));
        let shown = params.signed_by(&key, &issuer).unwrap();
        let certificate = Certificate::from_pem(&pem("x509", shown.der()), &pem("pkey", key.serialized_der())).unwrap();
        server(vec![site(&[], certificate, Rules::default())])
    };
    let with = |list: &CertificateRevocationListDer<'static>| Client::trusting(vec![issuer.der().clone()], vec![list.clone()]).unwrap();
    let run = |client: &Client, tls: &Tls| {
        let (mut client, mut server) = (client.connect("example.com").unwrap(), tls.connection(None));
        let mut to_server = Vec::new();
        client.receive(&mut [], &mut Vec::new(), &mut to_server)?;
        while !to_server.is_empty() {
            let mut to_client = Vec::new();
            server.receive(&mut std::mem::take(&mut to_server), &mut Vec::new(), &mut to_client)?;
            client.receive(&mut to_client, &mut Vec::new(), &mut to_server)?;
        }
        Ok::<_, Error>(client.handshake().unwrap())
    };
    let (kept, lost) = (application(1), application(2));
    let list = list_by(&issuer, &[2], 2100);
    let (before, after) = (with(&list_by(&issuer, &[], 2100)), with(&list));
    assert_eq!(run(&before, &lost), Ok(HandshakeKind::Full));
    assert_eq!(run(&before, &lost), Ok(HandshakeKind::Resumed));
    // A session from before the new list does not help.
    assert!(run(&after, &lost).is_err());
    assert_eq!(run(&after, &kept), Ok(HandshakeKind::Full));
    assert!(!before.is_same(&after) && after.is_same(&with(&list)));
    // Nobody knows what has been taken back since this list ended.
    assert!(run(&with(&list_by(&issuer, &[2], 2021)), &kept).is_err());
}

#[test]
fn a_file_without_a_list_that_fits_is_a_mistake() {
    let (own, other, file) = (issuer("Own"), issuer("Other"), folder().join("revoked"));
    let read = |bytes: &[u8]| {
        fs::write(&file, bytes).unwrap();
        tls::revoked(&file, &[own.der().clone()])
    };
    let (good, ended, foreign) = (list_by(&own, &[2], 2100), list_by(&own, &[2], 2021), list_by(&other, &[2], 2100));
    assert_eq!(read(&good[..]), Ok(vec![good.clone()]));
    // Both begin on the first day of 2020. The one that ends first counts.
    assert_eq!(tls::time_of(&[good, ended]), Some((1_577_836_800, 1_609_459_200)));
    let wrong = [(&own.der()[..], "There is no list"), (&b"text"[..], "There is no list"), (&foreign[..], "is from another authority")];
    for (bytes, cause) in wrong {
        let problem = read(bytes).unwrap_err();
        assert!(problem.cause.contains(cause), "{problem:?}");
    }
}

#[test]
fn records_are_small_at_first_and_after_a_pause() {
    let mut link =
        Link::new(&Arc::new(client(&[], None, &[])), "example.com", &server(vec![site(&[], certificate("P-256"), Rules::default())]));
    link.run().unwrap();
    let mut lengths = |parts: &[&[u8]]| {
        let (mut output, mut lengths) = (Vec::new(), Vec::new());
        link.server.send(parts, &mut output).unwrap();
        let mut rest = &output[..];
        while !rest.is_empty() {
            let length = 5 + u16::from_be_bytes([rest[3], rest[4]]) as usize;
            lengths.push(length);
            rest = &rest[length..];
        }
        lengths
    };
    assert_eq!(lengths(&[&[1; 200], &[], &[2; 300], &[3; 50]]), [550 + 22]);
    let long = lengths(&[&[1; 200], &[2; 200_000]]);
    assert!(long[..47].iter().all(|length| *length <= 1_412) && long[48..].contains(&(16_384 + 22)), "{long:?}");
    assert_eq!(lengths(&[&[1; 20_000]]).len(), 2);
    thread::sleep(Duration::from_millis(1_050));
    assert_eq!(lengths(&[&[1; 20_000]]).len(), 15);
}

#[test]
fn faults_in_the_settings_are_explained() {
    let (own, other) = (made("P-256"), made("P-256"));
    let cause = |chain: &[u8], key: &[u8]| Certificate::from_pem(chain, key).unwrap_err().cause;
    assert_eq!(cause(&own.0, &other.1), "The private key in the key text does not belong to the certificate in the certificate text");
    assert_eq!(cause(&own.1, &own.1), "There is no certificate in the certificate text");
    assert_eq!(cause(&own.0, &own.0), "There is no private key in the key text");
    let missing = Certificate::from_files("missing.pem".as_ref(), "missing.key".as_ref(), None).unwrap_err();
    assert_eq!(missing.to_string(), "The file missing.pem does not exist. Correct the path or put the file there.");
    let good = Certificate::from_pem(&own.0, &own.1).unwrap();
    let (now, day) = (SystemTime::now(), Duration::from_secs(86_400));
    assert_eq!(good.warning(now), None);
    assert!(
        good.warning(now + day * 33).unwrap().contains("expired 3 days ago")
            || good.warning(now + day * 33).unwrap().contains("expired 2 days ago")
    );
    let faulty = |rules| sites(vec![site(&[], good.clone(), rules)]).unwrap_err().1.cause;
    assert!(faulty(Rules { ciphers: vec!["TLS_RSA_WITH_RC4_128_SHA".into()], ..Rules::default() }).contains("unknown or no longer safe"));
    assert!(faulty(Rules { oldest: Version::Tls13, newest: Version::Tls12, ..Rules::default() }).contains("above the newest"));
    assert!(sites(Vec::new()).is_err());
}

#[test]
fn a_file_without_authorities_is_explained() {
    let folder = folder();
    let (good, large) = (folder.join("good"), folder.join("large"));
    let (own, _) = made("P-256");
    fs::write(&good, &own).unwrap();
    fs::File::create(&large).unwrap().set_len(4 * 1024 * 1024 + 1).unwrap();
    assert_eq!(authorities(&good).unwrap(), [CertificateDer::from(der(&own))]);
    for (path, cure) in [
        (&folder, "Put the file itself there, and no folder, pipe or device"),
        (&large, "Check that it is the right file"),
        (&folder.join("missing"), "Correct the path or put the file there"),
    ] {
        assert_eq!(authorities(path).unwrap_err().cure, cure);
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn damaged_input_never_panics() {
    let tls = server(vec![
        site(&[], certificate("P-256"), Rules::default()),
        site(&["example.com"], certificate("P-256"), Rules { newest: Version::Tls12, ..Rules::default() }),
    ]);
    let configs = [None, Some(64)].map(|fragment| {
        let mut config = client(&[], None, &["h2"]);
        config.max_fragment_size = fragment;
        Arc::new(config)
    });
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below.max(1)
    };
    let (mut failed, mut ready) = (0, 0);
    for round in 0..20_000 {
        let mut link = Link::new(&configs[round % 2], ["example.com", "other.example"][round / 2 % 2], &tls);
        // Some faults come after the handshake, inside of what is encrypted.
        if round % 4 == 0 {
            link.run().unwrap();
            link.client.writer().write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            if round % 8 == 0 {
                let _ = link.client.refresh_traffic_keys();
            }
        }
        let mut wire = Vec::new();
        while link.client.wants_write() {
            link.client.write_tls(&mut wire).unwrap();
        }
        if round % 5 == 0 {
            wire = (0..random(400)).map(|_| random(256) as u8).collect();
            let length = (wire.len().saturating_sub(5) as u16).to_be_bytes();
            let kind = 20 + random(5) as u8;
            wire.iter_mut().zip([kind, 3, 3, length[0], length[1]]).for_each(|(byte, new)| *byte = new);
        }
        for _ in 0..random(4) {
            let at = random(wire.len());
            match random(3) {
                0 => wire.truncate(at),
                1 => wire.insert(at.min(wire.len()), random(256) as u8),
                _ => wire.iter_mut().skip(at).take(1).for_each(|byte| *byte ^= 1 << random(8)),
            }
        }
        let (mut plain, mut output) = (Vec::new(), Vec::new());
        while !wire.is_empty() {
            link.inbox.extend(wire.drain(..(1 + random(2 * wire.len())).min(wire.len())));
            match link.server.receive(&mut link.inbox, &mut plain, &mut output) {
                Ok(received) => drop(link.inbox.drain(..received.used)),
                Err(_) => failed += 1,
            }
            let _ = link.server.send(&[b"answer", b"body"], &mut output);
        }
        ready += link.server.ready() as usize;
        link.server.close(&mut output);
    }
    println!("{failed} refused, {ready} went on");
    assert!(failed > 5_000 && ready > 1_000);
}

#[test]
fn a_certificate_says_who_it_belongs_to() {
    let folder = folder();
    let subject = "/C=ID/O=A, B + \"C\"/OU=Größe/CN=#visitor/emailAddress=a@example.com";
    fs::write(folder.join("conf"), "[req]\ndistinguished_name=dn\n[dn]\n").unwrap();
    let run = |arguments: &[&str]| {
        let result = process::Command::new("openssl").current_dir(&folder).args(arguments).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        result.stdout
    };
    let new = ["req", "-x509", "-nodes", "-config", "conf", "-utf8", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
    run(&[&new[..], &["-set_serial", "0xF012", "-subj", subject, "-keyout", "key", "-out", "certificate"]].concat());
    // What openssl says is what other servers pass on.
    let said =
        run(&["x509", "-in", "certificate", "-noout", "-subject", "-issuer", "-serial", "-fingerprint", "-sha1", "-nameopt", "RFC2253"]);
    let said = String::from_utf8(said).unwrap();
    let after =
        |start: &str| said.lines().find_map(|line| line.strip_prefix(start)).unwrap_or_else(|| panic!("{start} in {said}")).to_owned();
    let found = Identity::of(&der(&fs::read(folder.join("certificate")).unwrap())).unwrap();
    assert_eq!(found.subject, after("subject="));
    assert_eq!(found.issuer, after("issuer="));
    assert_eq!(found.serial, after("serial="));
    let print = said.lines().find(|line| line.contains("ingerprint=")).unwrap().split_once('=').unwrap().1.replace(':', "");
    assert_eq!(found.fingerprint, print.to_ascii_lowercase());
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_locked_key_opens_with_a_password_from_a_file() {
    let folder = folder();
    let file = |name: &str| folder.join(name);
    let lock = |arguments: &[&str]| {
        let mut command = process::Command::new("openssl");
        command.current_dir(&folder).args(arguments).args(["-in", "open", "-out", "key", "-passout", "pass:right one"]);
        let result = command.output().expect("openssl is needed for this test");
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    };
    let load = |password: Option<&str>| Certificate::from_files(&file("chain"), &file("key"), password.map(file).as_deref());
    let say = |password: Option<&str>| load(password).unwrap_err().to_string().replace(&format!("{}/", folder.display()), "");
    fs::write(file("passwords"), "wrong one\r\n\r\nright one\r\n").unwrap();
    fs::write(file("wrong"), "wrong one\nright one \n").unwrap();
    for kind in ["P-256", "rsa:2048"] {
        let (chain, key) = made(kind);
        fs::write(file("chain"), chain).unwrap();
        fs::write(file("open"), key).unwrap();
        for (cipher, hash) in [
            ("aes-256-cbc", "hmacWithSHA1"),
            ("aes-128-cbc", "hmacWithSHA256"),
            ("aes-256-cbc", "hmacWithSHA384"),
            ("aes-256-cbc", "hmacWithSHA512"),
        ] {
            lock(&["pkcs8", "-topk8", "-v2", cipher, "-v2prf", hash]);
            let own = load(Some("passwords")).unwrap();
            let ready = server(vec![site(&[], own, Rules::default())]);
            let mut link = Link::new(&Arc::new(client(&[], None, &["h2"])), "example.com", &ready);
            link.client.writer().write_all(b"question").unwrap();
            link.run().unwrap();
            let mut output = Vec::new();
            link.server.send(&[b"answer"], &mut output).unwrap();
            link.deliver(&output);
            assert!(link.received == b"question" && link.answer == b"answer", "{kind} {cipher} {hash}");
        }
    }
    let cure = "Write the password into a file, and name it after the key, such as: password /etc/ssl/key.password.";
    assert_eq!(say(None), format!("The private key in the file key is locked with a password. {cure}"));
    let cure = "Write the right password into that file, in a line of its own.";
    assert_eq!(
        say(Some("wrong")),
        format!("The private key in the file key is locked, and no password in the file wrong opens it. {cure}")
    );
    assert!(say(Some("gone")).starts_with("The file gone does not exist."));
    let cure = "which is not supported. Write it without the password with: openssl pkey -in old.pem -out new.pem.";
    lock(&["pkcs8", "-topk8", "-scrypt"]);
    assert_eq!(say(Some("passwords")), format!("The private key in the file key is locked with scrypt, {cure}"));
    lock(&["rsa", "-aes256", "-traditional"]);
    assert_eq!(say(None), format!("The private key in the file key is locked in the older form of OpenSSL, {cure}"));
    // A key that is open needs no password, and the file is not even read.
    fs::copy(file("open"), file("key")).unwrap();
    assert!(load(None).is_ok() && load(Some("gone")).is_ok());
    fs::remove_dir_all(&folder).unwrap();
}
