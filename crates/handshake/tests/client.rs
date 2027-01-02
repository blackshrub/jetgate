//! A client that we have not written tells whether the handshake is right: rustls, with the messages of QUIC.
use handshake::{Alert, Found, Group, Identity, Key, Level, One, Server, Site, Step, Suite, Tickets};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore,
    crypto::aws_lc_rs::{cipher_suite::*, default_provider, kx_group::*},
    pki_types::CertificateDer,
    quic::{ClientConnection, KeyChange, PacketKey, Space, Version},
};
use std::sync::{Arc, Mutex};

/// Gives out numbers and keeps the texts.
#[derive(Default)]
struct Kept(Mutex<Vec<Vec<u8>>>);

impl Tickets for Kept {
    fn seal(&self, text: &[u8]) -> Option<Vec<u8>> {
        let mut kept = self.0.lock().unwrap();
        kept.push(text.to_vec());
        Some(vec![kept.len() as u8; 16])
    }
    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(usize::from(ticket[0]) - 1).cloned()
    }
    fn lifetime(&self) -> u32 {
        3600
    }
}

fn site(kind: &'static rcgen::SignatureAlgorithm) -> (Site, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate_for(kind).unwrap();
    let made = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap().self_signed(&key).unwrap();
    let identity = Identity::new(&[made.der()], Key::from_der(&key.serialize_der()).unwrap(), &[]).unwrap();
    let site = Site { tickets: Some(Arc::new(Kept::default())), ..Site::new(vec![Arc::new(identity)], b"h3") };
    (site, made.der().clone())
}

fn trust(certificate: &CertificateDer<'static>, change: impl FnOnce(&mut rustls::crypto::CryptoProvider)) -> ClientConfig {
    let (mut provider, mut roots) = (default_provider(), RootCertStore::empty());
    change(&mut provider);
    roots.add(certificate.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(provider.into()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut config = config.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config
}

struct Outcome {
    found: Found,
    kind: HandshakeKind,
    rounds: usize,
}

/// Both keys fit when one side opens what the other has sealed.
fn fits(ours: &handshake::Secret, suite: Suite, theirs: &dyn PacketKey) {
    use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    let kind = [&AES_128_GCM, &AES_256_GCM, &CHACHA20_POLY1305][suite as usize - Suite::Aes128 as usize];
    let (mut key, mut iv) = (vec![0; suite.key_size()], [0; 12]);
    ours.expander().fill("quic key", b"", &mut key);
    ours.expander().fill("quic iv", b"", &mut iv);
    let key = LessSafeKey::new(UnboundKey::new(kind, &key).unwrap());
    let mut text = b"text".to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(b"head"), &mut text).unwrap();
    assert_eq!(theirs.decrypt_in_place(0, b"head", &mut text).unwrap(), b"text");
}

fn shake(site: &Site, trust: &Arc<ClientConfig>, now: u64, piece: usize) -> Result<Outcome, Alert> {
    let mut server = Server::new(Arc::new(One(Arc::new(site.clone()))), Some(b"ours"[..].into()), now);
    let mut client = ClientConnection::new(trust.clone(), Version::V1, "example.com".try_into().unwrap(), b"theirs".to_vec()).unwrap();
    let (mut level, mut rounds) = (Level::Initial, 0);
    loop {
        // One round: all that the client has to say, in small pieces, and all that follows from it.
        let mut said: Vec<(Level, Vec<u8>)> = Vec::new();
        loop {
            let mut bytes = Vec::new();
            let new = client.write_hs(&mut bytes);
            let is_silent = bytes.is_empty() && new.is_none();
            said.push((level, bytes));
            match new {
                Some(KeyChange::Handshake { .. }) => level = Level::Handshake,
                Some(KeyChange::OneRtt { .. }) => level = Level::Application,
                None if is_silent => break,
                None => {}
            }
        }
        rounds += 1;
        let mut is_quiet = true;
        for (level, bytes) in said {
            bytes.chunks(piece).try_for_each(|piece| server.read(level, piece))?;
        }
        while let Some(step) = server.step()? {
            is_quiet = false;
            match step {
                Step::Send(level, bytes) => {
                    let space = [Space::Initial, Space::Handshake, Space::ApplicationData][level as usize];
                    client.read_hs_in_space(&bytes, space).unwrap();
                }
                Step::Keys(Level::Handshake, keys) => {
                    let mut early = Vec::new();
                    if let Some(KeyChange::Handshake { keys: theirs }) = client.write_hs(&mut early) {
                        fits(&keys.ours, keys.suite, &*theirs.remote.packet);
                        level = Level::Handshake;
                    }
                    assert!(early.is_empty());
                }
                Step::Keys(_, keys) => {
                    // The client says its last word together with these keys.
                    let mut last = Vec::new();
                    let Some(KeyChange::OneRtt { keys: theirs, .. }) = client.write_hs(&mut last) else { panic!("no keys") };
                    fits(&keys.ours, keys.suite, &*theirs.remote.packet);
                    level = Level::Application;
                    assert!(server.step()?.is_none() && !server.is_over());
                    last.chunks(piece).try_for_each(|piece| server.read(Level::Handshake, piece))?;
                    assert!(server.is_over());
                }
            }
        }
        if is_quiet || !client.is_handshaking() && server.is_over() {
            break;
        }
    }
    assert!(!client.is_handshaking() && server.is_over());
    assert_eq!((client.quic_transport_parameters(), client.alpn_protocol()), (Some(&b"ours"[..]), Some(&b"h3"[..])));
    let found = server.found().clone();
    assert_eq!((found.quic.as_deref(), found.name.as_deref()), (Some(&b"theirs"[..]), Some("example.com")));
    Ok(Outcome { found, kind: client.handshake_kind().unwrap(), rounds })
}

#[test]
fn every_kind_of_key_signs() {
    let curves = [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519];
    let against_quantum_computers = [&rcgen::PKCS_ML_DSA_44, &rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_87];
    for kind in [&rcgen::PKCS_RSA_SHA256].into_iter().chain(curves).chain(against_quantum_computers) {
        let (site, certificate) = site(kind);
        let trust = Arc::new(trust(&certificate, |_| {}));
        for piece in [1, 700, 1 << 16] {
            let outcome = shake(&site, &trust, 0, piece).unwrap();
            assert_eq!((outcome.found.is_resumed, outcome.found.group), (piece != 1, Some(Group::X25519MlKem768)));
        }
    }
}

#[test]
fn every_suite_and_group_works() {
    let (site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    for (theirs, ours) in [
        (TLS13_AES_128_GCM_SHA256, Suite::Aes128),
        (TLS13_AES_256_GCM_SHA384, Suite::Aes256),
        (TLS13_CHACHA20_POLY1305_SHA256, Suite::Chacha20),
    ] {
        for (their_group, group) in [
            (X25519MLKEM768, Group::X25519MlKem768),
            (SECP384R1MLKEM1024, Group::P384MlKem1024),
            (SECP256R1MLKEM768, Group::P256MlKem768),
            (X25519, Group::X25519),
            (SECP256R1, Group::P256),
            (SECP384R1, Group::P384),
        ] {
            let change = |provider: &mut rustls::crypto::CryptoProvider| {
                provider.kx_groups = vec![their_group];
                // QUIC needs the first one for the first packets, so it stays at the end.
                provider.cipher_suites = vec![theirs, TLS13_AES_128_GCM_SHA256];
            };
            let mut only = site.clone();
            only.suites = vec![ours];
            let outcome = shake(&only, &Arc::new(trust(&certificate, change)), 0, 1 << 16).unwrap();
            assert_eq!((outcome.found.suite, outcome.found.group, outcome.kind), (Some(ours), Some(group), HandshakeKind::Full));
        }
    }
}

#[test]
fn a_client_with_a_key_for_a_curve_only_is_asked_again() {
    let (site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    let trust = Arc::new(trust(&certificate, |provider| provider.kx_groups = vec![X25519, SECP384R1MLKEM1024]));
    let outcome = shake(&site, &trust, 0, 1 << 16).unwrap();
    assert_eq!((outcome.kind, outcome.found.group), (HandshakeKind::FullWithHelloRetryRequest, Some(Group::P384MlKem1024)));
    // The ticket is good after a second question too.
    let outcome = shake(&site, &trust, 0, 1 << 16).unwrap();
    assert!(outcome.found.is_resumed && outcome.rounds <= 3);
}

#[test]
fn a_ticket_is_good_for_its_time_and_site() {
    let (mut site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    let trust = Arc::new(trust(&certificate, |_| {}));
    let is_resumed = |site: &Site, now| shake(site, &trust, now, 1 << 16).unwrap().found.is_resumed;
    assert!(!is_resumed(&site, 10_000));
    assert!(is_resumed(&site, 13_599));
    assert!(!is_resumed(&site, 17_199));
    // A ticket for SHA-256 does not fit a suite with SHA-384.
    site.suites = vec![Suite::Aes256];
    assert!(!is_resumed(&site, 17_200));
    assert!(is_resumed(&site, 17_200));
    site.tickets = None;
    assert!(!is_resumed(&site, 17_200));
}

#[test]
fn what_does_not_fit_ends_with_the_right_alert() {
    let (site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    let refused = |change: &dyn Fn(&mut Site), config: ClientConfig| {
        let mut site = site.clone();
        change(&mut site);
        shake(&site, &Arc::new(config), 0, 1 << 16).err()
    };
    let usual = || trust(&certificate, |_| {});
    assert_eq!(refused(&|_| {}, usual()), None);
    assert_eq!(refused(&|site| site.protocols = vec![b"h2"[..].into()], usual()), Some(Alert::NoApplicationProtocol));
    assert_eq!(refused(&|site| site.identities.clear(), usual()), Some(Alert::HandshakeFailure));
    assert_eq!(refused(&|site| site.groups = vec![], usual()), Some(Alert::HandshakeFailure));
    let mut silent = usual();
    silent.alpn_protocols.clear();
    assert_eq!(refused(&|_| {}, silent), Some(Alert::NoApplicationProtocol));
}

/// The messages of a client up to its last one, and the server that waits for that.
fn until_the_end(site: &Site, trust: &Arc<ClientConfig>) -> (Vec<u8>, Vec<u8>, Server) {
    let mut server = Server::new(Arc::new(One(Arc::new(site.clone()))), Some(b"ours"[..].into()), 0);
    let mut client = ClientConnection::new(trust.clone(), Version::V1, "example.com".try_into().unwrap(), b"theirs".to_vec()).unwrap();
    let (mut hello, mut last) = (Vec::new(), Vec::new());
    assert!(client.write_hs(&mut hello).is_none());
    server.read(Level::Initial, &hello).unwrap();
    while let Some(step) = server.step().unwrap() {
        if let Step::Send(level, bytes) = step {
            client.read_hs_in_space(&bytes, [Space::Initial, Space::Handshake][level as usize]).unwrap();
        }
        while client.write_hs(&mut last).is_some() {}
    }
    (hello, last, server)
}

#[test]
fn a_wrong_proof_ends_the_handshake() {
    let (site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    let trust = Arc::new(trust(&certificate, |_| {}));
    let read = |level, change: &dyn Fn(&mut Vec<u8>)| {
        let (_, mut last, mut server) = until_the_end(&site, &trust);
        change(&mut last);
        (server.read(level, &last).err(), server.is_over())
    };
    assert_eq!(read(Level::Handshake, &|_| {}), (None, true));
    assert_eq!(read(Level::Handshake, &|last| last[20] ^= 1), (Some(Alert::DecryptError), false));
    assert_eq!(read(Level::Handshake, &|last| last.push(0)), (Some(Alert::UnexpectedMessage), false));
    assert_eq!(read(Level::Initial, &|_| {}), (Some(Alert::UnexpectedMessage), false));
    assert_eq!(read(Level::Application, &|_| {}), (Some(Alert::UnexpectedMessage), false));
    // The client that comes back proves its ticket at the end of its first message.
    shake(&site, &trust, 0, 1 << 16).unwrap();
    let (mut hello, _, server) = until_the_end(&site, &trust);
    assert!(server.found().is_resumed);
    let mut server = Server::new(Arc::new(One(Arc::new(site.clone()))), Some(b"ours"[..].into()), 0);
    *hello.last_mut().unwrap() ^= 1;
    assert_eq!(server.read(Level::Initial, &hello).err(), Some(Alert::DecryptError));
}

#[test]
fn damaged_messages_never_get_through() {
    let (mut site, certificate) = site(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (hello, ..) = until_the_end(&site, &Arc::new(trust(&certificate, |provider| provider.kx_groups = vec![X25519])));
    site.groups = vec![Group::X25519];
    let sites = Arc::new(One(Arc::new(site)));
    let mut random = 88172645463325252u64;
    let mut next = |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random as usize % below
    };
    for _ in 0..30_000 {
        let mut message = hello.clone();
        for _ in 0..=next(3) {
            match next(3) {
                0 => {
                    let at = 4 + next(message.len() - 4);
                    message[at] = next(256) as u8;
                }
                1 => {
                    message.remove(4 + next(message.len() - 4));
                }
                _ => message.insert(4 + next(message.len() - 4), next(256) as u8),
            }
        }
        // Some changes are harmless, such as another random number. What counts: no panic, and no end without the proof.
        let size = message.len() - 4;
        message[1..4].copy_from_slice(&(size as u32).to_be_bytes()[1..]);
        let mut server = Server::new(sites.clone(), Some(b"ours"[..].into()), 0);
        match server.read(Level::Initial, &message) {
            Ok(()) => assert!(matches!(server.step(), Ok(Some(Step::Send(Level::Initial, _))))),
            Err(_) => assert!(matches!(server.step(), Ok(None)) && server.read(Level::Initial, &hello).is_err()),
        }
        assert!(!server.is_over());
    }
}
