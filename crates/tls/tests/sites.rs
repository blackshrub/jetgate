//! Which version, cipher and certificate a visitor gets, by the rules of the site and by what the visitor offers.
mod common;

use common::*;
use rustls::crypto::aws_lc_rs::{cipher_suite::*, default_provider};
use rustls::version::{TLS12, TLS13};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, SupportedCipherSuite, SupportedProtocolVersion,
};
use std::sync::Arc;
use tls::*;

type Versions<'a> = &'a [&'static SupportedProtocolVersion];

fn visitor(own: &Issuer, versions: Versions, ciphers: &[SupportedCipherSuite], protocol: &str) -> ClientConnection {
    let mut provider = default_provider();
    if !ciphers.is_empty() {
        provider.cipher_suites = ciphers.to_vec();
    }
    let mut roots = RootCertStore::empty();
    roots.add(own.der().clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions).unwrap();
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
    ClientConnection::new(Arc::new(config), "example.com".try_into().unwrap()).unwrap()
}

fn written(client: &mut ClientConnection) -> Vec<u8> {
    let mut bytes = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut bytes).unwrap();
    }
    bytes
}

/// The handshake. Afterwards `client` knows the certificate.
fn visit(client: &mut ClientConnection, tls: &Tls) -> Result<Connection, Error> {
    let mut server = tls.connection(None);
    loop {
        let (mut input, mut output) = (written(client), Vec::new());
        if input.is_empty() {
            assert!(server.ready());
            return Ok(server);
        }
        server.receive(&mut input, &mut Vec::new(), &mut output)?;
        let mut output = &output[..];
        while !output.is_empty() {
            client.read_tls(&mut output).unwrap();
            client.process_new_packets().map_err(Error::Tls)?;
        }
    }
}

#[test]
fn the_rules_of_a_site_decide_about_old_versions() {
    let own = issuer("Own");
    let version = |rules: &Rules, versions: Versions| {
        let application = application(issued(&own, 1), rules.clone());
        visit(&mut visitor(&own, versions, &[], "h2"), &application).ok().and_then(|server| server.version())
    };
    let (usual, safe) = (Rules::default(), Rules { quantum_safe: true, ..Rules::default() });
    assert_eq!(version(&usual, &[&TLS12]), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(version(&usual, &[&TLS12, &TLS13]), Some(ProtocolVersion::TLSv1_3));
    // TLS 1.2 has no key exchange that a quantum computer could not undo.
    assert_eq!(version(&safe, &[&TLS12]), None);
    assert_eq!(version(&safe, &[&TLS12, &TLS13]), Some(ProtocolVersion::TLSv1_3));
    let site = Site { certificates: vec![issued(&own, 1)], rules: Rules { newest: Version::Tls12, ..safe } };
    let (number, problem) = Sites::new(vec![site], |_| None).unwrap_err();
    assert!(number == 0 && problem.cause.contains("TLS 1.2 has no key exchange that is safe"), "{problem:?}");
}

#[test]
fn a_small_device_gets_chacha_and_all_others_short_aes() {
    let own = issuer("Own");
    let application = application(issued(&own, 1), Rules::default());
    let (long, short, chacha) = (TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256);
    for (offered, expected) in [([long, chacha, short], short), ([long, short, chacha], short), ([chacha, long, short], chacha)] {
        let server = visit(&mut visitor(&own, &[&TLS13], &offered, "h2"), &application).unwrap();
        assert_eq!(server.cipher(), Some(expected.suite()));
    }
    // Chrome begins its list with one of these numbers, which stand for no cipher.
    for first in [0x0a_u8, 0x1a, 0xfa] {
        for (next, expected) in [(chacha, chacha), (long, short)] {
            let mut greeting = written(&mut visitor(&own, &[&TLS13], &[long, next, short, chacha], "h2"));
            // The ciphers come after the number of the session, and that one after 43 bytes of fixed length.
            let place = 43 + 1 + greeting[43] as usize + 2;
            assert_eq!(greeting[place..place + 2], u16::from(CipherSuite::TLS13_AES_256_GCM_SHA384).to_be_bytes());
            greeting[place..place + 2].copy_from_slice(&[first, first]);
            let mut server = application.connection(None);
            server.receive(&mut greeting, &mut Vec::new(), &mut Vec::new()).unwrap();
            assert_eq!(server.cipher(), Some(expected.suite()));
        }
    }
}

#[test]
fn the_proof_for_a_new_certificate_goes_only_to_those_who_ask_for_it() {
    let own = issuer("Own");
    let (usual, proof) = (issued(&own, 1), issued(&own, 2));
    let certified = Arc::new(proof_of(&own));
    let shown = certified.cert[0].clone();
    let sites = || Sites::new(vec![Site { certificates: vec![usual.clone()], rules: Rules::default() }], |_| None).unwrap();
    let answering = |name: &'static str| {
        let certified = certified.clone();
        Tls::new(sites().answering(move |asked| (asked == name).then(|| certified.clone())))
    };
    let seen = |tls: &Tls, protocol: &str| {
        let mut client = visitor(&own, &[&TLS13], &[], protocol);
        visit(&mut client, tls).map(|server| (client.peer_certificates().unwrap()[0].clone(), server.alpn().map(<[u8]>::to_vec)))
    };
    let tls = answering("example.com");
    assert_eq!(seen(&tls, "acme-tls/1"), Ok((shown, Some(b"acme-tls/1".to_vec()))));
    assert_eq!(seen(&tls, "h2"), Ok((usual.first().unwrap().clone(), Some(b"h2".to_vec()))));
    // Without a proof for this name, the site answers, and it does not speak this protocol.
    assert!(seen(&answering("example.net"), "acme-tls/1").is_err());
    assert_ne!(usual.first(), proof.first());
}

/// The key and certificate in the form that the answer to an authority needs.
fn proof_of(own: &Issuer) -> rustls::sign::CertifiedKey {
    let (key, params) = (rcgen::KeyPair::generate().unwrap(), rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap());
    let made = params.signed_by(&key, own).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    rustls::sign::CertifiedKey::from_der(vec![made.der().clone()], key, &default_provider()).unwrap()
}

#[test]
fn a_site_shows_its_certificates_and_then_the_new_ones() {
    let own = issuer("Own");
    let (one, two) = (issued(&own, 1), issued(&own, 2));
    // This answer names a site that is not in the list, so the first one takes the visitor.
    let site = Site { certificates: vec![one.clone()], rules: Rules::default() };
    let sites = Sites::new(vec![site], |_| Some(1)).unwrap();
    assert_eq!(format!("{sites:?}"), "1 sites");
    let tls = Tls::new(sites);
    for (number, (now, other)) in [(&one, &two), (&two, &one)].into_iter().enumerate() {
        if number == 1 {
            tls.renew(0, vec![now.clone()]);
            tls.renew(1, vec![other.clone()]);
        }
        assert!(tls.shows(0, std::slice::from_ref(now)) && !tls.shows(0, std::slice::from_ref(other)));
        assert!(!tls.shows(0, &[]) && !tls.shows(1, std::slice::from_ref(now)) && !tls.shows(1, &[]));
        assert_eq!((tls.shown(0), tls.shown(1)), (vec![now.first().unwrap().clone()], Vec::new()));
        let mut client = visitor(&own, &[&TLS12, &TLS13], &[], "h2");
        assert_eq!(visit(&mut client, &tls).unwrap().site(), 0);
        assert_eq!(client.peer_certificates().unwrap(), now.chain());
    }
}

#[test]
fn faults_in_the_authorities_of_visitors_are_explained() {
    let root = issuer("Own").der().clone();
    let cause = |clients: Clients, lists: &[_]| clients.check(lists).err().map(|problem| problem.cause);
    assert_eq!(cause(Clients::Required(vec![root.clone()]), &[]), None);
    assert!(cause(Clients::Required(Vec::new()), &[]).unwrap().contains("No authority for the certificates of visitors"));
    assert!(cause(Clients::Optional(vec![root]), &[b"no list".to_vec().into()]).unwrap().contains("A list of revoked certificates"));
}

#[test]
fn groups_have_the_names_of_openssl() {
    for (group, name, is_safe) in [
        (NamedGroup::X25519MLKEM768, "X25519MLKEM768", true),
        (NamedGroup::secp384r1MLKEM1024, "SecP384r1MLKEM1024", true),
        (NamedGroup::secp256r1MLKEM768, "SecP256r1MLKEM768", true),
        (NamedGroup::X25519, "X25519", false),
        (NamedGroup::secp256r1, "prime256v1", false),
        (NamedGroup::secp384r1, "secp384r1", false),
        (NamedGroup::FFDHE2048, "", false),
    ] {
        assert_eq!((group_name(group), is_quantum_safe(group)), (name, is_safe));
    }
}
