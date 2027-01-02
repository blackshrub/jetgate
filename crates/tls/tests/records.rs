//! Two connections of this crate talk in memory: how long their records are, how they end, and what each end knows about the other.
mod common;

use common::*;
use rustls::{AlertDescription, CipherSuite};
use std::time::{Duration, Instant};
use tls::*;

fn both(newest: Version) -> (Connection, Connection) {
    let application = application(issued(&issuer("Own"), 1), Rules { newest, ..Rules::default() });
    let (client, server, _) = reach(&Client::any(), "example.com", &application).unwrap();
    (client, server)
}

/// What one end sends with these parts.
fn sent(by: &mut Connection, parts: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::new();
    by.send(parts, &mut output).unwrap();
    output
}

/// The text in what has arrived, and whether nothing more will come.
fn read(by: &mut Connection, mut input: Vec<u8>) -> (Vec<u8>, bool) {
    let (mut plain, mut output) = (Vec::new(), Vec::new());
    let received = by.receive(&mut input, &mut plain, &mut output).unwrap();
    assert!(received.used == input.len() && output.is_empty());
    (plain.into_iter().flat_map(|range| &input[range]).copied().collect(), received.closed)
}

/// How long each record is, without its header.
fn lengths(mut bytes: &[u8]) -> Vec<usize> {
    std::iter::from_fn(|| {
        let length = u16::from_be_bytes([*bytes.get(3)?, bytes[4]]) as usize;
        bytes = &bytes[5 + length..];
        Some(length)
    })
    .collect()
}

#[test]
fn each_end_reads_the_other_one_until_it_closes() {
    for (newest, name) in [(Version::Tls12, "TLSv1.2"), (Version::Tls13, "TLSv1.3")] {
        let (mut client, mut server) = both(newest);
        assert_eq!((client.version_name(), server.version_name()), (name, name));
        let request = sent(&mut client, &[b"GET ", b"/"]);
        assert_eq!(read(&mut server, request), (b"GET /".to_vec(), false));
        // The end comes behind the answer, in the same bytes.
        let mut answer = sent(&mut server, &[b"answer"]);
        server.close(&mut answer);
        assert_eq!(lengths(&answer).len(), 2);
        assert_eq!(read(&mut client, answer), (b"answer".to_vec(), true));
        // The other end says it alone.
        let mut end = Vec::new();
        client.close(&mut end);
        assert_eq!(lengths(&end).len(), 1);
        assert_eq!(read(&mut server, end), (Vec::new(), true));
        for closed in [&mut client, &mut server] {
            assert_eq!(closed.send(&[b"late"], &mut Vec::new()), Err(Error::NotReady));
        }
    }
}

#[test]
fn only_an_answer_begins_with_small_records() {
    let (small, large) = (1_390 + 17, 16_384 + 17);
    let (mut client, mut server) = both(Version::Tls13);
    assert_eq!(lengths(&sent(&mut client, &[&[1; 20_000]])), [large, 3_616 + 17]);
    assert_eq!(lengths(&sent(&mut server, &[&[1; 20_000]]))[..14], [small; 14]);
    // A record is filled from several parts, and no longer than a packet.
    for parts in [&[&[1; 1][..], &[2; 5_000]][..], &[&[1; 2_000], &[2; 10]], &[&[1; 1_000], &[2; 1_000], &[3; 1_000]]] {
        let (_, mut server) = both(Version::Tls13);
        let (lengths, total) = (lengths(&sent(&mut server, parts)), parts.iter().map(|part| part.len()).sum::<usize>());
        assert!(lengths[0] == small && lengths.iter().all(|length| *length <= small), "{lengths:?}");
        assert_eq!(lengths.iter().map(|length| length - 17).sum::<usize>(), total);
    }
    // After 64 KB they are large, whether those came in one part or in many.
    for parts in [&[&[1; 65_536][..]][..], &[&[1; 512][..]; 128]] {
        // They are small again after a second without an answer, so a try on a machine that stood still does not count.
        let (first, second) = std::iter::repeat_with(|| {
            let (_, mut server) = both(Version::Tls13);
            let start = Instant::now();
            let answers = (lengths(&sent(&mut server, parts)), lengths(&sent(&mut server, &[&[2; 16_384]])));
            (start.elapsed() < Duration::from_secs(1)).then_some(answers)
        })
        .take(20)
        .flatten()
        .next()
        .unwrap();
        assert!(first.iter().all(|length| *length <= small));
        assert_eq!(second, [large]);
    }
}

#[test]
fn a_damaged_record_ends_the_connection_with_one_alert() {
    for newest in [Version::Tls12, Version::Tls13] {
        let (mut client, mut server) = both(newest);
        let mut request = sent(&mut client, &[b"GET /"]);
        *request.last_mut().unwrap() ^= 1;
        let (mut plain, mut output) = (Vec::new(), Vec::new());
        let error = server.receive(&mut request, &mut plain, &mut output).unwrap_err();
        assert_eq!(error, Error::Tls(rustls::Error::DecryptError));
        assert!(plain.is_empty() && lengths(&output).len() == 1);
        assert_eq!(server.receive(&mut request, &mut plain, &mut output), Err(error));
        assert!(lengths(&output).len() == 1 && !server.ready());
        assert_eq!(server.send(&[b"late"], &mut output), Err(Error::NotReady));
    }
}

#[test]
fn a_damaged_greeting_gets_one_alert() {
    let application = application(issued(&issuer("Own"), 1), Rules::default());
    let (mut server, mut output) = (application.connection(None), Vec::new());
    // A whole record with a whole message, which ends before its version.
    assert!(server.receive(&mut b"\x16\x03\x01\0\x05\x01\0\0\x01\x03".to_vec(), &mut Vec::new(), &mut output).is_err());
    assert_eq!((output.len(), &output[..6]), (7, &[21, 3, 3, 0, 2, 2][..]));
}

#[test]
fn a_connection_knows_who_opened_it_and_to_which_site() {
    let own = issuer("Own");
    let site = |number| Site { certificates: vec![issued(&own, number)], rules: Rules::default() };
    let names = ["zero.example", "one.example", "two.example"];
    let sites = Sites::new(vec![site(1), site(2), site(3)], move |name| names.iter().position(|known| *known == name));
    let application = Tls::new(sites.unwrap());
    let (any, other) = (Client::any(), Client::trusting(vec![own.der().clone()], Vec::new()).unwrap());
    for (number, name) in names.into_iter().enumerate() {
        for is_resumed in [false, true] {
            let (client, server, _) = reach(&any, name, &application).unwrap();
            assert!(client.is_client() && !server.is_client());
            assert!(
                client.is_by(&any, name) && !client.is_by(&any, "example.com") && !client.is_by(&other, name) && !server.is_by(&any, name)
            );
            assert_eq!((server.site(), server.server_name()), (number, Some(name)));
            assert_eq!((client.is_resumed(), server.is_resumed()), (is_resumed, is_resumed));
            assert_eq!(client.cipher_name(), cipher_name(server.cipher().unwrap()));
            assert!(client.cipher_name().starts_with("TLS_"));
            assert_eq!(format!("{server:?}"), format!("Connection {{ name: Some(\"{name}\"), ready: true, .. }}"));
        }
    }
}

#[test]
fn nothing_is_known_before_the_handshake() {
    let application = application(issued(&issuer("Own"), 1), Rules::default());
    let (mut client, mut server) = (Client::any().connect("example.com").unwrap(), application.connection(None));
    let mut greeting = Vec::new();
    client.receive(&mut [], &mut Vec::new(), &mut greeting).unwrap();
    for is_greeted in [false, true] {
        if is_greeted {
            assert!(!server.receive(&mut greeting, &mut Vec::new(), &mut Vec::new()).unwrap().ready);
            assert_eq!(server.server_name(), Some("example.com"));
        }
        assert!(!server.ready() && !server.is_resumed() && !server.is_client());
        assert_eq!(server.send(&[b"early"], &mut Vec::new()), Err(Error::NotReady));
    }
    assert!(matches!(server.into_kernel(), Err(Error::NotReady)));
    let server = application.connection(None);
    assert_eq!((server.version_name(), server.cipher_name()), ("", ""));
    assert!(matches!(server.into_kernel(), Err(Error::NotReady)));
}

#[test]
fn logs_have_the_names_of_openssl() {
    for (suite, name) in [
        (CipherSuite::TLS13_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256"),
        (CipherSuite::TLS13_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384"),
        (CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256"),
        (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "ECDHE-ECDSA-AES128-GCM-SHA256"),
        (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "ECDHE-ECDSA-AES256-GCM-SHA384"),
        (CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-ECDSA-CHACHA20-POLY1305"),
        (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "ECDHE-RSA-AES128-GCM-SHA256"),
        (CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "ECDHE-RSA-AES256-GCM-SHA384"),
        (CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-RSA-CHACHA20-POLY1305"),
        (CipherSuite::TLS_NULL_WITH_NULL_NULL, ""),
    ] {
        assert_eq!(cipher_name(suite), name);
    }
}

#[test]
fn an_error_says_what_it_is_about() {
    let alert = |alert| Error::Tls(rustls::Error::AlertReceived(alert));
    assert!(alert(AlertDescription::NoApplicationProtocol).is_about_protocols());
    assert!(!alert(AlertDescription::HandshakeFailure).is_about_protocols() && !Error::NotReady.is_about_protocols());
    assert_eq!(alert(AlertDescription::HandshakeFailure).to_string(), "TLS failed: received fatal alert: HandshakeFailure");
    assert_eq!(Error::Name.to_string(), "this is no name that a certificate can have");
    assert_eq!(Error::NotReady.to_string(), "the TLS connection cannot send now");
}
