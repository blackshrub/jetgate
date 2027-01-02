//! Which applications this server believes, and what it tells them about itself.
mod common;

use common::*;
use rcgen::{CertificateRevocationListParams, KeyIdMethod, RevokedCertParams, SerialNumber, date_time_ymd};
use rustls::HandshakeKind::{self, Full, Resumed};
use rustls::pki_types::CertificateRevocationListDer;
use std::thread;
use std::time::{Duration, SystemTime};
use tls::*;

fn trusting(issuer: &Issuer) -> Client {
    Client::trusting(vec![issuer.der().clone()], Vec::new()).unwrap()
}

fn kind(client: &Client, application: &Tls) -> Result<HandshakeKind, Error> {
    reach(client, "example.com", application).map(|(client, ..)| client.handshake().unwrap())
}

#[test]
fn an_application_is_believed_or_refused() {
    let (own, other) = (issuer("Own"), issuer("Other"));
    for newest in [Version::Tls12, Version::Tls13] {
        let application = application(issued(&own, 1), Rules { newest, ..Rules::default() });
        for client in [Client::any(), trusting(&own)] {
            assert_eq!(kind(&client, &application), Ok(Full), "{newest:?}");
        }
        for client in [Client::nobody(), Client::known(), trusting(&other)] {
            assert!(matches!(kind(&client, &application), Err(Error::Tls(rustls::Error::InvalidCertificate(_)))), "{newest:?}");
        }
        // The authority is the right one, but the certificate is for another name.
        assert!(reach(&trusting(&own), "example.net", &application).is_err());
        assert!(reach(&Client::any(), "example.net", &application).is_ok());
    }
}

#[test]
fn equal_checks_share_their_sessions() {
    let own = issuer("Own");
    let application = application(issued(&own, 1), Rules::default());
    // Nobody has the first one any more, so its sessions are gone.
    assert_eq!(kind(&trusting(&own), &application), Ok(Full));
    let (first, second) = (trusting(&own), trusting(&own));
    assert!(first.is_same(&second));
    assert_eq!((kind(&first, &application), kind(&second, &application)), (Ok(Full), Ok(Resumed)));
}

#[test]
fn an_application_sees_the_certificate_that_is_shown() {
    let (own, other) = (issuer("Own"), issuer("Other"));
    let (one, two) = (issued(&own, 1), issued(&own, 2));
    let rules = Rules { clients: Clients::Required(vec![own.der().clone()]), ..Rules::default() };
    let application = application(issued(&own, 3), rules);
    let checks = trusting(&own);
    let seen = |client: &Client| {
        reach(client, "example.com", &application).map(|(_, server, _)| (server.client_certificate().cloned(), server.handshake().unwrap()))
    };
    assert!(seen(&checks).is_err());
    // Nobody has the first one any more, so its sessions are gone.
    assert_eq!(seen(&checks.showing(&one)), Ok((one.first().cloned(), Full)));
    let (first, second) = (checks.showing(&one), checks.showing(&one));
    assert!(first.is_same(&second) && !first.is_same(&checks));
    assert_eq!(seen(&first), Ok((one.first().cloned(), Full)));
    assert_eq!(seen(&second), Ok((one.first().cloned(), Resumed)));
    // Who shows another certificate does not go on as the first one.
    let third = checks.showing(&two);
    assert_eq!(seen(&third), Ok((two.first().cloned(), Full)));
    assert!(!third.is_same(&first));
    // The same certificate does not make the checks of others less strict.
    assert!(seen(&trusting(&other).showing(&one)).is_err());
}

#[test]
fn http2_is_offered_only_where_it_is_wanted() {
    let own = issuer("Own");
    let application = application(issued(&own, 1), Rules::default());
    let usual = trusting(&own);
    let http2 = usual.for_http2();
    for (client, expected) in [(&usual, "http/1.1"), (&http2, "h2"), (&http2.showing(&issued(&own, 2)), "h2")] {
        let (ours, theirs, _) = reach(client, "example.com", &application).unwrap();
        assert_eq!((ours.alpn(), theirs.alpn()), (Some(expected.as_bytes()), Some(expected.as_bytes())));
        assert_eq!(client.is_for_http2(), expected == "h2");
        // A connection of one kind is not taken for one of the other.
        assert_eq!(ours.is_by(&usual, "example.com"), expected == "http/1.1");
    }
}

/// The list of revoked certificates with this number. It ends at this second.
fn list(issuer: &Issuer, number: u64, end: u64) -> CertificateRevocationListDer<'static> {
    let revoked = RevokedCertParams {
        serial_number: SerialNumber::from(number),
        revocation_time: date_time_ymd(2020, 1, 1),
        reason_code: None,
        invalidity_date: None,
    };
    let list = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(1970, 1, 1) + Duration::from_secs(end),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: vec![revoked],
        key_identifier_method: KeyIdMethod::Sha256,
    };
    list.signed_by(issuer).unwrap().der().clone()
}

#[test]
fn a_session_ends_with_the_list_of_revoked_certificates() {
    let second = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let own = issuer("Own");
    let (kept, lost) = (application(issued(&own, 1), Rules::default()), application(issued(&own, 2), Rules::default()));
    // A busy machine may need longer for these visits than the list is good.
    let (client, end) = [2, 20, 90]
        .into_iter()
        .find_map(|seconds| {
            let end = second() + seconds;
            let client = Client::trusting(vec![own.der().clone()], vec![list(&own, 2, end)]).unwrap();
            let (refused, kinds) = (kind(&client, &lost), [(); 2].map(|()| kind(&client, &kept)));
            (second() < end).then(|| {
                assert!(refused.is_err());
                assert_eq!(kinds, [Ok(Full), Ok(Resumed)]);
                (client, end)
            })
        })
        .unwrap();
    while second() <= end {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(kind(&client, &kept).is_err());
}

#[test]
fn faults_in_what_is_trusted_are_explained() {
    let root = issuer("Own").der().clone();
    let cause = |roots, lists| Client::trusting(roots, lists).err().unwrap().cause;
    assert!(cause(vec![root], vec![b"no list".to_vec().into()]).contains("list of revoked certificates"));
    assert!(cause(vec![b"no certificate".to_vec().into()], Vec::new()).contains("certificate of an authority"));
    assert!(cause(Vec::new(), Vec::new()).contains("no authority"));
}
