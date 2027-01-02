//! What is read from a certificate: the names in every form that they can have, its number and its end.
use rcgen::{CertificateParams, CustomExtension, DnType, KeyPair, SerialNumber, date_time_ymd};
use rustls::pki_types::PrivateKeyDer;
use std::time::{Duration, UNIX_EPOCH};
use tls::*;

/// A certificate for these names, in DER.
fn made(names: &[(DnType, &str)], serial: &[u8]) -> Vec<u8> {
    let mut params = CertificateParams::default();
    names.iter().for_each(|(kind, name)| params.distinguished_name.push(kind.clone(), *name));
    params.serial_number = Some(SerialNumber::from_slice(serial));
    params.not_after = date_time_ymd(2049, 12, 31);
    // It makes the certificate so long that its length needs two bytes.
    params.custom_extensions.push(CustomExtension::from_oid_content(&[1, 2, 3], vec![5; 300]));
    params.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec()
}

/// The same with other bytes of the same length, at every place.
fn with(mut bytes: Vec<u8>, old: &[u8], new: &[u8]) -> Vec<u8> {
    let places: Vec<_> = (0..=bytes.len() - old.len()).filter(|&at| bytes[at..].starts_with(old)).collect();
    assert!(!places.is_empty() && old.len() == new.len());
    places.into_iter().for_each(|at| bytes[at..at + new.len()].copy_from_slice(new));
    bytes
}

#[test]
fn a_name_is_read_in_every_form() {
    let own = |number: &[u64]| DnType::CustomDnType(number.to_vec());
    let names = [
        (DnType::CommonName, "a,b=c"),
        (own(&[1, 2, 840, 113_549, 1, 9, 2]), "a#b c"),
        (own(&[2, 999, 3]), " both "),
        (own(&[0, 9, 2_342, 19_200_300, 100, 1, 3]), "#"),
        (own(&[2, 5, 4, 99]), "tab\there\u{7f}"),
    ];
    let expected = r"2.5.4.99=tab\09here\7F,0.9.2342.19200300.100.1.3=\#,2.999.3=\ both\ ,1.2.840.113549.1.9.2=a#b c,CN=a\,b=c";
    let found = Identity::of(&made(&names, &[1])).unwrap();
    assert_eq!((&*found.subject, &*found.issuer), (expected, expected));

    // The forms from the time before UTF-8, each in place of a text with as many bytes.
    for (tag, bytes, text) in [
        (0x1e, &b"\0G\0r\0\xf6\x20\xac"[..], r"Gr\C3\B6\E2\82\AC"),
        (0x1c, b"\0\0\0G\0\0\x20\xac\0\x01\xf6\0", r"G\E2\82\AC\F0\9F\98\80"),
        (0x14, b"Gr\xf6\xdfe", r"Gr\C3\B6\C3\9Fe"),
        (0x13, b"Plain", "Plain"),
        // Half of a character that UTF-16 writes in two parts.
        (0x1e, b"\0G\xd8\x3d", "G?"),
    ] {
        let (place, length) = ("x".repeat(bytes.len()), bytes.len() as u8);
        let old = [&[0x0c, length][..], place.as_bytes()].concat();
        let certificate = with(made(&[(DnType::CommonName, &place)], &[1]), &old, &[&[tag, length][..], bytes].concat());
        assert_eq!(Identity::of(&certificate).unwrap().subject, format!("CN={text}"));
    }
}

#[test]
fn a_number_keeps_all_digits_except_the_sign() {
    for (serial, expected) in [(&[0x12, 0x34][..], "1234"), (&[0xf0, 0x12], "F012"), (&[1], "01"), (&[0], "00")] {
        assert_eq!(Identity::of(&made(&[], serial)).unwrap().serial, expected);
    }
}

#[test]
fn a_short_year_lies_between_1950_and_2049() {
    let certificate = made(&[], &[1]);
    assert_eq!(Identity::of(&certificate).unwrap().until, Some(2_524_521_600));
    // Before 1970 there is no number for it.
    let old = with(certificate, b"491231000000Z", b"500101000000Z");
    assert_eq!(Identity::of(&old).unwrap().until, None);
}

#[test]
fn a_certificate_that_ends_early_has_no_owner() {
    let certificate = made(&[(DnType::CommonName, "visitor")], &[1]);
    for end in 0..certificate.len() {
        assert_eq!(Identity::of(&certificate[..end]), None, "{end}");
    }
}

#[test]
fn a_site_is_warned_from_the_end_of_its_certificate() {
    const END: u64 = 1_927_843_200; // 3 February 2031
    let (key, mut params) = (KeyPair::generate().unwrap(), CertificateParams::default());
    params.not_after = date_time_ymd(2031, 2, 3);
    let made = params.self_signed(&key).unwrap().der().clone();
    let certificate = Certificate::from_der(vec![made], &PrivateKeyDer::Pkcs8(key.serialize_der().into())).unwrap();
    assert_eq!(certificate.expires(), Some(END));
    let warning = |at: u64| certificate.warning(UNIX_EPOCH + Duration::from_secs(at));
    assert_eq!(warning(END - 1), None);
    assert!(warning(END).unwrap().contains("expired 0 days ago"));
    assert!(warning(END + 3 * 86_400).unwrap().contains("expired 3 days ago"));
}
