//! Certificates, keys and dates as they come from issuers, from other programs and from files on the machine.
#![no_main]
use certificates::Root;
use der::{Certificate, Key, alternative_names, common_name, covers, extension, named, subject};
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;
use rcgen::{CertificateParams, DnType, Issuer, KeyIdMethod, KeyPair, SerialNumber, date_time_ymd};
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName},
    server::ParsedCertificate,
};
use std::{net::IpAddr, sync::LazyLock, time::Duration};
use text::{base64, base64url, day, from_base64, from_date, from_digits, from_http_date, from_pem, to_digits, to_pem};

#[allow(dead_code)]
#[path = "../../crates/certificates/src/der.rs"]
mod der;
#[allow(dead_code)]
#[path = "../../crates/certificates/src/text.rs"]
mod text;

const LABEL: &str = "CERTIFICATE";
/// The last second of the year 9999.
const LAST: u64 = 253_402_300_799;
/// An extension that nobody knows.
const UNKNOWN: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x01];

static OURS: LazyLock<Key> = LazyLock::new(|| Key::new().expect("a key"));
static THEIRS: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::generate().expect("a key"));

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    match kind % 7 {
        0 => letters(rest),
        1 => blocks(rest),
        2 => stranger(rest),
        3 => ours(rest),
        4 => theirs(rest),
        5 => dates(rest),
        _ => root(&grown(rest, 64 * 1024)),
    }
});

/// Base64 loses nothing, and what is read from a text is what its letters say.
fn letters(input: &[u8]) {
    assert_eq!(from_base64(&base64(input)).as_deref(), Some(input));
    assert_eq!(from_base64(&base64url(input)).as_deref(), Some(input));
    let Ok(text) = std::str::from_utf8(input) else { return };
    let Some(bytes) = from_base64(text) else { return };
    let signs: String = text.chars().filter(|sign| !sign.is_ascii_whitespace() && *sign != '=').collect();
    let signs = signs.replace('+', "-").replace('/', "_");
    let again = base64url(&bytes);
    assert_eq!(again.len(), signs.len(), "letters are lost");
    // The last letter of a group that is not full has bits that belong to no byte.
    let sure = signs.len() - usize::from(signs.len() % 4 > 0);
    assert_eq!(again[..sure], signs[..sure], "the bytes are not those of the letters");
}

/// Only what stands in a block of the right kind comes out, whatever stands between the blocks.
fn blocks(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input)
        && let Some(all) = from_pem(LABEL, text)
    {
        assert_eq!(all.len(), text.matches("-----BEGIN CERTIFICATE-----").count());
        assert!(all.iter().map(Vec::len).sum::<usize>() <= text.len() / 4 * 3, "more bytes than the text has");
    }
    let (mut text, mut wanted, mut others) = (String::new(), Vec::new(), Vec::new());
    for (at, part) in input.split(|&byte| byte == 1).enumerate() {
        match at % 3 {
            0 => text.push_str(&String::from_utf8_lossy(part).replace('-', "")),
            1 => {
                text.push_str(&to_pem(LABEL, part));
                wanted.push(part.to_vec());
            }
            _ => {
                text.push_str(&to_pem("PRIVATE KEY", part));
                others.push(part.to_vec());
            }
        }
    }
    for text in [text.replace('\n', "\r\n"), text] {
        assert_eq!(from_pem(LABEL, &text).as_ref(), Some(&wanted), "other blocks than those that were written");
        assert_eq!(from_pem("PRIVATE KEY", &text).as_ref(), Some(&others));
    }
}

/// What holds for every certificate that can be read.
fn stranger(der: &[u8]) {
    let (Some(certificate), owner) = (Certificate::read(der), subject(der)) else { return };
    let Certificate { from, until, names, .. } = &certificate;
    let (from, until) = (*from, *until);
    let owner = owner.expect("a certificate that can be read has an owner");
    common_name(&owner);
    // A second of 60 is the first one of the next minute.
    assert!(from <= LAST + 1 && until <= LAST + 1);
    assert!(names.len() <= der.len() / 2, "more names than the certificate can hold");
    for name in names.iter().take(50) {
        assert!(!name.bytes().any(|sign| sign.is_ascii_uppercase()));
        assert!(covers(names, name), "a certificate is not good for its own name");
    }
    assert_eq!(certificate.rank(&names[..names.len().min(50)]).0, names.len().min(50));

    let renewal = certificate.renewal();
    assert!(!certificate.lasts(until) && !certificate.lasts(u64::MAX), "it lasts longer than it is good");
    if from < until {
        assert!((from..until).contains(&renewal), "its renewal is not within its time");
        assert!(certificate.lasts(renewal), "there is no time left for its renewal");
    }
    for now in [0, from, renewal, until, u64::MAX] {
        assert!(!(certificate.is_ending(now) && certificate.lasts(now)));
    }
    if let Some(id) = certificate.id() {
        let (authority, serial) = id.split_once('.').expect("two parts");
        for part in [authority, serial] {
            let part = from_base64(part).expect("base64");
            let is_there = part.is_empty() || der.windows(part.len()).any(|found| found == part);
            assert!(is_there, "the name for the issuer is not in the certificate");
        }
    }
    for name in ["www.example.com", "example.com", "192.0.2.1", "2001:db8::1"] {
        agree(der, names, name);
    }
}

/// A name that visitors accept for this certificate is one that we choose it for.
fn agree(der: &[u8], names: &[String], name: &str) {
    let der = CertificateDer::from(der);
    let (Ok(known), Ok(wanted)) = (ParsedCertificate::try_from(&der), ServerName::try_from(name)) else { return };
    if verify_server_name(&known, &wanted).is_ok() {
        assert!(covers(names, name), "visitors accept this name, and we do not know it");
    }
}

/// Two times and a few names, which may be long, from the start of an input.
fn wishes(input: &[u8]) -> Option<([u64; 2], String)> {
    let (times, rest) = input.split_first_chunk::<16>()?;
    let time = |at: usize| u64::from_le_bytes(times[at..at + 8].try_into().expect("eight bytes")) % (LAST + 1);
    Some(([time(0), time(8)], String::from_utf8_lossy(&grown(rest, 70 * 1024)).into_owned()))
}

/// How a name comes back: an address in its short form, all others in small letters.
fn written(name: &str) -> String {
    name.parse::<IpAddr>().map_or_else(|_| name.to_ascii_lowercase(), |address| address.to_string())
}

/// What we write into a certificate is what we read from it.
fn ours(input: &[u8]) {
    let Some((times, text)) = wishes(input) else { return };
    let (owner, rest) = text.split_once('\n').unwrap_or((&text, ""));
    let names: Vec<String> = rest.split('\n').map(str::to_owned).collect();
    let extensions = [&extension(UNKNOWN, false, owner.as_bytes())[..], &alternative_names(&names)];
    let der = OURS.vouch([&named("Example"), &named(owner)], &OURS.public(), times, &extensions).expect("a certificate");
    compare(&der, times, owner, &names);
    stranger(&der);

    let now = times[0].min(LAST - 6 * 86400);
    let der = OURS.sign_itself(&names[0], &[], now).expect("a certificate");
    compare(&der, [now.saturating_sub(86400), now + 6 * 86400], "jetgate", &names[..1]);
}

/// The same for a certificate that another program has written.
fn theirs(input: &[u8]) {
    let Some((&[first, length], rest)) = input.split_first_chunk() else { return };
    let Some((times, text)) = wishes(rest) else { return };
    let (owner, rest) = text.split_once('\n').unwrap_or((&text, ""));
    let names: Vec<String> = rest.split('\n').take(20).map(str::to_owned).collect();
    let Ok(mut wanted) = CertificateParams::new(names.clone()) else { return };
    let [from, until] = times.map(|at| date_time_ymd(1970, 1, 1) + Duration::from_secs(at));
    (wanted.not_before, wanted.not_after) = (from, until);
    wanted.distinguished_name.push(DnType::CommonName, owner);
    wanted.use_authority_key_identifier_extension = true;
    let serial = [&[first.max(1)][..], &vec![0xa5; usize::from(length % 19)]].concat();
    wanted.serial_number = Some(SerialNumber::from_slice(&serial));

    let mut authority = CertificateParams::default();
    let print = vec![first; usize::from(length)];
    authority.key_identifier_method = KeyIdMethod::PreSpecified(print.clone());
    let signed = wanted.signed_by(&*THEIRS, &Issuer::new(authority, &*THEIRS)).expect("a certificate");
    compare(signed.der(), times, owner, &names);
    // A number whose first bit is set has a zero in front.
    let serial = [if first < 0x80 { &[][..] } else { &[0] }, &serial].concat();
    let id = Certificate::read(signed.der()).expect("a certificate").id();
    assert_eq!(id, Some(format!("{}.{}", base64url(&print), base64url(&serial))), "the issuer does not know this name");
    stranger(signed.der());
}

fn compare(der: &[u8], times: [u64; 2], owner: &str, names: &[String]) {
    let certificate = Certificate::read(der).expect("a good certificate");
    assert_eq!([certificate.from, certificate.until], times, "other times than those that were written");
    let wanted: Vec<_> = names.iter().map(|name| written(name)).collect();
    assert_eq!(certificate.names, wanted, "other names than those that were written");
    let subject = subject(der).expect("an owner");
    assert_eq!(common_name(&subject), Some(owner));
    assert!(der.windows(subject.len()).any(|part| part == subject), "the owner is not written as in the certificate");
    for name in wanted.iter().take(5) {
        let name = name.trim_end_matches('.');
        agree(der, &certificate.names, name);
        if let Some(above) = name.strip_prefix("*.") {
            agree(der, &certificate.names, &format!("www.{above}"));
            assert!(!covers(names, &format!("a.www.{above}")) || names.len() > 1, "a star stands for two parts");
        }
    }
}

/// Every way to write a second leads back to it.
fn dates(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input) {
        if let Some(at) = from_digits(text)
            && !text.ends_with("60Z")
        {
            assert_eq!(to_digits(at), text, "a date that does not exist");
        }
        for at in [from_date(text), from_http_date(text)].into_iter().flatten() {
            assert!(at <= LAST + 1 + 86400);
        }
    }
    let Some((number, rest)) = input.split_first_chunk() else { return };
    let any = u64::from_le_bytes(*number);
    assert_eq!(to_digits(any).len(), 15);
    let at = any % (LAST + 1);
    let digits = to_digits(at);
    assert_eq!(from_digits(&digits), Some(at));
    assert!(at == LAST || to_digits(at + 1) > digits, "a later second is written as an earlier one");

    let [year, month, date, hour, minute, second] = [0..4, 4..6, 6..8, 8..10, 10..12, 12..14].map(|part| &digits[part]);
    assert_eq!(day(at), format!("{year}-{month}-{date}"));
    let name = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][month.parse::<usize>().unwrap() - 1];
    assert_eq!(from_http_date(&format!("Sun, {date} {name} {year} {hour}:{minute}:{second} GMT")), Some(at));
    let time = format!("{year}-{month}-{date}T{hour}:{minute}:{second}");
    assert_eq!(from_date(&format!("{time}Z")), Some(at));
    let &[hours, minutes, fraction, ..] = rest else { return };
    let (hours, minutes) = (hours % 24, minutes % 60);
    let away = u64::from(hours) * 3600 + u64::from(minutes) * 60;
    assert_eq!(from_date(&format!("{time}.{fraction}-{hours:02}:{minutes:02}")), Some(at + away), "a time zone in the west");
    assert_eq!(from_date(&format!("{time}+{hours:02}:{minutes:02}")), at.checked_sub(away), "a time zone in the east");
}

/// The certificate of an authority of ours can be handed on, and stays the same.
fn root(text: &[u8]) {
    let Some(root) = std::str::from_utf8(text).ok().and_then(Root::read) else { return };
    assert!(root.name.starts_with("jetgate on"), "an authority of somebody else");
    let again = Root::read(&root.pem).expect("the same authority");
    assert!((&again.name, &again.pem, again.until, again.print) == (&root.name, &root.pem, root.until, root.print));
    let der = from_pem(LABEL, &root.pem).expect("a block").pop().expect("one");
    assert_eq!(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der).as_ref(), root.print);
    stranger(&der);
}
