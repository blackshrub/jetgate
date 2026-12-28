//! What becomes of the keys that an issuer publishes. Every answer and every time is handed in.

use std::sync::Arc;
use tokens::issuer::{Answer, Issuer, LONGEST, Place, is_safe};

const HOME: &str = "https://accounts.example.com";
const SEARCH: &str = "https://accounts.example.com/.well-known/openid-configuration";
const SET: &str = "https://keys.example.com/set";
/// The key of RFC 8037, A.2.
const KEYS: &str = r#"{"keys":[{"kid":"a","kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
const SECRET: &str = r#"{"kid":"s","kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
const SHORT: &str = r#"{"kid":"r","kty":"RSA","n":"AQAB","e":"AQAB"}"#;

fn place(address: &str, name: &str, keys: Option<&str>) -> Issuer {
    Issuer::new(Place { address: address.into(), names: vec![name.into()], keys: keys.map(Into::into) })
}

/// What an issuer says about itself.
fn about(name: &str, keys: &str) -> String {
    format!(r#"{{"issuer":"{name}","jwks_uri":"{keys}"}}"#)
}

fn good(body: &str) -> Answer<'_> {
    Answer { status: 200, max_age: None, body: body.as_bytes() }
}

/// An issuer whose keys came at this time.
fn known(now: u64) -> Issuer {
    let mut issuer = place(HOME, HOME, Some(SET));
    issuer.answer(now, &good(KEYS)).unwrap();
    issuer
}

#[test]
fn an_issuer_says_where_its_keys_are() {
    let mut issuer = place(HOME, HOME, None);
    assert_eq!((issuer.question(), issuer.keys().is_none()), ((0, SEARCH.into()), true));
    issuer.answer(100, &good(&about(HOME, SET))).unwrap();
    assert_eq!((issuer.question(), issuer.keys().is_none()), ((100, SET.into()), true));
    issuer.answer(101, &good(KEYS)).unwrap();
    // The next round asks for the place again, because keys can move.
    assert_eq!((issuer.question(), issuer.keys().is_some()), ((101 + 3600, SEARCH.into()), true));
}

#[test]
fn an_address_in_the_configuration_leaves_the_search_out() {
    let mut issuer = place(HOME, HOME, Some(SET));
    assert_eq!(issuer.question(), (0, SET.into()));
    issuer.answer(50, &good(KEYS)).unwrap();
    assert_eq!(issuer.question(), (50 + 3600, SET.into()));
}

#[test]
fn the_search_is_below_the_address_of_the_issuer() {
    for address in ["https://example.com/", "https://example.com", "https://example.com/realms/shop", "http://127.0.0.1:8080"] {
        let search = format!("{}/.well-known/openid-configuration", address.trim_end_matches('/'));
        assert_eq!(place(address, address, None).question().1, search);
    }
}

#[test]
fn an_issuer_may_have_another_name_only_if_the_configuration_says_it() {
    let other = "https://sts.example.com/";
    assert_eq!(place(HOME, other, None).answer(0, &good(&about(other, SET))), Ok(()));
    assert!(place(HOME, other, None).answer(0, &good(&about(HOME, SET))).is_err());
    // On this machine itself, everything goes without https.
    let here = "http://127.0.0.1:8080";
    assert_eq!(place(here, here, None).answer(0, &good(&about(here, "http://127.0.0.1:8080/set"))), Ok(()));
    assert!(place(here, here, None).answer(0, &good(&about(here, "http://keys.example.com/set"))).is_err());
}

#[test]
fn an_answer_of_no_use_says_why() {
    let away = "and they have to come over https";
    let help = "If this issuer does not say where its keys are, name their address in the block of \"token\", \
                like: keys https://accounts.example.com/keys.json";
    for (status, body, why) in [
        (404, about(HOME, SET), format!("the answer is 404. {help}")),
        (302, about(HOME, SET), format!("the answer is 302. {help}")),
        (200, " ".repeat(LONGEST + 1), "the answer has more than 256 kB".into()),
        (200, "<html>".into(), "the answer is not JSON, or a name stands twice in one place".into()),
        (200, format!(r#"{{"issuer":"{HOME}"}}"#), "\"jwks_uri\" is missing in the answer".into()),
        (
            200,
            about("https://accounts.example.com/", SET),
            format!("the issuer calls itself \"{HOME}/\", and the configuration says {HOME}: both have to be the same"),
        ),
        (
            200,
            about(HOME, "http://keys.example.com/set"),
            format!("the issuer says that its keys are at \"http://keys.example.com/set\", {away}"),
        ),
        (200, about(HOME, "http://127.0.0.1/set"), format!("the issuer says that its keys are at \"http://127.0.0.1/set\", {away}")),
    ] {
        let mut issuer = place(HOME, HOME, None);
        let said = issuer.answer(100, &Answer { status, max_age: None, body: body.as_bytes() });
        assert_eq!(said, Err(format!("no keys from {SEARCH}: {why}")));
        assert_eq!((issuer.question(), issuer.keys().is_none()), ((105, SEARCH.into()), true));
    }
    // An answer may be as long as that, and its parts do not fill the log.
    let full = format!("{KEYS}{}", " ".repeat(LONGEST - KEYS.len()));
    assert_eq!(place(HOME, HOME, Some(SET)).answer(0, &good(&full)), Ok(()));
    let said = place(HOME, HOME, None).answer(0, &good(&about(&"a".repeat(9000), SET))).unwrap_err();
    assert!(said.len() < 700, "{said}");
}

#[test]
fn keys_are_good_for_as_long_as_the_issuer_says() {
    for (max_age, seconds) in
        [(None, 3600), (Some(0), 300), (Some(299), 300), (Some(1000), 1000), (Some(86_400), 86_400), (Some(u64::MAX), 86_400)]
    {
        let mut issuer = place(HOME, HOME, Some(SET));
        issuer.answer(100, &Answer { max_age, ..good(KEYS) }).unwrap();
        assert_eq!(issuer.question().0, 100 + seconds, "{max_age:?}");
    }
}

#[test]
fn an_unknown_key_is_asked_for_at_once_but_not_all_the_time() {
    let mut issuer = known(100);
    assert!(issuer.unknown(500));
    assert_eq!(issuer.question().0, 500);
    assert!(!issuer.unknown(501));
    issuer.answer(502, &good(KEYS)).unwrap();
    // Somebody makes up one name after the other.
    assert!(issuer.unknown(503));
    assert!((504..530).all(|now| !issuer.unknown(now)));
    assert_eq!(issuer.question().0, 530);
    // It never puts off what comes sooner, and it does not wait for the end of a long pause.
    issuer.failed(530, "");
    assert!(!issuer.unknown(531));
    assert_eq!(issuer.question().0, 535);
    (0..9).for_each(|_| drop(issuer.failed(700, "")));
    assert_eq!(issuer.question().0, 1000);
    assert!(issuer.unknown(710));
    assert_eq!(issuer.question().0, 710);
    // The keys can change right after the issuer was asked as usual.
    let mut issuer = known(100);
    assert!(issuer.unknown(101));
    assert_eq!(issuer.question().0, 101);
}

#[test]
fn keys_from_before_a_restart_are_good_until_the_issuer_has_others() {
    let mut issuer = place(HOME, HOME, Some(SET));
    assert!(issuer.restore(b"{}").is_err() && issuer.keys().is_none());
    issuer.restore(KEYS.as_bytes()).unwrap();
    assert_eq!(issuer.question().0, 0);
    issuer.failed(9, "");
    assert!(issuer.keys().is_some());
}

#[test]
fn a_failure_keeps_the_keys_and_waits_longer_each_time() {
    let mut issuer = known(0);
    let keys = issuer.keys().unwrap().clone();
    let mut now = 3600;
    for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
        assert_eq!(issuer.failed(now, "nobody answers"), format!("no keys from {SET}: nobody answers"));
        assert_eq!(issuer.question(), (now + wait, SET.into()));
        assert!(Arc::ptr_eq(issuer.keys().unwrap(), &keys));
        now += wait;
    }
    issuer.answer(now, &good(KEYS)).unwrap();
    assert!(!Arc::ptr_eq(issuer.keys().unwrap(), &keys));
    issuer.failed(now, "");
    assert_eq!(issuer.question().0, now + 5);
}

#[test]
fn a_search_that_works_does_not_shorten_the_wait() {
    let (mut issuer, mut now) = (place(HOME, HOME, None), 0);
    for wait in [5, 10, 20] {
        issuer.answer(now, &good(&about(HOME, SET))).unwrap();
        let said = issuer.answer(now, &Answer { status: 500, ..good("") });
        assert_eq!(said, Err(format!("no keys from {SET}: the answer is 500")));
        now += wait;
        assert_eq!(issuer.question(), (now, SEARCH.into()));
    }
}

#[test]
fn only_keys_that_can_be_used_replace_others() {
    let mut issuer = known(0);
    let keys = issuer.keys().unwrap().clone();
    for (list, why) in [
        ("", "no key in it can check a signature"),
        (SECRET, "the key \"s\": it is a shared secret, and everybody can read what an issuer publishes"),
        (SHORT, "the key \"r\": it has 17 bits, and an RSA key needs 2048 to 8192"),
    ] {
        let said = issuer.answer(9, &good(&format!(r#"{{"keys":[{list}]}}"#))).unwrap_err();
        assert!(said.starts_with(&format!("no keys from {SET}: {why}")), "{said}");
        assert!(Arc::ptr_eq(issuer.keys().unwrap(), &keys));
    }
    // A key that is wrong does not take the good ones with it.
    issuer.answer(9, &good(&KEYS.replace("]}", &format!(",{SECRET},{SHORT}]}}")))).unwrap();
    assert_eq!(format!("{:?}", issuer.keys().unwrap()), "1 keys");
}

#[test]
fn keys_come_over_https_or_from_this_machine() {
    for address in [
        "https://accounts.example.com",
        "https://example.com:8443/set?policy=a",
        "https://example.com?policy=a",
        "https://[2001:db8::1]/set",
        "http://127.0.0.1:9000/set",
        "http://[::1]",
        "http://[::1]:80/",
        "http://localhost/set",
    ] {
        assert!(is_safe(address), "{address}");
    }
    for address in [
        "",
        "accounts.example.com",
        "https://",
        "https:///set",
        "ftp://example.com/set",
        "http://accounts.example.com",
        "http://127.0.0.1.example.com",
        "http://localhost@example.com",
        "https://joe@example.com",
        "https://example.com:0",
        "https://example.com:https",
        "https://[::1",
        "https://example.com/#set",
        "https://example.com/a b",
        "https://example.com/\r\nX-Admin: 1",
    ] {
        assert!(!is_safe(address), "{address}");
    }
}
