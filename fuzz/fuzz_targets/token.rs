//! Tokens of strangers, and the key sets that issuers publish.
#![no_main]
use aws_lc_rs::hmac;
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use tokens::{
    Keys, Wanted,
    json::{Value, quote},
};

const NOW: u64 = 1_800_000_000;
const SECRET: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const ISSUER: &str = "https://id.example.com";
const HEAD: &[u8] = br#"{"alg":"HS256","kid":"secret"}"#;

/// Our secret, and two public keys from the examples of RFC 7515 and RFC 8037.
static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let secret = format!(r#"{{"kty":"oct","kid":"secret","alg":"HS256","k":"{}"}}"#, base64url(SECRET));
    let curve = r#"{"kty":"EC","kid":"curve","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    let edwards = r#"{"kty":"OKP","kid":"edwards","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
    Keys::read(format!(r#"{{"keys":[{secret},{curve},{edwards}]}}"#).as_bytes()).expect("a key set")
});

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    match kind % 4 {
        0 => stranger(rest),
        1 => claims(&grown(rest, 12 * 1024)),
        2 => json(&grown(rest, 64 * 1024)),
        _ => published(&grown(rest, 64 * 1024)),
    }
});

/// Whatever is let in was signed with our secret, sign for sign.
fn stranger(token: &[u8]) {
    if KEYS.check(token, NOW, &Wanted::default()).is_ok() {
        let end = token.iter().rposition(|&byte| byte == b'.').expect("three parts");
        assert_eq!(&token[end + 1..], sign(&token[..end]).as_bytes(), "a token that nobody has signed");
    }
}

/// The fuzzer cannot sign, so we do it for each text that it makes up. Only a token that is meant for us and has not ended gets in.
fn claims(text: &[u8]) {
    let wanted = Wanted { issuers: vec![ISSUER.to_owned()], audiences: vec!["shop".to_owned()], ..Wanted::default() };
    let Ok(claims) = KEYS.check(&signed(text), NOW, &wanted) else { return };
    let Some(Value::Number(end)) = claims.get("exp") else { panic!("a token that never ends") };
    assert!(end.parse::<f64>().expect("a number") + 60.0 > NOW as f64, "a token that has ended");
    assert_eq!(claims.get("iss").and_then(Value::text), Some(ISSUER));
    let is_for_us = |one: &Value| one.text() == Some("shop");
    assert!(claims.get("aud").is_some_and(|aud| is_for_us(aud) || aud.list().iter().any(is_for_us)), "a token for somebody else");
    assert!(claims.head("kid").is_some());
    claims.get("realm_access.roles");
}

/// What was read can be written, and read again.
fn json(text: &[u8]) {
    let Some(value) = Value::read(text) else { return };
    let mut again = String::new();
    write(&value, &mut again);
    assert_eq!(Value::read(again.as_bytes()), Some(value));
}

/// A key set that everybody can read must not make a shared secret count, not even ours.
fn published(set: &[u8]) {
    let _ = Keys::read(set);
    if let Ok(keys) = Keys::published(set) {
        let token = signed(format!(r#"{{"exp":{}}}"#, NOW + 60).as_bytes());
        assert!(keys.check(&token, NOW, &Wanted::default()).is_err(), "a published secret signs tokens");
    }
}

fn write(value: &Value, out: &mut String) {
    let list = |all: &mut dyn Iterator<Item = (Option<&String>, &Value)>, out: &mut String| {
        for (at, (name, value)) in all.enumerate() {
            out.push_str(if at == 0 { "" } else { "," });
            if let Some(name) = name {
                out.push_str(&quote(name));
                out.push(':');
            }
            write(value, out);
        }
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(is_so) => out.push_str(&is_so.to_string()),
        Value::Number(number) => out.push_str(number),
        Value::Text(text) => out.push_str(&quote(text)),
        Value::List(all) => {
            out.push('[');
            list(&mut all.iter().map(|value| (None, value)), out);
            out.push(']');
        }
        Value::Object(all) => {
            out.push('{');
            list(&mut all.iter().map(|(name, value)| (Some(name), value)), out);
            out.push('}');
        }
    }
}

fn signed(content: &[u8]) -> Vec<u8> {
    let text = format!("{}.{}", base64url(HEAD), base64url(content));
    format!("{text}.{}", sign(text.as_bytes())).into_bytes()
}

fn sign(text: &[u8]) -> String {
    base64url(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, SECRET), text).as_ref())
}

fn base64url(bytes: &[u8]) -> String {
    const SIGNS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let number = three.iter().fold(0, |number, &byte| number << 8 | u32::from(byte)) << (8 * (3 - three.len()));
        out.extend((0..=three.len()).map(|at| char::from(SIGNS[(number >> (18 - 6 * at) & 63) as usize])));
    }
    out
}
