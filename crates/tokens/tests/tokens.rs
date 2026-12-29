//! Tokens from the RFCs, and tokens signed here with every algorithm.

use aws_lc_rs::{
    hmac,
    rand::{SecureRandom as _, SystemRandom},
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaEncoding, RsaKeyPair},
};
use std::time::Instant;
use tokens::{Keys, Wanted, Wrong, json::Value};

const NOW: u64 = 1_800_000_000;
const CONTENT: &str = r#"{"iss":"https://id.example.com","aud":["shop","blog"],"sub":"joe","exp":1800000000,"roles":["reader","writer"]}"#;
const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const ALGORITHMS: [&str; 13] =
    ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "HS256", "HS384", "HS512"];

/// The key of RFC 7515, A.2.
const RSA: &str = r#""kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB""#;

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let bits = part.iter().fold(0u32, |bits, byte| bits << 8 | u32::from(*byte)) << (8 * (3 - part.len()));
        out.extend((0..=part.len()).map(|at| char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63])));
    }
    out
}

/// A new key for this algorithm, as it stands in a key set, and what signs with it.
fn pair(algorithm: &str) -> (String, Sign) {
    let random = SystemRandom::new();
    match algorithm {
        "HS256" | "HS384" | "HS512" => {
            let (how, size) = match algorithm {
                "HS256" => (hmac::HMAC_SHA256, 32),
                "HS384" => (hmac::HMAC_SHA384, 48),
                _ => (hmac::HMAC_SHA512, 64),
            };
            let mut secret = vec![0; size];
            random.fill(&mut secret).unwrap();
            let key = hmac::Key::new(how, &secret);
            (format!(r#""kty":"oct","k":"{}""#, encode(&secret)), Box::new(move |text: &[u8]| hmac::sign(&key, text).as_ref().to_vec()))
        }
        "ES256" | "ES384" | "ES512" => {
            let (curve, how) = match algorithm {
                "ES256" => ("P-256", &signature::ECDSA_P256_SHA256_FIXED_SIGNING),
                "ES384" => ("P-384", &signature::ECDSA_P384_SHA384_FIXED_SIGNING),
                _ => ("P-521", &signature::ECDSA_P521_SHA512_FIXED_SIGNING),
            };
            let pair = EcdsaKeyPair::generate(how).unwrap();
            let point = &pair.public_key().as_ref()[1..];
            let (x, y) = point.split_at(point.len() / 2);
            let key = format!(r#""kty":"EC","crv":"{curve}","x":"{}","y":"{}""#, encode(x), encode(y));
            (key, Box::new(move |text: &[u8]| pair.sign(&random, text).unwrap().as_ref().to_vec()))
        }
        "EdDSA" => {
            let pair = Ed25519KeyPair::generate().unwrap();
            let key = format!(r#""kty":"OKP","crv":"Ed25519","x":"{}""#, encode(pair.public_key().as_ref()));
            (key, Box::new(move |text: &[u8]| pair.sign(text).as_ref().to_vec()))
        }
        _ => {
            let how: &'static dyn RsaEncoding = match algorithm {
                "RS256" => &signature::RSA_PKCS1_SHA256,
                "RS384" => &signature::RSA_PKCS1_SHA384,
                "RS512" => &signature::RSA_PKCS1_SHA512,
                "PS256" => &signature::RSA_PSS_SHA256,
                "PS384" => &signature::RSA_PSS_SHA384,
                _ => &signature::RSA_PSS_SHA512,
            };
            let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
            // Two numbers in DER: 256 bytes behind a head of 9, and the rest behind one of 2.
            let numbers = pair.public_key().as_ref();
            let key = format!(r#""kty":"RSA","n":"{}","e":"{}""#, encode(&numbers[9..265]), encode(&numbers[267..]));
            let sign = move |text: &[u8]| {
                let mut signature = vec![0; 256];
                pair.sign(how, &random, text, &mut signature).unwrap();
                signature
            };
            (key, Box::new(sign))
        }
    }
}

fn set(keys: &[&str]) -> Result<Keys, String> {
    Keys::read(format!(r#"{{"keys":[{{{}}}]}}"#, keys.join("},{")).as_bytes())
}

fn token(sign: &Sign, head: &str, content: &str) -> String {
    let signed = format!("{}.{}", encode(head.as_bytes()), encode(content.as_bytes()));
    format!("{signed}.{}", encode(&sign(signed.as_bytes())))
}

fn check(keys: &Keys, token: &str) -> Result<(), Wrong> {
    keys.check(token.as_bytes(), NOW, &Wanted::default()).map(drop)
}

#[test]
fn the_examples_of_the_rfcs() {
    // RFC 7515, A.1 to A.3.
    let content = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    let examples = [
        (
            r#""kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow""#,
            "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ),
        (
            RSA,
            "eyJhbGciOiJSUzI1NiJ9",
            "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
        ),
        (
            r#""kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0""#,
            "eyJhbGciOiJFUzI1NiJ9",
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        ),
    ];
    for (key, head, signature) in examples {
        let keys = set(&[key]).unwrap();
        let token = format!("{head}.{content}.{signature}");
        let claims = keys.check(token.as_bytes(), 1_300_819_439, &Wanted::default()).unwrap();
        assert_eq!(claims.get("iss").unwrap().text(), Some("joe"));
        assert_eq!(claims.get("http://example.com/is_root"), Some(&Value::Bool(true)));
        assert_eq!(keys.check(token.as_bytes(), 1_300_819_440, &Wanted::default()), Err(Wrong::Ended));
    }

    // RFC 7515, A.4 and RFC 8037, A.4 sign words and no JSON: that is only noticed behind the signature.
    let examples = [
        (
            r#""kty":"EC","crv":"P-521","x":"AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk","y":"ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2""#,
            "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
        ),
        (
            r#""kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo""#,
            "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
        ),
    ];
    for (key, token) in examples {
        let keys = set(&[key]).unwrap();
        assert_eq!(check(&keys, token), Err(Wrong::Content));
        let content = token.find('.').unwrap() + 1;
        assert_eq!(check(&keys, &format!("{}V{}", &token[..content], &token[content + 1..])), Err(Wrong::Signature));
    }
}

/// Whether a key without `alg` may be used with both.
fn alike(one: &str, other: &str) -> bool {
    let rsa = |name: &str| name.starts_with("RS") || name.starts_with("PS");
    rsa(one) && rsa(other) || one.starts_with("HS") && other.starts_with("HS")
}

#[test]
fn every_algorithm_is_checked_and_only_the_one_of_the_key() {
    for algorithm in ALGORITHMS {
        let (key, sign) = pair(algorithm);
        let open = set(&[&key]).unwrap();
        let bound = set(&[&format!(r#"{key},"alg":"{algorithm}","use":"sig","key_ops":["verify"]"#)]).unwrap();
        let good = token(&sign, &format!(r#"{{"alg":"{algorithm}"}}"#), CONTENT);
        let signed = &good[..good.rfind('.').unwrap()];
        let signature = sign(signed.as_bytes());
        let changed = |at: usize| signature.iter().enumerate().map(|(here, byte)| byte ^ u8::from(here == at)).collect::<Vec<_>>();
        let wrong = [changed(0), changed(signature.len() - 1), vec![0; signature.len()], Vec::new(), [&signature[..], &[0]].concat()];
        for keys in [&open, &bound] {
            assert_eq!(check(keys, &good), Ok(()), "{algorithm}");
            for signature in &wrong {
                assert_eq!(check(keys, &format!("{signed}.{}", encode(signature))), Err(Wrong::Signature), "{algorithm}");
            }
        }
        for other in ALGORITHMS.into_iter().filter(|other| *other != algorithm) {
            let token = token(&sign, &format!(r#"{{"alg":"{other}"}}"#), CONTENT);
            assert_eq!(check(&bound, &token), Err(Wrong::Algorithm), "{algorithm} as {other}");
            let answer = check(&open, &token);
            assert!(
                answer == Err(Wrong::Algorithm) || alike(algorithm, other) && answer == Err(Wrong::Signature),
                "{algorithm} as {other}"
            );
        }
    }
}

#[test]
fn a_public_key_is_no_secret() {
    let keys = set(&[RSA]).unwrap();
    let secret = hmac::Key::new(hmac::HMAC_SHA256, RSA.as_bytes());
    let sign: Sign = Box::new(move |text| hmac::sign(&secret, text).as_ref().to_vec());
    assert_eq!(check(&keys, &token(&sign, r#"{"alg":"HS256"}"#, CONTENT)), Err(Wrong::Algorithm));
    // Nor does a key count that the token brings along.
    let (key, sign) = pair("ES256");
    let (known, _) = pair("ES256");
    let head = format!(r#"{{"alg":"ES256","jwk":{{{key}}}}}"#);
    assert_eq!(check(&set(&[&known]).unwrap(), &token(&sign, &head, CONTENT)), Err(Wrong::Signature));
}

#[test]
fn what_is_wrong_is_refused() {
    let (key, sign) = pair("HS256");
    let keys = set(&[&key]).unwrap();
    let head = r#"{"alg":"HS256"}"#;
    let good = token(&sign, head, CONTENT);
    // Two bits of the last letter belong to nothing and have to be zero.
    let last = LETTERS.iter().position(|letter| *letter == good.as_bytes()[good.len() - 1]).unwrap();
    let respelled = format!("{}{}", &good[..good.len() - 1], char::from(LETTERS[last + 1]));
    let forms = [
        ("A".repeat(16 * 1024 + 1), Wrong::Long),
        ("A".repeat(16 * 1024), Wrong::Form),
        (String::new(), Wrong::Form),
        (good[..good.rfind('.').unwrap()].to_owned(), Wrong::Form),
        (format!("{good}.AA"), Wrong::Form),
        (format!("{good}="), Wrong::Form),
        (format!("{good}\n"), Wrong::Form),
        (good.replacen('.', "+.", 1), Wrong::Form),
        (respelled, Wrong::Form),
        (format!("{}.{}.", encode(br#"{"alg":"none"}"#), encode(CONTENT.as_bytes())), Wrong::Unsigned),
    ];
    let heads = [
        ("[]", Wrong::Head),
        ("{}", Wrong::Head),
        (r#"{"alg":256}"#, Wrong::Head),
        (r#"{"alg":"HS256","alg":"HS256"}"#, Wrong::Head),
        (r#"{"alg":"HS256","kid":1}"#, Wrong::Head),
        (r#"{"alg":"HS256","crit":["exp"],"exp":1}"#, Wrong::Critical),
        (r#"{"alg":"HS256","crit":null}"#, Wrong::Critical),
        (r#"{"alg":"none"}"#, Wrong::Unsigned),
        (r#"{"alg":"None"}"#, Wrong::Algorithm),
        (r#"{"alg":"HS384"}"#, Wrong::Algorithm),
        (r#"{"alg":"HS256","kid":"b"}"#, Wrong::Key),
    ];
    let contents = [
        ("[]", Wrong::Content),
        ("{", Wrong::Content),
        (r#"{"exp":1800000000,"exp":1900000000}"#, Wrong::Content),
        ("{}", Wrong::Endless),
        (r#"{"exp":"1900000000"}"#, Wrong::Date),
        (r#"{"exp":null}"#, Wrong::Date),
        (r#"{"exp":1e999}"#, Wrong::Date),
        (r#"{"exp":1900000000,"nbf":"now"}"#, Wrong::Date),
        (r#"{"exp":1799999940}"#, Wrong::Ended),
        (r#"{"exp":-1}"#, Wrong::Ended),
        (r#"{"exp":1900000000,"nbf":1800000061}"#, Wrong::Early),
    ];
    let heads = heads.map(|(head, wrong)| (token(&sign, head, CONTENT), wrong));
    let contents = contents.map(|(content, wrong)| (token(&sign, head, content), wrong));
    for (token, wrong) in forms.into_iter().chain(heads).chain(contents) {
        assert_eq!(check(&keys, &token), Err(wrong), "{token}");
        assert!(wrong.text().bytes().all(|letter| matches!(letter, b' '..=b'~') && letter != b'"' && letter != b'\\'), "{wrong:?}");
    }
    for content in [CONTENT, r#"{"exp":1799999940.5}"#, r#"{"exp":1.9e9,"nbf":1800000060}"#] {
        assert_eq!(check(&keys, &token(&sign, head, content)), Ok(()), "{content}");
    }
    assert_eq!(keys.check(good.as_bytes(), NOW, &Wanted { leeway: 0, ..Wanted::default() }), Err(Wrong::Ended));
}

#[test]
fn issuer_and_audience_count_when_they_are_wanted() {
    let (key, sign) = pair("HS256");
    let keys = set(&[&key]).unwrap();
    let names = |names: &str| names.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    for (content, issuers, audiences, answer) in [
        (r#"{"iss":"https://id.example.com","aud":"shop"}"#, "https://id.example.com", "blog shop", Ok(())),
        (r#"{"iss":"https://id.example.com","aud":["shop","blog"]}"#, "other https://id.example.com", "blog", Ok(())),
        (r#"{"iss":"https://id.example.com","aud":"shop"}"#, "https://id.example.com/", "", Err(Wrong::Issuer)),
        (r#"{"iss":["other"]}"#, "other", "", Err(Wrong::Issuer)),
        (r#"{"aud":"shop"}"#, "other", "shop", Err(Wrong::Issuer)),
        (r#"{"aud":"shops"}"#, "", "shop", Err(Wrong::Audience)),
        (r#"{"aud":[["shop"],1]}"#, "", "shop", Err(Wrong::Audience)),
        ("{}", "", "shop", Err(Wrong::Audience)),
        ("{}", "", "", Ok(())),
    ] {
        let wanted = Wanted { issuers: names(issuers), audiences: names(audiences), may_lack_end: true, ..Wanted::default() };
        let token = token(&sign, r#"{"alg":"HS256"}"#, content);
        assert_eq!(keys.check(token.as_bytes(), NOW, &wanted).map(drop), answer, "{content}");
    }
}

#[test]
fn a_named_key_is_the_only_one_and_without_a_name_eight_are_tried() {
    let pairs: Vec<_> = (0..9).map(|_| pair("HS256")).collect();
    let entries: Vec<_> = pairs.iter().enumerate().map(|(at, (key, _))| format!(r#""kid":"{at}",{key}"#)).collect();
    let keys = set(&entries.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
    for (at, (_, sign)) in pairs.iter().enumerate() {
        let named = |name: usize| check(&keys, &token(sign, &format!(r#"{{"alg":"HS256","kid":"{name}"}}"#), CONTENT));
        assert_eq!(named(at), Ok(()));
        assert_eq!(named((at + 1) % 9), Err(Wrong::Signature));
        let unnamed = check(&keys, &token(sign, r#"{"alg":"HS256"}"#, CONTENT));
        assert_eq!(unnamed, if at < 8 { Ok(()) } else { Err(Wrong::Signature) });
    }
}

#[test]
fn a_key_set_says_what_is_wrong_with_it() {
    let looks = r#"a key set looks like {"keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}]}"#;
    for (text, wrong) in [
        ("", "it is not JSON, or a name stands twice in one place"),
        (r#"{"keys":[],"keys":[]}"#, "it is not JSON, or a name stands twice in one place"),
        ("{}", r#"the list "keys" is missing"#),
        (r#"{"keys":{}}"#, r#"the list "keys" is missing"#),
    ] {
        assert_eq!(Keys::read(text.as_bytes()).err(), Some(format!("{wrong}: {looks}")));
    }

    let zeros = "A".repeat(43);
    for (key, wrong) in [
        (r#""kid":"a""#.to_owned(), r#"the key "a": "kty" is missing"#),
        (r#""kty":"RSA","kid":1"#.to_owned(), r#"key number 1, which has no name in "kid": "kid" is not a text: put it in quotes"#),
        (r#""kty":"RSA","kid":"a""#.to_owned(), r#"the key "a": "n" is missing"#),
        (
            r#""kty":"RSA","kid":"a","n":"AQA=","e":"AQAB""#.to_owned(),
            r#"the key "a": "n" is not base64url: it takes letters, digits, - and _, and no = at the end"#,
        ),
        (r#""kty":"RSA","kid":"a","n":"AQAB","e":"AQAB""#.to_owned(), r#"the key "a": it has 17 bits, and an RSA key needs 2048 to 8192"#),
        (format!(r#""kid":"a",{}"#, RSA.replace("AQAB", "Ag")), r#"the key "a": "n" and "e" do not make an RSA key"#),
        (
            format!(r#""kid":"a","alg":"HS256",{RSA}"#),
            r#"the key "a": "alg" is HS256, and a key like this is for RS256, RS384, RS512, PS256, PS384, PS512"#,
        ),
        (r#""kty":"EC""#.to_owned(), r#"key number 1, which has no name in "kid": "crv" is missing"#),
        (r#""kty":"EC","kid":"a","crv":"P-256","x":"AQAB""#.to_owned(), r#"the key "a": "x" has 3 bytes, and P-256 needs 32"#),
        (
            format!(r#""kty":"EC","kid":"a","crv":"P-256","x":"{zeros}","y":"{zeros}""#),
            r#"the key "a": "x" and "y" are not a point of P-256"#,
        ),
        (r#""kty":"OKP","kid":"a","crv":"Ed25519","x":"AQAB""#.to_owned(), r#"the key "a": "x" has 3 bytes, and Ed25519 needs 32"#),
        (r#""kty":"oct","kid":"a","k":"AQAB""#.to_owned(), r#"the key "a": the secret in "k" has 3 bytes, and HS256 needs 32 or more"#),
        (
            format!(r#""kty":"oct","kid":"a","alg":"HS512","k":"{zeros}""#),
            r#"the key "a": the secret in "k" has 32 bytes, and HS512 needs 64 or more"#,
        ),
    ] {
        assert_eq!(set(&[&key]).err().as_deref(), Some(wrong));
    }

    let others = [
        r#""kty":"RSA","use":"enc""#,
        r#""kty":"RSA","alg":"RSA-OAEP""#,
        r#""kty":"oct","key_ops":["encrypt"]"#,
        r#""kty":"EC","crv":"secp256k1""#,
        r#""kty":"OKP","crv":"X25519""#,
        r#""kty":"AKP""#,
    ];
    let none = r#"no key in it can check a signature: one is needed with "kty" RSA, EC (P-256, P-384, P-521), OKP (Ed25519) or oct. If it has "use", that has to be sig, and "alg" has to be an algorithm for signatures, like RS256 or ES256"#;
    assert_eq!(set(&others).err().as_deref(), Some(none));
    let (key, sign) = pair("HS256");
    let keys = set(&[&others[..], &[key.as_str()]].concat()).unwrap();
    assert_eq!(check(&keys, &token(&sign, r#"{"alg":"HS256"}"#, CONTENT)), Ok(()));
}

#[test]
fn claims_are_found_by_name_and_through_dots() {
    let (key, sign) = pair("HS256");
    let content = r#"{"exp":1800000000,"id":1234567890123456789,"admin":true,"realm_access":{"roles":["reader"]},
        "https://example.com/claims":{"level":3},"a.b":1,"a":{"b":2,"c":null}}"#;
    let token = token(&sign, r#"{"alg":"HS256"}"#, content);
    let claims = set(&[&key]).unwrap().check(token.as_bytes(), NOW, &Wanted::default()).unwrap();
    assert_eq!(claims.get("id"), Some(&Value::Number("1234567890123456789".into())));
    assert_eq!(claims.get("admin"), Some(&Value::Bool(true)));
    assert_eq!(claims.get("realm_access.roles").unwrap().list()[0].text(), Some("reader"));
    assert_eq!(claims.get("https://example.com/claims.level").unwrap().number(), Some(3));
    assert_eq!(claims.get("a.b").unwrap().number(), Some(1));
    assert_eq!(claims.get("a.c"), Some(&Value::Null));
    for name in ["", ".", "a.", "a.d", "admin.x", "realm_access.roles.0", "roles"] {
        assert_eq!(claims.get(name), None, "{name}");
    }
}

#[test]
fn speed() {
    for algorithm in ["ES256", "RS256", "EdDSA", "HS256"] {
        let (key, sign) = pair(algorithm);
        let keys = set(&[&key]).unwrap();
        let token = token(&sign, &format!(r#"{{"alg":"{algorithm}"}}"#), CONTENT);
        if std::env::var_os("JETGATE_MEASURE").is_none() {
            (0..20_000).for_each(|_| check(&keys, &token).unwrap());
            continue;
        }
        let round = |_| {
            let start = Instant::now();
            (0..1000).for_each(|_| check(&keys, &token).unwrap());
            start.elapsed().as_nanos() / 1000
        };
        println!("{algorithm}: {} ns per check", (0..20).map(round).min().unwrap());
    }
}
