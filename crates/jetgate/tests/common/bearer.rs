//! Tokens and key sets as an issuer makes them, and who comes in with them.
use super::{
    Server,
    origin::{Origin, reply},
};
use aws_lc_rs::hmac;
use std::fs;

/// Sends a request with these headers. Returns the status and the header `WWW-Authenticate`.
pub type Ask<'a> = dyn FnMut(&str, &[(&str, &str)]) -> (u16, String) + 'a;

pub const SECRET: [u8; 32] = [7; 32];
pub const OTHER: [u8; 32] = [8; 32];

/// What a good token says.
pub const CLAIMS: &str = r#"{"iss":"https://accounts.example.com","aud":["shop-api","mail"],"sub":"alice","role":"editor",
    "realm_access":{"roles":["buyer","seller"]},"exp":99999999999}"#;

pub fn base64url(bytes: &[u8]) -> String {
    const SIGNS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let number = part.iter().fold(0, |sum, &byte| sum << 8 | u32::from(byte)) << (8 * (3 - part.len()));
        (0..=part.len()).for_each(|at| out.push(char::from(SIGNS[(number >> (18 - 6 * at) & 63) as usize])));
    }
    out
}

/// A key set with this secret.
pub fn keys(secret: &[u8; 32]) -> String {
    format!(r#"{{"keys":[{{"kty":"oct","alg":"HS256","k":"{}"}}]}}"#, base64url(secret))
}

pub fn token(secret: &[u8; 32], claims: &str) -> String {
    let text = format!("{}.{}", base64url(br#"{"alg":"HS256"}"#), base64url(claims.as_bytes()));
    let seal = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), text.as_bytes());
    format!("{text}.{}", base64url(seal.as_ref()))
}

/// Has a server find another key set at its next reload.
pub fn put_keys(server: &Server, text: &str) {
    fs::write(server.folder.join("keys.json"), text).unwrap();
}

/// The application that only those with a token may reach.
pub fn house() -> Origin {
    Origin::new(|_, _, stream| reply(stream, 200, "", b"in"))
}

/// The lines of a site whose application is only for those with a token.
pub fn lines(app: &str) -> String {
    format!(
        "rules off\napp {app}\napp-header X-User {{token.sub}}\napp-header X-Roles {{token.realm_access.roles}}
        token keys.json {{\nissuer https://accounts.example.com\naudience shop-api\nneed role admin editor\n}}
        /open/* token off\n/cookie/* token keys.json {{ from cookie session }}\n"
    )
}

/// The value of a header in a request, if it is there.
fn value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = head.split("\r\n").filter_map(|line| line.split_once(": "));
    lines.find(|(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value)
}

/// Checks who comes in, over any version of HTTP.
pub fn check_tokens(house: &Origin, ask: &mut Ask) {
    let bearer = |secret, claims: &str| format!("Bearer {}", token(secret, claims));
    let bad = |why: &str| (401, format!("Bearer error=\"invalid_token\", error_description=\"{why}\""));
    let (none, fine) = ((401, "Bearer".to_owned()), (200, String::new()));
    let good = bearer(&SECRET, CLAIMS);
    assert_eq!(ask("/a", &[]), none);
    assert_eq!(ask("/a", &[("authorization", "Basic YTpi")]), none);
    assert_eq!(ask("/a", &[("authorization", &good), ("x-user", "mallory"), ("x-roles", "admin")]), fine);
    let seen = house.asked("/a").remove(0);
    assert_eq!((value(&seen, "x-user"), value(&seen, "x-roles")), (Some("alice"), Some("buyer,seller")), "{seen}");
    assert!(!seen.contains("mallory"), "{seen}");
    let forged = bearer(&OTHER, CLAIMS);
    assert_eq!(ask("/a", &[("authorization", &forged)]), bad("The signature of the token is wrong"));
    let ended = bearer(&SECRET, &CLAIMS.replace("99999999999", "1000000000"));
    assert_eq!(ask("/a", &[("authorization", &ended)]), bad("The token has ended"));
    let guest = bearer(&SECRET, &CLAIMS.replace("editor", "guest"));
    assert_eq!(ask("/a", &[("authorization", &guest)]), (403, "Bearer error=\"insufficient_scope\"".to_owned()));
    assert_eq!(ask("/a", &[("authorization", &good), ("authorization", &forged)]).0, 400);
    let cookie = format!("a=b; session={}", token(&SECRET, CLAIMS));
    assert_eq!(ask("/cookie/a", &[("cookie", &cookie)]), fine);
    assert_eq!(ask("/cookie/a", &[("authorization", &good)]), none);
    assert_eq!(ask("/open/a", &[("x-user", "mallory")]), fine);
    assert!(!house.asked("/open/a")[0].contains("mallory"));
    assert_eq!(house.seen.lock().unwrap().len(), 3);
}
