//! Who has signed in.

use crate::Seal;
use tokens::{
    Keys, Wanted, Wrong,
    json::{Value, quote},
};

/// The longest session once it is sealed. Browsers promise 4,096 bytes for a cookie with its name and attributes (RFC 6265, 6.1).
const LONGEST: usize = 3500;

/// Seconds between the making of an ID token and its use. It is used at once, so more means a wrong clock or an old token.
const FRESH: u64 = 600;

/// Stands before the names of the claims that were asked for.
const ASKED: &str = "+";

/// What an ID token has to fit, and what is kept of it.
pub struct Expected<'a> {
    /// As in [`Provider::issuer`](crate::Provider::issuer).
    pub issuer: &'a str,
    pub client: &'a str,
    /// As in [`Attempt::nonce`](crate::Attempt::nonce).
    pub nonce: &'a str,
    /// The claims to keep besides `sub`, `email` and `name`. A dot leads into an object: `realm_access.roles`.
    pub claims: &'a [String],
    /// The end of the session, in seconds since 1970.
    pub until: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub sub: String,
    /// Left out if the provider says that it has not verified the address.
    pub email: Option<String>,
    pub name: Option<String>,
    /// What the token says about the claims that were asked for.
    pub claims: Vec<(String, Value)>,
    pub until: u64,
}

impl Session {
    /// Checks an ID token (OpenID Connect Core 1.0, 3.1.3.7) and keeps what is needed of it. `now` is in seconds since 1970.
    pub fn new(token: &str, keys: &Keys, now: u64, expected: &Expected) -> Result<Self, String> {
        let wanted = Wanted { issuers: vec![expected.issuer.into()], audiences: vec![expected.client.into()], ..Wanted::default() };
        let claims = keys.check(token.as_bytes(), now, &wanted).map_err(Wrong::text)?;
        let text = |name: &str| claims.get(name).and_then(Value::text);
        // A key set may hold a shared secret, and whoever knows that one could sign in as anybody.
        let algorithm = claims.head("alg").and_then(Value::text).unwrap_or_default();
        if !["RS", "PS", "ES", "Ed"].iter().any(|kind| algorithm.starts_with(kind)) {
            return Err("The token is signed with a shared secret, and only a key of the provider counts".into());
        }
        if text("nonce") != Some(expected.nonce) {
            return Err("The token belongs to another sign-in".into());
        }
        let has_several = claims.get("aud").is_some_and(|aud| aud.list().len() > 1);
        if (has_several || claims.get("azp").is_some()) && text("azp") != Some(expected.client) {
            return Err("The token was issued to another client".into());
        }
        let made = claims.get("iat").and_then(Value::number).ok_or("The token does not say when it was made")?;
        if made.abs_diff(now) > FRESH {
            return Err("The token was made more than 10 minutes ago, or a clock is wrong".into());
        }
        let sub = text("sub").filter(|sub| !sub.is_empty()).ok_or("The token does not say whom it is about")?;
        // Anybody can enter the address of somebody else. Some providers write the answer as a text.
        let is_unverified = claims.get("email_verified") == Some(&Value::Bool(false)) || text("email_verified") == Some("false");

        let mut kept: Vec<(String, Value)> = Vec::new();
        for name in expected.claims {
            let is_new = kept.iter().all(|(there, _)| there != name);
            if let Some(value) = claims.get(name).filter(|_| is_new) {
                kept.push((name.clone(), value.clone()));
            }
        }
        Ok(Self {
            sub: sub.to_owned(),
            email: text("email").filter(|_| !is_unverified).map(str::to_owned),
            name: text("name").map(str::to_owned),
            claims: kept,
            until: expected.until,
        })
    }

    /// The text for the cookie, to be sealed. If it is too long for one, the sentence names the longest claim.
    pub fn to_text(&self) -> Result<String, String> {
        let own = [("sub", Some(&self.sub)), ("email", self.email.as_ref()), ("name", self.name.as_ref())];
        let own = own.into_iter().filter_map(|(name, text)| Some(("", name, quote(text?))));
        let asked = self.claims.iter().map(|(name, value)| (ASKED, name.as_str(), write(value)));
        let parts: Vec<_> = own.chain(asked).collect();

        // All in one object, so that no claim is nested deeper than in the token, and the reader takes it.
        let mut text = format!("{{\"until\":{}", self.until);
        for (mark, name, value) in &parts {
            text.push_str(&format!(",{}:{value}", quote(&format!("{mark}{name}"))));
        }
        text.push('}');
        let length = Seal::length(text.len());
        match parts.iter().max_by_key(|(_, _, value)| value.len()) {
            Some((_, name, value)) if length > LONGEST => Err(format!(
                "The session takes {length} bytes, and a cookie has room for {LONGEST}. The longest claim is {} with {} bytes: ask for fewer \
                 claims, or let the provider send a shorter one",
                quote(name),
                value.len()
            )),
            _ => Ok(text),
        }
    }

    /// Reads the text back, if the session has not ended by `now`.
    pub fn from_text(text: &[u8], now: u64) -> Option<Self> {
        let all = Value::read(text)?;
        let until = all.get("until").number().filter(|until| *until > now)?;
        let own = |name: &str| all.get(name).text().map(str::to_owned);
        let (sub, email, name) = (own("sub")?, own("email"), own("name"));
        let Value::Object(fields) = all else { return None };
        let claims = fields.into_iter().filter_map(|(name, value)| Some((name.strip_prefix(ASKED)?.to_owned(), value))).collect();
        Some(Self { sub, email, name, claims, until })
    }
}

/// The value as JSON again.
fn write(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(yes) => yes.to_string(),
        Value::Number(number) => number.clone(),
        Value::Text(text) => quote(text),
        Value::List(list) => format!("[{}]", list.iter().map(write).collect::<Vec<_>>().join(",")),
        Value::Object(fields) => {
            let fields: Vec<_> = fields.iter().map(|(name, value)| format!("{}:{}", quote(name), write(value))).collect();
            format!("{{{}}}", fields.join(","))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::base64url;
    use aws_lc_rs::{
        hmac,
        signature::{Ed25519KeyPair, KeyPair as _},
    };

    const NOW: u64 = 1_800_000_000;
    const UNTIL: u64 = NOW + 28_800;
    const GOOD: &str = r#"{"iss":"https://id.test","aud":"shop","nonce":"n1","exp":1800000300,"iat":1800000000,"sub":"u-1","email":"ana@id.test","name":"Ana \"A\" Wu","groups":["staff","it"],"realm":{"roles":["boss",null,true]},"age":7.5}"#;
    const GROUPS: &str = r#""groups":["staff","it"]"#;

    fn token(pair: &Ed25519KeyPair, claims: &str) -> String {
        let signed = format!("{}.{}", base64url(br#"{"alg":"EdDSA"}"#), base64url(claims.as_bytes()));
        format!("{signed}.{}", base64url(pair.sign(signed.as_bytes()).as_ref()))
    }

    fn keys(key: &str) -> Keys {
        Keys::read(format!(r#"{{"keys":[{{{key}}}]}}"#).as_bytes()).unwrap()
    }

    fn public(pair: &Ed25519KeyPair) -> Keys {
        keys(&format!(r#""kty":"OKP","crv":"Ed25519","x":"{}""#, base64url(pair.public_key().as_ref())))
    }

    fn check(token: &str, keys: &Keys) -> Result<Session, String> {
        let claims = ["groups", "realm", "realm.roles", "age", "missing", "groups"].map(String::from);
        Session::new(token, keys, NOW, &Expected { issuer: "https://id.test", client: "shop", nonce: "n1", claims: &claims, until: UNTIL })
    }

    /// The session of a good token in which one thing is different.
    fn session(from: &str, to: &str) -> Result<Session, String> {
        assert!(GOOD.contains(from), "{from}");
        let pair = Ed25519KeyPair::generate().unwrap();
        check(&token(&pair, &GOOD.replace(from, to)), &public(&pair))
    }

    #[test]
    fn a_token_has_to_belong_to_this_sign_in() {
        for (from, to, why) in [
            (r#""iss":"https://id.test""#, r#""iss":"https://id.test/""#, "another issuer"),
            (r#""aud":"shop""#, r#""aud":"other""#, "somebody else"),
            (r#""aud":"shop""#, r#""aud":["other"]"#, "somebody else"),
            (r#""aud":"shop""#, r#""aud":["shop","other"]"#, "another client"),
            (r#""aud":"shop""#, r#""aud":["shop","other"],"azp":"other""#, "another client"),
            (r#""aud":"shop""#, r#""aud":"shop","azp":"other""#, "another client"),
            (r#""nonce":"n1""#, r#""nonce":"n2""#, "another sign-in"),
            (r#""nonce":"n1","#, "", "another sign-in"),
            (r#""exp":1800000300"#, r#""exp":1799999900"#, "has ended"),
            (r#""exp":1800000300,"#, "", "when it ends"),
            (r#""iat":1800000000"#, r#""iat":1799999399"#, "10 minutes"),
            (r#""iat":1800000000"#, r#""iat":1800000601"#, "10 minutes"),
            (r#""iat":1800000000,"#, "", "when it was made"),
            (r#""sub":"u-1""#, r#""sub":"""#, "whom it is about"),
            (r#""sub":"u-1","#, "", "whom it is about"),
        ] {
            let wrong = session(from, to).unwrap_err();
            assert!(wrong.contains(why), "{to}: {wrong}");
        }
        for (from, to) in [
            (r#""aud":"shop""#, r#""aud":["shop"]"#),
            (r#""aud":"shop""#, r#""aud":["other","shop"],"azp":"shop""#),
            (r#""aud":"shop""#, r#""aud":"shop","azp":"shop""#),
            (r#""iat":1800000000"#, r#""iat":1799999400"#),
        ] {
            assert!(session(from, to).is_ok(), "{to}");
        }
    }

    #[test]
    fn only_the_signature_of_the_provider_counts() {
        let [pair, other] = [(); 2].map(|()| Ed25519KeyPair::generate().unwrap());
        assert!(check(&token(&other, GOOD), &public(&pair)).unwrap_err().contains("signature"));

        let unsigned = format!("{}.{}.", base64url(br#"{"alg":"none"}"#), base64url(GOOD.as_bytes()));
        assert!(check(&unsigned, &public(&pair)).unwrap_err().contains("not signed"));

        let secret = [9; 64];
        let signed = format!("{}.{}", base64url(br#"{"alg":"HS256"}"#), base64url(GOOD.as_bytes()));
        let shared = format!("{signed}.{}", base64url(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &secret), signed.as_bytes()).as_ref()));
        let keys = keys(&format!(r#""kty":"oct","k":"{}""#, base64url(&secret)));
        assert!(keys.check(shared.as_bytes(), NOW, &Wanted::default()).is_ok());
        assert!(check(&shared, &keys).unwrap_err().contains("shared secret"));
    }

    #[test]
    fn a_session_comes_back_from_its_text_until_it_ends() {
        let ana = session("", "").unwrap();
        assert_eq!((ana.sub.as_str(), ana.email.as_deref(), ana.name.as_deref()), ("u-1", Some("ana@id.test"), Some("Ana \"A\" Wu")));
        assert_eq!(ana.claims.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["groups", "realm", "realm.roles", "age"]);
        let text = ana.to_text().unwrap();
        assert_eq!(Session::from_text(text.as_bytes(), UNTIL), None);
        assert_eq!(Session::from_text(text.as_bytes(), UNTIL - 1), Some(ana));

        // As deep as a token may be.
        let deep = session(GROUPS, &format!(r#""groups":{}{}"#, "[".repeat(15), "]".repeat(15))).unwrap();
        assert_eq!(Session::from_text(deep.to_text().unwrap().as_bytes(), NOW), Some(deep));
    }

    #[test]
    fn an_address_that_is_not_verified_is_left_out() {
        let email = |verified: &str| session(r#""name""#, &format!(r#""email_verified":{verified},"name""#)).unwrap().email;
        assert_eq!([email("false"), email(r#""false""#)], [None, None]);
        assert!(email("true").is_some());
    }

    #[test]
    fn a_session_that_is_too_long_names_its_longest_claim() {
        let long = session(GROUPS, &format!(r#""groups":["{}"]"#, "g".repeat(3000))).unwrap();
        let wrong = long.to_text().unwrap_err();
        assert!(wrong.contains(r#""groups" with 3004 bytes"#), "{wrong}");

        let named =
            |length| Session { sub: "u".into(), email: None, name: Some("n".repeat(length)), claims: Vec::new(), until: UNTIL }.to_text();
        let rest = named(0).unwrap().len();
        assert_eq!(Seal::length(2597), LONGEST);
        assert!(named(2597 - rest).is_ok() && named(2598 - rest).is_err());
    }
}
