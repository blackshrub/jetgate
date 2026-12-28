//! What a provider says about itself (OpenID Connect Discovery 1.0, 3).

use crate::encode::{printable, with_fields};
use tokens::{issuer::is_safe, json::Value};

/// The addresses, by the names that they have in the description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// In the spelling of the provider, which stands in its tokens too.
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: Option<String>,
    /// The secret of a client works only in the body (`client_secret_post`), not in a header (`client_secret_basic`).
    pub is_secret_in_body: bool,
}

impl Provider {
    /// Reads the description that lies at `/.well-known/openid-configuration` below `issuer`, the address in the configuration.
    pub fn read(issuer: &str, description: &[u8]) -> Result<Self, String> {
        let all = Value::read(description)
            .filter(|all| matches!(all, Value::Object(_)))
            .ok_or("The description of the provider is not a JSON object")?;
        let address = |name: &str| match all.get(name).text() {
            None => Err(format!("The description of the provider has no \"{name}\"")),
            Some(address) if is_safe(address) => Ok(address.to_owned()),
            Some(address) => Err(format!(
                "The provider gives \"{}\" as \"{name}\": only an address with https:// is safe, or one with http:// on this machine",
                printable(address)
            )),
        };
        let own = address("issuer")?;
        if own.strip_suffix('/').unwrap_or(&own) != issuer.strip_suffix('/').unwrap_or(issuer) {
            let own = printable(&own);
            return Err(format!("The provider calls itself \"{own}\", not \"{issuer}\": write the issuer as the provider does"));
        }
        let ways = all.get("token_endpoint_auth_methods_supported").list();
        let takes = |way: &str| ways.iter().any(|one| one.text() == Some(way));
        Ok(Self {
            issuer: own,
            authorization_endpoint: address("authorization_endpoint")?,
            token_endpoint: address("token_endpoint")?,
            jwks_uri: address("jwks_uri")?,
            end_session_endpoint: match all.get("end_session_endpoint") {
                Value::Null => None,
                _ => Some(address("end_session_endpoint")?),
            },
            is_secret_in_body: takes("client_secret_post") && !takes("client_secret_basic"),
        })
    }

    /// Where somebody signs out at the provider, which then sends them to `back` with this `state` (OpenID Connect RP-Initiated Logout
    /// 1.0, 2). Not every provider has such a place.
    pub fn way_out(&self, client: &str, back: &str, state: &str) -> Option<String> {
        let more = [("client_id", client), ("post_logout_redirect_uri", back), ("state", state)];
        self.end_session_endpoint.as_deref().map(|endpoint| with_fields(endpoint, &more))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"{"issuer":"https://id.test","authorization_endpoint":"https://id.test/auth","token_endpoint":"https://id.test/token","jwks_uri":"https://keys.id.test/all","end_session_endpoint":"https://id.test/out"}"#;

    impl Provider {
        pub fn example() -> Self {
            Self::read("https://id.test", EXAMPLE.as_bytes()).unwrap()
        }
    }

    fn read(from: &str, to: &str) -> Result<Provider, String> {
        assert!(EXAMPLE.contains(from), "{from}");
        Provider::read("https://id.test", EXAMPLE.replacen(from, to, 1).as_bytes())
    }

    #[test]
    fn a_description_gives_the_addresses() {
        let provider = Provider::read("https://id.test/", EXAMPLE.as_bytes()).unwrap();
        assert_eq!(provider, Provider::example());
        assert_eq!((provider.issuer.as_str(), provider.end_session_endpoint.as_deref()), ("https://id.test", Some("https://id.test/out")));
        assert_eq!(read(r#""issuer":"https://id.test""#, r#""issuer":"https://id.test/""#).unwrap().issuer, "https://id.test/");
        assert_eq!(read(r#","end_session_endpoint":"https://id.test/out""#, "").unwrap().end_session_endpoint, None);
        let local = "http://localhost:8080/token";
        assert_eq!(read("https://id.test/token", local).unwrap().token_endpoint, local);
    }

    #[test]
    fn the_way_out_says_where_to_come_back() {
        let out = |from: &str, to: &str| read(from, to).unwrap().way_out("shop & co", "https://shop.test/back", "done");
        let more = "client_id=shop%20%26%20co&post_logout_redirect_uri=https%3A%2F%2Fshop.test%2Fback&state=done";
        assert_eq!(out("", ""), Some(format!("https://id.test/out?{more}")));
        assert_eq!(out("id.test/out", "id.test/out?realm=a"), Some(format!("https://id.test/out?realm=a&{more}")));
        assert_eq!(out(r#","end_session_endpoint":"https://id.test/out""#, ""), None);
    }

    #[test]
    fn the_secret_goes_into_the_body_only_where_a_header_does_not_work() {
        let is_in_body =
            |ways: &str| read("{", &format!(r#"{{"token_endpoint_auth_methods_supported":{ways},"#)).unwrap().is_secret_in_body;
        assert!(is_in_body(r#"["private_key_jwt","client_secret_post"]"#));
        assert!(!is_in_body(r#"["client_secret_post","client_secret_basic"]"#));
        assert!(!is_in_body("[]") && !Provider::example().is_secret_in_body);
    }

    #[test]
    fn a_wrong_description_says_what_is_wrong() {
        for (from, to, why) in [
            (EXAMPLE, "[]", "not a JSON object"),
            (r#""issuer":"https://id.test""#, r#""issuer":"https://evil.test""#, r#"calls itself "https://evil.test""#),
            (r#""issuer""#, r#""other""#, r#"no "issuer""#),
            (r#""jwks_uri""#, r#""other""#, r#"no "jwks_uri""#),
            ("https://id.test/auth", r"https://id.test/auth\n", r#"as "authorization_endpoint""#),
            ("https://id.test/token", "http://id.test/token", r#"as "token_endpoint""#),
            ("https://id.test/out", "ftp://id.test/out", r#"as "end_session_endpoint""#),
        ] {
            let wrong = read(from, to).unwrap_err();
            assert!(wrong.contains(why), "{wrong}");
        }
    }
}
