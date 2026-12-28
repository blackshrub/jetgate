//! A sign-in that is under way.

use crate::{
    Provider,
    encode::{base64url, fields},
};
use aws_lc_rs::digest::{SHA256, digest};

/// The longest page that is remembered, in bytes.
const LONGEST: usize = 2000;

/// What has to be known when the visitor comes back from the provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// The answer of the provider has to bring it back.
    pub state: String,
    /// The ID token has to contain it.
    pub nonce: String,
    /// Shows the provider that the code comes from the one who asked for it (RFC 7636).
    pub verifier: String,
    /// The page that the visitor wanted, always one of this site.
    pub wanted: String,
    /// The end, in seconds since 1970.
    pub until: u64,
}

impl Attempt {
    /// `random` is new for every attempt. A page that is not one of this site becomes `/`.
    pub fn new(random: &[u8; 96], wanted: &str, until: u64) -> Self {
        let part = |at: usize| base64url(&random[32 * at..32 * (at + 1)]);
        Self { state: part(0), nonce: part(1), verifier: part(2), wanted: page(wanted).to_owned(), until }
    }

    /// Where the visitor signs in (OpenID Connect Core 1.0, 3.1.2.1). `back` is the address here to which the provider leads back.
    pub fn address(&self, provider: &Provider, client: &str, back: &str, scope: &str) -> String {
        let challenge = base64url(digest(&SHA256, self.verifier.as_bytes()).as_ref());
        let endpoint = &provider.authorization_endpoint;
        let joint = match endpoint.split_once('?') {
            None => "?",
            Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
            Some(_) => "&",
        };
        let query = fields(&[
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", back),
            ("scope", scope),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        format!("{endpoint}{joint}{query}")
    }

    /// The text for the cookie, to be sealed.
    pub fn to_text(&self) -> String {
        format!("{} {} {} {} {}", self.until, self.state, self.nonce, self.verifier, self.wanted)
    }

    /// Reads the text back, if the attempt has not ended by `now`.
    pub fn from_text(text: &[u8], now: u64) -> Option<Self> {
        let parts: Vec<_> = std::str::from_utf8(text).ok()?.split(' ').collect();
        let [until, state, nonce, verifier, wanted] = parts[..] else { return None };
        let until = until.parse().ok().filter(|until| *until > now)?;
        Some(Self { state: state.into(), nonce: nonce.into(), verifier: verifier.into(), wanted: page(wanted).into(), until })
    }
}

/// The page, if it is one of this site, and otherwise the first one. Behind `//` stands another site. Browsers read `/\` in the same way,
/// and they leave out line breaks and tabs before they look.
fn page(wanted: &str) -> &str {
    let is_here = wanted.starts_with('/') && !wanted.starts_with("//") && !wanted.starts_with("/\\");
    if is_here && wanted.len() <= LONGEST && wanted.bytes().all(|byte| byte.is_ascii_graphic()) { wanted } else { "/" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_of_rfc_7636() {
        let mut random = [0; 96];
        random[64..].copy_from_slice(&[
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88,
            83, 132, 141, 121,
        ]);
        let attempt = Attempt::new(&random, "/", 100);
        assert_eq!(attempt.verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

        let mut provider = Provider::example();
        let query = format!(
            "response_type=code&client_id=shop%261&redirect_uri=https%3A%2F%2Fshop.test%2Fback%3Fa%3D1&scope=openid%20email&state={0}&nonce={0}\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            "A".repeat(43)
        );
        for (endpoint, joint) in [("https://id.test/auth", "?"), ("https://id.test/auth?p=1", "&"), ("https://id.test/auth?", "")] {
            provider.authorization_endpoint = endpoint.to_owned();
            let address = attempt.address(&provider, "shop&1", "https://shop.test/back?a=1", "openid email");
            assert_eq!(address, format!("{endpoint}{joint}{query}"));
        }
    }

    #[test]
    fn only_a_page_of_this_site_is_remembered() {
        let long = format!("/{}", "a".repeat(LONGEST));
        for page in ["/", "/shop/cart?a=b%20c&to=//evil.test", &long[..LONGEST]] {
            assert_eq!(Attempt::new(&[0; 96], page, 1).wanted, page);
        }
        let others =
            ["", "shop", "//evil.test", "/\\evil.test", "https://evil.test", "/\n/evil.test", "/\t/evil.test", "/a\r\nb: c", "/a b", &long];
        for other in others {
            assert_eq!(Attempt::new(&[0; 96], other, 1).wanted, "/", "{other:?}");
        }
    }

    #[test]
    fn an_attempt_comes_back_from_its_text_until_it_ends() {
        let attempt = Attempt::new(&std::array::from_fn(|at| at as u8), "/shop?a=b", 100);
        assert!(attempt.state != attempt.nonce && attempt.nonce != attempt.verifier);
        let text = attempt.to_text();
        assert_eq!(Attempt::from_text(text.as_bytes(), 100), None);
        assert_eq!(Attempt::from_text(text.as_bytes(), 99), Some(attempt));
        assert_eq!(Attempt::from_text(b"100 s n v", 1), None);
        assert_eq!(Attempt::from_text(b"100 s n v //evil.test", 1).unwrap().wanted, "/");
    }
}
