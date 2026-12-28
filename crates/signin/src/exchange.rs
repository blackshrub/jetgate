//! The code that the visitor brings back becomes an ID token (RFC 6749, 4.1.3).

use crate::{
    Provider,
    encode::{base64, fields, percent, printable},
};
use tokens::json::Value;

/// The request to the token endpoint: a POST with `content-type: application/x-www-form-urlencoded`.
pub struct Exchange {
    pub body: String,
    /// The value of the header `authorization`, if there is one.
    pub authorization: Option<String>,
}

impl Exchange {
    /// `back` is the same address as in [`Attempt::address`](crate::Attempt::address). A public client has no secret.
    pub fn new(provider: &Provider, client: &str, secret: Option<&str>, code: &str, back: &str, verifier: &str) -> Self {
        let mut parts = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", back), ("code_verifier", verifier)];
        let mut authorization = None;
        match secret {
            None => parts.push(("client_id", client)),
            Some(secret) if provider.is_secret_in_body => parts.extend([("client_id", client), ("client_secret", secret)]),
            // Both are encoded first, so that a colon in the name does not end it (RFC 6749, 2.3.1).
            Some(secret) => {
                authorization = Some(format!("Basic {}", base64(format!("{}:{}", percent(client), percent(secret)).as_bytes())))
            }
        }
        Self { body: fields(&parts), authorization }
    }

    /// The ID token in the answer, still unchecked, or a sentence for the log that says why there is none.
    pub fn read(answer: &[u8]) -> Result<String, String> {
        let answer = Value::read(answer)
            .filter(|answer| matches!(answer, Value::Object(_)))
            .ok_or("The provider did not answer with a JSON object")?;
        if let Some(error) = answer.get("error").text() {
            let why = answer.get("error_description").text().map(|why| format!(": {why}")).unwrap_or_default();
            return Err(printable(&format!("The provider refused the sign-in: {error}{why}")));
        }
        let token = answer.get("id_token").text().ok_or("The provider sent no \"id_token\": the scope has to contain \"openid\"")?;
        Ok(token.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_goes_where_the_provider_wants_it() {
        let mut provider = Provider::example();
        let ask = |provider: &Provider, client, secret| {
            let exchange = Exchange::new(provider, client, secret, "c&1", "https://shop.test/back", "v-1");
            (exchange.body, exchange.authorization)
        };
        let body = "grant_type=authorization_code&code=c%261&redirect_uri=https%3A%2F%2Fshop.test%2Fback&code_verifier=v-1";
        // The client of RFC 6749, 4.1.3.
        let example = "Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW".to_owned();
        assert_eq!(ask(&provider, "s6BhdRkqt3", Some("gX1fBat3bV")), (body.to_owned(), Some(example)));
        let odd = format!("Basic {}", base64(b"shop%3A1:a%20b%2B%C3%BC"));
        assert_eq!(ask(&provider, "shop:1", Some("a b+ü")), (body.to_owned(), Some(odd)));
        assert_eq!(ask(&provider, "shop", None), (format!("{body}&client_id=shop"), None));
        provider.is_secret_in_body = true;
        assert_eq!(ask(&provider, "shop", Some("a&b")), (format!("{body}&client_id=shop&client_secret=a%26b"), None));
    }

    #[test]
    fn an_answer_has_a_token_or_says_why_not() {
        assert_eq!(Exchange::read(br#"{"access_token":"x","id_token":"a.b.c"}"#), Ok("a.b.c".to_owned()));
        let wrong = |answer: &str| Exchange::read(answer.as_bytes()).unwrap_err();
        assert_eq!(
            wrong(r#"{"error":"invalid_grant","error_description":"Code\nnot \u202evalid"}"#),
            "The provider refused the sign-in: invalid_grant: Code?not ?valid"
        );
        assert_eq!(wrong(r#"{"error":"server_error"}"#), "The provider refused the sign-in: server_error");
        assert_eq!(wrong(&format!(r#"{{"error":"{}"}}"#, "ä".repeat(5000))).len(), 200);
        assert!(wrong("<html>").contains("JSON"));
        assert!(wrong("{}").contains("openid"));
    }
}
