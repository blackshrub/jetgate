//! Checks JSON Web Tokens (RFC 7519) with the keys of a key set (RFC 7517).
//!
//! It does no input or output: key set, token and time are handed in.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod base64url;
pub mod issuer;
pub mod json;
mod keys;

use json::Value;
pub use keys::Keys;
use std::slice;

/// Longer tokens are refused unread.
const LONGEST: usize = 16 * 1024;

/// What a token has to say besides being signed.
#[derive(Clone, Debug, PartialEq)]
pub struct Wanted {
    /// Seconds by which the clock of whoever made the token may differ from ours.
    pub leeway: u64,
    /// One of these has to have made it (`iss`). An empty list: everybody with a key in the key set.
    pub issuers: Vec<String>,
    /// It has to be meant for one of these (`aud`). An empty list: it is not looked at.
    pub audiences: Vec<String>,
    /// Whether a token without an end (`exp`) is accepted. It is good for as long as its key is.
    pub may_lack_end: bool,
}

impl Default for Wanted {
    fn default() -> Self {
        Self { leeway: 60, issuers: Vec::new(), audiences: Vec::new(), may_lack_end: false }
    }
}

/// Why a token is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    Long,
    Form,
    Head,
    Critical,
    Unsigned,
    Key,
    Algorithm,
    Signature,
    Content,
    Date,
    Endless,
    Ended,
    Early,
    Issuer,
    Audience,
}

impl Wrong {
    /// A sentence for the log and for `error_description` (RFC 6750, 3), which takes no quotes.
    /// Nothing of the token is in it.
    pub const fn text(self) -> &'static str {
        match self {
            Self::Long => "The token is longer than 16 KB",
            Self::Form => "The token is not made of three parts in base64url",
            Self::Head => "The head of the token is not a JSON object that names an algorithm",
            Self::Critical => "The head of the token asks for an extension that is not supported",
            Self::Unsigned => "The token is not signed",
            Self::Key => "The token names a key that is not in the key set",
            Self::Algorithm => "No key may be used with the algorithm of the token",
            Self::Signature => "The signature of the token is wrong",
            Self::Content => "The content of the token is not a JSON object",
            Self::Date => "A date in the token is not a number",
            Self::Endless => "The token does not say when it ends",
            Self::Ended => "The token has ended",
            Self::Early => "The token is not valid yet",
            Self::Issuer => "The token comes from another issuer",
            Self::Audience => "The token is meant for somebody else",
        }
    }
}

/// What a token says that has passed every check.
#[derive(Clone, Debug, PartialEq)]
pub struct Claims {
    all: Value,
    head: Value,
}

impl Claims {
    /// The claim with this name. A dot leads into an object: `realm_access.roles`.
    /// Names that have dots themselves, like `https://example.com/roles`, come first.
    pub fn get(&self, name: &str) -> Option<&Value> {
        within(&self.all, name)
    }

    /// The same for the header of the token, such as `kid`. The signature covers it too.
    pub fn head(&self, name: &str) -> Option<&Value> {
        within(&self.head, name)
    }
}

fn within<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.find(name).or_else(|| name.match_indices('.').find_map(|(dot, _)| within(value.find(&name[..dot])?, &name[dot + 1..])))
}

/// Seconds since 1970, perhaps with a fraction (RFC 7519, 2).
fn date(claims: &Value, name: &str) -> Result<Option<f64>, Wrong> {
    match claims.find(name) {
        None => Ok(None),
        Some(Value::Number(date)) => date.parse().ok().filter(|date: &f64| date.is_finite()).map(Some).ok_or(Wrong::Date),
        Some(_) => Err(Wrong::Date),
    }
}

impl Keys {
    /// Checks a token in its compact form (RFC 7515, 3.1) and hands out what it says. `now` is in seconds since 1970.
    pub fn check(&self, token: &[u8], now: u64, wanted: &Wanted) -> Result<Claims, Wrong> {
        if token.len() > LONGEST {
            return Err(Wrong::Long);
        }
        let parts: Vec<_> = token.splitn(4, |byte| *byte == b'.').collect();
        let [head, content, signature] = parts[..] else { return Err(Wrong::Form) };
        let signed = &token[..head.len() + 1 + content.len()];
        let read = |part| base64url::read(part).ok_or(Wrong::Form);
        let (head, content, signature) = (read(head)?, read(content)?, read(signature)?);

        let head = Value::read(&head).ok_or(Wrong::Head)?;
        let algorithm = head.get("alg").text().ok_or(Wrong::Head)?;
        let key = match head.find("kid") {
            None => None,
            Some(key) => Some(key.text().ok_or(Wrong::Head)?),
        };
        // It lists what a reader has to understand, and we understand none of it.
        if head.find("crit").is_some() {
            return Err(Wrong::Critical);
        }
        if algorithm == "none" {
            return Err(Wrong::Unsigned);
        }
        if let Err(wrong) = self.verify(key, algorithm, signed, &signature) {
            // If a token says itself that it has ended, nobody needs to look for its key.
            let has_ended = |claims: Value| matches!(date(&claims, "exp"), Ok(Some(end)) if end + wanted.leeway as f64 <= now as f64);
            let is_over = matches!(wrong, Wrong::Key) && Value::read(&content).is_some_and(has_ended);
            return Err(if is_over { Wrong::Ended } else { wrong });
        }

        let claims = Value::read(&content).filter(|claims| matches!(claims, Value::Object(_))).ok_or(Wrong::Content)?;
        let (now, leeway) = (now as f64, wanted.leeway as f64);
        match date(&claims, "exp")? {
            None if !wanted.may_lack_end => return Err(Wrong::Endless),
            Some(end) if end + leeway <= now => return Err(Wrong::Ended),
            _ => {}
        }
        if date(&claims, "nbf")?.is_some_and(|start| start > now + leeway) {
            return Err(Wrong::Early);
        }
        let named = |list: &[String], names: &[Value]| {
            list.is_empty() || names.iter().filter_map(Value::text).any(|name| list.iter().any(|wanted| wanted == name))
        };
        if !named(&wanted.issuers, slice::from_ref(claims.get("iss"))) {
            return Err(Wrong::Issuer);
        }
        let audiences = match claims.get("aud") {
            Value::List(list) => list,
            one => slice::from_ref(one),
        };
        if !named(&wanted.audiences, audiences) {
            return Err(Wrong::Audience);
        }
        Ok(Claims { all: claims, head })
    }
}
