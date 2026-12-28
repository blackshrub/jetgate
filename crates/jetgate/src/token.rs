//! Checks the JSON Web Token of a visitor, and says why they do not come in with it (RFC 6750).
use crate::{issuers::Source, known::Known, runtime::here};
use config::model::{Carrier, Token, TokenKeys};
use std::slice;
use tokens::{Claims, Wrong, json::Value};

/// What the check has found.
pub struct Checked<'s> {
    pub rule: &'s Token,
    /// Those of a good token, also if they do not say what the block needs.
    claims: Option<Claims>,
    no: Option<No>,
}

/// Why a visitor does not come in.
#[derive(Clone, Copy)]
enum No {
    /// Its key is not here, so nobody knows whether the token is good. In so many seconds it may be.
    Keys(&'static str),
    Missing,
    Several,
    Bad(Wrong),
    /// The token is good, and does not say what the block needs.
    Short,
}

impl<'s> Checked<'s> {
    pub fn new(known: &Known, rule: &'s Token) -> Self {
        let claims = match &rule.keys {
            TokenKeys::File(keys) => {
                find(known, &rule.from).and_then(|token| keys.check(token, here().second(), &rule.wanted).map_err(No::Bad))
            }
            TokenKeys::Issuer(place) => {
                let source = known.setup.live.issuers.get(place).ok_or(No::Keys("5"));
                source.and_then(|source| check(source, find(known, &rule.from), rule))
            }
        };
        match claims {
            Ok(claims) => {
                let is_enough = rule.needs.iter().all(|(name, wanted)| has(&claims, name, wanted));
                Self { rule, claims: Some(claims), no: (!is_enough).then_some(No::Short) }
            }
            Err(no) => Self { rule, claims: None, no: Some(no) },
        }
    }

    /// The status for a visitor who does not come in, and the header that goes with it: how they come in, or when to try again.
    pub fn refusal(&self) -> Option<(u16, &'static [u8], String)> {
        let because = |error: &str, why: &str| format!("Bearer error=\"{error}\", error_description=\"{why}\"");
        let (status, how) = match self.no? {
            No::Keys(seconds) => return Some((503, b"retry-after", seconds.to_owned())),
            No::Missing => (401, "Bearer".to_owned()),
            No::Several => (400, because("invalid_request", "There is more than one token in the request")),
            No::Bad(wrong) => (401, because("invalid_token", wrong.text())),
            No::Short => (403, "Bearer error=\"insufficient_scope\"".to_owned()),
        };
        Some((status, b"www-authenticate", how))
    }

    /// Writes a claim as a text, and the parts of a list with commas.
    pub fn write(&self, name: &str, out: &mut Vec<u8>) {
        let all = match self.claims.as_ref().and_then(|claims| claims.get(name)) {
            Some(Value::List(all)) => &all[..],
            Some(value) => slice::from_ref(value),
            None => return,
        };
        for (number, part) in all.iter().filter_map(text).enumerate() {
            if number > 0 {
                out.push(b',');
            }
            // People choose some of these texts themselves, such as their name. None of them begins a line of its own.
            out.extend(part.bytes().map(|byte| if byte.is_ascii_control() { b' ' } else { byte }));
        }
    }
}

/// Checks a token with the keys of its issuer, who may have new ones.
fn check(source: &Source, token: Result<&[u8], No>, rule: &Token) -> Result<Claims, No> {
    let Some(keys) = source.keys() else {
        // Because somebody waits, the issuer is asked again sooner.
        if let Ok(token) = token {
            source.may_have(token, None);
        }
        return Err(No::Keys("5"));
    };
    let token = token?;
    keys.check(token, here().second(), &rule.wanted).map_err(|wrong| match wrong {
        Wrong::Key if source.may_have(token, Some(&keys)) => No::Keys("1"),
        wrong => No::Bad(wrong),
    })
}

/// The token, from where the block says that it stands.
fn find<'a>(known: &'a Known, from: &'a Carrier) -> Result<&'a [u8], No> {
    let text = match from {
        Carrier::Cookie(name) => only(known.cookies(name)),
        Carrier::Header(name) => only(known.header(name.as_bytes())),
        Carrier::Bearer => only(known.header(b"authorization")),
    }?;
    let token = match (from, text.split_at_checked(7)) {
        (Carrier::Bearer, Some((scheme, token))) if scheme.eq_ignore_ascii_case(b"bearer ") => token,
        (Carrier::Bearer, _) => return Err(No::Missing),
        _ => text,
    };
    Some(token.trim_ascii()).filter(|token| !token.is_empty()).ok_or(No::Missing)
}

/// The one that is there. Of two different ones, the application could believe the one that nobody has checked.
fn only<'a>(mut all: impl Iterator<Item = &'a [u8]>) -> Result<&'a [u8], No> {
    let first = all.next().ok_or(No::Missing)?;
    if all.all(|other| other == first) { Ok(first) } else { Err(No::Several) }
}

/// Whether a claim has one of these values.
fn has(claims: &Claims, name: &str, wanted: &[String]) -> bool {
    let is_wanted = |text: &str| wanted.iter().any(|one| one == text);
    match claims.get(name) {
        Some(Value::List(all)) => all.iter().filter_map(text).any(is_wanted),
        // The scopes of OAuth stand in one text (RFC 8693, 4.2).
        Some(Value::Text(scopes)) if name == "scope" => scopes.split(' ').any(is_wanted),
        value => value.and_then(text).is_some_and(is_wanted),
    }
}

/// What a value says. A list or an object has no text of its own.
fn text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(text) | Value::Number(text) => Some(text),
        Value::Bool(true) => Some("true"),
        Value::Bool(false) => Some("false"),
        Value::Null | Value::List(_) | Value::Object(_) => None,
    }
}
