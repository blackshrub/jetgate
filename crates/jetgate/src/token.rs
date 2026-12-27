//! Checks the JSON Web Token of a visitor, and says why they do not come in with it (RFC 6750).
use crate::{known::Known, runtime::here};
use config::model::{Carrier, Token};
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
    Missing,
    Several,
    Bad(Wrong),
    /// The token is good, and does not say what the block needs.
    Short,
}

impl<'s> Checked<'s> {
    pub fn new(known: &Known, rule: &'s Token) -> Self {
        let claims = find(known, &rule.from).and_then(|token| rule.keys.check(token, here().second(), &rule.wanted).map_err(No::Bad));
        match claims {
            Ok(claims) => {
                let is_enough = rule.needs.iter().all(|(name, wanted)| has(&claims, name, wanted));
                Self { rule, claims: Some(claims), no: (!is_enough).then_some(No::Short) }
            }
            Err(no) => Self { rule, claims: None, no: Some(no) },
        }
    }

    /// The status for a visitor who does not come in, and what `WWW-Authenticate` says to them.
    pub fn refusal(&self) -> Option<(u16, String)> {
        let because = |error: &str, why: &str| format!("Bearer error=\"{error}\", error_description=\"{why}\"");
        Some(match self.no? {
            No::Missing => (401, "Bearer".to_owned()),
            No::Several => (400, because("invalid_request", "There is more than one token in the request")),
            No::Bad(wrong) => (401, because("invalid_token", wrong.text())),
            No::Short => (403, "Bearer error=\"insufficient_scope\"".to_owned()),
        })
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

/// The token, from where the block says that it stands.
fn find<'a>(known: &'a Known, from: &'a Carrier) -> Result<&'a [u8], No> {
    let name: &'a str = match from {
        Carrier::Cookie(name) => return known.cookie(name).filter(|token| !token.is_empty()).ok_or(No::Missing),
        Carrier::Header(name) => name,
        Carrier::Bearer => "authorization",
    };
    let mut lines = known.header(name.as_bytes());
    let line = lines.next().ok_or(No::Missing)?;
    // The application could believe the other one.
    if lines.next().is_some() {
        return Err(No::Several);
    }
    let token = match (from, line.split_at_checked(7)) {
        (Carrier::Bearer, Some((scheme, token))) if scheme.eq_ignore_ascii_case(b"bearer ") => token,
        (Carrier::Bearer, _) => return Err(No::Missing),
        _ => line,
    };
    Some(token.trim_ascii()).filter(|token| !token.is_empty()).ok_or(No::Missing)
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
