//! Checks the JSON Web Token of a visitor, and says why they do not come in with it (RFC 6750).
use crate::{issuers::Source, known::Known, runtime::here};
use config::model::{Carrier, Token, TokenKeys};
use std::{borrow::Cow, slice};
use tokens::{Claims, Wrong, json::Value};

const TOO_LITTLE: &str = "The token does not say what is needed here";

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
    /// The token is good, and does not say what the block needs. The status for that.
    Short(u16),
}

impl<'s> Checked<'s> {
    pub fn new(known: &Known, rule: &'s Token) -> Self {
        let token = find(known, &rule.from);
        let token = token.as_deref().map_err(|no| *no);
        let claims = match &rule.keys {
            TokenKeys::File(keys) => token.and_then(|token| keys.check(token, here().second(), &rule.wanted).map_err(No::Bad)),
            TokenKeys::Issuer(place) => {
                let source = known.setup.live.issuers.get(place).ok_or(No::Keys("5"));
                source.and_then(|source| check(source, token, rule))
            }
        };
        match claims {
            Ok(claims) => {
                let is_enough = rule.needs.iter().all(|(name, wanted)| has(&claims, name, wanted));
                Self { rule, claims: Some(claims), no: (!is_enough).then_some(No::Short(403)) }
            }
            Err(no) => Self { rule, claims: None, no: Some(no) },
        }
    }

    /// What a good token says.
    pub fn claims(&self) -> Option<&Claims> {
        self.claims.as_ref()
    }

    /// The status for a visitor who does not come in, and the header that goes with it: how they come in, or when to try again.
    /// The last part says what is wrong with the token, if one was sent.
    pub fn refusal(&self, known: &Known) -> Option<(u16, &'static [u8], String, &'static str)> {
        let no = match self.no {
            Some(no) => no,
            // These may be made of its claims, so they are only read now.
            None => No::Short(self.rule.must.iter().find(|(text, _)| !known.holds(text))?.1),
        };
        let (status, error, why) = match &no {
            No::Keys(seconds) => return Some((503, b"retry-after", (*seconds).to_owned(), "")),
            No::Missing => (401, "", ""),
            No::Several => (400, "invalid_request", "There is more than one token in the request"),
            No::Bad(wrong) => (401, "invalid_token", wrong.text()),
            No::Short(401) => (401, "invalid_token", TOO_LITTLE),
            No::Short(status) => (*status, "insufficient_scope", ""),
        };
        let mut realm = Vec::new();
        if let Some(text) = &self.rule.title {
            known.fill(text, &mut realm);
        }
        let realm = String::from_utf8_lossy(&realm).replace(char::is_control, " ").replace('\\', r"\\").replace('"', "\\\"");
        let parts = [("realm", &*realm), ("error", error), ("error_description", why)];
        let parts = parts.iter().filter(|(_, text)| !text.is_empty()).map(|(name, text)| format!("{name}=\"{text}\""));
        let how = format!("Bearer {}", parts.collect::<Vec<_>>().join(", "));
        let wrong = if matches!(no, No::Short(_)) { TOO_LITTLE } else { why };
        Some((status, b"www-authenticate", how.trim_end().to_owned(), wrong))
    }

    /// Writes a claim as a text, and the parts of a list with commas.
    pub fn write(&self, name: &str, out: &mut Vec<u8>) {
        write(self.claims.as_ref().and_then(|claims| claims.get(name)), out);
    }

    /// The same for a parameter of the token's header.
    pub fn write_head(&self, name: &str, out: &mut Vec<u8>) {
        write(self.claims.as_ref().and_then(|claims| claims.head(name)), out);
    }
}

pub fn write(value: Option<&Value>, out: &mut Vec<u8>) {
    let all = match value {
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
fn find<'a>(known: &'a Known, from: &'a Carrier) -> Result<Cow<'a, [u8]>, No> {
    let text = match from {
        Carrier::Cookie(name) => {
            let all = known.header(b"cookie").flat_map(|line| line.split(|c| b";,".contains(c)));
            only(known.cookies(name)).and_then(|token| alone(token, name, all))
        }
        Carrier::Header(name) => only(known.header(name.as_bytes())),
        Carrier::Bearer => only(known.header(b"authorization")),
        Carrier::Query(name) => {
            let all = known.query().into_iter().flat_map(|query| query.split(|c| b"&;".contains(c)));
            only(known.fields(name)).and_then(|token| alone(token, name, all))
        }
        Carrier::Text(text) => {
            let mut token = Vec::new();
            known.fill(text, &mut token);
            return if token.is_empty() { Err(No::Missing) } else { Ok(token.into()) };
        }
    }?;
    let token = match (from, text.split_at_checked(7)) {
        (Carrier::Bearer, Some((scheme, token))) if scheme.eq_ignore_ascii_case(b"bearer ") => token,
        (Carrier::Bearer, _) => return Err(No::Missing),
        _ => text,
    };
    Some(token.trim_ascii()).filter(|token| !token.is_empty()).map(Cow::from).ok_or(No::Missing)
}

/// The one that is there. Of two different ones, the application could believe the one that nobody has checked.
fn only<'a>(mut all: impl Iterator<Item = &'a [u8]>) -> Result<&'a [u8], No> {
    let first = all.next().ok_or(No::Missing)?;
    if all.all(|other| other == first) { Ok(first) } else { Err(No::Several) }
}

/// The token, if no other one stands beside it under a name that some application takes for the same. Nobody has checked that one.
fn alone<'a, 'b>(token: &'a [u8], name: &str, mut pairs: impl Iterator<Item = &'b [u8]>) -> Result<&'a [u8], No> {
    let (name, plain) = (as_read(name.as_bytes()), decoded(token));
    // Other cookies may have such a name as well. Only a token has three parts.
    let is_other = |value: &[u8]| value != plain && value.iter().filter(|&&c| c == b'.').count() > 1;
    let has_twin = pairs.any(|pair| {
        let end = pair.iter().position(|&c| c == b'=');
        end.is_some_and(|end| as_read(&pair[..end]) == name && is_other(&decoded(pair[end + 1..].trim_ascii())))
    });
    if has_twin { Err(No::Several) } else { Ok(token) }
}

/// A name as the most generous application reads it. PHP writes `_` for a dot, a blank and a bracket, ends a name at a zero and takes
/// `name[0]` for a part of `name`. ASP.NET makes no difference between small and capital letters.
fn as_read(written: &[u8]) -> Vec<u8> {
    let name = decoded(written);
    let name = name.split(|&c| c == 0).next().unwrap_or_default().trim_ascii();
    let list = name.iter().position(|&c| c == b'[').filter(|&at| at > 0 && name[at..].contains(&b']'));
    let plain = |&c: &u8| if b". [".contains(&c) { b'_' } else { c.to_ascii_lowercase() };
    name[..list.unwrap_or(name.len())].iter().map(plain).collect()
}

fn decoded(written: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(written.len());
    firewall::transform::url_decode(written, &mut plain);
    plain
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
pub fn text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(text) | Value::Number(text) => Some(text),
        Value::Bool(true) => Some("true"),
        Value::Bool(false) => Some("false"),
        Value::Null | Value::List(_) | Value::Object(_) => None,
    }
}
