//! The keys that an issuer publishes: which address is asked next and when, and what an answer means.
//!
//! Nothing here opens a connection or looks at a clock. Whoever does hands in the answer, and the time in seconds of any clock that never
//! goes back, so that every case can be tried out.

use crate::{Keys, json::Value};
use std::{net::Ipv6Addr, sync::Arc};

/// Nobody has to read more of an answer than this. A key set has a few kB.
pub const LONGEST: usize = 256 << 10;

/// For how many seconds keys are good if their issuer does not say it, and the least and the most of what it may say.
const USUAL: u64 = 60 * 60;
const LEAST: u64 = 5 * 60;
const MOST: u64 = 24 * 60 * 60;

/// Seconds until the next try after a failure. They double with each one, up to the most.
const FIRST_WAIT: u64 = 5;
const MOST_WAIT: u64 = 300;

/// Anybody can make up the name of a key, so the issuer is asked because of one only once in so many seconds.
const PAUSE: u64 = 30;

/// Who publishes keys, and where.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Place {
    /// The address of the issuer, as it stands in the configuration.
    pub address: String,
    /// What it may call itself. Its tokens have the same name in `iss`.
    pub names: Vec<String>,
    /// The address of the key set. Without one, the issuer is asked for it.
    pub keys: Option<String>,
}

/// What came back from an address.
pub struct Answer<'a> {
    pub status: u16,
    /// From `Cache-Control`, in seconds.
    pub max_age: Option<u64>,
    pub body: &'a [u8],
}

/// What is known about the keys of an issuer.
pub struct Issuer {
    place: Place,
    /// Where the key set is, as the issuer has just said it. The next round asks again, because keys can move.
    found: Option<String>,
    keys: Option<Arc<Keys>>,
    /// When somebody has to be asked next.
    next: u64,
    /// Until then, nobody is asked because of the name of a key.
    quiet: u64,
    /// Those since the last keys.
    failures: u32,
}

impl Issuer {
    pub const fn new(place: Place) -> Self {
        Self { place, found: None, keys: None, next: 0, quiet: 0, failures: 0 }
    }

    /// The newest keys that could be used. As long as there are none, no token can be good.
    pub const fn keys(&self) -> Option<&Arc<Keys>> {
        self.keys.as_ref()
    }

    /// Takes the keys from a set that was good before the server was started again. The issuer is asked all the same.
    pub fn restore(&mut self, set: &[u8]) -> Result<(), String> {
        self.keys = Some(Arc::new(Keys::published(set)?));
        Ok(())
    }

    /// When somebody has to be asked next, and which address.
    pub fn question(&self) -> (u64, String) {
        let address = self.place.keys.as_ref().or(self.found.as_ref()).cloned().unwrap_or_else(|| {
            let address = &self.place.address;
            format!("{}/.well-known/openid-configuration", address.strip_suffix('/').unwrap_or(address))
        });
        (self.next, address)
    }

    /// Takes in the answer to the question. If it is of no use, the message says why, and the keys that are there stay.
    pub fn answer(&mut self, now: u64, answer: &Answer) -> Result<(), String> {
        let is_set = self.place.keys.is_some() || self.found.is_some();
        let body = match answer.status {
            200 if answer.body.len() <= LONGEST => Ok(answer.body),
            200 => Err(format!("the answer has more than {} kB", LONGEST >> 10)),
            status if is_set => Err(format!("the answer is {status}")),
            status => Err(format!(
                "the answer is {status}. If this issuer does not say where its keys are, name their address in the block of \"token\", \
                 like: keys https://accounts.example.com/keys.json"
            )),
        };
        let done = body.and_then(|body| {
            if is_set {
                self.keys = Some(Arc::new(Keys::published(body)?));
                self.next = now + answer.max_age.unwrap_or(USUAL).clamp(LEAST, MOST);
                (self.failures, self.found) = (0, None);
            } else {
                self.found = Some(self.place.key_set(body)?);
                self.next = now;
            }
            Ok(())
        });
        done.map_err(|why: String| self.failed(now, &why))
    }

    /// Nothing came back, or nothing that is of use. The keys that are there stay. Returns the message for the log.
    pub fn failed(&mut self, now: u64, why: &str) -> String {
        let (_, address) = self.question();
        let wait = (FIRST_WAIT << self.failures.min(6)).min(MOST_WAIT);
        self.failures += 1;
        (self.next, self.found) = (now + wait, None);
        // Parts of it can come from the answer, which may be long.
        format!("no keys from {address}: {}", why.chars().take(500).collect::<String>())
    }

    /// A token names a key that is not there, and the issuer may have a new one. Returns whether it is asked sooner because of that.
    pub fn unknown(&mut self, now: u64) -> bool {
        let soon = now.max(self.quiet);
        let is_sooner = soon < self.next;
        if is_sooner {
            (self.next, self.quiet) = (soon, soon + PAUSE);
        }
        is_sooner
    }
}

impl Place {
    /// Reads what the issuer says about itself, and finds the address of its key set (OpenID Connect Discovery 1.0, 3 and 4.3).
    fn key_set(&self, about: &[u8]) -> Result<String, String> {
        let about = Value::read(about).ok_or("the answer is not JSON, or a name stands twice in one place")?;
        let text = |name| about.get(name).text().ok_or_else(|| format!("\"{name}\" is missing in the answer"));
        let (name, keys) = (text("issuer")?, text("jwks_uri")?);
        if !self.names.iter().any(|known| known == name) {
            let names = self.names.join(" or ");
            return Err(format!("the issuer calls itself {name:?}, and the configuration says {names}: both have to be the same"));
        }
        // An issuer out there does not decide what this machine asks itself.
        if !is_safe(keys) || self.address.starts_with("https:") && !keys.starts_with("https:") {
            return Err(format!("the issuer says that its keys are at {keys:?}, and they have to come over https"));
        }
        Ok(keys.to_owned())
    }
}

/// Whether keys may come from this address: over https, or without it from this machine itself. Everywhere else, somebody on the way
/// could put in a key of their own.
pub fn is_safe(address: &str) -> bool {
    let (is_plain, rest) = match address.split_once("://") {
        Some(("https", rest)) => (false, rest),
        Some(("http", rest)) => (true, rest),
        _ => return false,
    };
    let place = rest.split(['/', '?']).next().unwrap_or_default();
    let (host, port) = match place.rsplit_once(':') {
        // The colons of an IPv6 address stand in brackets.
        Some((host, port)) if !port.ends_with(']') => (host, port),
        _ => (place, "443"),
    };
    let is_name = !host.is_empty() && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte));
    let inner = host.strip_prefix('[').and_then(|host| host.strip_suffix(']'));
    (is_name || inner.is_some_and(|inner| inner.parse::<Ipv6Addr>().is_ok()))
        && port.parse::<u16>().is_ok_and(|port| port > 0)
        && (!is_plain || ["127.0.0.1", "[::1]", "localhost"].contains(&host))
        // With a space or the end of a line in it, it would ask for something else.
        && address.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'#')
}
