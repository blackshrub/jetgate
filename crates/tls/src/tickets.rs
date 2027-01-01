//! The keys that seal tickets. With a ticket, a visitor comes back without the long handshake.
//!
//! All workers and all sites have the same ones, so a visitor can resume anywhere. Every six hours a new key is made from the one
//! before, and there is no way back: with all that a server holds now, nobody opens what it has sealed yesterday. A server that takes
//! over from another one gets its seed, and both make the same keys from then on.
use crate::certificate::{expiry, time_of};
use crate::sites::{Clients, Rules};
use aws_lc_rs::{
    aead::{AES_256_GCM_SIV, Aad, NONCE_LEN, Nonce, RandomizedNonceKey},
    digest, hmac, rand,
};
use rustls::server::ProducesTickets;
use std::{
    sync::{PoisonError, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How many seconds a key seals. For as long again, it opens what it has sealed.
const TIME: u64 = 6 * 60 * 60;
/// What stands before the sealed text: which key it was, and the number used once.
const HEAD: usize = 1 + NONCE_LEN;

/// All that another server needs to have the same keys. It opens every ticket that is good now, so it is as secret as they are.
#[derive(Clone, Copy)]
pub struct Seed {
    /// The time that it belongs to, counted in steps of six hours.
    pub time: u64,
    pub secret: [u8; 32],
}

struct Keys {
    /// That of the time before. The key of now comes from it too.
    seed: Seed,
    before: RandomizedNonceKey,
    now: RandomizedNonceKey,
}

static KEYS: RwLock<Option<Keys>> = RwLock::new(None);

fn time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / TIME
}

fn made(from: &[u8; 32], what: &[u8]) -> [u8; 32] {
    let made = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, from), what);
    made.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

impl Seed {
    fn next(&self) -> Self {
        Self { time: self.time + 1, secret: made(&self.secret, b"next") }
    }

    fn key(&self) -> RandomizedNonceKey {
        RandomizedNonceKey::new(&AES_256_GCM_SIV, &made(&self.secret, b"key")).expect("the key is as long as the cipher wants it")
    }
}

impl Keys {
    fn new(seed: Seed) -> Self {
        Self { before: seed.key(), now: seed.next().key(), seed }
    }

    /// Whether these are the ones for this time. A clock that goes back changes nothing.
    fn are_for(&self, time: u64) -> bool {
        time <= self.seed.time + 1
    }

    fn go_on(&mut self, time: u64) {
        if !self.are_for(time) {
            let mut seed = self.seed;
            while seed.time + 1 < time {
                seed = seed.next();
            }
            *self = Self::new(seed);
        }
    }

    fn seal(&self, whose: &[u8], text: &[u8]) -> Option<Vec<u8>> {
        let mut sealed = text.to_vec();
        let nonce = self.now.seal_in_place_append_tag(Aad::from(whose), &mut sealed).ok()?;
        let mut ticket = Vec::with_capacity(HEAD + sealed.len());
        ticket.push((self.seed.time + 1) as u8);
        ticket.extend_from_slice(nonce.as_ref());
        ticket.append(&mut sealed);
        Some(ticket)
    }

    fn open(&self, whose: &[u8], ticket: &[u8]) -> Option<Vec<u8>> {
        let (head, sealed) = ticket.split_first_chunk::<HEAD>()?;
        let key = match head[0].wrapping_sub(self.seed.time as u8) {
            0 => &self.before,
            1 => &self.now,
            _ => return None,
        };
        let mut text = sealed.to_vec();
        let nonce = Nonce::try_assume_unique_for_key(&head[1..]).ok()?;
        let length = key.open_in_place(nonce, Aad::from(whose), &mut text).ok()?.len();
        text.truncate(length);
        Some(text)
    }
}

/// Does something with the keys that are right now.
fn with_keys<T>(what: impl FnOnce(&Keys) -> T) -> Option<T> {
    let time = time();
    {
        let keys = KEYS.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(keys) = keys.as_ref().filter(|keys| keys.are_for(time)) {
            return Some(what(keys));
        }
    }
    let mut keys = KEYS.write().unwrap_or_else(PoisonError::into_inner);
    if let Some(keys) = &mut *keys {
        keys.go_on(time);
    } else {
        let mut secret = [0; 32];
        rand::fill(&mut secret).ok()?;
        *keys = Some(Keys::new(Seed { time: time.saturating_sub(1), secret }));
    }
    keys.as_ref().map(what)
}

/// What a server that takes over needs. None if the system has no random numbers.
pub fn ticket_seed() -> Option<Seed> {
    with_keys(|keys| keys.seed)
}

/// Has the same keys from now on as the server that this comes from.
pub fn use_ticket_seed(seed: Seed) {
    *KEYS.write().unwrap_or_else(PoisonError::into_inner) = Some(Keys::new(seed));
}

/// The tickets of sites that ask visitors for the same certificates.
#[derive(Debug)]
struct Tickets {
    /// A ticket from before the question was asked must not answer it, so each list of authorities has its own.
    /// For the same reason each list of revoked certificates has them.
    whose: [u8; 32],
    /// When the first of these lists ends. From then on everybody is checked anew.
    until: Option<SystemTime>,
    /// Whether they ask for certificates at all.
    asks: bool,
}

/// What follows a length in so many bytes, and the rest.
fn sized<const DIGITS: usize>(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<DIGITS>()?;
    rest.split_at_checked(length.iter().fold(0, |length, &digit| length << 8 | usize::from(digit)))
}

/// The last second in which all certificates are valid that the visitor has shown, from what rustls writes into a ticket
/// (`ServerSessionValue`). Nothing if it cannot be read. Such a visitor is checked anew, which is slower but never wrong.
fn valid_until(text: &[u8]) -> Option<u64> {
    let rest = match text.split_first()? {
        (1, named) => sized::<1>(named)?.1,
        (_, rest) => rest,
    };
    // Version and cipher, then the secret, and whether that belongs to the whole handshake.
    let (_, rest) = sized::<1>(rest.get(4..)?)?;
    let [_, has_shown, rest @ ..] = rest else { return None };
    let mut shown = if *has_shown == 0 { &[][..] } else { sized::<3>(rest)?.0 };
    let mut until = u64::MAX;
    while !shown.is_empty() {
        let (certificate, others) = sized::<3>(shown)?;
        (until, shown) = (until.min(expiry(certificate)?), others);
    }
    Some(until)
}

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        2 * TIME as u32
    }

    fn encrypt(&self, text: &[u8]) -> Option<Vec<u8>> {
        with_keys(|keys| keys.seal(&self.whose, text)).flatten()
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        if self.until.is_some_and(|until| SystemTime::now() >= until) {
            return None;
        }
        let text = with_keys(|keys| keys.open(&self.whose, ticket)).flatten()?;
        // rustls looks at a certificate only when it is shown, and each ticket leads to a new one.
        let now = || SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|now| now.as_secs());
        (!self.asks || valid_until(&text)? >= now()?).then_some(text)
    }
}

/// The tickets for HTTP/3. What they hold is written in another way than in those of rustls, so neither can read the other.
pub(crate) struct ForQuic;

const QUIC: &[u8] = b"QUIC";

impl handshake::Tickets for ForQuic {
    fn seal(&self, text: &[u8]) -> Option<Vec<u8>> {
        with_keys(|keys| keys.seal(QUIC, text)).flatten()
    }

    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        with_keys(|keys| keys.open(QUIC, ticket)).flatten()
    }

    fn lifetime(&self) -> u32 {
        2 * TIME as u32
    }
}

/// None if the system has no random numbers.
pub(crate) fn ticketer(rules: &Rules) -> Option<impl ProducesTickets + use<>> {
    ticket_seed()?;
    let (kind, roots) = match &rules.clients {
        Clients::NotAsked => (0, &[][..]),
        Clients::Optional(roots) => (1, &roots[..]),
        Clients::Required(roots) => (2, &roots[..]),
    };
    let mut all = digest::Context::new(&digest::SHA256);
    all.update(&[kind]);
    let lists = rules.revoked.iter();
    for part in roots.iter().map(|root| &root[..]).chain(lists.map(|list| &list[..])) {
        all.update(&(part.len() as u64).to_le_bytes());
        all.update(part);
    }
    let until = time_of(&rules.revoked).map(|(_, end)| UNIX_EPOCH + Duration::from_secs(end));
    Some(Tickets { whose: all.finish().as_ref().try_into().ok()?, until, asks: kind != 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: Seed = Seed { time: 300, secret: [7; 32] };

    #[test]
    fn a_ticket_ends_with_the_list_of_revoked_certificates() {
        let tickets = |until| Tickets { whose: [1; 32], until: Some(until), asks: false };
        let ticket = tickets(UNIX_EPOCH).encrypt(b"who").unwrap();
        assert_eq!(tickets(SystemTime::now() + Duration::from_secs(99)).decrypt(&ticket).as_deref(), Some(&b"who"[..]));
        assert_eq!(tickets(SystemTime::now()).decrypt(&ticket), None);
    }

    #[test]
    fn a_ticket_is_good_for_two_times() {
        let mut keys = Keys::new(FIRST);
        let ticket = keys.seal(b"", b"who it was").unwrap();
        assert_eq!(keys.open(b"", &ticket).unwrap(), b"who it was");
        // The clock was set back, and then the next time begins.
        keys.go_on(12);
        assert_eq!(keys.seed.time, FIRST.time);
        keys.go_on(FIRST.time + 2);
        assert_eq!(keys.open(b"", &ticket).unwrap(), b"who it was");
        assert_ne!(keys.seal(b"", b"who it was").unwrap()[0], ticket[0]);
        keys.go_on(FIRST.time + 3);
        assert_eq!(keys.open(b"", &ticket), None);
    }

    #[test]
    fn whoever_takes_over_has_the_same_keys() {
        let (mut old, mut quiet) = (Keys::new(FIRST), Keys::new(FIRST));
        (302..400).for_each(|time| old.go_on(time));
        let new = Keys::new(old.seed);
        let ticket = old.seal(b"", b"text").unwrap();
        assert_eq!(new.open(b"", &ticket).unwrap(), b"text");
        assert_eq!(old.open(b"", &new.seal(b"", b"other").unwrap()).unwrap(), b"other");
        // One that had nothing to do for a long time comes to the same.
        quiet.go_on(399);
        assert_eq!(quiet.open(b"", &ticket).unwrap(), b"text");
    }

    #[test]
    fn nobody_opens_what_is_not_theirs() {
        let keys = Keys::new(FIRST);
        let ticket = keys.seal(b"those who show a certificate", b"text").unwrap();
        assert_eq!(keys.open(b"", &ticket), None);
        for at in 0..ticket.len() {
            let mut other = ticket.clone();
            other[at] ^= 4;
            assert_eq!(keys.open(b"those who show a certificate", &other), None);
        }
        assert_eq!((keys.open(b"", b""), keys.open(b"", &ticket[..20])), (None, None));
    }
}
