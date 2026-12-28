//! Cookies that only this server can read and make.

use crate::encode::{base64url, read_base64url};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
};

const NONCE: usize = 12;
const TAG: usize = 16;

/// What a sealed text is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Attempt,
    Session,
}

/// Seals with AES-256-GCM. Each purpose has a key of its own, so a text for one never opens as the other.
pub struct Seal {
    attempt: LessSafeKey,
    session: LessSafeKey,
}

impl Seal {
    /// `secret` is random. Servers that share their visitors need the same one.
    pub fn new(secret: &[u8; 32]) -> Self {
        let root = Salt::new(HKDF_SHA256, b"jetgate sign-in").extract(secret);
        let key = |purpose: &str| {
            let purpose = [purpose.as_bytes()];
            let key = root.expand(&purpose, &AES_256_GCM).expect("HKDF-SHA256 gives far more than 32 bytes");
            LessSafeKey::new(UnboundKey::from(key))
        };
        Self { attempt: key("attempt"), session: key("session") }
    }

    /// `nonce` is random and new for every text. The result fits into a cookie as it is.
    pub fn seal(&self, purpose: Purpose, host: &str, text: &[u8], nonce: [u8; NONCE]) -> String {
        let mut sealed = [&nonce[..], text].concat();
        let tag = self
            .key(purpose)
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(host.as_bytes()), &mut sealed[NONCE..])
            .expect("AES-256-GCM takes every text below 64 GB");
        sealed.extend_from_slice(tag.as_ref());
        base64url(&sealed)
    }

    /// The text, if it was sealed with the same secret for this purpose and this host, and nobody has changed it.
    pub fn open(&self, purpose: Purpose, host: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let mut text = read_base64url(sealed)?;
        let (nonce, inner) = text.split_first_chunk_mut::<NONCE>()?;
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let length = self.key(purpose).open_in_place(nonce, Aad::from(host.as_bytes()), inner).ok()?.len();
        text.truncate(NONCE + length);
        text.drain(..NONCE);
        Some(text)
    }

    /// The length of a text of so many bytes once it is sealed.
    pub const fn length(text: usize) -> usize {
        ((NONCE + text + TAG) * 4).div_ceil(3)
    }

    fn key(&self, purpose: Purpose) -> &LessSafeKey {
        match purpose {
            Purpose::Attempt => &self.attempt,
            Purpose::Session => &self.session,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_text_opens_for_the_same_purpose_and_host() {
        let seal = Seal::new(&[7; 32]);
        let sealed = seal.seal(Purpose::Session, "a.test", b"who it is", [1; NONCE]);
        let open = |sealed: &[u8]| seal.open(Purpose::Session, "a.test", sealed);
        assert_eq!(open(sealed.as_bytes()).as_deref(), Some(&b"who it is"[..]));
        assert_eq!(sealed.len(), Seal::length(9));

        assert_eq!(seal.open(Purpose::Attempt, "a.test", sealed.as_bytes()), None);
        assert_eq!(seal.open(Purpose::Session, "b.test", sealed.as_bytes()), None);
        assert_eq!(Seal::new(&[8; 32]).open(Purpose::Session, "a.test", sealed.as_bytes()), None);
        // Every letter of the nonce, of the text and of the tag counts, and none may be missing.
        for at in 0..sealed.len() {
            let mut changed = sealed.clone().into_bytes();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            assert_eq!(open(&changed), None, "letter {at}");
            assert_eq!(open(&sealed.as_bytes()[..at]), None, "{at} letters");
        }
    }
}
