//! The secrets of TLS 1.3, RFC 8446 section 7.1.
use aws_lc_rs::{constant_time, digest, hmac};
use zeroize::Zeroize;

/// The longest hash of all suites.
const LONGEST: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn digest(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha384 => hmac::HMAC_SHA384,
        }
    }
}

/// The ciphers of TLS 1.3, by their numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Suite {
    Aes128 = 0x1301,
    Aes256 = 0x1302,
    Chacha20 = 0x1303,
}

impl Suite {
    /// With hardware for AES, which most devices have, the first one is the fastest.
    pub const ALL: [Self; 3] = [Self::Aes128, Self::Aes256, Self::Chacha20];

    pub fn from_number(number: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| *suite as u16 == number)
    }

    pub fn hash(self) -> Hash {
        match self {
            Self::Aes128 | Self::Chacha20 => Hash::Sha256,
            Self::Aes256 => Hash::Sha384,
        }
    }

    pub fn key_size(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::Chacha20 => 32,
        }
    }
}

/// As long as its hash. It is wiped when it goes.
#[derive(Clone)]
pub struct Secret {
    hash: Hash,
    bytes: [u8; LONGEST],
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Secret {
    /// None when it does not have the length of the hash.
    pub fn new(hash: Hash, from: &[u8]) -> Option<Self> {
        let mut bytes = [0; LONGEST];
        (from.len() == hash.size()).then(|| bytes[..from.len()].copy_from_slice(from))?;
        Some(Self { hash, bytes })
    }

    /// HKDF-Extract, RFC 5869.
    pub fn extract(hash: Hash, salt: &[u8], from: &[u8]) -> Self {
        let mut bytes = [0; LONGEST];
        bytes[..hash.size()].copy_from_slice(hmac::sign(&hmac::Key::new(hash.hmac(), salt), from).as_ref());
        Self { hash, bytes }
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.hash.size()]
    }

    /// Prepares what all keys from this secret have in common.
    pub fn expander(&self) -> Expander {
        Expander { hash: self.hash, key: hmac::Key::new(self.hash.hmac(), self.bytes()) }
    }

    /// For a single value. Several come faster from one `expander`.
    pub fn expand(&self, label: &str, context: &[u8]) -> Self {
        self.expander().secret(label, context)
    }

    /// What stands in Finished, RFC 8446 section 4.4.4.
    pub fn finished(&self, transcript: &[u8]) -> hmac::Tag {
        let key = self.expand("finished", b"");
        hmac::sign(&hmac::Key::new(self.hash.hmac(), key.bytes()), transcript)
    }

    /// Takes the same time for every wrong value.
    pub fn is_finished(&self, transcript: &[u8], received: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(self.finished(transcript).as_ref(), received).is_ok()
    }
}

pub struct Expander {
    hash: Hash,
    key: hmac::Key,
}

impl Expander {
    /// HKDF-Expand-Label for at most one hash of bytes. Nothing in TLS or QUIC needs more.
    pub fn fill(&self, label: &str, context: &[u8], out: &mut [u8]) {
        assert!(out.len() <= self.hash.size() && label.len() <= 18 && context.len() <= LONGEST);
        let mut info = [0; 4 + 6 + 18 + LONGEST + 1];
        info[1] = out.len() as u8;
        info[2] = (6 + label.len()) as u8;
        info[3..9].copy_from_slice(b"tls13 ");
        let mut end = 9 + label.len();
        info[9..end].copy_from_slice(label.as_bytes());
        info[end] = context.len() as u8;
        info[end + 1..end + 1 + context.len()].copy_from_slice(context);
        end += 1 + context.len();
        // The number of the first block, and there is no other.
        info[end] = 1;
        out.copy_from_slice(&hmac::sign(&self.key, &info[..=end]).as_ref()[..out.len()]);
    }

    pub fn secret(&self, label: &str, context: &[u8]) -> Secret {
        let mut secret = Secret { hash: self.hash, bytes: [0; LONGEST] };
        self.fill(label, context, &mut secret.bytes[..self.hash.size()]);
        secret
    }
}

/// The hash of all messages so far.
#[derive(Clone)]
pub struct Transcript {
    context: digest::Context,
}

impl Transcript {
    pub fn new(hash: Hash) -> Self {
        Self { context: digest::Context::new(hash.digest()) }
    }

    /// After a HelloRetryRequest the first message only counts as its hash, RFC 8446 section 4.4.1.
    pub fn after_retry(hash: Hash, first: &[u8]) -> Self {
        let mut transcript = Self::new(hash);
        transcript.add(&[254, 0, 0, hash.size() as u8]);
        transcript.add(digest::digest(hash.digest(), first).as_ref());
        transcript
    }

    pub fn add(&mut self, message: &[u8]) {
        self.context.update(message);
    }

    pub fn now(&self) -> digest::Digest {
        self.context.clone().finish()
    }

    /// With the start of a message that is not complete, as the binder of a ticket wants it.
    pub fn with(&self, start: &[u8]) -> digest::Digest {
        let mut context = self.context.clone();
        context.update(start);
        context.finish()
    }
}

/// Goes from one secret to the next one.
pub struct Schedule {
    present: Secret,
}

impl Schedule {
    /// `ticket` is the secret that a client brings back.
    pub fn new(hash: Hash, ticket: Option<&Secret>) -> Self {
        let zero = [0; LONGEST];
        Self { present: Secret::extract(hash, &zero[..hash.size()], ticket.map_or(&zero[..hash.size()], Secret::bytes)) }
    }

    /// The key that proves that the client knows the secret of its ticket.
    pub fn binder(&self) -> Secret {
        self.of_nothing("res binder")
    }

    /// The next one, with what the key exchange has given. The last one gets nothing new.
    pub fn next(&mut self, shared: Option<&[u8]>) {
        let hash = self.present.hash;
        let salt = self.of_nothing("derived");
        self.present = Secret::extract(hash, salt.bytes(), shared.unwrap_or(&[0; LONGEST][..hash.size()]));
    }

    pub fn secret(&self, label: &str, transcript: &[u8]) -> Secret {
        self.present.expand(label, transcript)
    }

    fn of_nothing(&self, label: &str) -> Secret {
        self.present.expand(label, digest::digest(self.present.hash.digest(), b"").as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let digits: Vec<_> = hex.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    /// RFC 8448 section 3: a whole handshake with its secrets.
    #[test]
    fn the_secrets_are_those_of_the_example() {
        let trace = include_str!("../tests/rfc8448-3.txt");
        let line = |name: &str| trace.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")?.split(" #").next());
        let value = |name: &str| bytes(line(name).unwrap());
        let mut schedule = Schedule::new(Hash::Sha256, None);
        assert_eq!(schedule.present.bytes(), value("early"));
        schedule.next(Some(&value("shared")));
        assert_eq!(schedule.present.bytes(), value("handshake"));
        let mut transcript = Transcript::new(Hash::Sha256);
        transcript.add(&value("ClientHello"));
        transcript.add(&value("ServerHello"));
        let theirs = schedule.secret("c hs traffic", transcript.now().as_ref());
        let ours = schedule.secret("s hs traffic", transcript.now().as_ref());
        assert_eq!((theirs.bytes(), ours.bytes()), (&value("c hs traffic")[..], &value("s hs traffic")[..]));
        let (mut key, mut iv) = ([0; 16], [0; 12]);
        ours.expander().fill("key", b"", &mut key);
        ours.expander().fill("iv", b"", &mut iv);
        assert_eq!((&key[..], &iv[..]), (&value("key")[..], &value("iv")[..]));
        for name in ["EncryptedExtensions", "Certificate", "CertificateVerify"] {
            transcript.add(&value(name));
        }
        let finished = value("server Finished");
        assert!(ours.is_finished(transcript.now().as_ref(), &finished[4..]));
        assert!(!theirs.is_finished(transcript.now().as_ref(), &finished[4..]));
        transcript.add(&finished);
        schedule.next(None);
        assert_eq!(schedule.present.bytes(), value("master"));
        assert_eq!(schedule.secret("c ap traffic", transcript.now().as_ref()).bytes(), value("c ap traffic"));
        assert_eq!(schedule.secret("s ap traffic", transcript.now().as_ref()).bytes(), value("s ap traffic"));
        let finished = value("client Finished");
        assert!(theirs.is_finished(transcript.now().as_ref(), &finished[4..]));
        transcript.add(&finished);
        let resumption = schedule.secret("res master", transcript.now().as_ref());
        assert_eq!(resumption.bytes(), value("res master"));
        assert_eq!(resumption.expand("resumption", &[0, 0]).bytes(), value("resumption"));
    }

    #[test]
    fn a_secret_has_the_length_of_its_hash() {
        assert!(Secret::new(Hash::Sha384, &[1; 32]).is_none());
        assert!(Secret::new(Hash::Sha256, &[1; 48]).is_none());
        assert_eq!(Secret::new(Hash::Sha384, &[1; 48]).unwrap().bytes(), [1; 48]);
        assert_eq!(Suite::from_number(0x1303), Some(Suite::Chacha20));
        assert_eq!(Suite::from_number(0x1304), None);
    }
}
