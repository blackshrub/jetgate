//! Private keys that are locked with a password: PKCS#8 with the second scheme of RFC 8018.
use crate::certificate::element;
use aws_lc_rs::{cipher, iv::FixedLength, pbkdf2};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::num::NonZeroU32;

/// They take some seconds. A file with more of them would only hold up the start.
const MOST_ROUNDS: u64 = 10_000_000;

// The kinds of parts in DER.
const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const NAME: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

// The names of the methods are numbers. These are their bytes in DER.
const PBES2: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 5, 13];
const PBKDF2: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 5, 12];
const AES_128_CBC: &[u8] = &[96, 134, 72, 1, 101, 3, 4, 1, 2];
const AES_256_CBC: &[u8] = &[96, 134, 72, 1, 101, 3, 4, 1, 42];
const SCRYPT: &[u8] = &[43, 6, 1, 4, 1, 218, 71, 4, 11];
const TRIPLE_DES: &[u8] = &[42, 134, 72, 134, 247, 13, 3, 7];

/// Methods that are not read, in the words of the message.
const OTHERS: [(&[u8], &str); 7] = [
    (SCRYPT, "with scrypt"),
    (TRIPLE_DES, "with Triple DES"),
    (&[96, 134, 72, 1, 101, 3, 4, 1, 22], "with AES-192"),
    (&[43, 14, 3, 2, 7], "with DES"),
    // The first scheme, with MD5 and with SHA-1, and that of PKCS#12.
    (&[42, 134, 72, 134, 247, 13, 1, 5, 3], "with DES"),
    (&[42, 134, 72, 134, 247, 13, 1, 5, 10], "with DES"),
    (&[42, 134, 72, 134, 247, 13, 1, 12, 1, 3], "with Triple DES"),
];

/// Why a key stays locked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// None of the passwords fits, or there is none.
    Password,
    /// It is locked in a way that is not read here. The words follow "is locked".
    Method(&'static str),
    Damaged,
}

/// Opens a key with the first password that fits. Each has a line of its own.
pub(crate) fn unlock(pem: &[u8], passwords: &[u8]) -> Result<PrivateKeyDer<'static>, Refusal> {
    let text = String::from_utf8_lossy(pem);
    if text.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(Refusal::Method("in the older form of OpenSSL"));
    }
    // The reader knows only the title of an open key. Everything else in the file has the same form.
    let text = text.replace("ENCRYPTED PRIVATE KEY", "PRIVATE KEY");
    let file = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).map_err(|_| Refusal::Damaged)?;
    from_der(file.secret_pkcs8_der(), passwords)
}

fn from_der(der: &[u8], passwords: &[u8]) -> Result<PrivateKeyDer<'static>, Refusal> {
    let lock = Lock::read(der)?;
    let lines = passwords.split(|&byte| byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    lines.filter(|line| !line.is_empty()).find_map(|password| lock.open(password)).ok_or(Refusal::Password)
}

/// How a key is locked.
struct Lock<'a> {
    hash: pbkdf2::Algorithm,
    salt: &'a [u8],
    rounds: NonZeroU32,
    cipher: &'static cipher::Algorithm,
    /// How many bytes the cipher takes as its key.
    length: usize,
    start: [u8; 16],
    data: &'a [u8],
}

impl<'a> Lock<'a> {
    fn read(mut der: &'a [u8]) -> Result<Self, Refusal> {
        let mut file = part(&mut der, SEQUENCE)?;
        let (scheme, mut methods) = method(&mut file)?;
        if scheme != PBES2 {
            return Err(refused(scheme));
        }
        let data = part(&mut file, OCTETS)?;
        let mut methods = part(&mut methods, SEQUENCE)?;
        let ((mixer, mut mix), (cipher, mut start)) = (method(&mut methods)?, method(&mut methods)?);
        if mixer != PBKDF2 {
            return Err(refused(mixer));
        }
        let (cipher, length) = match cipher {
            AES_128_CBC => (&cipher::AES_128, 16),
            AES_256_CBC => (&cipher::AES_256, 32),
            other => return Err(refused(other)),
        };
        let start = part(&mut start, OCTETS)?.try_into().map_err(|_| Refusal::Damaged)?;
        let mut mix = part(&mut mix, SEQUENCE)?;
        let (salt, rounds) = (part(&mut mix, OCTETS)?, number(part(&mut mix, INTEGER)?)?);
        if rounds > MOST_ROUNDS {
            return Err(Refusal::Method("with more than 10,000,000 rounds"));
        }
        let rounds = u32::try_from(rounds).ok().and_then(NonZeroU32::new).ok_or(Refusal::Damaged)?;
        // Some files repeat the length that the cipher has anyway.
        let is_other_length = mix.first() == Some(&INTEGER) && number(part(&mut mix, INTEGER)?)? != length as u64;
        if is_other_length || data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(Refusal::Damaged);
        }
        // The standard leaves out the name of SHA-1.
        let hash = if mix.is_empty() { &[42, 134, 72, 134, 247, 13, 2, 7] } else { method(&mut mix)?.0 };
        let hash = match hash {
            [42, 134, 72, 134, 247, 13, 2, 7] => pbkdf2::PBKDF2_HMAC_SHA1,
            [42, 134, 72, 134, 247, 13, 2, 9] => pbkdf2::PBKDF2_HMAC_SHA256,
            [42, 134, 72, 134, 247, 13, 2, 10] => pbkdf2::PBKDF2_HMAC_SHA384,
            [42, 134, 72, 134, 247, 13, 2, 11] => pbkdf2::PBKDF2_HMAC_SHA512,
            other => return Err(refused(other)),
        };
        Ok(Self { hash, salt, rounds, cipher, length, start, data })
    }

    /// The key, if this is its password.
    fn open(&self, password: &[u8]) -> Option<PrivateKeyDer<'static>> {
        let mut key = [0; 32];
        let key = &mut key[..self.length];
        pbkdf2::derive(self.hash, self.rounds, self.salt, password, key);
        let key = cipher::UnboundCipherKey::new(self.cipher, key).ok()?;
        let key = cipher::PaddedBlockDecryptingKey::cbc_pkcs7(key).ok()?;
        let mut data = self.data.to_vec();
        let found = key.decrypt(&mut data, cipher::DecryptionContext::Iv128(FixedLength::from(self.start))).ok()?;
        is_key(found).then(|| PrivatePkcs8KeyDer::from(found.to_vec()).into())
    }
}

/// With a wrong password, the end of the data looks right in one of 256 cases. The parts of a key do not.
fn is_key(mut der: &[u8]) -> bool {
    let mut read = || {
        let mut fields = part(&mut der, SEQUENCE)?;
        // The version, the kind of the key, and the key itself.
        part(&mut fields, INTEGER)?;
        part(&mut fields, SEQUENCE)?;
        part(&mut fields, OCTETS)
    };
    read().is_ok() && der.is_empty()
}

fn refused(name: &[u8]) -> Refusal {
    Refusal::Method(OTHERS.iter().find(|(known, _)| *known == name).map_or("with an unknown method", |(_, how)| how))
}

/// The name of a method and what belongs to it.
fn method<'a>(bytes: &mut &'a [u8]) -> Result<(&'a [u8], &'a [u8]), Refusal> {
    let mut fields = part(bytes, SEQUENCE)?;
    Ok((part(&mut fields, NAME)?, fields))
}

/// Takes the first part away, which has to be of this kind.
fn part<'a>(bytes: &mut &'a [u8], kind: u8) -> Result<&'a [u8], Refusal> {
    let (_, content, rest) = element(bytes).filter(|&(found, ..)| found == kind).ok_or(Refusal::Damaged)?;
    *bytes = rest;
    Ok(content)
}

fn number(bytes: &[u8]) -> Result<u64, Refusal> {
    match bytes {
        // From 0x80 on it would be negative.
        [0..0x80, ..] => Ok(bytes.iter().fold(0, |all: u64, &digit| all.saturating_mul(256).saturating_add(digit.into()))),
        _ => Err(Refusal::Damaged),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn openssl(arguments: &[&str], input: &[u8]) -> Vec<u8> {
        let mut command = Command::new("openssl");
        command.args(arguments).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = command.spawn().expect("openssl is needed for this test");
        child.stdin.take().unwrap().write_all(input).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{arguments:?}");
        result.stdout
    }

    fn field(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        [&[kind, u8::try_from(content.len()).unwrap()], &*content].concat()
    }

    /// A locked key. `length` is the field that some files have after the rounds.
    fn locked(mixer: &[u8], rounds: &[u8], length: &[u8], cipher: &[u8], data: &[u8]) -> Vec<u8> {
        let mix = field(SEQUENCE, &[&field(OCTETS, &[b"saltsalt"]), &field(INTEGER, &[rounds]), length]);
        let mixer = field(SEQUENCE, &[&field(NAME, &[mixer]), &mix]);
        let cipher = field(SEQUENCE, &[&field(NAME, &[cipher]), &field(OCTETS, &[&[0; 16]])]);
        let how = field(SEQUENCE, &[&field(NAME, &[PBES2]), &field(SEQUENCE, &[&mixer, &cipher])]);
        field(SEQUENCE, &[&how, &field(OCTETS, &[data])])
    }

    #[test]
    fn only_a_complete_lock_is_tried() {
        let read = |rounds: &[u8], length: &[u8], data: &[u8]| {
            Lock::read(&locked(PBKDF2, rounds, length, AES_256_CBC, data)).map(|lock| lock.rounds.get())
        };
        // The most rounds are still read, one more is not.
        assert_eq!(read(&[0, 0x98, 0x96, 0x80], &[], &[0; 16]), Ok(10_000_000));
        assert_eq!(read(&[0, 0x98, 0x96, 0x81], &[], &[0; 16]), Err(Refusal::Method("with more than 10,000,000 rounds")));
        // The length of the key may be there, and then it has to fit the cipher.
        assert_eq!(read(&[8, 0], &[INTEGER, 1, 32], &[0; 16]), Ok(2048));
        assert_eq!(read(&[8, 0], &[INTEGER, 1, 16], &[0; 16]), Err(Refusal::Damaged));
        // The cipher works in blocks of 16 bytes.
        assert_eq!(read(&[8, 0], &[], &[0; 32]), Ok(2048));
        assert_eq!(read(&[8, 0], &[], &[]), Err(Refusal::Damaged));
        assert_eq!(read(&[8, 0], &[], &[0; 17]), Err(Refusal::Damaged));
    }

    #[test]
    fn what_a_wrong_password_opens_is_no_key() {
        let (version, kind, secret) = (field(INTEGER, &[&[0]]), field(SEQUENCE, &[]), field(OCTETS, &[b"secret"]));
        let key = field(SEQUENCE, &[&version, &kind, &secret]);
        assert!(is_key(&key));
        assert!(!is_key(&[&*key, &[0]].concat()), "something follows the key");
        assert!(!is_key(&field(SEQUENCE, &[&version, &kind])), "the key itself is missing");
        assert!(!is_key(b""));
    }

    #[test]
    fn methods_that_are_not_read_are_named() {
        let found =
            |mixer: &[u8], rounds: &[u8], cipher: &[u8]| from_der(&locked(mixer, rounds, &[], cipher, &[0; 16]), b"right").unwrap_err();
        assert_eq!(found(PBKDF2, &[8, 0], AES_256_CBC), Refusal::Password);
        assert_eq!(found(PBKDF2, &[8, 0], TRIPLE_DES), Refusal::Method("with Triple DES"));
        assert_eq!(found(PBKDF2, &[8, 0], &[1, 2, 3]), Refusal::Method("with an unknown method"));
        assert_eq!(found(SCRYPT, &[8, 0], AES_256_CBC), Refusal::Method("with scrypt"));
        assert_eq!(found(PBKDF2, &[0, 0x98, 0x96, 0x81], AES_128_CBC), Refusal::Method("with more than 10,000,000 rounds"));
        assert_eq!(found(PBKDF2, &[0], AES_128_CBC), Refusal::Damaged);
        assert_eq!(found(PBKDF2, &[0xff], AES_128_CBC), Refusal::Damaged);
    }

    #[test]
    fn a_file_that_was_changed_does_no_harm() {
        let key = openssl(&["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], b"");
        let pem = openssl(&["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-iter", "1000", "-passout", "pass:right"], &key);
        let text = String::from_utf8_lossy(&pem).replace("ENCRYPTED ", "");
        let der = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).unwrap().secret_pkcs8_der().to_vec();
        assert!(from_der(&der, b"wrong\nright").is_ok() && unlock(&pem, b"wrong\n\nright\r\n").is_ok());
        // The same numbers each time, so that a fault can be found again.
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % below
        };
        let mut slowest = Duration::ZERO;
        for turn in 0..6_000 {
            let mut bytes = if turn % 3 == 0 { pem.clone() } else { der.clone() };
            // The first hundred bytes say how the key is locked and how long each part is.
            let reach = if turn % 2 == 0 { 100 } else { bytes.len() };
            for _ in 0..=random(3) {
                let at = random(reach);
                bytes[at] = match random(3) {
                    0 => u8::try_from(random(256)).unwrap(),
                    1 => bytes[at] ^ (1 << random(8)),
                    _ => [0, 0x7f, 0x80, 0x84, 0xff][random(5)],
                };
            }
            if random(4) == 0 {
                bytes.truncate(random(bytes.len()));
            }
            let start = Instant::now();
            let _ = if turn % 3 == 0 { unlock(&bytes, b"right") } else { from_der(&bytes, b"right") };
            slowest = slowest.max(start.elapsed());
        }
        assert!(slowest < Duration::from_secs(20), "{slowest:?}");
    }
}
