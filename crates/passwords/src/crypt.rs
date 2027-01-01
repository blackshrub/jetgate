//! The crypt hashes with MD5 and SHA-2: many rounds of a digest over the password, the salt and the sum so far.
use crate::{BROKEN, SLOW};
use aws_lc_rs::digest;
use firewall::transform::md5;

/// More rounds take longer than ten seconds.
const MOST: u32 = 10_000_000;
const LETTERS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Clone, Copy)]
pub enum Kind {
    /// With the word that the hash begins with, which is mixed in.
    Md5(&'static str),
    Sha256,
    Sha512,
}

pub struct Crypt {
    kind: Kind,
    rounds: u32,
    pub salt: Vec<u8>,
    pub sum: Vec<u8>,
}

impl Kind {
    fn digest(self, text: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5(_) => md5(text).to_vec(),
            Self::Sha256 => digest::digest(&digest::SHA256, text).as_ref().to_vec(),
            Self::Sha512 => digest::digest(&digest::SHA512, text).as_ref().to_vec(),
        }
    }

    /// The sum as a text. The order of its bytes is part of each kind.
    fn write(self, sum: &[u8]) -> Vec<u8> {
        let (count, mut three, last, letters) = match self {
            Self::Md5(_) => (5, [0, 6, 12], &sum[11..12], 2),
            Self::Sha256 => (10, [0, 10, 20], &sum[30..32], 3),
            Self::Sha512 => (21, [0, 21, 42], &sum[63..64], 2),
        };
        let mut out = Vec::with_capacity(count * 4 + letters);
        let mut put = |bits: u32, letters: usize| out.extend((0..letters).map(|at| LETTERS[(bits >> (6 * at)) as usize & 63]));
        for _ in 0..count {
            let [a, b, c] = three;
            put(u32::from_be_bytes([0, sum[a], sum[b], sum[c]]), 4);
            three = match self {
                Self::Md5(_) => [a + 1, b + 1, if c == 15 { 5 } else { c + 1 }],
                Self::Sha256 => [c + 1, a + 1, b + 1],
                Self::Sha512 => [b + 1, c + 1, a + 1],
            };
        }
        put(last.iter().rev().fold(0, |bits, &byte| bits << 8 | u32::from(byte)), letters);
        out
    }
}

impl Crypt {
    /// See `Hash::work`.
    pub fn work(&self) -> (u8, u32) {
        let kind = match self.kind {
            Kind::Md5(_) => 1,
            Kind::Sha256 => 2,
            Kind::Sha512 => 3,
        };
        (kind, self.rounds)
    }

    /// Reads what follows the kind: the number of rounds if it is not the usual one, the salt and the sum, with `$` between them.
    pub fn read(kind: Kind, mut text: &[u8]) -> Result<Self, &'static str> {
        let (mut rounds, longest, length) = match kind {
            Kind::Md5(_) => (1000, 8, 22),
            Kind::Sha256 => (5000, 16, 43),
            Kind::Sha512 => (5000, 16, 86),
        };
        let part = |text: &[u8]| text.iter().position(|&c| c == b'$').ok_or(BROKEN);
        if let Some(rest) = text.strip_prefix(b"rounds=").filter(|_| !matches!(kind, Kind::Md5(_))) {
            let end = part(rest)?;
            let number: u32 = std::str::from_utf8(&rest[..end]).ok().and_then(|number| number.parse().ok()).ok_or(BROKEN)?;
            if number > MOST {
                return Err(SLOW);
            }
            (rounds, text) = (number.max(1000), &rest[end + 1..]);
        }
        let end = part(text)?;
        let sum = text[end + 1..].to_vec();
        if sum.len() != length { Err(BROKEN) } else { Ok(Self { kind, rounds, salt: text[..end.min(longest)].to_vec(), sum }) }
    }

    pub fn of(&self, password: &[u8]) -> Vec<u8> {
        let digest = |text: &[u8]| self.kind.digest(text);
        let again = |sum: &[u8], length: usize| sum.iter().copied().cycle().take(length).collect::<Vec<u8>>();
        let (mut password, mut salt) = (password.to_vec(), self.salt.clone());
        let mixed = digest(&[&password[..], &salt, &password].concat());
        let word = if let Kind::Md5(word) = self.kind { Some(word) } else { None };
        let mut text = [&password[..], word.unwrap_or_default().as_bytes(), &salt].concat();
        text.extend(again(&mixed, password.len()));
        let mut length = password.len();
        while length > 0 {
            match (word, length % 2) {
                (Some(_), 1) => text.push(0),
                (Some(_), _) => text.push(password[0]),
                (None, 1) => text.extend(&mixed),
                (None, _) => text.extend(&password),
            }
            length /= 2;
        }
        let mut sum = digest(&text);
        if word.is_none() {
            password = again(&digest(&password.repeat(password.len())), password.len());
            salt = again(&digest(&salt.repeat(16 + usize::from(sum[0]))), salt.len());
        }
        for round in 0..self.rounds {
            let (first, last) = if round % 2 == 1 { (&password, &sum) } else { (&sum, &password) };
            text.clear();
            text.extend(first);
            text.extend(salt.iter().filter(|_| round % 3 != 0));
            text.extend(password.iter().filter(|_| round % 7 != 0));
            text.extend(last);
            sum = digest(&text);
        }
        self.kind.write(&sum)
    }
}
