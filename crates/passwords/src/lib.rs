//! Checks passwords with the hashes in a file, which has a line `name:hash` for everybody. `htpasswd` makes such files.
#![forbid(unsafe_code)]
mod bcrypt;
mod crypt;

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest};
use bcrypt::Bcrypt;
use crypt::{Crypt, Kind};
use std::{
    collections::{HashMap, hash_map::Entry},
    hash::{BuildHasher, RandomState},
    sync::LazyLock,
};

/// The usual crypt libraries take no longer passwords either. The work for some hashes grows with the square of the length.
const LONGEST: usize = 511;

const UNKNOWN: &str = "jetgate does not know this kind of hash";
const BROKEN: &str = "the hash is not complete";
const SLOW: &str = "one check of this hash would take longer than ten seconds";

/// The passwords of a file.
#[derive(Default)]
pub struct Passwords {
    lines: Vec<(Vec<u8>, Hash)>,
    names: HashMap<Vec<u8>, usize>,
}

/// A line that lets nobody in.
#[derive(Debug, PartialEq, Eq)]
pub struct Mistake {
    pub line: usize,
    pub name: String,
    pub why: &'static str,
}

enum Hash {
    Bcrypt(Bcrypt),
    Crypt(Crypt),
    /// SHA-1 of the password and what follows it.
    Sha1(Vec<u8>, Vec<u8>),
    Plain(Vec<u8>),
}

impl Passwords {
    /// Reads the text of a file, and says which lines let nobody in.
    pub fn read(text: &[u8]) -> (Self, Vec<Mistake>) {
        let (mut all, mut mistakes) = (Self::default(), Vec::new());
        for (number, line) in text.split(|&c| c == b'\n').enumerate() {
            let line = line.trim_ascii_end();
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let mut parts = line.split(|&c| c == b':');
            let name = parts.next().unwrap_or_default();
            let hash = parts.next().ok_or("there is no \":\" between a name and a hash").and_then(Hash::read);
            match (hash, all.names.entry(name.to_vec())) {
                (Ok(hash), Entry::Vacant(place)) => {
                    place.insert(all.lines.len());
                    all.lines.push((line.to_vec(), hash));
                }
                // The first line with a name counts.
                (Ok(_), Entry::Occupied(_)) => {}
                (Err(why), _) => {
                    mistakes.push(Mistake { line: number + 1, name: String::from_utf8_lossy(name).into_owned(), why });
                }
            }
        }
        (all, mistakes)
    }

    /// Whether this is the password of that name. How long the answer takes does not tell whether there is such a name.
    pub fn check(&self, name: &[u8], password: &[u8]) -> bool {
        static SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        if self.lines.is_empty() || password.len() > LONGEST {
            return false;
        }
        let own = self.names.get(name).copied();
        // A name that is not there always stands for the same line, so it takes the time that a real one could take.
        let line = own.unwrap_or_else(|| (SEED.hash_one(name) % self.lines.len() as u64) as usize);
        self.lines[line].1.is_of(password) && own.is_some()
    }

    /// The line with this name. With a new password it is another one.
    pub fn line(&self, name: &[u8]) -> Option<&[u8]> {
        self.names.get(name).map(|&line| &self.lines[line].0[..])
    }
}

impl Hash {
    fn read(text: &[u8]) -> Result<Self, &'static str> {
        let after = |start: &str| text.strip_prefix(start.as_bytes());
        if let Some(rest) = ["$2y$", "$2b$", "$2a$"].into_iter().find_map(after) {
            return Bcrypt::read(rest).map(Self::Bcrypt);
        }
        let kinds = [("$6$", Kind::Sha512), ("$5$", Kind::Sha256), ("$apr1$", Kind::Md5("$apr1$")), ("$1$", Kind::Md5("$1$"))];
        if let Some((rest, kind)) = kinds.into_iter().find_map(|(start, kind)| Some((after(start)?, kind))) {
            return Crypt::read(kind, rest).map(Self::Crypt);
        }
        if let Some(rest) = after("{PLAIN}") {
            return Ok(Self::Plain(rest.to_vec()));
        }
        let (rest, has_salt) = after("{SHA}").map(|rest| (rest, false)).or(after("{SSHA}").map(|rest| (rest, true))).ok_or(UNKNOWN)?;
        let mut sum = base64(rest).filter(|sum| sum.len() == 20 || has_salt && sum.len() > 20).ok_or(BROKEN)?;
        let salt = sum.split_off(20);
        Ok(Self::Sha1(sum, salt))
    }

    fn is_of(&self, password: &[u8]) -> bool {
        // This does not tell where the first difference is.
        let is_same = |one: &[u8], other: &[u8]| verify_slices_are_equal(one, other).is_ok();
        let sha = |text: &[u8]| digest::digest(&digest::SHA256, text);
        match self {
            Self::Bcrypt(hash) => is_same(&hash.of(password), &hash.sum),
            Self::Crypt(hash) => is_same(&hash.of(password), &hash.sum),
            Self::Sha1(sum, salt) => is_same(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &[password, salt].concat()).as_ref(), sum),
            // The digests have one length, whatever the passwords have.
            Self::Plain(own) => is_same(sha(password).as_ref(), sha(own).as_ref()),
        }
    }
}

/// The name and the password in the header `Authorization: Basic ...`.
pub fn credentials(header: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, rest) = header.split_at_checked(6).filter(|(scheme, _)| scheme.eq_ignore_ascii_case(b"basic "))?;
    let mut name = base64(rest.trim_ascii())?;
    let colon = name.iter().position(|&c| c == b':').filter(|&colon| colon > 0)?;
    let password = name.split_off(colon + 1);
    name.truncate(colon);
    Some((name, password))
}

fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let end = text.iter().rposition(|&c| c != b'=').map_or(0, |last| last + 1);
    let is_whole = text.len() - end <= 2 && end % 4 != 1;
    decode(&text[..end], b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").filter(|_| is_whole)
}

/// Six bits for each letter, the highest first. What is left at the end and makes no whole byte counts for nothing.
fn decode(text: &[u8], letters: &[u8; 64]) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut count) = (Vec::with_capacity(text.len() * 3 / 4), 0u32, 0);
    for letter in text {
        let value = letters.iter().position(|own| own == letter)?;
        (bits, count) = (bits << 6 | value as u32, count + 6);
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}
