//! Checks passwords with the hashes in a file, which has a line `name:hash` for everybody. `htpasswd` makes such files.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
mod bcrypt;
mod crypt;

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, hmac, rand};
use bcrypt::Bcrypt;
use crypt::{Crypt, Kind};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::LazyLock,
};

/// The usual crypt libraries take no longer passwords either. The work for some hashes grows with the square of the length.
const LONGEST: usize = 511;
/// So many bytes of a name are in the message about a line.
const LONGEST_NAME: usize = 100;

/// A salt with fewer letters could be guessed.
const SECRET: usize = 8;

const UNKNOWN: &str = "jetgate does not know this kind of hash";
const BROKEN: &str = "the hash is not complete";
const SLOW: &str = "one check of this hash would take longer than ten seconds";

/// The passwords of a file.
pub struct Passwords {
    lines: Vec<(Vec<u8>, Hash)>,
    names: HashMap<Vec<u8>, usize>,
    /// The lines in the order of the work that they make.
    order: Vec<usize>,
    /// Chooses the lines that names stand for which are not there.
    key: hmac::Key,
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
        let (mut lines, mut names, mut mistakes) = (Vec::new(), HashMap::new(), Vec::new());
        for (number, line) in text.split(|&c| c == b'\n').enumerate() {
            let line = line.trim_ascii_end();
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let mut parts = line.split(|&c| c == b':');
            let name = parts.next().unwrap_or_default();
            let hash = parts.next().ok_or("there is no \":\" between a name and a hash").and_then(Hash::read);
            match (hash, names.entry(name.to_vec())) {
                (Ok(hash), Entry::Vacant(place)) => {
                    place.insert(lines.len());
                    lines.push((line.to_vec(), hash));
                }
                // The first line with a name counts.
                (Ok(_), Entry::Occupied(_)) => {}
                (Err(why), _) => {
                    // It goes into the log, and a line without a ":" can be as long as the file.
                    let name = String::from_utf8_lossy(&name[..name.len().min(LONGEST_NAME)]).into_owned();
                    mistakes.push(Mistake { line: number + 1, name, why });
                }
            }
        }
        let mut order = Vec::from_iter(0..lines.len());
        order.sort_by_key(|&line| lines[line].1.work());
        let key = key(&lines);
        (Self { lines, names, order, key }, mistakes)
    }

    /// Whether this is the password of that name. How long the answer takes does not tell whether there is such a name.
    pub fn check(&self, name: &[u8], password: &[u8]) -> bool {
        if self.lines.is_empty() || password.len() > LONGEST {
            return false;
        }
        let own = self.names.get(name).copied();
        let line = own.unwrap_or(self.stand_in(name));
        self.lines[line].1.is_of(password) && own.is_some()
    }

    /// The line that a name stands for which is not there, so that it takes the time that a real one could take. It has to take this time
    /// again after a restart, on another server and when somebody else gets a line, because a real one does too: lines with the same work
    /// are neighbours, and a line more moves the borders between them only a little.
    fn stand_in(&self, name: &[u8]) -> usize {
        let sum = hmac::sign(&self.key, name);
        let sum = sum.as_ref().iter().take(8).fold(0, |sum, &byte| sum << 8 | u128::from(byte));
        self.order[((sum * self.order.len() as u128) >> 64) as usize]
    }

    /// The line with this name. With a new password it is another one.
    pub fn line(&self, name: &[u8]) -> Option<&[u8]> {
        self.names.get(name).map(|&line| &self.lines[line].0[..])
    }
}

/// The key comes from the line with the smallest sum, so most changes of a file leave it as it is. Only a line with a salt that nobody can
/// guess counts: with the key of another one, somebody could try passwords without asking the server.
fn key(lines: &[(Vec<u8>, Hash)]) -> hmac::Key {
    static OTHER: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut key = [0; 32];
        rand::fill(&mut key).expect("the kernel has random numbers");
        key
    });
    let secret = lines.iter().filter(|(_, hash)| hash.is_secret());
    let least = secret.map(|(line, _)| digest::digest(&digest::SHA256, line)).min_by(|one, other| one.as_ref().cmp(other.as_ref()));
    hmac::Key::new(hmac::HMAC_SHA256, least.as_ref().map_or(&OTHER[..], |least| least.as_ref()))
}

impl Hash {
    /// What a check takes: hashes with the same value take the same time, and with one kind a higher value takes longer.
    fn work(&self) -> (u8, u32) {
        match self {
            Self::Plain(_) | Self::Sha1(..) => (0, 0),
            Self::Crypt(hash) => hash.work(),
            Self::Bcrypt(hash) => (4, hash.cost),
        }
    }

    fn is_secret(&self) -> bool {
        match self {
            Self::Bcrypt(_) => true,
            Self::Crypt(hash) => hash.salt.len() >= SECRET,
            Self::Plain(_) | Self::Sha1(..) => false,
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    const SUM: &str = "uOQiyCxlgf/oeuTqixKmWdcYUh4Hjl0a";

    /// Twenty people, each second one with a hash that takes long. Each number gives another salt.
    fn file() -> Vec<String> {
        let hash = |number| if number % 2 == 0 { format!("{{PLAIN}}{number}") } else { bcrypt(number) };
        (0..20).map(|number| format!("real{number}:{}", hash(number))).collect()
    }

    fn bcrypt(number: usize) -> String {
        format!("$2y$05$abcdefghijklmnopqrs{:02}{SUM}", 10 + number)
    }

    /// The work that each of a thousand names makes which are not there.
    fn works(lines: &[String]) -> Vec<(u8, u32)> {
        let (all, mistakes) = Passwords::read(lines.join("\n").as_bytes());
        assert_eq!(mistakes, []);
        (0..1000).map(|number| all.lines[all.stand_in(format!("nobody{number}").as_bytes())].1.work()).collect()
    }

    fn moved(one: &[(u8, u32)], other: &[(u8, u32)]) -> usize {
        one.iter().zip(other).filter(|(one, other)| one != other).count()
    }

    #[test]
    fn a_name_that_is_not_there_keeps_its_time() {
        let lines = file();
        let before = works(&lines);
        let slow = before.iter().filter(|work| **work == (4, 5)).count();
        assert!((400..600).contains(&slow), "{slow} of 1000 names take long, as half of the lines do");
        // The same in every process, after each start and on every server.
        let first: String = before.iter().take(24).map(|work| if *work == (4, 5) { 's' } else { 'f' }).collect();
        assert_eq!(first, "ssfffsffffssssfsssfffssf");
        let turned: Vec<_> = lines.iter().rev().cloned().collect();
        assert_eq!(moved(&before, &works(&turned)), 0, "the order of the lines says nothing");
    }

    #[test]
    fn a_change_of_the_file_moves_few_names() {
        let lines = file();
        let before = works(&lines);
        let mut all = Vec::new();
        for number in 20..60 {
            all.push(moved(&before, &works(&[&lines[..], &[format!("real{number}:{}", bcrypt(number))]].concat())));
        }
        let few = all.iter().filter(|moved| **moved < 60).count();
        assert!(few >= 30, "a line more gives a few names another time, and seldom half of them: {all:?}");
        // Somebody takes another password.
        let mut other = lines.clone();
        other[4] = "real4:{PLAIN}another".to_owned();
        assert_eq!(moved(&before, &works(&other)), 0);
    }

    #[test]
    fn a_password_that_could_be_guessed_makes_no_key() {
        let key = |lines: &[&str]| hmac::sign(&Passwords::read(lines.join("\n").as_bytes()).0.key, b"name").as_ref().to_vec();
        let bcrypt = format!("bob:{}", bcrypt(1));
        let short = "eve:$1$abc$iCQ2D3nhptRYi27fDYv2s1";
        for weak in
            ["alice:{PLAIN}secret", "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=", "alice:{SSHA}gVK8WC9YyFT1gMsQHTGCgT3sSv5zYWx0", short]
        {
            assert_eq!(key(&[weak]), key(&[]), "the key of this process, not one of the line: {weak}");
            assert_eq!(key(&[weak, &bcrypt]), key(&[&bcrypt]), "{weak}");
        }
        assert_ne!(key(&[&bcrypt]), key(&[]));
        assert_ne!(key(&["carl:$apr1$8letters$5zyNAKPXx/hGig3lHTWVp1"]), key(&[]));
    }
}
