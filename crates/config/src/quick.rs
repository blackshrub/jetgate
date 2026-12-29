//! A map of what stands in the configuration. Only its author could choose words that get in each other's way there, so it does not have
//! to be safe from visitors, who only ask. That makes a question several times as cheap.
use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
};

pub type Quick<K, V> = HashMap<K, V, BuildHasherDefault<Mixer>>;

#[derive(Default, Clone)]
pub struct Mixer(u64);

impl Mixer {
    fn mix(&mut self, word: u64) {
        self.0 = (self.0 ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_right(29);
    }
}

impl Hasher for Mixer {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks();
        words.iter().for_each(|word| self.mix(u64::from_le_bytes(*word)));
        self.mix(rest.iter().fold(rest.len() as u64, |sum, byte| sum << 8 | u64::from(*byte)));
    }

    fn write_u8(&mut self, byte: u8) {
        self.mix(byte.into());
    }

    fn write_i32(&mut self, number: i32) {
        self.mix(number as u64);
    }

    fn write_usize(&mut self, number: usize) {
        self.mix(number as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::{BuildHasher, Hash};

    #[test]
    fn names_that_look_alike_lie_apart() {
        let hasher = BuildHasherDefault::<Mixer>::default();
        let names = (0..4096).map(|n| format!("shop{n}.example.com"));
        let hashes: Vec<_> = names.map(|name| hasher.hash_one(name)).collect();
        // A map looks at the lowest bits for the place, and at the highest seven for what lies there.
        for part in [|hash: u64| hash % 4096, |hash: u64| hash >> 57] {
            let mut counts = HashMap::<u64, usize>::new();
            hashes.iter().for_each(|hash| *counts.entry(part(*hash)).or_default() += 1);
            let most = counts.values().max().copied().unwrap_or(0);
            assert!(most <= 4 * (hashes.len() / counts.len()).max(2), "{most} in one of {}", counts.len());
        }
    }

    #[test]
    fn whoever_asks_with_other_types_finds_the_same() {
        fn hash(what: impl Hash) -> u64 {
            BuildHasherDefault::<Mixer>::default().hash_one(what)
        }
        assert_eq!(hash("www.example.com"), hash("www.example.com".to_owned()));
        assert_eq!(hash(&b"/robots.txt"[..]), hash(b"/robots.txt".to_vec()));
    }
}
