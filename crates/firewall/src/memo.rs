//! Remembers which values had nothing worth checking. Clients send the same headers, names and cookies again and again.
use siphasher::sip128::{Hasher128, SipHasher13};
use std::hash::{BuildHasher, Hasher, RandomState};

/// Values by a hash of 120 bits. The key is random and stays here: nobody outside can find a value that is taken for
/// another one, and no value is kept.
pub(crate) struct Memo {
    hasher: SipHasher13,
    /// The view asked for last, and the hasher that has read its number. Many values in a row belong to one view.
    view: (u64, SipHasher13),
    lines: Vec<Line>,
    /// The rules that a value matches as it is. Few values match any, and they share a few lists.
    lists: Vec<Box<[u32]>>,
}

/// Four values that share a place, those that came back most first. The number of the list is in the highest byte.
#[derive(Clone, Default)]
#[repr(align(64))]
struct Line([u128; 4]);

const LINES: usize = 1024;
const LIST: u32 = 120;

impl Default for Memo {
    fn default() -> Self {
        let random = || RandomState::new().hash_one(0);
        let hasher = SipHasher13::new_with_keys(random(), random());
        Self { hasher, view: (0, seeded(hasher, 0)), lines: vec![Line::default(); LINES], lists: vec![Box::default()] }
    }
}

impl Memo {
    /// Longer values are rarely sent twice.
    pub const LONGEST: usize = 4096;

    /// The key of a value for the rules of one view. `text` is its name and the value itself.
    pub fn key(&mut self, view: u64, source: usize, name: usize, text: &[u8]) -> u128 {
        if self.view.0 != view {
            self.view = (view, seeded(self.hasher, view));
        }
        let mut hasher = self.view.1;
        hasher.write_u64((name as u64) << 16 | source as u64);
        hasher.write(text);
        hasher.finish128().as_u128() & ((1 << LIST) - 1)
    }

    /// The rules that a value matches, when it is known.
    pub fn get(&mut self, key: u128) -> Option<&[u32]> {
        let line = &mut self.lines[key as usize % LINES].0;
        let at = line.iter().position(|k| (k ^ key) << (128 - LIST) == 0)?;
        let list = line[at] >> LIST;
        line.swap(at, at.saturating_sub(1));
        Some(&self.lists[list as usize])
    }

    /// New values start in the middle, so a flood of them does not drive out those that keep coming back.
    pub fn insert(&mut self, key: u128, rules: &[u32]) {
        let Some(list) = self.lists.iter().position(|l| **l == *rules).or_else(|| {
            self.lists.push(rules.into());
            (self.lists.len() <= 1 << (128 - LIST)).then(|| self.lists.len() - 1)
        }) else {
            self.lists.pop();
            return;
        };
        let line = &mut self.lines[key as usize % LINES].0;
        line[3] = line[2];
        line[2] = key | (list as u128) << LIST;
    }
}

fn seeded(mut hasher: SipHasher13, view: u64) -> SipHasher13 {
    hasher.write_u64(view);
    hasher
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_comes_back() {
        let mut memo = Memo::default();
        let key = |memo: &mut Memo, view: u64, n: u32| memo.key(view, 5, 0, &n.to_le_bytes());
        for n in 0..200 {
            let k = key(&mut memo, 1, n);
            assert!(memo.get(k).is_none());
            memo.insert(k, &[n % 3; 2][..n as usize % 2]);
            assert!((0..3).all(|_| memo.get(k) == Some(&[n % 3; 2][..n as usize % 2])));
        }
        for n in 1000..100_000 {
            let k = key(&mut memo, 1, n);
            memo.insert(k, &[]);
        }
        let kept = (0..200)
            .filter(|n| {
                let k = key(&mut memo, 1, *n);
                memo.get(k).is_some()
            })
            .count();
        assert!(kept > 180, "{kept}");
        assert!((0..200).all(|n| {
            let k = key(&mut memo, 2, n);
            memo.get(k).is_none()
        }));
        let keys = [memo.key(1, 5, 1, b"aa"), memo.key(1, 5, 2, b"aa"), memo.key(1, 6, 1, b"aa"), Memo::default().key(1, 5, 1, b"aa")];
        assert!((1..4).all(|n| !keys[..n].contains(&keys[n])));
    }

    #[test]
    fn gives_up_on_too_many_lists() {
        let mut memo = Memo::default();
        for n in 0..1000u32 {
            let k = memo.key(1, 1, 0, &n.to_le_bytes());
            memo.insert(k, &[n]);
            assert_eq!(memo.get(k).map(<[u32]>::to_vec), (n < 255).then(|| vec![n]));
        }
    }
}
