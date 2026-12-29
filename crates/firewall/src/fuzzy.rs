//! Content similarity against an ssdeep list. Boundaries depend on the last seven input bytes.
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const WIDTH: usize = 7;
const SIZE: usize = 64;

pub struct List {
    entries: Vec<Signature>,
    minimum: u8,
}

impl List {
    pub fn new(data: &[u8], minimum: u8) -> Result<Self, String> {
        if minimum > 100 {
            return Err("use a similarity threshold between 0 and 100 for @fuzzyHash".into());
        }
        let mut entries = Vec::new();
        for (i, line) in data.split(|&b| b == b'\n').enumerate() {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"ssdeep,") {
                continue;
            }
            let entry =
                Signature::parse(line).ok_or_else(|| format!("invalid ssdeep signature on line {}. Use blocksize:hash:hash", i + 1))?;
            entries.push(entry);
        }
        if entries.is_empty() {
            return Err("add at least one ssdeep signature to the @fuzzyHash list".into());
        }
        Ok(Self { entries, minimum })
    }

    pub fn matches(&self, text: &[u8]) -> bool {
        let sample = Signature::of(text);
        self.entries.iter().any(|entry| sample.similarity(entry) >= self.minimum)
    }
}

struct Signature {
    block: u32,
    first: Vec<u8>,
    second: Vec<u8>,
}

impl Signature {
    fn parse(line: &[u8]) -> Option<Self> {
        let digest = line.split(|&b| b == b',').next()?;
        let mut parts = digest.split(|&b| b == b':');
        let block = std::str::from_utf8(parts.next()?).ok()?.parse::<u32>().ok()?;
        let first = parts.next()?;
        let second = parts.next()?;
        if parts.next().is_some()
            || block % 3 != 0
            || !(block / 3).is_power_of_two()
            || first.len() > SIZE
            || second.len() > SIZE
            || !first.iter().chain(second).all(|b| ALPHABET.contains(b))
        {
            return None;
        }
        Some(Self { block, first: normalize(first), second: normalize(second) })
    }

    fn of(text: &[u8]) -> Self {
        let block = block_size(text);
        let mut first = Chunks::new(SIZE);
        let mut second = Chunks::new(SIZE / 2);
        let mut last = 0;
        for (byte, mark) in marks(text) {
            let end = mark % block == block - 1;
            first.add(byte, end);
            second.add(byte, end && (mark / block) % 2 == 1);
            last = mark;
        }
        Self { block, first: first.finish(last), second: second.finish(last) }
    }

    fn similarity(&self, other: &Self) -> u8 {
        if self.block == other.block {
            if self.first == other.first && self.second == other.second {
                return 100;
            }
            let first = score(self.block, &self.first, &other.first);
            first.max(score(self.block.saturating_mul(2), &self.second, &other.second))
        } else if self.block / 2 == other.block {
            score(self.block, &self.first, &other.second)
        } else if other.block / 2 == self.block {
            score(other.block, &self.second, &other.first)
        } else {
            0
        }
    }
}

fn normalize(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        if !out.ends_with(&[b; 3]) {
            out.push(b);
        }
    }
    out
}

fn marks(text: &[u8]) -> impl Iterator<Item = (u8, u32)> {
    let (mut sum, mut weighted, mut shifts) = (0u32, 0u32, 0u32);
    text.iter().enumerate().map(move |(i, &byte)| {
        let x = u32::from(byte);
        weighted = weighted + WIDTH as u32 * x - sum;
        sum += x;
        if i >= WIDTH {
            sum -= u32::from(text[i - WIDTH]);
        }
        shifts = (shifts << 5) ^ x;
        (byte, shifts.wrapping_add(weighted + sum))
    })
}

/// Count nested boundaries once, even when a repetitive input requires the smallest block size.
fn block_size(text: &[u8]) -> u32 {
    let mut level = 0;
    while level < 30 && (3u64 << level) * (SIZE as u64) < text.len() as u64 {
        level += 1;
    }
    if level > 0 {
        let mut counts = [0usize; 31];
        for (_, mark) in marks(text) {
            if mark % 3 == 2 {
                counts[((mark + 1).trailing_zeros() as usize).min(level)] += 1;
            }
        }
        while level > 0 && counts[level] < SIZE / 2 {
            counts[level - 1] += counts[level];
            level -= 1;
        }
    }
    3 << level
}

/// Only the low six bits of a chunk's accumulator select a character.
/// Once the digest fills up, the entire remaining input contributes to its last character.
struct Chunks {
    bytes: Vec<u8>,
    limit: usize,
    state: u8,
}

impl Chunks {
    const INITIAL: u8 = 39;

    fn new(limit: usize) -> Self {
        Self { bytes: Vec::with_capacity(limit), limit, state: Self::INITIAL }
    }

    fn add(&mut self, byte: u8, end: bool) {
        self.state = (self.state.wrapping_mul(19) ^ byte) & 63;
        if end {
            self.emit();
            if self.bytes.len() < self.limit {
                self.state = Self::INITIAL;
            }
        }
    }

    fn emit(&mut self) {
        self.bytes.truncate(self.limit - 1);
        self.bytes.push(ALPHABET[self.state as usize]);
    }

    fn finish(mut self, last: u32) -> Vec<u8> {
        if last != 0 {
            self.emit();
        }
        normalize(&self.bytes)
    }
}

/// A substitution costs one removal and one insertion. Preserve the two rounding steps used by ssdeep.
fn score(block: u32, left: &[u8], right: &[u8]) -> u8 {
    if !left.windows(WIDTH).any(|a| right.windows(WIDTH).any(|b| a == b)) {
        return 0;
    }
    let mut row: [usize; SIZE + 1] = std::array::from_fn(|i| i);
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let next = if a == b { diagonal } else { row[j].min(row[j + 1]) + 1 };
            diagonal = row[j + 1];
            row[j + 1] = next;
        }
    }
    let distance = SIZE * row[right.len()] / (left.len() + right.len());
    let cap = (block as usize / 3).saturating_mul(left.len().min(right.len()));
    cap.min(100 - 100 * distance / SIZE) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_and_thresholds() {
        for bad in [b"".as_slice(), b"0::", b"3:hash", b"2:hash:hash", b"3:bad!:hash"] {
            assert!(List::new(bad, 50).is_err());
        }
        assert!(List::new(b"3::", 101).is_err());
        let list = List::new(b"3::", 100).unwrap();
        assert!(list.matches(b""));
        assert!(!list.matches(b"example"));
        let mut chunks = Chunks::new(2);
        chunks.add(b'a', true);
        chunks.add(b'b', true);
        chunks.add(0, false);
        assert_eq!(chunks.finish(0).len(), 2);
        assert_eq!(normalize(b"xxxx/yyyyyy"), b"xxx/yyy");
        assert_eq!(score(3, b"abcdefgh", b"abcdefgh"), 8);
        assert_eq!(score(96, b"abcdefg", b"abcdefh"), 0);
    }

    #[test]
    fn similarity_scores_in_the_modsecurity_suite() {
        let Some(dir) = std::env::var_os("MODSECURITY_DIR") else { return };
        let cases = std::path::Path::new(&dir).join("test/test-cases");
        let tests: serde_json::Value =
            serde_json::from_slice(&std::fs::read(cases.join("regression/operator-fuzzyhash.json")).unwrap()).unwrap();
        let file = std::fs::read(cases.join("data/ssdeep.txt")).unwrap();
        for test in tests.as_array().unwrap() {
            let text = test["request"]["body"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect::<String>();
            let value = text.as_bytes().trim_ascii();
            let expected = test["expected"]["debug_log"].as_str().unwrap();
            let threshold = test["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|rule| {
                    rule.as_str()?.split_once("@fuzzyHash ")?.1.split('"').next()?.split_whitespace().nth(1)?.parse::<u8>().ok()
                })
                .unwrap();
            let list = List::new(&file, threshold).unwrap();
            if let Some((_, score)) = expected.split_once("score: ") {
                let score = score.trim_end_matches('.').parse().unwrap();
                let sample = Signature::of(value);
                assert_eq!(list.entries.iter().map(|entry| sample.similarity(entry)).max(), Some(score));
                assert!(list.matches(value));
            } else {
                assert!(expected.contains("Rule returned 0"));
                assert!(!list.matches(value));
            }
        }
    }
}
