//! bcrypt: the cipher Blowfish with a key that takes long to prepare.
use crate::{BROKEN, SLOW, decode};
use std::sync::LazyLock;

/// `htpasswd` makes no costlier ones. Each step more takes twice as long.
const COSTS: std::ops::RangeInclusive<u32> = 4..=17;
const LETTERS: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub struct Bcrypt {
    pub cost: u32,
    salt: Vec<u8>,
    pub sum: Vec<u8>,
}

impl Bcrypt {
    /// Reads what follows the kind: the cost with two digits, `$`, the salt with 22 letters and the sum with 31.
    pub fn read(text: &[u8]) -> Result<Self, &'static str> {
        let (cost, rest) = text.split_at_checked(3).filter(|(cost, rest)| cost[2] == b'$' && rest.len() == 53).ok_or(BROKEN)?;
        let cost = std::str::from_utf8(&cost[..2]).ok().and_then(|cost| cost.parse().ok()).ok_or(BROKEN)?;
        if !COSTS.contains(&cost) {
            return Err(if cost > *COSTS.end() { SLOW } else { BROKEN });
        }
        let read = |text| decode(text, LETTERS).ok_or(BROKEN);
        Ok(Self { cost, salt: read(&rest[..22])?, sum: read(&rest[22..])? })
    }

    pub fn of(&self, password: &[u8]) -> Vec<u8> {
        let key = words(&[password, &[0]].concat());
        let salt = words(&self.salt);
        let mut state = START.clone();
        state.expand(&key, [salt[0], salt[1], salt[2], salt[3]]);
        for _ in 0..1u32 << self.cost {
            state.expand(&key, [0; 4]);
            state.expand(&salt, [0; 4]);
        }
        let text = words(b"OrpheanBeholderScryDoubt");
        let mut sum = Vec::with_capacity(24);
        for pair in text[..6].chunks_exact(2) {
            let (left, right) = (0..64).fold((pair[0], pair[1]), |(left, right), _| state.encrypt(left, right));
            sum.extend([left.to_be_bytes(), right.to_be_bytes()].concat());
        }
        sum.truncate(23);
        sum
    }
}

/// As many words as a key has, made of these bytes again and again.
fn words(bytes: &[u8]) -> [u32; 18] {
    let mut bytes = bytes.iter().cycle();
    std::array::from_fn(|_| bytes.by_ref().take(4).fold(0, |word, &byte| word << 8 | u32::from(byte)))
}

/// What Blowfish is at any time.
#[derive(Clone)]
struct State {
    keys: [u32; 18],
    boxes: [[u32; 256]; 4],
}

/// It begins with the digits of pi.
static START: LazyLock<Box<State>> = LazyLock::new(|| {
    let mut digits = pi().into_iter();
    let mut next = || digits.next().unwrap_or_default();
    Box::new(State { keys: std::array::from_fn(|_| next()), boxes: std::array::from_fn(|_| std::array::from_fn(|_| next())) })
});

impl State {
    #[inline(always)]
    fn mix(&self, word: u32) -> u32 {
        let [a, b, c, d] = word.to_be_bytes().map(usize::from);
        (self.boxes[0][a].wrapping_add(self.boxes[1][b]) ^ self.boxes[2][c]).wrapping_add(self.boxes[3][d])
    }

    #[inline(always)]
    fn encrypt(&self, mut left: u32, mut right: u32) -> (u32, u32) {
        for pair in self.keys[..16].chunks_exact(2) {
            left ^= pair[0];
            right ^= self.mix(left) ^ pair[1];
            left ^= self.mix(right);
        }
        (right ^ self.keys[17], left ^ self.keys[16])
    }

    /// Mixes a key and a salt into everything.
    fn expand(&mut self, key: &[u32; 18], salt: [u32; 4]) {
        self.keys.iter_mut().zip(key).for_each(|(own, word)| *own ^= word);
        let (mut left, mut right, mut half) = (0, 0, 0);
        let mut next = |state: &Self| {
            (left, right) = state.encrypt(left ^ salt[half], right ^ salt[half + 1]);
            half ^= 2;
            [left, right]
        };
        for at in (0..18).step_by(2) {
            let pair = next(self);
            self.keys[at..at + 2].copy_from_slice(&pair);
        }
        for number in 0..4 {
            for at in (0..256).step_by(2) {
                let pair = next(self);
                self.boxes[number][at..at + 2].copy_from_slice(&pair);
            }
        }
    }
}

/// The digits of pi behind the point, for all of the state. Machin: pi = 16 arctan(1/5) - 4 arctan(1/239).
fn pi() -> Vec<u32> {
    const LENGTH: usize = 18 + 4 * 256;
    /// Divides a number whose first words are zero up to `from`, and returns where it begins then.
    fn divide(number: &mut [u32], from: usize, by: u32) -> usize {
        let mut rest = 0;
        for word in &mut number[from..] {
            let whole = rest << 32 | u64::from(*word);
            (*word, rest) = ((whole / u64::from(by)) as u32, whole % u64::from(by));
        }
        from + number[from..].iter().take_while(|word| **word == 0).count()
    }
    // One word before the point, and two at the end for what the divisions lose.
    let mut sum = vec![0u32; 1 + LENGTH + 2];
    for (times, by) in [(16, 5), (4, 239)] {
        let mut power = vec![0u32; sum.len()];
        power[0] = times;
        let mut from = divide(&mut power, 0, by);
        let mut is_more = by == 5;
        for odd in (1..).step_by(2) {
            let mut part = power.clone();
            if divide(&mut part, from, odd) == part.len() {
                break;
            }
            let mut carry = false;
            for (own, word) in sum.iter_mut().zip(&part).rev() {
                let (first, second);
                if is_more {
                    (*own, first) = own.overflowing_add(*word);
                    (*own, second) = own.overflowing_add(carry.into());
                } else {
                    (*own, first) = own.overflowing_sub(*word);
                    (*own, second) = own.overflowing_sub(carry.into());
                }
                carry = first || second;
            }
            is_more = !is_more;
            from = divide(&mut power, from, by * by);
        }
    }
    sum[1..=LENGTH].to_vec()
}
