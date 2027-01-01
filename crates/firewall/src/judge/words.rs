//! Lists of the words and signs of a language.

/// Every place where a few signs stand in a text. Other searches prepare themselves first, which costs more than reading a short text.
pub fn places<'a>(s: &'a [u8], what: &'static [u8]) -> impl Iterator<Item = usize> + 'a {
    super::effort::tries(memchr::memchr_iter(what[0], s).filter(move |at| s[*at..].starts_with(what)))
}

/// How many words of a text are written by people, and how many it has: letters, with the signs of a sentence and of Markdown around them. Chinese and
/// Japanese have no blanks between words, so a long one counts more than once.
pub fn written(s: &[u8], counts: impl Fn(&[u8]) -> bool) -> (usize, usize) {
    super::effort::spend(s.len() / 4);
    s.split(u8::is_ascii_whitespace).filter(|word| !word.is_empty()).fold((0, 0), |(written, all), word| {
        let is_around = |c: &u8| b"*_~()[]{}<>\"'`.,:;!?#".contains(c);
        let from = word.iter().position(|c| !is_around(c)).unwrap_or(word.len());
        let to = word.iter().rposition(|c| !is_around(c)).map_or(from, |n| n + 1);
        let word = &word[from..to];
        let is_one = word.len() > 1
            && word.iter().all(|c| c.is_ascii_alphabetic() || *c >= 0x80 || matches!(c, b'\'' | b'-'))
            && !word.starts_with(b"-")
            && counts(word);
        let times = if is_one && word[0] >= 0x80 { 1 + word.len() / 12 } else { 1 };
        (written + if is_one { times } else { 0 }, all + times)
    })
}

/// Words of fewer than 48 signs, in small or large letters. A reader asks for every name in a text, and most names are none of them.
pub struct Words {
    all: &'static [&'static str],
    /// For each length the first signs of the words that have it, by their last five bits.
    starts: [u32; 48],
}

impl Words {
    pub const fn new(all: &'static [&'static str]) -> Self {
        let mut starts = [0; 48];
        let mut n = 0;
        while n < all.len() {
            let word = all[n].as_bytes();
            starts[word.len()] |= 1 << (word[0] & 31);
            n += 1;
        }
        Self { all, starts }
    }

    /// Whether `word` is one of them, written in any letters.
    pub fn has(&self, word: &[u8]) -> bool {
        let Some(first) = word.first() else { return false };
        self.starts.get(word.len()).is_some_and(|starts| starts >> (first & 31) & 1 == 1)
            && self.all.iter().any(|known| word.eq_ignore_ascii_case(known.as_bytes()))
    }
}

/// Signs that join values, each one before those that it begins with: `<=>`, `<=`, `<`
pub struct Signs {
    all: &'static [&'static [u8]],
    /// Which of them begin with this letter.
    starts: [u64; 128],
}

impl Signs {
    pub const fn new(all: &'static [&'static [u8]]) -> Self {
        let mut starts = [0; 128];
        let mut n = 0;
        while n < all.len() {
            starts[all[n][0] as usize] |= 1 << n;
            n += 1;
        }
        Self { all, starts }
    }

    /// The sign that a text begins with.
    pub fn at(&self, text: &[u8]) -> Option<&'static [u8]> {
        let mut left = *self.starts.get(usize::from(*text.first()?))?;
        while left != 0 {
            let sign = self.all[left.trailing_zeros() as usize];
            if text.starts_with(sign) {
                return Some(sign);
            }
            left &= left - 1;
        }
        None
    }

    pub fn has(&self, sign: &[u8]) -> bool {
        self.at(sign).is_some_and(|known| known.len() == sign.len())
    }
}

#[cfg(test)]
mod tests {
    use super::{Signs, Words};

    #[test]
    fn knows_its_words_in_any_letters() {
        const SOME: Words = Words::new(&["alert", "__proto__", "$_GET", "a234567890123456789012345678901"]);
        for word in ["alert", "ALERT", "__Proto__", "$_get", "a234567890123456789012345678901"] {
            assert!(SOME.has(word.as_bytes()), "{word}");
        }
        for word in ["", "a", "alerts", "elert", "alerT ", "_proto___", "a2345678901234567890123456789012"] {
            assert!(!SOME.has(word.as_bytes()), "{word}");
        }
    }

    #[test]
    fn takes_the_longest_sign() {
        const SOME: Signs = Signs::new(&[b"<=>", b"<=", b"=>", b"<", b"="]);
        for (text, sign) in [("<=>1", "<=>"), ("<=1", "<="), ("<", "<"), ("<>", "<"), ("==", "=")] {
            assert_eq!(SOME.at(text.as_bytes()), Some(sign.as_bytes()), "{text}");
        }
        assert!(["", "a<", ">", "\u{e9}"].iter().all(|text| SOME.at(text.as_bytes()).is_none()));
        assert!(SOME.has(b"<=") && !SOME.has(b"==") && !SOME.has(b""));
    }
}
