//! Finds SQL injection in a value.
//!
//! A value is cut into tokens, and what means the same is folded together: `1+1` is a number, `a, b, c` is a name. The kinds of the
//! first five tokens left are the fingerprint, and a value is an injection when its fingerprint is on the list. The value is read as
//! it is, and as if it went on inside a quoted text.
use crate::bytes::ByteSet;
use memchr::{memchr, memmem};
use std::sync::LazyLock;

// The kinds of tokens. A bracket, a comma, a semicolon, a colon, a dot and a backslash are their own kind.
// k word of a statement   U UNION      B GROUP BY and such   E start of a statement   t type           f function   n name
// 1 number                v variable   s text                o operator               & AND, OR, XOR   c comment    A COLLATE
// T IF, WAITFOR and such  ? unknown    X only there to fool a filter
const FINGERPRINT: usize = 5;

/// Texts are cut to this length: no word on the list is longer.
const LONGEST: usize = 31;

static WORDS: LazyLock<Words> = LazyLock::new(|| Words::new(include_str!("words.txt")));
/// Five kinds in capitals and a new line each.
static FINGERPRINTS: &[u8] = include_bytes!("fingerprints.txt");
static LISTED: LazyLock<Index> = LazyLock::new(|| Index::new(FINGERPRINTS.as_chunks().0.iter().map(line_hash)));

const WHITE: ByteSet = ByteSet::of(b" \t\n\x0b\x0c\r\xa0\0");
const ENDS_WORD: ByteSet = ByteSet::of(b"[]{}<>:\\?=@!#~+-*/&|^%(),';\"").union(WHITE);
const ENDS_VARIABLE: ByteSet = ByteSet::of(b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"\0");

/// Finds things in a list by their hash.
struct Index {
    /// One more than the place in the list, or 0. At least half of the slots are free.
    slots: Vec<u16>,
}

impl Index {
    fn new(hashes: impl ExactSizeIterator<Item = u64>) -> Self {
        let mut slots = vec![0; (hashes.len() * 2).next_power_of_two()];
        let mask = slots.len() - 1;
        for (n, hash) in hashes.enumerate() {
            let mut at = hash as usize & mask;
            while slots[at] != 0 {
                at = (at + 1) & mask;
            }
            slots[at] = n as u16 + 1;
        }
        Self { slots }
    }

    fn find(&self, hash: u64, is: impl Fn(usize) -> bool) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let mut at = hash as usize & mask;
        while let Some(n) = usize::from(self.slots[at]).checked_sub(1) {
            if is(n) {
                return Some(n);
            }
            at = (at + 1) & mask;
        }
        None
    }
}

fn hash(parts: impl Iterator<Item = u64>) -> u64 {
    parts.fold(0, |h: u64, part| (h.rotate_left(23) ^ part).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 32
}

fn line_hash(&[a, b, c, d, e, _]: &[u8; FINGERPRINT + 1]) -> u64 {
    hash([u64::from_le_bytes([a, b, c, d, e, 0, 0, 0])].into_iter())
}

/// The words with a meaning of their own.
struct Words {
    list: Vec<(Key, u8)>,
    index: Index,
    /// Which beginnings and lengths occur. This is all it takes to pass over most words.
    likely: [u64; 128],
}

/// A word in capitals, with its length at the end.
type Key = [u8; LONGEST + 1];

impl Words {
    fn new(text: &str) -> Self {
        let words = text.lines().flat_map(|line| line[2..].split(',').map(|word| (word.as_bytes(), line.as_bytes()[0])));
        let mut likely = [0; 128];
        for (word, _) in words.clone() {
            let bit = Self::bit(word, word.len());
            likely[bit / 64] |= 1 << (bit % 64);
        }
        let list: Vec<_> = words.map(|(word, kind)| (Self::key(word), kind)).collect();
        Self { index: Index::new(list.iter().map(|(key, _)| Self::key_hash(key))), list, likely }
    }

    fn bit(start: &[u8], len: usize) -> usize {
        // The space behind a single letter is the one between two words.
        let letter = |n: usize| usize::from(start.get(n).map_or(b' ', |b| b | 0x20));
        (letter(0) * 0x9e5 + letter(1) * 0x3b + len * 0x1f3) % (128 * 64)
    }

    /// Whether a word of this length that starts like this can be on the list.
    fn is_likely(&self, start: &[u8], len: usize) -> bool {
        let bit = Self::bit(start, len);
        self.likely[bit / 64] >> (bit % 64) & 1 == 1
    }

    fn key(word: &[u8]) -> Key {
        let mut key = [0; LONGEST + 1];
        key[..word.len()].copy_from_slice(word);
        key.make_ascii_uppercase();
        key[LONGEST] = word.len() as u8;
        key
    }

    fn key_hash(key: &Key) -> u64 {
        hash(key.as_chunks().0.iter().map(|part| u64::from_le_bytes(*part)))
    }

    /// The word as it is on the list, and its kind.
    fn get(&self, word: &[u8]) -> Option<(&[u8], u8)> {
        if word.len() > LONGEST || !self.is_likely(word, word.len()) {
            return None;
        }
        let key = Self::key(word);
        let (found, kind) = &self.list[self.index.find(Self::key_hash(&key), |n| self.list[n].0 == key)?];
        Some((&found[..word.len()], *kind))
    }
}

/// What a word is to a database: a function, an operator, and so on.
pub fn kind(word: &[u8]) -> Option<u8> {
    WORDS.get(word).map(|(_, kind)| kind)
}

#[derive(Clone, Copy, Default)]
struct Token<'a> {
    kind: u8,
    /// The quotes around a text, or 0 where there is none.
    open: u8,
    close: u8,
    text: &'a [u8],
}

impl Token<'_> {
    fn is(&self, word: &[u8]) -> bool {
        self.text.eq_ignore_ascii_case(word)
    }

    fn is_unary(&self) -> bool {
        self.kind == b'o' && (matches!(self.text, b"+" | b"-" | b"!" | b"~" | b"!!") || self.is(b"NOT"))
    }
}

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    /// The quote that the value is taken to start behind, or 0.
    quote: u8,
    mysql: bool,
    tokens: usize,
    /// Whether MySQL sees comments elsewhere.
    differs: bool,
}

impl<'a> Reader<'a> {
    /// The next `n` bytes as a token.
    fn take(&mut self, kind: u8, n: usize) -> Token<'a> {
        let text = &self.s[self.at..self.at + n];
        self.at += n;
        Token { kind, text: &text[..n.min(LONGEST)], ..Token::default() }
    }

    /// The text `skip` bytes further on, up to `end`, which is as long as `close`. Without an end it is all the rest.
    fn text(&mut self, skip: usize, end: Option<usize>, close: usize, mark: u8) -> Token<'a> {
        self.at += skip;
        let token = self.take(b's', end.unwrap_or(self.s.len() - self.at));
        self.at += if end.is_some() { close } else { 0 };
        Token { open: mark, close: if end.is_some() { mark } else { 0 }, ..token }
    }

    /// A text behind `skip` bytes. The quote in it is written twice or behind a backslash.
    fn quoted(&mut self, skip: usize, quote: u8) -> Token<'a> {
        let s = &self.s[self.at + skip..];
        let mut from = 0;
        let end = loop {
            let Some(end) = memchr(quote, &s[from..]).map(|n| from + n) else { break None };
            if s[..end].iter().rev().take_while(|b| **b == b'\\').count() % 2 == 1 {
                from = end + 1;
            } else if s.get(end + 1) == Some(&quote) {
                from = end + 2;
            } else {
                break Some(end);
            }
        };
        let token = self.text(skip, end, 1, quote);
        Token { open: if skip > 0 { quote } else { 0 }, ..token }
    }

    /// A name in backquotes.
    fn name(&mut self) -> Token<'a> {
        let token = self.quoted(1, b'`');
        Token { kind: if kind(token.text) == Some(b'f') { b'f' } else { b'n' }, ..token }
    }

    fn word(&mut self) -> Token<'a> {
        let s = &self.s[self.at..];
        let mut n = 0;
        while n < s.len() && !ENDS_WORD.has(s[n]) {
            // SELECT.1 and SELECT`a` start with a word of their own. Looking for it on the way keeps a long row of them cheap.
            if n < LONGEST
                && matches!(s[n], b'.' | b'`')
                && let Some(kind) = kind(&s[..n]).filter(|k| *k != b'n')
            {
                return self.take(kind, n);
            }
            n += 1;
        }
        self.take(if n > LONGEST { b'n' } else { kind(&s[..n]).unwrap_or(b'n') }, n)
    }

    /// A number, or nothing for `1e`, which databases pass over.
    fn number(&mut self) -> Option<Token<'a>> {
        let s = &self.s[self.at..];
        let at = |n: usize| s.get(n).copied().unwrap_or(0);
        let count = |from: usize, digits: fn(&u8) -> bool| s[from..].iter().take_while(|b| digits(b)).count();
        let base: Option<fn(&u8) -> bool> = match (s[0], at(1)) {
            (b'0', b'x' | b'X') => Some(u8::is_ascii_hexdigit),
            (b'0', b'b' | b'B') => Some(|b| matches!(b, b'0' | b'1')),
            _ => None,
        };
        if let Some(digits) = base {
            let n = count(2, digits);
            return Some(self.take(if n == 0 { b'n' } else { b'1' }, 2 + n));
        }
        let mut n = count(0, u8::is_ascii_digit);
        if at(n) == b'.' {
            n += 1 + count(n + 1, u8::is_ascii_digit);
            if n == 1 {
                return Some(self.take(b'.', 1));
            }
        }
        let mut whole = true;
        if matches!(at(n), b'e' | b'E') {
            n += 1 + usize::from(matches!(at(n + 1), b'+' | b'-'));
            let exponent = count(n, u8::is_ascii_digit);
            n += exponent;
            whole = exponent > 0;
        }
        // Oracle ends some numbers with a letter. In 1fUNION a word follows it.
        if matches!(at(n), b'd' | b'D' | b'f' | b'F') && (WHITE.has(at(n + 1)) || matches!(at(n + 1), b';' | b'u' | b'U')) {
            n += 1;
        }
        let token = self.take(b'1', n);
        whole.then_some(token)
    }

    /// `$1,000.50`, or a text between two marks: `$$text$$`, `$mark$text$mark$`.
    fn dollar(&mut self) -> Token<'a> {
        let s = &self.s[self.at..];
        let digits = s[1..].iter().take_while(|b| b.is_ascii_digit() || matches!(b, b'.' | b',')).count();
        if digits == 1 && s[1] == b'.' {
            return self.word();
        }
        if digits > 0 {
            return self.take(b'1', 1 + digits);
        }
        let mark = 2 + s[1..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
        if s.get(mark - 1) != Some(&b'$') {
            return self.take(b'n', 1);
        }
        self.text(mark, memmem::find(&s[mark..], &s[..mark]), mark, b'$')
    }

    /// `q'(text)'`, `skip` bytes further on.
    fn oracle(&mut self, skip: usize) -> Token<'a> {
        let s = &self.s[self.at + skip..];
        let close = match s {
            [b'q' | b'Q', b'\'', open @ b'!'..=0x7f, ..] => match open {
                b'(' => b')',
                b'[' => b']',
                b'{' => b'}',
                b'<' => b'>',
                same => *same,
            },
            _ => return self.word(),
        };
        self.text(skip + 3, memmem::find(&s[3..], &[close, b'\'']), 2, b'q')
    }

    /// `b'01'` and `x'1F'`.
    fn bits(&mut self, digits: fn(&u8) -> bool) -> Token<'a> {
        let s = &self.s[self.at..];
        let end = 2 + s.iter().skip(2).take_while(|b| digits(b)).count();
        if s.get(1) == Some(&b'\'') && s.get(end) == Some(&b'\'') { self.take(b'1', end + 1) } else { self.word() }
    }

    fn line_comment(&mut self) -> Token<'a> {
        let end = memchr(b'\n', &self.s[self.at..]);
        let token = self.take(b'c', end.unwrap_or(self.s.len() - self.at));
        self.at += usize::from(end.is_some());
        token
    }

    fn comment(&mut self) -> Token<'a> {
        let s = &self.s[self.at..];
        let end = memmem::find(&s[2..], b"*/");
        // A comment in a comment, and one that MySQL runs, are there to fool a filter.
        let trick = s.get(2) == Some(&b'!') || end.is_some_and(|n| memmem::find(&s[2..n + 3], b"/*").is_some());
        self.take(if trick { b'X' } else { b'c' }, end.map_or(s.len(), |n| n + 4))
    }

    fn operator(&mut self) -> Token<'a> {
        let s = &self.s[self.at..];
        if s.starts_with(b"<=>") {
            self.take(b'o', 3)
        } else if let Some(kind) = s.get(..2).and_then(kind) {
            self.take(kind, 2)
        } else {
            self.take(if s[0] == b':' && s.len() > 1 { b':' } else { b'o' }, 1)
        }
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let token = self.read()?;
        self.tokens += 1;
        Some(token)
    }

    fn read(&mut self) -> Option<Token<'a>> {
        if self.at == 0 && self.quote != 0 {
            return Some(self.quoted(0, self.quote));
        }
        loop {
            let s = &self.s[self.at..];
            let after = |n: usize| s.get(n).copied().unwrap_or(0);
            let token = match *s.first()? {
                0..=b' ' | 0x7f | 0xa0 => {
                    self.at += 1;
                    continue;
                }
                b'0'..=b'9' | b'.' => match self.number() {
                    Some(token) => token,
                    None => continue,
                },
                quote @ (b'\'' | b'"') => self.quoted(1, quote),
                b'`' => self.name(),
                own @ (b'(' | b')' | b',' | b';' | b'{' | b'}') => self.take(own, 1),
                b'%' | b'+' | b'^' | b'~' => self.take(b'o', 1),
                b'!' | b'&' | b'*' | b':' | b'<' | b'=' | b'>' | b'|' => self.operator(),
                b'?' | b']' => self.take(b'?', 1),
                b'[' => self.take(b'n', memchr(b']', s).map_or(s.len(), |n| n + 1)),
                b'\\' if after(1) == b'N' => self.take(b'1', 2),
                b'\\' => self.take(b'\\', 1),
                b'/' if after(1) == b'*' => self.comment(),
                b'/' => self.take(b'o', 1),
                b'-' if after(1) == b'-' && WHITE.has(after(2)) => self.line_comment(),
                b'-' if after(1) == b'-' && !self.mysql => {
                    self.differs = true;
                    self.line_comment()
                }
                b'-' => self.take(b'o', 1),
                b'#' if self.mysql => self.line_comment(),
                b'#' => {
                    self.differs = true;
                    self.take(b'o', 1)
                }
                b'$' => self.dollar(),
                b'@' => {
                    self.at += 1 + usize::from(after(1) == b'@');
                    let rest = &self.s[self.at..];
                    let token = match rest.first() {
                        Some(b'`') => self.name(),
                        Some(&quote @ (b'\'' | b'"')) => self.quoted(1, quote),
                        _ => self.take(b'v', rest.iter().position(|b| ENDS_VARIABLE.has(*b)).unwrap_or(rest.len())),
                    };
                    Token { kind: b'v', ..token }
                }
                b'e' | b'E' | b'n' | b'N' if after(1) == b'\'' && s.len() > 2 => self.quoted(2, b'\''),
                b'n' | b'N' => self.oracle(1),
                b'q' | b'Q' => self.oracle(0),
                b'u' | b'U' if s[1..].starts_with(b"&'") => {
                    self.at += 2;
                    let token = self.quoted(1, b'\'');
                    Token { open: b'u', ..token }
                }
                b'b' | b'B' => self.bits(|b| matches!(b, b'0' | b'1')),
                b'x' | b'X' => self.bits(u8::is_ascii_hexdigit),
                _ => self.word(),
            };
            return Some(token);
        }
    }

    /// Reads tokens and folds them until five are left that say something, and returns how many there are.
    ///
    /// The order of the rules and every step back are part of the method: the list of fingerprints was made with them.
    fn fold(&mut self, t: &mut [Token<'a>; 8]) -> usize {
        // What may stand in front of any expression says nothing.
        t[0] = loop {
            match self.next() {
                Some(token) if matches!(token.kind, b'c' | b'(' | b't') || token.is_unary() => {}
                Some(token) => break token,
                None => return 0,
            }
        };
        // `n` tokens are there, and those before `left` are done.
        let (mut n, mut left, mut more) = (1, 0, true);
        let mut last_comment = None;
        loop {
            if n >= FINGERPRINT {
                let kinds: [u8; FINGERPRINT] = std::array::from_fn(|i| t[i].kind);
                if matches!(&kinds, b"1o(1)" | b"1,(1)" | b"no(n)" | b"no(1)" | b"1),(1" | b"n)o(n") {
                    t[1] = t[FINGERPRINT];
                    (n, left) = (if n > FINGERPRINT { 2 } else { 1 }, 0);
                }
            }
            if !more || left >= FINGERPRINT {
                left = n;
                break;
            }
            self.fill(t, &mut n, left + 2, &mut more, &mut last_comment);
            if n < left + 2 {
                left = n;
                continue;
            }
            let (a, b) = (t[left], t[left + 1]);
            match (a.kind, b.kind) {
                (b's', b's') | (b';', b';') => {
                    n -= 1;
                    continue;
                }
                (b'o' | b'&', _) if b.kind == b't' || b.is_unary() => {
                    (n, left) = (n - 1, 0);
                    continue;
                }
                (b'(', _) if b.is_unary() => {
                    (n, left) = (n - 1, left.saturating_sub(1));
                    continue;
                }
                _ => {}
            }
            if let Some(both) = merge(&a, &b) {
                t[left] = both;
                (n, left) = (n - 1, left.saturating_sub(1));
                continue;
            }
            match (a.kind, b.kind) {
                (b';', b'f') if b.text.get(..2).is_some_and(|s| s.eq_ignore_ascii_case(b"IF")) => {
                    t[left + 1].kind = b'T';
                    continue;
                }
                (b'n' | b'v', b'(') if is_function(&a) => {
                    t[left].kind = b'f';
                    continue;
                }
                (b'k', _) if a.is(b"IN") || a.is(b"NOT IN") => {
                    t[left].kind = if b.kind == b'(' { b'o' } else { b'n' };
                    continue;
                }
                (b'o', _) if a.is(b"LIKE") || a.is(b"NOT LIKE") => {
                    let operand = left > 0 && matches!(t[left - 1].kind, b'1' | b's' | b'n' | b'v' | b')');
                    if b.kind == b'(' && !operand {
                        t[left].kind = b'f';
                    }
                }
                (b't', b'n' | b'1' | b't' | b'(' | b'f' | b'v' | b's') => {
                    t[left] = b;
                    (n, left) = (n - 1, 0);
                    continue;
                }
                (b'A', b'n') if b.text.contains(&b'_') => {
                    t[left + 1].kind = b't';
                    left = 0;
                }
                (b'\\', b'o') if matches!(b.text, b"*" | b"/" | b"-" | b"+" | b"%") => {
                    t[left].kind = b'1';
                    left = 0;
                    continue;
                }
                (b'\\', _) => {
                    t[left] = b;
                    (n, left) = (n - 1, 0);
                    continue;
                }
                (b'{', b'n') if b.text.is_empty() => {
                    t[left + 1].kind = b'X';
                    return left + 2;
                }
                (b'{', b'n') => {
                    (n, left) = (n - 2, 0);
                    continue;
                }
                (b'(', b'(') | (b')', b')') | (_, b'}') => {
                    (n, left) = (n - 1, 0);
                    continue;
                }
                _ => {}
            }
            self.fill(t, &mut n, left + 3, &mut more, &mut last_comment);
            if n < left + 3 {
                left = n;
                continue;
            }
            let (a, b, c) = (t[left], t[left + 1], t[left + 2]);
            // What takes the place of all three, and what makes the middle one say nothing.
            let one = match (a.kind, b.kind, c.kind) {
                (b'o', kind, b'o') => kind != b'(',
                (b'&', _, b'&') | (b'n', b'.', b'n') => true,
                (b'1' | b'n', b'o', b'1' | b'n') | (b'v', b'o', b'v' | b'1' | b'n') => true,
                (b'1' | b'n' | b's' | b'v', b',', b'1' | b'n' | b's' | b'v') => true,
                (b'1' | b'n' | b's' | b'v', b'o', b't') => b.text == b"::",
                _ => false,
            };
            let two = match (a.kind, c.kind) {
                (b'E', b'n') if b.kind == b'.' => true,
                (b'E' | b'B' | b',', b'(') | (b'k' | b'E' | b'B' | b',', b'1' | b'n' | b'v' | b's' | b'f') => b.is_unary(),
                _ => false,
            };
            if one || two {
                if two {
                    t[left + 1] = c;
                }
                n -= match (a.kind, c.kind) {
                    (b',', b'1' | b'n' | b'v' | b's') if two => 3,
                    _ if two => 1,
                    _ => 2,
                };
                left = 0;
                continue;
            }
            if (a.kind, b.kind) == (b'f', b'(') && c.kind != b')' && a.is(b"USER") {
                t[left].kind = b'n';
            }
            left += 1;
        }
        if let Some(comment) = last_comment.filter(|_| left < FINGERPRINT) {
            t[left] = comment;
            left += 1;
        }
        left.min(FINGERPRINT)
    }

    /// Reads until there are `wanted` tokens, or one more than a fingerprint has.
    fn fill(&mut self, t: &mut [Token<'a>; 8], n: &mut usize, wanted: usize, more: &mut bool, last_comment: &mut Option<Token<'a>>) {
        while *more && *n <= FINGERPRINT && *n < wanted {
            match self.next() {
                Some(token) if token.kind == b'c' => *last_comment = Some(token),
                Some(token) => {
                    *last_comment = None;
                    t[*n] = token;
                    *n += 1;
                }
                None => *more = false,
            }
        }
    }
}

/// Two words that mean something together, such as `GROUP BY`.
fn merge<'a>(a: &Token, b: &Token) -> Option<Token<'a>> {
    let is_word = |kind| matches!(kind, b'k' | b'n' | b'o' | b'U' | b'f' | b'E' | b'T' | b't');
    let n = a.text.len() + 1 + b.text.len();
    if n > LONGEST || !is_word(a.kind) || !(is_word(b.kind) || b.kind == b'&') || !WORDS.is_likely(a.text, n) {
        return None;
    }
    let mut both = [b' '; LONGEST];
    both[..a.text.len()].copy_from_slice(a.text);
    both[a.text.len() + 1..n].copy_from_slice(b.text);
    WORDS.get(&both[..n]).map(|(text, kind)| Token { kind, text, ..Token::default() })
}

/// Functions that are also used as names. Only a bracket behind them tells.
fn is_function(token: &Token) -> bool {
    const NAMES: [&[u8]; 11] = [
        b"USER_ID",
        b"USER_NAME",
        b"DATABASE",
        b"PASSWORD",
        b"USER",
        b"CURRENT_USER",
        b"CURRENT_DATE",
        b"CURRENT_TIME",
        b"CURRENT_TIMESTAMP",
        b"LOCALTIME",
        b"LOCALTIMESTAMP",
    ];
    NAMES.iter().any(|name| token.is(name))
}

pub type Fingerprint = [u8; FINGERPRINT];

/// Reads the value one way. Returns the fingerprint of an injection, and whether MySQL would read the value differently.
fn read(s: &[u8], quote: u8, mysql: bool) -> (Option<Fingerprint>, bool) {
    let mut reader = Reader { s, at: 0, quote, mysql, tokens: 0, differs: false };
    let mut t = [Token::default(); 8];
    let n = reader.fold(&mut t);
    // An open backquote at the end is a comment to some databases.
    if n > 2 && t[n - 1].kind == b'n' && t[n - 1].open == b'`' && t[n - 1].close == 0 && t[n - 1].text.is_empty() {
        t[n - 1].kind = b'c';
    }
    if t[..n].iter().any(|token| token.kind == b'X') {
        return (Some(*b"X\0\0\0\0"), reader.differs);
    }
    let mut kinds = [0; FINGERPRINT];
    t[..n].iter().zip(&mut kinds).for_each(|(token, kind)| *kind = token.kind);
    let found = is_listed(&kinds) && !is_harmless(s, &kinds[..n], &t, reader.tokens);
    (found.then_some(kinds), reader.differs)
}

fn is_listed(kinds: &Fingerprint) -> bool {
    let mut line = *b"     \n";
    for (to, kind) in line.iter_mut().zip(kinds).filter(|(_, kind)| **kind != 0) {
        *to = kind.to_ascii_uppercase();
    }
    LISTED.find(line_hash(&line), |n| FINGERPRINTS.as_chunks().0[n] == line).is_some()
}

/// Short fingerprints also fit harmless text. This looks at the tokens again.
fn is_harmless(s: &[u8], kinds: &[u8], t: &[Token; 8], tokens: usize) -> bool {
    // SQL Server leaves queries with this word out of its log.
    if kinds.len() > 1 && kinds.ends_with(b"c") && memmem::find(s, b"sp_password").is_some() {
        return false;
    }
    let first = |n: usize| t[n].text.first().copied().unwrap_or(0);
    match kinds {
        [_, b'U'] => tokens == 2,
        [_, _] if first(1) == b'#' => true,
        [b'n', b'c'] => first(1) != b'/',
        [b'1', b'c'] => {
            let behind = &s[t[0].text.len()..];
            let is_cut = matches!(behind, [0..=b' ' | 0x80.., ..]) || behind.starts_with(b"--");
            !(first(1) == b'/' || tokens > 2 || is_cut)
        }
        [_, _] => first(1) == b'-' && t[1].text.len() > 2,
        // Two texts around an operator: only the start and the end of the value may be missing their quotes.
        [b's', b'o' | b'&', b's'] => t[0].open != 0 || t[2].close != 0 || t[0].close != t[2].open,
        b"s&n" | b"n&1" | b"1&1" | b"1&v" | b"1&s" => tokens == 3,
        [_, b'k', _] => !(t[1].text.len() > 4 && t[1].text[..4].eq_ignore_ascii_case(b"INTO")),
        _ => false,
    }
}

/// The fingerprint when the value is an SQL injection. Unused places are 0.
pub fn detect(s: &[u8]) -> Option<Fingerprint> {
    let both = |quote| match read(s, quote, false) {
        (None, true) => read(s, quote, true).0,
        (found, _) => found,
    };
    if s.is_empty() {
        return None;
    }
    both(0).or_else(|| memchr(b'\'', s).and_then(|_| both(b'\''))).or_else(|| memchr(b'"', s).and_then(|_| read(s, b'"', true).0))
}
