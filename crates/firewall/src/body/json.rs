//! JSON bodies. `{"a":[{"b":1}]}` becomes the argument `json.a.array_0.b`, the name ModSecurity 3 gives it.
use super::Result;
use std::{
    borrow::Cow,
    collections::HashSet,
    hash::{BuildHasher, Hash, Hasher, RandomState},
};

/// Every value repeats the keys around it, so a small body could turn into gigabytes. All names and values together may
/// take this many times the size of the body, or `LEAST` bytes. Behind that a long name is told by its last part alone.
const GROWTH: usize = 8;
const LEAST: usize = 1 << 16;

pub const TOO_DEEP: &str = "JSON: nested too deep";
pub const TOO_LONG: &str = "JSON: the names are too long for a body of this size";

/// Whether this says that the rest was not read because it was too much, and not because of a mistake in it.
pub fn is_too_much(why: &str) -> bool {
    [super::TOO_MANY, super::TOO_BIG, TOO_DEEP, TOO_LONG].contains(&why)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    path: Vec<u8>,
    /// Where the last part of it begins.
    last: usize,
    text: Vec<u8>,
    /// What values and their names may still take, and the names of objects and arrays.
    left: [usize; 2],
    /// The next value is one of many in an array, and only a text or something with values of its own is told.
    is_plain: bool,
    /// Every value is told, because somebody has written rules of their own for them.
    is_whole: bool,
    /// How many values were told, and which ones, by a hash.
    told: usize,
    names: HashSet<u64>,
    keys: RandomState,
    each: &'a mut Each<'a>,
}

/// Receives the path of a value and the value, or no value for a key that holds an object or an array.
pub type Each<'a> = dyn FnMut(&[u8], Option<&[u8]>) -> Result + 'a;

/// So many numbers of an array are told. Vectors and measurements have thousands, and no attack is written in digits.
const NUMBERS: usize = 16;

/// So many values of a document are told, whatever they are. Behind them the same names come again and again, for each row of a table, and
/// some values are not told a second time: a number or an identifier under a name that is known, and a word that has been there before.
const VALUES: usize = 1000;
/// Longer words may be something else.
const WORD: usize = 64;

/// Calls `each` for every value and every key. If `is_whole` is not set, that leaves out what no rule of OWASP finds anything in: most
/// numbers of a long array, and values that come again. At most `depth` levels are accepted.
pub fn parse<'a>(s: &'a [u8], depth: usize, is_whole: bool, each: &'a mut Each<'a>) -> Result {
    let mut p = Parser::new(s, is_whole, each)?;
    p.value(depth)?;
    p.space();
    if p.i == s.len() { Ok(()) } else { Err(MORE) }
}

/// The same for documents that follow each other, as in lines of JSON. An error comes with the place up to which all was told. That is in front
/// of a text with a mistake in it, and in front of a name whose value cannot be read.
pub fn parse_all<'a>(s: &'a [u8], depth: usize, is_whole: bool, each: &'a mut Each<'a>) -> std::result::Result<(), (&'static str, usize)> {
    let mut p = Parser::new(s, is_whole, each).map_err(|why| (why, 0))?;
    loop {
        p.value(depth).map_err(|why| (why, p.i.min(s.len())))?;
        let end = p.i;
        while s.get(p.i).is_some_and(|byte| super::guess::is_blank(*byte)) {
            p.i += 1;
        }
        match s.get(p.i) {
            None => return Ok(()),
            // Without a blank only an object can follow: `{}{}` are two documents, `{}"x"` is a mistake.
            Some(byte) if end == p.i && *byte != b'{' => return Err((MORE, end)),
            Some(_) => {}
        }
        p.path.truncate(ROOT.len());
        p.last = 0;
    }
}

/// Takes a name and its value from what is left, and returns the name to tell: `json.a.array_0.b`, or `json.b` once nothing is left. The last
/// part stands in the body itself, so all of them together are never longer than a few times the body. `is_whole`: somebody has written rules
/// for these names, so they stay as they are.
fn charge<'p>(left: &mut usize, path: &'p [u8], last: usize, value: usize, is_whole: bool) -> Result<Cow<'p, [u8]>> {
    match left.checked_sub(path.len() + value) {
        Some(rest) => *left = rest,
        None if is_whole => return Err(TOO_LONG),
        None if last > 0 => return Ok([ROOT, b".", &path[last..]].concat().into()),
        None => {}
    }
    Ok(path.into())
}

const ROOT: &[u8] = b"json";
const MORE: &str = "JSON: data after the end of the document";

impl<'a> Parser<'a> {
    fn new(s: &'a [u8], is_whole: bool, each: &'a mut Each<'a>) -> Result<Self> {
        if std::str::from_utf8(s).is_err() {
            return Err("JSON: the text is not UTF-8");
        }
        let left = [s.len().saturating_mul(GROWTH).max(LEAST); 2];
        Ok(Self {
            s,
            i: 0,
            path: ROOT.to_vec(),
            last: 0,
            text: Vec::new(),
            left,
            is_plain: false,
            is_whole,
            told: 0,
            names: HashSet::new(),
            keys: RandomState::new(),
            each,
        })
    }
}

/// Whether this can only be a number of some kind, such as a UUID or a sum. No command and no keyword is written like that.
fn is_identifier(text: &[u8]) -> bool {
    text.iter().any(u8::is_ascii_digit)
        && text.iter().all(|byte| byte.is_ascii_hexdigit() || *byte == b'-')
        && !text.windows(2).any(|two| two == b"--")
}

impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        self.space();
        let found = self.s.get(self.i) == Some(&b);
        self.i += usize::from(found);
        found
    }

    fn emit(&mut self, value: std::ops::Range<usize>, is_plain: bool) -> Result {
        if is_plain && !self.is_whole || self.is_repeated(None) {
            return Ok(());
        }
        let name = charge(&mut self.left[0], &self.path, self.last, value.len(), self.is_whole)?;
        (self.each)(&name, Some(&self.s[value]))
    }

    /// Whether a value of no interest may be left out: many were told, and one with this name was among them, or this word under this name.
    /// Names that differ only in their digits are the same name.
    fn is_repeated(&mut self, word: Option<&[u8]>) -> bool {
        self.told += 1;
        if self.is_whole || self.told <= VALUES / 2 {
            return false;
        }
        let mut hasher = self.keys.build_hasher();
        self.path.split(u8::is_ascii_digit).filter(|part| !part.is_empty()).for_each(|part| hasher.write(part));
        word.hash(&mut hasher);
        !self.names.insert(hasher.finish()) && self.told > VALUES
    }

    fn value(&mut self, depth: usize) -> Result {
        self.space();
        let start = self.i;
        let is_plain = std::mem::take(&mut self.is_plain);
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                self.object(depth.checked_sub(1).ok_or(TOO_DEEP)?)
            }
            Some(b'[') => {
                self.i += 1;
                self.array(depth.checked_sub(1).ok_or(TOO_DEEP)?)
            }
            Some(b'"') => {
                self.string()?;
                let is_word = self.text.len() <= WORD && self.text.iter().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(byte));
                if is_word {
                    let text = std::mem::take(&mut self.text);
                    let is_repeated = self.is_repeated(Some(&text).filter(|text| !is_identifier(text)).map(|text| &text[..]));
                    self.text = text;
                    if is_repeated {
                        return Ok(());
                    }
                }
                let name = charge(&mut self.left[0], &self.path, self.last, self.text.len(), self.is_whole)?;
                (self.each)(&name, Some(&self.text))
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                self.emit(start..self.i, is_plain)
            }
            _ => {
                let rest = &self.s[self.i..];
                let word = [&b"true"[..], b"false", b"null"].into_iter().find(|w| rest.starts_with(w)).ok_or("JSON: invalid value")?;
                self.i += word.len();
                self.emit(start..if word == b"null" { start } else { self.i }, is_plain)
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result {
        if self.eat(b'}') {
            return Ok(());
        }
        let base = self.path.len();
        loop {
            self.space();
            if self.s.get(self.i) != Some(&b'"') {
                return Err("JSON: a key is missing");
            }
            let start = self.i;
            self.string()?;
            self.path.push(b'.');
            self.last = self.path.len();
            self.path.extend_from_slice(&self.text);
            if !self.eat(b':') {
                self.i = start;
                return Err("JSON: a colon is missing");
            }
            self.space();
            let is_told = matches!(self.s.get(self.i), Some(b'{' | b'['));
            if is_told {
                let name = charge(&mut self.left[1], &self.path, self.last, 0, self.is_whole)?;
                (self.each)(&name, None)?;
            }
            // Without a value nobody has heard of the name.
            self.value(depth).inspect_err(|_| self.i = if is_told { self.i } else { start })?;
            self.path.truncate(base);
            if !self.eat(b',') {
                return if self.eat(b'}') { Ok(()) } else { Err("JSON: an object is not closed") };
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result {
        if self.eat(b']') {
            return Ok(());
        }
        let base = self.path.len();
        for index in 0usize.. {
            self.last = self.path.len() + 1;
            self.path.extend_from_slice(b".array_");
            self.path.extend_from_slice(index.to_string().as_bytes());
            self.is_plain = index >= NUMBERS;
            self.value(depth)?;
            self.path.truncate(base);
            if !self.eat(b',') {
                break;
            }
        }
        if self.eat(b']') { Ok(()) } else { Err("JSON: an array is not closed") }
    }

    fn number(&mut self) -> Result {
        let digits = |p: &mut Self| {
            let start = p.i;
            while p.s.get(p.i).is_some_and(u8::is_ascii_digit) {
                p.i += 1;
            }
            if p.i > start { Ok(p.i - start) } else { Err("JSON: invalid number") }
        };
        self.i += usize::from(self.s[self.i] == b'-');
        let leading_zero = self.s.get(self.i) == Some(&b'0');
        if digits(self)? > 1 && leading_zero {
            return Err("JSON: invalid number");
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            digits(self)?;
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            self.i += usize::from(matches!(self.s.get(self.i), Some(b'+' | b'-')));
            digits(self)?;
        }
        Ok(())
    }

    /// Reads the string at the quote into `text`.
    fn string(&mut self) -> Result {
        let start = self.i;
        self.read_string().inspect_err(|_| self.i = start)
    }

    fn read_string(&mut self) -> Result {
        self.i += 1;
        self.text.clear();
        loop {
            let rest = &self.s[self.i..];
            let run = rest.iter().position(|b| matches!(b, b'"' | b'\\' | 0..=0x1f)).ok_or("JSON: a string is not closed")?;
            self.text.extend_from_slice(&rest[..run]);
            self.i += run + 1;
            match rest[run] {
                b'"' => return Ok(()),
                b'\\' => self.escape()?,
                _ => return Err("JSON: control character in a string"),
            }
        }
    }

    fn escape(&mut self) -> Result {
        const BAD: &str = "JSON: invalid escape";
        let c = *self.s.get(self.i).ok_or(BAD)?;
        self.i += 1;
        self.text.push(match c {
            b'"' | b'\\' | b'/' => c,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let mut code = self.unit().ok_or(BAD)?;
                if (0xd800..0xdc00).contains(&code) && self.s[self.i..].starts_with(b"\\u") {
                    let back = self.i;
                    self.i += 2;
                    match self.unit().ok_or(BAD)? {
                        low @ 0xdc00..=0xdfff => code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00),
                        _ => self.i = back,
                    }
                }
                let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                self.text.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                return Ok(());
            }
            _ => return Err(BAD),
        });
        Ok(())
    }

    fn unit(&mut self) -> Option<u32> {
        let digits = self.s.get(self.i..self.i + 4)?;
        self.i += 4;
        digits.iter().try_fold(0, |v, d| Some(v << 4 | (*d as char).to_digit(16)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Result<Vec<String>> {
        let mut got = Vec::new();
        parse(s.as_bytes(), 8, false, &mut |n, v| {
            got.push(format!("{}={}", n.escape_ascii(), v.map_or("..".into(), |v| String::from_utf8_lossy(v))));
            Ok(())
        })?;
        Ok(got)
    }

    #[test]
    fn names_every_value() {
        let got = run(r#" {"a":[{"b":1},"x\u0041\n",null],"c":{"d":-1.5e3},"e":true,"f":{},"g":[ ]} "#).unwrap();
        let first = ["json.a=..", "json.a.array_0.b=1", "json.a.array_1=xA\n", "json.a.array_2=", "json.c=..", "json.c.d=-1.5e3"];
        assert_eq!(got, [&first[..], &["json.e=true", "json.f=..", "json.g=.."]].concat());
        assert_eq!(run(r#""\ud83d\ude00""#).unwrap(), ["json=\u{1f600}"]);
    }

    #[test]
    fn refuses_what_is_not_json() {
        for bad in ["", "{", "[1,]", "{\"a\"}", "{a:1}", "01", "1 2", "\"a", "tru", "\"\\x\"", "[[[[[[[[[1]]]]]]]]]", "\"\n\""] {
            assert!(run(bad).is_err(), "{bad}");
        }
        assert!(parse(b"\"\xc0\xa7\"", 8, false, &mut |_, _| Ok(())).is_err());
    }

    #[test]
    fn names_that_grow_out_of_proportion_are_told_by_their_end() {
        // Every value takes a few bytes of the body, and a thousand of memory.
        let body = |leaf: &str, n: usize| format!("{{\"{}\":[{}{leaf}]}}", "k".repeat(1000), format!("{leaf},").repeat(n - 1));
        for leaf in ["\"1\"", "{\"a\":[]}"] {
            let (few, many) = (run(&body(leaf, 60)).unwrap(), run(&body(leaf, 600)).unwrap());
            assert!(few.last().unwrap().len() > 1000 && many.len() >= 600, "{leaf}");
            assert!(many.iter().map(String::len).sum::<usize>() < 3 * LEAST, "{leaf}");
            assert!(many.last().unwrap().starts_with(if leaf.len() > 3 { "json.a" } else { "json.array_599" }), "{leaf}");
            // Whoever has written a rule for a name must not miss it.
            assert_eq!(parse(body(leaf, 600).as_bytes(), 8, true, &mut |_, _| Ok(())), Err(TOO_LONG));
        }
        // Only the first of many numbers are told, so they cost nothing.
        assert_eq!(run(&body("1", 600)).unwrap().len(), 1 + NUMBERS);
    }

    #[test]
    fn of_a_long_table_only_texts_are_told() {
        let rows = |n: usize| (0..n).map(|i| format!("{{\"id\":{i},\"kind\":\"chair\",\"note\":\"a b\"}}")).collect::<Vec<_>>().join(",");
        let count = |rest: &str, what: &str| {
            let got = run(&format!("[{}{rest}]", rows(3000))).unwrap();
            got.iter().filter(|line| line.contains(what)).count()
        };
        assert_eq!(count("", ".note=a b"), 3000);
        assert!((1..1000).contains(&count("", ".kind=chair")) && (1..1000).contains(&count("", ".id=")));
        // A name that was not there before is told, and so is its value.
        assert_eq!(count(",{\"other\":7}", ".other=7"), 1);
        assert_eq!(count(",{\"kind\":\"chair; id\"}", "chair; id"), 1);
    }

    #[test]
    fn reads_documents_one_after_the_other() {
        let mut got = Vec::new();
        let mut run = |text: &[u8]| {
            got.clear();
            let result = parse_all(text, 8, false, &mut |name, value| {
                got.push(format!("{}={}", name.escape_ascii(), value.unwrap_or(b"..").escape_ascii()));
                Ok(())
            });
            (result, got.join(" "))
        };
        assert_eq!(run(b"{\"a\":1}\n{\"b\":2}\n"), (Ok(()), "json.a=1 json.b=2".into()));
        assert_eq!(run(b"\x1e{\"a\":1}".trim_ascii_start().strip_prefix(b"\x1e").unwrap()).0, Ok(()));
        assert_eq!(run(b"{\"a\":1}{\"b\":2}"), (Ok(()), "json.a=1 json.b=2".into()));
        assert_eq!(run(b"{}\"&q=bar\"").0, Err((MORE, 2)));
        // What came before a mistake has been read, and the place of the mistake is known.
        let (result, got) = run(b"{\"a\":1} and more");
        assert_eq!((result, &*got), (Err(("JSON: invalid value", 8)), "json.a=1"));
    }
}
