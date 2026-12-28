//! JSON bodies. `{"a":[{"b":1}]}` becomes the argument `json.a.array_0.b`, the name ModSecurity 3 gives it.
use super::Result;

/// Every value repeats the keys around it, so a small body could turn into gigabytes. All names and values together may
/// take this many times the size of the body, or `LEAST` bytes.
const GROWTH: usize = 8;
const LEAST: usize = 1 << 16;

pub const TOO_DEEP: &str = "JSON: nested too deep";
pub const TOO_LONG: &str = "JSON: the names are too long for a body of this size";

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    path: Vec<u8>,
    text: Vec<u8>,
    /// What values and their names may still take, and the names of objects and arrays.
    left: [usize; 2],
    each: &'a mut Each<'a>,
}

/// Receives the path of a value and the value, or no value for a key that holds an object or an array.
pub type Each<'a> = dyn FnMut(&[u8], Option<&[u8]>) -> Result + 'a;

/// Calls `each` for every value and every key. At most `depth` levels are accepted.
pub fn parse<'a>(s: &'a [u8], depth: usize, each: &'a mut Each<'a>) -> Result {
    if std::str::from_utf8(s).is_err() {
        return Err("JSON: the text is not UTF-8");
    }
    let left = [s.len().saturating_mul(GROWTH).max(LEAST); 2];
    let mut p = Parser { s, i: 0, path: b"json".to_vec(), text: Vec::new(), left, each };
    p.value(depth)?;
    p.space();
    if p.i == s.len() { Ok(()) } else { Err("JSON: data after the end of the document") }
}

/// Takes `size` from what is left.
fn charge(left: &mut usize, size: usize) -> Result {
    *left = left.checked_sub(size).ok_or(TOO_LONG)?;
    Ok(())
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

    fn emit(&mut self, value: std::ops::Range<usize>) -> Result {
        charge(&mut self.left[0], self.path.len() + value.len())?;
        (self.each)(&self.path, Some(&self.s[value]))
    }

    fn value(&mut self, depth: usize) -> Result {
        self.space();
        let start = self.i;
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
                charge(&mut self.left[0], self.path.len() + self.text.len())?;
                (self.each)(&self.path, Some(&self.text))
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                self.emit(start..self.i)
            }
            _ => {
                let rest = &self.s[self.i..];
                let word = [&b"true"[..], b"false", b"null"].into_iter().find(|w| rest.starts_with(w)).ok_or("JSON: invalid value")?;
                self.i += word.len();
                self.emit(start..if word == b"null" { start } else { self.i })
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
            self.string()?;
            self.path.push(b'.');
            self.path.extend_from_slice(&self.text);
            if !self.eat(b':') {
                return Err("JSON: a colon is missing");
            }
            self.space();
            if matches!(self.s.get(self.i), Some(b'{' | b'[')) {
                charge(&mut self.left[1], self.path.len())?;
                (self.each)(&self.path, None)?;
            }
            self.value(depth)?;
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
            self.path.extend_from_slice(b".array_");
            self.path.extend_from_slice(index.to_string().as_bytes());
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
        parse(s.as_bytes(), 8, &mut |n, v| {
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
        assert!(parse(b"\"\xc0\xa7\"", 8, &mut |_, _| Ok(())).is_err());
    }

    #[test]
    fn refuses_names_that_grow_out_of_proportion() {
        // Every value takes a few bytes of the body, and a thousand of memory.
        let body = |leaf: &str, n: usize| format!("{{\"{}\":[{}{leaf}]}}", "k".repeat(1000), format!("{leaf},").repeat(n - 1));
        for leaf in ["1", "{\"a\":[]}"] {
            assert!(run(&body(leaf, 60)).is_ok(), "{leaf}");
            assert!(run(&body(leaf, 600)).is_err(), "{leaf}");
        }
    }
}
