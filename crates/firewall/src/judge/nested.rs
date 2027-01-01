//! Texts that hold other texts: GraphQL documents, JSON and base64.
//!
//! An application takes such a value apart before it does anything with it. So what counts is each text in it, not the signs around them.
use crate::transform::base64_decode;
use memchr::{memchr, memchr_iter};
use std::borrow::Cow;

/// Selections within selections of GraphQL. Nobody asks for more.
const DEEPEST: usize = 64;
/// So many signs of base64 hold twelve, and hardly an attack is shorter.
const SHORTEST: usize = 16;

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    texts: Vec<Cow<'a, [u8]>>,
}

/// The texts in a GraphQL document, and its comments: nothing else in it can hold what somebody else would run. Nothing: it is none.
pub fn of_graphql(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    let first = s.iter().position(|c| !c.is_ascii_whitespace())?;
    if s[first] != b'{' && ![&b"query"[..], b"mutation", b"subscription", b"fragment"].iter().any(|word| s[first..].starts_with(word)) {
        return None;
    }
    let mut r = Reader { s, at: first, texts: Vec::new() };
    r.skip();
    while r.at < s.len() {
        r.definition()?;
    }
    Some(r.texts)
}

/// The names and values of a form, or of the query of an address, that is a value itself: `en=click&ep.title=Shoes`. A line is a form of its own.
/// Where a shell would run what stands behind a blank, the name has to stay in front of it: `a=1 id`
pub fn of_form(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    // What begins in one part could end in another one.
    if s.len() < 7
        || memchr::memchr3(b'&', b'\n', b'\r', s).is_none()
        || memchr::memchr(b'=', s).is_none()
        || super::has_pair(s, |a, b| {
            let is_quote = (a == b'\'') | (a == b'"') | (a == b'`') | (a == b'<') | (a == b'\\');
            is_quote | (a == b'$') & ((b == b'(') | (b == b'{')) | (a == b'>') & (b == b'(')
        })
        || matches!(s.last(), Some(b'\'' | b'"' | b'`' | b'<' | b'\\'))
    {
        return None;
    }
    let is_of_address = |c: &u8| c.is_ascii_alphanumeric() || b"/:._~%@+,;-!*".contains(c);
    let (address, form) = match s.iter().position(|c| !is_of_address(c)) {
        Some(at) if s[at] == b'?' => (&s[..at], &s[at + 1..]),
        _ => (&s[..0], s),
    };
    let mut texts = Vec::new();
    let mut count = 0;
    for part in form.split(|c| matches!(c, b'&' | b'\n' | b'\r')).filter(|part| !part.is_empty()) {
        let (name, value) = part.split_at(part.iter().position(|c| *c == b'=')?);
        let is_closed = |open: u8, close: u8| value.iter().filter(|c| **c == open).count() == value.iter().filter(|c| **c == close).count();
        if name.is_empty()
            || !name.iter().all(|c| c.is_ascii_alphanumeric() || b"_.-[]%$~:@".contains(c))
            || !is_closed(b'(', b')')
            || !is_closed(b'[', b']')
            || !is_closed(b'{', b'}')
        {
            return None;
        }
        count += 1;
        // The name of a field, as in list[0][id], holds nothing.
        if name.iter().any(|c| b"%$~:@".contains(c)) {
            texts.push(name.into());
        }
        texts.push(value[1..].into());
        if value.iter().any(|c| matches!(c, b' ' | b'\t' | b'+' | b'%')) {
            let (mut plain, mut inside) = (Vec::new(), Vec::new());
            crate::transform::url_decode(part, &mut plain);
            crate::transform::url_decode(&value[1..], &mut inside);
            if of_json(&inside).is_none() && super::shell::runs(&plain) {
                texts.push(plain.into());
            }
        }
    }
    if !address.is_empty() {
        texts.push(address.into());
    }
    (count > 1).then_some(texts)
}

/// The texts in quotes in what looks like JSON and has a mistake in it, or is written as programs write it: `{id:'a\'b'}`
pub fn of_loose(s: &[u8]) -> Vec<Cow<'_, [u8]>> {
    let mut texts = Vec::new();
    let s = s.trim_ascii_start();
    if !matches!(s.first(), Some(b'{' | b'[')) {
        return texts;
    }
    let mut at = 0;
    while let Some(quote) = s.get(at) {
        at += 1;
        if !matches!(quote, b'"' | b'\'') {
            continue;
        }
        let inside = &s[at..];
        let mut end = 0;
        while let Some(c) = inside.get(end) {
            match c {
                b'\\' => end += 1,
                c if c == quote => break,
                _ => {}
            }
            end += 1;
        }
        // A text that does not end is none.
        let Some(text) = inside.get(..end).filter(|_| end < inside.len()) else { break };
        if text.contains(&b'\\') {
            let mut plain = Vec::with_capacity(text.len());
            crate::transform::Transform::JsDecode.apply(text, &mut plain, None);
            texts.push(plain.into());
        } else {
            texts.push(text.into());
        }
        at += end + 1;
    }
    texts
}

/// Whether a text has only the signs of base64, and enough of them to hold something. Decoders pass over blanks and the ends of lines. The parts of
/// a token for a login stand between dots.
pub fn may_be_base64(s: &[u8]) -> bool {
    let is_part = |c: u8| {
        c.is_ascii_alphanumeric()
            | (c == b'+')
            | (c == b'/')
            | (c == b'-')
            | (c == b'_')
            | (c == b'=')
            | (c == b'.')
            | (c == b' ')
            | (c == b'\r')
            | (c == b'\n')
    };
    s.len() >= SHORTEST && super::first(s, |c| !is_part(c)).is_none()
}

/// The texts that an application finds when it decodes a value in base64, and whether they are the parts of a token for a login. What comes out of an ordinary word or number is no text, and neither is a
/// packed record with some words in it, such as the beacons of advertisers.
pub fn of_base64(s: &[u8]) -> (Vec<Vec<u8>>, bool) {
    if !may_be_base64(s) {
        return (Vec::new(), false);
    }
    // Authorization: Bearer eyJhbGciOi….eyJzdWIiOi….…
    let token = memchr(b' ', s).filter(|at| s[..*at].iter().all(u8::is_ascii_alphabetic)).map(|at| &s[at + 1..]);
    let token = token.filter(|token| memchr_iter(b'.', token).count() >= 2 && memchr(b' ', token).is_none());
    let s = token.unwrap_or(s);
    let is_token = memchr(b'.', s).is_some();
    // /a/PHNjcmlwdD4: each folder of a path may be a text. As a whole it could begin with a slash, too.
    let folders = s.strip_prefix(b"/").map(|path| path.split(|c| *c == b'/')).into_iter().flatten();
    let parts = s.split(|c| *c == b'.').chain(folders.filter(|folder| !folder.contains(&b'.')));
    let decoded = parts.filter(|part| part.len() >= SHORTEST).map(|part| {
        let mut text = Vec::with_capacity(part.len() / 4 * 3 + 3);
        base64_decode(part, true, &mut text);
        text
    });
    (decoded.filter(|text| is_text(text)).collect(), is_token)
}

/// What programs in Java, JavaScript and others read where a text has letters in the form \u0074\u0068. Nobody writes four of them in a row who could
/// write the letters.
pub fn of_escapes(s: &[u8]) -> Option<Vec<u8>> {
    let letter = |at: usize| match s.get(at..at + 6)? {
        [b'\\', b'u', b'0', b'0', high, low] => {
            let digit = |c: u8| char::from(c).to_digit(16).and_then(|n| u8::try_from(n).ok());
            Some(digit(*high)? << 4 | digit(*low)?).filter(u8::is_ascii)
        }
        _ => None,
    };
    let first = memchr::memmem::find(s, b"\\u00")?;
    memchr::memmem::find_iter(&s[first..], b"\\u00").map(|at| first + at).find(|at| (0..4).all(|n| letter(at + 6 * n).is_some()))?;
    let (mut text, mut at) = (Vec::with_capacity(s.len()), 0);
    while at < s.len() {
        let found = letter(at);
        text.push(found.unwrap_or(s[at]));
        at += if found.is_some() { 6 } else { 1 };
    }
    Some(text)
}

fn is_text(s: &[u8]) -> bool {
    std::str::from_utf8(s).is_ok_and(|s| !s.bytes().any(|c| c.is_ascii_control() && !matches!(c, b'\t' | b'\r' | b'\n')))
}

/// The names and texts in JSON: nothing else in it can hold what somebody else would run. Nothing: it is none, or has a mistake in it.
pub fn of_json(s: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    let s = s.trim_ascii();
    if !matches!((s.first(), s.last()), (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))) {
        return None;
    }
    let mut r = Reader { s, at: 0, texts: Vec::new() };
    r.json()?;
    (r.at == s.len()).then_some(r.texts)
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    /// Goes over blanks and commas, which mean nothing, and keeps the comments.
    fn skip(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => self.at += 1,
                b'#' => {
                    let rest = &self.s[self.at + 1..];
                    let length = memchr::memchr2(b'\n', b'\r', rest).unwrap_or(rest.len());
                    self.texts.push(Cow::Borrowed(&rest[..length]));
                    self.at += 1 + length;
                }
                _ => return,
            }
        }
    }

    fn sign(&mut self, sign: &[u8]) -> bool {
        let there = self.s[self.at..].starts_with(sign);
        if there {
            self.at += sign.len();
            self.skip();
        }
        there
    }

    fn name(&mut self) -> Option<&'a [u8]> {
        let rest = &self.s[self.at..];
        let length = rest.iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').unwrap_or(rest.len());
        if length == 0 || rest[0].is_ascii_digit() {
            return None;
        }
        self.at += length;
        self.skip();
        Some(&rest[..length])
    }

    fn definition(&mut self) -> Option<()> {
        if self.peek() == Some(b'{') {
            return self.selection();
        }
        let word = self.name()?;
        if word == b"fragment" {
            self.name()?;
            (self.name()? == b"on").then_some(())?;
            self.name()?;
        } else {
            matches!(word, b"query" | b"mutation" | b"subscription").then_some(())?;
            if self.peek() != Some(b'{') && self.peek() != Some(b'(') && self.peek() != Some(b'@') {
                self.name()?;
            }
            if self.sign(b"(") {
                while !self.sign(b")") {
                    self.sign(b"$").then_some(())?;
                    self.name()?;
                    self.sign(b":").then_some(())?;
                    self.kind()?;
                    if self.sign(b"=") {
                        self.value(0)?;
                    }
                    self.directives()?;
                }
            }
        }
        self.directives()?;
        self.selection()
    }

    /// `[ID!]!`
    fn kind(&mut self) -> Option<()> {
        let mut lists = 0;
        while self.sign(b"[") {
            lists += 1;
        }
        self.name()?;
        self.sign(b"!");
        for _ in 0..lists {
            self.sign(b"]").then_some(())?;
            self.sign(b"!");
        }
        Some(())
    }

    fn directives(&mut self) -> Option<()> {
        while self.sign(b"@") {
            self.name()?;
            self.arguments()?;
        }
        Some(())
    }

    fn arguments(&mut self) -> Option<()> {
        if self.sign(b"(") {
            while !self.sign(b")") {
                self.name()?;
                self.sign(b":").then_some(())?;
                self.value(0)?;
            }
        }
        Some(())
    }

    /// `{ a b: c(d: 1) { e } ...f ... on G { h } }`
    fn selection(&mut self) -> Option<()> {
        self.sign(b"{").then_some(())?;
        let mut depth = 1;
        while depth > 0 {
            if self.sign(b"}") {
                depth -= 1;
                continue;
            }
            if self.sign(b"...") {
                if self.peek().is_some_and(|c| c != b'{' && c != b'@') && self.name()? == b"on" {
                    self.name()?;
                }
            } else {
                self.name()?;
                if self.sign(b":") {
                    self.name()?;
                }
                self.arguments()?;
            }
            self.directives()?;
            if self.sign(b"{") {
                depth += 1;
                (depth < DEEPEST).then_some(())?;
            }
        }
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<()> {
        (depth < DEEPEST).then_some(())?;
        match self.peek()? {
            b'$' => {
                self.sign(b"$");
                self.name()?;
            }
            b'"' => {
                let text = self.text()?;
                self.texts.push(text);
                self.skip();
            }
            b'[' => {
                self.sign(b"[");
                while !self.sign(b"]") {
                    self.value(depth + 1)?;
                }
            }
            b'{' => {
                self.sign(b"{");
                while !self.sign(b"}") {
                    self.name()?;
                    self.sign(b":").then_some(())?;
                    self.value(depth + 1)?;
                }
            }
            b'-' | b'0'..=b'9' => {
                let rest = &self.s[self.at..];
                self.at += rest.iter().position(|c| !c.is_ascii_digit() && !b"-+.eE".contains(c)).unwrap_or(rest.len());
                self.skip();
            }
            _ => {
                self.name()?;
            }
        }
        Some(())
    }

    /// Goes over the blanks of JSON, and returns the sign behind them.
    fn next(&mut self) -> Option<u8> {
        let rest = &self.s[self.at..];
        self.at += rest.iter().position(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))?;
        self.peek()
    }

    /// A value of JSON, read as strictly as the standard has it, however deep it is: applications send hundreds of levels.
    fn json(&mut self) -> Option<()> {
        let mut open = Vec::new();
        loop {
            match self.next()? {
                b'"' => {
                    let text = self.quoted()?;
                    self.texts.push(text);
                }
                bracket @ (b'{' | b'[') => {
                    self.at += 1;
                    if self.next()? != bracket + 2 {
                        open.push(bracket);
                        self.key(bracket)?;
                        continue;
                    }
                    self.at += 1;
                }
                b'-' | b'0'..=b'9' => {
                    let rest = &self.s[self.at..];
                    self.at += rest.iter().position(|c| !c.is_ascii_digit() && !b"-+.eE".contains(c)).unwrap_or(rest.len());
                }
                _ => {
                    let rest = &self.s[self.at..];
                    self.at += [&b"true"[..], b"false", b"null"].iter().find(|word| rest.starts_with(word))?.len();
                }
            }
            // Behind a value the brackets close, or the next one comes.
            loop {
                let Some(&bracket) = open.last() else { return Some(()) };
                let sign = self.next()?;
                self.at += 1;
                if sign == bracket + 2 {
                    open.pop();
                    continue;
                }
                (sign == b',').then_some(())?;
                self.key(bracket)?;
                break;
            }
        }
    }

    /// The name in front of a value, where the bracket asks for one.
    fn key(&mut self, bracket: u8) -> Option<()> {
        if bracket == b'{' {
            (self.next()? == b'"').then_some(())?;
            let name = self.quoted()?;
            self.texts.push(name);
            (self.next()? == b':').then_some(())?;
            self.at += 1;
        }
        Some(())
    }

    /// A text in quotes, or one of many lines between `"""`.
    fn text(&mut self) -> Option<Cow<'a, [u8]>> {
        if let Some(block) = self.s[self.at..].strip_prefix(b"\"\"\"") {
            let length = memchr::memmem::find(block, b"\"\"\"")?;
            self.at += length + 6;
            return Some(Cow::Borrowed(&block[..length]));
        }
        self.quoted()
    }

    /// A text in quotes, without what hides its signs.
    fn quoted(&mut self) -> Option<Cow<'a, [u8]>> {
        let inside = &self.s[self.at + 1..];
        let mut plain: Option<Vec<u8>> = None;
        let mut at = 0;
        loop {
            match *inside.get(at)? {
                b'"' => {
                    self.at += at + 2;
                    return Some(plain.map_or(Cow::Borrowed(&inside[..at]), Cow::Owned));
                }
                b'\\' => {
                    let plain = plain.get_or_insert_with(|| inside[..at].to_vec());
                    let code = |from: usize| {
                        inside
                            .get(from..from + 4)
                            .and_then(|s| u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok())
                            .and_then(char::from_u32)
                    };
                    let sign = *inside.get(at + 1)?;
                    at += 2;
                    match (sign, code(at)) {
                        (b'n', _) => plain.push(b'\n'),
                        (b'r', _) => plain.push(b'\r'),
                        (b't', _) => plain.push(b'\t'),
                        (b'u', Some(letter)) => {
                            plain.extend_from_slice(letter.encode_utf8(&mut [0; 4]).as_bytes());
                            at += 4;
                        }
                        (other, _) => plain.push(other),
                    }
                }
                c => {
                    if let Some(plain) = &mut plain {
                        plain.push(c);
                    }
                    at += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{of_escapes, of_form, of_graphql, of_json, of_loose};

    #[test]
    fn reads_letters_that_are_written_as_numbers() {
        let text = |s: &str| of_escapes(s.as_bytes()).map(|text| String::from_utf8(text).unwrap());
        assert_eq!(text(r"a=\u0027\u0069\u0064\u0027.b".replace(r"\\", r"\").as_str()).unwrap(), "a='id'.b");
        // Three in a row are an accent or two, and the others are no letters.
        assert_eq!(text(r"\u0041\u0042\u0043".replace(r"\\", r"\").as_str()), None);
        assert_eq!(text(r"\u4f60\u597d\u4f60\u597d".replace(r"\\", r"\").as_str()), None);
    }

    #[test]
    fn takes_a_form_within_a_value_apart() {
        let texts = |s: &str| {
            of_form(s.as_bytes()).map(|texts| texts.iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>())
        };
        assert_eq!(texts("a=1&b=2").unwrap(), ["1", "2"]);
        assert_eq!(texts("https://example.com/x?a=1&b=2&").unwrap(), ["1", "2", "https://example.com/x"]);
        assert_eq!(texts("en=click&t=5\r\nen=scroll&t=6").unwrap(), ["click", "5", "scroll", "6"]);
        // Where a shell runs what stands behind a blank, the name has to stay in front of it. JSON is taken apart later.
        assert_eq!(texts("a=1&b=2+id").unwrap(), ["1", "2+id", "b=2 id"]);
        // An escaped name is shorter than it looks.
        assert_eq!(texts("a%5B%5D=1&b[$ne]=2 3").unwrap(), ["a%5B%5D", "1", "b[$ne]", "2 3"]);
        assert_eq!(texts("a=1&b=Nice (and near)").unwrap(), ["1", "Nice (and near)"]);
        assert_eq!(texts("a=1&b=%7B%22c%22%3A+1%7D").unwrap(), ["1", "%7B%22c%22%3A+1%7D"]);
        for none in [
            "",
            "a=1",
            "a&b=1",
            "a=1&id",
            "a=1&;id=2",
            "a='1&b=' id",
            "a=$(1&b=2)",
            "a=alert(1&b==2)",
            "a=<b&c=>",
            "x y=1&z=2",
            "https://example.com/?a&b=1",
        ] {
            assert_eq!(texts(none), None, "{none}");
        }
    }

    fn texts(s: &str) -> Option<Vec<String>> {
        of_graphql(s.as_bytes()).map(|texts| texts.iter().map(|t| String::from_utf8_lossy(t).into_owned()).collect())
    }

    #[test]
    fn knows_a_graphql_document() {
        let none: Vec<String> = Vec::new();
        for query in [
            "{ shop { id name } }",
            "query A($id: ID!, $n: [Int!]! = [1, -2.5e3], $b: Boolean = false) { a(id: $id) @skip(if: $b) { ...f ... on B { c: d } } }\nfragment f on C { e }",
            "mutation Save($input: SaveInput!) {\n  save(input: $input) {\n    ok\n    location: place(id: null)\n  }\n}\n",
            "subscription { a(b: {c: [D, true], e: {f: 1}}) }",
            "query Q @live { a }",
            "{ a ... { b } ... @include(if: true) { c } }",
        ] {
            assert_eq!(texts(query), Some(none.clone()), "{query}");
        }
        assert_eq!(
            texts("{ a(b: \"x\\\"\\u003cy\", c: \"\"\"two\nlines\"\"\") } # end"),
            Some(vec!["x\"<y".into(), "two\nlines".into(), " end".into()])
        );
    }

    #[test]
    fn knows_what_is_none() {
        for text in [
            "",
            "abc",
            "{",
            "{}}",
            "{ a",
            "{{ a }}",
            "{ alert(1) }",
            "{ a; b }",
            "query",
            "query { a } | id",
            "queryx { a }",
            "{ a(b: `id`) }",
            "{\"a\": 1}",
            "{ a(b: \"x) }",
        ] {
            assert_eq!(texts(text), None, "{text}");
        }
        assert_eq!(of_graphql(&b"{a".repeat(100_000)), None);
        assert_eq!(of_graphql(&[&b"{a(b:"[..], &b"[".repeat(100_000)].concat()), None);
    }

    #[test]
    fn takes_the_texts_out_of_what_is_almost_json() {
        let texts = |s: &str| of_loose(s.as_bytes()).iter().map(|text| String::from_utf8_lossy(text).into_owned()).collect::<Vec<_>>();
        assert_eq!(texts(" {id:'1\\' or 1=1', \"a\": \"b\\n'\",} "), ["1' or 1=1", "a", "b\n'"]);
        for none in ["", "it's a 'b'", "{", "{a:1}", "{'a", "['\\'"] {
            assert_eq!(texts(none), [""; 0], "{none}");
        }
    }

    #[test]
    fn takes_the_texts_out_of_json() {
        let texts: Vec<_> = of_json(br#" {"a": ["x\ny", -5.1e3, null, {"b\"": "\u0027 or 1=1"}, {}, []]} "#)
            .unwrap()
            .iter()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .collect();
        assert_eq!(texts, ["a", "x\ny", "b\"", "' or 1=1"]);
        // What stands between the texts is no JSON, so an application would read it in another way.
        for text in [
            r#"{"a"#,
            r#""a""#,
            r#"{"a": 1; id}"#,
            r#"{"a": "b" or 1=1}"#,
            r#"{"a": 1}{"b": 2}"#,
            r#"["a" "b"]"#,
            r#"{'a': 1}"#,
            r#"["a",]"#,
            r#"[<script>]"#,
            "[]]",
        ] {
            assert_eq!(of_json(text.as_bytes()), None, "{text}");
        }
        let deep = |close: usize| of_json(&[&br#"{"a":["#.repeat(100_000)[..], &b"]}".repeat(close)].concat()).map(|texts| texts.len());
        assert_eq!((deep(100_000), deep(99_999), deep(100_001)), (Some(100_000), None, None));
    }
}
