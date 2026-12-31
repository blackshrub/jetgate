//! Reads key sets, tokens and the answers of an issuer of certificates, and writes texts: as much of JSON as that needs.

/// Lists and objects inside of each other.
const DEEPEST: usize = 16;
/// Values in one answer. An order for 100 names has about 300.
const MOST: usize = 20_000;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// As it is written: as an `f64`, a long identifier would turn into that of somebody else.
    Number(String),
    Text(String),
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// `None` if it is not JSON, if a name stands twice in an object, or if it is more than an issuer ever sends.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        Self::read_most(bytes, MOST)
    }

    /// The same for a text with at most so many values.
    pub fn read_most(bytes: &[u8], most: usize) -> Option<Self> {
        let mut reader = Reader { text: std::str::from_utf8(bytes).ok()?, left: most };
        let value = reader.value(DEEPEST)?;
        reader.skip();
        reader.text.is_empty().then_some(value)
    }

    /// The value with this name, `Null` if there is none.
    pub fn get(&self, name: &str) -> &Self {
        self.find(name).unwrap_or(&Self::Null)
    }

    pub fn find(&self, name: &str) -> Option<&Self> {
        let Self::Object(fields) = self else { return None };
        fields.iter().find(|(field, _)| field == name).map(|(_, value)| value)
    }

    pub fn text(&self) -> Option<&str> {
        if let Self::Text(text) = self { Some(text) } else { None }
    }

    /// A whole number that is not negative. Others are brought to the nearest one.
    pub fn number(&self) -> Option<u64> {
        if let Self::Number(number) = self { number.parse::<f64>().ok().map(|number| number as u64) } else { None }
    }

    pub fn list(&self) -> &[Self] {
        if let Self::List(list) = self { list } else { &[] }
    }
}

struct Reader<'a> {
    text: &'a str,
    left: usize,
}

impl Reader<'_> {
    fn skip(&mut self) {
        self.text = self.text.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, word: &str) -> bool {
        self.skip();
        let rest = self.text.strip_prefix(word);
        self.text = rest.unwrap_or(self.text);
        rest.is_some()
    }

    fn value(&mut self, deeper: usize) -> Option<Value> {
        self.left = self.left.checked_sub(1)?;
        self.skip();
        match self.text.as_bytes().first()? {
            b'"' => self.string().map(Value::Text),
            b'[' | b'{' if deeper == 0 => None,
            b'[' => {
                let mut list = Vec::new();
                self.items(']', |reader| {
                    list.push(reader.value(deeper - 1)?);
                    Some(())
                })?;
                Some(Value::List(list))
            }
            b'{' => {
                let mut fields = Vec::new();
                self.items('}', |reader| {
                    reader.skip();
                    let name = reader.string()?;
                    if !reader.take(":") {
                        return None;
                    }
                    fields.push((name, reader.value(deeper - 1)?));
                    Some(())
                })?;
                unique(&fields).then_some(Value::Object(fields))
            }
            b'-' | b'0'..=b'9' => {
                let end =
                    self.text.find(|letter: char| !matches!(letter, '0'..='9' | '-' | '+' | '.' | 'e' | 'E')).unwrap_or(self.text.len());
                let (number, rest) = self.text.split_at(end);
                self.text = rest;
                number.parse::<f64>().is_ok().then(|| Value::Number(number.to_owned()))
            }
            _ => [("null", Value::Null), ("true", Value::Bool(true)), ("false", Value::Bool(false))]
                .into_iter()
                .find_map(|(word, value)| self.take(word).then_some(value)),
        }
    }

    /// What stands between two brackets, with a comma after each item but the last.
    fn items(&mut self, end: char, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.text = &self.text[1..];
        let end = end.to_string();
        if self.take(&end) {
            return Some(());
        }
        loop {
            item(self)?;
            if self.take(&end) {
                return Some(());
            }
            if !self.take(",") {
                return None;
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        self.text = self.text.strip_prefix('"')?;
        let mut out = String::new();
        loop {
            let end = self.text.find(|letter: char| letter == '"' || letter == '\\' || letter < ' ')?;
            out.push_str(&self.text[..end]);
            let rest = &self.text[end..];
            if let Some(rest) = rest.strip_prefix('"') {
                self.text = rest;
                return Some(out);
            }
            let mut letters = rest.strip_prefix('\\')?.chars();
            let letter = letters.next()?;
            self.text = letters.as_str();
            out.push(match letter {
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => self.unicode()?,
                '"' | '\\' | '/' => letter,
                _ => return None,
            });
        }
    }

    /// Four hexadecimal digits, or two times four for a letter beyond the first 65536.
    fn unicode(&mut self) -> Option<char> {
        let first = self.digits()?;
        if !(0xd800..0xdc00).contains(&first) {
            return char::from_u32(first);
        }
        self.text = self.text.strip_prefix("\\u")?;
        let second = self.digits()?.checked_sub(0xdc00).filter(|second| *second < 0x400)?;
        char::from_u32(0x10000 + ((first - 0xd800) << 10) + second)
    }

    fn digits(&mut self) -> Option<u32> {
        let digits = self.text.get(..4).filter(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()))?;
        self.text = &self.text[4..];
        u32::from_str_radix(digits, 16).ok()
    }
}

/// Of two values with the same name, one reader takes the first and another the last.
/// RFC 7515, 7517 and 7519 let us refuse both.
fn unique(fields: &[(String, Value)]) -> bool {
    let mut names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    names.windows(2).all(|two| two[0] != two[1])
}

/// The text in quotes, with whatever must be escaped.
pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for letter in text.chars() {
        match letter {
            '"' | '\\' => out.extend(['\\', letter]),
            '\0'..=' ' if letter != ' ' => out.push_str(&format!("\\u{:04x}", letter as u32)),
            _ => out.push(letter),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_is_read() {
        let order = br#" {"status": "pending", "authorizations": ["https://a/1", "https://a/2"], "error": {"status": 403, "ok": true, "none": null},
            "empty": [], "text": "a\"\\\/\n\u00e9\ud83d\ude00", "number": -1.5e3 } "#;
        let order = Value::read(order).unwrap();
        assert_eq!(order.get("status").text(), Some("pending"));
        assert_eq!(order.get("authorizations").list()[1].text(), Some("https://a/2"));
        assert_eq!(order.get("error").get("status").number(), Some(403));
        assert_eq!(order.get("text").text(), Some("a\"\\/\n\u{e9}\u{1f600}"));
        assert_eq!(order.get("number"), &Value::Number("-1.5e3".into()));
        assert_eq!(order.get("nothing").get("at all"), &Value::Null);
        assert!(order.get("empty").list().is_empty() && order.get("status").list().is_empty());
    }

    #[test]
    fn what_is_no_json_is_refused() {
        let wrong = [
            "",
            "{",
            "[1,]",
            "{\"a\"}",
            "{\"a\":1,}",
            "{\"a\":1,\"b\":2,\"a\":1}",
            "\"",
            "\"\\x\"",
            "\"\\ud800\"",
            "\"\\ud800\\u0041\"",
            "\"\\u00\u{e9}\"",
            "tru",
            "1 2",
            "-",
            "\"\n\"",
            "[1 2]",
        ];
        for text in wrong {
            assert_eq!(Value::read(text.as_bytes()), None, "{text}");
        }
        assert_eq!(Value::read(b"\"\xff\""), None);
        assert!(Value::read(format!("{}{}", "[".repeat(16), "]".repeat(16)).as_bytes()).is_some());
        assert_eq!(Value::read("[".repeat(1_000_000).as_bytes()), None);
        assert_eq!(Value::read(format!("[{}0]", "0,".repeat(MOST)).as_bytes()), None);
    }

    #[test]
    fn what_is_written_is_read_again() {
        for text in ["", "a b", "\"quoted\" \\ \u{0}\u{1f}\n\t\u{7f}", "\u{e9}\u{1f600}"] {
            assert_eq!(Value::read(quote(text).as_bytes()).unwrap().text(), Some(text));
        }
    }
}
