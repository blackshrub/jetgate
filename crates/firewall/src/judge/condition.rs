//! Conditions that an interface asks for: `price > 10 AND color = 'red'`, `trashed = false and 'me' in owners`, `id:(5 OR 7)`.
//!
//! Search services have a language like this, and so have the interfaces of many applications. A piece of it looks like SQL that came in from outside.
//! The difference: it is whole. Each comparison has the name of a field on one side and a plain value on the other one. Who wants to break out of a
//! statement begins with the end of a value, compares values with each other, calls a function, or goes on with a comment or another statement.

/// Brackets within brackets. Nobody asks for more.
const DEEPEST: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum Token<'a> {
    Name(&'a [u8]),
    /// A number, a text in quotes or a date.
    Value,
    Sign(u8),
    /// `=`, `<`, `>=` and the like
    Compares,
    End,
}
use Token::{Compares, End, Name, Sign, Value};

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    next: Token<'a>,
    /// A field was compared with something.
    is_one: bool,
}

/// What asks for something in a text and changes nothing else: `startswith(name,'a')`, `tolower(name) eq 'a'`
const FUNCTIONS: [&str; 18] = [
    "startswith",
    "endswith",
    "contains",
    "substringof",
    "tolower",
    "toupper",
    "indexof",
    "length",
    "trim",
    "year",
    "month",
    "day",
    "hour",
    "minute",
    "exists",
    "missing",
    "geo.distance",
    "matchesany",
];

/// Whether the whole text is such a condition.
pub fn is_whole(s: &[u8]) -> bool {
    let mut r = Reader { s, at: 0, next: End, is_one: false };
    r.advance().and_then(|()| r.condition(0)).and_then(|()| r.order()).is_some() && r.next == End && r.is_one
}

impl<'a> Reader<'a> {
    fn advance(&mut self) -> Option<()> {
        let rest = &self.s[self.at..];
        let start = rest.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(rest.len());
        let rest = &rest[start..];
        let count = |is: &dyn Fn(u8) -> bool| rest.iter().position(|c| !is(*c)).unwrap_or(rest.len());
        let (next, length) = match rest.first() {
            None => (End, 0),
            Some(quote @ (b'\'' | b'"')) => {
                let mut end = 1;
                while *rest.get(end)? != *quote {
                    end += 1 + usize::from(rest[end] == b'\\');
                }
                (Value, end + 1)
            }
            // -5, 1.5 and 2024-10-01T12:00:00Z
            Some(c) if c.is_ascii_digit() || *c == b'-' && rest.get(1).is_some_and(u8::is_ascii_digit) => {
                let length = 1 + rest[1..].iter().position(|c| !c.is_ascii_alphanumeric() && !b".-:".contains(c)).unwrap_or(rest.len() - 1);
                let is_date = rest[..length].contains(&b':') || rest[1..length].contains(&b'-');
                let is_number = rest[..length].iter().skip(1).all(|c| c.is_ascii_digit() || *c == b'.');
                (is_number || is_date).then_some((Value, length))?
            }
            Some(c) if c.is_ascii_alphabetic() || matches!(c, b'_' | b'@') => {
                let length = count(&|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c));
                let name = &rest[..length];
                // datetime'2015-12-25T00:00:00'
                if rest.get(length) == Some(&b'\'')
                    && ["datetime", "datetimeoffset", "date", "time", "guid"].iter().any(|word| is(name, word))
                {
                    self.at += start + length;
                    return self.advance();
                }
                // Any other function belongs to a program.
                if rest.get(length) == Some(&b'(') && !is_join(name) && !is(name, "in") && !is_function(name) {
                    return None;
                }
                (Name(name), length)
            }
            Some(b'=' | b'<' | b'>' | b'!' | b'~') => (Compares, count(&|c| b"=<>!~".contains(&c)).min(2)),
            Some(b'&' | b'|') if rest.get(1) == rest.first() => (Name(b"and"), 2),
            Some(c @ (b'(' | b')' | b':' | b',' | b'[' | b']')) => (Sign(*c), 1),
            _ => return None,
        };
        self.at += start + length;
        self.next = next;
        Some(())
    }

    fn take(&mut self, sign: u8) -> Option<bool> {
        let is_there = self.next == Sign(sign);
        if is_there {
            self.advance()?;
        }
        Some(is_there)
    }

    /// Goes over a word if it is there.
    fn word(&mut self, word: &str) -> Option<bool> {
        let is_there = matches!(self.next, Name(name) if is(name, word));
        if is_there {
            self.advance()?;
        }
        Some(is_there)
    }

    fn condition(&mut self, depth: usize) -> Option<()> {
        loop {
            self.comparison(depth)?;
            match self.next {
                Name(name) if is_join(name) => self.advance()?,
                Sign(b',') => self.advance()?,
                _ => return Some(()),
            }
        }
    }

    /// `order by name desc`, only with names
    fn order(&mut self) -> Option<()> {
        if !self.word("order")? {
            return Some(());
        }
        self.word("by")?.then_some(())?;
        loop {
            let Name(_) = self.next else { return None };
            self.advance()?;
            let _ = self.word("asc")? || self.word("desc")?;
            if !self.take(b',')? {
                return Some(());
            }
        }
    }

    /// The brackets of a function, with names, plain values and more of these functions in it
    fn call(&mut self, depth: usize) -> Option<()> {
        if depth == DEEPEST || !self.take(b'(')? {
            return None;
        }
        loop {
            match self.next {
                Name(name) if is_function(name) => {
                    self.advance()?;
                    if self.next == Sign(b'(') {
                        self.call(depth + 1)?;
                    }
                }
                Name(_) | Value => self.advance()?,
                _ => return None,
            }
            if !self.take(b',')? {
                return self.take(b')')?.then_some(());
            }
        }
    }

    fn comparison(&mut self, depth: usize) -> Option<()> {
        while self.word("not")? {}
        if self.next == Sign(b'(') {
            if depth == DEEPEST {
                return None;
            }
            self.advance()?;
            self.condition(depth + 1)?;
            return self.take(b')')?.then_some(());
        }
        if self.next == Value {
            // 'me' in owners
            self.advance()?;
            let is_named = self.word("in")? && matches!(self.next, Name(_));
            self.is_one |= is_named;
            return if is_named { self.advance() } else { None };
        }
        let Name(field) = self.next else { return None };
        if is_join(field) || is_value(field) || is(field, "select") {
            return None;
        }
        self.advance()?;
        self.is_one = true;
        if is_function(field) && self.next == Sign(b'(') {
            self.call(depth)?;
            // Some say yes or no by themselves.
            if matches!(self.next, End | Sign(b')' | b',')) || matches!(self.next, Name(name) if is_join(name) || is(name, "order")) {
                return Some(());
            }
        }
        if self.take(b':')? {
            // color:red, id:(5 OR 7), year:[1990 TO 2000]
            let close = match self.next {
                Sign(b'(') => b')',
                Sign(b'[') => b']',
                Compares => {
                    self.advance()?;
                    return self.value();
                }
                Value | Name(_) => return self.advance(),
                _ => return None,
            };
            self.advance()?;
            while self.next != Sign(close) {
                matches!(self.next, Value | Name(_) | Sign(b',')).then_some(())?;
                self.advance()?;
            }
            return self.advance();
        }
        if self.next == Compares {
            self.advance()?;
            // price=gt=5
            if matches!(self.next, Name(name) if ["gt", "ge", "lt", "le", "eq", "ne", "in", "out", "like"].iter().any(|word| is(name, word)))
                && self.s.get(self.at) == Some(&b'=')
            {
                self.advance()?;
                self.advance()?;
            }
            // stock <= limit, project = ABC
            if matches!(self.next, Name(name) if !name.eq_ignore_ascii_case(field) && !is_function(name) && !is_join(name) && !is(name, "select"))
            {
                return self.advance();
            }
            return self.value();
        }
        if self.word("is")? {
            self.word("not")?;
            return (self.word("null")? || self.word("empty")?).then_some(());
        }
        self.word("not")?;
        if self.word("in")? {
            self.take(b'(')?.then_some(())?;
            loop {
                // status in (Open, Closed)
                if matches!(self.next, Name(name) if !name.eq_ignore_ascii_case(field) && !is_function(name) && !is(name, "select")) {
                    self.advance()?;
                } else {
                    self.value()?;
                }
                if !self.take(b',')? {
                    return self.take(b')')?.then_some(());
                }
            }
        }
        // The words that OData and others have for = and <
        for word in ["eq", "ne", "gt", "ge", "lt", "le", "contains", "has", "like", "ilike"] {
            if self.word(word)? {
                return self.value();
            }
        }
        None
    }

    /// A plain value: the name of another field would make it always true.
    fn value(&mut self) -> Option<()> {
        match self.next {
            Value => self.advance(),
            Name(name) if is_value(name) => self.advance(),
            _ => None,
        }
    }
}

fn is(name: &[u8], word: &str) -> bool {
    name.eq_ignore_ascii_case(word.as_bytes())
}

fn is_function(name: &[u8]) -> bool {
    FUNCTIONS.iter().any(|word| is(name, word))
}

fn is_join(name: &[u8]) -> bool {
    is(name, "and") || is(name, "or") || is(name, "not")
}

fn is_value(name: &[u8]) -> bool {
    is(name, "true") || is(name, "false") || is(name, "null")
}

#[cfg(test)]
mod tests {
    use super::is_whole;

    #[test]
    fn knows_a_condition_that_is_whole() {
        for text in [
            "price > 0 AND published = 1",
            "(price > 0 AND published = 1 AND stock.shown = 1)",
            "onSale:true AND (price > 0 OR price = -5)",
            "folder.id='1nsxMp' and creator='me' and trashed=false",
            "'me' in owners and name contains 'plan'",
            "kind eq 'Follow' and (target eq 'Place')",
            "sku is not null AND price is not null",
            "id:(2101 OR 24370 OR 2154)",
            "year:[1990 TO 2000] AND NOT color:red",
            "country in ('DE', 'FR') and created >= 2024-10-01T12:00:00Z",
        ] {
            assert!(is_whole(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn a_piece_that_breaks_out_is_none() {
        for text in [
            "",
            "5",
            "price",
            "1=1",
            "5 or 1=1",
            "a=1 or 1=1",
            "a=a",
            "a=1 or b",
            "' or a='b",
            "x' and a='b",
            "a='b' -- ",
            "a='b'#",
            "a='b';drop table c",
            "a='b' union select 1",
            "a='b' and sleep(5)",
            "a=1 and b=(select 1)",
            "a in (select b from c)",
            "a='b' or 'c'='c'",
            "a='b",
            "a='b'/**/or/**/c=1",
            "(a=1",
            "a=1)",
            "a=1e0",
            "a=0x31",
        ] {
            assert!(!is_whole(text.as_bytes()), "{text}");
        }
        assert!(!is_whole(&[b"(".repeat(5000), b"a=1".to_vec(), b")".repeat(5000)].concat()));
    }
}
