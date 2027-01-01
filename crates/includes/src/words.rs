//! The words of a command, its values and its conditions.

use crate::{DEEPEST, LACKS, LONG, Values, Variables};
use std::borrow::Cow;

const COMMANDS: [&str; 15] = [
    "include", "echo", "set", "config", "if", "elif", "else", "endif", "block", "endblock", "comment", "exec", "printenv", "fsize",
    "flastmod",
];

const CONDITION: &str = r#"the condition cannot be read: write $name, $name = "text" or $name = /pattern/, joined by !, && and ||"#;

/// What stands between `<!--#` and `-->`.
pub struct Command<'a> {
    /// In small letters, and empty when there is no such command.
    pub name: &'static str,
    /// `None`: what follows the name cannot be read.
    attributes: Option<Vec<Attribute<'a>>>,
}

struct Attribute<'a> {
    name: &'a [u8],
    value: &'a [u8],
    quote: u8,
}

impl<'a> Command<'a> {
    /// Reads what follows `<!--#`, and says how long it is with its `-->`, unless it cannot be read.
    ///
    /// It gives up at a `<` outside of quotes. So broken commands that begin inside of each other never add up: at any place at
    /// most three of them are still being read, one outside of quotes and one in each kind of quotes.
    pub fn read(text: &'a [u8]) -> (Self, Option<usize>) {
        let mut rest = text.trim_ascii_start();
        let word = take(&mut rest, is_name);
        let name = COMMANDS.into_iter().find(|name| word.eq_ignore_ascii_case(name.as_bytes())).unwrap_or_default();
        let mut attributes = Vec::new();
        loop {
            rest = rest.trim_ascii_start();
            if let Some(behind) = rest.strip_prefix(b"-->") {
                return (Self { name, attributes: Some(attributes) }, Some(text.len() - behind.len()));
            }
            let Some(attribute) = Attribute::take(&mut rest) else { return (Self { name, attributes: None }, None) };
            attributes.push(attribute);
        }
    }

    /// The values of these attributes. One that the command does not know, or that stands there twice, is a mistake.
    pub fn pick<const N: usize>(&self, names: [&str; N]) -> Result<[Option<&'a [u8]>; N], &'static str> {
        let attributes = self.attributes.as_ref().ok_or(r#"the command cannot be read: an attribute is written as name="value""#)?;
        let mut picked = [None; N];
        for attribute in attributes {
            let place = names.iter().position(|name| attribute.name.eq_ignore_ascii_case(name.as_bytes()));
            let place = place.ok_or("the command has an attribute that it does not know")?;
            if picked[place].replace(attribute.value).is_some() {
                return Err("an attribute stands twice in the command");
            }
        }
        Ok(picked)
    }

    /// The text of `expr`, without the backslashes that only its own quotes need.
    pub fn condition(&self) -> Result<Vec<u8>, &'static str> {
        self.pick(["expr"])?;
        let Some([Attribute { value, quote, .. }]) = self.attributes.as_deref() else { return Err(LACKS) };
        let mut text = Vec::with_capacity(value.len());
        let mut signs = value.iter().copied();
        while let Some(sign) = signs.next() {
            let next = if sign == b'\\' { signs.next() } else { None };
            if next != Some(*quote) {
                text.push(sign);
            }
            text.extend(next);
        }
        Ok(text)
    }
}

impl<'a> Attribute<'a> {
    /// Takes `name="value"` or `name='value'` from the start of a text.
    fn take(rest: &mut &'a [u8]) -> Option<Self> {
        let name = Some(take(rest, is_name)).filter(|name| !name.is_empty())?;
        *rest = rest.trim_ascii_start().strip_prefix(b"=")?.trim_ascii_start();
        let (value, quote) = take_quoted(rest)?;
        Some(Self { name, value, quote })
    }
}

fn is_name(sign: u8) -> bool {
    sign.is_ascii_alphanumeric() || sign == b'_'
}

fn take<'a>(rest: &mut &'a [u8], fits: impl Fn(u8) -> bool) -> &'a [u8] {
    let (taken, behind) = rest.split_at(rest.iter().take_while(|sign| fits(**sign)).count());
    *rest = behind;
    taken
}

/// Takes a text in quotes, and says in which. A quote behind a backslash does not end it.
fn take_quoted<'a>(rest: &mut &'a [u8]) -> Option<(&'a [u8], u8)> {
    let quote = rest.first().copied().filter(|sign| matches!(sign, b'"' | b'\''))?;
    let mut at = 1;
    while *rest.get(at)? != quote {
        at += if rest[at] == b'\\' { 2 } else { 1 };
    }
    let text = &rest[1..at];
    *rest = &rest[at + 1..];
    Some((text, quote))
}

/// Takes `name` or `{name}`, which stand behind a dollar.
fn take_variable<'a>(rest: &mut &'a [u8]) -> Option<&'a str> {
    let in_brackets = rest.strip_prefix(b"{");
    let mut behind = in_brackets.unwrap_or(rest);
    let name = Some(take(&mut behind, is_name)).filter(|name| !name.is_empty())?;
    *rest = if in_brackets.is_some() { behind.strip_prefix(b"}")? } else { behind };
    std::str::from_utf8(name).ok()
}

/// The variables of a page and of its server.
pub struct Known<'k> {
    pub set: &'k Variables,
    pub time_format: &'k str,
    pub longest: usize,
    pub values: &'k mut dyn Values,
}

impl Known<'_> {
    pub fn get(&self, name: &str) -> Option<Cow<'_, [u8]>> {
        if let Some(value) = self.set.get(name) {
            return Some(value.into());
        }
        let is_local = name.eq_ignore_ascii_case("DATE_LOCAL");
        if is_local || name.eq_ignore_ascii_case("DATE_GMT") {
            return Some(self.values.time(self.time_format, is_local).into());
        }
        self.values.get(name).map(Cow::Owned)
    }

    /// A value with its variables, and without the backslash before a quote, a dollar or another backslash.
    pub fn fill(&self, raw: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.write(raw, true)
    }

    /// The same, but `$name` stays as it is.
    pub fn plain(&self, raw: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.write(raw, false)
    }

    fn write(&self, raw: &[u8], fills: bool) -> Result<Vec<u8>, &'static str> {
        let mut text = Vec::with_capacity(raw.len().min(self.longest));
        let mut rest = raw;
        while let [sign, behind @ ..] = rest {
            rest = behind;
            match (sign, behind) {
                (b'\\', [next @ (b'\\' | b'"' | b'\'' | b'$'), behind @ ..]) => {
                    text.push(*next);
                    rest = behind;
                }
                (b'$', _) if fills => match take_variable(&mut rest) {
                    Some(name) => text.extend_from_slice(&self.get(name).unwrap_or_default()),
                    // A dollar without a name is one, such as the end in a pattern.
                    None => text.push(b'$'),
                },
                _ => text.push(*sign),
            }
            if text.len() > self.longest {
                return Err(LONG);
            }
        }
        Ok(text)
    }
}

/// Bytes that the conditions of a page and of all pages in it fill in and compare at most.
const MOST_COMPARED: usize = 16 * 1024 * 1024;

/// The mistake in the writing of a condition, if it has one. Nothing is filled in for this, so no visitor can bring one about.
pub fn check(text: &[u8], known: Known<'_>) -> Result<(), &'static str> {
    decide(text, false, known).map(|_| ())
}

/// Whether the text of a condition holds. An empty one does not.
pub fn holds(text: &[u8], known: Known<'_>) -> Result<bool, &'static str> {
    decide(text, true, known)
}

fn decide(text: &[u8], counts: bool, known: Known<'_>) -> Result<bool, &'static str> {
    if text.trim_ascii().is_empty() {
        return Ok(false);
    }
    let mut condition = Condition { rest: text, open: 0, known };
    let holds = condition.either(counts)?;
    if condition.rest.trim_ascii().is_empty() { Ok(holds) } else { Err(CONDITION) }
}

/// A condition on the way from its first sign to its last. Variables are filled in behind that, so what a visitor sends can never
/// change what is compared.
struct Condition<'c, 'k> {
    rest: &'c [u8],
    /// Brackets that are open.
    open: usize,
    known: Known<'k>,
}

impl<'c> Condition<'c, '_> {
    /// `a || b`. A part that does not count any more is only read.
    fn either(&mut self, counts: bool) -> Result<bool, &'static str> {
        let mut holds = self.both(counts)?;
        while self.takes(b"||") {
            holds |= self.both(counts && !holds)?;
        }
        Ok(holds)
    }

    /// `a && b`.
    fn both(&mut self, counts: bool) -> Result<bool, &'static str> {
        let mut holds = self.one(counts)?;
        while self.takes(b"&&") {
            holds &= self.one(counts && holds)?;
        }
        Ok(holds)
    }

    /// `a`, `!a` or `(a)`.
    fn one(&mut self, counts: bool) -> Result<bool, &'static str> {
        let mut is_turned = false;
        while self.takes(b"!") {
            is_turned = !is_turned;
        }
        if !self.takes(b"(") {
            return Ok(self.comparison(counts)? != is_turned);
        }
        self.open += 1;
        if self.open > DEEPEST {
            return Err("the condition has more than 32 brackets in each other");
        }
        let holds = self.either(counts)?;
        if !self.takes(b")") {
            return Err(CONDITION);
        }
        self.open -= 1;
        Ok(holds != is_turned)
    }

    /// `$a`, `$a = text`, `$a != "text"` or `$a = /pattern/`.
    fn comparison(&mut self, counts: bool) -> Result<bool, &'static str> {
        self.rest = self.rest.trim_ascii_start();
        let left = match take_quoted(&mut self.rest) {
            Some((text, _)) => text,
            None => {
                let text = take(&mut self.rest, |sign| is_name(sign) || b"${}".contains(&sign));
                Some(text).filter(|text| !text.is_empty()).ok_or(CONDITION)?
            }
        };
        let left = if counts { self.fill(left)? } else { Vec::new() };
        let is_turned = self.takes(b"!=");
        if !(is_turned || self.takes(b"==") || self.takes(b"=")) {
            return Ok(!left.is_empty());
        }

        self.rest = self.rest.trim_ascii_start();
        let right = match (take_quoted(&mut self.rest), self.rest) {
            (Some((text, _)), _) => text,
            (None, [b'"' | b'\'' | b'~', ..]) => return Err(CONDITION),
            // A single slash is the address of the first page.
            (None, [b'/', behind @ ..]) if !self.is_over(behind.trim_ascii_start()) => {
                let pattern = self.take_pattern()?;
                return Ok(counts && {
                    let pattern = self.fill(pattern)?;
                    self.known.values.is_match(&pattern, &left)? != is_turned
                });
            }
            (None, _) => self.take_text(),
        };
        Ok(counts && (self.fill(right)? == left) != is_turned)
    }

    /// A side of a comparison with its variables. Few signs of a page can name a long one again and again.
    fn fill(&self, raw: &[u8]) -> Result<Vec<u8>, &'static str> {
        let text = self.known.fill(raw)?;
        let compared = self.known.set.compared.get() + text.len();
        self.known.set.compared.set(compared);
        if compared > MOST_COMPARED { Err("the conditions of the page compare more than 16 MB") } else { Ok(text) }
    }

    /// Takes `/pattern/`. A `/` ends it when the comparison is over behind it, and belongs to the pattern otherwise.
    fn take_pattern(&mut self) -> Result<&'c [u8], &'static str> {
        let mut at = 1;
        while let Some(sign) = self.rest.get(at) {
            if *sign == b'/' && self.is_over(self.rest[at + 1..].trim_ascii_start()) {
                let pattern = &self.rest[1..at];
                self.rest = &self.rest[at + 1..];
                return Ok(pattern);
            }
            at += if *sign == b'\\' { 2 } else { 1 };
        }
        Err(r#"the pattern has no "/" at its end, and a text that begins with "/" needs quotes"#)
    }

    /// Takes a text without quotes. `\/` at its start is a slash that begins no pattern.
    fn take_text(&mut self) -> &'c [u8] {
        let mut at = 0;
        while let Some(rest) = self.rest.get(at..).filter(|rest| !self.is_over(rest)) {
            at += if rest[0] == b'\\' { 2 } else { 1 };
        }
        let (text, behind) = self.rest.split_at(at.min(self.rest.len()));
        self.rest = behind;
        let text = text.trim_ascii_end();
        text.strip_prefix(b"\\").filter(|text| text.starts_with(b"/")).unwrap_or(text)
    }

    /// Whether a comparison is over before this.
    fn is_over(&self, rest: &[u8]) -> bool {
        rest.is_empty() || rest.starts_with(b"&&") || rest.starts_with(b"||") || (self.open > 0 && rest.starts_with(b")"))
    }

    fn takes(&mut self, sign: &[u8]) -> bool {
        let behind = self.rest.trim_ascii_start().strip_prefix(sign);
        self.rest = behind.unwrap_or(self.rest);
        behind.is_some()
    }
}

/// Signs that mean something in HTML become text.
pub fn as_entities(value: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(value.len());
    for sign in value {
        match sign {
            b'&' => text.extend_from_slice(b"&amp;"),
            b'<' => text.extend_from_slice(b"&lt;"),
            b'>' => text.extend_from_slice(b"&gt;"),
            b'"' => text.extend_from_slice(b"&quot;"),
            b'\'' => text.extend_from_slice(b"&#39;"),
            sign => text.push(*sign),
        }
    }
    text
}

/// Signs that have no place in an address are written as `%` and a number. What divides an address stays.
pub fn as_address(value: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = Vec::with_capacity(value.len());
    for sign in value {
        if sign.is_ascii_alphanumeric() || b"-_.~/:@!$&()*+,;=?".contains(sign) {
            text.push(*sign);
        } else {
            text.extend_from_slice(&[b'%', DIGITS[usize::from(sign >> 4)], DIGITS[usize::from(sign & 15)]]);
        }
    }
    text
}
