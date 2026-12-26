//! What a rule does with a value: `@rx`, `@pm`, `@detectSQLi` and the rest.
use crate::{
    bytes::ByteSet,
    injection::{sqli, xss},
    pattern::{self, Need, Pattern},
    seclang, source,
    template::{Names, Template, number},
};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use std::{net::IpAddr, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    BeginsWith,
    Contains,
    ContainsWord,
    EndsWith,
    Equals,
    Within,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
}

impl Order {
    pub fn holds(self, a: i64, b: i64) -> bool {
        match self {
            Self::Eq => a == b,
            Self::Ge => a >= b,
            Self::Gt => a > b,
            Self::Le => a <= b,
            Self::Lt => a < b,
        }
    }
}

#[derive(Debug)]
pub enum Param {
    Fixed(i64),
    Template(Template),
}

pub enum Operator {
    Always,
    Never,
    Rx {
        pattern: Pattern,
        /// Keep the groups of every match, not only of the first.
        global: bool,
    },
    Pm {
        phrases: Vec<Vec<u8>>,
        find: AhoCorasick,
    },
    Text(Text, Template),
    Number(Order, Param),
    IpMatch {
        networks: Vec<(IpAddr, u8)>,
        /// The rule wants an address that is not in the list.
        negated: bool,
    },
    /// Matches when a byte of this set is present.
    ByteRange(ByteSet),
    UrlEncoding,
    Utf8Encoding,
    SqlInjection,
    Xss,
    CardNumber(Pattern),
}

/// Receives the number and the text of each captured group.
pub type Capture<'a> = dyn FnMut(usize, &[u8]) + 'a;

impl Operator {
    /// Whether nothing but the value decides the result.
    pub fn is_fixed(&self) -> bool {
        match self {
            Self::Text(_, t) => t.fixed().is_some(),
            Self::Number(_, param) => matches!(param, Param::Fixed(_)),
            _ => true,
        }
    }

    /// Whether every match gives a rule something to keep. Those that look for a text keep it, unlike in ModSecurity: some
    /// rules log what `@contains` found, and would show what an earlier rule kept.
    pub fn captures(&self) -> bool {
        use Operator::*;
        matches!(self, Rx { .. } | Pm { .. } | Text(..) | SqlInjection | Xss | CardNumber(_))
    }

    /// `name` comes without `@`. Files are looked up next to the rule file `place`.
    pub fn parse(name: &str, param: &str, place: &Path, names: &mut Names) -> Result<Self, String> {
        let text = |kind, names: &mut Names| Ok(Self::Text(kind, Template::parse(param, names)?));
        let compare = |order, names: &mut Names| {
            let t = Template::parse(param, names)?;
            Ok(Self::Number(order, t.fixed().map(|s| Param::Fixed(number(s))).unwrap_or(Param::Template(t))))
        };
        match &name.to_ascii_lowercase()[..] {
            "rx" | "rxglobal" if param.contains("%{") => Err("a pattern cannot contain %{...}".into()),
            "rx" => Ok(Self::Rx { pattern: Pattern::new(param)?, global: false }),
            "rxglobal" => Ok(Self::Rx { pattern: Pattern::new(param)?, global: true }),
            "pm" => {
                let list = snort_content(param).unwrap_or_else(|| param.into());
                phrases(list.split(u8::is_ascii_whitespace).map(<[u8]>::to_vec).collect())
            }
            "pmf" | "pmfromfile" => {
                let mut all = Vec::new();
                for path in param.split_ascii_whitespace() {
                    all.extend(lines(place, path)?);
                }
                phrases(all)
            }
            "beginswith" => text(Text::BeginsWith, names),
            "contains" | "strmatch" => text(Text::Contains, names),
            "containsword" => text(Text::ContainsWord, names),
            "endswith" => text(Text::EndsWith, names),
            "streq" => text(Text::Equals, names),
            "within" => text(Text::Within, names),
            "eq" => compare(Order::Eq, names),
            "ge" => compare(Order::Ge, names),
            "gt" => compare(Order::Gt, names),
            "le" => compare(Order::Le, names),
            "lt" => compare(Order::Lt, names),
            "ipmatch" => networks(param.split(',')),
            "ipmatchf" | "ipmatchfromfile" => {
                let list = lines(place, param)?;
                networks(list.iter().map(|l| std::str::from_utf8(l).unwrap_or_default()))
            }
            "validatebyterange" => byte_range(param),
            "validateurlencoding" => Ok(Self::UrlEncoding),
            "validateutf8encoding" => Ok(Self::Utf8Encoding),
            "detectsqli" => Ok(Self::SqlInjection),
            "detectxss" => Ok(Self::Xss),
            "verifycc" => Ok(Self::CardNumber(Pattern::new(param)?)),
            "unconditionalmatch" => Ok(Self::Always),
            "nomatch" => Ok(Self::Never),
            _ => Err(format!("the operator @{name} is not supported")),
        }
    }

    /// What a value must contain before this operator can match it.
    pub fn need(&self) -> Need {
        let sets = |sets: &[ByteSet]| Need { sets: sets.to_vec(), least: 1, ..Need::default() };
        match self {
            Self::Rx { pattern, .. } => pattern.need(),
            Self::Pm { phrases, .. } => pattern::need_of(phrases.clone()),
            Self::Text(Text::Within, t) => Need { most: t.fixed().map_or(usize::MAX, <[u8]>::len), ..Need::default() },
            Self::Text(kind, t) => {
                let need = t.fixed().map(|t| pattern::need_of(vec![t.to_vec()])).unwrap_or_default();
                Need { most: t.fixed().filter(|_| *kind == Text::Equals).map_or(usize::MAX, <[u8]>::len), ..need }
            }
            Self::ByteRange(set) => sets(&[*set]),
            Self::UrlEncoding => sets(&[ByteSet::of(b"%")]),
            Self::Utf8Encoding => sets(&[ByteSet::EMPTY.with(0x80, 0xff)]),
            Self::Xss => sets(&[ByteSet::of(b"<=")]),
            Self::CardNumber(_) => sets(&[ByteSet::EMPTY.with(b'0', b'9')]),
            _ => Need::default(),
        }
    }

    /// Whether `value` matches. `expand` writes out a template, `capture` is there when the rule keeps what matched.
    pub fn matches(&self, value: &[u8], expand: &dyn Fn(&Template, &mut Vec<u8>), capture: Option<&mut Capture>) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Rx { pattern, global } => {
                let found = pattern.is_match(value);
                if let (true, Some(capture)) = (found, capture) {
                    pattern.captures(value, *global, capture);
                }
                found
            }
            Self::Pm { find, phrases } => {
                let found = find.find(value);
                if let (Some(m), Some(capture)) = (&found, capture) {
                    capture(0, &phrases[m.pattern()]);
                }
                found.is_some()
            }
            Self::Text(kind, t) => {
                let mut buffer = Vec::new();
                let param = t.fixed().unwrap_or_else(|| {
                    expand(t, &mut buffer);
                    &buffer
                });
                let found = text(*kind, param, value);
                if let (true, Some(capture)) = (found, capture) {
                    capture(0, if *kind == Text::Within { value } else { param });
                }
                found
            }
            Self::Number(order, param) => {
                let b = match param {
                    Param::Fixed(n) => *n,
                    Param::Template(t) => {
                        let mut buffer = Vec::new();
                        expand(t, &mut buffer);
                        number(&buffer)
                    }
                };
                order.holds(number(value), b)
            }
            Self::IpMatch { networks, negated } => {
                let end = memchr::memchr(0, value).unwrap_or(value.len());
                if *negated && end < value.len() {
                    // Some backends read an address up to a NUL. It is in a list of bad ones then, and in none of good ones.
                    return false;
                }
                let ip = std::str::from_utf8(&value[..end]).ok().and_then(|v| v.parse::<IpAddr>().ok());
                ip.is_some_and(|ip| networks.iter().any(|n| contains(*n, ip)))
            }
            Self::ByteRange(set) => value.iter().any(|b| set.has(*b)),
            Self::UrlEncoding => !valid_url_encoding(value),
            Self::Utf8Encoding => std::str::from_utf8(value).is_err(),
            Self::SqlInjection => {
                let found = sqli::detect(value);
                if let (Some(fingerprint), Some(capture)) = (found, capture) {
                    capture(0, &fingerprint[..fingerprint.iter().position(|kind| *kind == 0).unwrap_or(fingerprint.len())]);
                }
                found.is_some()
            }
            Self::Xss => {
                let found = xss::detect(value);
                if let (true, Some(capture)) = (found, capture) {
                    capture(0, value);
                }
                found
            }
            Self::CardNumber(regex) => {
                let mut at = 0;
                while let Some(m) = (at <= value.len()).then(|| regex.find_at(value, at)).flatten() {
                    // The digits from the last to the first. A card number has at most 19.
                    let digits: Vec<usize> = m.clone().rev().filter(|i| value[*i].is_ascii_digit()).take(20).collect();
                    if digits.len() < 20 && luhn(digits.iter().map(|i| value[*i] - b'0')) {
                        if let Some(capture) = capture {
                            capture(0, &value[m]);
                        }
                        return true;
                    }
                    // A match that starts before this place ends with the same digits, so nothing is read again and again.
                    at = digits.last().map_or(m.end, |i| i + 1).max(m.start + 1);
                }
                false
            }
        }
    }
}

/// Reads phrases in the notation of Snort: `|` begins and ends bytes in hexadecimal, and a backslash stands before `:`, `;`,
/// `"` and itself. `None` means that the text does not follow it and is meant as it is.
fn snort_content(param: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (i, part) in param.split('|').enumerate() {
        if i % 2 == 1 {
            for pair in part.as_bytes().chunks(2) {
                out.push(u8::from_str_radix(std::str::from_utf8(pair).ok().filter(|p| p.len() == 2)?, 16).ok()?);
            }
            continue;
        }
        let mut bytes = part.bytes();
        while let Some(b) = bytes.next() {
            out.push(if b == b'\\' { bytes.next().filter(|n| b":;\"\\".contains(n))? } else { b });
        }
    }
    Some(out)
}

fn phrases(mut list: Vec<Vec<u8>>) -> Result<Operator, String> {
    list.retain(|p| !p.is_empty());
    let find = AhoCorasick::builder().ascii_case_insensitive(true).kind(Some(AhoCorasickKind::ContiguousNFA)).build(&list);
    Ok(Operator::Pm { find: find.map_err(|e| e.to_string())?, phrases: list })
}

/// The lines of a data file without comments and empty lines.
fn lines(place: &Path, path: &str) -> Result<Vec<Vec<u8>>, String> {
    let path = seclang::resolve(place, path);
    let text = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.split(|b| *b == b'\n').map(|l| l.trim_ascii().to_vec()).filter(|l| !l.is_empty() && l[0] != b'#').collect())
}

fn networks<'a>(list: impl Iterator<Item = &'a str>) -> Result<Operator, String> {
    let parse = |text: &str| {
        let (ip, bits) = text.trim().split_once('/').map_or((text.trim(), None), |(ip, bits)| (ip, Some(bits)));
        let ip: IpAddr = ip.parse().ok()?;
        let most = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.map_or(Some(most), |b| b.parse().ok())?;
        (bits <= most).then_some((ip, bits))
    };
    let list: Result<_, String> = list.map(|t| parse(t).ok_or_else(|| format!("{t:?} is not an address or a network"))).collect();
    Ok(Operator::IpMatch { networks: list?, negated: false })
}

fn contains((network, bits): (IpAddr, u8), ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(n), IpAddr::V4(ip)) => bits == 0 || (n.to_bits() ^ ip.to_bits()) >> (32 - bits) == 0,
        (IpAddr::V6(n), IpAddr::V6(ip)) => bits == 0 || (n.to_bits() ^ ip.to_bits()) >> (128 - bits) == 0,
        _ => false,
    }
}

/// `32-126,9` lists the bytes that are allowed.
fn byte_range(param: &str) -> Result<Operator, String> {
    let mut allowed = ByteSet::EMPTY;
    for part in param.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        match (lo.trim().parse(), hi.trim().parse()) {
            (Ok(lo), Ok(hi)) if lo <= hi => allowed = allowed.with(lo, hi),
            _ => return Err(format!("{part:?} is not a range of bytes")),
        }
    }
    Ok(Operator::ByteRange(allowed.invert()))
}

fn text(kind: Text, param: &[u8], value: &[u8]) -> bool {
    match kind {
        Text::BeginsWith => value.starts_with(param),
        Text::EndsWith => value.ends_with(param),
        Text::Equals => value == param,
        Text::Contains => memchr::memmem::find(value, param).is_some(),
        Text::Within => memchr::memmem::find(param, value).is_some(),
        Text::ContainsWord => {
            let is_word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            param.is_empty()
                || (0..value.len())
                    .any(|i| value[i..].starts_with(param) && !(i > 0 && is_word(value.get(i - 1))) && !is_word(value.get(i + param.len())))
        }
    }
}

/// Whether every `%` is followed by two hexadecimal digits.
pub fn valid_url_encoding(s: &[u8]) -> bool {
    memchr::memchr_iter(b'%', s).all(|i| s.get(i + 1..i + 3).is_some_and(|d| d.iter().all(u8::is_ascii_hexdigit)))
}

/// Checks a card number, given its digits from the last to the first.
fn luhn(digits: impl ExactSizeIterator<Item = u8>) -> bool {
    let has_digits = digits.len() > 0;
    let doubled = |d: u8| if d > 4 { d * 2 - 9 } else { d * 2 };
    let sum: u8 = digits.enumerate().map(|(i, d)| if i % 2 == 1 { doubled(d) } else { d }).sum();
    has_digits && sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(name: &str, param: &str, value: &[u8]) -> bool {
        let operator = Operator::parse(name, param, Path::new(""), &mut Names::default()).unwrap();
        operator.matches(value, &|_, _| (), None)
    }

    #[test]
    fn finds_card_numbers() {
        assert!(matches("verifycc", r"\d{13,16}", b"card 4111111111111111 of"));
        assert!(matches("verifycc", r"[\d ]+", b"card 4111 1111 1111 1111 of"));
        assert!(matches("verifycc", r"\d*", b"card 4111111111111111"));
        assert!(!matches("verifycc", r"\d{13,16}", b"card 4111111111111113 of"));
        assert!(!matches("verifycc", r"\d*", b""));
        // Work that grew with the square of the length would keep this running for minutes.
        assert!(!matches("verifycc", r"[\d ]{20,}", &b"1 ".repeat(200_000)));
    }
}
