//! What a rule does with a value: `@rx`, `@pm`, `@detectSQLi` and the rest.
use crate::{
    bytes::ByteSet,
    injection::{sqli, xss},
    judge::{self, Kind},
    model::Model,
    pattern::{self, Need, Pattern},
    seclang, source,
    template::{Names, Template, number},
};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use std::{net::IpAddr, path::Path, sync::Arc};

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

type Check = fn(&[u8]) -> bool;

/// Expressions which use lookaround, UTF or an explicit limit are kept separate from the linear engine.
pub struct Bounded {
    first: pcre2::bytes::Regex,
    retry: Option<pcre2::bytes::Regex>,
    check: Option<Check>,
    step: bool,
    utf: bool,
}

impl Bounded {
    fn compile(pattern: &str, limits: pattern::Limits, check: Option<Check>, global: bool) -> Result<Operator, String> {
        let first = pattern::bounded(pattern, limits)?;
        let retry = global.then(|| pattern::bounded(&format!("(*NOTEMPTY_ATSTART){pattern}"), limits)).transpose()?;
        // These patterns can skip valid candidates, or reset the reported start.
        let step = check.is_some() && [r"\K", r"\G", "(*SKIP", "(*COMMIT", "(*PRUNE"].iter().any(|s| pattern.contains(s));
        let utf = pattern.starts_with("(*UTF");
        Ok(Operator::Bounded(Box::new(Self { first, retry, check, step, utf })))
    }

    fn matches(&self, value: &[u8], mut capture: Option<&mut Capture>) -> Result<bool, bool> {
        if value.len() > 1 << 20 {
            return Err(true);
        }
        let mut loc = self.first.capture_locations();
        let (mut at, mut n, mut retry) = (0, 0, false);
        for _ in 0..1024 {
            if self.utf && value.get(at).is_some_and(|b| b & 0xc0 == 0x80) {
                at += 1;
                continue;
            }
            let rx = if retry { self.retry.as_ref().unwrap_or(&self.first) } else { &self.first };
            let m = rx.captures_read_at(&mut loc, value, at).map_err(|e| matches!(e.code(), -47 | -53 | -63))?;
            let Some(m) = m else {
                if self.step && at < value.len() {
                    at += 1;
                    continue;
                }
                return Ok(n > 0);
            };
            // Resetting the start inside a lookbehind can point before the requested offset.
            if m.start() < at || m.end() < m.start() || m.end() > value.len() {
                return Err(false);
            }
            let group = |i| loc.get(i).and_then(|(a, b)| value.get(a..b));
            if let Some(check) = self.check {
                if let Some(found) = (0..loc.len()).rev().filter_map(group).find(|s| check(s)) {
                    if let Some(capture) = capture {
                        capture(0, found);
                    }
                    return Ok(true);
                }
                at = if self.step { at + 1 } else { m.start() + 1 };
                if at > value.len() {
                    return Ok(false);
                }
                continue;
            }
            let Some(capture) = &mut capture else { return Ok(true) };
            for bytes in (0..loc.len()).filter_map(group) {
                capture(n, bytes);
                n += 1;
                if n == Pattern::GROUPS {
                    return Ok(true);
                }
            }
            if self.retry.is_none() || m.end() == value.len() {
                return Ok(true);
            }
            // Retry a zero-width match at the same offset once, excluding that empty alternative.
            if retry && m.end() == at {
                return Err(false);
            }
            retry = m.start() == m.end();
            at = m.end();
        }
        Err(true)
    }
}

pub enum Operator {
    Always,
    GeoLookup,
    Fuzzy(crate::fuzzy::List),
    Validate(Result<Box<crate::body::schema::Schema>, String>),
    Script(crate::script::Script),
    Inspect(crate::inspect::Helper),
    Never,
    Dynamic(Template, bool),
    Bounded(Box<Bounded>),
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
    /// Whether the value is a path that leads out of its folder, in one of the ways of writing that checks do not know.
    Traversal,
    /// Whether the value holds an attack of this kind, by what was learned from others.
    Attack(Arc<Model>, Kind),
    CardNumber(Pattern),
    Identifier(Pattern, fn(&[u8]) -> bool),
}

/// Receives the number and the text of each captured group.
pub type Capture<'a> = dyn FnMut(usize, &[u8]) + 'a;

impl Operator {
    /// Whether nothing but the value decides the result.
    pub fn is_fixed(&self) -> bool {
        match self {
            Self::Script(_) | Self::Inspect(_) | Self::GeoLookup | Self::Dynamic(..) | Self::Bounded(..) => false,
            Self::Text(_, t) => t.fixed().is_some(),
            Self::Number(_, param) => matches!(param, Param::Fixed(_)),
            _ => true,
        }
    }

    /// Whether every match gives a rule something to keep. Those that look for a text keep it, unlike in ModSecurity: some
    /// rules log what `@contains` found, and would show what an earlier rule kept.
    pub fn captures(&self) -> bool {
        use Operator::*;
        matches!(
            self,
            Dynamic(..)
                | Bounded(..)
                | Rx { .. }
                | Pm { .. }
                | Text(..)
                | SqlInjection
                | Xss
                | Traversal
                | Attack(..)
                | CardNumber(_)
                | Identifier(..)
        )
    }

    /// `name` comes without `@`. Files are looked up next to the rule file `place`.
    pub fn parse(name: &str, param: &str, place: &Path, names: &mut Names) -> Result<Self, String> {
        let text = |kind, names: &mut Names| Ok(Self::Text(kind, Template::parse(param, names)?));
        let compare = |order, names: &mut Names| {
            let t = Template::parse(param, names)?;
            Ok(Self::Number(order, t.fixed().map(|s| Param::Fixed(number(s))).unwrap_or(Param::Template(t))))
        };
        match &name.to_ascii_lowercase()[..] {
            kind @ ("rx" | "rxglobal") if param.contains("%{") => Ok(Self::Dynamic(Template::parse(param, names)?, kind == "rxglobal")),
            kind @ ("rx" | "rxglobal" | "verifycc" | "verifycpf" | "verifyssn" | "verifysvnr") => {
                let global = kind == "rxglobal";
                let check: Option<Check> = match kind {
                    "verifycc" => Some(card),
                    "verifycpf" => Some(cpf),
                    "verifyssn" => Some(ssn),
                    "verifysvnr" => Some(svnr),
                    _ => None,
                };
                let limits = names.limits;
                // A regular @rx never needs backtracking, even when the enclosing
                // configuration sets limits for other operators.
                let rescan = (check.is_some() || global) && (limits.steps.is_some() || limits.depth.is_some());
                if rescan || param.starts_with("(*UTF") || param.contains(r"\K") || param.contains(r"\G") {
                    return Bounded::compile(param, limits, check, global);
                }
                let linear = if check.is_some() && kind != "verifycc" { identifier_pattern(param) } else { Pattern::new(param) };
                let pattern = match linear {
                    Ok(p) => p,
                    Err(e)
                        if param.contains("(?")
                            || param.contains("(*")
                            || param.as_bytes().windows(2).any(|p| p[0] == b'\\' && p[1].is_ascii_digit()) =>
                    {
                        return Bounded::compile(param, limits, check, global).map_err(|_| e);
                    }
                    Err(e) => return Err(e),
                };
                Ok(match check {
                    Some(_) if kind == "verifycc" => Self::CardNumber(pattern),
                    Some(f) => Self::Identifier(pattern, f),
                    None => Self::Rx { pattern, global },
                })
            }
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
            kind @ ("validatedtd" | "validateschema") => {
                let path = seclang::resolve(place, param);
                let bytes = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                Ok(Self::Validate(crate::body::schema::Schema::new(&bytes, kind == "validatedtd").map(Box::new)))
            }
            "inspectfile" => {
                let path = seclang::resolve(place, param);
                if path.extension().is_some_and(|e| e == "lua") {
                    let bytes = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    return crate::script::Script::new(&bytes).map(Self::Script);
                }
                crate::inspect::Helper::new(&path).map(Self::Inspect)
            }
            "fuzzyhash" => {
                let (file, score) = param.rsplit_once(char::is_whitespace).ok_or("use @fuzzyHash file minimum-score")?;
                let path = seclang::resolve(place, file.trim_end());
                let data = source::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                crate::fuzzy::List::new(&data, score.parse().map_err(|_| "use a fuzzy hash score from 0 to 100")?).map(Self::Fuzzy)
            }
            "geolookup" => Ok(Self::GeoLookup),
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
            "detecttraversal" => Ok(Self::Traversal),
            "detectattack" => {
                let (file, word) = param.trim().rsplit_once(' ').unwrap_or((param.trim(), ""));
                let kind = Kind::of(word).ok_or_else(|| {
                    let words = Kind::ALL.map(|(word, _)| word).join(", ");
                    format!("write the file of the model and then what to look for, which is one of {words}")
                })?;
                let path = seclang::resolve(place, file.trim_end());
                let model = source::read(&path).map_err(|e| e.to_string()).and_then(|bytes| Model::shared(&bytes));
                model.map(|model| Self::Attack(model, kind)).map_err(|e| format!("{}: {e}", path.display()))
            }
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
            Self::Traversal => judge::need_of_climbing(),
            Self::Attack(..) => Need { least: 3, ..sets(&[judge::signs()]) },
            Self::CardNumber(_) | Self::Identifier(..) => sets(&[ByteSet::EMPTY.with(b'0', b'9')]),
            _ => Need::default(),
        }
    }

    /// Whether `value` matches. `expand` writes out a template, `capture` is there when the rule keeps what matched.
    pub(crate) fn checked(
        &self,
        value: &[u8],
        expand: &dyn Fn(&Template, &mut Vec<u8>),
        capture: Option<&mut Capture>,
    ) -> Result<bool, bool> {
        match self {
            Self::Dynamic(template, global) => {
                let mut text = Vec::new();
                expand(template, &mut text);
                Ok(pattern::Small::new(&text).ok_or(false)?.matches(value, *global, capture))
            }
            Self::Bounded(rx) => rx.matches(value, capture),
            _ => Ok(self.matches(value, expand, capture)),
        }
    }

    pub fn matches(&self, value: &[u8], expand: &dyn Fn(&Template, &mut Vec<u8>), capture: Option<&mut Capture>) -> bool {
        match self {
            Self::Bounded(..) | Self::Dynamic(..) => self.checked(value, expand, capture).unwrap_or(false),
            Self::Always => true,
            Self::Validate(schema) => !schema.as_ref().is_ok_and(|s| s.valid(value)),
            Self::Fuzzy(list) => list.matches(value),
            Self::Inspect(helper) => helper.rejects(value, &mut crate::inspect::Budget::default()),
            Self::Script(_) | Self::GeoLookup | Self::Never => false,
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
            Self::Attack(model, kind) => {
                let place = judge::place(model, value, *kind);
                if let (Some(place), Some(capture)) = (&place, capture) {
                    capture(0, place);
                }
                place.is_some()
            }
            Self::Traversal => {
                let found = judge::climbs(value);
                if let (true, Some(capture)) = (found, capture) {
                    capture(0, value);
                }
                found
            }
            Self::Identifier(pattern, check) => {
                let Some(found) = pattern.verified(value, *check) else { return false };
                if let Some(capture) = capture {
                    capture(0, found);
                }
                true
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
    let path = if path.starts_with("https://") { source::mirror(place, path)? } else { seclang::resolve(place, path) };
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

/// The number checks follow the line anchors of ModSecurity 3, including on a rescan.
fn identifier_pattern(param: &str) -> Result<Pattern, String> {
    if param.contains(['^', '$']) { Pattern::new(&format!("(?m){param}")) } else { Pattern::new(param) }
}

/// CPF and SVNR use the first digits up to a NUL. The SSN check counts every digit in the match.
fn digits<const N: usize>(text: &[u8], exact: bool) -> Option<[u16; N]> {
    let mut values = text.iter().take_while(|b| exact || **b != 0).filter(|b| b.is_ascii_digit()).map(|b| u16::from(b - b'0'));
    let mut number = [0; N];
    for digit in &mut number {
        *digit = values.next()?;
    }
    if exact && values.next().is_some() || number.iter().all(|d| *d == number[0]) {
        return None;
    }
    Some(number)
}

/// Brazil. Each of the last two digits checks all those before it.
fn cpf(text: &[u8]) -> bool {
    let Some(d) = digits::<11>(text, false) else { return false };
    let check = |n: usize| {
        let sum = d[..n].iter().rev().zip(2..).map(|(d, w)| d * w).sum::<u16>();
        (11 - sum % 11) % 11 % 10 == d[n]
    };
    d != [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0] && check(9) && check(10)
}

/// United States. The ranges are those that the ModSecurity operator recognizes.
fn ssn(text: &[u8]) -> bool {
    let Some(d) = digits::<9>(text, true) else { return false };
    let area = d[0] * 100 + d[1] * 10 + d[2];
    (1..740).contains(&area) && area != 666 && d[3..5] != [0, 0] && d[5..] != [0; 4] && !d.windows(2).all(|pair| pair[0] + 1 == pair[1])
}

/// Austria. The fourth digit checks the serial number and date.
fn svnr(text: &[u8]) -> bool {
    let Some(d) = digits::<10>(text, false) else { return false };
    let sum = d.iter().zip([3, 7, 9, 0, 5, 8, 4, 2, 1, 6]).map(|(d, w)| d * w).sum::<u16>();
    !matches!(d, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] | [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]) && sum % 11 % 10 == d[3]
}

/// Checks a card number, given its digits from the last to the first.
fn card(value: &[u8]) -> bool {
    let digits: Vec<_> = value.iter().rev().filter(|b| b.is_ascii_digit()).take(20).map(|b| b - b'0').collect();
    digits.len() < 20 && luhn(digits.into_iter())
}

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
    fn verifies_the_captured_identifier_and_rescans_overlaps() {
        for (name, pattern, input, expected) in [
            ("verifyCPF", r"x(\d{11})", "x01081751460", "01081751460"),
            ("verifySSN", r"\d{9}", "9574578065", "574578065"),
            ("verifySVNR", r"\d{4} ?\d{6}", "1234 567890 1237 010180", "1237 010180"),
        ] {
            let op = Operator::parse(name, pattern, Path::new(""), &mut Names::default()).unwrap();
            let mut groups = Vec::new();
            assert!(op.matches(input.as_bytes(), &|_, _| (), Some(&mut |n, text| groups.push((n, text.to_vec())))));
            assert_eq!(groups, [(0, expected.as_bytes().to_vec())]);
        }
        assert!(!matches("verifyCPF", r"\A\d{11}", b"901081751460"));
        assert!(!matches("verifyCPF", r"\d{11}", b"01081751461"));
        assert!(!matches("verifySSN", r"\A\d+", b"5745780650"));
        assert!(!matches("verifySVNR", r"\d{10}", b"1237010181"));
        assert!(!matches("verifyCPF", r"\d*", &vec![b'0'; 100_000]));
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
