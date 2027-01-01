//! Turns the PCRE patterns of rule files into `regex` patterns, and works out what a value must contain before a
//! pattern can match it.
use crate::{bits::Mix, bytes::ByteSet};
use regex_automata::{
    Anchored, Input,
    hybrid::dfa::DFA,
    meta::{Cache, Config, Regex},
    nfa::thompson::{NFA, State},
    util::{iter::Searcher, look, syntax},
};
use regex_syntax::{
    ParserBuilder,
    hir::{Class, Hir, HirKind, Look},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    hash::BuildHasherDefault,
    ops::Range,
    rc::Rc,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// A pattern that is compiled when a value needs it first: most values never get past the filter, and hundreds of
/// compiled patterns are the largest part of a rule set. What a search writes down belongs to the thread, so cores
/// never wait for each other.
#[derive(Clone)]
pub struct Pattern(Arc<Inner>);

struct Inner {
    text: String,
    number: u32,
    regex: OnceLock<Regex>,
    extended: Option<lookaround::Regex>,
}

/// The automata that the searches of a thread build as they go, by the number of the pattern.
#[derive(Default)]
struct Built {
    caches: HashMap<u32, (Cache, usize), BuildHasherDefault<Mix>>,
    /// Bytes in use.
    size: usize,
}

impl Built {
    /// Everything starts over beyond this, so no text can make a thread use more.
    const MOST: usize = 4 << 20;
    const MOST_PER_PATTERN: usize = 1 << 20;
}

thread_local! {
    static BUILT: RefCell<Built> = RefCell::default();
}

impl Pattern {
    /// Reads a pattern the way ModSecurity 2 does: bytes, `.` matches newlines, `$` only at the very end.
    pub fn new(pattern: &str) -> Result<Self, String> {
        Self::parse(pattern, false)
    }

    /// Only rule selectors and audit settings may opt into the bounded engine.
    pub(crate) fn selector(pattern: &str) -> Result<Self, String> {
        Self::parse(pattern, true)
    }

    fn parse(pattern: &str, allow_extended: bool) -> Result<Self, String> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let text = translate(pattern.as_bytes());
        // Whatever is wrong with it shows now, not in the middle of a request.
        let extended = match compile(&text) {
            Ok(_) => None,
            Err(e) if allow_extended && (pattern.contains("(?") || pattern.contains("(*")) => {
                Some(bounded(pattern, Limits::default()).map_err(|_| e)?)
            }
            Err(e) => return Err(e),
        };
        Ok(Self(Arc::new(Inner { text, number: COUNT.fetch_add(1, Relaxed), regex: OnceLock::new(), extended })))
    }

    pub(crate) fn extended(&self) -> bool {
        self.0.extended.is_some()
    }

    fn regex(&self) -> &Regex {
        self.0.regex.get_or_init(|| compile(&self.0.text).expect("it compiled before"))
    }

    /// Works out what every value has that this pattern matches.
    pub fn need(&self) -> Need {
        if self.extended() {
            return Need::default();
        }
        let parsed = ParserBuilder::new().unicode(false).utf8(false).dot_matches_new_line(true).build().parse(&self.0.text);
        let Ok(hir) = parsed else { return Need::default() };
        let f = facts(&hir);
        let mut need = f.need;
        if let Some(e) = f.exact {
            if e.iter().any(Vec::is_empty) {
                need = Need::default();
            } else {
                keep_better(&mut need.literals, e);
            }
        }
        drop_longer(&mut need.literals);
        let about = hir.properties();
        need.least = about.minimum_len().unwrap_or(0);
        if about.look_set_prefix().contains(Look::Start) && about.look_set_suffix().contains(Look::End) {
            need.most = about.maximum_len().unwrap_or(usize::MAX);
        }
        need
    }

    /// Whether this can match a text that begins with `start`.
    pub fn fits_after(&self, start: &[u8]) -> bool {
        if self.extended() {
            return true;
        }
        let Ok(dfa) = DFA::builder().syntax(syntax()).build(&self.0.text) else { return true };
        let mut cache = dfa.create_cache();
        let Ok(mut state) = dfa.start_state_forward(&mut cache, &Input::new(start)) else { return true };
        for b in start {
            match dfa.next_state(&mut cache, state, *b) {
                Ok(next) if next.is_dead() => return false,
                Ok(next) if !next.is_match() => state = next,
                _ => return true,
            }
        }
        true
    }

    /// Frees what this thread has built for all patterns.
    pub fn forget() {
        BUILT.take();
    }

    fn search<T>(&self, search: impl FnOnce(&mut Cache) -> T) -> T {
        BUILT.with_borrow_mut(|built| {
            let (cache, size) = built.caches.entry(self.0.number).or_insert_with(|| (self.regex().create_cache(), 0));
            let result = search(cache);
            let now = cache.memory_usage();
            built.size = built.size + now - *size;
            *size = now;
            if built.size > Built::MOST {
                *built = Built::default();
            }
            result
        })
    }

    pub fn is_match(&self, text: &[u8]) -> bool {
        if let Some(rx) = &self.0.extended {
            return timed(text.len(), |left| rx.is_match(text, left)).unwrap_or(false);
        }
        let input = Input::new(text).earliest(true);
        self.search(|cache| self.regex().search_half_with(cache, &input)).is_some()
    }

    pub fn find_at(&self, text: &[u8], start: usize) -> Option<Range<usize>> {
        let input = Input::new(text).range(start..);
        self.search(|cache| self.regex().search_with(cache, &input)).map(|m| m.range())
    }

    /// Checks each candidate from its last group to the whole match. Keep the original input for anchors.
    pub(crate) fn verified<'a>(&self, text: &'a [u8], check: fn(&[u8]) -> bool) -> Option<&'a [u8]> {
        let mut groups = self.regex().create_captures();
        let mut start = 0;
        while start < text.len() {
            let input = Input::new(text).range(start..);
            self.search(|cache| self.regex().search_captures_with(cache, &input, &mut groups));
            let found = groups.get_match()?;
            for n in (0..groups.group_len()).rev() {
                if let Some(span) = groups.get_group(n)
                    && check(&text[span.range()])
                {
                    return Some(&text[span.range()]);
                }
            }
            // Numbers can overlap. Bound the overlap so that a long run matched by \d+ costs linear time.
            start = (found.start() + 1).max(found.end().saturating_sub(64));
        }
        None
    }

    /// The groups that a rule can keep: `TX:0` for the whole match, and up to `TX:9`.
    pub const GROUPS: usize = 10;

    /// Calls `each` with the number and the text of the groups of the first match, or of `all` matches.
    pub fn captures(&self, text: &[u8], all: bool, each: &mut dyn FnMut(usize, &[u8])) {
        let mut groups = self.regex().create_captures();
        let mut matches = Searcher::new(Input::new(text));
        let mut next = || {
            matches.advance(|input| {
                self.search(|cache| self.regex().search_captures_with(cache, input, &mut groups));
                Ok(groups.get_match())
            })?;
            Some(groups.clone())
        };
        while let Some(groups) = next() {
            groups.iter().take(Self::GROUPS).enumerate().filter_map(|(n, g)| Some((n, g?))).for_each(|(n, g)| each(n, &text[g.range()]));
            if !all {
                break;
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Limits {
    pub steps: Option<u32>,
    pub depth: Option<u32>,
}

/// Only for expressions from the configuration. A request cannot supply a backtracking pattern.
pub(crate) fn bounded(pattern: &str, limits: Limits) -> Result<lookaround::Regex, String> {
    let steps = limits.steps.unwrap_or(10_000).min(100_000);
    let depth = limits.depth.unwrap_or(256).min(512);
    lookaround::Regex::new(pattern, false, lookaround::Limits { steps, depth, heap: 1024 })
}

/// So long the patterns that are not read in one go may take for one request, all together.
pub(crate) const TIME: Duration = Duration::from_millis(250);

thread_local! {
    /// What is left of it for the request that this thread reads. Without a request nobody waits for anything.
    static LEFT: Cell<Duration> = const { Cell::new(Duration::MAX) };
}

/// Does something for a request whose patterns may still take so long, and says how much is left then.
pub(crate) fn within<T>(left: &mut Duration, job: impl FnOnce() -> T) -> T {
    let before = LEFT.replace(*left);
    let result = job();
    *left = LEFT.replace(before);
    result
}

/// Whether the patterns have taken all the time there is. Then none of them matches any more.
pub(crate) fn is_over() -> bool {
    LEFT.get().is_zero()
}

/// A search in a text of this length. It learns how much time is left. What an ordinary search takes does not count.
pub(crate) fn timed<T>(length: usize, search: impl FnOnce(Duration) -> Result<T, lookaround::Stop>) -> Result<T, bool> {
    let left = LEFT.get();
    if left.is_zero() {
        return Err(true);
    }
    let begin = Instant::now();
    let result = search(left);
    let took = begin.elapsed();
    if matches!(result, Err(lookaround::Stop::Time)) {
        // The rule would count as one that does not match. So the request ends here, or a long value would get past it.
        LEFT.set(Duration::ZERO);
    } else if took > Duration::from_nanos(20_000 + 10 * length as u64) {
        LEFT.set(left.saturating_sub(took));
    }
    result.map_err(|stop| stop != lookaround::Stop::Unfit)
}

/// The pattern that matches exactly this text.
pub fn literal(text: &str) -> String {
    regex_syntax::escape(text)
}

fn syntax() -> syntax::Config {
    syntax::Config::new().unicode(false).utf8(false).dot_matches_new_line(true)
}

/// A pattern that comes with a page while the server runs. It cannot get large, and nothing of it is left when it is let go.
pub struct Small(Regex);

impl Small {
    const MOST: usize = 256 << 10;

    /// Nothing if it cannot be read or is too large.
    pub fn new(pattern: &[u8]) -> Option<Self> {
        if pattern.len() > 4096 {
            return None;
        }
        let config = Config::new().utf8_empty(false).nfa_size_limit(Some(Self::MOST)).hybrid_cache_capacity(Self::MOST);
        Regex::builder().configure(config).syntax(syntax()).build(&translate(pattern)).ok().map(Self)
    }

    /// The same for a pattern that comes with a request. One request often asks for it again and again.
    pub(crate) fn kept(pattern: &[u8]) -> Option<Rc<Self>> {
        /// Each of them may take half a megabyte.
        const MOST: usize = 8;
        type Kept = Vec<(Vec<u8>, Option<Rc<Small>>)>;
        thread_local!(static KEPT: RefCell<Kept> = const { RefCell::new(Vec::new()) });
        KEPT.with_borrow_mut(|kept| {
            if let Some((_, known)) = kept.iter().find(|(text, _)| text == pattern) {
                return known.clone();
            }
            if kept.len() == MOST {
                kept.remove(0);
            }
            let new = Self::new(pattern).map(Rc::new);
            // Nobody keeps a long text only to know that it is none.
            if pattern.len() <= 4096 {
                kept.push((pattern.to_vec(), new.clone()));
            }
            new
        })
    }

    /// Whether it matches, if there is time enough to find out. Calls `capture` with what the groups have found.
    pub(crate) fn matches(
        &self,
        value: &[u8],
        global: bool,
        left: Duration,
        mut capture: Option<&mut crate::operator::Capture>,
    ) -> Result<bool, lookaround::Stop> {
        /// The groups are read once more, and that takes as long as both are large.
        const GROUPS: usize = 2 << 30;
        let (begin, mut end) = (Instant::now(), value.len().min(4096));
        while !self.0.is_match(Input::new(value).range(..end)) {
            if end == value.len() {
                return Ok(false);
            }
            // The next part is twice as long. Nobody can end a search that has begun.
            end = value.len().min(2 * end);
            if begin.elapsed() * 4 > left {
                return Err(lookaround::Stop::Limit);
            }
        }
        let Some(capture) = &mut capture else { return Ok(true) };
        let (size, mut groups, mut n) = (self.0.memory_usage(), self.0.create_captures(), 0);
        for found in self.0.find_iter(value) {
            if size.saturating_mul(found.len()) > GROUPS || begin.elapsed() * 2 > left {
                return Err(lookaround::Stop::Limit);
            }
            self.0.search_captures(&Input::new(value).range(found.range()).anchored(Anchored::Yes), &mut groups);
            for span in groups.iter().flatten() {
                capture(n, &value[span.range()]);
                n += 1;
                if n == Pattern::GROUPS {
                    return Ok(true);
                }
            }
            if !global {
                break;
            }
        }
        Ok(true)
    }

    /// What the pattern and each of its groups have found, if it fits.
    pub fn groups<'t>(&self, text: &'t [u8]) -> Option<Vec<&'t [u8]>> {
        let mut found = self.0.create_captures();
        self.0.captures(text, &mut found);
        let group = |number| found.get_group(number).map_or(&[][..], |span| &text[span.range()]);
        found.is_match().then(|| (0..found.group_len()).map(group).collect())
    }
}

fn compile(text: &str) -> Result<Regex, String> {
    let config = Config::new().utf8_empty(false).nfa_size_limit(Some(64 << 20)).hybrid_cache_capacity(Built::MOST_PER_PATTERN);
    let regex = Regex::builder().configure(config).syntax(syntax()).build(text);
    regex.map_err(|e| e.syntax_error().map_or_else(|| e.to_string(), ToString::to_string))
}

fn push_byte(out: &mut String, b: u8) {
    out.push_str(&format!("\\x{b:02X}"));
}

/// One element of a pattern after its escapes are understood.
enum Atom {
    Byte(u8),
    /// Text that is already valid in a class and outside one.
    Class(&'static str),
    /// Anything else, copied as it is.
    Other,
}

/// Reads the escape that starts at the backslash `p[i]`. Returns the atom and the index after it.
fn escape(p: &[u8], i: usize, in_class: bool) -> (Atom, usize) {
    let Some(&c) = p.get(i + 1) else { return (Atom::Byte(b'\\'), i + 1) };
    let digits = |from: usize, max: usize, base: u32| {
        let n = p[from.min(p.len())..].iter().take(max).take_while(|b| (**b as char).is_digit(base)).count();
        let value = p[from.min(p.len())..][..n].iter().fold(0u32, |v, d| v * base + (*d as char).to_digit(base).unwrap_or(0));
        (value, from + n)
    };
    match c {
        b'x' if p.get(i + 2) == Some(&b'{') => {
            let (value, end) = digits(i + 3, 8, 16);
            match u8::try_from(value) {
                Ok(b) if p.get(end) == Some(&b'}') => (Atom::Byte(b), end + 1),
                _ => (Atom::Other, i + 2),
            }
        }
        b'x' => {
            let (value, end) = digits(i + 2, 2, 16);
            (Atom::Byte(value as u8), end)
        }
        b'0' => {
            let (value, end) = digits(i + 1, 3, 8);
            (Atom::Byte(value as u8), end)
        }
        b'1'..=b'7' if in_class => {
            let (value, end) = digits(i + 1, 3, 8);
            (Atom::Byte(value as u8), end)
        }
        b'a' => (Atom::Byte(7), i + 2),
        b'b' if in_class => (Atom::Byte(8), i + 2),
        b'e' => (Atom::Byte(27), i + 2),
        b'f' => (Atom::Byte(12), i + 2),
        b'n' => (Atom::Byte(b'\n'), i + 2),
        b'r' => (Atom::Byte(b'\r'), i + 2),
        b't' => (Atom::Byte(b'\t'), i + 2),
        b'd' => (Atom::Class("0-9"), i + 2),
        b'w' => (Atom::Class("0-9A-Za-z_"), i + 2),
        b's' => (Atom::Class("\\x09-\\x0D\\x20"), i + 2),
        b'h' => (Atom::Class("\\x09\\x20\\xA0"), i + 2),
        b'v' => (Atom::Class("\\x0A-\\x0D\\x85"), i + 2),
        b'D' => (Atom::Class("\\x00-/:-\\xFF"), i + 2),
        b'W' => (Atom::Class("\\x00-/:-@\\[-\\^`\\{-\\xFF"), i + 2),
        b'S' => (Atom::Class("\\x00-\\x08\\x0E-\\x1F!-\\xFF"), i + 2),
        b'A' | b'B' | b'b' | b'z' | b'1'..=b'9' | b'p' | b'P' | b'k' | b'K' | b'G' | b'R' | b'X' | b'Z' | b'C' | b'Q' | b'E' => {
            (Atom::Other, i + 2)
        }
        c => (Atom::Byte(c), i + 2),
    }
}

/// `regex` reads some characters differently from PCRE: `[` and `--` in a class, `\<`, a lone `{`, `\x{FF}` and bytes
/// above ASCII. This writes every such case in a form both agree on.
pub fn translate(p: &[u8]) -> String {
    let mut out = String::with_capacity(p.len() + 16);
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'\\' => {
                let (atom, end) = escape(p, i, false);
                match atom {
                    Atom::Byte(b) if b.is_ascii_alphanumeric() => out.push(b as char),
                    Atom::Byte(b) => push_byte(&mut out, b),
                    Atom::Class(c) => out.extend(["[", c, "]"]),
                    Atom::Other => out.push_str(&String::from_utf8_lossy(&p[i..end])),
                }
                i = end;
            }
            b'[' => i = class(p, i + 1, &mut out),
            b'{' if !is_quantifier(&p[i..]) => {
                out.push_str("\\{");
                i += 1;
            }
            b @ 0x80.. => {
                push_byte(&mut out, b);
                i += 1;
            }
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    out
}

/// `{3}`, `{3,}` or `{3,5}`. PCRE reads any other brace as itself.
fn is_quantifier(p: &[u8]) -> bool {
    let Some(end) = p.iter().position(|b| *b == b'}') else { return false };
    let mut parts = p[1..end].splitn(2, |b| *b == b',');
    let number = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    parts.next().is_some_and(|s| !s.is_empty() && number(s)) && parts.next().is_none_or(number)
}

/// Rewrites the class that starts after `[` at `i`, one explicit byte or range at a time.
fn class(p: &[u8], mut i: usize, out: &mut String) -> usize {
    out.push('[');
    if p.get(i) == Some(&b'^') {
        out.push('^');
        i += 1;
    }
    let mut first = true;
    while i < p.len() && (first || p[i] != b']') {
        first = false;
        let (atom, end) = class_atom(p, i);
        i = end;
        let from = match atom {
            Atom::Byte(b) => b,
            Atom::Class(c) => {
                out.push_str(c);
                continue;
            }
            Atom::Other => {
                // A named class such as `[:alpha:]`.
                let start = p[..end].iter().rposition(|b| *b == b'[').unwrap_or(0);
                out.push_str(&String::from_utf8_lossy(&p[start..end]));
                continue;
            }
        };
        push_byte(out, from);
        if p.get(i) == Some(&b'-')
            && p.get(i + 1).is_some_and(|b| *b != b']')
            && let (Atom::Byte(to), end) = class_atom(p, i + 1)
        {
            out.push('-');
            push_byte(out, to);
            i = end;
        }
    }
    out.push(']');
    i + 1
}

fn class_atom(p: &[u8], i: usize) -> (Atom, usize) {
    match p[i] {
        b'\\' => match escape(p, i, true) {
            (Atom::Other, _) => (Atom::Byte(p[i + 1]), i + 2),
            atom => atom,
        },
        b'[' if p.get(i + 1) == Some(&b':') => match p[i + 2..].windows(2).position(|w| w == b":]") {
            Some(n) => (Atom::Other, i + 2 + n + 2),
            None => (Atom::Byte(b'['), i + 1),
        },
        b => (Atom::Byte(b), i + 1),
    }
}

/// What a value must be like before a pattern can match it. The default says nothing.
#[derive(Clone, Debug)]
pub struct Need {
    /// At least one of these, in lower case, compared without regard to case.
    pub literals: Vec<Vec<u8>>,
    /// At least one byte of every set.
    pub sets: Vec<ByteSet>,
    /// The least and the most bytes.
    pub least: usize,
    pub most: usize,
}

impl Default for Need {
    fn default() -> Self {
        Self { literals: Vec::new(), sets: Vec::new(), least: 0, most: usize::MAX }
    }
}

/// Rough share of each byte in the values of ordinary requests. Only the order of magnitude matters.
pub(crate) fn share(b: u8) -> f64 {
    match b {
        b'a'..=b'z' | b'A'..=b'Z' => match b.to_ascii_lowercase() {
            b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 0.05,
            b'l' | b'd' | b'c' | b'p' | b'm' | b'u' | b'h' | b'g' => 0.025,
            b'j' | b'q' | b'x' | b'z' => 0.004,
            _ => 0.012,
        },
        b'0'..=b'9' => 0.02,
        b' ' | b'/' | b'.' => 0.03,
        b'-' | b'_' | b';' | b',' | b'=' | b':' => 0.012,
        b'(' | b')' | b'+' | b'*' | b'&' | b'%' | b'?' => 0.004,
        0..=0x1f | 0x7f => 0.0001,
        0x80.. => 0.0005,
        _ => 0.0008,
    }
}

fn set_share(set: &ByteSet) -> f64 {
    (0..=255u8).filter(|b| set.has(*b)).map(share).sum::<f64>().min(1.0)
}

/// How often a value would contain one of these by chance, per byte.
pub fn literals_share(literals: &[Vec<u8>]) -> f64 {
    literals.iter().map(|l| l.iter().map(|b| share(*b)).product::<f64>()).sum()
}

const MAX_EXACT: usize = 8192;
const MAX_SETS: usize = 3;
const MAX_ENDS: usize = 64;

#[derive(Default)]
struct Facts {
    /// Every string this part can match, when there are few.
    exact: Option<Vec<Vec<u8>>>,
    /// Otherwise, strings of which one starts and one ends each match.
    ends: Option<Vec<Vec<u8>>>,
    need: Need,
}

impl Facts {
    fn exactly(strings: Vec<Vec<u8>>) -> Self {
        Self { exact: Some(strings), ..Self::default() }
    }
}

/// Keeps the literal list that ordinary values contain least often.
fn keep_better(best: &mut Vec<Vec<u8>>, new: Vec<Vec<u8>>) {
    if new.is_empty() || new.iter().any(Vec::is_empty) {
        return;
    }
    if best.is_empty() || literals_share(&new) < literals_share(best) {
        *best = new;
    }
}

fn keep_rarest(sets: &mut Vec<ByteSet>) {
    let mut rated: Vec<_> = sets.drain(..).map(|s| (set_share(&s), s)).filter(|s| s.0 < 0.2).collect();
    rated.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.0.cmp(&b.1.0)));
    rated.dedup();
    sets.extend(rated.into_iter().map(|s| s.1).take(MAX_SETS));
}

fn both_cases(b: u8) -> ByteSet {
    ByteSet::of(&[b.to_ascii_lowercase(), b.to_ascii_uppercase()])
}

fn facts(hir: &Hir) -> Facts {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Facts::exactly(vec![Vec::new()]),
        HirKind::Literal(l) => {
            let mut f = Facts::exactly(vec![l.0.to_ascii_lowercase()]);
            f.need.sets = l.0.iter().map(|b| both_cases(*b)).collect();
            keep_rarest(&mut f.need.sets);
            f
        }
        HirKind::Class(c) => {
            let mut set = ByteSet::EMPTY;
            match c {
                Class::Bytes(c) => c.ranges().iter().for_each(|r| set = set.with(r.start(), r.end())),
                Class::Unicode(_) => return Facts::default(),
            }
            let mut bytes: Vec<u8> = (0..=255u8).filter(|b| set.has(*b)).map(|b| b.to_ascii_lowercase()).collect();
            bytes.sort_unstable();
            bytes.dedup();
            let exact = (bytes.len() <= 10).then(|| bytes.iter().map(|b| vec![*b]).collect());
            Facts { exact, need: Need { sets: vec![set], ..Need::default() }, ..Facts::default() }
        }
        HirKind::Capture(c) => facts(&c.sub),
        HirKind::Repetition(r) => {
            let sub = facts(&r.sub);
            if r.min == 0 {
                let mut exact = sub.exact.filter(|e| r.max == Some(1) && e.len() < MAX_EXACT);
                if let Some(e) = &mut exact {
                    e.push(Vec::new());
                }
                return Facts { exact, ..Facts::default() };
            }
            let mut need = sub.need;
            let Some(once) = sub.exact else { return Facts { need, ..Facts::default() } };
            if r.max == Some(1) {
                return Facts { exact: Some(once), need, ..Facts::default() };
            }
            let mut ends = once.clone();
            for _ in 1..r.min {
                if ends.len() * once.len() > MAX_ENDS {
                    break;
                }
                ends = ends.iter().flat_map(|a| once.iter().map(move |b| [&a[..], b].concat())).collect();
            }
            keep_better(&mut need.literals, ends.clone());
            Facts { ends: (ends.len() <= MAX_ENDS).then_some(ends), need, ..Facts::default() }
        }
        HirKind::Concat(parts) => concat(parts),
        HirKind::Alternation(parts) => alternation(parts),
    }
}

fn concat(parts: &[Hir]) -> Facts {
    let mut need = Need::default();
    let mut run = vec![Vec::new()];
    let mut whole = true;
    for part in parts {
        let f = facts(part);
        need.sets.extend(f.need.sets);
        keep_better(&mut need.literals, f.need.literals);
        match f.exact {
            Some(e) if run.len() * e.len() <= 256 || (run.len() == 1 || e.len() == 1) && run.len() * e.len() <= MAX_EXACT => {
                run = run.iter().flat_map(|a| e.iter().map(move |b| [&a[..], b].concat())).collect();
            }
            exact => {
                whole = false;
                if let Some(ends) = f.ends.as_ref().filter(|e| run.len() * e.len() <= MAX_ENDS) {
                    run = run.iter().flat_map(|a| ends.iter().map(move |b| [&a[..], b].concat())).collect();
                }
                keep_better(&mut need.literals, std::mem::take(&mut run));
                run = exact.or(f.ends).unwrap_or_else(|| vec![Vec::new()]);
            }
        }
    }
    keep_rarest(&mut need.sets);
    if !whole {
        keep_better(&mut need.literals, run);
        return Facts { need, ..Facts::default() };
    }
    Facts { exact: Some(run), need, ..Facts::default() }
}

fn alternation(parts: &[Hir]) -> Facts {
    let all: Vec<Facts> = parts.iter().map(facts).collect();
    let mut need = Need::default();
    if all.iter().all(|f| !f.need.sets.is_empty()) {
        need.sets.push(all.iter().fold(ByteSet::EMPTY, |set, f| set.union(f.need.sets[0])));
        keep_rarest(&mut need.sets);
    }
    let total: usize = all.iter().filter_map(|f| f.exact.as_ref()).map(Vec::len).sum();
    if all.iter().all(|f| f.exact.is_some()) && total <= MAX_EXACT {
        return Facts { exact: Some(all.into_iter().filter_map(|f| f.exact).flatten().collect()), need, ..Facts::default() };
    }
    let mut union = Vec::new();
    for f in all {
        let mut best = f.need.literals;
        if let Some(e) = f.exact {
            keep_better(&mut best, e);
        }
        if best.is_empty() {
            return Facts { need, ..Facts::default() };
        }
        union.extend(best);
    }
    need.literals = union;
    Facts { need, ..Facts::default() }
}

/// The need of a value that must contain one of `literals`.
pub fn need_of(mut literals: Vec<Vec<u8>>) -> Need {
    if literals.iter().any(Vec::is_empty) {
        return Need::default();
    }
    literals.iter_mut().for_each(|l| l.make_ascii_lowercase());
    drop_longer(&mut literals);
    Need { least: literals.iter().map(Vec::len).min().unwrap_or(0), literals, ..Need::default() }
}

/// Drops every literal that contains another one: the shorter one is found first anyway.
fn drop_longer(literals: &mut Vec<Vec<u8>>) {
    literals.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let (mut kept, mut lengths) = (HashSet::new(), Vec::new());
    literals.retain(|l| {
        if lengths.iter().any(|n| l.windows(*n).any(|part| kept.contains(part))) {
            return false;
        }
        if lengths.last() != Some(&l.len()) {
            lengths.push(l.len());
        }
        kept.insert(l.clone())
    });
}

/// Whether a pattern names something that an address has no more once it is decoded and tidied: `%`, `//`, `/./`, `..` or a dot at
/// the end. `/\.` alone does not count, because hidden files begin like that. A pattern that cannot be read here counts.
pub fn names_untidy(pattern: &str) -> bool {
    syntax::parse_with(&translate(pattern.as_bytes()), &syntax()).map_or(true, |hir| edges(&hir).is_untidy)
}

/// Whether a pattern fits any address once that is decoded and tidied. `%2e`, `//` and `/../` fit none: they are only about how it was
/// typed. A pattern that cannot be read here counts as one that fits.
pub fn fits_tidy(pattern: &str) -> bool {
    let config = NFA::config().nfa_size_limit(Some(64 << 20));
    let nfa = NFA::compiler().configure(config).syntax(syntax()).build(&translate(pattern.as_bytes()));
    let Ok(nfa) = nfa else { return true };
    // Every way through the pattern, with the end of the address so far, and whether the pattern wants nothing more to follow.
    let mut open = vec![(nfa.start_unanchored(), *b"^^^", false)];
    let mut seen = HashSet::new();
    while let Some(way @ (id, end, is_over)) = open.pop() {
        if !seen.insert(way) {
            continue;
        }
        let follow = |sign: u8| match nfa.state(id) {
            State::ByteRange { trans } => trans.matches_byte(sign).then_some(trans.next),
            State::Sparse(ways) => ways.matches_byte(sign),
            State::Dense(ways) => ways.matches_byte(sign),
            _ => None,
        };
        match nfa.state(id) {
            State::Match { .. } if !is_over || !(end.ends_with(b"/.") || end == *b"/..") => return true,
            State::Look { look: look::Look::Start, .. } if end != *b"^^^" => {}
            State::Look { look: side, next } => open.push((*next, end, is_over || *side == look::Look::End)),
            State::Capture { next, .. } => open.push((*next, end, is_over)),
            State::Union { alternates } => open.extend(alternates.iter().map(|next| (*next, end, is_over))),
            State::BinaryUnion { alt1, alt2 } => open.extend([*alt1, *alt2].map(|next| (next, end, is_over))),
            _ if is_over => {}
            _ => open.extend((0..=255).filter_map(|sign| Some((follow(sign)?, tidy_end(end, sign)?, false)))),
        }
    }
    false
}

/// The last three signs of a tidy address after one more: `^` stands for one that is not there yet, `0` for all that can follow `%`,
/// `x` for the others. None if no tidy address goes on like that.
fn tidy_end(end: [u8; 3], sign: u8) -> Option<[u8; 3]> {
    let sign = match sign {
        b'/' | b'.' | b'%' => sign,
        _ if sign.is_ascii_hexdigit() => b'0',
        _ => b'x',
    };
    let all = [end[0], end[1], end[2], sign];
    let is_typed = [&b"//"[..], b"/./", b"/../", b"%00"].iter().any(|part| all.ends_with(part));
    (!is_typed && (end[2] != b'^' || sign == b'/')).then_some([end[1], end[2], sign])
}

/// Which signs a pattern can begin and end with, as far as they matter in an address.
#[derive(Clone, Copy, Default)]
struct Edges {
    first: u8,
    last: u8,
    /// It may stand for no sign at all.
    is_optional: bool,
    is_untidy: bool,
}

impl Edges {
    const DOT: u8 = 1;
    const SLASH: u8 = 2;
    const END: u8 = 4;
    const NOTHING: Self = Self { first: 0, last: 0, is_optional: true, is_untidy: false };

    fn of(sign: u8) -> Self {
        let edge = match sign {
            b'.' => Self::DOT,
            b'/' => Self::SLASH,
            _ => 0,
        };
        Self { first: edge, last: edge, is_optional: false, is_untidy: sign == b'%' }
    }

    fn or(self, other: Self) -> Self {
        Self {
            first: self.first | other.first,
            last: self.last | other.last,
            is_optional: self.is_optional || other.is_optional,
            is_untidy: self.is_untidy || other.is_untidy,
        }
    }

    fn then(self, next: Self) -> Self {
        let after_dot = self.last & Self::DOT != 0 && next.first != 0;
        let two_slashes = self.last & next.first & Self::SLASH != 0;
        Self {
            first: self.first | if self.is_optional { next.first } else { 0 },
            last: next.last | if next.is_optional { self.last } else { 0 },
            is_optional: self.is_optional && next.is_optional,
            is_untidy: self.is_untidy || next.is_untidy || after_dot || two_slashes,
        }
    }
}

fn edges(hir: &Hir) -> Edges {
    let signs = |hir: &Hir| -> Vec<u8> {
        let class = match hir.kind() {
            HirKind::Class(Class::Bytes(class)) => Some(class.clone()),
            // `(/|x)` comes as one of these.
            HirKind::Class(Class::Unicode(class)) => class.to_byte_class(),
            _ => None,
        };
        class.iter().flat_map(|class| class.ranges()).flat_map(|range| range.start()..=range.end()).collect()
    };
    match hir.kind() {
        HirKind::Look(Look::End) => Edges { first: Edges::END, ..Edges::NOTHING },
        HirKind::Empty | HirKind::Look(_) => Edges::NOTHING,
        HirKind::Literal(text) => text.0.iter().fold(Edges::NOTHING, |all, sign| all.then(Edges::of(*sign))),
        // `/../` is often written without `\`, so a sign of any kind may be meant as a dot. `[^/]` and its like name nothing.
        HirKind::Class(_) => match &signs(hir)[..] {
            [] => Edges { is_untidy: true, ..Edges::default() },
            all if all.len() == 256 => Edges::of(b'.'),
            most if most.len() > 128 => Edges::default(),
            some => some.iter().map(|sign| Edges::of(*sign)).reduce(Edges::or).unwrap_or_default(),
        },
        HirKind::Repetition(more) if more.max.is_none() && signs(&more.sub).len() == 256 => {
            Edges { is_optional: more.min == 0, ..Edges::default() }
        }
        HirKind::Repetition(more) => {
            let one = edges(&more.sub);
            let all = if more.max == Some(1) { one } else { one.then(one) };
            Edges { is_optional: one.is_optional || more.min == 0, ..all }
        }
        HirKind::Capture(group) => edges(&group.sub),
        HirKind::Concat(parts) => parts.iter().fold(Edges::NOTHING, |all, part| all.then(edges(part))),
        HirKind::Alternation(parts) => parts.iter().map(edges).reduce(Edges::or).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn need(pattern: &str) -> Need {
        Pattern::new(pattern).unwrap().need()
    }

    #[test]
    fn a_pattern_can_be_about_an_address_that_is_not_tidy() {
        for pattern in [
            "%2e",
            "a%",
            "[a-z%]",
            r"\x2f\x2f",
            "//",
            r"\/\/",
            "/{2}",
            "/+x",
            "(/|x)(/|y)",
            "[/][/]",
            "/[a-z]?/",
            "/../",
            r"\.\.",
            r"\.{2}",
            "[.][.]",
            r"(\.x?)\.",
            r"/\./",
            r"/\.?/",
            r"/\.$",
            "(?!x)y",
            r"(/admin|\.\./)",
            r"(\.|/)(\.|/)",
        ] {
            assert!(names_untidy(pattern), "{pattern}");
        }
        for pattern in [
            "^/private",
            "^/private(/|$)",
            "^/private/?$",
            "^/(a|b)/.*$",
            r"/\.(git|svn)",
            r"^/\.well-known/",
            r"\.(gif|jpe?g)$",
            r"^/.+\.php$",
            "^/[^/]+/x",
            r"^/robots.txt$",
            r"(\.env|/\.git)",
            r"^/user/[0-9]+/\w+",
        ] {
            assert!(!names_untidy(pattern), "{pattern}");
        }
    }

    #[test]
    fn a_pattern_can_fit_no_address_that_is_tidy() {
        for pattern in
            ["%2e", "%2[EF]", "(%2e|%2f)", "%[0-9a-f]{2}", "//", "//+", "/+/", r"/\./", r"/\.\.?/", r"(^|/)\.\.(/|$)", "(//|%2e)x"]
        {
            assert!(!fits_tidy(pattern), "{pattern}");
        }
        for pattern in [r"[\w.-]+", "%", "100%$", "%2e?", r"\.\.", "/../", "(/|x)/", "(//|x)", "^/private", "(?!x)y"] {
            assert!(fits_tidy(pattern), "{pattern}");
        }
    }

    fn matches(pattern: &str, value: &[u8]) -> bool {
        Pattern::new(pattern).unwrap().is_match(value)
    }

    #[test]
    fn reads_classes_like_pcre() {
        assert!(matches(r"^[[a]$", b"["));
        assert!(matches(r"^[+--]$", b","));
        assert!(matches(r"^[a&&b]$", b"&"));
        assert!(matches(r"^[]a]$", b"]"));
        assert!(matches(r"^[^]a]$", b"b"));
        assert!(matches(r"^[[:alpha:]\d-]+$", b"a-9"));
        assert!(matches(r"^[\w-]+$", b"a-9"));
        assert!(!matches(r"^[\w-]+$", b"a.9"));
        assert!(matches(r"^[\x7f-\x{ff}]$", b"\xe9"));
        assert!(matches(r"^[\b]$", b"\x08"));
    }

    #[test]
    fn reads_escapes_and_braces_like_pcre() {
        assert!(matches(r"^\<\/a\>$", b"</a>"));
        assert!(matches(r"^a{b}$", b"a{b}"));
        assert!(matches(r"^a{2,3}$", b"aa"));
        assert!(matches(r"^\x{41}\x42\0$", b"AB\0"));
        assert!(matches(r"^.$", b"\n"));
        assert!(!matches(r"^a$", b"a\n"));
        assert!(matches("^\u{b4}$", "\u{b4}".as_bytes()));
    }

    #[test]
    fn needs_hold_for_every_match() {
        let n = need(r"(?i)\bunion\s+(?:all\s+)?select\b");
        assert_eq!(n.literals, [b"select".to_vec()]);
        assert_eq!(need(r"(?:foo|ba[rz])x?").literals.len(), 3);
        assert!(need(r"a*").literals.is_empty());
        assert_eq!(need(r"[/;]\.{2,3}x").literals, [b"..x".to_vec()]);
        assert_eq!(need(r"(?:^|/)\.{2,}").literals, [b"..".to_vec()]);
        assert_eq!(need(r"ab+c").literals, [b"bc".to_vec()]);
        let sizes = |p: &str| (need(p).least, need(p).most);
        assert_eq!([sizes("^$"), sizes("^(?:get|head)$"), sizes("^a|b$"), sizes("ab")], [(0, 0), (3, 4), (1, usize::MAX), (2, usize::MAX)]);
        assert!(need(r"^$").literals.is_empty());
        let sets = need(r"[<>][^a]*\(").sets;
        assert!(sets.iter().any(|s| s.has(b'(') && !s.has(b'<')) && sets.iter().any(|s| s.has(b'<')));
    }
}
