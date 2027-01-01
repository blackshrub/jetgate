//! Patterns for paths, names and values, as nginx and its users write them.
use lookaround::{Limits, Regex};
use std::{
    cell::Cell,
    fmt,
    future::{Future, poll_fn},
    mem,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};

/// A regular expression. The names of its groups are kept, because what they match gets that name.
#[derive(Clone)]
pub struct Pattern(Arc<Inner>);

struct Inner {
    text: String,
    engine: Engine,
    /// The number of each group that has a name.
    names: Vec<(usize, String)>,
    has_groups: bool,
    /// The same pattern where capitals do not count, once somebody has asked for it.
    any_case: OnceLock<Option<Pattern>>,
}

enum Engine {
    Fast(firewall::pattern::Pattern),
    /// Looks around itself or repeats what it found, which costs more.
    Full(Regex),
}

/// How far a pattern that looks around itself may go from one place of a value.
const LIMITS: Limits = Limits { steps: 200_000, depth: 200_000, heap: 4096 };
/// How long it may take for a value. An ordinary one takes a thousandth of that, and all visitors of the worker wait.
const TIME: Duration = Duration::from_millis(5);

thread_local! {
    static GAVE_UP: Cell<bool> = const { Cell::new(false) };
}

/// Whether a pattern has given up since this was asked the last time. It matched nothing then, and nobody knows whether it would have. A
/// request that depends on it must not go on.
pub fn has_given_up() -> bool {
    GAVE_UP.take()
}

/// Works for one request among others that take turns with it in this thread. `has_given_up` is only about its own patterns then.
pub fn alone<T>(mut work: Pin<&mut impl Future<Output = T>>) -> impl Future<Output = T> {
    let mut own = false;
    poll_fn(move |context| {
        let others = GAVE_UP.replace(own);
        let state = work.as_mut().poll(context);
        own = GAVE_UP.replace(others);
        state
    })
}

/// Looks for a match of a pattern that looks around itself.
fn search(regex: &Regex, value: &[u8]) -> Option<lookaround::Found> {
    // One that has to be refused anyway costs nothing more.
    if GAVE_UP.get() {
        return None;
    }
    let mut found = regex.room();
    match regex.find(&mut found, value, 0, false, TIME) {
        Ok(is_match) => is_match.then_some(found),
        Err(stop) => {
            GAVE_UP.set(stop != lookaround::Stop::Unfit);
            None
        }
    }
}

impl Pattern {
    pub fn new(text: &str, any_case: bool) -> Result<Self, String> {
        let whole = if any_case { format!("(?i){text}") } else { text.to_owned() };
        let engine = match firewall::pattern::Pattern::new(&whole) {
            Ok(fast) => Engine::Fast(fast),
            Err(why) => match Regex::new(text, any_case, LIMITS) {
                Ok(full) => Engine::Full(full),
                Err(_) => return Err(why),
            },
        };
        let (names, groups) = names(text);
        Ok(Self(Arc::new(Inner { text: whole, engine, names, has_groups: groups > 0, any_case: OnceLock::new() })))
    }

    /// The same pattern where capitals do not count. Nothing if it names none, or if they do not count here either.
    pub fn any_case(&self) -> Option<&Self> {
        let make = || has_own_capitals(&self.0.text).then(|| Self::new(&self.0.text, true).ok()).flatten();
        self.0.any_case.get_or_init(make).as_ref()
    }

    pub fn text(&self) -> &str {
        &self.0.text
    }

    pub fn names(&self) -> &[(usize, String)] {
        &self.0.names
    }

    /// Whether a part of what it matches can be filled in elsewhere.
    pub fn has_groups(&self) -> bool {
        self.0.has_groups
    }

    pub fn is_match(&self, value: &[u8]) -> bool {
        match &self.0.engine {
            Engine::Fast(fast) => fast.is_match(value),
            Engine::Full(full) => search(full, value).is_some(),
        }
    }

    /// Calls `each` with the number and the text of every group that took part. Returns whether it matches.
    pub fn captures(&self, value: &[u8], each: &mut dyn FnMut(usize, &[u8])) -> bool {
        match &self.0.engine {
            Engine::Fast(fast) => {
                let is_match = fast.is_match(value);
                if is_match {
                    fast.captures(value, false, each);
                }
                is_match
            }
            Engine::Full(full) => {
                let Some(found) = search(full, value) else { return false };
                for number in 0..found.len() {
                    if let Some(group) = found.get(number).and_then(|place| value.get(place)) {
                        each(number, group);
                    }
                }
                true
            }
        }
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.0.text == other.0.text
    }
}

impl Eq for Pattern {}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "/{}/", self.0.text)
    }
}

/// The names of the groups in a pattern, with their numbers, and how many groups there are.
fn names(pattern: &str) -> (Vec<(usize, String)>, usize) {
    let bytes = pattern.as_bytes();
    let (mut names, mut number, mut at, mut in_class) = (Vec::new(), 0, 0, false);
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'(' if !in_class => {
                let rest = &pattern[at + 1..];
                let name = ["?<", "?P<", "?'"].iter().find_map(|start| rest.strip_prefix(start));
                match name.filter(|name| !name.starts_with(['=', '!'])) {
                    Some(name) => {
                        number += 1;
                        names.push((number, name.split(['>', '\'']).next().unwrap_or("").to_owned()));
                    }
                    None if !rest.starts_with('?') => number += 1,
                    None => {}
                }
            }
            _ => {}
        }
        at += 1;
    }
    (names, number)
}

/// Whether a pattern names capitals, and not only a kind of signs such as `[A-Z]` or `\S`.
fn has_own_capitals(pattern: &str) -> bool {
    let (mut is_kind, mut is_behind_mark) = (false, false);
    !pattern.starts_with("(?i)")
        && pattern.bytes().any(|sign| {
            let is_marked = mem::take(&mut is_behind_mark);
            match sign {
                b'\\' if !is_marked => is_behind_mark = true,
                b'[' if !is_marked => is_kind = true,
                b']' if !is_marked => is_kind = false,
                _ => return sign.is_ascii_uppercase() && !is_marked && !is_kind,
            }
            false
        })
}

/// How long the first piece of a pattern is: a class, a number of times, a sign behind a backslash or one sign.
pub(crate) fn token(text: &str) -> Option<usize> {
    let first = text.chars().next()?;
    match first {
        '{' => Some(text.find('}').map_or(1, |end| end + 1)),
        '\\' => Some(1 + text[1..].chars().next()?.len_utf8()),
        '[' => {
            let mut at = if text.starts_with("[^") { 2 } else { 1 };
            at += usize::from(text[at..].starts_with(']'));
            loop {
                let rest = &text[at..];
                at += match rest.chars().next()? {
                    ']' => return Some(at + 1),
                    '[' if rest.starts_with("[:") => rest.find(":]")? + 2,
                    '\\' => 1 + rest[1..].chars().next()?.len_utf8(),
                    sign => sign.len_utf8(),
                };
            }
        }
        _ => Some(first.len_utf8()),
    }
}

/// A set such as `[^a]` that leaves out these signs too. Nothing for other pieces of a pattern.
pub(crate) fn without(token: &str, signs: &str) -> Option<String> {
    let rest = token.strip_prefix("[^")?;
    // At the start of a set, these two stand for themselves.
    let mark = if rest.starts_with([']', '-']) { "\\" } else { "" };
    Some(format!("[^{signs}{mark}{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_what_nginx_would() {
        let groups = |pattern: &str, value: &str| {
            let mut found = Vec::new();
            let pattern = Pattern::new(pattern, false).unwrap();
            let is_match = pattern.captures(value.as_bytes(), &mut |n, text| found.push((n, String::from_utf8_lossy(text).into_owned())));
            is_match.then_some(found)
        };
        let own = |n: usize, text: &str| (n, text.to_owned());
        assert_eq!(groups("^/a/(.+)$", "/a/b/c"), Some(vec![own(0, "/a/b/c"), own(1, "b/c")]));
        // Looks ahead, which the fast engine does not do.
        assert_eq!(groups("^/(?!api/)(.+)/$", "/shop/"), Some(vec![own(0, "/shop/"), own(1, "shop")]));
        assert_eq!(groups("^/(?!api/)(.+)/$", "/api/x/"), None);
        assert_eq!(groups(r"^/(\w+)/\1$", "/a/a"), Some(vec![own(0, "/a/a"), own(1, "a")]));
        assert!(Pattern::new("^/(?!API/)shop$", true).unwrap().is_match(b"/SHOP"));
        // Bytes, unless the pattern asks for letters of all languages.
        assert_eq!(groups("^/(?=.)(.)", "/ä"), Some(vec![own(0, "/\u{fffd}"), own(1, "\u{fffd}")]));
        assert_eq!(groups("(*UTF8)^/(?=.)(.)", "/ä"), Some(vec![own(0, "/ä"), own(1, "ä")]));
        assert!(!Pattern::new("(*UTF8)^/(?=.)(.)", false).unwrap().is_match(b"/\xff"));
        // One that would take forever gives up.
        assert!(!has_given_up());
        assert!(!Pattern::new("^(?=a)(a+)+$", false).unwrap().is_match(&[&[b'a'; 60][..], b"!"].concat()));
        // Nobody knows that it does not match, and whoever asks is told so once.
        assert!(!Pattern::new("(?=b)b", false).unwrap().is_match(b"b") && has_given_up() && !has_given_up());
        assert!(Pattern::new("(?=b)b", false).unwrap().is_match(b"b") && !has_given_up());
        assert!(Pattern::new("\\.PNG$", true).unwrap().is_match(b"/a.png"));
        assert!(Pattern::new("(", false).is_err());
        assert_eq!(names("^(www\\.)?(?P<host>[(a]+)\\((?<b>.)(?:x)(?=y)"), (vec![(2, "host".to_owned()), (3, "b".to_owned())], 3));
    }

    #[test]
    fn kinds_of_signs_are_no_capitals() {
        for pattern in ["^/admin", "^/[A-Za-z]+", r"^/\S+\D", "(?i)^/Admin", r"[\]A]"] {
            assert!(!has_own_capitals(pattern), "{pattern}");
        }
        for pattern in ["^/Admin", "[a-z]X", r"\\Admin", r"\[A"] {
            assert!(has_own_capitals(pattern), "{pattern}");
        }
    }
}
