//! The rules of mod_rewrite as steps of our own. They run before a block is looked for, and each one sees what those before it changed.
use super::{Sites, is_in, make, paths, word};
use crate::{
    pattern::Pattern,
    tree::{At, Line, Word, as_value},
};
use std::collections::{HashMap, HashSet};

/// The lines that are read here.
pub(super) const NAMES: &str = " rewriteengine rewritebase rewritecond rewriterule rewriteoptions ";

/// A condition with more alternatives than this is no longer one that a person can read.
const MOST: usize = 8;

/// Where rules stand.
struct Stand<'p> {
    /// The address of their folder, with a slash at its end. The rules of a server have none: they see the whole path.
    address: Option<&'p str>,
    /// The folder on the disk, if it lies behind an `Alias` and not below the folder of the site.
    folder: Option<&'p str>,
    /// The folder of the site.
    root: &'p str,
}

/// What there is to say about a line, and what to write instead if it is a mistake.
type Said = (At, String, Option<String>);

/// A place that does not let in everybody: its address, whether it is a section for addresses, and its line.
pub(super) type Closed<'a> = (String, bool, &'a Line);

/// Which parts of the patterns a rule asks for.
#[derive(Default)]
struct Parts {
    /// `$0` and `%0`: brackets around the whole pattern move the others by one.
    whole_rule: bool,
    whole_condition: bool,
    /// Both kinds are needed at once, so those of the condition are kept under names of their own.
    is_kept: bool,
}

/// Text of Apache as text of ours.
#[derive(Default)]
struct Text {
    ours: String,
    by_rule: bool,
    by_condition: bool,
}

/// What a condition asks.
enum Asks {
    Always,
    Never,
    That(Ask),
}

#[derive(Clone, Default)]
struct Ask {
    words: Vec<Word>,
    by_rule: bool,
    by_condition: bool,
    /// The value, the pattern that has to fit, and whether capitals count.
    fits: Option<(String, String, bool)>,
    /// Looks at the path or the disk, so that it can change with the path.
    is_about_path: bool,
    /// `!-f` or `!-d`
    is_missing: bool,
}

/// The pattern of the rule itself, and what it is asked of.
struct Own {
    value: &'static str,
    pattern: String,
    is_not: bool,
    any_case: bool,
    /// Every path of the folder fits.
    is_all: bool,
}

/// A rule in our own words.
#[derive(Clone)]
struct Made<'l> {
    line: &'l Line,
    test: Option<Vec<Word>>,
    steps: Vec<Line>,
    ends: bool,
    closes: bool,
    /// The new path.
    goes: Option<String>,
    /// The pattern as it was written, whether it is turned round, and whether capitals do not count.
    source: (&'l str, bool, bool),
    /// The conditions about the address alone, each like `source`.
    addresses: Vec<(&'l str, bool, bool)>,
    has_conditions: bool,
    /// The pattern fits every path.
    is_all: bool,
    is_about_path: bool,
    is_missing: bool,
    /// Holds only for what the visitor asked for, not for a path that a rule made.
    is_first: bool,
}

struct Group<'l, 'p> {
    stand: &'p Stand<'p>,
    shown: &'p dyn Fn(&Line) -> String,
    base: Option<&'l str>,
    /// The values of `E=` that are known now.
    known: HashMap<String, String>,
    /// The names that a line asks for with `%{ENV:NAME}`, and those that a rule sets.
    read: HashSet<String>,
    set: Vec<String>,
    said: &'p mut Vec<Said>,
}

/// `[R=301,L]` as names in small letters with their values.
fn flags(words: &[Word]) -> Vec<(String, &str)> {
    let text = words.first().map_or("", |word| word.text.trim_start_matches('[').trim_end_matches(']'));
    let one = |flag| {
        let (name, value) = str::split_once(flag, '=').unwrap_or((flag, ""));
        (name.trim().to_ascii_lowercase(), value)
    };
    text.split(',').map(one).collect()
}

/// The numbers after `$` or `%`.
fn parts(text: &str, sign: char) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = text.chars().peekable();
    while let Some(one) = rest.next() {
        match rest.peek() {
            Some(_) if one == '\\' => _ = rest.next(),
            Some(next) if one == sign => out.extend(next.to_digit(10)),
            _ => {}
        }
    }
    out
}

/// Whether a text fits the second part of a condition. No answer for a question about files and numbers.
fn holds(test: &str, any_case: bool, value: &str) -> Option<bool> {
    match test.strip_prefix('=') {
        Some(text) if any_case => Some(value.eq_ignore_ascii_case(text.trim_matches('"'))),
        Some(text) => Some(value == text.trim_matches('"')),
        None if test.starts_with(['<', '>', '-']) => None,
        None => Some(Pattern::new(test, any_case).ok()?.is_match(value.as_bytes())),
    }
}

/// `!` turns a pattern round.
fn turned(text: &str) -> (bool, &str) {
    text.strip_prefix('!').map_or((false, text), |rest| (true, rest))
}

/// Whether a pattern has alternatives outside of brackets.
fn has_ways(pattern: &str) -> bool {
    let (mut depth, mut is_set, mut signs) = (0, false, pattern.chars());
    while let Some(sign) = signs.next() {
        match sign {
            '\\' => _ = signs.next(),
            ']' => is_set = false,
            _ if is_set => {}
            '[' => is_set = true,
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// Whether a pattern without `^` can only begin with a sign that is no slash.
fn begins_plainly(pattern: &str) -> bool {
    let mut signs = pattern.chars();
    let is_plain = match signs.next() {
        Some('\\') => signs.next().is_some_and(|sign| !sign.is_alphanumeric() && sign != '/'),
        Some(sign) => sign.is_alphanumeric() || matches!(sign, '-' | '_'),
        None => false,
    };
    is_plain && !matches!(signs.next(), Some('?' | '*' | '{'))
}

/// Whether one of these lines holds this text.
fn says(lines: &[Line], what: &str) -> bool {
    lines
        .iter()
        .any(|line| line.words.iter().any(|word| word.text.contains(what)) || line.block.as_deref().is_some_and(|inner| says(inner, what)))
}

fn words(about: &Word, all: &[&str]) -> Vec<Word> {
    all.iter().map(|text| word(about, *text)).collect()
}

fn joined(all: Vec<Vec<Word>>, about: &Word, by: &str) -> Vec<Word> {
    let mut out = Vec::new();
    for (place, one) in all.into_iter().enumerate() {
        if place > 0 {
            out.push(word(about, by));
        }
        out.extend(one);
    }
    out
}

/// Whether the rules of a place are switched on there.
fn engine(lines: &[Line]) -> Option<bool> {
    let last = lines.iter().rfind(|line| line.name() == "rewriteengine")?;
    Some(last.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("on")))
}

/// The rules as one chain. What ends it is an `if` with `else`, and behind a rule that does not end it the rest is a chain of its own.
fn chain(rules: Vec<Made>) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    let mut is_open = false;
    let mut rules = rules.into_iter();
    while let Some(rule) = rules.next() {
        let about = &rule.line.words[0];
        let other = |lines| paths::block(vec![word(about, "else")], lines);
        if !rule.ends && is_open {
            let rest = chain(std::iter::once(rule.clone()).chain(rules).collect());
            out.extend((!rest.is_empty()).then(|| other(rest)));
            return out;
        }
        let Some(test) = rule.test else {
            match is_open {
                true if rule.steps.is_empty() => {}
                true => out.push(other(rule.steps)),
                false => out.extend(rule.steps),
            }
            if rule.ends {
                return out;
            }
            continue;
        };
        let start = if is_open { &["else", "if"][..] } else { &["if"] };
        out.push(paths::block(words(about, start).into_iter().chain(test).collect(), rule.steps));
        is_open = rule.ends;
    }
    out
}

impl Own {
    fn words(&self, about: &Word) -> Vec<Word> {
        let sign = if self.any_case { "~*" } else { "~" };
        let all = [self.value, sign, &self.pattern];
        words(about, if self.is_not { &["not"] } else { &[] }).into_iter().chain(words(about, &all)).collect()
    }
}

impl Made<'_> {
    fn fits(&self, path: &str) -> bool {
        let (pattern, is_not, any_case) = self.source;
        holds(pattern, any_case, path).is_none_or(|fits| fits != is_not)
    }

    /// Whether this rule can lead a visitor of this address to another one.
    fn leads_away(&self, folder: &str, address: &str) -> bool {
        let Some(to) = &self.goes else { return false };
        let is_met = |path: &str| {
            let is_met = |(test, is_not, any_case): &(&str, bool, bool)| holds(test, *any_case, path).is_none_or(|fits| fits != *is_not);
            path.strip_prefix(folder).is_some_and(|rest| self.fits(rest)) && self.addresses.iter().all(is_met)
        };
        !to.starts_with(&format!("{address}/")) && [address.to_owned(), format!("{address}/x")].iter().any(|path| is_met(path))
    }
}

impl<'l> Group<'l, '_> {
    fn wrong(&mut self, line: &Line, text: &str, fix: impl Into<String>) {
        self.said.push((line.at(), format!("\"{}\" {text}", (self.shown)(line)), Some(fix.into())));
    }

    fn note(&mut self, line: &Line, text: &str) {
        self.said.push((line.at(), text.to_owned(), None));
    }

    /// What `%{NAME}` is here.
    fn value(&mut self, line: &Line, name: &str) -> Option<String> {
        let upper = name.to_ascii_uppercase();
        let ours = match &*upper {
            "REQUEST_URI" => "{path}",
            "REQUEST_FILENAME" | "SCRIPT_FILENAME" => match (self.stand.address, self.stand.folder) {
                (None, _) => "{path}",
                (_, Some(folder)) => return Some(format!("{folder}/{{here}}")),
                _ => "{file}",
            },
            "DOCUMENT_ROOT" => self.stand.root,
            "HTTP_HOST" => "{header.host}",
            "SERVER_NAME" => "{host}",
            "HTTP_USER_AGENT" => "{header.user-agent}",
            "HTTP_REFERER" => "{header.referer}",
            "HTTP_COOKIE" => "{header.cookie}",
            "HTTP_ACCEPT" => "{header.accept}",
            "CONTENT_TYPE" => "{header.content-type}",
            "QUERY_STRING" => "{query}",
            "REQUEST_METHOD" => "{method}",
            "REMOTE_ADDR" => "{client}",
            "REMOTE_USER" => "{user}",
            "REQUEST_SCHEME" => "{scheme}",
            "SERVER_PORT" => "{port}",
            "SERVER_ADDR" => "{server.address}",
            "SERVER_PROTOCOL" => "{protocol}",
            "THE_REQUEST" => "{request}",
            _ => {
                let is_name =
                    |name: &str| !name.is_empty() && name.bytes().all(|sign| sign.is_ascii_alphanumeric() || matches!(sign, b'-' | b'_'));
                if let Some(header) = upper.strip_prefix("HTTP:").filter(|name| is_name(name)) {
                    return Some(format!("{{header.{}}}", header.to_ascii_lowercase()));
                }
                let kept = upper.strip_prefix("ENV:").unwrap_or_default().to_ascii_lowercase();
                if let Some(text) = self.known.get(&kept) {
                    return Some(text.clone());
                }
                if self.set.contains(&kept) {
                    return Some(format!("{{env-{}}}", kept.replace('_', "-")));
                }
                let fix = match &*upper {
                    "HTTPS" => "Write %{REQUEST_SCHEME} in its place, which is http or https".to_owned(),
                    _ if !kept.is_empty() => format!("Set it with a rule before this one, such as: RewriteRule ^ - [E={}:1]", &name[4..]),
                    _ => match upper.strip_prefix("HTTP_").filter(|name| is_name(name)) {
                        Some(header) => {
                            format!("Write a header with its own name: %{{HTTP:{}}}", header.to_ascii_lowercase().replace('_', "-"))
                        }
                        None => "Write the rule with another value, such as %{REQUEST_URI} or %{HTTP_HOST}".to_owned(),
                    },
                };
                self.wrong(line, &format!("asks for %{{{name}}}, and jetgate has no such value here"), fix);
                return None;
            }
        };
        Some(ours.to_owned())
    }

    fn text(&mut self, line: &Line, from: &str, needs: &Parts) -> Option<Text> {
        let mut out = Text::default();
        let mut rest = from;
        while let Some(sign) = rest.chars().next() {
            let after = &rest[sign.len_utf8()..];
            let next = after.chars().next();
            let digit = next.and_then(|sign| sign.to_digit(10));
            rest = after;
            match (sign, digit) {
                ('$' | '%', Some(digit)) => {
                    let is_rule = sign == '$';
                    let place = digit + u32::from(if is_rule { needs.whole_rule } else { needs.whole_condition });
                    out.ours.push_str(&if needs.is_kept && !is_rule { format!("{{found{place}}}") } else { format!("{{{place}}}") });
                    out.by_rule |= is_rule;
                    out.by_condition |= !is_rule;
                    rest = &after[1..];
                }
                ('%', None) if next == Some('{') && after.contains('}') => {
                    let (name, left) = after[1..].split_once('}').unwrap_or_default();
                    out.ours.push_str(&self.value(line, name)?);
                    rest = left;
                }
                ('$', None) if next == Some('{') => {
                    let fix = "Write a rule for each line of the list, such as: RewriteRule ^old$ /new [R=301,L]";
                    self.wrong(line, "goes by a list of RewriteMap, which this version does not translate", fix);
                    return None;
                }
                _ => {
                    let sign = if let ('\\', Some(next)) = (sign, next) {
                        rest = &after[next.len_utf8()..];
                        next
                    } else {
                        sign
                    };
                    out.ours.extend(matches!(sign, '{' | '}').then_some('\\').into_iter().chain([sign]));
                }
            }
        }
        Some(out)
    }

    fn condition(&mut self, line: &'l Line, needs: &Parts, is_one_of: bool) -> Option<Asks> {
        let [_, seen, test, more @ ..] = &line.words[..] else {
            self.wrong(line, "needs two parts: what it looks at, and what has to be there", r"Write: RewriteCond %{HTTP_HOST} ^www\.");
            return None;
        };
        let any_case = flags(more).iter().any(|(name, _)| is_in(" nc nocase ", name));
        let (is_not, test) = turned(&test.text);
        let is_so = |value: &str| holds(test, any_case, value).map(|fits| fits != is_not);
        let always = |is_so: bool| if is_so { Asks::Always } else { Asks::Never };
        let not = if is_not { &["not"][..] } else { &[] };
        let simple = |all: &[&str]| Asks::That(Ask { words: words(seen, all), ..Ask::default() });
        let name = seen.text.strip_prefix("%{").and_then(|rest| rest.strip_suffix('}')).filter(|name| !name.contains('}'));
        let name = name.unwrap_or_default().to_ascii_uppercase();
        if name == "HTTPS"
            && let (Some(on), Some(off)) = (is_so("on"), is_so("off"))
        {
            return Some(if on == off { always(on) } else { simple(&["{scheme}", "is", if on { "https" } else { "http" }]) });
        }
        // A path that a rule made is not looked at again, so this is always the first round.
        let known = match name.strip_prefix("ENV:") {
            Some(name) if name.starts_with("REDIRECT_") => Some(String::new()),
            Some(name) => self.known.get(&name.to_ascii_lowercase()).cloned(),
            None => (name == "IS_SUBREQ").then(|| "false".to_owned()),
        };
        if let Some(is_so) = known.and_then(|value| is_so(&value)) {
            return Some(always(is_so));
        }
        if name == "PATH_INFO" {
            let (is_empty, is_any) = (matches!(test, "^$" | "=" | "=\"\""), matches!(test, "." | ".+" | "^/" | "^/." | "^/.+" | "^(/.+)$"));
            if !is_empty && !is_any {
                let fix = r"Ask for the path as a whole, such as: RewriteCond %{REQUEST_URI} \.php/admin";
                self.wrong(line, "looks at a part of the path that jetgate does not keep apart", fix);
                return None;
            }
            let all = [if is_not == is_any { &["not"][..] } else { &[] }, &["{path}", "~", r"\.php/"]].concat();
            return Some(Asks::That(Ask { words: words(seen, &all), is_about_path: true, ..Ask::default() }));
        }
        let value = self.text(line, &seen.text, needs)?;
        let mut ask = Ask { by_rule: value.by_rule, by_condition: value.by_condition, ..Ask::default() };
        let value = value.ours;
        ask.is_about_path = ask.by_rule || ["{path}", "{file}", "{here}"].iter().any(|name| value.contains(name));
        let kind = match test {
            "-f" | "-s" => "file",
            "-d" => "folder",
            "-x" => "program",
            "-l" | "-L" | "-h" if is_not => return Some(Asks::Always),
            // A link to a file is a file, and the conditions beside this one ask for those.
            "-l" | "-L" | "-h" if is_one_of => return Some(Asks::Never),
            _ if test.starts_with(['-', '<', '>']) && !(test.starts_with('-') && test.len() > 3) => {
                let fix = "Ask for a file with -f, for a folder with -d, or for a text with a pattern such as ^/shop/";
                self.wrong(line, &format!("asks with {test}, which jetgate has no condition for"), fix);
                return None;
            }
            _ => "",
        };
        if !kind.is_empty() {
            ask.is_missing = is_not && kind != "program";
            ask.is_about_path = true;
            ask.words = words(seen, &[not, &[kind, &value]].concat());
            return Some(Asks::That(ask));
        }
        let text = test.strip_prefix('=').map(|text| text.trim_matches('"'));
        if test == "^$" || text == Some("") {
            ask.words = words(seen, &[if is_not { &[][..] } else { &["not"] }, &[&value]].concat());
        } else if let Some(text) = text.filter(|_| !any_case) {
            ask.words = words(seen, &[&[&value, "is"], not].concat());
            ask.words.push(as_value(word(seen, text.replace('{', "\\{").replace('}', "\\}"))));
        } else {
            let pattern = text.map_or_else(|| test.to_owned(), |text| format!("^{}$", paths::quoted(text)));
            if let Err(why) = Pattern::new(&pattern, any_case) {
                self.wrong(line, &format!("has a pattern that cannot be read: {why}"), "Write the pattern without this part");
                return None;
            }
            let pattern = if needs.whole_condition { format!("({pattern})") } else { pattern };
            ask.words = words(seen, &[not, &[&value, if any_case { "~*" } else { "~" }, &pattern]].concat());
            ask.fits = (!is_not).then_some((value, pattern, any_case));
        }
        Some(Asks::That(ask))
    }

    /// The pattern of a rule. In a folder it sees the path behind the address of the folder.
    fn own(&self, pattern: &str, any_case: bool, is_whole: bool) -> Own {
        let (is_not, pattern) = turned(pattern);
        let is_all =
            matches!(pattern, "" | "^" | "$" | ".*" | "(.*)" | "^(.*)$" | "^(.*)" | "(.*)$" | "^.*$" | "^.*" | ".*$" | ".?" | "^.?");
        let own = |value, pattern| Own { value, pattern, is_not, any_case, is_all: is_all && !is_not };
        let Some(address) = self.stand.address else {
            let is_all =
                is_all || matches!(pattern, "." | "/" | "^/" | "^/(.*)$" | "^/(.*)" | "^/?(.*)$" | "^/.*$" | "^/.*" | "/.*" | "/(.*)");
            let pattern = if is_whole { format!("({pattern})") } else { pattern.to_owned() };
            return Own { is_all: is_all && !is_not, ..own("{path}", pattern) };
        };
        let is_one = !has_ways(pattern);
        let goes_from_start =
            || pattern == "." || pattern.is_empty() || [".*", ".+", "(.*)", "(.+)"].iter().any(|start| pattern.starts_with(start));
        let rest = pattern.strip_prefix('^').or_else(|| goes_from_start().then_some(pattern)).filter(|_| is_one);
        let start = paths::quoted(address);
        match rest {
            Some(rest) if is_whole => own("{path}", format!("^{start}({rest})")),
            Some(rest) => own("{path}", format!("^{start}{rest}")),
            None if address == "/" && is_one && !is_whole && begins_plainly(pattern) => own("{path}", pattern.to_owned()),
            None => own("{here}", if is_whole { format!("({pattern})") } else { pattern.to_owned() }),
        }
    }

    /// Where a rule leads to, with the query as our `rewrite` reads it: a question mark at the end leaves out the one that was asked for.
    fn target(&mut self, line: &Line, to: &str, (adds, drops): (bool, bool), needs: &Parts) -> Option<Text> {
        let mut text = self.text(line, to, needs)?;
        let (path, query) = match text.ours.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (&*text.ours, None),
        };
        let is_address = || path.split_once("://").is_some_and(|(scheme, _)| !scheme.contains('/'));
        let path = path.strip_prefix(self.stand.root).filter(|rest| !self.stand.root.is_empty() && rest.starts_with('/')).unwrap_or(path);
        let mut all = if path.starts_with('/') || path.starts_with("{path}") || is_address() {
            path.to_owned()
        } else {
            let base = self.base.or(self.stand.address).unwrap_or("/");
            format!("{}/{}", base.trim_end_matches('/'), path.strip_prefix("./").unwrap_or(path))
        };
        match query {
            Some(query) if !query.is_empty() => all.push_str(&format!("?{query}{}", if adds { "" } else { "?" })),
            Some(_) if adds => {}
            Some(_) => all.push('?'),
            None if drops => all.push('?'),
            None => {}
        }
        text.ours = all;
        Some(text)
    }

    /// One rule with its conditions. Nothing if it does nothing here, or if there is a mistake, which has been said then.
    fn rule(&mut self, line: &'l Line, conditions: &[&'l Line]) -> Option<Made<'l>> {
        let [_, pattern, to, more @ ..] = &line.words[..] else {
            self.wrong(line, "needs a pattern and an address", "Write: RewriteRule ^old$ /new [R=301,L]");
            return None;
        };
        if more.len() > 1 || more.first().is_some_and(|word| !word.text.starts_with('[') || !word.text.ends_with(']')) {
            self.wrong(line, "has flags that cannot be read", "Write them in one pair of brackets and without spaces, such as [R=301,L]");
            return None;
        }
        let (mut ends, mut any_case, mut adds, mut drops) = (false, false, false, false);
        let (mut status, mut env, mut kind) = (None, Vec::new(), None);
        for (name, value) in flags(more) {
            let wrong = match &*name {
                "l" | "last" | "end" | "pt" | "passthrough" => {
                    ends = true;
                    continue;
                }
                "r" | "redirect" => match paths::number(if value.is_empty() { "302" } else { value }).and_then(|code| code.parse().ok()) {
                    Some(code @ 300..=599u16) => {
                        status = Some(code);
                        continue;
                    }
                    _ => ("answers with a number that does not exist", "Write a number such as 301 or 404"),
                },
                "f" | "forbidden" | "g" | "gone" => {
                    status = Some(if name.starts_with('f') { 403 } else { 410 });
                    continue;
                }
                "nc" | "nocase" => {
                    any_case = true;
                    continue;
                }
                "qsa" | "qsappend" => {
                    adds = true;
                    continue;
                }
                "qsd" | "qsdiscard" => {
                    drops = true;
                    continue;
                }
                "e" | "env" => {
                    env.push(value);
                    continue;
                }
                "t" | "type" => {
                    kind = Some(value);
                    continue;
                }
                "" | "ne" | "noescape" | "b" | "escapebackref" | "bnp" | "backrefnoplus" | "bctls" | "bne" | "dpi" | "discardpath"
                | "ns" | "nosubreq" | "unsafeallow3f" | "unsafeprefixstat" => continue,
                "p" | "proxy" => (
                    "hands requests to another server, and this version does not translate that in a rule",
                    "Write it into the site without a rule: ProxyPass /app/ http://127.0.0.1:3000/",
                ),
                "s" | "skip" => ("skips the rules behind it", "Write its conditions, turned round with \"!\", before each of these rules"),
                "c" | "chain" => ("is tied to the rule behind it", "Write its conditions before that rule too, and take the flag out"),
                "n" | "next" => ("starts all rules again", "Write a rule that does the whole change at once"),
                "co" | "cookie" => ("sets a cookie", "Write a line for it: Header add Set-Cookie \"name=value; Path=/\""),
                "h" | "handler" => {
                    ("chooses the program that answers", "Write the handler for the names of the files, in <FilesMatch \\.php$>")
                }
                _ => ("has a flag that does not exist", "Write a flag such as L, R=301, F or QSA"),
            };
            self.wrong(line, wrong.0, wrong.1);
            return None;
        }
        let closes = status.is_some_and(|status| status >= 400);
        // The folder of the file itself, found out by a trick. It is known here.
        if let Some(address) = conditions.iter().find_map(|line| {
            let address = self.stand.address.unwrap_or("/");
            let (seen, test) = (&*line.words.get(1)?.text, &*line.words.get(2)?.text);
            if seen.starts_with("%{REQUEST_URI}::$") && test.ends_with(r"::\2$") {
                return Some(address.trim_end_matches('/'));
            }
            (seen.starts_with('$') && seen.ends_with("#%{REQUEST_URI}") && test.ends_with(r"#(.*)\1$")).then_some(address)
        }) && to.text == "-"
            && !closes
        {
            self.known.extend(env.iter().map(|one| (one.split(':').next().unwrap_or_default().to_ascii_lowercase(), address.to_owned())));
            return None;
        }
        let is_packed = |text: &str| [".gz", ".br"].iter().any(|end| text.trim_end_matches('$').replace('\\', "").ends_with(end));
        let asks_packed = |line: &&Line| line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("%{HTTP:Accept-Encoding}"));
        let is_packed = match kind {
            Some(kind) => is_packed(&pattern.text) && is_in(" text/css text/javascript application/javascript ", kind),
            None => is_packed(&to.text) && conditions.iter().any(asks_packed),
        };
        if is_packed && !closes {
            self.note(line, "jetgate makes answers smaller by itself, so the rules for packed copies of files are left out");
            return None;
        }
        if kind.is_some() {
            self.wrong(line, "sets the type of an answer", "Write a line for the names of these files: AddType text/css .css");
            return None;
        }

        // What it sets. Headers reach an application anyway.
        env.retain(|one| {
            let (name, value) = one.split_once(':').unwrap_or((one, ""));
            !is_in(" no-gzip no-brotli ", &name.to_ascii_lowercase())
                && !(name.starts_with("HTTP_") && (value.to_ascii_uppercase().starts_with("%{HTTP:") || matches!(value, "%0" | "%1")))
        });
        for one in &env {
            let name = one.trim_start_matches('!').split(':').next().unwrap_or_default().to_ascii_lowercase();
            if !self.read.contains(&name) {
                self.note(
                    line,
                    &format!("the variable {} counts for the rules only, and an application does not get it", name.to_ascii_uppercase()),
                );
            }
        }
        env.retain(|one| self.read.contains(&one.trim_start_matches('!').split(':').next().unwrap_or_default().to_ascii_lowercase()));
        let changes = to.text != "-" && !closes;
        if !ends && !closes && status.is_none() && !changes && env.is_empty() {
            return None;
        }

        let wanted = |sign| -> Vec<u32> {
            let own = [&*to.text].into_iter().filter(|_| changes).chain(env.iter().copied());
            own.flat_map(|text| parts(text, sign)).collect()
        };
        let (by_rule, by_condition) = (wanted('$'), wanted('%'));
        let asked = |sign| conditions.iter().filter_map(|line| line.words.get(1)).any(|word| parts(&word.text, sign).contains(&0));
        let needs = Parts {
            whole_rule: by_rule.contains(&0) || asked('$'),
            whole_condition: by_condition.contains(&0) || asked('%'),
            is_kept: !by_rule.is_empty() && !by_condition.is_empty(),
        };
        let looks_back = |word: &Word| word.text.as_bytes().windows(2).any(|two| two[0] == b'\\' && two[1].is_ascii_digit());
        let is_moved = needs.whole_condition && conditions.iter().filter_map(|line| line.words.get(2)).any(looks_back);
        if is_moved || needs.whole_rule && looks_back(pattern) {
            let fix = "Put brackets around the whole pattern, count its parts anew, and write $1 or %1 instead";
            self.wrong(line, "asks for $0 or %0 of a pattern that looks back at its own parts", fix);
            return None;
        }
        let (is_not, source) = turned(&pattern.text);
        if let Err(why) = Pattern::new(source, any_case) {
            self.wrong(line, &format!("has a pattern that cannot be read: {why}"), "Write the pattern without this part");
            return None;
        }
        let own = self.own(&pattern.text, any_case, needs.whole_rule);
        let goes = if changes { Some(self.target(line, &to.text, (adds, drops), &needs)?.ours) } else { None };

        let mut made = Made {
            line,
            test: None,
            steps: Vec::new(),
            ends: ends || status.is_some(),
            closes,
            goes: None,
            source: (source, is_not, any_case),
            addresses: Vec::new(),
            has_conditions: false,
            is_all: own.is_all,
            is_about_path: false,
            is_missing: false,
            is_first: false,
        };
        // Alternatives, all of which have to be met.
        let (mut all, mut some, mut is_met): (Vec<Vec<Ask>>, Vec<Ask>, bool) = (Vec::new(), Vec::new(), false);
        let is_or = |line: &Line| flags(line.words.get(3..).unwrap_or_default()).iter().any(|(name, _)| is_in(" or ornext ", name));
        for (place, one) in conditions.iter().enumerate() {
            let (goes_on, went_on) = (is_or(one) && place + 1 < conditions.len(), place > 0 && is_or(conditions[place - 1]));
            let text = |at: usize| one.words.get(at).map_or("", |word| &*word.text);
            match self.condition(one, &needs, goes_on || went_on)? {
                Asks::Always => is_met = true,
                Asks::Never => {}
                Asks::That(ask) => {
                    made.is_about_path |= ask.is_about_path;
                    made.is_missing |= ask.is_missing;
                    // The same question with another pattern is one question.
                    let twin = some.iter_mut().find(|other: &&mut Ask| {
                        let is_twin = |(value, _, any_case): &(String, String, bool)| {
                            ask.fits.as_ref().is_some_and(|(own, _, own_case)| own == value && own_case == any_case)
                        };
                        by_condition.is_empty() && !asked('%') && !ask.by_condition && other.fits.as_ref().is_some_and(is_twin)
                    });
                    match (twin.and_then(|twin| Some((twin.words.last_mut()?, twin.fits.as_mut()?))), &ask.fits) {
                        (Some((last, (_, pattern, _))), Some((_, new, _))) => {
                            pattern.push('|');
                            pattern.push_str(new);
                            last.text.clone_from(pattern);
                        }
                        _ => some.push(ask),
                    }
                }
            }
            made.is_first |= text(1).to_ascii_uppercase().starts_with("%{ENV:REDIRECT_") && !goes_on && !went_on;
            if text(1).eq_ignore_ascii_case("%{REQUEST_URI}") && !goes_on && !went_on {
                let any_case = flags(one.words.get(3..).unwrap_or_default()).iter().any(|(name, _)| is_in(" nc nocase ", name));
                let (is_not, test) = turned(&one.words[2].text);
                made.addresses.push((test, is_not, any_case));
            }
            if goes_on {
                continue;
            }
            let some = std::mem::take(&mut some);
            if !std::mem::take(&mut is_met) {
                if some.is_empty() {
                    return None;
                }
                all.push(some);
            }
        }
        made.has_conditions = !all.is_empty();
        // `/index.php/shop` is the file index.php with more behind it.
        if made.is_missing && goes.as_ref().is_some_and(|to| to.contains(".php/")) {
            all.insert(0, vec![Ask { words: words(&line.words[0], &["not", "{path}", "~", r"\.php/"]), ..Ask::default() }]);
        }
        if all.iter().map(Vec::len).product::<usize>() > MOST {
            let fix = "Write the alternatives as one pattern, such as ^(www|shop)\\., or as more than one rule";
            self.wrong(line, "has more alternatives with [OR] than one condition can hold", fix);
            return None;
        }
        let mut products: Vec<Vec<&Ask>> = vec![Vec::new()];
        for some in &all {
            products = products.iter().flat_map(|one| some.iter().map(|ask| one.iter().copied().chain([ask]).collect())).collect();
        }

        // `{1}` belongs to the pattern that fitted last, so whoever needs the parts of one comes right behind it.
        #[derive(PartialEq)]
        enum Last {
            Nobody,
            Rule,
            Condition,
        }
        let about = &line.words[0];
        let (by_rule, by_condition) = (!by_rule.is_empty(), !by_condition.is_empty());
        let mut tests = Vec::new();
        for mut asks in products {
            if by_condition && let Some(at) = asks.iter().rposition(|ask| ask.fits.is_some()) {
                let one = asks.remove(at);
                asks.push(one);
            }
            let (mut all, mut last, mut is_clear) = (Vec::new(), Last::Nobody, !(own.is_not && by_rule));
            if !own.is_all {
                all.push(own.words(about));
                last = if own.is_not { Last::Nobody } else { Last::Rule };
            }
            for ask in asks {
                is_clear &= !(ask.by_condition && (ask.by_rule || last != Last::Condition)) && !(ask.by_rule && own.is_not);
                if ask.by_rule && last != Last::Rule {
                    all.push(own.words(about));
                    last = Last::Rule;
                }
                all.push(ask.words.clone());
                if ask.fits.is_some() {
                    last = Last::Condition;
                }
            }
            is_clear &= !by_condition || last == Last::Condition;
            if by_rule && !by_condition && last != Last::Rule {
                all.push(own.words(about));
            }
            if !is_clear {
                let fix = "Take $1 or %1 out of one pattern only, and write the rest as a rule of its own";
                self.wrong(line, "needs parts of a pattern that does not always fit, or of two at once", fix);
                return None;
            }
            tests.push(joined(all, about, "and"));
        }
        if !tests.iter().any(Vec::is_empty) {
            made.test = Some(joined(tests, about, "or"));
        }

        if needs.is_kept {
            let mut places: Vec<_> = wanted('%').into_iter().map(|place| place + u32::from(needs.whole_condition)).collect();
            places.sort_unstable();
            places.dedup();
            made.steps.extend(places.iter().map(|n| make(line, "set", words(about, &[&format!("{{found{n}}}"), &format!("{{{n}}}")]))));
        }
        let mut steps = Vec::new();
        for one in env {
            let (name, value) = one.split_once(':').unwrap_or((one, if one.starts_with('!') { "" } else { "1" }));
            let name = name.trim_start_matches('!').to_ascii_lowercase();
            let value = self.text(line, value, &needs)?.ours;
            steps.push(make(line, "set", words(about, &[&format!("{{env-{}}}", name.replace('_', "-")), &value])));
        }
        // `rewrite` asks its own pattern again, and the parts of another one would be gone behind it.
        let is_own = by_rule && own.value == "{path}" && !own.is_not && !own.any_case;
        match (&goes, status) {
            (_, Some(status)) if closes => steps.push(make(line, "respond", words(about, &[&status.to_string()]))),
            (Some(to), _) => {
                let is_address = to.contains("://") && !to.starts_with('/');
                let then = status.or(is_address.then_some(302)).map_or("go-on".to_owned(), |status| status.to_string());
                made.ends |= is_address;
                made.goes = goes.clone().filter(|_| then == "go-on");
                let mut to = to.clone();
                for (name, kept) in (1..=10).map(|n| (format!("{{{n}}}"), format!("{{part{n}}}"))).filter(|_| !is_own) {
                    if to.contains(&name) {
                        steps.push(make(line, "set", words(about, &[&kept, &name])));
                        to = to.replace(&name, &kept);
                    }
                }
                steps.push(make(line, "rewrite", words(about, &[if is_own { &own.pattern } else { "^" }, &to, &then])));
            }
            _ => {}
        }
        if needs.is_kept && !(is_own && steps.len() == 1) {
            steps = vec![paths::block(words(about, &["if"]).into_iter().chain(own.words(about)).collect(), steps)];
        }
        made.steps.extend(steps);
        // One pattern and one address are one line.
        let is_one = !made.ends && all.is_empty() && !own.is_not && !own.any_case && own.value == "{path}" && made.steps.len() == 1;
        if is_one && made.steps[0].name() == "rewrite" {
            made.steps[0].words[1].text.clone_from(&own.pattern);
            made.test = None;
        }
        Some(made)
    }

    /// Apache goes through the rules of a folder again once one of them has made a new path and ended. What keeps somebody out then does it here
    /// right behind the new path.
    fn second_round(&mut self, rules: &mut [Made<'l>], address: &str) {
        let all = rules.to_vec();
        for (place, rule) in rules.iter_mut().enumerate() {
            let Some(to) = rule.goes.as_ref().filter(|_| rule.ends) else { continue };
            let path = to.split('?').next().unwrap_or_default().to_owned();
            let is_known = !path.contains('{');
            let Some(rest) = path.strip_prefix(address) else { continue };
            let mut again = Vec::new();
            for (other_place, other) in all.iter().enumerate() {
                if other.is_first || is_known && !other.fits(rest) {
                    continue;
                }
                let is_same_answer = other_place < place && other.is_all && !other.is_about_path;
                if other.closes {
                    again.extend((!is_same_answer).then(|| other.clone()));
                    continue;
                }
                let is_new = other.goes.as_ref().is_some_and(|to| to.split('?').next() != Some(&path));
                if is_new && is_known && other_place != place && !other.is_missing && !other.is_about_path {
                    let text = format!(
                        "makes a path that the rule \"{}\" changes once more, and jetgate goes through the rules once",
                        (self.shown)(other.line)
                    );
                    self.wrong(rule.line, &text, "Write the last address into this rule at once");
                    return;
                }
                if other.ends && (!is_new || is_known) && other.steps.iter().all(|step| step.name() != "rewrite" || other.goes.is_some()) {
                    if is_known && !other.has_conditions {
                        break;
                    }
                    if other.goes.is_none() || is_known {
                        again.push(Made { steps: Vec::new(), ..other.clone() });
                    }
                }
            }
            while again.last().is_some_and(|last| !last.closes) {
                again.pop();
            }
            rule.steps.extend(chain(again));
        }
    }
}

/// The rules of one place as lines, and the rules themselves.
fn group<'l>(stand: &Stand, lines: &'l [Line], shown: &dyn Fn(&Line) -> String, said: &mut Vec<Said>) -> (Vec<Line>, Vec<Made<'l>>) {
    let is_rule = |line: &&Line| is_in(" rewritecond rewriterule ", line.name());
    let texts = || lines.iter().filter(is_rule).flat_map(|line| &line.words[1..]).map(|word| word.text.to_ascii_lowercase());
    let read = texts()
        .flat_map(|text| text.split("%{env:").skip(1).filter_map(|rest| Some(rest.split_once('}')?.0.to_owned())).collect::<Vec<_>>());
    let set = lines.iter().filter(|line| line.name() == "rewriterule").flat_map(|line| {
        let is_env = |(name, _): &(String, &str)| is_in(" e env ", name);
        flags(line.words.get(3..).unwrap_or_default())
            .into_iter()
            .filter(is_env)
            .map(|(_, value)| value.split(':').next().unwrap_or_default().to_ascii_lowercase())
            .collect::<Vec<_>>()
    });
    let base = lines.iter().rfind(|line| line.name() == "rewritebase").and_then(|line| line.words.get(1)).map(|word| &*word.text);
    let mut all = Group { stand, shown, base, known: HashMap::new(), read: read.collect(), set: set.collect(), said };
    let (mut rules, mut conditions) = (Vec::new(), Vec::new());
    for line in lines {
        match line.name() {
            "rewritecond" => conditions.push(line),
            "rewriterule" => rules.extend(all.rule(line, &std::mem::take(&mut conditions))),
            "rewriteoptions" if line.words[1..].iter().any(|word| word.text.to_ascii_lowercase().starts_with("inherit")) => {
                let fix = "Write the rules of the folder around it here too, and take this line out";
                all.wrong(line, "takes over the rules of another place, and this version does not translate that", fix);
            }
            _ => {}
        }
    }
    if let Some(address) = stand.address {
        all.second_round(&mut rules, address);
    }
    let kept: Vec<_> = all.set.iter().filter(|name| all.read.contains(*name) && !all.known.contains_key(*name)).cloned().collect();
    // What does nothing at the end leaves nothing out.
    while rules.last().is_some_and(|last| last.steps.is_empty()) {
        rules.pop();
    }
    let Some(about) = rules.first().map(|rule| rule.line) else { return (Vec::new(), rules) };
    let place = &about.words[0];
    let here = || {
        let pattern = format!("^{}(.*)$", paths::quoted(stand.address.unwrap_or("/")));
        let test = words(place, &["if", "{path}", "~", &pattern]);
        paths::block(test, vec![make(about, "set", words(place, &["{here}", "{1}"]))])
    };
    let asks_here = |rule: &Made| rule.test.iter().flatten().any(|word| word.text.contains("{here}")) || says(&rule.steps, "{here}");
    if rules.iter().any(asks_here) {
        for rule in rules.iter_mut().filter(|rule| rule.goes.is_some()) {
            // Behind a new path this part is a new one as well.
            if !rule.ends || says(&rule.steps, "{here}") {
                let at = rule.steps.iter().position(|step| step.name() == "rewrite").map_or(rule.steps.len(), |at| at + 1);
                rule.steps.insert(at, here());
            }
        }
    }
    let mut out = Vec::new();
    for name in kept.iter().enumerate().filter(|(at, name)| !kept[..*at].contains(name)).map(|(_, name)| name) {
        out.push(make(about, "set", words(place, &[&format!("{{env-{}}}", name.replace('_', "-")), ""])));
    }
    if rules.iter().any(asks_here) {
        out.push(make(about, "set", words(place, &["{here}", ""])));
        out.push(here());
    }
    out.extend(chain(rules.clone()));
    (out, rules)
}

impl<'a> Sites<'a> {
    fn say(&mut self, said: Vec<Said>) {
        for (at, text, fix) in said {
            self.once(at, text, fix.as_deref());
        }
    }

    /// The rules of a server itself. They see the whole path and come before everything else.
    pub(super) fn server_rules(&mut self, lines: &'a [Line], root: &str) -> Vec<Line> {
        if engine(lines) != Some(true) {
            return Vec::new();
        }
        let mut said = Vec::new();
        let (out, _) = group(&Stand { address: None, folder: None, root }, lines, &|line| self.shown(line), &mut said);
        self.say(said);
        out
    }

    /// The rules in folders, from the outer to the inner one. `ways` are the addresses with their folders, the site itself first, and `taken` the
    /// addresses that have nothing to do with the folder of the site.
    pub(super) fn folder_rules(
        &mut self,
        found: &[(&str, &'a [Line])],
        closed: &[Closed<'a>],
        ways: &[(String, String)],
        taken: &[String],
    ) -> Vec<Line> {
        let below = |path: &str, start: &str| {
            path.strip_prefix(start.trim_end_matches('/')).filter(|rest| rest.is_empty() || rest.starts_with('/')).map(str::to_owned)
        };
        let root = ways.first().map_or("", |(_, folder)| folder);
        let is_on = |folder: &str| {
            let around = found.iter().filter(|(one, lines)| below(folder, one).is_some() && engine(lines).is_some());
            around.max_by_key(|(one, _)| one.len()).and_then(|(_, lines)| engine(lines)) == Some(true)
        };
        let mut places = Vec::new();
        for (at, (url, folder)) in ways.iter().enumerate() {
            for (one, lines) in found {
                if let Some(rest) = below(one, folder) {
                    places.push((format!("{url}{rest}/"), *one, *lines, at > 0));
                } else if below(folder, one).is_some()
                    && is_on(one)
                    && !found.iter().any(|(other, _)| *other == folder || other.len() > one.len() && below(folder, other).is_some())
                    && let Some(line) = lines.iter().find(|line| line.name() == "rewriterule")
                {
                    let text = format!(
                        "\"{}\" stands in a folder above the site, and this version only translates rules in the site itself",
                        self.shown(line)
                    );
                    self.once(line.at(), text, Some("Write the rules into the folder of the site"));
                }
            }
        }
        places.sort_by_key(|(address, ..)| address.len());
        let mut out = Vec::new();
        let mut done: Vec<(String, Vec<Made>)> = Vec::new();
        for (address, folder, lines, is_behind) in &places {
            if !is_on(folder) {
                continue;
            }
            let mut said = Vec::new();
            let stand = Stand { address: Some(address), folder: is_behind.then_some(folder), root };
            let (inner, rules) = group(&stand, lines, &|line| self.shown(line), &mut said);
            self.say(said);
            if inner.is_empty() {
                continue;
            }
            // The rules of an outer folder are over by now, so nobody may get past what they keep closed.
            for rule in &rules {
                let to = rule.goes.as_ref().and_then(|to| to.split('?').next()).filter(|to| !to.starts_with(&**address));
                let around = done.iter().filter_map(|(one, rules)| Some((to?.strip_prefix(&**one)?, rules)));
                let mut closing = around.flat_map(|(rest, rules)| rules.iter().map(move |other| (rest, other)));
                let found = closing.find(|(rest, other)| other.closes && (rest.contains('{') || other.fits(rest)));
                if let Some((_, other)) = found {
                    let (rule_shown, other) = (self.shown(rule.line), self.shown(other.line));
                    let text = format!(
                        "\"{rule_shown}\" leads out of its folder to where \"{other}\" keeps visitors out, and jetgate goes through the rules once"
                    );
                    self.once(
                        rule.line.at(),
                        text,
                        Some("Write this rule into the file of the outer folder, before the one that keeps visitors out"),
                    );
                }
            }
            done.push((address.clone(), rules.clone()));
            let mut others: Vec<&str> = places.iter().map(|(one, ..)| &**one).chain(taken.iter().map(|one| &**one)).collect();
            others.retain(|one| one.starts_with(&**address) && one.len() > address.len());
            others.sort_unstable();
            others.dedup();
            let all = others.clone();
            others.retain(|one| !all.iter().any(|other| other.ends_with('/') && other != one && one.starts_with(*other)));
            for (place, is_address, line) in closed {
                let is_inside = place.starts_with(&**address) && !others.iter().any(|one| format!("{place}/").starts_with(one));
                let Some(rule) = rules.iter().find(|rule| is_inside && rule.leads_away(address, place)) else { continue };
                let (section, rule) = (self.shown(line), self.shown(rule.line));
                let text = if *is_address {
                    format!("<{section}> decides who may see these addresses, and \"{rule}\" leads them to another one before that")
                } else {
                    format!("{section} protects the files of its folder. An address there without a file goes to \"{rule}\", whoever asks")
                };
                let fix = format!(
                    "Write it as a rule before the others, such as RewriteCond %{{REMOTE_ADDR}} !=192.0.2.7 and RewriteRule ^{}(/|$) - [F]",
                    paths::quoted(place.strip_prefix(&**address).unwrap_or(place))
                );
                self.once(line.at(), text, is_address.then_some(&*fix));
            }
            let about = &inner[0].words[0].clone();
            let pattern = |one: &str| paths::quoted(one) + if one.ends_with('/') { "" } else { "$" };
            let mut tests = Vec::new();
            if address != "/" {
                tests.push(words(about, &["{path}", "~", &format!("^{}", paths::quoted(address))]));
            }
            match &others[..] {
                [] => {}
                [one] => tests.push(words(about, &["not", "{path}", "~", &format!("^{}", pattern(one))])),
                all => {
                    let all: Vec<_> = all.iter().map(|one| pattern(one)).collect();
                    tests.push(words(about, &["not", "{path}", "~", &format!("^({})", all.join("|"))]));
                }
            }
            if tests.is_empty() {
                out.extend(inner);
            } else {
                out.push(paths::block(words(about, &["if"]).into_iter().chain(joined(tests, about, "and")).collect(), inner));
            }
        }
        out
    }
}
