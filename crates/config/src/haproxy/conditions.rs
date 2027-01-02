//! The conditions of HAProxy: "acl", what stands behind "if" and "unless", and the backends that they lead to.
use super::{
    answers::Answer,
    headers::{Change, Values, header_of},
    is_in,
    paths::{FIRST, Moves, asks_for_path, has_path},
    sites::{Part, Sites},
    tables::Tracked,
};
use crate::{
    load,
    nginx::word,
    pattern::{Pattern, token, without},
    tree::{At, Line, Word, as_value},
};
use plain::named;
use std::{iter, mem, path::Path};

/// Names that HAProxy knows without a line "acl", and what they ask.
const KNOWN: &[(&str, &str)] = &[
    ("FALSE", "always_false"),
    ("HTTP", "always_true"),
    ("LOCALHOST", "src 127.0.0.0/8 ::1"),
    ("METH_DELETE", "method DELETE"),
    ("METH_GET", "method GET HEAD"),
    ("METH_HEAD", "method HEAD"),
    ("METH_OPTIONS", "method OPTIONS"),
    ("METH_POST", "method POST"),
    ("METH_PUT", "method PUT"),
    ("TRUE", "always_true"),
];

/// More of these names. They ask for something that no condition of ours can say.
const UNKNOWN: &str = " HTTP_1.0 HTTP_1.1 HTTP_2.0 HTTP_3.0 HTTP_CONTENT HTTP_URL_ABS HTTP_URL_SLASH HTTP_URL_STAR METH_CONNECT \
                       METH_TRACE RDP_COOKIE REQ_CONTENT WAIT_END ";

const CRITERIA: &str = "A condition can ask for path, hdr, method, ssl_fc, url_param, cook and src, compared with str, beg, end, sub, \
                        dir, dom, reg or found, and without a converter such as \",lower\".";
const EACH: &str = "Write one line for each name: use_backend shop if { hdr(host) -i shop.example.com }";
pub(super) const UNREACHED: &str = "No request comes as far as these lines";
pub(super) const DEPENDS: &str = "Ask here for what that line depends on, in place of the header.";
const UNASKED: &str = "No line asks for these conditions";
/// One question about a request.
#[derive(Clone, PartialEq)]
pub(super) struct Test {
    is_not: bool,
    value: String,
    asks: Asks,
}

#[derive(Clone, PartialEq)]
enum Asks {
    /// Is there anything in the value?
    Anything,
    /// Is it one of these texts?
    Is(Vec<String>),
    /// Does one of these patterns fit? With true, capital letters are like small ones.
    Fits(Vec<String>, bool),
    /// Is the address in one of these networks? A map answers it.
    From(Vec<String>),
}

/// One of these groups must hold, with everything in it.
type Groups = Vec<Vec<Test>>;

impl Asks {
    fn patterns(&self) -> Option<(Vec<String>, bool)> {
        match self {
            Self::Is(texts) => Some((texts.iter().map(|text| format!("^{}$", escape(text))).collect(), false)),
            Self::Fits(patterns, any_case) => Some((patterns.clone(), *any_case)),
            Self::Anything | Self::From(_) => None,
        }
    }
}

impl Test {
    fn new(value: impl Into<String>, asks: Asks) -> Self {
        Self { is_not: false, value: value.into(), asks }
    }

    /// Does this ask for something that a line such as "set-path" changes?
    pub fn is_on_path(&self) -> bool {
        has_path(&self.value)
    }

    /// Is it certain that no request passes both of these?
    pub fn are_apart(one: &[Self], two: &[Self]) -> bool {
        one.iter().any(|one| two.iter().any(|two| one.excludes(two)))
    }

    fn excludes(&self, other: &Self) -> bool {
        if self.value != other.value || self.is_not && other.is_not {
            return false;
        }
        if self.asks == other.asks {
            return self.is_not != other.is_not;
        }
        match (&self.asks, &other.asks) {
            _ if self.is_not || other.is_not => false,
            (Asks::Is(one), Asks::Is(two)) => !one.iter().any(|one| two.iter().any(|two| one.eq_ignore_ascii_case(two))),
            (Asks::Fits(one, _), Asks::Fits(two, _)) => {
                let starts = |patterns: &[String]| patterns.iter().map(|pattern| start(pattern)).collect::<Option<Vec<_>>>();
                let (Some(one), Some(two)) = (starts(one), starts(two)) else { return false };
                !one.iter().any(|one| two.iter().any(|two| one.starts_with(two.as_str()) || two.starts_with(one.as_str())))
            }
            _ => false,
        }
    }

    fn opposite(self) -> Self {
        Self { is_not: !self.is_not, ..self }
    }

    /// One question in place of two of which one must hold.
    fn or(&self, other: &Self) -> Option<Self> {
        if self.is_not || other.is_not || self.value != other.value {
            return None;
        }
        let asks = match (&self.asks, &other.asks) {
            (one, two) if one == two => one.clone(),
            (Asks::Is(one), Asks::Is(two)) => Asks::Is([&one[..], two].concat()),
            (Asks::From(one), Asks::From(two)) => Asks::From([&one[..], two].concat()),
            (one, two) => {
                let ((one, any_case), (two, other_case)) = (one.patterns()?, two.patterns()?);
                if any_case != other_case {
                    return None;
                }
                Asks::Fits([one, two].concat(), any_case)
            }
        };
        Some(Self::new(&*self.value, asks))
    }

    fn words(&self, from: &Word) -> Vec<Word> {
        let own = |text: &str| word(from, text);
        let mut out = vec![own(&self.value)];
        match &self.asks {
            Asks::Anything | Asks::From(_) if self.is_not => out.insert(0, own("not")),
            Asks::Anything | Asks::From(_) => {}
            Asks::Is(texts) => {
                out.push(own("is"));
                out.extend(self.is_not.then(|| own("not")));
                out.extend(texts.iter().map(|text| as_value(own(text))));
            }
            Asks::Fits(patterns, any_case) => {
                out.push(own(&format!("{}~{}", if self.is_not { "!" } else { "" }, if *any_case { "*" } else { "" })));
                out.push(as_value(own(&patterns.join("|"))));
            }
        }
        out
    }

    /// The words of a line that asks for all of these.
    pub fn all(from: &Word, first: &str, tests: &[Self]) -> Vec<Word> {
        let each = tests.iter().enumerate().flat_map(|(at, test)| {
            let and = (at > 0).then(|| word(from, "and"));
            and.into_iter().chain(test.words(from))
        });
        first.split(' ').map(|text| word(from, text)).chain(each).collect()
    }
}

/// A text as a pattern that fits only this text.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for sign in text.chars() {
        if "\\.+*?()|[]{}^$".contains(sign) {
            out.push('\\');
        }
        out.push(sign);
    }
    out
}

/// The text that every value with this pattern begins with, in small letters. Nothing if the pattern asks for more than a text.
fn start(pattern: &str) -> Option<String> {
    let mut signs = pattern.strip_prefix('^')?.chars().peekable();
    let mut out = String::new();
    while let Some(sign) = signs.next() {
        match sign {
            '\\' => out.push(signs.next().filter(|sign| !sign.is_alphanumeric())?),
            '$' if signs.peek().is_none() => {}
            _ if ".+*?()|[]{}^$".contains(sign) => return None,
            _ => out.extend(sign.to_lowercase()),
        }
    }
    Some(out)
}

/// A pattern for a text in this place of a value. A header has several values, with commas between them.
fn pattern(how: &str, text: &str, is_list: bool) -> String {
    let (start, end) = if is_list { ("(^|,)\\s*", "\\s*(,|$)") } else { ("^", "$") };
    match how {
        "str" => format!("{start}{}{end}", escape(text)),
        "beg" => format!("{start}{}", escape(text)),
        "end" => format!("{}{end}", escape(text)),
        "sub" => escape(text),
        "reg" => {
            let (mut out, mut is_class, mut is_escaped) = (String::new(), false, false);
            for sign in text.chars() {
                match sign {
                    '^' if !is_class && !is_escaped => out.push_str(start),
                    '$' if !is_class && !is_escaped => out.push_str(end),
                    _ => out.push(sign),
                }
                is_class = !is_escaped && sign == '[' || is_class && (is_escaped || sign != ']');
                is_escaped = sign == '\\' && !is_escaped;
            }
            // What such a pattern says at its start would hold for the next one as well.
            if out.starts_with("(?") { format!("({out})") } else { out }
        }
        // A whole part of the value, between these signs.
        _ => {
            let signs = if how == "dir" { "/?" } else { "/?.:" };
            let text = escape(text.trim_matches(|sign| signs.contains(sign)));
            format!("({start}|[{signs}]){text}([{signs}]|{end})")
        }
    }
}

/// Questions about the same value become one.
fn merge(groups: Groups) -> Groups {
    let mut out = Groups::new();
    for group in groups {
        let same = out.iter().enumerate().find_map(|(at, known)| match (&known[..], &group[..]) {
            ([one], [other]) => Some((at, one.or(other)?)),
            _ => None,
        });
        match same {
            Some((at, test)) => out[at] = vec![test],
            None => out.push(group),
        }
    }
    out
}

/// Lines that count only if all of these hold.
pub(super) fn under(from: &Word, tests: &[Test], lines: Vec<Line>) -> Vec<Line> {
    if tests.is_empty() {
        return lines;
    }
    vec![Line { words: Test::all(from, "if", tests), block: Some(lines), ..Line::default() }]
}

/// Takes the login or the limits away from every answer in these conditions.
pub(super) fn open(steps: &mut [Line], away: [&str; 2]) {
    for lines in steps.iter_mut().filter(|step| step.name() == "if").filter_map(|step| step.block.as_mut()) {
        let answer = lines.iter().find(|line| matches!(line.name(), "redirect" | "respond"));
        let has_it = lines.iter().any(|line| line.name() == away[0]);
        if let Some(answer) = answer.filter(|_| !has_it) {
            let words = away.map(|text| word(&answer.words[0], text)).to_vec();
            lines.push(Line { words, ..Line::default() });
        }
    }
}

/// The first name of this kind that is still free, with only those signs that our language allows.
fn free(kind: &str, name: &str, is_taken: impl Fn(&str) -> bool) -> String {
    let name: String = name.chars().map(|sign| if sign.is_ascii_alphanumeric() { sign.to_ascii_lowercase() } else { '-' }).collect();
    let name = name.trim_matches('-');
    let name = name.strip_prefix(kind).and_then(|rest| rest.strip_prefix('-')).unwrap_or(name);
    let ends = iter::once(String::new()).chain((2u32..).map(|number| format!("-{number}")));
    ends.map(|end| format!("{{{kind}-{name}{end}}}")).find(|name| !is_taken(name)).unwrap_or_default()
}

fn alone(value: impl Into<String>, asks: Asks) -> Option<Groups> {
    Some(vec![vec![Test::new(value, asks)]])
}

/// What a line of ours says, without its place in the file.
fn text(line: &Line) -> String {
    line.words.iter().map(|word| &*word.text).collect::<Vec<_>>().join(" ")
}

/// The name of a fetch, and what stands in its brackets.
pub(super) fn parted(text: &str) -> (&str, &str) {
    text.strip_suffix(')').and_then(|text| text.split_once('(')).unwrap_or((text, ""))
}

/// Is this a name that our values can have for a header, a cookie or a part of the query?
pub(super) fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// Parameters and cookies are asked in the whole query and in the whole header, because HAProxy looks at every one of that name.
struct Pairs {
    value: &'static str,
    /// The signs that end a value.
    signs: &'static str,
    /// A pattern for all that stands before the value, and one for its end.
    before: String,
    end: String,
}

impl Pairs {
    fn of(fetch: &str, name: &str) -> Option<Self> {
        let (value, signs, blank) = match fetch {
            "url_param" | "urlp" => ("{query}", "&;?", ""),
            "cook" | "req.cook" => ("{header.cookie}", ";,", "\\s*"),
            _ => return None,
        };
        let before = format!("(^|[{signs}]){blank}{}{blank}={blank}", escape(name));
        is_name(name).then(|| Self { value, signs, before, end: format!("{blank}([{signs}]|$)") })
    }

    /// A pattern for a text in this place of a value. Nothing if it would go beyond the value.
    fn pattern(&self, how: &str, text: &str, any_case: bool) -> Option<String> {
        let (signs, end) = (self.signs, &self.end);
        if how == "reg" {
            let (any_case, text) = text.strip_prefix("(?i)").map_or((any_case, text), |text| (true, text));
            return Some(format!("{}({}{})", self.before, if any_case { "?i:" } else { "" }, self.within(text)?));
        }
        let parts = if how == "dir" { "/?" } else { "/?.:" };
        let text = if matches!(how, "dir" | "dom") { text.trim_matches(|sign| parts.contains(sign)) } else { text };
        if text.contains(|sign| signs.contains(sign)) {
            return None;
        }
        let text = escape(text);
        let rest = match how {
            "str" => format!("{text}{end}"),
            "beg" => text,
            "end" => format!("[^{signs}]*{text}{end}"),
            "sub" => format!("[^{signs}]*{text}"),
            _ => format!("([^{signs}]*[{parts}])?{text}([{parts}]|{end})"),
        };
        Some(if any_case { format!("{}(?i:{rest})", self.before) } else { format!("{}{rest}", self.before) })
    }

    /// The same pattern, in which no sign stands for one that ends a value.
    fn within(&self, text: &str) -> Option<String> {
        let signs = self.signs;
        let (mut out, mut rest, mut depth, mut is_start) = (String::new(), text, 0, true);
        while let Some(sign) = rest.chars().next() {
            if mem::take(&mut is_start) {
                if let Some(more) = rest.strip_prefix('^') {
                    rest = more;
                    continue;
                }
                out += &format!("[^{signs}]*");
            }
            let (token, more) = rest.split_at(token(rest)?);
            rest = more;
            match sign {
                '^' => return None,
                '$' => out += &self.end,
                '.' => out += &format!("[^{signs}]"),
                '|' if depth == 0 => {
                    out.push('|');
                    is_start = true;
                }
                '[' | '\\' => {
                    let one = Pattern::new(&format!("^{token}$"), false).ok()?;
                    let is_beyond = signs.bytes().any(|sign| one.is_match(&[sign]));
                    match without(token, signs) {
                        _ if !is_beyond => out += token,
                        Some(set) => out += &set,
                        None if matches!(token, "\\S" | "\\D" | "\\W") => out += &format!("[^{}{signs}]", token.to_ascii_lowercase()),
                        None => return None,
                    }
                }
                _ if sign != '?' && signs.contains(sign) || rest.starts_with("?<=") || rest.starts_with("?<!") => return None,
                _ => {
                    depth += i32::from(sign == '(') - i32::from(sign == ')');
                    out += token;
                }
            }
        }
        Some(out)
    }
}

/// The value of ours that a fetch means.
pub(super) fn ours(fetch: &str, name: &str) -> Option<String> {
    let is_name = is_name(name);
    Some(match fetch {
        "path" if name.is_empty() => "{path.raw}".to_owned(),
        "hdr" | "req.hdr" if is_name => format!("{{header.{}}}", name.to_ascii_lowercase()),
        "url_param" | "urlp" if is_name => format!("{{query.{name}}}"),
        "cook" | "req.cook" if is_name => format!("{{cookie.{name}}}"),
        _ => return None,
    })
}

/// Reads the conditions of one frontend.
pub(super) struct Reader<'s, 'a> {
    pub sites: &'s mut Sites<'a>,
    pub part: &'s Part<'a>,
    /// The value with the address that "src" means, if there is one.
    address: Option<&'static str>,
    /// The same for "src_port".
    pub port: Option<&'static str>,
    /// What each acl asks. Nothing is said twice about one that cannot be read.
    pub known: Vec<(String, Option<Groups>)>,
    /// The values that stand for several groups.
    made: Vec<(Groups, String)>,
    /// What the lines read so far change in the headers of a request.
    pub changes: Vec<Change<'a>>,
    /// The values that stand for a header after several changes.
    pub values: Vec<(Values, String)>,
    /// The lines that make them, and those that change the path, in their order. They stand above all lines that ask for them.
    pub sets: Vec<Line>,
    /// The parts with a table that counts visitors.
    pub tables: Vec<(&'a str, &'a Line)>,
    /// The lines read so far that count in them.
    pub tracked: Vec<Tracked<'a>>,
    /// The limits that they became, and the status of those over one.
    pub limits: Vec<Line>,
    /// The login for all requests, and what must hold for each one that was read.
    pub login: Option<Line>,
    pub logins: Vec<Vec<Test>>,
    pub refused_with: Option<&'a str>,
    /// What was asked about the path so far.
    pub asked: Vec<Test>,
    /// Does a line so far change the path?
    pub is_moved: bool,
    /// Does the backend whose headers are read change the path above this line? They are made before that.
    pub is_late: bool,
}

impl Reader<'_, '_> {
    fn not_read<T>(&mut self, at: At, name: &str) -> Option<T> {
        self.sites.not_read(at, name, Some(CRITERIA));
        None
    }

    pub fn wrong<T>(&mut self, at: At, text: impl Into<String>, what: &str) -> Option<T> {
        self.sites.wrong(at, text, what);
        None
    }

    /// What must hold for a line with these words behind its name. Nothing means always, and None inside means never.
    pub fn when(&mut self, words: &[Word], name: &str) -> Option<Option<Vec<Test>>> {
        let Some((first, words)) = words.split_first() else { return Some(Some(Vec::new())) };
        let is_unless = first.text == "unless";
        if !is_unless && first.text != "if" || words.is_empty() {
            let what = "Write it behind the name: use_backend shop if { path_beg /shop }";
            return self.wrong(first.at, "this line has no condition that can be read", what);
        }
        if self.is_late && self.find_asked(words, |fetch| asks_for_path(fetch).then_some(())).is_some() {
            return self.moved(first.at, FIRST);
        }
        if let Some(name) = self.changed_in(words) {
            return self.too_late(first.at, name, DEPENDS);
        }
        let groups = merge(self.condition(words)?);
        let is_always = groups.iter().any(Vec::is_empty);
        if is_always || groups.is_empty() {
            return Some((is_always != is_unless).then(Vec::new));
        }
        let is_short = groups.iter().all(|tests| tests.len() == 1);
        Some(Some(match &groups[..] {
            [tests] if !is_unless => tests.clone(),
            _ if is_unless && is_short => groups.concat().into_iter().map(Test::opposite).collect(),
            _ if is_unless => vec![self.one(first, &groups, "except", name).opposite()],
            _ => vec![self.one(first, &groups, "to", name)],
        }))
    }

    fn condition(&mut self, words: &[Word]) -> Option<Groups> {
        // A group that never holds is None.
        let mut groups = Vec::<Option<Vec<Test>>>::new();
        let (mut is_new, mut is_not, mut is_fine, mut rest) = (true, false, true, words);
        while let Some((first, more)) = rest.split_first() {
            rest = more;
            let name = first.text.trim_start_matches('!');
            is_not ^= (first.text.len() - name.len()) % 2 == 1;
            if name.is_empty() {
                continue;
            }
            if name == "||" || name.eq_ignore_ascii_case("or") {
                (is_new, is_not) = (true, false);
                continue;
            }
            let asked = if name == "{" {
                let Some(end) = more.iter().position(|word| word.text == "}") else {
                    let what = "Write } behind it, with a space before it: { path_beg /api }";
                    return self.wrong(first.at, "this condition has no end", what);
                };
                rest = &more[end + 1..];
                self.asks(first, &more[..end]).map(|groups| self.settled(first, "network", groups))
            } else {
                self.named(first, name)
            };
            let is_opposite = mem::take(&mut is_not);
            let Some(asked) = asked else {
                is_fine = false;
                continue;
            };
            if mem::take(&mut is_new) {
                groups.push(Some(Vec::new()));
            }
            let is_always = asked.iter().any(Vec::is_empty);
            let tests = if is_always || asked.is_empty() {
                (is_always != is_opposite).then(Vec::new)
            } else if is_opposite {
                // None of them may hold.
                Some(asked.concat().into_iter().map(Test::opposite).collect())
            } else if let [tests] = &asked[..] {
                Some(tests.clone())
            } else {
                Some(vec![self.one(first, &asked, "is", name)])
            };
            if let Some(group) = groups.last_mut() {
                *group = group.take().zip(tests).map(|(group, tests)| [group, tests].concat());
            }
        }
        is_fine.then(|| groups.into_iter().flatten().collect())
    }

    /// What the acl with this name asks. Several lines with one name are "or".
    fn named(&mut self, from: &Word, name: &str) -> Option<Groups> {
        if let Some((_, known)) = self.known.iter().find(|(known, _)| known == name) {
            return known.clone();
        }
        let is_it = |line: &&Line| line.name() == "acl" && line.words.get(1).is_some_and(|word| word.text == name);
        let mut lines: Vec<Vec<Word>> = self.part.own.iter().filter(is_it).map(|line| line.words[1..].to_vec()).collect();
        if lines.is_empty() {
            let known = KNOWN.iter().filter(|(known, _)| *known == name);
            lines.extend(known.map(|(name, asks)| iter::once(*name).chain(asks.split(' ')).map(|text| word(from, text)).collect()));
        }
        let mut groups = Some(Groups::new());
        if lines.is_empty() {
            groups = if is_in(UNKNOWN, name) {
                self.not_read(from.at, name)
            } else {
                let what = format!("Write what it asks for into this part: acl {name} path_beg /api");
                self.wrong(from.at, format!("there is no acl \"{name}\" in this part"), &what)
            };
        }
        for line in &lines {
            let more = self.asks(&line[0], &line[1..]);
            groups = groups.zip(more).map(|(groups, more)| [groups, more].concat());
        }
        let groups = groups.map(|groups| self.settled(from, name, groups));
        self.known.push((name.to_owned(), groups.clone()));
        groups
    }

    /// Joins what belongs together, and writes a map for the networks in it.
    fn settled(&mut self, from: &Word, name: &str, groups: Groups) -> Groups {
        let mut out = merge(groups);
        for test in out.iter_mut().flatten() {
            if let Asks::From(nets) = &test.asks {
                test.value = self.map(from, name, &test.value, nets);
                test.asks = Asks::Anything;
            }
        }
        out
    }

    fn map(&mut self, from: &Word, name: &str, address: &str, nets: &[String]) -> String {
        let nets_of = |map: &Line| map.block.iter().flatten().map(|line| line.words[0].text.clone()).collect::<Vec<_>>();
        let is_same = |map: &&Line| map.words[3].text == address && nets_of(map) == nets;
        if let Some(map) = self.sites.maps.iter().find(is_same) {
            return map.words[1].text.clone();
        }
        let name = free("from", name, |name| self.sites.maps.iter().any(|map| map.words[1].text == name));
        let lines = nets.iter().map(|net| Line { words: vec![word(from, &**net), word(from, "1")], ..Line::default() }).collect();
        let words = ["map", &name, "from", address, "by", "address"].map(|text| word(from, text)).to_vec();
        self.sites.maps.push(Line { words, block: Some(lines), ..Line::default() });
        name
    }

    /// One question in place of several groups: a value that each of them sets.
    pub fn one(&mut self, from: &Word, groups: &[Vec<Test>], kind: &str, name: &str) -> Test {
        if let Some((_, value)) = self.made.iter().find(|(known, _)| known[..] == *groups) {
            return Test::new(&**value, Asks::Anything);
        }
        let value = self.free(kind, name);
        let set = Line { words: ["set", &value, "1"].map(|text| word(from, text)).to_vec(), ..Line::default() };
        self.sets.extend(groups.iter().flat_map(|tests| under(from, tests, vec![set.clone()])));
        self.made.push((groups.to_vec(), value.clone()));
        Test::new(value, Asks::Anything)
    }

    /// A name for a value that nothing else here has.
    pub fn free(&self, kind: &str, name: &str) -> String {
        let known = || self.made.iter().map(|(_, value)| value).chain(self.values.iter().map(|(_, value)| value));
        free(kind, name, |name| known().any(|known| known == name))
    }

    /// From here on the path is another one, so that all has to be asked again. The names stay taken.
    pub fn forget(&mut self) {
        self.known.retain(|(_, asked)| asked.is_none());
        self.made.iter_mut().for_each(|(groups, _)| groups.clear());
        self.values.iter_mut().for_each(|(values, _)| values.clear());
    }

    /// What a criterion asks, with its flags and values behind it.
    fn asks(&mut self, from: &Word, words: &[Word]) -> Option<Groups> {
        let Some((what, mut rest)) = words.split_first() else {
            return self.wrong(from.at, "this condition asks for nothing", "Write what it asks for, such as path_beg /api");
        };
        let (fetch, name) = parted(&what.text);
        if matches!(fetch, "http_auth" | "http_auth_group") {
            let what = "Write a line that asks for the password: http-request auth unless { http_auth(LIST) }";
            return self.wrong(from.at, format!("\"{fetch}\" stands only behind \"http-request auth\", and once in its condition"), what);
        }
        let ways = ["_beg", "_end", "_sub", "_dir", "_dom", "_reg"];
        let way = ways.into_iter().find_map(|way| Some((fetch.strip_suffix(way)?, &way[1..])));
        let (fetch, mut how) = way.unwrap_or((fetch, "str"));
        let pairs = Pairs::of(fetch, name);
        let value = match fetch {
            _ if let Some(pairs) = &pairs => pairs.value.to_owned(),
            "always_false" | "always_true" | "method" | "src" | "ssl_fc" if name.is_empty() => String::new(),
            _ => match ours(fetch, name) {
                Some(value) => value,
                None => return self.not_read(what.at, &what.text),
            },
        };
        let (mut any_case, mut has_file, mut values) = (false, false, Vec::new());
        while let Some((flag, more)) = rest.split_first().filter(|(flag, _)| flag.text.starts_with('-')) {
            rest = more;
            match (&*flag.text, more.first()) {
                ("--", _) => break,
                ("-i", _) => any_case = true,
                ("-n", _) => {}
                ("-f", Some(file)) => {
                    values.extend(self.lines_of(file)?);
                    (has_file, rest) = (true, &more[1..]);
                }
                ("-m", Some(new)) if is_in(" str beg end sub dir dom reg found ", &new.text) => (how, rest) = (&new.text, &more[1..]),
                ("-m", Some(new)) => return self.not_read(flag.at, &format!("-m {}", new.text)),
                _ => return self.not_read(flag.at, &flag.text),
            }
        }
        values.extend(rest.iter().cloned());
        let is_yes_or_no = matches!(fetch, "always_false" | "always_true" | "ssl_fc");
        match values.first() {
            _ if value.is_empty() && how != "str" => return self.not_read(what.at, &format!("{fetch} -m {how}")),
            Some(more) if is_yes_or_no => return self.not_read(more.at, &format!("{fetch} {}", more.text)),
            None if fetch == "ssl_fc" => return alone("{scheme}", Asks::Is(vec!["https".to_owned()])),
            None if fetch == "always_true" => return Some(vec![Vec::new()]),
            // The value 0 is there as well, and a condition with the value alone would not hold for it.
            _ if how == "found" => {
                if let Some(name) = value.strip_prefix("{header.").filter(|_| pairs.is_none()) {
                    return alone(format!("{{header-lines.{name}"), Asks::Anything);
                }
                let there = pairs.map_or_else(|| ".".to_owned(), |pairs| pairs.before);
                return alone(value, Asks::Fits(vec![there], false));
            }
            // Nothing is in an empty file.
            None if is_yes_or_no || has_file => return Some(Groups::new()),
            None => return self.wrong(what.at, format!("\"{}\" needs a value", what.text), "Write it behind it, such as path_beg /api"),
            Some(_) => {}
        }
        let mut texts = Vec::<String>::new();
        for one in &values {
            let text = self.text(one, fetch, how)?;
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
        match fetch {
            "method" => return alone("{method}", Asks::Is(texts)),
            "src" => return alone(self.visitor(what.at)?, Asks::From(texts)),
            _ => {}
        }
        let is_list = value.starts_with("{header.") && value != "{header.host}";
        let Some(pairs) = pairs else {
            let asks = Asks::Fits(texts.iter().map(|text| pattern(how, text, is_list)).collect(), any_case);
            let test = Test::new(value, asks);
            if test.value == "{path.raw}" && !self.asked.contains(&test) {
                self.asked.push(test.clone());
            }
            return Some(vec![vec![test]]);
        };
        let Some(patterns) = texts.iter().map(|text| pairs.pattern(how, text, any_case)).collect() else {
            let signs = pairs.signs.chars().map(String::from).collect::<Vec<_>>().join(" and ");
            let text = format!("a value of \"{fetch}({name})\" ends at {signs}, and this condition goes beyond one value");
            let fix = format!(
                "Ask for what stands in one value, such as {{ {fetch}({name}) guest }} or {{ {fetch}({name}) -m reg ^[a-z0-9]+$ }}"
            );
            return self.wrong(what.at, text, &fix);
        };
        alone(value, Asks::Fits(patterns, false))
    }

    /// The values in a file, one in each line.
    pub fn lines_of(&mut self, file: &Word) -> Option<Vec<Word>> {
        match named::read_to_string(Path::new(&file.text)) {
            Ok(text) => {
                let lines = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'));
                Some(lines.map(|line| word(file, line)).collect())
            }
            Err(why) => {
                self.sites.problems.push(load::cannot_read(file.at, Path::new(&file.text), format!("{} cannot be read: {why}", file.text)));
                None
            }
        }
    }

    /// The value with the address that "src" means.
    pub fn visitor(&mut self, at: At) -> Option<&'static str> {
        if self.address.is_none() {
            let text = "two lines say here where a visitor comes from, and \"src\" means only one of them";
            return self.wrong(at, text, "Take \"except\" out of \"option forwardfor\", or \"accept-proxy\" out of \"bind\".");
        }
        self.address
    }

    /// The page with the statistics of HAProxy. jetgate has none, and the application must get neither its address nor its password.
    pub fn no_stats(&self, part: &Part<'_>) -> Option<Answer> {
        let second = |line: &Line| line.words.get(1).is_some_and(|word| word.text == "uri");
        let from = part.last("stats")?.words.first()?;
        let uri = part.lines().filter(|line| line.name() == "stats" && second(line)).last().and_then(|line| line.words.get(2));
        let uri = uri.map_or("/haproxy?stats", |word| &*word.text);
        let tests = vec![Test::new("{uri}", Asks::Fits(vec![pattern("beg", uri, false)], false))];
        Some(Answer { tests, line: Line { words: ["respond", "404"].map(|text| word(from, text)).to_vec(), ..Line::default() } })
    }

    /// A change of the path starts from the cleaned one, so that /a/./b is /a/b there. If one of these questions has another
    /// answer then, the request ends here. Otherwise it would pass a check that the new path should not pass.
    pub fn guard(from: &Word, asked: &[Test]) -> Option<Line> {
        let line = |words: &[&str]| Line { words: words.iter().map(|text| word(from, *text)).collect(), ..Line::default() };
        let mut lines = vec![line(&["set", "{path-sent}", "{path.raw}"]), line(&["rewrite", "^", "{path}", "go-on"])];
        for (test, is_not) in asked.iter().flat_map(|test| [(test, true), (test, false)]) {
            let sent = Test { is_not, value: "{path-sent}".to_owned(), asks: test.asks.clone() };
            let cleaned = Test { is_not: !is_not, ..test.clone() };
            lines.extend(under(from, &[sent, cleaned], vec![line(&["respond", "400"])]));
        }
        let may_differ = Test::new("{path.raw}", Asks::Fits(vec!["%|/[/.]".to_owned()], false));
        under(from, &[may_differ], lines).pop().filter(|_| !asked.is_empty())
    }

    /// monitor-uri matches the whole request target, including any query.
    pub fn monitor_uri(&mut self, path: &Word) -> Option<Test> {
        let text = self.text(path, "path", "str")?;
        let is_plain = text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte));
        let asks = if is_plain { Asks::Is(vec![text]) } else { Asks::Fits(vec![pattern("str", &text, false)], false) };
        Some(Test::new("{uri}", asks))
    }

    fn text(&mut self, from: &Word, fetch: &str, how: &str) -> Option<String> {
        let (is_pattern, text) = (how == "reg", &*from.text);
        let is_part = matches!(how, "dir" | "dom");
        let has_number = |two: &[u8]| two[0] == b'\\' && matches!(two[1], b'1'..=b'9');
        if text.is_empty() || is_part && text.trim_matches(['/', '?', '.', ':']).is_empty() {
            return self.wrong(from.at, "there is no text to compare with", "Write one, such as path_beg /api");
        }
        if fetch == "method" && !text.bytes().all(|byte| byte.is_ascii_alphabetic() || byte == b'-') {
            return self.wrong(from.at, format!("\"{text}\" is no method"), "Write one such as GET or POST");
        }
        if fetch == "src" && load::net(text).is_none() {
            let what = "Write an address or a network, such as 192.0.2.7 or 192.0.2.0/24";
            return self.wrong(from.at, format!("\"{text}\" is no address and no network"), what);
        }
        if is_pattern && text.as_bytes().windows(2).any(has_number) {
            return self.wrong(from.at, "this pattern asks for a part of itself, such as \\1", "Write the condition without it.");
        }
        if let Some(why) = is_pattern.then(|| Pattern::new(text, false).err()).flatten() {
            let why = why.lines().last().unwrap_or("").trim_start_matches("error: ").to_owned();
            return self.wrong(
                from.at,
                format!("this pattern cannot be read: {why}"),
                "Check its brackets, and write \\ before a sign that stands for itself.",
            );
        }
        Some(text.to_owned())
    }
}

/// Where a line "use_backend" leads, and what must hold for it.
pub(super) struct Choice<'p, 'a> {
    pub line: &'a Line,
    pub tests: Vec<Test>,
    pub to: &'p Part<'a>,
}

impl<'a> Reader<'_, 'a> {
    /// The lines "use_backend" of a frontend in their order. One without a condition ends them. With IS_ANSWERED the
    /// frontend answers everything itself.
    pub fn choices<'p>(&mut self, parts: &'p [Part<'a>], is_answered: bool) -> Vec<Choice<'p, 'a>> {
        let part = self.part;
        let mut out = Vec::<Choice>::new();
        let is_last = |choice: &Choice| choice.tests.is_empty();
        for line in part.own.iter().filter(|line| line.name() == "use_backend") {
            let Some(name) = line.words.get(1) else { continue };
            let is_over = is_answered || out.last().is_some_and(is_last);
            if !is_over && name.text.contains('%') {
                self.sites.wrong(name.at, "the name of this backend is made anew for every request", EACH);
                continue;
            }
            let when = if is_over { Some(None) } else { self.when(&line.words[2..], &name.text) };
            match when {
                Some(Some(tests)) => out.extend(self.sites.part_named(name, parts).map(|to| Choice { line, tests, to })),
                Some(None) => self.sites.note(line.at(), UNREACHED, &format!("use_backend {}", name.text)),
                None => {}
            }
        }
        let usual = part.own.iter().find(|line| line.name() == "default_backend");
        if let Some(line) = usual.filter(|_| is_answered || out.last().is_some_and(is_last)) {
            self.sites.note(line.at(), UNREACHED, &text(line));
        }
        out
    }
}

impl<'a> Sites<'a> {
    /// What reads the conditions of this frontend. One reader for all its lines makes each value once.
    pub fn reader<'s>(&'s mut self, part: &'s Part<'a>, parts: &[Part<'a>]) -> Reader<'s, 'a> {
        let has = |line: &Line, name: &str| line.words.iter().any(|word| word.text == name);
        let is_proxied = part.lines().any(|line| line.name() == "bind" && has(line, "accept-proxy"));
        let is_trusting = parts.iter().any(|part| part.option("forwardfor").is_some_and(|line| has(line, "except")));
        let address = if is_proxied { (!is_trusting).then_some("{client}") } else { Some("{peer}") };
        let port = (!is_trusting).then_some("{client.port}");
        let table = |part: &Part<'a>| part.own.iter().find(|line| line.name() == "stick-table").map(|line| (part.name(), line));
        let tables = parts.iter().filter_map(table).collect();
        let (known, made, changes, values, sets, tracked, limits) = Default::default();
        Reader {
            sites: self,
            part,
            address,
            port,
            known,
            made,
            changes,
            values,
            sets,
            tables,
            tracked,
            limits,
            login: None,
            logins: Vec::new(),
            refused_with: None,
            asked: Vec::new(),
            is_moved: false,
            is_late: false,
        }
    }

    pub fn look_for_unasked(&mut self, part: &Part<'a>) {
        for line in part.own.iter().filter(|line| line.name() == "acl") {
            let Some(name) = line.words.get(1) else { continue };
            let is_asked = |other: &Line| {
                let mut words = other.words.iter().skip_while(|word| !matches!(&*word.text, "if" | "unless")).skip(1);
                other.name() != "acl" && words.any(|word| word.text.trim_start_matches('!') == name.text)
            };
            if !part.own.iter().any(is_asked) {
                self.note(line.at(), UNASKED, &format!("acl {}", name.text));
            }
        }
    }

    /// The lines of a site with choices and answers. ALONE answers when no backend takes what is left. Without it LINES
    /// has those of the site itself first.
    pub fn chosen(
        &mut self,
        alone: Option<Line>,
        lines: Vec<Vec<Line>>,
        sets: Vec<Line>,
        choices: &[Choice],
        answers: Vec<Answer>,
        moves: Moves,
    ) -> Vec<Line> {
        let mut lines = lines.into_iter();
        let mut site = if alone.is_none() { lines.next() } else { lines.as_slice().first().cloned() }.unwrap_or_default();
        if let Some(line) = alone {
            site.retain(|line| !line.name().starts_with("app") && !matches!(line.name(), "header" | "login"));
            site.insert(0, line);
        }
        let steps_of =
            |name: &str| moves.steps.iter().filter(|(to, _)| to == name).flat_map(|(_, steps)| steps.clone()).collect::<Vec<_>>();
        // The first condition that is met decides, here as in HAProxy.
        let mut ifs = Vec::new();
        for (choice, lines) in choices.iter().zip(lines) {
            let trust = |lines: &[Line]| lines.iter().filter(|line| line.name() == "trust").map(text).collect::<Vec<_>>();
            if trust(&lines) != trust(&site) {
                let what = "Write the same line into the frontend, and take it out of the backends.";
                self.wrong(choice.line.at(), "the backends of this frontend differ in \"option forwardfor\" with \"except\"", what);
            }
            let is_said = |line: &Line| site.iter().any(|other| text(other) == text(line));
            // A header that only the site changes would be another one here as well.
            let is_anew = site.iter().filter_map(header_of).any(|name| !lines.iter().filter_map(header_of).any(|own| own == name));
            // The headers of answers that the site changes would change here as well.
            let of_answers = |lines: &[Line]| lines.iter().filter(|line| line.name() == "header").map(text).collect::<Vec<_>>();
            let (ours, others) = (of_answers(&lines), of_answers(&site));
            let is_own = |line: &&Line| match line.name() {
                "header" => ours != others,
                "app-header" => is_anew || !is_said(line),
                "login" => true,
                name => name.starts_with("app") || !is_said(line),
            };
            let mut own: Vec<Line> = lines.iter().filter(is_own).cloned().collect();
            if ours != others && !others.is_empty() {
                let at = own.iter().position(|line| line.name() == "header").unwrap_or(own.len());
                let words = ["header", "none"].map(|text| word(&choice.line.words[0], text)).to_vec();
                own.insert(at, Line { words, ..Line::default() });
            }
            if is_anew {
                let at = own.iter().position(|line| line.name() == "app-header").unwrap_or(own.len());
                let words = ["app-header", "default"].map(|text| word(&choice.line.words[0], text)).to_vec();
                own.insert(at, Line { words, ..Line::default() });
            }
            // What only the site says would hold here as well.
            let usual = [
                ("timeout connect", "5s"),
                ("timeout answer", "60s"),
                ("timeout websocket", "5m"),
                ("retry", "failure timeout"),
                ("app-client-certificate", "off"),
                ("app-from", "off"),
                ("app-proxy", "off"),
                ("login", "off"),
            ];
            for (name, usual) in usual {
                let says = |lines: &[Line]| lines.iter().any(|line| text(line).starts_with(name));
                if says(&site) && !says(&lines) {
                    let mut words: Vec<_> = name.split(' ').chain(usual.split(' ')).map(|text| word(&choice.line.words[0], text)).collect();
                    // Without a tunnel timeout, WebSockets wait at least as long as this backend's answers.
                    if name == "timeout websocket"
                        && let Some(answer) = choice.to.timeout("server")
                        && load::time(&answer.text) > load::time(usual)
                    {
                        words[2] = answer;
                    }
                    own.push(Line { words, ..Line::default() });
                }
            }
            own.extend(steps_of(choice.to.name()));
            let from = &choice.line.words[0];
            match (&choice.tests[..], ifs.is_empty()) {
                ([], true) => ifs = own,
                ([], false) => ifs.push(Line { words: vec![word(from, "else")], block: Some(own), ..Line::default() }),
                (tests, true) => ifs = under(from, tests, own),
                (tests, false) => ifs.push(Line { words: Test::all(from, "else if", tests), block: Some(own), ..Line::default() }),
            }
        }
        // What no condition takes. Without one, all of it.
        if let Some(steps) = moves.usual.map(|name| steps_of(&name)).filter(|steps| !steps.is_empty()) {
            match ifs.is_empty() {
                true => ifs = steps,
                false => ifs.push(Line { words: vec![word(&steps[0].words[0], "else")], block: Some(steps), ..Line::default() }),
            }
        }
        let (start, has_login) = (site.len(), site.iter().any(|line| line.name() == "login"));
        site.extend(sets);
        // The first answer that holds ends the steps, here as in HAProxy, before a backend is chosen.
        for Answer { tests, line } in answers {
            site.extend(under(&line.words[0].clone(), &tests, vec![line]));
        }
        if has_login {
            // It belongs to the backend, which asks for the password later.
            open(&mut site[start..], ["login", "off"]);
        }
        site.extend(ifs);
        site
    }
}
