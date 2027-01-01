//! The matchers of Caddy: which requests a line is for. Paths become blocks, and all the rest becomes a condition of our language.
use super::{Sites, has_placeholder};
use crate::{
    haproxy::conditions::escape,
    nginx::word,
    pattern::{Pattern, token, without},
    tree::{At, Line, Word, as_value},
};

/// More lists than this make a condition that nobody can read.
const MOST_LISTS: usize = 32;

/// How each matcher is written.
const EXAMPLES: &[(&str, &str)] = &[
    ("path", "path /api/*"),
    ("method", "method GET POST"),
    ("host", "host example.com *.example.com"),
    ("protocol", "protocol https"),
    ("remote_ip", "remote_ip 10.0.0.0/8 private_ranges"),
    ("client_ip", "client_ip 10.0.0.0/8 private_ranges"),
    ("header", "header X-Kind value, or header !X-Kind"),
    ("header_regexp", "header_regexp X-Kind ^[a-z]+$"),
    ("path_regexp", "path_regexp ^/[a-z]+/old$"),
    ("query", "query page=1"),
    ("expression", "expression `{method} == \"POST\"`"),
    ("file", "file { try_files {path} /index.html }"),
    ("not", "not path /api/*"),
];

/// Paths as Caddy writes them. It makes no difference between large and small letters.
#[derive(Clone)]
pub(super) enum Fit {
    Exact(String),
    Start(String),
    End(String),
}

/// Which requests a line is for. The usual one is for all of them.
#[derive(Clone)]
pub(super) struct Matcher {
    /// The name of the matcher, where it is written.
    pub from: Option<Word>,
    /// One of these paths has to fit. Without any all of them do.
    pub fits: Vec<Fit>,
    /// None of these may fit.
    pub never: Vec<Fit>,
    /// What else has to hold.
    pub asks: Asks,
    /// The names in `{re.name.1}` for what its pattern finds.
    pub groups: Vec<String>,
}

/// One of these lists must hold, with everything in it. Without any list there would be too many.
pub(super) type Asks = Vec<Vec<Ask>>;

/// One question about a request.
#[derive(Clone, PartialEq)]
pub(super) struct Ask {
    is_not: bool,
    what: What,
}

#[derive(Clone, PartialEq)]
enum What {
    /// Is there anything in the value?
    Has(String),
    /// Is the value one of these texts, or in one of these networks?
    Is(String, Vec<String>),
    Fits {
        value: String,
        pattern: String,
        any_case: bool,
        has_groups: bool,
    },
    /// Is there such a file or folder? Without a folder of its own it is the one of "root".
    There {
        kind: &'static str,
        root: Option<String>,
        path: String,
    },
}

/// Questions as a condition of our language.
pub(super) struct Condition {
    pub from: Word,
    pub asks: Asks,
}

/// What stands in an expression.
enum Token {
    /// A name in braces.
    Value(String),
    Text(String),
    Name(String),
    Sign(&'static str),
}

impl Default for Matcher {
    fn default() -> Self {
        Self { from: None, fits: Vec::new(), never: Vec::new(), asks: always(), groups: Vec::new() }
    }
}

impl From<Asks> for Matcher {
    fn from(asks: Asks) -> Self {
        Self { asks, ..Self::default() }
    }
}

impl Matcher {
    /// The same with the paths as a condition.
    fn into_asks(self) -> Asks {
        let on_path = |fits: &[Fit], is_not: bool| {
            let pattern = fits.iter().map(Fit::pattern).collect::<Vec<_>>().join("|");
            let what = What::Fits { value: "{path}".to_owned(), pattern, any_case: true, has_groups: false };
            if fits.is_empty() { always() } else { vec![vec![Ask { is_not, what }]] }
        };
        both(&both(&on_path(&self.fits, false), &on_path(&self.never, true)), &self.asks)
    }
}

impl Fit {
    pub(super) fn written(&self) -> String {
        match self {
            Self::Exact(path) => path.clone(),
            Self::Start(path) => format!("{path}*"),
            Self::End(path) => format!("*{path}"),
        }
    }

    fn pattern(&self) -> String {
        match self {
            Self::Exact(path) => format!("^{}$", escape(path)),
            Self::Start(path) => format!("^{}", escape(path)),
            Self::End(path) => format!("{}$", escape(path)),
        }
    }

    /// The same paths for somebody who also sees the start that a block has left out.
    pub(super) fn whole(self, cut: &str) -> Vec<Self> {
        match self {
            Self::Exact(path) if path == "/" && !cut.is_empty() => vec![Self::Exact(cut.to_owned()), Self::Exact(format!("{cut}/"))],
            Self::Exact(path) => vec![Self::Exact(format!("{cut}{path}"))],
            Self::Start(path) if path == "/" => vec![Self::Start(cut.to_owned())],
            Self::Start(path) => vec![Self::Start(format!("{cut}{path}"))],
            end @ Self::End(_) => vec![end],
        }
    }
}

impl Ask {
    fn yes(what: What) -> Asks {
        vec![vec![Self { is_not: false, what }]]
    }

    fn fits(value: &str, pattern: String) -> Asks {
        Self::yes(What::Fits { value: value.to_owned(), pattern, any_case: false, has_groups: false })
    }

    fn has_groups(&self) -> bool {
        matches!(self.what, What::Fits { has_groups: true, .. })
    }

    fn words(&self, from: &Word, folder: &str, out: &mut Vec<Word>) {
        let own = |text: &str| word(from, text);
        let not = self.is_not.then(|| own("not"));
        match &self.what {
            What::Has(value) => out.extend(not.into_iter().chain([own(value)])),
            What::Is(value, texts) => {
                out.extend([own(value), own("is")].into_iter().chain(not));
                out.extend(texts.iter().map(|text| as_value(own(text))));
            }
            What::Fits { value, pattern, any_case, .. } => {
                let sign = format!("{}~{}", if self.is_not { "!" } else { "" }, if *any_case { "*" } else { "" });
                out.extend([own(value), own(&sign), as_value(own(pattern))]);
            }
            What::There { kind, root, path } => {
                let folder = root.as_deref().unwrap_or(folder).trim_end_matches('/');
                out.extend(not.into_iter().chain([own(kind), own(&format!("{folder}{path}"))]));
            }
        }
    }
}

impl Condition {
    /// The words of a line. Files without a folder of their own are looked for in this one.
    pub(super) fn words(&self, first: &str, folder: &str) -> Vec<Word> {
        let own = |text: &str| word(&self.from, text);
        let mut out: Vec<_> = first.split(' ').map(own).collect();
        for (number, list) in self.asks.iter().enumerate() {
            out.extend((number > 0).then(|| own("or")));
            for (number, ask) in list.iter().enumerate() {
                out.extend((number > 0).then(|| own("and")));
                ask.words(&self.from, folder, &mut out);
            }
        }
        out
    }

    pub(super) fn needs_folder(&self) -> bool {
        self.asks.iter().flatten().any(|ask| matches!(ask.what, What::There { root: None, .. }))
    }

    pub(super) fn has_pattern(&self) -> bool {
        self.asks.iter().flatten().any(|ask| matches!(ask.what, What::Fits { .. }))
    }
}

/// The condition that all requests meet.
pub(super) fn always() -> Asks {
    vec![Vec::new()]
}

fn both(one: &Asks, other: &Asks) -> Asks {
    if one.len() * other.len() > MOST_LISTS {
        return Vec::new();
    }
    let joined = |one: &Vec<Ask>, other: &Vec<Ask>| one.iter().chain(other.iter().filter(|ask| !one.contains(ask))).cloned().collect();
    one.iter().flat_map(|one| other.iter().map(move |other| joined(one, other))).collect()
}

fn opposite(asks: &Asks) -> Asks {
    if asks.is_empty() {
        return Vec::new();
    }
    let turned = |list: &Vec<Ask>| list.iter().map(|ask| vec![Ask { is_not: !ask.is_not, ..ask.clone() }]).collect();
    asks.iter().fold(always(), |out, list| both(&out, &turned(list)))
}

/// Whether the condition depends on the path, of which "handle_path" leaves out the start.
pub(super) fn is_on_path(asks: &Asks) -> bool {
    let has = |text: &str| text.contains("{path}") || text.contains("{uri}");
    asks.iter().flatten().any(|ask| match &ask.what {
        What::Has(value) | What::Is(value, _) | What::Fits { value, .. } => has(value),
        What::There { path, .. } => has(path),
    })
}

/// Writes `{1}` for `{re.name.1}` into a line, and says in which ones.
pub(super) fn with_groups(line: &Line, names: &[String], places: &mut Vec<At>) -> Line {
    let (mut line, before) = (line.clone(), places.len());
    let mut has_any = false;
    for word in &mut line.words {
        for (name, number) in names.iter().flat_map(|name| (1..=9).map(move |number| (name, number))) {
            for start in ["re", "http.regexp"] {
                let theirs = format!("{{{start}.{name}{}{number}}}", if name.is_empty() { "" } else { "." });
                if word.text.contains(&theirs) {
                    word.text = word.text.replace(&theirs, &format!("{{{number}}}"));
                    has_any = true;
                }
            }
        }
    }
    for inner in line.block.iter_mut().flatten() {
        *inner = with_groups(inner, names, places);
    }
    if has_any || places.len() > before {
        places.push(line.at());
    }
    line
}

/// The tests of a matcher or of a "not". They stand in the same line, or in a block.
fn tests(line: &Line) -> Vec<Line> {
    match (&line.block, &line.words[1..]) {
        (Some(block), []) => block.clone(),
        (None, []) => Vec::new(),
        (_, [first, ..]) => {
            // The short form of "expression".
            let name = first.quoted.then(|| word(first, "expression"));
            vec![Line { words: name.into_iter().chain(line.words[1..].iter().cloned()).collect(), ..line.clone() }]
        }
    }
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('-') && text.bytes().all(|sign| sign.is_ascii_alphanumeric() || b"-_".contains(&sign))
}

/// One of these texts, or a text that fits one of these patterns.
fn either(value: &str, texts: Vec<String>, patterns: &[String]) -> Asks {
    let mut out = if texts.is_empty() { Vec::new() } else { Ask::yes(What::Is(value.to_owned(), texts)) };
    out.extend(if patterns.is_empty() { Vec::new() } else { Ask::fits(value, patterns.join("|")) });
    out
}

/// The forms for a header: `a`, `a*`, `*a`, `*a*`, and `*` for any value. Each line of a repeated header is asked by itself.
fn header(name: &str, texts: Vec<String>) -> Asks {
    let lines = format!("{{header-lines.{name}}}");
    if texts.iter().any(|text| text == "*" || text == "**") {
        return Ask::yes(What::Has(lines));
    }
    let is_open = |text: &String| text.starts_with('*') || text.ends_with('*') || !has_placeholder(text);
    let (open, filled): (Vec<_>, Vec<_>) = texts.into_iter().partition(is_open);
    let pattern = |text: &String| {
        if text.is_empty() {
            return "^\\n".to_owned();
        }
        let (start, rest) = text.strip_prefix('*').map_or(("^", &**text), |rest| ("", rest));
        let (end, rest) = rest.strip_suffix('*').map_or(("$", rest), |rest| ("", rest));
        format!("{start}{}{end}", escape(rest))
    };
    let mut out = either(&lines, filled, &[]);
    if !open.is_empty() {
        let has_ends = open.iter().any(|text| !(text.starts_with('*') && text.ends_with('*')));
        let patterns = open.iter().map(pattern).collect::<Vec<_>>().join("|");
        out.extend(Ask::fits(&lines, format!("{}{patterns}", if has_ends { "(?m)" } else { "" })));
    }
    out
}

/// The bytes that fit this pattern, without the line feed, as a set.
fn bytes_of_line(one: &Pattern) -> String {
    let mut bytes = (0..=u8::MAX).filter(|byte| *byte != b'\n' && one.is_match(&[*byte])).peekable();
    let mut out = String::new();
    while let Some(first) = bytes.next() {
        let mut last = first;
        while let Some(next) = bytes.next_if(|next| *next == last + 1) {
            last = next;
        }
        out += &if first == last { format!("\\x{first:02x}") } else { format!("\\x{first:02x}-\\x{last:02x}") };
    }
    if out.is_empty() { "[^\\x00-\\xff]".to_owned() } else { format!("[{out}]") }
}

/// A pattern for each line of a header by itself. No sign of it stands for the end of a line, where the next one begins.
fn within_line(pattern: &str) -> String {
    let (mut out, mut rest, mut has_ends) = (String::new(), pattern, false);
    while let Some(length) = token(rest) {
        let (token, more) = rest.split_at(length);
        rest = more;
        let one = || Pattern::new(&format!("^(?:{token})$"), false).ok().filter(|one| one.is_match(b"\n"));
        match token {
            "^" | "\\A" | "$" | "\\z" => {
                out.push(if matches!(token, "^" | "\\A") { '^' } else { '$' });
                has_ends = true;
            }
            "." => out += "[^\\n]",
            _ if token.starts_with(['[', '\\'])
                && let Some(one) = one() =>
            {
                out += &without(token, "\\n").unwrap_or_else(|| bytes_of_line(&one));
            }
            _ => out += token,
        }
    }
    out += rest;
    let start = if has_ends { "(?m)" } else { "" };
    // What fits nothing would also fit behind the last line, and without the header.
    if Pattern::new(pattern, false).is_ok_and(|all| all.is_match(b"")) {
        return format!("{start}(?:{out})[^\\n]*\\n");
    }
    format!("{start}{out}")
}

/// Letters, digits and `-._~` of a query, each also as the `%61` that Caddy decodes before it compares.
fn encoded(text: &str) -> String {
    let digit = |sign: char| if sign.is_ascii_digit() { sign.to_string() } else { format!("[{sign}{}]", sign.to_ascii_uppercase()) };
    let both = |sign: char| {
        let code: String = format!("{:02x}", u32::from(sign)).chars().map(digit).collect();
        format!("(?:{}|%{code})", escape(&sign.to_string()))
    };
    text.chars().map(both).collect()
}

/// Whether the query has a field with one of these values. Every field of the name counts, and the star stands for any value.
fn field(name: &str, texts: Vec<String>) -> Asks {
    let start = format!("(?:^|&){}", encoded(name));
    if texts.iter().any(|text| text == "*") {
        return Ask::fits("{query}", format!("{start}(?:[=&]|$)"));
    }
    let (filled, texts): (Vec<_>, Vec<_>) = texts.into_iter().partition(|text| has_placeholder(text));
    let mut out = either(&format!("{{query.{name}}}"), filled, &[]);
    if !texts.is_empty() {
        let one = |text: &String| if text.is_empty() { "=?".to_owned() } else { format!("={}", encoded(text)) };
        let all = texts.iter().map(one).collect::<Vec<_>>().join("|");
        out.extend(Ask::fits("{query}", format!("{start}(?:{all})(?:&|$)")));
    }
    out
}

/// Puts a value to the others of the same field.
fn gather<T>(fields: &mut Vec<(String, Vec<T>)>, field: String, value: T) {
    match fields.iter_mut().find(|(known, _)| *known == field) {
        Some((_, values)) => values.push(value),
        None => fields.push((field, vec![value])),
    }
}

/// The parts of an expression, or nothing if it has others than these.
fn tokens(text: &str) -> Option<Vec<Token>> {
    const SIGNS: &[&str] = &["&&", "||", "==", "!=", "!", "(", ")", "[", "]", "{", "}", ",", ".", ":"];
    let is_value = |name: &&str| {
        name.starts_with(|sign: char| sign.is_ascii_alphabetic())
            && name.bytes().all(|sign| sign.is_ascii_alphanumeric() || b"_.-".contains(&sign))
    };
    let (mut out, mut rest) = (Vec::new(), text.trim_start());
    while let Some(first) = rest.chars().next() {
        let is_raw = rest.starts_with("r\"") || rest.starts_with("r'");
        let length = if is_raw || matches!(first, '"' | '\'') {
            let (mut text, mut signs) = (String::new(), rest.char_indices().skip(usize::from(is_raw)));
            let (_, end) = signs.next()?;
            loop {
                match signs.next()? {
                    (at, sign) if sign == end => {
                        out.push(Token::Text(text));
                        break at + 1;
                    }
                    (_, '\\') if !is_raw => text.push(match signs.next()?.1 {
                        'n' => '\n',
                        't' => '\t',
                        sign @ ('\\' | '"' | '\'' | '`' | '?') => sign,
                        _ => return None,
                    }),
                    (_, sign) => text.push(sign),
                }
            }
        } else if let Some(name) = rest.strip_prefix('{').and_then(|rest| rest.split_once('}')).map(|(name, _)| name).filter(is_value) {
            out.push(Token::Value(format!("{{{name}}}")));
            name.len() + 2
        } else if first.is_ascii_alphabetic() {
            let length = rest.find(|sign: char| !sign.is_ascii_alphanumeric() && sign != '_').unwrap_or(rest.len());
            out.push(Token::Name(rest[..length].to_owned()));
            length
        } else {
            let sign = SIGNS.iter().find(|sign| rest.starts_with(**sign))?;
            out.push(Token::Sign(sign));
            sign.len()
        };
        rest = rest[length..].trim_start();
    }
    Some(out)
}

/// Goes on behind a sign if it is the next one.
fn take(rest: &mut &[Token], sign: &str) -> bool {
    let is_next = matches!(rest.first(), Some(Token::Sign(next)) if *next == sign);
    if is_next {
        *rest = &rest[1..];
    }
    is_next
}

fn text(rest: &mut &[Token]) -> Option<String> {
    let (Token::Text(text), behind) = rest.split_first()? else { return None };
    *rest = behind;
    Some(text.clone()).filter(|text| !has_placeholder(text))
}

/// Texts with commas between them, and these signs around them.
fn texts(rest: &mut &[Token], start: &str, end: &str) -> Option<Vec<String>> {
    if !take(rest, start) {
        return None;
    }
    let mut out = vec![text(rest)?];
    while take(rest, ",") {
        out.push(text(rest)?);
    }
    take(rest, end).then_some(out)
}

impl Sites<'_> {
    /// The matcher of a line such as `@api method POST`, or `@api` and a block.
    pub(super) fn matcher(&mut self, line: &Line) -> Option<Matcher> {
        let mut matcher = self.all_of(line)?;
        if matcher.asks.is_empty() {
            let text = format!("{} joins more conditions than one line of jetgate can hold", line.name());
            self.wrong(line.at(), text, "Write several matchers, and a line for each of them");
            return None;
        }
        // `{1}` is what the last pattern has found.
        matcher.asks.iter_mut().for_each(|list| list.sort_by_key(Ask::has_groups));
        if matcher.asks.len() > 1 {
            matcher.groups.clear();
        } else if !matcher.groups.is_empty() {
            matcher.groups.push(line.name().trim_start_matches('@').to_owned());
        }
        matcher.from = line.words.first().cloned();
        Some(matcher)
    }

    /// All the tests of a line or of its block.
    fn all_of(&mut self, line: &Line) -> Option<Matcher> {
        let tests = tests(line);
        // Caddy puts tests with the same name together.
        let mut kinds: Vec<Vec<&Line>> = Vec::new();
        for test in &tests {
            match kinds.iter_mut().find(|same| same[0].name() == test.name()) {
                Some(same) => same.push(test),
                None => kinds.push(vec![test]),
            }
        }
        let all: Vec<_> = kinds.iter().map(|same| self.test(same)).collect();
        if all.is_empty() {
            self.wrong(
                line.at(),
                format!("{} says nothing about the requests that it is for", line.name()),
                "Write path /api/* or method POST behind it",
            );
        }
        all.into_iter().collect::<Option<Vec<_>>>()?.into_iter().reduce(|all, part| Matcher {
            from: None,
            fits: [all.fits, part.fits].concat(),
            never: [all.never, part.never].concat(),
            asks: both(&all.asks, &part.asks),
            groups: if part.groups.is_empty() { all.groups } else { part.groups },
        })
    }

    /// Lines with the same name.
    fn test(&mut self, lines: &[&Line]) -> Option<Matcher> {
        let (line, name) = (lines[0], lines[0].name());
        if !EXAMPLES.iter().any(|(known, _)| *known == name) {
            let (text, fix) = if matches!(name, "vars" | "vars_regexp" | "tls") {
                let fix = "Take it out if the site can do without it, or ask for something that comes with the request, such as header X-Kind value";
                (format!("jetgate does not read the matcher \"{name}\" of Caddy"), fix)
            } else {
                (
                    format!("jetgate does not know the matcher \"{name}\". It belongs to a plugin or to a newer Caddy"),
                    "Take it out if the site can do without it",
                )
            };
            self.wrong(line.at(), text, fix);
            return None;
        }
        let words: Vec<&Word> = lines.iter().flat_map(|line| &line.words[1..]).collect();
        let has_block = matches!(name, "not" | "file");
        if !has_block && (words.is_empty() || lines.iter().any(|line| line.block.is_some())) {
            return self.odd(line);
        }
        let asks = match name {
            "path" => {
                let fits: Vec<_> = words.iter().map(|path| self.fit(path)).collect();
                return Some(Matcher { fits: fits.into_iter().collect::<Option<_>>()?, ..Matcher::default() });
            }
            "not" => return self.not(lines),
            "method" => either("{method}", self.values(&words)?, &[]),
            "host" => {
                let names: Vec<_> = self.fixed(&words)?.iter().map(|name| name.to_lowercase()).collect();
                let (open, names): (Vec<_>, Vec<_>) = names.into_iter().partition(|name| name.contains('*'));
                let is_odd = |name: &String| !name.is_ascii() || name.strip_prefix("*.").unwrap_or(name).contains('*');
                if open.iter().chain(&names).any(is_odd) {
                    return self.odd(line);
                }
                either("{host}", names, &open.iter().map(|name| format!("^[^.]+{}$", escape(&name[1..]))).collect::<Vec<_>>())
            }
            "protocol" => match &*words[0].text.to_lowercase() {
                scheme @ ("http" | "https") => either("{scheme}", vec![scheme.to_owned()], &[]),
                "grpc" => Ask::fits("{header.content-type}", "^application/grpc".to_owned()),
                _ => return self.odd(line),
            },
            "remote_ip" | "client_ip" => {
                if let Some(word) = words.iter().find(|word| word.text == "forwarded") {
                    let fix = "Write client_ip, and name the servers in front of this one. jetgate has a line for that: trust 10.0.0.0/8";
                    self.wrong(word.at, "jetgate believes X-Forwarded-For only if it comes from a server that it knows", fix);
                    return None;
                }
                // Our word "private" stands for other machines, and theirs also for this one.
                let own = |text: String| match &*text {
                    "private_ranges" => ["private", "127.0.0.0/8", "::1"].map(str::to_owned).to_vec(),
                    _ => vec![text],
                };
                let networks = self.fixed(&words)?.into_iter().flat_map(own);
                either(if name == "remote_ip" { "{peer}" } else { "{client}" }, networks.collect(), &[])
            }
            "header" => self.headers(lines)?,
            "query" => {
                let (mut out, mut fields) = (always(), Vec::new());
                for text in self.values(&words)? {
                    match text.split_once('=') {
                        None if text.is_empty() => out = both(&out, &opposite(&Ask::yes(What::Has("{query}".to_owned())))),
                        Some((field, value)) if is_name(field) => gather(&mut fields, field.to_owned(), value.to_owned()),
                        _ => return self.odd(line),
                    }
                }
                for (name, texts) in fields {
                    // Other signs have more than one form in an address.
                    let is_plain = |text: &String| text.bytes().all(|sign| sign.is_ascii_alphanumeric() || b"-._~".contains(&sign));
                    if let Some(text) = texts.iter().find(|text| *text != "*" && !has_placeholder(text) && !is_plain(text)) {
                        let text = format!("jetgate compares the query as it is sent, and \"{text}\" looks different there");
                        self.wrong(line.at(), text, "Compare with letters, digits and the signs -._~ only, or let the application do it");
                        return None;
                    }
                    out = both(&out, &field(&name, texts));
                }
                out
            }
            "header_regexp" | "path_regexp" => return self.patterns(lines),
            "file" => self.there(lines, &words)?,
            _ => self.expression(&words)?,
        };
        Some(asks.into())
    }

    /// A form of a matcher that nobody can read.
    fn odd<T>(&mut self, line: &Line) -> Option<T> {
        let example = EXAMPLES.iter().find(|(name, _)| *name == line.name()).map_or("path /api/*", |(_, example)| *example);
        self.wrong(line.at(), format!("jetgate does not read this form of the matcher \"{}\"", line.name()), format!("Write {example}"));
        None
    }

    /// Texts to compare with. They are the same for all requests.
    fn fixed(&mut self, words: &[&Word]) -> Option<Vec<String>> {
        if let Some(word) = words.iter().find(|word| has_placeholder(&word.text)) {
            let text = format!("jetgate needs a fixed text here, and {} is another one for each request", word.text);
            self.wrong(word.at, text, "Write the text itself, or let the application compare them");
            return None;
        }
        Some(words.iter().map(|word| word.text.clone()).collect())
    }

    /// Texts to compare with, of which some may be other ones for each request.
    fn values(&mut self, words: &[&Word]) -> Option<Vec<String>> {
        let each = |word: &&Word| match &*word.text {
            text if !has_placeholder(text) => Some(text.to_owned()),
            text if text.starts_with('*') || text.ends_with('*') => self.fixed(&[*word])?.pop(),
            _ => Some(self.value(word)?.text),
        };
        words.iter().map(each).collect()
    }

    /// "not" in front of a test, or of a block of which not everything may hold.
    fn not(&mut self, lines: &[&Line]) -> Option<Matcher> {
        let mut out = Matcher::default();
        for line in lines {
            let inner = self.all_of(line)?;
            if inner.never.is_empty() && inner.asks == always() {
                out.never.extend(inner.fits);
            } else {
                out.asks = both(&out.asks, &opposite(&inner.into_asks()));
            }
        }
        Some(out)
    }

    fn headers(&mut self, lines: &[&Line]) -> Option<Asks> {
        let (mut out, mut fields) = (always(), Vec::new());
        let lines_of = |field: &str| format!("{{header-lines.{}}}", field.to_lowercase());
        for line in lines {
            match &line.words[1..] {
                [field] if field.text.strip_prefix('!').is_some_and(is_name) => {
                    out = both(&out, &opposite(&Ask::yes(What::Has(lines_of(&field.text[1..])))));
                }
                [field, value] if is_name(&field.text) => gather(&mut fields, field.text.to_lowercase(), value),
                _ => return self.odd(line),
            }
        }
        for (field, values) in fields {
            out = both(&out, &header(&field, self.values(&values)?));
        }
        Some(out)
    }

    /// "path_regexp" and "header_regexp". They may have a name, for what their brackets find.
    fn patterns(&mut self, lines: &[&Line]) -> Option<Matcher> {
        let mut out = Matcher::default();
        for line in lines {
            let (value, words) = match &line.words[1..] {
                words if line.name() == "path_regexp" => ("{path}".to_owned(), words.iter().collect::<Vec<_>>()),
                [field, pattern] | [_, field, pattern] if is_name(&field.text) => {
                    let name = (line.words.len() == 4).then(|| &line.words[1]);
                    (format!("{{header-lines.{}}}", field.text.to_lowercase()), name.into_iter().chain([pattern]).collect())
                }
                _ => return self.odd(line),
            };
            let (name, pattern) = match words[..] {
                [pattern] => (String::new(), pattern),
                [name, pattern] => (name.text.clone(), pattern),
                _ => return self.odd(line),
            };
            let each = if line.name() == "path_regexp" { pattern.text.clone() } else { within_line(&pattern.text) };
            let asks = |pattern| Ask::yes(What::Fits { value: value.clone(), pattern, any_case: false, has_groups: true });
            out.asks = both(&out.asks, &asks(each));
            out.groups = vec![name, String::new()];
        }
        Some(out)
    }

    /// "file". What ends with a slash is a folder, also if the slash comes from the address.
    fn there(&mut self, lines: &[&Line], words: &[&Word]) -> Option<Asks> {
        let (mut files, mut root) = (words.to_vec(), None);
        for option in lines.iter().flat_map(|line| line.block.iter().flatten()) {
            match (option.name(), &option.words[1..]) {
                ("try_files", names @ [_, ..]) => files.extend(names),
                ("root", [folder]) => root = Some(self.path(folder).text),
                ("try_policy", [policy]) if policy.text == "first_exist" => {}
                _ => {
                    self.unread(option, "the matcher \"file\"");
                    return None;
                }
            }
        }
        let usual = word(&lines[0].words[0], "{path}");
        if files.is_empty() {
            files.push(&usual);
        }
        let mut out = Vec::new();
        for from in files {
            let own = self.value(from)?.text;
            let rest = own.strip_prefix("{path}").unwrap_or(&own);
            if rest.contains(['{', '*', '?', '[', '\\']) || !(own.starts_with("{path}") || own.starts_with('/')) {
                return self.odd(lines[0]);
            }
            let there = |kind, path: &str| Ask::yes(What::There { kind, root: root.clone(), path: path.to_owned() });
            match own.strip_suffix('/') {
                Some(folder) => out.extend(there("folder", folder)),
                None => out.extend(there("file", &own)),
            }
            if rest.is_empty() {
                out.extend(both(&Ask::fits("{path}", "/$".to_owned()), &there("folder", &own)));
            }
        }
        Some(out)
    }

    /// "expression", as far as our conditions can say it.
    fn expression(&mut self, words: &[&Word]) -> Option<Asks> {
        let text = match words {
            [one] => one.text.clone(),
            all => {
                let written = |word: &&Word| if word.quoted { format!("{:?}", word.text) } else { word.text.clone() };
                all.iter().map(written).collect::<Vec<_>>().join(" ")
            }
        };
        let before = self.said.problems.len();
        let asks = tokens(&text).and_then(|tokens| {
            let mut rest = &tokens[..];
            let asks = self.any(words[0], &mut rest)?;
            rest.is_empty().then_some(asks)
        });
        if asks.is_none() && self.said.problems.len() == before {
            let fix = "It reads comparisons such as {method} == \"POST\" and {path}.startsWith(\"/api\"), the functions path(), method(), \
                       host() and header(), and &&, || and ! between them";
            self.wrong(words[0].at, "jetgate does not read this expression of Caddy", fix);
        }
        asks
    }

    fn any(&mut self, from: &Word, rest: &mut &[Token]) -> Option<Asks> {
        let mut out = self.each(from, rest)?;
        while take(rest, "||") {
            let other = self.each(from, rest)?;
            let is_fine = !out.is_empty() && !other.is_empty() && out.len() + other.len() <= MOST_LISTS;
            out = if is_fine { [out, other].concat() } else { Vec::new() };
        }
        Some(out)
    }

    fn each(&mut self, from: &Word, rest: &mut &[Token]) -> Option<Asks> {
        let mut out = self.one(from, rest)?;
        while take(rest, "&&") {
            out = both(&out, &self.one(from, rest)?);
        }
        Some(out)
    }

    fn one(&mut self, from: &Word, rest: &mut &[Token]) -> Option<Asks> {
        if take(rest, "!") {
            return Some(opposite(&self.one(from, rest)?));
        }
        if take(rest, "(") {
            let out = self.any(from, rest)?;
            return take(rest, ")").then_some(out);
        }
        let (first, behind) = rest.split_first()?;
        *rest = behind;
        let line = |words: &[&str]| Line { words: words.iter().map(|text| word(from, *text)).collect(), ..Line::default() };
        let lines: Vec<Line> = match first {
            Token::Value(name) => {
                let value = self.value(&word(from, name.as_str()))?.text;
                return compared(value, rest);
            }
            Token::Name(name) if matches!(&**name, "path" | "method" | "host") => {
                let texts = texts(rest, "(", ")")?;
                vec![line(&std::iter::once(&**name).chain(texts.iter().map(|text| &**text)).collect::<Vec<_>>())]
            }
            Token::Name(name) if name == "header" => {
                let mut lines = Vec::new();
                if !(take(rest, "(") && take(rest, "{")) {
                    return None;
                }
                loop {
                    let field = text(rest).filter(|_| take(rest, ":"))?;
                    let values = if matches!(rest.first(), Some(Token::Text(_))) { vec![text(rest)?] } else { texts(rest, "[", "]")? };
                    lines.extend(values.iter().map(|value| line(&["header", &field, value])));
                    if !take(rest, ",") {
                        break;
                    }
                }
                if !(take(rest, "}") && take(rest, ")")) {
                    return None;
                }
                lines
            }
            _ => return None,
        };
        Some(self.test(&lines.iter().collect::<Vec<_>>())?.into_asks())
    }

    /// Reads a path: `/foo` is one address, `/foo/*` all that begin like this, and `*.css` all that end like this.
    pub(super) fn fit(&mut self, word: &Word) -> Option<Fit> {
        let text = &*word.text;
        let is_odd = text.contains(['%', '?', '[', '\\', '{']) || text.contains("//");
        let fit = match (text.strip_prefix('*'), text.strip_suffix('*')) {
            _ if is_odd => None,
            (Some(""), _) => Some(Fit::Start("/".to_owned())),
            (Some(end), None) if !end.contains('*') => Some(Fit::End(end.to_owned())),
            (None, Some(start)) if text.starts_with('/') && !start.contains('*') => Some(Fit::Start(start.to_owned())),
            (None, None) if text.starts_with('/') && !text.contains('*') => Some(Fit::Exact(text.to_owned())),
            _ => None,
        };
        if fit.is_none() {
            let text = format!("jetgate does not read this form of a path of Caddy: {text}");
            self.wrong(word.at, text, "Write one address, how it begins or how it ends: /foo, /foo/* or *.css");
        }
        fit
    }
}

/// What an expression says about a value: `== "a"`, `!= "a"`, `in ["a", "b"]`, `.matches("^a")` or `.startsWith("a")`.
fn compared(value: String, rest: &mut &[Token]) -> Option<Asks> {
    let is_not = take(rest, "!=");
    let all = if is_not || take(rest, "==") {
        vec![text(rest)?]
    } else if take(rest, ".") {
        let (Token::Name(how), behind) = rest.split_first()? else { return None };
        *rest = behind;
        let all = texts(rest, "(", ")")?;
        return match (&**how, &all[..]) {
            ("matches", [pattern]) => Some(Ask::fits(&value, pattern.clone())),
            ("startsWith", [start]) => Some(Ask::fits(&value, format!("^{}", escape(start)))),
            _ => None,
        };
    } else {
        let (Token::Name(name), behind) = rest.split_first()? else { return None };
        *rest = behind;
        texts(rest, "[", "]").filter(|_| name == "in")?
    };
    let asks = match &all[..] {
        [nothing] if nothing.is_empty() => opposite(&Ask::yes(What::Has(value))),
        all if all.iter().any(String::is_empty) => return None,
        _ => Ask::yes(What::Is(value, all)),
    };
    Some(if is_not { opposite(&asks) } else { asks })
}
