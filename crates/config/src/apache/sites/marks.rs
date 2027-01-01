//! Variables that lines set for some requests and that others go by: `SetEnvIf`, `BrowserMatch`, `SetEnv`.
//!
//! Apache fills them in for each request. Here a map says what one is, and only if a log or a header goes by it.
use super::{Line, Sites, Word, is_in, last, paths::groups, word};
use crate::{
    tree::write,
    value::{plain, value},
};
use firewall::pattern::{fits_tidy, names_untidy};
use std::collections::HashSet;

const NAMES: &str = " setenvif setenvifnocase browsermatch browsermatchnocase setenv unsetenv passenv ";

/// These only change how Apache talks to browsers that had trouble with it.
const FOR_OLD: &[&str] = &[
    "nokeepalive",
    "downgrade-1.0",
    "force-response-1.0",
    "ssl-unclean-shutdown",
    "ssl-accurate-shutdown",
    "redirect-carefully",
    "suppress-error-charset",
    "gzip-only-text/html",
];

/// Where a site keeps the address that was asked for.
pub(super) const ASKED: &str = "{asked}";

/// jetgate has values of its own for these. Whoever sets them means an application.
const OWN: &[&str] = &["https", "request_scheme", "http_host", "server_name", "remote_addr", "ssl_protocol", "ssl_cipher"];

/// How the variables begin that modules of Apache set without a line for it.
const BY_MODULES: &[&str] = &["ssl_", "redirect_", "unique_id", "geoip_"];

/// A line that sets a variable or takes it away.
struct Mark<'a> {
    /// Its place in the order in which Apache goes through all lines.
    number: usize,
    line: &'a Line,
    /// In a section Apache has decoded and tidied the address by the time it comes to the line.
    is_inside: bool,
    /// The addresses that its section is about, as a pattern.
    within: Option<Word>,
    value: Option<&'a str>,
}

/// Whoever goes by a variable: a line of a site or above all of them, and the sections around it.
#[derive(Clone, Copy)]
pub(super) struct Asker<'a, 'b> {
    /// What the variable decides, for people.
    pub what: &'static str,
    /// The lines of the `VirtualHost`, or those above all sites.
    pub site: &'a [Line],
    /// What stands in these holds for sure where the line does.
    pub around: &'b [&'a Line],
    /// Whether it asks before Apache has come to `SetEnv`.
    pub is_early: bool,
}

/// When a line with a condition counts.
pub(super) enum When {
    Always,
    Never,
    /// If this value is not empty, or only if it is.
    By(String, bool),
    /// Nothing here says this.
    Unknown,
}

/// One of our values, `~` or `~*`, and the pattern that it has to fit.
type Test = (String, &'static str, Word);

/// What a line looks at, and its pattern. `SetEnv` and its like have none.
pub(super) fn test(line: &Line) -> Option<(&str, &Word)> {
    match (line.name(), &line.words[..]) {
        ("setenvif" | "setenvifnocase", [_, seen, pattern, _, ..]) => Some((&seen.text, pattern)),
        ("browsermatch" | "browsermatchnocase", [_, pattern, _, ..]) => Some(("User-Agent", pattern)),
        _ => None,
    }
}

/// The variables of a line and what they become. Without a value the line takes one away. Small letters, because Apache finds them either way.
pub(super) fn variables(line: &Line) -> Vec<(&Word, String, Option<&str>)> {
    let names = match (line.name(), &line.words[..]) {
        ("setenvif" | "setenvifnocase", [_, _, _, names @ ..])
        | ("browsermatch" | "browsermatchnocase", [_, _, names @ ..])
        | ("passenv" | "unsetenv", [_, names @ ..]) => names,
        ("setenv", [_, _, ..]) => &line.words[1..2],
        _ => &[],
    };
    let given = line.words.get(2).map_or("", |word| &*word.text);
    names
        .iter()
        .map(|word| {
            let text = &*word.text;
            let (name, value) = match line.name() {
                "setenv" => (text, Some(given)),
                "unsetenv" => (text, None),
                _ => match text.strip_prefix('!') {
                    Some(name) => (name, None),
                    None => text.split_once('=').map_or((text, Some("1")), |(name, value)| (name, Some(value))),
                },
            };
            (word, name.to_ascii_lowercase(), value)
        })
        .collect()
}

/// Whether this variable keeps answers from getting smaller.
pub(super) fn keeps_big(name: &str) -> bool {
    matches!(name, "no-gzip" | "no-brotli")
}

/// `env=NAME` or `env=!NAME`: whether it is the second one, and the name in small letters.
pub(super) fn goes_by(condition: &Word) -> Option<(bool, String)> {
    let start = condition.text.get(..4).filter(|start| start.eq_ignore_ascii_case("env="))?;
    let name = &condition.text[start.len()..];
    Some((name.starts_with('!'), name.trim_start_matches('!').to_ascii_lowercase()))
}

/// Whether a line here or in a section is about this variable.
pub(super) fn is_set(lines: &[Line], name: &str) -> bool {
    lines
        .iter()
        .any(|line| variables(line).iter().any(|(_, one, _)| one == name) || line.block.as_deref().is_some_and(|inner| is_set(inner, name)))
}

/// The variables that lines go by, in small letters. A format alone does not count: it does so only where a log has it.
pub(super) fn read(lines: &[Line], out: &mut HashSet<String>) {
    for line in lines.iter().filter(|line| !is_in(" ifmodule logformat ", line.name())) {
        let words = &line.words[1..];
        let is_env = line.name() == "require" && words.iter().any(|word| word.text.eq_ignore_ascii_case("env"));
        for word in words {
            out.extend(goes_by(word).map(|(_, name)| name));
            let text = word.text.to_ascii_lowercase();
            for (start, end) in [("{", "}e"), ("env:", "}"), ("env('", "')")] {
                out.extend(text.split(start).skip(1).filter_map(|rest| Some(rest.split_once(end)?.0.to_owned())));
            }
            if is_env {
                out.insert(text);
            }
        }
        if let Some((seen, _)) = test(line) {
            let seen = seen.to_ascii_lowercase();
            if variables(line).iter().all(|(_, name, _)| *name != seen) {
                out.insert(seen);
            }
        }
        read(line.block.as_deref().unwrap_or_default(), out);
    }
}

/// The lines in sections, each with its section. Those of other sites are not among them.
pub(super) fn inside(lines: &[Line]) -> Vec<(Option<&Line>, &Line)> {
    let mut out = Vec::new();
    for section in lines.iter().filter(|line| !is_in(" virtualhost ifmodule ", line.name())) {
        let inner = section.block.as_deref().unwrap_or_default();
        out.extend(inner.iter().map(|line| (Some(section), line)));
        out.extend(inside(inner));
    }
    out
}

/// The addresses that a section is about, as a pattern. Folders and names of files have none.
fn addresses(section: &Line) -> Option<Word> {
    let about = section.words.last().filter(|_| section.words.len() > 1)?;
    let is_plain = section.name() == "location" && section.words.len() == 2;
    if section.name() == "locationmatch" || section.name() == "location" && !is_plain {
        return Some(word(about, &*about.text));
    }
    if !is_plain || !about.text.starts_with('/') || about.text.contains(['*', '?', '[']) {
        return None;
    }
    let mut pattern = "^".to_owned();
    for sign in about.text.chars() {
        if ".+(){}|^$\\]".contains(sign) {
            pattern.push('\\');
        }
        pattern.push(sign);
    }
    if !pattern.ends_with('/') {
        pattern.push_str("(/|$)");
    }
    Some(word(about, pattern))
}

/// Whether a pattern certainly does not fit an empty text, because its first sign has to be there.
fn needs_text(pattern: &str) -> bool {
    let mut signs = pattern.trim_start_matches('^').chars();
    let (first, second) = (signs.clone().next(), signs.clone().nth(1));
    let is_sure = first.is_some_and(|sign| sign.is_ascii_alphanumeric() || sign == '/') && !second.is_some_and(|sign| "*?{".contains(sign));
    if !is_sure || pattern.contains('[') && pattern.contains('|') {
        return false;
    }
    let mut depth = 0;
    while let Some(sign) = signs.next() {
        match sign {
            '\\' => _ = signs.next(),
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => return false,
            _ => {}
        }
    }
    true
}

fn case(sign: &str, pattern: &Word, becomes: &str) -> Line {
    Line { words: vec![word(pattern, sign), word(pattern, &*pattern.text), word(pattern, becomes)], ..Line::default() }
}

impl<'a> Sites<'a> {
    /// Says what becomes of the variables that are set here. Whoever goes by one of them looks at these lines himself.
    pub(super) fn marks(&mut self, lines: &'a [Line]) {
        for line in lines.iter().filter(|line| is_in(NAMES, line.name())) {
            let variables = variables(line);
            if variables.is_empty() {
                let text = format!("\"{}\" is not whole", self.shown(line));
                self.once(line.at(), text, Some("Write it like: SetEnvIf Request_URI ^/health dontlog"));
            }
            let is_browser = test(line).is_some_and(|(seen, _)| seen.eq_ignore_ascii_case("user-agent"));
            let is_about_size = variables.iter().any(|(_, name, _)| keeps_big(name));
            for (word, name, _) in &variables {
                if FOR_OLD.contains(&&**name) || is_browser && (keeps_big(name) || is_about_size && name == "dont-vary") {
                    self.for_old.push(word.at);
                } else if keeps_big(name) || is_about_size && name == "dont-vary" {
                    // This stands in `smaller.rs`.
                } else if name == "dont-vary" {
                    self.once(word.at, "jetgate says by itself what an answer depends on, so dont-vary has no use here".to_owned(), None);
                } else if self.read.contains(name) && !OWN.contains(&&**name) {
                    // The line that goes by it says what there is to say.
                } else if line.name() == "unsetenv" || name.eq_ignore_ascii_case("http_authorization") {
                    // PHP gets every header of a request anyway.
                    self.by_itself.push(line.at());
                } else {
                    let shown = word.text.trim_start_matches('!').split('=').next().unwrap_or_default();
                    let text = format!("{shown} is for PHP or an application, and this version cannot hand it on yet");
                    let fix = format!(
                        "If nothing needs it, write \"# jetgate: skip\" above this line. Otherwise write the site in our own language for now, \
                         with: php /run/php/php-fpm.sock {{ param {shown} \"...\" }}"
                    );
                    self.once(word.at, text, Some(&fix));
                }
            }
        }
    }

    /// What a log goes by in our language: a value, or nothing if every request fits. No answer if the log stays out.
    pub(super) fn condition(&mut self, condition: &'a Word, site: &'a [Line]) -> Option<Option<String>> {
        let shown = &condition.text;
        let known = goes_by(condition);
        let who = Asker { what: "what gets into a log", site, around: &[], is_early: false };
        let value = match &known {
            Some((_, name)) => self.is_there(name, who)?,
            None => None,
        };
        let Some(((is_not, name), value)) = known.zip(value) else {
            let text =
                format!("\"{shown}\" picks the requests for this log, and this version cannot do that yet, so all of them would be in it");
            self.once(condition.at, text, Some(&format!("Take out {shown} if the log may have every request.")));
            return None;
        };
        let typed = shown[4..].trim_start_matches('!');
        let whose = last(site, "servername").filter(|_| !std::ptr::eq(self.main, site));
        let whose = whose.map_or_else(String::new, |name| format!(" for {}", name.text));
        let is_above = self.main.iter().any(|line| line.words.iter().any(|word| std::ptr::eq(word, condition)));
        let text = match (&*value, is_not) {
            ("", true) | ("1", false) => return Some(None),
            // This log is above the sites, and those that set the variable have it once more.
            ("", false) if is_above && is_set(self.main, &name) => return None,
            ("", false) => format!("no line sets {typed}{whose}, so nothing gets into this log, and it stays out"),
            ("1", true) => format!("every request{whose} has {typed}, so none of them gets into this log"),
            (_, false) => return Some(Some(value)),
            (_, true) => {
                let name = format!("not-{}", value.trim_matches(['{', '}']));
                let case = Line { words: vec![word(condition, ""), word(condition, "1")], ..Line::default() };
                return Some(Some(self.map(&name, 1, &value, vec![case], "")));
            }
        };
        self.once(condition.at, text, None);
        None
    }

    /// Whether a request has a variable: "1", nothing, or the value that says one of both. The inner answer is missing if only a
    /// module of Apache knows it, the outer one if there is a mistake, which has been said then.
    fn is_there(&mut self, name: &str, who: Asker<'a, '_>) -> Option<Option<String>> {
        if name == "https" && !who.is_early {
            return Some(Some("{https}".to_owned()));
        }
        let marks = self.marks_of(name, who)?;
        if marks.is_empty() && BY_MODULES.iter().any(|start| name.starts_with(start)) {
            return Some(None);
        }
        self.after(name, who, &marks, false, 1).map(Some)
    }

    /// Whether the variable of a line above the sites gets something else in one of them. This is a mistake, and it is said here.
    fn is_set_below(&mut self, word: &Word, name: &str, who: Asker<'a, '_>) -> bool {
        let is_host = |line: &&Line| line.name() == "virtualhost";
        let in_host = |host: &Line| host.block.as_deref().is_some_and(|inner| is_set(inner, name));
        if !std::ptr::eq(self.main, who.site) || !self.main.iter().filter(is_host).any(in_host) {
            return false;
        }
        let text = format!("this line stands above the sites, and one of them sets {} by itself", name.to_ascii_uppercase());
        self.once(word.at, text, Some("Write this line into each <VirtualHost> that needs it."));
        true
    }

    /// When a header with this condition is set. No answer if there is a mistake, which has been said then.
    pub(super) fn when(&mut self, condition: &Word, who: Asker<'a, '_>) -> Option<When> {
        let Some((is_not, name)) = goes_by(condition) else { return Some(When::Unknown) };
        if self.is_set_below(condition, &name, who) {
            return None;
        }
        Some(match self.is_there(&name, who)? {
            None => When::Unknown,
            Some(value) if value.is_empty() || value == "1" => {
                if value.is_empty() == is_not {
                    When::Always
                } else {
                    When::Never
                }
            }
            Some(value) => When::By(value, is_not),
        })
    }

    /// What a variable is for a request: a text, or the map that says it. The inner answer is missing if no line here sets it, the outer
    /// one if there is a mistake, which has been said then.
    pub(super) fn variable(&mut self, about: &Word, name: &str, who: Asker<'a, '_>) -> Option<Option<String>> {
        let name = name.to_ascii_lowercase();
        if self.is_set_below(about, &name, who) {
            return None;
        }
        let marks = self.marks_of(&name, who)?;
        if marks.is_empty() {
            return Some(None);
        }
        self.after(&name, who, &marks, true, 1).map(Some)
    }

    /// A value that is `yes` when this holds and `no` when not.
    pub(super) fn either(&mut self, name: &str, about: &Word, value: &str, is_not: bool, yes: &str, no: &str) -> String {
        let name = format!("{name}-if-{}{}", if is_not { "not-" } else { "" }, value.trim_matches(['{', '}']));
        let (there, missing) = if is_not { (no, yes) } else { (yes, no) };
        let case = Line { words: vec![word(about, ""), word(about, missing)], ..Line::default() };
        self.map(&name, 1, value, vec![case], there)
    }

    /// Says that this line cannot be followed where it stands.
    fn cannot_follow(&mut self, line: &Line, named: &Word, who: Asker<'a, '_>) {
        let text = format!("\"{}\" decides {}, and this version cannot follow it here", self.shown(line), who.what);
        let named = named.text.trim_start_matches('!');
        let fix = if who.around.is_empty() {
            format!("Write it outside of all sections, by the address: SetEnvIf Request_URI ^/health {named}")
        } else {
            "Give the variable another name in one of these sections, so that each goes by its own.".to_owned()
        };
        self.once(line.at(), text, Some(&fix));
    }

    /// The lines about a variable, the one that counts most at the end. Apache goes through those with a pattern first, then through
    /// `SetEnv`, and each time through the main server, the site and the sections.
    fn marks_of(&mut self, name: &str, who: Asker<'a, '_>) -> Option<Vec<Mark<'a>>> {
        let Asker { site, around, .. } = who;
        let places = if std::ptr::eq(self.main, site) { vec![site] } else { vec![self.main, site] };
        let sets = |line: &'a Line| variables(line).into_iter().rfind(|(_, one, _)| one == name);
        let (mut out, mut number): (Vec<Mark>, usize) = (Vec::new(), 0);
        let is_same = |one: &Line, other: &Line| one.words.iter().map(|word| &word.text).eq(other.words.iter().map(|word| &word.text));
        let mut twin = None;
        for has_pattern in [true, false].into_iter().take(if who.is_early { 1 } else { 2 }) {
            // `UnsetEnv` in a site takes away what `SetEnv` says above it.
            let is_undone = !has_pattern && places.len() > 1 && site.iter().any(|line| line.name() == "unsetenv" && sets(line).is_some());
            let mut lines: Vec<(Option<&'a Line>, &'a Line)> = Vec::new();
            for place in &places[usize::from(is_undone)..] {
                lines.extend(place.iter().map(|line| (None, line)));
            }
            for place in &places {
                lines.extend(inside(place));
            }
            for (section, line) in lines {
                number += 1;
                let Some((named, _, value)) = sets(line).filter(|_| test(line).is_some() == has_pattern) else { continue };
                let takes_away = line.name() == "unsetenv";
                if takes_away && (section.is_none() || out.iter().all(|mark| test(mark.line).is_some())) {
                    continue;
                }
                let within = section.filter(|section| !around.iter().any(|one| std::ptr::eq(*one, *section))).map(addresses);
                // The same line in another section says nothing new, whether that one holds as well or not.
                let has_twin = || {
                    let mut near = around.iter().filter_map(|section| section.block.as_deref()).chain(places.iter().copied()).flatten();
                    near.any(|one| is_same(one, line))
                };
                if !takes_away && matches!(within, Some(None)) && has_twin() {
                    twin = Some((line, named));
                    continue;
                }
                if takes_away || line.name() == "passenv" || matches!(within, Some(None)) {
                    self.cannot_follow(line, named, who);
                    return None;
                }
                out.push(Mark { number, line, is_inside: section.is_some(), within: within.flatten(), value });
            }
        }
        if let Some((line, named)) = twin.filter(|(line, _)| out.iter().any(|mark| !is_same(mark.line, line))) {
            self.cannot_follow(line, named, who);
            return None;
        }
        Some(out)
    }

    /// What a variable is after these lines: a text, or the map that says it. The last line that fits counts, so it comes first in there.
    fn after(&mut self, name: &str, who: Asker<'a, '_>, marks: &[Mark<'a>], is_value: bool, depth: usize) -> Option<String> {
        let Some((last, before)) = marks.split_last() else { return Some(String::new()) };
        let becomes = |mark: &Mark| match mark.value {
            Some(value) if is_value && test(mark.line).is_some() => groups(value),
            Some(value) if is_value => plain(value),
            Some(_) => "1".to_owned(),
            None => String::new(),
        };
        let tests = self.tests(last, who)?;
        let [(from, sign, pattern), more @ ..] = &tests[..] else { return Some(becomes(last)) };
        if let [(own, own_sign, own_pattern)] = more {
            let other = self.after(name, who, before, is_value, depth + 1)?;
            let inner = self.map(name, depth + 1, own, vec![case(own_sign, own_pattern, &becomes(last))], &other);
            return Some(self.map(name, depth, from, vec![case(sign, pattern, &inner)], &other));
        }
        // Lines next to each other that look at the same thing are one map.
        let (mut cases, mut rest) = (Vec::new(), marks);
        while let Some((mark, before)) = rest.split_last() {
            let tests = self.tests(mark, who)?;
            let [(other, sign, pattern)] = &tests[..] else { break };
            if other != from {
                break;
            }
            // The first one that fits counts, so the same pattern once more never does.
            if !cases.iter().any(|one: &Line| one.words[0].text == **sign && one.words[1].text == pattern.text) {
                cases.push(case(sign, pattern, &becomes(mark)));
            }
            rest = before;
        }
        let other = self.after(name, who, rest, is_value, depth + 1)?;
        Some(self.map(name, depth, from, cases, &other))
    }

    /// What has to fit so that a line counts: the address of its section, and its own pattern.
    fn tests(&mut self, mark: &Mark<'a>, who: Asker<'a, '_>) -> Option<Vec<Test>> {
        let mut out = Vec::new();
        if let Some(pattern) = &mark.within {
            self.asks = true;
            out.push((ASKED.to_owned(), "~", pattern.clone()));
        }
        if let Some((seen, pattern)) = test(mark.line) {
            let sign = if mark.line.name().ends_with("nocase") { "~*" } else { "~" };
            out.push((self.source(mark, seen, who)?, sign, pattern.clone()));
        }
        Some(out)
    }

    /// Our value for what a line looks at.
    fn source(&mut self, mark: &Mark<'a>, seen: &str, who: Asker<'a, '_>) -> Option<String> {
        let name = seen.to_ascii_lowercase();
        let shown = self.shown(mark.line);
        let is_name = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        let untidy = test(mark.line).filter(|(_, pattern)| name == "request_uri" && names_untidy(&pattern.text));
        if untidy.is_some() && !mark.is_inside {
            return Some(self.typed(&mark.line.words[0]));
        }
        if untidy.is_some_and(|(_, pattern)| !fits_tidy(&pattern.text)) {
            let text = format!(
                "\"{shown}\" goes by how an address was typed, and in a section the address is already decoded and tidied, \
                 so this line never fits and keeps out nobody"
            );
            let fix = format!("Write it outside of all sections, where the address counts as it was typed: {shown}");
            self.once(mark.line.at(), text, Some(&fix));
            return None;
        }
        self.asks |= name == "request_uri";
        let ours = match &*name {
            "request_uri" => ASKED,
            "request_method" => "{method}",
            "request_protocol" => "{protocol}",
            "remote_addr" => "{client}",
            "server_addr" => "{server.address}",
            "host" => "{host}",
            "remote_host" => {
                let text = format!("\"{shown}\" goes by a name, and jetgate only goes by addresses");
                self.once(mark.line.at(), text, Some("Write the address, such as: SetEnvIf Remote_Addr ^192\\.0\\.2\\.7$ dontlog"));
                return None;
            }
            _ if !is_name => {
                let text = format!("\"{shown}\" looks at every header that fits \"{seen}\", and jetgate looks at one");
                self.once(mark.line.at(), text, Some("Write one line for each header, with its whole name."));
                return None;
            }
            _ => {
                let header = format!("{{header.{name}}}");
                let mut marks = self.marks_of(&name, who)?;
                marks.retain(|one| one.number < mark.number);
                let is_header = |one: &Mark| {
                    test(one.line).is_some_and(|(seen, pattern)| seen.eq_ignore_ascii_case(&name) && needs_text(&pattern.text))
                };
                // None of these lines sets it without the header.
                if marks.iter().all(is_header) {
                    return Some(header);
                }
                // Apache takes a header of this name first, and without one what the lines before have made of the variable.
                let place = &mark.line.words[0];
                let before = self.after(&name, who, &marks, true, 1)?;
                let case = Line { words: vec![word(place, ""), word(place, before)], ..Line::default() };
                return Some(self.map(&name, 1, &header, vec![case], &header));
            }
        };
        Some(ours.to_owned())
    }

    /// The address as it was typed, without what follows `?`. Apache makes one slash of those it begins with. Only a pattern that names
    /// what a tidy address has no more goes by it: for all others the tidy one keeps out more, such as `/%70rivate` for `^/private`.
    fn typed(&mut self, place: &Word) -> String {
        self.map("typed", 1, "{uri}", vec![case("~", &word(place, "^/*(/[^?]*)"), "{1}")], "")
    }

    /// The value of the map that says this. It stands above the sites once, for all that go by it.
    pub(super) fn map(&mut self, name: &str, number: usize, from: &str, mut cases: Vec<Line>, other: &str) -> String {
        let place = cases[0].words[0].clone();
        if !other.is_empty() {
            cases.push(Line { words: vec![word(&place, "else"), word(&place, other)], ..Line::default() });
        }
        let text = write(&cases);
        let is_same = |map: &&Line| {
            map.words[3..].iter().map(|word| &*word.text).eq(from.split(' '))
                && map.block.as_deref().is_some_and(|block| write(block) == text)
        };
        if let Some(map) = self.maps.iter().find(is_same) {
            return map.words[1].text.clone();
        }
        let name: String = name.chars().map(|sign| if sign.is_ascii_alphanumeric() { sign } else { '-' }).collect();
        let name = if name == "asked" || value(&name, &|_| None).is_some() { format!("env-{name}") } else { name };
        let is_free = |name: &String| !self.maps.iter().any(|map| map.words[1].text == *name);
        let numbered = |number| if number == 1 { format!("{{{name}}}") } else { format!("{{{name}-{number}}}") };
        let name = (number..).map(numbered).find(is_free).unwrap_or_default();
        let words = ["map", &name, "from"].into_iter().chain(from.split(' ')).map(|text| word(&place, text)).collect();
        self.maps.push(Line { words, block: Some(cases), ..Line::default() });
        name
    }
}
