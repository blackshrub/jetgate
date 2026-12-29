//! Names that a Caddyfile gives to values, and to lines that several sites share.
use super::{Sites, fields::Change, has_placeholder, options::own_name};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};
use std::collections::HashMap;

/// Names with a meaning of their own in Caddy.
const OWN: &[&str] = &["root", "fs", "log_skip", "skip_log", "client_ip", "trusted_proxy"];

/// Names of Caddy, and ours for the same values.
#[derive(Default)]
pub(super) struct Names {
    /// From "vars", in the whole file.
    vars: HashMap<String, String>,
    /// From the "map" lines that hold at this place.
    pub maps: HashMap<String, String>,
    taken: Vec<String>,
    /// Those that get their value in a condition.
    late: Vec<String>,
    /// Whether a line in the file changes the address of a request.
    pub has_rewrite: bool,
    /// Whether a line in the file trusts a server in front.
    pub has_trust: bool,
    /// Values made of other names.
    built: Vec<Word>,
}

impl Names {
    /// A name that nothing else has yet.
    fn free(&mut self, theirs: &str, kind: &str) -> String {
        let clean = |sign: char| if sign.is_ascii_alphanumeric() { sign.to_ascii_lowercase() } else { '_' };
        let mut name: String = theirs.chars().map(clean).collect();
        let is_ours = |name: &str| crate::value::value(name, &|_| None).is_some();
        if is_ours(&name) || !name.starts_with(|sign: char| sign.is_ascii_lowercase()) {
            name = format!("{kind}_{name}");
        }
        let is_free = |name: &String| !is_ours(name) && !self.taken.contains(name);
        let numbered = (2..).map(|number| format!("{name}_{number}"));
        let own = std::iter::once(name.clone()).chain(numbered).find(is_free).unwrap_or(name.clone());
        self.taken.push(own.clone());
        own
    }

    /// Finds the names of all "vars" lines, because a value may stand before the line that gives it.
    pub fn learn(&mut self, lines: &[Line]) {
        for line in lines.iter().filter(|line| !line.name().starts_with('@')) {
            let inner = line.block.as_deref().unwrap_or_default();
            self.has_rewrite |= matches!(line.name(), "rewrite" | "uri" | "try_files");
            self.has_trust |= line.name() == "trusted_proxies";
            if line.name() != "vars" {
                self.learn(inner);
                continue;
            }
            let words = &line.words[1..];
            let has_matcher = words.first().is_some_and(|word| word.text.starts_with(['*', '@', '/']));
            let alone = words.get(usize::from(has_matcher));
            for name in alone.into_iter().chain(inner.iter().map(|line| &line.words[0])) {
                if !self.vars.contains_key(&name.text) {
                    let own = self.free(&name.text, "vars");
                    self.vars.insert(name.text.clone(), own);
                }
            }
        }
    }

    /// Our name for what Caddy puts in here.
    pub fn own(&self, name: &str) -> Option<String> {
        let var = || name.strip_prefix("http.").unwrap_or(name).strip_prefix("vars.");
        own_name(name).or_else(|| self.maps.get(name).cloned()).or_else(|| self.vars.get(var()?).cloned())
    }
}

/// What Go puts in for `$1` and `${1}`, in our words. None if it is something else.
fn with_numbers(text: &str) -> Option<String> {
    let mut parts = text.split('$');
    let mut out = parts.next()?.to_owned();
    for part in parts {
        let (number, rest) = match part.strip_prefix('{') {
            Some(part) => part.split_once('}')?,
            None => part.split_at(part.find(|sign: char| !sign.is_ascii_alphanumeric() && sign != '_').unwrap_or(part.len())),
        };
        if !matches!(number.as_bytes(), [b'1'..=b'9']) {
            return None;
        }
        out.push_str(&format!("{{{number}}}{rest}"));
    }
    Some(out)
}

impl Sites<'_> {
    /// "vars", with one name or a block of them.
    pub(super) fn vars(&mut self, line: &Line, words: &[Word], (has_condition, is_cut): (bool, bool)) -> Option<Change> {
        let alone = (!words.is_empty() || line.block.is_none()).then_some((line, words));
        let inner = line.block.iter().flatten().map(|option| (option, &*option.words));
        let mut lines = Vec::new();
        for (from, words) in alone.into_iter().chain(inner) {
            let [name, value] = words else {
                self.wrong(from.at(), "\"vars\" needs a name and a value", "Write vars shop blue");
                return None;
            };
            if OWN.contains(&&*name.text) || has_placeholder(&name.text) {
                let text = format!("\"{}\" in \"vars\" is not a name of your own", name.text);
                let fix = "Take another name. The folder of the files says root * /var/www, and log_skip keeps requests out of the log";
                self.wrong(name.at, text, fix);
                return None;
            }
            let own = self.names.vars.get(&name.text)?.clone();
            let value = self.value(value)?;
            if value.text.contains('{') {
                self.names.built.push(value.clone());
            }
            if has_condition {
                self.names.late.push(format!("{{{own}}}"));
            }
            lines.push(make(from, "set", vec![word(name, format!("{{{own}}}")), value]));
        }
        self.whole_path(line, &lines, is_cut);
        Some(Change { lines, is_late: false })
    }

    /// Our conditions come behind the other lines, so a value made of theirs would miss them.
    pub(super) fn check_names(&mut self) {
        let late = std::mem::take(&mut self.names.late);
        for value in std::mem::take(&mut self.names.built) {
            if late.iter().any(|name| value.text.contains(name)) {
                let text = "this value is made of another one that \"vars\" gives with a matcher, and jetgate would not know it yet";
                self.wrong(value.at, text, "Give the other one with paths only, or write its value itself into this line");
            }
        }
    }

    /// The "map" lines of a block. Their names hold in this block.
    pub(super) fn maps(&mut self, lines: &[Line]) {
        let mut had = Vec::new();
        for line in lines.iter().filter(|line| line.name() == "map") {
            let mut words = &line.words[1..];
            if words.first().is_some_and(|word| word.text == "*") {
                words = &words[1..];
            }
            if let Some(matcher) = words.first().filter(|word| word.text.starts_with(['@', '/'])) {
                let text = "jetgate gives the values of a \"map\" to every request, and this one has a matcher";
                self.wrong(matcher.at, text, "Take the matcher out. A name that nobody asks for costs nothing");
                continue;
            }
            let own = |word: &Word| word.text.strip_prefix('{').and_then(|name| name.strip_suffix('}')).map(str::to_owned);
            let (Some((from, names)), Some(block)) = (words.split_first().filter(|(_, names)| !names.is_empty()), &line.block) else {
                self.wrong(line.at(), "\"map\" needs a value, a name and a block", "Write map {host} {shop} { example.com blue }");
                continue;
            };
            let Some(from) = self.value(from) else { continue };
            if let Some(wrong) = block.iter().find(|line| line.words.len() != names.len() + 1) {
                let text = format!("this line of \"map\" needs a text and {} behind it, one for each name", names.len());
                self.wrong(wrong.at(), text, "Write - for a name that gets no value here");
                continue;
            }
            for (place, name) in names.iter().enumerate() {
                let Some(theirs) = own(name).filter(|name| !name.is_empty() && own_name(name).is_none() && !had.contains(name)) else {
                    let text = format!("\"map\" cannot give a value to {}", name.text);
                    self.wrong(name.at, text, "Write a new name in braces, such as {shop}, and each name in one \"map\" only");
                    continue;
                };
                let Some(lines) = self.map(&from, block, place + 1) else { continue };
                let ours = self.names.free(&theirs, "map");
                let words = vec![word(name, format!("{{{ours}}}")), word(name, "from"), from.clone()];
                self.top.push(make(line, "map", words).with_block(lines));
                self.names.maps.insert(theirs.clone(), ours);
                had.push(theirs);
            }
        }
    }

    /// The lines of a map for one of its names.
    fn map(&mut self, from: &Word, block: &[Line], place: usize) -> Option<Vec<Line>> {
        let (mut lines, mut other, mut has_pattern) = (Vec::new(), None, false);
        for line in block {
            let (input, value) = (&line.words[0], &line.words[place]);
            if input.text == "default" {
                other = Some(Line { words: vec![word(input, "else"), self.value(value)?], ..Line::default() });
                continue;
            }
            // Caddy goes on to the next line then.
            if value.text == "-" {
                continue;
            }
            let pattern = input.text.strip_prefix('~');
            let value = match pattern {
                None => self.value(value)?,
                Some(_) => match with_numbers(&value.text).filter(|_| !has_placeholder(&value.text)) {
                    Some(text) => Word { text, ..value.clone() },
                    None => {
                        let text = format!("behind a pattern jetgate reads text and groups such as ${{1}}, and not {}", value.text);
                        self.wrong(value.at, text, "Write the text itself, or a group with its number from 1 to 9");
                        return None;
                    }
                },
            };
            // Our texts come before our patterns, and they do not tell capitals from small letters.
            let is_host = |sign: u8| sign.is_ascii_lowercase() || sign.is_ascii_digit() || b".-".contains(&sign);
            let is_plain = match &*input.text {
                "else" => false,
                text if from.text == "{host}" => !text.is_empty() && text.bytes().all(is_host),
                text => text.bytes().all(|sign| sign.is_ascii_digit()),
            };
            if pattern.is_none() && is_plain && !has_pattern {
                lines.push(Line { words: vec![Word { quoted: input.text.is_empty(), ..input.clone() }, value], ..Line::default() });
                continue;
            }
            has_pattern = true;
            let (tilde, pattern) = match pattern {
                Some(pattern) => pattern.strip_prefix("(?i)").map_or(("~", pattern.to_owned()), |pattern| ("~*", pattern.to_owned())),
                None => {
                    let escaped = input.text.chars().map(|sign| match sign {
                        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '#' => format!("\\{sign}"),
                        _ => sign.to_string(),
                    });
                    ("~", format!("^{}$", escaped.collect::<String>()))
                }
            };
            let is_simple = !pattern.starts_with('*') && !pattern.contains([' ', '\t', ';', '{', '}', '#', '"', '\'', ',']);
            let mut words = if is_simple {
                vec![Word { quoted: false, ..word(input, format!("{tilde}{pattern}")) }]
            } else {
                vec![Word { quoted: false, ..word(input, tilde) }, Word { quoted: true, ..word(input, pattern) }]
            };
            words.push(value);
            lines.push(Line { words, ..Line::default() });
        }
        lines.extend(other);
        Some(lines)
    }

    /// The lines of a named route, in the place of "invoke". They keep their order.
    pub(super) fn invoked(&mut self, line: &Line, words: &[Word]) -> Option<(String, Vec<Line>)> {
        let [name] = words else {
            self.wrong(line.at(), "\"invoke\" needs the name of a route", "Write invoke shop, and &(shop) { ... } outside of the sites");
            return None;
        };
        if self.invoking.contains(&name.text) {
            let fix = "Take this line out, or invoke another route";
            self.wrong(name.at, format!("the route \"{}\" invokes itself", name.text), fix);
            return None;
        }
        let Some(lines) = self.named.get(&name.text) else {
            let fix = format!("Write one outside of the sites: &({}) {{ respond 404 }}", name.text);
            self.wrong(name.at, format!("there is no route with the name \"{}\"", name.text), fix);
            return None;
        };
        Some((name.text.clone(), lines.clone()))
    }
}
