//! What HAProxy changes in the headers of a request before an application gets it: first the lines of the frontend, then
//! those of the backend, each in their order.
use super::{
    answers::text,
    conditions::{DEPENDS, Reader, Test, UNREACHED, is_name, under},
    is_in,
    lists::CONNECTIONS,
    paths::{has_path, is_move},
    picks::is_pick,
    sites::Part,
};
use crate::{
    nginx::{make, word},
    tree::{At, Line, Word},
};
use std::{mem, ptr};

const LINE: &str = "Write the name of a header and its value: http-request set-header X-Real-IP %[src]";
const NAMES: &str = "Write one line for each header: http-request del-header X-Real-IP";
const HOST: &str = "Write the name that the application knows: http-request set-header Host shop.example.com";
const BALANCE: &str = "Let \"balance\" ask for what the new value comes from, such as source.";
const ADDED: &str = "These lines add a header, and here the new value takes the place of an older one";
/// jetgate writes these itself.
pub(super) const CONNECTION: &str = " connection content-length keep-alive proxy-connection transfer-encoding upgrade ";
/// No application gets these from a visitor.
const NEVER: &str = " early-data proxy ";

/// The texts for a header in their order, each with what must hold for it. The last one that fits counts.
pub(super) type Values = Vec<(Vec<Test>, String)>;

/// What a line makes of a header, and what must hold for it. An empty value takes the header out.
#[derive(Clone)]
pub(super) struct Change<'a> {
    pub line: &'a Line,
    pub value: String,
    pub tests: Vec<Test>,
}

impl<'a> Change<'a> {
    pub fn name(&self) -> &'a str {
        &self.line.words[2].text
    }
}

/// Is this a line that changes a header of a request?
pub(super) fn is_change(line: &Line) -> bool {
    line.name() == "http-request" && line.words.get(1).is_some_and(|word| is_in(" add-header del-header set-header ", &word.text))
}

/// The header that a line "app-header" of ours is about.
pub(super) fn header_of(line: &Line) -> Option<String> {
    let name = line.words.get(1).filter(|_| line.name() == "app-header")?;
    Some(name.text.trim_start_matches('-').to_ascii_lowercase())
}

/// The lines of a block with those for its headers, which know already what "option forwardfor" adds.
pub(super) fn with(mut lines: Vec<Line>, headers: Vec<Line>) -> Vec<Line> {
    lines.retain(|line| header_of(line).is_none_or(|name| !headers.iter().any(|new| header_of(new).is_some_and(|new| new == name))));
    lines.extend(headers);
    lines
}

/// The header that "option forwardfor" adds an address to.
fn forwarded(line: &Line) -> &str {
    line.words.iter().map(|word| &*word.text).skip_while(|word| *word != "header").nth(1).unwrap_or("X-Forwarded-For")
}

impl<'s, 'a> Reader<'s, 'a> {
    /// The header that a fetch asks for, if a line before it changes it. Our values only know what the visitor sent.
    pub fn changed(&self, fetch: &str) -> Option<&'a str> {
        let (fetch, name) = fetch.split_once('(')?;
        let name = if fetch.contains("cook") {
            "cookie"
        } else if fetch.contains("hdr") {
            name.split([',', ')']).next()?
        } else {
            return None;
        };
        self.changes.iter().map(Change::name).find(|changed| changed.eq_ignore_ascii_case(name))
    }

    /// The same for all that a condition asks for.
    pub fn changed_in(&self, words: &[Word]) -> Option<&'a str> {
        self.find_asked(words, |fetch| self.changed(fetch))
    }

    /// The first thing that FIND says about what a condition asks for, also through an acl.
    pub fn find_asked<T>(&self, words: &[Word], find: impl Fn(&str) -> Option<T>) -> Option<T> {
        let is_said = |name: &Word| words.iter().any(|word| word.text.trim_start_matches('!') == name.text);
        let acls = self.part.own.iter().filter(|line| line.name() == "acl" && line.words.get(1).is_some_and(is_said));
        let inside = words.windows(2).filter(|pair| pair[0].text.trim_start_matches('!') == "{").map(|pair| &pair[1]);
        acls.filter_map(|line| line.words.get(2)).chain(inside).find_map(|word| find(&word.text))
    }

    pub fn too_late<T>(&mut self, at: At, name: &str, what: &str) -> Option<T> {
        let text = format!("a line before this one changes the header \"{name}\", and jetgate asks here for what the visitor sent");
        self.wrong(at, text, what)
    }

    /// Reads a line that changes a header.
    pub fn change(&mut self, line: &'a Line) {
        let Some((value, condition)) = self.new_value(line) else { return };
        let (action, name) = (&*line.words[1].text, &*line.words[2].text);
        match self.when(condition, &format!("{} {name}", action.trim_end_matches("-header"))) {
            Some(Some(tests)) => {
                if is_in(CONNECTION, &name.to_ascii_lowercase()) {
                    self.sites.note(line.at(), CONNECTIONS, &text(line));
                } else if action == "add-header" {
                    self.sites.note(line.at(), ADDED, &text(line));
                }
                self.changes.push(Change { line, value, tests });
            }
            Some(None) => self.sites.note(line.at(), UNREACHED, &text(line)),
            None => {}
        }
    }

    /// Keeps what the lines so far say about the path, before another line changes it.
    pub fn keep(&mut self) {
        for at in 0..self.changes.len() {
            let Change { line, value, tests } = self.changes[at].clone();
            let (from, name) = (&line.words[0], &*line.words[2].text);
            if has_path(&value) {
                self.changes[at].value = self.value_from(from, name, vec![(Vec::new(), value)]);
            }
            if tests.iter().any(Test::is_on_path) {
                self.changes[at].tests = vec![self.one(from, &[tests], "is", name)];
            }
        }
    }

    /// What a header becomes, and the condition behind it.
    pub fn new_value(&mut self, line: &'a Line) -> Option<(String, &'a [Word])> {
        let own = |what: &str| what.replace("http-request", line.name());
        let Some(name) = line.words.get(2).filter(|name| is_name(&name.text)) else {
            return self.wrong(line.at(), "this line needs the name of a header", &own(LINE));
        };
        let new = if line.words[1].text != "del-header" {
            let Some(value) = line.words.get(3) else {
                return self.wrong(line.at(), "this line has no value for the header", &own(LINE));
            };
            (self.filled(value, true)?, &line.words[4..])
        } else if let Some(option) = line.words.get(3).filter(|word| word.text == "-m") {
            self.sites.not_read(option.at, &own("http-request del-header -m"), Some(&own(NAMES)));
            return None;
        } else {
            (String::new(), &line.words[3..])
        };
        if line.name() == "http-request" && new.0.is_empty() && name.text.eq_ignore_ascii_case("host") {
            return self.wrong(line.at(), "no application can do without the header \"Host\"", HOST);
        }
        Some(new)
    }

    /// The lines for all headers in a block that leads to this backend.
    pub fn headers(&mut self, to: &'s Part<'a>) -> Vec<Line> {
        let (count, part) = (self.changes.len(), self.part);
        if !ptr::eq(to, part) {
            // An acl counts only in the part where it stands.
            let known = mem::take(&mut self.known);
            self.part = to;
            for line in to.own {
                if is_change(line) {
                    self.change(line);
                } else if is_move(line) && !mem::replace(&mut self.is_late, true) {
                    self.keep();
                }
            }
            // A server is chosen when all headers have changed.
            for line in to.own.iter().filter(|line| is_pick(line) && line.words.len() > 2) {
                if let Some(name) = self.changed_in(&line.words) {
                    self.too_late::<()>(line.words[2].at, name, DEPENDS);
                }
            }
            (self.part, self.known, self.is_late) = (part, known, false);
        }
        let balance = to.last("balance").and_then(|line| line.words.get(1));
        if let Some((by, name)) = balance.and_then(|by| Some((by, self.changed(&by.text)?))) {
            self.too_late::<()>(by.at, name, BALANCE);
        }
        let all = self.changes.clone();
        self.changes.truncate(count);
        let forward = to.option("forwardfor").or_else(|| part.option("forwardfor"));
        let (mut names, mut out) = (Vec::<String>::new(), Vec::new());
        for name in all.iter().map(|change| change.name().to_ascii_lowercase()) {
            if names.contains(&name) || is_in(CONNECTION, &name) || is_in(NEVER, &name) {
                continue;
            }
            let own: Vec<&Change> = all.iter().filter(|change| change.name().eq_ignore_ascii_case(&name)).collect();
            out.extend(self.header(&name, &own, forward.filter(|line| forwarded(line).eq_ignore_ascii_case(&name))));
            names.push(name);
        }
        out
    }

    /// The line for one header after these changes. FORWARD adds the address of the visitor behind all of them.
    fn header(&mut self, name: &str, changes: &[&Change<'a>], forward: Option<&Line>) -> Option<Line> {
        // What stands before a line without a condition has no effect.
        let first = changes.iter().rposition(|change| change.tests.is_empty());
        let changes = &changes[first.unwrap_or(0)..];
        let line = changes.last()?.line;
        let address = match forward {
            Some(forward) if forward.words.iter().any(|word| word.text == "except") => {
                let text = "this line and \"option forwardfor\" with \"except\" change the same header";
                return self.wrong(line.at(), text, "Take one of the two lines out.");
            }
            Some(_) => Some(self.visitor(line.at())?),
            None => None,
        };
        let whole = |value: &str| match address {
            Some(address) if value.is_empty() || value == address => address.to_owned(),
            Some(address) => format!("{value}, {address}"),
            None => value.to_owned(),
        };
        let mut values: Values = changes.iter().map(|change| (change.tests.clone(), whole(&change.value))).collect();
        if first.is_none() {
            let sent = match address {
                Some(_) if name == "x-forwarded-for" => "{forwarded-for}".to_owned(),
                Some(address) => address.to_owned(),
                None => format!("{{header.{name}}}"),
            };
            values.insert(0, (Vec::new(), sent));
        }
        let value = if let [(_, value)] = &values[..] { value.clone() } else { self.value_from(&line.words[0], name, values) };
        let name = &line.words[2];
        let words =
            if value.is_empty() { vec![word(name, format!("-{}", name.text))] } else { vec![word(name, &*name.text), word(name, value)] };
        Some(make(line, "app-header", words))
    }

    /// The value that gets these texts one after the other.
    pub fn value_from(&mut self, from: &Word, name: &str, values: Values) -> String {
        if let Some((_, value)) = self.values.iter().find(|(known, _)| *known == values) {
            return value.clone();
        }
        let value = self.free("to", name);
        let set = |text: &str| Line { words: ["set", &value, text].map(|text| word(from, text)).to_vec(), ..Line::default() };
        self.sets.extend(values.iter().flat_map(|(tests, text)| under(from, tests, vec![set(text)])));
        self.values.push((values, value.clone()));
        value
    }
}
