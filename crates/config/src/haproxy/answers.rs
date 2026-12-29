//! What a frontend of HAProxy answers by itself. HAProxy asks for it before it chooses a backend, in this order:
//! "monitor-uri", all lines "http-request", all lines "redirect".
use super::{
    conditions::{Reader, Test, UNREACHED, open, ours, parted, under},
    is_in,
    lists::LINES,
    logins::{ONCE, TWICE, is_login},
    paths::{FIRST, asks_for_path, is_move},
    sites::Sites,
};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};
use std::mem;

const REDIRECTS: &str = "A redirect can have \"drop-query\" and \"code\" with 301, 302, 303, 307 or 308. Take the other words out \
                         if visitors can do without them.";
const SAYS: &str = "An answer can have a status, \"content-type text/plain\" and a string. Take the other words out if visitors \
                    can do without them.";
const VALUES: &str = "A text can have %[path], %[query], %[url], %[method], %[src], %[dst_port], %[ssl_fc_sni], %[hostname] and \
                      %[req.hdr(NAME)], without a converter such as \",lower\".";
const SECURE: &str = "Write two lines: http-request set-header X-Secure 1 if { ssl_fc }, and the same with 0 and !{ ssl_fc }.";
const DECODED: &str = "In these values signs such as %20 are already read";
const NUMBER: &str = "jetgate has a number of its own for each request, 32 characters long, in place of these values";
/// The short names of some values.
const SHORT: &[(&str, &str)] = &[
    ("ci", "src"),
    ("cp", "src_port"),
    ("fi", "dst"),
    ("fp", "dst_port"),
    ("H", "hostname"),
    ("HM", "method"),
    ("HU", "url"),
    ("ID", "unique-id"),
];
/// HAProxy reads these headers as lists.
const LISTS: &str = " accept accept-encoding accept-language cache-control forwarded user-agent via x-forwarded-for ";

/// An answer, and what must hold for it.
pub(super) struct Answer {
    pub tests: Vec<Test>,
    pub line: Line,
}

/// Is this a line that can answer in place of a server?
pub(super) fn is_answer(line: &Line) -> bool {
    matches!(line.name(), "http-request" | "monitor-uri" | "redirect")
}

/// The name of a line, with the action of "http-request".
fn name(line: &Line) -> String {
    let count = if matches!(line.name(), "http-request" | "http-response" | "http-after-response") { 2 } else { 1 };
    line.words.iter().take(count).map(|word| &*word.text).collect::<Vec<_>>().join(" ")
}

/// A line without its condition.
pub(super) fn text(line: &Line) -> String {
    let words = line.words.iter().map(|word| &*word.text);
    words.take_while(|text| !matches!(*text, "if" | "unless")).collect::<Vec<_>>().join(" ")
}

/// A text in which nothing is a value of ours.
fn plain(text: &str) -> String {
    text.replace('{', "\\{")
}

/// Is this what "respond" sends?
fn is_plain_text(kind: &str) -> bool {
    matches!(&*kind.replace(' ', "").to_ascii_lowercase(), "text/plain" | "text/plain;charset=utf-8")
}

impl Sites<'_> {
    /// Nothing here can say what this line does.
    pub fn no_answer(&mut self, line: &Line) {
        self.not_read(line.at(), &name(line), Some(LINES));
    }
}

impl<'a> Reader<'_, 'a> {
    /// The answers of a frontend in the order of HAProxy. One without a condition ends them.
    pub fn answers(&mut self) -> Vec<Answer> {
        let part = self.part;
        let own = |name: &'static str| part.own.iter().filter(move |line| line.name() == name);
        let mut out: Vec<Answer> = part.last("monitor-uri").and_then(|line| self.monitor(line)).into_iter().collect();
        for line in own("http-request").chain(own("redirect")) {
            if out.last().is_some_and(|answer| answer.tests.is_empty()) {
                self.sites.note(line.at(), UNREACHED, &text(line));
                continue;
            }
            if is_login(line) {
                let login = self.login(line);
                if self.login.is_some() {
                    // What stands above it goes to everybody.
                    self.settle(&mut out);
                    open(&mut self.sets, ["login", "off"]);
                }
                out.extend(login);
                continue;
            }
            if self.is_counted(line) {
                // What stands above the first one is not counted.
                self.settle(&mut out);
                if self.tracked.len() == 1 && self.limits.is_empty() {
                    open(&mut self.sets, ["limit", "none"]);
                }
                if !self.logins.is_empty() {
                    let text = "jetgate counts requests before it asks for the password";
                    self.wrong::<()>(line.at(), text, "Write this line above \"http-request auth\".");
                }
                continue;
            }
            let start = if line.name() == "redirect" { 0 } else { 1 };
            let action = line.words.get(start).map_or("", |word| &*word.text);
            let words = line.words.get(start + 1..).unwrap_or_default();
            let read = match action {
                "redirect" => self.redirect(line, words),
                "deny" => self.says(line, words, "403"),
                "return" => self.says(line, words, "200"),
                "add-header" | "del-header" | "set-header" => {
                    self.change(line);
                    continue;
                }
                _ if is_move(line) => {
                    self.keep();
                    self.settle(&mut out);
                    self.move_on(line);
                    continue;
                }
                _ => {
                    self.sites.no_answer(line);
                    None
                }
            };
            let Some((answer, condition)) = read else { continue };
            match self.when(condition, action) {
                Some(Some(tests)) => out.push(Answer { tests, line: answer }),
                Some(None) => self.sites.note(line.at(), UNREACHED, &text(line)),
                None => {}
            }
        }
        if self.is_moved {
            self.settle(&mut out);
        }
        out
    }

    /// Reads a line that asks for a password. A login for all requests stands beside the answers, any other one among them.
    fn login(&mut self, line: &'a Line) -> Option<Answer> {
        let (login, condition) = self.sites.login(self.part, line)?;
        let Some(tests) = self.when(&condition, "auth")? else {
            self.sites.note(line.at(), UNREACHED, &text(line));
            return None;
        };
        if self.is_moved && tests.iter().any(Test::is_on_path) {
            return self.moved(line.at(), FIRST);
        }
        if !self.is_apart(&tests) {
            return self.wrong(line.at(), TWICE, ONCE);
        }
        self.logins.push(tests.clone());
        if tests.is_empty() {
            self.login = Some(login);
            return None;
        }
        Some(Answer { tests, line: login })
    }

    /// Is it certain that no request with this condition has to say a password first?
    fn is_apart(&self, tests: &[Test]) -> bool {
        self.logins.iter().all(|login| !self.is_moved && Test::are_apart(login, tests))
    }

    /// Puts these answers among the steps that change the path, each where the path is the one that it asks for. The first one
    /// that holds ends the steps.
    fn settle(&mut self, answers: &mut Vec<Answer>) {
        let (asked, always): (Vec<_>, _) = mem::take(answers).into_iter().partition(|answer| !answer.tests.is_empty());
        *answers = always;
        for Answer { tests, line } in asked {
            self.sets.extend(under(&line.words[0].clone(), &tests, vec![line]));
        }
    }

    fn monitor(&mut self, line: &Line) -> Option<Answer> {
        let is_path = |word: &&Word| word.text.starts_with('/') && !word.text.contains('?');
        let Some(path) = line.words.get(1).filter(is_path) else {
            return self.wrong(line.at(), "\"monitor-uri\" needs a path, without a query", "Write one, such as monitor-uri /health");
        };
        let tests = vec![self.path_is(path)?];
        Some(Answer { tests, line: make(line, "respond", vec![word(path, "200")]) })
    }

    fn unread<T>(&mut self, from: &Word, name: &str, what: &str) -> Option<T> {
        self.sites.not_read(from.at, name, Some(what));
        None
    }

    /// Our line for a redirect, and the condition behind it.
    fn redirect<'w>(&mut self, line: &Line, mut words: &'w [Word]) -> Option<(Line, &'w [Word])> {
        let (mut code, mut to, mut uri) = ("302", None, "{uri}");
        while let Some((option, rest)) = words.split_first() {
            words = match (&*option.text, rest.split_first()) {
                ("if" | "unless", _) => break,
                ("scheme" | "prefix" | "location", Some((address, rest))) => {
                    to = Some((&*option.text, address));
                    rest
                }
                ("code", Some((new, rest))) => {
                    if !is_in(" 301 302 303 307 308 ", &new.text) {
                        let text = format!("\"{}\" is no code of a redirect", new.text);
                        return self.wrong(new.at, text, "Write 301, 302, 303, 307 or 308");
                    }
                    code = &new.text;
                    rest
                }
                ("drop-query", _) => {
                    uri = "{path}";
                    rest
                }
                (other, _) => return self.unread(option, &format!("{} {other}", name(line)), REDIRECTS),
            };
        }
        let Some((kind, from)) = to else {
            let what = "Write one of these behind it: scheme https, prefix https://www.example.com or location /new";
            return self.wrong(line.at(), "this redirect leads nowhere", what);
        };
        if self.is_moved && kind != "location" && uri == "{uri}" {
            let again = "Write \"http-request redirect\" before the line that changes the path.";
            return self.moved(line.at(), if line.name() == "redirect" { again } else { FIRST });
        }
        let text = self.address_of(line, from)?;
        let address = match kind {
            "scheme" => format!("{text}://{{host}}{uri}"),
            "prefix" if text == "/" => uri.to_owned(),
            "prefix" => text + uri,
            _ => text,
        };
        Some((make(line, "redirect", vec![word(from, code), word(from, address)]), words))
    }

    /// An address in our language. HAProxy reads values such as %[path] only behind "http-request".
    fn address_of(&mut self, line: &Line, from: &Word) -> Option<String> {
        if line.name() == "redirect" {
            if from.text.contains("%[") {
                let text = "a line \"redirect\" has no values such as %[path], and HAProxy sends these signs as they stand";
                return self.wrong(from.at, text, "Write \"http-request redirect\" in its place, which reads them.");
            }
            return Some(plain(&from.text));
        }
        self.filled(from, false)
    }

    /// A text with values of HAProxy in our language, for a header or for an address.
    pub fn filled(&mut self, from: &Word, is_header: bool) -> Option<String> {
        let (mut out, mut rest) = (String::new(), &*from.text);
        while let Some((text, more)) = rest.split_once('%') {
            out += &plain(text);
            rest = if let Some(more) = more.strip_prefix('%') {
                out.push('%');
                more
            } else if let Some((what, more)) = more.strip_prefix('[').and_then(|more| more.split_once(']')) {
                out += &self.value_of(from, what, is_header)?;
                more
            } else {
                let (name, more) = more.split_at(more.find(|sign: char| !sign.is_ascii_alphanumeric()).unwrap_or(more.len()));
                let Some((_, what)) = SHORT.iter().find(|(short, _)| *short == name) else {
                    let name = if name.is_empty() { more.split(' ').next().unwrap_or_default() } else { name };
                    return self.unread(from, &format!("%{name}"), VALUES);
                };
                out += &self.value_of(from, what, is_header)?;
                more
            };
        }
        Some(out + &plain(rest))
    }

    /// Our value for what stands in %[...].
    fn value_of(&mut self, from: &Word, what: &str, is_header: bool) -> Option<String> {
        if let Some(name) = self.changed(what) {
            return self.too_late(from.at, name, "Write here what that line sets, in place of the header.");
        }
        if self.is_late && asks_for_path(what) || self.is_moved && matches!(what, "pathq" | "url") {
            return self.moved(from.at, FIRST);
        }
        let (whole, (fetch, name)) = (format!("%[{what}]"), parted(what));
        let value = match (fetch, name) {
            ("src", "") => return self.visitor(from.at).map(str::to_owned),
            ("src_port", "") => self.port,
            ("dst", "") => Some("{front.address}"),
            ("dst_port", "") => Some("{front.port}"),
            ("hostname", "") => Some("{server.name}"),
            ("method", "") => Some("{method}"),
            ("query", "") => Some("{query}"),
            ("capture.req.uri" | "pathq" | "url", "") => Some("{uri}"),
            ("ssl_fc_sni", "") => Some("{tls.name}"),
            ("path", "") => {
                if is_header {
                    self.sites.note(from.at, DECODED, &whole);
                }
                Some("{path}")
            }
            ("unique-id" | "uuid", "") => {
                self.sites.note(from.at, NUMBER, &whole);
                Some("{id}")
            }
            // An application gets the name with its port, as the visitor sent it.
            ("hdr" | "req.hdr" | "req.fhdr", _) if is_header && name.eq_ignore_ascii_case("host") => Some("{header.host}"),
            ("hdr" | "req.hdr", _) if is_in(LISTS, &name.to_ascii_lowercase()) => {
                let text = format!("HAProxy takes only what stands behind the last comma of \"{name}\" here");
                return self.wrong(from.at, text, &format!("Write %[req.fhdr({name})] if the whole header is meant."));
            }
            ("hdr" | "req.hdr" | "req.fhdr", _) => return ours("hdr", name).or_else(|| self.unread(from, &whole, VALUES)),
            ("ssl_fc", "") => return self.unread(from, &whole, SECURE),
            _ => None,
        };
        value.map(str::to_owned).or_else(|| self.unread(from, &whole, VALUES))
    }

    /// Our line for "deny" and "return" of "http-request", which have the status USUAL without another one, and the
    /// condition behind it.
    fn says<'w>(&mut self, line: &Line, mut words: &'w [Word], usual: &str) -> Option<(Line, &'w [Word])> {
        let (mut status, mut text) = (word(&line.words[0], usual), None);
        while let Some((option, rest)) = words.split_first() {
            words = match (&*option.text, rest.split_first()) {
                ("if" | "unless", _) => break,
                ("deny_status" | "status", Some((new, rest))) => {
                    if !matches!(new.text.parse::<u16>(), Ok(200..=299 | 400..=599)) {
                        let text = format!("\"{}\" is no status for this answer", new.text);
                        let what = "Write a number from 200 to 299 or from 400 to 599, and \"http-request redirect\" for a redirect";
                        return self.wrong(new.at, text, what);
                    }
                    status = word(new, &*new.text);
                    rest
                }
                ("content-type", Some((kind, rest))) if is_plain_text(&kind.text) => rest,
                ("content-type", Some((kind, _))) => {
                    return self.unread(kind, &format!("{} content-type {}", name(line), kind.text), SAYS);
                }
                ("string", Some((new, rest))) => {
                    text = Some(word(new, plain(&new.text)));
                    rest
                }
                (other, _) => return self.unread(option, &format!("{} {other}", name(line)), SAYS),
            };
        }
        let text = text.filter(|text| !text.text.is_empty());
        Some((make(line, "respond", [status].into_iter().chain(text).collect()), words))
    }
}
