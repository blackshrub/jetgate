//! What HAProxy changes in the headers of an answer before the visitor gets it: first the lines of the backend, then those
//! of the frontend, each in their order.
use super::{
    answers::{is_answer, text},
    conditions::{Reader, UNREACHED},
    headers::{CONNECTION, Change, is_change},
    is_in,
    lists::CONNECTIONS,
    paths::is_move,
    sites::Part,
};
use crate::{
    nginx::{make, word},
    tree::Line,
};
use std::{mem, ptr};

const FIXED: &str = "Write a fixed text or a value of the request, or let the application set the whole header.";
const ALWAYS: &str = "Take the condition out if every answer may have the header, or let the application set it.";
const WHOLE: &str = "Write lines with the whole value in place of both: http-response set-header X-Shop 1";
const BASE: &str = "Write a line without a condition above this one, or use add-header: http-response set-header X-Shop 0";
const TOLD: &str = "jetgate tells browsers about HTTP/3 by itself, without these lines";
const EVERY: &str = "The answers of jetgate itself, such as a redirect, have these headers too";
const FORGOTTEN: &str = "HAProxy no longer knows the path and the headers of a request when its answer comes, so these lines did \
                         nothing there. Here they count";

/// Is this a line about what the servers answer?
pub(super) fn is_reply(line: &Line) -> bool {
    matches!(line.name(), "http-response" | "http-after-response")
}

/// The flags that a line adds to every cookie, such as http-response replace-header Set-Cookie (.*) "\1; Secure".
pub(super) fn cookie_flags(line: &Line) -> Option<Vec<&'static str>> {
    let words: Vec<&str> = line.words.iter().map(|word| &*word.text).collect();
    let ["http-response", "replace-header", name, "(.*)" | "^(.*)" | "(.*)$" | "^(.*)$", value] = words[..] else { return None };
    let added = value.strip_prefix("\\1")?.strip_prefix(';').filter(|_| name.eq_ignore_ascii_case("set-cookie"))?;
    let flag = |text: &str| {
        Some(match &*text.trim().to_ascii_lowercase() {
            "secure" => "secure",
            "httponly" => "http-only",
            "samesite=lax" => "same-site lax",
            "samesite=none" => "same-site none",
            "samesite=strict" => "same-site strict",
            _ => return None,
        })
    };
    added.split(';').map(flag).collect()
}

/// Does a fetch of HAProxy ask for something in the answer?
fn asks_for_answer(fetch: &str) -> bool {
    ["capture.res.", "res.", "resp_", "scook", "shdr", "status"].iter().any(|name| fetch.starts_with(name))
}

/// Does it ask for something in the request that HAProxy has forgotten by then?
fn is_forgotten(fetch: &str) -> bool {
    ["base", "cook", "hdr", "path", "query", "req.", "url"].iter().any(|name| fetch.starts_with(name))
}

impl Change<'_> {
    fn is_added(&self) -> bool {
        self.line.words[1].text == "add-header"
    }

    /// Does nothing count that another line did to this header before?
    fn is_final(&self) -> bool {
        self.tests.is_empty() && !self.is_added()
    }

    /// Our line for the header of an answer, with this sign and value.
    fn reply(&self, sign: &str, value: Option<String>) -> Line {
        let name = &self.line.words[2];
        let value = value.map(|value| word(name, value));
        make(self.line, "header", [word(name, format!("{sign}{}", name.text))].into_iter().chain(value).collect())
    }
}

impl<'s, 'a> Reader<'s, 'a> {
    /// The lines for the headers of answers in a block that leads to this backend. Without one only jetgate itself answers, and
    /// HAProxy has "http-after-response" for that.
    pub fn replies(&mut self, to: Option<&'s Part<'a>>) -> Vec<Line> {
        let part = self.part;
        let kinds = if to.is_some() { &["http-response", "http-after-response"][..] } else { &["http-after-response"] };
        let to = to.filter(|to| !ptr::eq(*to, part)).into_iter().chain([part]);
        let mut all = Vec::new();
        for &kind in kinds {
            for from in to.clone() {
                let new = self.replies_of(from, kind);
                let has_answers = || part.own.iter().any(|line| is_answer(line) && !is_change(line) && !is_move(line));
                if ptr::eq(from, part) && kind == "http-response" && has_answers() {
                    let always = new.iter().filter(|change| change.tests.is_empty());
                    always.for_each(|change| self.sites.note(change.line.at(), EVERY, &text(change.line)));
                }
                all.extend(new);
            }
        }
        let (mut names, mut out) = (Vec::<String>::new(), Vec::new());
        for name in all.iter().map(|change| change.name().to_ascii_lowercase()) {
            if !names.contains(&name) {
                let own: Vec<&Change> = all.iter().filter(|change| change.name().eq_ignore_ascii_case(&name)).collect();
                // What stands before a line that sets the header in any case has no effect.
                let first = own.iter().rposition(|change| change.is_final()).unwrap_or(0);
                out.extend(self.replies_for(&name, &own[first..]).unwrap_or_default());
                names.push(name);
            }
        }
        let flags: Vec<(&Line, &str)> = to
            .flat_map(|part| part.own)
            .filter_map(|line| Some((line, cookie_flags(line)?)))
            .flat_map(|(line, flags)| flags.into_iter().map(move |flag| (line, flag)))
            .collect();
        if let Some((line, _)) = flags.first() {
            let mut words = vec!["flags", "*"];
            for (_, flag) in &flags {
                // Of two values for SameSite the first one stays.
                if !words.iter().any(|word| word.split(' ').next() == flag.split(' ').next()) {
                    words.push(flag);
                }
            }
            let words = words.iter().flat_map(|word| word.split(' ')).map(|text| word(&line.words[0], text)).collect();
            out.push(make(line, "app-cookie", words));
        }
        out
    }

    /// The lines for one header after these changes. A block with a line "header" would need all other lines of the site as
    /// well, so a condition is about a value. Without a text in it, nothing is added.
    fn replies_for(&mut self, name: &str, changes: &[&Change<'a>]) -> Option<Vec<Line>> {
        let (sets, adds) = changes.split_at(changes.iter().position(|change| change.is_added()).unwrap_or(changes.len()));
        if let Some(late) = adds.iter().find(|change| !change.is_added()) {
            let text = format!("a line before this one adds to the header \"{}\", and here it would be lost in any case", late.name());
            return self.wrong(late.line.at(), text, WHOLE);
        }
        let mut out = Vec::new();
        match sets {
            [] => {}
            [one] if one.is_final() && one.line.words[1].text == "del-header" => out.push(one.reply("-", None)),
            [one] if one.is_final() => out.push(one.reply("", Some(one.value.clone()))),
            [first, .., last] | [first @ last] => {
                if !first.tests.is_empty() {
                    let name = first.name();
                    let text = format!("the header \"{name}\" of the application can only change here for all requests, or for none");
                    return self.wrong(first.line.at(), text, BASE);
                }
                let values = sets.iter().map(|change| (change.tests.clone(), change.value.clone())).collect();
                out.push(last.reply("", Some(self.value_from(&first.line.words[0], name, values))));
            }
        }
        for add in adds {
            let value = match &add.tests[..] {
                [] => add.value.clone(),
                tests => self.value_from(&add.line.words[0], name, vec![(tests.to_vec(), add.value.clone())]),
            };
            out.push(add.reply("+", Some(value)));
        }
        Some(out)
    }

    /// What the lines of a part change in the headers of answers.
    fn replies_of(&mut self, to: &'s Part<'a>, kind: &str) -> Vec<Change<'a>> {
        let part = mem::replace(&mut self.part, to);
        // An acl counts only in the part where it stands.
        let known = (!ptr::eq(to, part)).then(|| mem::take(&mut self.known));
        let out = to.own.iter().filter(|line| line.name() == kind).filter_map(|line| self.read_reply(line)).collect();
        self.part = part;
        if let Some(known) = known {
            self.known = known;
        }
        out
    }

    /// Reads a line that changes a header of an answer. For the others there is a problem already.
    fn read_reply(&mut self, line: &'a Line) -> Option<Change<'a>> {
        line.words.get(1).filter(|word| is_in(" add-header del-header set-header ", &word.text))?;
        let mut values = line.words.iter().flat_map(|word| word.text.split("%[").skip(1));
        // In a value, "hdr" means the answer here.
        if let Some(value) = values.find(|value| asks_for_answer(value) || value.starts_with("hdr(")) {
            let value = value.split(']').next().unwrap_or(value);
            let text = format!("\"%[{value}]\" stands for something in the answer, and a value can only come from the request here");
            return self.wrong(line.at(), text, FIXED);
        }
        let (value, condition) = self.new_value(line)?;
        if let Some(fetch) = self.find_asked(condition, |fetch| asks_for_answer(fetch).then(|| fetch.to_owned())) {
            let text = format!("\"{fetch}\" asks for something in the answer, and a condition can only ask for the request here");
            return self.wrong(line.at(), text, ALWAYS);
        }
        let name = line.words[2].text.to_ascii_lowercase();
        let known = [(CONNECTION, CONNECTIONS), (" alt-svc ", TOLD)];
        if let Some((_, note)) = known.iter().find(|(names, _)| is_in(names, &name)) {
            self.sites.note(line.at(), note, &text(line));
            return None;
        }
        let is_new = self.find_asked(condition, |fetch| is_forgotten(fetch).then_some(())).is_some();
        let Some(tests) = self.when(condition, &format!("answer {name}"))? else {
            self.sites.note(line.at(), UNREACHED, &text(line));
            return None;
        };
        if is_new {
            self.sites.note(line.at(), FORGOTTEN, &text(line));
        }
        Some(Change { line, value, tests })
    }
}
