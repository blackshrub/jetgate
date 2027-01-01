//! What HAProxy changes in the path and the query of a request before an application gets it: first the lines of the
//! frontend, so that all that follows sees the new path, then those of the backend that was chosen.
use super::{
    answers::text,
    conditions::{Reader, UNREACHED, under},
    is_in,
    sites::Part,
};
use crate::{
    nginx::{make, word},
    tree::{At, Line, Word},
};
use std::{mem, ptr};

const ACTIONS: &str = " replace-path replace-pathq replace-uri set-path set-pathq set-query set-uri ";
const LINE: &str = "Write it behind the name: http-request set-path /new, or http-request replace-path ^/old/(.*) /new/\\1";
const SIGNS: &str = "Write the sign itself, such as a space in quotes in place of %20.";
const QUERY: &str = "Write the query without it into a line of its own: http-request set-query a=1";
const WHOLE: &str = "Write \"http-request set-path\" with %[path] in its place. The query stays as it is.";
const HOST: &str = "Write the path alone, and the name into a line of its own: http-request set-header Host shop.example.com";
const ALONE: &str = "Write \"http-request replace-path\" in its place, which leaves the query as it is.";
const PARTS: &str = "Write \\1 to \\9 for the parts that the pattern finds, and every other sign without a backslash.";
/// What helps a line that asks for the path from before.
pub(super) const FIRST: &str = "Put this line before the one that changes the path.";
const ALL: &str = "HAProxy leaves requests over HTTP/2 as they are here, because their address begins with https://, and jetgate \
                   changes them as well";
const SLASH: &str = "An application gets / in place of %2F, because the signs of a path are read before it changes";
/// What the backends of a frontend change in the path.
pub(super) struct Moves {
    /// The backend that gets what no condition takes.
    pub usual: Option<String>,
    /// The steps of each backend that has some.
    pub steps: Vec<(String, Vec<Line>)>,
}

/// Is this a line that changes the path or the query of a request?
pub(super) fn is_move(line: &Line) -> bool {
    line.name() == "http-request" && line.words.get(1).is_some_and(|word| is_in(ACTIONS, &word.text))
}

/// Does a fetch of HAProxy ask for something that such a line changes?
pub(super) fn asks_for_path(fetch: &str) -> bool {
    ["base", "path", "query", "url"].iter().any(|name| fetch.starts_with(name))
}

/// Does a text of ours have something in it that such a line changes? {uri} always is what the visitor sent.
pub(super) fn has_path(text: &str) -> bool {
    text.contains("{path}") || text.contains("{path.raw}") || text.contains("{query")
}

/// A text for "replace-path" with our names for the parts that the pattern finds, if no other sign has a backslash.
fn with_parts(text: &str) -> Option<String> {
    let (mut out, mut signs) = (String::new(), text.chars());
    while let Some(sign) = signs.next() {
        if sign != '\\' {
            out.push(sign);
            continue;
        }
        match signs.next()? {
            // This one is ours.
            '{' => out.push_str("\\{"),
            number if number.is_ascii_digit() => out.extend(['{', number, '}']),
            _ => return None,
        }
    }
    Some(out)
}

/// Does a pattern for the path with its query find its place in the path, and does the text end with all that follows?
/// Then the query stays, as it does with a pattern for the path alone.
fn keeps_query(pattern: &str, text: &str) -> bool {
    let Some(start) = pattern.strip_suffix('$').unwrap_or(pattern).strip_suffix("(.*)") else { return false };
    let start = start.replace("\\.", "");
    let is_plain = |sign: char| sign.is_ascii_alphanumeric() || "/-_^()?*+".contains(sign);
    let rest = format!("\\{}", start.matches('(').count() + 1);
    let is_last = text.strip_suffix(&*rest).is_some_and(|text| !text.contains(&*rest));
    is_last && !start.contains("(?") && start.chars().all(is_plain)
}

impl<'s, 'a> Reader<'s, 'a> {
    /// The path is not the one any more that this line asks for.
    pub fn moved<T>(&mut self, at: At, what: &str) -> Option<T> {
        self.wrong(at, "a line before this one changes the path, and jetgate asks here for what the visitor sent", what)
    }

    /// Reads a line that changes the path. All that asks for the path from before has to stand above it.
    pub fn move_on(&mut self, line: &'a Line) {
        let count = if line.words[1].text.starts_with("replace") { 4 } else { 3 };
        let Some((words, condition)) = line.words.split_at_checked(count) else {
            self.wrong::<()>(line.at(), "this line does not say what comes in place of the path", LINE);
            return;
        };
        let Some(new) = self.new_path(line, words) else { return };
        let asked = self.asked.clone();
        match self.when(condition, &words[1].text) {
            Some(Some(tests)) => {
                let mut lines = Vec::new();
                if count == 4 || has_path(&new[1].text) {
                    self.sites.note(line.at(), SLASH, &text(line));
                    lines.extend(Self::guard(&words[0], &asked));
                }
                lines.push(make(line, "rewrite", new));
                self.sets.extend(under(&words[0], &tests, lines));
                self.forget();
                self.is_moved = true;
            }
            Some(None) => self.sites.note(line.at(), UNREACHED, &text(line)),
            None => {}
        }
    }

    /// What stands behind our "rewrite" for a line with these words. HAProxy looks for a pattern anywhere, and puts the
    /// text in place of the whole path.
    fn new_path(&mut self, line: &Line, words: &[Word]) -> Option<Vec<Word>> {
        let (action, theirs, last) = (&*words[1].text, &words[2], &words[words.len() - 1]);
        let (is_query, has_pattern) = (action == "set-query", words.len() == 4);
        if !is_query && last.text.contains("://") {
            return self.wrong(last.at, "jetgate does not change the host together with the path", HOST);
        }
        if last.text.contains('?') {
            return self.wrong(last.at, "this text has a question mark in it, which begins a query", QUERY);
        }
        if has_pattern && action != "replace-path" && !keeps_query(&theirs.text, &last.text) {
            return self.wrong(theirs.at, "this pattern may find something in the query as well", ALONE);
        }
        let mut new = self.filled(last, false)?;
        if has_pattern {
            let Some(text) = with_parts(&new) else {
                return self.wrong(last.at, "this text has a sign behind a backslash that is no number", PARTS);
            };
            new = text;
        }
        if is_query {
            return Some(vec![word(last, "^"), word(last, format!("{{path}}?{new}?")), word(last, "go-on")]);
        }
        if new.contains("{uri}") || new.contains("{query}") {
            return self.wrong(last.at, "this text puts the query into the path", WHOLE);
        }
        if !new.starts_with(['/', '{']) {
            let what = "Let it begin with a slash, such as /new";
            return self.wrong(last.at, format!("\"{}\" is no path", last.text), what);
        }
        let pattern = if has_pattern { &*theirs.text } else { "^" };
        for (at, text) in [(theirs.at, pattern), (last.at, &*new)] {
            if text.contains('%') {
                return self.wrong(at, "signs such as %20 are read before a path is changed", SIGNS);
            }
        }
        if action == "replace-uri" && theirs.text.starts_with("^/") {
            self.sites.note(line.at(), ALL, &text(line));
        }
        if matches!(action, "set-pathq" | "set-uri") {
            // This takes the query of the visitor away.
            new.push('?');
        }
        Some(vec![word(theirs, pattern), word(last, new), word(last, "go-on")])
    }

    /// The steps of each backend that changes the path or chooses a server. They count only for the requests that it gets.
    pub fn moves(&mut self, ways: &[(&Line, &'s Part<'a>)]) -> Vec<(String, Vec<Line>)> {
        let (part, mut out) = (self.part, Vec::<(String, Vec<Line>)>::new());
        for &(_, to) in ways {
            if out.iter().any(|(name, _)| *name == to.name()) {
                continue;
            }
            // An acl counts only in the part where it stands, and a value only in the block that makes it.
            let (known, sets) = (mem::take(&mut self.known), mem::take(&mut self.sets));
            self.part = to;
            if !ptr::eq(to, part) {
                if let Some(answer) = self.no_stats(to) {
                    let from = answer.line.words[0].clone();
                    self.sets.extend(under(&from, &answer.tests, vec![answer.line]));
                }
                to.own.iter().filter(|line| is_move(line)).for_each(|line| self.move_on(line));
            }
            let picks = self.picks();
            self.forget();
            (self.part, self.known) = (part, known);
            let mut steps = mem::replace(&mut self.sets, sets);
            steps.extend(picks);
            if !steps.is_empty() {
                out.push((to.name().to_owned(), steps));
            }
        }
        out
    }
}
