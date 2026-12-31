//! Reads the configuration of HAProxy, and says the same in our language.
use crate::texts::is_in;
use crate::{
    behind, load,
    nginx::Translated,
    tree::{At, Fix, Line, Problem, SKIP, Sources, Word},
};
use std::{collections::HashMap, env, path::Path};

mod answers;
mod binds;
pub(crate) mod conditions;
mod headers;
mod lists;
mod logins;
mod paths;
mod picks;
mod replies;
mod servers;
mod sites;
mod tables;
mod tcp;

/// The file that a folder of HAProxy begins with.
pub const MAIN: &str = "haproxy.cfg";

/// The words that begin a part of the file.
const PARTS: &str = " global defaults frontend backend listen acme cache crt-store fcgi-app http-errors log-forward log-profile \
                     mailers peers program resolvers ring traces userlist ";

/// The first line of such a file begins a part, and there are no braces and semicolons around it.
pub fn is_haproxy(path: &Path, text: &str) -> bool {
    let first = text.lines().map(str::trim).find(|line| !line.is_empty() && !line.starts_with('#')).unwrap_or("");
    let mut words = first.split_whitespace();
    let is_part = match words.next() {
        Some("global" | "defaults") => true,
        Some("frontend" | "backend" | "listen" | "peers" | "resolvers" | "userlist") => {
            words.next().is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphabetic()))
        }
        _ => false,
    };
    is_part && !first.ends_with(['{', ';']) || path.file_name().is_some_and(|name| name == MAIN)
}

/// What stands for `$NAME`, `${NAME}` or `${NAME-another text}`, and how long that is. Without a value, the name comes back.
fn variable(text: &str, values: &HashMap<String, String>) -> Result<(String, usize), (String, usize)> {
    let (inner, length) = match text.strip_prefix("${").and_then(|rest| rest.split_once('}')) {
        Some((inner, _)) => (inner, inner.len() + 3),
        None => {
            let name = &text[1..];
            let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(name.len());
            (&name[..end], end + 1)
        }
    };
    let (name, other) = inner.split_once('-').map_or((inner, None), |(name, other)| (name, Some(other)));
    let name = name.trim_end_matches("[*]");
    let value = values.get(name).cloned().or_else(|| env::var(name).ok()).or_else(|| other.map(str::to_owned));
    value.map(|value| (value, length)).ok_or_else(|| (name.to_owned(), length))
}

/// Splits a line into its words. Variables have a value only between double quotes.
fn split(text: &str, line: At, values: &HashMap<String, String>) -> Result<Vec<Word>, Problem> {
    let here = |start: usize, end: usize| At { column: start as u32, length: (end - start).max(1) as u32, ..line };
    let mut words = Vec::new();
    // The word that is open now, and the quote.
    let (mut open, mut quote) = (None::<(usize, Word)>, None::<(char, usize)>);
    let mut letters = text.char_indices().peekable();
    while let Some((at, letter)) = letters.next() {
        if quote.is_none() && (letter == '#' || letter.is_whitespace()) {
            if let Some((start, word)) = open.take() {
                words.push(Word { at: here(start, at), ..word });
            }
            if letter == '#' {
                return Ok(words);
            }
            continue;
        }
        let (_, word) = open.get_or_insert_with(|| (at, Word::default()));
        match (letter, quote) {
            ('"' | '\'', None) => (word.quoted, quote) = (true, Some((letter, at))),
            ('"' | '\'', Some((first, _))) if first == letter => quote = None,
            (_, Some(('\'', _))) => word.text.push(letter),
            ('\\', _) => {
                let means = match letters.peek().map(|&(_, next)| next) {
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some(same @ (' ' | '\\' | '#' | '\'' | '"' | '$')) => same,
                    _ => {
                        word.text.push('\\');
                        continue;
                    }
                };
                word.text.push(means);
                letters.next();
            }
            ('$', Some(_)) => {
                let (value, length) = variable(&text[at..], values).map_err(|(name, length)| {
                    let what = format!("Write its value into the part \"global\", above this line: setenv {name} VALUE");
                    Problem::new(here(at, at + length), format!("the variable \"{name}\" has no value here"), Fix::Do(what))
                })?;
                word.text.push_str(&value);
                while letters.peek().is_some_and(|&(next, _)| next < at + length) {
                    letters.next();
                }
            }
            _ => word.text.push(letter),
        }
    }
    if let Some((_, at)) = quote {
        let what = "Write the same quote behind the text, or \\ before this one if it belongs to the text.";
        return Err(Problem::new(here(at, at + 1), "the text behind this quote has no end", Fix::Do(what.to_owned())));
    }
    words.extend(open.map(|(start, word)| Word { at: here(start, text.len()), ..word }));
    Ok(words)
}

/// The parts of a file, each with its lines in a block.
pub fn parse(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    let (mut parts, mut values) = (Vec::<Line>::new(), HashMap::new());
    // The remark "jetgate: skip" stands above a line or a whole part that only HAProxy needs.
    let (mut skips, mut skips_part) = (false, false);
    for (number, text) in sources.text(file).lines().enumerate() {
        let at = At { file, line: number as u32 + 1, column: 0, length: text.trim_end().len() as u32 };
        let Some(first) = text.split_whitespace().next() else { continue };
        if first.starts_with('#') {
            skips |= text.trim().trim_start_matches('#').trim() == SKIP;
            continue;
        }
        let (is_skipped, is_part) = (std::mem::take(&mut skips), is_in(PARTS, first));
        if is_part {
            skips_part = is_skipped;
        }
        if is_skipped || skips_part {
            let words = text.split_whitespace().map(|word| Word { text: word.to_owned(), at, ..Word::default() }).collect();
            sources.leave_out(&Line { words, ..Line::default() }, "http-request deny or http-request auth");
            continue;
        }
        if matches!(first, ".if" | ".elif" | ".else" | ".endif") {
            let what = "Keep the lines that count on this machine, and take out the others together with .if and .endif.";
            return Err(Problem::new(at, "jetgate does not read conditions around the lines of HAProxy", Fix::Do(what.to_owned())));
        }
        if first.starts_with('.') {
            continue;
        }
        let line = Line { words: split(text, at, &values)?, ..Line::default() };
        if is_part {
            parts.push(line.with_block(Vec::new()));
            continue;
        }
        let Some(part) = parts.last_mut() else {
            let what = "Write it below global, defaults, frontend, backend or listen.";
            return Err(Problem::new(at, "this line belongs to no part of the file", Fix::Do(what.to_owned())));
        };
        if let ("global", [word, name, value]) = (part.name(), &line.words[..]) {
            let has_value = values.contains_key(&name.text) || env::var_os(&name.text).is_some();
            if word.text == "setenv" || word.text == "presetenv" && !has_value {
                values.insert(name.text.clone(), value.text.clone());
            }
        }
        part.block.get_or_insert_with(Vec::new).push(line);
    }
    Ok(parts)
}

pub fn read(sources: &mut Sources, path: &Path) -> Result<Vec<Line>, Problem> {
    let file = sources.read(path).map_err(|why| load::cannot_read(At::default(), path, why))?;
    parse(sources, file)
}

/// Says in our language what the parts say.
pub fn translate(parts: &[Line]) -> Translated {
    let mut new = sites::translate(parts);
    behind::check(behind::HAPROXY, parts, &mut new.problems);
    new
}
