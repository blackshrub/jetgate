//! "handle_errors": what visitors see instead of an error.

use super::Sites;
use crate::tree::{Line, Word};
use plain::named::{is_dir, is_file};
use std::path::Path;

/// The errors that a server answers with by itself. A block without a status is for all of them.
const USUAL: &[(u16, &str)] = &[
    (400, "Bad Request"),
    (401, "Unauthorized"),
    (403, "Forbidden"),
    (404, "Not Found"),
    (405, "Method Not Allowed"),
    (410, "Gone"),
    (413, "Request Entity Too Large"),
    (429, "Too Many Requests"),
    (500, "Internal Server Error"),
    (502, "Bad Gateway"),
    (503, "Service Unavailable"),
    (504, "Gateway Timeout"),
];

const CODE: [&str; 2] = ["{err.status_code}", "{http.error.status_code}"];
const TEXT: [&str; 2] = ["{err.status_text}", "{http.error.status_text}"];

enum Shown {
    /// A page, and its folder if that is not the one of the site.
    Page(String, Option<String>),
    Answer(Line),
}

impl Shown {
    fn is_like(&self, other: &Self) -> bool {
        let texts = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
        match (self, other) {
            (Self::Page(page, folder), Self::Page(other, others)) => page == other && folder == others,
            (Self::Answer(one), Self::Answer(other)) => texts(one) == texts(other),
            _ => false,
        }
    }
}

/// A text for one error.
fn filled(text: &str, code: u16) -> String {
    let name = USUAL.iter().find(|(known, _)| *known == code).map_or("", |(_, name)| name);
    let text = CODE.iter().fold(text.to_owned(), |text, place| text.replace(place, &code.to_string()));
    TEXT.iter().fold(text, |text, place| text.replace(place, name))
}

/// Whether an expression such as `{err.status_code} in [404, 410]` is true for this error. None if it asks for something else.
fn is_for(text: &str, code: u16) -> Option<bool> {
    let one = |text: &str| {
        let rest = CODE.iter().find_map(|place| text.trim().strip_prefix(place))?.trim_start();
        let number = |text: &str| text.trim().parse::<u16>().ok();
        if let Some(list) = rest.strip_prefix("in") {
            let list = list.trim().strip_prefix('[')?.strip_suffix(']')?;
            return Some(list.split(',').map(number).collect::<Option<Vec<_>>>()?.contains(&code));
        }
        let end = rest.find(|c: char| !"=!<>".contains(c))?;
        let other = number(&rest[end..])?;
        match &rest[..end] {
            "==" => Some(code == other),
            "!=" => Some(code != other),
            ">=" => Some(code >= other),
            "<=" => Some(code <= other),
            ">" => Some(code > other),
            "<" => Some(code < other),
            _ => None,
        }
    };
    let all = |text: &str| text.split("&&").map(one).collect::<Option<Vec<_>>>().map(|all| !all.contains(&false));
    text.split("||").map(all).collect::<Option<Vec<_>>>().map(|any| any.contains(&true))
}

fn sends_files(line: &Line) -> bool {
    matches!(line.name(), "file_server" | "php_fastcgi") || line.block.iter().flatten().any(sends_files)
}

impl Sites<'_> {
    /// The lines that name the pages for errors, and the blocks with these pages.
    pub(super) fn errors(&mut self, lines: &[Line]) -> (Vec<Line>, Vec<Line>) {
        let (mut names, mut blocks, mut had) = (Vec::new(), Vec::<Line>::new(), Vec::new());
        let is_whole =
            |line: &&Line| line.name() == "root" && (line.words.len() == 2 || line.words.get(1).is_some_and(|word| word.text == "*"));
        let site = lines.iter().find(is_whole).and_then(|line| line.words.last());
        for line in lines.iter().filter(|line| line.name() == "handle_errors") {
            let site = site.map(|folder| self.path(folder).text);
            let Some(shown) = self.shown(line, lines, site.as_deref(), &mut had) else { continue };
            for (codes, shown) in shown {
                let mut words = vec!["errors".to_owned()];
                words.extend(codes.iter().map(u16::to_string));
                let (name, inside) = match shown {
                    Shown::Page(page, folder) => {
                        let lines =
                            |folder: String| vec![Line::new(line.at(), ["files", &folder]), Line::new(line.at(), ["charset", "utf-8"])];
                        (page, folder.map(lines))
                    }
                    Shown::Answer(answer) => (format!("@error-{}", codes[0]), Some(vec![answer])),
                };
                words.push(name.clone());
                names.push(Line::new(line.at(), words.iter().map(|word| &**word)));
                if let Some(inside) = inside.filter(|_| !blocks.iter().any(|block| block.name() == name)) {
                    blocks.push(Line::new(line.at(), [&*name]).with_block(inside));
                }
            }
        }
        (names, blocks)
    }

    /// What one "handle_errors" shows, and for which errors. Those in `had` have something already.
    fn shown(&mut self, line: &Line, all: &[Line], site: Option<&str>, had: &mut Vec<u16>) -> Option<Vec<(Vec<u16>, Shown)>> {
        let inside = line.block.as_deref().unwrap_or_default();
        let mut named = Vec::new();
        for line in inside.iter().filter(|line| line.name().starts_with('@')) {
            let text = line.words[1..].iter().chain(line.block.iter().flatten().flat_map(|line| &line.words));
            let text = text.map(|word| &*word.text).collect::<Vec<_>>().join(" ");
            named.push((line.name(), text.strip_prefix("expression ").unwrap_or(&text).to_owned()));
        }
        let usual = USUAL.iter().map(|(code, _)| *code);
        let mut codes = Vec::new();
        for word in &line.words[1..] {
            match (word.text.strip_suffix("xx"), word.text.parse::<u16>()) {
                (Some(first @ ("4" | "5")), _) => codes.extend(usual.clone().filter(|code| code.to_string().starts_with(first))),
                (_, Ok(code @ 400..=599)) => codes.push(code),
                _ => {
                    self.wrong(word.at, format!("\"{}\" is not the status of an error", word.text), "Write handle_errors 404 5xx { ... }");
                    return None;
                }
            }
        }
        if line.words.len() == 1 {
            let said = named.iter().flat_map(|(_, text)| text.split(|c: char| !c.is_ascii_digit())).filter_map(|text| text.parse().ok());
            codes.extend(usual.chain(said.filter(|code| (400..600).contains(code))));
        }
        codes.sort_unstable();
        codes.dedup();
        codes.retain(|code| !had.contains(code));
        let (mut out, mut is_usual, mut lost) = (Vec::<(Vec<u16>, Shown)>::new(), false, Vec::new());
        for code in codes {
            had.push(code);
            let mut steps = Vec::new();
            self.steps(code, inside, &named, &mut steps)?;
            let (mut folder, mut page, mut files, mut answer) = (None, None, None, None);
            for (line, words) in steps {
                match (line.name(), words) {
                    ("root", [own]) => _ = folder.get_or_insert_with(|| self.path(own).text),
                    ("rewrite", [to]) => _ = page.get_or_insert_with(|| filled(&to.text, code)),
                    ("file_server", []) if line.block.is_none() => files = files.or(Some(line)),
                    ("respond", _) => answer = answer.or(Some((line, words))),
                    (name, _) => {
                        let fix = "Show a page with \"rewrite\" and \"file_server\", or a text with \"respond\"";
                        self.wrong(line.at(), format!("jetgate does not read this \"{name}\" in \"handle_errors\""), fix);
                        return None;
                    }
                }
            }
            let shown = if let Some((line, words)) = answer {
                if let [text] = words
                    && filled(&text.text, code) == filled("{err.status_code} {err.status_text}", code)
                {
                    is_usual = true;
                    continue;
                }
                Shown::Answer(self.text_for(line, words, code)?)
            } else if let Some(files) = files {
                let Some(page) = page.filter(|page| page.starts_with('/') && !page.contains(['{', '?'])) else {
                    let fix = "Write rewrite * /{err.status_code}.html in the line above";
                    self.wrong(files.at(), "this \"file_server\" needs the address of a page for the error", fix);
                    return None;
                };
                let is_apart = folder.is_some() || !all.iter().any(|line| matches!(line.name(), "file_server" | "php_fastcgi"));
                let folder = folder.or(site.map(str::to_owned));
                if folder.is_none() && !all.iter().filter(|line| line.name() != "handle_errors").any(sends_files) {
                    self.wrong(files.at(), "\"file_server\" has no folder to send files from", "Write root * /var/www in the line above");
                    return None;
                }
                // Without the page the visitor would hear of the missing page, and not of the error.
                if folder.as_ref().is_some_and(|folder| is_dir(Path::new(folder)) && !is_file(&Path::new(folder).join(&page[1..]))) {
                    lost.push(page);
                    continue;
                }
                Shown::Page(page, folder.filter(|_| is_apart))
            } else {
                continue;
            };
            match out.iter_mut().find(|(_, known)| known.is_like(&shown)) {
                Some((codes, _)) => codes.push(code),
                None => out.push((vec![code], shown)),
            }
        }
        if is_usual {
            self.note(line.at(), "jetgate says this without a line: a page for browsers, and one line of text for everybody else");
        }
        if !lost.is_empty() {
            lost.dedup();
            let text = format!("there is no file for {}, so jetgate shows its own page for these errors", lost.join(", "));
            self.said.notes.push(crate::tree::Problem::note(line.at(), text));
        }
        Some(out)
    }

    /// The lines that count for this error, and their words without the matcher.
    fn steps<'l>(&mut self, code: u16, lines: &'l [Line], named: &[(&str, String)], out: &mut Vec<(&'l Line, &'l [Word])>) -> Option<()> {
        let mut is_handled = false;
        for line in lines.iter().filter(|line| !line.name().starts_with('@')) {
            let words = match line.words.get(1).map(|word| &*word.text) {
                Some("*") => &line.words[2..],
                Some(name) if name.starts_with('@') => {
                    match named.iter().find(|(known, _)| *known == name).and_then(|(_, text)| is_for(text, code)) {
                        Some(true) => &line.words[2..],
                        Some(false) => continue,
                        None => {
                            let fix = format!("Write {name} expression {{err.status_code}} == 404");
                            self.wrong(line.words[1].at, "in \"handle_errors\" jetgate reads matchers for the status only", fix);
                            return None;
                        }
                    }
                }
                _ => &line.words[1..],
            };
            match (line.name(), words) {
                ("handle", []) if std::mem::replace(&mut is_handled, true) => {}
                ("handle" | "route", []) => self.steps(code, line.block.as_deref().unwrap_or_default(), named, out)?,
                _ => out.push((line, words)),
            }
        }
        Some(())
    }

    /// The answer of a "respond", with the status of the error if it says none.
    fn text_for(&mut self, line: &Line, words: &[Word], code: u16) -> Option<Line> {
        let fill = |word: &Word| Word { text: filled(&word.text, code), ..word.clone() };
        let mut line = line.clone();
        for word in line.block.iter_mut().flatten().flat_map(|line| &mut line.words) {
            *word = fill(word);
        }
        let mut words: Vec<Word> = words.iter().map(fill).collect();
        let is_status = |word: &Word| word.text.len() == 3 && word.text.parse::<u16>().is_ok();
        if !words.last().is_some_and(is_status) && !line.block.iter().flatten().any(|line| line.name() == "status") {
            words.push(Word { text: code.to_string(), quoted: false, ..line.words[0].clone() });
        }
        self.respond(&line, &words, false)
    }
}
