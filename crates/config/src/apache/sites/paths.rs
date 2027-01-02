//! Which address leads where: redirects, aliases, first pages and error pages.
use super::{Line, Sites, Word, all, proxy::Apps, values};
use crate::{
    nginx::{make, word},
    tree::At,
    value::plain,
};
use plain::named;
use std::path::Path;

/// Signs that mean something in a pattern.
pub(super) const SPECIAL: &str = r"\.+*?()|[]{}^$";

/// A Redirect in any of its forms.
pub(super) struct Redirect<'a> {
    pub(super) code: &'a str,
    pub(super) from: &'a Word,
    pub(super) to: Option<&'a Word>,
    pub(super) is_pattern: bool,
}

/// `permanent`, `302` and their like as a number.
pub(super) fn number(text: &str) -> Option<&str> {
    Some(match &*text.to_ascii_lowercase() {
        "permanent" => "301",
        "temp" => "302",
        "seeother" => "303",
        "gone" => "410",
        _ if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => text,
        _ => return None,
    })
}

/// Nothing if the address is missing where one is needed.
pub(super) fn redirect(line: &Line) -> Option<Redirect<'_>> {
    let mut code = if line.name() == "redirectpermanent" { "301" } else { "302" };
    let mut words = &line.words[1..];
    if let Some(number) = number(&words.first()?.text) {
        (code, words) = (number, &words[1..]);
    }
    let to = words.get(1).filter(|_| code.starts_with('3'));
    let from = words.first().filter(|_| to.is_some() || !code.starts_with('3'))?;
    Some(Redirect { code, from, to, is_pattern: line.name() == "redirectmatch" })
}

/// A path as a pattern.
pub(super) fn quoted(path: &str) -> String {
    path.chars().flat_map(|sign| SPECIAL.contains(sign).then_some('\\').into_iter().chain([sign])).collect()
}

/// `$1` in an address is `{1}` here.
pub(super) fn groups(text: &str) -> String {
    let mut all = String::new();
    let mut rest = text.chars().peekable();
    while let Some(sign) = rest.next() {
        match (sign, rest.peek().copied()) {
            ('$', Some(digit)) if digit.is_ascii_digit() => {
                rest.next();
                all.extend(['{', digit, '}']);
            }
            ('\\', Some(_)) => all.extend(rest.next()),
            ('{' | '}', _) => all.extend(['\\', sign]),
            _ => all.push(sign),
        }
    }
    all
}

/// A pattern that takes all below a beginning is an Alias: its beginning and its folder.
fn beginning(pattern: &str, to: &str) -> Option<(String, String)> {
    let pattern = pattern.strip_prefix('^')?;
    let (from, to) = match pattern.strip_suffix("/(.*)$").or_else(|| pattern.strip_suffix("/(.*)")) {
        Some(from) => (format!("{from}/"), to.strip_suffix("/$1")?),
        None => (pattern.strip_suffix("(/.*)?$")?.to_owned(), to.strip_suffix("$1")?),
    };
    let from = from.replace("\\.", ".");
    (!from.replace('.', "").contains(|sign| SPECIAL.contains(sign)) && !to.contains('$')).then(|| (from, to.to_owned()))
}

pub(super) fn block(head: Vec<Word>, lines: Vec<Line>) -> Line {
    Line { words: head, block: Some(lines), ..Line::default() }
}

impl<'a> Sites<'a> {
    /// A line as the user wrote it.
    pub fn shown(&self, line: &Line) -> String {
        if line.name() == crate::apache::htaccess::FILE {
            return self.sources.path(line.at().file).display().to_string();
        }
        format!("{} {}", self.spelled(line.at()), values(line))
    }

    /// Lines above the sites count for every site, but one word about them is enough.
    pub(super) fn once(&mut self, at: At, text: String, fix: Option<&str>) {
        if self.is_new(&format!("{at:?} {text}")) {
            match fix {
                Some(fix) => self.wrong(at, text, fix),
                None => self.note(at, text),
            }
        }
    }

    /// The first line that fits wins in Apache, so one below a wider one never runs.
    fn is_late(&mut self, place: usize, line: &Line, from: &str, taken: &[(usize, String, &Line)]) -> bool {
        let is_below = |wide: &str| {
            let rest = from.strip_prefix(wide);
            wide == "/" || rest.is_some_and(|rest| wide.ends_with('/') || rest.is_empty() || rest.starts_with('/'))
        };
        let Some((first_place, _, first)) = taken.iter().find(|(_, wide, _)| is_below(wide)) else { return false };
        if *first_place == place {
            let text = format!("\"{}\" never runs: \"{}\" comes first and takes its addresses", self.shown(line), self.shown(first));
            self.once(line.at(), text, None);
        }
        true
    }

    /// The first pages of folders, and the pages for mistakes.
    pub(super) fn pages(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let mut index = Vec::new();
        for line in all(lines, "directoryindex") {
            match &line.words[1..] {
                [one] if one.text.eq_ignore_ascii_case("disabled") => index = vec![word(one, "none")],
                words => {
                    index.retain(|word: &Word| word.text != "none");
                    index.extend(words.iter().map(|from| word(from, plain(&from.text))));
                }
            }
        }
        if let Some(line) = all(lines, "directoryindex").next_back().filter(|_| !index.is_empty()) {
            out.push(make(line, "index", index));
        }
        for line in all(lines, "errordocument") {
            let [_, code, to] = &line.words[..] else {
                let fix = "Write a number and one page, address or text, such as ErrorDocument 404 \"Nothing here\"";
                self.once(line.at(), format!("\"{}\" needs two values", self.shown(line)), Some(fix));
                continue;
            };
            let is_above = !std::ptr::eq(lines, self.main) && all(self.main, "errordocument").any(|line| line.words[1].text == code.text);
            if to.text.contains("%{") {
                let text = format!("jetgate cannot fill in {} here", to.text);
                self.once(to.at, text, Some("Write the text or the address without %{...}, or name a page of the site"));
            } else if code.text == "401" && to.text.contains("://") {
                let text = format!("Apache does not use {} for 401 either, because people could no longer log in", to.text);
                self.once(line.at(), text, None);
            } else if !to.text.eq_ignore_ascii_case("default") {
                out.push(make(line, "errors", vec![word(code, &*code.text), word(to, plain(&to.text))]));
            } else if is_above {
                let text = format!("a page for {} stands above the sites, and one site alone cannot go back to the usual one", code.text);
                self.once(line.at(), text, Some("Write the page above the sites into the sites that want it, and take this line out"));
            }
        }
    }

    /// A redirect as a step, or as the answer of the site if it takes every address.
    fn send(&mut self, line: &Line, redirect: &Redirect) -> Line {
        let Redirect { code, from, to, is_pattern } = *redirect;
        let is_all = from.text == "/" && !is_pattern;
        let start = quoted(&from.text);
        let Some(to) = to else {
            let respond = make(line, "respond", vec![word(from, code)]);
            if is_all {
                return respond;
            }
            let end = if is_pattern || start.ends_with('/') { "" } else { "(/|$)" };
            let pattern = if is_pattern { from.text.clone() } else { format!("^{start}{end}") };
            let test = vec![word(from, "{path}"), word(from, "~"), word(from, pattern)];
            return Line { block: Some(vec![respond]), ..make(line, "if", test) };
        };
        if is_all && !to.text.contains(['?', '#']) {
            let short = to.text.trim_end_matches('/');
            if short == to.text {
                let text = format!(
                    "Apache sends /page to {short}page here, because the address has no / at the end. jetgate sends it to {short}/page"
                );
                self.once(to.at, text, None);
            }
            let code = (code != "301").then(|| word(from, code));
            return make(line, "redirect", code.into_iter().chain([word(to, format!("{}{{uri}}", plain(short)))]).collect());
        }
        let (pattern, mut text) = if is_pattern {
            (from.text.clone(), groups(&to.text))
        } else {
            let rest = if start.ends_with('/') { "(.*)$" } else { "(/.*)?$" };
            (format!("^{start}{rest}"), format!("{}{{1}}", plain(&to.text)))
        };
        // An address with a query of its own does not get the one of the visitor.
        if to.text.contains('?') {
            text.push('?');
        }
        make(line, "rewrite", vec![word(from, pattern), word(to, text), word(from, code)])
    }

    /// The blocks of an Alias. `earlier` are patterns that Apache asks before it.
    pub(super) fn alias(&mut self, from: &Word, url: &str, to: &Word, earlier: Vec<Line>, out: &mut Vec<Line>) {
        let mut to = self.path(to);
        let ending = |text: &str| Path::new(text).extension().and_then(|end| end.to_str()).map(str::to_ascii_lowercase);
        let is_name = |end: &String| end.starts_with(|sign: char| sign.is_ascii_alphabetic());
        let is_like_file = ending(url).is_some_and(|end| is_name(&end) && ending(&to.text) == Some(end));
        let there = Path::new(&to.text);
        if named::is_file(there) || is_like_file && !named::is_dir(there) {
            out.push(block(vec![word(from, url)], vec![Line { words: vec![word(from, "file"), to], ..Line::default() }]));
            return;
        }
        let folder = to.text.trim_end_matches('/').len().max(1);
        to.text.truncate(folder);
        let start = url.trim_end_matches('/');
        if start == url {
            let redirect = vec![word(from, "redirect"), word(from, format!("{start}/{{?query}}"))];
            out.push(block(vec![word(from, start)], vec![Line { words: redirect, ..Line::default() }]));
        }
        let files = Line { words: vec![word(from, "files"), to], ..Line::default() };
        out.push(block(vec![word(from, format!("{start}/*"))], earlier.into_iter().chain([files]).collect()));
    }

    /// Redirects and aliases, those of the site before those above the sites, as Apache asks them. Redirects come first.
    /// Gives back the blocks, or nothing if nobody gets past the redirects.
    pub(super) fn ways(&mut self, own: &'a [Line], apps: &Apps<'a>, out: &mut Vec<Line>) -> Option<Vec<Line>> {
        let lists = [own, self.main];
        let each = |start: &'static str| {
            let lists = lists.into_iter().enumerate();
            lists.flat_map(move |(place, lines)| {
                lines.iter().filter(move |line| line.name().starts_with(start)).map(move |line| (place, line))
            })
        };
        let mut taken: Vec<(usize, String, &Line)> = Vec::new();
        for (place, line) in each("redirect") {
            let Some(redirect) = redirect(line) else {
                let fix = "Write the address after it, such as Redirect permanent /old https://example.com/new";
                self.once(line.at(), format!("\"{}\" does not say where people go", self.shown(line)), Some(fix));
                continue;
            };
            if self.is_taken(place, line, &redirect.from.text, apps) || self.is_late(place, line, &redirect.from.text, &taken) {
                continue;
            }
            out.push(self.send(line, &redirect));
            if !redirect.is_pattern {
                taken.push((place, redirect.from.text.clone(), line));
            }
        }
        let mut blocks = Vec::new();
        let mut patterns: Vec<(String, Line, bool)> = Vec::new();
        for (place, line) in each("alias") {
            let [_, from, to] = &line.words[..] else {
                let fix = "Write an address and a folder, such as Alias /docs /usr/share/docs";
                self.once(line.at(), format!("\"{}\" needs two values", self.shown(line)), Some(fix));
                continue;
            };
            let is_pattern = line.name() == "aliasmatch";
            let plain_form = if is_pattern { beginning(&from.text, &to.text) } else { Some((from.text.clone(), to.text.clone())) };
            let url = plain_form.as_ref().map_or(&*from.text, |(url, _)| url);
            if self.is_taken(place, line, &from.text, apps) || self.is_late(place, line, url, &taken) {
                continue;
            }
            let Some((url, folder)) = plain_form else {
                // The address starts like this, whatever else the pattern says.
                let start = from.text.strip_prefix('^').unwrap_or_default().split(|sign| SPECIAL.contains(sign)).next();
                let to = self.path(to);
                let to = Word { text: groups(&to.text), ..to };
                let file = Line { words: vec![word(from, "file"), to], ..Line::default() };
                let found = block(vec![word(from, "~"), word(from, &*from.text)], vec![file]);
                patterns.push((start.unwrap_or_default().to_owned(), found, true));
                continue;
            };
            if url.trim_end_matches('/') == "/icons" && ["/apache2/", "/httpd/"].iter().any(|part| folder.contains(part)) {
                self.once(line.at(), "the pictures in /icons/ are for the lists of Apache, and jetgate draws its own".to_owned(), None);
                continue;
            }
            // A block for a beginning wins over a pattern, so patterns that come first go into it.
            let mut earlier = Vec::new();
            for (start, found, is_outside) in &mut patterns {
                if start.starts_with(&*url) || url.starts_with(&**start) {
                    earlier.push(found.clone());
                    *is_outside &= !start.starts_with(&format!("{}/", url.trim_end_matches('/')));
                }
            }
            self.alias(from, &url, &word(to, folder), earlier, &mut blocks);
            taken.push((place, url, line));
        }
        self.exceptions(own, apps, &mut blocks);
        blocks.extend(patterns.into_iter().filter(|(.., is_outside)| *is_outside).map(|(_, found, _)| found));
        let is_all = |(_, from, line): &(usize, String, &Line)| from == "/" && line.name().starts_with("redirect");
        (!taken.iter().any(is_all)).then_some(blocks)
    }
}
