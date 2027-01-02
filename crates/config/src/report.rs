//! Reads whatever configuration somebody has, and tells them how it is.
use crate::{
    allowed::{self, Allowed},
    apache, caddy, containers,
    glob::Broken,
    haproxy, load,
    model::{Answer, App, Area, BuiltIn, Config, Dialect, Messages, Site, Speaks, Step, To},
    nginx, secret,
    tree::{self, At, Fix, Line, Problem, Sources},
    value::{self, NAMED_VALUES, Piece, Text, Value},
};
use plain::named;
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Whose language a file is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Own,
    Nginx,
    Apache,
    Haproxy,
    Caddy,
}

impl Kind {
    /// The server whose files these are, if it is another one.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::Own => None,
            Self::Nginx => Some("nginx"),
            Self::Apache => Some("apache"),
            Self::Haproxy => Some("haproxy"),
            Self::Caddy => Some("caddy"),
        }
    }
}

/// A configuration that was read, and everything there is to say about it.
pub struct Checked {
    pub sources: Sources,
    pub kind: Kind,
    /// In our language, whatever the files are written in.
    pub lines: Vec<Line>,
    pub problems: Vec<Problem>,
    pub notes: Vec<Problem>,
    pub config: Option<Config>,
    /// The files are for nginx and tell it to stay in the foreground.
    pub is_in_front: bool,
    /// Where they have nginx write its messages from the background.
    pub messages: Option<PathBuf>,
    /// What was read before the sites of containers came along. Only with the line `docker`.
    pub own: Option<Own>,
}

/// The files of a configuration as they were read, to put them together again with other containers. Whoever edits a file at that moment
/// does not see half of it come into use.
#[derive(Clone)]
pub struct Own {
    sources: Sources,
    lines: Vec<Line>,
    allowed: Vec<Allowed>,
}

impl Own {
    pub(crate) fn new(sources: Sources, lines: Vec<Line>, allowed: Vec<Allowed>) -> Self {
        Self { sources, lines, allowed }
    }

    /// The configuration with the sites of these containers, in our own words.
    pub fn load(&self, containers: &str) -> Checked {
        let mut sources = self.sources.clone();
        let (number, mut sites, mut notes) = containers::sites(&mut sources, &self.lines, containers);
        let mut new = loop {
            let mut new = Checked::nothing();
            (new.sources, new.lines) = (sources.clone(), self.lines.iter().chain(&sites).cloned().collect());
            new.load();
            if new.problems.is_empty() || sites.is_empty() {
                break new;
            }
            notes.extend(containers::leave_out(&mut sites, &new.problems));
        };
        new.notes.extend(notes);
        if let Some(config) = &mut new.config {
            allowed::give(config, self.allowed.clone());
            if let Some(docker) = &mut config.docker {
                (docker.sites, docker.file) = (containers.to_owned(), number);
            }
        }
        new.own = Some(self.clone());
        new
    }
}

/// Where lines come from that stand on the command line.
const GIVEN: &str = "-g";

/// How many different problems and sites fit on a screen.
const SHOWN: usize = 12;

/// The file that identifies an installation. A folder of several independent files keeps its own name.
pub fn main_file(path: &Path) -> PathBuf {
    if !named::is_dir(path) {
        return path.to_owned();
    }
    let start = first_file(path);
    if start == path
        && let [only] = files_of(&Sources::default(), path).as_slice()
    {
        return only.clone();
    }
    start
}

/// The file that a folder begins with.
pub(crate) fn first_file(path: &Path) -> PathBuf {
    let names = ["jetgate.conf", "nginx.conf", "angie.conf"];
    names
        .iter()
        .chain(&apache::MAINS)
        .chain(&[haproxy::MAIN, caddy::MAIN])
        .map(|name| path.join(name))
        .find(|file| named::is_file(file))
        .unwrap_or_else(|| path.to_path_buf())
}

/// Apache has sections in angle brackets, and names that no other server has.
fn is_apache(path: &Path, text: &str) -> bool {
    // Apache joins continued lines before it reads even a comment.
    let joined;
    let text = if text.contains("\\\n") || text.contains("\\\r\n") {
        joined = text.replace("\\\r\n", "").replace("\\\n", "");
        &joined
    } else {
        text
    };
    // A main file that only listens and includes the sites need have no section of its own.
    let main = apache::MAINS.iter().any(|name| path.ends_with(name))
        && !text.lines().any(|line| line.split('#').next().unwrap_or("").trim_end().ends_with(';'))
        && !(text.contains(['{', '}']) && tree::has_block(text));
    let names = " serverroot servername serveralias documentroot rewriteengine loadmodule virtualhost directoryindex proxypass proxyhcexpr customlog includeoptional ";
    text.lines().map(str::trim).filter(|line| !line.starts_with('#') && !line.ends_with([';', '{'])).any(|line| {
        let first = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        main && (first == "listen" || first == "include" && apache::has_one_path(line))
            || line.starts_with('<') && line.ends_with('>')
            || !first.is_empty() && names.contains(&format!(" {first} "))
    })
}

/// nginx puts its sites into blocks named "server", and ends its lines with a semicolon. Several of its lines may stand on one.
fn is_nginx(text: &str) -> bool {
    let (mut depth, mut semicolons, mut others) = (0, 0, 0);
    let (mut quote, mut position, mut own) = (None, 0, false);
    let (mut condition, mut other_block, mut awaiting_brace) = (false, false, false);
    let is_condition = |head: &str| head.trim_start().strip_prefix("if").is_some_and(|rest| rest.trim_start().starts_with('('));
    for raw in text.split_inclusive('\n') {
        let rest = &text[position..];
        position += raw.len();
        let mut line = raw.trim_end();
        if quote.is_none() && (line.is_empty() || line.trim_start().starts_with('#')) {
            continue;
        }
        let outside = depth == 0 && quote.is_none();
        if outside && nginx::opens_block(rest, false) {
            return true;
        }
        let mut start = 0;
        let mut chars = line.char_indices();
        while let Some((at, c)) = chars.next() {
            let starts_word = || at == 0 || line[..at].ends_with([' ', '\t', ';', '{', '}', '\'', '"']);
            match c {
                '\\' => {
                    chars.next();
                }
                _ if quote == Some(c) => quote = None,
                _ if quote.is_some() => {}
                '\'' | '"' if starts_word() => quote = Some(c),
                '#' if starts_word() => {
                    line = line[..at].trim_end();
                    break;
                }
                ';' | '}' => {
                    if c == '}' {
                        depth -= 1;
                    } else if depth == 0 && !own {
                        own = line[start..at].split_whitespace().next().is_some_and(nginx::only_ours);
                        start = at + 1;
                    }
                    if depth == 0 && nginx::opens_block(&rest[at + 1..], true) {
                        return true;
                    }
                }
                '{' => {
                    if depth == 0 && value::braced_name(&line[at + 1..]).is_none() {
                        let head = line[start..at].trim_start();
                        if is_condition(head) || awaiting_brace && start == 0 && (head.is_empty() || head.trim_end().ends_with(')')) {
                            condition = true;
                        } else {
                            other_block = true;
                        }
                    }
                    depth += 1;
                }
                _ => {}
            }
        }
        // A comparison can span several lines. Remember it until the opening brace or the end of a setting.
        awaiting_brace =
            outside && depth == 0 && !line.ends_with([';', '}']) && (is_condition(&line[start..]) || awaiting_brace && start == 0);
        if outside {
            semicolons += i32::from(line.ends_with(';'));
            others += i32::from(!line.ends_with([';', '{', '}']));
        }
    }
    // A condition in nginx syntax can also be a mistake above a jetgate site.
    // In that case let the jetgate reader show how to move it into the site.
    if condition && !other_block {
        if own {
            return false;
        }
        // A shorthand site, such as "shop.example.org files shop", has no braces.
        let mut sources = Sources::default();
        let file = sources.add(Path::new(""), text.to_owned());
        return !tree::parse(&sources, file).is_ok_and(|mut lines| {
            lines.retain(|line| line.block.is_none());
            !load::names_of_sites(&lines).is_empty()
        });
    }
    // Both languages allow a semicolon after a setting. A site in our own words can follow it.
    !own && semicolons > others && !(text.contains('{') && tree::has_block(text))
}

fn files_of(sources: &Sources, folder: &Path) -> Vec<PathBuf> {
    let mut files = named::list(folder).unwrap_or_else(|why| {
        sources.cannot_list(At::default(), vec![Broken { folder: folder.to_owned(), why, is_of_other: false }]);
        Vec::new()
    });
    files.retain(|file| named::is_file(file) && file.extension().is_some_and(|end| end == "conf"));
    if files.is_empty() {
        let main = folder.join(nginx::IN_PREFIX);
        if named::is_file(&main) {
            files.push(main);
        }
    }
    files.sort();
    files
}

/// Reads a configuration in our own words that lies in no file.
pub fn check_text(name: &str, text: String, given: &str) -> Checked {
    let mut new = Checked::nothing();
    let number = new.sources.add(Path::new(name), text);
    match tree::parse(&new.sources, number) {
        Ok(lines) => new.lines = lines,
        Err(problem) => new.problems.push(problem),
    }
    new.begin_with(given, Path::new("."));
    new.load();
    new
}

/// Reads a file, or a folder of them.
pub fn check(path: &Path) -> Checked {
    check_with(path, "")
}

/// The same, with lines that count before the first one of the file. They are in its language, beside one of Apache or HAProxy in ours.
pub fn check_with(path: &Path, given: &str) -> Checked {
    check_without(path, given, &[])
}

/// The same, without the sites of nginx or Caddy that begin in these places.
pub(crate) fn check_without(path: &Path, given: &str, without: &[At]) -> Checked {
    let mut new = Checked::nothing();
    let start = if named::is_dir(path) { first_file(path) } else { path.to_path_buf() };
    let files = if named::is_dir(&start) { files_of(&new.sources, &start) } else { vec![start.clone()] };
    if named::is_dir(&start) {
        new.sources.seek(&start, "*.conf");
    }
    if files.is_empty() {
        new.notes.extend(new.sources.left_out());
        new.problems.extend(new.sources.broken());
        let text = format!("there is no file with the ending .conf in {}", path.display());
        new.problems.push(Problem::new(Default::default(), text, Fix::Do("Write the path of a file or of another folder.".to_owned())));
        return new;
    }
    // An empty file, or one with only comments, says nothing about the language of the folder.
    let (first, text) = files
        .iter()
        .find_map(|file| {
            let Ok(bytes) = named::read(file) else { return Some((file, String::new())) };
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let has_setting = || text.lines().map(str::trim).any(|line| !line.is_empty() && !line.starts_with('#'));
            (files.len() == 1 || has_setting()).then_some((file, text))
        })
        .unwrap_or((&files[0], String::new()));
    new.kind = if haproxy::is_haproxy(first, &text) {
        Kind::Haproxy
    } else if caddy::is_caddyfile(first) {
        Kind::Caddy
    } else if is_apache(first, &text) {
        Kind::Apache
    } else if is_nginx(&text) {
        Kind::Nginx
    } else {
        Kind::Own
    };
    if new.kind != Kind::Own {
        let said = match new.kind {
            Kind::Haproxy => haproxy::read(&mut new.sources, first).map(|lines| haproxy::translate(&lines)),
            Kind::Caddy => caddy::read(&mut new.sources, &start, without),
            Kind::Apache => apache::read(&mut new.sources, &start).map(|lines| apache::translate(&new.sources, &lines)),
            _ => nginx::read(&mut new.sources, &start).map(|mut lines| {
                nginx::leave_out(&mut lines, without);
                (new.is_in_front, new.messages) = (nginx::stays_in_front(&lines), nginx::messages_to(&lines));
                nginx::translate(&lines)
            }),
        };
        match said {
            Ok(said) => (new.lines, new.problems, new.notes) = (said.lines, said.problems, said.notes),
            Err(problem) => new.problems.push(problem),
        }
        new.notes.extend(new.sources.left_out());
        if new.kind == Kind::Apache && includes_our_sites(&new) {
            new = Checked::nothing();
        }
    }
    if new.kind == Kind::Own {
        for file in files {
            let number = match new.sources.read(&file) {
                Ok(number) => number,
                Err(why) => {
                    new.problems.push(load::cannot_read(Default::default(), &file, why));
                    continue;
                }
            };
            let base = file.parent().unwrap_or(Path::new("."));
            let lines = tree::parse(&new.sources, number).and_then(|lines| load::include(&mut new.sources, lines, base, 0));
            match lines {
                Ok(lines) => new.lines.extend(lines),
                Err(problem) => new.problems.push(problem),
            }
        }
    }
    new.notes.extend(new.sources.left_out());
    new.problems.extend(new.sources.broken());
    let folder = if named::is_dir(path) { path } else { path.parent().unwrap_or(Path::new(".")) };
    new.begin_with(given, folder);
    let allowed = allowed::read(&mut new.sources, folder);
    if new.kind == Kind::Own
        && new.problems.is_empty()
        && new.lines.iter().any(|line| line.name() == containers::WORD)
        && let Ok(allowed) = &allowed
    {
        return Own::new(new.sources, new.lines, allowed.clone()).load(&containers::kept());
    }
    new.load();
    match (allowed, &mut new.config) {
        (Ok(allowed), Some(config)) => allowed::give(config, allowed),
        (Ok(_), None) => {}
        (Err(problems), config) => {
            *config = None;
            new.problems.extend(problems);
        }
    }
    new
}

/// A main file with `include` can be either language. If Apache could not read it,
/// look for a site without braces in the main file or a site in an included file.
fn includes_our_sites(checked: &Checked) -> bool {
    if checked.problems.is_empty() {
        return false;
    }
    let sources = &checked.sources;
    let Ok(lines) = apache::parse(sources, 0) else { return false };
    if lines.iter().any(|line| line.block.is_some()) || !lines.iter().any(|line| line.name() == "include") {
        return false;
    }
    if !load::names_of_sites(&lines).is_empty() {
        return true;
    }
    if !checked.problems.iter().any(|p| p.at.file != 0) || lines.iter().any(|line| line.name() != "include") {
        return false;
    }
    let mut found = false;
    for (number, path) in sources.paths().enumerate().skip(1) {
        let file = number as u32;
        if is_apache(path, sources.text(file)) {
            return false;
        }
        found = found
            || match tree::parse(sources, file) {
                Ok(lines) => !load::names_of_sites(&lines).is_empty(),
                // Let the native reader point out the missing end of a site in an included file.
                Err(problem) => matches!(problem.fix, Fix::Add(_, ref token) if token == "}"),
            };
    }
    found
}

/// Who has a file of another server open cannot write a line of ours there.
fn for_other(problem: Problem, server: &str) -> Problem {
    let fix = match problem.fix {
        Fix::Add(..) | Fix::Line(_) | Fix::Here(_) => {
            Fix::Do(format!("Does {server} take this line? Then tell us: https://github.com/blackshrub/jetgate/issues"))
        }
        fix => fix,
    };
    Problem { fix, ..problem }
}

/// Who has a file of nginx open needs a line of nginx.
fn for_nginx(problem: Problem) -> Problem {
    let fix = match problem.fix {
        Fix::Add(_, text) if text.starts_with('@') => {
            let name = text.split(' ').next().unwrap_or("@app");
            Fix::Add("to the server".to_owned(), format!("location {name} {{\n    proxy_pass http://127.0.0.1:3000;\n}}"))
        }
        Fix::Add(..) | Fix::Line(_) => {
            Fix::Do("Does nginx take this line? Then tell us: https://github.com/blackshrub/jetgate/issues".to_owned())
        }
        fix => fix,
    };
    Problem { fix, ..problem }
}

/// `1 site`, `2 sites`
pub fn count(number: usize, one: &str) -> String {
    if number == 1 { format!("1 {one}") } else { format!("{number} {one}s") }
}

/// A text as JSON has it.
pub fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => _ = write!(out, "\\u{:04x}", u32::from(c)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Checked {
    /// What is known before anything was read.
    pub fn nothing() -> Self {
        Self {
            sources: Sources::default(),
            kind: Kind::Own,
            lines: Vec::new(),
            problems: Vec::new(),
            notes: Vec::new(),
            config: None,
            is_in_front: false,
            messages: None,
            own: None,
        }
    }

    fn begin_with(&mut self, given: &str, base: &Path) {
        if given.is_empty() {
            return;
        }
        let number = self.sources.add(Path::new(GIVEN), given.to_owned());
        let lines = match self.kind {
            Kind::Own | Kind::Apache | Kind::Haproxy | Kind::Caddy => {
                tree::parse(&self.sources, number).and_then(|lines| load::include(&mut self.sources, lines, base, 0))
            }
            Kind::Nginx => nginx::parse(&self.sources, number).and_then(|lines| {
                let mut all = Vec::new();
                nginx::include(&mut self.sources, lines, base, 0, &mut all)?;
                self.is_in_front |= nginx::stays_in_front(&all);
                self.messages = nginx::messages_to(&all).or(self.messages.take());
                let said = nginx::translate_main(&all);
                self.problems.extend(said.problems);
                self.notes.splice(0..0, said.notes);
                Ok(said.lines)
            }),
        };
        match lines {
            Ok(lines) => _ = self.lines.splice(0..0, lines),
            Err(problem) => self.problems.push(problem),
        }
    }

    /// The files that were read, each once, with what is in them. That of the containers is made by the server, and nobody edits it.
    pub fn files(&self) -> Vec<(&Path, &str)> {
        let mut all: Vec<(&Path, &str)> = Vec::new();
        for (number, path) in self.sources.paths().enumerate() {
            if path != Path::new(GIVEN) && !containers::is_ours(path) && all.iter().all(|(known, _)| *known != path) {
                all.push((path, self.sources.text(number as u32)));
            }
        }
        all
    }

    /// Where a rule stands, and what it says there: 120 signs at most, and nothing of a block that it opens or of its neighbours in one.
    pub fn quote(&self, at: At) -> (String, String) {
        let line = self.sources.line(at);
        (self.sources.place(at), self.setting(line, at.column))
    }

    /// What many rules say, in the order of their places. A list of a hundred thousand addresses takes one walk through its file.
    pub fn quotes(&self, all: &[At]) -> Vec<String> {
        let mut out = Vec::with_capacity(all.len());
        for of_file in all.chunk_by(|one, next| one.file == next.file) {
            let (mut lines, mut line, mut number) = (self.sources.text(of_file[0].file).lines(), "", 0);
            for at in of_file {
                while number < at.line {
                    (line, number) = (lines.next().unwrap_or(""), number + 1);
                }
                out.push(self.setting(line, at.column));
            }
        }
        out
    }

    fn setting(&self, line: &str, column: u32) -> String {
        // Values are written {like this}, and those of nginx ${like_this}. HAProxy and Apache have no blocks on a line.
        let opens = |&(start, _): &(usize, &str)| match self.kind {
            Kind::Own | Kind::Caddy => line[start + 1..].chars().next().is_none_or(char::is_whitespace),
            Kind::Nginx => !line[..start].ends_with('$'),
            Kind::Apache | Kind::Haproxy => false,
        };
        // A block on one line may hold other settings as well, such as a header with a password.
        let has_blocks = !matches!(self.kind, Kind::Apache | Kind::Haproxy);
        let start = Some(column as usize).filter(|&start| has_blocks && line.is_char_boundary(start)).unwrap_or(0);
        let is_inside = line.match_indices('{').take_while(|&(brace, _)| brace < start).any(|brace| opens(&brace));
        let ends = |&(at, sign): &(usize, &str)| match sign {
            "{" => opens(&(at, sign)),
            ";" => is_inside,
            _ => is_inside && line[..at].ends_with([' ', '\t', ';']),
        };
        let end = line.match_indices(['{', ';', '}']).find(|sign| sign.0 >= start && ends(sign)).map_or(line.len(), |(end, _)| end);
        let text: String = line[start..end].trim().chars().take(120).map(|sign| if sign.is_control() { ' ' } else { sign }).collect();
        text.trim_end().to_owned()
    }

    /// The files with keys, passwords and other secrets that the configuration names, as they are named there.
    pub fn secrets(&self) -> &[PathBuf] {
        self.config.as_ref().map_or(&[], |config| &config.secrets)
    }

    fn load(&mut self) {
        let base = self.files().first().and_then(|(path, _)| path.parent()).unwrap_or(Path::new("")).to_owned();
        // What was not read is not missed here: one mistake should not look like many.
        if !self.problems.is_empty() && (self.kind == Kind::Own || self.lines.is_empty()) {
            return;
        }
        // In our own language a note with a cure is a mistake. One without a cure is only good to know.
        let is_mistake = |note: &Problem| !matches!(note.fix, crate::tree::Fix::Nothing);
        let loaded = if self.kind == Kind::Own {
            load::load_from(&self.lines, &base, Some(&self.sources))
        } else {
            load::load_translated(&self.lines, &base)
        };
        match loaded {
            // nginx starts with a site that never answers, and only warns.
            Ok((config, notes)) if self.kind != Kind::Own || !notes.iter().any(is_mistake) => {
                let read = self.files().into_iter().filter_map(|(path, _)| std::path::absolute(path).ok()).collect();
                let sought = self.sources.sought().collect();
                self.config = Some(crate::model::Config { read, sought, ..config });
                self.notes.extend(notes);
            }
            Ok((_, notes)) => self.problems.extend(notes.into_iter().filter(is_mistake)),
            Err(problems) if self.kind == Kind::Nginx => self.problems.extend(problems.into_iter().map(for_nginx)),
            Err(problems) if matches!(self.kind, Kind::Apache | Kind::Haproxy | Kind::Caddy) => {
                let server = match self.kind {
                    Kind::Haproxy => "HAProxy",
                    Kind::Caddy => "Caddy",
                    _ => "Apache",
                };
                let given = self.sources.paths().position(|path| path == Path::new(GIVEN));
                let is_given = |problem: &Problem| given == Some(problem.at.file as usize);
                self.problems
                    .extend(problems.into_iter().map(|problem| if is_given(&problem) { problem } else { for_other(problem, server) }));
            }
            Err(problems) => self.problems.extend(problems),
        }
    }

    pub fn is_fine(&self) -> bool {
        self.problems.is_empty()
    }

    /// Everything on one page. With `all`, nothing is shortened.
    pub fn report(&self, path: &Path, all: bool) -> String {
        let shown = if all { usize::MAX } else { SHOWN };
        let mut out = String::new();
        if self.is_fine() {
            self.sites(path, shown, &mut out);
        } else {
            self.mistakes(path, shown, &mut out);
        }
        if !self.notes.is_empty() {
            self.not_needed(shown, &mut out);
        }
        if self.is_fine() {
            let _ = writeln!(out, "\nStart it with: jetgate {}", path.display());
        }
        out
    }

    fn mistakes(&self, path: &Path, shown: usize, out: &mut String) {
        // The same mistake in many files is one thing to think about.
        let mut kinds: Vec<(&Problem, Vec<&Problem>)> = Vec::new();
        let mut sorted: Vec<&Problem> = self.problems.iter().collect();
        sorted.sort_by_key(|problem| problem.at);
        for problem in sorted {
            match kinds.iter_mut().find(|(first, _)| first.text == problem.text) {
                Some((_, others)) => others.push(problem),
                None => kinds.push((problem, Vec::new())),
            }
        }
        for (first, others) in kinds.iter().take(shown) {
            let _ = writeln!(out, "{}", self.sources.show(first));
            if !others.is_empty() {
                let places: Vec<String> =
                    others.iter().take(if shown == usize::MAX { shown } else { 3 }).map(|other| self.sources.place(other.at)).collect();
                let more = if others.len() > places.len() { " and others" } else { "" };
                let _ = writeln!(out, "  {} more like this: {}{more}", others.len(), places.join(", "));
            }
            out.push('\n');
        }
        if kinds.len() > shown {
            let _ = writeln!(out, "{} more. See them all with --all\n", count(kinds.len() - shown, "kind"));
        }
        let mut files: Vec<u32> = self.problems.iter().filter(|problem| problem.at.line > 0).map(|problem| problem.at.file).collect();
        files.sort_unstable();
        files.dedup();
        let _ = write!(out, "{}", count(self.problems.len(), "mistake"));
        if !files.is_empty() {
            let _ = write!(out, " in {}", count(files.len(), "file"));
        }
        out.push_str(". jetgate does not start like this. If it is running, it goes on as before.\n");
        let _ = writeln!(out, "Change the lines above, then look again with: jetgate check {}", path.display());
    }

    /// Every site with the line that it begins with: its names, its ports, and what answers there.
    pub(crate) fn rows(&self) -> Vec<(At, [String; 3])> {
        let Some(config) = &self.config else { return Vec::new() };
        let sites = config.sites.iter().enumerate().map(|(number, site)| (site.at, row(config, number, site)));
        sites.chain(config.streams.iter().enumerate().map(|(number, stream)| (stream.at, stream_row(config, number, stream)))).collect()
    }

    fn sites(&self, path: &Path, shown: usize, out: &mut String) {
        let mut rows: Vec<_> = self.rows().into_iter().map(|(_, row)| row).collect();
        // A shortened name belongs only in the compact table. The same rows also drive site selection.
        if shown != usize::MAX {
            for [names, ..] in rows.iter_mut().take(shown) {
                if names.chars().count() > 44 {
                    *names = names.chars().take(41).collect::<String>().trim_end().to_owned() + "...";
                }
            }
        }
        let files = self.files().len();
        let _ = writeln!(out, "{} is valid: {} in {}.\n", path.display(), count(rows.len(), "site"), count(files, "file"));
        let widths = [0, 1].map(|column| rows.iter().take(shown).map(|row| row[column].chars().count()).max().unwrap_or(0));
        for [names, ports, answer] in rows.iter().take(shown) {
            let _ = writeln!(out, "  {names:0$}  {ports:1$}  {answer}", widths[0], widths[1]);
        }
        if rows.len() > shown {
            let _ = writeln!(out, "  {} more. See them all with --all", count(rows.len() - shown, "site"));
        }
    }

    /// Lines that do nothing here, each name once.
    pub(crate) fn not_needed(&self, shown: usize, out: &mut String) {
        let mut names: BTreeMap<&str, usize> = BTreeMap::new();
        let mut others: Vec<&Problem> = Vec::new();
        for note in &self.notes {
            match note.text.strip_suffix("\" is not needed").and_then(|text| text.strip_prefix('"')) {
                Some(name) => *names.entry(name).or_default() += 1,
                None if others.iter().any(|other| other.text == note.text) => {}
                None => others.push(note),
            }
        }
        if !others.is_empty() {
            out.push_str("\nNotes:\n");
            for note in others.iter().take(shown) {
                // One that is about no line in particular says itself what it means.
                let place = if note.at.line == 0 { String::new() } else { self.sources.place(note.at) + ": " };
                let _ = writeln!(out, "  {place}{}", self.sources.hide(note.at, &note.text));
            }
        }
        if !names.is_empty() {
            let list: Vec<&str> = names.keys().copied().take(shown.saturating_mul(2)).collect();
            let more = if names.len() > list.len() { " and others" } else { "" };
            let _ = writeln!(out, "\nNot needed here, because the server does it by itself: {}{more}", list.join(", "));
        }
    }

    /// For editors and scripts.
    pub fn json(&self) -> String {
        let one = |problem: &Problem| {
            let at = problem.at;
            let file = quoted(&self.sources.path(at.file).display().to_string());
            let (todo, right) = self.sources.advice(problem);
            let (line, column, length) = (at.line, at.column + 1, at.length);
            format!(
                "{{\"file\":{file},\"line\":{line},\"column\":{column},\"length\":{length},\"text\":{},\"todo\":{},\"right\":{}}}",
                quoted(&self.sources.hide(at, &problem.text)),
                quoted(&todo),
                quoted(&right)
            )
        };
        let list = |all: &[Problem]| all.iter().map(one).collect::<Vec<_>>().join(",");
        format!("{{\"fine\":{},\"problems\":[{}],\"notes\":[{}]}}", self.is_fine(), list(&self.problems), list(&self.notes))
    }
}

fn row(config: &Config, number: usize, site: &Site) -> [String; 3] {
    let is_here = |target: &crate::model::Target| target.site == number && !target.to_https;
    let mut ports: Vec<String> = Vec::new();
    for listener in &config.listeners {
        let hosts = &listener.hosts;
        let is_found = hosts.exact.values().any(is_here)
            || hosts.ends.iter().chain(&hosts.starts).any(|(_, target)| is_here(target))
            || hosts.patterns.iter().any(|(_, target)| is_here(target))
            || hosts.other.as_ref().is_some_and(is_here);
        let port = match (&listener.address, listener.tls) {
            (crate::model::Address::Ip(_, 443), true) => "https".to_owned(),
            (crate::model::Address::Ip(_, 80), false) => "http".to_owned(),
            (crate::model::Address::Ip(_, port), tls) => format!("{}:{port}", if tls { "https" } else { "http" }),
            _ => "socket".to_owned(),
        };
        if is_found && !ports.contains(&port) {
            ports.push(port);
        }
    }
    [shown(&site.names), ports.join(" "), describe(config, &site.area)]
}

/// The names of a site for one line. The scheme stands in the next column.
fn shown(names: &[String]) -> String {
    let mut all: Vec<&str> = Vec::new();
    for name in names {
        let bare = ["https://", "http://", "tcp://", "tls://"].iter().find_map(|scheme| name.strip_prefix(scheme)).unwrap_or(name);
        if !all.contains(&bare) {
            all.push(bare);
        }
    }
    all.join(", ")
}

fn stream_row(config: &Config, number: usize, stream: &crate::model::Stream) -> [String; 3] {
    let mut ports: Vec<String> = Vec::new();
    for listener in &config.listeners {
        let streams = &listener.streams;
        let mut all = streams.exact.values().chain(streams.ends.iter().map(|(_, number)| number)).chain(&streams.other);
        let port = match &listener.address {
            crate::model::Address::Ip(_, port) => format!("{}:{port}", if stream.tls.is_some() { "tls" } else { "tcp" }),
            _ => "socket".to_owned(),
        };
        if all.any(|&own| own == number) && !ports.contains(&port) {
            ports.push(port);
        }
    }
    for port in config.datagrams.iter().filter(|port| port.stream == number) {
        let port = format!("udp:{}", port.address.port());
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    [shown(&stream.names), ports.join(" "), goes_on(config, stream)]
}

/// Where the connections of a site go.
fn goes_on(config: &Config, stream: &crate::model::Stream) -> String {
    let app = config.groups.get(stream.app).map_or(String::new(), |group| {
        // A group without a name of its own is called like its first address.
        let more = group.members.len().saturating_sub(1);
        let is_address = crate::load::address(&group.name, None).is_some();
        if more > 0 && is_address { format!("{} and {more} more", group.name) } else { group.name.clone() }
    });
    if stream.tls.is_some() { format!("opens TLS and goes on to {app}") } else { format!("goes on to {app} as it came") }
}

pub fn target(config: &Config, to: &To) -> String {
    match to {
        To::Group(number) => config.groups.get(*number).map_or(String::new(), |group| group.name.clone()),
        To::Text(text) => text.0.iter().map(|piece| named(config, piece)).collect(),
    }
}

/// A piece of a text as it was written, also where it has a name that the configuration has made.
fn named(config: &Config, piece: &Piece) -> String {
    let name = match piece {
        Piece::Value(Value::Slot(number)) => config.slots.get(*number),
        Piece::Value(Value::Map(number)) => config.maps.get(*number).map(|map| &map.name),
        _ => None,
    };
    name.map_or_else(|| Text(vec![piece.clone()]).to_string(), |name| format!("{{{}}}", name.trim_matches(['{', '}'])))
}

/// Who answers in a block, in a few words.
fn describe(config: &Config, area: &Area) -> String {
    let folder = area.settings.root.as_ref().map(|folder| folder.root.to_string());
    // The block for everything says more than the site around it.
    let whole = area.starts.iter().find(|(path, ..)| path == b"/").and_then(|(_, number, _)| area.below.get(*number));
    if let Some(inner) = whole.filter(|inner| !matches!(inner.answer, Answer::Nobody)) {
        return describe(config, inner);
    }
    match &area.answer {
        Answer::Nobody => "answers 404".to_owned(),
        Answer::Files => format!("files {}", folder.unwrap_or_default()),
        Answer::App(App { to, speaks: Speaks::Fcgi(fcgi), .. }) => {
            let word = match fcgi.dialect {
                Dialect::FastCgi if fcgi.index.is_none() && fcgi.split.is_none() => "fastcgi",
                Dialect::FastCgi => "php",
                Dialect::Uwsgi => "uwsgi",
                Dialect::Scgi => "scgi",
                Dialect::Memcached => "memcached",
            };
            format!("{word} {}", target(config, to))
        }
        Answer::App(App { to, speaks: Speaks::Grpc, .. }) => format!("grpc {}", target(config, to)),
        Answer::App(App { to, .. }) => match (folder, &area.settings.tries) {
            (Some(folder), Some(_)) if !area.settings.like_nginx => format!("files {folder}, then app {}", target(config, to)),
            _ => format!("app {}", target(config, to)),
        },
        Answer::Respond(respond) => match &respond.text {
            Some(to) if (300..400).contains(&respond.status) => format!("sends to {to}"),
            _ => format!("answers {}", respond.status),
        },
        Answer::Metrics { .. } => "metrics".to_owned(),
        Answer::Purge(what) => format!("takes pages out of the cache-store {}", config.caches[what.store].name),
    }
}

/// What happens to a request for this address, as far as that is known without one.
pub fn explain(checked: &Checked, url: &str) -> Result<String, String> {
    let config = checked.config.as_ref().ok_or("The configuration has mistakes. See them with: jetgate check")?;
    let (tls, rest) = match url.split_once("://").filter(|(scheme, _)| !scheme.contains(['/', '?', '#'])) {
        Some(("http", rest)) => (false, rest),
        Some(("https" | "tcp" | "tls", rest)) => (true, rest),
        Some(_) => return Err("The address has to begin with http://, https://, tcp:// or tls://".to_owned()),
        None => (true, url),
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (host, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
    let (name, port) =
        host.rsplit_once(':').and_then(|(name, port)| Some((name, port.parse().ok()?))).unwrap_or((host, if tls { 443 } else { 80 }));
    let is_port = |listener: &&crate::model::Listener| matches!(&listener.address, crate::model::Address::Ip(_, known) if *known == port);
    let listener = config.listeners.iter().find(is_port).ok_or_else(|| format!("No site listens on port {port}."))?;
    // Without TLS there is no greeting that could ask for a name.
    let greeting = Some(name.to_lowercase()).filter(|name| tls && !name.is_empty());
    if let Some(number) = listener.stream(greeting.as_deref()) {
        return Ok(explain_stream(checked, config, &config.streams[number], name, port));
    }
    if listener.hosts.any().is_none() {
        return Err(format!("No site on port {port} has the name {name}. The connection is closed."));
    }
    let Some(found) = listener.hosts.find(name.to_lowercase()) else {
        return Err(format!("No site has the name {name}. Visitors get 421."));
    };
    let site = &config.sites[found.site];
    let mut out = format!("{name}{path} on port {port}\n\n");
    let mut line = |what: &str, text: String| {
        let _ = writeln!(out, "  {what:<10}{text}");
    };
    line("site", format!("{}  ({})", site.names.join(", "), checked.sources.place(site.at)));
    if found.to_https {
        line("answer", format!("301 to https://{name}{path}"));
        return Ok(out);
    }
    let area = site.find(path.as_bytes());
    if !Arc::ptr_eq(area, &site.area) {
        line("block", format!("{}  ({})", area.title, checked.sources.place(area.at)));
    }
    let steps = || site.steps.iter().chain(&area.steps);
    let always = steps().filter(|step| !matches!(step.inner(), Step::If(_))).count();
    if always > 0 {
        line("steps", format!("{} before that", count(always, "step")));
    }
    line("answer", describe(config, area));
    // Whoever meets one of these may get something else.
    for (word, text) in steps().flat_map(conditions).map(|at| condition(&checked.sources, at)) {
        line(word, text);
    }
    let settings = &area.settings;
    let set = settings.rules.and_then(|number| config.rules.get(number));
    let rules = match set {
        None => "off".to_owned(),
        Some(set) => {
            let built_in = set.built_in.map(|which| if which == BuiltIn::Engine { "built in" } else { "OWASP" }.to_owned());
            let mut text: Vec<String> = built_in.into_iter().collect();
            text.extend(set.files.iter().map(|file| file.display().to_string()));
            text.extend(set.profiles.iter().map(|profile| format!("with the profile {}", profile.name)));
            if settings.watch {
                text.push("only written to the log".to_owned());
            }
            if let Some(reads) = set.responses {
                text.push(if reads { "for answers too" } else { "not for answers" }.to_owned());
            }
            match settings.rule_messages {
                Messages::Unread => {}
                Messages::Texts => text.push("for WebSocket messages too, which have to be texts".to_owned()),
                Messages::All => text.push("for WebSocket messages too".to_owned()),
            }
            text.extend(settings.rule_log.map(|log| format!("with records in {}", config.rule_logs[log].display())));
            text.join(", ")
        }
    };
    line("rules", rules);
    if !settings.access.is_empty() {
        line("access", format!("{} for addresses", count(settings.access.len(), "rule")));
    }
    if let Some(login) = &settings.login {
        let only = if login.names.is_empty() { String::new() } else { format!(", and lets in only {}", login.names.join(", ")) };
        line("login", format!("asks for a name and a password{only}"));
    }
    if let Some(sign_in) = &settings.sign_in {
        let provider = sign_in.issuer.split_once("://").map_or(&*sign_in.issuer, |(_, rest)| rest);
        line("login", format!("asks for a login with {}", provider.trim_end_matches('/')));
    }
    for limit in &settings.limits {
        line("limit", format!("per {}", limit_text(limit)));
    }
    if let Some(store) = settings.cache.store {
        line("cache", config.caches.get(store).map_or(String::new(), |store| store.name.clone()));
    }
    Ok(out)
}

/// Where the conditions of a step stand, also those in others.
fn conditions(step: &Step) -> Vec<At> {
    let Step::If(branches) = step.inner() else { return Vec::new() };
    branches.iter().flat_map(|branch| std::iter::once(branch.at).chain(branch.steps.iter().flat_map(conditions))).collect()
}

/// A condition as somebody has written it: its first word, and the rest with its place.
fn condition(sources: &Sources, at: At) -> (&'static str, String) {
    let line = sources.line(at);
    let line = line.trim().trim_start_matches(['}', ' ']).trim_end_matches(['{', ' ']);
    let (word, rest) = ["if", "else"].iter().find_map(|word| Some((*word, line.strip_prefix(word)?))).unwrap_or(("if", line));
    let text: String = secret::hide(rest.trim()).chars().take(100).collect();
    (word, format!("{text}  ({})", sources.place(at)).trim_start().to_owned())
}

/// What happens to a connection that is sent on.
fn explain_stream(checked: &Checked, config: &Config, stream: &crate::model::Stream, name: &str, port: u16) -> String {
    let mut out = if name.is_empty() { format!("port {port}\n\n") } else { format!("{name} on port {port}\n\n") };
    let mut line = |what: &str, text: String| {
        let _ = writeln!(out, "  {what:<10}{text}");
    };
    line("site", format!("{}  ({})", stream.names.join(", "), checked.sources.place(stream.at)));
    line("answer", goes_on(config, stream));
    if let Some(version) = stream.app_proxy {
        let version = if version == crate::model::ProxyProtocol::V1 { 1 } else { 2 };
        line("visitor", format!("the application is told who it is, with version {version} of the PROXY protocol"));
    }
    let idle = stream.idle;
    let time = if idle.subsec_millis() == 0 { format!("{}s", idle.as_secs()) } else { format!("{}ms", idle.as_millis()) };
    let mut end = format!("ends when nothing has moved for {time}");
    if stream.udp.is_none() && stream.idle_after_fin != idle {
        let _ = write!(end, ", or {}s once one side has finished writing", stream.idle_after_fin.as_secs());
    }
    line("idle", end);
    if !stream.access.is_empty() {
        line("access", format!("{} for addresses", count(stream.access.len(), "rule")));
    }
    for log in &stream.logs {
        line("log", log.display().to_string());
    }
    out
}

fn limit_text(limit: &crate::model::Limit) -> String {
    format!("{limit:?}").chars().take(100).collect()
}

/// Every word of our language with an example, for those who look for one.
pub fn words(wanted: Option<&str>) -> String {
    list("words", crate::words::all().map(|(name, example, about)| (name, example.to_owned(), about)), wanted)
}

/// Every value that can stand in braces, laid out in the same way.
pub fn values(wanted: Option<&str>) -> String {
    let all = value::all().chain(NAMED_VALUES.iter().copied());
    list("values", all.map(|(name, about)| (name, format!("{{{name}}}"), about)), wanted.map(|name| name.trim_matches(['{', '}'])))
}

fn list(what: &str, all: impl Iterator<Item = (&'static str, String, &'static str)>, wanted: Option<&str>) -> String {
    let mut out = String::new();
    for (name, example, about) in all {
        if wanted.is_none_or(|wanted| name.contains(wanted) || about.to_lowercase().contains(&wanted.to_lowercase())) {
            let _ = writeln!(out, "{about}\n    {}\n", example.replace('\n', "\n    "));
        }
    }
    if out.is_empty() {
        let _ = writeln!(out, "Nothing here has to do with \"{}\". All {what}: jetgate {what}", wanted.unwrap_or_default());
    }
    out
}
