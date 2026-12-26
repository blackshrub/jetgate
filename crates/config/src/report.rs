//! Reads whatever configuration somebody has, and tells them how it is.
use crate::{
    apache, load,
    model::{Answer, App, Area, Config, Fcgi, Site, To},
    nginx,
    tree::{self, Fix, Line, Problem, Sources},
};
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
}

/// How many different problems and sites fit on a screen.
const SHOWN: usize = 12;

/// The file that a folder begins with.
fn first_file(path: &Path) -> PathBuf {
    let names = ["jetgate.conf", "nginx.conf", "angie.conf"];
    names.iter().chain(&apache::MAINS).map(|name| path.join(name)).find(|file| file.is_file()).unwrap_or_else(|| path.to_path_buf())
}

/// Apache has sections in angle brackets, and names that no other server has.
fn is_apache(text: &str) -> bool {
    let names = " serverroot servername serveralias documentroot rewriteengine loadmodule virtualhost directoryindex proxypass customlog ";
    text.lines().map(str::trim).filter(|line| !line.starts_with('#') && !line.ends_with([';', '{'])).any(|line| {
        let first = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        line.starts_with('<') && line.ends_with('>') || !first.is_empty() && names.contains(&format!(" {first} "))
    })
}

/// nginx puts its sites into blocks named "server", and ends its lines with a semicolon.
fn is_nginx(text: &str) -> bool {
    let (mut depth, mut semicolons, mut others) = (0, 0, 0);
    for line in text.lines().map(|line| line.split('#').next().unwrap_or("").trim()).filter(|line| !line.is_empty()) {
        let first = line.split([' ', '\t', '{', ';']).next().unwrap_or("");
        if depth == 0 {
            let is_block = line == first || line.contains('{');
            if is_block && matches!(first, "server" | "http" | "events" | "stream" | "mail" | "upstream" | "location" | "geo" | "types") {
                return true;
            }
            semicolons += i32::from(line.ends_with(';'));
            others += i32::from(!line.ends_with([';', '{', '}']));
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
    }
    semicolons > others
}

fn files_of(folder: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path()).collect();
    files.retain(|file| file.is_file() && file.extension().is_some_and(|end| end == "conf"));
    files.sort();
    files
}

/// Reads a file, or a folder of them.
pub fn check(path: &Path) -> Checked {
    let mut new =
        Checked { sources: Sources::default(), kind: Kind::Own, lines: Vec::new(), problems: Vec::new(), notes: Vec::new(), config: None };
    let start = if path.is_dir() { first_file(path) } else { path.to_path_buf() };
    let files = if start.is_dir() { files_of(&start) } else { vec![start.clone()] };
    if files.is_empty() {
        let text = format!("there is no file with the ending .conf in {}", path.display());
        new.problems.push(Problem::new(Default::default(), text, Fix::Do("Write the path of a file or of another folder.".to_owned())));
        return new;
    }
    // One look at the first file is enough: nobody mixes two languages in a folder.
    let text = std::fs::read(&files[0]).map(|text| String::from_utf8_lossy(&text).into_owned()).unwrap_or_default();
    if is_apache(&text) || is_nginx(&text) {
        new.kind = if is_apache(&text) { Kind::Apache } else { Kind::Nginx };
        let is_apache = new.kind == Kind::Apache;
        match if is_apache { apache::read(&mut new.sources, &start) } else { nginx::read(&mut new.sources, &start) } {
            Ok(lines) => {
                let said = if is_apache { apache::translate(&new.sources, &lines) } else { nginx::translate(&lines) };
                (new.lines, new.problems, new.notes) = (said.lines, said.problems, said.notes);
            }
            Err(problem) => new.problems.push(problem),
        }
    } else {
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
    // What was not read is not missed here: one mistake should not look like many.
    if new.problems.is_empty() || new.kind != Kind::Own && !new.lines.is_empty() {
        match load::load(&new.lines) {
            // nginx starts with a site that never answers, and only warns.
            Ok((config, notes)) if new.kind != Kind::Own || notes.is_empty() => {
                new.config = Some(config);
                new.notes.extend(notes);
            }
            Ok((_, notes)) => new.problems.extend(notes),
            Err(problems) if new.kind == Kind::Nginx => new.problems.extend(problems.into_iter().map(for_nginx)),
            Err(problems) if new.kind == Kind::Apache => new.problems.extend(problems.into_iter().map(for_apache)),
            Err(problems) => new.problems.extend(problems),
        }
    }
    new
}

/// Who has a file of Apache open cannot write a line of ours there.
fn for_apache(problem: Problem) -> Problem {
    let fix = match problem.fix {
        Fix::Add(..) | Fix::Line(_) | Fix::Here(_) => {
            Fix::Do("Does Apache take this line? Then tell us: https://github.com/blackshrub/jetgate/issues".to_owned())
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

impl Checked {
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
            self.mistakes(shown, &mut out);
        }
        if self.kind != Kind::Own && !self.notes.is_empty() {
            self.not_needed(shown, &mut out);
        }
        if self.is_fine() {
            out.push_str("\nPut it to work with: jetgate reload\n");
        }
        out
    }

    fn mistakes(&self, shown: usize, out: &mut String) {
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
        out.push_str("Change the lines above, then look again with: jetgate check\n");
    }

    fn sites(&self, path: &Path, shown: usize, out: &mut String) {
        let Some(config) = &self.config else { return };
        let files = self.sources.paths().count();
        let _ = writeln!(out, "{} is fine: {} in {}.\n", path.display(), count(config.sites.len(), "site"), count(files, "file"));
        let rows: Vec<[String; 3]> = config.sites.iter().enumerate().map(|(number, site)| row(config, number, site)).collect();
        let widths = [0, 1].map(|column| rows.iter().take(shown).map(|row| row[column].chars().count()).max().unwrap_or(0));
        for [names, ports, answer] in rows.iter().take(shown) {
            let _ = writeln!(out, "  {names:0$}  {ports:1$}  {answer}", widths[0], widths[1]);
        }
        if rows.len() > shown {
            let _ = writeln!(out, "  {} more. See them all with --all", count(rows.len() - shown, "site"));
        }
    }

    /// Lines that do nothing here, each name once.
    fn not_needed(&self, shown: usize, out: &mut String) {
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
            out.push_str("\nGood to know:\n");
            for note in others.iter().take(shown) {
                let _ = writeln!(out, "  {}: {}", self.sources.place(note.at), note.text);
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
        let text = |text: &str| {
            let mut out = String::from("\"");
            for c in text.chars() {
                match c {
                    '"' | '\\' => out.extend(['\\', c]),
                    c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        };
        let one = |problem: &Problem| {
            let at = problem.at;
            let file = text(&self.sources.path(at.file).display().to_string());
            let (todo, right) = self.sources.advice(problem);
            let (line, column, length) = (at.line, at.column + 1, at.length);
            format!(
                "{{\"file\":{file},\"line\":{line},\"column\":{column},\"length\":{length},\"text\":{},\"todo\":{},\"right\":{}}}",
                text(&problem.text),
                text(&todo),
                text(&right)
            )
        };
        let list = |all: &[Problem]| all.iter().map(one).collect::<Vec<_>>().join(",");
        format!("{{\"fine\":{},\"problems\":[{}],\"notes\":[{}]}}", self.is_fine(), list(&self.problems), list(&self.notes))
    }
}

fn row(config: &Config, number: usize, site: &Site) -> [String; 3] {
    let mut names: Vec<&str> = Vec::new();
    for name in &site.names {
        // The scheme stands in the next column.
        let bare = name.trim_start_matches("https://").trim_start_matches("http://");
        if !names.contains(&bare) {
            names.push(bare);
        }
    }
    let mut names = names.join(", ");
    if names.chars().count() > 44 {
        names = names.chars().take(41).collect::<String>().trim_end().to_owned() + "...";
    }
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
    [names, ports.join(" "), describe(config, &site.area)]
}

fn target(config: &Config, to: &To) -> String {
    match to {
        To::Group(number) => config.groups.get(*number).map_or(String::new(), |group| group.name.clone()),
        To::Text(text) => text.to_string(),
    }
}

/// Who answers in a block, in a few words.
fn describe(config: &Config, area: &Area) -> String {
    let folder = area.settings.root.as_ref().map(|folder| folder.root.to_string());
    // The block for everything says more than the site around it.
    let whole = area.starts.iter().find(|(path, ..)| path == b"/").and_then(|(_, number, _)| area.below.get(*number));
    if let Some(inner) = whole.filter(|inner| !matches!(inner.answer, Answer::Nobody | Answer::Files)) {
        return describe(config, inner);
    }
    match &area.answer {
        Answer::Nobody => "answers 404".to_owned(),
        Answer::Files => format!("files {}", folder.unwrap_or_default()),
        Answer::App(App { to, .. }) => match (folder, &area.settings.tries) {
            (Some(folder), Some(_)) => format!("files {folder}, then app {}", target(config, to)),
            _ => format!("app {}", target(config, to)),
        },
        Answer::Fcgi(Fcgi { to, .. }) => format!("php {}", target(config, to)),
        Answer::Respond(respond) => match &respond.text {
            Some(to) if (300..400).contains(&respond.status) => format!("sends to {to}"),
            _ => format!("answers {}", respond.status),
        },
        Answer::Metrics { .. } => "metrics".to_owned(),
    }
}

/// What happens to a request for this address, as far as that is known without one.
pub fn explain(checked: &Checked, url: &str) -> Result<String, String> {
    let config = checked.config.as_ref().ok_or("The configuration has mistakes. See them with: jetgate check")?;
    let (tls, rest) = match url.split_once("://") {
        Some(("http", rest)) => (false, rest),
        Some(("https", rest)) => (true, rest),
        Some(_) => return Err("The address has to begin with http:// or https://".to_owned()),
        None => (true, url),
    };
    let (host, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let (name, port) =
        host.rsplit_once(':').and_then(|(name, port)| Some((name, port.parse().ok()?))).unwrap_or((host, if tls { 443 } else { 80 }));
    let is_port = |listener: &&crate::model::Listener| matches!(&listener.address, crate::model::Address::Ip(_, known) if *known == port);
    let listener = config.listeners.iter().find(is_port).ok_or_else(|| format!("No site listens on port {port}."))?;
    let Some(found) = listener.hosts.find(&name.to_lowercase()) else {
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
    if !site.steps.is_empty() || !area.steps.is_empty() {
        line("steps", format!("{} before that", count(site.steps.len() + area.steps.len(), "step")));
    }
    line("answer", describe(config, area));
    let settings = &area.settings;
    let set = settings.rules.and_then(|number| config.rules.get(number));
    let rules = match set {
        None => "off".to_owned(),
        Some(set) => {
            let mut text: Vec<String> = set.built_in.then(|| "built in".to_owned()).into_iter().collect();
            text.extend(set.files.iter().map(|file| file.display().to_string()));
            text.join(", ") + if settings.watch { ", only written to the log" } else { "" }
        }
    };
    line("rules", rules);
    if !settings.access.is_empty() {
        line("access", format!("{} for addresses", count(settings.access.len(), "rule")));
    }
    if settings.login.is_some() {
        line("login", "asks for a name and a password".to_owned());
    }
    for limit in &settings.limits {
        line("limit", format!("per {}", limit_text(limit)));
    }
    if let Some(store) = settings.cache.store {
        line("cache", config.caches.get(store).map_or(String::new(), |store| store.name.clone()));
    }
    Ok(out)
}

fn limit_text(limit: &crate::model::Limit) -> String {
    format!("{limit:?}").chars().take(100).collect()
}

/// Every word of our language with an example, for those who look for one.
pub fn words(wanted: Option<&str>) -> String {
    let mut out = String::new();
    for (name, _, example, about) in crate::words::LINES {
        if wanted.is_none_or(|wanted| name.contains(wanted) || about.to_lowercase().contains(&wanted.to_lowercase())) {
            let _ = writeln!(out, "{about}\n    {}\n", example.replace('\n', "\n    "));
        }
    }
    if out.is_empty() {
        let _ = writeln!(out, "Nothing here has to do with \"{}\". All words: jetgate words", wanted.unwrap_or_default());
    }
    out
}
