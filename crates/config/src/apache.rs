//! Reads the configuration of Apache httpd, and says the same in our language.
use crate::{
    behind, glob,
    nginx::Translated,
    tree::{At, Fix, Line, Problem, SKIP, Sources, Word},
};
mod htaccess;
mod sites;

use plain::named;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

/// A letter, and the line and column where it stands.
type Letter = (char, u32, u32);

/// Only a single path after "include" suggests Apache. A jetgate line can name several files.
pub(super) fn has_one_path(line: &str) -> bool {
    let letters: Vec<_> = line.char_indices().map(|(at, c)| (c, 1, at as u32)).collect();
    split(0, &letters).len() == 2
}

fn split(file: u32, text: &[Letter]) -> Vec<Word> {
    let mut words = Vec::new();
    let mut rest = text.iter().peekable();
    while let Some(&&(first, line, column)) = rest.peek() {
        if first.is_whitespace() {
            rest.next();
            continue;
        }
        let quote = rest.next_if(|(c, ..)| matches!(c, '"' | '\'')).map(|(c, ..)| *c);
        let (mut text, mut end) = (String::new(), column + 1);
        while let Some(&(c, at, column)) = rest.next_if(|(c, ..)| quote.is_some() || !c.is_whitespace()) {
            if at == line {
                end = column + c.len_utf8() as u32;
            }
            if Some(c) == quote {
                break;
            }
            let escaped = rest.next_if(|(next, ..)| c == '\\' && (*next == '\\' || Some(*next) == quote));
            text.push(escaped.map_or(c, |(next, ..)| *next));
        }
        words.push(Word { text, at: At { file, line, column, length: end - column }, quoted: quote.is_some(), comma: false });
    }
    words
}

/// What can keep others out here, for whoever has a line about that which is not known.
const INSTEAD: &str = "AuthType Basic, or Require with addresses, users or groups";

/// Splits a file into the lines and sections that Apache sees. Names are written small.
pub fn parse(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    let mut open: Vec<(Line, Vec<Line>)> = Vec::new();
    let mut lines: Vec<Line> = Vec::new();
    let mut letters: Vec<Letter> = Vec::new();
    let mut remarks: Vec<String> = Vec::new();
    for (number, text) in sources.text(file).lines().chain([""]).enumerate() {
        let (part, goes_on) = text.strip_suffix('\\').map_or((text, false), |part| (part, true));
        letters.extend(part.char_indices().map(|(column, c)| (c, number as u32 + 1, column as u32)));
        if goes_on {
            continue;
        }
        let all = std::mem::take(&mut letters);
        let start = all.iter().position(|(c, ..)| !c.is_whitespace()).unwrap_or(all.len());
        let end = all.iter().rposition(|(c, ..)| !c.is_whitespace()).map_or(start, |end| end + 1);
        let mut inside = &all[start..end];
        let Some((first, ..)) = inside.first() else { continue };
        if *first == '#' {
            remarks.push(inside[1..].iter().map(|(c, ..)| c).collect::<String>().trim().to_owned());
            continue;
        }
        let is_section = *first == '<';
        if is_section {
            inside = &inside[1..];
            inside = inside.strip_suffix(&[inside[inside.len() - 1]]).filter(|_| all[end - 1].0 == '>').unwrap_or(inside);
        }
        let mut words = split(file, inside);
        let Some(name) = words.first_mut() else { continue };
        name.text.make_ascii_lowercase();
        let at = name.at;
        if let Some(name) = name.text.strip_prefix('/').filter(|_| is_section) {
            match open.pop() {
                Some((head, outer)) if head.name() == name => {
                    let block = std::mem::replace(&mut lines, outer);
                    lines.push(head.with_block(block));
                }
                Some((head, _)) => {
                    let text = format!("the section that begins in line {} has no end before this", head.at().line);
                    let fix = Fix::Add(format!("before line {}", at.line), format!("</{}>", written(head.name())));
                    return Err(Problem::new(at, text, fix).see(head.at()));
                }
                None => return Err(Problem::new(at, "this closes nothing", Fix::Do("Delete it.".to_owned()))),
            }
            continue;
        }
        let line = Line { words, block: None, remarks: std::mem::take(&mut remarks) };
        if is_section {
            open.push((line, std::mem::take(&mut lines)));
        } else {
            lines.push(line);
        }
    }
    match open.pop() {
        Some((head, _)) => {
            let fix = Fix::Add("after its last line".to_owned(), format!("</{}>", written(head.name())));
            Err(Problem::new(head.at(), "this section has no end", fix))
        }
        None => Ok(lines),
    }
}

/// The names of sections as people write them.
fn written(name: &str) -> &str {
    let all = [
        "VirtualHost",
        "Directory",
        "DirectoryMatch",
        "Files",
        "FilesMatch",
        "Location",
        "LocationMatch",
        "IfModule",
        "IfDefine",
        "IfVersion",
        "Proxy",
        "ProxyMatch",
        "Limit",
        "LimitExcept",
        "RequireAll",
        "RequireAny",
        "RequireNone",
        "If",
        "ElseIf",
        "Else",
    ];
    all.into_iter().find(|known| known.eq_ignore_ascii_case(name)).unwrap_or(name)
}

/// Modules of Apache whose work this server does, or that change nothing for visitors.
const MODULES: &str = " access_compat alias allowmethods auth_basic authn_core authn_file authz_core authz_host authz_user autoindex \
    brotli cache cache_disk deflate dir env expires filter headers http2 include_optional lbmethod_bybusyness lbmethod_byrequests \
    lbmethod_bytraffic log_config logio mime mpm_event mpm_prefork mpm_worker negotiation proxy proxy_balancer proxy_fcgi proxy_http \
    proxy_http2 proxy_wstunnel remoteip reqtimeout rewrite security2 setenvif slotmem_shm so socache_shmcb ssl status unique_id unixd \
    version vhost_alias ";

/// The name of a line that stands for a file with rules of ModSecurity. The firewall reads such a file itself.
pub const RULES: &str = "rule file";

/// What the last line `SecRuleEngine` of a file with rules says. Nothing if this is not such a file.
fn rules_in(path: &Path) -> Option<String> {
    let text = String::from_utf8_lossy(&named::read(path).ok()?).to_lowercase();
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).peekable();
    lines.peek()?.strip_prefix("sec")?.starts_with(|c: char| c.is_ascii_lowercase()).then_some(())?;
    let engine = lines.filter_map(|line| line.strip_prefix("secruleengine")).next_back();
    Some(engine.map(|value| value.trim().trim_matches(['"', '\'']).to_owned()).unwrap_or_default())
}

struct Reader<'a> {
    sources: &'a mut Sources,
    /// What `Define` and the file `envvars` say.
    known: HashMap<String, String>,
    /// Where paths begin. A copy of the folder may lie somewhere else than its files say.
    bases: Vec<PathBuf>,
    loaded: HashSet<String>,
}

/// Reads a file, or the main file of a folder, with everything that it includes.
pub fn read(sources: &mut Sources, path: &Path) -> Result<Vec<Line>, Problem> {
    let main = MAINS.iter().map(|name| path.join(name)).find(|path| named::is_file(path)).unwrap_or_else(|| path.to_owned());
    let folder = main.parent().unwrap_or(Path::new("/")).to_owned();
    let mut bases = vec![folder.clone()];
    bases.extend(folder.parent().map(Path::to_owned));
    let mut reader = Reader { known: HashMap::new(), bases, loaded: HashSet::new(), sources };
    for line in named::read_to_string(&folder.join("envvars")).unwrap_or_default().lines() {
        let Some((name, value)) = line.trim().trim_start_matches("export ").split_once('=') else { continue };
        let mut parts = value.trim_matches(['"', '\'']).split('$');
        let mut value = parts.next().unwrap_or("").to_owned();
        for part in parts {
            let part = part.trim_start_matches('{');
            let end = part.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(part.len());
            value.push_str(reader.known.get(&part[..end]).map_or("", |known| known));
            value.push_str(part[end..].trim_start_matches('}'));
        }
        reader.known.insert(name.to_owned(), value);
    }
    let mut out = Vec::new();
    reader.file(&main, &Word::default(), 0, &mut out)?;
    reader.access_files(&mut out)?;
    Ok(out)
}

/// The files that Apache begins with.
pub const MAINS: [&str; 3] = ["apache2.conf", "httpd.conf", "conf/httpd.conf"];

impl Reader<'_> {
    fn file(&mut self, path: &Path, from: &Word, depth: usize, out: &mut Vec<Line>) -> Result<(), Problem> {
        if depth > 16 {
            let fix = Fix::Do("Delete one of these \"Include\" lines.".to_owned());
            return Err(Problem::new(from.at, "these files include each other without end", fix));
        }
        if named::is_dir(path) {
            ["*", ".*"].iter().for_each(|all| self.sources.seek(path, all));
            let mut paths =
                named::list(path).map_err(|why| crate::load::cannot_read(from.at, path, format!("{}: {why}", path.display())))?;
            paths.sort();
            for entry in paths {
                if named::is_file(&entry) || named::is_dir(&entry) {
                    self.file(&entry, from, depth + 1, out)?;
                }
            }
            return Ok(());
        }
        if depth > 0
            && let Some(engine) = rules_in(path)
        {
            let word = |text: String| Word { text, ..from.clone() };
            let words = vec![word(RULES.to_owned()), word(path.to_string_lossy().into_owned()), word(engine)];
            out.push(Line { words, block: None, remarks: Vec::new() });
            return Ok(());
        }
        let file = self.sources.read(path).map_err(|why| crate::load::cannot_read(from.at, path, why))?;
        let lines = parse(self.sources, file)?;
        self.take(lines, depth, out)
    }

    fn find(&self, at: At, name: &str) -> Vec<PathBuf> {
        let mut rest = name;
        loop {
            let all = |base: &PathBuf| {
                self.sources.seek(base, rest);
                let (found, broken) = glob::paths(base, rest);
                self.sources.cannot_list(at, broken);
                found.into_iter().filter(|path| named::is_file(path) || named::is_dir(path)).collect::<Vec<_>>()
            };
            let found = self.bases.iter().map(all).find(|found| !found.is_empty()).unwrap_or_default();
            match rest.trim_start_matches('/').split_once('/') {
                Some((_, shorter)) if found.is_empty() && name.starts_with('/') => rest = shorter,
                _ => return found,
            }
        }
    }

    fn fill(&self, word: &mut Word) -> Result<(), Problem> {
        let mut from = 0;
        while let Some(start) = word.text[from..].find("${").map(|at| at + from) {
            let Some(end) = word.text[start..].find('}').map(|at| at + start) else { break };
            let name = &word.text[start + 2..end];
            from = end;
            if name.is_empty() || name.contains(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                continue;
            }
            let Some(value) = self.known.get(name) else {
                let fix = Fix::Do(format!("Write \"Define {name} VALUE\" above this line, or the value itself in its place."));
                return Err(Problem::new(word.at, format!("nothing says what ${{{name}}} is"), fix));
            };
            from = start + value.len();
            word.text.replace_range(start..=end, value);
        }
        Ok(())
    }

    /// Whether the lines in an `<IfModule>`, `<IfDefine>` or `<IfVersion>` count.
    fn holds(&self, line: &Line) -> bool {
        let text = line.words.get(1).map_or("", |word| &word.text);
        let (is_not, name) = text.strip_prefix('!').map_or((false, text), |name| (true, name));
        is_not
            != match line.name() {
                "ifdefine" => self.known.contains_key(name),
                "ifmodule" => {
                    let name = name.trim_start_matches("mod_").trim_end_matches(".c").trim_end_matches("_module");
                    MODULES.contains(&format!(" {name} ")) || self.loaded.contains(name.trim_end_matches(|c: char| c.is_ascii_digit()))
                }
                _ => {
                    let sign = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
                    let version = line.words.get(2).map_or(&name[sign.len()..], |word| &word.text);
                    let parts: Vec<u32> = version.split('.').filter_map(|part| part.parse().ok()).collect();
                    let ours = &[2, 4, 66][..parts.len().min(3)];
                    match sign {
                        ">" => *ours > *parts,
                        ">=" => *ours >= *parts,
                        "<" => *ours < *parts,
                        "<=" => *ours <= *parts,
                        _ => *ours == *parts,
                    }
                }
            }
    }

    fn take(&mut self, lines: Vec<Line>, depth: usize, out: &mut Vec<Line>) -> Result<(), Problem> {
        for mut line in lines {
            if line.remarks.last().is_some_and(|remark| remark.starts_with(SKIP)) {
                self.sources.leave_out(&line, INSTEAD);
                continue;
            }
            line.words[1..].iter_mut().try_for_each(|word| self.fill(word))?;
            let first = line.words.get(1).cloned().unwrap_or_default();
            match line.name() {
                "define" => {
                    self.known.insert(first.text, line.words.get(2).map(|word| word.text.clone()).unwrap_or_default());
                }
                "undefine" => {
                    self.known.remove(&first.text);
                }
                "serverroot" => {
                    self.bases.insert(0, first.text.into());
                    out.push(line);
                }
                "include" | "includeoptional" => {
                    if first.text.is_empty() || line.words.len() != 2 {
                        let fix = Fix::Do("Name one file or folder on each line, for example Include sites/*.conf".to_owned());
                        return Err(Problem::new(line.at(), "this line needs one path", fix));
                    }
                    let found = self.find(first.at, &first.text);
                    if found.is_empty() && line.name() == "include" {
                        if first.text.contains(['*', '?', '[']) {
                            let text = format!("no file or folder matches {}", first.text);
                            let path = first.text.replace('\\', "\\\\").replace('"', "\\\"");
                            let fix = format!(r#"Correct the path, or write IncludeOptional "{path}" if the files may be absent."#);
                            return Err(Problem::new(first.at, text, Fix::Do(fix)));
                        }
                        let base = self.bases[0].clone();
                        return Err(crate::load::no_file(&base, &first));
                    }
                    for path in &found {
                        self.file(path, &first, depth + 1, out)?;
                    }
                }
                "ifmodule" | "ifdefine" | "ifversion" if line.block.is_some() => {
                    if self.holds(&line) {
                        self.take(line.block.unwrap_or_default(), depth, out)?;
                    } else if line.name() == "ifmodule" && !first.text.starts_with('!') {
                        out.push(line);
                    }
                }
                name => {
                    if name == "loadmodule" {
                        let name = first.text.trim_end_matches("_module").trim_end_matches(|c: char| c.is_ascii_digit());
                        self.loaded.extend((name == "php").then(|| name.to_owned()));
                    }
                    if let Some(block) = line.block.take() {
                        let mut inner = Vec::new();
                        self.take(block, depth, &mut inner)?;
                        line.block = Some(inner);
                    }
                    out.push(line);
                }
            }
        }
        Ok(())
    }
}

/// Says in our language what these lines of Apache say.
pub fn translate(sources: &Sources, lines: &[Line]) -> Translated {
    let plain = sites::Plain::read(lines);
    let mut sites = sites::Sites::new(sources, plain.as_ref().map_or(lines, |plain| &plain.lines));
    sites.translate();
    behind::check(behind::APACHE, lines, &mut sites.said.problems);
    let mut said = sites.said;
    if let Some(plain) = plain {
        said.problems.extend(plain.problems);
        said.notes.extend(plain.notes);
    }
    said
}
