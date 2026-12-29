//! What Caddy does with the path of a request: files that it looks for, other paths, and the scripts of PHP.

use super::Sites;
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};

/// The path that gets what is not there, for Caddy and for our "php".
pub(super) const SCRIPT: &str = "/index.php";

/// "php_fastcgi".
pub(super) struct Php {
    pub line: Line,
    /// What "try_files" says in its block.
    tries: Option<Line>,
}

impl Php {
    /// Our lines behind those for the folder. The block stands for `below` in it, and does not see `cut`. If it sees the whole path,
    /// ours looks for the same files by itself.
    pub(super) fn lines(&self, cut: &str, below: &str) -> Vec<Line> {
        let own = || usual(&self.line, &format!("{cut}{SCRIPT}{{?query}}"));
        let tries = self.tries.clone().or_else(|| (!cut.is_empty()).then(own));
        let mut php = self.line.clone();
        for option in php.block.iter_mut().flatten().filter(|option| option.name() == "root" && !below.is_empty()) {
            let root = &mut option.words[1].text;
            *root = format!("{}{below}", root.trim_end_matches('/'));
        }
        tries.into_iter().chain([php]).collect()
    }
}

/// What is looked for if no line says something else: the file, the folder, and then `end`.
fn usual(from: &Line, end: &str) -> Line {
    make(from, "try", ["{path}", "{path}/", end].map(|text| word(&from.words[0], text)).to_vec())
}

/// What is not the same as in Caddy behind every "uri" that is read.
pub(super) const SLASHES: &str = "an address with %2F in it reaches the application with a slash there, and Caddy leaves it as it is";
pub(super) const CAPITALS: &str =
    "capitals count in the start of a path that \"uri strip_prefix\" leaves out, and Caddy takes /API for /api";

/// Whether a line is for some of the requests only.
fn has_matcher(line: &Line) -> bool {
    line.words.get(1).is_some_and(|word| word.text.starts_with(['/', '@']))
}

/// The place of a "uri strip_prefix" for the whole path of a block, which makes that block a "handle_path". In a "route" the lines
/// count as they are written.
pub(super) fn strips(block: &[Line], path: &str, is_written: bool) -> Option<usize> {
    // Caddy goes through these lines first, and they see the whole path.
    let is_before = |line: &Line| match line.name() {
        "vars" | "root" | "header" | "redir" | "rewrite" => line.words.len() > 2 && has_matcher(line),
        "log_skip" | "skip_log" => has_matcher(line),
        _ => false,
    };
    let is_strip = |line: &Line| {
        let words: Vec<_> = line.words.iter().map(|word| &*word.text).filter(|text| *text != "*").collect();
        words == ["uri", "strip_prefix", path]
    };
    let at = block.iter().position(is_strip)?;
    let is_first = if is_written { block[..at].iter().all(|line| line.name().starts_with('@')) } else { !block.iter().any(is_before) };
    is_first.then_some(at)
}

/// "uri strip_prefix" for a whole site. What Caddy does after it stands in a "handle_path", and in a "handle" for all other paths.
pub(super) fn split(lines: &[Line], order: &[&str]) -> Option<Vec<Line>> {
    let at = lines.iter().position(|line| line.name() == "uri")?;
    let words: Vec<_> = lines[at].words[1..].iter().map(|word| &*word.text).collect();
    let (front, path) = match words[..] {
        ["strip_prefix", path] | ["*", "strip_prefix", path] => (format!("{path}*"), path),
        [front, "strip_prefix", path] if matches!(front.strip_prefix(path), Some("*" | "/*")) => (front.to_owned(), path),
        _ => return None,
    };
    if path.len() < 2 || !path.starts_with('/') || path.ends_with('/') || path.contains(['{', '*', '%', '?']) {
        return None;
    }
    let others = || lines.iter().enumerate().filter(|(number, _)| *number != at).map(|(_, line)| line);
    let is_own = |line: &Line| match line.name() {
        "uri" | "handle" | "handle_path" | "route" | "invoke" => true,
        "encode" => has_matcher(line),
        _ => false,
    };
    if others().any(is_own) {
        return None;
    }
    let place = |name: &str| order.iter().position(|other| *other == if name == "basicauth" { "basic_auth" } else { name });
    let (after, mut out): (Vec<_>, Vec<_>) = others().cloned().partition(|line| place(line.name()) > place("uri"));
    let from = &lines[at];
    out.push(make(from, "handle_path", vec![word(&from.words[0], &front)]).with_block(after.clone()));
    out.push(make(from, "handle", Vec::new()).with_block(after));
    Some(out)
}

/// The files of a matcher that asks for nothing else.
fn files_of(matcher: &Line) -> Option<Vec<Word>> {
    let block = matcher.block.as_deref().unwrap_or_default();
    let (mut files, options) = match (&matcher.words[1..], block) {
        ([], [file]) if file.name() == "file" => (file.words[1..].to_vec(), file.block.as_deref().unwrap_or_default()),
        ([file, files @ ..], _) if file.text == "file" => (files.to_vec(), block),
        _ => return None,
    };
    for option in options {
        if option.name() != "try_files" {
            return None;
        }
        files.extend_from_slice(&option.words[1..]);
    }
    (!files.is_empty()).then_some(files)
}

/// "rewrite" to the file that a matcher has found is the long form of "try_files".
pub(super) fn with_try(lines: &[Line]) -> Option<Vec<Line>> {
    let mut paths = lines.iter().enumerate().filter(|(_, line)| matches!(line.name(), "rewrite" | "uri" | "try_files"));
    let (Some((at, line)), None) = (paths.next(), paths.next()) else { return None };
    let ("rewrite", [_, matcher, to]) = (line.name(), &line.words[..]) else { return None };
    if !matches!(&*to.text, "{file_match.relative}" | "{http.matchers.file.relative}") {
        return None;
    }
    let mut known = lines.iter().filter(|line| line.name() == matcher.text);
    let (Some(files), None) = (known.next().and_then(files_of), known.next()) else { return None };
    let mut out = lines.to_vec();
    out[at] = make(line, "try_files", files);
    Some(out)
}

/// The first other line that would not get the path that Caddy gives it if ours changes the path of the site first.
fn needs_path<'a>(lines: &'a [Line], uri: &Line) -> Option<&'a Line> {
    fn has_path(line: &Line) -> bool {
        let names = ["{path", "{uri", "{file}", "{dir}", "{http.request.uri", "{http.request.orig_uri"];
        line.name() != "try_files"
            && (line.words.iter().any(|word| names.iter().any(|name| word.text.contains(name)))
                || line.block.iter().flatten().any(has_path))
    }
    lines.iter().filter(|line| !line.name().starts_with('@') && line.at() != uri.at()).find(|line| match line.name() {
        "uri" | "rewrite" | "handle" | "handle_path" | "route" | "invoke" | "metrics" | "php_fastcgi" | "forward_auth"
        | "handle_errors" => true,
        "tls" | "try_files" => false,
        "root" if line.words.len() == 2 => false,
        _ => has_matcher(line) || has_path(line),
    })
}

/// Our "rewrite" for "uri strip_suffix". Caddy takes capitals for the same.
fn without_end(end: &str) -> Option<(String, String)> {
    if end.is_empty() || !end.is_ascii() || end.contains(['/', '{', '}', '%', '?', ' ']) {
        return None;
    }
    let mut plain = String::new();
    for sign in end.chars() {
        if r".+*()|[]^$\".contains(sign) {
            plain.push('\\');
        }
        plain.push(sign);
    }
    Some((format!("^(/.*)(?i:{plain})$"), "{1}".to_owned()))
}

/// Our "rewrite" for "uri path_regexp", if its pattern fits once at most, at the start. The rest of the path is one more group.
fn from_start(pattern: &str, new: &str) -> Option<(String, String)> {
    let mut signs = pattern.strip_prefix('^')?.chars().peekable();
    if !pattern.is_ascii() || pattern.contains(['%', ' ']) || !new.starts_with('/') {
        return None;
    }
    let (mut groups, mut depth, mut is_class) = (0_usize, 0_i32, false);
    while let Some(sign) = signs.next() {
        match sign {
            '\\' if matches!(signs.next(), None | Some('Q')) => return None,
            '[' if is_class => return None,
            ']' => is_class = false,
            _ if is_class || sign == '\\' => {}
            '[' => {
                is_class = true;
                signs.next_if_eq(&'^');
                signs.next_if_eq(&']');
            }
            '(' => {
                depth += 1;
                match signs.next_if_eq(&'?') {
                    None => groups += 1,
                    Some(_) if signs.next() == Some(':') => {}
                    Some(_) => return None,
                }
            }
            ')' => depth -= 1,
            '|' if depth == 0 => return None,
            _ => {}
        }
    }
    let (mut to, mut rest) = (String::new(), new);
    let is_plain = |text: &str| text.is_ascii() && !text.contains(['{', '}', '?', '%', ' ', '\\']);
    while let Some((before, behind)) = rest.split_once('$') {
        let is_name = |sign: char| sign.is_ascii_alphanumeric() || sign == '_';
        let (name, after) = match behind.strip_prefix('{') {
            Some(inner) => inner.split_once('}')?,
            None => behind.split_at(behind.find(|sign| !is_name(sign)).unwrap_or(behind.len())),
        };
        let is_number = name.bytes().all(|sign| sign.is_ascii_digit());
        let number = name.parse::<usize>().ok().filter(|number| is_number && (1..=groups).contains(number))?;
        if !is_plain(before) {
            return None;
        }
        to.push_str(before);
        to.push_str(&format!("{{{number}}}"));
        rest = after;
    }
    if !is_plain(rest) || depth != 0 || is_class {
        return None;
    }
    Some((format!("{pattern}(.*)$"), format!("{to}{rest}{{{}}}", groups + 1)))
}

/// A block with files and no "try" of its own would have the one around it.
pub(super) fn usual_try<'a>(mut around: impl Iterator<Item = &'a Line>, block: &mut Vec<Line>) {
    let has = |name: &str| block.iter().position(|line| line.name() == name);
    if let (Some(files), None) = (has("files"), has("try"))
        && around.any(|line| line.name() == "try")
    {
        let end = if has("php").is_some() { format!("{SCRIPT}{{?query}}") } else { "404".to_owned() };
        let own = usual(&block[files], &end);
        block.insert(files, own);
    }
}

impl Sites<'_> {
    /// "try_files" is our "try". Lines in a "handle_path" do not see `cut` at the start of the path.
    pub(super) fn tries(&mut self, line: &Line, words: &[Word], cut: &str) -> Option<Line> {
        line.block.iter().flatten().for_each(|option| self.unread(option, "\"try_files\""));
        let Some(last) = words.last() else {
            self.wrong(line.at(), "\"try_files\" needs the files to look for", "Write try_files {path} /index.html");
            return None;
        };
        let mut own: Vec<Word> = Vec::new();
        for from in words {
            if let Some(status) = from.text.strip_prefix('=') {
                own.push(word(from, status));
                continue;
            }
            let (path, query) = from.text.split_once('?').unwrap_or((&from.text, "{query}"));
            if query != "{query}" {
                let text = "\"try_files\" writes a new query here, and jetgate goes on with the one of the request";
                self.wrong(from.at, text, format!("Write {path} without a query. PHP finds the path in REQUEST_URI"));
                return None;
            }
            let mut to = self.value(&word(from, path))?;
            if !to.text.starts_with("{path}") {
                to.text = format!("{cut}/{}", to.text.trim_start_matches('/'));
                // Ours goes to the last path without the query. A page does not need it.
                if std::ptr::eq(from, last) && !to.text.ends_with(".html") {
                    to.text.push_str("{?query}");
                }
            }
            own.push(to);
        }
        // Caddy goes on with the path as it is when none of them is there.
        if own.last().is_some_and(|last| last.text.starts_with("{path}")) {
            for usual in ["{path}", "{path}/", "404"] {
                if !own.iter().any(|known| known.text == usual) {
                    own.push(word(last, usual));
                }
            }
        }
        // In Caddy a folder counts only with a slash at the end.
        own.insert(0, word(&line.words[0], "exact"));
        Some(make(line, "try", own))
    }

    /// "rewrite" to one path. Then the lines for that path count, as in our own language.
    pub(super) fn rewrite(&mut self, line: &Line, words: &[Word], is_inside: bool) -> Option<(Line, String)> {
        let [to] = words else {
            self.wrong(line.at(), "\"rewrite\" needs one path to go to", "Write rewrite /old /new");
            return None;
        };
        if is_inside {
            let fix = "Move it out of that block, with the whole path in front of it: rewrite /old/* /new";
            self.wrong(line.at(), "jetgate does not read \"rewrite\" inside another block", fix);
            return None;
        }
        let path = ["?{query}", "{?query}"].iter().find_map(|query| to.text.strip_suffix(query)).unwrap_or(&to.text);
        if !path.starts_with('/') || path.contains(['{', '?']) {
            let fix = "Write the whole path, such as /new. jetgate has a line for the rest: rewrite ^/old/(.*)$ /new/{1}";
            self.wrong(to.at, format!("jetgate reads \"rewrite\" with a fixed path, and not {}", to.text), fix);
            return None;
        }
        Some((make(line, "rewrite", vec![word(to, "^"), word(to, path)]), path.to_owned()))
    }

    /// Any "uri" but the one that leaves out the start of a path. `lines` are those around it.
    pub(super) fn uri(&mut self, line: &Line, words: &[Word], lines: &[Line], is_inside: bool) -> Option<Line> {
        const OURS: &str = "jetgate has a line for that: rewrite ^/old/(.*)$ /new/{1}";
        let said: Vec<_> = words.iter().map(|word| &*word.text).collect();
        let kind = said.first().copied().unwrap_or_default();
        let (found, text, fix) = match said[..] {
            ["strip_suffix", end] => (
                without_end(end),
                "jetgate leaves out a fixed end of a path, without a slash and without a placeholder",
                "Write the end as it is, as in: uri strip_suffix .html",
            ),
            ["path_regexp", pattern, new] => (
                from_start(pattern, new),
                "\"uri path_regexp\" may change several places here, and jetgate changes the start of a path once",
                "Begin the pattern with ^ and the new text with /, as in: uri path_regexp ^/old/ /new/",
            ),
            ["strip_prefix", ..] => (
                None,
                "jetgate leaves out the start of a path for a whole block, and here it is not the path of the block",
                "Write handle_path /api/* { reverse_proxy app:3000 }, which leaves out /api",
            ),
            ["replace", ..] => (None, "\"uri replace\" changes every place with this text, and jetgate changes a path as a whole", OURS),
            ["query", ..] => {
                (None, "jetgate does not change the query of a request", "Take the line out if the application does without it")
            }
            _ => (None, "jetgate does not change a part of a path with \"uri\"", OURS),
        };
        let Some((pattern, to)) = found else {
            self.wrong(line.at(), text, fix);
            return None;
        };
        if is_inside || has_matcher(line) {
            let fix = "Write it in the site itself and without a matcher, or give these paths a site of their own";
            self.wrong(line.at(), format!("jetgate reads \"uri {kind}\" for a whole site only"), fix);
            return None;
        }
        if let Some(other) = needs_path(lines, line) {
            let text =
                format!("jetgate changes the path before all other lines, and \"{}\" in this site depends on the path", other.name());
            self.wrong(line.at(), text, format!("Give the paths of \"uri {kind}\" a site of their own"));
            return None;
        }
        self.note(line.at(), SLASHES);
        Some(make(line, "rewrite", vec![word(&words[1], &pattern), word(&words[1], &to)]))
    }

    /// "php_fastcgi" is our "php", which also sends the files next to the scripts.
    pub(super) fn php(&mut self, line: &Line, words: &[Word], cut: &str) -> Option<Php> {
        if words.is_empty() {
            let fix = "Write php_fastcgi unix//run/php/php-fpm.sock, or php_fastcgi 127.0.0.1:9000";
            self.wrong(line.at(), "\"php_fastcgi\" needs the address of PHP-FPM", fix);
            return None;
        }
        let mut servers = Vec::new();
        for from in words {
            let mut server = self.value(from)?;
            server.text = server.text.strip_prefix("unix/").unwrap_or(&server.text).to_owned();
            server.comma = servers.len() + 1 < words.len();
            servers.push(server);
        }
        let (mut tries, mut block) = (None, Vec::new());
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("root", [folder]) => block.push(make(option, "root", vec![self.path(folder)])),
                ("split", [end]) if end.text == ".php" => {}
                ("index", [name]) if name.text == "index.php" => {}
                ("env", [name, value]) => {
                    block.extend(self.value(value).map(|value| make(option, "param", vec![name.clone(), value])));
                }
                ("try_files", files @ [_, ..]) => tries = self.tries(option, files, cut),
                // jetgate does both by itself.
                ("resolve_root_symlink" | "capture_stderr", []) => {}
                _ => self.unread(option, "\"php_fastcgi\""),
            }
        }
        let php = make(line, "php", servers);
        let php = if block.is_empty() { php } else { php.with_block(block) };
        Some(Php { line: php, tries })
    }
}
