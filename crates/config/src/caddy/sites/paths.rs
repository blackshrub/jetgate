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

/// The place of a "uri strip_prefix" for the whole path of a block, which makes that block a "handle_path".
pub(super) fn strips(block: &[Line], path: &str) -> Option<usize> {
    // Caddy goes through these lines first, and they see the whole path.
    let is_before = |line: &Line| {
        let has_path = line.words.len() > 2 && line.words[1].text.starts_with(['/', '@']);
        has_path && matches!(line.name(), "root" | "header" | "redir" | "rewrite")
    };
    let is_strip = |line: &Line| {
        let words: Vec<_> = line.words.iter().map(|word| &*word.text).filter(|text| *text != "*").collect();
        words == ["uri", "strip_prefix", path]
    };
    if block.iter().any(is_before) { None } else { block.iter().position(is_strip) }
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

    /// Any "uri" but the one that leaves out the whole path of its block.
    pub(super) fn uri(&mut self, line: &Line, words: &[Word]) {
        let (text, fix) = match words.first().map_or("", |word| &*word.text) {
            "strip_prefix" => (
                "jetgate leaves out the start of a path for a whole block, and here it is not the path of the block",
                "Write handle_path /api/* { reverse_proxy app:3000 }, which leaves out /api",
            ),
            "query" => ("jetgate does not change the query of a request", "Take the line out if the application does without it"),
            _ => ("jetgate does not change a part of a path with \"uri\"", "jetgate has a line for that: rewrite ^/old/(.*)$ /new/{1}"),
        };
        self.wrong(line.at(), text, fix);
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
