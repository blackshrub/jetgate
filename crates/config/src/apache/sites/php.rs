//! PHP behind Apache: which files are scripts, who runs them, and which folders keep them closed.
use super::{Line, Sites, Word, htaccess, is_in, make, paths::block, word};
use crate::pattern::Pattern;
use plain::named::From;

/// What is a script, also with more of a path behind it.
const SCRIPTS: &str = r"(php|phtml|phar)(/|$)";
/// The names between reading and `settled`: values for PHP, and a block for names that scripts seldom have.
const VALUE: &str = "php-value";
const ADMIN: &str = "php-admin";
pub(super) const TOO: &str = "php-too";
/// What a connection to PHP-FPM may say, and jetgate decides by itself.
const BY_ITSELF: &str = " enablereuse disablereuse max min smax acquire ttl flushpackets flushwait iobuffersize retry keepalive ";
const FPM: &str = "SetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"";

pub(super) enum Says {
    /// This program runs the scripts, also `.phtml` and `.phar` if the names say so.
    Runs(Line, bool),
    /// Scripts here neither run nor go out as text.
    Shut,
    Here(Line),
    Nothing,
}

fn value(line: &Line) -> String {
    line.words.get(1).map(|word| word.text.to_ascii_lowercase()).unwrap_or_default()
}

fn names_scripts(line: &Line) -> bool {
    line.words.iter().skip(1).any(|word| is_in(" php phtml phar ", &word.text.trim_start_matches('.').to_ascii_lowercase()))
}

pub(super) fn is_about(line: &Line) -> bool {
    let value = value(line);
    match line.name() {
        "php_value" | "php_flag" | "php_admin_value" | "php_admin_flag" | "fallbackresource" => true,
        "sethandler" => value.contains("php") || value.starts_with("proxy:") || is_in(" none default-handler ", &value),
        "addhandler" => value.contains("php") || value.starts_with("proxy:"),
        "removehandler" | "removetype" => names_scripts(line),
        "proxypassmatch" => line.words.get(2).is_some_and(|word| word.text.contains("fcgi://")),
        _ => false,
    }
}

/// Debian and Red Hat ask first whether the script is there. jetgate always does.
pub(super) fn is_there(line: &Line) -> bool {
    line.name() == "if" && line.words.iter().skip(1).map(|word| &*word.text).collect::<Vec<_>>().join(" ") == "-f %{REQUEST_FILENAME}"
}

/// `<Proxy "fcgi://localhost:9000">`, which says how the connections to PHP-FPM are.
pub(super) fn is_worker(line: &Line) -> bool {
    line.name() == "proxy" && line.words.get(1).is_some_and(|word| word.text.contains("fcgi://"))
}

/// The address in our words, and the folder behind it.
fn server(text: &str) -> Option<(String, &str)> {
    let (socket, rest) = match text.strip_prefix("unix:") {
        Some(rest) => rest.split_once('|').map(|(socket, rest)| (Some(socket), rest))?,
        None => (None, text),
    };
    let rest = rest.strip_prefix("fcgi://")?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let address = match socket {
        Some(socket) => socket.starts_with('/').then(|| socket.to_owned())?,
        None if host.is_empty() || host.contains('$') => return None,
        None if host.rsplit_once(':').is_some_and(|(_, port)| port.parse::<u16>().is_ok()) => host.to_owned(),
        None => format!("{host}:8000"),
    };
    Some((address, path))
}

/// Which names these are: `x.php`, `x.phtml` or `x.phar`, and all others.
fn fits(head: &[Word]) -> [bool; 3] {
    let is_one = |name: &str| match head {
        [ending] => name.ends_with(ending.text.trim_start_matches('*')),
        [_, pattern, ..] => Pattern::new(&pattern.text, false).is_ok_and(|pattern| pattern.is_match(name.as_bytes())),
        [] => false,
    };
    [is_one("/x.php"), is_one("/x.phtml") || is_one("/x.phar"), is_one("/x.html") || is_one("/x")]
}

/// The block that refuses the scripts below this address.
pub(super) fn shut(about: &Word, url: &str) -> (Vec<Word>, Line) {
    let signs = url.trim_end_matches('/').chars().flat_map(|sign| {
        let is_plain = sign.is_alphanumeric() || matches!(sign, '/' | '-' | '_');
        (!is_plain).then_some('\\').into_iter().chain([sign])
    });
    let start: String = signs.collect();
    let start = if start.is_empty() { start } else { format!("^{start}/.*") };
    let head = vec![word(about, "~"), word(about, format!(r"(?i){start}\.{SCRIPTS}"))];
    (head, Line { words: vec![word(about, "respond"), word(about, "403")], block: None, remarks: Vec::new() })
}

/// The way of a request that is no file: to this page, or to nobody.
fn way(line: &Line, last: &str) -> Line {
    make(line, "try", ["{path}", "{path}/", last].map(|text| word(&line.words[0], text)).to_vec())
}

fn has(lines: &[Line], name: &str) -> bool {
    lines.iter().any(|line| line.name() == name)
}

/// Whether a line of this name stands anywhere, or a word that ends like a script.
fn is_said(lines: &[Line]) -> bool {
    lines.iter().any(|line| {
        line.name() == "php" || line.words.iter().any(|word| word.text.contains(".php")) || line.block.as_deref().is_some_and(is_said)
    })
}

impl<'a> Sites<'a> {
    fn runs_inside(&mut self, line: &Line) {
        if self.is_new("php inside") {
            let text = "this is for PHP inside of Apache, and jetgate hands scripts to PHP-FPM";
            self.wrong(line.at(), text, format!("Install PHP-FPM, and write into <FilesMatch \"\\.php$\">: {FPM}"));
        }
    }

    /// What `ProxySet` and the end of `ProxyPassMatch` say. The seconds to wait for an answer come back.
    fn keys(&mut self, words: &[Word]) -> Option<String> {
        let mut timeout = None;
        for one in words {
            match one.text.split_once('=') {
                Some((name, value)) if name.eq_ignore_ascii_case("timeout") => {
                    let is_number = !value.is_empty() && value.bytes().all(|sign| sign.is_ascii_digit());
                    timeout = Some(if is_number { format!("{value}s") } else { value.to_owned() });
                }
                Some((name, _)) if is_in(BY_ITSELF, &name.to_ascii_lowercase()) => {}
                _ => {
                    let text = format!("jetgate has nothing like \"{}\" for PHP-FPM", one.text);
                    self.wrong(one.at, text, "Take it out. \"timeout=60\" can stand here");
                }
            }
        }
        timeout
    }

    /// The inside of `<Proxy "fcgi://...">`.
    pub(super) fn worker(&mut self, line: &'a Line) {
        for inner in line.block.iter().flatten() {
            if inner.name() == "proxyset" {
                self.keys(&inner.words[1..]);
            } else {
                self.other(inner);
            }
        }
    }

    /// `php` with its address. The folder that PHP-FPM knows and the time to wait stand in its block until `settled`.
    fn runs(&mut self, line: &Line, to: &str, site: &'a [Line], root: Option<&str>, own: Option<String>) -> Option<Line> {
        let (address, _) = server(to)?;
        let about = &line.words[0];
        let mut timeout = own;
        for place in [site, self.main] {
            for proxy in place.iter().filter(|line| is_worker(line)) {
                let name = proxy.words[1].text.trim_end_matches('/');
                let is_same = to.trim_end_matches('/') == name || server(name).is_some_and(|(other, _)| other == address);
                let end = to.rsplit('|').next().unwrap_or(to).trim_end_matches('/');
                if timeout.is_none() && (is_same || end == name) {
                    let sets = proxy.block.iter().flatten().filter(|line| line.name() == "proxyset");
                    timeout = sets.flat_map(|line| self.keys(&line.words[1..])).last();
                }
            }
        }
        let mut inner = Vec::new();
        inner.extend(root.map(|root| make(line, "root", vec![word(about, root)])));
        inner.extend(timeout.map(|time| make(line, "timeout", vec![word(about, "answer"), word(about, time)])));
        Some(Line { block: (!inner.is_empty()).then_some(inner), ..make(line, "php", vec![word(about, address)]) })
    }

    /// What a line says about PHP. `head` are the names of the section that it stands in.
    pub(super) fn php(&mut self, line: &Line, head: Option<&[Word]>, site: &'a [Line]) -> Option<Says> {
        if !is_about(line) {
            return None;
        }
        let about = &line.words[0];
        let shown = self.shown(line);
        let names = head.map(fits);
        Some(match line.name() {
            name @ ("php_value" | "php_flag" | "php_admin_value" | "php_admin_flag") => {
                let [_, key, value] = &line.words[..] else {
                    self.wrong(line.at(), format!("\"{shown}\" needs a name and a value"), format!("Such as: {name} memory_limit 256M"));
                    return Some(Says::Nothing);
                };
                if key.text.eq_ignore_ascii_case("engine") {
                    let is_on = is_in(" on 1 true yes ", &value.text.to_ascii_lowercase());
                    return Some(if is_on { Says::Nothing } else { Says::Shut });
                }
                if value.text.contains(['{', '}', '"', '\n']) {
                    let text = format!("\"{shown}\" has a sign that cannot go to PHP-FPM with a request");
                    self.wrong(line.at(), text, "Write the value into the pool of PHP-FPM, such as: php_value[NAME] = VALUE");
                    return Some(Says::Nothing);
                }
                let is_plain = value.text.chars().all(|sign| sign.is_alphanumeric() || "_-./:,".contains(sign));
                let value = match &*value.text {
                    "none" => "",
                    value if is_plain => value,
                    value => &format!("\"{value}\""),
                };
                let kind = if name.starts_with("php_admin") { ADMIN } else { VALUE };
                Says::Here(make(line, kind, vec![word(about, &*key.text), word(about, format!("{}={value}", key.text))]))
            }
            "fallbackresource" => match line.words.get(1).map(|word| &*word.text) {
                Some(page) if page.eq_ignore_ascii_case("disabled") => Says::Here(way(line, "404")),
                Some(page) if page.starts_with('/') && !page.contains(['{', '?']) => Says::Here(way(line, &format!("{page}{{?query}}"))),
                _ => {
                    let text = format!("\"{shown}\" needs an address of this site that begins with a slash");
                    self.wrong(line.at(), text, "Such as: FallbackResource /index.php");
                    Says::Nothing
                }
            },
            "proxypassmatch" => {
                let (pattern, to) = (&line.words[1], &*line.words[2].text);
                let is_whole = pattern.text.starts_with("^/(") || pattern.text.starts_with("^(/");
                let folder = server(to).map(|(_, path)| path.strip_suffix("$1").unwrap_or(path).trim_end_matches('/'));
                let folder = folder.filter(|folder| is_whole && !folder.contains('$'));
                let [true, too, false] = fits(&[about.clone(), pattern.clone()]) else {
                    return Some(self.not_by_name(line));
                };
                let own = self.keys(&line.words[3..]);
                let php = folder.and_then(|folder| self.runs(line, to, site, Some(if folder.is_empty() { "/" } else { folder }), own));
                match php {
                    Some(php) => Says::Runs(php, too),
                    None => self.not_by_name(line),
                }
            }
            "removehandler" | "removetype" => Says::Shut,
            "sethandler" if is_in(" none default-handler ", &value(line)) => match names {
                None | Some([true, ..]) => Says::Shut,
                Some(_) if head.is_some_and(|head| head.iter().any(|word| word.text.contains("ph"))) => self.not_by_name(line),
                Some(_) => Says::Nothing,
            },
            _ => {
                let handler = &*line.words[1].text;
                if handler.ends_with("php-source") {
                    self.once(line.at(), "jetgate shows nobody the source of a script".to_owned(), Some("Take the line out"));
                    return Some(Says::Nothing);
                }
                let Some(to) = handler.strip_prefix("proxy:") else {
                    self.runs_inside(line);
                    return Some(Says::Nothing);
                };
                let names = if line.name() == "addhandler" { names_scripts(line).then_some([true, false, false]) } else { names };
                let Some((_, path)) = server(to) else {
                    let text = format!("\"{shown}\" names no address of PHP-FPM");
                    self.wrong(line.at(), text, format!("Write its socket or its port, such as: {FPM}"));
                    return Some(Says::Nothing);
                };
                let top = [site, self.main].into_iter().find_map(|lines| super::last(lines, "documentroot"));
                if !path.trim_end_matches('/').is_empty() && top.is_none_or(|top| top.text.trim_matches('/') != path.trim_matches('/')) {
                    let text =
                        format!("Apache writes \"{path}\" in front of the whole path of each script, so PHP-FPM looks in a wrong folder");
                    self.wrong(line.at(), text, format!("End the address with the name of the host, such as: {FPM}"));
                    return Some(Says::Nothing);
                }
                match (names, self.runs(line, to, site, None, None)) {
                    (Some([true, too, false]), Some(php)) => Says::Runs(php, too),
                    _ => self.not_by_name(line),
                }
            }
        })
    }

    fn not_by_name(&mut self, line: &Line) -> Says {
        let text = format!("\"{}\" is not about all scripts of a folder or a site, and this version reads nothing else", self.shown(line));
        self.once(line.at(), text, Some(&format!("Write into <FilesMatch \"\\.php$\">: {FPM}")));
        Says::Nothing
    }

    /// Makes one line of all that is said about PHP. `base` is the address and the folder of the files around, if there are files.
    pub(super) fn settled(&mut self, lines: &mut Vec<Line>, base: Option<(&str, &str)>) {
        let is_ours = |line: &Line| line.name() == "php" || is_in(&format!(" {VALUE} {ADMIN} {TOO} "), line.name());
        let (ours, mut out): (Vec<_>, Vec<_>) = std::mem::take(lines).into_iter().partition(is_ours);
        let php = ours.iter().find(|line| line.name() == "php");
        match (base, php) {
            // An application answers here, and not the files.
            (None, _) => out.retain(|line| line.name() != "try"),
            (Some(_), None) => ours.iter().take(1).for_each(|line| self.runs_inside(line)),
            (Some((url, folder)), Some(php)) => {
                let (beside, mut inner): (Vec<_>, Vec<_>) = php.block.iter().flatten().cloned().partition(|line| line.name() == "timeout");
                inner.iter_mut().for_each(|line| line.words[1].text.push_str(url));
                inner.retain(|line| line.words[1].text != folder);
                for (kind, param) in [(VALUE, "PHP_VALUE"), (ADMIN, "PHP_ADMIN_VALUE")] {
                    let values: Vec<_> = ours.iter().filter(|line| line.name() == kind).map(|line| &*line.words[2].text).collect();
                    if !values.is_empty() {
                        let about = &php.words[0];
                        inner.push(make(php, "param", vec![word(about, param), word(about, values.join("\n"))]));
                    }
                }
                out.extend(beside);
                out.push(Line { block: (!inner.is_empty()).then_some(inner), ..php.clone() });
                if !has(&out, "try") {
                    out.push(way(php, "404"));
                }
            }
        }
        *lines = out;
    }

    /// Nobody gets the source of a script where nothing runs it.
    pub(super) fn no_source(&mut self, from: &Line, folder: Option<&str>, top: &[Line], lines: &mut Vec<Line>) {
        let is_there = folder.is_some_and(|folder| From::Site.is_file(&std::path::Path::new(folder).join("index.php")));
        if (is_there || is_said(lines) || !has(lines, "index") && is_said(top)) && close(from, lines, false) && self.is_new("no source") {
            let text = "nothing runs PHP in some folders here, so jetgate refuses the scripts in them with status 403 and never sends their source";
            self.note(from.at(), text);
        }
    }
}

/// Closes the scripts in each block that has files and nobody who runs them.
fn close(from: &Line, lines: &mut Vec<Line>, runs: bool) -> bool {
    let has_files = has(lines, "files") || has(lines, "file");
    let runs = has(lines, "php") || runs && !has_files;
    let mut is_closed = false;
    for line in lines.iter_mut() {
        let head = &line.words[0].text;
        let is_place = head.ends_with("/*") || head == "~" && line.block.iter().flatten().any(|line| is_in(" files file ", line.name()));
        if let Some(inner) = line.block.as_mut().filter(|_| is_place) {
            is_closed |= close(from, inner, runs);
        }
    }
    let (head, refusal) = shut(&from.words[0], "");
    let is_known = lines.iter().any(|line| line.words.len() == 2 && line.words[1].text == head[1].text);
    if !runs && !is_known && !["app", "respond", "redirect"].iter().any(|name| has(lines, name)) {
        lines.push(block(head, vec![refusal]));
        is_closed = true;
    }
    is_closed
}

/// Whether this block has files of its own, so that a program around it does not run them.
pub(super) fn has_own(lines: &[Line]) -> bool {
    lines.iter().any(|line| line.name() == "files" || line.name() == "file" && line.words[1].text.ends_with(".php"))
}

/// The line that has names like `.phtml` run too.
pub(super) fn too(about: &Word) -> (Vec<Word>, Line) {
    let line = Line { words: vec![word(about, TOO)], block: None, remarks: Vec::new() };
    (vec![word(about, "~"), word(about, r"\.(phar|phtml)$")], line)
}

/// Whether these lines come from a file `.htaccess`.
pub(super) fn is_inside(around: &[&Line]) -> bool {
    around.last().is_some_and(|one| one.name() == htaccess::FILE)
}
