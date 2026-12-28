//! Sites of Caddy, and what they become.
use crate::{
    load::is_public,
    nginx::{Translated, make, word},
    tree::{At, Fix, Line, Problem, Sources, Word},
};
use std::{collections::HashSet, net::IpAddr, path::Path};

/// Directives that are not read yet, and a line of ours that does the same.
pub const LATER: &[(&[&str], &str)] = &[
    (&["reverse_proxy"], "app 127.0.0.1:3000"),
    (&["php_fastcgi"], "php /run/php/php-fpm.sock"),
    (&["handle", "handle_path", "route"], "/api/* { app 127.0.0.1:3000 }"),
    (&["try_files"], "try {path} {path}/ /index.html"),
    (&["rewrite", "uri"], "rewrite ^/old/(.*)$ /new/{1}"),
    (&["redir"], "redirect https://example.com{uri}"),
    (&["handle_errors", "intercept"], "errors 404 /404.html"),
    (&["error"], "respond 404"),
    (&["abort"], "deny all"),
    (&["basic_auth", "basicauth"], "login /etc/jetgate/users"),
    (&["forward_auth"], "ask 127.0.0.1:9091/verify { pass Remote-User }"),
    (&["header"], "header X-Frame-Options DENY"),
    (&["request_header"], "app-header X-Real-IP {client}"),
    (&["encode"], "compress gzip brotli zstd"),
    (&["request_body"], "upload 50MB"),
    (&["log", "log_append", "log_name", "log_skip", "skip_log"], "log /var/log/jetgate/access.log"),
    (&["bind"], "listen 192.0.2.5:8443 tls"),
    (&["vars"], "set {name} {header.x-name}"),
    (&["map"], "map {mobile} from {header.user-agent} { ~*phone 1 }"),
    (&["metrics"], "metrics"),
];

/// Directives that jetgate has no line for.
const WITHOUT: &[&str] = &["acme_server", "fs", "invoke", "method", "push", "templates", "tracing"];

const DONE: &[&str] = &["root", "file_server", "respond", "tls"];

/// Settings that change nothing for visitors.
const BY_ITSELF: &[&str] = &[
    "admin",
    "debug",
    "grace_period",
    "log",
    "ocsp_interval",
    "order",
    "persist_config",
    "renew_interval",
    "shutdown_delay",
    "skip_install_trust",
    "storage",
    "storage_check",
    "storage_clean_interval",
];

const FILES: &str = "tls /path/to/certificate.pem /path/to/key.pem";

/// An address in front of a site, with the port that it leads to.
struct Address<'a> {
    word: &'a Word,
    host: String,
    port: u16,
    tls: bool,
}

struct Sites<'a> {
    sources: &'a Sources,
    said: Translated,
    top: Vec<Line>,
    http: u16,
    https: u16,
    http3: bool,
    /// Whether visitors who come over HTTP are sent on to HTTPS.
    leads: bool,
    /// Whether sites get their certificates by themselves.
    gets: bool,
    /// Certificates come from an authority of Caddy itself.
    inside: bool,
    told: HashSet<&'static str>,
}

pub fn translate(sources: &Sources, blocks: &[Line], said: Translated) -> Translated {
    let (top, told) = (Vec::new(), HashSet::new());
    let mut sites = Sites { sources, said, top, http: 80, https: 443, http3: true, leads: true, gets: true, inside: false, told };
    let is_server = |block: &&Line| block.name() == "{" && !block.words[0].quoted;
    for option in blocks.iter().filter(is_server).flat_map(|block| block.block.iter().flatten()) {
        sites.setting(option);
    }
    let all: Vec<_> = blocks.iter().filter(|block| !is_server(block)).map(|site| (site, sites.addresses(site))).collect();
    let on = |port: u16| all.iter().flat_map(|(_, all)| all).filter(move |address| address.port == port).map(|address| &*address.host);
    // Who has a site of their own for HTTP is not sent on from there.
    let taken: HashSet<_> = on(sites.http).collect();
    let usual: HashSet<_> = on(sites.https).collect();
    let mut lines = Vec::new();
    for (site, addresses) in &all {
        sites.site(site, addresses, (&taken, &usual), &mut lines);
    }
    let remarks = vec![
        "Caddy did not check requests here. Now everything is checked, and what looks like an attack is".to_owned(),
        "written to the log but still let through. When the log is clean, take this line out.".to_owned(),
    ];
    let at = blocks.first().map(Line::at).unwrap_or_default();
    sites.said.lines = vec![Line { remarks, ..Line::new(at, ["rules", "watch"]) }];
    sites.said.lines.append(&mut sites.top);
    sites.said.lines.append(&mut lines);
    sites.said
}

/// Names that only this machine can mean.
fn is_here(host: &str) -> bool {
    let is_loopback = |ip: IpAddr| ip.is_loopback();
    host == "localhost" || host.ends_with(".localhost") || host.trim_matches(['[', ']']).parse().is_ok_and(is_loopback)
}

/// Whether Caddy puts something in here for each request, such as `{host}`.
fn has_placeholder(text: &str) -> bool {
    let is_name = |name: &str| name.starts_with(|c: char| c.is_ascii_lowercase()) && !name.contains([' ', '"', '\n', ':', '{']);
    text.split('{').skip(1).any(|part| part.split_once('}').is_some_and(|(name, _)| is_name(name)))
}

impl<'a> Sites<'a> {
    fn wrong(&mut self, at: At, text: impl Into<String>, fix: impl Into<String>) {
        self.said.problems.push(Problem::new(at, text, Fix::Do(fix.into())));
    }

    /// Says something once, at the first place where it holds.
    fn note(&mut self, at: At, text: &'static str) {
        if self.told.insert(text) {
            self.said.notes.push(Problem::note(at, text));
        }
    }

    /// Something that belongs to a line which is read, and is not read itself.
    fn unread(&mut self, option: &Line, of: &str) {
        let text = format!("jetgate does not read \"{}\" of {of}", option.name());
        self.wrong(option.at(), text, "Take it out if the site can do without it, or write the site in the language of jetgate");
    }

    /// A setting of the whole server.
    fn setting(&mut self, line: &Line) {
        let values: Vec<_> = line.words[1..].iter().map(|word| &*word.text).collect();
        match (line.name(), &*values) {
            (name, _) if BY_ITSELF.contains(&name) => {
                self.note(line.at(), "jetgate does this by itself or has no use for it: settings for logs, storage and administration");
            }
            ("email", [_]) => {
                let mail = &line.words[1];
                self.top.push(make(line, "certificates", vec![word(mail, "letsencrypt"), mail.clone()]));
            }
            (name @ ("http_port" | "https_port"), [port]) => match port.parse() {
                Ok(port) if name == "http_port" => self.http = port,
                Ok(port) => self.https = port,
                Err(_) => self.wrong(line.words[1].at, format!("\"{port}\" is not a port"), "Write a number from 1 to 65535"),
            },
            ("auto_https", ["off"]) => (self.leads, self.gets) = (false, false),
            ("auto_https", ["disable_redirects"]) => self.leads = false,
            ("auto_https", ["disable_certs"]) => self.gets = false,
            ("local_certs", []) => self.inside = true,
            ("servers", _) => {
                for option in line.block.iter().flatten() {
                    let has = |wanted: &str| option.words[1..].iter().any(|word| word.text == wanted);
                    match option.name() {
                        "protocols" if has("h1") && has("h2") && !has("h2c") => self.http3 = has("h3"),
                        "name" | "metrics" => {
                            self.note(option.at(), "jetgate counts all requests by itself, and its servers have no names")
                        }
                        _ => self.unread(option, "servers"),
                    }
                }
            }
            _ => self.unread(line, "the settings for the server"),
        }
    }

    fn addresses(&mut self, site: &'a Line) -> Vec<Address<'a>> {
        let first = &site.words[0];
        let is_directive =
            |name: &str| DONE.contains(&name) || WITHOUT.contains(&name) || LATER.iter().any(|(names, _)| names.contains(&name));
        if is_directive(&first.text) {
            let text = format!("the file begins with \"{}\", and the address of the site is missing", first.text);
            self.wrong(first.at, text, "Write it into the line above, such as example.com or :8080");
            return Vec::new();
        }
        if first.text.starts_with("&(") {
            let text = format!("jetgate does not read named routes such as {}", first.text);
            self.wrong(first.at, text, "Write these lines into a snippet, (name) { ... }, and import it where the route is invoked");
            return Vec::new();
        }
        let has_tls = site.block.iter().flatten().any(|line| line.name() == "tls");
        site.words.iter().filter_map(|word| self.address(word, has_tls)).collect()
    }

    fn address(&mut self, word: &'a Word, has_tls: bool) -> Option<Address<'a>> {
        let (scheme, rest) = word.text.split_once("://").unwrap_or(("", &word.text));
        let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !path.is_empty() {
            let text = format!("the address {} has a path, which is an old form", word.text);
            let fix = format!("Write the address without it, and the lines of the site into handle /{path} {{ ... }}");
            self.wrong(word.at, text, fix);
            return None;
        }
        let (host, port) = match name.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.ends_with(']') => (host, port),
            _ => (name, ""),
        };
        let port = match port {
            "" if scheme == "http" => self.http,
            "" => self.https,
            port => port.parse().ok().or_else(|| {
                self.wrong(word.at, format!("\"{port}\" is not a port"), "Write a number from 1 to 65535");
                None
            })?,
        };
        let is_other = scheme == "http" && port == self.https || scheme == "https" && port == self.http;
        if is_other || !matches!(scheme, "" | "http" | "https") {
            let text = format!("{scheme}:// and the port {port} do not go together");
            self.wrong(word.at, text, "Write http:// or https:// with a port of its own, or leave one of the two out");
            return None;
        }
        let is_usual = port == self.https || port != self.http && (!host.is_empty() || has_tls);
        Some(Address { word, host: host.to_lowercase(), port, tls: scheme == "https" || scheme.is_empty() && is_usual })
    }

    /// A path that does not begin with `/` is seen from the folder of the file.
    fn path(&mut self, path: &Word) -> Word {
        if has_placeholder(&path.text) {
            self.placeholder(path);
        }
        if path.text.starts_with('/') {
            return path.clone();
        }
        self.note(path.at, "a path without / at its start is seen from the folder of this file");
        let folder = self.sources.path(path.at.file).parent().unwrap_or(Path::new(""));
        let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_owned());
        word(path, folder.join(path.text.trim_start_matches("./")).to_string_lossy())
    }

    fn placeholder(&mut self, word: &Word) {
        let text = format!("jetgate does not read what Caddy puts in for each request here: {}", word.text);
        self.wrong(word.at, text, "Write the text itself, or write the site in the language of jetgate");
    }

    fn site(&mut self, site: &Line, addresses: &[Address], (taken, usual): (&HashSet<&str>, &HashSet<&str>), out: &mut Vec<Line>) {
        let lines = site.block.as_deref().unwrap_or_default();
        let (mut names, mut leads, mut block) = (Vec::new(), Vec::new(), Vec::new());
        let (has_files, inside) = self.tls(lines, &mut block);
        for &Address { word: from, ref host, port, tls } in addresses {
            let plain = |port: u16| match (&**host, port) {
                ("", 80) => "http://*".to_owned(),
                ("", port) => format!(":{port}"),
                (host, 80) => format!("http://{host}"),
                (host, port) => format!("http://{host}:{port}"),
            };
            if !tls {
                names.push(word(from, plain(port)));
                continue;
            }
            if !has_files && is_here(host) {
                self.note(from.at, "jetgate has no certificate authority of its own, so names of this machine such as localhost get HTTP");
                names.push(word(from, plain(if port == self.https { self.http } else { port })));
                continue;
            }
            if !has_files && (inside || !self.gets || host.contains('*') || !is_public(host)) {
                self.without_certificate(from, host, inside);
            }
            let leads_here = self.leads && !host.is_empty() && !taken.contains(&**host);
            let shown = if host.is_empty() { "*" } else { host };
            if (port, self.http, self.https) == (443, 80, 443) {
                names.push(word(from, format!("{}{shown}", if leads_here { "" } else { "https://" })));
                continue;
            }
            names.push(word(from, format!("https://{shown}{}", if port == 443 { String::new() } else { format!(":{port}") })));
            if leads_here && (port == self.https || !usual.contains(&**host)) {
                let end = if port == self.https { String::new() } else { format!(":{port}") };
                let line = Line::new(from.at, ["redirect".to_owned(), "308".to_owned(), format!("https://{host}{end}{{uri}}")]);
                leads.push(Line { words: vec![word(from, plain(self.http))], ..Line::default() }.with_block(vec![line]));
            }
        }
        if !self.http3 && addresses.iter().any(|address| address.tls) {
            block.push(Line::new(site.at(), ["http3", "off"]));
        }
        self.answers(site, lines, &mut block);
        if names.is_empty() {
            return;
        }
        let commas = names.len() - 1;
        names.iter_mut().take(commas).for_each(|name| name.comma = true);
        out.push(Line { words: names, block: Some(block), remarks: Vec::new() });
        out.append(&mut leads);
    }

    fn without_certificate(&mut self, from: &Word, host: &str, inside: bool) {
        let mut fix = format!("Write the files of a certificate into the site: {FILES}. Or write http:// in front of the address");
        let text = if inside {
            fix = format!("Take it out, and jetgate gets a public certificate by itself. Or write the files of one: {FILES}");
            "\"tls internal\" and \"local_certs\" want a certificate authority on this server, and jetgate has none".to_owned()
        } else if !self.gets {
            format!("\"auto_https\" leaves {} without a certificate", from.text)
        } else if host.is_empty() {
            "a site without a name gets no certificate".to_owned()
        } else {
            format!("jetgate cannot get a certificate for {host} by itself")
        };
        self.wrong(from.at, text, fix);
    }

    /// The certificates of a site: whether they lie in files, and whether they come from Caddy itself.
    fn tls(&mut self, lines: &[Line], out: &mut Vec<Line>) -> (bool, bool) {
        let (mut has_files, mut inside) = (false, self.inside);
        for line in lines.iter().filter(|line| line.name() == "tls") {
            match &line.words[1..] {
                [] => {}
                [kind] if kind.text == "internal" => inside = true,
                [mail] if mail.text.contains('@') => {
                    out.push(make(line, "certificates", vec![word(mail, "letsencrypt"), mail.clone()]));
                }
                [file, key] => {
                    has_files = true;
                    let files = vec![self.path(file), self.path(key)];
                    out.push(make(line, "certificate", files));
                }
                _ => self.wrong(line.at(), "jetgate does not read this form of \"tls\"", format!("Write {FILES}, or tls me@example.com")),
            }
            for option in line.block.iter().flatten() {
                let version = |at: usize, usual| option.words.get(at).map_or(usual, |word| word.text.trim_start_matches("tls"));
                let (from, to) = (version(1, ""), version(2, "1.3"));
                let versions: Vec<_> = ["1.2", "1.3"].into_iter().filter(|version| (from..=to).contains(version)).collect();
                if option.name() == "protocols" && !from.is_empty() && !versions.is_empty() {
                    out.push(Line::new(option.at(), std::iter::once("tls").chain(versions)));
                } else {
                    self.unread(option, "\"tls\"");
                }
            }
        }
        (has_files, inside)
    }

    /// Leaves out a matcher for all requests. One for some of them is not read yet.
    fn everybody<'b>(&mut self, line: &'b Line, words: &'b [Word]) -> Option<&'b [Word]> {
        match words {
            [all, rest @ ..] if all.text == "*" => Some(rest),
            [some, ..] if some.text.starts_with(['/', '@']) => {
                let text = format!("jetgate does not read a matcher in front of \"{}\" yet: {}", line.name(), some.text);
                self.wrong(some.at, text, "jetgate has a block for that: /api/* { respond 404 }");
                None
            }
            _ => Some(words),
        }
    }

    /// What visitors get. Caddy sorts these lines itself, and "respond" stands before the files.
    fn answers(&mut self, site: &Line, lines: &[Line], out: &mut Vec<Line>) {
        let before = self.said.problems.len();
        let (mut root, mut files, mut answer) = (None, None, None);
        for line in lines {
            let name = line.name();
            match name {
                "tls" => {}
                "root" => match &line.words[1..] {
                    [path] => root = Some(self.path(path)),
                    [_, path] if self.everybody(line, &line.words[1..]).is_some() => root = Some(self.path(path)),
                    [_, _] => {}
                    _ => self.wrong(line.at(), "\"root\" needs one folder", "Write root * /var/www"),
                },
                "file_server" => {
                    let new = self.files(line, &mut root);
                    files = files.or(new);
                }
                "respond" => {
                    let new = self.respond(line);
                    if answer.is_some() {
                        self.note(line.at(), "nobody gets to this line, because the one before answers every request");
                    }
                    answer = answer.or(new);
                }
                _ if name.starts_with('@') => {
                    let text = format!("jetgate does not read matchers such as {name} yet");
                    self.wrong(line.at(), text, "jetgate has a line for that: if {method} is POST { respond 405 }");
                }
                _ => {
                    if let Some((_, instead)) = LATER.iter().find(|(names, _)| names.contains(&name)) {
                        let text = format!("jetgate does not read \"{name}\" of Caddy yet");
                        self.wrong(line.at(), text, format!("jetgate has a line for that: {instead}"));
                    } else if WITHOUT.contains(&name) {
                        let text = format!("jetgate has nothing like \"{name}\" of Caddy");
                        self.wrong(line.at(), text, "Take it out if the site can do without it, or let an application do this");
                    } else {
                        let text = format!("Caddy itself has no directive \"{name}\", so it belongs to a plugin");
                        let fix =
                            "Take it out if the site can do without it. If it is the address of another site, put braces around each site";
                        self.wrong(line.at(), text, fix);
                    }
                }
            }
        }
        let is_read = self.said.problems.len() == before;
        match (answer, files, root) {
            (Some(answer), _, _) => out.push(answer),
            (None, Some(files), Some(root)) => {
                out.push(make(&files[0], "files", vec![root]));
                out.extend(files);
            }
            (None, Some(files), None) if is_read => {
                self.wrong(files[0].at(), "\"file_server\" has no folder to send files from", "Write root * /var/www in the line above");
            }
            (None, None, _) if is_read => {
                self.note(site.at(), "this site has no line that answers, so everybody gets an empty page, as from Caddy");
                out.push(Line::new(site.at(), ["respond", "200"]));
            }
            _ => {}
        }
    }

    fn respond(&mut self, line: &Line) -> Option<Line> {
        let words = self.everybody(line, &line.words[1..])?;
        let is_status = |word: &Word| word.text.len() == 3 && word.text.parse::<u16>().is_ok_and(|status| status > 0);
        let (mut status, mut body) = match words {
            [] => (None, None),
            [status] if is_status(status) => (Some(status), None),
            [body] => (None, Some(body)),
            [body, status] if is_status(status) => (Some(status), Some(body)),
            _ => {
                self.wrong(line.at(), "\"respond\" takes a text and a status", "Write respond \"Not found\" 404");
                return None;
            }
        };
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("body", [text]) => body = Some(text),
                ("status", [number]) if is_status(number) => status = Some(number),
                ("close", []) => self.note(option.at(), "jetgate closes connections when it has to, and no line is needed for that"),
                _ => self.unread(option, "\"respond\""),
            }
        }
        if let Some(body) = body.filter(|body| has_placeholder(&body.text)) {
            self.placeholder(body);
        }
        let mut words = vec![status.cloned().unwrap_or_else(|| word(&line.words[0], "200"))];
        words.extend(body.map(|body| Word { quoted: true, ..body.clone() }));
        Some(make(line, "respond", words))
    }

    /// The lines beside the folder. The folder may stand in here as well.
    fn files(&mut self, line: &Line, root: &mut Option<Word>) -> Option<Vec<Line>> {
        let words = self.everybody(line, &line.words[1..])?;
        let mut index = vec![word(&line.words[0], "index.html"), word(&line.words[0], "index.txt")];
        let mut lists = matches!(words, [browse] if browse.text == "browse");
        if !words.is_empty() && !lists {
            self.wrong(
                words[0].at,
                format!("\"file_server\" does not take \"{}\"", words[0].text),
                "Write file_server, or file_server browse",
            );
        }
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("root", [folder]) => *root = Some(self.path(folder)),
                ("index", names @ [_, ..]) => index = names.to_vec(),
                ("browse", []) if option.block.is_none() => lists = true,
                _ => self.unread(option, "\"file_server\""),
            }
        }
        let mut lines = vec![make(line, "index", index)];
        lines.extend(lists.then(|| make(line, "list", vec![word(&line.words[0], "on")])));
        Some(lines)
    }
}
