//! Sites of Caddy, and what they become.
use crate::{
    load::{is_near, is_public},
    nginx::{Translated, make, word},
    tree::{At, Fix, Line, Problem, Sources, Word},
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

mod answers;
mod errors;
mod fields;
mod logins;
mod matchers;
mod names;
mod options;
mod paths;
mod proxy;
mod smaller;

/// Directives that are not read yet, and a line of ours that does the same.
pub const LATER: &[(&[&str], &str)] =
    &[(&["intercept"], "errors-from-app on"), (&["log_append", "log_name"], "log /var/log/jetgate/shop.log \"{client} {status}\"")];

/// Directives that jetgate has no line for.
const WITHOUT: &[&str] = &["acme_server", "fs", "method", "push", "templates", "tracing"];

const DONE: &[&str] = &[
    "root",
    "file_server",
    "respond",
    "reverse_proxy",
    "handle",
    "handle_path",
    "route",
    "tls",
    "redir",
    "abort",
    "error",
    "encode",
    "request_body",
    "bind",
    "header",
    "request_header",
    "log",
    "log_skip",
    "skip_log",
    "try_files",
    "rewrite",
    "uri",
    "php_fastcgi",
    "basic_auth",
    "basicauth",
    "forward_auth",
    "handle_errors",
    "vars",
    "map",
    "metrics",
    "invoke",
];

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
    /// Whether the name of the site that is read says gRPC.
    has_calls: bool,
    names: names::Names,
    /// The named routes of the file, and those whose lines are being read.
    named: HashMap<String, Vec<Line>>,
    invoking: Vec<String>,
}

/// Whether a block holds the settings of the server.
fn is_settings(block: &Line) -> bool {
    block.name() == "{" && !block.words[0].quoted
}

/// The name of a route that sites invoke.
fn route(block: &Line) -> Option<&str> {
    block.name().strip_prefix("&(")?.strip_suffix(')')
}

pub(crate) fn is_site(block: &Line) -> bool {
    !is_settings(block) && route(block).is_none()
}

/// The names of a site, or its port if it has none. One that is only there without encryption begins with `http://`.
pub(crate) fn names(site: &Line) -> String {
    let bare = |word: &'_ Word| {
        let (scheme, rest) = word.text.split_once("://").unwrap_or(("", &word.text));
        let name = rest.split('/').next().unwrap_or_default().to_lowercase();
        let is_port = |port: &str| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
        let usual = if scheme == "http" { "80" } else { "443" };
        match name.rsplit_once(':').filter(|(_, port)| is_port(port)).unwrap_or((&name, usual)) {
            ("", port) => format!("port {port}"),
            (host, "80") => format!("http://{host}"),
            (host, "443") => host.to_owned(),
            (host, port) => format!("{host}:{port}"),
        }
    };
    let mut names: Vec<String> = site.words.iter().map(bare).collect();
    let mut known = HashSet::new();
    names.retain(|name| known.insert(name.clone()));
    names.join(", ")
}

pub fn translate(sources: &Sources, blocks: &[Line], said: Translated) -> Translated {
    let (top, told) = (Vec::new(), HashSet::new());
    let mut sites = Sites {
        sources,
        said,
        top,
        http: 80,
        https: 443,
        http3: true,
        leads: true,
        gets: true,
        inside: false,
        told,
        has_calls: false,
        names: names::Names::default(),
        named: HashMap::new(),
        invoking: Vec::new(),
    };
    sites.names.learn(blocks);
    sites.named = blocks.iter().filter_map(|block| Some((route(block)?.to_owned(), block.block.clone().unwrap_or_default()))).collect();
    for option in blocks.iter().filter(|block| is_settings(block)).flat_map(|block| block.block.iter().flatten()) {
        sites.setting(option);
    }
    let all: Vec<_> = blocks.iter().filter(|block| is_site(block)).map(|site| (site, sites.addresses(site))).collect();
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
    let uploads = vec!["Caddy takes uploads of any size. A limit such as 100MB protects the applications.".to_owned()];
    sites.said.lines =
        vec![Line { remarks, ..Line::new(at, ["rules", "watch"]) }, Line { remarks: uploads, ..Line::new(at, ["upload", "unlimited"]) }];
    sites.said.lines.append(&mut sites.top);
    sites.said.lines.append(&mut lines);
    sites.said
}

/// A block for these names.
fn together(mut names: Vec<Word>, block: Vec<Line>) -> Line {
    let commas = names.len() - 1;
    names.iter_mut().take(commas).for_each(|name| name.comma = true);
    Line { words: names, block: Some(block), remarks: Vec::new() }
}

/// Whether Caddy puts something in here for each request, such as `{host}` or `{?query}`.
fn has_placeholder(text: &str) -> bool {
    let is_name = |name: &str| {
        name.trim_start_matches(['?', '%']).starts_with(|c: char| c.is_ascii_lowercase()) && !name.contains([' ', '"', '\n', ':', '{'])
    };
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
        let relative = Path::new(&path.text);
        word(path, folder.join(relative.strip_prefix(".").unwrap_or(relative)).to_string_lossy())
    }

    fn placeholder(&mut self, word: &Word) {
        let text = format!("jetgate does not read what Caddy puts in for each request here: {}", word.text);
        let names = word.text.split('{').skip(1).filter_map(|part| Some(part.split_once('}')?.0));
        let ours = names.filter(|name| self.names.own(name).is_none()).find_map(options::other);
        let fix = match ours {
            Some(ours) => format!("Write the site in the language of jetgate, where {ours}"),
            None => "Write the text itself, or write the site in the language of jetgate".to_owned(),
        };
        self.wrong(word.at, text, fix);
    }

    fn site(&mut self, site: &Line, addresses: &[Address], (taken, usual): (&HashSet<&str>, &HashSet<&str>), out: &mut Vec<Line>) {
        self.has_calls = site.words.iter().any(|word| crate::convert::names_grpc(&word.text));
        let lines = site.block.as_deref().unwrap_or_default();
        let (mut names, mut leads, mut block) = (Vec::new(), Vec::new(), Vec::new());
        // Those that this machine vouches for itself, and whether there are others. One block has one kind of certificate.
        let (mut near, mut has_far) = (Vec::new(), false);
        let (has_files, inside) = self.tls(lines, &mut block);
        let (bound, mut ports) = (self.bind(lines), BTreeSet::new());
        for &Address { word: from, ref host, port, tls } in addresses {
            let plain = |port: u16| match (&**host, port) {
                ("", 80) => "http://*".to_owned(),
                ("", port) => format!(":{port}"),
                (host, 80) => format!("http://{host}"),
                (host, port) => format!("http://{host}:{port}"),
            };
            if !tls {
                names.push(word(from, plain(port)));
                ports.insert((port, false));
                continue;
            }
            // As with Caddy, this machine vouches for names of its own network by itself.
            let is_own = !has_files && is_near(host);
            if is_own && !self.gets && !inside {
                self.note(from.at, "\"auto_https\" leaves this name without a certificate, so it gets HTTP");
                let port = if port == self.https { self.http } else { port };
                names.push(word(from, plain(port)));
                ports.insert((port, false));
                continue;
            }
            if !has_files && !is_own && (inside || !self.gets || host.contains('*') || !is_public(host)) {
                self.without_certificate(from, host, inside);
            }
            ports.insert((port, true));
            if is_own {
                near.push(names.len());
            } else {
                has_far = true;
            }
            let leads_here = self.leads && !host.is_empty() && !taken.contains(&**host);
            let shown = if host.is_empty() { "*" } else { host };
            if bound.is_empty() && (port, self.http, self.https) == (443, 80, 443) {
                names.push(word(from, format!("{}{shown}", if leads_here && !is_own { "" } else { "https://" })));
                continue;
            }
            names.push(word(from, format!("https://{shown}{}", if port == 443 { String::new() } else { format!(":{port}") })));
            if leads_here && (port == self.https || !usual.contains(&**host)) {
                let end = if port == self.https { String::new() } else { format!(":{port}") };
                let line = Line::new(from.at, ["redirect".to_owned(), "308".to_owned(), format!("https://{host}{end}{{uri}}")]);
                leads.push(
                    Line { words: vec![word(from, plain(self.http))], ..Line::default() }
                        .with_block(smaller::listens(&bound, self.http, false).chain([line]).collect()),
                );
            }
        }
        if ports.len() > 1
            && let Some(address) = bound.first()
        {
            let text = "jetgate reads \"bind\" in a site with one port, and this one has several";
            self.wrong(address.at, text, "Write a site of its own for each port, with the same lines");
        }
        let listens: Vec<_> = ports.iter().flat_map(|&(port, tls)| smaller::listens(&bound, port, tls)).collect();
        block.splice(0..0, listens);
        if !self.http3 && addresses.iter().any(|address| address.tls) {
            block.push(Line::new(site.at(), ["http3", "off"]));
        }
        self.whole(site, lines, &mut block);
        self.answers(site, lines, &mut block);
        if names.is_empty() {
            return;
        }
        if has_far && !near.is_empty() {
            let mut own: Vec<_> = near.into_iter().rev().map(|at| names.remove(at)).collect();
            own.reverse();
            out.push(together(own, block.clone()));
        }
        out.push(together(names, block));
        out.append(&mut leads);
    }

    fn without_certificate(&mut self, from: &Word, host: &str, inside: bool) {
        let mut fix = format!("Write the files of a certificate into the site: {FILES}. Or write http:// in front of the address");
        let text = if inside {
            fix = format!("Take it out, and jetgate gets a public certificate by itself. Or write the files of one: {FILES}");
            "\"tls internal\" and \"local_certs\" are for names such as shop.localhost and nas.lan. This machine vouches for no others"
                .to_owned()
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
                } else if option.name() == "client_auth" {
                    let named = |line: &&Line| line.name() == "trusted_ca_cert_file" && line.words.len() == 2;
                    let file = option.block.iter().flatten().find(named).map_or("/etc/ssl/ca.pem", |line| &line.words[1].text);
                    let fix = format!(
                        "Do not only take it out: everybody would then get in without a certificate. Write the site in the language of jetgate, \
                         with the line client-certificates {file}"
                    );
                    self.wrong(option.at(), "jetgate does not read \"client_auth\" of \"tls\"", fix);
                } else {
                    self.unread(option, "\"tls\"");
                }
            }
        }
        (has_files, inside)
    }
}
