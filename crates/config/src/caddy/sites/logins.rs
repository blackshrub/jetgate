//! "basic_auth" and "forward_auth": who comes in with a name and a password, and whom another service lets in.

use super::{Sites, fields::Change, proxy::shown};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};

const NEW: &str = "Make a new hash with this command: caddy hash-password --algorithm bcrypt";

/// What "ask" says by itself, as "header_up" writes it.
const SAID: &[(&str, &[&str])] = &[
    ("host", &["{host}", "{hostport}", "{http.request.host}", "{http.request.hostport}"]),
    ("x-real-ip", &["{remote_host}", "{client_ip}", "{http.request.remote.host}"]),
    ("x-forwarded-for", &["{remote_host}", "{client_ip}", "{http.request.remote.host}"]),
    ("x-forwarded-host", &["{host}", "{hostport}", "{http.request.host}", "{http.request.hostport}"]),
    ("x-forwarded-proto", &["{scheme}", "{http.request.scheme}"]),
    ("x-forwarded-method", &["{method}", "{http.request.method}"]),
    ("x-forwarded-uri", &["{uri}", "{http.request.uri}"]),
];

/// Whether a line keeps visitors out until somebody has said yes: our "login" or "ask".
pub(super) fn is_guard(line: &Line) -> bool {
    matches!(line.name(), "login" | "ask")
}

impl Sites<'_> {
    /// Our "ask", which sends the question to one path of another application.
    pub(super) fn ask(&mut self, line: &Line, words: &[Word], is_cut: bool) -> Option<Change> {
        if is_cut {
            let text = "in \"handle_path\" Caddy tells the service the path without its start, and jetgate tells it the whole path";
            self.wrong(
                line.at(),
                text,
                "Take \"handle\" instead of \"handle_path\", or write forward_auth beside it with the path: /app/*",
            );
            return None;
        }
        let mut servers = words.to_vec();
        let (mut path, mut names, mut then) = (None, Vec::new(), Vec::new());
        let mut refusals: Vec<(&str, Vec<Word>)> = Vec::new();
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("to", more @ [_, ..]) => servers.extend(more.iter().cloned()),
                ("uri", [to]) => path = Some(to),
                ("copy_headers", more) => names.extend(more.iter().chain(option.block.iter().flatten().flat_map(|line| &line.words))),
                ("header_up", [name, value]) => {
                    let known = SAID.iter().find(|(known, _)| name.text.eq_ignore_ascii_case(known));
                    if !known.is_some_and(|(_, values)| values.contains(&&*value.text)) {
                        let text = "jetgate asks this service with the headers of the visitor, and with no others";
                        self.wrong(option.at(), text, "Take this line out. The address, the method and the path are always sent along");
                        return None;
                    }
                }
                ("trusted_proxies", _) => {
                    let text = "the service gets the address of the visitor alone in X-Forwarded-For. If proxies of your own stand in front \
                                of jetgate, name them: trust 10.0.0.0/8";
                    self.note(option.at(), text);
                }
                (name, [status, codes @ ..]) if name.starts_with('@') && status.text == "status" && !codes.is_empty() => {
                    refusals.push((name, codes.to_vec()));
                }
                ("handle_response", [name]) if refusals.iter().any(|(known, _)| *known == name.text) => {
                    let codes = refusals.iter().find(|(known, _)| *known == name.text).map(|(_, codes)| codes.clone())?;
                    then.push(self.on_refusal(option, codes)?);
                }
                (name, _) => {
                    let fix = "It may have uri, copy_headers, and handle_response with a redirect for a status, such as 401";
                    self.wrong(option.at(), format!("jetgate does not read \"{name}\" in \"forward_auth\""), fix);
                    return None;
                }
            }
        }
        let Some(path) = path else {
            let fix = "Write the path that the service answers at: uri /api/authz/forward-auth";
            self.wrong(line.at(), "\"forward_auth\" does not say which path it asks", fix);
            return None;
        };
        if path.text.contains('{') || !path.text.starts_with('/') {
            let fix = "Write a path that is always the same. The service finds the address of the visitor's page in X-Forwarded-Uri";
            self.wrong(path.at, "jetgate asks this service at one path only", fix);
            return None;
        }
        let all: Option<Vec<_>> = servers.iter().map(|word| self.server(word)).collect();
        let (schemes, servers): (Vec<_>, Vec<_>) = all?.into_iter().unzip();
        let Some(&scheme) = schemes.first() else {
            self.wrong(line.at(), "\"forward_auth\" needs an address", "Write forward_auth 127.0.0.1:9091 { uri /api/authz/forward-auth }");
            return None;
        };
        if schemes.iter().any(|other| *other != scheme) || !matches!(scheme, "" | "https://") {
            let fix = "Write http:// or https:// in front of all of them, or nothing";
            self.wrong(servers[0].at, "jetgate reaches all addresses of this service in the same way", fix);
            return None;
        }
        let last = servers.len() - 1;
        let mut to: Vec<_> = servers.iter().map(|server| word(server, format!("{scheme}{}", shown(scheme, server)))).collect();
        to[..last].iter_mut().for_each(|server| server.comma = true);
        if to[0].text.contains("unix:/") {
            to[0].text.push(':');
        }
        to[0].text.push_str(&path.text);
        let own = |text: &str| word(&line.words[0], text);
        let mut lines = Vec::new();
        if scheme == "https://" {
            lines.push(make(line, "app-certificate", vec![own("checked")]));
        }
        // What the visitor says about an address does not count, as with Caddy.
        lines.push(make(line, "app-header", vec![own("X-Forwarded-For"), own("{client}")]));
        let (mut same, mut block) = (Vec::new(), Vec::new());
        for name in names {
            let (from, to) = name.text.split_once('>').unwrap_or((&name.text, &name.text));
            let is_name = |text: &str| !text.is_empty() && text.bytes().all(|sign| sign.is_ascii_alphanumeric() || b"-_".contains(&sign));
            if !is_name(from) || !is_name(to) {
                let fix = "Write the name of a header, or two of them: copy_headers Remote-User>X-User";
                self.wrong(name.at, "\"copy_headers\" takes names of headers", fix);
                return None;
            }
            if from.eq_ignore_ascii_case(to) {
                same.push(word(name, from));
            } else {
                let slot = format!("{{asked_{}}}", to.to_lowercase().replace('-', "_"));
                block.push(make(line, "set", vec![word(name, &*slot), word(name, format!("{{app.header.{}}}", from.to_lowercase()))]));
                then.push(make(line, "app-header", vec![word(name, to), word(name, slot)]));
            }
        }
        if !same.is_empty() {
            block.insert(0, make(line, "pass", same));
        }
        let ask = make(line, "ask", to);
        lines.push(if block.is_empty() { ask } else { ask.with_block(block) });
        lines.append(&mut then);
        Some(Change { lines, is_late: false })
    }

    /// Where a visitor is led to whom the service does not let in.
    fn on_refusal(&mut self, option: &Line, codes: Vec<Word>) -> Option<Line> {
        let lines: Vec<_> = option.block.iter().flatten().collect();
        let words = match &lines[..] {
            [only] if only.name() == "redir" => &only.words[1..],
            _ => &[],
        };
        let words = if words.first().is_some_and(|word| word.text == "*") { &words[1..] } else { words };
        let has_codes = codes.iter().all(|code| code.text.parse::<u16>().is_ok_and(|code| (400..600).contains(&code)));
        let status = match words.get(1).map(|code| &*code.text) {
            None | Some("302" | "temporary") => Some("302"),
            Some("301" | "permanent") => Some("301"),
            _ => None,
        };
        let (Some(to), Some(status), true, true) = (words.first(), status, words.len() < 3, has_codes) else {
            let fix = "Write @denied status 401, and handle_response @denied { redir /login }";
            self.wrong(option.at(), "only a redirect for a status from 400 to 599 is read here", fix);
            return None;
        };
        let mut to = self.value(to)?;
        if to.text.starts_with('/') {
            // An address without a name would be a page of this site, and no redirect.
            to.text.insert_str(0, "{scheme}://{header.host}");
        }
        let kind = (status == "301").then(|| [word(&to, "as"), word(&to, status)]);
        Some(make(option, "errors", codes.into_iter().chain(kind.into_iter().flatten()).chain([to]).collect()))
    }

    /// Our "login" with the names in its block.
    pub(super) fn login(&mut self, line: &Line, words: &[Word]) -> Option<Change> {
        let title = match words {
            [] => None,
            [kind] if kind.text == "bcrypt" => None,
            [kind, title] if kind.text == "bcrypt" => Some(Word { quoted: true, ..title.clone() }),
            [kind, ..] if matches!(&*kind.text, "argon2id" | "scrypt") => {
                self.wrong(kind.at, format!("jetgate does not know hashes of the kind \"{}\"", kind.text), NEW);
                return None;
            }
            _ => {
                let fix = "Write basic_auth /admin/* bcrypt \"Members only\"";
                self.wrong(line.at(), "\"basic_auth\" takes the kind of the hashes and a title", fix);
                return None;
            }
        };
        let mut users = Vec::new();
        for user in line.block.iter().flatten() {
            match &user.words[..] {
                [name, hash] if ["$2a$", "$2b$", "$2y$"].iter().any(|start| hash.text.starts_with(start)) => {
                    users.push(make(user, "user", vec![name.clone(), hash.clone()]));
                }
                [_, hash] => {
                    self.wrong(hash.at, "jetgate does not know this kind of hash", NEW);
                    return None;
                }
                _ => {
                    self.wrong(user.at(), "a line in \"basic_auth\" has a name and a hash", NEW);
                    return None;
                }
            }
        }
        if users.is_empty() {
            self.wrong(
                line.at(),
                "\"basic_auth\" has no names, so nobody could come in",
                "Write a line with a name and a hash into its block",
            );
            return None;
        }
        let login = make(line, "login", title.into_iter().collect()).with_block(users);
        Some(Change { lines: vec![login], is_late: false })
    }
}
