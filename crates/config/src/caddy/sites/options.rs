//! What stands in the block of "reverse_proxy".
use super::{Sites, has_placeholder, proxy::shown, smaller::byte_limit};
use crate::{
    load::time,
    nginx::{make, word},
    tree::{Line, Word},
};
use std::{collections::BTreeMap, net::SocketAddr};

/// Options that jetgate has no line for, and what helps instead.
const NOT_READ: &[(&[&str], &str)] = &[
    (&["dynamic"], "Write the addresses themselves: reverse_proxy 10.0.0.5:80 10.0.0.6:80"),
    (&["handle_response", "replace_status"], "Take it out, and let the application give this answer itself"),
    (&["method"], "Take it out, and let the application accept the method of the visitor"),
    (&["rewrite"], "jetgate has a line for that: rewrite ^/old/(.*)$ /new/{1}"),
    (
        &["health_body", "health_headers", "health_method", "health_request_body"],
        "jetgate asks with GET and reads the status. Give health_uri a path for which that is enough",
    ),
    (&["health_port", "health_upstream"], "jetgate asks the address that gets the requests. Give health_uri a path that is answered there"),
    (&["unhealthy_latency", "unhealthy_status"], "Let jetgate ask the application whether it is well: health_uri /up"),
    (&["unhealthy_request_count"], "jetgate has a word for that behind an address of a group: 10.0.0.5:80 limit 100"),
];

/// How a value is read, what it is, and an example.
type Value = (&'static [&'static str], fn(&str) -> Option<String>, &'static str, &'static str);

/// Options with one value.
const VALUES: &[Value] = &[
    (&["health_uri", "health_path"], |text| text.starts_with('/').then(|| text.to_owned()), "a path", "/up"),
    (
        &["health_interval", "health_timeout", "fail_duration", "dial_timeout", "response_header_timeout", "read_timeout"],
        |text| time(text).filter(|time| !time.is_zero()).map(|_| text.to_owned()),
        "a time in whole numbers",
        "30s",
    ),
    (
        &["health_fails", "health_passes", "max_fails"],
        |text| text.parse::<u32>().ok().filter(|&number| number > 0).map(|number| number.to_string()),
        "a number above 0",
        "3",
    ),
    (&["health_status"], status, "a status", "2xx"),
    (
        &["request_buffers", "response_buffers"],
        |text| if text == "unlimited" { Some(text.to_owned()) } else { byte_limit(text, "off") },
        "a size or unlimited",
        "4MB",
    ),
];

/// The networks that Caddy calls "private_ranges".
const PRIVATE: [&str; 6] = ["192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1"];

/// Stands for the address of the application in "host".
pub(super) const ITSELF: &str = "{upstream_hostport}";

/// Lines that a block has from those around it, and what Caddy does where nothing is said.
const USUAL: &[(&[&str], &[&str])] = &[
    (&["app-client-certificate"], &["off"]),
    (&["app-from"], &["off"]),
    (&["app-proxy"], &["off"]),
    (&["trust"], &["none"]),
    (&["buffer", "requests"], &["off"]),
    (&["buffer", "answers"], &["off"]),
    (&["timeout", "connect"], &["3s"]),
];

/// What the block says, in our words.
#[derive(Default)]
pub(super) struct Options {
    /// More addresses.
    pub(super) to: Vec<Word>,
    pub(super) is_tls: bool,
    /// HTTP/2 without TLS.
    pub(super) is_h2c: bool,
    /// Where there is TLS, HTTP/2 and nothing else.
    pub(super) is_h2: bool,
    /// Whether "app" leads to a group, which has a name of its own.
    pub(super) is_group: bool,
    /// Who vouches for the certificate of the application, and the name in it.
    pub(super) authority: Option<Word>,
    pub(super) name: Option<Word>,
    /// The certificate that jetgate shows, the address that it comes from, and the PROXY protocol.
    pub(super) shown: Vec<Line>,
    pub(super) trust: Vec<Word>,
    /// The name that the application is asked for.
    pub(super) host: Option<Word>,
    /// Lines for headers, buffers and times.
    pub(super) then: Vec<Line>,
    /// Lines of the group, and words behind its addresses.
    group: Vec<Line>,
    weights: Vec<Word>,
    backup: Option<Word>,
    failures: Vec<Word>,
    values: BTreeMap<String, Word>,
}

/// `2xx` in our words.
fn status(text: &str) -> Option<String> {
    match text.strip_suffix("xx") {
        Some(class @ ("1" | "2" | "3" | "4" | "5")) => Some(format!("{class}00-{class}99")),
        _ => text.parse::<u16>().ok().filter(|status| (100..600).contains(status)).map(|status| status.to_string()),
    }
}

/// Values of Caddy that jetgate writes in another way: the short name, the whole one, and what ours says.
const OTHER: &[(&str, &str, &str)] = &[
    ("port", "http.request.port", "{front.port} is the port that the visitor reached, also when the address does not name it"),
    ("remote", "http.request.remote", "{peer} is the address without its port, and {client.port} is the port"),
    ("uuid", "http.request.uuid", "{id} is the number of the request, 32 characters without hyphens"),
    ("file", "http.request.uri.path.file", "{file} is the whole path of the file on the disk, and not its name alone"),
    ("tls_version", "http.request.tls.version", "{tls} says TLSv1.3, and not tls1.3"),
    ("tls_cipher", "http.request.tls.cipher_suite", "{tls.cipher} has shorter names for TLS 1.2, such as ECDHE-RSA-AES128-GCM-SHA256"),
    ("tls_client_subject", "http.request.tls.client.subject", "{tls.client.name} has its parts in the order of the certificate"),
    ("tls_client_issuer", "http.request.tls.client.issuer", "{tls.client.issuer} has its parts in the order of the certificate"),
    ("tls_client_serial", "http.request.tls.client.serial", "{tls.client.serial} has hexadecimal digits"),
    ("tls_client_fingerprint", "http.request.tls.client.fingerprint", "{tls.client.print} is made with SHA-1, and not SHA-256"),
    ("time.now.unix", "time.now.unix", "{time.unix} has thousandths of a second as well"),
];

/// What our language has instead of a value that Caddy writes in another way.
pub(super) fn other(name: &str) -> Option<&'static str> {
    if name.starts_with("query.") || name.starts_with("http.request.uri.query.") {
        return Some("{query.page} is the field \"page\" as it stands in the address, such as a%20b");
    }
    OTHER.iter().find(|(short, whole, _)| [*short, *whole].contains(&name)).map(|&(.., ours)| ours)
}

/// Whether our language takes this for a name between braces.
fn is_name(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.?".contains(&byte))
}

/// Our name for what Caddy puts in for each request.
pub(super) fn own_name(name: &str) -> Option<String> {
    let short = name.strip_prefix("http.request.").unwrap_or(name);
    if let Some(cookie) = short.strip_prefix("cookie.").filter(|cookie| is_name(cookie)) {
        return Some(format!("cookie.{cookie}"));
    }
    let header = short.strip_prefix("header.");
    Some(match name {
        "host" | "uri" | "path" | "query" | "method" | "scheme" => name.to_owned(),
        "http.request.host" | "http.request.uri" | "http.request.method" | "http.request.scheme" => {
            name["http.request.".len()..].to_owned()
        }
        "http.request.uri.path" => "path".to_owned(),
        "http.request.uri.query" => "query".to_owned(),
        "hostport" | "http.request.hostport" => "header.host".to_owned(),
        "?query" | "http.request.uri.prefixed_query" => "?query".to_owned(),
        // Ours is always the address that the visitor sent.
        "orig_uri" | "http.request.orig_uri" => "uri".to_owned(),
        "remote_host" | "http.request.remote.host" => "peer".to_owned(),
        "remote_port" | "http.request.remote.port" => "client.port".to_owned(),
        "system.hostname" => "server.name".to_owned(),
        "client_ip" => "client".to_owned(),
        "http.auth.user.id" => "user".to_owned(),
        _ => format!("header.{}", header?.to_lowercase()),
    })
}

/// Takes back what the lines around a block say. They hold in it as well, and Caddy gives an application only its own.
pub(super) fn begin_anew<'a>(around: impl Iterator<Item = &'a Line>, block: &mut Vec<Line>) {
    // The lines of the new path count behind a "rewrite".
    let Some(at) = block.first().filter(|line| line.name() != "rewrite").map(Line::at) else { return };
    let around: Vec<_> = around.collect();
    let starts = |line: &Line, words: &[&str]| {
        line.words.len() >= words.len() && line.words.iter().zip(words).all(|(word, text)| word.text == *text)
    };
    let field = |line: &Line| line.words[1].text.trim_start_matches(['-', '+']).to_lowercase();
    // The lines for headers that hold here, since the last one that takes all of them back.
    let held = |name: &str, end: &str| -> Vec<&Line> {
        let start = around.iter().rposition(|line| starts(line, &[name, end])).map_or(0, |number| number + 1);
        around[start..].iter().filter(|line| line.name() == name).copied().collect()
    };
    let mut usual = Vec::new();
    // A block with all the headers around it leaves them to those lines, unless it says something else about one of them.
    let texts = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
    let said = held("header", "none");
    let is_said = |line: &Line| said.iter().any(|said| texts(said) == texts(line));
    let (same, own): (Vec<&Line>, Vec<_>) = block.iter().filter(|line| line.name() == "header").partition(|line| is_said(line));
    let has_all = same.into_iter().map(texts).eq(said.iter().copied().map(texts));
    if has_all && !own.iter().any(|line| said.iter().any(|said| field(said) == field(line))) {
        block.retain(|line| !is_said(line));
    } else {
        usual.push(Line::new(at, ["header", "none"]));
    }
    // A name that has a value around this block and none in it is empty here.
    for line in around.iter().filter(|line| line.name() == "set") {
        let name = &line.words[1].text;
        let has_name = |line: &Line| line.words[1..].iter().any(|word| word.text.contains(name));
        let is_asked = block.iter().chain(around.iter().copied().filter(|line| line.name() != "set")).any(has_name);
        if is_asked && !block.iter().chain(&usual).any(|own| starts(own, &["set", name])) {
            usual.push(Line {
                words: vec![word(&line.words[0], "set"), line.words[1].clone(), Word { quoted: true, ..word(&line.words[0], "") }],
                ..Line::default()
            });
        }
    }
    if around.iter().any(|line| starts(line, &["log", "off"])) {
        block.retain(|line| !starts(line, &["log", "off"]));
    }
    if block.iter().any(|line| line.name() == "app") {
        let own: Vec<_> = block.iter().filter(|line| line.name() == "app-header").map(field).collect();
        if held("app-header", "default").iter().any(|line| !own.contains(&field(line))) {
            usual.push(Line::new(at, ["app-header", "default"]));
        }
        for &(words, value) in USUAL {
            let all = || words.iter().chain(value).copied();
            let is_other = |line: &&Line| !line.words.iter().map(|word| &*word.text).eq(all());
            let is_said = around.iter().rfind(|line| starts(line, words)).is_some_and(is_other);
            if is_said && !block.iter().any(|line| starts(line, words)) {
                usual.push(Line::new(at, all()));
            }
        }
    }
    block.splice(0..0, usual);
}

impl Sites<'_> {
    /// Reads the block behind "reverse_proxy".
    pub(super) fn options(&mut self, line: &Line) -> Options {
        let mut all = Options::default();
        for option in line.block.iter().flatten() {
            if option.name() == "transport" && option.words.get(1).is_some_and(|kind| kind.text == "http") {
                option.block.iter().flatten().for_each(|option| self.transport(option, &mut all));
            } else {
                self.option(option, &mut all);
            }
        }
        self.health(&mut all);
        let own =
            |value: Word, [name, kind]: [&str; 2]| Line { words: vec![word(&value, name), word(&value, kind), value], ..Line::default() };
        let places = [
            ("request_buffers", ["buffer", "requests"]),
            ("response_buffers", ["buffer", "answers"]),
            ("dial_timeout", ["timeout", "connect"]),
        ];
        for (name, words) in places {
            all.then.extend(all.values.remove(name).map(|value| own(value, words)));
        }
        let times = ["response_header_timeout", "read_timeout"].map(|name| all.values.remove(name));
        let longest = times.into_iter().flatten().max_by_key(|value| time(&value.text));
        // Caddy waits without end, and jetgate gives up after a minute.
        let answer = longest.unwrap_or_else(|| word(&line.words[0], "1h"));
        all.then.push(own(answer, ["timeout", "answer"]));
        all
    }

    fn option(&mut self, option: &Line, all: &mut Options) {
        let (name, values) = (option.name(), &option.words[1..]);
        let advice = NOT_READ.iter().find(|(names, _)| names.contains(&name)).map(|&(_, advice)| advice);
        let of_matcher = "Take it out together with the handle_response that it belongs to";
        if let Some(advice) = advice.or(name.starts_with('@').then_some(of_matcher)) {
            return self.wrong(option.at(), format!("jetgate does not read \"{name}\" of \"reverse_proxy\""), advice);
        }
        if let ("transport", [kind]) = (name, values)
            && kind.text == "fastcgi"
        {
            let text = "jetgate does not read \"transport fastcgi\" of \"reverse_proxy\"";
            return self.wrong(option.at(), text, "jetgate has a line for that: php /run/php/php-fpm.sock");
        }
        if let Some(inner) = option.block.iter().flatten().next() {
            return self.unread(inner, &format!("\"{name}\""));
        }
        match (name, values) {
            ("to", [_, ..]) => all.to.extend(values.iter().cloned()),
            ("lb_policy", [policy, values @ ..]) => self.policy(option, policy, values, all),
            ("lb_retries" | "lb_try_duration" | "lb_try_interval", _) => {
                self.note(option.at(), "jetgate asks the next address by itself when one does not answer, and no line is needed for that");
            }
            ("trusted_proxies", [_, ..]) => {
                let text =
                    "in X-Forwarded-For the application gets the address of the visitor alone, without those of the proxies in between";
                self.note(option.at(), text);
                for value in values {
                    match &*value.text {
                        "private_ranges" => all.trust.extend(PRIVATE.map(|net| word(value, net))),
                        _ => all.trust.push(value.clone()),
                    }
                }
            }
            ("header_up" | "header_down", _) => self.field(option, all),
            // jetgate sends on what comes.
            ("flush_interval" | "verbose_logs" | "stream_buffer_size", _) => {}
            _ => self.one_value(option, "\"reverse_proxy\"", all),
        }
    }

    /// Reads a line of "transport http".
    fn transport(&mut self, option: &Line, all: &mut Options) {
        let (name, values) = (option.name(), &option.words[1..]);
        if let Some(inner) = option.block.iter().flatten().next() {
            return self.unread(inner, &format!("\"{name}\""));
        }
        // Each of these lines says that the application speaks TLS.
        all.is_tls |= name.starts_with("tls");
        match (name, values) {
            ("tls", []) => {}
            ("tls_insecure_skip_verify", []) => all.authority = Some(word(&option.words[0], "any")),
            ("tls_trusted_ca_certs", [file]) => all.authority = Some(self.path(file)),
            ("tls_trust_pool", [kind, file]) if kind.text == "file" => all.authority = Some(self.path(file)),
            ("tls_server_name", [name]) => all.name = self.value(name),
            ("tls_client_auth", [certificate, key]) => {
                let files = vec![self.path(certificate), self.path(key)];
                all.shown.push(make(option, "app-client-certificate", files));
            }
            ("proxy_protocol", values) => match values {
                [version] if matches!(&*version.text, "v1" | "v2") => all.shown.push(make(option, "app-proxy", vec![version.clone()])),
                _ => self.wrong(option.at(), "\"proxy_protocol\" needs v1 or v2", "Write proxy_protocol v2"),
            },
            ("local_address", [address]) => all.shown.extend(self.local(option, address)),
            ("versions", [_, ..]) if values.iter().all(|version| matches!(&*version.text, "1.1" | "2" | "h2c")) => {
                // Without TLS, Caddy speaks HTTP/1.1 also where "2" stands alone.
                let has = |wanted: &str| values.iter().any(|version| version.text == wanted);
                (all.is_h2c, all.is_h2) = (has("h2c"), !has("1.1"));
            }
            ("keepalive" | "keepalive_idle_conns" | "compression" | "write_timeout" | "max_conns_per_host", _) => {}
            _ => self.one_value(option, "\"transport http\"", all),
        }
    }

    /// The address of this machine that connections come from: `10.0.0.9`, `10.0.0.9:0` or `tcp/10.0.0.9`.
    fn local(&mut self, option: &Line, at: &Word) -> Option<Line> {
        let text = ["tcp/", "tcp4/", "tcp6/"].iter().find_map(|kind| at.text.strip_prefix(kind)).unwrap_or(&at.text);
        let with_port = text.parse::<SocketAddr>().ok().filter(|address| address.port() == 0).map(|address| address.ip());
        let Some(ip) = with_port.or_else(|| text.trim_matches(['[', ']']).parse().ok()) else {
            let text = "\"local_address\" needs an address of this machine without a port";
            self.wrong(at.at, text, "Write local_address 10.0.0.9");
            return None;
        };
        Some(make(option, "app-from", vec![word(at, ip.to_string())]))
    }

    fn one_value(&mut self, option: &Line, of: &str, all: &mut Options) {
        let name = option.name();
        let Some((_, read, what, example)) = VALUES.iter().find(|(names, ..)| names.contains(&name)) else {
            return self.unread(option, of);
        };
        match &option.words[1..] {
            [value] if let Some(text) = read(&value.text) => {
                all.values.insert(name.to_owned(), word(value, text));
            }
            _ => self.wrong(option.at(), format!("\"{name}\" needs {what}"), format!("Write {name} {example}")),
        }
    }

    /// Who gets a request.
    fn policy(&mut self, option: &Line, policy: &Word, values: &[Word], all: &mut Options) {
        let pick = |text: &str| Some(make(option, "pick", text.split(' ').map(|text| word(policy, text)).collect()));
        let line = match (&*policy.text, values) {
            ("round_robin", []) => None,
            ("random", []) => pick("random"),
            ("least_conn", []) => pick("least-busy"),
            ("ip_hash", []) => pick("by {peer}"),
            ("client_ip_hash", []) => pick("by {client}"),
            ("uri_hash", []) => pick("by {uri}"),
            ("header", [name]) => pick(&format!("by {{header.{}}}", name.text.to_lowercase())),
            ("query", [name]) => pick(&format!("by {{query.{}}}", name.text)),
            ("cookie", [] | [_] | [_, _]) => {
                if let [_, secret] = values {
                    self.note(secret.at, "jetgate needs no secret for the cookie that keeps a visitor with one address");
                }
                let name = values.first().cloned().unwrap_or_else(|| word(policy, "lb"));
                Some(make(option, "sticky", vec![name]))
            }
            ("first", []) => {
                all.backup = Some(word(policy, "backup"));
                None
            }
            ("weighted_round_robin", [_, ..]) if values.iter().all(|word| word.text.parse::<u32>().is_ok_and(|number| number > 0)) => {
                all.weights = values.to_vec();
                None
            }
            ("weighted_round_robin", _) => {
                let text = "\"weighted_round_robin\" needs a number above 0 for each address";
                return self.wrong(policy.at, text, "Write lb_policy weighted_round_robin 3 1");
            }
            _ => {
                let text = format!("jetgate does not read this form of the policy \"{}\"", policy.text);
                return self.wrong(policy.at, text, "Write lb_policy least_conn. In the language of jetgate it is pick least-busy");
            }
        };
        all.group.extend(line);
    }

    /// Reads "header_up" and "header_down".
    fn field(&mut self, option: &Line, all: &mut Options) {
        let words = &option.words[1..];
        if let ("header_up", [field, value]) = (option.name(), words)
            && field.text.eq_ignore_ascii_case("host")
        {
            all.host = match &*value.text {
                ITSELF | "{http.reverse_proxy.upstream.hostport}" => Some(word(value, ITSELF)),
                "{host}" | "{hostport}" => Some(word(value, "{header.host}")),
                _ => self.value(value),
            };
            return;
        }
        all.then.extend(self.one_field(option, option.name(), words));
    }

    /// Caddy leaves `{1}` in a text as it is, and jetgate would put something in.
    pub(super) fn literal(&self, from: &Word) -> Word {
        let mut parts = from.text.split('{');
        let mut text = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let is_read = part.split_once('}').is_some_and(|(name, _)| is_name(name) && self.names.own(name).is_none());
            let part = format!("{{{part}");
            if is_read && !has_placeholder(&part) && !text.ends_with('\\') {
                text.push('\\');
            }
            text.push_str(&part);
        }
        Word { text, ..from.clone() }
    }

    /// A value with our names for what Caddy puts in for each request.
    pub(super) fn value(&mut self, from: &Word) -> Option<Word> {
        let mut parts = from.text.split('{');
        let mut text = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let own = part.split_once('}').and_then(|(name, rest)| Some((self.names.own(name)?, rest)));
            let part = format!("{{{part}");
            match own {
                Some((name, rest)) => text.push_str(&format!("{{{name}}}{rest}")),
                None if has_placeholder(&part) => {
                    self.placeholder(from);
                    return None;
                }
                None => text.push_str(&part),
            }
        }
        if self.names.has_trust && text.contains("{client.port}") {
            let said = "this is the port of the connection, and with \"trusted_proxies\" jetgate puts in the one of the visitor";
            self.wrong(from.at, said, "Take the port out, or write the site in the language of jetgate, where it is {client.port}");
            return None;
        }
        Some(Word { text, ..from.clone() })
    }

    /// How a group finds out whether its addresses are well.
    fn health(&mut self, all: &mut Options) {
        if let Some(path) = all.values.remove("health_uri").or_else(|| all.values.remove("health_path")) {
            let mut words = vec![word(&path, "check"), path.clone()];
            let usual = [
                ("health_interval", "every", "30s"),
                ("health_timeout", "within", "5s"),
                ("health_fails", "fails", "1"),
                ("health_passes", "passes", "1"),
                ("health_status", "status", "200-299"),
            ];
            for (name, own, usual) in usual {
                let value = all.values.remove(name).unwrap_or_else(|| word(&path, usual));
                words.extend([word(&value, own), value]);
            }
            all.group.push(Line { words, ..Line::default() });
        } else if let Some((_, value)) = all.values.iter().find(|(name, _)| name.starts_with("health_")) {
            self.note(value.at, "without health_uri Caddy does not ask whether an application is well, and neither does jetgate");
        }
        let most = all.values.remove("max_fails");
        if let Some(pause) = all.values.remove("fail_duration") {
            let most = most.unwrap_or_else(|| word(&pause, "1"));
            all.failures = vec![word(&most, "failures"), most, word(&pause, "pause"), pause];
        } else if let Some(most) = most {
            self.note(most.at, "without fail_duration the line max_fails changes nothing in Caddy, so it is left out");
        }
    }

    /// What stands behind "app": the addresses, or a group where the file says more about them.
    pub(super) fn servers(&mut self, line: &Line, scheme: &str, servers: &[Word], options: &mut Options) -> Vec<Word> {
        let Options { weights, backup, failures, group, is_group, .. } = options;
        if !weights.is_empty() && weights.len() != servers.len() {
            let text = format!("\"weighted_round_robin\" has {} numbers for {} addresses", weights.len(), servers.len());
            self.wrong(weights[0].at, text, "Write one number above 0 for each address");
        }
        if let Some(backup) = backup.as_ref().filter(|_| servers.len() > 2) {
            let text = "while the first address does not answer, jetgate takes the others in turns, and Caddy the next one in the line";
            self.note(backup.at, text);
        }
        let mut block = Vec::new();
        for (number, server) in servers.iter().enumerate() {
            let mut words = vec![server.clone()];
            words.extend(weights.get(number).into_iter().flat_map(|weight| [word(weight, "weight"), weight.clone()]));
            words.extend(backup.iter().filter(|_| number > 0).cloned());
            words.extend(failures.iter().cloned());
            block.push(Line { words, ..Line::default() });
        }
        if group.is_empty() && block.iter().all(|line| line.words.len() == 1) {
            return servers.iter().map(|server| word(server, format!("{scheme}{}", shown(scheme, server)))).collect();
        }
        *is_group = true;
        block.append(group);
        vec![word(&line.words[0], format!("{scheme}{}", self.group(line, block)))]
    }

    /// The name of a group with these lines. Applications with the same lines share one, and what it knows of their health.
    fn group(&mut self, line: &Line, block: Vec<Line>) -> String {
        let texts = |block: &[Line]| -> Vec<Vec<String>> {
            block.iter().map(|line| line.words.iter().map(|word| word.text.clone()).collect()).collect()
        };
        let groups: Vec<_> = self.top.iter().filter(|line| line.name() == "group").collect();
        if let Some(known) = groups.iter().find(|known| texts(known.block.as_deref().unwrap_or_default()) == texts(&block)) {
            return known.words[1].text.clone();
        }
        let name = if groups.is_empty() { "apps".to_owned() } else { format!("apps-{}", groups.len() + 1) };
        self.top.push(make(line, "group", vec![word(&line.words[0], &*name)]).with_block(block));
        name
    }
}
