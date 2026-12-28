//! What stands in the block of "reverse_proxy".
use super::{Sites, has_placeholder, proxy::shown};
use crate::{
    load::{size, time},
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
        |text| (text == "unlimited" || size(text).is_some()).then(|| text.to_owned()),
        "a size in whole numbers",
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
    (&["trust"], &[]),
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
    pub(super) is_h2c: bool,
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

/// Our name for what Caddy puts in for each request.
fn own_name(name: &str) -> Option<String> {
    let header = name.strip_prefix("header.").or_else(|| name.strip_prefix("http.request.header."));
    Some(match name {
        "host" | "uri" | "path" | "query" | "method" | "scheme" => name.to_owned(),
        "http.request.host" | "http.request.uri" | "http.request.method" | "http.request.scheme" => {
            name["http.request.".len()..].to_owned()
        }
        "http.request.uri.path" => "path".to_owned(),
        "http.request.uri.query" => "query".to_owned(),
        "hostport" | "http.request.hostport" => "header.host".to_owned(),
        "remote_host" => "peer".to_owned(),
        "client_ip" => "client".to_owned(),
        _ => format!("header.{}", header?.to_lowercase()),
    })
}

/// Takes back what the lines around a block say. They hold in it as well, and Caddy gives an application only its own.
pub(super) fn begin_anew<'a>(around: impl Iterator<Item = &'a Line>, block: &mut Vec<Line>) {
    let Some(at) = block.first().map(Line::at) else { return };
    let around: Vec<_> = around.collect();
    let starts = |line: &Line, words: &[&str]| {
        line.words.len() >= words.len() && line.words.iter().zip(words).all(|(word, text)| word.text == *text)
    };
    let field = |line: &Line| line.words[1].text.trim_start_matches(['-', '+']).to_lowercase();
    // The headers that hold here, since the last line that takes all of them back.
    let fields = |name: &str, end: &str| -> Vec<String> {
        let start = around.iter().rposition(|line| starts(line, &[name, end])).map_or(0, |number| number + 1);
        around[start..].iter().filter(|line| line.name() == name).map(|line| field(line)).collect()
    };
    let mut usual = Vec::new();
    if !fields("header", "none").is_empty() {
        usual.push(Line::new(at, ["header", "none"]));
    }
    if block.iter().any(|line| line.name() == "app") {
        let own: Vec<_> = block.iter().filter(|line| line.name() == "app-header").map(field).collect();
        if fields("app-header", "default").iter().any(|name| !own.contains(name)) {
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
                all.is_h2c |= values.iter().any(|version| version.text == "h2c");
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
        let name = option.name();
        let is_up = name == "header_up";
        let is_name = |text: &str| {
            let is_fine = |sign: u8| sign.is_ascii_alphanumeric() || b"-_".contains(&sign);
            !text.is_empty() && !text.starts_with('-') && text.bytes().all(is_fine)
        };
        let words = match &option.words[1..] {
            [field] if field.text.strip_prefix('-').is_some_and(is_name) => vec![field.clone()],
            [field, value] if is_up && field.text.eq_ignore_ascii_case("host") => {
                all.host = match &*value.text {
                    ITSELF | "{http.reverse_proxy.upstream.hostport}" => Some(word(value, ITSELF)),
                    "{host}" | "{hostport}" => Some(word(value, "{header.host}")),
                    _ => self.value(value),
                };
                return;
            }
            [field, value] if is_name(field.text.strip_prefix('+').filter(|_| !is_up).unwrap_or(&field.text)) => {
                let Some(value) = self.value(value) else { return };
                vec![field.clone(), value]
            }
            [field, _] if is_up && field.text.starts_with('+') => {
                let fix = "Write all of its values into one line: header_up X-A \"a, b\"";
                return self.wrong(option.at(), "jetgate gives an application each header once", fix);
            }
            [_, _, _, ..] => {
                let text = format!("\"{name}\" changes a part of a value here, and jetgate writes whole values");
                return self.wrong(option.at(), text, format!("Write the value itself: {name} X-A value"));
            }
            _ => {
                let text = format!("\"{name}\" needs the name of a header and a value, or - and a name");
                return self.wrong(option.at(), text, format!("Write {name} X-A value, or {name} -X-A"));
            }
        };
        all.then.push(make(option, if is_up { "app-header" } else { "header" }, words));
    }

    /// A value with our names for what Caddy puts in for each request.
    pub(super) fn value(&mut self, from: &Word) -> Option<Word> {
        let mut parts = from.text.split('{');
        let mut text = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            let own = part.split_once('}').and_then(|(name, rest)| Some((own_name(name)?, rest)));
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
