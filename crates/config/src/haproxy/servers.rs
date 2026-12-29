//! The servers of a backend, as a group.
use super::{
    binds::{Address, Certificate, address},
    is_in, lists,
    picks::is_pick,
    sites::{Part, Sites, time},
};
use crate::{
    convert::{CALLS, HTTP2, names_grpc},
    nginx::{make, word},
    tree::{Line, Word},
};

/// Words of a line "server" that have no value behind them.
const KEPT: &str = "The server follows from the visitor's address here, and not from a table";
const ALONE: &str = " agent-check allow-0rtt backup check check-reuse-pool check-send-proxy check-ssl check-via-socks4 disabled enabled \
                     force-sslv3 force-tlsv10 force-tlsv11 force-tlsv12 force-tlsv13 no-agent-check no-backup no-check no-check-reuse-pool \
                     no-check-send-proxy no-check-ssl no-send-proxy no-send-proxy-v2 no-send-proxy-v2-ssl no-send-proxy-v2-ssl-cn no-ssl \
                     no-ssl-reuse no-sslv3 no-tfo no-tls-tickets no-tlsv10 no-tlsv11 no-tlsv12 no-tlsv13 no-verifyhost non-stick \
                     send-proxy send-proxy-v2 send-proxy-v2-ssl send-proxy-v2-ssl-cn ssl ssl-reuse stick strict-maxconn tfo tls-tickets ";

const FOR_TLS: &str = " allow-0rtt ciphers ciphersuites client-sigalgs curves force-sslv3 force-tlsv10 force-tlsv11 force-tlsv12 \
                       force-tlsv13 no-ssl-reuse no-sslv3 no-tls-tickets no-tlsv10 no-tlsv11 no-tlsv12 no-tlsv13 sigalgs ssl-max-ver \
                       ssl-min-ver ssl-reuse tls-tickets ";

const FOR_CONNECTIONS: &str = " check-reuse-pool guid hash-key id idle-ping idle-timeout init-addr log-bufsize log-proto max-reuse maxqueue \
                               minconn no-check-reuse-pool no-tfo pool-conn-name pool-low-conn pool-max-conn pool-purge-delay \
                               resolve-net resolve-opts resolve-prefer resolvers shard strict-maxconn tcp-md5sig tcp-ut tfo ws ";

const FOR_FAILURES: &str = " downinter error-limit fastinter init-state observe on-error on-marked-down on-marked-up ";

/// How many requests may wait. HAProxy has no limit there.
const WAITING: &str = "10000";

const OWN_BACKEND: &str = "Write a backend with only this server, and a line \"use_backend\" that leads to it.";
const EACH: &str = "Write one line for each server: use-server a if { hdr(X-Server) a }";

/// A backend in our words.
pub(super) struct Group {
    /// Its name in HAProxy.
    pub part: String,
    pub name: String,
    pub line: Line,
    /// What stands in front of its name, and the lines about the way to it.
    pub scheme: &'static str,
    pub way: Vec<Line>,
    /// The groups for its lines "use-server", each with the name of the server that comes first in it.
    pub picks: Vec<(String, Line)>,
}

/// One server, with what "default-server" says about it.
#[derive(Clone)]
struct Server<'a> {
    slow: Option<Word>,
    /// The word that asks for HTTP/2.
    h2: Option<&'a Word>,
    /// The version of the PROXY protocol that it hears.
    told: Option<(&'a Word, &'static str)>,
    /// The address that connections to it come from.
    from: Option<Word>,
    /// The certificate that jetgate shows to it.
    identity: Option<&'a Word>,
    line: &'a Line,
    address: Word,
    weight: Option<&'a Word>,
    limit: Option<&'a Word>,
    backup: Option<&'a Word>,
    off: Option<&'a Word>,
    is_checked: bool,
    every: Option<Word>,
    fails: Option<&'a Word>,
    passes: Option<&'a Word>,
    is_tls: bool,
    verify: Option<&'a Word>,
    authorities: Option<&'a Word>,
    revoked: Option<&'a Word>,
    sni: Option<&'a Word>,
    host: Option<&'a Word>,
}

/// The line that keeps a visitor with the same server.
pub(super) fn is_on_address(line: &Line) -> bool {
    line.words.iter().map(|word| &*word.text).eq(["stick", "on", "src"])
}

/// Is this a table with one row for each address?
pub(super) fn is_of_addresses(line: &Line) -> bool {
    let is_type = |pair: &[Word]| pair[0].text == "type" && matches!(&*pair[1].text, "ip" | "ipv6");
    line.name() == "stick-table" && line.words.windows(2).any(is_type)
}

/// Does a part with these lines keep each address with one server?
pub(super) fn is_kept(own: &[Line]) -> bool {
    own.iter().any(is_on_address) && own.iter().any(is_of_addresses)
}

fn said(lines: &[Line]) -> Vec<&str> {
    lines.iter().flat_map(|line| &line.words).map(|word| &*word.text).collect()
}

impl<'a> Sites<'a> {
    pub fn group(&mut self, part: &Part<'a>, others: &[Group]) -> Group {
        // This line has the words that a server can have, too.
        let mut usual: Vec<&'a Word> = part.last("source").into_iter().flat_map(|line| &line.words).collect();
        let mut servers = Vec::new();
        for line in part.lines() {
            match line.name() {
                "default-server" => usual.extend(&line.words[1..]),
                "server" => servers.extend(self.server(line, &usual)),
                _ => {}
            }
        }
        let head = part.head;
        if servers.is_empty() && !part.own.iter().any(|line| line.name() == "server") {
            self.wrong(head.at(), "this part has no server", "Write one into it, such as server shop1 10.0.0.5:8080 check");
        }
        let mut block: Vec<Line> = servers.iter().map(Server::line).collect();
        block.extend(self.pick(part));
        block.extend(self.check(part, &servers));
        if !part.is_tcp() {
            block.extend(self.sticky(part));
        }
        if let Some(limit) = servers.iter().find_map(|server| server.limit) {
            let time = part.timeout("queue").or_else(|| part.timeout("connect"));
            block.push(Line { words: [word(limit, "queue"), word(limit, WAITING)].into_iter().chain(time).collect(), ..Line::default() });
        }
        let is_grpc = std::iter::once(part.name()).chain(said(part.own)).any(names_grpc);
        for asked in servers.iter().filter_map(|server| server.h2) {
            self.note(asked.at, if is_grpc { CALLS } else { HTTP2 }, &format!("{} h2", asked.text));
        }
        let has_calls = is_grpc && servers.iter().any(|server| server.h2.is_some() && server.is_checked);
        if let Some(line) = part.option("httpchk").filter(|_| has_calls) {
            let what = "Write \"no option httpchk\" into this backend, and the check only connects.";
            self.wrong(line.at(), "a server for gRPC calls has no page that a check can ask for", what);
        }
        let (mut scheme, mut way) = ("", Vec::new());
        for (number, server) in servers.iter().enumerate() {
            let own = self.way_to(server, is_grpc);
            if number == 0 {
                (scheme, way) = own;
            } else if own.0 != scheme || said(&own.1) != said(&way) {
                let text = "the servers of a group are all reached in the same way, and this one has other words about that";
                self.wrong(server.line.at(), text, "Write the same words behind each server, or give this one a backend of its own.");
            }
        }
        let name = own_name(part.name(), |own| others.iter().any(|other| other.has(own)));
        let line = make(head, "group", vec![word(head.words.get(1).unwrap_or(&head.words[0]), &name)]).with_block(block);
        let mut group = Group { part: part.name().to_owned(), name, line, scheme, way, picks: Vec::new() };
        if !part.is_tcp() {
            self.pick_servers(part, &servers, &mut group, others);
        }
        group
    }

    /// A group for each server that a line "use-server" names. The others get its requests when it is down.
    fn pick_servers(&mut self, part: &Part<'a>, servers: &[Server<'a>], group: &mut Group, others: &[Group]) {
        let rules: Vec<&Line> = part.own.iter().filter(|line| is_pick(line) && line.words.len() > 1).collect();
        let Some(first) = rules.first() else { return };
        if let Some(line) = part.last("cookie").or_else(|| part.own.iter().find(|line| line.name() == "stick")) {
            let text = format!("\"{}\" keeps a visitor with one server, and this line may name another one", line.name());
            self.wrong(first.at(), text, OWN_BACKEND);
        }
        if servers.iter().any(|server| server.limit.is_some()) {
            let text = "with \"maxconn\" the other servers would get requests of this line as soon as its own server is full";
            self.wrong(first.at(), text, OWN_BACKEND);
        }
        let known: Vec<&str> =
            part.own.iter().filter(|line| line.name() == "server").filter_map(|line| Some(&*line.words.get(1)?.text)).collect();
        for name in rules.iter().map(|line| &line.words[1]) {
            if group.picks.iter().any(|(server, _)| *server == name.text) {
                continue;
            }
            if name.text.contains('%') {
                self.wrong(name.at, "the name of this server is made anew for every request", EACH);
                continue;
            }
            if !known.contains(&&*name.text) {
                let what = format!("Write the name of one that stands in it: {}", known.join(", "));
                self.wrong(name.at, format!("this part has no server \"{}\"", name.text), what);
                continue;
            }
            // What is wrong with a server that is missing here has been said.
            let is_chosen = |server: &&Server| server.line.words[1].text == name.text;
            let Some(chosen) = servers.iter().find(is_chosen) else { continue };
            let rest: Vec<&Server> = servers.iter().filter(|server| !is_chosen(server)).collect();
            let mut spare = rest.iter().filter(|server| server.off.is_none()).map(|server| server.backup.is_some());
            if spare.next().is_some_and(|first| spare.any(|other| other != first)) {
                let text = "without its server this line would lead to the servers with \"backup\" as often as to the others";
                self.wrong(name.at, text, OWN_BACKEND);
            }
            let mut block = vec![chosen.line_for_pick(true)];
            block.extend(rest.iter().map(|server| server.line_for_pick(false)));
            block.extend(group.line.block.iter().flatten().skip(servers.len()).cloned());
            let own =
                own_name(&format!("{}-{}", part.name(), name.text), |own| group.has(own) || others.iter().any(|other| other.has(own)));
            group.picks.push((name.text.to_string(), make(first, "group", vec![word(name, own)]).with_block(block)));
        }
    }

    fn server(&mut self, line: &'a Line, usual: &[&'a Word]) -> Option<Server<'a>> {
        let [_, _, at, own @ ..] = &line.words[..] else {
            self.wrong(line.at(), "a server has a name and an address", "Write both: server shop1 10.0.0.5:8080 check");
            return None;
        };
        let address = match address(&at.text) {
            Address::Socket(path) => format!("unix:{path}"),
            Address::Port(host, port) if !matches!(&*host, "" | "*" | "0.0.0.0") && port.parse::<u16>().is_ok_and(|port| port > 0) => {
                format!("{host}:{port}")
            }
            _ => {
                let text = format!("\"{}\" does not say where the server is, with its address and its port", at.text);
                self.wrong(at.at, text, "Write both, such as 10.0.0.5:8080");
                return None;
            }
        };
        let mut new = Server {
            line,
            address: word(at, address),
            weight: None,
            limit: None,
            backup: None,
            off: None,
            is_checked: false,
            every: None,
            fails: None,
            passes: None,
            is_tls: false,
            verify: None,
            authorities: None,
            revoked: None,
            sni: None,
            host: None,
            slow: None,
            h2: None,
            told: None,
            from: None,
            identity: None,
        };
        let (mut proto, mut alpn, mut told_check) = (None, None, None);
        let mut words = usual.iter().copied().chain(own);
        while let Some(option) = words.next() {
            let value = if is_in(ALONE, &option.text) { None } else { words.next() };
            match (&*option.text, value) {
                ("check", _) => new.is_checked = true,
                ("no-check", _) => new.is_checked = false,
                ("inter", Some(value)) => new.every = time(value),
                ("fall", _) => new.fails = value,
                ("rise", _) => new.passes = value,
                ("weight", _) => new.weight = value,
                ("maxconn", _) => new.limit = value.filter(|value| value.text != "0"),
                ("backup", _) => new.backup = Some(option),
                ("no-backup", _) => new.backup = None,
                ("disabled", _) => new.off = Some(option),
                ("enabled", _) => new.off = None,
                ("ssl", _) => new.is_tls = true,
                ("no-ssl", _) => new.is_tls = false,
                ("verify", _) => new.verify = value,
                ("ca-file", _) => new.authorities = value,
                ("crl-file", _) => new.revoked = value,
                ("sni", _) => new.sni = value,
                ("verifyhost", _) => new.host = value,
                // Our cookie knows the servers without names for them.
                ("cookie" | "check-ssl" | "check-sni" | "check-alpn", _) => {}
                ("slowstart", Some(value)) => new.slow = time(value),
                ("crt", _) => new.identity = value,
                ("proto", Some(value)) if matches!(&*value.text, "h1" | "h2") => proto = (value.text == "h2").then_some(option),
                ("alpn", Some(value)) if value.text == "h2" => alpn = Some(option),
                ("send-proxy", _) => new.told = Some((option, "v1")),
                ("send-proxy-v2", _) => new.told = Some((option, "v2")),
                ("no-send-proxy" | "no-send-proxy-v2", _) => new.told = None,
                ("check-send-proxy", _) => told_check = Some(option),
                ("no-check-send-proxy", _) => told_check = None,
                ("send-proxy-v2-ssl" | "send-proxy-v2-ssl-cn", _) => {
                    let text = "jetgate says with the PROXY protocol who the visitor is, and nothing about their TLS";
                    self.wrong(option.at, text, "Write send-proxy-v2, and let the application read the rest from a header.");
                }
                ("source", _) => new.from = value.and_then(|value| self.source(value)),
                ("interface" | "usesrc", Some(value)) => self.wrong_source(value),
                ("alpn", Some(value)) if value.text.contains("http/1.1") => self.note(option.at, lists::CONNECTIONS, "alpn"),
                ("alpn" | "proto" | "check-proto", _) => {
                    let what = format!("Let the application speak one of them, and take \"{}\" out.", option.text);
                    self.wrong(option.at, "jetgate asks applications over HTTP/1.1, or over HTTP/2 with \"proto h2\"", what);
                }
                ("port" | "addr", _) => {
                    let text = "a server is checked at the address where it answers requests";
                    self.wrong(option.at, text, format!("Does it answer the check there too? Then take \"{}\" out.", option.text));
                }
                (name, _) if name.starts_with("no-") && !is_in(FOR_TLS, name) => {}
                (name, _) if is_in(FOR_TLS, name) => self.note(option.at, lists::TLS, name),
                (name, _) if is_in(FOR_CONNECTIONS, name) => self.note(option.at, lists::CONNECTIONS, name),
                (name, _) if is_in(FOR_FAILURES, name) => self.note(option.at, lists::FAILURES, name),
                (name, _) => self.not_read(option.at, name, None),
            }
        }
        // Only a zero weight can be overridden by "use-server", so "disabled" takes precedence.
        let zero = new.weight.take_if(|weight| weight.text == "0");
        new.off = new.off.or(zero);
        if let Some(option) = told_check.filter(|_| new.told.is_none()) {
            let text = "a check goes to a server in the same way as the requests, so both hear the PROXY protocol, or none of them";
            self.wrong(option.at, text, "Write send-proxy as well, or take this word out.");
        }
        // Without TLS nobody is asked about the protocol.
        new.h2 = proto.or(alpn.filter(|_| new.is_tls));
        Some(new)
    }

    /// Who gets the next request.
    fn pick(&mut self, part: &Part<'a>) -> Option<Line> {
        if let Some(line) = part.own.iter().find(|line| is_on_address(line)).filter(|_| is_kept(part.own)) {
            self.note(line.at(), KEPT, "stick on src");
            return Some(make(line, "pick", ["by", "{client}"].map(|text| word(&line.words[0], text)).to_vec()));
        }
        let line = part.last("balance")?;
        let how = line.words.get(1)?;
        let (name, inner) = how.text.split_once('(').map_or((&*how.text, ""), |(name, rest)| (name, rest.trim_end_matches(')')));
        let behind = line.words.get(2).map_or("", |word| &word.text);
        let by = match name {
            "roundrobin" | "static-rr" => return None,
            "leastconn" => return Some(make(line, "pick", vec![word(how, "least-busy")])),
            "random" => return Some(make(line, "pick", vec![word(how, "random")])),
            "source" => "{client}".to_owned(),
            "uri" if line.words.iter().any(|word| word.text == "whole") => "{uri}".to_owned(),
            "uri" => "{path}".to_owned(),
            "hdr" if !inner.is_empty() => format!("{{header.{}}}", inner.to_ascii_lowercase()),
            "url_param" if !behind.is_empty() => format!("{{query.{behind}}}"),
            "hash" if behind == "src" => "{client}".to_owned(),
            "hash" if behind == "path" => "{path}".to_owned(),
            _ => {
                let what = "Take the nearest of these: roundrobin, leastconn, random, source, uri, url_param or hdr(NAME).";
                self.wrong(how.at, format!("jetgate has no way to choose a server like \"{}\"", how.text), what);
                return None;
            }
        };
        Some(make(line, "pick", vec![word(how, "by"), word(how, by)]))
    }

    /// How to find out which servers are well.
    fn check(&mut self, part: &Part<'a>, servers: &[Server<'a>]) -> Option<Line> {
        let first = servers.iter().find(|server| server.is_checked)?;
        let from = &first.line.words[0];
        let every = first.every.clone().unwrap_or_else(|| word(from, "2s"));
        let (fails, passes) = (first.fails.map_or("3", |word| &word.text), first.passes.map_or("2", |word| &word.text));
        for server in servers {
            let is_same = server.is_checked
                && server.every.as_ref().map_or("2s", |word| &word.text) == every.text
                && server.fails.map_or("3", |word| &word.text) == fails
                && server.passes.map_or("2", |word| &word.text) == passes;
            if !is_same {
                self.note(server.line.at(), lists::CHECKS, &format!("server {}", server.line.words[1].text));
            }
        }
        let mut words = part.option("httpchk").filter(|_| !part.is_tcp()).map(|line| self.asks(part, line)).unwrap_or_default();
        words.extend([word(from, "every"), every]);
        if let Some(time) = part.timeout("check") {
            words.extend([word(&time, "within"), time]);
        }
        words.extend(["fails", fails, "passes", passes].map(|text| word(from, text)));
        Some(make(first.line, "check", words))
    }

    /// What a check asks for, and which answers are good.
    fn asks(&mut self, part: &Part<'a>, line: &'a Line) -> Vec<Word> {
        let said = &line.words[2..];
        let (mut method, mut path) = match said {
            [] => ("OPTIONS", word(&line.words[1], "/")),
            [path] => ("OPTIONS", path.clone()),
            [method, path, ..] => (&*method.text, path.clone()),
        };
        // In older files the headers stand behind the version: HTTP/1.1\r\nHost:\ example.com
        let headers = said.get(2).into_iter().flat_map(|word| word.text.split("\r\n").skip(1).map(move |header| (word, header)));
        let mut headers: Vec<(&Word, &str, &str)> =
            headers.filter_map(|(word, header)| header.split_once(':').map(|(name, value)| (word, name, value.trim()))).collect();
        let checks = |what: &str| {
            part.lines().filter(|line| line.name() == "http-check" && line.words.get(1).is_some_and(|word| word.text == what)).last()
        };
        let mut words = checks("send").map_or(&[][..], |line| &line.words[2..]).iter();
        while let Some(option) = words.next() {
            match (&*option.text, words.next()) {
                ("meth", Some(value)) => method = &value.text,
                ("uri", Some(value)) => path = value.clone(),
                ("ver", _) => {}
                ("hdr", Some(name)) => headers.extend(words.next().map(|value| (name, &*name.text, &*value.text))),
                (name, _) => self.not_read(option.at, &format!("http-check send {name}"), None),
            }
        }
        if method != "GET" {
            self.note(line.at(), "A check asks with GET here, and with something else in HAProxy", &format!("option httpchk {method}"));
        }
        let mut out = vec![path];
        let is_host = |name: &str| name.eq_ignore_ascii_case("host");
        for (at, name, _) in headers.iter().filter(|(_, name, _)| !is_host(name)) {
            self.not_read(at.at, &format!("http-check send hdr {name}"), Some("Let the application answer the check without this header."));
        }
        if let Some((at, _, host)) = headers.iter().rfind(|(_, name, _)| is_host(name)) {
            out.extend([word(at, "host"), word(at, *host)]);
        }
        out.push(word(&line.words[1], "status"));
        let expect = checks("expect").map_or(&[][..], |line| &line.words[2..]);
        let kinds = " ! status rstatus string rstring hdr fhdr ";
        match &expect[expect.iter().position(|word| is_in(kinds, &word.text)).unwrap_or(expect.len())..] {
            [] => out.push(word(&line.words[1], "200-399")),
            [kind, value, ..] if kind.text == "status" => out.extend(value.text.split(',').map(|status| word(value, status))),
            [kind, value, ..]
                if kind.text == "rstatus" && matches!(&*value.text, "^2" | "^2.." | "2.." | "^2[0-9][0-9]" | "2[0-9][0-9]") =>
            {
                out.push(word(value, "200-299"));
            }
            [kind, value, ..] if kind.text == "rstatus" && matches!(&*value.text, "^[23]" | "(2|3)[0-9][0-9]" | "^(2|3)") => {
                out.push(word(value, "200-399"));
            }
            [kind, ..] => {
                let what = "Say which numbers are good: http-check expect status 200-399";
                self.wrong(kind.at, "a check looks at the number of the answer here, and at nothing else in it", what);
                out.push(word(kind, "200-399"));
            }
        }
        out
    }

    /// The cookie with which a visitor stays with a server.
    fn sticky(&mut self, part: &Part<'a>) -> Option<Line> {
        let line = part.last("cookie")?;
        let name = line.words.get(1)?;
        let options = &line.words[2..];
        if !options.iter().any(|word| word.text == "insert") {
            let what = format!("Let jetgate give the cookie: cookie {} insert indirect nocache", name.text);
            self.wrong(line.at(), "this cookie comes from the application, and jetgate only knows cookies of its own", what);
            return None;
        }
        let life = options.iter().skip_while(|word| word.text != "maxlife").nth(1).and_then(time);
        Some(make(line, "sticky", [name.clone()].into_iter().chain(life).collect()))
    }

    /// What stands in front of the name of a server, and the lines about its TLS.
    fn way_to(&mut self, server: &Server<'a>, is_grpc: bool) -> (&'static str, Vec<Line>) {
        let mut lines = Vec::new();
        lines.extend(server.from.clone().map(|from| make(server.line, "app-from", vec![from])));
        lines.extend(server.told.map(|(at, version)| make(server.line, "app-proxy", vec![word(at, version)])));
        if !server.is_tls {
            let scheme = if server.h2.is_none() {
                ""
            } else if is_grpc {
                "grpc://"
            } else {
                "h2c://"
            };
            return (scheme, lines);
        }
        lines.push(make(server.line, "app-certificate", self.trust(server)));
        if let Some(file) = server.identity {
            let mut line = Certificate::new(file, &self.based("crt-base", &file.text)).line();
            line.words[0] = word(file, "app-client-certificate");
            lines.push(line);
        }
        (
            if server.h2.is_none() {
                "https://"
            } else if is_grpc {
                "grpcs://"
            } else {
                "h2://"
            },
            lines,
        )
    }

    /// The address of this machine that connections come from. Nothing means any.
    fn source(&mut self, at: &Word) -> Option<Word> {
        match address(&at.text) {
            Address::Port(host, _) if matches!(&*host, "" | "*" | "0.0.0.0" | "::") => None,
            Address::Port(host, port) if port.is_empty() || port == "0" => Some(word(at, host)),
            _ => {
                let text =
                    "with a port of its own, only one connection at a time can go to a server, so jetgate leaves the port to the system";
                self.wrong(at.at, text, "Name only an address of this machine, such as source 10.0.0.9");
                None
            }
        }
    }

    fn wrong_source(&mut self, at: &Word) {
        let text = "jetgate goes out with an address of this machine, and not with that of the visitor or of a network card";
        self.wrong(
            at.at,
            text,
            "Name only the address, such as source 10.0.0.9, and the server learns who the visitor is from X-Forwarded-For.",
        );
    }

    /// How the certificate of a server is checked.
    fn trust(&mut self, server: &Server<'a>) -> Vec<Word> {
        let from = &server.line.words[0];
        let usual = self.global("ssl-server-verify").and_then(|line| line.words.get(1));
        let is_off = server.verify.or(usual).is_some_and(|word| word.text == "none");
        let authorities = server.authorities.filter(|file| !file.text.starts_with('@'));
        let mut words = vec![match authorities {
            _ if is_off => word(from, "any"),
            Some(file) => word(file, self.based("ca-base", &file.text).display().to_string()),
            None => word(from, "checked"),
        }];
        let fixed = server.sni.and_then(|sni| Some((sni, sni.text.strip_prefix("str(")?.strip_suffix(')')?.trim_matches(['"', '\'']))));
        match fixed.or_else(|| server.host.map(|host| (host, &*host.text))) {
            Some((at, name)) => words.extend([word(at, "as"), word(at, name)]),
            None => {
                if let Some(sni) = server.sni {
                    let what = "Write the name that the application expects: sni str(shop.example.com)";
                    self.wrong(sni.at, "jetgate tells an application one name for all visitors", what);
                } else if !is_off {
                    let text = "HAProxy takes a certificate for any name here, and jetgate looks at the name";
                    self.wrong(server.line.at(), text, "Write the name in the certificate of the server: verifyhost shop.example.com");
                }
            }
        }
        match server.revoked.filter(|_| !is_off) {
            Some(lists) if authorities.is_some() => {
                words.extend([word(lists, "revoked"), word(lists, self.based("ca-base", &lists.text).display().to_string())]);
            }
            Some(lists) => {
                let what = "Name the file with the certificate of the authority that wrote the list: ca-file /etc/ssl/own-ca.pem";
                self.wrong(lists.at, "a list of revoked certificates needs the certificate of its authority", what);
            }
            None => {}
        }
        words
    }
}

impl Group {
    fn has(&self, name: &str) -> bool {
        self.name == name || self.picks.iter().any(|(_, line)| line.words[1].text == name)
    }
}

impl Server<'_> {
    /// The server in a group for "use-server". One with the weight 0 gets the requests of these lines, and no others.
    fn line_for_pick(&self, is_chosen: bool) -> Line {
        let mut new = self.clone();
        new.off = new.off.filter(|off| !is_chosen || off.text != "0");
        new.backup = (!is_chosen && new.off.is_none()).then(|| &self.line.words[0]);
        new.line()
    }

    fn line(&self) -> Line {
        let mut words = vec![self.address.clone()];
        for (name, value) in [("weight", self.weight), ("limit", self.limit)] {
            words.extend(value.into_iter().flat_map(|value| [word(value, name), value.clone()]));
        }
        words.extend(self.slow.iter().flat_map(|time| [word(time, "slow-start"), time.clone()]));
        words.extend(self.backup.map(|at| word(at, "backup")));
        words.extend(self.off.map(|at| word(at, "down")));
        Line { words, ..Line::default() }
    }
}

/// A name for a group that no other one has.
fn own_name(name: &str, is_taken: impl Fn(&str) -> bool) -> String {
    let mut own: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '-' }).collect();
    if !own.starts_with(|c: char| c.is_ascii_alphabetic()) {
        own.insert_str(0, "app-");
    }
    let base = own.clone();
    let mut number = 2;
    while is_taken(&own) {
        own = format!("{base}-{number}");
        number += 1;
    }
    own
}
