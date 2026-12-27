//! The `stream` block of nginx: connections that are sent on without looking into them. Its servers become sites with `tcp://` and `tls://`.
use super::{Level, Listen, Server, TRANSLATED, Translator, access, make, option, word};
use crate::tree::{Fix, Line, Word, nearest};

/// Lines that are read where they hold: in a server, or around all of them.
const READ: &[&str] = &[
    "access_log",
    "allow",
    "deny",
    "listen",
    "proxy_connect_timeout",
    "proxy_pass",
    "proxy_protocol",
    "proxy_timeout",
    "server_name",
    "ssl_certificate",
    "ssl_certificate_key",
    "ssl_client_certificate",
    "ssl_ecdh_curve",
    "ssl_protocols",
    "ssl_trusted_certificate",
    "ssl_verify_client",
];

/// Lines that jetgate can do without here, and why.
const NOT_NEEDED: &[(&[&str], &str)] = &[
    (&["log_format"], "a log of connections has lines of its own form"),
    (&["ssl_preread", "preread_buffer_size", "preread_timeout"], "it only matters where the name in the greeting of TLS decides"),
    (&["proxy_next_upstream", "proxy_next_upstream_timeout", "proxy_next_upstream_tries"], "a group tries its other addresses by itself"),
    (&["proxy_requests", "proxy_responses"], "it is about UDP"),
    (&["ssl_handshake_timeout"], "opening TLS has a time limit of its own here"),
];

/// Lines that jetgate has nothing for yet, and what that means.
const MISSING: &[(&[&str], &str)] = &[
    (&["geo", "split_clients"], "only the name in the greeting of TLS can choose where a connection goes"),
    (&["set"], "connections have no variables"),
    (&["return"], "it sends connections on, and cannot answer them by itself"),
    (&["pass"], "connections go on to an address, with \"proxy_pass\""),
    (
        &["proxy_ssl"],
        "what goes on to the application cannot be encrypted. Without \"ssl\" behind \"listen\", the TLS of the visitor reaches it",
    ),
    (&["limit_conn", "limit_conn_zone"], "the connections of one visitor cannot be limited"),
    (&["proxy_download_rate", "proxy_upload_rate"], "the speed of a connection cannot be limited"),
    (&["proxy_half_close", "proxy_session_drop"], "how a connection ends cannot be chosen"),
    (&["set_real_ip_from"], "nobody can say whom to believe about the visitor"),
    (&["ssl_alpn"], "the protocols that TLS offers cannot be named"),
    (&["ssl_reject_handshake"], "servers on one port are not told apart by their names"),
    (&["health_check", "match"], "checks are not read from this block. In jetgate's own language, \"check\" stands in the group"),
    (&["mqtt_preread", "rdp_preread"], "a name is only looked for in the greeting of TLS"),
];

/// What may stand behind the port. All but the first three are about the socket, and jetgate decides that by itself.
const LISTEN: &[&str] = &[
    "ssl",
    "proxy_protocol",
    "default_server",
    "accept_filter",
    "backlog",
    "bind",
    "deferred",
    "fastopen",
    "ipv6only",
    "multipath",
    "rcvbuf",
    "reuseport",
    "setfib",
    "sndbuf",
    "so_keepalive",
];

/// What to do as long as names are not read from the file.
const BY_NAME: &str = "In jetgate's own language, write a site for each name, such as tcp://a.example.com:443 { app 10.0.0.5:5349 }.";

fn has_port(address: &str) -> bool {
    address.starts_with("unix:") || address.rsplit_once(':').is_some_and(|(_, port)| port.parse::<u16>().is_ok())
}

/// What the block says for all of its servers.
struct Around<'a> {
    level: Level<'a>,
    /// The groups by their names in the file, and what they are called here.
    groups: Vec<(String, String)>,
    /// `http` has such lines, and they stand above all sites now. nginx has them for websites only.
    has_rules: bool,
    has_logs: bool,
}

impl Translator<'_> {
    pub(super) fn streams(&mut self, lines: &[Line], out: &mut Vec<Line>) {
        let has = |names: &[&str]| out.iter().any(|line| names.contains(&line.name()));
        let (has_rules, has_logs, has_dns) = (has(&["allow", "deny"]), has(&["log"]), has(&["dns"]));
        let mut around = Around { level: Level { up: None, lines }, groups: Vec::new(), has_rules, has_logs };
        for name in around.level.here(&["upstream"]).iter().filter_map(|line| line.words.get(1)) {
            // `http` may have a group of the same name, and here all groups stand beside each other.
            let mut own = name.text.clone();
            while self.groups.contains(&own) {
                own.push_str("-tcp");
            }
            around.groups.push((name.text.clone(), own));
        }
        // They belong to the groups of `http`.
        self.checks.clear();
        for line in lines {
            let before = out.len();
            match line.name() {
                "upstream" => self.stream_group(line, &around, out),
                "map" => {
                    self.wrong(line.at(), "jetgate does not read yet where \"map\" sends a connection", Fix::Do(BY_NAME.to_owned()));
                }
                "resolver" if has_dns => {
                    self.note(line.at(), "\"resolver\" is not needed here: the one in \"http\" holds for everything");
                }
                "resolver" => {
                    let is_address = |word: &&Word| !word.text.contains('=') && word.text != "off";
                    out.push(make(line, "dns", line.words[1..].iter().filter(is_address).cloned().collect()));
                }
                "server" => {}
                _ => self.stream_line(line),
            }
            Self::keep_remarks(line, before, out);
        }
        let mut servers: Vec<Server> = Vec::new();
        for line in around.level.here(&["server"]) {
            let lines = line.block.as_deref().unwrap_or_default();
            let listens = self.stream_ports(line, lines);
            let is_same = |listen: &Listen| servers.iter().flat_map(|other| &other.listens).any(|port| port.is_same_port(listen));
            if let Some(listen) = listens.iter().find(|listen| is_same(listen)) {
                let text = format!("another server has port {} too, and jetgate does not read yet which name goes where", listen.port);
                self.wrong(line.at(), text, Fix::Do(BY_NAME.to_owned()));
                continue;
            }
            // They only decide which certificate can be renewed, because this server has the whole port.
            let names = lines.iter().filter(|line| line.name() == "server_name").flat_map(|line| &line.words[1..]);
            let names = names.filter(|name| name.text.bytes().any(|byte| byte.is_ascii_alphanumeric())).cloned().collect();
            servers.push(Server { line, lines, listens, names, needless: None });
        }
        for server in &servers {
            self.stream_site(server, &around, out);
        }
    }

    /// A line that has no translation. What guards something, or decides where connections go, is a mistake.
    fn stream_line(&mut self, line: &Line) {
        let name = line.name();
        let find = |table: &[(&[&str], &'static str)]| table.iter().find(|(names, _)| names.contains(&name)).map(|(_, why)| *why);
        if READ.contains(&name) {
        } else if let Some(why) = find(NOT_NEEDED) {
            self.note(line.at(), format!("\"{name}\" is not needed: {why}"));
        } else if let Some(why) = find(MISSING) {
            if line.words.get(1).is_some_and(|word| word.text == "off") {
                self.note(line.at(), format!("\"{name} off\" is not needed, because jetgate never does that"));
            } else {
                self.wrong(line.at(), format!("jetgate cannot do \"{name}\" in \"stream\" yet: {why}"), Fix::Skip);
            }
        } else if name.starts_with("proxy_ssl_") {
            self.note(line.at(), format!("\"{name}\" is not needed without \"proxy_ssl on\""));
        } else if TRANSLATED.contains(&name) {
            let fix = Fix::Do("Take it out, or move it into \"http\".".to_owned());
            self.wrong(line.at(), format!("\"{name}\" is a line for websites, and nginx has none in \"stream\""), fix);
        } else {
            self.other(line);
        }
    }

    fn stream_group(&mut self, line: &Line, around: &Around, out: &mut Vec<Line>) {
        if line.words.len() < 2 {
            return self.wrong(line.at(), "\"upstream\" needs a name", Fix::Line("upstream db {".to_owned()));
        }
        // The group goes on without what is wrong, so that nobody reads about one mistake twice.
        let mut group = line.clone();
        group.block.get_or_insert_default().retain(|line| match (line.name(), line.words.get(1)) {
            ("server", Some(address)) if !has_port(&address.text) => {
                let text = format!("\"{}\" needs a port, because connections have no usual one", address.text);
                self.wrong(address.at, text, Fix::Here(format!("{}:3306", address.text)));
                true
            }
            ("hash", Some(key)) if !matches!(&*key.text, "$remote_addr" | "$binary_remote_addr") => {
                let text = "connections can only be shared by the address of the visitor";
                self.wrong(key.at, text, Fix::Here("$remote_addr".to_owned()));
                false
            }
            _ => true,
        });
        self.upstream(&group, out);
        let Some(name) = out.last_mut().and_then(|group| group.words.get_mut(1)) else { return };
        if let Some((_, own)) = around.groups.iter().find(|(known, _)| *known == name.text) {
            name.text.clone_from(own);
        }
    }

    /// The ports of a server, each of them once.
    fn stream_ports(&mut self, server: &Line, lines: &[Line]) -> Vec<Listen> {
        let before = self.problems.len();
        let mut listens: Vec<Listen> = Vec::new();
        for line in lines.iter().filter(|line| line.name() == "listen") {
            let Some(place) = line.words.get(1) else { continue };
            if let Some(udp) = line.words.iter().find(|word| word.text == "udp") {
                let fix = "Leave this server to nginx, and take it out of the file for jetgate.";
                self.wrong(udp.at, "jetgate sends TCP on, and not UDP yet", Fix::Do(fix.to_owned()));
                continue;
            }
            for flag in &line.words[2..] {
                let name = flag.text.split('=').next().unwrap_or_default();
                if !LISTEN.contains(&name) {
                    let near = nearest(name, LISTEN.iter().copied()).unwrap_or_default();
                    self.wrong(flag.at, format!("nginx has nothing like \"{}\" for a port", flag.text), Fix::Here(near.to_owned()));
                }
            }
            let port = place.text.rsplit_once(':').map_or(&*place.text, |(_, port)| port);
            if port.split_once('-').is_some_and(|(from, to)| from.parse::<u16>().is_ok() && to.parse::<u16>().is_ok()) {
                let fix = Fix::Do("Write a line \"listen\" for each port.".to_owned());
                self.wrong(place.at, "jetgate cannot open a range of ports with one line yet", fix);
                continue;
            }
            let Some(mut new) = Listen::read(line, false).filter(|_| port.parse::<u16>().is_ok_and(|port| port > 0)) else {
                let text = format!("\"{}\" is not a port. Only an address may stand before it", place.text);
                self.wrong(place.at, text, Fix::Here("3306".to_owned()));
                continue;
            };
            // nginx opens a port for IPv4 alone, and with `[::]` for IPv6 alone. A database must not become open to more than that.
            let is_six = place.text.starts_with("[::]:");
            if new.address.is_none() && !(is_six && option(line, "ipv6only") == Some("off")) {
                new.address = Some(if is_six { "[::]" } else { "0.0.0.0" }.to_owned());
            }
            listens.push(new);
        }
        let has = |address: &str, port: u16| listens.iter().any(|listen| listen.address.as_deref() == Some(address) && listen.port == port);
        let both: Vec<u16> = listens.iter().map(|listen| listen.port).filter(|port| has("0.0.0.0", *port) && has("[::]", *port)).collect();
        let mut ports: Vec<Listen> = Vec::new();
        for mut listen in listens {
            if both.contains(&listen.port) && matches!(listen.address.as_deref(), Some("0.0.0.0" | "[::]")) {
                listen.address = None;
            }
            match ports.iter_mut().find(|port| port.is_same_port(&listen)) {
                Some(port) => (port.tls, port.proxy) = (port.tls || listen.tls, port.proxy || listen.proxy),
                None => ports.push(listen),
            }
        }
        if ports.is_empty() && self.problems.len() == before {
            let fix = Fix::Add("to the server".to_owned(), "    listen 3306;".to_owned());
            self.wrong(server.at(), "this server has no port, so nobody can reach it", fix);
        }
        ports
    }

    /// Where connections go: to a group, or to an address with a port.
    fn stream_address(&mut self, to: &Word, around: &Around) -> Option<Word> {
        if to.text.contains('$') {
            let text = format!("jetgate does not read yet which address \"{}\" stands for", to.text);
            self.wrong(to.at, text, Fix::Do(BY_NAME.to_owned()));
            return None;
        }
        if let Some((_, own)) = around.groups.iter().find(|(name, _)| *name == to.text) {
            return Some(word(to, own.as_str()));
        }
        if has_port(&to.text) {
            return Some(to.clone());
        }
        let near = nearest(&to.text, around.groups.iter().map(|(name, _)| &**name));
        let right = near.map_or_else(|| format!("{}:3306", to.text), str::to_owned);
        self.wrong(to.at, format!("\"stream\" has no upstream \"{}\", and an address needs a port", to.text), Fix::Here(right));
        None
    }

    fn stream_site(&mut self, server: &Server, around: &Around, out: &mut Vec<Line>) {
        let (line, here) = (server.line, &server.line.words[0]);
        let level = around.level.below(server.lines);
        let before = self.problems.len();
        server.lines.iter().for_each(|line| self.stream_line(line));
        let Some(to) = level.here(&["proxy_pass"]).pop().and_then(|line| line.words.get(1)) else {
            if self.problems.len() == before {
                let fix = Fix::Add("to the server".to_owned(), "    proxy_pass 10.0.0.5:3306;".to_owned());
                self.wrong(line.at(), "nobody knows where the connections of this server go", fix);
            }
            return;
        };
        let Some(app) = self.stream_address(to, around) else { return };
        let mut common = vec![make(line, "app", vec![app])];
        let said = |name: &str| level.one(name).and_then(|line| Some((line, line.words.get(1)?)));
        if let Some((line, word_)) = said("proxy_protocol").filter(|(_, is)| is.text == "on") {
            common.push(make(line, "app-proxy", vec![word(word_, "v1")]));
        }
        if let Some((line, time)) = said("proxy_connect_timeout") {
            common.push(make(line, "timeout", vec![word(time, "connect"), time.clone()]));
        }
        if let Some((line, time)) = said("proxy_timeout") {
            common.push(make(line, "idle", vec![time.clone()]));
        }
        let has_front = server.listens.iter().any(|listen| listen.proxy);
        match level.all().find(|level| !level.here(&["allow", "deny"]).is_empty()) {
            Some(rules) if has_front => {
                let text = "with \"proxy_protocol\", jetgate compares this with the visitor that the server in front names, and nginx with that \
                            server itself";
                let fix = "Let the firewall of the machine decide who reaches this port, and take the lines \"allow\" and \"deny\" out.";
                self.wrong(rules.here(&["allow", "deny"])[0].at(), text, Fix::Do(fix.to_owned()));
            }
            Some(rules) => common.extend(access(rules)),
            None if around.has_rules => common.push(make(line, "allow", vec![word(here, "all")])),
            None => {}
        }
        if has_front {
            let text = "the visitor is the one that the server in front names, for the log and for the application. nginx takes the address of \
                        that server without \"set_real_ip_from\"";
            self.note(line.at(), text);
        }
        self.stream_logs(&level, line, around.has_logs, &mut common);
        for tls in [false, true] {
            let listens: Vec<&Listen> = server.listens.iter().filter(|listen| listen.tls == tls).collect();
            if listens.is_empty() {
                continue;
            }
            let (scheme, names) = if tls { ("tls", &server.names[..]) } else { ("tcp", &[][..]) };
            let is_open = listens.iter().all(|listen| listen.address.is_none() && !listen.proxy);
            let (mut heads, mut lines) = (Vec::new(), Vec::new());
            // With lines of their own for the ports, one of them in the head is enough.
            for listen in if is_open { &listens[..] } else { &listens[..1] } {
                heads.extend(names.iter().map(|name| word(name, format!("{scheme}://{}:{}", name.text, listen.port))));
                heads.push(word(here, format!("{scheme}://:{}", listen.port)));
            }
            for listen in listens.iter().filter(|_| !is_open) {
                let address =
                    listen.address.as_ref().map_or_else(|| listen.port.to_string(), |address| format!("{address}:{}", listen.port));
                let mut words = vec![word(here, address)];
                words.extend(listen.proxy.then(|| word(here, "proxy")));
                lines.push(make(line, "listen", words));
            }
            let before = self.problems.len();
            if tls {
                self.stream_tls(server, &level, &mut lines);
            }
            if self.problems.len() > before {
                continue;
            }
            lines.extend(common.iter().cloned());
            let last = heads.len() - 1;
            heads.iter_mut().take(last).for_each(|head| head.comma = true);
            out.push(Line { words: heads, block: Some(lines), remarks: line.remarks.clone() });
        }
        if let Some(line) = level.here(&["server_name"]).first().filter(|_| !server.listens.iter().any(|listen| listen.tls)) {
            self.note(line.at(), "\"server_name\" is not needed: this server gets everybody on its port");
        }
    }

    fn stream_tls(&mut self, server: &Server, level: &Level, out: &mut Vec<Line>) {
        if level.list(&["ssl_certificate"]).is_empty() || level.list(&["ssl_certificate_key"]).is_empty() {
            let own = "    ssl_certificate /etc/ssl/example.com.pem;\n    ssl_certificate_key /etc/ssl/example.com.key;";
            let fix = Fix::Add("to the server".to_owned(), own.to_owned());
            return self.wrong(server.line.at(), "this server opens TLS, and it needs a certificate and its key for that", fix);
        }
        let asks = level.one("ssl_verify_client").filter(|line| line.words.get(1).is_some_and(|word| word.text != "off"));
        if let Some(line) = asks {
            let text = "jetgate cannot ask for the certificate of a visitor in \"stream\" yet, so everybody would get in";
            let fix = "Leave this server to nginx, or take \"ssl\" out behind \"listen\" and let the application ask.";
            return self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
        }
        self.tls(server, level, out);
    }

    fn stream_logs(&mut self, level: &Level, first: &Line, has_logs: bool, out: &mut Vec<Line>) {
        let before = out.len();
        for line in level.list(&["access_log"]) {
            let Some(file) = line.words.get(1) else { continue };
            if file.text == "off" {
                out.truncate(before);
                break;
            }
            if file.text.starts_with("syslog:") {
                self.note(line.at(), "logs go to files here, not to syslog");
                continue;
            }
            let is_about_disk = |word: &Word| ["buffer=", "flush=", "gzip"].iter().any(|start| word.text.starts_with(start));
            if file.text.contains('$') {
                let text = "the name of a log cannot change from one connection to the next";
                self.wrong(file.at, text, Fix::Here("/var/log/nginx/stream.log".to_owned()));
            } else if let Some(more) = line.words.iter().skip(2).find(|word| !is_about_disk(word)) {
                let text = format!("a log of connections has lines of its own form here, so \"{}\" has no meaning", more.text);
                self.wrong(more.at, text, Fix::Line(format!("access_log {};", file.text)));
            } else {
                out.push(make(line, "log", vec![file.clone()]));
            }
        }
        if out.len() == before && has_logs {
            out.push(make(first, "log", vec![word(&first.words[0], "off")]));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::nginx::tests::{good, say};

    #[test]
    fn the_port_of_a_database() {
        let (new, _) = good(
            "stream {
                proxy_connect_timeout 2s;
                upstream db {
                    least_conn;
                    server 10.0.0.5:3306 weight=3 max_fails=2 fail_timeout=10s;
                    server 10.0.0.6:3306 backup;
                }
                # The shop and the warehouse.
                server {
                    listen 3306 so_keepalive=on backlog=4096;
                    listen [::]:3306 reuseport;
                    allow 10.0.0.0/8;
                    deny all;
                    proxy_timeout 2h;
                    proxy_protocol on;
                    access_log /var/log/nginx/db.log;
                    proxy_pass db;
                }
                server { listen 127.0.0.1:6379; proxy_pass unix:/run/redis.sock; }
                server { listen 5432; proxy_pass 10.0.0.8:5432; }
            }",
        );
        assert_eq!(new, include_str!("../../tests/nginx-stream-database.conf"));
    }

    #[test]
    fn ports_with_tls_and_behind_another_server() {
        let (new, _) = good(
            "stream {
                ssl_protocols TLSv1.3;
                server {
                    listen 1935;
                    listen 1936 ssl;
                    listen [::]:1936 ssl;
                    ssl_certificate /etc/ssl/live.example.com.pem;
                    ssl_certificate_key /etc/ssl/live.example.com.key;
                    proxy_pass 127.0.0.1:19350;
                }
                server {
                    listen 8883 ssl;
                    listen [::]:8883 ssl;
                    server_name mqtt.example.com;
                    ssl_certificate /etc/letsencrypt/live/mqtt.example.com/fullchain.pem;
                    ssl_certificate_key /etc/letsencrypt/live/mqtt.example.com/privkey.pem;
                    proxy_pass 127.0.0.1:1883;
                }
                server { listen 3307 proxy_protocol; proxy_pass 10.0.0.5:3306; }
            }",
        );
        assert_eq!(new, include_str!("../../tests/nginx-stream-tls.conf"));
    }

    #[test]
    fn what_http_says_stays_with_the_websites() {
        let text = "http {
                access_log /var/log/nginx/access.log;
                allow 192.0.2.0/24;
                deny all;
                upstream db { server 10.0.0.9:8080; }
                server { listen 80; server_name www.example.com; location / { proxy_pass http://db; } }
            }
            stream {
                upstream db { server 10.0.0.5:3306; }
                server { listen 3306; proxy_pass db; }
            }";
        let (new, config) = good(text);
        let site = "tcp://:3306 {\n    listen 0.0.0.0:3306\n    app db-tcp\n    allow all\n    log off\n}\n";
        assert!(new.contains(site), "{new}");
        assert!(new.contains("group db-tcp {\n    10.0.0.5:3306\n}\n"), "{new}");
        assert_eq!((config.sites.len(), config.streams.len()), (1, 1));
        let notes = say(text).2;
        assert!(!notes.iter().any(|note| note.contains("log")), "{notes:?}");
    }
}
