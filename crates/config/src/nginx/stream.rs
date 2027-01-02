//! The `stream` block of nginx: connections that are sent on without looking into them. Its servers become sites with `tcp://` and `tls://`.
use super::sync::is_sync;
use super::{Level, Listen, Server, TRANSLATED, Translator, access, behind, is_in, make, option, share_ports, word};
use crate::tree::{At, Fix, Line, Problem, Word, nearest};

/// Lines that are read where they hold: in a server, or around all of them.
const READ: &str = "
access_log allow deny listen proxy_bind proxy_connect_timeout proxy_pass proxy_protocol proxy_responses proxy_timeout server_name
set_real_ip_from ssl_certificate ssl_certificate_key ssl_client_certificate ssl_crl ssl_ecdh_curve ssl_preread ssl_protocols ssl_reject_handshake
ssl_trusted_certificate ssl_verify_client
";

/// Lines that jetgate can do without here, and why.
const NOT_NEEDED: &str = "
log_format a log of connections has lines of its own form
preread_buffer_size the greeting of TLS has a limit for its size and its time here
preread_timeout the greeting of TLS has a limit for its size and its time here
proxy_next_upstream a group tries its other addresses by itself
proxy_next_upstream_timeout a group tries its other addresses by itself
proxy_next_upstream_tries a group tries its other addresses by itself
proxy_requests a visitor keeps one way to the application until that is over
ssl_handshake_timeout opening TLS has a time limit of its own here
";

/// Lines that jetgate has nothing for yet, and what that means.
const MISSING: &str = r#"
geo only the name in the greeting of TLS can choose where a connection goes
split_clients only the name in the greeting of TLS can choose where a connection goes
set connections have no variables
return it sends connections on, and cannot answer them by itself
pass connections go on to an address, with "proxy_pass"
proxy_ssl what goes on to the application cannot be encrypted. Without "ssl" behind "listen", the TLS of the visitor reaches it
limit_conn the connections of one visitor cannot be limited
limit_conn_zone the connections of one visitor cannot be limited
proxy_download_rate the speed of a connection cannot be limited
proxy_upload_rate the speed of a connection cannot be limited
proxy_half_close how a connection ends cannot be chosen
proxy_session_drop how a connection ends cannot be chosen
ssl_alpn the protocols that TLS offers cannot be named
health_check checks are not read from this block. In jetgate's own language, "check" stands in the group
match checks are not read from this block. In jetgate's own language, "check" stands in the group
mqtt_preread a name is only looked for in the greeting of TLS
rdp_preread a name is only looked for in the greeting of TLS
"#;

/// What may stand behind the port. All but the first three are about the socket, and jetgate decides that by itself.
const LISTEN: &str = "
ssl proxy_protocol default_server accept_filter backlog bind deferred fastopen ipv6only multipath rcvbuf reuseport udp setfib
sndbuf so_keepalive
";

/// How the name in the greeting of TLS chooses an address.
const BY_NAME: &str = "Write each name with its address, such as map $ssl_preread_server_name $to { a.example.com 10.0.0.5:443; }, and in the server \
                       \"ssl_preread on;\" and \"proxy_pass $to;\".";

/// The name of the first variable in a text.
fn variable(text: &str) -> Option<&str> {
    let rest = text.split_once('$')?.1;
    let rest = rest.strip_prefix('{').unwrap_or(rest);
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The variable that a line makes.
fn made(line: &Line) -> Option<&str> {
    let word = if line.name() == "set" { line.words.get(1) } else { line.words.last() };
    word.and_then(|word| variable(&word.text))
}

/// The same port for IPv4 and IPv6 needs no line with addresses.
fn join(all: &[Listen]) -> Vec<Listen> {
    let has = |listen: &Listen, address: &str| all.contains(&Listen { address: Some(address.to_owned()), ..listen.clone() });
    let mut joined: Vec<Listen> = Vec::new();
    for listen in all {
        let is_wide = matches!(listen.address.as_deref(), Some("0.0.0.0" | "[::]"));
        let address = listen.address.clone().filter(|_| !(is_wide && has(listen, "0.0.0.0") && has(listen, "[::]")));
        let new = Listen { address, ..listen.clone() };
        if !joined.contains(&new) {
            joined.push(new);
        }
    }
    joined
}

/// A line for connections as it stands in a site with `udp://`, if it says something about datagrams.
fn for_datagrams(line: &Line) -> Option<Line> {
    match line.name() {
        "app-proxy" | "timeout" => None,
        "idle" => Some(make(line, "timeout", vec![word(&line.words[1], "idle"), line.words[1].clone()])),
        _ => Some(line.clone()),
    }
}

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

/// An address, and the connections that go there.
struct Way {
    app: Word,
    names: Vec<Word>,
    /// Where it stands that those go there too whose name nobody has.
    rest: Option<At>,
    remarks: Vec<String>,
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
                    let mut targets = lines.iter().flat_map(|line| line.block.iter().flatten()).filter(|line| line.name() == "proxy_pass");
                    if !targets.any(|to| to.words.get(1).and_then(|to| variable(&to.text)) == made(line)) {
                        self.note(line.at(), "\"map\" is not needed: no \"proxy_pass\" uses it");
                    }
                }
                "resolver" if has_dns => {
                    self.note(line.at(), "\"resolver\" is not needed here: the one in \"http\" holds for everything");
                }
                "resolver" => {
                    let is_address = |word: &&Word| !word.text.contains('=') && word.text != "off";
                    out.push(make(line, "dns", line.words[1..].iter().filter(is_address).cloned().collect()));
                }
                "server" if is_sync(line) => self.zone_sync(line, out),
                "server" => {}
                _ => self.stream_line(line),
            }
            Self::keep_remarks(line, before, out);
        }
        let mut servers: Vec<Server> = Vec::new();
        for line in around.level.here(&["server"]).into_iter().filter(|line| !is_sync(line)) {
            let lines = line.block.as_deref().unwrap_or_default();
            servers.push(Server {
                line,
                lines,
                listens: self.stream_ports(line, lines),
                names: Vec::new(),
                renewed: false,
                needless: None,
            });
        }
        share_ports(&mut servers);
        for number in 0..servers.len() {
            self.stream_site(number, &servers, &around, out);
        }
        // Several servers may use one `map`, and several sites come from one server. Nobody has to read the same thing twice.
        for all in [&mut self.problems, &mut self.notes] {
            let mut known: Vec<(At, String)> = Vec::new();
            all.retain(|problem| {
                let new = (problem.at, problem.text.clone());
                let is_new = !known.contains(&new);
                known.push(new);
                is_new
            });
        }
    }

    /// A line that has no translation. What guards something, or decides where connections go, is a mistake.
    fn stream_line(&mut self, line: &Line) {
        let name = line.name();
        if is_in(READ, name) {
        } else if let Some(why) = behind(NOT_NEEDED, name) {
            self.note(line.at(), format!("\"{name}\" is not needed: {why}"));
        } else if let Some(why) = behind(MISSING, name) {
            if line.words.get(1).is_some_and(|word| word.text == "off") {
                self.note(line.at(), format!("\"{name} off\" is not needed, because jetgate never does that"));
            } else {
                self.wrong(line.at(), format!("jetgate cannot do \"{name}\" in \"stream\" yet: {why}"), Fix::Skip);
            }
        } else if name.starts_with("zone_sync_") {
            self.note(line.at(), format!("\"{name}\" is not needed: jetgate decides itself how the servers of a cluster reach each other"));
        } else if name.starts_with("proxy_ssl_") {
            self.note(line.at(), format!("\"{name}\" is not needed without \"proxy_ssl on\""));
        } else if is_in(TRANSLATED, name) {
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
            let is_udp = line.words[2..].iter().any(|word| word.text == "udp");
            for flag in &line.words[2..] {
                let name = flag.text.split('=').next().unwrap_or_default();
                if is_udp && matches!(name, "ssl" | "proxy_protocol") {
                    let fix = format!("Take \"{name}\" out. Or take \"udp\" out, if this port is for TCP.");
                    self.wrong(flag.at, format!("nginx does not take \"{name}\" together with \"udp\""), Fix::Do(fix));
                }
                if !is_in(LISTEN, name) {
                    let near = nearest(name, LISTEN.split_ascii_whitespace()).unwrap_or_default();
                    self.wrong(flag.at, format!("nginx has nothing like \"{}\" for a port", flag.text), Fix::Here(near.to_owned()));
                }
            }
            let port = place.text.rsplit_once(':').map_or(&*place.text, |(_, port)| port);
            if port.split_once('-').is_some_and(|(from, to)| from.parse::<u16>().is_ok() && to.parse::<u16>().is_ok()) {
                let fix = Fix::Do("Write a line \"listen\" for each port.".to_owned());
                self.wrong(place.at, "jetgate cannot open a range of ports with one line yet", fix);
                continue;
            }
            let mut bare = line.clone();
            bare.words.retain(|word| word.text != "udp");
            let Some(mut new) = Listen::read(&bare, false).filter(|_| port.parse::<u16>().is_ok_and(|port| port > 0)) else {
                let text = format!("\"{}\" is not a port. Only an address may stand before it", place.text);
                self.wrong(place.at, text, Fix::Here("3306".to_owned()));
                continue;
            };
            new.udp = is_udp;
            // nginx opens a port for IPv4 alone, and with `[::]` for IPv6 alone. A database must not become open to more than that.
            let is_six = place.text.starts_with("[::]:");
            let mut addresses = vec![new.address.take().unwrap_or_else(|| if is_six { "[::]" } else { "0.0.0.0" }.to_owned())];
            if is_six && option(line, "ipv6only") == Some("off") {
                addresses.push("0.0.0.0".to_owned());
            }
            listens.extend(addresses.into_iter().map(|address| Listen { address: Some(address), ..new.clone() }));
        }
        let mut ports: Vec<Listen> = Vec::new();
        for new in listens {
            match ports.iter_mut().find(|port| port.is_same_port(&new)) {
                Some(port) => {
                    (port.tls, port.proxy, port.default) = (port.tls || new.tls, port.proxy || new.proxy, port.default || new.default);
                }
                None => ports.push(new),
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
            let text = format!("jetgate only sends connections to addresses that stand in the file, and \"{}\" can be any", to.text);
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
        let host = if to.text.is_empty() { "10.0.0.5" } else { &to.text };
        let right = near.map_or_else(|| format!("{host}:3306"), str::to_owned);
        self.wrong(to.at, format!("\"stream\" has no upstream \"{}\", and an address needs a port", to.text), Fix::Here(right));
        None
    }

    /// A website on this port. Those of `http` are open for every address, unless they name one.
    fn website(&self, listen: &Listen) -> Option<At> {
        if listen.udp {
            return None;
        }
        let is_wide = |listen: &Listen| matches!(listen.address.as_deref(), None | Some("0.0.0.0" | "[::]"));
        let is_beside =
            |other: &Listen| other.port == listen.port && (other.address == listen.address || is_wide(other) && is_wide(listen));
        self.websites.iter().find(|(other, _)| is_beside(other)).map(|(_, at)| *at)
    }

    /// The names that a word stands for. Where everybody gets to one server, it does not matter what cannot be read.
    fn stream_names(&mut self, from: &Word, decides: bool) -> Vec<Word> {
        let text = from.text.strip_prefix('\\').unwrap_or(&from.text);
        let is_pattern = text.starts_with('~');
        if is_pattern || text.contains('$') || text.strip_prefix("*.").unwrap_or(text).contains('*') {
            if decides {
                let what = if is_pattern { "a pattern" } else { "a name like this" };
                let fix =
                    "Write every name, or *.example.com for all names below example.com. A map needs a line \"hostnames;\" for the star.";
                self.wrong(from.at, format!("{what} cannot choose yet where a connection goes"), Fix::Do(fix.to_owned()));
            }
            return Vec::new();
        }
        match text.strip_prefix('.') {
            Some(name) => vec![word(from, name), word(from, format!("*.{name}"))],
            // Names that nobody can have, for a server that takes everything.
            None if !text.bytes().any(|byte| byte.is_ascii_alphanumeric()) => Vec::new(),
            None => vec![word(from, text)],
        }
    }

    /// Reads which address a `map` has for each name. None if something is wrong with it.
    fn stream_map(&mut self, to: &Word, server: &Server, level: &Level, around: &Around) -> Option<Vec<Way>> {
        let name = variable(&to.text)?;
        let lines: Vec<&Line> = level.all().flat_map(|level| level.here(&["map", "geo", "split_clients", "set"])).collect();
        let Some(map) = lines.iter().find(|line| made(line) == Some(name)) else {
            if let Some(near) = nearest(name, lines.iter().filter_map(|line| made(line))) {
                self.wrong(to.at, format!("nothing in \"stream\" says what \"${name}\" is"), Fix::Here(format!("${near}")));
                return None;
            }
            self.stream_address(to, around)?;
            return None;
        };
        // What else makes a variable is a mistake already.
        let (Some(from), Some(entries)) = (map.words.get(1).filter(|_| map.name() == "map"), &map.block) else { return None };
        let source = from.text.trim_matches(['$', '{', '}']);
        if !matches!(source, "ssl_preread_server_name" | "ssl_server_name") {
            let text = format!("only the name in the greeting of TLS can choose where a connection goes, and not \"{}\"", from.text);
            self.wrong(from.at, text, Fix::Do(BY_NAME.to_owned()));
            return None;
        }
        if let Some(listen) = server.listens.iter().find(|listen| listen.tls != (source == "ssl_server_name")) {
            let (why, right) = match listen.tls {
                true => ("behind \"listen ... ssl\" nginx has opened TLS already", "$ssl_server_name"),
                false => ("without \"ssl\" behind \"listen\" nginx does not open TLS", "$ssl_preread_server_name"),
            };
            self.wrong(from.at, format!("\"${source}\" is always empty here: {why}"), Fix::Here(right.to_owned()));
            return None;
        }
        let before = self.problems.len();
        let has_hostnames = entries.iter().any(|line| line.name() == "hostnames");
        let (mut ways, mut nameless): (Vec<Way>, _) = (Vec::new(), None);
        for line in entries {
            let (Some(key), Some(value)) = (line.words.first(), line.words.get(1)) else { continue };
            // An empty address ends the connection, as it happens here to names that nobody has.
            if key.text == "default" && value.text.is_empty() {
                continue;
            }
            let text = to.text.replace(&format!("${{{name}}}"), &value.text).replace(&format!("${name}"), &value.text);
            let Some(app) = self.stream_address(&Word { text, ..value.clone() }, around) else { continue };
            let number = ways.iter().position(|way| way.app.text == app.text).unwrap_or(ways.len());
            if number == ways.len() {
                ways.push(Way { app, names: Vec::new(), rest: None, remarks: Vec::new() });
            }
            let way = &mut ways[number];
            way.remarks.extend(line.remarks.iter().cloned());
            match &*key.text {
                "default" => way.rest = Some(key.at),
                "" => nameless = Some((key.at, number)),
                text if !has_hostnames && text.starts_with(['*', '.']) => {
                    let below = text.trim_start_matches(['*', '.']);
                    let text = format!(
                        "\"{text}\" leads nowhere: without a line \"hostnames;\" in the map, nginx compares it letter by letter, and nobody asks \
                         for such a name. Add that line if all names below {below} are meant"
                    );
                    self.note(key.at, text);
                }
                _ => way.names.extend(self.stream_names(key, true)),
            }
        }
        if let Some((at, _)) = nameless.filter(|(_, number)| ways[*number].rest.is_none()) {
            let text = "who asks for no name gets to the same place as those whose name nobody has";
            self.wrong(at, text, Fix::Do("Give \"default\" the same address, or take this line out.".to_owned()));
        }
        ways.retain(|way| way.rest.is_some() || !way.names.is_empty());
        if ways.is_empty() && self.problems.len() == before {
            let fix = Fix::Add("to the map".to_owned(), "        a.example.com 10.0.0.5:443;".to_owned());
            self.wrong(map.at(), "this map has no name that somebody can ask for, so nobody gets anywhere", fix);
        }
        (self.problems.len() == before).then_some(ways)
    }

    fn stream_site(&mut self, number: usize, servers: &[Server], around: &Around, out: &mut Vec<Line>) {
        let server = &servers[number];
        let (line, here) = (server.line, &server.line.words[0]);
        let level = around.level.below(server.lines);
        let before = self.problems.len();
        server.lines.iter().for_each(|line| self.stream_line(line));
        let has_tls = server.listens.iter().any(|listen| listen.tls);
        let is_beside = |other: &Server| other.listens.iter().any(|port| server.listens.iter().any(|listen| listen.is_same_port(port)));
        let other = servers.iter().enumerate().find(|(at, other)| *at != number && is_beside(other)).map(|(_, other)| other.line.at());
        let website = server.listens.iter().find_map(|listen| Some((listen.port, self.website(listen)?)));
        let shares = other.is_some() || website.is_some();
        let (mut names, known) = (Vec::new(), self.problems.len());
        for name in level.here(&["server_name"]).iter().flat_map(|line| &line.words[1..]) {
            names.extend(self.stream_names(name, shares));
        }
        if self.problems.len() > known {
            return;
        }
        if has_tls && level.is_on("ssl_reject_handshake") {
            if names.is_empty() {
                return self.note(line.at(), "\"server\" is not needed: names that no site has are refused without it");
            }
            let fix = "Take this server out. Names that no server has are refused, unless one of them says \"default_server\".";
            return self.wrong(line.at(), "jetgate cannot refuse single names yet", Fix::Do(fix.to_owned()));
        }
        let Some(to) = level.here(&["proxy_pass"]).pop().and_then(|line| line.words.get(1)) else {
            if self.problems.len() == before {
                let fix = Fix::Add("to the server".to_owned(), "    proxy_pass 10.0.0.5:3306;".to_owned());
                self.wrong(line.at(), "nobody knows where the connections of this server go", fix);
            }
            return;
        };
        let has_map = to.text.contains('$');
        let is_named = !names.is_empty();
        let ways = if has_map {
            self.stream_map(to, server, &level, around)
        } else {
            self.stream_address(to, around).map(|app| vec![Way { app, names, rest: Some(line.at()), remarks: Vec::new() }])
        };
        let Some(ways) = ways else { return };
        let see = |at: At, text: String, fix: &str, see: At| Problem { see: Some(see), ..Problem::new(at, text, Fix::Do(fix.to_owned())) };
        if let Some(other) = other.filter(|_| has_map) {
            let text = "another server has the same port, and only one of them can choose by a \"map\"".to_owned();
            let fix = "Write the names of the other server into the map, with its address, and take that server out.";
            return self.problems.push(see(to.at, text, fix, other));
        }
        // nginx cannot have a port in both blocks. Here the websites keep everybody whose name does not stand in "stream".
        if let Some((port, website)) = website {
            let was_said = server.listens.iter().any(|listen| listen.default && !listen.by_chance);
            let wanted = match ways.iter().find_map(|way| way.rest) {
                Some(at) if has_map => {
                    Some((at, "Take \"default\" out of the map, and only the names in it are sent on. Or take another port."))
                }
                Some(at) if !is_named => {
                    let fix = "Write \"server_name\" with the names that are sent on, and \"ssl_preread on\" if the port has no \"ssl\". Or take \
                               another port.";
                    Some((at, fix))
                }
                Some(at) if was_said => {
                    Some((at, "Take \"default_server\" out, and only the names of this server are sent on. Or take another port."))
                }
                _ => None,
            };
            if let Some((at, fix)) = wanted {
                let text = format!("port {port} has websites in \"http\" too, so not everybody who comes there can be sent on");
                return self.problems.push(see(at, text, fix, website));
            }
        }
        let is_asked = server.listens.iter().any(|listen| listen.default && !listen.tls && !listen.udp);
        if (has_map || shares) && is_asked && !level.is_on("ssl_preread") {
            let fix = Fix::Add("to the server".to_owned(), "    ssl_preread on;".to_owned());
            return self.wrong(line.at(), "names choose here where connections go, and nginx only reads them with \"ssl_preread on\"", fix);
        }
        let mut common = Vec::new();
        let said = |name: &str| level.one(name).and_then(|line| Some((line, line.words.get(1)?)));
        let has_udp = server.listens.iter().any(|listen| listen.udp);
        let answers = said("proxy_responses").filter(|_| has_udp).map(|(line, count)| make(line, "answers", vec![count.clone()]));
        if let Some((line, word_)) = said("proxy_protocol").filter(|(_, is)| is.text == "on") {
            if has_udp {
                let fix = "Take this line out, or give the port with \"udp\" a server of its own without it.";
                self.wrong(line.at(), "jetgate cannot name the visitor to an application behind UDP yet", Fix::Do(fix.to_owned()));
            }
            common.push(make(line, "app-proxy", vec![word(word_, "v1")]));
        }
        if let Some((line, address)) = said("proxy_bind") {
            if address.text.contains('$') && line.words.len() == 2 {
                let what = Fix::Line("proxy_bind 10.0.0.9;".to_owned());
                self.wrong(address.at, "connections have no variables, so this has to be an address of this machine", what);
            } else {
                common.extend(self.bind(line));
            }
        }
        if let Some((line, time)) = said("proxy_connect_timeout") {
            common.push(make(line, "timeout", vec![word(time, "connect"), time.clone()]));
        }
        if let Some((line, time)) = said("proxy_timeout") {
            common.push(make(line, "idle", vec![time.clone()]));
        }
        let mut trusted: Vec<Word> = level.list(&["set_real_ip_from"]).iter().filter_map(|line| line.words.get(1).cloned()).collect();
        // Whoever comes through a local socket has the address of this machine here.
        trusted.iter_mut().filter(|word| word.text == "unix:").for_each(|word| word.text = "127.0.0.1".to_owned());
        // Without this line, the visitor is the server in front, also for "allow".
        if trusted.is_empty() {
            trusted.push(word(here, "none"));
        }
        match level.all().find(|level| !level.here(&["allow", "deny"]).is_empty()) {
            Some(rules) => common.extend(access(rules)),
            None if around.has_rules => common.push(make(line, "allow", vec![word(here, "all")])),
            None => {}
        }
        self.stream_logs(&level, line, around.has_logs, &mut common);
        let written = out.len();
        for (scheme, way) in ["tcp", "tls", "udp"].iter().flat_map(|scheme| ways.iter().map(move |way| (*scheme, way))) {
            let (tls, udp) = (scheme == "tls", scheme == "udp");
            // Where one server has the whole port, names only decide which certificate can be renewed. Datagrams have none.
            let names = if tls || (has_map || shares) && !udp { &way.names[..] } else { &[] };
            let mut listens: Vec<Listen> = server.listens.iter().filter(|listen| (listen.tls, listen.udp) == (tls, udp)).cloned().collect();
            for listen in &mut listens {
                (listen.default, listen.by_chance) = (listen.default && way.rest.is_some() && self.website(listen).is_none(), false);
            }
            listens.retain(|listen| listen.default || !names.is_empty());
            let listens = join(&listens);
            if listens.is_empty() {
                continue;
            }
            let is_open = listens.iter().all(|listen| listen.address.is_none() && !listen.proxy);
            let (mut heads, mut lines) = (Vec::new(), Vec::new());
            // With lines of their own for the ports, one of them in the head is enough. With udp://, their addresses stand there.
            for listen in if is_open || udp { &listens[..] } else { &listens[..1] } {
                heads.extend(names.iter().map(|name| word(name, format!("{scheme}://{}:{}", name.text, listen.port))));
                if names.is_empty() || (is_open && listen.default) {
                    let address = listen.address.as_deref().filter(|_| udp).unwrap_or_default();
                    heads.push(Word { at: way.rest.unwrap_or(here.at), ..word(here, format!("{scheme}://{address}:{}", listen.port)) });
                }
            }
            for listen in listens.iter().filter(|_| !is_open && !udp) {
                let address =
                    listen.address.as_ref().map_or_else(|| listen.port.to_string(), |address| format!("{address}:{}", listen.port));
                let mut words = vec![word(here, address)];
                words.extend(listen.proxy.then(|| word(here, "proxy")));
                words.extend((listen.default && !names.is_empty()).then(|| word(here, "default")));
                lines.push(make(line, "listen", words));
            }
            if listens.iter().any(|listen| listen.proxy) {
                lines.push(make(line, "trust", trusted.iter().cloned().chain([word(here, "from"), word(here, "proxy")]).collect()));
            }
            let before = self.problems.len();
            if tls {
                self.stream_tls(line, names, &level, &mut lines);
            }
            if self.problems.len() > before {
                continue;
            }
            lines.push(make(line, "app", vec![way.app.clone()]));
            if udp {
                lines.extend(answers.iter().cloned().chain(common.iter().filter_map(for_datagrams)));
                // nginx keeps the way back open for ten minutes, and jetgate for one.
                let is_long = said("proxy_timeout").is_none();
                lines.extend(is_long.then(|| make(line, "timeout", vec![word(here, "idle"), word(here, "10m")])));
            } else {
                lines.extend(common.iter().cloned());
            }
            let last = heads.len() - 1;
            heads.iter_mut().take(last).for_each(|head| head.comma = true);
            let first = if out.len() == written || !has_map { &line.remarks[..] } else { &[] };
            out.push(Line { words: heads, block: Some(lines), remarks: [first, &way.remarks[..]].concat() });
        }
        if other.is_some() && !is_named && !server.listens.iter().any(|listen| listen.default) {
            self.note(line.at(), "this server has no name, and another one takes what is left: nobody can reach it");
        }
        // Whoever comes over IPv6 asks for a name of this server, and gets a website that does not have it.
        let only_ipv4 = server.listens.iter().find(|listen| {
            let has_ipv6 =
                |other: &Listen| other.port == listen.port && !other.udp && matches!(other.address.as_deref(), None | Some("[::]"));
            !listen.udp
                && listen.address.as_deref() == Some("0.0.0.0")
                && !server.listens.iter().any(has_ipv6)
                && self.websites.iter().any(|(other, _)| has_ipv6(other))
        });
        if let Some(Listen { port, tls, proxy, .. }) = only_ipv4 {
            let more = [(tls, " ssl"), (proxy, " proxy_protocol")].iter().filter(|(is, _)| **is).map(|(_, word)| *word).collect::<String>();
            let text = format!(
                "these names are sent on over IPv4 only, as in nginx, and over IPv6 the websites on port {port} get the visitors. Add \"listen \
                 [::]:{port}{more};\" to send them on there too"
            );
            self.note(line.at(), text);
        }
        let is_for_all = !has_map && !shares;
        if let Some(line) = level.here(&["server_name"]).first().filter(|_| has_map || (is_for_all && !has_tls)) {
            let why = if has_map { "the names in the map decide" } else { "this server gets everybody on its port" };
            self.note(line.at(), format!("\"server_name\" is not needed: {why}"));
        }
        if let Some(line) = level.here(&["ssl_preread"]).first().filter(|_| is_for_all) {
            self.note(line.at(), "\"ssl_preread\" is not needed: this server gets everybody on its port, whatever name they ask for");
        }
    }

    fn stream_tls(&mut self, server: &Line, names: &[Word], level: &Level, out: &mut Vec<Line>) {
        if level.list(&["ssl_certificate"]).is_empty() || level.list(&["ssl_certificate_key"]).is_empty() {
            let own = "    ssl_certificate /etc/ssl/example.com.pem;\n    ssl_certificate_key /etc/ssl/example.com.key;";
            let fix = Fix::Add("to the server".to_owned(), own.to_owned());
            return self.wrong(server.at(), "this server opens TLS, and it needs a certificate and its key for that", fix);
        }
        let asks = level.one("ssl_verify_client").filter(|line| line.words.get(1).is_some_and(|word| word.text != "off"));
        if let Some(line) = asks {
            let text = "jetgate cannot ask for the certificate of a visitor in \"stream\" yet, so everybody would get in";
            let fix = "Leave this server to nginx, or take \"ssl\" out behind \"listen\" and let the application ask.";
            return self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
        }
        self.tls(server, names, level, out);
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
            let variable = file.text.contains('$');
            let mut changes = Vec::new();
            if variable {
                changes.push((1, "/var/log/nginx/stream.log"));
            }
            for (index, word) in line.words.iter().enumerate().skip(2) {
                if word.text.starts_with("if=") {
                    changes.push((index, ""));
                }
            }
            let is_about_disk = |word: &Word| ["buffer=", "flush=", "gzip"].iter().any(|start| word.text.starts_with(start));
            if let Some((at, fix)) = super::log_changes(line, &changes) {
                let text = if !variable {
                    "jetgate writes down every connection of a site, and cannot leave some of them out yet"
                } else if changes.len() == 1 {
                    "the name of a log cannot change from one connection to the next"
                } else {
                    "jetgate logs every connection to the same file. Use a fixed name and remove the condition"
                };
                self.wrong(at, text, fix);
            } else {
                if let Some(format) = line.words.iter().skip(2).find(|word| !is_about_disk(word)) {
                    self.note(format.at, format!("the lines in this log look like jetgate's own, and not like \"{}\"", format.text));
                }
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
                server {
                    listen 3308 proxy_protocol;
                    set_real_ip_from 10.0.0.0/8;
                    set_real_ip_from unix:;
                    allow 192.0.2.0/24;
                    deny all;
                    proxy_pass 10.0.0.5:3306;
                }
            }",
        );
        assert_eq!(new, include_str!("../../tests/nginx-stream-tls.conf"));
    }

    #[test]
    fn connections_go_out_from_a_fixed_address() {
        let file = |bind: &str| format!("stream {{ server {{ listen 3306; proxy_bind {bind}; proxy_pass 10.0.0.5:3306; }} }}");
        let (new, config) = good(&file("10.0.0.9"));
        assert!(new.contains("    app-from 10.0.0.9\n"), "{new}");
        assert_eq!(config.streams[0].app_from, Some([10, 0, 0, 9].into()));
        assert_eq!(good(&file("off")).1.streams[0].app_from, None);
        let problems = say(&file("$server_addr")).1.concat();
        assert!(problems.contains("connections have no variables"), "{problems}");
    }

    #[test]
    fn a_map_becomes_one_site_for_each_address() {
        let (new, _) = good(
            "stream {
                map $ssl_preread_server_name $to {
                    # The shop.
                    a.example.com one;
                    b.example.com 10.0.0.2:443;
                    c.example.com one;
                    default one;
                }
                upstream one { server 10.0.0.1:443; }
                # Everything with TLS.
                server { listen 443; ssl_preread on; proxy_pass $to; }
            }",
        );
        let wanted = "# Everything with TLS.
# The shop.
tcp://a.example.com:443, tcp://c.example.com:443 {
    listen 0.0.0.0:443 default
    app one
}

tcp://b.example.com:443 {
    listen 0.0.0.0:443
    app 10.0.0.2:443
}
";
        assert!(new.ends_with(wanted), "{new}");
    }

    #[test]
    fn servers_with_tls_share_a_port_by_their_names() {
        let text = "stream {
                ssl_certificate /etc/ssl/example.com.pem;
                ssl_certificate_key /etc/ssl/example.com.key;
                server { listen 443 ssl; listen [::]:443 ssl; server_name a.example.com; proxy_pass 10.0.0.5:80; }
                server { listen 443 ssl default_server; listen [::]:443 ssl default_server; server_name .example.net; proxy_pass 10.0.0.6:80; }
                server { listen 443 ssl; proxy_pass 10.0.0.7:80; }
                server { listen 444 ssl default_server; ssl_reject_handshake on; }
                server { listen 444 ssl; server_name d.example.com; proxy_pass 10.0.0.8:80; }
            }";
        let (new, config) = good(text);
        let own = "    certificate /etc/ssl/example.com.pem /etc/ssl/example.com.key\n    app 10.0.0";
        assert_eq!(
            new,
            format!(
                "tls://a.example.com:443 {{\n{own}.5:80\n}}\n\n\
                 tls://example.net:443, tls://*.example.net:443, tls://:443 {{\n{own}.6:80\n}}\n\n\
                 tls://d.example.com:444 {{\n    listen 0.0.0.0:444\n{own}.8:80\n}}\n"
            )
        );
        assert_eq!(config.streams.len(), 3);
        let notes = say(text).2;
        assert!(
            notes.iter().any(|note| note == "this server has no name, and another one takes what is left: nobody can reach it"),
            "{notes:?}"
        );
        assert!(notes.iter().any(|note| note == "\"server\" is not needed: names that no site has are refused without it"), "{notes:?}");
    }

    #[test]
    fn names_go_on_beside_the_websites_of_a_port() {
        let (new, config) = good(
            "http {
                server { listen 443 ssl; server_name www.example.com; ssl_certificate a.pem; ssl_certificate_key a.key; root /var/www; }
            }
            stream {
                map $ssl_preread_server_name $to { turn.example.com 127.0.0.1:5349; }
                server { listen 443; listen [::]:443; ssl_preread on; proxy_pass $to; }
            }",
        );
        assert!(new.ends_with("tcp://turn.example.com:443 {\n    app 127.0.0.1:5349\n}\n"), "{new}");
        let ports: Vec<_> = config.listeners.iter().filter(|listener| listener.streams.exact.contains_key("turn.example.com")).collect();
        assert_eq!(ports.len(), 2);
        assert!(
            ports.iter().all(|port| port.tls && port.streams.other.is_none() && port.hosts.exact.contains_key(&b"www.example.com"[..]))
        );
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
