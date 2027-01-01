//! Who the visitor is when another server stands in front: `RemoteIPHeader` and the lines that go with it.
use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
};

use super::{Host, Line, Sites, Word, all, last, make, parts::is_anywhere, sections::net, values, word};

/// The lines that name the servers in front, by themselves or in a file.
const SERVERS: [&str; 4] = ["remoteipinternalproxy", "remoteiptrustedproxy", "remoteipinternalproxylist", "remoteiptrustedproxylist"];

/// What Apache takes from `RemoteIPInternalProxy`, but not from `RemoteIPTrustedProxy`. Of IPv6 this is all outside of 2000::/3.
const PRIVATE: [(Ipv4Addr, u32); 5] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// Whether some of these addresses are private. What cannot be read may be.
fn has_private(text: &str) -> bool {
    let Some(net) = net(text) else { return true };
    let (start, bits) = net.split_once('/').unwrap_or((&net, ""));
    match start.parse() {
        Ok(IpAddr::V4(start)) => PRIVATE.iter().any(|(other, most)| {
            let rest = 32 - bits.parse().unwrap_or(32).min(*most);
            u32::from(start).checked_shr(rest) == u32::from(*other).checked_shr(rest)
        }),
        Ok(IpAddr::V6(start)) => bits.parse().unwrap_or(128) < 3 || start.segments()[0] >> 13 != 1,
        Err(_) => true,
    }
}

/// Whether a pattern can fit a private address. Only `^203\.0\.` and `=203.0.113.7` say for certain that they do not.
fn fits_private(pattern: &str) -> bool {
    let pattern = pattern.trim_start_matches('!');
    let parts: Vec<_> = if let Some(exact) = pattern.strip_prefix('=') {
        exact.split('.').collect()
    } else if let Some(start) = pattern.strip_prefix('^').filter(|start| !start.contains(['|', '?', '*', '+', '{'])) {
        // Behind the last dot a number may go on.
        let mut parts: Vec<_> = start.split("\\.").collect();
        parts.pop();
        parts
    } else {
        return true;
    };
    let numbers: Vec<_> = parts.into_iter().take_while(|part| part.parse::<u8>().is_ok()).collect();
    numbers.is_empty() || has_private(&numbers.join("."))
}

/// Whether an expression or a condition asks for the address of the visitor.
fn asks_for_address(text: &str) -> bool {
    let small = text.to_ascii_lowercase();
    ["remote_addr", "remote_host", "-ipmatch"].iter().any(|word| small.contains(word)) || text.contains("-R '") || text.contains("-R \"")
}

/// Whether a line decides something by the address of the visitor, or with `only_private` by one that can be private.
fn goes_by_address(line: &Line, only_private: bool) -> bool {
    let words: Vec<_> = line.words.iter().skip(1).map(|word| word.text.to_ascii_lowercase()).collect();
    let is_asked = || line.words.iter().skip(1).any(|word| asks_for_address(&word.text));
    let fits = |net: &String| !only_private || has_private(net);
    match line.name() {
        "require" => match &words[usize::from(words.first().is_some_and(|word| word == "not"))..] {
            [what, nets @ ..] if what == "ip" => nets.iter().any(fits),
            [what, ..] => matches!(&**what, "local" | "host" | "forward-dns") || what == "expr" && is_asked(),
            [] => false,
        },
        "allow" | "deny" => words.iter().skip(1).filter(|from| *from != "all" && !from.starts_with("env=")).any(fits),
        "setenvif" | "setenvifnocase" | "rewritecond" => match &words[..] {
            [about, pattern, ..] if matches!(&**about, "remote_addr" | "%{remote_addr}") => !only_private || fits_private(pattern),
            _ => is_asked(),
        },
        "setenvifexpr" | "if" | "elseif" | "sslrequire" | "secrule" => is_asked(),
        // A header that only hands the address on decides nothing.
        _ => words.iter().any(|word| word.starts_with("expr=") && word != "expr=%{remote_addr}") && is_asked(),
    }
}

/// The first line like this: the line itself, or one inside of it.
fn inside<'l>(line: &'l Line, is: &dyn Fn(&Line) -> bool) -> Option<&'l Line> {
    if is(line) { Some(line) } else { line.block.iter().flatten().find_map(|line| inside(line, is)) }
}

fn says_on(lines: &[Line]) -> Option<bool> {
    last(lines, "remoteipproxyprotocol").map(|word| word.text.eq_ignore_ascii_case("on"))
}

/// Whether the PROXY protocol comes first at the ports of this site. Whatever one of the sites of a port says holds for all of them,
/// because a connection begins before anybody knows which of them it is for.
pub(super) fn is_told(host: &Host, hosts: &[Host], main: &[Line]) -> bool {
    let shares = |other: &&Host| other.ports.iter().any(|port| host.ports.contains(port));
    let said: Vec<_> = hosts.iter().filter(shares).filter_map(|other| says_on(other.lines)).collect();
    if said.is_empty() { says_on(main) == Some(true) } else { said.contains(&true) }
}

impl<'a> Sites<'a> {
    /// The line `trust`. A site that says only a part of it takes the other part from the lines above the sites.
    pub(super) fn fronts(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let is_ours = |line: &&Line| line.name() == "remoteipheader" || SERVERS.contains(&line.name());
        let Some(first) = lines.iter().find(is_ours) else { return };
        let places = [lines, self.main];
        let Some(header) = places.into_iter().find_map(|lines| last(lines, "remoteipheader")) else {
            if !is_anywhere(self.main, &|line| line.name() == "remoteipheader") {
                let text = format!("\"{}\" does nothing, because no line RemoteIPHeader names the header", self.shown(first));
                self.once(first.at(), text, None);
            }
            return;
        };
        let servers = places.into_iter().find(|lines| lines.iter().any(|line| SERVERS.contains(&line.name()))).unwrap_or_default();
        let (mut words, before) = (Vec::new(), self.said.problems.len());
        for line in servers.iter().filter(|line| SERVERS.contains(&line.name())) {
            for from in &line.words[1..] {
                if line.name().ends_with("list") {
                    self.listed(from, &mut words);
                } else {
                    self.server_in_front(from, &from.text, &mut words);
                }
            }
        }
        let trusted = servers.iter().find(|line| line.name().starts_with("remoteiptrustedproxy"));
        if words.is_empty() && self.said.problems.len() == before {
            if let Some(rule) = self.by_address(lines, false) {
                let rule = self.shown(rule).trim_end().to_owned();
                let text = format!(
                    "no line says which servers stand in front. jetgate would go by the address of the connection then, so \"{rule}\" would \
                     look at the server in front and not at the visitor"
                );
                return self.once(first.at(), text, Some("Name the servers in front, such as: RemoteIPInternalProxy 10.0.0.5"));
            }
            let text = "no line says which servers stand in front, so every visitor could choose the address that rules and logs see. jetgate \
                believes none of them, and uses the address of the connection. Name the servers, such as: RemoteIPInternalProxy 10.0.0.0/8";
            self.once(first.at(), text.to_owned(), None);
        } else if let Some((trusted, rule)) = trusted.zip(self.by_address(lines, true)) {
            let (shown, rule) = (self.shown(trusted), self.shown(rule).trim_end().to_owned());
            let text = format!(
                "\"{shown}\" makes Apache ignore a private address in the header, and jetgate would believe it. A visitor who writes \
                 one into the header could then pass for somebody else at \"{rule}\""
            );
            let list = if trusted.name().ends_with("list") { "List" } else { "" };
            let fix = format!(
                "Look whether these servers add the address of the visitor at the end of the header, or write the header anew. If they \
                 do, write: RemoteIPInternalProxy{list} {}. If not, change that there first",
                values(trusted)
            );
            self.once(trusted.at(), text, Some(&fix));
        }
        // What is wrong with the addresses is said already.
        if !words.is_empty() {
            words.extend([word(header, "from"), word(header, &*header.text)]);
            out.push(make(first, "trust", words));
        }
    }

    /// A rule by address that holds together with these lines. A site has the rules above the sites too. What stands above the sites is
    /// also for every site that names no servers itself.
    fn by_address(&self, lines: &'a [Line], only_private: bool) -> Option<&'a Line> {
        let is_main = std::ptr::eq(lines, self.main);
        let has_servers = |site: &Line| site.block.iter().flatten().any(|line| SERVERS.contains(&line.name()));
        let above = self.main.iter().filter(|line| line.name() != "virtualhost" || is_main && !has_servers(line));
        let own = if is_main { &[] } else { lines };
        own.iter().chain(above).find_map(|line| inside(line, &|line| goes_by_address(line, only_private)))
    }

    /// A file with addresses, several in a line and with remarks behind `#`.
    fn listed(&mut self, from: &Word, words: &mut Vec<Word>) {
        let path = self.path(from).text;
        match fs::read_to_string(&path) {
            Ok(text) => {
                for one in text.lines().flat_map(|line| line.split('#').next().unwrap_or_default().split_ascii_whitespace()) {
                    self.server_in_front(from, one, words);
                }
                self.once(
                    from.at,
                    format!("the addresses in {path} are part of the translation, so a later change there needs a reload"),
                    None,
                );
            }
            Err(error) => {
                let text = format!("{path} cannot be read: {error}");
                self.once(from.at, text, Some("Write the addresses of the servers in front into it, one in each line"));
            }
        }
    }

    fn server_in_front(&mut self, from: &Word, text: &str, words: &mut Vec<Word>) {
        let mut add = |net: &str| {
            if !words.iter().any(|word| word.text == net) {
                words.push(word(from, net));
            }
        };
        if text.eq_ignore_ascii_case("localhost") {
            ["127.0.0.1", "::1"].into_iter().for_each(add);
        } else if let Some(net) = net(text) {
            add(&net);
        } else {
            let text = format!("\"{text}\" is not an address, and only an address says for certain who stands in front");
            self.once(from.at, text, Some("Write the address of this server, such as: RemoteIPInternalProxy 10.0.0.5"));
        }
    }

    /// What mod_remoteip can do and jetgate cannot.
    pub(super) fn fronts_left(&mut self, line: &Line) {
        let (text, fix) = match line.name() {
            "remoteipproxiesheader" => (
                "tells the application in a header of its own which servers the request came through",
                "Take the line out. With this line in the site, the application finds all addresses in X-Forwarded-For: \
                 app-header X-Forwarded-For {forwarded-for}",
            ),
            "remoteipproxyprotocolexceptions" => (
                "lets some servers in without the PROXY protocol, and a port of jetgate asks for it from all or from nobody",
                "Give these servers a port of their own: a second <VirtualHost> with another port, and without RemoteIPProxyProtocol",
            ),
            _ => return,
        };
        let text = format!("\"{}\" {text}", self.shown(line));
        self.once(line.at(), text, Some(fix));
    }

    /// `StrictHostCheck On`: whoever asks for a name that no site has gets no site.
    pub(super) fn is_strict(&self, lines: &[Line]) -> bool {
        last(lines, "stricthostcheck")
            .or_else(|| last(self.main, "stricthostcheck"))
            .is_some_and(|word| word.text.eq_ignore_ascii_case("on"))
    }

    /// How long the last answers may take when the server ends. Without a number, Apache waits for all of them.
    pub(super) fn ending(&self, out: &mut Vec<Line>) {
        let Some(line) = all(self.main, "gracefulshutdowntimeout").next_back() else { return };
        if let Some(time) = line.words.get(1).filter(|time| time.text != "0") {
            out.push(make(line, "finish-within", vec![word(time, format!("{}s", time.text))]));
        }
    }
}
