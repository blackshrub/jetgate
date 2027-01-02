//! Who the visitor is when another server stands in front: `RemoteIPHeader` and the lines that go with it.
use plain::named;
use std::path::Path;

use super::{Host, Line, Sites, Word, all, last, make, parts::is_anywhere, sections::net, word};
use crate::{load, model::Net};

/// The lines that name the servers in front, by themselves or in a file.
const SERVERS: [&str; 4] = ["remoteipinternalproxy", "remoteiptrustedproxy", "remoteipinternalproxylist", "remoteiptrustedproxylist"];

/// Whether an expression or a condition asks for the address of the visitor.
fn asks_for_address(text: &str) -> bool {
    let small = text.to_ascii_lowercase();
    ["remote_addr", "remote_host", "-ipmatch"].iter().any(|word| small.contains(word)) || text.contains("-R '") || text.contains("-R \"")
}

/// Whether a line decides something by the address of the visitor.
fn goes_by_address(line: &Line) -> bool {
    let words: Vec<_> = line.words.iter().skip(1).map(|word| word.text.to_ascii_lowercase()).collect();
    let is_asked = || line.words.iter().skip(1).any(|word| asks_for_address(&word.text));
    match line.name() {
        "require" => match &words[usize::from(words.first().is_some_and(|word| word == "not"))..] {
            [what, nets @ ..] if what == "ip" => !nets.is_empty(),
            [what, ..] => matches!(&**what, "local" | "host" | "forward-dns") || what == "expr" && is_asked(),
            [] => false,
        },
        "allow" | "deny" => words.iter().skip(1).any(|from| from != "all" && !from.starts_with("env=")),
        "setenvif" | "setenvifnocase" | "rewritecond" => {
            matches!(&words[..], [about, _, ..] if matches!(&**about, "remote_addr" | "%{remote_addr}")) || is_asked()
        }
        "setenvifexpr" | "if" | "elseif" | "sslrequire" | "secrule" => is_asked(),
        // A header that only hands the address on decides nothing.
        _ => words.iter().any(|word| word.starts_with("expr=") && word != "expr=%{remote_addr}") && is_asked(),
    }
}

/// A server in front, as a word and as a network.
struct Server {
    word: Word,
    net: Net,
    /// `RemoteIPInternalProxy`: Apache takes private addresses from it. From a `RemoteIPTrustedProxy` it does not.
    is_internal: bool,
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
        let (mut found, before) = (Vec::new(), self.said.problems.len());
        for line in servers.iter().filter(|line| SERVERS.contains(&line.name())) {
            let is_internal = line.name().starts_with("remoteipinternalproxy");
            for from in &line.words[1..] {
                if line.name().ends_with("list") {
                    self.listed(from, is_internal, &mut found);
                } else {
                    self.server_in_front(from, &from.text, is_internal, &mut found);
                }
            }
        }
        if found.is_empty() && self.said.problems.len() == before {
            if let Some(rule) = self.by_address(lines) {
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
        }
        // What is wrong with the addresses is said already.
        if !found.is_empty() {
            let (internal, trusted): (Vec<_>, Vec<_>) = found.into_iter().partition(|server| server.is_internal);
            let [internal, trusted] = [internal, trusted].map(|servers| servers.into_iter().map(|server| server.word).collect::<Vec<_>>());
            let from = [word(header, "from"), word(header, &*header.text)];
            let words = match (trusted.is_empty(), internal.is_empty()) {
                (true, _) => [internal, from.into()].concat(),
                (_, true) => [trusted, from.into(), vec![word(header, "public")]].concat(),
                _ => [trusted, from.into(), vec![word(header, "public"), word(header, "except")], internal].concat(),
            };
            out.push(make(first, "trust", words));
        }
    }

    /// A rule by address that holds together with these lines. A site has the rules above the sites too. What stands above the sites is
    /// also for every site that names no servers itself.
    fn by_address(&self, lines: &'a [Line]) -> Option<&'a Line> {
        let is_main = std::ptr::eq(lines, self.main);
        let has_servers = |site: &Line| site.block.iter().flatten().any(|line| SERVERS.contains(&line.name()));
        let above = self.main.iter().filter(|line| line.name() != "virtualhost" || is_main && !has_servers(line));
        let own = if is_main { &[] } else { lines };
        own.iter().chain(above).find_map(|line| inside(line, &goes_by_address))
    }

    /// A file with addresses, several in a line and with remarks behind `#`.
    fn listed(&mut self, from: &Word, is_internal: bool, found: &mut Vec<Server>) {
        let path = self.path(from).text;
        match named::read_to_string(Path::new(&path)) {
            Ok(text) => {
                for one in text.lines().flat_map(|line| line.split('#').next().unwrap_or_default().split_ascii_whitespace()) {
                    self.server_in_front(from, one, is_internal, found);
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

    fn server_in_front(&mut self, from: &Word, text: &str, is_internal: bool, found: &mut Vec<Server>) {
        // In Apache the first line that holds a server decides, and in jetgate the smallest network. Without those that lie inside an
        // earlier one, both are the same.
        let mut add = |text: &str| {
            let Some(net) = load::net(text) else { return };
            if !found.iter().any(|old| old.net.bits <= net.bits && old.net.holds(net.address)) {
                found.push(Server { word: word(from, text), net, is_internal });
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
