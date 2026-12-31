//! Who the visitor is when another server stands in front: `RemoteIPHeader` and the lines that go with it.
use std::fs;

use super::{Host, Line, Sites, Word, all, last, make, parts::is_anywhere, sections::net, word};

/// The lines that name the servers in front, by themselves or in a file.
const SERVERS: [&str; 4] = ["remoteipinternalproxy", "remoteiptrustedproxy", "remoteipinternalproxylist", "remoteiptrustedproxylist"];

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
        let mut words = Vec::new();
        for line in servers.iter().filter(|line| SERVERS.contains(&line.name())) {
            for from in &line.words[1..] {
                if line.name().ends_with("list") {
                    self.listed(from, &mut words);
                } else {
                    self.server_in_front(from, &from.text, &mut words);
                }
            }
        }
        if servers.is_empty() {
            let text = "no line says which servers stand in front, so every visitor could choose the address that rules and logs see. jetgate \
                believes none of them, and uses the address of the connection. Name the servers, such as: RemoteIPTrustedProxy 10.0.0.0/8";
            self.once(first.at(), text.to_owned(), None);
        }
        // What is wrong with the addresses is said already.
        if !words.is_empty() {
            words.extend([word(header, "from"), word(header, &*header.text)]);
            out.push(make(first, "trust", words));
        }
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
            self.once(from.at, text, Some("Write the address of this server, such as: RemoteIPTrustedProxy 10.0.0.5"));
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
