//! The applications behind Caddy.
use super::{Sites, options::ITSELF};
use crate::{
    convert::{CALLS, HTTP2, names_grpc},
    nginx::{make, word},
    tree::{At, Line, Word},
};
use std::net::IpAddr;

/// Where "reverse_proxy" leads to.
pub(super) struct App {
    line: Line,
    servers: Vec<Word>,
    /// Our lines in front of the name in `host`, and those behind it.
    first: Vec<Line>,
    then: Vec<Line>,
    /// The name that the application is asked for, if it is not the one that visitors ask for.
    pub(super) host: Option<String>,
}

/// An address as it stands behind "app". The port of HTTPS goes without saying.
pub(super) fn shown<'a>(scheme: &str, server: &'a Word) -> &'a str {
    server.text.strip_suffix(":443").filter(|_| is_tls(scheme)).unwrap_or(&server.text)
}

fn is_tls(scheme: &str) -> bool {
    matches!(scheme, "https://" | "h2://" | "grpcs://")
}

impl App {
    pub(super) fn at(&self) -> At {
        self.line.at()
    }

    /// `by` takes the place of the path of the block. A block has the headers of those around it, so where one of them names a host,
    /// the others say that they have none.
    pub(super) fn lines(&self, by: Option<&str>, has_hosts: bool) -> Vec<Line> {
        let mut servers = self.servers.clone();
        if let Some(by) = by {
            let first = &mut servers[0].text;
            if first.contains("unix:/") {
                first.push(':');
            }
            first.push_str(by);
        }
        let commas = servers.len() - 1;
        servers.iter_mut().take(commas).for_each(|server| server.comma = true);
        let mut lines = vec![make(&self.line, "app", servers)];
        lines.extend(self.first.iter().cloned());
        if self.host.is_some() || has_hosts {
            let words = ["Host", self.host.as_deref().unwrap_or("{header.host}")].map(|text| word(&self.line.words[0], text));
            lines.push(make(&self.line, "app-header", words.to_vec()));
        }
        lines.extend(self.then.iter().cloned());
        lines
    }
}

impl Sites<'_> {
    pub(super) fn proxy(&mut self, line: &Line, words: &[Word]) -> Option<App> {
        let mut options = self.options(line);
        let all: Option<Vec<_>> = words.iter().chain(&options.to).map(|word| self.server(word)).collect();
        let (schemes, servers): (Vec<_>, Vec<_>) = all?.into_iter().unzip();
        let Some(&scheme) = schemes.first() else {
            self.wrong(line.at(), "\"reverse_proxy\" needs an address", "Write reverse_proxy 127.0.0.1:3000");
            return None;
        };
        if let Some(other) = schemes.iter().position(|other| *other != scheme) {
            let text = "all addresses of a \"reverse_proxy\" are reached in the same way, and this one has another scheme";
            self.wrong(servers[other].at, text, "Write the same scheme in front of all of them");
            return None;
        }
        let scheme = match scheme {
            "" if options.is_tls => "https://",
            "" if options.is_h2c => "h2c://",
            scheme => scheme,
        };
        let is_grpc = self.has_calls || line.words.iter().chain(&servers).any(|word| names_grpc(&word.text));
        let scheme = match scheme {
            "h2c://" if is_grpc => "grpc://",
            "https://" if options.is_h2 && is_grpc => "grpcs://",
            "https://" if options.is_h2 => "h2://",
            scheme => scheme,
        };
        match scheme {
            "grpc://" | "grpcs://" => self.note(line.at(), CALLS),
            "h2c://" | "h2://" => self.note(line.at(), HTTP2),
            _ => {}
        }
        let line = Line { block: None, ..line.clone() };
        let host = self.host(line.at(), scheme, &servers, options.host.take());
        let own = |text: &str| word(&line.words[0], text);
        let written = self.servers(&line, scheme, &servers, &mut options);
        let mut first = Vec::new();
        if is_tls(scheme) {
            let authority = options.authority.take().unwrap_or_else(|| own("checked"));
            let mut name = options.name.take();
            if name.is_none() && options.is_group {
                name = self.name_of_all(&servers, authority.text != "any");
            }
            let mut words = vec![authority];
            words.extend(name.into_iter().flat_map(|name| [word(&name, "as"), name]));
            first.push(make(&line, "app-certificate", words));
        }
        first.append(&mut options.shown);
        let is_said = |line: &Line| line.name() == "app-header" && line.words[1].text.eq_ignore_ascii_case("X-Forwarded-For");
        if !options.trust.is_empty() {
            first.push(make(&line, "trust", std::mem::take(&mut options.trust)));
        }
        if !options.then.iter().any(is_said) {
            // jetgate adds the visitor to what the request says already. Caddy does not believe that, and begins anew.
            first.push(make(&line, "app-header", vec![own("X-Forwarded-For"), own("{client}")]));
        }
        Some(App { line, servers: written, first, then: options.then, host })
    }

    /// The name in the certificates of a group. Without one jetgate looks for the name of the group itself.
    fn name_of_all(&mut self, servers: &[Word], is_checked: bool) -> Option<Word> {
        let hosts: Vec<_> = servers.iter().map(|server| server.text.rsplit_once(':').map_or("", |(host, _)| host)).collect();
        let is_same = hosts[0] != "unix" && hosts.iter().all(|host| *host == hosts[0]);
        // Nobody is told a name that is an address.
        let is_nameless = || hosts.iter().all(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok());
        if is_same || !is_checked && is_nameless() {
            return Some(word(&servers[0], hosts[0]));
        }
        let text = "Caddy looks for the host of each address in its certificate, and jetgate for one name in all certificates of a group";
        self.wrong(servers[0].at, text, "Write that name into the block: transport http { tls_server_name shop.example.com }");
        None
    }

    /// The name that the application is asked for, if the file says one or Caddy takes the address.
    fn host(&mut self, at: At, scheme: &str, servers: &[Word], said: Option<Word>) -> Option<String> {
        let own = match servers {
            [server] if !server.text.starts_with("unix:") => Some(shown(scheme, server).to_owned()),
            _ => None,
        };
        match said {
            Some(name) if name.text == ITSELF => {
                if own.is_none() {
                    let text = "Caddy asks each of these applications for its own name, and jetgate asks all of them for the same one";
                    self.wrong(name.at, text, "Write the name that they expect: header_up Host shop.example.com");
                }
                own
            }
            Some(name) => Some(name.text),
            None if !is_tls(scheme) => None,
            None => {
                let text = if own.is_some() {
                    "over HTTPS Caddy 2.11 asks an application for its own name, and older versions for the one that visitors ask for. \
                     For the older way take out the line app-header Host"
                } else {
                    "over HTTPS Caddy 2.11 asks each application for its own name, and jetgate asks all for the one that visitors ask for. \
                     If they need another one, write app-header Host shop.example.com"
                };
                self.note(at, text);
                own
            }
        }
    }

    /// Reads an address: how it is reached, and how we write it.
    pub(super) fn server(&mut self, from: &Word) -> Option<(&'static str, Word)> {
        let text = &*from.text;
        if text.contains('{') {
            self.placeholder(from);
            return None;
        }
        if let Some(socket) = text.strip_prefix("unix/").filter(|socket| socket.starts_with('/')) {
            return Some(("", word(from, format!("unix:{socket}"))));
        }
        let (scheme, rest) = text.split_once("://").unwrap_or(("", text));
        let (scheme, usual) = match scheme {
            "" | "http" => ("", 80),
            "https" => ("https://", 443),
            "h2c" => ("h2c://", 80),
            _ => {
                let fix = "Write http://, https:// or h2c:// in front of the address, or nothing";
                self.wrong(from.at, format!("jetgate does not read an address with {scheme}://"), fix);
                return None;
            }
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.ends_with(']') => (host, port),
            _ => (rest, ""),
        };
        if rest.contains(['/', '?', '#']) || host.contains(':') && !host.ends_with(']') {
            let fix = "Write reverse_proxy 127.0.0.1:3000. What the application gets as path is said with handle_path";
            self.wrong(from.at, format!("only a host and a port can stand here, and not {rest}"), fix);
            return None;
        }
        let Ok(port) = (if port.is_empty() { Ok(usual) } else { port.parse::<u16>() }) else {
            let fix = "Write a number from 1 to 65535, and several addresses one by one: 127.0.0.1:8001 127.0.0.1:8002";
            self.wrong(from.at, format!("\"{port}\" is not a port"), fix);
            return None;
        };
        let host = if host.is_empty() { "127.0.0.1" } else { host };
        Some((scheme, word(from, format!("{host}:{port}"))))
    }
}
