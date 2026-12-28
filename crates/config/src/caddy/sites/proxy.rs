//! The applications behind Caddy.
use super::Sites;
use crate::{
    nginx::{make, word},
    tree::{At, Line, Word},
};

/// Where "reverse_proxy" leads to.
pub(super) struct App {
    line: Line,
    servers: Vec<Word>,
    is_checked: bool,
    /// The name that the application is asked for, if it is not the one that visitors ask for.
    pub(super) host: Option<String>,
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
            if first.starts_with("unix:") {
                first.push(':');
            }
            first.push_str(by);
        }
        let commas = servers.len() - 1;
        servers.iter_mut().take(commas).for_each(|server| server.comma = true);
        let own = |text: &str| word(&self.line.words[0], text);
        let header = |name: &str, value: &str| make(&self.line, "app-header", vec![own(name), own(value)]);
        let mut lines = vec![make(&self.line, "app", servers)];
        if self.is_checked {
            lines.push(make(&self.line, "app-certificate", vec![own("checked")]));
        }
        // jetgate adds the visitor to what the request says already. Caddy does not believe that, and begins anew.
        lines.push(header("X-Forwarded-For", "{client}"));
        if self.host.is_some() || has_hosts {
            lines.push(header("Host", self.host.as_deref().unwrap_or("{header.host}")));
        }
        lines
    }
}

impl Sites<'_> {
    pub(super) fn proxy(&mut self, line: &Line, words: &[Word]) -> Option<App> {
        if let Some(option) = line.block.iter().flatten().next() {
            self.unread(option, "\"reverse_proxy\"");
            return None;
        }
        let all: Option<Vec<_>> = words.iter().map(|word| self.server(word)).collect();
        let (schemes, servers): (Vec<_>, Vec<_>) = all?.into_iter().unzip();
        let Some(&scheme) = schemes.first() else {
            self.wrong(line.at(), "\"reverse_proxy\" needs an address", "Write reverse_proxy 127.0.0.1:3000");
            return None;
        };
        if let Some(other) = schemes.iter().position(|other| *other != scheme) {
            let text = "all addresses of a \"reverse_proxy\" are reached in the same way, and this one has another scheme";
            self.wrong(words[other].at, text, "Write the same scheme in front of all of them");
            return None;
        }
        let mut host = None;
        if scheme == "grpc://" {
            let text = "app grpc:// is for gRPC calls only. For another application write its address without h2c://, and jetgate speaks HTTP/1.1 to it";
            self.note(line.at(), text);
        } else if scheme == "https://" && servers.len() == 1 {
            host = servers[0].text.strip_prefix(scheme).map(str::to_owned);
            let text = "over HTTPS Caddy 2.11 asks an application for its own name, and older versions for the one that visitors ask for. \
                For the older way take out the line app-header Host";
            self.note(line.at(), text);
        } else if scheme == "https://" {
            let text = "over HTTPS Caddy 2.11 asks each application for its own name, and jetgate asks all for the one that visitors ask for. \
                If they need another one, write app-header Host shop.example.com";
            self.note(line.at(), text);
        }
        let line = Line { block: None, ..line.clone() };
        Some(App { line, servers, is_checked: scheme == "https://", host })
    }

    /// Reads an address: how it is reached, and how we write it.
    fn server(&mut self, from: &Word) -> Option<(&'static str, Word)> {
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
            "h2c" => ("grpc://", 80),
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
        let port = if (scheme, port) == ("https://", 443) { String::new() } else { format!(":{port}") };
        Some((scheme, word(from, format!("{scheme}{host}{port}"))))
    }
}
