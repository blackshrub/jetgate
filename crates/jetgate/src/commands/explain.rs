//! What `jetgate explain` says about one visitor: whether the request gets in, and which line decides.

use super::{Asked, Found, tell};
use crate::{
    fail,
    trial::{self, Outcome, Placed},
};
use config::model::{Address, Config};
use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr},
};

/// Who asks if nobody is named: an address that belongs to no one.
const ANYBODY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

impl Asked {
    /// Whether the command line names a visitor or a part of the request.
    pub fn is_trial(&self) -> bool {
        self.from.is_some() || self.method.is_some() || !self.headers.is_empty()
    }
}

/// Tries the request with the configuration. No server has to run, and none hears of it.
pub fn visitor(asked: &Asked, url: &str, mut found: Found) -> bool {
    let request = request(asked, url).unwrap_or_else(|e| fail(e));
    if found.checked.config.as_ref().is_some_and(|config| goes_on(config, &request)) {
        fail(format_args!(
            "This connection goes on to an application before a request is read, so --from, --method and --header do not apply. \
             See where it leads with: jetgate explain {url}"
        ));
    }
    let Some(live) = found.prepare(true, None) else { fail(found.checked.report(&found.path, false).trim_end()) };
    match trial::of(live, &|at| found.checked.sources.place(at), &request) {
        Ok(outcome) => tell(&page(&request, asked.from.is_some(), &outcome)),
        Err(e) => fail(e),
    }
}

/// The request that the command line describes.
fn request(asked: &Asked, url: &str) -> Result<trial::Asked, String> {
    let (is_secure, rest) = match url.split_once("://").filter(|(scheme, _)| !scheme.contains(['/', '?', '#'])) {
        Some(("http", rest)) => (false, rest),
        Some(("https", rest)) => (true, rest),
        Some(("tcp" | "tls", _)) => {
            return Err(format!("--from, --method and --header are for requests to a website. Leave them out here: jetgate explain {url}"));
        }
        Some(_) => return Err("The address has to begin with http:// or https://".to_owned()),
        None => (true, url),
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let (host, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let port = host.rsplit_once(':').and_then(|(_, port)| port.parse().ok()).unwrap_or(if is_secure { 443 } else { 80 });
    let from = match &asked.from {
        None => ANYBODY,
        Some(text) => text.parse().map_err(|_| format!("\"{text}\" is not an IP address. For example: --from 203.0.113.7"))?,
    };
    let method = asked.method.as_deref().unwrap_or("GET").to_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
        return Err(format!("\"{method}\" is not a method. For example: --method POST"));
    }
    let header = |text: &String| {
        let parts = text.split_once(':').map(|(name, value)| (name.to_owned(), value.trim().to_owned()));
        let parts = parts.filter(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()));
        parts.ok_or_else(|| format!("\"{text}\" is not a header. For example: --header \"User-Agent: curl/8.0\""))
    };
    Ok(trial::Asked {
        is_secure,
        host: host.to_owned(),
        port,
        target: if target.starts_with('/') { target.to_owned() } else { format!("/{target}") },
        from,
        method,
        headers: asked.headers.iter().map(header).collect::<Result<_, _>>()?,
    })
}

/// Whether the connection leaves for an application by its name, before anybody reads a request.
fn goes_on(config: &Config, request: &trial::Asked) -> bool {
    let name = request.host.rsplit_once(':').map_or(&*request.host, |(name, _)| name).to_lowercase();
    let greeting = Some(&*name).filter(|name| request.is_secure && !name.is_empty());
    let is_port = |address: &Address| matches!(address, Address::Ip(_, known) if *known == request.port);
    let listener = config.listeners.iter().find(|listener| is_port(&listener.address));
    listener.is_some_and(|listener| listener.stream(greeting).is_some())
}

fn page(request: &trial::Asked, is_named: bool, outcome: &Outcome) -> String {
    let name = request.host.strip_suffix(&format!(":{}", request.port)).unwrap_or(&request.host);
    let path = request.target.split('?').next().unwrap_or("/");
    let mut said = format!("{name}{path} on port {}\n\n", request.port);
    let mut line = |what: &str, text: &str| _ = writeln!(said, "  {what:<10}{text}");
    let placed = |Placed { what, place }: &Placed| format!("{what}  ({place})");
    outcome.site.iter().for_each(|site| line("site", &placed(site)));
    outcome.block.iter().for_each(|block| line("block", &placed(block)));
    let (from, client) = (request.from, outcome.client);
    if client != from {
        line("visitor", &format!("{client}, named by the server in front, {from}"));
    } else if !is_named {
        line("visitor", &format!("{client}, an example. Name another one with --from ADDRESS"));
    }
    line("result", &outcome.result);
    if let Some(why) = &outcome.because {
        let rules = why.rules.iter().map(|found| format!("rule {} {}", found.rule, found.message));
        let decides = why.line.iter().map(|(place, text)| format!("{place}   {}", text.trim()));
        let all = decides.chain(rules).chain([why.detail.clone()]).filter(|text| !text.is_empty());
        all.enumerate().for_each(|(at, text)| line(if at == 0 { "because" } else { "" }, &text));
    }
    for (at, limit) in outcome.limits.iter().enumerate() {
        line(if at == 0 { "limits" } else { "" }, &format!("counts for {}", placed(limit)));
    }
    if !outcome.limits.is_empty() {
        line("", "Only the running server knows how much of a limit is used.");
    }
    said
}
