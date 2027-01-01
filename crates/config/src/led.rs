//! Addresses of applications that values of a request are filled into. Whoever chooses the machine or the port there reaches everything that
//! this server reaches, so the configuration has to say where such an address ends.
use crate::{
    model::{Config, Map, Site},
    tree::At,
    value::{Piece, Text, Value},
    visitor::new_values,
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

/// Such an address, where it is written, and the number of its site.
pub struct Led {
    pub at: At,
    pub text: Text,
    pub site: usize,
}

#[derive(Clone, Copy)]
enum Part<'c> {
    Fixed(&'c str),
    /// What a client writes.
    Free,
    /// The same, but it begins with a slash or a question mark.
    Path,
    /// What this server or an application says.
    Ours,
}

/// One form of an address. A name that gets its text at several places gives it several.
type Form<'c> = Vec<Part<'c>>;

/// So many forms of one address are looked at. Those with something of the client come first.
const MOST: usize = 1000;
/// Stands in an address for what the client writes.
const FREE: char = '\0';

struct Forms<'c> {
    maps: &'c [Map],
    /// What each name gets, anywhere in the site.
    sets: HashMap<usize, Vec<Text>>,
    /// The names that patterns fill.
    found: &'c HashSet<usize>,
    takes_all: bool,
}

/// Whether clients choose the machine or the port that an address leads to.
pub fn is_open(led: &Led, config: &Config, found: &HashSet<usize>) -> bool {
    let Some(site) = config.sites.get(led.site) else { return false };
    let mut sets = HashMap::new();
    site.steps.iter().for_each(|step| new_values(step, &mut sets));
    for area in site.areas() {
        area.steps.iter().for_each(|step| new_values(step, &mut sets));
        for (slot, text) in area.settings.ask.iter().flat_map(|ask| &ask.sets) {
            sets.entry(*slot).or_default().push(text.clone());
        }
    }
    let forms = Forms { maps: &config.maps, sets, found, takes_all: takes_all(config, site, led.site) };
    forms.of(&led.text, &mut Vec::new()).iter().any(|form| leads_anywhere(form))
}

/// Whether a request can come to this site with a host name that nobody has given to it.
fn takes_all(config: &Config, site: &Site, number: usize) -> bool {
    let is_here =
        |host: &str| config.listeners.iter().any(|listener| listener.hosts.find(host).is_some_and(|target| target.site == number));
    is_here("203.0.113.254") || is_here("jetgate.invalid") || site.names.iter().any(|name| name.ends_with(".*"))
}

impl<'c> Forms<'c> {
    /// `inside`: the names and maps whose texts are being looked at, because some fill in themselves.
    fn of<'t>(&'t self, text: &'t Text, inside: &mut Vec<Value>) -> Vec<Form<'t>> {
        let mut all = vec![Vec::new()];
        for piece in &text.0 {
            let mut next = match piece {
                Piece::Fixed(text) => vec![vec![Part::Fixed(text)]],
                Piece::Value(value) => self.of_value(value, inside),
            };
            next.sort_by_key(|form| form.iter().all(|part| matches!(part, Part::Fixed(_) | Part::Ours)));
            all = all.iter().flat_map(|start| next.iter().map(move |end| [&start[..], end].concat())).take(MOST).collect();
        }
        all
    }

    fn of_value<'t>(&'t self, value: &Value, inside: &mut Vec<Value>) -> Vec<Form<'t>> {
        use Value::*;
        let texts: Vec<&Text> = match value {
            Slot(_) | Map(_) if inside.contains(value) => return vec![vec![Part::Ours]],
            Slot(number) => self.sets.get(number).into_iter().flatten().collect(),
            Map(number) => std::iter::once(&self.maps[*number].other).chain(&self.maps[*number].values).collect(),
            Header(_) | HeaderLines(_) | Cookie(_) | Field(_) | Query | Group(_) | Request | Method | ForwardedFor | TlsName => {
                return vec![vec![Part::Free]];
            }
            Host if self.takes_all => return vec![vec![Part::Free]],
            Path | RawPath | Uri | MarkedQuery | Mark | File | Script | ScriptRest => return vec![vec![Part::Path]],
            _ => return vec![vec![Part::Ours]],
        };
        inside.push(value.clone());
        let mut all: Vec<_> = texts.into_iter().flat_map(|text| self.of(text, inside)).collect();
        inside.pop();
        if matches!(value, Slot(number) if self.found.contains(number)) {
            all.push(vec![Part::Free]);
        }
        all
    }
}

/// Whether the client chooses more than the beginning of a name whose end is fixed, or a socket of a folder that is fixed.
fn leads_anywhere(form: &[Part]) -> bool {
    let mut address = String::new();
    for part in form {
        match part {
            Part::Fixed(text) => address.push_str(text),
            Part::Ours => address.push('x'),
            // Only a path can follow here, and the server sees to it when a request fills it in.
            Part::Free | Part::Path if is_whole(bare(&address)) => break,
            Part::Path if !address.is_empty() && !is_socket(&address) => break,
            Part::Free | Part::Path => address.push(FREE),
        }
    }
    let address = bare(&address);
    if is_socket(address) {
        return address
            .split_once(FREE)
            .is_some_and(|(before, _)| before.trim_start_matches("unix:").trim_start_matches('/').find('/').is_none());
    }
    let host = address.split(['/', '?']).next().unwrap_or_default();
    let Some((before, after)) = host.rsplit_once(FREE) else { return false };
    let name = after.split(':').next().unwrap_or_default();
    let last = name.rsplit('.').next().unwrap_or_default();
    // `{1}.internal` and `{1}-web` end in a name of the configuration, and `{1}.0.0.1` in an address of the client.
    let is_closed = name.starts_with(['.', '-', '_']) && last.contains(|c: char| c.is_ascii_alphabetic());
    before.contains(':') || !is_closed
}

fn is_socket(address: &str) -> bool {
    address.starts_with("unix:") || address.starts_with('/')
}

fn bare(address: &str) -> &str {
    ["http://", "https://"].iter().find_map(|scheme| address.strip_prefix(scheme)).unwrap_or(address)
}

/// Whether an address says all that is needed to reach a program, so that nothing but a path can follow: with a port, or as the address of a
/// machine. A socket has a colon behind it.
pub fn is_whole(host: &str) -> bool {
    if is_socket(host) {
        return host.len() > 5 && host.ends_with(':');
    }
    let has_port = host.rsplit_once(':').is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|c| c.is_ascii_alphanumeric()));
    has_port && !host.ends_with(']') || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use crate::tree::{Sources, parse};
    use std::path::Path;

    /// What is wrong with a configuration, and what is noted about it.
    fn said(text: &str, is_nginx: bool) -> (Vec<String>, Vec<String>) {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("test.conf"), text.to_owned());
        let texts =
            |all: Vec<crate::tree::Problem>| all.into_iter().map(|one| one.text).filter(|text| text.contains("where it leads")).collect();
        let loaded = if is_nginx {
            let theirs = crate::nginx::parse(&sources, file).unwrap();
            crate::load::load_translated(&crate::nginx::translate(&theirs).lines, Path::new(""))
        } else {
            crate::load::load(&parse(&sources, file).unwrap(), Path::new(""))
        };
        match loaded {
            Ok((_, notes)) => (Vec::new(), texts(notes)),
            Err(all) => {
                let all: Vec<_> = all.into_iter().map(|one| one.text).collect();
                assert!(all.iter().all(|one| one.contains("where it leads")), "{text}: {all:?}");
                (all, Vec::new())
            }
        }
    }

    #[test]
    fn clients_do_not_choose_the_machine() {
        let maps = "map {fixed} from {query.x} {\n a 10.0.0.1:80\n other 10.0.0.2:80\n}\nmap {free} from {query.x} {\n ~^(.+)$ {1}\n other 10.0.0.2:80\n}\n\
                    map {tenant} from {host} {\n ~^([a-z]+)\\.example\\.com$ {1}.internal:80\n other 10.0.0.2:80\n}\n";
        for (lines, is_open) in [
            ("app {query.x}", true),
            ("app {query.x}:80", true),
            ("app 127.0.0.{query.x}:80", true),
            ("app 127.0.0.1:{query.x}", true),
            ("app internal.{query.x}", true),
            ("app internal.{query.x}:80", true),
            ("app {query.x}.0.0.1:80", true),
            ("app {tls.name}:80", true),
            ("app {forwarded-for}", true),
            ("app unix:{query.x}", true),
            ("app unix:/{query.x}", true),
            ("app {free}", true),
            ("set {to} {query.x}\napp {to}:80", true),
            ("set {to} 10.0.0.1\nif {method} is POST {\n set {to} {header.x}\n}\napp {to}:80", true),
            ("set {one} {cookie.x}\nset {to} {one}:80\napp {to}", true),
            ("~ ^/(?<name>[^/]+)/ {\n app {name}:80\n}", true),
            ("~ ^/(.+)$ {\n app {1}:80\n}", true),
            ("files www\ncopy http://{query.x}:80", true),
            ("files www\nask http://{query.x}:80/", true),
            ("files www\nphp {query.x}:9000", true),
            ("app grpc://{query.x}:80", true),
            ("app {fixed}", false),
            ("app {tenant}", false),
            ("app {host}:80", false),
            ("app {query.x}.internal:80", false),
            ("app {query.x}-web:3000", false),
            ("set {to} {1}.internal:80\napp {to}", false),
            ("~ ^/(?<name>[a-z]+)/ {\n app {name}.internal:80\n}", false),
            ("app unix:/run/apps/{query.x}.sock", false),
            ("app 127.0.0.1:80{uri}", false),
            ("~ ^/api(/.*)$ {\n app 127.0.0.1:80{1}{?query}\n}", false),
            ("app 127.0.0.1:80/{query.x}", false),
            ("set {to} 10.0.0.1:80\napp {to}", false),
            ("set {to} {to}x\napp {to}:80", false),
            ("ask http://10.0.0.1:80/ {\n pass X-Backend\n}\napp {ask.x-backend}:80", false),
        ] {
            let (wrong, _) = said(&format!("{maps}example.com {{\n{lines}\n}}\n"), false);
            assert_eq!(wrong.len(), usize::from(is_open), "{lines}: {wrong:?}");
        }
    }

    #[test]
    fn a_site_for_all_names_is_not_led_by_the_host() {
        for (names, is_open) in [
            ("http://example.com", false),
            ("http://*.example.com", false),
            ("http://example.com, http://www.example.com", false),
            ("http://:8080", true),
            ("*", true),
            ("http://example.*", true),
            ("~^(.+)$", true),
        ] {
            assert_eq!(said(&format!("{names} {{\napp {{host}}:80\n}}\n"), false).0.len(), usize::from(is_open), "{names}");
        }
    }

    #[test]
    fn files_of_nginx_get_a_note() {
        let server = |names: &str, lines: &str| {
            format!("server {{ listen 80; server_name a.test; return 204; }}\nserver {{ listen 80; {names} {lines} }}\n")
        };
        for (names, lines, notes) in [
            ("server_name b.test;", "location / { proxy_pass http://$arg_to; }", 1),
            ("server_name b.test;", "location / { set $to $arg_x; proxy_pass http://$to:80; }", 1),
            ("server_name b.test;", "location / { proxy_pass http://$host:80; }", 0),
            ("server_name b.test;", "location ~ ^/(?<sub>[a-z]+)/ { proxy_pass http://$sub.internal:80; }", 0),
            ("server_name b.test;", "location ~ ^/(?<sub>[a-z]+)/ { proxy_pass http://$sub:80; }", 1),
            ("server_name b.test;", "location ~ ^/api(/.*)$ { proxy_pass http://127.0.0.1:80$1$is_args$args; }", 0),
            ("server_name b.test;", "location / { proxy_pass http://127.0.0.1:80$request_uri; }", 0),
        ] {
            let (wrong, all) = said(&format!("http {{ {} }}", server(names, lines)), true);
            assert_eq!((wrong.len(), all.len()), (0, notes), "{names} {lines}: {all:?}");
        }
        let first = "http { server { listen 80; server_name a.test; location / { proxy_pass http://$host:80; } } }";
        assert_eq!(said(first, true).1.len(), 1, "the first server of nginx takes all names");
    }
}
