//! What goes to applications: `ProxyPass` and the lines that belong to it.
use super::{
    Line, Sites, Word, all,
    groups::{balancer, split},
    is_in, last, name,
    paths::{SPECIAL, block, quoted, redirect},
    values,
};
use crate::{
    haproxy::conditions::escape,
    nginx::{make, word},
};

/// What may stand in a `<Location>` about an application.
pub(super) const IN_SECTIONS: &str = " proxypass proxypassreverse proxypassreversecookiedomain proxypassreversecookiepath \
    proxypreservehost proxyerroroverride proxyaddheaders proxyvia ";

/// How Apache keeps its connections to an application. jetgate does that by itself.
const CONNECTIONS: &str = " retry keepalive min max smax ttl acquire upgrade flushpackets flushwait ";

/// What changes the answers of applications: the section that it stands in, and the words of our line for it.
type Change<'a> = (Option<&'a Word>, Vec<String>);

/// An application as Apache names it.
pub(super) struct Target {
    pub(super) is_tls: bool,
    /// Whether it is asked over HTTP/2.
    pub(super) is_h2: bool,
    /// Our line for an application that does not speak HTTP.
    pub(super) program: Option<&'static str>,
    /// The file of a Unix socket.
    pub(super) socket: Option<String>,
    /// A name or an address, with the port if one stands there, or the name of a group.
    pub(super) host: String,
    pub(super) path: String,
    /// What the application gets as `Host`, unless it is the name of the site. Several servers have none in common.
    pub(super) own_name: Option<String>,
}

impl Target {
    pub(super) fn read(text: &str) -> Option<Self> {
        let (socket, url) = match text.strip_prefix("unix:") {
            Some(rest) => rest.split_once('|').map(|(socket, url)| (Some(socket.to_owned()), url))?,
            None => (None, text),
        };
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let is_h2 = matches!(&*scheme, "h2" | "h2c");
        let (is_tls, program) = match &*scheme {
            "http" | "ws" | "h2c" => (false, None),
            "https" | "wss" | "h2" if socket.is_none() => (true, None),
            "uwsgi" => (false, Some("uwsgi")),
            "scgi" => (false, Some("scgi")),
            _ => return None,
        };
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let is_plain = !host.is_empty() && !text.contains(['$', '?', '#', '%', '{', '}', '@']);
        // One that is told its path in variables has none of its own.
        let is_plain = is_plain && (program.is_none() || matches!(path, "" | "/"));
        let mut target =
            Self { is_tls, is_h2, program, socket, host: host.to_owned(), path: path.to_owned(), own_name: Some(host.to_owned()) };
        if program.is_some() {
            let (name, port) = split(host, target.usual_port());
            target.host = format!("{name}:{port}");
        }
        is_plain.then_some(target)
    }

    pub(super) fn usual_port(&self) -> u16 {
        match self.program {
            Some("uwsgi") => 3031,
            Some(_) => 4000,
            None if self.is_tls => 443,
            None => 80,
        }
    }

    /// The line that leads to an application which does not speak HTTP. It is told where it begins: `/shop`, or nothing.
    fn program(&self, name: &str, start: &str, place: &Word) -> Line {
        let make = |words: &[&str]| Line { words: words.iter().map(|text| word(place, *text)).collect(), ..Line::default() };
        let address = self.socket.as_ref().map_or_else(|| self.host.clone(), |socket| format!("unix:{socket}"));
        let split = (!start.is_empty()).then(|| vec![make(&["split", &format!("^({})(/.*)?$", escape(start))])]);
        Line { block: split, ..make(&[name, &address]) }
    }

    /// The address for a line `app`. The path takes the place of the one that the block is about.
    fn app(&self, path: &str) -> String {
        let scheme = match (self.is_h2, self.is_tls) {
            (true, true) => "h2://",
            (true, false) => "h2c://",
            (false, true) => "https://",
            (false, false) if self.socket.is_some() => "",
            (false, false) => "http://",
        };
        match &self.socket {
            Some(socket) if path.is_empty() => format!("{scheme}unix:{socket}"),
            Some(socket) => format!("{scheme}unix:{socket}:{path}"),
            None => format!("{scheme}{}{path}", self.host),
        }
    }

    /// The path without the slash at its end.
    pub(super) fn start(&self) -> &str {
        self.path.trim_end_matches('/')
    }

    /// Whether another address leads to the same application. `ProxyPassReverse` says `http://` where `ProxyPass` says `h2c://`.
    fn is_same(&self, other: &Self) -> bool {
        let usual = format!(":{}", self.usual_port());
        let host = |target: &Self| target.host.strip_suffix(&usual).unwrap_or(&target.host).to_ascii_lowercase();
        (self.is_tls, self.program) == (other.is_tls, other.program) && host(self) == host(other)
    }
}

/// What holds for an application, with the usual values where nothing is said.
struct About {
    keeps_host: bool,
    connect: String,
    answer: String,
}

/// One line `ProxyPass`, and the addresses that it is about.
struct Way<'a> {
    line: &'a Line,
    from: &'a Word,
    /// It stands in a `<Location>`.
    is_inside: bool,
    /// `!` leaves the addresses to the site.
    is_app: bool,
    target: Option<(Target, About)>,
}

impl Way<'_> {
    /// The beginning of the addresses without the slash at its end.
    fn start(&self) -> &str {
        self.from.text.trim_end_matches('/')
    }
}

/// What a site sends to applications.
pub(super) struct Apps<'a> {
    /// In the order in which Apache asks them, without those that it never reaches.
    ways: Vec<Way<'a>>,
    pub(super) blocks: Vec<Line>,
}

impl Apps<'_> {
    /// Whether an application takes all addresses that no other line is about.
    pub(super) fn is_for_all(&self) -> bool {
        self.ways.iter().any(|way| way.is_app && way.start().is_empty())
    }
}

/// Whether a line for one address takes another one too. `/api/` does not take `/api`.
pub(super) fn covers(wide: &str, path: &str) -> bool {
    path.strip_prefix(wide).is_some_and(|rest| wide.ends_with('/') || rest.is_empty() || rest.starts_with('/'))
}

/// Seconds, or thousandths of them with `ms`.
pub(super) fn time(text: &str) -> Option<String> {
    let number = text.trim_end_matches(|sign: char| sign.is_ascii_alphabetic());
    let unit = match &text[number.len()..] {
        "" | "s" => "s",
        "ms" => "ms",
        _ => return None,
    };
    number.parse::<u32>().ok().filter(|number| *number > 0).map(|number| format!("{number}{unit}"))
}

/// Whether these lines let everybody in. `Order allow,deny` keeps out whoever no line `Allow` lets in.
pub(super) fn are_wide<'l>(lines: impl Iterator<Item = &'l Line>) -> bool {
    let said: Vec<_> = lines.map(|line| format!("{} {}", line.name(), values(line)).to_ascii_lowercase()).collect();
    let has = |text: &str| said.iter().any(|line| line == text);
    let is_wide = |line: &String| matches!(&**line, "require all granted" | "order deny,allow" | "order allow,deny" | "allow from all");
    said.iter().all(is_wide) && (!has("order allow,deny") || has("allow from all"))
}

/// Whether `<Proxy *>` lets everybody in, as it is without it.
pub(super) fn is_open(section: &Line) -> bool {
    let lines = section.block.as_deref().unwrap_or_default();
    section.name() == "proxy"
        && section.words.get(1).is_some_and(|about| about.text == "*")
        && lines.iter().any(|line| matches!(line.name(), "require" | "allow"))
        && are_wide(lines.iter())
}

/// Apache asks `ProxyPass` before `Redirect`, so a site with both does not send everybody away.
pub(super) fn is_before_redirects(lines: &[Line]) -> bool {
    let has_app = |lines: &[Line]| all(lines, "proxypass").next().is_some();
    let is_inside = all(lines, "location").any(|section| has_app(section.block.as_deref().unwrap_or_default()));
    (is_inside || has_app(lines)) && lines.iter().any(|line| line.name().starts_with("redirect"))
}

impl<'a> Sites<'a> {
    /// All lines `ProxyPass` that count for a site, as blocks.
    pub(super) fn apps(&mut self, own: &'a [Line]) -> Apps<'a> {
        let places = if std::ptr::eq(own, self.main) { vec![own] } else { vec![self.main, own] };
        let mut lines = Vec::new();
        // A section wins over a line outside of all sections, and of the sections the last one wins.
        for section in places.iter().rev().flat_map(|&lines| all(lines, "location").rev()) {
            let inner = section.block.as_deref().unwrap_or_default();
            if let (Some(from), Some(line)) = (section.words.get(1), all(inner, "proxypass").next_back()) {
                lines.push((line, from, &line.words[1..], true));
            }
        }
        for line in places.iter().flat_map(|&lines| all(lines, "proxypass")) {
            if let [_, from, rest @ ..] = &line.words[..] {
                lines.push((line, from, rest, false));
            }
        }
        let mut ways: Vec<Way<'a>> = Vec::new();
        for (line, from, rest, is_inside) in lines {
            if !from.text.starts_with('/') {
                let text = format!("\"{}\" is about a pattern, and this version cannot translate that yet", self.shown(line));
                self.once(line.at(), text, Some("Write one line for each address, such as: ProxyPass /shop http://10.0.0.5:8080/shop"));
                continue;
            }
            let is_app = rest.first().is_none_or(|to| to.text != "!");
            if let Some(first) = ways.iter().find(|way| covers(&way.from.text, &from.text)) {
                if is_app || first.is_app {
                    let text =
                        format!("\"{}\" is never reached: \"{}\" takes its addresses before it", self.shown(line), self.shown(first.line));
                    let fix = if first.is_inside {
                        "Write the longer address as a <Location> below the other one, because the last section that fits wins"
                    } else {
                        "Write the line with the longer address above the other one, because the first one that fits wins"
                    };
                    self.once(line.at(), text, Some(fix));
                }
                continue;
            }
            let mut way = Way { line, from, is_inside, is_app, target: None };
            let to = rest.first().filter(|_| is_app);
            let found = match to.and_then(|to| balancer(&to.text)) {
                Some(to) => self.balanced(line, to, own),
                None if is_app => self.target(line, to).map(|target| (target, rest.get(1..).unwrap_or_default().to_vec())),
                None => None,
            };
            if let Some((target, keys)) = found {
                let about = self.about(&way, &keys, own);
                way.target = Some((target, about));
            }
            ways.push(way);
        }
        let (redirects, cookies) = self.changes(&places, &ways);
        let cookies_of = |way: &Way| -> Vec<_> {
            let is_for = |about: &Option<&Word>| about.is_none_or(|about| covers(&about.text, &way.from.text));
            cookies.iter().filter(|(about, _)| is_for(about)).map(|(_, words)| words).collect()
        };
        let mut blocks = Vec::new();
        for way in &ways {
            let Some((target, about)) = &way.target else { continue };
            let ends = way.from.text.ends_with('/');
            if ends != target.path.ends_with('/') {
                if ends && !target.path.is_empty() {
                    let text = format!("\"{}\" has a slash at the end of one address only", self.shown(way.line));
                    self.once(way.line.at(), text, Some("End both addresses with a slash, or none of them"));
                    continue;
                }
                let text = format!(
                    "\"{}\" has a slash at the end of one address only, so Apache asks for addresses with one too many or too few. \
                         jetgate does not",
                    self.shown(way.line)
                );
                self.once(way.line.at(), text, None);
            }
            let around = ways.iter().filter(|one| one.start() != way.start() && covers(&one.from.text, &way.from.text));
            let own_cookies = cookies_of(way);
            let has_more_cookies = around.clone().all(|one| cookies_of(one).len() < own_cookies.len());
            let around: Vec<_> = around.filter_map(|one| Some(&one.target.as_ref()?.1)).collect();
            if about.keeps_host && around.iter().any(|one| !one.keeps_host) {
                let text = format!("\"{}\" keeps the name of the site, and the application around it does not", self.shown(way.line));
                self.once(way.line.at(), text, Some("Write ProxyPreserveHost once for the whole site"));
            }
            let place = &way.line.words[0];
            let line = |words: &[&str]| Line { words: words.iter().map(|text| word(place, *text)).collect(), ..Line::default() };
            let mut beside = Vec::new();
            if !about.keeps_host && target.program.is_none() {
                let Some(host) = &target.own_name else {
                    let text = format!(
                        "\"{}\" tells each server its own address as Host, and jetgate tells all of them the same",
                        self.shown(way.line)
                    );
                    let fix = "Write ProxyPreserveHost On into the site, and the servers get the name that the visitor asked for";
                    self.once(way.line.at(), text, Some(fix));
                    continue;
                };
                beside.push(line(&["app-header", "Host", host.strip_suffix(":80").unwrap_or(host)]));
            }
            if let Some(from) = [own, self.main].into_iter().find_map(|lines| last(lines, "proxysourceaddress")) {
                beside.push(Line { words: vec![word(from, "app-from"), from.clone()], ..Line::default() });
            }
            if target.is_tls {
                self.certificates(way.line, own, target, about.keeps_host, &mut beside);
            }
            // A block inside another one has its values, unless it says something else.
            if about.connect != "5s" || around.iter().any(|one| one.connect != about.connect) {
                beside.push(line(&["timeout", "connect", &about.connect]));
            }
            if about.answer != "60s" || around.iter().any(|one| one.answer != about.answer) {
                beside.push(line(&["timeout", "answer", &about.answer]));
            }
            if around.is_empty() {
                beside.extend(redirects.iter().map(|(from, to)| line(&["app-redirect", from, to])));
            }
            // The first of these lines in a block takes the place of all around it.
            if has_more_cookies {
                beside.extend(own_cookies.iter().map(|words| line(&words.iter().map(String::as_str).collect::<Vec<_>>())));
            }
            let (start, is_kept) = (way.start(), way.start() == target.start());
            let mut add = |head: String, path: &str| {
                let app = match target.program {
                    Some(name) => target.program(name, start, place),
                    None => make(way.line, "app", vec![word(place, target.app(path))]),
                };
                blocks.push(block(vec![word(way.from, head)], [vec![app], beside.clone()].concat()));
            };
            if !ends {
                let path = if target.path.is_empty() { "/" } else { &target.path };
                add(start.to_owned(), if is_kept { "" } else { path });
            }
            // `ProxyPass /api/` may have taken them before `ProxyPass /api`.
            let below = format!("{start}/");
            if ends || !ways.iter().any(|one| one.from.text == below) {
                let path = if is_kept { String::new() } else { format!("{}/", target.start()) };
                add(format!("{start}/*"), &path);
            }
        }
        Apps { ways, blocks }
    }

    pub(super) fn target(&mut self, line: &Line, to: Option<&Word>) -> Option<Target> {
        let text = to.map_or("", |to| &to.text);
        let target = Target::read(text);
        if target.is_none() {
            let scheme = text.rsplit('|').next().and_then(|url| url.split_once("://")).map_or("", |(scheme, _)| scheme);
            let yet = "this version cannot translate";
            let (what, fix) = match &*scheme.to_ascii_lowercase() {
                "uwsgi" | "scgi" => (yet, "Write the address without a path, such as uwsgi://127.0.0.1:3031/"),
                "fcgi" => (
                    yet,
                    "It decides who answers, so nothing goes on without it. Write the sites in our own language for now. See all words with: jetgate words",
                ),
                "ajp" => (yet, "Let the application speak HTTP as well, and write that address, such as http://10.0.0.5:8080/"),
                _ => ("jetgate finds no application in", "Write its whole address, such as http://10.0.0.5:8080/"),
            };
            self.once(line.at(), format!("{what} \"{}\"", self.shown(line)), Some(fix));
        }
        target
    }

    /// The last word on something about an application: in the sections around its address, in the site, or above the sites.
    fn last_word(&self, name: &'static str, way: &Way<'a>, own: &'a [Line]) -> Option<&'a Word> {
        let places = [own, self.main];
        let inside = places.into_iter().flat_map(|lines| all(lines, "location").rev()).find_map(|section| {
            let is_around = section.words.get(1).is_some_and(|about| covers(&about.text, &way.from.text));
            last(section.block.as_deref().unwrap_or_default(), name).filter(|_| is_around)
        });
        inside.or_else(|| places.into_iter().find_map(|lines| last(lines, name)))
    }

    /// What `ProxyPass` says behind the address, and what holds where it says nothing.
    fn about(&mut self, way: &Way<'a>, keys: &[Word], own: &'a [Line]) -> About {
        let word_of = |sites: &Self, name| sites.last_word(name, way, own).map(|word| word.text.clone());
        let keeps_host = word_of(self, "proxypreservehost").is_some_and(|value| value.eq_ignore_ascii_case("on"));
        let mut answer = word_of(self, "proxytimeout").or_else(|| word_of(self, "timeout")).unwrap_or_else(|| "60".to_owned());
        let (mut connect, mut by_itself) = ("5".to_owned(), Vec::new());
        for key in keys {
            let (name, value) = key.text.split_once('=').unwrap_or((&key.text, ""));
            match &*name.to_ascii_lowercase() {
                "timeout" => value.clone_into(&mut answer),
                "connectiontimeout" => value.clone_into(&mut connect),
                name if is_in(CONNECTIONS, name) => by_itself.push(name.to_owned()),
                _ => {
                    let text = format!("jetgate has nothing like \"{}\" for an application", key.text);
                    self.once(key.at, text, Some("Take it out if the application works without it"));
                }
            }
        }
        let by_itself = by_itself.join(", ");
        if !by_itself.is_empty() && self.is_new(&format!("connections {by_itself}")) {
            self.note(way.line.at(), format!("jetgate opens, keeps and closes the connections to applications by itself: {by_itself}"));
        }
        let mut read = |text: &str, usual: &str| {
            time(text).unwrap_or_else(|| {
                let text = format!("\"{text}\" is no time for \"{}\"", self.shown(way.line));
                self.once(way.line.at(), text, Some("Write seconds, such as timeout=60"));
                usual.to_owned()
            })
        };
        About { keeps_host, connect: read(&connect, "5s"), answer: read(&answer, "60s") }
    }

    /// How jetgate and an application behind `https://` know each other.
    fn certificates(&mut self, line: &Line, own: &'a [Line], target: &Target, keeps_host: bool, out: &mut Vec<Line>) {
        let places = [own, self.main];
        let find = |name: &'static str| places.into_iter().find_map(|lines| last(lines, name));
        let is = |name: &'static str, value: &str| find(name).is_some_and(|word| word.text.eq_ignore_ascii_case(value));
        let place = &line.words[0];
        if !is("sslproxyengine", "on") {
            let text =
                format!("\"{}\" needs the line \"SSLProxyEngine on\", and without it Apache only answers with an error", self.shown(line));
            return self.once(line.at(), text, Some("Write SSLProxyEngine on into the site, or http:// if the application speaks no TLS"));
        }
        let mut words = vec![word(place, "app-certificate")];
        let mut remarks = Vec::new();
        if is("sslproxyverify", "require") || is("sslproxyverify", "optional") {
            for (name, value) in [("sslproxycheckpeername", "off"), ("sslproxycheckpeercn", "off"), ("sslproxycheckpeerexpire", "off")] {
                if let Some(about) = find(name).filter(|_| is(name, value)) {
                    let text = format!(
                        "jetgate checks the authority, the name and the time of a certificate, and \"{value}\" asks for something else"
                    );
                    self.once(about.at, text, Some("Take the line out if the certificate of the application is right in all three"));
                }
            }
            if let Some(folder) = find("sslproxycacertificatepath") {
                let fix = "Put the certificates into one file, and write SSLProxyCACertificateFile";
                self.once(
                    folder.at,
                    "jetgate reads the certificates of authorities from one file, not from a folder".to_owned(),
                    Some(fix),
                );
            }
            words.push(match find("sslproxycacertificatefile") {
                Some(file) => self.path(file),
                None => word(place, "checked"),
            });
        } else {
            words.push(word(place, "any"));
            remarks = vec![
                "Apache does not check the certificate of this application, so somebody in between could read everything.".to_owned(),
                "Write checked, or the file with the certificate of its authority, and jetgate checks it.".to_owned(),
            ];
        }
        let asked = match &target.own_name {
            // Apache asks for the name that the visitor asked for then.
            _ if keeps_host => last(own, "servername").map(name),
            // No certificate has the name of a group.
            Some(server) if *server != target.host => Some(word(place, split(server, 443).0)),
            _ => None,
        };
        if asked.is_none() && target.own_name.is_none() && words.last().is_some_and(|word| word.text != "any") {
            let text = format!("no name says whose certificates the servers of \"{}\" should have", self.shown(line));
            self.once(line.at(), text, Some("Write the name in their certificates into the site: ServerName shop.example.com"));
        }
        words.extend(asked.into_iter().flat_map(|name| [word(place, "as"), name]));
        if words[1].text != "any" {
            words.extend(self.revoked(["SSLProxyCARevocationCheck", "SSLProxyCARevocationFile", "SSLProxyCARevocationPath"], places));
        }
        out.push(Line { words, remarks, ..Line::default() });
        if let Some(file) = find("sslproxymachinecertificatefile") {
            let words = vec![word(place, "app-client-certificate"), self.path(file)];
            out.push(Line { words, ..Line::default() });
        }
    }

    /// Looks at the lines around `ProxyPass`. Gives back the pairs of `ProxyPassReverse` that jetgate does not know by itself, and what
    /// changes cookies.
    fn changes(&mut self, places: &[&'a [Line]], ways: &[Way<'a>]) -> (Vec<(String, String)>, Vec<Change<'a>>) {
        let apps: Vec<_> = ways.iter().filter_map(|way| Some((way.start(), &way.target.as_ref()?.0))).collect();
        let (mut pairs, mut cookies) = (Vec::new(), Vec::new());
        for &lines in places {
            let inside =
                all(lines, "location").flat_map(|section| section.block.iter().flatten().map(move |line| (section.words.get(1), line)));
            for (about, line) in lines.iter().map(|line| (None, line)).chain(inside) {
                let is = |value: &str| line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case(value));
                let wrong = match (line.name(), about, &line.words[1..]) {
                    ("proxyrequests", ..) if is("on") => Some((
                        "lets everybody reach other servers through this one, and jetgate never does that",
                        "Take the line out. ProxyPass works without it",
                    )),
                    (name, ..) if apps.is_empty() || name == "proxypass" || !is_in(IN_SECTIONS, name) => None,
                    (_, Some(about), _) if !ways.iter().any(|way| covers(&about.text, &way.from.text)) => Some((
                        "stands in a section for only a part of what goes to an application",
                        "Write it next to the ProxyPass that it is about",
                    )),
                    ("proxyerroroverride", ..) if !is("off") => Some((
                        "takes the place of the error pages of an application, and jetgate passes them on as they are",
                        "Take the line out if visitors may see the error pages of the application",
                    )),
                    ("proxyaddheaders", ..) if is("off") => Some((
                        "keeps from the application who asks, and jetgate always tells it",
                        "Take the line out if the application may know the address of the visitor",
                    )),
                    ("proxypassreverse", Some(path), [url, ..]) | ("proxypassreverse", None, [path, url, ..]) => {
                        let (start, url) = (path.text.trim_end_matches('/'), url.text.rsplit('|').next().unwrap_or_default());
                        let (to, urls) = match places.last().and_then(|own| self.reversed(url, own)) {
                            Some((to, servers)) => (Some(to), servers),
                            None => (Target::read(url), vec![url.strip_prefix("ws").map_or(url.to_owned(), |rest| format!("http{rest}"))]),
                        };
                        let is_known = match to {
                            Some(to) => apps.iter().any(|(from, target)| {
                                let is_pair = (*from, target.start()) == (start, to.start());
                                target.is_same(&to) && (is_pair || *from == target.start() && start == to.start())
                            }),
                            // What another kind of application needs is said at its ProxyPass.
                            None => !url.starts_with('/') || url.trim_end_matches('/') == start,
                        };
                        if !is_known {
                            pairs.extend(urls.iter().map(|url| (format!("{}/", url.trim_end_matches('/')), format!("{start}/"))));
                        }
                        None
                    }
                    // Apache looks at the start of the path, and puts the new one in the place of all of it.
                    ("proxypassreversecookiepath", _, [from, to, ..]) => {
                        let words = ["app-cookie", "path", "~", &format!("^{}", quoted(&from.text)), &to.text].map(str::to_owned);
                        cookies.push((about, words.to_vec()));
                        None
                    }
                    ("proxypassreversecookiedomain", _, [from, to, ..]) => {
                        cookies.push((about, ["app-cookie", "domain", &from.text, &to.text].map(str::to_owned).to_vec()));
                        None
                    }
                    _ => None,
                };
                if let Some((text, fix)) = wrong {
                    self.once(line.at(), format!("\"{}\" {text}", self.shown(line)), Some(fix));
                }
            }
        }
        (pairs, cookies)
    }

    /// Apache asks `ProxyPass` before `Redirect` and `Alias`. Whether nothing is left for this line.
    pub(super) fn is_taken(&mut self, place: usize, line: &Line, from: &str, apps: &Apps<'a>) -> bool {
        let (is_pattern, is_redirect) = (line.name().ends_with("match"), line.name().starts_with("redirect"));
        // Every address that fits a pattern begins like this.
        let start = from.strip_prefix('^').unwrap_or_default().split(|sign| SPECIAL.contains(sign)).next().unwrap_or_default();
        let start = if is_pattern { start } else { from };
        let is_all = |way: &Way<'a>| {
            let wide = &*way.from.text;
            let is_below = || start.strip_prefix(wide).is_some_and(|rest| wide.ends_with('/') || rest.starts_with('/'));
            if is_pattern { is_below() } else { covers(wide, start) }
        };
        let is_part = |way: &Way<'a>| {
            let path = &*way.from.text;
            if is_pattern { path.starts_with(start) || start.starts_with(path) } else { covers(start, path) }
        };
        let first = apps.ways.iter().position(is_all);
        let is_app = first.is_some_and(|first| apps.ways[first].is_app);
        let part = apps.ways[..first.unwrap_or(apps.ways.len())].iter().find(|&way| way.is_app != is_app && is_part(way));
        match part {
            Some(part) if is_redirect || is_app && is_pattern => {
                let text = format!(
                    "\"{}\" also fits addresses of \"{}\", which Apache asks first, and here it would come second",
                    self.shown(line),
                    self.shown(part.line)
                );
                let fix = "Write one line for each address that it is about, such as: Redirect /shop https://example.com/shop";
                self.once(line.at(), text, Some(fix));
                true
            }
            // A line above the sites may have its use in another one.
            None if is_app && place == 0 => {
                let first = first.map_or(String::new(), |first| self.shown(apps.ways[first].line));
                self.once(line.at(), format!("\"{}\" never runs: \"{first}\" comes first and takes its addresses", self.shown(line)), None);
                true
            }
            _ => is_app,
        }
    }

    /// `ProxyPass /static !` keeps these addresses for the files of the site.
    pub(super) fn exceptions(&mut self, own: &'a [Line], apps: &Apps<'a>, blocks: &mut Vec<Line>) {
        let lists = [own, self.main];
        for (number, way) in apps.ways.iter().enumerate() {
            let around = apps.ways[number + 1..].iter().find(|wide| covers(&wide.from.text, &way.from.text));
            let redirects = lists.iter().flat_map(|lines| lines.iter()).filter(|line| line.name().starts_with("redirect"));
            let is_sent = redirects.filter_map(redirect).any(|one| !one.is_pattern && covers(&one.from.text, &way.from.text));
            let is_there = blocks.iter().any(|one| one.words[0].text.trim_end_matches("/*") == way.start());
            if way.is_app || is_sent || is_there || !around.is_some_and(|wide| wide.is_app) {
                continue;
            }
            self.kept.push(way.start().to_owned());
            let mut sections = lists.iter().flat_map(|&lines| all(lines, "location"));
            let is_page = |line: &Line| super::sections::page(line).is_some();
            if sections.any(|one| {
                one.words.last().is_some_and(|about| covers(&about.text, way.start())) && one.block.iter().flatten().any(is_page)
            }) {
                continue;
            }
            let alias = lists.iter().flat_map(|&lines| all(lines, "alias")).find_map(|line| match &line.words[..] {
                [_, from, to] if covers(&from.text, &way.from.text) => Some((to, from.text.trim_end_matches('/').len())),
                _ => None,
            });
            let Some((folder, known)) = alias.or_else(|| Some((lists.iter().find_map(|&lines| last(lines, "documentroot"))?, 0))) else {
                let text =
                    format!("\"{}\" keeps addresses from the application, and nothing says where their files are", self.shown(way.line));
                self.once(way.line.at(), text, Some("Write DocumentRoot and the folder into the site, or take the line out"));
                continue;
            };
            let folder = self.path(folder).text;
            let folder = word(way.from, format!("{}{}", folder.trim_end_matches('/'), &way.start()[known..]));
            self.alias(way.from, &way.from.text, &folder, Vec::new(), blocks);
        }
    }
}
