//! Parts with `mode tcp`: connections that are sent on without looking into them. They become sites with `tcp://` and `tls://`.
use super::{
    binds::{Bind, Certificate},
    conditions::UNREACHED,
    is_in, lists,
    servers::Group,
    sites::{Part, Sites},
};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};

/// Where a line goes for each connection. The log of the websites has another form.
const LOG: &str = "/var/log/jetgate/tcp.log";
const CRITERIA: &str = "With \"mode tcp\" a condition can ask for the name in TLS or for the address of the visitor: \
                        { req.ssl_sni -i a.example.com }, { req.ssl_sni -m end .example.com } or { src 10.0.0.0/8 }.";
const ORDER: &str = "Write it in one of these two ways: tcp-request connection reject if { src 10.0.0.9 }, or for everybody else \
                     tcp-request connection reject if !{ src 10.0.0.0/8 }";
const IGNORED: &str = "With \"mode tcp\" HAProxy itself does not use these lines, because nobody reads requests there";
const PORT: &str = "A check opens a connection to the server and closes it again, and asks for nothing in it";
const BELOW: &str = "In HAProxy such an end also fits names like myexample.com. Here it is the name itself and all below it";
const SHARED: &str = "Websites and other names can share a port here. Give both parts the same address, and nothing goes through the \
                      machine twice";
/// Lines for requests.
const FOR_HTTP: &str = " capture cookie errorfile http-after-response http-request http-response monitor-uri redirect ";
/// Conditions that hold as soon as the first message is there.
const WAITS: &str = " HTTP REQ_CONTENT TRUE WAIT_END ";

/// What one word or one pair of brackets in a condition asks for.
enum Asks {
    /// Has the visitor begun to speak TLS?
    Tls,
    /// Nothing that could fail.
    Nothing,
    Names(Vec<Word>),
    From(Vec<Word>),
}

/// One of these must hold, with everything in it. True stands for "not".
type Either = Vec<Vec<(bool, Asks)>>;

/// The names that lead to one backend. An empty one is everybody.
struct Way<'p, 'a> {
    from: &'a Line,
    to: &'p Part<'a>,
    names: Vec<Word>,
}

/// Is NAME one of those that STAR stands for, or the same?
fn covers(star: &str, name: &str) -> bool {
    star.is_empty() || star == name || star.strip_prefix('*').is_some_and(|end| name.len() > end.len() && name.ends_with(end))
}

/// The length of a time in our words, to find the shorter one.
fn length(time: &Word) -> u64 {
    let digits = time.text.find(|c: char| !c.is_ascii_digit()).unwrap_or(time.text.len());
    let unit = match &time.text[digits..] {
        "ms" => 1,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => 1000,
    };
    time.text[..digits].parse::<u64>().unwrap_or(0).saturating_mul(unit)
}

impl<'a> Part<'a> {
    /// Without a line "mode", HAProxy passes connections on.
    pub fn is_tcp(&self) -> bool {
        self.last("mode").and_then(|line| line.words.get(1)).is_none_or(|word| word.text == "tcp")
    }

    fn has_proxy(&self) -> bool {
        self.lines().any(|line| line.name() == "bind" && line.words.iter().any(|word| word.text == "accept-proxy"))
    }
}

impl<'a> Sites<'a> {
    /// Says what there is to say about a line of a part with `mode tcp`. False leaves it to those for all parts.
    pub fn look_at_tcp(&mut self, line: &'a Line, is_defaults: bool) -> bool {
        let second = line.words.get(1).map_or("", |word| &word.text);
        match line.name() {
            "tcp-request" if !is_defaults => {}
            "tcp-check" if second == "connect" && line.words.len() == 2 => {}
            "option" if second != "external-check" && is_in(lists::PORT_CHECKS, second) => {
                self.note(line.at(), PORT, &format!("option {second}"));
            }
            "option" if second == "forwardfor" && !is_defaults => self.note(line.at(), IGNORED, "option forwardfor"),
            name if is_in(FOR_HTTP, name) && !is_defaults => self.note(line.at(), IGNORED, name),
            _ => return false,
        }
        true
    }

    /// The sites of a frontend with `mode tcp`, one for each part with servers that it leads to.
    pub fn passes_on(&mut self, part: &Part<'a>, parts: &[Part<'a>], groups: &mut Vec<Group>, has_log: bool) -> Vec<Line> {
        let binds: Vec<Bind> = part.lines().filter(|line| line.name() == "bind").filter_map(|line| self.bind(line)).collect();
        if !part.lines().any(|line| line.name() == "bind") {
            self.wrong(part.head.at(), "this part hears on no address", "Write one into it, such as bind :3306");
        }
        let (with_tls, plain): (Vec<Bind>, Vec<Bind>) = binds.into_iter().partition(|bind| !bind.certificates.is_empty());
        let is_tls = !with_tls.is_empty();
        let ways = self.ways(part, parts, is_tls && plain.is_empty(), !is_tls);
        let has_rest = ways.iter().any(|way| way.names.iter().any(|name| name.text.is_empty()));
        let mut out = Vec::new();
        for way in &ways {
            if !way.to.is_tcp() {
                let own = part.own.iter().rfind(|line| line.name() == "mode").unwrap_or(part.head);
                let text = format!("this part passes connections on, and \"{}\" is for the requests of websites", way.to.name());
                self.wrong(own.at(), text, "Write the same into both: \"mode http\" for a website, or \"mode tcp\" for all else.");
                continue;
            }
            let group = match groups.iter().position(|group| group.part == way.to.name()) {
                Some(at) => at,
                None => {
                    let mut group = self.group(way.to, groups);
                    self.look_at_group(way.to, &mut group);
                    groups.push(group);
                    groups.len() - 1
                }
            };
            self.look_for_shared(way.to, parts);
            let mut lines = vec![make(way.from, "app", vec![word(&way.from.words[0], &groups[group].name)])];
            lines.extend(groups[group].way.iter().cloned());
            lines.extend(self.doors(part, way.to, has_rest));
            let connect = way.to.timeout("connect");
            lines.extend(connect.map(|time| Line { words: vec![word(&time, "timeout"), word(&time, "connect"), time], ..Line::default() }));
            let sides = || part.timeout("client").into_iter().chain(way.to.timeout("server")).min_by_key(length);
            let idle = way.to.timeout("tunnel").or_else(sides);
            lines.extend(idle.map(|time| Line { words: vec![word(&time, "idle"), time], ..Line::default() }));
            if part.has_log() || has_log {
                let file = if part.has_log() { LOG } else { "off" };
                lines.push(make(part.head, "log", vec![word(&part.head.words[0], file)]));
            }
            out.extend(self.heads("tcp", &plain, way, &ways, &lines));
            out.extend(self.heads("tls", &with_tls, way, &ways, &lines));
        }
        out
    }

    /// The sites for one way on these addresses: one, and with TLS another for the names of each further certificate.
    fn heads(&mut self, scheme: &str, binds: &[Bind], way: &Way, ways: &[Way], common: &[Line]) -> Vec<Line> {
        let listens: Vec<&Line> = binds.iter().flat_map(|bind| &bind.listens).collect();
        let mut ports = Vec::<&str>::new();
        for listen in &listens {
            let text = &*listen.words[1].text;
            let port = text.rsplit_once(':').map_or(text, |(_, port)| port);
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        if ports.is_empty() {
            return Vec::new();
        }
        // An address without anything special stands in the head already.
        let is_plain = |line: &&Line| !line.words[1].text.contains(':') && line.words.iter().skip(2).all(|word| word.text == "tls");
        let narrow = |line: &&Line| {
            let mut line = (*line).clone();
            line.words.retain(|word| word.text != "tls");
            line
        };
        let shown: Vec<Line> = if listens.iter().all(is_plain) { Vec::new() } else { listens.iter().map(narrow).collect() };
        let mut rules = Vec::<Line>::new();
        for rule in binds.first().into_iter().flat_map(|bind| &bind.rules) {
            if rule.name() == "tls" {
                rules.push(rule.clone());
            } else {
                let text = "jetgate does not ask visitors for a certificate when it sends connections on";
                self.wrong(rule.at(), text, "Write \"bind\" without \"ssl\", and let the application open TLS and ask for it.");
            }
        }
        let site = |names: &[Word], certificate: Option<&Certificate>| {
            let all: Vec<(&Word, &str)> = names.iter().flat_map(|name| ports.iter().map(move |port| (name, *port))).collect();
            let head = |(at, (name, port)): (usize, &(&Word, &str))| Word {
                comma: at + 1 < all.len(),
                ..word(name, format!("{scheme}://{}:{port}", name.text))
            };
            let words = all.iter().enumerate().map(head).collect();
            let certificate = certificate.map(Certificate::line);
            let block = shown.iter().cloned().chain(certificate).chain(rules.clone()).chain(common.iter().cloned());
            Line { words, block: Some(block.collect()), ..Line::default() }
        };
        let certificates: Vec<&Certificate> = binds.iter().flat_map(|bind| &bind.certificates).collect();
        let fits = |one: &&&Certificate| way.names.iter().any(|name| one.names.iter().any(|own| covers(own, &name.text)));
        let mut out = vec![site(&way.names, certificates.iter().find(fits).or(certificates.first()).copied())];
        if !way.names.iter().any(|name| name.text.is_empty()) {
            return out;
        }
        let mut taken: Vec<String> = ways.iter().flat_map(|way| &way.names).map(|name| name.text.clone()).collect();
        taken.extend(certificates.first().into_iter().flat_map(|first| first.names.iter().cloned()));
        for certificate in certificates.iter().skip(1) {
            if certificate.names.is_empty() {
                let text = format!("nobody can see here for which names {} is", certificate.file.text);
                let what = "Check the file on the machine that has it, as somebody who may read it, or write the names into a crt-list.";
                self.wrong(certificate.file.at, text, what);
                continue;
            }
            let names: Vec<String> = certificate.names.iter().filter(|name| !taken.contains(name)).cloned().collect();
            taken.extend(names.iter().cloned());
            let names: Vec<Word> = names.into_iter().map(|name| word(&certificate.file, name)).collect();
            out.extend((!names.is_empty()).then(|| site(&names, Some(certificate))));
        }
        out
    }

    /// Where the names lead, in their order. HAProxy takes the first line that fits, and jetgate the longest name.
    fn ways<'p>(&mut self, part: &'p Part<'a>, parts: &'p [Part<'a>], is_opened: bool, is_closed: bool) -> Vec<Way<'p, 'a>> {
        let mut out = Vec::<Way>::new();
        let mut rest = None;
        for line in part.own.iter().filter(|line| line.name() == "use_backend") {
            let Some(name) = line.words.get(1) else { continue };
            if rest.is_some() {
                self.note(line.at(), UNREACHED, &format!("use_backend {}", name.text));
                continue;
            }
            if name.text.contains('%') {
                let what = "Write one line for each name: use_backend shop if { req.ssl_sni -i shop.example.com }";
                self.wrong(name.at, "the name of this backend is made anew for every connection", what);
                continue;
            }
            let Some(either) = self.asked(part, parts, &line.words[2..]) else { continue };
            let is_tls = |all: &Vec<(bool, Asks)>| {
                all.iter().any(|(_, asks)| matches!(asks, Asks::Tls)) && !all.iter().any(|(_, asks)| matches!(asks, Asks::Names(_)))
            };
            if either.iter().any(is_tls) && part.last("default_backend").is_some() {
                let text = "jetgate cannot send TLS to one server and everything else on this port to another";
                self.wrong(
                    line.at(),
                    text,
                    "Write the names that visitors ask for: use_backend shop if { req.ssl_sni -i shop.example.com }",
                );
                continue;
            }
            let mut names = Vec::new();
            for all in either {
                let mut asked = all.into_iter().filter(|(is_not, asks)| *is_not || !matches!(asks, Asks::Nothing | Asks::Tls));
                match (asked.next(), asked.next()) {
                    (None, _) => names.push(word(name, "")),
                    (Some((false, Asks::Names(more))), None) if is_opened || is_closed => names.extend(more),
                    _ => {
                        self.wrong(line.at(), "jetgate cannot choose the servers of a connection by this condition", CRITERIA);
                        names.clear();
                        break;
                    }
                }
            }
            if names.is_empty() {
                continue;
            }
            let Some(to) = self.part_named(name, parts) else { continue };
            if names.iter().any(|name| name.text.is_empty()) {
                rest = Some((line, to));
            } else {
                self.lead(&mut out, line, to, names);
            }
        }
        if let Some(line) = part.own.iter().find(|line| line.name() == "default_backend" && rest.is_some()) {
            self.note(line.at(), UNREACHED, &format!("default_backend {}", line.words.get(1).map_or("", |word| &word.text)));
        }
        let rest = rest.or_else(|| {
            let to = self.leads_to(part, parts)?;
            Some((part.last("default_backend").unwrap_or(part.head), to))
        });
        if let Some((line, to)) = rest {
            self.lead(&mut out, line, to, vec![word(&line.words[0], "")]);
        }
        out
    }

    /// Adds names to the way that leads to this part. A name that an earlier line takes stays there.
    fn lead<'p>(&mut self, out: &mut Vec<Way<'p, 'a>>, from: &'a Line, to: &'p Part<'a>, mut names: Vec<Word>) {
        names.retain(|name| !out.iter().flat_map(|way| &way.names).any(|other| covers(&other.text, &name.text)));
        if names.is_empty() {
            return self.note(from.at(), UNREACHED, &format!("{} {}", from.name(), to.name()));
        }
        match out.iter_mut().find(|way| std::ptr::eq(way.to, to)) {
            Some(way) => way.names.extend(names),
            None => out.push(Way { from, to, names }),
        }
    }

    /// Who gets in, from the lines "tcp-request" of the frontend and of the part with the servers.
    pub fn doors(&mut self, part: &Part<'a>, to: &Part<'a>, has_rest: bool) -> Vec<Line> {
        let (mut allowed, mut denied) = (None::<Line>, Vec::<Line>::new());
        let own = if std::ptr::eq(part.head, to.head) { &[][..] } else { to.own };
        for (here, lines, layer) in [(part, part.own), (to, own)]
            .into_iter()
            .flat_map(|(here, lines)| ["connection", "session", "content"].map(|layer| (here, lines, layer)))
        {
            let (mut accepted, mut only_tls) = (Vec::<Word>::new(), false);
            for line in lines.iter().filter(|line| line.name() == "tcp-request") {
                let (Some(what), action) = (line.words.get(1), line.words.get(2)) else { continue };
                if !is_in(" connection session content inspect-delay ", &what.text) {
                    self.not_read(line.at(), &format!("tcp-request {}", what.text), None);
                }
                if what.text != layer {
                    continue;
                }
                let action = action.map_or("", |word| &word.text);
                if !matches!(action, "accept" | "reject") {
                    self.not_read(line.at(), &format!("tcp-request {layer} {action}"), None);
                    continue;
                }
                let words = &line.words[3..];
                let Some(either) = self.asked(here, &[], words) else { continue };
                let has_from = either.iter().flatten().any(|(_, asks)| matches!(asks, Asks::From(_)));
                if has_from && layer == "connection" && part.has_proxy() {
                    let text = "with \"accept-proxy\" this line asks for the address of the server in front, and jetgate for the visitor's";
                    self.wrong(line.at(), text, "Is it about visitors? Then write \"tcp-request content\" in its place.");
                    continue;
                }
                let is_unless = words.first().is_some_and(|word| word.text == "unless");
                let every = |is_not: bool| either.iter().flatten().all(|(not, asks)| *not == is_not && matches!(asks, Asks::From(_)));
                let has_one_each = either.iter().all(|all| all.len() == 1);
                let nets = || either.iter().flatten().flat_map(|(_, asks)| if let Asks::From(nets) = asks { &nets[..] } else { &[] });
                let is_free = |all: &Vec<(bool, Asks)>| all.iter().all(|(not, asks)| !not && matches!(asks, Asks::Nothing));
                let is_tls = |is_not: bool| either.iter().flatten().any(|(not, asks)| *not == is_not && matches!(asks, Asks::Tls));
                let mut allow = None;
                match action {
                    "accept" if !is_unless && has_from && has_one_each && every(false) => accepted.extend(nets().cloned()),
                    "accept" if !is_unless && !has_from && is_tls(false) => only_tls = true,
                    "accept" if !is_unless && either.iter().any(is_free) => break,
                    // Only a site for everybody lets in who does not speak TLS.
                    "reject" if !is_unless && either.iter().any(is_free) && accepted.is_empty() && only_tls && !has_rest => {}
                    "reject" if either.len() == 1 && has_one_each && !has_from && is_tls(!is_unless) && !has_rest => {}
                    "reject" if !is_unless && either.iter().any(is_free) && !accepted.is_empty() && !only_tls => {
                        allow = Some(std::mem::take(&mut accepted));
                    }
                    "reject" if has_from && accepted.is_empty() && !only_tls && !is_unless && has_one_each && every(false) => {
                        denied.push(make(line, "deny", nets().cloned().collect()));
                    }
                    "reject" if has_from && accepted.is_empty() && !only_tls && !is_unless && either.len() == 1 && every(true) => {
                        allow = Some(nets().cloned().collect());
                    }
                    "reject" if has_from && accepted.is_empty() && !only_tls && is_unless && has_one_each && every(false) => {
                        allow = Some(nets().cloned().collect());
                    }
                    _ => self.wrong(line.at(), "jetgate cannot say who gets in with this line and those above it", ORDER),
                }
                if let Some(nets) = allow {
                    if allowed.is_some() {
                        let text = "a second line says who gets in, and only those would get in whom both of them name";
                        self.wrong(line.at(), text, "Write one line with the addresses that both have.");
                    }
                    allowed = Some(make(line, "allow", nets));
                }
            }
        }
        allowed.into_iter().chain(denied).collect()
    }

    /// Reads a condition. Nothing means that a mistake has been written down.
    fn asked(&mut self, part: &Part<'a>, parts: &[Part<'a>], words: &[Word]) -> Option<Either> {
        let mut words = words.iter();
        let Some(first) = words.next() else { return Some(vec![vec![(false, Asks::Nothing)]]) };
        let mut out = vec![Vec::new()];
        let mut is_not = false;
        while let Some(at) = words.next() {
            let bare = at.text.trim_start_matches('!');
            is_not ^= (at.text.len() - bare.len()) % 2 == 1;
            match bare {
                "" => continue,
                "or" | "||" => out.push(Vec::new()),
                "{" => {
                    let inner: Vec<Word> = words.by_ref().take_while(|word| word.text != "}").cloned().collect();
                    out.last_mut()?.push((is_not, self.fetched(part, parts, at, &inner)?));
                }
                name => {
                    let named =
                        part.own.iter().filter(|line| line.name() == "acl" && line.words.get(1).is_some_and(|word| word.text == name));
                    let mut all = Vec::new();
                    for line in named {
                        all.push(self.fetched(part, parts, &line.words[1], &line.words[2..])?);
                    }
                    let asks = match all.pop() {
                        None if is_in(WAITS, name) => Asks::Nothing,
                        None => {
                            let what = format!("Write it into this part: acl {name} req.ssl_sni -i a.example.com");
                            self.wrong(at.at, format!("there is no condition \"{name}\""), what);
                            return None;
                        }
                        Some(last) => {
                            let sum = all.into_iter().try_fold(last, |sum, one| match (sum, one) {
                                (Asks::Names(a), Asks::Names(b)) => Some(Asks::Names([b, a].concat())),
                                (Asks::From(a), Asks::From(b)) => Some(Asks::From([b, a].concat())),
                                (Asks::Tls, Asks::Tls) => Some(Asks::Tls),
                                _ => None,
                            });
                            if sum.is_none() {
                                self.wrong(at.at, format!("the lines \"acl {name}\" ask for different things"), CRITERIA);
                            }
                            sum?
                        }
                    };
                    out.last_mut()?.push((is_not, asks));
                }
            }
            is_not = false;
        }
        // "unless" with a name or a backend has no line of ours. The address is asked where it is read.
        if first.text == "unless" && !out.iter().flatten().all(|(_, asks)| matches!(asks, Asks::From(_) | Asks::Tls)) {
            self.wrong(first.at, "jetgate cannot turn this condition around", CRITERIA);
            return None;
        }
        Some(out)
    }

    /// What stands between the brackets, or behind the name of an "acl".
    fn fetched(&mut self, part: &Part<'a>, parts: &[Part<'a>], at: &Word, words: &[Word]) -> Option<Asks> {
        let fetch = words.first().map_or("", |word| word.text.trim_end_matches(",lower"));
        let (mut how, mut values, mut rest) = ("str", Vec::<Word>::new(), words.iter().skip(1));
        while let Some(one) = rest.next() {
            match &*one.text {
                "-i" | "-n" | "--" if !one.quoted => {}
                "-m" => how = rest.next().map_or("", |word| &word.text),
                "-f" => values.extend(self.reader(part, parts).lines_of(rest.next().unwrap_or(at))?),
                _ => values.push(one.clone()),
            }
        }
        let has_tls = part.lines().any(|line| line.name() == "bind" && line.words.iter().any(|word| word.text == "ssl"));
        let is_name = |name: &str| !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c));
        let fetch = match fetch {
            "req_ssl_sni" => "req.ssl_sni",
            "req_ssl_hello_type" => "req.ssl_hello_type",
            fetch => fetch,
        };
        match fetch {
            "always_true" => return Some(Asks::Nothing),
            "req.ssl_hello_type" if values.iter().all(|value| value.text == "1") => return Some(Asks::Tls),
            "req.ssl_sni" if how == "found" => return Some(Asks::Tls),
            "src" if matches!(how, "str" | "ip") && !values.is_empty() => return Some(Asks::From(values)),
            "req.ssl_sni" | "ssl_fc_sni" if has_tls == (fetch == "ssl_fc_sni") && values.iter().all(|value| is_name(&value.text)) => {
                let mut names = Vec::new();
                for value in &values {
                    let name = value.text.to_ascii_lowercase();
                    match (how, name.strip_prefix('.')) {
                        ("str", None) => names.push(word(value, name)),
                        ("end", Some(_)) => names.push(word(value, format!("*{name}"))),
                        ("end", None) => {
                            self.note(value.at, BELOW, &value.text);
                            names.extend([name.clone(), format!("*.{name}")].map(|name| word(value, name)));
                        }
                        _ => names.clear(),
                    }
                }
                if !names.is_empty() {
                    return Some(Asks::Names(names));
                }
            }
            _ => {}
        }
        let text =
            format!("jetgate cannot ask a connection for \"{}\"", words.iter().map(|word| &*word.text).collect::<Vec<_>>().join(" "));
        self.wrong(at.at, text, CRITERIA);
        None
    }

    /// Servers of connections know less than those of websites.
    fn look_at_group(&mut self, part: &Part<'a>, group: &mut Group) {
        for name in ["retries", "retry-on"] {
            if let Some(line) = part.last(name) {
                self.note(line.at(), "For TCP, jetgate tries each available server once, without these lines", name);
            }
        }
        if let Some(line) = group.way.iter().find(|line| line.name() == "app-certificate") {
            let text = "jetgate opens no TLS to a server when it sends connections on";
            let what = "Take \"ssl\" out here and at \"bind\", and the visitors' own TLS goes on as it came.";
            self.wrong(line.at(), text, what);
        }
        group.way.retain(|line| !matches!(line.name(), "app-certificate" | "app-client-certificate"));
        let is_asked = group.line.block.iter().flatten().any(|line| line.name() == "check");
        let is_other = |line: &Line| line.name() == "option" && line.words.get(1).is_some_and(|word| is_in(lists::PORT_CHECKS, &word.text));
        if let Some(line) = part.option("httpchk").filter(|_| is_asked && !part.own.iter().any(is_other)) {
            let text = "a check of these servers cannot ask for a page, and one that says no there would still get visitors";
            self.wrong(line.at(), text, "Is an open port enough? Then write \"no option httpchk\" into this part.");
        }
        if let Some(how) = part.last("balance").and_then(|line| line.words.get(1)) {
            let name = how.text.split('(').next().unwrap_or_default();
            if is_in(" hash hdr uri url_param ", name)
                && !group.line.block.iter().flatten().any(|line| line.words.last().is_some_and(|word| word.text == "{client}"))
            {
                let what = "Take one of these: roundrobin, leastconn, random or source.";
                self.wrong(how.at, format!("nobody reads requests here, so \"{}\" cannot choose a server", how.text), what);
                group.line.block.iter_mut().for_each(|lines| lines.retain(|line| line.name() != "pick"));
            }
        }
    }

    /// A website behind this part on the same machine: the usual way of HAProxy to share port 443.
    fn look_for_shared(&mut self, to: &Part<'a>, parts: &[Part<'a>]) {
        let binds = || parts.iter().filter(|part| !part.is_tcp()).flat_map(Part::lines).filter(|line| line.name() == "bind");
        for server in to.lines().filter(|line| line.name() == "server") {
            let Some(address) = server.words.get(2) else { continue };
            if binds().any(|bind| bind.words.get(1).is_some_and(|word| word.text == address.text)) {
                self.note(server.at(), SHARED, &address.text);
            }
        }
    }
}
