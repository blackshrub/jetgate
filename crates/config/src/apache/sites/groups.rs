//! Several servers behind one application: `<Proxy balancer://shop>` becomes a group.
use super::{
    Host, Line, Sites, Word, all,
    proxy::{Target, are_wide, time},
};
use crate::{
    nginx::{make, word},
    pattern::Pattern,
};

/// A balancer, and what the lines that lead to it have to know.
pub(super) struct Group<'a> {
    /// The lines among which it stands. Those above the sites count for every site.
    place: &'a [Line],
    name: String,
    /// The name of our group. Two sites can have different servers under the same name.
    group: String,
    servers: Vec<Target>,
    /// The cookie that keeps a visitor on one server.
    sticky: Option<String>,
    /// What stands behind the servers about times and connections. Here that belongs to the application.
    keys: Vec<Word>,
}

/// All that is said about one balancer.
struct Parts<'a> {
    place: &'a [Line],
    name: String,
    /// The first line that names it.
    line: &'a Line,
    servers: Vec<(&'a Line, &'a [Word])>,
    settings: Vec<&'a Word>,
}

/// Splits `balancer://Shop/path`. Apache does not tell capital letters from small ones in the name.
pub(super) fn balancer(text: &str) -> Option<(String, &str)> {
    const SCHEME: &str = "balancer://";
    let (scheme, rest) = text.split_at_checked(SCHEME.len())?;
    let (name, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    (scheme.eq_ignore_ascii_case(SCHEME) && !name.is_empty()).then(|| (name.to_ascii_lowercase(), path))
}

/// Whether a line belongs to a balancer, which `balancers` reads.
pub(super) fn is_about_one(line: &Line) -> bool {
    matches!(line.name(), "proxy" | "proxyset" | "balancermember") && line.words.get(1).is_some_and(|word| balancer(&word.text).is_some())
}

/// Splits `10.0.0.5:8080`. Without a port it is the usual one.
pub(super) fn split(host: &str, usual: u16) -> (&str, u16) {
    host.rsplit_once(':').and_then(|(name, port)| Some((name, port.parse().ok()?))).unwrap_or((host, usual))
}

/// The name of the cookie, if this line tells visitors in one which server they got.
fn cookie(line: &Line) -> Option<&str> {
    let value = line.words.iter().skip_while(|word| !word.text.eq_ignore_ascii_case("set-cookie")).nth(1)?;
    let is_usual = line.words.last().is_some_and(|last| last.text == value.text || last.text == "env=BALANCER_ROUTE_CHANGED");
    let (name, route) = value.text.split_once('=')?;
    (line.name() == "header" && is_usual && route.contains("%{BALANCER_WORKER_ROUTE}e")).then_some(name)
}

/// The line that sets this cookie, among these or in their blocks.
fn that_sets<'l>(lines: &'l [Line], name: &str) -> Option<&'l Line> {
    let inside = |line: &'l Line| that_sets(line.block.as_deref().unwrap_or_default(), name);
    lines.iter().find_map(|line| Some(line).filter(|line| cookie(line) == Some(name)).or_else(|| inside(line)))
}

/// For how many seconds browsers keep the cookie of this line. Without a word about it they forget it when they are closed.
fn seconds(line: &Line) -> Option<u32> {
    let parts = line.words.iter().flat_map(|word| word.text.split(';')).filter_map(|part| part.split_once('='));
    let mut ages = parts.filter(|(key, _)| key.trim().eq_ignore_ascii_case("max-age"));
    ages.next().and_then(|(_, age)| age.trim().parse().ok()).filter(|&age| age > 0)
}

/// The numbers of answers that an expression about `%{REQUEST_STATUS}` accepts, such as `200-299`.
fn statuses(text: &str) -> Option<Vec<String>> {
    let text = text.trim().strip_prefix('{')?.strip_suffix('}')?.trim().strip_prefix("%{REQUEST_STATUS}")?.trim();
    let (sign, value) = text.split_once(' ')?;
    let value = value.trim();
    let is_good: Box<dyn Fn(u16) -> bool> = match sign {
        "=~" | "!~" => {
            let pattern = value.strip_prefix('/')?.strip_suffix('/')?;
            let pattern = Pattern::new(pattern, false).ok()?;
            Box::new(move |status| pattern.is_match(status.to_string().as_bytes()) == (sign == "=~"))
        }
        "==" | "=" | "-eq" => {
            let number: u16 = value.trim_matches(['"', '\'']).parse().ok()?;
            Box::new(move |status| status == number)
        }
        _ => return None,
    };
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for status in (100..=599).filter(|&status| is_good(status)) {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == status => *last = status,
            _ => ranges.push((status, status)),
        }
    }
    let shown = |(first, last): (u16, u16)| if first == last { first.to_string() } else { format!("{first}-{last}") };
    (!ranges.is_empty()).then(|| ranges.into_iter().map(shown).collect())
}

fn texts(lines: &[Line]) -> Vec<Vec<&str>> {
    lines.iter().map(|line| line.words.iter().map(|word| &*word.text).collect()).collect()
}

impl Group<'_> {
    /// What leads to it, with this path behind its name. Without a server, the mistake is told at its address.
    fn target(&self, path: &str) -> Option<Target> {
        let first = self.servers.first()?;
        Some(Target {
            is_tls: first.is_tls,
            is_h2: first.is_h2,
            program: first.program,
            socket: None,
            host: self.group.clone(),
            path: format!("{}{path}", first.start()),
            own_name: first.own_name.clone().filter(|_| self.servers.len() == 1),
        })
    }
}

impl<'a> Sites<'a> {
    /// Reads all balancers, before the lines that lead to them.
    pub(super) fn balancers(&mut self, hosts: &[Host<'a>]) {
        let main = self.main;
        let mut found = self.parts(main);
        for host in hosts.iter().filter(|host| !std::ptr::eq(host.lines, main)) {
            for parts in self.parts(host.lines) {
                // A site can lead to a balancer above the sites, and say more about it.
                let above = found.iter_mut().find(|one| std::ptr::eq(one.place, main) && one.name == parts.name);
                match above.filter(|_| parts.servers.is_empty()) {
                    Some(above) => above.settings.extend(parts.settings),
                    None => found.push(parts),
                }
            }
        }
        for parts in found.into_iter().filter(|parts| !parts.servers.is_empty()) {
            let group = self.balancer(parts);
            self.groups.push(group);
        }
    }

    /// What these lines say about balancers, sorted by their names.
    fn parts(&mut self, place: &'a [Line]) -> Vec<Parts<'a>> {
        let inside = all(place, "location").flat_map(|section| all(section.block.as_deref().unwrap_or_default(), "proxypass"));
        let ways = all(place, "proxypass").map(|line| (line, 2)).chain(inside.map(|line| (line, 1)));
        let mut found: Vec<Parts<'a>> = Vec::new();
        for (line, number) in place.iter().filter(|line| is_about_one(line)).map(|line| (line, 1)).chain(ways) {
            let Some((name, _)) = line.words.get(number).and_then(|word| balancer(&word.text)) else { continue };
            let known = found.iter().position(|parts| parts.name == name).unwrap_or(found.len());
            if known == found.len() {
                found.push(Parts { place, name, line, servers: Vec::new(), settings: Vec::new() });
            }
            let (parts, rest) = (&mut found[known], &line.words[number + 1..]);
            match line.name() {
                "proxy" => {
                    let is_rule = |inner: &&Line| !matches!(inner.name(), "balancermember" | "proxyset") && cookie(inner).is_none();
                    let is_open = are_wide(line.block.iter().flatten().filter(is_rule));
                    for inner in line.block.iter().flatten() {
                        match inner.name() {
                            "balancermember" => parts.servers.push((inner, &inner.words[1..])),
                            "proxyset" => parts.settings.extend(&inner.words[1..]),
                            _ if is_open || cookie(inner).is_some() => {}
                            _ => {
                                let text = format!("\"{}\" stands in a balancer, and a group has no line for that", self.shown(inner));
                                self.once(inner.at(), text, Some("Write it into the <Location> that leads to the balancer"));
                            }
                        }
                    }
                }
                "balancermember" => parts.servers.push((line, rest)),
                _ => parts.settings.extend(rest),
            }
        }
        found
    }

    /// Writes a balancer as a group.
    fn balancer(&mut self, parts: Parts<'a>) -> Group<'a> {
        let (place, line) = (parts.place, parts.line);
        let mut group = Group { place, group: parts.name.clone(), name: parts.name, servers: Vec::new(), sticky: None, keys: Vec::new() };
        let mut block = Vec::new();
        let mut times = None;
        let mut check: Option<Option<Line>> = None;
        for (line, words) in parts.servers {
            let Some(target) = self.target(line, words.first()) else { continue };
            let kind = |target: &Target| (target.is_tls, target.is_h2, target.program, target.start().to_owned());
            if group.servers.first().is_some_and(|first| kind(first) != kind(&target)) {
                let text = format!("\"{}\" has another scheme or path than the first server of its balancer", self.shown(line));
                let fix = "Give all of them the same scheme and path, such as http://10.0.0.5:8080/shop and http://10.0.0.6:8080/shop";
                self.once(line.at(), text, Some(fix));
            }
            if target.path.ends_with('/') {
                let text = "has a slash at its end, so Apache asks for addresses with one too many. jetgate does not";
                self.once(line.at(), format!("\"{}\" {text}", self.shown(line)), None);
            }
            let own = self.server(line, words, &target, &mut group.keys, &mut block);
            if *times.get_or_insert_with(|| own.clone()) != own {
                let text = format!("\"{}\" has other times than the first server of its balancer", self.shown(line));
                self.once(line.at(), text, Some("Write the same timeout= and connectiontimeout= behind every BalancerMember"));
            }
            let own = self.check(line, words, target.start(), place);
            let says = |line: &Option<Line>| texts(line.as_slice()).concat().join(" ");
            if says(check.get_or_insert_with(|| own.clone())) != says(&own) {
                let text = format!("\"{}\" is checked in another way than the first server of its balancer", self.shown(line));
                self.once(line.at(), text, Some("Write the same hcmethod=, hcuri= and hcinterval= behind every BalancerMember"));
            }
            group.servers.push(target);
        }
        block.extend(check.flatten());
        let (mut pick, mut sticky) = (None, None);
        for key in parts.settings {
            let (name, value) = key.text.split_once('=').unwrap_or((&key.text, ""));
            let different = match (&*name.to_ascii_lowercase(), &*value.to_ascii_lowercase()) {
                ("lbmethod", "byrequests") => {
                    pick = None;
                    continue;
                }
                ("lbmethod", "bybusyness") => {
                    pick = Some(make(line, "pick", vec![word(key, "least-busy")]));
                    continue;
                }
                ("lbmethod", "bytraffic") => {
                    pick = None;
                    "counts bytes. jetgate counts requests, and every server gets its share of them"
                }
                ("lbmethod", _) => {
                    let fix =
                        "Write lbmethod=byrequests, and the servers take turns, or lbmethod=bybusyness, and the least busy one is next";
                    self.once(key.at, format!("jetgate has no way to pick a server like \"{}\"", key.text), Some(fix));
                    continue;
                }
                ("stickysession", _) => {
                    sticky = Some(key);
                    continue;
                }
                ("nofailover", "off") => continue,
                ("nofailover", _) => "ends a session together with its server. jetgate sends the visitor to another server",
                ("timeout", _) => {
                    "is the time to wait for a free server, and here nobody waits for one. \
                     The time for an answer stands behind each BalancerMember, or in ProxyTimeout"
                }
                ("maxattempts", _) => "limits how many servers are asked. jetgate asks the next one until one answers or none is left",
                ("failonstatus", _) => {
                    "gives a server a pause after such an answer. jetgate passes the answer on. \
                     In our own language this line asks the next server instead: retry failure timeout 503"
                }
                _ => {
                    group.keys.push(key.clone());
                    continue;
                }
            };
            self.once(key.at, format!("\"{}\" {different}", key.text), None);
        }
        block.extend(pick);
        if let Some(key) = sticky {
            let name = key.text.split(['=', '|']).nth(1).unwrap_or_default();
            if let Some(cookie) = that_sets(self.main, name) {
                let age = seconds(cookie).map(|age| word(key, format!("{age}s")));
                block.push(make(line, "sticky", [Some(word(key, name)), age].into_iter().flatten().collect()));
                group.sticky = Some(name.to_owned());
            } else {
                let text = format!("\"{}\" goes by a cookie of the application, and jetgate finds no server in it", key.text);
                let fix = format!(
                    "Write stickysession=ROUTEID, and into the site: Header add Set-Cookie \"ROUTEID=.%{{BALANCER_WORKER_ROUTE}}e; path=/\" \
                     env=BALANCER_ROUTE_CHANGED. jetgate sets that cookie then. In our own language, \"pick by {{cookie.{name}}}\" in the \
                     group keeps one session on one server"
                );
                self.once(key.at, text, Some(&fix));
            }
        }
        let mut number = 1;
        while let Some(known) = self.maps.iter().find(|line| line.name() == "group" && line.words[1].text == group.group) {
            if texts(known.block.as_deref().unwrap_or_default()) == texts(&block) {
                return group;
            }
            number += 1;
            group.group = format!("{}-{number}", group.name);
        }
        self.maps.push(make(line, "group", vec![word(&line.words[0], &*group.group)]).with_block(block));
        group
    }

    /// Writes the line for one server. Gives back its times, which are the same for all servers here.
    fn server(&mut self, line: &Line, words: &[Word], target: &Target, keys: &mut Vec<Word>, block: &mut Vec<Line>) -> Vec<String> {
        let to = &words[0];
        let (host, port) = split(&target.host, target.usual_port());
        let mut out = vec![word(to, target.socket.as_ref().map_or(format!("{host}:{port}"), |socket| format!("unix:{socket}")))];
        // Apache leaves a server alone for a minute after a failure, and jetgate for ten seconds.
        let (mut pause, mut is_backup, mut is_down) = (60, false, false);
        let mut times = Vec::new();
        for key in &words[1..] {
            let (name, value) = key.text.split_once('=').unwrap_or((&key.text, ""));
            match &*name.to_ascii_lowercase() {
                "loadfactor" => match value.strip_suffix(".0").unwrap_or(value).parse::<u32>() {
                    Ok(1) => {}
                    Ok(share @ 2..=100) => out.extend([word(key, "weight"), word(key, share.to_string())]),
                    _ => {
                        let text = format!("\"{}\" is no share for a server: jetgate counts in whole numbers from 1 to 100", key.text);
                        let fix = "Write whole numbers in the same proportion behind all servers, such as loadfactor=3 and loadfactor=2 \
                            instead of 1.5 and 1";
                        self.once(key.at, text, Some(fix));
                    }
                },
                "status" => {
                    let mut is_on = true;
                    for letter in value.chars() {
                        match letter.to_ascii_uppercase() {
                            '+' | '-' => is_on = letter == '+',
                            'H' => is_backup = is_on,
                            'D' => is_down = is_on,
                            _ if !is_on => {}
                            _ => {
                                let fix = "Write status=+H for a server that only answers when no other one can, or status=+D for one \
                                    that gets no requests";
                                self.once(key.at, format!("jetgate has nothing like \"{}\" for a server", key.text), Some(fix));
                            }
                        }
                    }
                }
                "retry" => match value.parse::<u32>() {
                    Ok(seconds) => pause = seconds,
                    Err(_) => {
                        let text = format!("\"{}\" is no time for \"{}\"", key.text, self.shown(line));
                        self.once(key.at, text, Some("Write seconds, such as retry=60"));
                    }
                },
                // It only names the server in the cookie. `check` reads what begins with `hc`.
                "route" => {}
                name if name.starts_with("hc") => {}
                name => {
                    if matches!(name, "timeout" | "connectiontimeout") {
                        times.push(key.text.to_ascii_lowercase());
                    }
                    if !keys.iter().any(|one| one.text.split('=').next().is_some_and(|one| one.eq_ignore_ascii_case(name))) {
                        keys.push(key.clone());
                    }
                }
            }
        }
        if is_backup {
            out.push(word(to, "backup"));
        }
        if is_down {
            out.push(word(to, "down"));
        } else if pause != 10 {
            out.extend([word(to, "pause"), word(to, format!("{pause}s"))]);
        }
        block.push(Line { words: out, ..Line::default() });
        times.sort_unstable();
        times
    }

    /// What the server says about its health check, as a line of the group.
    fn check(&mut self, line: &Line, words: &[Word], start: &str, place: &'a [Line]) -> Option<Line> {
        let named = |name: &'static str, value: &str| {
            let mut found = [place, self.main].into_iter().flat_map(|lines| all(lines, name));
            found.find(|line| line.words.get(1).is_some_and(|word| word.text == value)).map(|line| &line.words[2..])
        };
        let split = |word: &Word| word.text.split_once('=').map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()));
        let own = |name: &str| words.iter().rev().find_map(|word| Some((word, split(word).filter(|(one, _)| one == name)?.1)));
        let template = own("hctemplate").and_then(|(_, name)| named("proxyhctemplate", &name)).unwrap_or_default();
        let find = |name: &str| {
            let above = || template.iter().rev().find_map(|word| Some((word, split(word).filter(|(one, _)| one == name)?.1)));
            own(name).or_else(above)
        };
        let (about, method) = find("hcmethod")?;
        let mut out = Vec::new();
        match &*method.to_ascii_lowercase() {
            "none" => return None,
            "tcp" => {}
            "get" | "get11" | "head" | "head11" | "options" | "options11" => {
                let path = format!("{start}{}", find("hcuri").map(|(_, uri)| uri).unwrap_or_default());
                out.push(if path.starts_with('/') { path } else { format!("/{path}") });
            }
            _ => {
                let text = format!("jetgate does not know the health check \"{}\"", about.text);
                self.once(about.at, text, Some("Write hcmethod=GET with an address such as hcuri=/health, or hcmethod=TCP"));
                return None;
            }
        }
        let is_asked = !out.is_empty();
        let every = find("hcinterval").map_or(Some("30s".to_owned()), |(_, value)| time(&value));
        let count = |name| find(name).map_or(Some(1), |(_, value)| value.parse::<u32>().ok().filter(|&number| number > 0));
        let (Some(every), Some(fails), Some(passes)) = (every, count("hcfails"), count("hcpasses")) else {
            let text = format!("\"{}\" has no right number for its health check", self.shown(line));
            self.once(line.at(), text, Some("Such as: hcinterval=10 hcpasses=2 hcfails=3"));
            return None;
        };
        out.extend(["every", &every, "fails", &fails.to_string(), "passes", &passes.to_string()].map(str::to_owned));
        if let Some((about, name)) = find("hcexpr").filter(|_| is_asked) {
            let about = about.clone();
            let says = named("proxyhcexpr", &name).map(|words| words.iter().map(|word| &*word.text).collect::<Vec<_>>().join(" "));
            match says.and_then(|says| statuses(&says)) {
                Some(all) if all == ["200-399"] => {}
                Some(all) => out.extend(["status".to_owned()].into_iter().chain(all)),
                None => {
                    let text = format!("a health check here goes by the status of the answer, and \"{}\" says something else", about.text);
                    self.once(about.at, text, Some("Write it like: ProxyHCExpr ok {%{REQUEST_STATUS} =~ /^[23]/}"));
                }
            }
        }
        if is_asked && !method.to_ascii_lowercase().starts_with("get") {
            self.once(about.at, format!("jetgate asks with GET, and not as \"{}\" says", about.text), None);
        }
        Some(make(line, "check", out.into_iter().map(|text| word(&line.words[0], text)).collect()))
    }

    /// The balancer that a site means. Its own one comes before one above the sites.
    fn group(&self, name: &str, own: &'a [Line]) -> Option<&Group<'a>> {
        [own, self.main].into_iter().find_map(|place| self.groups.iter().find(|one| std::ptr::eq(one.place, place) && one.name == name))
    }

    /// Where `balancer://shop/` leads, and what stands behind its servers.
    pub(super) fn balanced(&mut self, line: &Line, (name, path): (String, &str), own: &'a [Line]) -> Option<(Target, Vec<Word>)> {
        let Some(group) = self.group(&name, own) else {
            let text = format!("\"{}\" leads to a balancer that nobody defines", self.shown(line));
            let fix = format!("Write <Proxy balancer://{name}> with a line for each server, such as: BalancerMember http://10.0.0.5:8080");
            self.once(line.at(), text, Some(&fix));
            return None;
        };
        Some((group.target(path)?, group.keys.clone()))
    }

    /// What `balancer://shop/` stands for in `ProxyPassReverse`, and the addresses of all its servers.
    pub(super) fn reversed(&self, url: &str, own: &'a [Line]) -> Option<(Target, Vec<String>)> {
        let (name, path) = balancer(url)?;
        let group = self.group(&name, own)?;
        let target = group.target(path)?;
        let scheme = if target.is_tls { "https" } else { "http" };
        let servers = group.servers.iter().map(|one| format!("{scheme}://{}{}{path}", one.host, one.start()));
        Some((target, servers.collect()))
    }

    /// Whether a line sets the cookie that a group sets by itself.
    pub(super) fn is_sticky(&mut self, line: &Line) -> bool {
        let is_known = cookie(line).is_some_and(|name| self.groups.iter().any(|group| group.sticky.as_deref() == Some(name)));
        if is_known {
            let text = format!("jetgate sets the cookie that keeps a visitor on one server by itself, without \"{}\"", self.shown(line));
            self.once(line.at(), text, None);
        }
        is_known
    }
}
