//! The frontends of HAProxy, as sites.
use super::{
    answers::is_answer,
    binds::{Bind, Certificate},
    headers::{self, is_change},
    is_in, lists,
    logins::{ONCE, TWICE, is_login},
    paths::{Moves, is_move},
    picks::{is_pick, lead},
    replies::{cookie_flags, is_reply},
    servers::{Group, is_kept, is_of_addresses, is_on_address},
    tables::is_table,
};
use crate::{
    nginx::{Translated, make, word},
    tree::{At, Fix, Line, Problem, Word},
};

/// Where the log goes that HAProxy sends to another program.
const LOG: &str = "/var/log/jetgate/access.log";

/// One part of the file, with what its defaults say.
pub(super) struct Part<'a> {
    pub head: &'a Line,
    pub own: &'a [Line],
    defaults: Vec<&'a Line>,
}

impl<'a> Part<'a> {
    pub fn name(&self) -> &'a str {
        self.head.words.get(1).map_or("", |word| &word.text)
    }

    /// The part itself counts before its defaults, and the last line before the first.
    fn find(&self, is_it: impl Fn(&Line) -> bool) -> Option<&'a Line> {
        self.own.iter().rfind(|line| is_it(line)).or_else(|| self.defaults.iter().copied().rfind(|line| is_it(line)))
    }

    pub fn last(&self, name: &str) -> Option<&'a Line> {
        self.find(|line| line.name() == name)
    }

    /// Every line that holds here, those of the defaults first.
    pub fn lines(&self) -> impl Iterator<Item = &'a Line> {
        self.defaults.iter().copied().chain(self.own)
    }

    /// The line "option NAME", unless "no option NAME" takes it back.
    pub fn option(&self, name: &str) -> Option<&'a Line> {
        let says = |words: &[Word]| matches!(words, [option, which, ..] if option.text == "option" && which.text == name);
        self.find(|line| says(&line.words) || line.name() == "no" && says(&line.words[1..])).filter(|line| line.name() == "option")
    }

    fn is_disabled(&self) -> bool {
        self.find(|line| matches!(line.name(), "enabled" | "disabled")).is_some_and(|line| line.name() == "disabled")
    }

    pub fn timeout(&self, name: &str) -> Option<Word> {
        let line = self.find(|line| line.name() == "timeout" && line.words.get(1).is_some_and(|word| word.text == name))?;
        line.words.get(2).and_then(time)
    }

    pub fn has_log(&self) -> bool {
        let is_off = |line: &Line| line.name() == "no" && line.words.get(1).is_some_and(|word| word.text == "log");
        self.find(|line| line.name() == "log" || is_off(line)).is_some_and(|line| line.name() == "log")
    }
}

/// A time in our words. Without a unit, HAProxy counts milliseconds, and 0 is no limit.
pub(super) fn time(from: &Word) -> Option<Word> {
    let digits = from.text.find(|c: char| !c.is_ascii_digit()).unwrap_or(from.text.len());
    let number = from.text[..digits].parse::<u64>().ok().filter(|&number| number > 0)?;
    let text = match &from.text[digits..] {
        "" | "ms" if number % 1000 == 0 => format!("{}s", number / 1000),
        "" | "ms" => format!("{number}ms"),
        "us" => format!("{}ms", number.div_ceil(1000)),
        unit @ ("s" | "m" | "h" | "d") => format!("{number}{unit}"),
        _ => return None,
    };
    Some(word(from, text))
}

pub(super) fn own(part: &Line) -> &[Line] {
    part.block.as_deref().unwrap_or_default()
}

#[derive(Default)]
pub(super) struct Sites<'a> {
    /// The parts "userlist", and the names of those that a line asks.
    pub lists: Vec<&'a Line>,
    pub asked: Vec<String>,
    pub global: Vec<&'a Line>,
    pub problems: Vec<Problem>,
    /// The networks that conditions ask for.
    pub maps: Vec<Line>,
    /// What is said once, with the names of all the lines it holds for.
    notes: Vec<(&'static str, At, Vec<String>)>,
}

pub(super) fn translate(lines: &[Line]) -> Translated {
    let global = lines.iter().filter(|line| line.name() == "global").flat_map(own).collect();
    let lists = lines.iter().filter(|line| line.name() == "userlist").collect();
    let mut new = Sites { global, lists, ..Sites::default() };
    let mut parts = Vec::new();
    for head in lines {
        let defaults = new.defaults(head, lines, &parts);
        parts.push(Part { head, own: own(head), defaults });
    }
    for part in &parts {
        new.look(part);
    }
    // Requests were not checked before. The first step shows what would be refused, and refuses nothing.
    let at = Word { at: lines.first().map(Line::at).unwrap_or_default(), ..Word::default() };
    let is_front = |part: &&Part| matches!(part.head.name(), "frontend" | "listen") && !part.is_disabled();
    let mut out = Vec::new();
    // Nobody looks into connections that are only sent on.
    let has_sites = !parts.iter().filter(is_front).all(Part::is_tcp) || !parts.iter().any(|part| is_front(&part));
    if has_sites {
        let remarks = vec![
            "HAProxy did not check requests here. Now everything is checked, and what looks like an attack is".to_owned(),
            "written to the log but still let through. When the log is clean, take this line out.".to_owned(),
        ];
        out.push(Line { words: vec![word(&at, "rules"), word(&at, "watch")], block: None, remarks });
        let remarks = vec!["HAProxy takes uploads of any size. A limit such as 100MB protects the applications.".to_owned()];
        out.push(Line { words: vec![word(&at, "upload"), word(&at, "unlimited")], block: None, remarks });
    }
    let has_log = parts.iter().filter(is_front).any(|part| !part.is_tcp() && part.has_log());
    if has_log {
        out.push(Line { words: vec![word(&at, "log"), word(&at, LOG)], ..Line::default() });
    }
    let (mut groups, mut sites, mut behind) = (Vec::<Group>::new(), Vec::new(), Vec::<&Part>::new());
    let mut logins = Vec::<(&str, Line)>::new();
    'fronts: for part in parts.iter().filter(is_front) {
        if part.is_tcp() {
            sites.extend(new.passes_on(part, &parts, &mut groups, has_log));
            continue;
        }
        if !new.is_http(part) {
            continue;
        }
        let mut reader = new.reader(part, &parts);
        let mut answers = reader.answers();
        let gates = reader.gates();
        let always = answers.pop_if(|answer| answer.tests.is_empty());
        let mut choices = reader.choices(&parts, always.is_some());
        let last = match choices.pop_if(|choice| choice.tests.is_empty()) {
            Some(choice) => Some((choice.line, choice.to)),
            None if always.is_some() => None,
            None => reader.sites.leads_to(part, &parts).map(|to| (part.last("default_backend").unwrap_or(part.head), to)),
        };
        if last.is_none() && choices.is_empty() && always.is_none() && answers.is_empty() && reader.sets.is_empty() {
            continue;
        }
        let ways: Vec<(&Line, &Part)> = last.into_iter().chain(choices.iter().map(|choice| (choice.line, choice.to))).collect();
        let headers: Vec<Vec<Line>> = ways.iter().map(|(_, to)| reader.headers(to)).collect();
        let replies: Vec<Vec<Line>> = ways.iter().map(|(_, to)| reader.replies(Some(to))).collect();
        // What jetgate answers by itself stands outside of all blocks with an application.
        let own = if last.is_none() { reader.replies(None) } else { Vec::new() };
        let mut moves = Moves { usual: last.map(|(_, to)| to.name().to_owned()), steps: reader.moves(&ways) };
        let (sets, login, has_login) = (reader.sets, reader.login, !reader.logins.is_empty());
        let mut lines = Vec::new();
        for (((from, to), headers), replies) in ways.into_iter().zip(headers).zip(replies) {
            // What a backend answers by itself counts as soon as something leads there.
            if !std::ptr::eq(to, part) && !behind.iter().any(|other| std::ptr::eq(*other, to)) {
                behind.push(to);
                to.own
                    .iter()
                    .filter(|line| is_answer(line) && !is_change(line) && !is_move(line) && !is_login(line))
                    .for_each(|line| new.no_answer(line));
                logins.extend(new.login_behind(to).map(|login| (to.name(), login)));
            }
            let at = match groups.iter().position(|group| group.part == to.name()) {
                Some(at) => at,
                None if std::ptr::eq(to, part) || new.is_http(to) => {
                    let group = new.group(to, &groups);
                    groups.push(group);
                    groups.len() - 1
                }
                None => continue 'fronts,
            };
            let mut login = logins.iter().find(|(name, _)| *name == to.name() && !std::ptr::eq(to, part)).map(|(_, login)| login.clone());
            if let Some(second) = login.take_if(|_| has_login) {
                new.wrong(second.at(), TWICE, ONCE);
            }
            let common = headers::with(new.common(part, from, Some((to, &groups[at]))), headers);
            lines.push([common, replies, login.into_iter().collect()].concat());
        }
        for (name, steps) in &mut moves.steps {
            if let Some(group) = groups.iter().find(|group| group.part == *name) {
                lead(steps, group);
            }
        }
        if lines.is_empty() {
            lines.push(new.common(part, part.head, None));
        }
        // HAProxy answers with this status when no condition holds.
        let nobody = || make(part.head, "respond", vec![word(&part.head.words[0], "503")]);
        let alone = last.is_none().then(|| always.map_or_else(nobody, |answer| answer.line));
        let mut common = new.chosen(alone, lines, sets, &choices, answers, moves);
        let is_header = |line: &Line| line.name() == "header";
        let own = if common.iter().any(is_header) { Vec::new() } else { own };
        common.splice(0..0, gates.into_iter().chain(own.into_iter().filter(is_header)));
        common.extend(login);
        if has_log && !part.has_log() {
            common.push(make(part.head, "log", vec![word(&part.head.words[0], "off")]));
        }
        sites.extend(new.sites(part, &common));
    }
    for part in parts.iter().filter(|part| part.head.name() == "backend" && !groups.iter().any(|group| group.part == part.name())) {
        let leads = |line: &Line| {
            line.name() == "use_backend" && line.words.get(1).is_some_and(|word| word.text == part.name() || word.text.contains('%'))
        };
        let is_only_table = !part.own.is_empty() && part.own.iter().all(is_table);
        if !is_only_table && !parts.iter().flat_map(|part| part.own).any(leads) {
            new.note(part.head.at(), "Nothing leads to these parts", &format!("backend {}", part.name()));
        }
    }
    for head in new.lists.clone() {
        let name = head.words.get(1).map_or("", |word| &*word.text);
        if !new.asked.iter().any(|asked| asked == name) {
            new.note(head.at(), "No line asks for the names in these lists", &format!("userlist {name}"));
        }
    }
    for group in groups {
        out.push(group.line);
        out.extend(group.picks.into_iter().map(|(_, line)| line));
    }
    out.extend(new.maps);
    out.extend(sites);
    let notes = new.notes.into_iter().map(|(text, at, names)| Problem::note(at, format!("{text}: {}", names.join(", ")))).collect();
    Translated { lines: out, problems: new.problems, notes, ..Translated::default() }
}

impl<'a> Sites<'a> {
    pub fn wrong(&mut self, at: At, text: impl Into<String>, what: impl Into<String>) {
        let new = Problem::new(at, text, Fix::Do(what.into()));
        // A backend is read again for everything that leads there.
        if !self.problems.contains(&new) {
            self.problems.push(new);
        }
    }

    /// A line or a word of a line that nobody has said anything about yet.
    pub fn not_read(&mut self, at: At, name: &str, what: Option<&str>) {
        let text = format!("jetgate does not read \"{name}\" of HAProxy yet, and visitors may get something else without it");
        self.wrong(at, text, what.unwrap_or("Can visitors do without it? Then write \"# jetgate: skip\" above the line."));
    }

    pub fn note(&mut self, at: At, text: &'static str, name: &str) {
        match self.notes.iter_mut().find(|(other, ..)| *other == text) {
            Some((_, _, names)) if names.iter().any(|one| one == name) => {}
            Some((_, _, names)) => names.push(name.to_owned()),
            None => self.notes.push((text, at, vec![name.to_owned()])),
        }
    }

    pub fn global(&self, name: &str) -> Option<&'a Line> {
        self.global.iter().copied().rfind(|line| line.name() == name)
    }

    /// The lines of the defaults that a part names, or of those above it.
    fn defaults(&mut self, part: &'a Line, lines: &'a [Line], above: &[Part<'a>]) -> Vec<&'a Line> {
        let defaults = part.name() == "defaults";
        if !defaults && !matches!(part.name(), "frontend" | "backend" | "listen") {
            return Vec::new();
        }
        // "defaults from web" is anonymous. In "listen from from web" the first "from" is a name.
        let parent = match &part.words[..] {
            [_] | [_, _] if defaults => return Vec::new(),
            [_, _] => above.iter().rfind(|p| p.head.name() == "defaults"),
            [_, from, name] | [_, _, from, name] if from.text == "from" && !name.text.is_empty() && (defaults || part.words.len() == 4) => {
                let mut named = lines.iter().enumerate().filter(|(_, line)| {
                    line.name() == "defaults" && line.words.len() != 3 && line.words.get(1).is_some_and(|word| word.text == name.text)
                });
                let Some((index, _)) = named.next().filter(|(i, _)| *i < above.len()) else {
                    let what = format!("Write them above this part: defaults {}", name.text);
                    self.wrong(name.at, format!("there are no defaults with the name \"{}\" above", name.text), what);
                    return Vec::new();
                };
                if named.next().is_some() {
                    self.wrong(
                        name.at,
                        format!("more than one defaults section is named \"{}\"", name.text),
                        "Give each defaults section a different name and use the intended name after \"from\".",
                    );
                    return Vec::new();
                }
                Some(&above[index])
            }
            words => {
                let (bad, why) = match words {
                    [_, _, _, _, extra, ..] => (extra, "nothing may follow the name of the defaults section"),
                    [_, _, from] if from.text == "from" => (from, "the name of the defaults section is missing after \"from\""),
                    [_, _, other, ..] => (other, "only \"from\" and a defaults section name may follow the section name"),
                    _ => (&words[0], "this section needs a name before it can inherit defaults"),
                };
                self.wrong(bad.at, why, "Give the section a name. To inherit named defaults, add \"from\" and their name.");
                return Vec::new();
            }
        };
        parent.map_or_else(Vec::new, |parent| parent.lines().collect())
    }

    /// Says what there is to say about the lines of a part that have no word of ours.
    fn look(&mut self, part: &Part<'a>) {
        let (at, name) = (part.head.at(), part.head.name());
        if let Some((.., text)) = lists::PARTS.iter().find(|(_, names, _)| is_in(names, name)) {
            return self.note(at, text, &format!("{name} {}", part.name()));
        }
        match name {
            "global" => part.own.iter().for_each(|line| self.look_at_global(line)),
            // It is read with the line that asks for it.
            "userlist" => {}
            "defaults" | "frontend" | "backend" | "listen" => {
                let is_kept = matches!(name, "backend" | "listen") && is_kept(part.own);
                for line in part.own {
                    if is_kept && (is_on_address(line) || is_of_addresses(line)) {
                        continue;
                    }
                    if is_pick(line) && matches!(name, "backend" | "listen") && !part.is_tcp() {
                        continue;
                    }
                    if part.is_tcp() && self.look_at_tcp(line, name == "defaults") {
                        continue;
                    }
                    let is_front = matches!(name, "frontend" | "listen");
                    let is_flag = name != "defaults" && cookie_flags(line).is_some();
                    // These are read with the site.
                    if is_front && line.name() == "tcp-request" || is_table(line) || is_flag {
                        continue;
                    }
                    let is_own = is_answer(line) && line.name() != "monitor-uri";
                    if name == "defaults" && (is_own || is_reply(line)) {
                        // A frontend reads its own ones, and those of a backend count when something leads there.
                        self.no_answer(line);
                    } else if !is_answer(line) {
                        self.look_at(line);
                    }
                }
                self.look_for_unasked(part);
            }
            _ => {
                let what = lists::LATER.iter().find(|(_, names, _)| is_in(names, name));
                self.not_read(at, name, what.map(|(.., what)| *what));
            }
        }
    }

    fn look_at_global(&mut self, line: &'a Line) {
        let (at, name) = (line.at(), line.name());
        match name {
            "ca-base" | "crt-base" | "log" | "presetenv" | "setenv" | "ssl-default-bind-options" | "ssl-server-verify" => {}
            "maxconn" => self.note(at, lists::CONNECTIONS, name),
            "stats" => self.note(at, lists::NUMBERS, name),
            "log-send-hostname" | "log-tag" => self.note(at, lists::LOG, name),
            _ if name.starts_with("ssl-") || name.starts_with("tune.ssl.") => self.note(at, lists::TLS, name),
            _ if name.starts_with("lua-") => self.not_read(at, name, None),
            _ => self.note(at, lists::PROGRAM, name),
        }
    }

    fn look_at(&mut self, line: &'a Line) {
        let is_no = matches!(line.name(), "no" | "default");
        let mut words = line.words.iter().skip(usize::from(is_no)).map(|word| &*word.text);
        let (first, second) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let has_kind = matches!(first, "option" | "timeout" | "http-check" | "http-response" | "http-after-response");
        let (kind, name) = if has_kind { (first, second) } else { ("", first) };
        let is_it = |of: &str, names: &str| of == kind && is_in(names, name);
        // What is switched off is off here as well.
        if is_no {
            return;
        }
        if lists::DONE.iter().any(|(of, names)| is_it(of, names)) {
            if first == "retry-on" {
                if let Err((at, why)) = retry_reasons(line) {
                    self.wrong(at, why, "Write retry-on conn-failure 503 to try another server, or retry-on none to try only once.");
                } else if let Some(reason) = line.words.iter().find(|word| word.text == "0rtt-rejected") {
                    self.note(reason.at, "jetgate leaves out this retry condition", "0rtt-rejected");
                }
            }
            if first == "retries" && attempts(line).is_none() {
                self.wrong(
                    line.at(),
                    format!("\"retries\" needs one whole number from 0 to {} after it", u32::MAX - 1),
                    "Write retries 2 for two more attempts, or retries 0 to try only once.",
                );
            }
            if kind == "timeout" && line.words.get(2).and_then(time).is_none() {
                self.wrong(
                    line.at(),
                    format!("\"timeout {name}\" needs a positive time. HAProxy's 0 means no limit, which jetgate cannot set here"),
                    format!("Choose a time long enough for this application, for example \"timeout {name} 10m\"."),
                );
            }
            return;
        }
        let whole = if has_kind { format!("{kind} {name}") } else { name.to_owned() };
        if let Some((.., text)) = lists::NOTES.iter().find(|(of, names, _)| is_it(of, names)) {
            return self.note(line.at(), text, &whole);
        }
        // Debian names the pages that HAProxy brings along.
        if name == "errorfile" && line.words.last().is_some_and(|word| word.text.starts_with("/etc/haproxy/errors/")) {
            return self.note(line.at(), lists::ERRORS, name);
        }
        if is_it("", lists::GONE) {
            return self.wrong(line.at(), format!("HAProxy itself has not read \"{name}\" since its version 2.1"), lists::NEWER);
        }
        // The line of the reader, where a frontend can have it.
        let said: Vec<_> = line.words.iter().skip(2).map(|word| &*word.text).collect();
        if let ("tcp-request", ["reject", when @ ("if" | "unless"), "{", "src", nets @ .., "}"]) = (name, &said[..])
            && !nets.contains(&"}")
        {
            let not = if *when == "unless" { "!" } else { "" };
            let what = format!(
                "Write it into each frontend that leads here: tcp-request connection reject if {not}{{ src {} }}. It counts there for all \
                 backends of that frontend.",
                nets.join(" ")
            );
            return self.not_read(line.at(), &whole, Some(&what));
        }
        let what = lists::LATER.iter().find(|(of, names, _)| is_it(of, names));
        self.not_read(line.at(), &whole, what.map(|(.., what)| *what));
    }

    fn is_http(&mut self, part: &Part<'a>) -> bool {
        let mode = part.last("mode");
        let is_http = mode.and_then(|line| line.words.get(1)).is_some_and(|word| word.text == "http");
        if !is_http {
            let own = mode.filter(|line| part.own.iter().any(|own| std::ptr::eq(own, *line)));
            let text = "requests of a website cannot go to a part with another mode";
            let what = "Write \"mode http\" into it. A part with \"mode tcp\" needs a frontend with \"mode tcp\".";
            self.wrong(own.unwrap_or(part.head).at(), text, what);
        }
        is_http
    }

    /// The part with the servers that requests go to.
    pub fn leads_to<'p>(&mut self, part: &'p Part<'a>, parts: &'p [Part<'a>]) -> Option<&'p Part<'a>> {
        let Some(line) = part.last("default_backend") else {
            if part.own.iter().any(|line| line.name() == "server") {
                return Some(part);
            }
            // Other lines may answer, or a page with the numbers of HAProxy.
            let answers = " http-request monitor-uri redirect stats use_backend ";
            if !part.lines().any(|line| is_in(answers, line.name())) {
                let what = "Name the part with the servers: default_backend shop";
                self.wrong(part.head.at(), "nobody answers the requests that come here", what);
            }
            return None;
        };
        self.part_named(line.words.get(1)?, parts)
    }

    /// The part with this name that has servers.
    pub fn part_named<'p>(&mut self, name: &Word, parts: &'p [Part<'a>]) -> Option<&'p Part<'a>> {
        let found = parts.iter().find(|part| matches!(part.head.name(), "backend" | "listen") && part.name() == name.text);
        if found.is_some_and(Part::is_disabled) {
            self.wrong(
                name.at,
                format!("this route leads to the disabled backend \"{}\"", name.text),
                "Choose an active backend or remove this route. To resume service there, write \"enabled\" in that backend.",
            );
            return None;
        }
        if found.is_none() {
            let what = format!("Write this part, with the servers in it: backend {}", name.text);
            self.wrong(name.at, format!("there is no part \"backend {}\"", name.text), what);
        }
        found
    }

    /// What holds for every name of a frontend, when its requests go to this part.
    fn common(&mut self, part: &Part<'a>, from: &Line, to: Option<(&Part<'a>, &Group)>) -> Vec<Line> {
        let mut out = Vec::new();
        if let Some((_, group)) = to {
            let app = format!("{}{}", group.scheme, group.name);
            out.push(make(from, "app", vec![word(&from.words[0], app)]));
            out.extend(group.way.iter().cloned());
        }
        let to = to.map(|(to, _)| to);
        let times = [
            (to, "connect", "connect"),
            (to, "server", "answer"),
            (to, "tunnel", "websocket"),
            (Some(part), "http-request", "head"),
            (Some(part), "client", "body"),
            (Some(part), "client", "send"),
            (Some(part), "http-keep-alive", "idle"),
        ];
        for (part, theirs, ours) in times {
            if let Some(time) = part.and_then(|part| part.timeout(theirs)) {
                out.push(Line { words: vec![word(&time, "timeout"), word(&time, ours), time], ..Line::default() });
            }
        }
        out.extend(to.and_then(|to| retry(to)));
        let Some(line) = to.and_then(|to| to.option("forwardfor")).or_else(|| part.option("forwardfor")) else { return out };
        let mut words = line.words.iter().skip(2);
        while let Some(option) = words.next() {
            match (&*option.text, words.clone().next()) {
                ("except", Some(net)) => {
                    let from = ["from", "X-Forwarded-For"].map(|text| word(net, text));
                    out.push(make(line, "trust", [net.clone()].into_iter().chain(from).collect()));
                }
                ("header", Some(name)) if !name.text.eq_ignore_ascii_case("x-forwarded-for") => {
                    out.push(make(line, "app-header", vec![name.clone(), word(name, "{client}")]));
                }
                ("if-none", _) => {
                    let text = "with \"if-none\" everybody can say which address they come from";
                    let what = "Name the servers in front that may say it: option forwardfor except 10.0.0.0/8";
                    self.wrong(option.at, text, what);
                }
                _ => {}
            }
        }
        out
    }

    /// One site for all names, and one for the names of each further certificate.
    fn sites(&mut self, part: &Part<'a>, common: &[Line]) -> Vec<Line> {
        let binds: Vec<Bind> = part.lines().filter(|line| line.name() == "bind").filter_map(|line| self.bind(line)).collect();
        if !part.lines().any(|line| line.name() == "bind") {
            self.wrong(part.head.at(), "this part hears on no address", "Write one into it, such as bind :80");
        }
        let mut sets = Vec::<Bind>::new();
        for bind in binds {
            // Addresses with the same certificates share their sites, and one without any joins the first.
            let is_same = |set: &&mut Bind| set.files().is_empty() || bind.files().is_empty() || set.files() == bind.files();
            match sets.iter_mut().find(is_same) {
                Some(set) => set.join(bind),
                None => sets.push(bind),
            }
        }
        let mut out = Vec::new();
        for set in sets {
            // The first certificate is also for those who ask for a name that no other one has.
            let mut sites = Vec::<(Vec<String>, Vec<Certificate>)>::new();
            for certificate in set.certificates {
                if let Some((_, same)) = sites.iter_mut().find(|(names, _)| !names.is_empty() && *names == certificate.names) {
                    same.push(certificate);
                    continue;
                }
                if certificate.names.is_empty() && !sites.is_empty() {
                    let text = format!("nobody can see here for which names {} is", certificate.file.text);
                    let what =
                        "Check the file on the machine that has it, as somebody who may read it, or write the names into a crt-list.";
                    self.wrong(certificate.file.at, text, what);
                    continue;
                }
                let is_new = |name: &&String| !sites.iter().any(|(names, _)| names.contains(name));
                let names: Vec<String> = certificate.names.iter().filter(is_new).cloned().collect();
                if !names.is_empty() || sites.is_empty() {
                    sites.push((names, vec![certificate]));
                }
            }
            if sites.is_empty() {
                sites.push(Default::default());
            }
            for (number, (names, certificates)) in sites.into_iter().enumerate() {
                let names = if number == 0 { vec!["*".to_owned()] } else { names };
                let name = |(at, name)| Word { comma: at + 1 < names.len(), ..word(&part.head.words[0], name) };
                let words = names.iter().enumerate().map(name).collect();
                let certificates = certificates.iter().map(Certificate::line);
                let block = set.listens.iter().cloned().chain(certificates).chain(set.rules.clone()).chain(common.iter().cloned());
                out.push(Line { words, block: Some(block.collect()), ..Line::default() });
            }
        }
        out
    }
}

/// HAProxy counts the attempts after the first. jetgate counts them all.
fn attempts(line: &Line) -> Option<(&Word, u32)> {
    let [_, count] = line.words.as_slice() else { return None };
    Some((count, count.text.parse::<u32>().ok()?.checked_add(1)?))
}

/// Check the words of HAProxy before writing a jetgate line. The two have different names for the same failures.
fn retry_reasons(line: &Line) -> Result<Vec<Word>, (At, String)> {
    let reasons = &line.words[1..];
    if reasons.is_empty() {
        return Err((line.at(), "\"retry-on\" needs at least one condition".to_owned()));
    }
    let mut words = Vec::<Word>::new();
    for reason in reasons {
        let ours: &[&str] = match &*reason.text {
            "none" if reasons.len() == 1 => &[],
            "none" => return Err((reason.at, "\"none\" must stand alone after \"retry-on\"".to_owned())),
            "conn-failure" | "empty-response" | "junk-response" => &["failure"],
            "response-timeout" => &["timeout"],
            "all-retryable-errors" => &["failure", "timeout", "500", "502", "503", "504"],
            "0rtt-rejected" => &[],
            code @ ("401" | "403" | "404" | "408" | "421" | "425" | "429" | "500" | "501" | "502" | "503" | "504") => &[code],
            other => return Err((reason.at, format!("\"retry-on\" does not accept \"{other}\""))),
        };
        for text in ours {
            if !words.iter().any(|word| word.text == *text) {
                words.push(word(reason, *text));
            }
        }
    }
    Ok(words)
}

/// When a request goes to another server.
fn retry(to: &Part) -> Option<Line> {
    let retries = to.last("retries");
    let tries = retries.and_then(attempts);
    let reasons = to.last("retry-on");
    let line = reasons.or(retries)?;
    let mut words = match reasons {
        Some(reasons) => retry_reasons(reasons).ok()?,
        None => vec![word(&line.words[0], "failure")],
    };
    if words.is_empty() || matches!(tries, Some((_, 1))) {
        return Some(make(line, "retry", vec![word(&line.words[0], "off")]));
    }
    words.extend(tries.into_iter().flat_map(|(from, tries)| [word(from, "tries"), word(from, tries.to_string())]));
    Some(make(line, "retry", words))
}
