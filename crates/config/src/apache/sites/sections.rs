//! What Apache says about folders, file names and addresses.
//!
//! Apache adds up all sections that fit. jetgate picks one block. So every block with a path holds the result for its
//! addresses, and the blocks for file names stand in each of them: no file gets past a rule because another block won.
use super::folders::{Folders, Reach};
use super::{
    Line, Sites, Word, is_in, last, limits,
    logins::{self, How, Login},
    make,
    marks::{Asker, When, goes_by, is_set},
    parts::{self, About},
    paths::block,
    php::{self, Says},
    usual, word,
};
use crate::apache::htaccess;
use plain::named::From;
use std::{
    cell::Cell,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::Path,
};

/// The settings that a section may hold like a site.
const SETTINGS: &str = " header requestheader expiresactive expiresdefault expiresbytype limitrequestbody dav addtype adddefaultcharset \
    directoryindex errordocument addoutputfilterbytype addoutputfilter setoutputfilter setenv setenvif setenvifnocase browsermatch browsermatchnocase \
    unsetenv passenv ";

/// What a rule asks about a visitor. The flag turns it around.
#[derive(Clone, PartialEq)]
pub(super) enum Ask {
    /// Whether one of our values is there.
    Value(String, bool),
    /// Whether the address is one of these.
    Address(Vec<String>, bool),
    /// Whether one of our values, such as the method, is one of these.
    Is(String, Vec<String>, bool),
}

impl Ask {
    /// Whether this is so each time when all of `asks` is so.
    fn follows(&self, asks: &[Self]) -> bool {
        let has_all = |some: &[String], all: &[String]| some.iter().all(|one| all.contains(one));
        asks.iter().any(|ask| match (ask, self) {
            (Self::Is(one, few, false), Self::Is(two, many, false)) => one == two && has_all(few, many),
            (Self::Is(one, many, true), Self::Is(two, few, true)) => one == two && has_all(few, many),
            _ => ask == self,
        })
    }
}

/// Who gets in: nobody of `not`, if there is a list only those of `only`, and nobody for whom all of one list in `out` is so.
#[derive(Clone, Default, PartialEq)]
pub(super) struct Who {
    not: Vec<String>,
    only: Option<Vec<String>>,
    out: Vec<Vec<Ask>>,
    /// Who has to log in as well, or may do that instead.
    pub(super) login: Option<Login>,
    /// Our lines cannot say it.
    pub(super) is_mixed: bool,
}

impl Who {
    pub(super) fn nobody() -> Self {
        Self { only: Some(Vec::new()), ..Self::default() }
    }

    pub(super) fn is_nobody(&self) -> bool {
        !self.is_mixed && self.only.as_ref().is_some_and(Vec::is_empty)
    }

    /// Whether it goes by more than addresses.
    pub(super) fn has_conditions(&self) -> bool {
        !self.out.is_empty()
    }

    /// Everything that keeps somebody out, each time a list of what has to be so together.
    pub(super) fn reasons(self) -> Vec<Vec<Ask>> {
        let mut out = self.out;
        out.extend((!self.not.is_empty()).then(|| vec![Ask::Address(self.not, false)]));
        out.extend(self.only.map(|only| vec![Ask::Address(only, true)]));
        out
    }

    /// The way back. A list that only asks for an address is a line `deny` or `allow`.
    pub(super) fn of(reasons: Vec<Vec<Ask>>) -> Self {
        let mut who = Self::default();
        for reason in reasons {
            match &reason[..] {
                [Ask::Address(nets, false)] => who.not.extend(nets.iter().cloned()),
                [Ask::Address(nets, true)] if who.only.as_ref().is_none_or(|only| only == nets) => who.only = Some(nets.clone()),
                _ if who.out.contains(&reason) => {}
                _ => who.out.push(reason),
            }
        }
        who
    }

    /// Those that one of the two lets in: a reason of each has to keep somebody out.
    pub(super) fn or(self, other: Self) -> Self {
        if self.is_mixed || other.is_mixed {
            return Self::mixed();
        }
        if self.is_nobody() || other.is_nobody() {
            return if self.is_nobody() { other } else { self };
        }
        if self.login.is_some() || other.login.is_some() {
            return self.or_login(other);
        }
        let others = other.reasons();
        Self::of(self.reasons().iter().flat_map(|one| others.iter().map(|other| together(one, other))).collect())
    }

    /// Those that both let in.
    pub(super) fn and(self, other: Self) -> Self {
        if self.is_mixed || other.is_mixed {
            return Self::mixed();
        }
        if self.is_nobody() || other.is_nobody() {
            return Self::nobody();
        }
        if self.login.is_some() || other.login.is_some() {
            return self.and_login(other);
        }
        Self::of([self.reasons(), other.reasons()].concat())
    }

    /// Those that this keeps out.
    fn turned(self) -> Self {
        if self.is_mixed || self.login.is_some() {
            return Self::mixed();
        }
        if self.is_nobody() {
            return Self::default();
        }
        let turn = |ask| match ask {
            Ask::Value(value, is_not) => vec![Ask::Value(value, !is_not)],
            Ask::Address(nets, is_not) => vec![Ask::Address(nets, !is_not)],
            Ask::Is(value, all, is_not) => vec![Ask::Is(value, all, !is_not)],
        };
        let one = |reason: Vec<Ask>| Self::of(reason.into_iter().map(turn).collect());
        self.reasons().into_iter().map(one).fold(Self::nobody(), Self::or)
    }

    /// The addresses. What is in `out` needs an `if`.
    fn lines(&self, from: &Line) -> Vec<Line> {
        let line = |name: &str, nets: &[String]| make(from, name, nets.iter().map(|net| word(&from.words[0], net)).collect());
        let all = ["all".to_owned()];
        match &self.only {
            Some(only) if only.is_empty() => vec![line("deny", &all)],
            None if self.not.is_empty() => vec![line("allow", &all)],
            only => {
                let not = (!self.not.is_empty()).then(|| line("deny", &self.not));
                // Only an address that a line lets in is enough without a login.
                let others = (only.is_none() && self.is_either()).then(|| line("allow", &all));
                not.into_iter().chain(only.as_ref().map(|only| line("allow", only))).chain(others).collect()
            }
        }
    }
}

/// Two lists as one. Whoever is in neither of two lists of addresses is not in both as one.
fn together(one: &[Ask], other: &[Ask]) -> Vec<Ask> {
    let mut out = one.to_vec();
    for ask in other {
        if let Ask::Address(more, true) = ask
            && let Some(Ask::Address(all, _)) = out.iter_mut().find(|one| matches!(one, Ask::Address(_, true)))
        {
            all.extend(more.iter().cloned());
        } else if !out.contains(ask) {
            out.push(ask.clone());
        }
    }
    out
}

/// `10.1` and `10.1.0.0/255.255.0.0` are both `10.1.0.0/16`.
pub(super) fn net(text: &str) -> Option<String> {
    let (address, mask) = text.split_once('/').map_or((text, None), |(address, mask)| (address, Some(mask)));
    if let Ok(six) = address.parse::<Ipv6Addr>() {
        let Some(mask) = mask else { return Some(six.to_string()) };
        return mask.parse::<u8>().ok().filter(|bits| *bits <= 128).map(|bits| format!("{six}/{bits}"));
    }
    let parts: Vec<u8> = address.trim_end_matches('.').split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
    let mut four = [0; 4];
    four.get_mut(..parts.len())?.copy_from_slice(&parts);
    let bits = match mask {
        None => u32::try_from(parts.len()).ok()? * 8,
        Some(mask) if mask.contains('.') => {
            let mask = u32::from(mask.parse::<Ipv4Addr>().ok()?);
            (mask.leading_ones() == mask.count_ones()).then_some(mask.count_ones())?
        }
        Some(bits) => bits.parse().ok().filter(|bits| *bits <= 32)?,
    };
    let start = Ipv4Addr::from(u32::from(Ipv4Addr::from(four)) & u32::MAX.checked_shl(32 - bits).unwrap_or(0));
    Some(if bits == 32 { start.to_string() } else { format!("{start}/{bits}") })
}

enum Place {
    /// A folder on the disk and all below it.
    Folder(String),
    /// An address and all below it. The site itself is empty.
    Address(String),
    /// A pattern for addresses, in our words. It may only hold in a folder.
    Pattern(Vec<Word>, Option<String>),
    /// A pattern for folders on the disk.
    Folders(Folders),
}

pub(super) struct Section<'a> {
    line: &'a Line,
    place: Place,
    /// Later ones win: folders by their length, then names of files, then addresses.
    rank: (u8, usize),
    /// `Require`, and `Order` with its lines. Both have to agree.
    new: Option<Who>,
    old: Option<Who>,
    /// The line that keeps visitors out. With several of them it is not known which one did, so it is that of the section.
    asks: Option<&'a Line>,
    /// `Satisfy Any`, which belongs to `Order` and its lines: one of both is enough.
    any: bool,
    /// How somebody logs in.
    how: Vec<&'a Line>,
    /// `AllowMethods`. An empty list allows all.
    methods: Option<Vec<String>>,
    /// `SSLRequireSSL`, which no inner section can lift.
    needs_tls: bool,
    list: Option<bool>,
    /// Whether pages may have parts, and whether these pages have them. Both have to be so.
    may_fill: Option<bool>,
    fills: Option<bool>,
    links: Links,
    lines: Vec<Line>,
    is_used: Cell<bool>,
}

/// What two options say about links: whether links are followed, and whether only those to files of the same user.
#[derive(Clone, Copy, Default)]
struct Links {
    follows: Option<bool>,
    of_owner: Option<bool>,
}

impl Links {
    fn or(self, other: Self) -> Self {
        Self { follows: self.follows.or(other.follows), of_owner: self.of_owner.or(other.of_owner) }
    }

    /// The word of our line `links`. Without any option Apache follows them.
    fn word(self) -> &'static str {
        match (self.of_owner, self.follows) {
            (Some(true), _) => "same-owner",
            (_, Some(false)) => "off",
            _ => "on",
        }
    }
}

/// What holds for some addresses after all sections are added up.
#[derive(Clone, Default)]
struct State<'a> {
    new: Option<Who>,
    old: Option<Who>,
    any: bool,
    how: How<'a>,
    methods: Vec<String>,
    needs_tls: bool,
    list: bool,
    may_fill: bool,
    fills: bool,
    links: Links,
    /// The folder below which links do not count without more.
    links_from: String,
    /// The same as the words of our line. Nothing if all links are followed.
    links_line: Vec<String>,
    /// The last section with a rule about visitors.
    rule: Option<&'a Line>,
    asks: Option<&'a Line>,
    lines: Vec<Line>,
}

/// The one line among these that can keep somebody out, also if it stands in a group.
fn only_one<'a>(lines: &mut dyn Iterator<Item = &'a Line>) -> Option<&'a Line> {
    fn find<'a>(line: &'a Line, all: &mut Vec<&'a Line>) {
        let is_open = line.words.last().is_some_and(|word| word.text.eq_ignore_ascii_case("granted"));
        match &line.block {
            Some(lines) => lines.iter().for_each(|line| find(line, all)),
            None if is_open || matches!(line.name(), "order" | "satisfy") => {}
            None => all.push(line),
        }
    }
    let mut all = Vec::new();
    lines.for_each(|line| find(line, &mut all));
    if let [one] = all[..] { Some(one) } else { None }
}

impl<'a> State<'a> {
    /// `folder` is the one on the disk that these addresses lead to.
    fn add(&mut self, section: &Section<'a>, folder: &str) {
        section.is_used.set(true);
        self.rule = section.new.as_ref().or(section.old.as_ref()).map(|_| section.line).or(self.rule);
        self.asks = section.asks.or(self.asks);
        self.new = section.new.clone().or(self.new.take());
        self.any = if section.old.is_some() { section.any } else { self.any };
        self.how.extend(section.how.iter().map(|&line| (line.name(), line)));
        self.old = section.old.clone().or(self.old.take());
        self.methods = section.methods.clone().unwrap_or(std::mem::take(&mut self.methods));
        self.needs_tls |= section.needs_tls;
        self.list = section.list.unwrap_or(self.list);
        self.may_fill = section.may_fill.unwrap_or(self.may_fill);
        self.fills = section.fills.unwrap_or(self.fills);
        let before = self.links.word();
        let links = section.links.or(self.links);
        let here = folder.trim_end_matches('/').match_indices('/').nth(section.rank.1 / 2).map_or(folder, |(at, _)| &folder[..at]);
        // A link counts by what is said around it. So no line for a folder behind a link that is not followed opens it. No pattern does
        // either, because Apache looks at those after the links, and behind a `*` below this folder there may be a link.
        let is_unknown = section.rank.0 == 1 || folder.trim_end_matches('/').matches('/').count() < section.rank.1 / 2;
        let is_shut = before != "on" && links.word() != before && (is_unknown || has_link(&self.links_from, here, before));
        if !is_shut {
            self.links = links;
        }
        // For the same reason the outermost of these folders stays.
        if before == "on" {
            self.links_from = here.to_owned();
        }
        self.lines.retain(|line| !section.lines.iter().any(|new| kind(new) == kind(line)));
        self.lines.extend(section.lines.iter().cloned());
    }

    /// Writes down which links count. `base` is the folder of the block, and a line without a folder means that one.
    fn settle_links(&mut self, base: &str) {
        let word = self.links.word();
        let from = if self.links_from.is_empty() { "/" } else { &*self.links_from };
        self.links_line = match word {
            "on" => Vec::new(),
            _ if from == base => vec![word.to_owned()],
            _ => vec![word.to_owned(), "from".to_owned(), crate::value::plain(from)],
        };
    }

    fn who(&self) -> Who {
        let mut old = self.old.clone();
        if self.needs_tls {
            let plain = Ask::Is("{scheme}".to_owned(), vec!["http".to_owned()], false);
            old = Some(old.unwrap_or_default().and(Who { out: vec![vec![plain]], ..Who::default() }));
        }
        match (self.new.clone(), old) {
            (Some(new), Some(old)) if self.any => old.or(new),
            (new, old) => new.unwrap_or_default().and(old.unwrap_or_default()),
        }
    }
}

/// An address with all below it that gets a block.
struct Node {
    url: String,
    folder: Option<String>,
    /// What the alias says.
    lines: Vec<Line>,
    /// Only this address, or also the address without the slash.
    is_exact: bool,
    has_twin: bool,
    /// The block of the alias that sends people to the address with the slash.
    way: Option<Line>,
}

fn kind(line: &Line) -> String {
    let many = is_in(" header app-header errors type php-value php-admin ", line.name());
    line.words.iter().take(if many { 2 } else { 1 }).map(|word| word.text.to_ascii_lowercase()).collect::<Vec<_>>().join(" ")
}

fn text(lines: &[Line]) -> String {
    let one = |line: &Line| {
        let words: Vec<_> = line.words.iter().map(|word| &*word.text).collect();
        format!("{}{{{}}}", words.join(" "), line.block.as_deref().map(text).unwrap_or_default())
    };
    lines.iter().map(one).collect::<Vec<_>>().join("\n")
}

/// What follows `start` in a path, if the path is `start` or below it.
fn below<'t>(path: &'t str, start: &str) -> Option<&'t str> {
    path.strip_prefix(start.trim_end_matches('/')).filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Makes sure that this address has a block.
fn add(nodes: &mut Vec<Node>, url: &str, folder: Option<String>, has_twin: bool) {
    let url = url.trim_end_matches('/');
    let has_exact = nodes.iter().any(|node| node.is_exact && node.url == url);
    match nodes.iter_mut().find(|node| node.url == url) {
        Some(node) => node.has_twin |= has_twin && !has_exact && node.way.is_none(),
        None => nodes.push(Node { url: url.to_owned(), folder, lines: Vec::new(), is_exact: false, has_twin, way: None }),
    }
}

/// Our line for a page that Apache makes itself.
pub(super) fn page(line: &Line) -> Option<Line> {
    let words = match line.words.get(1).map(|word| word.text.to_ascii_lowercase()).as_deref() {
        Some("server-status") => ["metrics", ""],
        Some("server-info") => ["respond", "404"],
        _ => return None,
    };
    let more = words[1..].iter().filter(|text| !text.is_empty()).map(|text| word(&line.words[1], *text)).collect();
    (line.name() == "sethandler").then(|| make(line, words[0], more))
}

/// Whether an application answers here.
fn is_app(lines: &[Line]) -> bool {
    lines.first().is_some_and(|line| line.name() == "app")
}

/// Whether the way from one folder down to another one leads through a link that this word does not follow.
fn has_link(from: &str, to: &str, word: &str) -> bool {
    let steps = Path::new(to).ancestors().take_while(|step| *step != Path::new(if from.is_empty() { "/" } else { from }));
    steps
        .filter_map(|step| Some((step, From::Site.symlink_metadata(step).ok().filter(std::fs::Metadata::is_symlink)?)))
        .any(|(step, link)| word == "off" || From::Site.metadata(step).map_or(true, |file| file.uid() != link.uid()))
}

/// A pattern for the name of a file, as a pattern for its address.
fn name_pattern(from: &str) -> Option<String> {
    let (any_case, from) = from.strip_prefix("(?i)").map_or(("", from), |rest| ("(?i)", rest));
    let (start, from) = from.strip_prefix('^').map_or(("[^/]*", from), |rest| ("", rest));
    let is_end = from.ends_with('$') && !from.ends_with("\\$");
    let (from, end) = if is_end { (&from[..from.len() - 1], "") } else { (from, "[^/]*") };
    let (mut out, mut signs, mut depth, mut in_class) = (String::new(), from.chars().peekable(), 0, false);
    while let Some(sign) = signs.next() {
        match sign {
            '\\' => {
                let next = signs.next()?;
                // These can stand for a slash.
                if matches!(next, 'W' | 'S' | 'D') {
                    return None;
                }
                out.extend([sign, next]);
                continue;
            }
            '[' if !in_class => {
                in_class = true;
                out.push(sign);
                if signs.next_if_eq(&'^').is_some() {
                    out.push_str("^/");
                }
                continue;
            }
            ']' => in_class = false,
            '.' if !in_class => {
                out.push_str("[^/]");
                continue;
            }
            '(' if !in_class => depth += 1,
            ')' if !in_class => depth -= 1,
            // The two ends would only belong to one side of it.
            '|' if !in_class && depth == 0 => return None,
            '^' | '$' | '/' if !in_class => return None,
            _ => {}
        }
        out.push(sign);
    }
    Some(format!("{any_case}/{start}{out}{end}$"))
}

impl<'a> Sites<'a> {
    /// One line `Require`, or a group of them. In `RequireNone` it is turned around: whoever fits is kept out.
    fn require(&mut self, line: &'a Line, in_all: bool, is_turned: bool, asker: Asker<'a, '_>) -> Option<Who> {
        // A group has no words of its own.
        let shown = self.shown(line).trim_end().to_owned();
        let refuse = |this: &mut Self, why: &str, fix: &str| {
            this.once(line.at(), format!("\"{shown}\" {why}"), Some(fix));
            None
        };
        if let Some(lines) = &line.block {
            if lines.is_empty() {
                let text = "is empty, so it does not say who gets in, and Apache does not accept it";
                return refuse(self, text, "Write who gets in between its two lines, such as: Require all granted. Or take the group out");
            }
            let (is_all, is_none) = (line.name() == "requireall", line.name() == "requirenone");
            let is_turning =
                |line: &Line| line.name() == "requirenone" || line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("not"));
            if is_all && lines.iter().all(is_turning) {
                let text = "only says who stays out, so nobody gets in with Apache";
                return refuse(self, text, "Write who gets in between its two lines as well, such as: Require all granted");
            }
            let mut who = if is_all { Who::default() } else { Who::nobody() };
            for line in lines {
                let one = self.require(line, is_all, is_turned != is_none, asker)?;
                who = if is_all { who.and(one) } else { self.one_more(line, who, one) };
            }
            if who.is_mixed {
                return refuse(self, logins::MIXED, logins::UNMIXED);
            }
            return match who {
                who if !is_none => Some(who),
                who if in_all && who != Who::default() => Some(who.turned()),
                _ => refuse(self, "keeps everybody out or nobody", "Put it into <RequireAll> next to \"Require all granted\""),
            };
        }
        let mut words = line.words.iter().skip(1).map(|word| &*word.text).peekable();
        let is_not = words.next_if(|word| word.eq_ignore_ascii_case("not")).is_some();
        let what = words.next().unwrap_or_default().to_ascii_lowercase();
        let rest: Vec<_> = words.collect();
        let who = match (line.name(), &*what) {
            ("require", "all") if rest == ["granted"] => Who::default(),
            ("require", "all") if rest == ["denied"] => Who::nobody(),
            ("require", "local") => {
                let text = "\"Require local\" lets in 127.0.0.0/8 and ::1 here, but not the server under its public address".to_owned();
                self.once(line.at(), text, None);
                Who { only: Some(vec!["127.0.0.0/8".to_owned(), "::1".to_owned()]), ..Who::default() }
            }
            ("require", "ip") => match rest.iter().map(|text| net(text)).collect::<Option<Vec<_>>>() {
                Some(nets) if !nets.is_empty() => Who { only: Some(nets), ..Who::default() },
                _ => return refuse(self, "has an address that cannot be read", "Write addresses such as 192.0.2.7 or 10.0.0.0/8"),
            },
            ("require", "env") => {
                let names = &line.words[line.words.len() - rest.len()..];
                if names.is_empty() || names.iter().any(|name| name.text.starts_with('!')) {
                    let fix = "Write it like: Require env good_bot, or in <RequireAll>: Require not env bad_bot";
                    return refuse(self, "does not name a variable", fix);
                }
                let mut who = Who::nobody();
                for name in names {
                    let condition = word(name, format!("env={}", name.text));
                    who = who.or(self.those_with(line, &condition, is_turned != is_not, asker)?);
                }
                who
            }
            ("require", "host" | "forward-dns") => {
                return refuse(
                    self,
                    "goes by a name, and jetgate only goes by addresses",
                    "Write the addresses, such as Require ip 192.0.2.7",
                );
            }
            ("require", "valid-user" | "user" | "group") => {
                if is_not || is_turned {
                    let why = "keeps out some of those who log in, and jetgate only has a list of those who get in";
                    return refuse(self, why, "Write who gets in instead, such as: Require user alice bob");
                }
                if what != "valid-user" && (rest.is_empty() || rest.iter().any(|name| name.contains("%{"))) {
                    return refuse(self, "does not say the names of those who get in", "Write it like: Require user alice bob");
                }
                Who { login: Some(Login::new(line.at(), &what, &rest)), ..Who::default() }
            }
            _ => {
                return refuse(
                    self,
                    "is a rule for visitors that this version cannot translate",
                    "Write who may come in with \"Require ip\"",
                );
            }
        };
        match (is_not, who) {
            (false, who) => Some(who),
            (true, who) if in_all && who != Who::default() && !who.is_nobody() => Some(who.turned()),
            _ => refuse(
                self,
                "does nothing in Apache unless it stands in <RequireAll>",
                "Put it into <RequireAll> next to \"Require all granted\"",
            ),
        }
    }

    /// One more way in.
    fn one_more(&mut self, line: &Line, who: Who, one: Who) -> Who {
        let is_asked = who.login.is_some() || one.login.is_some();
        let who = who.or(one);
        if who.is_mixed {
            self.once(line.at(), format!("\"{}\" {}", self.shown(line).trim_end(), logins::MIXED), Some(logins::UNMIXED));
            return Who::nobody();
        }
        if is_asked && who == Who::default() {
            let text = "one of the lines here lets in everybody, so nobody is asked for a password, as in Apache".to_owned();
            self.once(line.at(), text, None);
        }
        who
    }

    /// Those that fit `env=X` or `env=!X`. With `keeps_out` the line is there to keep them out, so it has to be able to.
    fn those_with(&mut self, line: &Line, condition: &Word, keeps_out: bool, asker: Asker<'a, '_>) -> Option<Who> {
        let (is_not, name) = goes_by(condition)?;
        let shown = self.shown(line);
        match self.when(condition, asker)? {
            When::By(value, is_not) => return Some(Who { out: vec![vec![Ask::Value(value, !is_not)]], ..Who::default() }),
            When::Unknown => {
                let text = format!("\"{shown}\" goes by a variable that a module of Apache fills in, and jetgate has no value for it");
                self.once(line.at(), text, Some("Write who may come in with \"Require ip\""));
                return None;
            }
            When::Always | When::Never => {}
        }
        // Nothing sets it in time.
        let mut near = self.main.iter().filter(|line| line.name() != "virtualhost").chain(asker.site);
        let why = if near.any(|line| is_set(std::slice::from_ref(line), &name)) {
            "Apache fills in SetEnv only after it has decided who gets in".to_owned()
        } else {
            format!("no line sets {}", condition.text[4..].trim_start_matches('!'))
        };
        if keeps_out != is_not {
            let fix = format!("Write the line that sets it, such as: SetEnvIf User-Agent BadBot {name}");
            self.once(line.at(), format!("\"{shown}\" should keep somebody out, but {why}, so it keeps out nobody"), Some(&fix));
            return None;
        }
        self.once(line.at(), format!("{why}, so nobody gets in by \"{shown}\""), None);
        Some(if is_not { Who::default() } else { Who::nobody() })
    }

    /// `Order`, `Allow from` and `Deny from` of Apache 2.2.
    fn order(&mut self, lines: &[&'a Line], asker: Asker<'a, '_>) -> Option<Who> {
        let (mut allow, mut deny, mut allow_wins) = (Who::nobody(), Who::nobody(), true);
        for line in lines {
            if line.name() == "order" {
                allow_wins = line.words.get(1).is_some_and(|order| order.text.eq_ignore_ascii_case("deny,allow"));
                continue;
            }
            let is_deny = line.name() == "deny";
            for from in line.words.iter().skip(2) {
                let one = if goes_by(from).is_some() {
                    self.those_with(line, from, is_deny, asker)?
                } else if from.text.eq_ignore_ascii_case("all") {
                    Who::default()
                } else if let Some(net) = net(&from.text) {
                    Who { only: Some(vec![net]), ..Who::default() }
                } else {
                    let text = format!("\"{}\" goes by {}, and jetgate only goes by addresses", self.shown(line), from.text);
                    self.once(line.at(), text, Some("Write the addresses, such as Require ip 192.0.2.7"));
                    return None;
                };
                let list = if is_deny { &mut deny } else { &mut allow };
                *list = std::mem::take(list).or(one);
            }
        }
        let others = deny.turned();
        Some(if allow_wins { allow.or(others) } else { allow.and(others) })
    }

    /// Whether folders without a start page show their files, whether pages may have parts, and which links count.
    fn options(&mut self, line: &'a Line, is_folder: bool) -> ([Option<bool>; 2], Links) {
        let (mut list, mut may_fill, mut links) = (None, None, Links::default());
        for word in &line.words[1..] {
            let (sign, name) = word.text.split_at(usize::from(word.text.starts_with(['+', '-'])));
            let name = name.to_ascii_lowercase();
            match (&*name, sign) {
                ("indexes", _) => list = Some(sign != "-"),
                ("includes" | "includesnoexec", _) => may_fill = Some(sign != "-"),
                ("all", _) => (list, may_fill, links.follows) = (Some(sign != "-"), Some(sign != "-"), Some(sign != "-")),
                ("followsymlinks", _) => links.follows = Some(sign != "-"),
                ("symlinksifownermatch", _) => links.of_owner = Some(sign != "-"),
                ("execcgi", "" | "+") => {
                    let text = format!("\"{}\" lets files run as programs, and jetgate does not do that", self.shown(line));
                    let fix = format!("Take {} out if no page needs it, or let an app answer these addresses", word.text);
                    self.once(line.at(), text, Some(&fix));
                }
                ("multiviews", "" | "+") => {
                    let text = "MultiViews is left out: /about does not find about.html by itself here".to_owned();
                    self.once(line.at(), text, None);
                }
                _ => {}
            }
            // Without a sign the line starts anew.
            if sign.is_empty() {
                (list, may_fill) = (list.or(Some(false)), may_fill.or(Some(false)));
                links = links.or(Links { follows: Some(false), of_owner: Some(false) });
            }
        }
        let names_links =
            |word: &Word| is_in(" followsymlinks symlinksifownermatch ", &word.text.trim_start_matches(['+', '-']).to_ascii_lowercase());
        if !is_folder && links.word() != "on" && line.words[1..].iter().any(names_links) {
            let text =
                format!("\"{}\" says nothing about links here. Apache looks for that only in <Directory> and .htaccess", self.shown(line));
            self.once(line.at(), text, None);
        }
        ([list, may_fill], if is_folder { links } else { Links::default() })
    }

    /// Notes which pages have parts, if a line says that and another one allows it.
    pub(super) fn filled_in(
        &mut self,
        line: &'a Line,
        (site, within): (&'a [Line], Option<&Section<'a>>),
        all: &mut Vec<Section<'a>>,
    ) -> Option<bool> {
        let about = parts::about(line).filter(|_| self.has.allowed)?;
        let endings = match about {
            About::All(fills) => return Some(fills),
            About::Endings(endings) => endings,
        };
        let (below, folder, rank) = match within.map(|section| (&section.place, section.rank)) {
            None => ("", None, (2, 0)),
            // Names of files count after the folder that they are in.
            Some((Place::Folder(folder), (_, depth))) => ("", Some(folder.clone()), (2, 1 + depth)),
            Some((Place::Address(url), rank)) => (&**url, None, rank),
            Some(_) => {
                self.once(
                    line.at(),
                    format!("\"{}\" stands in a section for a pattern, and this version cannot put both together", self.shown(line)),
                    Some("Write it into the section of the folder"),
                );
                return None;
            }
        };
        let Some(head) = parts::pattern(endings, below, [self.main, site]) else {
            let text = format!("\"{}\" is not whole", self.shown(line));
            self.once(line.at(), text, Some("Write it like: AddOutputFilter INCLUDES .shtml"));
            return None;
        };
        let section = Section::new(line, Place::Pattern(head, folder), rank);
        section.is_used.set(true);
        all.push(Section { fills: Some(true), ..section });
        None
    }

    /// The sections among these lines, and `Options` outside of them.
    pub(super) fn sections(
        &mut self,
        lines: &'a [Line],
        (site, around): (&'a [Line], &[&'a Line]),
        within: Option<&str>,
        all: &mut Vec<Section<'a>>,
    ) {
        for line in lines {
            if within.is_none() && line.name() == "options" {
                let place = Place::Address(String::new());
                let ([list, may_fill], links) = self.options(line, true);
                all.push(Section { list, may_fill, links, ..Section::new(line, place, (0, 0)) });
            }
            if within.is_none() && php::is_about(line) {
                let mut section = Section::new(line, Place::Address(String::new()), (0, 0));
                section.is_used.set(true);
                self.scripts(line, site, &mut section, (None, (0, 0)), all);
                all.push(section);
            }
            // Each site has its own start pages, so names that stand above the sites come again with every one.
            let is_for_each = std::ptr::eq(site, self.main) && matches!(parts::about(line), Some(About::Endings(_)));
            if within.is_none()
                && !is_for_each
                && let Some(fills) = self.filled_in(line, (site, None), all)
            {
                let section = Section::new(line, Place::Address(String::new()), (0, 0));
                section.is_used.set(true);
                all.push(Section { fills: Some(fills), ..section });
            }
            if within.is_none() && line.name() == htaccess::ENDED {
                self.once(line.at(), line.words[1].text.clone(), Some(&line.words[2].text));
            }
            let is_access = line.name() == htaccess::FILE;
            let is_folder = (is_access || line.name().starts_with("directory")) && line.block.is_some();
            let is_file = is_in(" files filesmatch ", line.name());
            // `<Proxy>` with an address of the site, as `plain` writes it.
            let is_guard = line.name() == "proxy" && line.words.get(1).is_some_and(|about| about.text.starts_with('/'));
            if !is_folder && !is_file && !is_guard && !is_in(" location locationmatch ", line.name()) {
                continue;
            }
            let is_pattern = line.name().ends_with("match") || line.words.get(1).is_some_and(|word| word.text == "~");
            let Some(about) = line.words.last().filter(|_| line.words.len() > 1) else { continue };
            let is_wild = !is_pattern && !is_access && about.text.contains(usual::WILD);
            if is_folder && !is_pattern && !about.text.starts_with('/') {
                let base = last(self.main, "serverroot").map_or("/var/www", |root| &*root.text);
                let whole = usual::clean(&format!("{base}/{}", about.text));
                let text = format!(
                    "<{}> does not begin with a slash. Apache then looks for it in the folder in which somebody started it, so it is \
                     not certain which files these rules are about",
                    self.shown(line)
                );
                self.once(line.at(), text, Some(&format!("Write the whole path, such as <Directory \"{whole}\">")));
                continue;
            }
            let folder = if is_folder && !is_pattern { usual::clean(&about.text) } else { String::new() };
            let folder = folder.trim_end_matches('/');
            // Apache takes the name of a file as well.
            let is_wild = is_wild || !folder.is_empty() && self.whose(line).is_file(Path::new(folder));
            if is_folder && is_wild && self.is_apart(folder) {
                self.nowhere(line);
                continue;
            }
            let place = if is_file {
                let glob = || {
                    let sign = |sign: char| match sign {
                        '*' => ".*".to_owned(),
                        '?' => ".".to_owned(),
                        '.' | '+' | '(' | ')' | '{' | '}' | '|' | '^' | '$' | '\\' => format!("\\{sign}"),
                        _ => sign.to_string(),
                    };
                    about.text.chars().map(sign).collect::<String>()
                };
                let ending =
                    about.text.strip_prefix("*.").filter(|end| !is_pattern && end.chars().all(|sign| sign.is_ascii_alphanumeric()));
                let pattern = if is_pattern { name_pattern(&about.text) } else { name_pattern(&format!("^{}$", glob())) };
                match (ending, pattern) {
                    (Some(_), _) => Some(Place::Pattern(vec![word(about, &*about.text)], within.map(str::to_owned))),
                    (_, Some(pattern)) => Some(Place::Pattern(vec![word(about, "~"), word(about, pattern)], within.map(str::to_owned))),
                    _ => None,
                }
            } else if is_folder && is_pattern {
                // For names of files inside, both patterns would have to fit.
                let has_names = line.block.iter().flatten().any(|line| is_in(" files filesmatch ", line.name()));
                Folders::of(&about.text).filter(|_| !has_names).map(Place::Folders)
            } else if is_folder && is_wild {
                let has_names = line.block.iter().flatten().any(|line| is_in(" files filesmatch ", line.name()));
                let pattern = usual::as_pattern(folder).filter(|_| !has_names);
                pattern.and_then(|pattern| Folders::with_files(&pattern)).map(Place::Folders)
            } else if is_folder {
                Some(Place::Folder(folder.to_owned()))
            } else if is_pattern {
                Some(Place::Pattern(vec![word(about, "~"), word(about, &*about.text)], None))
            } else {
                (about.text.starts_with('/') && !is_wild).then(|| Place::Address(about.text.clone()))
            };
            let Some(place) = place else {
                self.unclear(line);
                continue;
            };
            // A file `.htaccess` comes right after the section of its folder. For names of files the deepest folder comes last too.
            let depth = |folder: &str, is_access: bool| 2 * folder.matches('/').count() + usize::from(is_access);
            let rank = match &place {
                Place::Folder(folder) => (0, depth(folder, is_access)),
                // Apache takes folders with `*` in their turn, and only real patterns after all of them.
                Place::Folders(_) if is_wild => (0, depth(folder, false)),
                Place::Folders(_) => (1, 0),
                _ if is_file => {
                    let is_inside = around.last().is_some_and(|one| one.name() == htaccess::FILE);
                    (2, within.map_or(0, |folder| 1 + depth(folder, is_inside)))
                }
                _ if is_guard => (2, usize::MAX),
                _ => (3, 0),
            };
            let mut section = Section::new(line, place, rank);
            if usual::is_own_page(line) {
                let text = "jetgate does not know the names of clients, so nobody gets in to this page about the server. Name addresses instead, \
                    such as: Require ip 10.0.0.0/8";
                self.once(line.at(), text.to_owned(), None);
                section.new = Some(Who::nobody());
                all.push(section);
                continue;
            }
            let inner = line.block.as_deref().unwrap_or_default();
            let around: Vec<_> = around.iter().copied().chain([line]).collect();
            let asker = Asker { what: "who gets in", site, around: &around, is_early: true };
            let mut new = Vec::new();
            let mut old = Vec::new();
            // A line in a section for names says who runs the scripts of the folder around it.
            let wide = match within {
                Some(folder) if is_file => (0, depth(folder, php::is_inside(&around[..around.len() - 1]))),
                _ if is_file || is_pattern => (0, 0),
                _ => rank,
            };
            for line in inner {
                if self.scripts(line, site, &mut section, (within, wide), all) {
                    continue;
                }
                match line.name() {
                    "require" | "requireall" | "requireany" | "requirenone" => {
                        let Some(one) = self.require(line, false, false, asker) else { continue };
                        new.push((None, line, one));
                    }
                    "order" | "allow" | "deny" | "satisfy" => old.push((None, line, ())),
                    "limit" | "limitexcept" => {
                        let Some(limit) = self.limit(line) else { continue };
                        for line in line.block.iter().flatten() {
                            match line.name() {
                                "require" | "requireall" | "requireany" | "requirenone" => {
                                    let Some(one) = self.require(line, false, false, asker) else { continue };
                                    new.push((Some(limit.clone()), line, one));
                                }
                                "order" | "allow" | "deny" => old.push((Some(limit.clone()), line, ())),
                                // These count for all methods, also in here.
                                name if is_in(logins::NAMES, name) => section.how.push(line),
                                htaccess::REFUSED => {
                                    let (text, fix) = htaccess::refusal(&self.spelled(line.at()).to_ascii_lowercase());
                                    self.once(line.at(), format!("\"{}\" {text}", self.shown(line).trim_end()), Some(&fix));
                                }
                                _ => {
                                    let text = format!(
                                        "\"{}\" stands in a <Limit>, and this version only reads Require, Order, Allow and Deny there",
                                        self.shown(line).trim_end()
                                    );
                                    self.once(line.at(), text, Some("Write it next to the <Limit>, where it counts for all methods"));
                                }
                            }
                        }
                    }
                    "allowmethods" => self.allow_methods(line, &mut section.methods),
                    "sslrequiressl" => section.needs_tls = true,
                    name if is_in(logins::NAMES, name) => section.how.push(line),
                    "options" => {
                        let ([list, may_fill], links) = self.options(line, rank.0 == 0);
                        (section.list, section.may_fill) = (list.or(section.list), may_fill.or(section.may_fill));
                        section.links = links.or(section.links);
                    }
                    "allowoverride" | "allowoverridelist" => {
                        if !logins::is(line, "none") && self.is_new("access files") {
                            let text = "the files .htaccess are read together with the configuration, so a later change to one of them \
                                counts from the next reload on";
                            self.note(line.at(), text);
                        }
                    }
                    htaccess::REFUSED => {
                        let (text, fix) = htaccess::refusal(&self.spelled(line.at()).to_ascii_lowercase());
                        self.once(line.at(), format!("\"{}\" {text}", self.shown(line).trim_end()), Some(&fix));
                    }
                    htaccess::FRONT => {
                        let words = ["{path}".to_owned(), "{path}/".to_owned(), format!("{}{{?query}}", line.words[1].text)];
                        section.lines.push(make(line, "try", words.map(|text| word(&line.words[0], text)).to_vec()));
                    }
                    "sethandler"
                        if page(line).is_some() && matches!(section.place, Place::Address(_) | Place::Pattern(_, None)) && !is_file =>
                    {
                        let text = if super::values(line).eq_ignore_ascii_case("server-status") {
                            "this page shows the numbers of jetgate, in the form that Prometheus reads"
                        } else {
                            "jetgate shows its configuration to nobody here, so this page answers with 404. \"jetgate check\" shows it"
                        };
                        self.once(line.at(), text.to_owned(), None);
                        section.lines.extend(page(line));
                    }
                    "files" | "filesmatch" if is_folder => {}
                    name if is_in(super::rewrite::NAMES, name) && matches!(section.place, Place::Folder(_)) => {}
                    name if is_in(super::proxy::IN_SECTIONS, name) && matches!(section.place, Place::Address(_)) => {}
                    name if is_in(super::DONE, name) && !is_in(SETTINGS, name) => {
                        let (place, fix) = if around.iter().any(|one| one.name() == htaccess::FILE) {
                            ("a file .htaccess", "Write it into the site, with the whole address, and delete the line here")
                        } else {
                            ("a section", "Write it next to the section, with the whole address")
                        };
                        let text = format!("\"{}\" stands in {place}, and this version only translates it outside", self.shown(line));
                        self.once(line.at(), text, Some(fix));
                    }
                    _ => self.other(line),
                }
            }
            if !new.is_empty() {
                let mut all = Vec::new();
                for method in limits::methods(&new) {
                    let who = limits::of(&new, method.as_deref()).fold(None, |who: Option<Who>, (_, line, one)| {
                        Some(self.one_more(line, who.unwrap_or_else(Who::nobody), one.clone()))
                    });
                    // Apache asks nobody whose method stands in no rule of the section.
                    all.push((method, who.unwrap_or_default()));
                }
                section.new = Some(self.with_methods(line, all));
                section.asks = Some(only_one(&mut new.iter().map(|(_, line, _)| *line)).unwrap_or(section.line));
                self.limits_without_use(&new);
            }
            if !old.is_empty() {
                let whos: Option<Vec<_>> = limits::methods(&old)
                    .into_iter()
                    .map(|method| {
                        let lines: Vec<_> = limits::of(&old, method.as_deref()).map(|(_, line, ())| *line).collect();
                        Some((method, self.order(&lines, asker)?))
                    })
                    .collect();
                section.old = whos.map(|all| self.with_methods(line, all));
                let old: Vec<_> = old.iter().map(|(_, line, ())| *line).collect();
                let one = only_one(&mut old.iter().copied()).filter(|_| section.new.is_none());
                section.asks = Some(one.unwrap_or(section.line));
                section.any = old.iter().rfind(|line| line.name() == "satisfy").is_some_and(|line| logins::is(line, "any"));
                if section.any && old.iter().all(|line| line.name() == "satisfy") {
                    let text = "\"Satisfy Any\" lets in everybody, because no line like \"Deny from all\" goes with it".to_owned();
                    self.once(old[0].at(), text, Some("Write \"Allow from all\" beside it if that is right, or take it out"));
                }
            }
            let limited = inner.iter().filter(|line| line.name().starts_with("limit")).flat_map(|line| line.block.iter().flatten());
            let asks = inner.iter().chain(limited).any(|line| line.name().starts_with("require"));
            let kind = section.how.iter().rfind(|line| line.name() == "authtype" && !logins::is(line, "none"));
            if let Some(kind) = kind.filter(|_| !asks) {
                let text =
                    format!("\"{}\" asks nobody for a password by itself. Only a line like \"Require valid-user\" does", self.shown(kind));
                self.once(kind.at(), text, None);
            }
            self.answers(inner, Asker { what: "about a header", is_early: false, ..asker }, &mut section.lines);
            self.pages(inner, &mut section.lines);
            self.kept(inner, &mut section.lines);
            self.smaller(inner, &[self.main, lines], &mut section.lines);
            self.marks(inner);
            for line in inner {
                section.fills = self.filled_in(line, (site, Some(&section)), all).or(section.fills);
            }
            // `*.txt` is also about A.TXT here, so a rule that lets people in says it exactly.
            let lets_in = [&section.new, &section.old].into_iter().flatten().any(|who| !who.is_nobody());
            if let Place::Pattern(head, _) = &mut section.place
                && lets_in
                && head.len() == 1
            {
                let ending = head[0].text.trim_start_matches('*').replace('.', "\\.");
                *head = vec![word(about, "~"), word(about, format!("{ending}$"))];
            }
            // The address of a folder shows its start page without asking for the name again.
            if is_file && about.text.contains("index") && (section.new.is_some() || section.old.is_some()) {
                let text = format!("<{}> is about a start page, which people also get with the address of its folder", self.shown(line));
                self.once(line.at(), text, Some("Write the rule for the folder, with <Directory> or <Location>"));
            }
            let folder = if let Place::Folder(folder) = &section.place { Some(folder.clone()) } else { None };
            all.push(section);
            if let Some(folder) = folder {
                self.sections(inner, (site, &around), Some(&folder), all);
            }
        }
    }

    /// Reads a line about PHP, and says whether it is one. What it says about a folder becomes a section of its own.
    fn scripts(
        &mut self,
        line: &'a Line,
        site: &'a [Line],
        section: &mut Section<'a>,
        (within, rank): (Option<&str>, (u8, usize)),
        all: &mut Vec<Section<'a>>,
    ) -> bool {
        let is_names = section.line.name().starts_with("files");
        if is_names && php::is_there(line) {
            for line in line.block.iter().flatten() {
                if !self.scripts(line, site, section, (within, rank), all) {
                    self.other(line);
                }
            }
            return true;
        }
        let head = if let Place::Pattern(head, _) = &section.place { Some(&head[..]) } else { None };
        let Some(says) = self.php(line, head, site) else { return false };
        let folder = match &section.place {
            Place::Folder(folder) => Some(folder.clone()),
            _ => within.map(str::to_owned),
        };
        let mut add = |place, rank, line_of: Line| {
            let new = Section { lines: vec![line_of], ..Section::new(line, place, rank) };
            new.is_used.set(true);
            all.push(new);
        };
        let of_names = (2, if rank.0 == 0 { rank.1 } else { 0 });
        let about = &line.words[0];
        match (says, &section.place) {
            (Says::Nothing, _) => {}
            (Says::Here(line), _) => section.lines.push(line),
            (_, Place::Folders(_)) => self.unclear(section.line),
            (Says::Shut, Place::Pattern(..)) if !is_names => self.unclear(section.line),
            (Says::Shut, place) => {
                let (head, refusal) = php::shut(about, if let Place::Address(url) = place { url } else { "" });
                add(Place::Pattern(head, folder), of_names, refusal);
                if self.is_new("scripts are shut") {
                    self.note(
                        line.at(),
                        "scripts in this folder do not run, and jetgate refuses them with status 403 instead of showing them",
                    );
                }
            }
            (Says::Runs(php, has_more), place) => {
                let place = match (&folder, place) {
                    (Some(folder), _) => Place::Folder(folder.clone()),
                    (None, Place::Address(url)) => Place::Address(url.clone()),
                    _ => Place::Address(String::new()),
                };
                add(place, rank, php);
                if has_more {
                    let (head, too) = php::too(about);
                    add(Place::Pattern(head, folder), of_names, too);
                }
            }
        }
        true
    }

    /// Who gets in with each method, as one rule.
    fn with_methods(&mut self, line: &Line, all: Vec<(Option<String>, Who)>) -> Who {
        let who = Who::by_method(all);
        if !who.is_mixed {
            return who;
        }
        let text = format!("<{}> asks for another login, or for a login or an address, depending on the method", self.shown(line));
        let fix = "Ask for the same login in each <Limit>, or write one rule for all methods";
        self.once(line.at(), text, Some(fix));
        Who::nobody()
    }

    fn unclear(&mut self, line: &Line) {
        let text = format!("this version cannot tell which addresses <{}> is about, and its rules would be missing", self.shown(line));
        let fix = "Write one section for each folder, or <LocationMatch> with a pattern for the address";
        self.once(line.at(), text, Some(fix));
    }

    /// Writes what the sections say into a site and its blocks.
    /// The rules of mod_rewrite in the folders of a site, as steps for its beginning.
    pub(super) fn rewrites(&mut self, all: &[&Section<'a>], root: Option<&str>, blocks: &[Line]) -> Vec<Line> {
        let mut all = all.to_vec();
        all.sort_by_key(|section| section.rank);
        // The last section of a folder takes the place of those before it.
        let mut found: Vec<(&str, &'a [Line])> = Vec::new();
        for section in &all {
            let Place::Folder(folder) = &section.place else { continue };
            let lines = section.line.block.as_deref().unwrap_or_default();
            if lines.iter().any(|line| is_in(super::rewrite::NAMES, line.name())) {
                found.retain(|(one, _)| one != folder);
                found.push((folder, lines));
            }
        }
        if found.is_empty() {
            return Vec::new();
        }
        let mut ways: Vec<(String, String)> = root.map(|root| (String::new(), root.to_owned())).into_iter().collect();
        let mut taken = Vec::new();
        for (head, inner) in blocks.iter().filter_map(|block| Some((&*block.words[0].text, block.block.as_deref()?))) {
            if !head.starts_with('/') {
                continue;
            }
            taken.push(head.trim_end_matches('*').to_owned());
            if let Some(line) = inner.iter().find(|line| line.name() == "files").filter(|_| head.ends_with("/*") && !is_app(inner)) {
                ways.push((head.trim_end_matches("/*").to_owned(), line.words[1].text.trim_end_matches('/').to_owned()));
            }
        }
        let mut closed = Vec::new();
        for section in &all {
            let guards = || [&section.new, &section.old].into_iter().flatten().filter(|who| **who != Who::default());
            match &section.place {
                Place::Address(address) if guards().next().is_some() => {
                    closed.push((address.trim_end_matches('/').to_owned(), true, section.line));
                }
                // Files that nobody may see stay closed: only an address without a file is led away.
                Place::Folder(folder) if guards().any(|who| !who.is_nobody()) => {
                    let addresses = ways.iter().filter_map(|(url, start)| Some(format!("{url}{}", below(folder, start)?)));
                    closed.extend(addresses.map(|address| (address, false, section.line)));
                }
                _ => {}
            }
        }
        closed.retain(|(address, ..)| !address.is_empty());
        self.folder_rules(&found, &closed, &ways, &taken)
    }

    pub(super) fn merge(&mut self, all: &[&Section<'a>], root: Option<String>, blocks: Vec<Line>, from: &'a Line, out: &mut Vec<Line>) {
        let mut all = all.to_vec();
        // The order in the files stays where the rank is the same.
        all.sort_by_key(|section| section.rank);
        let mut nodes = vec![Node { url: String::new(), folder: root, lines: Vec::new(), is_exact: false, has_twin: false, way: None }];
        let mut others = Vec::new();
        for alias in blocks {
            let inner = alias.block.clone().unwrap_or_default();
            if is_app(&inner) {
                let head = &alias.words[0].text;
                let (url, is_exact) = (head.trim_end_matches("/*").to_owned(), !head.ends_with("/*"));
                if url.is_empty() {
                    nodes[0].lines = inner;
                } else {
                    nodes.push(Node { url, folder: None, lines: inner, is_exact, has_twin: false, way: None });
                }
                continue;
            }
            let target = inner.iter().find(|line| is_in(" files file ", line.name())).map(|line| line.words[1].text.clone());
            match (&*alias.words[0].text, target) {
                (url, Some(folder)) if url != "~" => {
                    let is_exact = !url.ends_with("/*");
                    let url = url.trim_end_matches("/*").to_owned();
                    let way = others.iter().position(|one: &Line| one.words[0].text == url).map(|at| others.remove(at));
                    nodes.push(Node { url, folder: Some(folder), lines: inner, is_exact, has_twin: false, way });
                }
                _ => others.push(alias),
            }
        }
        // `ProxyPass /api/` leaves `/api` to the site, and a rule may be about both.
        for at in 1..nodes.len() {
            let url = nodes[at].url.clone();
            if nodes[at].is_exact || !is_app(&nodes[at].lines) || nodes.iter().any(|one| one.is_exact && one.url == url) {
                continue;
            }
            let around = nodes.iter().filter(|node| !node.is_exact && node.url != url && below(&url, &node.url).is_some());
            let near = around.max_by_key(|node| node.url.len());
            let folder = near.and_then(|node| Some(format!("{}{}", node.folder.as_ref()?, below(&url, &node.url)?)));
            nodes.push(Node { url, folder, lines: Vec::new(), is_exact: true, has_twin: false, way: None });
        }
        let known = nodes.len();
        for section in &all {
            match &section.place {
                Place::Folder(folder) => {
                    let found: Vec<_> = nodes[..known]
                        .iter()
                        .filter(|node| !node.is_exact)
                        .filter_map(|node| {
                            below(folder, node.folder.as_deref()?).filter(|rest| !rest.is_empty()).map(|rest| format!("{}{rest}", node.url))
                        })
                        .collect();
                    // The name may also be that of a file, and the file may come later.
                    let may_be_file =
                        (section.new.is_some() || section.old.is_some()) && !self.whose(section.line).is_dir(Path::new(folder));
                    found.iter().for_each(|url| add(&mut nodes, url, Some(folder.clone()), may_be_file));
                }
                Place::Address(url) if url.len() > 1 => {
                    let near = nodes[..known]
                        .iter()
                        .filter(|node| !node.is_exact && below(url, &node.url).is_some())
                        .max_by_key(|node| node.url.len());
                    let folder = near.and_then(|node| Some(format!("{}{}", node.folder.as_ref()?, below(url, &node.url)?)));
                    add(&mut nodes, url, folder.map(|folder| folder.trim_end_matches('/').to_owned()), !url.ends_with('/'));
                }
                _ => {}
            }
        }
        // Nobody knows which files a pattern leads to.
        if let Some(alias) = others.iter().find(|one| one.words[0].text == "~")
            && all.iter().any(|one| (one.new.is_some() || one.old.is_some()) && one.rank != (0, 0))
        {
            let text = format!("AliasMatch {} leads to files that the rules for visitors may be about", alias.words[1].text);
            self.once(alias.at(), text, Some("Write Alias with a folder instead, so that it is clear which rules hold"));
        }
        let before = State::default();
        let (_, lines) = self.node(&nodes, 0, &all, &before, from);
        out.extend(lines);
        out.extend(others);
    }

    /// The inside of a block, and the text of the blocks for names in it.
    fn node(&mut self, nodes: &[Node], at: usize, all: &[&Section<'a>], outer: &State<'a>, from: &'a Line) -> (String, Vec<Line>) {
        let node = &nodes[at];
        // The sections for all of it, and what each pattern for folders is about if that is only a part.
        let (mut held, mut parts) = (Vec::new(), Vec::new());
        for (number, &section) in all.iter().enumerate() {
            let mut part = None;
            let holds = match (&section.place, node.folder.as_deref()) {
                (Place::Folder(start), Some(folder)) => below(folder, start).is_some(),
                (Place::Address(url), _) => below(&node.url, url).is_some(),
                (Place::Folders(folders), Some(folder)) => {
                    let reach = if node.is_exact { folders.file(folder) } else { folders.reach(&node.url, folder) };
                    let is_all = matches!(reach, Some(Reach::All));
                    match reach {
                        Some(Reach::Part(wide, narrow)) => part = Some((wide, narrow)),
                        Some(_) => {}
                        None => {
                            section.is_used.set(true);
                            self.unclear(section.line);
                        }
                    }
                    is_all
                }
                _ => false,
            };
            if holds {
                held.push((number, section));
            }
            parts.push(part);
        }
        let without_php = |state: &State<'a>| {
            let mut state = state.clone();
            state.lines.retain(|line| line.name() != "php");
            state
        };
        let without = without_php(outer);
        let mut state = State::default();
        let folder = node.folder.as_deref().unwrap_or_default();
        held.iter().for_each(|(_, section)| state.add(section, folder));
        // Apache looks at no file for what an application answers.
        let has_no_files = node.folder.is_none() && nodes.iter().any(|one| is_app(&one.lines));
        if has_no_files {
            state.list = outer.list;
        }
        // An application answers instead of a page of the server, unless `ProxyPass` keeps the address from it.
        let around = nodes.iter().filter(|one| below(&node.url, &one.url).is_some() && (is_app(&one.lines) || one.folder.is_some()));
        let is_handed_on = around.max_by_key(|one| one.url.len()).is_some_and(|one| is_app(&one.lines));
        if is_handed_on && !self.kept.iter().any(|kept| below(&node.url, kept).is_some()) {
            state.lines.retain(|line| !is_in(" metrics respond ", line.name()));
        }
        // The files that this place shows: its own, or those of the block around it.
        let near =
            nodes.iter().skip(1).filter(|one| !is_app(&one.lines) && php::has_own(&one.lines) && below(&node.url, &one.url).is_some());
        let near = near.max_by_key(|one| one.url.len()).unwrap_or(&nodes[0]);
        let base = near.folder.as_deref().filter(|_| node.folder.is_some()).map(|folder| (&*near.url, folder));
        self.settled(&mut state.lines, base);
        let root = near.folder.as_deref().unwrap_or_default();
        state.settle_links(root);
        if node.folder.is_none() {
            state.links_line = outer.links_line.clone();
        }
        let mut out = node.lines.clone();
        let is_own = at > 0 && php::has_own(&node.lines);
        out.extend(self.difference(&state, if is_own { &without } else { outer }, false, from));
        // Of the blocks for names the first one counts. Those with a rule for visitors come first, the last word of Apache before.
        let mut patterns = Vec::new();
        for (number, section) in all.iter().enumerate() {
            let is_inside = |start: &String| node.folder.as_deref().is_some_and(|folder| below(folder, start).is_some());
            let mut head = match &section.place {
                Place::Pattern(..) if has_no_files && (section.line.name().starts_with("files") || section.line.block.is_none()) => {
                    continue;
                }
                Place::Pattern(head, within) if within.as_ref().is_none_or(is_inside) => head.clone(),
                Place::Folders(_) if parts[number].is_some() => Vec::new(),
                _ => continue,
            };
            let mut inner = State::default();
            held.iter().filter(|(_, one)| one.rank <= section.rank).for_each(|(_, one)| inner.add(one, folder));
            inner.add(section, folder);
            if section.rank.0 == 0 && section.links.follows == Some(true) && inner.links.word() == "off" {
                let text = format!(
                    "links in <{}> are not followed here, because a name with * may be a link itself, and a line around it forbids links. To \
                     follow them, write a <Directory> with the whole path of each folder",
                    self.shown(section.line)
                );
                self.once(section.line.at(), text, None);
            }
            held.iter().filter(|(later, _)| *later > number).for_each(|(_, one)| inner.add(one, folder));
            inner.settle_links(root);
            if node.folder.is_none() {
                inner.links_line = state.links_line.clone();
            }
            let is_closed = [&section.new, &section.old].into_iter().flatten().any(Who::is_nobody);
            if is_closed && !inner.who().is_nobody() {
                let text = format!("a later section opens again what <{}> closes. These files stay closed here", self.shown(section.line));
                self.once(section.line.at(), text, None);
                inner.new = Some(Who::nobody());
            }
            let has_rule = section.new.is_some() || section.old.is_some();
            let mut is_first = false;
            if let Some((wide, narrow)) = &parts[number] {
                let (who, around, everybody) = (inner.who(), state.who(), Who::default());
                // It is not known whether Apache means names of files too. So a rule that closes does, and one that opens does not.
                let closes = who == around || who.is_nobody() || around == everybody;
                if wide != narrow && !closes && !around.is_nobody() && who != everybody {
                    let text =
                        format!("<{}> also fits names of files, and this version cannot tell who may see those", self.shown(section.line));
                    let fix = if section.rank.0 == 0 {
                        "Write one section for each folder, with its whole name"
                    } else {
                        "End the pattern with a slash, so that it is about folders only"
                    };
                    self.once(section.line.at(), text, Some(fix));
                }
                let place = &section.line.words[0];
                head = vec![word(place, "~"), word(place, if closes { &**wide } else { &**narrow })];
                // A later pattern takes the place of this one. `Require` does not lift `Deny`, so this one has to come first then.
                is_first = all[number + 1..].iter().any(|one| {
                    let has_place = matches!(one.place, Place::Pattern(..) | Place::Folders(_)) && (one.new.is_some() || one.old.is_some());
                    has_place && (section.new.is_some() && one.new.is_none() || section.old.is_some() && one.old.is_none())
                });
                if is_first && !who.is_nobody() {
                    self.unclear(section.line);
                }
            }
            let runs_too = inner.lines.iter().any(|line| line.name() == php::TOO);
            // What keeps scripts closed comes before a rule that lets people in.
            is_first |= section.lines.iter().any(|line| line.name() == "respond");
            self.settled(&mut inner.lines, base);
            let lines = if runs_too {
                self.difference(&inner, &without_php(&state), has_rule, section.line)
            } else {
                self.difference(&inner, &state, has_rule, section.line)
            };
            if !lines.is_empty() {
                patterns.push(((!is_first, !has_rule, usize::MAX - number), block(head, lines)));
            }
        }
        patterns.sort_by_key(|(order, _)| *order);
        let patterns: Vec<_> = patterns.into_iter().map(|(_, block)| block).collect();
        let own_names = text(&patterns);
        let parent = |url: &str| {
            let around = nodes.iter().enumerate().filter(|(_, one)| !one.is_exact && one.url != url && below(url, &one.url).is_some());
            around.max_by_key(|(_, one)| one.url.len()).map(|(number, _)| number)
        };
        let mut children = Vec::new();
        if !node.is_exact {
            for (number, child) in nodes.iter().enumerate().skip(1).filter(|(_, child)| parent(&child.url) == Some(at)) {
                let (child_names, inner) = self.node(nodes, number, all, &state, from);
                if inner.is_empty() || child_names == own_names && text(&inner) == own_names {
                    continue;
                }
                let head = |url: String| vec![word(&from.words[0], url)];
                children.extend(child.way.clone());
                if child.is_exact || child.has_twin {
                    let only: Vec<_> = inner.iter().filter(|line| !line.words[0].text.starts_with('/')).cloned().collect();
                    children.push(block(head(child.url.clone()), only));
                }
                if !child.is_exact {
                    children.push(block(head(format!("{}/*", child.url)), inner));
                }
            }
        }
        out.extend(children);
        out.extend(patterns);
        (own_names, out)
    }

    /// The lines that a block needs, because the block around it says something else.
    fn difference(&mut self, state: &State<'a>, outer: &State<'a>, has_rule: bool, from: &Line) -> Vec<Line> {
        let mut out = Vec::new();
        let (who, around) = (state.who(), outer.who());
        if who.is_mixed {
            let line = state.rule.unwrap_or(from);
            self.once(line.at(), format!("<{}> {}", self.shown(line), logins::MIXED), Some(logins::UNMIXED));
        }
        self.allowed(state, outer, from, &mut out);
        let has_lines = has_rule || (&who.not, &who.only, who.is_either()) != (&around.not, &around.only, around.is_either());
        if has_lines {
            out.extend(who.lines(state.asks.unwrap_or(from)));
        }
        let place = &from.words[0];
        let mut login = |state: &State<'a>, who: &Who| who.login.as_ref().map(|login| self.login(login, &state.how, from));
        let (login, above) = (login(state, &who), login(outer, &around));
        let shown = |line: Option<&Line>| line.map(|line| text(std::slice::from_ref(line)));
        let is_same = shown(login.as_ref()) == shown(above.as_ref());
        let when = |who: &Who| who.login.as_ref().and_then(|login| login.methods.clone());
        let (here, there) = (when(&who), when(&around));
        if there.is_some() && !(is_same && (here.is_none() || here == there)) && !who.is_nobody() {
            let line = state.rule.unwrap_or(from);
            let text = format!("<{}> changes a login that the rules around it ask for with some methods only", self.shown(line));
            self.once(line.at(), text, Some("Write the same rule here, or ask for the login with all methods"));
        } else if (!is_same || here != there) && !(there.is_some() && who.is_nobody()) {
            if login.is_none() || here.is_some() && above.is_some() {
                out.push(make(from, "login", vec![word(place, "off")]));
            }
            out.extend(login.map(|login| match &here {
                Some(ask) => self.only_if(ask, login, from),
                None => login,
            }));
        }
        if who.is_either() != around.is_either() {
            out.push(make(from, "need", vec![word(&from.words[0], if who.is_either() { "any" } else { "all" })]));
        }
        // A line `allow` or `deny` of this block takes the place of a `deny` in an `if` of the block around it.
        let is_lost = |reason: &[Ask]| has_lines && reason.iter().any(|ask| matches!(ask, Ask::Is(..)));
        for reason in who.out.iter().filter(|reason| !around.out.contains(reason) || is_lost(reason)) {
            out.push(self.refusal(reason, from));
        }
        // An `if` of the block around this one counts here too, so whom it keeps out has to stay out.
        let (is_nobody, reasons) = (who.is_nobody(), if who.is_either() { Vec::new() } else { who.reasons() });
        let stays = |one: &Vec<Ask>| reasons.iter().any(|reason| reason.iter().all(|ask| ask.follows(one)));
        if !is_nobody && !around.out.iter().all(stays) {
            let line = state.rule.unwrap_or(from);
            let is_by_value = around.out.iter().flatten().any(|ask| matches!(ask, Ask::Is(..)));
            let by = if is_by_value { "the method or the scheme of a request" } else { "a variable" };
            let text =
                format!("<{}> lets in whom the rules around it keep out by {by}, and a block inside cannot do that", self.shown(line));
            let fix = if is_by_value {
                "Write the same <Limit> here, or take it out of the section around this one"
            } else {
                "Take the rule out of this section, and let the variable go by the address, such as: SetEnvIf Request_URI ^/public/ !bad_bot"
            };
            self.once(line.at(), text, Some(fix));
        }
        if state.list != outer.list {
            out.push(make(from, "list", vec![word(&from.words[0], if state.list { "on" } else { "off" })]));
        }
        if state.links_line != outer.links_line {
            let words = if state.links_line.is_empty() { &["on".to_owned()][..] } else { &state.links_line };
            out.push(make(from, "links", words.iter().map(|text| word(&from.words[0], text)).collect()));
        }
        let (fills, before) = (state.may_fill && state.fills, outer.may_fill && outer.fills);
        // The names around this block may have parts, and here they may not.
        let ends = outer.may_fill && !state.may_fill && self.has.filled;
        if fills != before || ends {
            // Names are about files. All other places may also belong to an application.
            let words = match () {
                () if !fills => vec!["off"],
                () if from.block.is_none() => vec!["on"],
                () => vec!["responses", "on"],
            };
            out.push(make(from, "includes", words.into_iter().map(|text| word(&from.words[0], text)).collect()));
        }
        let known: Vec<_> = outer.lines.iter().map(|line| text(std::slice::from_ref(line))).collect();
        out.extend(state.lines.iter().filter(|line| !known.contains(&text(std::slice::from_ref(line)))).cloned());
        out
    }

    /// `AllowMethods`. A block inside can take methods away, and give none back.
    fn allowed(&mut self, state: &State<'a>, outer: &State<'a>, from: &Line, out: &mut Vec<Line>) {
        let (own, around) = (&state.methods, &outer.methods);
        if !own.is_empty() && state.any {
            let text = "\"AllowMethods\" stands with \"Satisfy Any\", where a login makes up for a method that is not allowed";
            self.once(from.at(), text.to_owned(), Some("Take out \"Satisfy Any\", or write a <LimitExcept> instead"));
        }
        if own == around {
            return;
        }
        if !around.is_empty() && (own.is_empty() || !own.iter().all(|name| around.contains(name))) {
            let text = format!("<{}> allows methods that the section around it does not allow", self.shown(from));
            self.once(from.at(), text, Some("Write \"AllowMethods\" only into the sections inside, one for each folder"));
            return;
        }
        let line = make(from, "respond", vec![word(&from.words[0], "405")]);
        out.push(self.only_if(&Ask::Is("{method}".to_owned(), own.clone(), true), line, from));
    }

    /// A line for those of whom this is so.
    fn only_if(&mut self, ask: &Ask, line: Line, from: &Line) -> Line {
        let place = &from.words[0];
        let words: Vec<String> = match ask {
            Ask::Value(value, is_not) => is_not.then(|| "not".to_owned()).into_iter().chain([value.clone()]).collect(),
            Ask::Address(nets, is_not) => {
                let one = |net: &String| Line { words: vec![word(place, net), word(place, "1")], ..Line::default() };
                let listed = self.map("listed", 1, "{client} by address", nets.iter().map(one).collect(), "");
                is_not.then(|| "not".to_owned()).into_iter().chain([listed]).collect()
            }
            Ask::Is(value, all, is_not) => {
                let is = ["is"].into_iter().chain(is_not.then_some("not")).map(str::to_owned);
                [value.clone()].into_iter().chain(is).chain(all.iter().cloned()).collect()
            }
        };
        block([word(place, "if")].into_iter().chain(words.into_iter().map(|text| word(place, text))).collect(), vec![line])
    }

    /// `if` around `if`: all of it has to be so.
    fn refusal(&mut self, reason: &[Ask], from: &Line) -> Line {
        let by_value = reason.iter().any(|ask| matches!(ask, Ask::Is(..)));
        let (name, about) = if by_value { ("deny", "all") } else { ("respond", "403") };
        let line = make(from, name, vec![word(&from.words[0], about)]);
        reason.iter().rev().fold(line, |line, ask| self.only_if(ask, line, from))
    }

    /// Says which sections no address leads to. The rules in them keep nobody out, and in Apache it is the same: it looks at no link for that.
    /// The target of a `RewriteRule` is an address here, so nobody sees a folder that only such a line names.
    pub(super) fn unused(&mut self, all: &[Section<'a>]) {
        for section in all.iter().filter(|section| !section.is_used.get()) {
            self.nowhere(section.line);
        }
    }

    fn nowhere(&mut self, line: &Line) {
        self.once(line.at(), format!("no address leads to <{}>, so it is left out", self.shown(line)), None);
    }
}

impl<'a> Section<'a> {
    fn new(line: &'a Line, place: Place, rank: (u8, usize)) -> Self {
        Self {
            line,
            place,
            rank,
            new: None,
            old: None,
            asks: None,
            any: false,
            how: Vec::new(),
            methods: None,
            needs_tls: false,
            list: None,
            may_fill: None,
            fills: None,
            links: Links::default(),
            lines: Vec::new(),
            is_used: Cell::new(false),
        }
    }
}
