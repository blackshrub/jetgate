//! What Apache says about folders, file names and addresses.
//!
//! Apache adds up all sections that fit. jetgate picks one block. So every block with a path holds the result for its
//! addresses, and the blocks for file names stand in each of them: no file gets past a rule because another block won.
use super::{Line, Sites, Word, is_in, last, make, marks::Asker, paths::block, word};
use std::{
    cell::Cell,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

/// The settings that a section may hold like a site.
const SETTINGS: &str = " header requestheader expiresactive expiresdefault expiresbytype limitrequestbody addtype adddefaultcharset \
    directoryindex errordocument addoutputfilterbytype addoutputfilter setoutputfilter setenv setenvif setenvifnocase browsermatch browsermatchnocase \
    unsetenv passenv ";

/// Who gets in: nobody of `not`, and if there is a list, only those of `only`.
#[derive(Clone, Default, PartialEq)]
struct Who {
    not: Vec<String>,
    only: Option<Vec<String>>,
}

impl Who {
    fn nobody() -> Self {
        Self { not: Vec::new(), only: Some(Vec::new()) }
    }

    fn is_nobody(&self) -> bool {
        self.only.as_ref().is_some_and(Vec::is_empty)
    }

    /// Those that one of the two lets in. Nothing if one list cannot say it.
    fn or(self, other: Self) -> Option<Self> {
        let everybody = Self::default();
        match (self, other) {
            (one, other) | (other, one) if one == everybody || other.is_nobody() => Some(one),
            (Self { not, only: Some(mut all) }, Self { not: none, only: Some(more) }) if not.is_empty() && none.is_empty() => {
                all.extend(more);
                Some(Self { not, only: Some(all) })
            }
            _ => None,
        }
    }

    /// Those that both let in.
    fn and(mut self, other: Self) -> Option<Self> {
        if self.is_nobody() || other.is_nobody() {
            return Some(Self::nobody());
        }
        self.not.extend(other.not);
        self.only = match (self.only, other.only) {
            (one, None) | (None, one) => one,
            (one, other) if one == other => one,
            _ => return None,
        };
        Some(self)
    }

    fn lines(&self, from: &Line) -> Vec<Line> {
        let line = |name: &str, nets: &[String]| make(from, name, nets.iter().map(|net| word(&from.words[0], net)).collect());
        let all = ["all".to_owned()];
        match &self.only {
            Some(only) if only.is_empty() => vec![line("deny", &all)],
            None if self.not.is_empty() => vec![line("allow", &all)],
            only => {
                let not = (!self.not.is_empty()).then(|| line("deny", &self.not));
                not.into_iter().chain(only.as_ref().map(|only| line("allow", only))).collect()
            }
        }
    }
}

/// `10.1` and `10.1.0.0/255.255.0.0` are both `10.1.0.0/16`.
fn net(text: &str) -> Option<String> {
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
}

pub(super) struct Section<'a> {
    line: &'a Line,
    place: Place,
    /// Later ones win: folders by their length, then names of files, then addresses.
    rank: (u8, usize),
    /// `Require`, and `Order` with its lines. Both have to agree.
    new: Option<Who>,
    old: Option<Who>,
    list: Option<bool>,
    /// The line that lets `.htaccess` files count, or that forbids them.
    override_by: Option<(&'a Line, bool)>,
    lines: Vec<Line>,
    is_used: Cell<bool>,
}

/// What holds for some addresses after all sections are added up.
#[derive(Clone, Default)]
struct State<'a> {
    new: Option<Who>,
    old: Option<Who>,
    list: bool,
    override_by: Option<(&'a Line, bool)>,
    lines: Vec<Line>,
}

impl<'a> State<'a> {
    fn add(&mut self, section: &Section<'a>) {
        section.is_used.set(true);
        self.new = section.new.clone().or(self.new.take());
        self.old = section.old.clone().or(self.old.take());
        self.list = section.list.unwrap_or(self.list);
        self.override_by = section.override_by.or(self.override_by);
        self.lines.retain(|line| !section.lines.iter().any(|new| kind(new) == kind(line)));
        self.lines.extend(section.lines.iter().cloned());
    }

    /// Nothing if the two ways to say it cannot be written as one.
    fn who(&self) -> Option<Who> {
        self.new.clone().unwrap_or_default().and(self.old.clone().unwrap_or_default())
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
    let many = is_in(" header app-header errors type ", line.name());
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
    match nodes.iter_mut().find(|node| node.url == url) {
        Some(node) => node.has_twin |= has_twin && !node.is_exact && node.way.is_none(),
        None => nodes.push(Node { url: url.to_owned(), folder, lines: Vec::new(), is_exact: false, has_twin, way: None }),
    }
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
    /// One line `Require`, or a group of them.
    fn require(&mut self, line: &'a Line, in_all: bool) -> Option<Who> {
        let shown = self.shown(line);
        let refuse = |this: &mut Self, why: &str, fix: &str| {
            this.once(line.at(), format!("\"{shown}\" {why}"), Some(fix));
            None
        };
        if let Some(lines) = &line.block {
            let is_all = line.name() == "requireall";
            let mut who = if is_all { Who::default() } else { Who::nobody() };
            for line in lines {
                let one = self.require(line, is_all)?;
                let Some(both) = (if is_all { who.and(one) } else { who.or(one) }) else {
                    let fix = "Write the addresses that may come in as one line \"Require ip\"";
                    return refuse(self, "joins rules that do not fit into one list of addresses", fix);
                };
                who = both;
            }
            return match who {
                who if line.name() != "requirenone" => Some(who),
                Who { not, only: Some(only) } if in_all && not.is_empty() => Some(Who { not: only, only: None }),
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
                Who { not: Vec::new(), only: Some(vec!["127.0.0.0/8".to_owned(), "::1".to_owned()]) }
            }
            ("require", "ip") => match rest.iter().map(|text| net(text)).collect::<Option<Vec<_>>>() {
                Some(nets) if !nets.is_empty() => Who { not: Vec::new(), only: Some(nets) },
                _ => return refuse(self, "has an address that cannot be read", "Write addresses such as 192.0.2.7 or 10.0.0.0/8"),
            },
            ("require", "host" | "forward-dns") => {
                return refuse(
                    self,
                    "goes by a name, and jetgate only goes by addresses",
                    "Write the addresses, such as Require ip 192.0.2.7",
                );
            }
            ("require", "valid-user" | "user" | "group") => {
                let fix = "Write this site in our own language with \"login\" for now. See: jetgate words login";
                return refuse(self, "needs a login, which comes with a later step. Without it the folder would be open", fix);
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
            (true, Who { only: Some(nets), .. }) if in_all && !nets.is_empty() => Some(Who { not: nets, only: None }),
            _ => refuse(
                self,
                "does nothing in Apache unless it stands in <RequireAll>",
                "Put it into <RequireAll> next to \"Require all granted\"",
            ),
        }
    }

    /// `Order`, `Allow from` and `Deny from` of Apache 2.2.
    fn order(&mut self, lines: &[&'a Line]) -> Option<Who> {
        let (mut allow, mut deny, mut allow_wins) = (Who::nobody(), Who::nobody(), true);
        for line in lines {
            if line.name() == "order" {
                allow_wins = line.words.get(1).is_some_and(|order| order.text.eq_ignore_ascii_case("deny,allow"));
                continue;
            }
            let list = if line.name() == "allow" { &mut allow } else { &mut deny };
            for from in line.words.iter().skip(2) {
                let one = if from.text.eq_ignore_ascii_case("all") { Some(Who::default()) } else { None };
                let one = one.or_else(|| Some(Who { not: Vec::new(), only: Some(vec![net(&from.text)?]) }));
                let Some(both) = one.and_then(|one| list.clone().or(one)) else {
                    let text = format!("\"{}\" goes by {}, and jetgate only goes by addresses", self.shown(line), from.text);
                    self.once(line.at(), text, Some("Write the addresses, such as Require ip 192.0.2.7"));
                    return None;
                };
                *list = both;
            }
        }
        let everybody = Who::default();
        match (allow_wins, allow, deny) {
            (true, allow, deny) if allow == everybody || deny.is_nobody() => Some(everybody),
            (true, allow, deny) if deny == everybody => Some(allow),
            (true, allow, deny) if allow.is_nobody() => Some(Who { not: deny.only.unwrap_or_default(), only: None }),
            (true, ..) => {
                let text =
                    "\"Order deny,allow\" lets some addresses in although \"Deny from\" names them, and everybody else too".to_owned();
                self.once(lines[0].at(), text, Some("Write who may come in with \"Require ip\", or who may not with \"Require not ip\""));
                None
            }
            (false, _, deny) if deny == everybody => Some(Who::nobody()),
            (false, allow, deny) => Some(Who { not: deny.only.unwrap_or_default(), only: allow.only }),
        }
    }

    /// Whether folders without a start page show their files.
    fn options(&mut self, line: &'a Line) -> Option<bool> {
        let mut list = None;
        for word in &line.words[1..] {
            let (sign, name) = word.text.split_at(usize::from(word.text.starts_with(['+', '-'])));
            let name = name.to_ascii_lowercase();
            match (&*name, sign) {
                ("indexes" | "all", _) => list = Some(sign != "-"),
                ("execcgi" | "includes" | "includesnoexec", "" | "+") => {
                    let text = format!("\"{}\" lets files run as programs, and jetgate does not do that", self.shown(line));
                    let fix = format!("Take {} out if no page needs it, or let an app answer these addresses", word.text);
                    self.once(line.at(), text, Some(&fix));
                }
                ("multiviews", "" | "+") => {
                    let text = "MultiViews is left out: /about does not find about.html by itself here".to_owned();
                    self.once(line.at(), text, None);
                }
                ("symlinksifownermatch", "" | "+") | ("followsymlinks", "-") => {
                    let text = format!("\"{}\" limits which links count, and jetgate does not look at who owns a link", self.shown(line));
                    self.once(line.at(), text, None);
                }
                _ => {}
            }
            // Without a sign the line starts anew.
            if sign.is_empty() && list.is_none() {
                list = Some(false);
            }
        }
        list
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
                let list = self.options(line);
                all.push(Section { list, ..Section::new(line, place, (0, 0)) });
            }
            let is_folder = line.name().starts_with("directory") && line.block.is_some();
            let is_file = is_in(" files filesmatch ", line.name());
            if !is_folder && !is_file && !is_in(" location locationmatch ", line.name()) {
                continue;
            }
            let is_pattern = line.name().ends_with("match") || line.words.get(1).is_some_and(|word| word.text == "~");
            let Some(about) = line.words.last().filter(|_| line.words.len() > 1) else { continue };
            let is_wild = !is_pattern && about.text.contains(['*', '?', '[']);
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
            } else if is_folder {
                (!is_pattern && !is_wild).then(|| Place::Folder(about.text.trim_end_matches('/').to_owned()))
            } else if is_pattern {
                Some(Place::Pattern(vec![word(about, "~"), word(about, &*about.text)], None))
            } else {
                (about.text.starts_with('/') && !is_wild).then(|| Place::Address(about.text.clone()))
            };
            let Some(place) = place else {
                let text =
                    format!("this version cannot tell which addresses <{}> is about, and its rules would be missing", self.shown(line));
                let fix = "Write one section for each folder, or <LocationMatch> with a pattern for the address";
                self.once(line.at(), text, Some(fix));
                continue;
            };
            let rank = match &place {
                Place::Folder(folder) => (0, folder.matches('/').count()),
                _ if is_file => (2, 0),
                _ => (3, 0),
            };
            let mut section = Section::new(line, place, rank);
            let inner = line.block.as_deref().unwrap_or_default();
            let mut new = None;
            let mut old = Vec::new();
            for line in inner {
                match line.name() {
                    "require" | "requireall" | "requireany" | "requirenone" => {
                        let Some(one) = self.require(line, false) else { continue };
                        match new.take().unwrap_or_else(Who::nobody).or(one) {
                            Some(both) => new = Some(both),
                            None => {
                                let text =
                                    format!("\"{}\" and the lines \"Require\" next to it do not fit into one list", self.shown(line));
                                self.once(line.at(), text, Some("Put all of them into one <RequireAll>"));
                            }
                        }
                    }
                    "order" | "allow" | "deny" => old.push(line),
                    "options" => section.list = self.options(line).or(section.list),
                    "allowoverride" | "allowoverridelist" => {
                        let is_none = line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("none"));
                        section.override_by = Some((line, !is_none));
                    }
                    "files" | "filesmatch" if is_folder => {}
                    name if is_in(super::DONE, name) && !is_in(SETTINGS, name) => {
                        let text = format!("\"{}\" stands in a section, and this version only translates it outside", self.shown(line));
                        self.once(line.at(), text, Some("Write it next to the section, with the whole address"));
                    }
                    _ => self.other(line),
                }
            }
            section.new = new;
            if !old.is_empty() {
                section.old = self.order(&old);
            }
            let around: Vec<_> = around.iter().copied().chain([line]).collect();
            self.answers(inner, Asker { what: "about a header", site, around: &around }, &mut section.lines);
            self.pages(inner, &mut section.lines);
            self.kept(inner, &mut section.lines);
            self.smaller(inner, &[self.main, lines], &mut section.lines);
            self.marks(inner);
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

    /// Writes what the sections say into a site and its blocks.
    pub(super) fn merge(&mut self, all: &[&Section<'a>], root: Option<String>, blocks: Vec<Line>, from: &'a Line, out: &mut Vec<Line>) {
        let mut all = all.to_vec();
        // The order in the files stays where the rank is the same.
        all.sort_by_key(|section| section.rank);
        let mut nodes = vec![Node { url: String::new(), folder: root, lines: Vec::new(), is_exact: false, has_twin: false, way: None }];
        let mut others = Vec::new();
        for alias in blocks {
            let inner = alias.block.clone().unwrap_or_default();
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
                    found.iter().for_each(|url| add(&mut nodes, url, Some(folder.clone()), false));
                }
                Place::Address(url) if url.len() > 1 => {
                    let near = nodes[..known].iter().filter(|node| below(url, &node.url).is_some()).max_by_key(|node| node.url.len());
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
        let holds = |section: &Section| match &section.place {
            Place::Folder(start) => node.folder.as_deref().is_some_and(|folder| below(folder, start).is_some()),
            Place::Address(url) => below(&node.url, url).is_some(),
            Place::Pattern(..) => false,
        };
        let mut state = State::default();
        all.iter().filter(|section| holds(section)).for_each(|section| state.add(section));
        let mut out = node.lines.clone();
        out.extend(self.difference(&state, outer, false, from));
        self.look_for_overrides(node, &state, outer);
        // Of the blocks for names the first one counts. Those with a rule for visitors come first, the last word of Apache before.
        let mut patterns = Vec::new();
        for (number, section) in all.iter().enumerate() {
            let Place::Pattern(head, within) = &section.place else { continue };
            let is_inside = |start: &String| node.folder.as_deref().is_some_and(|folder| below(folder, start).is_some());
            if !within.as_ref().is_none_or(is_inside) {
                continue;
            }
            let mut inner = State::default();
            all.iter().filter(|one| holds(one) && one.rank <= section.rank).for_each(|one| inner.add(one));
            inner.add(section);
            all[number + 1..].iter().filter(|one| holds(one) && one.rank >= section.rank).for_each(|one| inner.add(one));
            let is_closed = [&section.new, &section.old].into_iter().flatten().any(Who::is_nobody);
            if is_closed && inner.who().is_none_or(|who| !who.is_nobody()) {
                let text = format!("a later section opens again what <{}> closes. These files stay closed here", self.shown(section.line));
                self.once(section.line.at(), text, None);
                inner.new = Some(Who::nobody());
            }
            let has_rule = section.new.is_some() || section.old.is_some();
            let lines = self.difference(&inner, &state, has_rule, section.line);
            if !lines.is_empty() {
                patterns.push((has_rule, number, block(head.clone(), lines)));
            }
        }
        patterns.sort_by_key(|(has_rule, number, _)| (!has_rule, usize::MAX - number));
        let patterns: Vec<_> = patterns.into_iter().map(|(.., block)| block).collect();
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
        match state.who() {
            Some(who) if has_rule || Some(&who) != outer.who().as_ref() => out.extend(who.lines(from)),
            Some(_) => {}
            None => {
                let text = "\"Require\" and \"Order\" with \"Allow from\" let different addresses in, and Apache asks both".to_owned();
                self.once(
                    from.at(),
                    text,
                    Some("Take the lines \"Order\", \"Allow from\" and \"Deny from\" out and write all of it with \"Require\""),
                );
            }
        }
        if state.list != outer.list {
            out.push(make(from, "list", vec![word(&from.words[0], if state.list { "on" } else { "off" })]));
        }
        let known: Vec<_> = outer.lines.iter().map(|line| text(std::slice::from_ref(line))).collect();
        out.extend(state.lines.iter().filter(|line| !known.contains(&text(std::slice::from_ref(line)))).cloned());
        out
    }

    /// Rules in `.htaccess` files would be missing.
    fn look_for_overrides(&mut self, node: &Node, state: &State<'a>, outer: &State<'a>) {
        let (Some(folder), Some((line, true))) = (&node.folder, state.override_by) else { return };
        let name = last(self.main, "accessfilename").map_or(".htaccess", |name| &*name.text);
        let found = Path::new(folder).ancestors().map(|folder| folder.join(name)).find(|file| file.is_file());
        if let Some(file) = found {
            let text = format!("\"{}\" lets {} count, and this version does not read it", self.shown(line), file.display());
            self.once(line.at(), text, Some("Move its lines into a <Directory> section for that folder, then write AllowOverride None"));
        } else if outer.override_by.is_none_or(|(known, _)| !std::ptr::eq(known, line)) {
            let text = format!("files named {name} in {folder} are not read. Look for them with: find {folder} -name {name}");
            self.once(line.at(), text, None);
        }
    }

    /// Says which sections no address leads to.
    pub(super) fn unused(&mut self, all: &[Section<'a>]) {
        for section in all.iter().filter(|section| !section.is_used.get()) {
            self.once(section.line.at(), format!("no address leads to <{}>, so it is left out", self.shown(section.line)), None);
        }
    }
}

impl<'a> Section<'a> {
    fn new(line: &'a Line, place: Place, rank: (u8, usize)) -> Self {
        Self { line, place, rank, new: None, old: None, list: None, override_by: None, lines: Vec::new(), is_used: Cell::new(false) }
    }
}
