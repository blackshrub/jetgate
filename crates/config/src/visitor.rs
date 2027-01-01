//! What tells an application who the visitor is: the name of a password, what a service has said that was asked, a certificate. The page
//! that it answers with may be meant for this visitor alone, so it is kept only if the key of the cache tells these visitors apart. And what
//! the application learns in this way, no visitor may say about itself.
use crate::{
    model::{Answer, App, Area, Asked, Branch, Config, Fcgi, Map, NewPath, Otherwise, Settings, Site, Speaks, Step, Test, To},
    tree::{At, Fix, Problem},
    value::{Piece, Text, Value},
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    iter,
    sync::Arc,
};

/// How jetgate knows a visitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Password,
    Question,
    Certificate,
}

/// Where the values of a site come from.
struct Sources<'c> {
    maps: &'c [Map],
    /// What `set` gives to each name, anywhere in the site.
    sets: HashMap<usize, Vec<Text>>,
    /// The names that get something from the answer of a service that was asked.
    asked: Vec<usize>,
    /// Nobody comes in without a certificate, so whether there is one says nothing.
    has_all: bool,
    /// The names that have one text for everybody.
    always: Vec<usize>,
}

/// What an application is told, by the names of the lines. Nothing stands for a header that it does not get.
type Told = Vec<(String, Option<Text>)>;

/// The same as it stands in a key.
type Lines = Vec<(String, Text)>;

/// Notes in every block with a cache which values the application gets that say who the visitor is, and that the key lacks.
pub fn mark(config: &mut Config) -> Vec<Problem> {
    let mut notes = Vec::new();
    for site in &mut config.sites {
        let sources = Sources::new(site, &config.maps);
        let (mut rewrites, mut tests) = (Vec::new(), Vec::new());
        site.steps.iter().chain(site.areas().iter().flat_map(|area| &area.steps)).for_each(|step| {
            new_paths(step, &mut rewrites);
            asked(step, &mut tests);
        });
        let has_certificates = site.tls.clients.is_some();
        for area in iter::once(&mut site.area).chain(site.named.values_mut()) {
            visit(area, &mut |area| {
                let named = sources.named(area, &rewrites);
                // Without these lines nobody has a name here, and with something for the same in the key each has pages of their own.
                let is_lost = |(value, same): &&(Value, Vec<Value>)| {
                    let has_names = match sources.way(value) {
                        Some(Way::Password) => area.settings.login.is_some(),
                        Some(Way::Question) => area.settings.ask.is_some(),
                        _ => has_certificates,
                    };
                    has_names && same.is_empty()
                };
                if let Some((value, _)) = named.iter().find(is_lost) {
                    notes.push((area.at, value.clone()));
                }
                if !named.is_empty() {
                    Arc::make_mut(&mut area.settings).cache.named = named;
                }
                let asked = sources.asked(area, &tests);
                if !asked.is_empty() {
                    Arc::make_mut(&mut area.settings).cache.asked = asked;
                }
            });
        }
    }
    notes.dedup_by_key(|(at, _)| *at);
    tell_apart(config);
    let note = |(at, value): (At, Value)| {
        let value = match &value {
            Value::Slot(number) => format!("{{{}}}", config.slots[*number]),
            value => value.to_string(),
        };
        let text = format!(
            "the application learns here who the visitor is, so the cache keeps no pages for visitors with a name. \
             With the name in its key, each of them has pages of their own: cache-key {{host}}{{uri}}{value}"
        );
        Problem::new(at, text, Fix::Nothing)
    };
    notes.into_iter().map(note).collect()
}

/// What a visitor says in a header of its own, whatever a block makes of it for its application.
const OF_CLIENTS: [&str; 9] =
    ["accept", "accept-encoding", "accept-language", "authorization", "content-type", "cookie", "origin", "referer", "user-agent"];

/// Whether this server alone knows such a value: who has logged in, or where somebody comes from.
fn is_about_visitor(value: &Value) -> bool {
    use Value::*;
    matches!(value, User | Token(_) | TokenHead(_) | Signed | SignedUntil)
        || matches!(value, TlsClient | TlsClientName | TlsClientIssuer | TlsClientSerial | TlsClientPrint)
        || matches!(value, Client | ClientNetwork | ClientPort | Peer | FrontClient | FrontClientPort)
        || value.is_place()
}

/// The applications that a site leads to, as far as the configuration names them.
fn applications(site: &Site, config: &Config) -> HashSet<String> {
    let mut all = HashSet::new();
    for area in site.areas() {
        let otherwise = area.settings.tries.as_ref().map(|(_, otherwise)| otherwise);
        let other = otherwise.and_then(|otherwise| if let Otherwise::Answer(answer) = otherwise { Some(&**answer) } else { None });
        for answer in iter::once(&area.answer).chain(other) {
            let Answer::App(app) = answer else { continue };
            match &app.to {
                To::Group(number) => all.extend(config.groups[*number].members.iter().map(|member| member.address.to_string())),
                // A part that only the request knows may be anything.
                To::Text(text) => all.extend(text.as_fixed().map(|text| text.split('/').next().unwrap_or(text).to_owned())),
            }
        }
    }
    all
}

/// Notes in every site the headers that no visitor may bring along, because its applications learn from this server in them who the visitor is.
/// It does not matter which block fills them: an application believes its headers, and does not know which block has sent a request. The same
/// holds for the other sites that lead to it.
pub fn mark_told(config: &mut Config) {
    let mut told: Vec<Vec<String>> = Vec::new();
    for site in &config.sites {
        let sources = Sources::new(site, &config.maps);
        let is_like_nginx = site.area.settings.like_nginx;
        // What a service has answered that was asked says it too.
        let is_answer = |value: &Value| matches!(value, Value::Slot(number) if sources.asked.contains(number));
        let is_known_here = |value: &Value| is_about_visitor(value) || is_answer(value);
        let mut names = BTreeSet::new();
        for area in site.areas() {
            let fcgi = if let Answer::App(app) = &area.answer { app.fcgi() } else { None };
            let params = fcgi.into_iter().flat_map(|fcgi| &fcgi.params);
            let params = params.filter_map(|(name, text, _)| Some((name.strip_prefix("HTTP_")?.replace('_', "-"), text)));
            let headers = area.settings.app_headers.iter().filter_map(|(name, text)| Some((name.clone(), text.as_ref()?)));
            for (name, text) in headers.chain(params) {
                let name = name.to_ascii_lowercase();
                let is_of_login = || sources.says(text, 0, &|value| matches!(value, Value::Login(_)));
                let is_own = || !is_like_nginx && !OF_CLIENTS.contains(&&*name) && sources.says(text, 0, &is_known_here);
                if name != "host" && !names.contains(&name) && (is_of_login() || is_own()) {
                    names.insert(name);
                }
            }
        }
        told.push(names.into_iter().collect());
    }
    let mut by_application: HashMap<String, BTreeSet<&String>> = HashMap::new();
    let reached: Vec<_> = config.sites.iter().map(|site| applications(site, config)).collect();
    for (names, applications) in told.iter().zip(&reached).filter(|(names, _)| !names.is_empty()) {
        applications.iter().for_each(|name| by_application.entry(name.clone()).or_default().extend(names));
    }
    let of_others = |own: &[String], site: &Site, applications: &HashSet<String>| -> Vec<String> {
        let others = applications.iter().filter_map(|name| by_application.get(name)).flatten().copied();
        let others: BTreeSet<&String> = others.filter(|_| !site.area.settings.like_nginx).chain(own).collect();
        others.into_iter().cloned().collect()
    };
    let all: Vec<_> = told.iter().zip(&config.sites).zip(&reached).map(|((own, site), reached)| of_others(own, site, reached)).collect();
    config.sites.iter_mut().zip(all).for_each(|(site, names)| site.told = names);
}

/// Goes through a block and all those in it.
pub fn visit(area: &mut Arc<Area>, each: &mut impl FnMut(&mut Area)) {
    let area = Arc::make_mut(area);
    each(area);
    area.below.iter_mut().chain(&mut area.cases).for_each(|inner| visit(inner, each));
}

fn branches(step: &Step) -> &[Branch] {
    if let Step::If(branches) = step.inner() { branches } else { &[] }
}

fn new_paths(step: &Step, out: &mut Vec<Text>) {
    if let Step::Rewrite { to, .. } = step.inner() {
        out.push(to.clone());
    }
    branches(step).iter().flat_map(|branch| &branch.steps).for_each(|step| new_paths(step, out));
}

/// What the conditions look at.
fn asked(step: &Step, out: &mut Vec<Text>) {
    for branch in branches(step) {
        out.extend(branch.test.iter().flat_map(Test::texts).cloned());
        branch.steps.iter().for_each(|step| asked(step, out));
    }
}

pub(crate) fn new_values(step: &Step, out: &mut HashMap<usize, Vec<Text>>) {
    if let Step::Set(slot, text) = step.inner() {
        out.entry(*slot).or_default().push(text.clone());
    }
    branches(step).iter().flat_map(|branch| &branch.steps).for_each(|step| new_values(step, out));
}

/// What an application is told, except what is a part of the key when no line sets one.
fn told(settings: &Settings, app: &App) -> Told {
    // These two are about the connection, and no page is different for them.
    let of_connection = |name: &str| ["connection", "upgrade"].iter().any(|other| name.eq_ignore_ascii_case(other));
    let headers = settings.app_headers.iter().filter(|(name, _)| !of_connection(name));
    let mut all: Told = headers.map(|(name, text)| (name.to_ascii_lowercase(), text.clone())).collect();
    // No header has a space in its name.
    let mut add = |name: String, text: Option<&Text>| all.extend(text.map(|text| (name, Some(text.clone()))));
    add("app name".to_owned(), settings.app_name.as_ref());
    add("app from".to_owned(), settings.app_from.as_ref());
    if let Speaks::Fcgi(fcgi) = &app.speaks {
        let Fcgi { index, root, key, params, .. } = &**fcgi;
        add("app index".to_owned(), index.as_ref());
        add("app root".to_owned(), root.as_ref());
        add("app key".to_owned(), key.as_ref());
        add("app files".to_owned(), settings.root.as_ref().map(|folder| &folder.root));
        settings.index.iter().for_each(|text| add("app page".to_owned(), Some(text)));
        params.iter().for_each(|(name, text, _)| add(format!("app {name}"), Some(text)));
        if !params.iter().any(|(name, ..)| name == "REMOTE_USER") {
            add("app REMOTE_USER".to_owned(), Some(&Value::User.into()));
        }
    }
    all
}

/// The application of a block that keeps what it answers.
fn kept(area: &Area) -> Option<&App> {
    if let Answer::App(app) = &area.answer { area.settings.cache.store.is_some().then_some(app) } else { None }
}

/// Everything in a block that its key has to know: what the application is told, and with a key of its own also which one it is.
fn lines(area: &Area, groups: &[String]) -> Option<Told> {
    let app = kept(area)?;
    let mut all = told(&area.settings, app);
    if area.settings.cache.key.is_some() {
        let to = match &app.to {
            To::Group(number) => Text::fixed(&*groups[*number]),
            To::Text(text) => text.clone(),
        };
        all.push(("app".to_owned(), Some(to)));
        let path = app.path.as_ref().map(|path| match path {
            NewPath::Whole(text) => text.clone(),
            NewPath::Start { skip, by } => Text::fixed(format!("{skip} {by}")),
        });
        all.extend(path.map(|path| ("app path".to_owned(), Some(path))));
    }
    Some(all)
}

/// Notes in every block with a cache what the configuration itself decides about a page beside its address: what the application is told
/// under a condition, by a map or by `set`, and where the site is open if another one could answer for the same address. Two visitors with
/// different lines never get the same page.
fn tell_apart(config: &mut Config) {
    let groups: Vec<String> = config.groups.iter().map(|group| group.name.clone()).collect();
    let places = places(config, &groups);
    let mut maps = std::mem::take(&mut config.maps);
    for (site, place) in config.sites.iter_mut().zip(places) {
        let sources = Sources::new(site, &[]);
        let mut choices = Choices { sources, maps: &mut maps, forms: HashMap::new(), place, chooses_paths: chooses_paths(site) };
        for area in iter::once(&mut site.area).chain(site.named.values_mut()) {
            choices.mark(area, &groups);
        }
        for cache in site.areas().into_iter().filter(|area| kept(area).is_some()).map(|area| &area.settings.cache) {
            if let Some(store) =
                cache.store.filter(|_| cache.has_forms || !cache.apart.is_empty() || cache.key.as_ref().is_some_and(|key| !key.is_clear()))
            {
                config.caches[store].has_forms = true;
            }
        }
    }
    config.maps = maps;
}

/// Whether the conditions of a site send some of those who ask for an address to another path than the others.
fn chooses_paths(site: &Site) -> bool {
    fn has_path(step: &Step) -> bool {
        matches!(step.inner(), Step::Rewrite { .. }) || is_chosen(step)
    }
    fn is_chosen(step: &Step) -> bool {
        // The new path says who the visitor is.
        matches!(step, Step::Late(step) if matches!(**step, Step::Rewrite { .. }))
            || branches(step).iter().flat_map(|branch| &branch.steps).any(has_path)
    }
    let tries = |area: &&Arc<Area>| area.cases.iter().any(|case| case.settings.tries != area.settings.tries);
    site.steps.iter().chain(site.areas().iter().flat_map(|area| &area.steps)).any(is_chosen) || site.areas().iter().any(tries)
}

/// Where a site is open, for each site whose pages could have the key of another one: the name that a visitor asks for may belong to a site
/// at another address, and a key of its own may leave the name out.
fn places(config: &Config, groups: &[String]) -> Vec<Option<(String, Text)>> {
    let mut open = vec![BTreeSet::new(); config.sites.len()];
    for listener in &config.listeners {
        let hosts = &listener.hosts;
        let parts = hosts.ends.iter().chain(&hosts.starts).map(|(_, target)| target);
        let all = hosts
            .exact
            .values()
            .chain(parts)
            .chain(hosts.patterns.iter().map(|(_, target)| target))
            .chain(&hosts.other)
            .chain(&hosts.first);
        for target in all {
            if let Some(open) = open.get_mut(target.site) {
                open.insert(listener.address.to_string());
            }
        }
    }
    // For each store: which application answers, and whether the key says so, and whether it says the name of the site.
    let says_name = |value: &Value| {
        matches!(value, Value::Host | Value::Site | Value::ServerName)
            || matches!(value, Value::Header(name) if name.eq_ignore_ascii_case("host"))
    };
    let of_site = |site: &Site| -> Vec<(usize, String, bool, bool)> {
        let pages = site.areas().into_iter().filter_map(|area| {
            let (app, cache) = (kept(area)?, &area.settings.cache);
            let app = match &app.to {
                To::Group(number) => groups[*number].clone(),
                To::Text(text) => text.to_string(),
            };
            let has_name = cache.key.as_ref().is_none_or(|text| text.values().any(says_name));
            Some((cache.store?, app, cache.key.is_some(), has_name))
        });
        pages.collect()
    };
    let all: Vec<_> = config.sites.iter().map(of_site).collect();
    let place = |number: usize| {
        let mut others = (0..all.len()).filter(|other| *other != number);
        let could_meet = |other: usize| {
            all[number].iter().any(|(store, app, is_own, has_name)| {
                all[other].iter().filter(|(theirs, ..)| theirs == store).any(|(_, other_app, is_theirs, has_theirs)| {
                    let is_same_app = app == other_app;
                    // Two sites with one key and one application share their pages, which is what the key is for.
                    let without_name = *is_own && *is_theirs && !has_name && !has_theirs && !is_same_app;
                    without_name || open[number] != open[other] && (is_same_app || *is_own && *is_theirs)
                })
            })
        };
        let names = config.sites[number].names.first().cloned().unwrap_or_default();
        let open: Vec<&str> = open[number].iter().map(|address| &**address).collect();
        others.any(could_meet).then(|| ("site".to_owned(), Text::fixed(format!("{names} {}", open.join(" ")))))
    };
    (0..all.len()).map(place).collect()
}

/// What the configuration chooses in the texts of a site.
struct Choices<'m> {
    sources: Sources<'static>,
    maps: &'m mut Vec<Map>,
    /// The maps that say only what the configuration has chosen, by the numbers of those that they come from.
    forms: HashMap<usize, Text>,
    /// Where the site is open, if a page has to say it.
    place: Option<(String, Text)>,
    /// Some visitors get to another path than the others.
    chooses_paths: bool,
}

/// The lines that are not the same as those of most visitors. One that only those get is named without its value.
fn different(lines: &Lines, usual: &Lines) -> Lines {
    fn of<'l>(all: &'l Lines, name: &'l str) -> impl Iterator<Item = &'l Text> {
        all.iter().filter(move |(other, _)| other == name).map(|(_, text)| text)
    }
    let is_apart = |(name, text): &&(String, Text)| text.values().next().is_some() || !of(lines, name).eq(of(usual, name));
    let is_gone = |(name, _): &&(String, Text)| of(lines, name).next().is_none();
    let gone = usual.iter().filter(is_gone).map(|(name, _)| (name.clone(), Text::fixed(OF_VISITOR)));
    lines.iter().filter(is_apart).cloned().chain(gone).collect()
}

impl Choices<'_> {
    fn mark(&mut self, area: &mut Arc<Area>, groups: &[String]) {
        let area = Arc::make_mut(area);
        let mut all: Vec<Option<Lines>> = Vec::new();
        for area in iter::once(&*area).chain(area.cases.iter().map(|case| &**case)) {
            let told = lines(area, groups);
            all.push(told.map(|told| told.into_iter().map(|(name, text)| (name, self.form(&text))).collect()));
        }
        self.note_logins(area);
        // Most visitors meet no condition, and what they all get needs no words.
        let usual = all.iter().flatten().next().cloned().unwrap_or_default();
        all.iter_mut().flatten().for_each(|lines| *lines = different(lines, &usual));
        let has_forms = self.chooses_paths || all.iter().flatten().any(|lines| !lines.is_empty());
        let place = &self.place;
        let write = |area: &mut Area, lines: Option<Lines>| {
            if let Some(lines) = lines.filter(|_| has_forms || place.is_some()) {
                let cache = &mut Arc::make_mut(&mut area.settings).cache;
                (cache.has_forms, cache.apart) = (has_forms, place.iter().cloned().chain(lines).collect());
            }
        };
        let mut all = all.into_iter();
        write(area, all.next().flatten());
        let tries = area.settings.tries.clone();
        for (case, lines) in area.cases.iter_mut().zip(all) {
            let case = Arc::make_mut(case);
            write(case, lines);
            if case.settings.tries != tries {
                Arc::make_mut(&mut case.settings).tries_by_case = true;
            }
        }
        let cases = area.cases.iter_mut().flat_map(|case| Arc::make_mut(case).below.iter_mut());
        area.below.iter_mut().chain(cases).for_each(|inner| self.mark(inner, groups));
    }

    /// Notes where the login for the application is one of the configuration, and the visitor has nothing to do with it.
    fn note_logins(&self, area: &mut Area) {
        let is_own = |area: &Area| {
            let is_login = |(name, _): &&(String, Option<Text>)| name.eq_ignore_ascii_case("authorization");
            let login = area.settings.app_headers.iter().find(is_login).filter(|_| kept(area).is_some());
            login.and_then(|(_, text)| text.as_ref()).is_some_and(|text| !self.is_of_visitor(text, 0))
        };
        if is_own(area) {
            Arc::make_mut(&mut area.settings).cache.has_own_login = true;
        }
        for case in &mut area.cases {
            if is_own(case) {
                Arc::make_mut(&mut Arc::make_mut(case).settings).cache.has_own_login = true;
            }
        }
    }

    /// Whether the visitor has a part in this text.
    fn is_of_visitor(&self, text: &Text, depth: usize) -> bool {
        text.values().any(|value| match value {
            _ if depth > 8 => true,
            Value::Map(number) => {
                let map = &self.maps[*number];
                iter::once(&map.other).chain(&map.values).any(|text| self.is_of_visitor(text, depth + 1))
            }
            Value::Slot(number) => {
                let texts = self.sources.sets.get(number).filter(|_| !self.sources.asked.contains(number));
                texts.is_none_or(|texts| texts.iter().any(|text| self.is_of_visitor(text, depth + 1)))
            }
            Value::Signed | Value::Defined(_) => false,
            _ => true,
        })
    }

    /// A line as the configuration has chosen it.
    fn form(&mut self, text: &Option<Text>) -> Text {
        text.as_ref().map_or_else(|| Text::fixed(""), |text| self.of_text(text, 0))
    }

    /// The same text with a star for everything that comes from the visitor, or that says something about this one request only.
    fn of_text(&mut self, text: &Text, depth: usize) -> Text {
        let mut out: Vec<Piece> = Vec::new();
        for piece in &text.0 {
            let form = match piece {
                Piece::Value(value) => self.of_value(value, depth),
                Piece::Fixed(_) => Text(vec![piece.clone()]),
            };
            for piece in form.0 {
                match (out.last_mut(), piece) {
                    (Some(Piece::Fixed(before)), Piece::Fixed(more)) => before.push_str(&more),
                    (_, piece) => out.push(piece),
                }
            }
        }
        Text(out)
    }

    fn of_value(&mut self, value: &Value, depth: usize) -> Text {
        let from_visitor = || Text::fixed(OF_VISITOR);
        if depth > 8 {
            return from_visitor();
        }
        match value {
            Value::Map(number) => self.of_map(*number, depth),
            Value::Slot(number) => {
                let texts = self.sources.sets.get(number).cloned().unwrap_or_default();
                let mut forms: Vec<Text> = texts.iter().map(|text| self.of_text(text, depth + 1)).collect();
                match forms.pop() {
                    Some(only) if self.sources.always.contains(number) => only,
                    // What was set is known as a whole only, so if one of the texts is chosen here, all count.
                    Some(last) if forms.iter().chain([&last]).any(|form| *form != from_visitor()) => value.clone().into(),
                    _ => from_visitor(),
                }
            }
            Value::Signed | Value::Defined(_) => value.clone().into(),
            _ => from_visitor(),
        }
    }

    fn of_map(&mut self, number: usize, depth: usize) -> Text {
        if let Some(form) = self.forms.get(&number) {
            return form.clone();
        }
        // A map that leads to itself again.
        self.forms.insert(number, Text::fixed(OF_VISITOR));
        let mut map = self.maps[number].clone();
        map.other = self.of_text(&map.other, depth + 1);
        for text in &mut map.values {
            *text = self.of_text(text, depth + 1);
        }
        let form = if map.values.iter().all(|text| *text == map.other) && map.other.as_fixed().is_some() {
            map.other
        } else {
            self.maps.push(map);
            Value::Map(self.maps.len() - 1).into()
        };
        self.forms.insert(number, form.clone());
        form
    }
}

/// Stands in a key for what comes from the visitor.
const OF_VISITOR: &str = "*";

impl<'c> Sources<'c> {
    fn new(site: &Site, maps: &'c [Map]) -> Self {
        let (mut sets, mut asked) = (HashMap::new(), Vec::new());
        site.steps.iter().for_each(|step| new_values(step, &mut sets));
        for area in site.areas() {
            area.steps.iter().for_each(|step| new_values(step, &mut sets));
            for (slot, text) in area.settings.ask.iter().flat_map(|ask| &ask.sets) {
                // The others say how it went, and not what the service has said.
                if text.values().any(|value| matches!(value, Value::AppHeader(_) | Value::Answer(_))) {
                    asked.push(*slot);
                }
            }
        }
        let is_always = |step: &Step| if let Step::Set(slot, _) = step.inner() { sets[slot].len() == 1 } else { false };
        let always = site.steps.iter().filter(|step| is_always(step));
        let always = always.filter_map(|step| if let Step::Set(slot, _) = step.inner() { Some(*slot) } else { None }).collect();
        Self { maps, sets, asked, has_all: matches!(site.tls.clients, Some((_, true))), always }
    }

    fn way(&self, value: &Value) -> Option<Way> {
        match value {
            Value::User => Some(Way::Password),
            Value::Slot(number) if self.asked.contains(number) => Some(Way::Question),
            Value::TlsClient if self.has_all => None,
            Value::TlsClient | Value::TlsClientName | Value::TlsClientIssuer | Value::TlsClientSerial | Value::TlsClientPrint => {
                Some(Way::Certificate)
            }
            _ => None,
        }
    }

    /// The values that say who the visitor is, each with those of the key that tell the same visitors apart.
    fn named(&self, area: &Area, rewrites: &[Text]) -> Vec<(Value, Vec<Value>)> {
        let Some(app) = kept(area) else { return Vec::new() };
        let (settings, cache) = (&*area.settings, &area.settings.cache);
        let (mut all, mut key): (Vec<Text>, _) = (told(settings, app).into_iter().filter_map(|(_, text)| text).collect(), Vec::new());
        if let Some(text) = &cache.key {
            key = self.parts(text, 0);
            if let To::Text(text) = &app.to {
                all.push(text.clone());
            }
            if let Some(NewPath::Whole(text)) = &app.path {
                all.push(text.clone());
            }
            all.extend_from_slice(rewrites);
        }
        let mut found = Vec::new();
        all.iter().for_each(|text| self.find(text, &key, 0, &mut found));
        // Whoever has it gets pages that nobody keeps, as two lines say already.
        let is_apart = |value: &Value| [&cache.skip, &cache.leave_out].iter().all(|texts| texts.contains(&value.clone().into()));
        found.retain(|value| !is_apart(value));
        let with_key = |value: Value| {
            // Two authorities can give out the same serial number.
            let tells_apart = |other: &Value| match other {
                Value::TlsClient => false,
                Value::TlsClientIssuer => value == *other,
                Value::TlsClientSerial => value == *other || key.contains(&Value::TlsClientIssuer),
                _ => true,
            };
            let same = key.iter().filter(|other| tells_apart(other) && self.way(other) == self.way(&value)).cloned().collect();
            (value, same)
        };
        found.into_iter().map(with_key).collect()
    }

    /// The cookies and the fields of the query that decide in this block what is kept and for whom, with their names as an application may
    /// read them. `tests` is what the conditions of the site look at: they can choose each of its lines.
    fn asked(&self, area: &Area, tests: &[Text]) -> Vec<Asked> {
        let cache = &area.settings.cache;
        let mut found: Vec<Asked> = Vec::new();
        if kept(area).is_some() {
            cache.key.iter().chain(&cache.skip).chain(&cache.leave_out).chain(tests).for_each(|text| self.find_asked(text, 0, &mut found));
        }
        let has = |wanted: &Value| cache.key.iter().flat_map(Text::values).any(|value| value == wanted);
        let has_query = cache.key.is_none() || has(&Value::Uri) || has(&Value::Query);
        for asked in &mut found {
            asked.is_apart = has(&asked.value) || has_query && matches!(asked.value, Value::Field(_));
        }
        found
    }

    fn find_asked(&self, text: &Text, depth: usize, out: &mut Vec<Asked>) {
        for value in text.values().filter(|_| depth < 8) {
            match value {
                Value::Cookie(name) | Value::Field(name) if out.iter().all(|other| other.value != *value) => {
                    let like = name.trim_end_matches('*').replace('.', "_").to_ascii_lowercase();
                    out.push(Asked { value: value.clone(), like, is_apart: false });
                }
                Value::Map(number) => {
                    let map = &self.maps[*number];
                    let texts = [&map.from, &map.other].into_iter().chain(&map.values);
                    texts.for_each(|text| self.find_asked(text, depth + 1, out));
                }
                Value::Slot(number) => {
                    self.sets.get(number).into_iter().flatten().for_each(|text| self.find_asked(text, depth + 1, out));
                }
                _ => {}
            }
        }
    }

    /// The values in a key, also those that a name brings into it. If a name has several, only what is in all of them is sure.
    fn parts(&self, text: &Text, depth: usize) -> Vec<Value> {
        let mut all: Vec<Value> = text.values().cloned().collect();
        for value in text.values() {
            let Value::Slot(number) = value else { continue };
            let mut sets = self.sets.get(number).into_iter().flatten().filter(|_| depth < 8).map(|text| self.parts(text, depth + 1));
            if let Some(first) = sets.next() {
                all.extend(sets.fold(first, |sure, other| sure.into_iter().filter(|value| other.contains(value)).collect()));
            }
        }
        all
    }

    /// Whether a text has such a value, also behind maps and names.
    fn says(&self, text: &Text, depth: usize, is_such: &impl Fn(&Value) -> bool) -> bool {
        text.values().filter(|_| depth < 8).any(|value| match value {
            value if is_such(value) => true,
            Value::Map(number) => {
                let map = &self.maps[*number];
                [&map.from, &map.other].into_iter().chain(&map.values).any(|text| self.says(text, depth + 1, is_such))
            }
            Value::Slot(number) => self.sets.get(number).into_iter().flatten().any(|text| self.says(text, depth + 1, is_such)),
            _ => false,
        })
    }

    /// Finds the values in a text that say who the visitor is, also behind maps and names, except those in the key.
    fn find(&self, text: &Text, key: &[Value], depth: usize, out: &mut Vec<Value>) {
        for value in text.values().filter(|value| depth < 8 && !key.contains(value)) {
            if self.way(value).is_some() && !out.contains(value) {
                out.push(value.clone());
            }
            match value {
                Value::Map(number) => {
                    let map = &self.maps[*number];
                    let texts = [&map.from, &map.other].into_iter().chain(&map.values);
                    texts.for_each(|text| self.find(text, key, depth + 1, out));
                }
                Value::Slot(number) => {
                    self.sets.get(number).into_iter().flatten().for_each(|text| self.find(text, key, depth + 1, out));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        load::load,
        tree::{Sources, parse},
    };
    use std::path::Path;

    /// How many values name a visitor of this site, in the block that answers `/`, and how many notes there are.
    fn count(lines: &str) -> (usize, usize) {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("test.conf"), format!("example.com {{\ncache 1m\napp :3000\n{lines}\n}}"));
        let (config, notes) = load(&parse(&sources, file).unwrap(), Path::new("")).unwrap_or_else(|all| panic!("{lines}: {}", all[0].text));
        (config.sites[0].find(b"/").settings.cache.named.len(), notes.len())
    }

    /// The headers that no visitor of the first site may bring along.
    fn told(text: &str) -> String {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("test.conf"), text.to_owned());
        let (config, _) = load(&parse(&sources, file).unwrap(), Path::new("")).unwrap_or_else(|all| panic!("{text}: {}", all[0].text));
        let usual = ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];
        config.sites[0].told.iter().filter(|name| !usual.contains(&&***name)).cloned().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn a_header_about_the_visitor_is_told_by_this_server_alone() {
        for (lines, wanted) in [
            ("/a/* {\napp-header X-User {user}\n}", "x-user"),
            ("/a/* {\nset {who} {user}\napp-header X-User {who}\n}", "x-user"),
            ("/a/* {\nif {method} is GET {\napp-header X-User {user}\n}\n}", "x-user"),
            ("/a/* {\nask :9000/verify { pass X-Role Remote-User }\n}", "remote-user x-role"),
            ("/a/* {\nask :9000/verify { pass Authorization Remote-User }\n}", "remote-user"),
            ("/a/* {\napp-header X-Cert {tls.client.name}\n}", "x-cert"),
            ("/a/* {\napp-header X-Address \"{client}:{client.port}\"\n}", "x-address"),
            ("/a/* {\nfiles /var/www\nphp unix:/run/php.sock {\nparam HTTP_X_USER {user}\nparam USER {user}\n}\n}", "x-user"),
            // These say nothing about who it is, or every client has them.
            ("/a/* {\napp-header X-Id {id}\napp-header X-Shop {cookie.shop}\napp-header X-Fixed yes\napp-header -X-Gone\n}", ""),
            ("/a/* {\napp-header Host {user}.internal\napp-header Authorization {user}\napp-header Cookie who={user}\n}", ""),
        ] {
            assert_eq!(told(&format!("example.com {{\napp :3000\n{lines}\n}}")), wanted, "{lines}");
        }
        // Another site tells it to the same application, however that one is named.
        let group = "group shop {\n127.0.0.1:3000\n127.0.0.1:3001\n}";
        let other = |app: &str| format!("{group}\nexample.com {{\napp {app}\n}}\nexample.net {{\napp shop\napp-header X-User {{user}}\n}}");
        for (app, wanted) in [("shop", "x-user"), ("127.0.0.1:3001", "x-user"), ("http://127.0.0.1:3000/a", "x-user"), (":3002", "")] {
            assert_eq!(told(&other(app)), wanted, "{app}");
        }
    }

    #[test]
    fn a_name_is_found_wherever_it_goes() {
        let ask = "ask 127.0.0.1:9091/verify { pass Remote-User X-Role }";
        for (lines, named, notes) in [
            ("", 0, 0),
            ("login ./users", 0, 0),
            ("app-header X-User {user}", 1, 0),
            ("login ./users\napp-header X-User {user}", 1, 1),
            ("login ./users\napp-header X-User {user}\ncache-key {uri}{user}", 0, 0),
            ("login ./users\nset {who} {user}\napp-header X-User {who}", 1, 1),
            ("login ./users\nset {who} {user}\napp-header X-User {who}\ncache-key {uri}{who}", 0, 0),
            ("login ./users\nset {who} {uri}{user}\napp-header X-User {user}\ncache-key {who}", 0, 0),
            (
                "login ./users\nset {who} {uri}{user}\nif {method} is GET {\nset {who} {uri}\n}\napp-header X-User {user}\ncache-key {who}",
                1,
                1,
            ),
            ("login ./users\nrewrite ^/me$ /of/{user}", 0, 0),
            ("login ./users\nrewrite ^/me$ /of/{user}\ncache-key {uri}", 1, 1),
            ("login ./users\napp-header X-User {user}\ncache-private {user}", 0, 0),
            ("ask 127.0.0.1:9091/verify", 0, 0),
            (ask, 2, 1),
            (&format!("{ask}\ncache-key {{uri}}{{ask.x-role}}"), 1, 0),
            ("ask 127.0.0.1:9091/verify { set {how} {app.status} }\napp-header X-How {how}", 0, 0),
            ("client-certificates ca.pem\napp-header X-Good {tls.client}", 0, 0),
            ("client-certificates ca.pem optional\napp-header X-Good {tls.client}", 1, 1),
            ("client-certificates ca.pem\napp-header X-Who {tls.client.name}", 1, 1),
            ("client-certificates ca.pem\napp-header X-Who {tls.client.name}\ncache-key {uri}{tls.client.print}", 1, 0),
            ("client-certificates ca.pem\napp-header X-Who {tls.client.name}\ncache-key {uri}{tls.client.serial}", 1, 1),
            ("client-certificates ca.pem\napp-header X-Who {tls.client.name}\ncache-key {uri}{tls.client.issuer}{tls.client.serial}", 1, 0),
        ] {
            assert_eq!(count(lines), (named, notes), "{lines}");
        }
    }

    #[test]
    fn scripts_learn_the_name_by_themselves() {
        let php = "/* php unix:/run/php.sock\nfiles /var/www";
        for (lines, notes) in [("", 0), ("login ./users", 1), ("login ./users\ncache-key {uri}{user}", 0)] {
            let mut sources = Sources::default();
            let file = sources.add(Path::new("test.conf"), format!("example.com {{\ncache 1m\n{lines}\n{php}\n}}"));
            let (_, all) = load(&parse(&sources, file).unwrap(), Path::new("")).unwrap_or_else(|all| panic!("{lines}: {}", all[0].text));
            assert_eq!(all.len(), notes, "{lines}");
        }
    }

    /// The lines that stand in the keys of the pages at `/`, for visitors that meet no condition and for those that meet the first one.
    fn apart(lines: &str) -> Vec<String> {
        let mut sources = Sources::default();
        let maps = "map {role} from {cookie.role} {\nadmin admin\nelse guest\n}\nmap {same} from {cookie.role} {\nadmin one\nelse one\n}\n\
                    map {up} from {header.upgrade} {\n\"\" close\nelse upgrade\n}\nmap {theirs} from {cookie.a} {\na {cookie.b}\nelse {cookie.c}\n}\n";
        let text = format!("{maps}example.com {{\ncache 1m\napp :3000\n{lines}\n}}");
        let file = sources.add(Path::new("test.conf"), text);
        let (config, _) = load(&parse(&sources, file).unwrap(), Path::new("")).unwrap_or_else(|all| panic!("{lines}: {}", all[0].text));
        let area = config.sites[0].find(b"/");
        let told = |case: usize| {
            let cache = &area.in_case(case).settings.cache;
            assert_eq!(cache.has_forms, area.settings.cache.has_forms, "{lines}");
            cache.apart.iter().map(|(name, text)| format!("{name}: {}", text.as_fixed().unwrap_or("?")))
        };
        let all: Vec<String> = told(0).chain(["|".to_owned()]).chain(told(1)).collect();
        assert_eq!(config.caches[0].has_forms, area.settings.cache.has_forms, "{lines}");
        all
    }

    #[test]
    fn a_key_says_what_the_configuration_has_chosen_and_no_more() {
        let is_admin = |line: &str| format!("if {{cookie.role}} is admin {{\n{line}\n}}");
        for (lines, wanted) in [
            // What nearly every site has costs nothing.
            ("app-header X-Real-IP {client}\napp-header X-Id {id}\napp-header X-A b\napp-header Connection {up}".to_owned(), "|"),
            (format!("app-header X-A {{theirs}}\n{}", is_admin("header X-Robots no")), "|"),
            ("app-header X-A {same}".to_owned(), "|"),
            ("set {a} one\napp-header X-A {a}".to_owned(), "|"),
            (is_admin("app-header X-A b"), "| x-a: b"),
            (is_admin("app-header X-A {cookie.b}"), "| x-a: *"),
            (format!("app-header X-A a\n{}", is_admin("app-header -X-A")), "| x-a: "),
            (
                format!("app-header X-A a\n{}", is_admin("app-header none")),
                "| host: * x-forwarded-for: * x-forwarded-proto: * x-forwarded-host: * x-a: *",
            ),
            ("app-header X-A {role}".to_owned(), "x-a: ? | x-a: ?"),
            ("app-header X-A {role}-{client}".to_owned(), "x-a: ? | x-a: ?"),
            (format!("set {{a}} one\napp-header X-A {{a}}\n{}", is_admin("set {a} two")), "x-a: ? | x-a: ?"),
            // The application is a part of every key, but not of one that the configuration gives.
            (is_admin("app :4000"), "|"),
            (format!("cache-key {{uri}}\n{}", is_admin("app :4000")), "| app: :4000"),
        ] {
            assert_eq!(apart(&lines).join(" "), wanted, "{lines}");
        }
    }
}
