//! The configuration, made ready for the workers.
use crate::{
    application::{self, Group, Names as Lookup},
    clock,
    exchange::Made,
    files::{Entry, Files, Shelf},
    http::{Names, has_word, write_field},
    known::CONDITIONS,
    learned::Learner,
    limits::Counter,
    log::{self, Log},
    memory,
    runtime::{here, sleep},
    secure::Ports,
    smaller::{Encoders, Improver, Smaller},
};
use cache::{Near, Store};
use config::{
    model::{self, Area, Change, Config, Expires, Hosts, Times},
    value::{Piece, Text, Value},
};
use firewall::{
    engine::{self, Firewall, Inspection},
    program, source,
};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::HashMap,
    fmt::Write,
    path::Path,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

/// What all workers use.
pub struct Live {
    pub config: Config,
    pub ports: Ports,
    firewalls: Vec<Firewall>,
    /// By the number of the block.
    ready: Vec<Ready>,
    pub counters: Vec<Counter>,
    pub logs: Vec<Log>,
    pub lookup: Lookup,
    pub stores: Vec<Store>,
    shelf: Shelf,
    pub improver: Improver,
    /// The name of this machine.
    pub machine: String,
}

/// What can be worked out once for a block.
#[derive(Default)]
pub struct Ready {
    /// Lines for all answers, and lines for good ones only.
    pub every: Vec<u8>,
    pub good: Vec<u8>,
    /// Those that depend on the request, and whether they are for all answers.
    pub filled: Vec<(String, Text, bool)>,
    /// Headers of an application's answer that end here.
    pub dropped: Names,
    /// Headers of a request that the application does not get, or gets as we write them.
    pub replaced: Names,
    pub added: Vec<u8>,
    pub added_filled: Vec<(String, Text)>,
    /// The application is asked for the name that the visitor asked for.
    pub keeps_host: bool,
    /// Somebody wants to know the header lines of the answer afterwards, or those of the application's.
    pub wants_answer: bool,
    pub wants_reply: bool,
    /// Others are believed about the address of a visitor than in the rest of the site.
    pub trusts_others: bool,
    /// The configuration names a path whose name begins with a dot, so it is there to be seen.
    pub shows_hidden: bool,
    /// What is dropped from an answer if the visitor has it already.
    pub dropped_if_known: Names,
    /// The number of the store for the answers of the application, and how they are kept there.
    pub cache: Option<(usize, Arc<cache::Settings>)>,
    /// Headers that the application does not get when it is asked for a page that others may get too.
    pub replaced_for_all: Names,
    /// One of these says before anybody is asked that the answer will not be kept.
    pub left_out: Vec<Text>,
    /// How answers get smaller, and what is dropped from the head of one that does.
    pub smaller: Option<Smaller>,
    /// The pages that are kept may be different for each visitor.
    pub keeps_personal: bool,
    pub dropped_if_smaller: Names,
    /// Whether the configuration sees to `Vary` itself, for all answers and for good ones.
    pub tells_vary: [bool; 2],
}

const CODINGS: &str = "accept-encoding";

/// With these a visitor can have an application answer for another path, method or address than the one it was asked for. If such an
/// answer were kept, everybody would get it.
const MISLEADING: [&str; 9] = [
    "forwarded",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-host",
];

/// Whether nobody knows a value before the application has answered.
fn comes_later(value: &Value) -> bool {
    matches!(value, Value::Answer(_) | Value::AppHeader(_) | Value::AppStatus | Value::AppSize | Value::Status | Value::Map(_))
}

/// Whether a value is the same for everybody who asks for the same address.
fn is_of_address(value: &Value) -> bool {
    use Value::*;
    let is_of_request = matches!(value, Host | Path | Uri | Query | MarkedQuery | Mark | Method | Scheme | Https | Protocol | Field(_));
    is_of_request || matches!(value, ServerAddress | ServerPort | ServerName | Site | File | Script | ScriptRest | Root)
}

/// How a block wants to have its answers kept.
fn keeping(cache: &model::Cache, one_coding: bool) -> Option<(usize, Arc<cache::Settings>)> {
    let stale = cache.stale.iter().map(|why| match why {
        model::Stale::Failure => cache::Stale::Failure,
        model::Stale::Timeout => cache::Stale::Timeout,
        model::Stale::Updating => cache::Stale::Updating,
        model::Stale::Status(status) => cache::Stale::Status(*status),
    });
    let settings = cache::Settings {
        times: cache.times.clone(),
        ignore: cache.ignore.clone(),
        stale: stale.collect(),
        together: cache.together,
        uses: cache.uses,
        obey_visitor: false,
        one_coding,
    };
    Some((cache.store?, Arc::new(settings)))
}

impl Ready {
    fn new(area: &Area, site: &Area, config: &Config, firewalls: &[Firewall], learner: &Arc<Learner>) -> Self {
        let mut ready = Self::default();
        let settings = &area.settings;
        ready.trusts_others = (&settings.trust, &settings.trust_header) != (&site.settings.trust, &site.settings.trust_header);
        ready.shows_hidden = area.title.contains("/.") || area.title.contains("/\\.");
        for line in &settings.headers {
            if !matches!(line.change, Change::Add(_)) {
                ready.dropped.add(&line.name);
            }
            if let Change::Set(text) | Change::Add(text) = &line.change {
                match text.as_fixed() {
                    Some(fixed) => {
                        write_field(line.name.as_bytes(), fixed.as_bytes(), if line.always { &mut ready.every } else { &mut ready.good })
                    }
                    None => ready.filled.push((line.name.clone(), text.clone(), line.always)),
                }
            }
        }
        if settings.expires.is_some() {
            ["expires", "cache-control"].iter().for_each(|name| ready.dropped.add(name));
        }
        settings.hidden.iter().for_each(|name| ready.dropped.add(name));
        ready.dropped_if_known = ready.dropped.clone();
        ["content-length", "content-type", "content-encoding", "accept-ranges"].iter().for_each(|name| ready.dropped_if_known.add(name));
        ready.smaller = Smaller::new(&settings.compress, learner);
        let is_vary = |name: &str| name.eq_ignore_ascii_case("vary");
        let is_hidden = settings.hidden.iter().any(|name| is_vary(name));
        let tells = settings.headers.iter().filter(|line| is_vary(&line.name)).filter(|line| match &line.change {
            Change::Set(text) | Change::Add(text) => {
                text.as_fixed().is_some_and(|list| ["*", CODINGS].iter().any(|word| has_word(list.as_bytes(), word)))
            }
            Change::Remove => true,
        });
        let tells: Vec<bool> = tells.map(|line| line.always).collect();
        ready.tells_vary = [is_hidden || tells.contains(&true), is_hidden || !tells.is_empty()];
        ready.dropped_if_smaller = ready.dropped.clone();
        ["content-length", "content-encoding", "accept-ranges", "etag"].iter().for_each(|name| ready.dropped_if_smaller.add(name));
        for (name, value) in &settings.app_headers {
            let host = Piece::Value(Value::Header("host".to_owned()));
            if name.eq_ignore_ascii_case("host") && value.as_ref().is_some_and(|value| value.0 == [host]) {
                ready.keeps_host = true;
                continue;
            }
            ready.replaced.add(name);
            match value.as_ref().map(|value| (value, value.as_fixed())) {
                None | Some((_, Some(""))) => {}
                Some((_, Some(fixed))) => write_field(name.as_bytes(), fixed.as_bytes(), &mut ready.added),
                Some((value, None)) => ready.added_filled.push((name.clone(), value.clone())),
            }
        }
        let formats = settings.logs.iter().map(|&(log, _)| &config.formats[config.logs[log].format].1);
        let later: Vec<&Value> = formats.chain(ready.filled.iter().map(|(_, text, _)| text)).flat_map(Text::values).collect();
        ready.wants_answer = later.iter().any(|value| matches!(value, Value::Answer(_) | Value::Map(_)));
        // A page for everybody is asked for as it is, and gets smaller here. The rules cannot read an answer that is compressed either.
        let is_read = settings.rules.is_some_and(|rules| firewalls[rules].program.settings.response_body);
        if settings.cache.store.is_some() && ready.smaller.is_some() || is_read {
            ready.replaced.add(CODINGS);
        }
        let is_told = |(name, _): &(String, Text)| name.eq_ignore_ascii_case(CODINGS);
        let one_coding = ready.replaced.has(CODINGS.as_bytes()) && !ready.added_filled.iter().any(is_told);
        ready.cache = keeping(&settings.cache, one_coding);
        ready.keeps_personal = settings.cache.key.iter().flat_map(Text::values).any(|value| !is_of_address(value));
        let left_out = if ready.cache.is_some() { &settings.cache.leave_out[..] } else { &[] };
        let later = later.into_iter().chain(left_out.iter().flat_map(Text::values));
        ready.wants_reply = later.into_iter().any(|value| matches!(value, Value::AppHeader(_) | Value::Map(_)));
        ready.left_out = left_out.iter().filter(|text| !text.values().any(comes_later)).cloned().collect();
        ready.replaced_for_all = ready.replaced.clone();
        CONDITIONS.iter().chain(&MISLEADING).for_each(|name| ready.replaced_for_all.add(name));
        ready
    }
}

/// What this version cannot do yet, and where it is asked for.
fn missing(config: &Config) -> Vec<(config::tree::At, &'static str)> {
    use config::model::{Answer, Checked, Otherwise};
    let mut all = Vec::new();
    for listener in &config.listeners {
        let at = listener.hosts.any().map_or_else(Default::default, |target| config.sites[target.site].at);
        all.extend(listener.proxy.then_some((at, "listen with proxy")));
    }
    for area in config.sites.iter().flat_map(|site| site.areas()) {
        let settings = &area.settings;
        let mut say = |is_so: bool, what| all.extend(is_so.then_some((area.at, what)));
        say(settings.login.is_some(), "login");
        say(settings.ask.is_some(), "ask");
        say(settings.list, "list");
        say(settings.speed > 0, "speed");
        say(settings.app_certificate != Checked::No, "app-certificate");
        let other = settings
            .tries
            .as_ref()
            .and_then(|(_, otherwise)| if let Otherwise::Answer(answer) = otherwise { Some(&**answer) } else { None });
        for answer in [Some(&area.answer), other].into_iter().flatten() {
            say(matches!(answer, Answer::Fcgi(_)), "php and fastcgi");
            say(matches!(answer, Answer::Metrics { .. }), "metrics");
            say(matches!(answer, Answer::App(app) if app.tls), "applications behind https");
        }
    }
    all
}

impl Live {
    pub fn new(config: Config, base: &Path, place: &dyn Fn(config::tree::At) -> String) -> Result<Self, String> {
        let mut gaps = missing(&config);
        gaps.dedup();
        if !gaps.is_empty() {
            let lines = gaps.iter().fold(String::new(), |mut all, (at, what)| {
                let advice = "Take the line out to do without it";
                let _ = writeln!(all, "{}: this version of jetgate cannot do \"{what}\" yet. {advice}", place(*at));
                all
            });
            return Err(lines);
        }
        let mut firewalls = Vec::new();
        for set in &config.rules {
            let mut text = String::new();
            if set.built_in {
                let _ = writeln!(text, "Include {}", source::built_in().display());
            }
            for file in &set.files {
                let _ = writeln!(text, "Include {}", base.join(file).display());
            }
            let mut program = program::load_text(&text, Path::new(""))
                .map_err(|errors| errors.iter().fold(String::new(), |all, error| format!("{all}{error}\n")))?;
            program.settings.local_offset = clock::local_offset;
            firewalls.push(Firewall::new(program));
        }
        let mut logs = Vec::new();
        for log in &config.logs {
            let path = base.join(&log.path);
            let log = Log::open(&path, config.formats[log.format].1.clone());
            logs.push(log.map_err(|e| log::trouble(&path, &e))?);
        }
        let learner = Arc::default();
        let mut ready: Vec<Ready> = (0..config.areas).map(|_| Ready::default()).collect();
        for site in &config.sites {
            let areas = site.areas();
            areas.iter().for_each(|area| ready[area.number] = Ready::new(area, &site.area, &config, &firewalls, &learner));
            // Those that take the place of a block are in no list.
            let steps = areas.iter().map(|area| &area.steps).chain([&site.steps]);
            steps.for_each(|steps| inner(steps, &site.area, &config, &firewalls, &learner, &mut ready));
        }
        let counters = config.counters.iter().map(|counter| Counter::new(counter.rate)).collect();
        let lookup = Lookup::new(&config);
        let stores = config.caches.iter().map(|store| Store::new(store.size, store.idle)).collect();
        let machine = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_owned();
        let ports = Ports::new(&config, base, place)?;
        Ok(Self {
            config,
            ports,
            firewalls,
            ready,
            counters,
            logs,
            lookup,
            stores,
            shelf: Shelf::default(),
            improver: Improver::default(),
            machine,
        })
    }
}

fn inner(steps: &[config::model::Step], site: &Area, config: &Config, firewalls: &[Firewall], learner: &Arc<Learner>, ready: &mut [Ready]) {
    for step in steps {
        if let config::model::Step::If(condition) = step {
            if let Some(area) = &condition.area {
                ready[area.number] = Ready::new(area, site, config, firewalls, learner);
            }
            inner(&condition.steps, site, config, firewalls, learner, ready);
        }
    }
}

/// What a worker needs for every request.
pub struct Setup {
    pub live: Arc<Live>,
    pub groups: Vec<Rc<Group>>,
    /// Applications whose address is only known when the request is.
    others: RefCell<HashMap<String, Rc<Group>>>,
    files: Files,
    pub encoders: Rc<Encoders>,
    /// The pages of each store that this worker is asked for again and again.
    near: Vec<OnceCell<Near<Made>>>,
    watches: Vec<RefCell<engine::Worker>>,
    #[expect(clippy::vec_box, reason = "each of them moves twice for every request")]
    pub inspections: RefCell<Vec<Box<Inspection>>>,
    pub log_lines: log::Lines,
    /// The second that the date was written for, and the date.
    date: RefCell<(u64, String)>,
    /// Somebody looks after what is left over.
    is_tidied: Cell<bool>,
}

impl Setup {
    pub fn new(live: Arc<Live>) -> Self {
        Self {
            groups: live.config.groups.iter().map(|group| Rc::new(Group::new(group, &live.lookup))).collect(),
            others: RefCell::default(),
            files: Files::default(),
            encoders: Rc::default(),
            near: live.stores.iter().map(|_| OnceCell::new()).collect(),
            watches: live.firewalls.iter().map(|firewall| RefCell::new(firewall.worker())).collect(),
            inspections: RefCell::default(),
            log_lines: log::Lines::default(),
            date: RefCell::default(),
            is_tidied: Cell::new(false),
            live,
        }
    }

    pub fn config(&self) -> &Config {
        &self.live.config
    }

    /// The names that are known at a listener.
    pub fn hosts(&self, listener: usize) -> &Hosts {
        &self.config().listeners[listener].hosts
    }

    /// How long somebody may take of whom nothing is known yet.
    pub fn times(&self, listener: usize) -> &Times {
        let target = self.hosts(listener).any();
        &self.config().sites[target.map_or(0, |target| target.site)].area.settings.times
    }

    pub fn ready(&self, area: &Area) -> &Ready {
        &self.live.ready[area.number]
    }

    pub fn firewall(&self, number: usize) -> (&Firewall, &RefCell<engine::Worker>) {
        (&self.live.firewalls[number], &self.watches[number])
    }

    /// What lies at a place in the file system.
    pub fn look(&self, path: &[u8]) -> Rc<Entry> {
        self.files.look(path, &self.live.shelf)
    }

    /// A store of pages, and those of them that this worker holds.
    pub fn store(&self, number: usize) -> (&Store, &Near<Made>) {
        (&self.live.stores[number], self.near[number].get_or_init(Near::default))
    }

    /// The group for an address that is written in a request or worked out from it.
    pub fn other(&self, address: String) -> Option<Rc<Group>> {
        if let Some(number) = self.config().groups.iter().position(|group| group.name == address) {
            return Some(self.groups[number].clone());
        }
        let mut others = self.others.borrow_mut();
        if let Some(group) = others.get(&address) {
            return Some(group.clone());
        }
        if others.len() > 1000 {
            others.clear();
        }
        let group = Rc::new(application::single(&address, &self.live.lookup)?);
        others.insert(address, group.clone());
        Some(group)
    }

    /// Sees to it that somebody writes the logs and closes what nobody uses. As long as there is nothing of the kind, nobody has to wake
    /// up for it.
    pub fn tidy(self: &Rc<Self>) {
        if self.is_tidied.replace(true) {
            return;
        }
        memory::wake();
        let setup = self.clone();
        here().spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                setup.log_lines.flush(&setup.live.logs);
                let mut is_done = setup.files.tidy(here().now()) & setup.encoders.tidy();
                for near in setup.near.iter().filter_map(OnceCell::get) {
                    is_done &= near.tidy(here().time());
                }
                let others: Vec<_> = setup.others.borrow().values().cloned().collect();
                for member in setup.groups.iter().chain(&others).flat_map(|group| group.members()) {
                    is_done &= !member.look_after();
                }
                if is_done {
                    setup.is_tidied.set(false);
                    return memory::rest();
                }
            }
        });
    }

    pub fn write_date(&self, out: &mut Vec<u8>) {
        let now = here().second();
        let mut date = self.date.borrow_mut();
        if now != date.0 {
            *date = (now, clock::date(now));
        }
        write_field(b"date", date.1.as_bytes(), out);
    }

    /// Writes how long an answer may be kept.
    pub fn write_expires(&self, expires: Expires, out: &mut Vec<u8>) {
        let now = here().second();
        let (until, how) = match expires {
            Expires::In(seconds) if seconds >= 0 => (clock::date(now + seconds as u64), format!("max-age={seconds}")),
            Expires::In(seconds) => (clock::date(now.saturating_sub(seconds.unsigned_abs())), "no-cache".to_owned()),
            Expires::Never => (clock::date(now + 315_360_000), "max-age=315360000".to_owned()),
            Expires::Always => (clock::date(1), "no-cache".to_owned()),
        };
        write_field(b"expires", until.as_bytes(), out);
        write_field(b"cache-control", how.as_bytes(), out);
    }
}
