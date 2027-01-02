//! The configuration, made ready for the workers.
use crate::{
    application::{self, Contact, Found, Group, Member, Names as Lookup, Secured},
    atlas::Atlas,
    clock,
    depot::Depot,
    doors::Door,
    exchange::{Made, Param, hints::Hints, params},
    faults,
    files::{Entry, Files, Shelf},
    http::{Dropped, Names, has_word, write_field},
    issuers::{self, Issuers},
    known::{CONDITIONS, OTHER_METHODS, Visitor},
    learned::Learner,
    limits::Counter,
    links::Rule,
    log::{self, Log},
    login::{self, Books},
    mates::{self, Mates},
    memory,
    numbers::{self, OfSite, OfStream},
    records::{self, Target},
    runtime::{here, sleep},
    say,
    secure::Ports,
    signin::{self, SignIns},
    smaller::{Encoders, Improver, Smaller},
    why::Quotes,
};
use cache::{Near, Store};
use config::{
    load::SMALLEST_PART,
    model::{
        self, Address, Answer, Area, BuiltIn, Change, Config, Expires, Fcgi, Hosts, IN_MEMORY, Otherwise, RuleSet, Settings, Site, Times,
    },
    tree::At,
    value::{Piece, Text, Value},
};
use firewall::{
    engine::{self, Firewall, Inspection},
    memory::Memory,
    program::{self, Program, Stray},
    source::Seen,
};
use plain::named;
use rules::{Set, Version, state::State, update::Loaded};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write,
    net::SocketAddr,
    ops::Deref,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, LazyLock, Mutex, OnceLock, Weak},
    time::Duration,
};

/// What all workers use. The next configuration takes over what still fits.
pub struct Live {
    pub config: Config,
    /// Where visitors come in, by the numbers that the doors have for as long as the process runs.
    pub doors: Vec<Option<Door>>,
    pub ports: Ports,
    /// Those whose tokens let visitors in.
    pub issuers: Issuers,
    pub sign_ins: SignIns,
    /// The files with the passwords of visitors.
    pub books: Books,
    /// The files that say where an address is.
    pub atlas: Atlas,
    /// What the lines say that can refuse somebody.
    pub quotes: Arc<Quotes>,
    firewalls: Vec<Arc<Judge>>,
    /// By the number of the firewall. Those that decide during a trial come after all others and have none.
    trials: Vec<Option<Trial>>,
    /// The rules that a site uses and that are renewed by themselves.
    pub renewed: Vec<Loaded>,
    /// By the number of the block.
    ready: Vec<Ready>,
    pub counters: Vec<Arc<Counter>>,
    /// The servers of the cluster, which share their limits.
    pub mates: Option<Arc<Mates>>,
    pub logs: Vec<Log>,
    /// Those of each stream, as places in `logs`.
    pub stream_logs: Vec<Vec<usize>>,
    /// The sockets of each port in `config.datagrams`, as long as it is open.
    pub datagrams: Mutex<Vec<Vec<Weak<OwnedFd>>>>,
    /// Those of `config.rule_logs`, as places in `logs`.
    rule_logs: Vec<usize>,
    /// Where the records of each firewall go if a block says nothing else.
    records: Vec<Target>,
    /// What somebody should know who has written the rules.
    pub rule_notes: Vec<(At, String)>,
    pub lookup: Lookup,
    /// The names of applications stay known because of these.
    _found: Vec<Found>,
    pub stores: Vec<Store>,
    /// Their places on the disk.
    pub depots: Vec<Option<Arc<Depot>>>,
    shelf: Arc<Shelf>,
    pub improver: Arc<Improver>,
    pub hints: Arc<Hints>,
    learner: Arc<Learner>,
    /// The name of this machine.
    pub machine: String,
    /// What the sites are called in the numbers of the server.
    pub names: Vec<String>,
    /// Whether the configuration has a line "metrics". Without one, only `jetgate top` has the requests of sites counted.
    is_counted: bool,
    /// The folder for what does not fit into memory.
    pub temporary: Arc<Path>,
}

/// What rules know about visitors from their requests before. It stays when the configuration changes.
/// The numbers of the rules that stand for exceptions begin here. Nobody else has numbers like these.
const FIRST_EXCEPTION: u32 = 4_000_000_000;
static REMEMBERED: OnceLock<Arc<Memory>> = OnceLock::new();

/// None if no rule has asked for it so far.
pub fn remembered() -> Option<&'static Memory> {
    REMEMBERED.get().map(|memory| &**memory)
}

/// A firewall, and where its rules come from.
pub struct Judge {
    set: RuleSet,
    /// The file with the rules of ours that the set is built on, if it is.
    ours: Option<PathBuf>,
    seen: Seen,
    firewall: Firewall,
}

impl Judge {
    pub fn firewall(&self) -> &Firewall {
        &self.firewall
    }
}

/// What can be worked out once for a block.
#[derive(Default)]
pub struct Ready {
    /// Blocks with the same settings share this.
    lines: Arc<Lines>,
    /// Who is believed about the address of a visitor. Blocks with the same number believe the same.
    pub trust: usize,
    /// The configuration names a path whose name begins with a dot, so it is there to be seen.
    pub shows_hidden: bool,
    /// How answers get smaller.
    pub smaller: Option<Smaller>,
    /// Which of the names in the numbers belongs to the site whose main block this is.
    counted: Option<usize>,
}

impl Deref for Ready {
    type Target = Lines;

    fn deref(&self) -> &Lines {
        &self.lines
    }
}

/// What the settings of a block say about the heads of requests and answers.
#[derive(Default)]
pub struct Lines {
    /// Lines for all answers, and lines for good ones only.
    pub every: Vec<u8>,
    pub good: Vec<u8>,
    /// A fixed header sent with successful responses only rules out compression for them.
    pub keep_good_body: bool,
    /// Those that depend on the request, and whether they are for all answers.
    pub filled: Vec<(String, Text, bool)>,
    /// Names for which a value is added unless the response already has it.
    pub additions: Names,
    /// Headers of an application's answer that end here.
    pub dropped: Dropped,
    /// Generated answers follow `header` and `expires`. `hide` applies to the application only.
    pub dropped_for_own: Dropped,
    /// Headers of a request that the application does not get, or gets as we write them.
    pub replaced: Names,
    pub added: Vec<u8>,
    pub added_filled: Vec<(String, Text)>,
    /// The application is asked for the name that the visitor asked for.
    pub keeps_host: bool,
    /// Somebody wants to know the header lines of the answer afterwards, or those of the application's.
    pub wants_answer: bool,
    pub wants_reply: bool,
    /// The rules read the answers of an application.
    pub reads_answers: bool,
    /// A Cache-Control line needs the visible headers before choosing a representation.
    pub policy_reads_answer: bool,
    /// A condition on storing a response reads its status or one of its visible headers.
    pub cache_reads_answer: bool,
    /// What is dropped from an answer if the visitor has it already.
    pub dropped_if_known: Dropped,
    /// The number of the store for the answers of the application, and how they are kept there.
    pub cache: Option<(usize, Arc<cache::Settings>)>,
    /// Larger files than this are kept in parts of so many bytes, and how the parts are kept.
    pub parts: Option<(u64, Arc<cache::Settings>)>,
    /// The same if the request comes from a server in front that is trusted.
    pub replaced_from_front: Names,
    /// Headers that the application does not get when it is asked for a page that others may get too.
    pub replaced_for_all: Names,
    /// One of these says before anybody is asked that the answer will not be kept.
    pub left_out: Vec<Text>,
    /// The pages that are kept may be different for each visitor.
    pub keeps_personal: bool,
    /// What is dropped from the head of an answer that gets smaller.
    pub dropped_if_smaller: Dropped,
    /// The same for an answer in which texts are replaced: nothing that was said about its bytes is true any more.
    pub dropped_if_changed: Dropped,
    /// Whether the configuration sees to `Vary` itself, for all answers and for good ones.
    pub tells_vary: [bool; 2],
    /// What a script is told, if there is one.
    pub params: Vec<Param>,
}

const CODINGS: &str = "accept-encoding";
/// After so many seconds in which nothing came in, a worker gives back the memory that it keeps for the next requests.
const QUIET: u32 = 10;

/// A last read can wake the worker on the very turn that finishes the cleanup.
fn still_awake(mut is_awake: bool, quiet: u32, is_tidy: bool) -> bool {
    if !is_awake && quiet == 0 {
        memory::wake();
        is_awake = true;
    }
    if is_awake && (is_tidy || quiet == QUIET) {
        here().rest_soon();
        is_awake = false;
    }
    is_awake
}

/// What a server in front of an application says: who asks, from where, for what, and who has logged in. An application believes it, so nobody
/// else brings it along. An answer that everybody gets is never asked for with it.
pub const OF_PROXIES: [&str; 49] = [
    "cf-connecting-ip",
    "cf-ipcountry",
    "client-ip",
    "cloudfront-viewer-address",
    "cloudfront-viewer-country",
    "fastly-client-ip",
    "forwarded",
    "forwarded-for",
    "front-end-https",
    "proxy-client-ip",
    "remote-email",
    "remote-groups",
    "remote-name",
    "remote-user",
    "true-client-ip",
    "wl-proxy-client-ip",
    "x-auth-request-email",
    "x-auth-request-groups",
    "x-auth-request-user",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-forwarded",
    "x-forwarded-client-cert",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-forwarded-method",
    "x-forwarded-path",
    "x-forwarded-port",
    "x-forwarded-preferred-username",
    "x-forwarded-prefix",
    "x-forwarded-protocol",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "x-forwarded-ssl",
    "x-forwarded-uri",
    "x-forwarded-user",
    "x-host",
    "x-http-host-override",
    "x-original-host",
    "x-original-uri",
    "x-original-url",
    "x-originating-ip",
    "x-real-ip",
    "x-remote-addr",
    "x-remote-ip",
    "x-remote-user",
    "x-rewrite-url",
    "x-url-scheme",
    "x-webauth-user",
];

/// Whether nobody knows a value before the application has answered.
fn comes_later(value: &Value) -> bool {
    matches!(value, Value::Answer(_) | Value::AppHeader(_) | Value::AppStatus | Value::AppSize | Value::Status | Value::Map(_))
}

/// Whether a value is the same for everybody who asks for the same address. A map is, if it looks at nothing else and says nothing else.
/// It may name other maps, `depth` of them behind each other.
fn is_of_address(value: &Value, maps: &[model::Map], depth: usize) -> bool {
    use Value::*;
    if let Map(number) = value {
        let texts = maps.get(*number).into_iter().flat_map(|map| [&map.from, &map.other].into_iter().chain(&map.values));
        return depth > 0 && texts.flat_map(Text::values).all(|value| is_of_address(value, maps, depth - 1));
    }
    let is_of_request = matches!(value, Host | Path | Uri | Query | MarkedQuery | Mark | Method | Scheme | Https | Protocol | Field(_));
    is_of_request
        || matches!(value, ServerAddress | ServerPort | ServerName | Site | File | Script | ScriptRest | Root | RealRoot | App | AppPort)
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

/// How the parts of large files are kept. They have no time of their own: what stands for the whole file has it.
fn keeping_parts(settings: &Settings, stores: &[model::CacheStore]) -> Option<(u64, Arc<cache::Settings>)> {
    let store = &stores[settings.cache.store?];
    // Several of them have to fit in at once.
    let size = settings.cache.parts?.min(store.size / 16);
    if size < SMALLEST_PART {
        return None;
    }
    let ages = Duration::from_secs(10 * 365 * 24 * 3600);
    Some((
        size,
        Arc::new(cache::Settings { times: vec![(vec![0], ages)], together: Some(settings.times.answer), ..cache::Settings::default() }),
    ))
}

impl Lines {
    /// `gets_smaller` says whether any answer does.
    fn new(area: &Area, site: &Site, config: &Config, firewalls: &[Arc<Judge>], gets_smaller: bool) -> Self {
        let mut ready = Self::default();
        let settings = &area.settings;
        let mut fixed: Vec<(&str, &str, bool)> = Vec::new();
        for line in &settings.headers {
            ready.keep_good_body |= !line.always && line.keeps_body();
            match &line.change {
                Change::Add(text) => {
                    ready.additions.add(&line.name);
                    if let Some(value) = text.as_fixed() {
                        ready.dropped.add_same(&line.name, value, line.always);
                    }
                }
                Change::Set(_) | Change::Remove => ready.dropped.add(line.name.clone(), line.always),
            }
            if let Change::Set(text) | Change::Add(text) = &line.change {
                match text.as_fixed() {
                    Some(value) => {
                        if let Some(at) = fixed
                            .iter()
                            .position(|(name, old, _)| name.eq_ignore_ascii_case(&line.name) && old.trim_ascii() == value.trim_ascii())
                        {
                            if fixed[at].2 || !line.always {
                                continue;
                            }
                            // Keep the unconditional line in its own place amongst the other headers on errors.
                            fixed.remove(at);
                        }
                        fixed.push((&line.name, value, line.always));
                    }
                    None => ready.filled.push((line.name.clone(), text.clone(), line.always)),
                }
            }
        }
        for (name, value, always) in fixed {
            write_field(name.as_bytes(), value.as_bytes(), if always { &mut ready.every } else { &mut ready.good });
        }
        if settings.expires.is_some() {
            ["expires", "cache-control"].into_iter().for_each(|name| ready.dropped.add(name, false));
        }
        ready.dropped_for_own = ready.dropped.clone();
        settings.hidden.iter().for_each(|name| ready.dropped.add(name.clone(), true));
        // The name alone: a version would tell an attacker which known holes to try. Where a line lets the application say what it is, or
        // sets or removes one of these headers, that line decides.
        for ours in ["server", "x-powered-by"] {
            let is_ours = |name: &str| name.eq_ignore_ascii_case(ours);
            if settings.hidden.iter().any(|name| is_ours(name)) && !settings.headers.iter().any(|line| is_ours(&line.name)) {
                write_field(ours.as_bytes(), b"jetgate", &mut ready.every);
            }
        }
        // What an application says about its own ports would lead visitors past this server.
        if site.tls.http3 {
            ready.dropped.add("alt-svc", true);
        }
        ready.dropped_if_known = ready.dropped.clone();
        ["content-length", "content-type", "content-encoding", "accept-ranges"]
            .into_iter()
            .for_each(|name| ready.dropped_if_known.add(name, true));
        let is_vary = |name: &str| name.eq_ignore_ascii_case("vary");
        let tells = settings.headers.iter().filter(|line| is_vary(&line.name)).filter(|line| match &line.change {
            Change::Set(text) | Change::Add(text) => {
                text.as_fixed().is_some_and(|list| ["*", CODINGS].iter().any(|word| has_word(list.as_bytes(), word)))
            }
            Change::Remove => true,
        });
        let tells: Vec<bool> = tells.map(|line| line.always).collect();
        // An application can lose its Vary through hide. Compression here still depends on Accept-Encoding.
        ready.tells_vary = [tells.contains(&true), !tells.is_empty()];
        ready.dropped_if_smaller = ready.dropped.clone();
        ["content-length", "content-encoding", "accept-ranges", "etag"]
            .into_iter()
            .for_each(|name| ready.dropped_if_smaller.add(name, true));
        ready.dropped_if_changed = ready.dropped_if_smaller.clone();
        ["last-modified", "digest", "repr-digest", "content-md5", "content-digest"]
            .into_iter()
            .for_each(|name| ready.dropped_if_changed.add(name, true));
        for (name, value) in &settings.app_headers {
            let host = Piece::Value(Value::Header("host".to_owned()));
            if name.eq_ignore_ascii_case("host") && value.as_ref().is_some_and(|value| value.0 == [host]) {
                ready.keeps_host = true;
                continue;
            }
            ready.replaced.add(name);
            // An explicit CGI param takes the place of a configured header as well as one from the visitor.
            if let Some(fcgi) = area.fcgi()
                && let Some(key) = fastcgi::variable(name.as_bytes(), &mut [0; 128])
                && fcgi.params.iter().any(|(own, ..)| own.as_bytes() == key)
            {
                continue;
            }
            match value.as_ref().map(|value| (value, value.as_fixed())) {
                None | Some((_, Some(""))) => {}
                Some((_, Some(fixed))) => write_field(name.as_bytes(), fixed.as_bytes(), &mut ready.added),
                Some((value, None)) => ready.added_filled.push((name.clone(), value.clone())),
            }
        }
        // An application believes these headers, so nobody brings one along, also where no login stands in front of it, and also not through a
        // server in front, which passes on what it does not know.
        site.told.iter().for_each(|name| ready.replaced.add(name));
        let formats = settings.logs.iter().map(|&(log, _)| &config.formats[config.logs[log].format].1.text);
        let asked = settings.logs.iter().filter_map(|(_, test)| test.as_ref()).flat_map(|test| test.texts());
        let later: Vec<&Value> = formats.chain(asked).chain(ready.filled.iter().map(|(_, text, _)| text)).flat_map(Text::values).collect();
        // A record about a request has the lines of the answer in it.
        let audit = settings.rules.map(|rules| &firewalls[rules].firewall.program.settings.audit);
        let has_records = settings.rule_log.is_some() || audit.is_some_and(|audit| audit.file.is_some() || audit.folder.is_some());
        ready.wants_answer = has_records && audit.is_some_and(|audit| audit.is_possible)
            || later.iter().any(|value| matches!(value, Value::Answer(_) | Value::Map(_)));
        ready.policy_reads_answer = ready.filled.iter().any(|(name, value, _)| {
            name.eq_ignore_ascii_case("cache-control") && value.values().any(|word| matches!(word, Value::Answer(_) | Value::Map(_)))
        });
        // A page for everybody is asked for as it is, and gets smaller here. The rules would have to unpack an answer that is
        // compressed, and nothing can be replaced or filled in.
        ready.reads_answers = settings.rules.is_some_and(|rules| firewalls[rules].firewall.program.settings.response_body);
        let is_filled_in = settings.includes.as_ref().is_some_and(|includes| includes.of_apps);
        if settings.cache.store.is_some() && gets_smaller
            || ready.reads_answers
            || !settings.replace.is_empty()
            || settings.recode.is_some()
            || is_filled_in
        {
            ready.replaced.add(CODINGS);
        }
        let is_told = |(name, _): &(String, Text)| name.eq_ignore_ascii_case(CODINGS);
        let one_coding = ready.replaced.has(CODINGS.as_bytes()) && !ready.added_filled.iter().any(is_told);
        ready.cache = keeping(&settings.cache, one_coding);
        ready.parts = keeping_parts(settings, &config.caches);
        ready.keeps_personal = settings.cache.key.iter().flat_map(Text::values).any(|value| !is_of_address(value, &config.maps, 4));
        let left_out = if ready.cache.is_some() { &settings.cache.leave_out[..] } else { &[] };
        ready.cache_reads_answer =
            left_out.iter().flat_map(Text::values).any(|value| matches!(value, Value::Status | Value::Answer(_) | Value::Map(_)));
        let later = later.into_iter().chain(left_out.iter().flat_map(Text::values));
        ready.wants_reply = later.into_iter().any(|value| matches!(value, Value::AppHeader(_) | Value::Map(_)));
        ready.left_out = left_out.iter().filter(|text| !text.values().any(comes_later)).cloned().collect();
        ready.params = area.fcgi().map_or_else(Vec::new, |fcgi| params(fcgi, &mut ready.replaced));
        ready.replaced_from_front = ready.replaced.clone();
        if !settings.like_nginx {
            OF_PROXIES.iter().for_each(|name| ready.replaced.add(name));
        }
        ready.replaced_for_all = ready.replaced.clone();
        CONDITIONS.iter().chain(&OF_PROXIES).chain(&OTHER_METHODS).for_each(|name| ready.replaced_for_all.add(name));
        ready
    }
}

/// What a block answers, and what it does if a file is not there.
pub fn answers(area: &Area) -> impl Iterator<Item = &Answer> {
    let otherwise = area.settings.tries.as_ref().map(|(_, otherwise)| otherwise);
    let other = otherwise.and_then(|otherwise| if let Otherwise::Answer(answer) = otherwise { Some(&**answer) } else { None });
    [Some(&area.answer), other].into_iter().flatten()
}

/// Where everybody can read the numbers of the server, as nginx has it without a word about it.
pub fn open_numbers(config: &Config) -> Vec<At> {
    let is_near = |address: &Address| match address {
        Address::Ip(ip, _) => ip.to_canonical().is_loopback(),
        Address::Name(name, _) => name == "localhost",
        Address::Unix(_) => true,
    };
    let far = config.listeners.iter().filter(|listener| !is_near(&listener.address));
    let reached: Vec<usize> = far.flat_map(|listener| listener.hosts.all()).map(|target| target.site).collect();
    let is_open = |site: &Site, settings: &Settings| {
        let asks = settings.internal
            || settings.login.is_some()
            || settings.token.is_some()
            || settings.sign_in.is_some()
            || settings.ask.is_some()
            || settings.signed.is_some();
        let for_all = settings.access.iter().find(|(_, net, _)| net.is_none()).map(|&(allow, ..)| allow);
        !asks && !matches!(site.tls.clients, Some((_, true))) && for_all.unwrap_or(settings.like_nginx)
    };
    let mut all = Vec::new();
    for (site, area) in blocks(config) {
        let shows = answers(area).any(|answer| matches!(answer, Answer::Metrics { .. }));
        let is_reached = || reached.iter().any(|&number| std::ptr::eq(&config.sites[number], site));
        if shows && is_open(site, &area.settings) && is_reached() && !all.contains(&area.at) {
            all.push(area.at);
        }
    }
    all
}

/// The name of a site in the numbers of the server.
fn name_of(site: &Site) -> &str {
    site.names.first().map_or("_", |name| name)
}

/// Which of our rules a set is built on.
fn ours(set: &RuleSet) -> Option<Set> {
    set.built_in.map(|built_in| match built_in {
        BuiltIn::Engine => Set::Engine,
        BuiltIn::Owasp => Set::Owasp,
    })
}

impl Judge {
    /// Makes a firewall of these rules, or goes on with the one that is there already.
    /// `ours` is the file with the rules that the set is built on, if it is.
    fn new(
        set: &RuleSet,
        ours: Option<&Path>,
        base: &Path,
        place: &dyn Fn(At) -> String,
        before: &[Arc<Self>],
    ) -> Result<Arc<Self>, String> {
        if let Some(same) = before.iter().find(|judge| judge.set == *set && judge.ours.as_deref() == ours && judge.seen.is_same()) {
            return Ok(same.clone());
        }
        let mut text = String::new();
        if set.is_logged {
            // The files may ask for more, and for another form.
            text += "SecAuditEngine RelevantOnly\nSecAuditLogType Serial\nSecAuditLogFormat JSON\nSecAuditLogParts ABFHZ\n";
        }
        if set.responses == Some(true) {
            // A long page leaves after its start is judged. Otherwise nobody would get it.
            text += "SecResponseBodyLimitAction ProcessPartial\n";
            // A client can often choose in which of these forms it gets a page. A file of the administrator may name others.
            text += "SecResponseBodyMimeType text/plain text/html text/xml application/xml application/json +xml +json null\n";
        }
        // An exception only counts for rules behind it.
        text += &config::allowed::rules(&set.allowed, FIRST_EXCEPTION);
        let is_engine = set.built_in == Some(BuiltIn::Engine);
        text.extend(set.profiles.iter().map(|profile| firewall::profiles::rules(profile.name, is_engine)));
        if let Some(file) = ours {
            let _ = writeln!(text, "Include {}", file.display());
        }
        for file in &set.files {
            let path = base.join(file);
            if let Err(e) = named::open(&path) {
                let (at, path, cure) = (place(set.at), path.display(), "Write this file, or the path of another one");
                return Err(format!("{at}: the rules in {path} cannot be read: {e}. {cure}\n"));
            }
            let _ = writeln!(text, "Include {}", path.display());
        }
        if let Some(reads) = set.responses {
            let _ = writeln!(text, "SecResponseBodyAccess {}", if reads { "On" } else { "Off" });
        }
        let (program, seen) = Seen::during(|| program::load_text(&text, Path::new("")));
        let mut program = program.map_err(|errors| errors.iter().fold(String::new(), |all, error| format!("{all}{error}\n")))?;
        program.settings.local_offset = clock::local_offset;
        program.settings.secrets.add_usual();
        if set.is_logged && !program.settings.audit.is_possible {
            program.notes.push("SecAuditEngine is Off, so the log of the rules stays empty. Take that line out".to_owned());
        }
        program.notes.extend(idle(set, &program));
        let remembers = program.remembers();
        let mut firewall = Firewall::new(program);
        if remembers {
            firewall = firewall.with_memory(REMEMBERED.get_or_init(|| Arc::new(Memory::new(64 << 20))).clone());
        }
        Ok(Arc::new(Self { set: set.clone(), ours: ours.map(Path::to_owned), seen, firewall }))
    }
}

/// Names the first five of `all` in a sentence.
fn first(all: &[impl ToString]) -> String {
    let more = if all.len() > 5 { format!(" and {} more", all.len() - 5) } else { String::new() };
    all.iter().take(5).map(ToString::to_string).collect::<Vec<_>>().join(", ") + &more
}

/// The rules of the other set for which there are exceptions: those of OWASP beside the engine, or the engine's beside the OWASP rules.
fn strangers(set: &RuleSet, program: &Program) -> Vec<Stray> {
    let numbers = match set.built_in {
        Some(BuiltIn::Engine) => 900_000..1_000_000,
        Some(BuiltIn::Owasp) => 202_000..202_100,
        None => return Vec::new(),
    };
    let named = program.strays.iter().filter_map(|stray| if let Stray::Rule(number) = stray { Some(*number) } else { None });
    let mut idle: Vec<_> = named
        .chain(set.allowed.iter().map(|one| one.rule))
        .filter(|number| numbers.contains(number) && !program.rules.iter().any(|rule| rule.id == *number))
        .map(Stray::Rule)
        .collect();
    idle.sort_unstable();
    idle.dedup();
    idle
}

/// What there is to say about exceptions without effect.
fn idle(set: &RuleSet, program: &Program) -> Option<String> {
    let (theirs, word, other) = match set.built_in? {
        BuiltIn::Engine => ("OWASP rules", "rules on", "rules owasp"),
        BuiltIn::Owasp => ("rules of the engine of jetgate", "rules owasp", "rules on"),
    };
    let numbers = strangers(set, program);
    (!numbers.is_empty()).then(|| {
        format!(
            "exceptions for {} have no effect. These are {theirs}, and \"{word}\" does not use them. Take these exceptions out, or write \"{other}\"",
            first(&numbers)
        )
    })
}

/// Until version 1.0 the OWASP rules stood behind "rules on". Whoever has written exceptions for them, a stricter level or another threshold, keeps
/// these rules, so that a new version changes nothing for this site. Gives what in these lines only the OWASP rules know. An exception for the
/// engine says that somebody knows it. What was loaded for the answer comes to `known`.
fn keeps_owasp(set: &RuleSet, base: &Path, place: &dyn Fn(At) -> String, known: &mut Vec<Arc<Judge>>) -> Result<Option<String>, String> {
    if set.built_in != Some(BuiltIn::Engine) || set.files.is_empty() && set.allowed.is_empty() {
        return Ok(None);
    }
    // For both sets of rules: the exceptions for the other one, and all other words that nothing in them has.
    let mut unknown = |set: &RuleSet| {
        let judge = Judge::new(set, ours(set).map(Set::built_in).as_deref(), base, place, known)?;
        known.push(judge.clone());
        let program = &judge.firewall.program;
        let words = program.strays.iter().filter(|stray| !matches!(stray, Stray::Rule(_))).cloned().collect::<Vec<_>>();
        Ok::<_, String>((strangers(set, program), words))
    };
    let (mut lines, words) = unknown(set)?;
    if lines.is_empty() && words.is_empty() {
        return Ok(None);
    }
    let (of_engine, strange) = unknown(&RuleSet { built_in: Some(BuiltIn::Owasp), ..set.clone() })?;
    lines.extend(words.into_iter().filter(|word| !strange.contains(word)));
    Ok((of_engine.is_empty() && !lines.is_empty()).then(|| first(&lines)))
}

/// New rules that only watch for now.
pub struct Trial {
    pub set: Set,
    /// What the log says about a request that only they refuse.
    pub note: String,
    /// The number of the firewall with the rules before.
    pub before: usize,
}

/// The firewalls of a configuration.
struct Judges {
    all: Vec<Arc<Judge>>,
    /// For each set what there is to say about its choice of rules.
    kept: Vec<Option<String>>,
    trials: Vec<Option<Trial>>,
    renewed: Vec<Loaded>,
}

/// Makes the firewalls for all sets of rules, with the versions in use. During a trial, those with the rules before come after them.
fn judges(sets: &[RuleSet], base: &Path, place: &dyn Fn(At) -> String, known: &[Arc<Judge>]) -> Result<Judges, String> {
    let (mut messages, mut known, mut sets) = (Vec::new(), known.to_vec(), sets.to_vec());
    let mut kept = Vec::new();
    for set in &mut sets {
        let numbers = keeps_owasp(set, base, place, &mut known)?;
        if numbers.is_some() {
            set.built_in = Some(BuiltIn::Owasp);
        }
        kept.push(numbers.map(|numbers| {
            format!(
                "the lines for {numbers} are for the OWASP rules, so these rules stay in use here, as in version 1.0. Write \"rules owasp\" to say \
                so, or take these lines out for the engine of jetgate"
            )
        }));
    }
    let (mut all, mut second, mut renewed) = (vec![None; sets.len()], Vec::new(), Vec::new());
    let mut trials: Vec<Option<Trial>> = sets.iter().map(|_| None).collect();
    for kind in [None, Some(Set::Owasp), Some(Set::Engine)] {
        let own: Vec<usize> = (0..sets.len()).filter(|&number| ours(&sets[number]) == kind).collect();
        let make = |file: Option<&Path>| own.iter().map(|&number| Judge::new(&sets[number], file, base, place, &known)).collect();
        let made: Vec<_> = match kind {
            None => make(None)?,
            Some(_) if own.is_empty() => continue,
            Some(kind) => {
                let (folder, name) = (crate::certificates::state().join(kind.folder()), kind.name());
                let mut state = State::read(kind, &folder, &mut messages);
                // Takes the first version that loads, and says which one that is. The last one is always that of the program.
                let mut load = |versions: &[Option<Version>]| {
                    let mut number = 0;
                    loop {
                        let made: Result<Vec<_>, _> = make(Some(&kind.file(&folder, versions[number])));
                        let (Err(error), Some(version)) = (&made, versions[number]) else { return made.map(|made| (number, made)) };
                        let error = error.lines().next().unwrap_or_default();
                        messages.push(format!("The {name} {version} cannot be loaded, so the rules before them are used: {error}"));
                        number += 1;
                    }
                };
                let (number, made) = load(&[state.used, state.before, None])?;
                if let (0, Some(version), Some(until)) = (number, state.used, state.trial_until()) {
                    match load(&[state.before, None]) {
                        Ok((_, judges)) => {
                            let note = format!(" not refused: the rules {version} are on trial until {}", clock::date(until));
                            for (&number, judge) in own.iter().zip(judges) {
                                trials[number] = Some(Trial { set: kind, note: note.clone(), before: sets.len() + second.len() });
                                second.push(judge);
                            }
                        }
                        Err(error) => messages
                            .push(format!("The {name} {version} are not on trial, because the rules before cannot be loaded: {error}")),
                    }
                }
                let failed = state.used.filter(|_| number > 0);
                (0..number).for_each(|_| state.go_back());
                renewed.push(Loaded { set: kind, state, failed });
                made
            }
        };
        own.iter().zip(made).for_each(|(&number, judge)| all[number] = Some(judge));
    }
    // Without a mistake in the configuration. Otherwise that is what counts.
    messages.iter().for_each(|message| say::warning!("{}", message.trim_end()));
    Ok(Judges { all: all.into_iter().flatten().chain(second).collect(), kept, trials, renewed })
}

/// All blocks of a configuration, with their sites.
pub fn blocks(config: &Config) -> Vec<(&Site, &Area)> {
    config.sites.iter().flat_map(|site| site.areas().into_iter().map(move |area| (site, &**area))).collect()
}

/// What is said about a block in the configuration, and how often that was so before it.
type Title<'c> = (&'c [String], &'c str, usize);

/// Gives each block a name that it has in the next configuration too, unless it was changed.
fn titled(config: &Config) -> impl Iterator<Item = (Title<'_>, &Site, &Area)> {
    let mut seen = HashMap::new();
    blocks(config).into_iter().map(move |(site, area)| {
        let count = seen.entry((&site.names[..], &*area.title)).or_insert(0);
        *count += 1;
        ((&site.names[..], &*area.title, *count), site, area)
    })
}

/// What a site with `tcp://` or `tls://` is called in the numbers: its first head, as it was written.
fn stream_name(stream: &model::Stream) -> &str {
    stream.names.first().map_or("_", |name| name)
}

/// The counter in the configuration before that has counted the same. Those without a name are called after their line, which may have
/// moved since then.
fn same_counter(config: &Config, number: usize, before: &Config) -> Option<usize> {
    let wanted = &config.counters[number];
    if !wanted.name.starts_with("line ") {
        return before.counters.iter().position(|old| old.is_like(wanted));
    }
    let fits = |other: &model::Counter| other.name.starts_with("line ") && (&other.key, other.rate) == (&wanted.key, wanted.rate);
    let place = config.counters[..number].iter().filter(|other| fits(other)).count();
    before.counters.iter().enumerate().filter(|(_, other)| fits(other)).nth(place).map(|(number, _)| number)
}

impl Live {
    /// A firewall for another thread, which may still need it when a new configuration is here.
    pub fn judge(&self, number: usize) -> Arc<Judge> {
        self.firewalls[number].clone()
    }

    /// Makes a configuration ready. `before` is the one that holds until now, and stays as it is. A check creates no files.
    pub fn new(
        config: Config,
        base: &Path,
        place: &dyn Fn(At) -> String,
        quotes: &dyn Fn(&Config) -> Arc<Quotes>,
        before: Option<&Self>,
        is_check: bool,
    ) -> Result<Self, String> {
        let Judges { all: firewalls, kept, trials, renewed } =
            judges(&config.rules, base, place, before.map_or(&[][..], |before| &before.firewalls))?;
        let learner = before.map(|before| before.learner.clone()).unwrap_or_default();
        let known: HashMap<Title, &Area> =
            before.iter().flat_map(|before| titled(&before.config)).map(|(title, _, area)| (title, area)).collect();
        let mut ready: Vec<Ready> = (0..config.areas).map(|_| Ready::default()).collect();
        let mut trusted = HashMap::new();
        let mut shared: HashMap<_, Vec<(Option<&Fcgi>, Arc<Lines>)>> = HashMap::new();
        for (title, site, area) in titled(&config) {
            let same = known.get(&title).filter(|old| old.settings.compress == area.settings.compress);
            let same = before.zip(same).and_then(|(before, old)| before.ready[old.number].smaller.as_ref());
            // The pages of a block are alike in all its cases, and it comes before them.
            let same = if area.block == area.number { same } else { ready[area.block].smaller.as_ref() };
            let smaller = Smaller::new(&area.settings.compress, &learner, same);
            let Settings { trust, trust_header, trust_last, trust_private, trust_front, .. } = &*area.settings;
            let next = trusted.len();
            let trust = *trusted.entry((trust, trust_header, trust_last, trust_private, trust_front)).or_insert(next);
            let alike = shared.entry((site.area.number, Arc::as_ptr(&area.settings))).or_default();
            let lines = match alike.iter().find(|(fcgi, _)| *fcgi == area.fcgi()) {
                Some((_, lines)) => lines.clone(),
                None => {
                    let lines = Arc::new(Lines::new(area, site, &config, &firewalls, smaller.is_some()));
                    alike.push((area.fcgi(), lines.clone()));
                    lines
                }
            };
            // Programs put files like .DS_Store on a drive, and want to find them again. Others do not get to see them.
            let shows_hidden =
                area.title.contains("/.") || area.title.contains("/\\.") || area.settings.drive.is_some() && area.settings.is_asked();
            ready[area.number] = Ready { lines, trust, shows_hidden, smaller, counted: None };
        }
        let is_counted = blocks(&config).iter().flat_map(|(_, area)| answers(area)).any(|answer| matches!(answer, Answer::Metrics { .. }));
        let names: Vec<_> = config.sites.iter().map(|site| name_of(site).to_owned()).collect::<BTreeSet<_>>().into_iter().collect();
        config.sites.iter().for_each(|site| ready[site.area.number].counted = names.iter().position(|name| name == name_of(site)));
        let mates = config.cluster.as_ref().map(|line| Mates::new(line, base, place, before.and_then(|before| before.mates.as_ref())));
        let mates = mates.transpose()?;
        // With another key every visitor has another number, and what was counted under the old one says nothing.
        let same_key = before.filter(|before| mates::have_same_key(before.mates.as_ref(), mates.as_ref()));
        let counters = config.counters.iter().enumerate().map(|(number, counter)| {
            let before = if counter.rate.is_none() { before } else { same_key };
            let same = before.and_then(|before| Some(before.counters[same_counter(&config, number, &before.config)?].clone()));
            let new = || match &mates {
                Some(mates) if counter.rate.is_some() => Counter::shared(counter.rate, counter.burst, mates.secret),
                _ => Counter::new(counter.rate, counter.burst),
            };
            same.inspect(|same| same.allow(counter.burst)).unwrap_or_else(|| Arc::new(new()))
        });
        let stores = config.caches.iter().map(|store| {
            let same = before.and_then(|before| Some(&before.stores[before.config.caches.iter().position(|old| old.name == store.name)?]));
            same.filter(|same| same.suits(store.size)).cloned().unwrap_or_else(|| Store::new(store.size, store.idle))
        });
        let (counters, stores): (_, Vec<_>) = (counters.collect(), stores.collect());
        let places = config.caches.iter().zip(&stores).map(|(line, store)| {
            let disk = line.disk.as_ref()?;
            let folder = base.join(&disk.folder);
            let same = before.and_then(|before| before.depots.iter().flatten().find(|depot| depot.is_for(store, &folder)));
            Some(same.cloned().unwrap_or_else(|| Arc::new(Depot::new(&line.name, folder, store.clone(), line.size, disk.size))))
        });
        let depots = places.collect();
        let machine = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_owned();
        // Another server still has the certificates when this one takes over from it.
        let is_strict = is_check || before.is_none() && crate::handover::takes_over();
        let mut ports = Ports::new(&config, base, place, before.map(|before| &before.ports), is_strict)?;
        let atlas = Atlas::new(&config, base, before.map(|before| &before.atlas))?;
        ports.read.extend(atlas.read());
        let lookup = before.map(|before| before.lookup.clone()).unwrap_or_default();
        let found = lookup.add(&config);
        // The last step, because it cannot be taken back.
        let logs_before = before.map(|before| &before.logs[..]);
        let mut logs = Vec::new();
        for log in &config.logs {
            let path = base.join(&log.path);
            let log = Log::open(path.clone(), config.formats[log.format].1.clone(), log::USUAL, logs_before);
            logs.push(log.map_err(|e| log::trouble(&path, &e))?);
        }
        let mut stream_logs = Vec::new();
        for stream in &config.streams {
            let mut own = Vec::new();
            for path in stream.logs.iter().map(|path| base.join(path)) {
                let known = logs.iter().skip(config.logs.len()).position(|log: &Log| log.path() == path);
                own.push(known.map_or(logs.len(), |place| config.logs.len() + place));
                if known.is_none() {
                    let log = Log::open(path.clone(), Default::default(), log::USUAL, logs_before);
                    logs.push(log.map_err(|e| log::trouble(&path, &e))?);
                }
            }
            stream_logs.push(own);
        }
        let rule_logs = config.rule_logs.iter().map(|path| records::place(base.join(path), records::MODE, &mut logs, logs_before));
        let rule_logs: Result<_, _> = rule_logs.collect();
        let rule_logs = rule_logs?;
        let (mut rule_notes, mut noted) = (Vec::new(), HashSet::new());
        let records = firewalls.iter().enumerate().map(|(number, judge)| {
            let program = &judge.firewall.program;
            let (mut target, mut trouble) = Target::named(program, base, |path, mode| match is_check {
                true => log::can_write(&path).map(|()| None).map_err(|e| log::trouble(&path, &e)),
                false => records::place(path, mode, &mut logs, logs_before).map(Some),
            });
            if let Some(closed) = target.log.map(|log| &logs[log]).filter(|log| log.is_closed()) {
                (target.log, trouble) = (None, closed.note.clone());
            }
            // Those behind them are the same sets with the rules before.
            for note in
                program.notes.iter().chain(&trouble).chain(kept.get(number).into_iter().flatten()).filter(|_| number < config.rules.len())
            {
                // Many sites may share a file, or have one of their own with the same line in it.
                if noted.insert(note.clone()) {
                    let files: Vec<_> = judge.set.files.iter().map(|file| file.display().to_string()).collect();
                    let place =
                        if files.is_empty() { config::allowed::FILE.to_owned() } else { format!("the rules in {}", files.join(" and ")) };
                    rule_notes.push((judge.set.at, format!("{place}: {note}")));
                }
            }
            target
        });
        let records = records.collect();
        // Several formats may share a file, and the rules have named theirs.
        let closed = logs.iter().filter_map(|log| log.note.clone()).filter(|note| noted.insert(note.clone()));
        rule_notes.extend(closed.map(|note| (At::default(), note)));
        if !is_check {
            // A check refuses them. A server starts all the same: its other sites need no token, and the file is read again for each order.
            let closed = crate::certificates::complain(&config, base).into_iter();
            rule_notes.extend(closed.map(|(at, why)| (at, format!("certificates over DNS: {why}"))));
        }
        let temporary = base.join(config.temporary.as_deref().unwrap_or(Path::new("/var/tmp"))).into();
        let tokens = blocks(&config).into_iter().filter_map(|(_, area)| area.settings.token.as_deref());
        let rules = || blocks(&config).into_iter().filter_map(|(_, area)| area.settings.sign_in.as_ref());
        let issuers = issuers::of(tokens, rules(), before.map(|before| &before.issuers));
        let sign_ins = signin::doors(rules(), &config, base, &issuers)?;
        let logins = blocks(&config).into_iter().filter_map(|(_, area)| area.settings.login.as_ref());
        let books = login::books(logins, base, before.map(|before| &before.books));
        Ok(Self {
            quotes: quotes(&config),
            config,
            temporary,
            doors: Vec::new(),
            ports,
            issuers,
            sign_ins,
            books,
            atlas,
            firewalls,
            trials,
            renewed,
            ready,
            counters,
            mates,
            logs,
            stream_logs,
            datagrams: Mutex::default(),
            rule_logs,
            records,
            rule_notes,
            lookup,
            _found: found,
            stores,
            depots,
            shelf: before.map(|before| before.shelf.clone()).unwrap_or_default(),
            improver: before.map(|before| before.improver.clone()).unwrap_or_default(),
            hints: before.map(|before| before.hints.clone()).unwrap_or_default(),
            learner,
            machine,
            names,
            is_counted,
        })
    }

    /// The folders that visitors get files from, as far as they are known before a request comes.
    pub fn folders(&self, base: &Path) -> BTreeSet<PathBuf> {
        let folder = |area: &Area| {
            let root = area.settings.root.as_ref()?;
            let Some(Piece::Fixed(start)) = root.root.0.first() else { return None };
            // What a name begins with is no folder yet.
            let whole = match () {
                () if root.is_plain => &start[..start.rfind('/').map_or(0, |end| end + 1)],
                () if root.root.0.len() > 1 || root.is_file => &start[..=start.rfind('/')?],
                () => &**start,
            };
            Some(base.join(whole))
        };
        blocks(&self.config).into_iter().filter_map(|(_, area)| folder(area)).collect()
    }

    /// What somebody should know who starts the server with it.
    pub fn notes(&self) -> impl Iterator<Item = &String> {
        self.ports.notes.iter().chain(self.rule_notes.iter().chain(&self.atlas.notes).map(|(_, note)| note))
    }

    /// The folders for records of the firewalls that get a file each.
    pub fn record_folders(&self, base: &Path) -> BTreeSet<PathBuf> {
        self.firewalls.iter().filter_map(|judge| Some(base.join(records::folder(&judge.firewall.program)?))).collect()
    }

    /// Whether more may have to wait for a slow visitor than fits into memory.
    pub fn needs_files(&self) -> bool {
        blocks(&self.config).into_iter().any(|(_, Area { answer, settings, .. })| match answer {
            Answer::App(app) => settings.ahead().max(settings.held_request(app.fcgi().is_some(), true)) > IN_MEMORY,
            _ => false,
        })
    }

    /// Gives the stores that go on from before the sizes that they have now.
    pub fn resize_stores(&self) {
        for ((store, depot), wanted) in self.stores.iter().zip(&self.depots).zip(&self.config.caches) {
            store.resize(wanted.size, wanted.idle, clock::since_1970());
            if let (Some(depot), Some(disk)) = (depot, &wanted.disk) {
                depot.resize(wanted.size, disk.size);
            }
        }
    }

    /// The door with this number, unless it has been closed.
    pub fn door_at(&self, number: usize) -> Option<&Door> {
        self.doors.get(number)?.as_ref()
    }

    /// The door that a visitor has come in through, or the one that has taken its place.
    pub fn door(&self, visitor: &Visitor) -> Option<&Door> {
        let instead = || {
            let is_same = |own: SocketAddr| own == visitor.server;
            let is_wider = |own: SocketAddr| {
                own.port() == visitor.server.port() && own.ip().is_unspecified() && own.is_ipv4() == visitor.server.is_ipv4()
            };
            let find = |fits: &dyn Fn(SocketAddr) -> bool| self.doors.iter().flatten().find(|door| door.address.is_some_and(fits));
            find(&is_same).or_else(|| find(&is_wider))
        };
        self.door_at(visitor.door as usize).or_else(instead)
    }
}

/// What a worker needs for every request.
pub struct Setup {
    pub live: Arc<Live>,
    pub groups: Vec<Rc<Group>>,
    /// Applications whose address is only known when the request is.
    others: RefCell<HashMap<String, Rc<Group>>>,
    files: Rc<Files>,
    pub encoders: Rc<Encoders>,
    /// The pages of each store that this worker is asked for again and again.
    near: Vec<OnceCell<Near<Made>>>,
    watches: Vec<Rc<RefCell<engine::Worker>>>,
    #[expect(clippy::vec_box, reason = "each of them moves twice for every request")]
    pub inspections: RefCell<Vec<Box<Inspection>>>,
    pub log_lines: log::Lines,
    /// The second that the date was written for, and the date.
    date: RefCell<(u64, String)>,
    /// Somebody looks after what is left over.
    is_tidied: Cell<bool>,
    /// Another one has taken its place, and only those who still get an answer from it need it.
    is_old: Cell<bool>,
    /// What this worker has counted for each site, by the names in `live`.
    pub counted: Vec<Rc<RefCell<OfSite>>>,
    /// The same for those whose connections are sent on, by their name. They count at all times, because such a connection may be open for
    /// days before somebody looks.
    pub counted_streams: HashMap<String, Rc<RefCell<OfStream>>>,
}

impl Setup {
    /// Takes over what still fits from the one before, which nobody new gets from now on.
    pub fn new(live: Arc<Live>, before: Option<&Self>, worker: usize) -> Self {
        before.iter().for_each(|before| before.is_old.set(true));
        let key = live.mates.as_ref().map(|mates| &mates.sticky);
        let groups = live.config.groups.iter().map(|group| {
            let same = before.and_then(|before| before.groups.iter().zip(&before.config().groups).find(|(_, old)| old.name == group.name));
            let group = Group::new(group, Some(&live.lookup), key, same.map(|(group, _)| &**group));
            if same.is_none() {
                group.start_at(worker);
            }
            Rc::new(group)
        });
        let watches = live.firewalls.iter().map(|judge| {
            let same =
                before.and_then(|before| before.live.firewalls.iter().position(|old| Arc::ptr_eq(old, judge)).map(|n| &before.watches[n]));
            same.cloned().unwrap_or_else(|| Rc::new(RefCell::new(judge.firewall.worker())))
        });
        let counted = live.names.iter().map(|name| {
            let same = before.and_then(|before| Some(&before.counted[before.live.names.iter().position(|old| old == name)?]));
            same.cloned().unwrap_or_default()
        });
        let streams = live.config.streams.iter().map(|stream| {
            let same = before.and_then(|before| before.counted_streams.get(stream_name(stream)));
            (stream_name(stream).to_owned(), same.cloned().unwrap_or_default())
        });
        Self {
            counted: counted.collect(),
            counted_streams: streams.collect(),
            groups: groups.collect(),
            others: before.map(|before| before.others.clone()).unwrap_or_default(),
            files: before.map(|before| before.files.clone()).unwrap_or_default(),
            encoders: before.map(|before| before.encoders.clone()).unwrap_or_default(),
            near: live.stores.iter().map(|_| OnceCell::new()).collect(),
            watches: watches.collect(),
            inspections: RefCell::default(),
            log_lines: log::Lines::default(),
            date: RefCell::default(),
            is_tidied: Cell::new(false),
            is_old: Cell::new(false),
            live,
        }
    }

    pub fn config(&self) -> &Config {
        &self.live.config
    }

    pub fn atlas(&self) -> &Atlas {
        &self.live.atlas
    }

    /// The names that are known at a listener.
    pub fn hosts(&self, listener: usize) -> &Hosts {
        &self.config().listeners[listener].hosts
    }

    /// The number of the listener that a visitor has reached.
    pub fn listener(&self, visitor: &Visitor) -> Option<usize> {
        self.live.door(visitor).map(|door| door.listener)
    }

    /// How long somebody may take of whom nothing is known yet.
    pub fn times(&self, listener: usize) -> &Times {
        self.times_at(Some(listener))
    }

    pub fn times_for(&self, visitor: &Visitor) -> &Times {
        self.times_at(self.listener(visitor))
    }

    fn times_at(&self, listener: Option<usize>) -> &Times {
        let target = listener.and_then(|listener| self.hosts(listener).any());
        // There may be no website at all.
        static USUAL: LazyLock<Times> = LazyLock::new(Times::default);
        self.config().sites.get(target.map_or(0, |target| target.site)).map_or_else(|| &*USUAL, |site| &site.area.settings.times)
    }

    pub fn ready(&self, area: &Area) -> &Ready {
        &self.live.ready[area.number]
    }

    pub fn firewall(&self, number: usize) -> (&Firewall, &RefCell<engine::Worker>) {
        (&self.live.firewalls[number].firewall, &self.watches[number])
    }

    /// Where the record about a request goes that this firewall judges in this block.
    pub fn records(&self, number: usize, settings: &Settings) -> Target {
        let named = self.live.records[number];
        Target { log: settings.rule_log.map(|log| self.live.rule_logs[log]).or(named.log), ..named }
    }

    /// The trial of a firewall with new rules, if it is on one.
    pub fn trial(&self, number: usize) -> Option<&Trial> {
        self.live.trials.get(number)?.as_ref()
    }

    /// What lies at a place in the file system. Nothing stands against links unless there is a rule.
    pub fn look(self: &Rc<Self>, path: &[u8], rule: Option<Rule>, is_drive: bool) -> Rc<Entry> {
        // A file needs closing even without an access log. A request tried by the command line has no worker to do it.
        if !self.is_tidied.get() && here().ring() >= 0 {
            self.tidy();
        }
        self.files.look(path, rule, is_drive, &self.live.shelf, &self.live.config.read)
    }

    /// A store of pages, and those of them that this worker holds.
    pub fn store(&self, number: usize) -> (&Store, &Near<Made>) {
        (&self.live.stores[number], self.near[number].get_or_init(Near::default))
    }

    /// Where the requests of a site are counted. Nothing if nobody wants to know.
    pub fn numbers(&self, site: &Site) -> Option<&RefCell<OfSite>> {
        self.ready(&site.area).counted.filter(|_| self.counts()).map(|number| &*self.counted[number])
    }

    /// The same for the connections of a site that are sent on.
    pub fn stream_numbers(&self, stream: &model::Stream) -> Option<&RefCell<OfStream>> {
        self.counted_streams.get(stream_name(stream)).map(|own| &**own)
    }

    /// Whether anything is counted.
    pub fn counts(&self) -> bool {
        self.live.is_counted || numbers::is_watched()
    }

    /// All applications, with the name of the group of each, and whether the configuration has it.
    pub fn members(&self) -> Vec<(String, Rc<Member>, bool)> {
        let of_group = |name: &String, group: &Group, is_known: bool| {
            let members = group.members().iter().map(|member| (name.clone(), member.clone(), is_known));
            members.collect::<Vec<_>>()
        };
        let known = self.config().groups.iter().zip(&self.groups).flat_map(|(about, group)| of_group(&about.name, group, true));
        known.chain(self.others.borrow().iter().flat_map(|(name, group)| of_group(name, group, false))).collect()
    }

    /// Closes the connections to an application that nobody uses.
    pub fn let_go(&self, name: &str) {
        let others = self.others.borrow();
        let members = self.groups.iter().chain(others.values()).flat_map(|group| group.members());
        members.filter(|member| member.name == name).for_each(|member| member.let_go());
    }

    /// The group for an address that is written in a request or worked out from it.
    pub fn other(&self, address: String, is_tls: bool) -> Option<Rc<Group>> {
        if let Some(number) = self.config().groups.iter().position(|group| group.name == address) {
            return Some(self.groups[number].clone());
        }
        let address = if is_tls { application::with_port(address) } else { address };
        let mut others = self.others.borrow_mut();
        if let Some(group) = others.get(&address) {
            return Some(group.clone());
        }
        if others.len() > 1000 {
            // Made-up names that lead nowhere must not push out those that visitors use.
            others.retain(|_, group| group.is_found());
            if others.len() > 1000 {
                others.clear();
            }
        }
        let group = Rc::new(application::single(&address)?);
        others.insert(address, group.clone());
        Some(group)
    }

    /// How the applications of a group are contacted for a check: as for the requests that go there.
    pub fn checked_with(&self, about: &model::Group, group: &Group) -> Contact {
        let config = self.config();
        let Some(number) = config.groups.iter().position(|one| std::ptr::eq(one, about)) else { return Contact::default() };
        let mut uses: Vec<(&Settings, &model::App)> = Vec::new();
        for (_, area) in blocks(config) {
            for answer in answers(area) {
                if let Answer::App(app) = answer
                    && app.to == model::To::Group(number)
                {
                    uses.push((&area.settings, app));
                }
            }
        }
        let streams: Vec<_> = config.streams.iter().filter(|stream| stream.app == number).collect();
        // An address that comes with the request is not known here.
        let fixed = uses.first().and_then(|(settings, _)| settings.app_from.as_ref()?.as_fixed()?.parse().ok());
        let from = fixed.or_else(|| streams.first()?.app_from);
        let versions = uses
            .iter()
            .map(|(settings, _)| settings.app_proxy)
            .chain(streams.iter().filter(|stream| stream.udp.is_none()).map(|stream| stream.app_proxy));
        let versions: Option<Vec<_>> = versions.collect();
        let told = versions.and_then(|versions| Some((*versions.first()?, None)));
        let is_open = !streams.is_empty() || uses.iter().any(|(_, app)| !app.tls);
        let secured = if is_open { None } else { self.secured_for(about, group, &uses) };
        let is_translated = streams.is_empty() && !uses.is_empty() && uses.iter().all(|(_, app)| app.is_http2());
        Contact { secured, from, told, is_translated }
    }

    /// The encryption for a check, with the certificate that the requests want.
    fn secured_for(&self, about: &model::Group, group: &Group, uses: &[(&Settings, &model::App)]) -> Option<Secured> {
        let (settings, _) = uses.first()?;
        let mut by = self.client(settings);
        let check = about.check.as_ref()?;
        // Some that speak gRPC do not let anybody in who does not say so at once.
        let is_http2 = |app: &model::App| app.is_http2() || app.is_grpc() && check.path.is_none();
        if check.grpc.is_some() || uses.iter().all(|(_, app)| is_http2(app)) {
            by = by.for_http2();
        }
        let (by, name) = match settings.app_name.as_ref().map(|name| name.as_fixed()) {
            None => (by, None),
            Some(Some(name)) => (by, Some(name.to_string())),
            // The name comes with a request, so a check cannot judge the certificate.
            Some(None) => (tls::Client::any(), None),
        };
        Some(Secured::new(by, name, &about.name, group))
    }

    /// How the certificate of an application is checked, and what is shown to it.
    pub fn client(&self, settings: &Settings) -> tls::Client {
        match (settings.checked(), &settings.app_identity) {
            (model::Checked::No, None) => tls::Client::any(),
            (model::Checked::ByKnown, None) => tls::Client::known(),
            // The files were read before this configuration was taken.
            (how, shown) => {
                let known = self.live.ports.clients.get(shown).and_then(|known| known.get(how)?.clone());
                // Without the files, nobody knows whom to trust.
                known.unwrap_or_else(tls::Client::nobody)
            }
        }
    }

    /// Sees to it that somebody writes the logs and closes what nobody uses. As long as there is nothing of the kind, nobody has to wake
    /// up for it. A worker that hears nothing for a while also gives back its memory.
    pub fn tidy(self: &Rc<Self>) {
        if self.is_tidied.replace(true) {
            return;
        }
        memory::wake();
        let setup = self.clone();
        here().spawn(async move {
            let (mut seen, mut quiet, mut is_awake) = (here().received(), 0, true);
            loop {
                sleep(Duration::from_secs(1)).await;
                // Without it no log would be written any more, whatever else has gone wrong.
                let is_tidy = faults::only(|| setup.is_tidy()) == Some(true);
                let received = here().received();
                quiet = if received == seen { quiet + 1 } else { 0 };
                seen = received;
                is_awake = still_awake(is_awake, quiet, is_tidy);
                if is_tidy {
                    return;
                }
            }
        });
    }

    /// Whether there is nothing left to write and to close.
    fn is_tidy(self: &Rc<Self>) -> bool {
        self.write_logs();
        if self.is_old.get() {
            // The worker keeps files, encoders and connections to unchanged applications across reloads.
            // Even a last answer from an old configuration can leave some of them for the next one.
            if let Some(current) = crate::server::current()
                && !current.is_tidied.get()
                && !current.tidy_resources()
            {
                current.tidy();
            }
            return Rc::strong_count(self) == 1;
        }
        let is_done = self.tidy_resources();
        if is_done {
            self.is_tidied.set(false);
        }
        is_done
    }

    fn tidy_resources(&self) -> bool {
        let mut is_done = self.files.tidy(here().now()) & self.encoders.tidy();
        for near in self.near.iter().filter_map(OnceCell::get) {
            is_done &= near.tidy(here().time());
        }
        let others: Vec<_> = self.others.borrow().values().cloned().collect();
        for member in self.groups.iter().chain(&others).flat_map(|group| group.members()) {
            is_done &= !member.look_after();
        }
        is_done
    }

    pub fn write_logs(&self) {
        self.log_lines.flush(&self.live.logs);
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
            Expires::At(second) => {
                let left = clock::until(second, now);
                (clock::date(now + left), format!("max-age={left}"))
            }
            Expires::Never => (clock::date(now + 315_360_000), "max-age=315360000".to_owned()),
            Expires::Always => (clock::date(1), "no-cache".to_owned()),
        };
        write_field(b"expires", until.as_bytes(), out);
        write_field(b"cache-control", how.as_bytes(), out);
    }
}

#[cfg(test)]
mod tests {
    use super::OF_PROXIES;

    #[test]
    fn a_worker_can_rest_after_a_last_read() {
        use crate::runtime::{give_way, keep_text, spare_text, tests::in_both};

        async fn finish() -> (bool, usize) {
            keep_text(b"later".to_vec());
            let awake = super::still_awake(false, 0, true);
            give_way().await;
            (awake, spare_text().capacity())
        }

        assert_eq!(in_both(finish), [(false, 0); 2]);
    }

    /// Whoever wonders why an application does not get a header finds it there.
    #[test]
    fn the_docs_name_every_header_that_a_visitor_cannot_send() {
        let page = include_str!("../../../docs/behind.md");
        let list = page.split_once("jetgate strips these headers from client requests:").unwrap().1.trim_start();
        let list = list.split_once("\n\n").unwrap().0;
        let names: Vec<String> = list.split('`').skip(1).step_by(2).map(str::to_ascii_lowercase).collect();
        assert_eq!(names, OF_PROXIES);
    }
}
