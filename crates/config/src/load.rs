//! Gives the lines of a configuration their meaning.
use crate::{
    encodings,
    led::Led,
    model::*,
    pattern::Pattern,
    quick::Quick,
    tree::{At, Fix, Line, Problem, Sources, Word, is_alone, nearest, sorted},
    value::{Piece, Text, Value},
    words::{self, ELSEWHERE, Place, examples, most},
};
use plain::named::{self, From};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokens::issuer::is_safe;

/// With less, the server would turn visitors away as soon as it has begun.
const LEAST_MEMORY: u64 = 64 << 20;

/// Reads the size of something: `512KB`, `50m`, `1GB` or bytes.
pub fn size(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len()));
    let shift = match &*unit.to_ascii_lowercase() {
        "" | "b" => 0,
        "k" | "kb" | "kib" => 10,
        "m" | "mb" | "mib" => 20,
        "g" | "gb" | "gib" => 30,
        "t" | "tb" | "tib" => 40,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// Reads a time: `500ms`, `10m`, `1h30m`, `1y` or seconds.
pub fn time(text: &str) -> Option<Duration> {
    let (mut rest, mut sum) = (text, Duration::ZERO);
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let number: u64 = rest[..digits].parse().ok()?;
        rest = rest[digits..].trim_start();
        let letters = rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len());
        let seconds = match &rest[..letters] {
            "ms" => {
                sum = sum.checked_add(Duration::from_millis(number))?;
                rest = rest[letters..].trim_start();
                continue;
            }
            "" | "s" => 1,
            "m" | "min" => 60,
            "h" => 3600,
            "d" => 86400,
            "w" => 7 * 86400,
            "M" => 30 * 86400,
            "y" => 365 * 86400,
            _ => return None,
        };
        sum = sum.checked_add(Duration::from_secs(number.checked_mul(seconds)?))?;
        rest = rest[letters..].trim_start();
    }
    (!text.is_empty()).then_some(sum)
}

/// Reads a time of day, `03:00` or `23:59:30`, as seconds since midnight.
fn time_of_day(text: &str) -> Option<u32> {
    let mut parts = text.split(':');
    let mut part = |most: u32| {
        let part = parts.next()?;
        part.parse().ok().filter(|&number| number < most && part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_digit()))
    };
    let (hour, minute) = (part(24)?, part(60)?);
    let second = if text.len() > 5 { part(60)? } else { 0 };
    parts.next().is_none().then_some(hour * 3600 + minute * 60 + second)
}

/// Reads how often something may happen: `20/s`, `5/m`. Also how many that are in its own time.
pub fn rate(text: &str) -> Option<(Rate, u32)> {
    let (number, unit) = text.split_once('/')?;
    let number: u32 = number.trim_end_matches('r').parse().ok().filter(|&number| number > 0)?;
    let seconds = match unit {
        "s" | "second" => 1,
        "m" | "min" | "minute" => 60,
        "h" | "hour" => 3600,
        "d" | "day" => 86400,
        _ => return None,
    };
    Some((Rate::new(number, seconds)?, number))
}

pub fn net(text: &str) -> Option<Net> {
    let (address, bits) = text.split_once('/').map_or((text, None), |(address, bits)| (address, Some(bits)));
    let address: IpAddr = address.trim_start_matches('[').trim_end_matches(']').parse().ok()?;
    let all = if address.is_ipv4() { 32 } else { 128 };
    Net::new(address, bits.map_or(Some(all), |bits| bits.parse().ok())?)
}

/// Addresses that only exist inside a network.
const USUAL_STORE: &str = "default";
/// So long a page stays in memory that nobody asks for.
const USUAL_IDLE: Duration = Duration::from_secs(3600);
/// Every part of a file is a request to the application, so they should not be too many.
pub const SMALLEST_PART: u64 = 64 << 10;
const PRIVATE: [&str; 6] = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1", "fc00::/7"];

/// These, and all others that nobody can reach from outside.
const INSIDE: [&str; 18] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/16",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Reads `host:port`, `:port`, `[::1]:port` or `unix:/path`.
pub fn address(text: &str, port: Option<u16>) -> Option<Address> {
    if let Some(path) = text.strip_prefix("unix:").or_else(|| text.strip_prefix("unix//")) {
        return path.starts_with('/').then(|| Address::Unix(PathBuf::from(path)));
    }
    if text.starts_with('/') {
        return Some(Address::Unix(PathBuf::from(text)));
    }
    if let Ok(port) = text.trim_start_matches(':').parse() {
        return Some(Address::Ip(IpAddr::from([127, 0, 0, 1]), port));
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, number)) if !host.contains(':') || host.starts_with('[') => (host, Some(number.parse().ok()?)),
        _ => (text, port),
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse() {
        return Some(Address::Ip(ip, port?));
    }
    let is_name = !host.is_empty() && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
    is_name.then_some(Address::Name(host.to_owned(), port?))
}

/// What to say about a local socket whose path starts nowhere.
fn lost(text: &str) -> Option<(String, Fix)> {
    let path = text.strip_prefix("unix:").or_else(|| text.strip_prefix("unix//"))?.trim_start_matches("./").trim_start_matches("run/");
    let path = if path.is_empty() { "app.sock" } else { path };
    Some((format!("the path in \"{text}\" has to begin with /"), Fix::Here(format!("unix:/run/{path}"))))
}

/// Whether anybody could get a certificate for this name or address.
pub(crate) fn is_public(name: &str) -> bool {
    if let Ok(address) = name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return !INSIDE.iter().filter_map(|text| net(text)).any(|net| net.holds(address));
    }
    let name = name.strip_prefix("*.").unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or("");
    let inside = ["localhost", "local", "internal", "test", "example", "invalid", "lan", "home", "corp", "arpa", "onion"];
    name.contains('.') && !name.contains(['*', '~', '_']) && !inside.contains(&last)
}

/// The ends of names that are only good on one machine or in one network. The authority of this machine vouches for no others, and
/// has the same list.
const NEAR: [&str; 8] = ["localhost", "local", "internal", "test", "lan", "home", "corp", "home.arpa"];

/// Whether this machine may give the certificate for a name itself.
pub(crate) fn is_near(name: &str) -> bool {
    match name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_loopback() || address.is_private(),
        Ok(IpAddr::V6(address)) => address.is_loopback() || address.is_unique_local(),
        Err(_) => {
            let bare = name.strip_prefix("*.").unwrap_or(name);
            let is_below = |end: &&str| bare.strip_suffix(*end).is_some_and(|start| start.len() > 1 && start.ends_with('.'));
            let is_plain = bare.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte));
            is_plain && (bare == "localhost" || NEAR.iter().any(is_below))
        }
    }
}

/// What a block has from the one around it.
#[derive(Clone, Default)]
struct Around {
    /// What holds there in each case, first in the one in which no condition is met.
    cases: Vec<Base>,
    steps: Vec<Step>,
    /// It fills in parts that a pattern has found.
    keeps_parts: bool,
}

/// What holds in one case, and who answers.
#[derive(Clone, Default)]
struct Base {
    settings: Settings,
    answer: Answer,
    /// Who is asked, and what is kept from the answer.
    ask: Option<(Second, Vec<(usize, Text)>)>,
    /// Who gets a copy, and whether the body goes along.
    copies: Vec<(Second, bool)>,
    /// The line `php`, as long as nothing else answers. Its scripts run in the blocks inside as well.
    php: Option<Arc<Line>>,
    /// What the settings of the block around have become. Most blocks only say who answers, so theirs are the same.
    made: Option<Arc<Settings>>,
}

/// The lines of a block, by what they are.
#[derive(Default)]
struct Level<'l> {
    /// What holds there, and who answers.
    rest: Vec<&'l Line>,
    moves: Vec<Move<'l>>,
    blocks: Vec<(Head, Line, Vec<Line>)>,
}

/// What is done before anybody answers.
enum Move<'l> {
    Step(&'l Line),
    /// `if`, and each `else` that belongs to it.
    Choice(Vec<&'l Line>),
}

/// Somebody who gets a request too. How it is asked is only known once the whole block is read.
#[derive(Clone)]
enum Second {
    Path(Text),
    App(App),
}

/// Which paths a block answers.
#[derive(Clone, Debug, PartialEq)]
enum Head {
    Exact(String),
    /// And whether it is taken before any pattern.
    Start(String, bool),
    Pattern(Pattern),
    Named(String),
}

impl Head {
    fn path(&self) -> Option<&str> {
        match self {
            Self::Exact(path) | Self::Start(path, _) => Some(path),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Loader<'s> {
    sources: Option<&'s Sources>,
    config: Config,
    /// The folder of the configuration.
    base: PathBuf,
    is_translated: bool,
    problems: Vec<Problem>,
    notes: Vec<Problem>,
    /// What the configuration itself has given names to.
    known: HashMap<String, Value>,
    named_groups: HashMap<String, usize>,
    /// Those names that patterns fill, wherever they stand.
    found: HashSet<usize>,
    /// The addresses of applications that values are filled into.
    led: Vec<Led>,
    /// The groups that websites ask in HTTP.
    asked: HashSet<usize>,
    /// The checks that ask for a path, each with the number of its group.
    questions: Vec<(usize, Line)>,
    /// Every set of rules that has been named. Those that no block uses are never loaded.
    sets: Vec<RuleSet>,
    /// The lines `profile`, and whether a block with rules uses them.
    profiles: Vec<(At, bool)>,
    /// A line is read once for each case of its block, and is the same sign-in in all of them.
    sign_ins: Vec<Arc<SignIn>>,
    /// Chosen like nginx does, in the site that is being read.
    alone: bool,
    /// The conditions that are being read are judged when there is an answer.
    is_answered: bool,
    /// The paths that the lines `errors` lead to, for the site that is being read.
    error_paths: Vec<String>,
    /// How many of them stand outside of the sites, for all.
    error_paths_of_all: Option<usize>,
    /// The blocks that are called, to see whether they exist.
    called: Vec<(At, String)>,
    ports: HashMap<(Address, bool), usize>,
    /// The addresses that a line with `listen` names.
    chosen: HashSet<Address>,
    /// Where the line about the most memory stands.
    memory: At,
    /// The websites that others reach only without TLS.
    open: Vec<usize>,
    /// The site that is being read sends connections on, with no HTTP in them.
    passes_on: bool,
    /// Only reads a line that is about to be offered to somebody.
    trial: bool,
    /// The text that is being read may fill in a field of the form, because nobody needs it before the form is here.
    may_read_form: bool,
    /// How many texts so far fill in a part that a pattern has found.
    parts: usize,
}

/// A block has at most so many cases. Every condition that can be met together with the others makes twice as many.
const MOST_CASES: usize = 256;

/// The place of something in a list that holds everything once.
fn number_of<T: PartialEq>(all: &mut Vec<T>, wanted: T) -> usize {
    all.iter().position(|known| *known == wanted).unwrap_or_else(|| {
        all.push(wanted);
        all.len() - 1
    })
}

/// Turns lines into a configuration, or says everything that is wrong with them. The second part is worth knowing.
pub fn load(lines: &[Line], base: &Path) -> Result<(Config, Vec<Problem>), Vec<Problem>> {
    load_from(lines, base, None)
}

pub(crate) fn load_from(lines: &[Line], base: &Path, sources: Option<&Sources>) -> Result<(Config, Vec<Problem>), Vec<Problem>> {
    Loader { base: base.to_owned(), sources, ..Loader::default() }.load(lines)
}

/// The same for lines out of the file of another server, where a word alone may be a file.
pub fn load_translated(lines: &[Line], base: &Path) -> Result<(Config, Vec<Problem>), Vec<Problem>> {
    Loader { base: base.to_owned(), is_translated: true, ..Loader::default() }.load(lines)
}

/// A path, a pattern or a named block at the start of a line in a site.
pub(crate) fn starts_path(first: &str) -> bool {
    first.starts_with(['/', '~', '@', '*']) || matches!(first, "^~" | "=")
}

/// The names in the heads of all sites.
pub(crate) fn names_of_sites(lines: &[Line]) -> Vec<Word> {
    let loader = Loader::default();
    lines.iter().map(whole).filter(|line| loader.is_site(line)).flat_map(|line| line.words).collect()
}

/// `example.com files /var/www` is a site too. Gives back the usual form.
fn whole(line: &Line) -> Line {
    let is_name = |word: &Word| {
        let text = &*word.text;
        !word.quoted && !text.starts_with(['/', '{', '~', '@']) && (text.contains(['.', ':', '*']) || text == "localhost")
    };
    let names = line.words.iter().take_while(|word| is_name(word)).count();
    match line.words.get(names) {
        Some(next) if names > 0 && (next.text.starts_with('/') || words::place(&next.text).is_some()) => {
            let inner = Line { words: line.words[names..].to_vec(), block: line.block.clone(), remarks: Vec::new() };
            Line { words: line.words[..names].to_vec(), block: Some(vec![inner]), remarks: line.remarks.clone() }
        }
        _ => line.clone(),
    }
}

/// The paths that a line `errors` leads to.
fn paths_of_errors(line: &Line) -> Vec<String> {
    let path = |word: &Word| word.text.split('?').next().filter(|path| path.starts_with('/')).map(str::to_owned);
    line.words.iter().skip(1).filter_map(path).collect()
}

/// The same for all lines here and in the blocks below.
fn find_paths_of_errors(lines: &[Line], paths: &mut Vec<String>) {
    for line in lines {
        if line.name() == "errors" {
            paths.extend(paths_of_errors(line));
        }
        find_paths_of_errors(line.block.as_deref().unwrap_or_default(), paths);
    }
}

/// A line without what stands in its block, as people would write it.
fn as_written(words: &[Word], has_block: bool) -> String {
    let line = Line { words: words.to_vec(), ..Line::default() };
    let text = crate::tree::write(&[line]);
    if has_block { format!("{} {{", text.trim_end()) } else { text.trim_end().to_owned() }
}

/// The ciphers that are safe today, by both of their names.
fn is_cipher(name: &str) -> bool {
    let known = [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-CHACHA20-POLY1305",
    ];
    known.contains(&name)
}

/// Words of Caddy that may have a path behind them.
const CADDY: &[&str] = &["reverse_proxy", "basic_auth", "basicauth", "redir", "root", "file_server", "encode", "php_fastcgi", "header_up"];

/// The word with another text.
fn like(word: &Word, text: impl Into<String>) -> Word {
    Word { text: text.into(), quoted: false, ..word.clone() }
}

/// Lets somebody correct a typing mistake, or says what else there is to do.
fn near_or(near: Option<&str>, otherwise: Fix) -> Fix {
    near.map_or(otherwise, |near| Fix::Here(near.to_owned()))
}

impl Loader<'_> {
    fn load(mut self, lines: &[Line]) -> Result<(Config, Vec<Problem>), Vec<Problem>> {
        let loader = &mut self;
        let lines = &lines.iter().map(whole).collect::<Vec<_>>()[..];
        loader.learn(lines);
        loader.config.formats =
            vec![(
                "combined".to_owned(),
                LogFormat::new(loader.known_text(
                    "{client} - {user} [{time}] \"{request}\" {status} {sent.body} \"{header.referer}\" \"{header.user-agent}\"",
                )),
            )];
        loader.sets.push(RuleSet {
            built_in: Some(BuiltIn::Engine),
            files: Vec::new(),
            allowed: Vec::new(),
            profiles: Vec::new(),
            responses: None,
            is_logged: false,
            at: At::default(),
        });
        let mut base = Base::default();
        base.settings.types = Arc::new(crate::types::Types::usual());
        base.settings.index = vec![Text::fixed("index.html")];
        // Settings hold for all sites, wherever they are written.
        let (sites, others): (Vec<_>, Vec<_>) = lines.iter().partition(|line| loader.is_site(line));
        for line in &others {
            loader.top(line, lines, &mut base);
        }
        close(&mut base.settings.access, others.iter().copied());
        let around = Around { cases: vec![base], steps: Vec::new(), keeps_parts: loader.parts > 0 };
        if loader.config.issuers.is_empty() {
            let url = "https://acme-v02.api.letsencrypt.org/directory".to_owned();
            loader.config.issuers.push(Issuer { url, email: None, account: None, dns: None, at: At::default() });
        }
        let (streams, sites): (Vec<&Line>, Vec<&Line>) =
            sites.into_iter().partition(|line| line.words.iter().any(|word| sends_on(&word.text).is_some()));
        for line in &sites {
            loader.site(line, &around);
        }
        // They come last, because they have to know which ports have websites.
        for line in &streams {
            loader.stream(line, &around.cases[0]);
        }
        // The first container may start later than this server.
        if sites.is_empty() && streams.is_empty() && loader.problems.is_empty() && loader.config.docker.is_none() {
            let at = lines.first().map(Line::at).unwrap_or_default();
            let fix = if loader.is_translated {
                Fix::Do("Run \"jetgate check\" on the main file that includes this one, or add a site to this configuration.".to_owned())
            } else {
                Fix::Add("below".to_owned(), "example.com {\n    files /var/www\n}".to_owned())
            };
            loader.problems.push(Problem::new(at, "there is no site here, so nobody would get an answer", fix));
        }
        loader.look_at_addresses();
        loader.protect_sessions();
        loader.stay_inside();
        loader.ask_nobody_in_vain();
        loader.know_places();
        loader.leave_memory();
        for &(at, _) in loader.profiles.iter().filter(|(_, is_used)| !is_used) {
            let text = "this line does nothing, because the rules of the firewall are off here. Write \"rules on\", or take it out";
            loader.notes.push(Problem::note(at, text));
        }
        loader.config.listeners.sort_by_key(|listener| format!("{:?}", listener.address));
        if !self.problems.is_empty() {
            return Err(self.problems);
        }
        crate::methods::mark(&mut self.config, self.is_translated);
        crate::spelling::mark(&mut self.config);
        self.notes.extend(crate::drives::mark(&mut self.config));
        self.notes.extend(crate::late::mark(&mut self.config));
        self.notes.extend(crate::visitor::mark(&mut self.config));
        crate::visitor::mark_told(&mut self.config);
        if !self.is_translated {
            self.notes.extend(crate::passed::notes(&self.config));
        }
        Ok((self.config, self.notes))
    }
}

/// The scheme of a name in the head of a site that sends connections or datagrams on as they are.
fn sends_on(name: &str) -> Option<&'static str> {
    let (scheme, _) = name.split_once("://")?;
    ["tcp", "tls", "udp"].into_iter().find(|known| scheme.eq_ignore_ascii_case(known))
}

/// The lines that hold in a site with `tcp://`, `tls://` or `udp://`.
const STREAM: [&str; 13] =
    ["listen", "trust", "app", "app-from", "app-proxy", "answers", "allow", "deny", "timeout", "idle", "log", "tls", "certificate"];

/// The words of a line between its commas.
fn items(words: &[Word]) -> impl Iterator<Item = &[Word]> {
    words.split_inclusive(|word| word.comma)
}

impl Loader<'_> {
    fn wrong(&mut self, at: At, text: impl Into<String>, fix: Fix) {
        self.problems.push(Problem::new(at, text, fix));
    }

    /// Says what a line needs, and how it would be right.
    fn needs<T>(&mut self, line: &Line, at: Option<&Word>, what: &str) -> Option<T> {
        if self.trial {
            self.wrong(line.at(), "", Fix::Nothing);
            return None;
        }
        let (place, fix) = self.right(line, at, what);
        self.wrong(place.or(at.map(|word| word.at)).unwrap_or(line.at()), format!("\"{}\" needs {what}", line.name()), fix);
        None
    }

    /// A word that is left out without a sound would be a trap.
    fn has_too_many(&mut self, line: &Line) -> bool {
        // A login has a file and a title, and after `for` as many names as there are. One with a provider counts its words itself.
        if line.name() == "login"
            && (is_sign_in(line) || has_users(line) || line.words.iter().skip(2).take(2).any(|word| word.text == "for"))
        {
            return false;
        }
        // For a key that is locked, "password" and a file may follow, and for client certificates "revoked" and a file.
        let has = |text: &str| line.words.iter().any(|word| word.text == text);
        let may_be_locked = matches!(line.name(), "certificate" | "app-client-certificate");
        let is_longer = may_be_locked && has("password") || line.name() == "client-certificates" && has("revoked");
        let more = if is_longer { 2 } else { 0 };
        let is_off = |word: &Word| matches!(&*word.text, "off" | "none") && !word.quoted;
        let is_off = line.words.get(1).is_some_and(is_off) && matches!(line.name(), "rules" | "hide" | "header" | "app-header");
        let most = if is_off { 1 } else { most(line.name(), line.words.get(1).map_or("", |word| &word.text)).saturating_add(more) };
        let Some(word) = most.checked_add(1).and_then(|first| line.words.get(first)) else { return false };
        if line.name() == "login" {
            let title: Vec<&str> = line.words[most..].iter().map(|word| &*word.text).take_while(|word| *word != "for").collect();
            let fix = Fix::Do(format!("Write the title as one: \"{}\"", title.join(" ")));
            self.wrong(word.at, "a title of several words needs quotation marks", fix);
            return true;
        }
        let previous = &line.words[most];
        let before = &previous.text;
        // A semicolon inside an unquoted word belongs to the value. Two settings need a space between them.
        if !self.trial
            && line.block.is_none()
            && !previous.quoted
            && let Some((value, next)) = before.split_once(';')
            && !value.is_empty()
            && words::place(next).is_some()
        {
            let mut first = line.words[..=most].to_vec();
            let mut second = line.words[most..].to_vec();
            first[most] = like(previous, value);
            second[0] = like(previous, next);
            if self.reads(&first, line) && self.reads(&second, line) {
                self.wrong(
                    previous.part(None, value.len(), 1),
                    "put a space after the semicolon to start the next setting",
                    Fix::Here("; ".to_owned()),
                );
                return true;
            }
        }
        // Who names rules here wants to leave out these, and not the whole firewall.
        let is_number = |word: &Word| word.text.starts_with(|first: char| first.is_ascii_digit());
        if line.name() == "rules" && line.words[2..].iter().all(is_number) {
            let numbers = line.words[2..].iter().map(|word| &*word.text).collect::<Vec<_>>().join(" ");
            let text = format!("\"rules {before}\" turns the whole firewall off here, not only these rules");
            let fix =
                format!("Write \"SecRuleRemoveById {numbers}\" into a file such as exceptions.conf, and here: rules on exceptions.conf");
            self.wrong(word.at, text, Fix::Do(fix));
            return true;
        }
        let (_, fix) = if self.trial { (None, Fix::Nothing) } else { self.right(line, Some(word), "") };
        let text = match before.starts_with('/') {
            true => format!("nothing may follow here. Is it one name with a space? Then write \"{before} {}\"", word.text),
            false => format!("nothing may follow \"{before}\" here"),
        };
        self.wrong(word.at, text, fix);
        true
    }

    /// Whether a line has a block that nobody would ever read. `title` is the line of the site or block it stands in.
    fn has_lost_block(&mut self, line: &Line, title: &Line) -> bool {
        let known = examples(line.name());
        // A login with a file has no block.
        let has_own = known.contains(" { ") && (line.name() != "login" || is_sign_in(line) || has_users(line));
        if line.block.is_none() || known.is_empty() || has_own {
            return false;
        }
        let (at, own) = (line.at(), as_written(&line.words, false));
        let head: Vec<Word> = title.words.iter().take_while(|word| word.at != at).cloned().collect();
        let is_short = !head.is_empty() && (title.at().file, title.at().line) == (at.file, at.line);
        let fix = match is_short {
            true => Fix::Line(format!("{}\n    {own}", as_written(&head, true))),
            false => Fix::Do(format!("Write only this here, and the lines of its block below it: {own}")),
        };
        self.wrong(at, format!("\"{}\" has no block of its own, so nobody would read what stands in it", line.name()), fix);
        true
    }

    /// Looks for the line that was probably meant, with as much as possible of what is there, and says which word is to
    /// change. Every one is read before it is offered, so it is right.
    fn right(&self, line: &Line, wrong: Option<&Word>, what: &str) -> (Option<At>, Fix) {
        let words = &line.words;
        let at = wrong.and_then(|wrong| words.iter().position(|word| word.at == wrong.at)).unwrap_or(words.len());
        let examples: Vec<Vec<&str>> = examples(line.name()).lines().map(|text| text.split(' ').collect()).collect();
        let theirs = || examples.iter().filter_map(|example| example.get(at).copied());
        let known: Vec<&str> = what.split(|c: char| !c.is_alphanumeric() && c != '-').chain(examples.iter().flatten().copied()).collect();
        // `rest` words after the place are left out.
        let with = |at: usize, new: &[&str], rest: usize| -> Vec<Word> {
            let end = words.get(at.saturating_add(rest)..).unwrap_or_default();
            words[..at].iter().cloned().chain(new.iter().map(|text| like(&words[0], *text))).chain(end.iter().cloned()).collect()
        };
        let mut offers: Vec<Vec<Word>> = Vec::new();
        // A word with a typing mistake, wherever it stands.
        for (at, word) in words.iter().enumerate().skip(1) {
            let near = nearest(&word.text, known.iter().copied().filter(|known| known.len() > 1 && *known != word.text));
            offers.extend(near.map(|near| with(at, &[near], 1)));
        }
        if let Some(own) = words.get(at).map(|word| &*word.text) {
            // A number without its unit or with a long one, an address without its port.
            let (number, unit) = own.split_at(own.find(|c: char| !c.is_ascii_digit()).unwrap_or(own.len()));
            if !number.is_empty() {
                offers.extend(unit.chars().next().map(|first| with(at, &[&format!("{number}{first}")], 1)));
                offers.extend(
                    theirs().map(|text| with(at, &[&format!("{number}{}", text.trim_start_matches(|c: char| c.is_ascii_digit()))], 1)),
                );
            }
            offers.push(with(at, &[&format!("{own}:3000")], 1));
        }
        // One word too many.
        offers.extend((1..words.len()).rev().filter(|_| words.len() > 2).map(|at| with(at, &[], 1)));
        offers.extend(theirs().map(|text| with(at, &[text], 1)));
        offers.extend(examples.iter().filter_map(|example| Some(with(at, example.get(at..)?, usize::MAX))));
        offers.extend(theirs().map(|text| with(at, &[text], 0)));
        offers.extend(examples.iter().map(|example| example.iter().map(|text| like(&words[0], *text)).collect()));
        let Some(right) = offers.into_iter().find(|offer| self.reads(offer, line)) else {
            let form = examples.first().map_or(String::new(), |example| example.join(" "));
            return (None, Fix::Line(form));
        };
        let changed: Vec<usize> = (0..words.len()).filter(|&n| right.get(n).is_none_or(|new| new.text != words[n].text)).collect();
        match changed[..] {
            // Everything else stays as it was written.
            [one] if right.len() == words.len() => (Some(words[one].at), Fix::Here(right[one].text.clone())),
            _ => (None, Fix::Line(as_written(&right, line.block.is_some()))),
        }
    }

    /// Whether these words would be a good line at this place.
    fn reads(&self, words: &[Word], from: &Line) -> bool {
        let groups = self.config.groups.iter().map(|group| Group { name: group.name.clone(), ..Group::default() }).collect();
        let config = Config { groups, ..Config::default() };
        let trial = Loader { trial: true, passes_on: false, known: self.known.clone(), config, ..Loader::default() };
        let line = Line { words: words.to_vec(), block: from.block.clone(), remarks: Vec::new() };
        let is_top = words::place(line.name()) == Some(Place::Top);
        let mut site = Line::new(from.at(), [if self.passes_on { "tls://example.com" } else { "example.com" }]);
        let mut inner = match self.passes_on {
            true if line.name() == "app" => Vec::new(),
            true => vec![Line::new(from.at(), ["app", "127.0.0.1:1"])],
            false => vec![Line::new(from.at(), ["files", "/var/www"])],
        };
        let mut all = Vec::new();
        if is_top {
            all.push(line)
        } else {
            inner.push(line)
        };
        site.block = Some(inner);
        all.push(site);
        trial.load(&all).is_ok()
    }

    fn unknown(&mut self, line: &Line, names: impl Iterator<Item = &'static str>) {
        let name = line.name();
        let elsewhere = crate::texts::behind(ELSEWHERE, name);
        let at = line.at();
        let is_for_streams = |name: &str| words::place(name) == Some(Place::Stream);
        if !self.passes_on && is_for_streams(name) {
            let sites = if name == "answers" { "udp://, which send datagrams on" } else { "tcp:// or tls://, which send connections on" };
            let text = format!("\"{name}\" is only for sites with {sites} as they are");
            let time = line.words.get(1).filter(|word| time(&word.text).is_some()).map_or("60s", |word| &word.text);
            let fix = match name {
                "idle" => Fix::Line(format!("timeout idle {time}")),
                "answers" => Fix::Do("Take this line out. Every request of a website has one answer.".to_owned()),
                _ => {
                    Fix::Do("Take this line out. The application of a website finds the visitor in the header X-Forwarded-For.".to_owned())
                }
            };
            return self.wrong(at, text, fix);
        }
        let names = names.filter(|name| self.passes_on || !is_for_streams(name));
        if let Some(own) = crate::nginx::in_our_words(line).filter(|_| !self.trial) {
            let text = format!("\"{name}\" is a line of nginx. jetgate has other words for it");
            return self.wrong(at, text, Fix::Line(own));
        }
        if let Some(own) = elsewhere {
            let mut words = line.words.clone();
            words[0].text = own.split(' ').next().unwrap_or(own).to_owned();
            // Caddy writes the path that a line is for behind its first word.
            let path = words.get(1).filter(|word| CADDY.contains(&name) && word.text.starts_with(['/', '*'])).map(|word| word.text.clone());
            let path = path.inspect(|_| drop(words.remove(1))).filter(|path| path != "*").map_or(String::new(), |path| path + " ");
            let is_line = words::place(&words[0].text).is_some();
            let fix = if !is_line {
                Fix::Do(format!("Write {own}, for example: example.com {{ files /var/www }}"))
            } else if self.trial || self.reads(&words, line) {
                Fix::Line(path + &as_written(&words, line.block.is_some()))
            } else {
                let new = Line { words, block: None, remarks: Vec::new() };
                match self.right(&new, new.words.get(1), "") {
                    (_, Fix::Here(text)) => Fix::Line(format!("{path}{} {text}", new.name())),
                    (_, Fix::Line(text)) => Fix::Line(path + &text),
                    (_, fix) => fix,
                }
            };
            return self.wrong(at, format!("\"{name}\" has another name here: {own}"), fix);
        }
        if name.len() > 1 && name.ends_with('{') {
            let right = format!("{} {{", name.trim_end_matches('{'));
            return self.wrong(at, "a space is missing before the \"{\"", Fix::Here(right));
        }
        let all = Fix::Do(format!("See all words with: jetgate words\n  Or look for one: jetgate words {}", name.trim_matches(['{', '}'])));
        let is_name = line.block.is_none() && name.contains(['.', ':']) || name == "localhost";
        if is_name && line.words.len() == 1 {
            return self.wrong(at, "nothing says what this site should do", Fix::Line(format!("{name} files /var/www")));
        }
        self.wrong(at, format!("there is no line \"{name}\""), near_or(nearest(name, names), all));
    }

    // Names.

    /// Collects the names that lines give to values, because they may be used before that.
    fn learn(&mut self, lines: &[Line]) {
        for line in lines {
            match (line.name(), line.words.get(1)) {
                ("map", Some(word)) if line.block.is_some() => {
                    let name = word.text.trim_matches(['{', '}']).to_owned();
                    let number = self.config.maps.len();
                    self.config.maps.push(Map {
                        name: name.clone(),
                        from: Text::default(),
                        exact: Quick::default(),
                        ends: Vec::new(),
                        starts: Vec::new(),
                        patterns: Vec::new(),
                        nets: Vec::new(),
                        shares: Vec::new(),
                        values: Vec::new(),
                        other: Text::default(),
                    });
                    self.know(word.at, name, Value::Map(number));
                }
                ("set", Some(word)) => {
                    let name = word.text.trim_matches(['{', '}']).to_owned();
                    if !matches!(self.known.get(&name), Some(Value::Slot(_))) {
                        let slot = self.slot(&name);
                        self.know(word.at, name, Value::Slot(slot));
                    }
                }
                ("ask", Some(_)) => {
                    let passes = line.block.iter().flatten().filter(|line| line.name() == "pass");
                    for word in passes.flat_map(|line| &line.words[1..]).filter(|word| is_token(&word.text)) {
                        let name = format!("ask.{}", word.text.to_ascii_lowercase());
                        let slot = self.slot(&name);
                        self.known.entry(name).or_insert(Value::Slot(slot));
                    }
                }
                _ => {}
            }
            // Groups with a name, wherever patterns may be.
            for word in line.words.iter().filter(|word| word.text.contains("(?")) {
                if let Ok(pattern) = Pattern::new(word.text.trim_start_matches(['~', '*']), false) {
                    for (_, name) in pattern.names() {
                        let slot = self.slot(name);
                        self.found.insert(slot);
                        self.known.entry(name.clone()).or_insert(Value::Slot(slot));
                    }
                }
            }
            if let Some(block) = &line.block {
                self.learn(block);
            }
        }
    }

    fn slot(&mut self, name: &str) -> usize {
        let next = self.config.slots.len();
        let slot = *self.named_groups.entry(name.to_owned()).or_insert(next);
        if slot == next {
            self.config.slots.push(name.to_owned());
        }
        slot
    }

    fn know(&mut self, at: At, name: String, value: Value) {
        if crate::value::value(&name, &|_| None).is_some() {
            let fix = Fix::Here(format!("{{my_{}}}", name.replace(['.', '-'], "_")));
            self.wrong(at, format!("{{{name}}} is a value of the server already"), fix);
        } else if name.contains('.') {
            let fix = Fix::Here(format!("{{{}}}", name.replace('.', "_")));
            self.wrong(at, "a name with a dot is kept for values of the server", fix);
        } else if self.known.insert(name.clone(), value).is_some() {
            self.wrong(at, format!("{{{name}}} was given a value before"), Fix::Here(format!("{{{name}_2}}")));
        }
    }

    fn known_text(&self, text: &str) -> Text {
        Text::parse(text, &|name| self.known.get(name).cloned()).unwrap_or_default()
    }

    /// The path of a file where a word of the language may stand too. A word alone is kept free, so that a later version can give it a meaning.
    fn file_no_word(&mut self, line: &Line, word: &Word) -> PathBuf {
        self.no_word(line, word);
        self.file(word)
    }

    fn no_word(&mut self, line: &Line, word: &Word) {
        if !self.is_translated && !word.quoted && is_alone(&word.text) {
            let fix = format!("If this is the name of a file, write ./{0} or its whole path.", word.text);
            self.wrong(word.at, format!("\"{}\" does not know the word \"{}\"", line.name(), word.text), Fix::Do(fix));
        }
    }

    /// A text that tells visitors or pages apart. One without a value is the same for all of them, which only quotes say on purpose.
    fn key(&mut self, word: &Word, so: &str, fix: &str) -> Text {
        if !self.is_translated && !word.quoted && !word.text.contains('{') {
            self.wrong(word.at, format!("\"{}\" is the same for all {so}", word.text), Fix::Do(fix.to_owned()));
        }
        self.text(word)
    }

    /// A path of this configuration. Without a slash at its start it counts from the folder of the configuration.
    fn file(&mut self, word: &Word) -> PathBuf {
        if !word.text.starts_with(['/', '{']) {
            self.config.relative.push((word.at, word.text.clone()));
        }
        PathBuf::from(&word.text)
    }

    /// The path of a file with a key, passwords or another secret. Whoever keeps configurations must not copy it.
    fn secret(&mut self, word: &Word) -> PathBuf {
        let path = self.file(word);
        self.config.secrets.push(path.clone());
        path
    }

    fn text(&mut self, word: &Word) -> Text {
        match Text::parse(&word.text, &|name| self.known.get(name).cloned()) {
            Ok(text) => {
                self.parts += usize::from(text.has_parts());
                for value in text.values() {
                    match value {
                        Value::Login(name) if !self.config.login_claims.contains(name) => self.config.login_claims.push(name.clone()),
                        value if value.is_place() && !self.config.places.iter().any(|(_, known)| known == value) => {
                            let name = value.to_string();
                            let at = word.part(self.sources, word.text.find(&name).unwrap_or(0), name.len());
                            self.config.places.push((at, value.clone()));
                        }
                        Value::Form(name) if !self.may_read_form => {
                            let text = format!(
                                "{{form.{name}}} is not known here. The form arrives after the head of the request, and only a limit waits for it"
                            );
                            let fix =
                                format!("Count the attempts for each name with a line such as: limit 20/h per {{form.{name}}} for 401");
                            self.wrong(word.at, text, Fix::Do(fix));
                        }
                        _ => {}
                    }
                }
                text
            }
            Err((offset, name)) => {
                let at = word.part(self.sources, offset, name.len());
                let known = crate::value::all().map(|(name, _)| name).chain(sorted(&self.known));
                // Two values that are equally near: the one that is used more often stands first in the table.
                let all =
                    Fix::Do("See all values with: jetgate values\n  A brace that is only a brace is written like this: \\{".to_owned());
                // What others call these.
                let other = name.split_once('.').and_then(|(start, rest)| {
                    let ours = match start {
                        "arg" | "args" | "param" | "params" => "query",
                        "headers" | "http" => "header",
                        "cookies" => "cookie",
                        _ => return None,
                    };
                    Some(Fix::Here(format!("{ours}.{rest}")))
                });
                let fix = other.unwrap_or_else(|| near_or(nearest(&name, known), all));
                if !self.trial {
                    self.wrong(at, format!("there is no value {{{name}}}"), fix);
                }
                Text::default()
            }
        }
    }

    /// Without a file, nothing would ever stand there.
    fn know_places(&mut self) {
        let Some((at, value)) = self.config.places.first().filter(|_| self.config.countries.is_empty()) else { return };
        let (at, text) = (*at, format!("{value} needs the line \"countries FILE\" above the sites"));
        let file = if matches!(value, Value::NetworkNumber | Value::NetworkOwner) { "networks" } else { "city" };
        let file = if matches!(value, Value::Country | Value::CountryName | Value::Continent) { "country" } else { file };
        self.wrong(at, text, Fix::Add("above the sites".to_owned(), format!("countries /var/lib/countries/{file}.mmdb")));
    }

    fn pattern(&mut self, word: &Word, any_case: bool) -> Option<Pattern> {
        match Pattern::new(&word.text, any_case) {
            Ok(pattern) => Some(pattern),
            Err(why) => {
                let why = why.lines().last().unwrap_or("").trim_start_matches("error: ").to_owned();
                let text = &word.text;
                let offers =
                    [format!("{text})"), format!("\\{text}"), format!(".{text}"), text.replacen('(', "\\(", 1), text.replacen(')', "", 1)];
                let right = offers.into_iter().find(|text| Pattern::new(text, any_case).is_ok());
                let all = "Write a regular expression like in nginx or Perl, for example: ~ ^/img/(.+)\\.png$";
                self.wrong(word.at, format!("this pattern cannot be read: {why}"), near_or(right.as_deref(), Fix::Do(all.to_owned())));
                None
            }
        }
    }

    // The server.

    fn is_site(&self, line: &Line) -> bool {
        let is_line = match line.name() {
            "cluster" | "group" | "map" | "except" | "app" | "fastcgi" | "uwsgi" | "scgi" | "if" | "else" => true,
            "login" => is_sign_in(line) || has_users(line),
            // With nothing between the name and the block it is a site.
            "php" | "token" | "ask" => line.words.len() > 1,
            _ => false,
        };
        line.block.is_some() && !is_line
    }

    /// Says that a line above the sites belongs into one of them, and shows it there.
    fn needs_site(&mut self, line: &Line, lines: &[Line], is_answer: bool) {
        let text = "nobody knows which site this is for";
        let place = lines.iter().position(|one| std::ptr::eq(one, line)).unwrap_or_default();
        if line.name() == "else" {
            // The message about the "if" shows this line too.
            if place == 0 || !matches!(lines[place - 1].name(), "if" | "else") {
                let fix =
                    "Write it into the block of a site, right behind the block of an \"if\": if {method} is POST { ... } else { ... }";
                self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
            }
            return;
        }
        let others = lines[place + 1..].iter().take_while(|other| line.name() == "if" && other.name() == "else");
        let mut inner: Vec<Line> = std::iter::once(line).chain(others).cloned().collect();
        inner.iter_mut().for_each(|line| line.remarks.clear());
        if !is_answer {
            inner.push(Line::new(line.at(), ["files", "/var/www"]));
        }
        let fix = if is_answer || self.reads(&line.words, line) {
            let site = Line { block: Some(inner), ..Line::new(line.at(), ["example.com"]) };
            let text = crate::tree::write(&[site]);
            Fix::Line(text.lines().filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n"))
        } else if let Some(own) = crate::nginx::in_our_words(line).filter(|own| !own.starts_with('(')) {
            Fix::Line(format!("example.com {{\n    {}\n    files /var/www\n}}", own.replace('\n', "\n    ")))
        } else {
            Fix::Do("Write it into the block of a site: example.com { ... }".to_owned())
        };
        self.wrong(line.at(), text, fix);
    }

    fn top(&mut self, line: &Line, lines: &[Line], base: &mut Base) {
        if self.has_too_many(line) || self.has_lost_block(line, &Line::default()) {
            return;
        }
        let words = &line.words[1..];
        let first = words.first();
        match (line.name(), first) {
            ("workers", Some(word)) => match word.text.parse() {
                Ok(number @ 1..) => self.config.workers = Some(number),
                _ if word.text == "auto" => self.config.workers = None,
                _ => self.needs(line, Some(word), "a number").unwrap_or_default(),
            },
            ("memory", Some(word)) => match size(&word.text) {
                Some(most @ LEAST_MEMORY..) => (self.config.memory, self.memory) = (Some(most), word.at),
                _ => self.needs(line, Some(word), "a size of at least 64M").unwrap_or_default(),
            },
            ("user", Some(word)) => self.config.user = Some((word.text.clone(), words.get(1).map(|word| word.text.clone()))),
            ("pid-file", Some(word)) => self.config.pid_file = Some(self.file(word)),
            ("temporary-files", Some(word)) => self.config.temporary = Some(self.file(word)),
            ("countries", Some(_)) if !self.config.countries.is_empty() => {
                let fix = Fix::Do("Write all files into one line, one after the other.".to_owned());
                self.wrong(line.at(), "there is a line \"countries\" already", fix);
            }
            ("countries", Some(_)) => {
                let files = words.iter().map(|word| self.file_no_word(line, word)).collect();
                self.config.countries = files;
            }
            ("docker", _) if self.config.docker.is_some() => {
                let fix = Fix::Do("Keep one of the two lines. One jetgate asks one Docker.".to_owned());
                self.wrong(line.at(), "there is a line \"docker\" already", fix);
            }
            ("docker", first) => self.config.docker = self.docker(line, first),
            ("finish-within", Some(word)) => match time(&word.text) {
                Some(time) => self.config.finish = Some(time),
                None => self.needs(line, Some(word), "a time").unwrap_or_default(),
            },
            ("messages", Some(word)) => match &*word.text {
                "json" | "text" => self.config.messages_json = word.text == "json",
                _ => self.needs(line, Some(word), "json or text").unwrap_or_default(),
            },
            ("dns", Some(_)) => {
                for word in words {
                    match address(&word.text, Some(53)) {
                        Some(Address::Ip(ip, _)) => self.config.dns.push(ip),
                        _ => return self.needs(line, Some(word), "addresses").unwrap_or_default(),
                    }
                }
            }
            ("rules", Some(word)) if word.text == "update" && !word.quoted => match &words[1..] {
                [word] if matches!(&*word.text, "on" | "off") => self.config.keeps_rules = word.text == "off",
                _ => self.wrong(line.at(), "\"rules update\" needs on or off, and nothing more", Fix::Line("rules update off".to_owned())),
            },
            ("group", Some(name)) => self.group(line, name),
            ("map", Some(_)) => self.map(line),
            ("log-format", Some(name)) => {
                let Some(format) = words.get(1) else { return self.needs(line, None, "a name and a text").unwrap_or_default() };
                let mut format = LogFormat::new(self.text(format));
                if let Some(escape) = words.get(2) {
                    match escape.text.as_str() {
                        "escape=json" => format.is_json = true,
                        "escape=default" => format.is_json = false,
                        _ => self.wrong(
                            escape.at,
                            "log-format takes escape=json or escape=default after the text",
                            Fix::Here("escape=json".to_owned()),
                        ),
                    }
                }
                let format = (name.text.clone(), format);
                // A log may use the old one already.
                match self.config.formats.iter().position(|(known, _)| *known == format.0) {
                    Some(place) => self.config.formats[place] = format,
                    None => self.config.formats.push(format),
                }
            }
            ("cache-store", Some(name)) => self.cache_store(line, name),
            ("certificates", Some(_)) => self.certificates(line),
            ("cluster", _) => self.cluster(line),
            (
                "workers" | "memory" | "user" | "pid-file" | "temporary-files" | "finish-within" | "messages" | "dns" | "group" | "map"
                | "log-format" | "cache-store" | "certificates" | "countries",
                None,
            ) => self.needs(line, None, "more words").unwrap_or_default(),
            (name, _) if words::place(name) == Some(Place::Site) => {
                let own = as_written(&line.words, false);
                let fix = Fix::Line(format!("example.com {{\n    {own}\n    files /var/www\n}}"));
                self.wrong(line.at(), format!("\"{name}\" says something about one site, so it belongs into its block"), fix);
            }
            ("idle", _) => {
                let own = as_written(&line.words, false);
                let fix = Fix::Line(format!("tcp://turn.example.com {{\n    app 127.0.0.1:5349\n    {own}\n}}"));
                self.wrong(line.at(), format!("\"{}\" says something about one site, so it belongs into its block", line.name()), fix);
            }
            ("answers", _) => {
                let own = as_written(&line.words, false);
                let fix = Fix::Line(format!("udp://:53 {{\n    app 127.0.0.1:53\n    {own}\n}}"));
                self.wrong(line.at(), format!("\"{}\" says something about one site, so it belongs into its block", line.name()), fix);
            }
            _ if self.second(line, base, None) || self.setting(line, &mut base.settings) => {}
            (name, _) => {
                let is_answer = self.answer(line, &mut base.settings, None).is_some();
                let is_told = !is_answer && self.problems.last().is_some_and(|problem| problem.at.line == line.at().line);
                if is_answer || !is_told && words::place(name) == Some(Place::Inside) {
                    self.needs_site(line, lines, is_answer);
                } else if !is_told {
                    self.unknown(line, words::names());
                }
            }
        }
    }

    fn certificates(&mut self, line: &Line) {
        let mut issuer = Issuer { url: String::new(), email: None, account: None, dns: None, at: line.at() };
        let mut words = line.words[1..].iter();
        while let Some(word) = words.next() {
            match &*word.text {
                "letsencrypt" => issuer.url = "https://acme-v02.api.letsencrypt.org/directory".to_owned(),
                "letsencrypt-staging" => issuer.url = "https://acme-staging-v02.api.letsencrypt.org/directory".to_owned(),
                "zerossl" => issuer.url = "https://acme.zerossl.com/v2/DV90".to_owned(),
                "google" => issuer.url = "https://dv.acme-v02.api.pki.goog/directory".to_owned(),
                "buypass" => issuer.url = "https://api.buypass.com/acme/directory".to_owned(),
                "account" => {
                    let (Some(id), Some(key)) = (words.next(), words.next()) else {
                        return self.needs(line, Some(word), "the number of the account and its key").unwrap_or_default();
                    };
                    issuer.account = Some((id.text.clone(), key.text.clone()));
                }
                "dns" => {
                    let (Some(way), Some(file)) = (words.next(), words.next()) else {
                        let what = "the word run and a program that changes the DNS, or the word cloudflare, hetzner, digitalocean, route53 or rfc2136 and the file of a token or key";
                        return self.needs(line, Some(word), what).unwrap_or_default();
                    };
                    issuer.at = file.at;
                    // A key of these two may have a slash in it, but no dot.
                    let is_path = |word: &Word| word.text.contains('.') || word.text.starts_with(['/', '{']);
                    issuer.dns = Some(match &*way.text {
                        "route53" if is_path(file) => Dns::Route53(self.secret(file)),
                        "route53" => {
                            let fix = "Write the key into a file that only root may read, in the form of ~/.aws/credentials, and the path of this file \
                                       here, for example: /etc/jetgate/route53.key";
                            self.wrong(way.at, "\"route53\" needs the path of a file with the key", Fix::Do(fix.to_owned()));
                            Dns::Route53(PathBuf::new())
                        }
                        "rfc2136" => match (address(&file.text, Some(53)), words.next()) {
                            (Some(Address::Ip(..) | Address::Name(..)), Some(key)) if is_path(key) => {
                                issuer.at = key.at;
                                Dns::Update(file.text.clone(), self.secret(key))
                            }
                            _ => {
                                let text = "\"rfc2136\" needs the address of the DNS server and the path of a file with the key";
                                let fix = "Have tsig-keygen make the key, write it into a file that only root may read, and name both here, for \
                                           example: dns rfc2136 192.0.2.53 /etc/jetgate/update.key";
                                self.wrong(way.at, text, Fix::Do(fix.to_owned()));
                                Dns::Update(String::new(), PathBuf::new())
                            }
                        },
                        "run" => Dns::Run(self.file(file)),
                        name @ ("cloudflare" | "hetzner" | "digitalocean") => {
                            let host = match name {
                                "cloudflare" => DnsHost::Cloudflare,
                                "hetzner" => DnsHost::Hetzner,
                                _ => DnsHost::DigitalOcean,
                            };
                            if file.text.contains(['/', '.', '{']) {
                                Dns::Token(host, self.secret(file))
                            } else {
                                let text = format!("\"{name}\" needs the path of a file with the token");
                                let fix = format!(
                                    "Write the token into a file that only root may read, and the path of this file here, for example: \
                                     /etc/jetgate/{name}.token"
                                );
                                self.wrong(way.at, text, Fix::Do(fix));
                                Dns::Token(host, PathBuf::new())
                            }
                        }
                        other => {
                            let text = format!("\"{other}\" is no way to change the DNS");
                            let fix = "Write \"dns cloudflare\", \"dns hetzner\" or \"dns digitalocean\" and the file of a token, \"dns route53\" and the file \
                                       of a key, \"dns rfc2136\", your DNS server and the file of a key, or \"dns run\" and a program. The program is \
                                       called with: add NAME VALUE, and later with: remove NAME VALUE.";
                            return self.wrong(way.at, text, Fix::Do(fix.to_owned()));
                        }
                    });
                }
                url if url.starts_with("https://") || url.starts_with("http://") => issuer.url = url.to_owned(),
                email if email.contains('@') => issuer.email = Some(email.to_owned()),
                other => {
                    let near = nearest(other, ["letsencrypt", "letsencrypt-staging", "zerossl", "google", "buypass", "account", "dns"]);
                    let all = "Write letsencrypt, zerossl, google or buypass, or the https:// address of somebody else.";
                    let text = format!("nobody called \"{other}\" is known who gives certificates");
                    return self.wrong(word.at, text, near_or(near, Fix::Do(all.to_owned())));
                }
            }
        }
        if issuer.url.is_empty() {
            issuer.url = "https://acme-v02.api.letsencrypt.org/directory".to_owned();
        }
        self.config.issuers.push(issuer);
    }

    // Applications.

    /// Reads one address of an application, and what follows it.
    fn member(&mut self, words: &[Word], port: Option<u16>) -> Option<Member> {
        let (first, rest) = words.split_first()?;
        let Some(address) = address(&first.text, port) else {
            if let Some((text, fix)) = lost(&first.text) {
                self.wrong(first.at, text, fix);
                return None;
            }
            let bare = first.text.trim_end_matches(':');
            let right = if address(bare, Some(1)).is_some() { format!("{bare}:3000") } else { "127.0.0.1:3000".to_owned() };
            let what =
                if right.starts_with(bare) { "has no port, so nobody knows where the application listens" } else { "is not an address" };
            self.wrong(first.at, format!("\"{}\" {what}", first.text), Fix::Here(right));
            return None;
        };
        let mut member = Member {
            address,
            weight: 1,
            backup: false,
            down: false,
            failures: 1,
            pause: Duration::from_secs(10),
            limit: 0,
            slow_start: Duration::ZERO,
        };
        let mut rest = rest.iter();
        while let Some(word) = rest.next() {
            let mut next = |read: &dyn Fn(&str) -> bool| rest.next().is_some_and(|word| read(&word.text));
            let is_fine = match &*word.text {
                "weight" | "limit" => next(&|text| text.parse::<u32>().is_ok_and(|n| n > 0)),
                "failures" => next(&|text| text.parse::<u32>().is_ok()),
                "pause" => next(&|text| time(text).is_some()),
                "slow-start" => next(&|text| time(text).is_some_and(|time| !time.is_zero())),
                "backup" | "down" => true,
                _ => false,
            };
            if !is_fine {
                let near = nearest(&word.text, ["weight", "limit", "backup", "down", "failures", "pause", "slow-start"])
                    .filter(|near| *near != word.text);
                let all = "After an address there may be: weight 2, limit 100, backup, down, failures 3, pause 30s, slow-start 30s.\n  Several addresses have a comma between them.";
                if self::address(&word.text, None).is_some_and(|address| !matches!(address, Address::Name(..)) || word.text.contains(':')) {
                    let last = &words[words.iter().position(|other| other.at == word.at).unwrap_or(1) - 1];
                    self.wrong(last.at, "a comma is missing between these addresses", Fix::Here(format!("{},", last.text)));
                    return None;
                }
                self.wrong(word.at, format!("\"{}\" does not belong to an address", word.text), near_or(near, Fix::Do(all.to_owned())));
                return None;
            }
        }
        let mut rest = words[1..].iter();
        while let Some(word) = rest.next() {
            match &*word.text {
                "backup" => member.backup = true,
                "down" => member.down = true,
                "weight" => member.weight = rest.next()?.text.parse().ok()?,
                "limit" => member.limit = rest.next()?.text.parse().ok()?,
                "failures" => member.failures = rest.next()?.text.parse().ok()?,
                "slow-start" => member.slow_start = time(&rest.next()?.text)?,
                _ => member.pause = time(&rest.next()?.text)?,
            }
        }
        Some(member)
    }

    fn cluster(&mut self, line: &Line) {
        const MOST: usize = 64;
        let mut members = Vec::new();
        for word in &line.words[1..] {
            let Ok(member) = word.text.trim_matches(['[', ']']).parse::<IpAddr>() else {
                let text = format!("\"{}\" is not an address, and the servers of a cluster know each other only by address", word.text);
                let fix = Fix::Do("Write its address, such as 10.0.0.2. The port stands in the block.".to_owned());
                return self.wrong(word.at, text, fix);
            };
            if members.contains(&member) {
                let fix = Fix::Do("Take one of them out, or write the address of the server that is missing.".to_owned());
                return self.wrong(word.at, format!("{member} stands here twice"), fix);
            }
            members.push(member);
        }
        if members.len() < 2 {
            let fix = Fix::Do("Write the addresses of all its servers: cluster 10.0.0.1 10.0.0.2 {".to_owned());
            return self.wrong(line.at(), "a cluster has at least two servers, and this one is among them", fix);
        }
        if members.len() > MOST {
            let text = format!("a cluster has at most {MOST} servers, and there are {} here", members.len());
            let fix = Fix::Do("Make several clusters of them, each with a key of its own.".to_owned());
            return self.wrong(line.words[MOST + 1].at, text, fix);
        }
        let (mut key, mut port) = (None, 7443);
        for line in line.block.iter().flatten() {
            match (line.name(), &line.words[1..]) {
                ("key", [file]) => key = Some(self.secret(file)),
                ("key", _) => {
                    let text = "\"key\" names the file with the key, which is the same on every server";
                    return self.wrong(line.at(), text, Fix::Line("key /etc/jetgate/cluster.key".to_owned()));
                }
                ("port", words) => match words.first().map(|word| word.text.parse()) {
                    Some(Ok(number @ 1..)) if words.len() == 1 => port = number,
                    _ => {
                        let at = words.first().map_or(line.at(), |word| word.at);
                        return self.wrong(at, "a port is a number from 1 to 65535", Fix::Line("port 7443".to_owned()));
                    }
                },
                (name, _) => {
                    let text = format!("\"{name}\" says nothing about a cluster: its block has a key and a port");
                    let fix = match nearest(name, ["key", "port"]) {
                        Some(near) => Fix::Here(near.to_owned()),
                        None => Fix::Do("Take this line out. The addresses of the servers stand before the block.".to_owned()),
                    };
                    return self.wrong(line.at(), text, fix);
                }
            }
        }
        let Some(key) = key else {
            let text = "a cluster needs a key, by which its servers know each other (\"jetgate cluster-key\" prints a new one)";
            let own = "    key /etc/jetgate/cluster.key";
            let fix = match line.block {
                Some(_) => Fix::Add("into its block".to_owned(), own.to_owned()),
                None => Fix::Line(format!("{} {{\n{own}\n}}", as_written(&line.words, false))),
            };
            return self.wrong(line.at(), text, fix);
        };
        if self.config.cluster.is_some() {
            let fix = Fix::Do("Write the addresses of all its servers into one line.".to_owned());
            return self.wrong(line.at(), "there is a cluster already, and a server belongs to one only", fix);
        }
        self.config.cluster = Some(Cluster { at: line.at(), members, key, port });
    }

    /// Where the containers are asked for.
    fn docker(&mut self, line: &Line, word: Option<&Word>) -> Option<Docker> {
        let Some(word) = word else { return Some(Docker { is_usual: true, ..Docker::default() }) };
        let place = match word.text.split_once("://") {
            Some(("unix", path)) if path.starts_with('/') => DockerPlace::Socket(path.into()),
            Some(("tcp" | "http", at))
                if at.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok()) =>
            {
                DockerPlace::Tcp(at.to_owned())
            }
            None if word.text.starts_with('/') => DockerPlace::Socket(word.text.clone().into()),
            _ => return self.needs(line, Some(word), "the path of a socket, or tcp:// with a name and a port"),
        };
        Some(Docker { place, ..Docker::default() })
    }

    fn group(&mut self, line: &Line, name: &Word) {
        let mut group = Group { name: name.text.clone(), keep: KEEP, keep_time: Duration::from_secs(60), ..Group::default() };
        for line in line.block.iter().flatten() {
            match (line.name(), line.words.get(1)) {
                ("pick", Some(word)) => {
                    group.pick = match (&*word.text, line.words.get(2)) {
                        ("turns", _) => Pick::Turns,
                        ("least-busy", _) => Pick::LeastBusy,
                        ("fastest", _) => Pick::Fastest,
                        ("random", _) => Pick::Random,
                        ("by", Some(text)) => {
                            let fix = "Write a value, as in: pick by {client}.";
                            Pick::By(self.key(text, "visitors, so they would all get the same server", fix))
                        }
                        _ => {
                            let near = nearest(&word.text, ["turns", "least-busy", "fastest", "random"]).unwrap_or("by {client}");
                            let text =
                                "this is no way to pick an address. There are turns, least-busy, fastest, random, and by with a value";
                            return self.wrong(word.at, text, Fix::Here(near.to_owned()));
                        }
                    }
                }
                ("keep", Some(word)) => match (word.text.parse(), line.words.get(2).map(|word| time(&word.text))) {
                    (Ok(keep), None) => group.keep = keep,
                    (Ok(keep), Some(Some(time))) => (group.keep, group.keep_time) = (keep, time),
                    _ => {
                        let text = "\"keep\" says how many connections stay open, and how long";
                        return self.wrong(line.at(), text, Fix::Line("keep 64 60s".to_owned()));
                    }
                },
                ("queue", Some(word)) => match (word.text.parse(), line.words.get(2).map(|word| time(&word.text)), line.words.len()) {
                    (Ok(most @ 1..), None, 2) => group.queue = Some((most, QUEUE_TIME)),
                    (Ok(most @ 1..), Some(Some(time)), 3) if !time.is_zero() => group.queue = Some((most, time)),
                    _ => {
                        let text = "\"queue\" says how many requests wait while all applications are at their limit, and how long";
                        return self.wrong(line.at(), text, Fix::Line("queue 50 10s".to_owned()));
                    }
                },
                ("sticky", Some(_)) if group.sticky.is_some() => {
                    let text = "a visitor stays with one address already, and one cookie is enough to know which";
                    return self.wrong(line.at(), text, Fix::Do("Take this line out, or the other \"sticky\" of this group.".to_owned()));
                }
                ("sticky", Some(word)) => match (line.words.get(2).map(|word| time(&word.text)), line.words.len()) {
                    _ if !is_cookie_name(&word.text) => {
                        let text = format!("\"{}\" is no name for a cookie. It has letters, digits, - and _", word.text);
                        return self.wrong(word.at, text, Fix::Here(format!("{}-server", name.text)));
                    }
                    (None, 2) => group.sticky = Some((word.text.clone(), None)),
                    (Some(Some(time)), 3) if time.as_secs() > 0 => group.sticky = Some((word.text.clone(), Some(time))),
                    _ => {
                        let text = "\"sticky\" names the cookie that says where a visitor stays, and how long the browser keeps it";
                        return self.wrong(line.at(), text, Fix::Line(format!("sticky {} 1h", word.text)));
                    }
                },
                ("check", _) => group.check = self.check(line),
                _ => items(&line.words).for_each(|words| group.members.extend(self.member(words, None))),
            }
        }
        if group.members.is_empty() {
            let fix = if self.is_translated {
                Fix::Do(
                    "Add a server to this group with the address and port of your application or the path to its Unix socket.".to_owned(),
                )
            } else {
                Fix::Add("into its block".to_owned(), "    10.0.0.5:8080".to_owned())
            };
            return self.wrong(line.at(), format!("the group \"{}\" has no address", name.text), fix);
        }
        if group.queue.is_some() && group.members.iter().all(|member| member.limit == 0) {
            let line = line.block.iter().flatten().rfind(|line| line.name() == "queue").unwrap_or(line);
            let text = "nobody ever waits in this queue, because no address in the group has a limit";
            let fix = Fix::Do("Say how many requests an application takes at a time: 10.0.0.5:8080 limit 100".to_owned());
            return self.wrong(line.at(), text, fix);
        }
        if self.config.groups.iter().any(|known| known.name == group.name) {
            let text = format!("there is a group \"{}\" already, so nobody knows which one is meant", name.text);
            return self.wrong(name.at, text, Fix::Here(format!("{}-2", name.text)));
        }
        if group.check.as_ref().is_some_and(|check| check.path.is_some()) {
            let line = line.block.iter().flatten().rfind(|line| line.name() == "check").cloned();
            self.questions.extend(line.map(|line| (self.config.groups.len(), line)));
        }
        self.config.groups.push(group);
    }

    /// Finds checks with a question in HTTP for applications that only get connections. One that does not speak HTTP would never pass.
    fn ask_nobody_in_vain(&mut self) {
        for (number, line) in std::mem::take(&mut self.questions) {
            let site = self.config.streams.iter().find(|stream| stream.app == number);
            let Some(site) = site.filter(|_| !self.asked.contains(&number)) else { continue };
            let mut right = line.words.clone();
            let path = right.remove(1);
            let mut is_http = false;
            right.retain(|word| {
                is_http = match &*word.text {
                    "status" | "host" => true,
                    "check" | "every" | "within" | "fails" | "passes" => false,
                    _ => is_http,
                };
                !is_http
            });
            if !right.iter().any(|word| word.text == "every") {
                right.splice(1..1, ["every", "2s"].map(|text| Word { text: text.to_owned(), ..Word::default() }));
            }
            let text = format!(
                "this asks for {} in HTTP, but the group \"{}\" is only used by sites like {}. An application that does not speak HTTP \
                 would count as down for ever. Without a path, a connection is enough",
                path.text, self.config.groups[number].name, site.names[0]
            );
            self.wrong(path.at, text, Fix::Line(as_written(&right, false)));
        }
    }

    /// Reads how the server finds out whether the members of a group are well.
    fn check(&mut self, line: &Line) -> Option<Check> {
        let usual = Duration::from_secs(2);
        let mut check =
            Check { path: None, grpc: None, every: usual, within: Duration::ZERO, statuses: Vec::new(), host: None, fails: 2, passes: 2 };
        let mut words = line.words[1..].iter().peekable();
        const NAMES: [&str; 6] = ["every", "within", "status", "host", "fails", "passes"];
        check.path = words.next_if(|word| word.text.starts_with('/')).map(|word| word.text.clone());
        if check.path.is_none() && words.next_if(|word| word.text == "grpc").is_some() {
            let is_service = |name: &str| name.len() <= 100 && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c));
            let service = words.next_if(|word| !NAMES.contains(&&*word.text) && is_service(&word.text));
            check.grpc = Some(service.map(|word| word.text.clone()).unwrap_or_default());
        }
        let read_status = if check.grpc.is_some() { statuses_of_grpc } else { statuses };
        while let Some(word) = words.next() {
            let time = |next: Option<&Word>| time(&next?.text).filter(|time| !time.is_zero());
            let number = |next: Option<&Word>| next?.text.parse().ok().filter(|&number| number > 0);
            let what = match &*word.text {
                "every" | "within" => "a time behind it, such as 2s",
                "fails" | "passes" => "a number behind it, such as 2",
                "host" => "a name behind it, such as example.com",
                "status" if check.grpc.is_some() => "a status of gRPC behind it, from 1 to 16, such as 12",
                "status" => "a number behind it, such as 200 or 200-299",
                other => {
                    let near = nearest(other, NAMES);
                    let all = "Behind \"check\" there may be a path, or grpc and the name of a service, and then in any order: every 2s, \
                               within 2s, status 200 204, host example.com, fails 2, passes 2.";
                    self.wrong(word.at, format!("\"{other}\" does not belong to a check"), near_or(near, Fix::Do(all.to_owned())));
                    return None;
                }
            };
            let found = match &*word.text {
                "every" => time(words.next()).map(|time| check.every = time),
                "within" => time(words.next()).map(|time| check.within = time),
                "fails" => number(words.next()).map(|number| check.fails = number),
                "passes" => number(words.next()).map(|number| check.passes = number),
                "host" => words.next().map(|name| check.host = Some(name.text.clone())),
                _ => {
                    let before = check.statuses.len();
                    while let Some(good) = words.peek().and_then(|word| read_status(&word.text)) {
                        check.statuses.push(good);
                        words.next();
                    }
                    (check.statuses.len() > before).then_some(())
                }
            };
            if found.is_none() {
                let example = if check.grpc.is_some() {
                    "For example: check grpc shop.Cart every 2s within 1s status 12"
                } else {
                    "For example: check /health every 2s within 1s status 200"
                };
                self.wrong(word.at, format!("\"{}\" needs {what}", word.text), Fix::Do(example.to_owned()));
                return None;
            }
        }
        if check.within.is_zero() {
            check.within = check.every;
        }
        if check.path.is_none() && check.grpc.is_none() && (check.host.is_some() || !check.statuses.is_empty()) {
            let text = "without a path, a check only opens a connection. There is no name in that, and no status";
            let mut right = line.words.clone();
            right.insert(1, Word { text: "/health".to_owned(), ..Word::default() });
            self.wrong(line.at(), text, Fix::Line(as_written(&right, false)));
            return None;
        }
        Some(check)
    }

    /// Reads where requests go. Returns it, whether TLS is spoken there, and the path after the address.
    fn target(&mut self, line: &Line, words: &[Word]) -> Option<(To, bool, Option<String>)> {
        let first = words.first()?;
        // A path may have such signs too.
        let scheme = first
            .text
            .split_once("://")
            .filter(|(scheme, _)| scheme.starts_with('{') || scheme.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        let (tls, rest) = match scheme {
            Some(("http", rest)) => (false, rest),
            Some(("https", rest)) => (true, rest),
            // The programs behind FastCGI and the like do not speak HTTP.
            Some(("h2c", rest)) if Dialect::of(line.name()).is_none() => (false, rest),
            Some(("h2", rest)) if Dialect::of(line.name()).is_none() => (true, rest),
            Some(_) if !first.text.starts_with('{') => return self.needs(line, Some(first), "an address with http:// or https://"),
            _ => (false, &*first.text),
        };
        // `unix:/run/app.sock:/path` as nginx writes it.
        let (host, path) = if let Some(socket) = rest.strip_prefix("unix:") {
            let (socket, path) = socket.split_once(":/").map_or((socket, None), |(socket, path)| (socket, Some(format!("/{path}"))));
            (&rest[..5 + socket.len()], path)
        } else if rest.starts_with('/') {
            (rest, None)
        } else {
            rest.split_once('/').map_or((rest, None), |(host, path)| (host, Some(format!("/{path}"))))
        };
        let host = Word { text: host.to_owned(), ..first.clone() };
        if host.text.contains('{') {
            let text = self.text(&host);
            self.led.push(Led { at: first.at, text: text.clone(), site: self.config.sites.len() });
            return Some((To::Text(text), tls, path));
        }
        if words.len() == 1 && self.config.groups.iter().any(|group| group.name == host.text) {
            let number = self.config.groups.iter().position(|group| group.name == host.text)?;
            return Some((To::Group(number), tls, path));
        }
        let port = scheme.is_some().then_some(if tls { 443 } else { 80 });
        let mut members = Vec::new();
        for (number, words) in items(words).enumerate() {
            let mut words = words.to_vec();
            if number == 0 {
                words[0] = host.clone();
            } else if let Some((_, rest)) = words[0].text.split_once("://") {
                words[0].text = rest.to_owned();
            }
            members.push(self.member(&words, port)?);
        }
        let group = Group { name: host.text, members, keep: KEEP, keep_time: Duration::from_secs(60), ..Group::default() };
        let same = self.config.groups.iter().position(|known| known.name == group.name && known.members == group.members);
        let number = same.unwrap_or(self.config.groups.len());
        if same.is_none() {
            self.config.groups.push(group);
        }
        Some((To::Group(number), tls, path))
    }
}

fn is_grpc(address: &str) -> bool {
    address.starts_with("grpc://") || address.starts_with("grpcs://")
}

fn is_http2(address: &str) -> bool {
    address.starts_with("h2c://") || address.starts_with("h2://")
}

/// Whether browsers and applications all read it as the name of a cookie.
fn is_cookie_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// How many idle connections to an application each worker keeps.
const KEEP: usize = 64;
/// How long a request waits for an application that has room, unless the group says it.
const QUEUE_TIME: Duration = Duration::from_secs(10);

/// A site while its lines are read.
#[derive(Default)]
struct Draft {
    listens: Vec<(Address, bool, bool, bool)>,
    tls: Tls,
    has_certificate: bool,
    /// The first of its names where jetgate gets the next certificate by itself, although it has files.
    renews: Option<At>,
    named: HashMap<String, Arc<Area>>,
}

/// One name before the block of a site.
/// What a line `trust` says.
struct Trusted {
    nets: Vec<Net>,
    header: Option<String>,
    /// Only the last address of the header counts.
    only_last: bool,
    /// See `Settings::trust_private`.
    private: Option<Vec<Net>>,
}

struct Host {
    at: At,
    /// Empty for every name.
    name: String,
    pattern: Option<Pattern>,
    /// What was written with it.
    port: Option<u16>,
    tls: Option<bool>,
}

impl Loader<'_> {
    // Sites.

    fn host(&mut self, word: &Word) -> Option<Host> {
        let mut host = Host { at: word.at, name: String::new(), pattern: None, port: None, tls: None };
        // Small and large letters mean different things in a pattern.
        let (tls, name) = match (word.text.strip_prefix("https://"), word.text.strip_prefix("http://")) {
            (Some(name), _) => (Some(true), name),
            (_, Some(name)) => (Some(false), name),
            _ => (None, &*word.text),
        };
        if let Some(pattern) = name.strip_prefix('~') {
            let pattern = self.pattern(&Word { text: pattern.to_owned(), ..word.clone() }, true)?;
            (host.name, host.tls) = (name.to_owned(), tls);
            host.pattern = Some(pattern);
            return Some(host);
        }
        let text = word.text.to_lowercase();
        let rest = if let Some(rest) = text.strip_prefix("https://").or_else(|| text.strip_prefix("tls://")) {
            host.tls = Some(true);
            rest
        } else if let Some(rest) = text.strip_prefix("http://").or_else(|| text.strip_prefix("tcp://")) {
            host.tls = Some(false);
            rest
        } else {
            text.strip_prefix("udp://").unwrap_or(&text)
        };
        let rest = rest.trim_end_matches('/');
        let (name, port) = match rest.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') || name.ends_with(']') => (name, Some(port)),
            _ => (rest, None),
        };
        if let Some(port) = port {
            host.port = port.parse().ok();
            if host.port.is_none() {
                let digits: String = port.chars().filter(char::is_ascii_digit).take(4).collect();
                let right = word.text.replacen(port, if digits.is_empty() { "8080" } else { &digits }, 1);
                self.wrong(word.at, format!("\"{port}\" is not a port, which is a number up to 65535"), Fix::Here(right));
                return None;
            }
        }
        let is_fine = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || !byte.is_ascii() || b"-._*[]:".contains(&byte));
        let inner = name.trim_start_matches("*.").trim_end_matches(".*");
        if !is_fine || inner.contains('*') && name != "*" {
            let is_path = word.text.starts_with('/');
            let fix = if is_path {
                Fix::Line(format!("example.com {{\n    {} {{\n        ...\n    }}\n}}", word.text))
            } else {
                Fix::Do("Write a name like example.com, *.example.com, localhost:8080, or * for all names.".to_owned())
            };
            let what = if is_path { "is a path, and belongs into the block of a site" } else { "is not the name of a site" };
            self.wrong(word.at, format!("\"{}\" {what}", word.text), fix);
            return None;
        }
        host.name = if matches!(name, "*" | "_") { String::new() } else { name.to_owned() };
        Some(host)
    }

    fn site(&mut self, line: &Line, around: &Around) {
        let hosts: Vec<Host> = line.words.iter().filter_map(|word| self.host(word)).collect();
        let lines = line.block.as_deref().unwrap_or_default();
        self.alone = false;
        let of_all = *self.error_paths_of_all.get_or_insert(self.error_paths.len());
        self.error_paths.truncate(of_all);
        find_paths_of_errors(lines, &mut self.error_paths);
        let number = self.config.sites.len();
        let mut draft = Draft::default();
        // What belongs to the site as a whole.
        let mut own: Vec<Line> = Vec::new();
        for line in lines {
            match line.name() {
                "listen" => self.listen(line, &mut draft),
                "match" => {
                    self.alone = line.words.iter().skip(1).map(|word| &*word.text).eq(["like", "nginx"]);
                    if !self.alone {
                        self.needs::<()>(line, None, "\"like nginx\"");
                    }
                }
                "certificate" => self.certificate(line, &mut draft),
                "certificates" => self.certificates(line),
                "tls" => self.tls(line, &mut draft),
                "http3" => match &line.words[1..] {
                    [word] if matches!(&*word.text, "on" | "off") => draft.tls.http3 = word.text == "on",
                    words => self.needs(line, words.last(), "on or off").unwrap_or_default(),
                },
                "tls-ciphers" => match line.words[1..].iter().find(|word| !is_cipher(&word.text)) {
                    Some(word) => self.needs(line, Some(word), "names like TLS_AES_128_GCM_SHA256").unwrap_or_default(),
                    None => draft.tls.ciphers = line.words[1..].iter().map(|word| word.text.clone()).collect(),
                },
                "client-certificates" => {
                    let (words, revoked) = match &line.words[1..] {
                        [words @ .., word, file] if word.text == "revoked" => (words, Some(self.file(file))),
                        words => (words, None),
                    };
                    draft.tls.revoked = revoked;
                    match words {
                        [file] => draft.tls.clients = Some((self.file_no_word(line, file), true)),
                        [file, word] if word.text == "optional" => draft.tls.clients = Some((self.file(file), false)),
                        words => {
                            let wrong = words.iter().skip(1).find(|word| word.text != "optional");
                            let what = "a file, then perhaps the word optional, then perhaps the word revoked and a file";
                            self.needs(line, wrong, what).unwrap_or_default()
                        }
                    }
                }
                name if words::place(name) == Some(Place::Top) => {
                    let text = format!("\"{name}\" holds for the whole server, so it does not belong to one site");
                    self.wrong(line.at(), text, Fix::Do("Move this line out of the block, to the beginning of the file.".to_owned()));
                }
                _ => own.push(line.clone()),
            }
        }
        let names: Vec<String> = line.words.iter().map(|word| word.text.clone()).collect();
        self.called.clear();
        let (mut area, _) = self.area(&own, around, line, None, &mut draft);
        self.called.sort();
        self.called.dedup();
        for (at, name) in std::mem::take(&mut self.called) {
            if !draft.named.contains_key(&name) {
                let near = nearest(&name, sorted(&draft.named));
                let new = Fix::Add("to the site".to_owned(), format!("{name} app 127.0.0.1:3000"));
                self.wrong(at, format!("there is no block {name} in this site"), near_or(near, new));
            }
        }
        self.open_ports(line, &hosts, &mut draft, number);
        let steps = std::mem::take(&mut area.steps);
        let patterns = hosts.iter().filter_map(|host| host.pattern.clone());
        let patterns = patterns.filter(|pattern| area.keeps_parts || !pattern.names().is_empty()).collect();
        let area = Arc::new(area);
        let site = Site {
            at: line.at(),
            names,
            tls: draft.tls,
            steps,
            area,
            named: draft.named,
            patterns,
            asks_who: false,
            judging: Vec::new(),
            by_method: ByMethod::No,
            readings: None,
            told: Vec::new(),
        };
        self.look_at_drives(&site);
        self.look_at_logins(&site);
        self.look_at_front(line.at(), &draft.listens, site.area.settings.trust_front.as_ref());
        self.config.sites.push(site);
    }

    fn listen(&mut self, line: &Line, draft: &mut Draft) {
        let has = |name: &str| line.words[1..].iter().any(|word| word.text == name);
        let (tls, proxy, default) = (has("tls"), has("proxy"), has("default"));
        let mut found = false;
        for word in line.words[1..].iter().filter(|word| !matches!(&*word.text, "tls" | "proxy" | "default")) {
            found = true;
            let is_port = word.text.trim_start_matches(':').parse::<u16>();
            let addresses = match (is_port, address(&word.text, Some(if tls || self.passes_on { 443 } else { 80 }))) {
                (Ok(port), _) => vec![Address::Ip(IpAddr::from([0; 4]), port), Address::Ip(IpAddr::from([0u16; 8]), port)],
                (_, Some(address @ (Address::Ip(..) | Address::Unix(_)))) => vec![address],
                _ => match lost(&word.text) {
                    Some((text, fix)) => return self.wrong(word.at, text, fix),
                    None => return self.needs(line, Some(word), "a port or an address").unwrap_or_default(),
                },
            };
            draft.listens.extend(addresses.into_iter().map(|address| (address, tls, proxy, default)));
        }
        if !found {
            self.needs::<()>(line, None, "a port or an address");
        }
    }

    fn tls(&mut self, line: &Line, draft: &mut Draft) {
        let is_safe = |word: &&Word| word.text == "quantum-safe";
        let (safe, versions): (Vec<_>, Vec<_>) = line.words[1..].iter().partition(is_safe);
        let versions: Vec<_> = versions.iter().map(|word| version(&word.text)).collect();
        match (safe.first(), versions.iter().flatten().min(), versions.iter().flatten().max()) {
            _ if versions.contains(&None) => self.needs(line, None, "1.2 or 1.3 or both").unwrap_or_default(),
            (Some(_), None | Some(Version::V13), _) => {
                (draft.tls.oldest, draft.tls.newest, draft.tls.quantum_safe) = (Version::V13, Version::V13, true);
            }
            (Some(word), ..) => {
                let text = "TLS 1.2 has no key exchange that is safe from quantum computers";
                self.wrong(word.at, text, Fix::Line("tls quantum-safe".to_owned()));
            }
            (None, Some(&oldest), Some(&newest)) => (draft.tls.oldest, draft.tls.newest) = (oldest, newest),
            _ => self.needs(line, None, "1.2 or 1.3 or both").unwrap_or_default(),
        }
    }

    fn certificate(&mut self, line: &Line, draft: &mut Draft) {
        draft.has_certificate = true;
        draft.tls.at = line.at();
        let mut files = &line.words[1..];
        if let [rest @ .., renew] = files
            && !rest.is_empty()
            && renew.text == "renew"
            && !renew.quoted
        {
            files = rest;
            draft.renews = Some(renew.at);
        }
        match files {
            [off] if off.text == "off" => draft.tls.certificate = Certificate::None,
            _ => {
                let Some(pair) = self.pair(line, files) else { return };
                match &mut draft.tls.certificate {
                    Certificate::Files(files) => files.push(pair),
                    other => *other = Certificate::Files(vec![pair]),
                }
            }
        }
    }

    /// The files of a certificate, of its key, and of the password if the key is locked.
    fn pair(&mut self, line: &Line, words: &[Word]) -> Option<Pair> {
        let is_password = |word: &Word| word.text == "password" && !word.quoted;
        let (files, password) = match words {
            [files @ .., word, file] if is_password(word) => (files, Some(file)),
            [_, .., word] if is_password(word) => {
                let mut whole: Vec<_> = line.words.iter().map(|word| &*word.text).collect();
                whole.insert(words.len() + 1, "/etc/ssl/key.password");
                let text = format!("\"{}\" needs the file with the password of the key", line.name());
                self.wrong(word.at, text, Fix::Line(whole.join(" ")));
                return None;
            }
            files => (files, None),
        };
        let (chain, key) = match files {
            // Many tools write both into one file.
            [both] => {
                self.no_word(line, both);
                (self.secret(both), PathBuf::from(&both.text))
            }
            [chain, key] => (self.file(chain), self.secret(key)),
            _ => return self.needs(line, files.get(2), "the file of the certificate and that of its key"),
        };
        Some(Pair { chain, key, password: password.map(|file| self.secret(file)) })
    }

    /// Finds out where a site listens, and tells each port about its names.
    fn open_ports(&mut self, line: &Line, hosts: &[Host], draft: &mut Draft, site: usize) {
        let everywhere = |port| [Address::Ip(IpAddr::from([0; 4]), port), Address::Ip(IpAddr::from([0u16; 8]), port)];
        // Address, TLS, PROXY protocol, only sends to HTTPS, takes what no site wants.
        let mut ports: Vec<(Address, bool, bool, bool, bool, &Host)> = Vec::new();
        let mut secure = Vec::new();
        let listens_with_tls = draft.listens.iter().any(|(_, tls, ..)| *tls);
        if !listens_with_tls
            && !self.is_translated
            && let Some(host) = hosts.iter().find(|host| host.tls == Some(true))
            && let Some(listen) = line.block.iter().flatten().find(|line| line.name() == "listen")
        {
            // Not a mistake: a server in front may take the encryption off, and such a file has worked until now.
            let name = &host.name;
            let text =
                format!("{name} is written with https://, but its line listen has no word tls, so this site answers without encryption");
            let fix = Fix::Line(format!("{} tls", as_written(&listen.words, false)));
            self.notes.push(Problem::new(listen.at(), text, fix));
        }
        for host in hosts {
            if !draft.listens.is_empty() {
                if listens_with_tls {
                    secure.push(host);
                }
                self.chosen.extend(draft.listens.iter().map(|(address, ..)| address.clone()));
                ports.extend(
                    draft.listens.iter().map(|(address, tls, proxy, default)| (address.clone(), *tls, *proxy, false, *default, host)),
                );
                continue;
            }
            let with_tls = match (host.tls, host.port) {
                (Some(tls), _) => tls,
                (None, Some(port)) => port == 443 || draft.has_certificate && port != 80,
                (None, None) => is_public(&host.name) || draft.has_certificate && draft.tls.certificate != Certificate::None,
            };
            let port = host.port.unwrap_or(if with_tls { 443 } else { 80 });
            if with_tls {
                secure.push(host);
            }
            ports.extend(everywhere(port).map(|address| (address, with_tls, false, false, false, host)));
            if with_tls && port == 443 {
                ports.extend(everywhere(80).map(|address| (address, false, false, true, false, host)));
            }
        }
        let with_tls = !secure.is_empty();
        let is_inside = |address: &Address| match address {
            Address::Ip(ip, _) => ip.is_loopback(),
            Address::Name(..) => false,
            Address::Unix(_) => true,
        };
        // Behind the PROXY protocol stands another server, which has the TLS.
        if !with_tls && ports.iter().any(|(address, _, proxy, .., host)| !proxy && !is_inside(address) && !is_this_machine(&host.name)) {
            self.open.push(site);
        }
        if with_tls && (!draft.has_certificate || draft.renews.is_some()) {
            let star = secure.iter().copied().find(|host| host.name.starts_with("*."));
            self.automatic(line, &secure, star, draft);
        }
        for (address, tls, proxy, to_https, default, host) in ports {
            let next = self.config.listeners.len();
            let number = *self.ports.entry((address.clone(), false)).or_insert(next);
            if number == next {
                self.config.listeners.push(Listener {
                    address: address.clone(),
                    tls,
                    proxy,
                    hosts: Hosts::default(),
                    streams: Streams::default(),
                });
            }
            let listener = &self.config.listeners[number];
            if listener.tls != tls || listener.proxy != proxy {
                // A site that only sends people to HTTPS must not take a port away.
                if to_https {
                    continue;
                }
                // This site itself is not in the list yet.
                let other = listener.hosts.any().and_then(|target| self.config.sites.get(target.site)).map(|site| site.at);
                let text = match (listener.tls == tls, listener.tls) {
                    _ if other.is_none() => "this site names the port twice, with different words behind it",
                    (true, _) => "another site uses this port without the PROXY protocol",
                    (_, true) => "another site uses this port with TLS",
                    _ => "another site uses this port without TLS",
                };
                let fix = "Give one of them another port, or write the same words behind \"listen\" in both.".to_owned();
                self.problems.push(Problem { see: other, ..Problem::new(host.at, text, Fix::Do(fix)) });
                return;
            }
            let target = Target { site, to_https };
            // The first site of a port takes names that nobody has, unless another one says that it does.
            let is_catch_all = host.name.is_empty();
            let is_free = listener.hosts.other.is_none_or(|other| other.to_https || !self.catches(other.site));
            let hosts = &mut self.config.listeners[number].hosts;
            hosts.first.get_or_insert(target);
            if default || is_catch_all && is_free {
                hosts.other = Some(target);
            }
            if let Some(pattern) = &host.pattern {
                hosts.patterns.push((pattern.clone(), target));
            } else if let Some(end) = host.name.strip_prefix('*') {
                hosts.ends.push((end.to_owned(), target));
                hosts.ends.sort_by_key(|(end, _)| std::cmp::Reverse(end.len()));
            } else if let Some(start) = host.name.strip_suffix('*') {
                hosts.starts.push((start.to_owned(), target));
                hosts.starts.sort_by_key(|(start, _)| std::cmp::Reverse(start.len()));
            } else if !is_catch_all {
                match hosts.exact.get(host.name.as_bytes()) {
                    Some(other) if !other.to_https && !to_https && other.site != site => {
                        let other = self.config.sites[other.site].at;
                        let text = format!("\"{}\" has a site on this port already. That one answers, and this one never does", host.name);
                        if !self.notes.iter().any(|note| note.text == text) {
                            let fix = Fix::Do("Put the lines of both into one block, or give this one another name.".to_owned());
                            self.notes.push(Problem::new(host.at, text, fix).see(other));
                        }
                    }
                    Some(other) if !other.to_https => {}
                    _ => drop(hosts.exact.insert(host.name.clone().into(), target)),
                }
            }
        }
    }

    /// Lets jetgate get the certificate of a site by itself. `star` is a name that takes a change in the DNS of the domain. Without
    /// a program for that, jetgate can get no certificate for it.
    fn automatic(&mut self, line: &Line, hosts: &[&Host], star: Option<&Host>, draft: &mut Draft) {
        let star = star.filter(|_| self.config.issuers.last().is_none_or(|issuer| issuer.dns.is_none()));
        let names: Vec<String> = hosts.iter().filter(|host| is_public(&host.name)).map(|host| host.name.clone()).collect();
        let is_asked = !self.passes_on && draft.renews.is_none() && names.is_empty();
        // Only https:// asks this machine for a certificate of its own. Without it, names in the house go on with http://.
        let mut asked = hosts.iter().copied().filter(|host| is_asked && host.tls == Some(true)).peekable();
        let is_any = asked.peek().is_some();
        let far = asked.find(|host| !is_near(&host.name));
        if is_any && far.is_none() {
            let mut names: Vec<String> = Vec::new();
            for host in hosts.iter().filter(|host| host.tls != Some(false) && is_near(&host.name)) {
                let name = host.name.trim_start_matches('[').trim_end_matches(']');
                if !names.iter().any(|known| known == name) {
                    names.push(name.to_owned());
                }
            }
            draft.tls.certificate = Certificate::Local { names };
            return;
        }
        if let Some(host) =
            hosts.iter().find(|host| !names.is_empty() && draft.renews.is_none() && host.tls == Some(true) && is_near(&host.name))
        {
            let name = &host.name;
            let text =
                format!("{name} has no certificate here. This block has public names, and one from their authority cannot contain {name}");
            let fix = format!("Write a block of its own for https://{name}, with the same lines. This machine then makes the certificate.");
            self.notes.push(Problem::new(host.at, text, Fix::Do(fix)));
        }
        let files = match std::mem::take(&mut draft.tls.certificate) {
            Certificate::Files(files) => files,
            _ => Vec::new(),
        };
        let out_of_reach = star.or_else(|| hosts.first().copied().filter(|_| names.is_empty()));
        if let (Some(at), Some(host)) = (draft.renews, out_of_reach) {
            let name = if host.name.is_empty() { "a site without a name" } else { &host.name };
            let text = format!("jetgate cannot get the next certificate for {name} by itself");
            let fix = "Leave out \"renew\", and let the program that made this certificate go on renewing it.";
            self.wrong(at, text, Fix::Do(fix.to_owned()));
        } else if let Some(host) = far.filter(|host| !host.name.is_empty() && !host.name.contains(['.', ':', '*', '~'])) {
            let name = &host.name;
            let text = format!("jetgate makes certificates for names like {name}.lan, and not for a name of one word");
            let fix = format!(
                "Write https://{name}.lan or https://{name}.local, or http://{name} to do without. For {name} alone you need a \"certificate\" of your own."
            );
            self.wrong(host.at, text, Fix::Do(fix));
        } else if let Some(host) = hosts.first().filter(|host| is_asked && host.tls.is_none() && is_near(&host.name)) {
            let name = &host.name;
            let text = format!("this site needs a certificate. For {name} jetgate makes one if the name begins with https://");
            let fix = format!("Write https:// in front of {name}, or give the site a \"certificate\" of your own.");
            self.wrong(host.at, text, Fix::Do(fix));
        } else if names.is_empty() {
            let name = far.or(hosts.first().copied()).map_or("example", |host| &*host.name).trim_start_matches("*.");
            let name = if name.is_empty() { "example.com" } else { name };
            let text = "this site needs a certificate of its own. Nobody gives one for names that are not public";
            let own = format!("certificate /etc/ssl/{name}.pem /etc/ssl/{name}.key");
            let without = if self.passes_on { "tcp" } else { "http" };
            let place = format!("to the site, or write {without}://{name} to do without");
            self.wrong(line.at(), text, Fix::Add(place, format!("    {own}")));
        } else if let Some(host) = star {
            let name = &host.name;
            let text = format!("jetgate cannot get a certificate for {name} by itself. A name with a star takes a change in the DNS");
            let place = "above the sites. The words hetzner, digitalocean and route53 work the same way, and rfc2136 with a DNS server of your own. For any other DNS write \"dns run\" and a program that makes this change. Or give the site a \"certificate\" of its own";
            let own = "    certificates letsencrypt dns cloudflare /etc/jetgate/cloudflare.token";
            self.wrong(line.at(), text, Fix::Add(place.to_owned(), own.to_owned()));
        }
        // The same line may stand in several sites, and they all have one account then.
        let what = |one: &Issuer| (one.url.clone(), one.email.clone(), one.account.clone(), one.dns.clone());
        let last = self.config.issuers.last().map(what);
        let issuer = self.config.issuers.iter().position(|one| Some(what(one)) == last).unwrap_or_default();
        draft.tls.certificate = Certificate::Automatic { issuer, names, files };
    }

    /// A name in the head of a site with `tcp://` or `tls://`. It is compared with the one in the greeting of TLS.
    fn greeted(&mut self, word: &Word) -> Option<Host> {
        if sends_on(&word.text).is_none() {
            let text = format!("\"{}\" is a website, and other names of this block send connections on as they are", word.text);
            self.wrong(word.at, text, Fix::Do("Give the website a block of its own. The two have different lines.".to_owned()));
            return None;
        }
        let (scheme, bare) = word.text.split_once("://")?;
        if bare.is_empty() || bare.parse::<u16>().is_ok() {
            let text = if bare.is_empty() { "a name or a port has to follow here" } else { "a port has a colon before it" };
            self.wrong(word.at, text, Fix::Here(format!("{scheme}://:{}", if bare.is_empty() { "3306" } else { bare })));
            return None;
        }
        let host = self.host(word)?;
        if let Ok(ip) = host.name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            let port = host.port.unwrap_or(443);
            let text = "the greeting of TLS never asks for an address, so nobody would get here";
            let right = format!("{scheme}://:{port} {{\n    listen {}\n    ...\n}}", Address::Ip(ip, port));
            self.wrong(word.at, text, Fix::Line(right));
            return None;
        }
        if host.name.ends_with('*') {
            let text = "with tcp:// and tls://, a star may only stand at the beginning of a name";
            self.wrong(word.at, text, Fix::Here(format!("{scheme}://*.example.com")));
            return None;
        }
        Some(host)
    }

    /// The addresses that a name in the head of a site with `udp://` opens.
    fn datagram_ports(&mut self, word: &Word) -> Vec<SocketAddr> {
        let bare = word.text.split_once("://").map_or("", |(_, bare)| bare);
        if bare.is_empty() || bare.parse::<u16>().is_ok() {
            let text = if bare.is_empty() { "a port has to follow here" } else { "a port has a colon before it" };
            self.wrong(word.at, text, Fix::Here(format!("udp://:{}", if bare.is_empty() { "53" } else { bare })));
            return Vec::new();
        }
        let Some(host) = self.host(word) else { return Vec::new() };
        let ip = host.name.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
        if ip.is_none() && !host.name.is_empty() {
            let text = "a datagram does not say which name was asked for, so all that come to a port go to one site";
            let place = if host.name == "localhost" { "127.0.0.1" } else { "" };
            self.wrong(word.at, text, Fix::Here(format!("udp://{place}:{}", host.port.unwrap_or(53))));
            return Vec::new();
        }
        let every = [IpAddr::from([0; 4]), IpAddr::from([0u16; 8])];
        let Some(port) = host.port else {
            let right = ip.map_or("udp://:53".to_owned(), |ip| format!("udp://{}", SocketAddr::new(ip, 53)));
            self.wrong(word.at, "a port has to stand behind the address", Fix::Here(right));
            return Vec::new();
        };
        ip.as_ref().map_or(&every[..], std::slice::from_ref).iter().map(|ip| SocketAddr::new(*ip, port)).collect()
    }

    /// How long nothing may move before a connection ends, or the way back of a visitor's datagrams.
    fn idle_time(&mut self, line: &Line, word: Option<&Word>) -> Option<Duration> {
        let said = word.and_then(|word| time(&word.text)).filter(|time| !time.is_zero());
        if said.is_some() || line.name() == "idle" {
            return said.or_else(|| self.needs(line, word, "a time, such as 1h"));
        }
        let at = word.map_or(line.at(), |word| word.at);
        self.wrong(at, "\"timeout idle\" needs a time, such as 10s", Fix::Line("timeout idle 10s".to_owned()));
        None
    }

    /// Reads who is believed about the visitor, and what they say it with: the name of a header, or `proxy`. With `none` it is nobody. A line
    /// that names nobody by chance is a mistake: for the PROXY protocol it would mean the opposite.
    fn trusted(&mut self, line: &Line) -> Option<Trusted> {
        let before = self.problems.len();
        let is_nobody = matches!(&line.words[1..], [none, rest @ ..] if matches!(&*none.text, "none" | "off") && rest.first().is_none_or(|word| word.text == "from"));
        let (mut rest, mut nets, mut header) = (line.words.iter().skip(1 + usize::from(is_nobody)), Vec::new(), None);
        let (mut only_last, mut private, mut is_except) = (false, None, false);
        while let Some(word) = rest.next() {
            if word.text == "from" {
                let Some(name) = rest.next() else { return self.needs(line, Some(word), "the name of a header") };
                header = Some(name.text.to_lowercase());
            } else if word.text == "last" && header.is_some() {
                if header.as_deref() == Some("proxy") {
                    let words = line.words.iter().filter(|other| other.at != word.at).map(|word| &*word.text).collect::<Vec<_>>();
                    self.wrong(word.at, "the PROXY protocol names one address, so there is no last one", Fix::Line(words.join(" ")));
                    return None;
                }
                only_last = true;
            } else if word.text == "public" && header.is_some() {
                if header.as_deref() == Some("proxy") {
                    let words = line.words.iter().take_while(|other| other.at != word.at).map(|word| &*word.text).collect::<Vec<_>>();
                    let text = "\"public\" is about the addresses in a header, and the PROXY protocol has none";
                    self.wrong(word.at, text, Fix::Line(words.join(" ")));
                    return None;
                }
                private = Some(Vec::new());
            } else if word.text == "except" && header.is_some() {
                if private.is_none() {
                    let words = line.words.iter().flat_map(|other| {
                        let public = (other.at == word.at).then_some("public");
                        public.into_iter().chain([&*other.text])
                    });
                    let text = "\"except\" names the servers for which \"public\" does not hold, and this line has no \"public\"";
                    self.wrong(word.at, text, Fix::Line(words.collect::<Vec<_>>().join(" ")));
                    return None;
                }
                if rest.len() == 0 {
                    return self.needs(line, Some(word), "the servers that may name private addresses, such as 10.0.0.5");
                }
                is_except = true;
            } else {
                self.nets(line, word, &mut |net| {
                    nets.push(net);
                    private.iter_mut().filter(|_| is_except).for_each(|private| private.extend(net));
                });
            }
        }
        if nets.is_empty() && !is_nobody && self.problems.len() == before {
            return self.needs(line, line.words.get(1), "addresses like 10.0.0.0/8, or all, or private, or none");
        }
        if nets.iter().any(|net| net.is_none_or(|net| net.bits == 0)) {
            let text = "everybody could say here that they are somebody else, because this line believes every address";
            let from = header.as_ref().map_or_else(String::new, |name| format!(" from {name}"));
            let last = if only_last { " last" } else { "" };
            let public = if private.is_some() { " public" } else { "" };
            let fix = Fix::Line(format!("trust 10.0.0.0/8{from}{last}{public}"));
            self.careless(line.at(), text, fix);
        }
        Some(Trusted { nets: nets.into_iter().flatten().collect(), header, only_last, private })
    }

    /// Whoever reaches a port for the PROXY protocol can say to be anybody, unless a line names the servers in front.
    fn look_at_front(&mut self, at: At, listens: &[(Address, bool, bool, bool)], trusted: Option<&Vec<Net>>) {
        let is_far = |address: &Address| matches!(address, Address::Ip(ip, _) if !ip.is_loopback());
        if trusted.is_none() && !self.is_translated && listens.iter().any(|(address, _, is_told, _)| *is_told && is_far(address)) {
            let text = "everybody who reaches a port with \"proxy\" can say to be any visitor, also for \"allow\", for limits and in the log. Name \
                        the servers in front, such as: trust 10.0.0.2 from proxy";
            self.notes.push(Problem::note(at, text));
        }
    }

    /// Reads a site with `tcp://`, `tls://` or `udp://`. Nobody looks into what it sends on, so only a few lines hold there.
    fn stream(&mut self, line: &Line, base: &Base) {
        let before = self.problems.len();
        let named = |scheme: &'static str| line.words.iter().filter(move |word| sends_on(&word.text) == Some(scheme));
        let others = line.words.iter().filter(|word| sends_on(&word.text) != Some("udp"));
        let hosts: Vec<Host> = others.filter_map(|word| self.greeted(word)).collect();
        let ports: Vec<(At, Vec<SocketAddr>)> = named("udp").map(|word| (word.at, self.datagram_ports(word))).collect();
        let (has_tls, has_udp) = (named("tls").next().is_some(), named("udp").next().is_some());
        let only_udp = has_udp && !has_tls && named("tcp").next().is_none();
        // Such a port is open to everybody, also when "listen" names an address for tcp://.
        let is_open = named("udp").any(|word| word.text[6..].starts_with([':', '*']));
        let (mut draft, mut app, mut has_log) = (Draft::default(), None, false);
        let (mut idle, mut answers) = (None, None);
        let mut stream = Stream {
            at: line.at(),
            names: Vec::new(),
            tls: None,
            udp: None,
            app: 0,
            app_from: None,
            app_proxy: None,
            trust_front: base.settings.trust_front.clone(),
            connect: base.settings.times.connect,
            idle: Duration::from_secs(3600),
            idle_after_fin: Duration::from_secs(30),
            access: Access::new(),
            logs: Vec::new(),
        };
        self.passes_on = true;
        for own in line.block.iter().flatten() {
            if self.has_too_many(own) || self.has_lost_block(own, line) {
                continue;
            }
            let words = &own.words[1..];
            let first = words.first();
            match own.name() {
                "listen" if only_udp || is_open => {
                    let place = first.map_or("10.0.0.1:53", |word| &word.text);
                    let colon = if place.bytes().all(|byte| byte.is_ascii_digit()) { ":" } else { "" };
                    let rest = if only_udp { ", and take this line out" } else { "" };
                    let fix = Fix::Do(format!("Write udp://{colon}{place} in the head{rest}."));
                    self.wrong(own.at(), "with udp://, the address stands in the head of the site", fix);
                }
                "listen" | "tls" | "certificate" if !has_tls && self.wants_tls(own, line) => {}
                "listen" => self.listen(own, &mut draft),
                "tls" => self.tls(own, &mut draft),
                "certificate" if first.is_some_and(|word| word.text == "off") => {
                    let text = "with tls://, jetgate opens TLS, and it cannot do that without a certificate";
                    let fix = "Take this line out. Or write tcp:// in the head, and the connections go on as they came.";
                    self.wrong(own.at(), text, Fix::Do(fix.to_owned()));
                }
                "certificate" => self.certificate(own, &mut draft),
                "app" if app.is_some() => {
                    let text = "\"app\" stands in this site twice, so nobody knows where the connections go";
                    let fix = "Write all addresses behind one \"app\", with a comma between them.";
                    self.wrong(own.at(), text, Fix::Do(fix.to_owned()));
                }
                "app" => {
                    app = self.passed_to(own);
                    let has_socket =
                        |group: usize| self.config.groups[group].members.iter().any(|member| matches!(member.address, Address::Unix(_)));
                    if has_udp && app.is_some_and(has_socket) {
                        let fix = "Write an address with a port behind \"app\", such as 127.0.0.1:53.";
                        self.wrong(
                            own.at(),
                            "udp:// sends datagrams to addresses with a port, and not to a socket",
                            Fix::Do(fix.to_owned()),
                        );
                    }
                }
                "allow" | "deny" => self.access(own, own.name() == "allow", &mut stream.access),
                "trust" if !only_udp => match self.trusted(own) {
                    Some(Trusted { nets, header: Some(header), .. }) if header == "proxy" => stream.trust_front = Some(nets),
                    Some(Trusted { nets, header: None, .. }) if nets.is_empty() => stream.trust_front = Some(nets),
                    None => {}
                    _ => {
                        let nets: Vec<_> = words.iter().map_while(|word| (word.text != "from").then_some(&*word.text)).collect();
                        let nets = nets.join(" ");
                        let text = "a connection has no headers, so only the PROXY protocol can say who the visitor is";
                        self.wrong(own.at(), text, Fix::Line(format!("trust {nets} from proxy")));
                    }
                },
                "app-from" => stream.app_from = self.own_address(own).and_then(|text| text.as_fixed()?.parse().ok()),
                "app-proxy" if has_udp => {
                    let fix = match only_udp {
                        true => "Take this line out. A log of this site names the visitors.",
                        false => "Give udp:// a block of its own, without this line.",
                    };
                    self.wrong(own.at(), "\"app-proxy\" does not work with udp:// yet", Fix::Do(fix.to_owned()));
                }
                "app-proxy" => stream.app_proxy = self.proxy_version(own),
                "answers" if !has_udp => {
                    let fix = "Take this line out. A connection is over when one of its sides ends it.";
                    self.wrong(own.at(), "\"answers\" counts datagrams, and only sites with udp:// have them", Fix::Do(fix.to_owned()));
                }
                "answers" => match first.and_then(|word| word.text.parse().ok()) {
                    Some(count) => answers = Some(count),
                    None => self.needs(own, first, "a number, such as 1").unwrap_or_default(),
                },
                "idle" => idle = self.idle_time(own, first).or(idle),
                "timeout" if has_udp && first.is_some_and(|word| word.text == "idle") => idle = self.idle_time(own, words.get(1)).or(idle),
                "timeout" if only_udp && first.is_some_and(|word| word.text == "connect") => {
                    let text = "\"timeout connect\" is about connections, and with udp:// there are none";
                    let fix = "Take this line out. How long the application has for an answer is said with \"timeout idle 10s\".";
                    self.wrong(own.at(), text, Fix::Do(fix.to_owned()));
                }
                "timeout" if first.is_some_and(|word| word.text == "connect") => stream.connect = self.time_of(own, words.get(1)),
                "log" => {
                    has_log = true;
                    match words {
                        [word] if matches!(&*word.text, "off" | "none") && !word.quoted => stream.logs.clear(),
                        [file] => stream.logs.push(self.file_no_word(line, file)),
                        [file, more, ..] => {
                            let text = "a log of connections has lines of its own form, because there are no requests in it";
                            self.wrong(more.at, text, Fix::Line(format!("log {}", file.text)));
                        }
                        [] => self.needs(own, None, "a file").unwrap_or_default(),
                    }
                }
                _ => self.needs_http(own, line),
            }
        }
        if app.is_none() && self.problems.len() == before {
            let (what, port) = if only_udp { ("datagrams", 53) } else { ("connections", 5349) };
            let fix = Fix::Add("to the site".to_owned(), format!("    app 127.0.0.1:{port}"));
            self.wrong(line.at(), format!("nobody knows where the {what} of this site go"), fix);
        }
        if !has_log && !base.settings.logs.is_empty() {
            let schemes = if only_udp { "udp://" } else { "tcp:// or tls://" };
            let text = format!(
                "the log above the sites has a line for every request, and there are none with {schemes}. Give this site a log of its own if \
                 you want one"
            );
            self.notes.push(Problem::note(line.at(), text));
        }
        let rules = || line.block.iter().flatten().filter(|own| matches!(own.name(), "allow" | "deny"));
        match rules().next() {
            None => stream.access = base.settings.access.clone(),
            Some(_) => close(&mut stream.access, rules()),
        }
        if let Some(idle) = idle {
            stream.idle = idle;
            stream.idle_after_fin = idle;
        }
        self.look_at_front(line.at(), &draft.listens, stream.trust_front.as_ref());
        // A block may have both kinds of names, such as the port of an application with TLS and the one without.
        for tls in [false, true] {
            let own: Vec<&Host> = hosts.iter().filter(|host| host.tls == Some(tls)).collect();
            let Some(app) = app.filter(|_| !own.is_empty()) else { continue };
            if tls && (!draft.has_certificate || draft.renews.is_some()) {
                let star = own.iter().find(|host| host.name.starts_with("*.")).copied();
                self.automatic(line, &own, star, &mut draft);
            }
            self.open_streams(&own, tls, &draft, self.config.streams.len());
            let names = named(if tls { "tls" } else { "tcp" }).map(|word| word.text.clone()).collect();
            self.config.streams.push(Stream { names, app, tls: tls.then(|| draft.tls.clone()), ..stream.clone() });
        }
        if let Some(app) = app.filter(|_| has_udp) {
            let number = self.config.streams.len();
            for (at, addresses) in &ports {
                self.open_datagrams(*at, addresses, number);
            }
            let names = named("udp").map(|word| word.text.clone()).collect();
            let idle = idle.unwrap_or(Duration::from_secs(60));
            self.config.streams.push(Stream { names, app, idle, udp: Some(Datagrams { answers }), ..stream });
        }
        self.passes_on = false;
    }

    /// Says that a site with `tcp://` leaves TLS to the application, if a line wants it.
    fn wants_tls(&mut self, line: &Line, title: &Line) -> bool {
        let word = line.words.iter().find(|word| matches!(&*word.text, "tls" | "certificate"));
        let Some(word) = word else { return false };
        let Some(tcp) = title.words.iter().find(|word| sends_on(&word.text) == Some("tcp")) else {
            let text = "with udp:// the datagrams go on as they came, so the application has the certificate";
            self.wrong(word.at, text, Fix::Do(format!("Take \"{}\" out.", word.text)));
            return true;
        };
        let text = "with tcp:// the connections go on as they came, so the application opens TLS and has the certificate";
        let head = tcp.text.replacen("tcp", "tls", 1);
        let fix = format!("Take \"{}\" out. Or write {head} in the head of the site, and jetgate opens TLS.", word.text);
        self.wrong(word.at, text, Fix::Do(fix));
        true
    }

    /// The group that gets the connections of a site. Nothing in `app` may need a request here.
    fn passed_to(&mut self, line: &Line) -> Option<usize> {
        let words = &line.words[1..];
        if words.is_empty() {
            return self.needs(line, None, "an address");
        }
        for word in words {
            let (scheme, rest) = word.text.split_once("://").unwrap_or(("", &word.text));
            let is_socket = rest.starts_with('/') || rest.starts_with("unix:");
            let bare = if is_socket { rest } else { rest.split('/').next().unwrap_or(rest) };
            let port = match scheme {
                "https" if !bare.contains(':') => ":443",
                "http" if !bare.contains(':') => ":80",
                _ => "",
            };
            if word.text.contains('{') {
                let text = format!("no request is read here that could fill in \"{}\"", word.text);
                self.wrong(word.at, text, Fix::Here("127.0.0.1:5349".to_owned()));
                return None;
            }
            if bare.len() < word.text.len() {
                let text = "the connections go on as they are, so only an address and a port may stand here";
                self.wrong(word.at, text, Fix::Here(format!("{bare}{port}")));
                return None;
            }
        }
        let (To::Group(number), ..) = self.target(line, words)? else { return None };
        let group = &self.config.groups[number];
        if let Pick::By(by) = &group.pick
            && by.to_string() != "{client}"
        {
            let text = format!("the group \"{}\" picks by {by}, and no request is read here that has it", group.name);
            let fix = "Write \"pick by {client}\" in the group, or make another group for this site.";
            self.wrong(line.words[1].at, text, Fix::Do(fix.to_owned()));
            return None;
        }
        if group.sticky.is_some() {
            let text = format!("the group \"{}\" knows its visitors by a cookie, and no request is read here that has one", group.name);
            let fix = "Write \"pick by {client}\" in the group instead of \"sticky\", or make another group for this site.";
            self.wrong(line.words[1].at, text, Fix::Do(fix.to_owned()));
            return None;
        }
        Some(number)
    }

    /// What to say about a line that means nothing where nobody looks into the connections.
    fn needs_http(&mut self, line: &Line, title: &Line) {
        let (name, at, head) = (line.name(), line.at(), title.name());
        let (scheme, bare) = head.split_once("://").unwrap_or(("tcp", head));
        let place = words::place(name);
        let is_path = name.starts_with(['/', '~', '@', '*', '=', '^']);
        if place == Some(Place::Top) {
            let text = format!("\"{name}\" holds for the whole server, so it does not belong to one site");
            return self.wrong(at, text, Fix::Do("Move this line out of the block, to the beginning of the file.".to_owned()));
        }
        if place.is_none() && !is_path {
            return self.unknown(line, STREAM.into_iter());
        }
        let missing = match name {
            "limit" => Some("Take this line out. Who may come at all is said with \"allow\" and \"deny\"."),
            "tls-ciphers" | "client-certificates" if scheme == "udp" => {
                Some("Take this line out. With udp://, encryption is up to the application.")
            }
            "tls-ciphers" | "client-certificates" => {
                Some("Take this line out. Or write tcp:// in the head, and let the application open TLS and see to this.")
            }
            _ => None,
        };
        if let Some(fix) = missing {
            let text = format!("\"{name}\" does not work with {scheme}:// yet");
            return self.wrong(at, text, Fix::Do(fix.to_owned()));
        }
        let what = line.words.get(1).map_or("", |word| &word.text);
        let time = line.words.get(2).filter(|word| time(&word.text).is_some()).map_or("1h", |word| &word.text);
        let fix = match (name, what) {
            _ if scheme == "udp" => Fix::Do("Take this line out.".to_owned()),
            ("timeout", "idle") => Fix::Line(format!("idle {time}")),
            ("app-header", _) => Fix::Line("app-proxy v2".to_owned()),
            _ => {
                let website = if bare.starts_with(':') { format!("example.com{bare}") } else { bare.to_owned() };
                Fix::Do(format!("Take this out. Or make it a website, if HTTP is spoken here: write {website} in place of {head}."))
            }
        };
        let shown = match name {
            _ if is_path => format!("\"{name}\" is a path. Paths need"),
            "timeout" => format!("\"timeout {what}\" needs"),
            _ => format!("\"{name}\" needs"),
        };
        let inside = if scheme == "udp" { "datagrams" } else { "connections" };
        self.wrong(at, format!("{shown} HTTP, and with {scheme}:// nobody looks into the {inside}"), fix);
    }

    /// Opens ports for datagrams. HTTP/3 comes in datagrams too, so a website may have the port already.
    fn open_datagrams(&mut self, at: At, addresses: &[SocketAddr], stream: usize) {
        for &address in addresses {
            let (same, port) = (Address::Ip(address.ip(), address.port()), address.port());
            let websites = self.config.listeners.iter().filter(|listener| listener.address == same && listener.tls && !listener.proxy);
            let mut sites = websites.flat_map(|listener| listener.hosts.all()).map(|target| &self.config.sites[target.site]);
            let website = sites.find(|site| site.tls.http3).map(|site| site.at);
            let taken = self.config.datagrams.iter().find(|other| other.address == address).map(|other| other.stream);
            let (text, fix, see) = match (website, taken) {
                (Some(see), _) => {
                    let fix = "Give this site another port. Or write \"http3 off\" in each website on this port, and their visitors come with \
                               HTTP/2.";
                    (format!("the websites on port {port} use it for HTTP/3, which comes in datagrams too"), fix, see)
                }
                (None, Some(other)) if other != stream => {
                    let fix = "Write the addresses of both behind one \"app\", or give this one another port.";
                    (format!("another site gets all datagrams on port {port} already"), fix, self.config.streams[other].at)
                }
                (None, Some(_)) => continue,
                (None, None) => {
                    self.config.datagrams.push(DatagramPort { address, stream });
                    continue;
                }
            };
            self.problems.push(Problem { see: Some(see), ..Problem::new(at, text, Fix::Do(fix.to_owned())) });
            return;
        }
    }

    /// Tells the ports which connections go on to a site. Their websites are known by now.
    fn open_streams(&mut self, hosts: &[&Host], tls: bool, draft: &Draft, stream: usize) {
        self.chosen.extend(draft.listens.iter().map(|(address, ..)| address.clone()));
        for host in hosts {
            let port = host.port.unwrap_or(443);
            let everywhere = [IpAddr::from([0; 4]), IpAddr::from([0u16; 8])].map(|ip| (Address::Ip(ip, port), false, false, false));
            let ports = if draft.listens.is_empty() { &everywhere[..] } else { &draft.listens };
            for (address, _, proxy, default) in ports {
                let next = self.config.listeners.len();
                let number = *self.ports.entry((address.clone(), false)).or_insert(next);
                if number == next {
                    let (hosts, streams) = (Hosts::default(), Streams::default());
                    self.config.listeners.push(Listener { address: address.clone(), tls, proxy: *proxy, hosts, streams });
                }
                let gets_all = *default || host.name.is_empty();
                let listener = &mut self.config.listeners[number];
                // A website that only sends people to HTTPS must not take a port away.
                let only_sends = listener.hosts.first.is_some() && listener.hosts.all().all(|target| target.to_https);
                if only_sends && (gets_all || tls || listener.proxy != *proxy) {
                    (listener.hosts, listener.tls, listener.proxy) = (Hosts::default(), tls, *proxy);
                    let text = format!("this site has port {port}, so nobody who comes with http:// is sent to https:// there");
                    if !self.notes.iter().any(|note| note.text == text) {
                        self.notes.push(Problem::note(host.at, text));
                    }
                }
                if let Some((text, fix, see)) = self.collision(number, host, tls, *proxy, gets_all, stream) {
                    self.problems.push(Problem { see: Some(see), ..Problem::new(host.at, text, Fix::Do(fix.to_owned())) });
                    return;
                }
                let listener = &mut self.config.listeners[number];
                listener.tls |= tls;
                let streams = &mut listener.streams;
                if gets_all {
                    streams.other = Some(stream);
                }
                if let Some(end) = host.name.strip_prefix('*') {
                    streams.ends.push((end.to_owned(), stream));
                    streams.ends.sort_by_key(|(end, _)| std::cmp::Reverse(end.len()));
                } else if !host.name.is_empty() {
                    streams.exact.insert(host.name.clone(), stream);
                }
            }
        }
    }

    /// Why a port cannot send these connections on, what to do about it, and the site that is in the way.
    fn collision(&self, port: usize, host: &Host, tls: bool, proxy: bool, all: bool, own: usize) -> Option<(String, &'static str, At)> {
        const APART: &str = "Give one of them another port, or write the same words behind \"listen\" in both.";
        let Listener { hosts, streams, .. } = &self.config.listeners[port];
        let website = |target: Target| self.config.sites[target.site].at;
        let stream = |&number: &usize| self.config.streams.get(number).map(|stream| stream.at);
        let any_stream = streams.exact.values().chain(streams.ends.iter().map(|(_, number)| number)).chain(&streams.other).find_map(stream);
        let end = host.name.strip_prefix('*');
        let site = hosts.any().map(website);
        if let Some(see) = site.or(any_stream).filter(|_| self.config.listeners[port].proxy != proxy) {
            let with = if proxy { "without" } else { "with" };
            return Some((format!("another site uses this port {with} the PROXY protocol"), APART, see));
        }
        if let Some(see) = site.filter(|_| tls && !self.config.listeners[port].tls) {
            return Some(("another site uses this port without TLS".to_owned(), APART, see));
        }
        if let Some(see) = site.filter(|_| all) {
            let text = "this port has websites too, so not everybody who comes there can be sent on".to_owned();
            let fix = "Write a name in the head, such as tcp://turn.example.com, and only those who ask for it are sent on. Or take another port.";
            return Some((text, fix, see));
        }
        let same = match end {
            Some(end) => hosts.ends.iter().find(|(other, _)| other == end).map(|(_, target)| *target),
            None => hosts.exact.get(host.name.as_bytes()).copied(),
        };
        if let Some(target) = same.filter(|target| !target.to_https) {
            let text = format!("\"{}\" is a website on this port as well, and only one of them can have the name", host.name);
            return Some((text, "Give one of them another name or another port.", website(target)));
        }
        let same = match end {
            Some(end) => streams.ends.iter().find(|(other, _)| other == end).map(|(_, number)| number),
            None => streams.exact.get(&host.name),
        };
        let taken = same.or(streams.other.as_ref().filter(|_| all)).filter(|number| **number != own);
        let text = match same {
            Some(_) => format!("\"{}\" is sent on by another site on this port already", host.name),
            None => "another site gets everybody on this port already".to_owned(),
        };
        let fix = "Write the addresses of both behind one \"app\", or give this one another name or another port.";
        taken.and_then(stream).map(|see| (text, fix, see))
    }

    /// Whoever reads a session on its way is logged in with it.
    fn protect_sessions(&mut self) {
        for site in self.open.iter().filter_map(|number| self.config.sites.get(*number)) {
            let areas = site.areas();
            // A trusted server in front has the TLS.
            let mut all = areas.iter().map(|area| &area.settings).filter(|own| own.trust.is_empty());
            let Some(sign_in) = all.find_map(|own| own.sign_in.as_ref()) else { continue };
            let text = "the session would travel in the open, because this website has only plain http";
            let fix = "Write its name without \"http://\", or name its certificate with \"certificate\". \
                       If a server in front of this one has the TLS, name that server with \"trust\".";
            self.problems.push(Problem::new(sign_in.at, text, Fix::Do(fix.to_owned())));
        }
    }

    /// A port whose sites have names that only this machine can mean is not opened for others.
    fn stay_inside(&mut self) {
        let is_ours = |name: &String| is_this_machine(name);
        let taken: HashSet<Address> = self.config.listeners.iter().map(|listener| listener.address.clone()).collect();
        for Listener { address, hosts, streams, .. } in &mut self.config.listeners {
            let Address::Ip(ip, port) = *address else { continue };
            let inside = Address::Ip(if ip.is_ipv4() { [127, 0, 0, 1].into() } else { std::net::Ipv6Addr::LOCALHOST.into() }, port);
            let is_name_ours = |name: &Vec<u8>| std::str::from_utf8(name).is_ok_and(is_this_machine);
            let are_ours = hosts.exact.keys().all(is_name_ours) && hosts.ends.iter().all(|(end, _)| is_ours(end));
            let are_ours = are_ours && streams.exact.keys().all(is_ours) && streams.ends.iter().all(|(end, _)| is_ours(end));
            let are_all = streams.other.is_none() && hosts.other.is_none() && hosts.starts.is_empty() && hosts.patterns.is_empty();
            if ip.is_unspecified() && are_ours && are_all && !self.chosen.contains(address) && !taken.contains(&inside) {
                *address = inside;
            }
        }
    }

    fn catches(&self, site: usize) -> bool {
        self.config.sites.get(site).is_none_or(|site| site.names.iter().any(|name| matches!(&**name, "*" | "_") || name.starts_with(':')))
    }

    // Blocks.

    /// Splits a line that begins with paths into these and what they get.
    fn heads(&mut self, line: &Line) -> Option<(Vec<Head>, Vec<Line>)> {
        let first = line.name();
        if !starts_path(first) {
            return None;
        }
        let (mut heads, mut at) = (Vec::new(), 0);
        loop {
            let word = &line.words[at];
            let next = line.words.get(at + 1);
            at += 1;
            let head = match &*word.text {
                "~" | "~*" => {
                    at += 1;
                    let Some(next) = next else {
                        self.wrong(word.at, "a pattern has to follow here", Fix::Here("~ ^/images/.+\\.png$".to_owned()));
                        break;
                    };
                    self.note_vain(next, true);
                    self.pattern(next, word.text == "~*").map(Head::Pattern)
                }
                // Here the space is missing, as it may in files of nginx. No path begins like this, so nothing else can be meant.
                glued if glued.starts_with('~') => {
                    let (text, any_case) = glued[1..].strip_prefix('*').map_or((&glued[1..], false), |text| (text, true));
                    let pattern = Word { text: text.trim_start().to_owned(), ..word.clone() };
                    self.note_vain(&pattern, true);
                    self.pattern(&pattern, any_case).map(Head::Pattern)
                }
                "^~" | "=" => {
                    at += 1;
                    let Some(next) = next else {
                        self.wrong(word.at, "a path has to follow here", Fix::Here(format!("{} /images/*", word.text)));
                        break;
                    };
                    self.note_vain(next, false);
                    let path = next.text.trim_end_matches('*').to_owned();
                    Some(if word.text == "=" { Head::Exact(next.text.clone()) } else { Head::Start(path, true) })
                }
                name if name.starts_with('@') => Some(Head::Named(name.to_owned())),
                glob if glob.starts_with('*') => {
                    let end: String =
                        glob[1..].chars().map(|c| if c.is_alphanumeric() { c.to_string() } else { format!("\\{c}") }).collect();
                    let end = end.replace("\\{", "(?:").replace("\\}", ")").replace("\\,", "|").replace("\\*", ".*");
                    self.pattern(&Word { text: format!("{end}$"), ..word.clone() }, true).map(Head::Pattern)
                }
                path => match path.strip_suffix('*') {
                    Some(start) if !start.contains('*') => {
                        self.note_vain(word, false);
                        Some(Head::Start(start.to_owned(), !self.alone))
                    }
                    None if !path.contains('*') => {
                        self.note_vain(word, false);
                        Some(Head::Exact(path.to_owned()))
                    }
                    _ => {
                        let ends = path.ends_with('*');
                        let inner = path.trim_end_matches('*').replace('.', "\\.").replace('*', "[^/]+");
                        let fix = Fix::Here(format!("~ ^{inner}{}", if ends { "" } else { "$" }));
                        self.wrong(word.at, "a star may only stand at the end of a path. Anything else is a pattern", fix);
                        None
                    }
                },
            };
            heads.extend(head);
            if !line.words[at - 1].comma || at >= line.words.len() {
                break;
            }
        }
        let inner = if at < line.words.len() {
            vec![Line { words: line.words[at..].to_vec(), block: line.block.clone(), remarks: Vec::new() }]
        } else if let Some(block) = &line.block {
            block.clone()
        } else {
            let fix = Fix::Line(format!("{} app 127.0.0.1:3000", as_written(&line.words, false)));
            self.wrong(line.at(), "nothing says what is to be done with this path", fix);
            Vec::new()
        };
        Some((heads, inner))
    }

    /// Says so if this path, or this pattern of one, is written in a way that paths never have when they are compared. Whoever closes a folder with
    /// it would believe that it is closed. The line has always been accepted, so it is no mistake.
    fn note_vain(&mut self, word: &Word, is_pattern: bool) {
        let Some((why, right)) = vain(&word.text, is_pattern) else { return };
        let then = right.map_or_else(
            || {
                let ask = if self.alone { "if ($arg_id = 1) { return 403; }" } else { "if {query.id} is 1 { deny all }" };
                format!("Leave out what follows it, and ask for it in a condition inside the block, for example: {ask}")
            },
            |text| format!("Write {} instead", as_written(&[Word { text, ..word.clone() }], false)),
        );
        self.notes.push(Problem::note(word.at, format!("{why}, so a request for this address does not match. {then}")));
    }

    /// Reads the lines of a site or of a block. Also returns what others have from it.
    fn area(&mut self, lines: &[Line], around: &Around, title: &Line, head: Option<&Head>, draft: &mut Draft) -> (Area, Around) {
        let (mut own, parts) = (around.clone(), self.parts);
        if self.alone && head.is_some() {
            own.steps.clear();
        }
        let Level { rest, moves, blocks } = self.level(lines, title, false);
        for (number, base) in own.cases.iter_mut().enumerate() {
            self.once(number, |loader| loader.settle(&rest, base, head, false));
        }
        let php = own.cases.iter().find_map(|base| base.php.clone());
        let steps = self.steps(moves, &mut own.cases, 0, head);
        own.steps.extend(steps);
        let at = title.at();
        let title = title.words.iter().take_while(|word| word.text != "{").map(|word| &*word.text).collect::<Vec<_>>().join(" ");
        let finish = |base: &mut Base| {
            let area = self.finish(base, at, &title);
            base.made = Some(area.settings.clone());
            area
        };
        let mut all = own.cases.iter_mut().map(finish).collect::<Vec<_>>().into_iter();
        let mut area = all.next().unwrap_or_default();
        area.steps.clone_from(&own.steps);
        area.cases = all.map(|case| Arc::new(Area { block: area.number, ..case })).collect();
        if head.is_none() {
            // Those of a site come before anybody looks for a block.
            own.steps.clear();
        }
        own.keeps_parts |= self.parts > parts;
        // Only longer paths have this too, and no block inside.
        let internal: Vec<bool> = own.cases.iter_mut().map(|base| std::mem::take(&mut base.settings.internal)).collect();
        self.blocks(blocks, &own, head, &mut area, draft);
        own.cases.iter_mut().zip(internal).for_each(|(base, internal)| base.settings.internal = internal);
        // The scripts belong to the block itself, so they are as closed as it is.
        if let Some(scripts) = php.and_then(|line| scripts_of(&line, head)) {
            // The line may have been read for the block around it, with all that is wrong there.
            self.once(1, |loader| loader.blocks(vec![scripts], &own, head, &mut area, draft));
        }
        area.keeps_parts = own.keeps_parts || self.parts > parts;
        (area, own)
    }

    /// Reads something for one more case. What is wrong with it has been said for the first one.
    fn once<T>(&mut self, case: usize, read: impl FnOnce(&mut Self) -> T) -> T {
        let before = [self.problems.len(), self.notes.len()];
        let result = read(self);
        for (all, before) in [&mut self.problems, &mut self.notes].into_iter().zip(before).filter(|_| case > 0) {
            for problem in all.split_off(before) {
                if !all.iter().any(|known| (known.at, &known.text) == (problem.at, &problem.text)) {
                    all.push(problem);
                }
            }
        }
        result
    }

    /// Whoever writes two of these lines wants both to agree, and only the last one counts.
    fn guard_once(&mut self, lines: &[Line], name: &str) {
        let text = |line: &Line| crate::tree::write(std::slice::from_ref(line));
        let mut last: Option<&Line> = None;
        for line in lines.iter().filter(|line| line.name() == name && !is_sign_in(line)) {
            let is_off = line.words.get(1).is_some_and(|word| word.text == "off");
            if !is_off && last.is_some_and(|last| text(last) != text(line)) {
                let fix = Fix::Do("Keep the line that decides who gets in here, and take out the other one.".to_owned());
                self.wrong(line.at(), format!("\"{name}\" stands in this block twice, and only the last one would count"), fix);
            }
            last = (!is_off).then_some(line);
        }
    }

    /// Sorts the lines of a block, or of a condition.
    fn level<'l>(&mut self, lines: &'l [Line], title: &Line, is_condition: bool) -> Level<'l> {
        ["login", "token", "ask"].iter().for_each(|name| self.guard_once(lines, name));
        let mut level = Level::default();
        let mut goes_on = false;
        for line in lines {
            let is_next = std::mem::take(&mut goes_on);
            if let Some((heads, inner)) = self.heads(line) {
                if is_condition {
                    let (head, test) = (line.words[0].text.clone(), as_written(&title.words, true));
                    let fix = Fix::Do(format!("Write the condition into the block of the path: {head} {{ {test} ... }} }}"));
                    self.wrong(line.at(), "a condition cannot hold a block for a path", fix);
                }
                level.blocks.extend(heads.into_iter().map(|head| (head, line.clone(), inner.clone())));
                continue;
            }
            if self.has_too_many(line) || self.has_lost_block(line, title) {
                continue;
            }
            match (line.name(), level.moves.last_mut()) {
                ("if", _) => {
                    level.moves.push(Move::Choice(vec![line]));
                    goes_on = true;
                }
                ("else", Some(Move::Choice(all))) if is_next => {
                    all.push(line);
                    goes_on = line.words.len() > 1;
                }
                ("else", _) => {
                    let fix = Fix::Do("Write it right behind the block of an \"if\": if {method} is POST { ... } else { ... }".to_owned());
                    self.wrong(line.at(), "there is no \"if\" right before this \"else\"", fix);
                }
                ("set" | "rewrite" | "break", _) => level.moves.push(Move::Step(line)),
                ("redirect" | "respond", _) if is_condition => level.moves.push(Move::Step(line)),
                _ => level.rest.push(line),
            }
        }
        level
    }

    /// Reads what holds in a block or in a condition, and who answers, for one case.
    fn settle(&mut self, lines: &[&Line], own: &mut Base, head: Option<&Head>, is_condition: bool) {
        let (mut answer, mut php) = (None, None);
        let (mut access, mut said_try, mut has_files, mut asked) = (None, false, false, None);
        let (mut said_cookie, mut said_profile) = (false, false);
        for &line in lines {
            let problems = self.problems.len();
            match line.name() {
                "allow" | "deny" if access.is_none() => access = Some(std::mem::take(&mut own.settings.access)),
                "app-cookie" if !said_cookie => (said_cookie, own.settings.cookies) = (true, Cookies::default()),
                "profile" if !said_profile => (said_profile, own.settings.profiles) = (true, Vec::new()),
                "files" | "file" => has_files = true,
                "try" => said_try = true,
                _ => {}
            }
            // For nginx, PHP gets everything where it is named, also what lies there as a file.
            if line.name() == "php" && !self.alone && !matches!(head, Some(Head::Pattern(_))) {
                php = Some(line);
                continue;
            }
            if line.name() == "php" {
                // This is the block for the scripts, also if something is wrong with the line.
                own.php = None;
            }
            if self.second(line, own, head) || self.setting(line, &mut own.settings) || self.problems.len() > problems {
                continue;
            }
            if let Some(found) = self.answer(line, &mut own.settings, head) {
                if let (Some((other, before)), false) = (&asked, matches!(line.name(), "files" | "file")) {
                    let text = format!("\"{before}\" answers here already, and only one can");
                    let fix = Fix::Line(format!("/path/* {}", as_written(&line.words, line.block.is_some())));
                    self.problems.push(Problem::new(line.at(), text, fix).see(*other));
                }
                if !matches!(line.name(), "files" | "file") {
                    asked = Some((line.at(), line.name().to_owned()));
                }
                // Files come first, and the application gets what is not there. Scripts are never sent as files.
                answer = match (answer.take(), found) {
                    // For nginx, whoever answers does it for everything that is not looked for.
                    (Some(Answer::Files), other) | (Some(other), Answer::Files) if other.fcgi().is_some() || self.alone => Some(other),
                    (Some(Answer::Files), other) | (Some(other), Answer::Files) => {
                        let tries = vec![Text::from(Value::Path), Text(vec![piece(Value::Path), fixed("/")])];
                        own.settings.tries = Some((tries, Otherwise::Answer(Box::new(other))));
                        Some(Answer::Files)
                    }
                    (_, found) => Some(found),
                };
            } else if self.problems.len() == problems {
                self.unknown(line, words::names().filter(|name| words::place(name) != Some(Place::Top)));
            }
        }
        if let Some(around) = access {
            // A block has rules of its own instead of those around it. A condition only comes before those of its block.
            let is_open = is_condition && is_left_open(&around);
            if is_condition {
                own.settings.access.extend(around);
            }
            if !is_open {
                close(&mut own.settings.access, lines.iter().copied());
            }
        }
        self.beside_app(lines);
        if has_files && answer.is_none() {
            answer = Some(Answer::Files);
        }
        if answer.is_some() || own.settings.drive.is_some() {
            // Another folder, another application, or files that visitors may change.
            own.php = None;
        }
        if let Some(line) = php {
            if is_condition {
                let own = as_written(&line.words, false);
                let fix = format!(
                    "Write the condition into a block for the scripts: ~ \\.php$ {{ php /run/php/php-fpm.sock  if ... {{ {own} }} }}"
                );
                self.wrong(line.at(), "\"php\" needs a block for its scripts, and a condition cannot hold one", Fix::Do(fix));
            } else {
                let has_index = lines.iter().any(|line| line.name() == "index");
                own.php = self.php(line, has_index, &mut own.settings).then(|| Arc::new(line.clone()));
            }
            answer = Some(Answer::Files);
        }
        if let Some(answer) = answer {
            if !matches!(answer, Answer::Files) && !said_try {
                // What the site tries are its files, and here somebody else answers.
                own.settings.tries = None;
            }
            own.answer = answer;
        }
    }

    /// Reads the steps of a block. `cases` holds what is said around them, and gets a case more for every one that a condition brings.
    fn steps(&mut self, moves: Vec<Move<'_>>, cases: &mut Vec<Base>, before: usize, head: Option<&Head>) -> Vec<Step> {
        let read = |one| match one {
            Move::Step(line) => self.step(line),
            Move::Choice(lines) => self.choice(&lines, cases, before, head),
        };
        moves.into_iter().filter_map(read).collect()
    }

    /// Reads conditions of which only the first that is met counts. There may be `before` cases of the block that are not in the list.
    fn choice(&mut self, lines: &[&Line], cases: &mut Vec<Base>, before: usize, head: Option<&Head>) -> Option<Step> {
        // With nginx the last condition that is met takes the place of the block, whatever the others say.
        let around = cases[..if self.alone { 1 } else { cases.len() }].to_vec();
        let nowhere = Head::Named(String::new());
        let place_of_files = if self.alone { Some(&nowhere) } else { head };
        // nginx has no "else", so what it does with its conditions says nothing about these.
        let is_of_nginx = self.alone && lines.len() == 1;
        let mut branches = Vec::new();
        for line in lines {
            let words = match (line.name(), &line.words[1..]) {
                ("else", []) => None,
                ("else", [first, words @ ..]) if first.text == "if" => Some(words),
                ("else", [first, ..]) => {
                    let fix = Fix::Line(format!("else if {}", as_written(&line.words[1..], true)));
                    self.wrong(first.at, "only \"if\" and a condition may follow \"else\"", fix);
                    return None;
                }
                (_, words) => Some(words),
            };
            let test = match words {
                Some(words) => Some(self.tests(line, words, is_of_nginx)?),
                None => None,
            };
            let Level { rest, moves, .. } = self.level(line.block.as_deref().unwrap_or_default(), line, true);
            let mut inner = around.clone();
            for (number, base) in inner.iter_mut().enumerate() {
                self.once(number, |loader| loader.settle(&rest, base, place_of_files, true));
            }
            let place = before + cases.len();
            let steps = self.steps(moves, &mut inner, place, head);
            let has_only_steps = rest.is_empty() && inner.len() == around.len();
            if !has_only_steps && !self.alone && cases.len() + inner.len() > MOST_CASES {
                let text =
                    format!("with this condition, the block has more than {MOST_CASES} cases, because all that are met count together");
                let fix = "Put conditions that exclude each other into one chain: if ... { } else if ... { } else { }";
                self.wrong(line.at(), text, Fix::Do(fix.to_owned()));
                return None;
            }
            let case = match (has_only_steps, self.alone) {
                // Of the conditions that are met, only the last one counts there, also if it says nothing. Those of a site never do.
                (true, true) if is_of_nginx => head.map(|_| before),
                (true, _) => None,
                (false, true) => Some(place),
                (false, false) => Some(cases.len()),
            };
            if !has_only_steps {
                cases.append(&mut inner);
            }
            branches.push(Branch { at: line.at(), test, steps, case });
        }
        Some(Step::If(branches))
    }

    /// Makes a block of what holds in one case.
    fn finish(&mut self, own: &Base, at: At, title: &str) -> Area {
        let mut settings = own.settings.clone();
        settings.rules = settings.rules.map(|number| {
            let (responses, is_logged) = (settings.rule_responses, settings.rule_log.is_some());
            number_of(
                &mut self.config.rules,
                RuleSet { responses, is_logged, profiles: settings.profiles.clone(), ..self.sets[number].clone() },
            )
        });
        if settings.rules.is_none() {
            for limit in &settings.limits {
                let reads_form = |value: &Value| matches!(value, Value::Form(_));
                let key = &self.config.counters[limit.counter].key;
                if key.values().any(reads_form) && !self.problems.iter().any(|problem| problem.at == limit.at.0) {
                    let text = format!(
                        "the firewall reads the form for this limit, and its rules are off here, so \"per {key}\" would count nobody"
                    );
                    let fix = "Write \"rules on\" into this block. With \"rules watch\" the firewall reads the form and refuses nothing.";
                    self.problems.push(Problem::new(limit.at.0, text, Fix::Do(fix.to_owned())));
                }
            }
        }
        for profile in &settings.profiles {
            let is_used = settings.rules.is_some();
            match self.profiles.iter_mut().find(|(at, _)| *at == profile.at) {
                Some((_, before)) => *before |= is_used,
                None => self.profiles.push((profile.at, is_used)),
            }
        }
        settings.like_nginx = self.alone;
        self.look_at_everybody(&mut settings, own.ask.is_some());
        if self.is_translated {
            settings.guard = Guard::Scripts;
        }
        if settings.drive.is_some() {
            // People put large files on a drive. And a.txt.gz may be another file than a.txt there.
            settings.upload = if settings.is_upload_chosen { settings.upload } else { 0 };
            settings.compress.ready_made = false;
        }
        if self.alone && own.answer.fcgi().is_some() {
            // nginx has lines of their own for these.
            settings.app_headers.clear();
        }
        // Everybody with a token or a session would get what the first of them got.
        let has = |is_claim: fn(&Value) -> bool| settings.cache.key.iter().flat_map(Text::values).any(is_claim);
        let token = settings.token.as_ref().filter(|_| !has(|value| matches!(value, Value::Token(_)))).map(|own| (own.at, "token"));
        let login = settings.sign_in.as_ref().filter(|_| !has(|value| matches!(value, Value::Login(_)))).map(|own| (own.at, "login"));
        if let Some((at, kind)) = token.or(login).filter(|_| settings.cache.store.is_some()) {
            settings.cache.store = None;
            if self.notes.iter().all(|note| note.at != at) {
                let text = format!(
                    "the cache keeps no pages behind this line, because its key holds no claim. \
                     With one, all visitors have pages of their own: cache-key {{host}}{{uri}}{{{kind}.sub}}"
                );
                self.notes.push(Problem::new(at, text, Fix::Nothing));
            }
        }
        let copies = own.copies.iter().map(|(who, with_body)| CopyTo { who: self.beside(who, &settings, title), with_body: *with_body });
        settings.copies = copies.collect();
        if let Some((who, sets)) = &own.ask {
            let mut asked = settings.clone();
            // Whoever is asked does not get what only its answer says.
            let is_of_answer = |text: &Text| sets.iter().any(|(slot, _)| *text == Value::Slot(*slot).into());
            asked.app_headers.iter_mut().for_each(|(_, text)| _ = text.take_if(|text| is_of_answer(text)));
            settings.ask = Some(Ask { who: self.beside(who, &asked, title), sets: sets.clone(), is_short: self.alone });
        }
        if settings.headers.iter().any(|line| line.always && line.keeps_body()) {
            let compress = &mut settings.compress;
            (compress.gzip, compress.brotli, compress.zstd, compress.ready_made) = (None, None, None, false);
        }
        self.config.areas += 1;
        let number = self.config.areas - 1;
        let is_the_same = |made: &&Arc<Settings>| ***made == settings && made.lines.are(&settings.lines);
        let settings = own.made.as_ref().filter(is_the_same).cloned().unwrap_or_else(|| Arc::new(settings));
        Area { at, number, block: number, title: title.to_owned(), settings, answer: own.answer.clone(), ..Area::default() }
    }

    /// With `need any` one condition is enough, so a line that lets in everybody makes every question for a password useless.
    fn look_at_everybody(&mut self, settings: &mut Settings, asks: bool) {
        let has_door = asks || settings.login.is_some() || settings.token.is_some() || settings.sign_in.is_some();
        let last = settings.access.iter().position(|(_, net, _)| net.is_none());
        let Some(last) = last.filter(|&last| settings.any && has_door && settings.access[last].0) else { return };
        let at = settings.access[last].2.0;
        let lets_in = settings.access[..last].iter().any(|(allow, ..)| *allow);
        // Version 1.0.0 has ended lists of nginx this way that say nothing about others. nginx asks these for the password.
        let is_added = settings.like_nginx && !self.is_translated && lets_in;
        let text = if is_added {
            settings.access.truncate(last);
            "this line is left out, because with \"need any\" it would let in everybody without a password. Write \"deny none\" here: then \
             whoever is not named above has to meet one of the other conditions"
        } else {
            "with \"need any\" this line lets in everybody, and nobody is asked for a password here. If that is not what you want, write \
             \"deny none\" instead: then whoever is not named has to meet one of the other conditions"
        };
        if self.notes.iter().all(|note| note.at != at) {
            self.notes.push(Problem::note(at, text));
        }
    }

    /// Reads the blocks of a level. A block has what those around it have, and that of shorter paths.
    fn blocks(&mut self, blocks: Vec<(Head, Line, Vec<Line>)>, own: &Around, around: Option<&Head>, area: &mut Area, draft: &mut Draft) {
        let mut order: Vec<usize> = (0..blocks.len()).collect();
        order.sort_by_key(|&n| blocks[n].0.path().map_or(usize::MAX, str::len));
        // What the starts of paths have given, the longest last.
        let mut starts: Vec<(String, Around)> = Vec::new();
        let mut found: Vec<Option<Arc<Area>>> = blocks.iter().map(|_| None).collect();
        for n in order {
            let (head, line, inner) = &blocks[n];
            if let (Some(Head::Start(outer, _) | Head::Exact(outer)), Some(path)) = (around, head.path())
                && !path.starts_with(&**outer)
            {
                let text = format!("this is never reached, because the block around it only gets paths that begin with {outer}");
                let inside = format!("{}{}", outer.trim_end_matches('/'), line.name());
                let fix = if line.name().starts_with('/') {
                    Fix::Here(inside)
                } else {
                    Fix::Do("Move this block out of the one around it.".to_owned())
                };
                self.wrong(line.at(), text, fix);
            }
            let from =
                head.path().filter(|_| !self.alone).and_then(|path| starts.iter().rev().find(|(start, _)| path.starts_with(&**start)));
            let mut from = from.map_or(own, |(_, around)| around).clone();
            if self.alone {
                // With nginx, nothing in a condition reaches another block.
                from.cases.truncate(1);
            }
            let before = self.is_answered;
            self.is_answered = before || self.follows_an_answer(head, inner);
            let (below, from) = self.area(inner, &from, line, Some(head), draft);
            self.is_answered = before;
            if let Head::Start(path, _) = head {
                starts.push((path.clone(), from));
            }
            found[n] = Some(Arc::new(below));
        }
        for ((head, line, _), below) in blocks.into_iter().zip(found) {
            let Some(below) = below else { continue };
            let number = area.below.len();
            let other = match head {
                Head::Exact(path) => area.exact.insert(path.into_bytes(), number),
                Head::Start(path, first) => {
                    let other = area.starts.iter().find(|(start, ..)| *start == path.as_bytes()).map(|(_, other, _)| *other);
                    area.starts.push((path.into_bytes(), number, first));
                    other
                }
                Head::Pattern(pattern) => {
                    area.patterns.push((pattern, number));
                    None
                }
                Head::Named(name) => {
                    if let Some(other) = draft.named.insert(name.clone(), below) {
                        let text = format!("there is a block {name} already, so nobody knows which one is meant");
                        self.problems.push(Problem::new(line.at(), text, Fix::Here(format!("{name}-2"))).see(other.at));
                    }
                    continue;
                }
            };
            if let Some(other) = other {
                let fix = Fix::Do("Put the lines of both into one block.".to_owned());
                let at = area.below[other].at;
                self.problems.push(Problem::new(line.at(), "there is a block for this path already", fix).see(at));
            }
            area.below.push(below);
        }
        area.starts.sort_by_key(|(start, ..)| std::cmp::Reverse(start.len()));
    }

    /// What people expect of a PHP application: its files, its scripts, and `index.php` for everything else. Says whether it can run.
    fn php(&mut self, line: &Line, has_index: bool, settings: &mut Settings) -> bool {
        if settings.root.is_none() {
            let fix = Fix::Add("to the site".to_owned(), "files /var/www".to_owned());
            self.wrong(line.at(), "nothing says in which folder the scripts are", fix);
            return false;
        }
        // Whoever writes a line "index" beside it wants other files.
        if !has_index {
            settings.index = vec![Text::fixed("index.php"), Text::fixed("index.html")];
        }
        if settings.tries.is_none() {
            let to = Text(vec![fixed("/index.php"), piece(Value::MarkedQuery)]);
            settings.tries = Some((vec![Text::from(Value::Path), Text(vec![piece(Value::Path), fixed("/")])], Otherwise::Path(to)));
        }
        true
    }
}

/// The block for the scripts of a block. The line `php` itself says what is done there.
fn scripts_of(line: &Line, head: Option<&Head>) -> Option<(Head, Line, Vec<Line>)> {
    let scripts = Pattern::new("\\.php(?:/|$)", false).ok()?;
    let can_have_some = match head {
        Some(Head::Exact(path)) => scripts.is_match(path.as_bytes()),
        // Nobody looks for a path in it.
        Some(Head::Named(_)) => false,
        _ => true,
    };
    can_have_some.then(|| (Head::Pattern(scripts), line.clone(), vec![line.clone()]))
}

/// All blocks that open as a drive, each with a path that leads there, and whether the line stands in this very block. Those that are
/// read as nginx reads them are left out: there it is all right that nobody is asked.
pub fn find_drives<'a>(area: &'a Area, path: &[u8], around: Option<Drive>, out: &mut Vec<(&'a Area, Vec<u8>, Drive, bool)>) {
    for case in std::iter::once(area).chain(area.cases.iter().map(|case| &**case)) {
        if let Some(drive) = case.settings.drive.filter(|_| !case.settings.like_nginx) {
            out.push((case, path.to_vec(), drive, around != Some(drive)));
        }
    }
    let around = area.settings.drive;
    area.starts.iter().for_each(|(start, number, _)| find_drives(&area.below[*number], start, around, out));
    area.patterns.iter().for_each(|(_, number)| find_drives(&area.below[*number], path, around, out));
    area.exact.values().for_each(|number| find_drives(&area.below[*number], path, around, out));
}

/// Whether a file with passwords can be changed by those who may change the files of a block. Names like .htpasswd are always kept back.
fn lies_in(file: &std::path::Path, area: &Area) -> bool {
    let is_kept_back = file.file_name().is_some_and(|name| name.as_encoded_bytes().starts_with(b".ht"));
    let folder = area.settings.root.as_ref().and_then(|root| root.root.as_fixed());
    !is_kept_back && folder.is_some_and(|folder| file.starts_with(folder))
}

/// Whether everybody may read, and only some may change something.
fn is_guarded(settings: &Settings, drive: Drive) -> bool {
    settings.other_methods.as_ref().is_some_and(|(methods, _)| !methods.iter().any(|method| drive.takes(method.as_bytes())))
}

/// Where a block judges paths that begin like this to decide who may do what. The path that a file is moved to does not meet this.
fn judged_path(area: &Area, steps: &[Step], start: &[u8]) -> Option<At> {
    let is_other = |case: usize| {
        let (settings, usual) = (&area.in_case(case).settings, &area.settings);
        !settings.asks_like(usual) || settings.drive != usual.drive
    };
    let decides = |branch: &&Branch| branch.case.is_some_and(is_other) || branch.steps.iter().any(Step::turns_away);
    let branches = steps.iter().filter_map(|step| if let Step::If(branches) = step { Some(branches) } else { None });
    let judged = |branch: &&Branch| branch.test.as_ref().is_some_and(|test| test.judges_below(start));
    branches.flatten().filter(judged).find(decides).map(|branch| branch.at)
}

/// Nobody else gets in where some are let in, unless one of the lines leaves the list open.
fn close<'a>(rules: &mut Access, mut lines: impl Iterator<Item = &'a Line>) {
    let Some(&(_, Some(_), at)) = rules.last() else { return };
    if rules.iter().any(|(allow, ..)| *allow) && !lines.any(leaves_open) {
        rules.push((false, None, at));
    }
}

/// `deny none`: a list says nothing about an address that it does not name, neither yes nor no.
fn leaves_open(line: &Line) -> bool {
    line.name() == "deny" && line.words.len() == 2 && line.words[1].text == "none"
}

/// Whether a finished list lets somebody in and has nothing to say about the others.
fn is_left_open(rules: &Access) -> bool {
    rules.iter().any(|(allow, ..)| *allow) && rules.iter().all(|(_, net, _)| net.is_some())
}

fn piece(value: Value) -> crate::value::Piece {
    crate::value::Piece::Value(value)
}

fn fixed(text: &str) -> crate::value::Piece {
    crate::value::Piece::Fixed(text.to_owned())
}

fn version(text: &str) -> Option<Version> {
    match text.trim_start_matches("TLSv") {
        "1.2" => Some(Version::V12),
        "1.3" => Some(Version::V13),
        _ => None,
    }
}

impl Loader<'_> {
    // Lines.

    /// What is there, as a text or as a pattern behind `~` or `~*`, and what comes instead.
    fn instead(&mut self, line: &Line, words: &[Word]) -> Option<(Fits, Text)> {
        match self.fits(words)? {
            (from, [to]) => Some((from, self.text(to))),
            (_, rest) => self.needs(line, rest.get(1), "what is there, and what comes instead"),
        }
    }

    /// A text, or a pattern behind `~` or `~*`, and the words after it.
    fn fits<'w>(&mut self, words: &'w [Word]) -> Option<(Fits, &'w [Word])> {
        Some(match words {
            [sign, pattern, rest @ ..] if matches!(&*sign.text, "~" | "~*") && !sign.quoted => {
                (Fits::Pattern(self.pattern(pattern, sign.text == "~*")?), rest)
            }
            [text, rest @ ..] => (Fits::Text(self.text(text)), rest),
            [] => (Fits::Text(Text::default()), words),
        })
    }

    /// `domain FROM TO`, `path FROM TO`, or `flags NAME secure http-only same-site lax`.
    fn cookie(&mut self, line: &Line, cookies: &mut Cookies) -> Option<()> {
        let Some((what, rest)) = line.words[1..].split_first() else {
            let fix = "Write for example: app-cookie domain shop.internal shop.example.com, app-cookie path /app/ /, or app-cookie flags * secure.";
            self.wrong(line.at(), "\"app-cookie\" says nothing about the cookies", Fix::Do(fix.to_owned()));
            return None;
        };
        match &*what.text {
            "domain" => cookies.domains.push(self.instead(line, rest)?),
            "path" => cookies.paths.push(self.instead(line, rest)?),
            "flags" => {
                let (name, rest) = match rest {
                    [all, rest @ ..] if all.text == "*" => {
                        (Fits::Pattern(self.pattern(&Word { text: String::new(), ..all.clone() }, false)?), rest)
                    }
                    _ => self.fits(rest)?,
                };
                if rest.is_empty() {
                    return self.needs(line, None, "a name, and secure, http-only or same-site behind it");
                }
                let flags = self.cookie_flags(line, rest)?;
                cookies.flags.push((name, flags));
            }
            _ => return self.needs(line, Some(what), "domain, path or flags, and what is to be changed"),
        }
        Some(())
    }

    fn cookie_flags(&mut self, line: &Line, mut words: &[Word]) -> Option<CookieFlags> {
        let mut flags = CookieFlags::default();
        while let [flag, rest @ ..] = words {
            words = rest;
            match &*flag.text {
                "secure" => flags.secure = Some(true),
                "-secure" => flags.secure = Some(false),
                "http-only" => flags.http_only = Some(true),
                "-http-only" => flags.http_only = Some(false),
                "-same-site" => flags.same_site = Some(""),
                "same-site" => {
                    let kind = words
                        .first()
                        .and_then(|word| ["Strict", "Lax", "None"].into_iter().find(|kind| kind.eq_ignore_ascii_case(&word.text)));
                    let Some(kind) = kind else {
                        let fix = "Write same-site strict, same-site lax or same-site none, and -same-site to take it away.";
                        self.wrong(words.first().unwrap_or(flag).at, "a cookie has no such rule for other sites", Fix::Do(fix.to_owned()));
                        return None;
                    };
                    (flags.same_site, words) = (Some(kind), &words[1..]);
                }
                _ => return self.needs(line, Some(flag), "secure, http-only or same-site, and a - before what has to go"),
            }
        }
        Some(flags)
    }

    /// An address of this machine. In a site with HTTP it can come from a value.
    fn own_address(&mut self, line: &Line) -> Option<Text> {
        const WANTED: &str = "an address of this machine, such as 10.0.0.9";
        let Some(word) = line.words.get(1) else { return self.needs(line, None, WANTED) };
        if word.text == "off" && !word.quoted {
            return None;
        }
        let text = self.text(word);
        match text.as_fixed().map(|fixed| fixed.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>()) {
            None if !self.passes_on => Some(text),
            Some(Ok(ip)) => Some(Text(vec![fixed(&ip.to_canonical().to_string())])),
            _ => self.needs(line, Some(word), WANTED),
        }
    }

    fn proxy_version(&mut self, line: &Line) -> Option<ProxyProtocol> {
        match line.words.get(1).map(|word| &*word.text) {
            Some("v1") => Some(ProxyProtocol::V1),
            Some("v2") => Some(ProxyProtocol::V2),
            Some("off") => None,
            _ => self.needs(line, line.words.get(1), "v2 or v1"),
        }
    }

    /// What rules do besides, whichever they are.
    fn about_rules(&mut self, line: &Line, settings: &mut Settings) {
        match &line.words[1..] {
            [what, word] if what.text == "log" && word.text == "off" && !word.quoted => settings.rule_log = None,
            [what, file] if what.text == "log" => {
                let path = self.file_no_word(line, file);
                settings.rule_log = Some(number_of(&mut self.config.rule_logs, path));
            }
            [what, word] if what.text == "responses" && matches!(&*word.text, "on" | "off") => {
                settings.rule_responses = Some(word.text == "on");
            }
            [what, word] if what.text == "websocket" && matches!(&*word.text, "on" | "off") => {
                settings.rule_messages = if word.text == "on" { Messages::Texts } else { Messages::Unread };
            }
            [what, word, more] if what.text == "websocket" && word.text == "on" && more.text == "binary" => {
                settings.rule_messages = Messages::All;
            }
            words => {
                let (text, new) = match words.first() {
                    Some(what) if what.text == "log" => ("\"rules log\" needs one file, or off", "rules log /var/log/jetgate/firewall.log"),
                    Some(what) if what.text == "websocket" => {
                        ("\"rules websocket\" needs on or off. After on, only the word binary may follow", "rules websocket on")
                    }
                    _ => ("\"rules responses\" needs on or off, and nothing more", "rules responses on"),
                };
                self.wrong(line.at(), text, Fix::Line(new.to_owned()));
            }
        }
    }

    fn switch(&mut self, line: &Line) -> bool {
        match line.words.get(1).map(|word| &*word.text) {
            None | Some("on") => true,
            Some("off" | "none") => false,
            _ => self.needs::<()>(line, line.words.get(1), "on or off").is_some(),
        }
    }

    fn time_of(&mut self, line: &Line, word: Option<&Word>) -> Duration {
        match word.and_then(|word| time(&word.text)) {
            Some(time) => time,
            None => self.needs(line, word, "a time").unwrap_or_default(),
        }
    }

    fn texts(&mut self, words: &[Word]) -> Vec<Text> {
        words.iter().map(|word| self.text(word)).collect()
    }

    /// Reads a line that settles something. Returns whether it is one.
    fn setting(&mut self, line: &Line, settings: &mut Settings) -> bool {
        let words = &line.words[1..];
        let first = words.first();
        let is_none = first.is_some_and(|word| word.text == "none" && !word.quoted);
        let is_off = first.is_some_and(|word| matches!(&*word.text, "off" | "none") && !word.quoted);
        match line.name() {
            // Files.
            "index" if words.is_empty() => self.needs(line, None, "names of files").unwrap_or_default(),
            "index" if is_none => settings.index.clear(),
            "index" => settings.index = self.texts(words),
            "try" if is_off => settings.tries = None,
            "try" => {
                settings.exact_tries = first.is_some_and(|word| word.text == "exact");
                let words = &words[usize::from(settings.exact_tries)..];
                let Some((last, before)) = words.split_last().filter(|(_, before)| !before.is_empty()) else {
                    self.needs::<()>(line, None, "what to look for, and at the end what to do otherwise");
                    return true;
                };
                let otherwise = if last.text.starts_with('@') {
                    self.called.push((last.at, last.text.clone()));
                    Otherwise::Named(last.text.clone())
                } else if let Some(status) = status(last.text.trim_start_matches('=')) {
                    Otherwise::Status(status)
                } else if !last.text.starts_with(['/', '{', '=']) {
                    self.needs::<()>(line, Some(last), "at its end a path that begins with /, a number like 404, or an @block");
                    return true;
                } else {
                    Otherwise::Path(self.text(last))
                };
                settings.tries = Some((self.texts(before), otherwise));
            }
            "list" => {
                settings.list = match first.map(|word| &*word.text) {
                    None | Some("on") => List::Page,
                    Some("json") => List::Json,
                    Some("off" | "none") => List::No,
                    _ => self.needs(line, first, "on, off or json").unwrap_or_default(),
                }
            }
            "guard-files" => {
                settings.guard = match first.map(|word| &*word.text) {
                    Some("on") => Guard::On,
                    Some("off") => Guard::Off,
                    _ => return self.needs(line, first, "on or off").unwrap_or(true),
                }
            }
            "links" => {
                settings.links = match first.map(|word| &*word.text) {
                    Some("on") => Links::Followed,
                    Some("off") => Links::Refused,
                    Some("same-owner") => Links::OfOneOwner,
                    _ => return self.needs(line, first, "on, off or same-owner").unwrap_or(true),
                };
                settings.links_from = match &words[1..] {
                    [] => None,
                    [word, folder] if word.text == "from" => Some(self.text(folder)),
                    rest => return self.needs(line, rest.first(), "nothing more, or from and a folder").unwrap_or(true),
                };
            }
            "type" => {
                let types = Arc::make_mut(&mut settings.types);
                match words {
                    [none] if none.text == "none" => types.clear(),
                    [kind, ends @ ..] if !ends.is_empty() => {
                        types.extend(ends.iter().map(|end| (end.text.trim_start_matches('.').to_lowercase(), kind.text.clone())));
                    }
                    _ => self.needs(line, None, "a type and endings").unwrap_or_default(),
                }
            }
            "default-type" => match first {
                Some(word) => settings.type_of_others.clone_from(&word.text),
                None => self.needs(line, None, "a type").unwrap_or_default(),
            },
            "charset" => {
                settings.charset = first.filter(|_| !is_off).map(|word| word.text.clone());
                settings.recode = self.recode(line);
            }
            // What visitors get.
            "header" if is_none => settings.headers.clear(),
            "header" => self.header(line, settings),
            "errors" if is_none => settings.errors.clear(),
            "errors" => self.errors(line, settings),
            "errors-from-app" => settings.errors_of_app = self.switch(line),
            "app-underscore" => settings.underscores = self.switch(line),
            "replace" if words.len() == 1 && is_none => settings.replace.clear(),
            "replace" => self.replace(line, settings),
            "includes" => settings.includes = self.includes(line),
            "webdav" => settings.drive = self.webdav(line),
            "expires" => {
                settings.expires = match first.map(|word| &*word.text) {
                    Some("off") => None,
                    Some("never") => Some(Expires::Never),
                    Some("always") => Some(Expires::Always),
                    Some("at") => match words.get(1).and_then(|word| time_of_day(&word.text)) {
                        Some(second) => Some(Expires::At(second)),
                        None => self.needs(line, words.get(1), "a time of day, for example 03:00"),
                    },
                    Some(text) => {
                        let (sign, text) = text.strip_prefix('-').map_or((1, text), |text| (-1, text));
                        match time(text) {
                            Some(time) => Some(Expires::In(sign * time.as_secs() as i64)),
                            None => self.needs(line, first, "a time, or never, always or off"),
                        }
                    }
                    None => self.needs(line, None, "a time, or never, always or off"),
                }
            }
            "compress" => self.compress(line, settings),
            "ready-made" => settings.compress.ready_made = self.switch(line),
            "compress-learn" => settings.compress.learn = self.switch(line),
            "speed" => {
                let speed = first.and_then(|word| if is_off { Some(0) } else { size(&word.text) });
                let after = match words {
                    [_] => Some(0),
                    [_, after, much] if after.text == "after" && !is_off => size(&much.text),
                    _ => None,
                };
                match (speed, after) {
                    (Some(speed), Some(after)) => (settings.speed, settings.speed_after) = (speed, after),
                    (None, _) => self.needs(line, first, "a size, or the word off").unwrap_or_default(),
                    _ => self.needs(line, words.last(), "a second size as in \"after 10MB\"").unwrap_or_default(),
                }
            }
            // Who may do what.
            "allow" | "deny" => {
                let allow = line.name() == "allow";
                self.access(line, allow, &mut settings.access);
            }
            "token" if is_off => settings.token = None,
            "token" => settings.token = self.token(line).map(Arc::new).or(settings.token.take()),
            "login" if is_off => (settings.login, settings.sign_in) = (None, None),
            "login" if is_sign_in(line) => {
                if let Some(sign_in) = self.sign_in(line) {
                    let known = self.sign_ins.iter().find(|known| ***known == sign_in).cloned();
                    let sign_in = known.unwrap_or_else(|| {
                        self.sign_ins.push(Arc::new(sign_in));
                        self.sign_ins[self.sign_ins.len() - 1].clone()
                    });
                    (settings.login, settings.sign_in) = (None, Some(sign_in));
                }
            }
            "login" if has_users(line) => {
                if let Some(login) = self.users(line) {
                    (settings.login, settings.sign_in) = (Some(login), None);
                    settings.lines.login = Some(line.at());
                }
            }
            "login" => match first {
                Some(file) => {
                    let at = words.iter().skip(1).take(2).position(|word| word.text == "for").map(|at| at + 1);
                    let names: Vec<_> = words.iter().skip(at.map_or(words.len(), |at| at + 1)).map(|word| word.text.clone()).collect();
                    // Without a name it would be everybody.
                    if let Some(word) = words.last().filter(|_| at.is_some() && names.is_empty()) {
                        let fix = "Write the names of those who may come in after \"for\", as in: for alice bob. Without \"for\", everybody in the file may.";
                        self.wrong(word.at, "\"login\" needs a name after \"for\"", Fix::Do(fix.to_owned()));
                    }
                    let title = words.get(1).filter(|_| at != Some(1));
                    let realm = title.map_or_else(|| Text::fixed("Login"), |word| self.text(word));
                    self.no_word(line, file);
                    settings.login = Some(Login { realm, users: Users::File(self.secret(file)), names });
                    settings.lines.login = Some(line.at());
                    settings.sign_in = None;
                }
                None => self.needs(line, None, "a file with names and passwords").unwrap_or_default(),
            },
            "need" => match first.map(|word| &*word.text) {
                Some("any") => settings.any = true,
                Some("all") => settings.any = false,
                _ => self.needs(line, first, "any or all").unwrap_or_default(),
            },
            "except" => {
                let mut rules = Vec::new();
                for line in line.block.iter().flatten() {
                    match line.name() {
                        "allow" | "deny" => self.access(line, line.name() == "allow", &mut rules),
                        _ => {
                            let text = "only allow and deny may stand in this block";
                            self.wrong(line.at(), text, Fix::Line("deny all".to_owned()));
                        }
                    }
                }
                close(&mut rules, line.block.iter().flatten());
                let methods = words.iter().map(|word| word.text.to_uppercase()).collect();
                settings.other_methods = Some((methods, rules));
            }
            "signed" if is_off => settings.signed = None,
            "signed" => self.signed(line, settings),
            "internal" => (settings.internal, settings.lines.internal) = (self.switch(line), Some(line.at())),
            "limit" if is_none => settings.limits.clear(),
            "limit" => self.limit(line, settings),
            "limit-status" => match first.and_then(|word| status(&word.text)) {
                Some(status) => settings.limit_status = status,
                None => self.needs(line, first, "a number like 429").unwrap_or_default(),
            },
            "upload" => match first.and_then(|word| if word.text == "unlimited" { Some(0) } else { size(&word.text) }) {
                Some(size) => {
                    (settings.upload, settings.is_upload_chosen) = (size, true);
                    settings.lines.upload = Some(line.at());
                }
                None => self.needs(line, first, "a size, or the word unlimited").unwrap_or_default(),
            },
            "rules" if first.is_some_and(|word| word.text == "update" && !word.quoted) => {
                let text = "\"rules update\" holds for the whole server, so it does not belong to one site";
                self.wrong(line.at(), text, Fix::Do("Move this line out of the block, to the beginning of the file.".to_owned()));
            }
            "rules" if first.is_some_and(|word| matches!(&*word.text, "log" | "responses" | "websocket") && !word.quoted) => {
                self.about_rules(line, settings);
            }
            "rules" if is_off => settings.rules = None,
            "rules" if words.is_empty() => self.needs(line, None, "on, owasp, watch, off, or files").unwrap_or_default(),
            "rules" => {
                let says = |text: &str| words.iter().any(|word| word.text == text && !word.quoted);
                settings.watch = says("watch");
                let is_file = |word: &&Word| word.quoted || !matches!(&*word.text, "on" | "owasp" | "watch");
                let files: Vec<_> = words.iter().filter(is_file).map(|word| self.file_no_word(line, word)).collect();
                let built_in = match (says("on"), says("owasp")) {
                    (true, true) => {
                        let text = "\"on\" is the engine of jetgate and \"owasp\" the OWASP rules, and a request passes only one of them";
                        self.wrong(line.at(), text, Fix::Do("Take one of the two words out.".to_owned()));
                        return true;
                    }
                    (_, true) => Some(BuiltIn::Owasp),
                    (is_on, _) => (is_on || files.is_empty()).then_some(BuiltIn::Engine),
                };
                let set = RuleSet {
                    built_in,
                    files,
                    allowed: Vec::new(),
                    profiles: Vec::new(),
                    responses: None,
                    is_logged: false,
                    at: line.at(),
                };
                settings.rules = Some(number_of(&mut self.sets, set));
                settings.lines.rules = Some(line.at());
            }
            "profile" if is_off => settings.profiles.clear(),
            "profile" => {
                let known = firewall::profiles::names();
                let Some(word) = first else {
                    return self.needs(line, None, "the name of an application, like wordpress, or off").unwrap_or(true);
                };
                let Some(name) = known.clone().find(|name| *name == word.text) else {
                    let all = known.clone().collect::<Vec<_>>().join(", ");
                    let otherwise = Fix::Do(format!("Take this line out, or write one of these names: {all}"));
                    self.wrong(word.at, format!("there is no profile \"{}\"", word.text), near_or(nearest(&word.text, known), otherwise));
                    return true;
                };
                if let Some(more) = words.get(1) {
                    let fix = Fix::Do("Write one line for each application.".to_owned());
                    self.wrong(more.at, "\"profile\" takes one name", fix);
                    return true;
                }
                let profile = Profile { name, at: line.at() };
                if !settings.profiles.contains(&profile) {
                    settings.profiles.push(profile);
                }
            }
            // One line for a header and one for the PROXY protocol hold beside each other: two servers may stand in front.
            "trust" => match self.trusted(line) {
                Some(Trusted { nets, header: Some(header), .. }) if header == "proxy" => settings.trust_front = Some(nets),
                Some(Trusted { nets, header, only_last, private }) => {
                    // Without a header, "none" is about both.
                    if nets.is_empty() && header.is_none() {
                        settings.trust_front = Some(Vec::new());
                    }
                    (settings.trust, settings.trust_header, settings.trust_last) = (nets, header, only_last);
                    settings.trust_private = private;
                }
                None => {}
            },
            // The application.
            "app-header" if is_none => settings.app_headers.clear(),
            "app-header" if words.len() == 1 && words[0].text == "default" => settings.app_headers = usual_app_headers(),
            "app-header" => match (first, words.get(1)) {
                (Some(name), None) if name.text.starts_with('-') => {
                    let name = name.text[1..].to_owned();
                    settings.app_headers.retain(|(known, _)| !known.eq_ignore_ascii_case(&name));
                    settings.app_headers.push((name, None));
                }
                (Some(name), Some(_)) if is_token(&name.text) => {
                    let text = self.joined(&words[1..]);
                    settings.app_headers.retain(|(known, _)| !known.eq_ignore_ascii_case(&name.text));
                    settings.app_headers.push((name.text.clone(), Some(text)));
                }
                _ => self.needs(line, first, "a name and a value").unwrap_or_default(),
            },
            "hide" if is_none => settings.hidden = usually_hidden(),
            "hide" => {
                for name in words.iter().map(|word| word.text.to_lowercase()) {
                    settings.hidden.retain(|known| *known != name.trim_start_matches('-'));
                    settings.hidden.extend((!name.starts_with('-')).then_some(name));
                }
            }
            "app-redirect" if is_none => (settings.redirects, settings.redirects_as_usual) = (Vec::new(), true),
            "app-redirect" if is_off => (settings.redirects, settings.redirects_as_usual) = (Vec::new(), false),
            "app-redirect" => {
                settings.redirects.extend(self.instead(line, words));
            }
            "app-cookie" if is_off || is_none => settings.cookies = Cookies::default(),
            "app-cookie" => {
                self.cookie(line, &mut settings.cookies);
            }
            "app-from" => settings.app_from = self.own_address(line),
            "app-proxy" => settings.app_proxy = self.proxy_version(line),
            "app-certificate" => {
                settings.app_certificate = match first.map(|word| (word, &*word.text)) {
                    Some((_, "any")) => Some(Checked::No),
                    Some((_, "checked")) => Some(Checked::ByKnown),
                    Some((file, _)) => Some(Checked::ByFile(self.file_no_word(line, file), None)),
                    None => return self.needs(line, None, "checked, any, or a file with the authority").unwrap_or(true),
                };
                settings.app_name = None;
                for pair in words[1..].chunks(2) {
                    match (pair, &mut settings.app_certificate) {
                        ([word, name], _) if word.text == "as" => settings.app_name = Some(self.text(name)),
                        ([word, file], Some(Checked::ByFile(_, lists))) if word.text == "revoked" => *lists = Some(self.file(file)),
                        ([word, _], _) if word.text == "revoked" => {
                            let fix =
                                "Write the file of the authority first: app-certificate /etc/ssl/own-ca.pem revoked /etc/ssl/revoked.pem.";
                            self.wrong(
                                word.at,
                                "a list of revoked certificates needs the certificate of its authority",
                                Fix::Do(fix.to_owned()),
                            );
                            return true;
                        }
                        ([word, ..], how) => {
                            let what = match how {
                                Some(Checked::ByFile(..)) => "a file, then perhaps as and a name, then perhaps revoked and a file",
                                _ => "nothing more, or as and the name in the certificate",
                            };
                            return self.needs(line, Some(word), what).unwrap_or(true);
                        }
                        _ => {}
                    }
                }
            }
            "app-client-certificate" if is_off => settings.app_identity = None,
            "app-client-certificate" => settings.app_identity = self.pair(line, words),
            "retry" => self.retry(line, settings),
            "app-finishes" => settings.app_finishes = self.switch(line),
            "early-hints" => settings.early_hints = self.switch(line),
            "buffer" if is_off => (settings.hold_requests, settings.hold_answers) = (Some(0), Some(0)),
            "buffer" => {
                let place = match first.map(|word| &*word.text) {
                    Some("requests") => &mut settings.hold_requests,
                    Some("answers") => &mut settings.hold_answers,
                    _ => return self.needs::<()>(line, first, "requests or answers, and a size").is_none(),
                };
                let most = words.get(1).and_then(|word| match &*word.text {
                    "off" => Some(0),
                    "unlimited" => Some(u64::MAX),
                    text => size(text),
                });
                *place = most.or_else(|| self.needs(line, words.get(1), "a size, unlimited, or off"));
            }
            "timeout" => {
                let time = self.time_of(line, words.get(1));
                let times = &mut settings.times;
                let place = match first.map(|word| &*word.text) {
                    Some("head") => &mut times.head,
                    Some("body") => &mut times.body,
                    Some("idle") => &mut times.idle,
                    Some("send") => &mut times.send,
                    Some("connect") => &mut times.connect,
                    Some("app-send") => &mut times.app_send,
                    Some("answer") => {
                        times.is_answer_chosen = true;
                        &mut times.answer
                    }
                    Some("websocket") => times.websocket.insert(time),
                    Some("half-closed") => &mut times.half_closed,
                    _ => {
                        self.needs::<()>(
                            line,
                            first,
                            "one of head, body, idle, send, connect, app-send, answer, websocket and half-closed",
                        );
                        return true;
                    }
                };
                *place = time;
            }
            // The cache.
            name if name == "cache" || name.starts_with("cache-") && name != "cache-store" => self.cache(line, settings),
            "log" if is_off => settings.logs.clear(),
            "log" => match first {
                Some(file) => {
                    let format = words.get(1).filter(|word| word.text != "if");
                    let has_format = format.is_some();
                    let name = format.map_or("combined", |word| &*word.text);
                    if let Some(word) = format.filter(|word| word.text.contains('{'))
                        && !self.config.formats.iter().any(|(known, _)| known == name)
                    {
                        // It is the format itself, and not its name.
                        let format = self.text(word);
                        self.config.formats.push((name.to_owned(), LogFormat::new(format)));
                    }
                    let Some(format) = self.config.formats.iter().position(|(known, _)| known == name) else {
                        let known = self.config.formats.iter().map(|(name, _)| &**name);
                        let new = format!("log-format {name} \"{{client}} {{request}} {{status}}\"");
                        let fix = near_or(nearest(name, known), Fix::Add("above the sites".to_owned(), new));
                        self.wrong(words[1].at, format!("there is no log-format \"{name}\""), fix);
                        return true;
                    };
                    let log = LogFile { path: self.file_no_word(line, file), format };
                    let next = self.config.logs.len();
                    let number = self.config.logs.iter().position(|known| *known == log).unwrap_or(next);
                    if number == next {
                        self.config.logs.push(log);
                    }
                    let condition = match &words[1 + usize::from(has_format)..] {
                        [] => None,
                        [word, value] if word.text == "if" => Some(Test::Holds(self.text(value))),
                        [word, condition @ ..] if word.text == "if" && !condition.is_empty() => {
                            // It is judged when the line is written.
                            let before = std::mem::replace(&mut self.is_answered, true);
                            let test = self.tests(line, condition, false);
                            self.is_answered = before;
                            let Some(test) = test else { return true };
                            Some(test.without_groups())
                        }
                        rest => return self.needs(line, rest.first(), "nothing more, or \"if\" and a condition").unwrap_or(true),
                    };
                    settings.logs.push((number, condition));
                }
                None => self.needs(line, None, "a file").unwrap_or_default(),
            },
            _ => return false,
        }
        true
    }

    /// Values may be written without quotes if they are one word, and also if they are more.
    fn joined(&mut self, words: &[Word]) -> Text {
        let mut whole = self.text(&words[0]);
        for (before, word) in words.iter().zip(&words[1..]) {
            whole.0.push(fixed(if before.comma { ", " } else { " " }));
            let next = self.text(word);
            whole.0.extend(next.0);
        }
        whole
    }

    /// `replace OLD NEW [once] [in TYPE...]`
    fn replace(&mut self, line: &Line, settings: &mut Settings) {
        let [from, to, rest @ ..] = &line.words[1..] else {
            return self.needs(line, None, "the text that is there, and the one that comes in its place").unwrap_or_default();
        };
        if from.text.is_empty() {
            return self.needs(line, Some(from), "a text to look for").unwrap_or_default();
        }
        let is_once = rest.first().is_some_and(|word| word.text == "once");
        let types = match &rest[usize::from(is_once)..] {
            [] => vec!["text/html".to_owned()],
            [word, types @ ..] if word.text == "in" && !types.is_empty() => types.iter().map(|word| word.text.to_lowercase()).collect(),
            [word, ..] => {
                return self.needs(line, Some(word), "nothing more, the word once, or in and types like text/css").unwrap_or_default();
            }
        };
        if let Some(word) = rest.iter().skip(usize::from(is_once) + 1).find(|word| word.text != "*" && !word.text.contains('/')) {
            return self.needs(line, Some(word), "types like text/css after in, or * for all").unwrap_or_default();
        }
        let (from, to) = (self.text(from), self.text(to));
        settings.replace.push(Replace { from, to, is_once, types });
    }

    /// What stands behind the first word of `charset utf-8 from NAME [always]`
    fn recode(&mut self, line: &Line) -> Option<Recode> {
        let is = |word: &Word, text: &str| word.text == text && !word.quoted;
        let [_, to, from, rest @ ..] = &line.words[..] else { return None };
        if !is(from, "from") {
            return self.needs(line, Some(from), "nothing more, or the word from and the encoding that the texts are in");
        }
        let Some(name) = rest.first() else {
            return self.needs(line, None, "the encoding that the texts are in after from, such as windows-1251");
        };
        if let Some(word) = rest.get(1).filter(|word| !is(word, "always")) {
            return self.needs(line, Some(word), "nothing more, or the word always");
        }
        if let Err((text, fix)) = encodings::check(&name.text) {
            self.wrong(name.at, text, fix);
            return None;
        }
        if !to.text.eq_ignore_ascii_case("utf-8") {
            let text = format!("texts leave as UTF-8, which every browser reads, and not as {}", to.text);
            self.wrong(to.at, text, Fix::Here("utf-8".to_owned()));
            return None;
        }
        Some(Recode { from: name.text.to_ascii_lowercase(), is_always: rest.len() > 1 })
    }

    /// `includes [responses] on [in TYPE...]`, or `includes off`
    fn includes(&mut self, line: &Line) -> Option<Includes> {
        let is = |word: &Word, text: &str| word.text == text && !word.quoted;
        let words = &line.words[1..];
        let of_apps = words.first().is_some_and(|word| is(word, "responses"));
        let types = match &words[usize::from(of_apps)..] {
            [word] if !of_apps && is(word, "off") => return None,
            [word] if is(word, "on") => vec!["text/html".to_owned()],
            [on, word, types @ ..] if is(on, "on") && is(word, "in") && !types.is_empty() => {
                if let Some(word) = types.iter().find(|word| word.text != "*" && !word.text.contains('/')) {
                    return self.needs(line, Some(word), "types like text/html after in, or * for all").unwrap_or_default();
                }
                types.iter().map(|word| word.text.to_lowercase()).collect()
            }
            rest => {
                let what = "on or off, or the words responses on, and after them nothing or in and types like text/xml";
                return self.needs(line, rest.iter().find(|word| !is(word, "on")), what).unwrap_or_default();
            }
        };
        Some(Includes { of_apps, types })
    }

    /// `webdav on|METHOD... [mode 660] [parents] [keep 1]`, or `webdav off`
    fn webdav(&mut self, line: &Line) -> Option<Drive> {
        let mut words = line.words[1..].iter().peekable();
        let mut drive = Drive { at: line.at(), methods: 0, mode: None, makes_parents: false, keeps: 0 };
        if let Some(word) = words.next_if(|word| matches!(&*word.text, "on" | "off")) {
            if word.text == "off" && words.peek().is_none() {
                return None;
            }
            drive.methods = (1 << Drive::METHODS.len()) - 1;
        }
        while let Some(word) = words.next() {
            let method = Drive::METHODS.iter().position(|name| *name == word.text);
            match (&*word.text, method) {
                (_, Some(at)) => drive.methods |= 1 << at,
                ("parents", _) => drive.makes_parents = true,
                ("keep", _) => match words.next().and_then(|word| word.text.parse().ok()) {
                    Some(levels) => drive.keeps = levels,
                    None => return self.needs(line, Some(word), "a number of levels behind it, such as keep 1"),
                },
                ("mode", _) => {
                    let rights = words.next().and_then(|word| u32::from_str_radix(&word.text, 8).ok()).filter(|mode| mode & !0o666 == 0);
                    match rights {
                        Some(mode) => drive.mode = Some(mode | 0o600),
                        None => return self.needs(line, Some(word), "rights of files behind it, such as mode 640 or mode 664"),
                    }
                }
                _ => {
                    return self.needs(line, Some(word), "on, off, or methods like PUT DELETE MKCOL, and then mode 660, parents or keep 1");
                }
            }
        }
        if drive.methods == 0 {
            return self.needs(line, None, "on, off, or methods like PUT DELETE MKCOL");
        }
        Some(drive)
    }

    /// A folder that opens as a drive asks who somebody is, and nothing that lies there runs as a program.
    fn look_at_drives(&mut self, site: &Site) {
        if self.trial {
            return;
        }
        let mut all = Vec::new();
        find_drives(&site.area, b"/", None, &mut all);
        site.named.values().for_each(|area| find_drives(area, b"/", None, &mut all));
        let is_folder = |area: &Area| area.answer == Answer::Files && area.settings.root.as_ref().is_some_and(|root| !root.is_file);
        let block = || Fix::Do("Give the path a block of its own, such as /files/private/* { login ... }.".to_owned());
        let around = "a program gets around this condition: it can bring a file here from another path, or work with the folder above";
        let steps = [&site.steps, &site.area.steps];
        let open: Vec<_> = all.iter().filter(|(area, ..)| is_folder(area)).map(|(_, path, ..)| path).collect();
        if let Some(at) = open.iter().find_map(|path| steps.iter().find_map(|steps| judged_path(&site.area, steps, path))) {
            return self.wrong(at, around, block());
        }
        for (area, path, drive, is_own) in &all {
            let (area, is_own) = (*area, *is_own);
            let scripts = site.find(&[&path[..], b"x.php"].concat());
            let (text, fix) = if !is_folder(area) {
                if !is_own || all.iter().any(|(other, _, found, _)| found.at == drive.at && is_folder(other)) {
                    continue;
                }
                (
                    "there is no folder here that could open as a drive",
                    Fix::Add("to this block".to_owned(), "files /var/www/share".to_owned()),
                )
            } else if scripts.answer.fcgi().is_some() && scripts.settings.root == area.settings.root {
                let cure = "Give the drive a block and a folder of its own: /files/* { files /var/www/share  login ...  webdav on }";
                (
                    "whoever may change files here could run programs of their own, because PHP runs what lies there",
                    Fix::Do(cure.to_owned()),
                )
            } else if let Some(at) = judged_path(area, &area.steps, path) {
                self.wrong(at, around, block());
                continue;
            } else if area.settings.root.as_ref().is_some_and(|root| root.root.reads_path()) {
                let text = "programs could move files into the wrong folder, because the folder here depends on the path of the request";
                (text, Fix::Do("Give each folder a block of its own. {user} is fine: every login then has a folder of its own.".to_owned()))
            } else if let Some(file) = area.settings.login.as_ref().and_then(Login::file).filter(|file| lies_in(file, area)) {
                let text = format!("whoever may change files here could change who gets in, because {} is one of them", file.display());
                self.wrong(drive.at, text, Fix::Do("Move that file to another folder, such as /etc/jetgate/users.".to_owned()));
                continue;
            } else if area.settings.signed.is_some() {
                let text = "a signature is good for one address, but a program with a drive also changes other files";
                (text, Fix::Do("Write \"login\" instead of \"signed\" in this block.".to_owned()))
            } else if area.settings.is_asked() || is_guarded(&area.settings, *drive) {
                continue;
            } else {
                let line = if is_own { "login /etc/jetgate/users" } else { "webdav off" };
                let text = "anybody could change the files here, because nobody is asked who they are";
                (text, Fix::Add("to this block".to_owned(), line.to_owned()))
            };
            self.wrong(if is_own { drive.at } else { area.at }, text, fix);
        }
    }

    /// `signed SIGNATURE [until TIME] of TEXT [md5] [pass]`
    fn signed(&mut self, line: &Line, settings: &mut Settings) {
        let what = "the signature in the link, the word of, and the text that is signed";
        let is = |word: Option<&&Word>, text: &str| word.is_some_and(|word| word.text == text && !word.quoted);
        let mut words = line.words[1..].iter().peekable();
        let Some(first) = words.next() else { return self.needs(line, None, what).unwrap_or_default() };
        let (mut signature, mut end) = (self.text(first), None);
        // The time may also stand behind a comma, as nginx writes it.
        if words.next_if(|word| is(Some(word), "until")).is_some() || first.comma {
            let Some(until) = words.next() else { return self.needs(line, None, "a time after until").unwrap_or_default() };
            signature.0.push(fixed(","));
            let time = self.text(until);
            end = Some((until, time.clone()));
            signature.0.extend(time.0);
        }
        if !is(words.peek(), "of") {
            return self.needs(line, words.next(), what).unwrap_or_default();
        }
        let Some(text) = words.nth(1) else { return self.needs(line, None, what).unwrap_or_default() };
        let mut signed = Signed { signature, of: self.text(text), is_md5: false, lets_pass: false };
        // Whoever finds the time in the signature signs what stands there.
        let is_covered = |value: &Value| signed.of.values().any(|own| own == value || *own == Value::SignedUntil);
        if let Some((until, _)) = end.filter(|(_, time)| !time.values().all(is_covered)) {
            let why = "the signature says nothing about this time, so anybody can write a later one into the link";
            let fix = format!(
                "Sign the time too, as in: of \"{}{{path}} my-secret\". The program that makes the links has to do the same.",
                until.text
            );
            self.careless(until.at, why, Fix::Do(fix));
        }
        for word in words {
            match &*word.text {
                "md5" => signed.is_md5 = true,
                "sha256" => signed.is_md5 = false,
                "pass" => signed.lets_pass = true,
                _ => return self.needs(line, Some(word), "nothing more, or one of sha256, md5 and pass").unwrap_or_default(),
            }
        }
        settings.signed = Some(signed);
        settings.lines.signed = Some(line.at());
    }

    fn header(&mut self, line: &Line, settings: &mut Settings) {
        let words = &line.words[1..];
        let Some(first) = words.first() else { return self.needs(line, None, "a name and a value").unwrap_or_default() };
        let (sign, name) = match first.text.strip_prefix(['+', '-']) {
            Some(name) => (first.text.as_bytes()[0], name.to_owned()),
            None => (b'=', first.text.clone()),
        };
        if !is_token(&name) {
            return self.needs(line, Some(first), "a name and a value").unwrap_or_default();
        }
        // `ok` at the end: not with errors.
        let is_ok_only = words.len() > 2 && words.last().is_some_and(|word| word.text == "ok" && !word.quoted);
        let values = &words[1..words.len() - usize::from(is_ok_only)];
        let change = match (sign, values.is_empty()) {
            (b'-', true) => Change::Remove,
            (b'+', false) => Change::Add(self.joined(values)),
            (b'=', false) => Change::Set(self.joined(values)),
            _ => return self.needs(line, Some(first), "a name and a value, or - and a name").unwrap_or_default(),
        };
        if sign != b'+' {
            settings.headers.retain(|known| !known.name.eq_ignore_ascii_case(&name));
        }
        settings.headers.push(HeaderLine { name, change, always: !is_ok_only });
    }

    fn errors(&mut self, line: &Line, settings: &mut Settings) {
        self.error_paths.extend(paths_of_errors(line));
        let words = &line.words[1..];
        let mut page = ErrorPage { statuses: Vec::new(), status: None, to: Text::default() };
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            if let Some(status) = status(&word.text) {
                page.statuses.push(status);
            } else if word.text == "as" {
                match rest.next().map(|word| (&*word.text, status(&word.text))) {
                    Some(("page", _)) => page.status = Some(NewStatus::OfThePage),
                    Some((_, Some(status))) => page.status = Some(NewStatus::Is(status)),
                    _ => return self.needs(line, Some(word), "a number after \"as\", or the word page").unwrap_or_default(),
                }
            } else if !page.to.is_empty() {
                return self.needs(line, Some(word), "one page, as its last word").unwrap_or_default();
            } else {
                if word.text.starts_with('@') {
                    self.called.push((word.at, word.text.clone()));
                }
                self.no_word(line, word);
                page.to = self.text(word);
            }
        }
        if page.statuses.is_empty() || page.to.is_empty() {
            return self.needs(line, None, "numbers and a page").unwrap_or_default();
        }
        // The last word on a number counts.
        for known in &mut settings.errors {
            known.statuses.retain(|status| !page.statuses.contains(status));
        }
        settings.errors.retain(|known| !known.statuses.is_empty());
        settings.errors.push(page);
    }

    fn compress(&mut self, line: &Line, settings: &mut Settings) {
        let words = &line.words[1..];
        let Compress { ready_made, learn, .. } = settings.compress;
        settings.compress = Compress { gzip: None, brotli: None, zstd: None, ready_made, learn, ..Compress::default() };
        let compress = &mut settings.compress;
        let mut at = 0;
        while let Some(word) = words.get(at) {
            at += 1;
            let level = words.get(at).and_then(|word| word.text.parse::<u8>().ok());
            match &*word.text {
                "off" if words.len() == 1 => return,
                "on" if words.len() == 1 => {
                    let Compress { gzip, brotli, zstd, .. } = Compress::default();
                    (compress.gzip, compress.brotli, compress.zstd) = (gzip, brotli, zstd);
                    return;
                }
                "gzip" => compress.gzip = Some(level.unwrap_or(5).clamp(1, 9)),
                "brotli" => compress.brotli = Some(level.unwrap_or(5).min(11)),
                "zstd" => compress.zstd = Some(level.unwrap_or(3).clamp(1, 19)),
                "over" => {
                    let Some(least) = words.get(at).and_then(|word| size(&word.text)) else {
                        return self.needs(line, Some(word), "a size after \"over\"").unwrap_or_default();
                    };
                    compress.least = least as usize;
                    at += 1;
                    continue;
                }
                "types" => {
                    compress.types = words[at..].iter().map(|word| word.text.to_lowercase()).collect();
                    break;
                }
                _ => return self.needs(line, Some(word), "gzip, brotli, zstd, over, types, on or off").unwrap_or_default(),
            }
            at += usize::from(level.is_some());
        }
        let compress = &mut settings.compress;
        if compress.gzip.is_none() && compress.brotli.is_none() && compress.zstd.is_none() {
            let Compress { gzip, brotli, zstd, .. } = Compress::default();
            (compress.gzip, compress.brotli, compress.zstd) = (gzip, brotli, zstd);
        }
    }

    fn nets(&mut self, line: &Line, word: &Word, each: &mut dyn FnMut(Option<Net>)) {
        match &*word.text {
            "all" => each(None),
            "private" => PRIVATE.iter().filter_map(|text| net(text)).for_each(|net| each(Some(net))),
            // Whoever comes over a socket of this machine.
            "unix:" => each(net("127.0.0.0/8")),
            text => match net(text) {
                Some(net) => each(Some(net)),
                None => self.needs(line, Some(word), "addresses like 10.0.0.0/8, or all, or private").unwrap_or_default(),
            },
        }
    }

    fn access(&mut self, line: &Line, allow: bool, rules: &mut Access) {
        if line.words.len() < 2 {
            return self.needs(line, None, "addresses like 10.0.0.0/8, or all, or private").unwrap_or_default();
        }
        if leaves_open(line) {
            return;
        }
        for word in &line.words[1..] {
            self.nets(line, word, &mut |net| rules.push((allow, net, Written(line.at()))));
        }
    }

    /// `limit 20/s per client burst 40 wait 10 as api`, `limit 10 connections per client`, `limit 5/m per client for 401 403`
    fn limit(&mut self, line: &Line, settings: &mut Settings) {
        let words = &line.words[1..];
        let what = words.first().and_then(|word| rate(&word.text));
        let many = words.first().and_then(|word| word.text.parse::<u32>().ok());
        let (rate, burst, mut at) = match (what, many, words.get(1).map(|word| &*word.text)) {
            (Some((rate, burst)), ..) => (Some(rate), burst, 1),
            (None, Some(many), Some("connections" | "connection")) => (None, many, 2),
            _ => return self.needs(line, words.first(), "how often, like 20/s, or how many connections").unwrap_or_default(),
        };
        let mut limit = Limit { counter: 0, burst, waiting: 0, statuses: Vec::new(), at: Written(line.at()) };
        // With IPv6 a visitor has a whole network of addresses, and could come from another one each time.
        let mut key = Text::from(Value::ClientNetwork);
        let (mut name, mut waits) = (None, None);
        while let Some(word) = words.get(at) {
            let next = words.get(at + 1);
            let number = next.and_then(|word| word.text.parse::<u32>().ok());
            at += 2;
            match (&*word.text, next, number) {
                ("per", Some(next), _) if next.text == "client" => {}
                ("per", Some(next), _) => {
                    let fix = "Write \"per client\", or a value as in: per {header.x-api-key}. If one limit for all is meant, put the text in quotes.";
                    self.may_read_form = true;
                    key = self.key(next, "visitors, so they would share one limit", fix);
                    self.may_read_form = false;
                    if key.values().filter(|value| matches!(value, Value::Form(_))).count() > 1 {
                        let text = "a limit can count by one field of the form, and this names several";
                        return self.wrong(next.at, text, Fix::Do("Write a line of its own for each field.".to_owned()));
                    }
                }
                ("burst", _, Some(number)) if rate.is_some() => limit.burst = number,
                ("wait", _, Some(number)) if rate.is_some() => (limit.waiting, waits) = (number, Some(at - 2)),
                ("as", Some(next), _) => name = Some(next.text.clone()),
                ("for", ..) if rate.is_some() => {
                    at -= 1;
                    let before = limit.statuses.len();
                    while let Some(range) = words.get(at).and_then(|word| statuses(&word.text)) {
                        limit.statuses.push(range);
                        at += 1;
                    }
                    if limit.statuses.len() == before {
                        let what = "the numbers of the answers that count behind \"for\", like 401 403";
                        return self.needs(line, Some(next.unwrap_or(word)), what).unwrap_or_default();
                    }
                }
                _ if rate.is_some() => return self.needs(line, Some(word), "per, for, burst, wait or as").unwrap_or_default(),
                _ => return self.needs(line, Some(word), "per or as, because it counts connections").unwrap_or_default(),
            }
        }
        if let (Some(place), false) = (waits, limit.statuses.is_empty()) {
            let mut right = line.words.clone();
            let at = right.drain(place + 1..place + 3).next().map_or(line.at(), |word| word.at);
            let text =
                "\"wait\" does not go with \"for\". Nobody knows before the answer whether a request counts, so none can wait for its turn";
            return self.wrong(at, text, Fix::Line(as_written(&right, false)));
        }
        limit.waiting = limit.waiting.min(limit.burst);
        let At { file, line: number, column, .. } = line.at();
        let name = name.unwrap_or_else(|| format!("line {file}:{number}:{column}"));
        let counter = Counter { name, key, rate, burst: limit.burst };
        let next = self.config.counters.len();
        limit.counter = self.config.counters.iter().position(|known| known.name == counter.name).unwrap_or(next);
        if limit.counter == next {
            self.config.counters.push(counter);
        } else if !self.config.counters[limit.counter].is_like(&counter) {
            let mut words = line.words.clone();
            if let Some(name) = words.last_mut() {
                name.text.push_str("-2");
            }
            let text = format!("another limit is called \"{}\" and counts something else", counter.name);
            return self.wrong(line.at(), text, Fix::Line(as_written(&words, false)));
        }
        let known = &mut self.config.counters[limit.counter];
        known.burst = known.burst.max(limit.burst);
        settings.limits.push(limit);
    }

    fn retry(&mut self, line: &Line, settings: &mut Settings) {
        let words = &line.words[1..];
        let mut retry = Retry { on_failure: false, on_timeout: false, ..Retry::default() };
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match &*word.text {
                "off" => {}
                "failure" => retry.on_failure = true,
                "timeout" => retry.on_timeout = true,
                "unsafe" => retry.unsafe_too = true,
                "tries" => match rest.next().and_then(|word| word.text.parse().ok()) {
                    Some(tries) => retry.tries = tries,
                    None => return self.needs(line, Some(word), "a number after \"tries\"").unwrap_or_default(),
                },
                "within" => match rest.next().and_then(|word| time(&word.text)) {
                    Some(time) => retry.time = time,
                    None => return self.needs(line, Some(word), "a time after \"within\"").unwrap_or_default(),
                },
                text => match status(text) {
                    Some(status) => retry.statuses.push(status),
                    None => {
                        let what = "off, or some of failure, timeout, unsafe, tries 2, within 10s and numbers like 502";
                        return self.needs(line, Some(word), what).unwrap_or_default();
                    }
                },
            }
        }
        settings.retry = retry;
    }

    fn cache(&mut self, line: &Line, settings: &mut Settings) {
        let words = &line.words[1..];
        let first = words.first();
        let is_off = first.is_some_and(|word| matches!(&*word.text, "off" | "none"));
        let cache = &mut settings.cache;
        match line.name() {
            "cache" if is_off => cache.store = None,
            "cache" => {
                let mut statuses = Vec::new();
                let has_one = cache.store.is_some();
                let mut store = None;
                let mut rest = words.iter();
                while let Some(word) = rest.next() {
                    if word.text == "in" {
                        let Some(name) = rest.next() else {
                            return self.needs(line, Some(word), "the name of a store").unwrap_or_default();
                        };
                        store = self.store(name);
                        if store.is_none() {
                            return;
                        }
                    } else if let Some(status) = status(&word.text) {
                        statuses.push(status);
                    } else if word.text == "any" {
                        statuses.push(0);
                    } else if let Some(time) = time(&word.text) {
                        let statuses = std::mem::take(&mut statuses);
                        settings.cache.times.retain(|(known, _)| *known != statuses);
                        settings.cache.times.push((statuses, time));
                    } else {
                        return self.needs(line, Some(word), "a time, off, or in and the name of a store").unwrap_or_default();
                    }
                }
                if store.is_none() && !has_one {
                    store = Some(self.usual_store());
                }
                settings.cache.store = store.or(settings.cache.store);
            }
            "cache-purge" if is_off => cache.purge = None,
            "cache-purge" => {
                let mut purge = Purge { from: Vec::new(), when: Vec::new(), missing: 200 };
                let mut part = "";
                for word in words {
                    match (part, &*word.text) {
                        (_, start @ ("from" | "if" | "or")) => part = start,
                        ("from", _) => self.nets(line, word, &mut |net| purge.from.push(net)),
                        ("if", _) => purge.when.push(self.text(word)),
                        ("or", text) if status(text).is_some() => purge.missing = status(text).unwrap_or(200),
                        _ => return self.needs(line, Some(word), "from and addresses, or nothing more").unwrap_or_default(),
                    }
                }
                if purge.from.is_empty() && purge.when.is_empty() {
                    // Whoever is on this machine.
                    purge.from.extend(["127.0.0.0/8", "::1"].iter().filter_map(|text| net(text)).map(Some));
                }
                settings.cache.purge = Some(purge);
            }
            "cache-key" => match first {
                Some(word) => {
                    let fix = "Write values, as in: cache-key {host}{uri}.";
                    settings.cache.key = Some(self.key(word, "pages, so they would all get the same answer", fix));
                }
                None => self.needs(line, None, "a text").unwrap_or_default(),
            },
            "cache-private" if is_off => (cache.skip, cache.leave_out) = (Vec::new(), Vec::new()),
            "cache-private" => {
                let texts = self.texts(words);
                settings.cache.skip.extend_from_slice(&texts);
                settings.cache.leave_out.extend(texts);
            }
            "cache-skip" if is_off => cache.skip.clear(),
            "cache-skip" => {
                let texts = self.texts(words);
                settings.cache.skip.extend(texts);
            }
            "cache-leave-out" if is_off => cache.leave_out.clear(),
            "cache-leave-out" => {
                let texts = self.texts(words);
                settings.cache.leave_out.extend(texts);
            }
            "cache-stale" => {
                cache.stale.clear();
                for word in words.iter().filter(|_| !is_off) {
                    settings.cache.stale.push(match (&*word.text, status(&word.text)) {
                        ("failure", _) => Stale::Failure,
                        ("timeout", _) => Stale::Timeout,
                        ("updating", _) => Stale::Updating,
                        (_, Some(status)) => Stale::Status(status),
                        _ => return self.needs(line, Some(word), "off, or some of failure, timeout, updating and 500").unwrap_or_default(),
                    });
                }
            }
            "cache-together" if is_off => cache.together = None,
            "cache-together" => {
                let time = self.time_of(line, first);
                settings.cache.together = Some(time);
            }
            "cache-ignore" if is_off => cache.ignore.clear(),
            "cache-ignore" => cache.ignore.extend(words.iter().map(|word| word.text.to_lowercase())),
            "cache-parts" if is_off => cache.parts = None,
            "cache-parts" => match first.map(|word| (word, size(&word.text))) {
                Some((word, _)) if word.text == "on" => cache.parts = Some(1 << 20),
                Some((_, Some(size))) if size >= SMALLEST_PART => cache.parts = Some(size),
                _ => self.needs(line, first, "on, off, or a size from 64KB").unwrap_or_default(),
            },
            "cache-uses" => match first.and_then(|word| word.text.parse().ok()) {
                Some(uses) => cache.uses = uses,
                None => self.needs(line, first, "a number").unwrap_or_default(),
            },
            _ => self.unknown(line, words::names()),
        }
    }

    /// The store with this name.
    fn store(&mut self, name: &Word) -> Option<usize> {
        let found = self.config.caches.iter().position(|known| known.name == name.text);
        if found.is_some() || name.text == USUAL_STORE {
            return found.or_else(|| Some(self.usual_store()));
        }
        let near = nearest(&name.text, self.config.caches.iter().map(|store| &*store.name));
        let fix = near_or(near, Fix::Add("above the sites".to_owned(), format!("cache-store {} 1GB", name.text)));
        self.wrong(name.at, format!("there is no cache-store \"{}\"", name.text), fix);
        None
    }

    /// `cache-store NAME SIZE disk FOLDER SIZE idle TIME`
    fn cache_store(&mut self, line: &Line, name: &Word) {
        let mut store = CacheStore { name: name.text.clone(), size: 0, idle: USUAL_IDLE, disk: None, has_forms: false };
        let mut rest = line.words.get(3..).unwrap_or_default();
        while !rest.is_empty() {
            rest = match rest {
                [word, idle, rest @ ..] if word.text == "idle" && time(&idle.text).is_some() => {
                    store.idle = time(&idle.text).unwrap_or(USUAL_IDLE);
                    rest
                }
                [word, folder, bytes, rest @ ..] if word.text == "disk" && size(&bytes.text).is_some() => {
                    let folder = self.file(folder);
                    store.disk = size(&bytes.text).map(|size| CacheDisk { folder, size });
                    rest
                }
                _ => {
                    let needed = "nothing more, or disk with a folder and a size, or idle and a time";
                    return self.needs(line, rest.first(), needed).unwrap_or_default();
                }
            };
        }
        let Some(size) = line.words.get(2).and_then(|word| size(&word.text)) else {
            return self.needs(line, line.words.get(2), "a name and a size").unwrap_or_default();
        };
        store.size = size;
        self.config.caches.retain(|known| known.name != name.text);
        let folder = |store: &CacheStore| store.disk.as_ref().map(|disk| disk.folder.clone());
        let own = folder(&store);
        if let Some(other) = self.config.caches.iter().find(|known| own.is_some() && folder(known) == own) {
            let text = format!("the cache-store \"{}\" has this folder already", other.name);
            self.wrong(line.at(), text, Fix::Do("Give each cache-store a folder of its own.".to_owned()));
        }
        self.config.caches.push(store);
    }

    /// The store of all who name none. It is there once somebody wants it.
    fn usual_store(&mut self) -> usize {
        let size = self.config.memory.map_or(u64::MAX, |most| most / 4).min(256 << 20);
        let caches = &mut self.config.caches;
        caches.iter().position(|known| known.name == USUAL_STORE).unwrap_or_else(|| {
            caches.push(CacheStore { name: USUAL_STORE.to_owned(), size, idle: USUAL_IDLE, disk: None, has_forms: false });
            caches.len() - 1
        })
    }

    /// The caches are full most of the time. If nothing were left beside them, nobody would get in.
    fn leave_memory(&mut self) {
        let megabytes = |size: u64| size.div_ceil(1 << 20);
        let caches = self.config.caches.iter().fold(0_u64, |sum, store| sum.saturating_add(store.size));
        let needed = caches.saturating_add(LEAST_MEMORY);
        if self.config.memory.is_some_and(|most| most < needed) {
            let text = format!("the caches may use {} MB, and at least 64 MB more are needed for visitors", megabytes(caches));
            self.wrong(self.memory, text, Fix::Line(format!("memory {}M", megabytes(needed.saturating_add(caches / 4)))));
        }
    }

    /// `purge STORE KEY or 404`
    fn take_out(&mut self, line: &Line) -> Option<TakeOut> {
        let (Some(name), Some(key)) = (line.words.get(1), line.words.get(2)) else {
            return self.needs(line, None, "the name of a cache-store and a key");
        };
        let missing = match &line.words[3..] {
            [] => 200,
            [or, number] if or.text == "or" && status(&number.text).is_some() => status(&number.text)?,
            [more, ..] => return self.needs(line, Some(more), "nothing more, or the word or and a number like 404"),
        };
        Some(TakeOut { store: self.store(name)?, key: self.text(key), missing })
    }

    /// Reads a line that says who answers.
    /// An application, and the path that takes the place of the block's own.
    fn app(&mut self, line: &Line, words: &[Word], head: Option<&Head>) -> Option<App> {
        let Some(first) = words.first() else { return self.needs(line, None, "an address") };
        self.same_scheme(words)?;
        let (to, tls, by) = self.target(line, words)?;
        self.ask_for(&to);
        let path = match by {
            None => None,
            Some(by) if by.contains('{') => Some(NewPath::Whole(self.text(&Word { text: by, ..first.clone() }))),
            Some(by) => match head.and_then(Head::path) {
                Some(path) => Some(NewPath::Start { skip: path.len(), by }),
                None if matches!(head, Some(Head::Pattern(_) | Head::Named(_))) => {
                    let bare = first.text.strip_suffix(&*by).unwrap_or(&first.text).to_owned();
                    let text = "no path can stand behind the address here, because nobody knows which part of a pattern it replaces";
                    self.wrong(first.at, text, Fix::Here(bare));
                    return None;
                }
                None => Some(NewPath::Start { skip: 1, by }),
            },
        };
        let speaks = if is_http2(&first.text) { Speaks::Http2 } else { Speaks::Http };
        Some(App { to, tls, path, speaks })
    }

    /// Addresses in which visitors choose the machine or the port. What a name stands for is only known once all lines are read.
    fn look_at_addresses(&mut self) {
        let mut led = std::mem::take(&mut self.led);
        led.retain(|led| crate::led::is_open(led, &self.config, &self.found));
        led.sort_by_key(|led| led.at);
        led.dedup_by_key(|led| led.at);
        for led in led {
            let text = "visitors could reach every address of your network through this line, because they choose where it leads";
            let fix = "Write the addresses into a map, and the value of the map here. Or let the address end with a name of your own, as in \
                       {1}.internal:8080.";
            self.careless(led.at, text, Fix::Do(fix.to_owned()));
        }
    }

    /// A line that opens far more than anybody means is a mistake. The files of other servers go on as before, with a note.
    fn careless(&mut self, at: At, text: &str, fix: Fix) {
        if !self.is_translated {
            return self.wrong(at, text, fix);
        }
        if !self.trial && self.notes.iter().all(|note| note.at != at) {
            self.notes.push(Problem::note(at, text));
        }
    }

    /// Folders that hold far more than one site.
    fn whole_machine(&mut self, folder: &Word) {
        const MANY: [&str; 11] = ["/", "/etc", "/root", "/home", "/var", "/usr", "/proc", "/sys", "/dev", "/run", "/boot"];
        if folder.text.contains('{') {
            return;
        }
        let mut whole = std::path::PathBuf::new();
        for part in self.base.join(&folder.text).components() {
            match part {
                std::path::Component::ParentDir => _ = whole.pop(),
                std::path::Component::CurDir => {}
                part => whole.push(part),
            }
        }
        if MANY.iter().any(|many| whole == std::path::Path::new(many)) {
            let text = "visitors could read files of the whole machine here, not only those of a site";
            self.careless(folder.at, text, Fix::Line("files /var/www/example.com".to_owned()));
        }
    }

    /// Whoever has the file with the passwords can try them at home, as fast as they like.
    fn look_at_logins(&mut self, site: &Site) {
        if self.trial {
            return;
        }
        for area in site.areas() {
            let file = area.settings.login.as_ref().and_then(Login::file);
            // A drive has a mistake of its own for this.
            let is_open = |area: &Area| area.answer == Answer::Files && area.settings.drive.is_none();
            let shows = |file: &&std::path::Path| site.areas().iter().any(|area| is_open(area) && lies_in(file, area));
            if let Some(file) = file.filter(shows) {
                let text =
                    format!("everybody could get the file with the passwords, because {} lies in the folder of this site", file.display());
                self.careless(area.at, &text, Fix::Do("Move that file to another folder, such as /etc/jetgate/users.".to_owned()));
                return;
            }
        }
    }

    /// All addresses of a list are asked in the same way. One without a scheme is asked like the first.
    fn same_scheme(&mut self, words: &[Word]) -> Option<()> {
        let scheme = |word: &Word| word.text.split_once("://").map(|(scheme, _)| scheme.to_owned());
        let first = words.first()?;
        let asked = scheme(first).unwrap_or_else(|| "http".to_owned());
        for other in items(words).skip(1).filter_map(|words| words.first()) {
            let differs = scheme(other).is_some_and(|own| own != asked);
            if differs && (is_http2(&first.text) || is_http2(&other.text)) {
                let bare = other.text.split_once("://").map_or("", |(_, rest)| rest);
                let text = format!("all addresses of a list are asked in the same way, and the first one is asked with {asked}://");
                self.wrong(other.at, text, Fix::Here(format!("{asked}://{bare}")));
                return None;
            }
        }
        Some(())
    }

    /// An application that speaks gRPC. Its address is read like any other.
    fn grpc(&mut self, line: &Line, words: &[Word]) -> Option<App> {
        self.same_scheme(words)?;
        let mut plain = words.to_vec();
        // This is as long as before, so marks stay in their places.
        plain[0].text.replace_range(..4, "http");
        let (to, tls, path) = self.target(line, &plain)?;
        self.ask_for(&to);
        if let Some(path) = path {
            let first = &words[0];
            let bare = first.text.strip_suffix(&*path).unwrap_or(&first.text).trim_end_matches(':').to_owned();
            let text = "no path can stand behind the address here, because the path of a call names its service and method";
            self.wrong(first.at, text, Fix::Here(bare));
            return None;
        }
        Some(App { to, tls, path: None, speaks: Speaks::Grpc })
    }

    /// Finds the lines of a block that mean nothing to its application, because it speaks FastCGI or gRPC.
    fn beside_app(&mut self, lines: &[&Line]) {
        let has = |names: &[&str]| lines.iter().any(|line| names.contains(&line.name()));
        let dialect = lines.iter().find_map(|line| Dialect::of(line.name()));
        if let Some(dialect) = dialect.filter(|_| !has(&["app"])) {
            for line in lines.iter().filter(|line| line.name() == "app-proxy" && line.words.iter().all(|word| word.text != "off")) {
                let text = match dialect {
                    Dialect::Memcached => "memcached does not know the PROXY protocol".to_owned(),
                    _ => format!(
                        "a program behind {} gets the address of the visitor as REMOTE_ADDR, and does not know the PROXY protocol",
                        dialect.name()
                    ),
                };
                self.wrong(line.at(), text, Fix::Do("Take this line out.".to_owned()));
            }
        }
        if !lines.iter().any(|line| line.name() == "app" && line.words.iter().any(|word| is_grpc(&word.text))) {
            return;
        }
        let out = || Fix::Do("Take this line out.".to_owned());
        for line in lines {
            let (text, fix) = match line.name() {
                "files" | "file" => {
                    let own = format!("/path/* {}", as_written(&line.words, line.block.is_some()));
                    ("a call with gRPC never asks for a file, so files need a path of their own", Fix::Line(own))
                }
                "cache" => ("an answer over gRPC belongs to one call and cannot be stored", out()),
                "copy" => ("a call with gRPC cannot be copied, because both sides speak at the same time", out()),
                "buffer" => ("gRPC passes every message on at once, so nothing is held back here", out()),
                _ => continue,
            };
            self.wrong(line.at(), text, fix);
        }
    }

    fn ask_for(&mut self, to: &To) {
        match to {
            To::Group(number) => self.asked.extend([*number]),
            // Any of them may be meant.
            To::Text(_) => self.asked.extend(0..self.config.groups.len()),
        }
    }

    /// Reads which tokens let a visitor in. A file with keys is read at once, so that a broken one is found before
    /// somebody needs it.
    fn token(&mut self, line: &Line) -> Option<Token> {
        /// The status of a line like `need {is_member} status 401`, which wants a text that is not empty and not `0`.
        fn status(words: &[Word]) -> Option<u16> {
            match words {
                [text] if text.text.contains('{') => Some(403),
                [text, status, number] if text.text.contains('{') && status.text == "status" => {
                    number.text.parse().ok().filter(|number| matches!(number, 401 | 403))
                }
                _ => None,
            }
        }
        /// What each line of the block says, and how it is right.
        const RIGHT: [(&str, &str, &str); 8] = [
            ("issuer", "names who makes the tokens, as in their claim iss", "issuer https://accounts.example.com"),
            ("audience", "names whom the tokens are for, as in their claim aud", "audience shop-api"),
            ("need", "names a claim, and the values that are good", "need role admin editor"),
            ("from", "says where the token stands: cookie or header, and a name", "from cookie session"),
            ("leeway", "says how far the clocks may be apart", "leeway 30s"),
            ("title", "names what the tokens are for, as the visitor is told", "title \"Members only\""),
            ("without-end", "stands alone", "without-end"),
            ("keys", "names one address, where the issuer publishes its keys", "keys https://accounts.example.com/keys.json"),
        ];
        let [source] = &line.words[1..] else {
            return self.needs(line, line.words.get(2), "a file with keys, or the address of who makes the tokens");
        };
        let (mut wanted, mut needs, mut from, mut set) = (tokens::Wanted::default(), Vec::new(), Carrier::Bearer, None);
        let (mut must, mut title, mut is_any) = (Vec::new(), None, false);
        let texts = |words: &[Word]| words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
        for line in line.block.iter().flatten() {
            match (line.name(), &line.words[1..]) {
                ("issuer", [word]) if word.text == "any" => is_any = true,
                ("issuer", words @ [_, ..]) => wanted.issuers.extend(texts(words)),
                ("audience", words @ [_, ..]) => wanted.audiences.extend(texts(words)),
                ("need", words @ [text, ..]) if status(words).is_some() => must.push((self.text(text), status(words).unwrap_or(403))),
                ("need", [claim, values @ ..]) if !values.is_empty() && !claim.text.contains('{') => {
                    needs.push((claim.text.clone(), texts(values)))
                }
                ("from", [text]) if text.text.contains('{') => {
                    // A request can have two different cookies, headers or fields of one name. A text would only say the first.
                    let name = text.text.strip_prefix('{').and_then(|text| text.strip_suffix('}')).filter(|name| !name.contains('}'));
                    from = match name.and_then(|name| crate::value::value(name, &|_| None)) {
                        Some(Value::Cookie(name)) => Carrier::Cookie(name),
                        Some(Value::Field(name)) => Carrier::Query(name),
                        Some(Value::Header(name)) if name == "authorization" => Carrier::Bearer,
                        Some(Value::Header(name)) => Carrier::Header(name),
                        _ => Carrier::Text(self.text(text)),
                    };
                }
                ("from", [kind, name]) if kind.text == "cookie" => from = Carrier::Cookie(name.text.clone()),
                ("from", [kind, name]) if kind.text == "header" && is_token(&name.text) => {
                    let is_usual = name.text.eq_ignore_ascii_case("authorization");
                    from = if is_usual { Carrier::Bearer } else { Carrier::Header(name.text.clone()) };
                }
                ("leeway", [word]) if time(&word.text).is_some() => wanted.leeway = time(&word.text).unwrap_or_default().as_secs(),
                ("without-end", []) => wanted.may_lack_end = true,
                ("title", [text]) => title = Some(self.text(text)),
                ("keys", [word]) if set.is_none() => set = Some(word),
                (name, _) => {
                    let names =
                        "this block says which tokens are good, with issuer, audience, need, from, leeway, title, keys and without-end";
                    let known = RIGHT.iter().find(|(known, ..)| *known == name);
                    let text = known.map_or_else(|| names.to_owned(), |(_, says, _)| format!("\"{name}\" {says}"));
                    self.wrong(line.at(), text, Fix::Line(known.unwrap_or(&RIGHT[2]).2.to_owned()));
                }
            }
        }
        if source.text.contains("://") {
            let names = if wanted.issuers.is_empty() { vec![source.text.clone()] } else { wanted.issuers.clone() };
            if !is_any {
                wanted.issuers.clone_from(&names);
            }
            // Many applications share an issuer, such as that of a company or of everybody with an account there.
            if wanted.audiences.is_empty() && needs.is_empty() && must.is_empty() {
                let how = if self.alone { "Check $jwt_claim_aud with a map and auth_jwt_require" } else { "Name yours with \"audience\"" };
                let text = format!("tokens that this issuer has made for other applications get in too. {how}");
                self.notes.push(Problem::note(line.at(), text));
            }
            let keys = set.map(|word| word.text.clone());
            let keys = TokenKeys::Issuer(tokens::issuer::Place { address: source.text.clone(), names, keys });
            return self.is_issuer(source, set).then(|| Token { at: line.at(), keys, wanted, needs, must, from, title });
        }
        if let Some(set) = set {
            let fix = "Leave this line out, or name the issuer of the tokens instead of the file.";
            self.wrong(set.at, format!("the keys come from {} already", source.text), Fix::Do(fix.to_owned()));
            return None;
        }
        if self.trial {
            return None;
        }
        // Keys of tokens may be shared secrets.
        let file = self.secret(source);
        let path = self.base.join(file);
        let keys = match named::read(&path) {
            Ok(text) => tokens::Keys::read(&text).map_err(|why| {
                let fix = "Save the key set (JWKS) that the issuer of the tokens publishes into this file.";
                Problem::new(source.at, format!("the keys in {} cannot be used: {why}", path.display()), Fix::Do(fix.to_owned()))
            }),
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => Err(no_file(&self.base, source)),
            Err(why) => Err(cannot_read(source.at, &path, why.to_string())),
        };
        match keys {
            Ok(keys) => Some(Token { at: line.at(), keys: TokenKeys::File(keys.into()), wanted, needs, must, from, title }),
            Err(problem) => {
                self.problems.push(problem);
                None
            }
        }
    }

    /// A login with its names in the configuration.
    fn users(&mut self, line: &Line) -> Option<Login> {
        const USER: &str = "user alice $2y$10$...";
        let words = &line.words[1..];
        let at = words.iter().position(|word| word.text == "for" && !word.quoted);
        let (title, names) = words.split_at(at.unwrap_or(words.len()));
        if let Some(word) = title.iter().find(|word| word.text.starts_with('/')).or(title.get(1)) {
            let fix = "Write only a title in front of the block: login \"Members only\" { user alice $2y$10$... }. For a file, leave out the block.";
            self.wrong(word.at, "a login has its names in a file or in its own block, not in both", Fix::Do(fix.to_owned()));
            return None;
        }
        // Without a name it would be everybody.
        if let [word] = names {
            self.wrong(word.at, "\"login\" needs a name after \"for\"", Fix::Do("Write the names of those who may come in after \"for\", as in: for alice bob. Without \"for\", everybody in the block may.".to_owned()));
            return None;
        }
        let mut text = String::new();
        for line in line.block.iter().flatten() {
            let is_name = |name: &str| !name.is_empty() && !name.starts_with('#') && !name.contains(|c: char| c == ':' || c.is_control());
            match &line.words[..] {
                [user, name, hash] if user.text == "user" && is_name(&name.text) => {
                    if !hash.text.starts_with(['$', '{']) || hash.text.contains([':', '\n']) {
                        let fix = format!("Write the hash that this command prints after the colon: htpasswd -nB {}", name.text);
                        self.wrong(hash.at, "this is not the hash of a password", Fix::Do(fix));
                        return None;
                    }
                    text += &format!("{}:{}\n", name.text, hash.text);
                }
                _ => {
                    self.wrong(
                        line.at(),
                        "a line in this block has \"user\", a name and the hash of a password",
                        Fix::Line(USER.to_owned()),
                    );
                    return None;
                }
            }
        }
        let realm = title.first().map_or_else(|| Text::fixed("Login"), |word| self.text(word));
        Some(Login { realm, users: Users::Here(text), names: names.iter().skip(1).map(|word| word.text.clone()).collect() })
    }

    /// Reads which provider asks the visitor, and what it has to say.
    fn sign_in(&mut self, line: &Line) -> Option<SignIn> {
        /// What each line of the block says, and how it is right.
        const RIGHT: [(&str, &str, &str); 7] = [
            ("client", "gives one name, the client ID from the provider", "client my-shop"),
            ("secret", "names the file with the secret of the client", "secret file /etc/jetgate/shop.secret"),
            ("scope", "says what the provider is asked for beside openid", "scope email profile"),
            ("for", "names a claim, and the values that are good", "for groups staff admin"),
            ("keep", "says how long a session holds", "keep 12h"),
            ("back", "names the path to which the provider sends the visitor back", "back /.jetgate/login"),
            ("key", "names the file with the key that several servers share", "key file /etc/jetgate/session.key"),
        ];
        let [issuer] = &line.words[2..] else {
            return self.needs(line, line.words.get(3), "the address of one provider after \"with\"");
        };
        self.is_provider(issuer);
        let (mut client, mut secret, mut key, mut needs) = (None, None, None, Vec::new());
        let (mut scopes, mut keep) = (vec!["openid".to_owned()], Duration::from_secs(12 * 60 * 60));
        let mut back = "/.jetgate/login".to_owned();
        for own in line.block.iter().flatten() {
            match (own.name(), &own.words[1..]) {
                ("client", [word]) if client.is_none() => client = Some(word.text.clone()),
                ("secret", [kind, path]) if kind.text == "file" => secret = Some(self.secret(path)),
                ("key", [kind, path]) if kind.text == "file" => key = Some(self.secret(path)),
                // The message shows the line above: messages go to the journal, and the secret would go with them.
                (name, [kind, ..]) if (name.contains("secret") || name == "key") && kind.text != "file" => {
                    let (what, right) =
                        if name == "key" { ("key of the sessions", RIGHT[6].2) } else { ("secret of the client", RIGHT[1].2) };
                    let text = format!("the {what} stands in this block, and a configuration is read by many");
                    self.wrong(line.at(), text, Fix::Do(format!("Save it in a file of its own, and write: {right}")));
                }
                // All of them may also stand in one text.
                ("scope", words @ [_, ..]) => {
                    for scope in words.iter().flat_map(|word| word.text.split_whitespace()) {
                        if scopes.iter().all(|known| known != scope) {
                            scopes.push(scope.to_owned());
                        }
                    }
                }
                ("for", [claim, values @ ..]) if !values.is_empty() && !claim.text.contains('{') => {
                    needs.push((claim.text.clone(), values.iter().map(|word| word.text.clone()).collect()));
                }
                ("keep", [word]) if time(&word.text).is_some_and(|time| time.is_zero()) => {
                    self.wrong(word.at, "a session that ends at once would let nobody in", Fix::Here("12h".to_owned()));
                }
                ("keep", [word]) if time(&word.text).is_some() => keep = time(&word.text).unwrap_or(keep),
                ("back", [path]) if path.text.starts_with('/') && !path.text.contains(['?', '#', '{']) => back.clone_from(&path.text),
                ("back", [path]) => {
                    let after =
                        path.text.split_once("://").map_or(&*path.text, |(_, rest)| rest.split_once('/').map_or("", |(_, path)| path));
                    let after = after.trim_start_matches('/').split(['?', '#', '{']).next().filter(|after| !after.is_empty());
                    let text = "the way back is a path of this website: it begins with \"/\" and has no query";
                    self.wrong(path.at, text, Fix::Here(format!("/{}", after.unwrap_or(".jetgate/login"))));
                }
                (name, _) => {
                    let known = RIGHT.iter().find(|(known, ..)| *known == name);
                    let near = nearest(name, RIGHT.iter().map(|(known, ..)| *known));
                    let right = known.or_else(|| RIGHT.iter().find(|(known, ..)| near == Some(known)));
                    let all = "this block says how visitors log in, with client, secret, scope, for, keep, back and key";
                    let out = "Take this line out. What holds for the website stands outside of this block.";
                    let text = known.map_or_else(|| all.to_owned(), |(_, says, _)| format!("\"{name}\" {says}"));
                    let fix = right.map_or_else(|| Fix::Do(out.to_owned()), |(.., right)| Fix::Line((*right).to_owned()));
                    self.wrong(own.at(), text, fix);
                }
            }
        }
        let Some(client) = client else {
            // A line that says it wrongly has its message already.
            if line.block.iter().flatten().all(|own| own.name() != "client") {
                let fix = match line.block {
                    Some(_) => Fix::Add("to its block".to_owned(), format!("    {}", RIGHT[0].2)),
                    None => Fix::Line(format!("{} {{\n    {}\n}}", as_written(&line.words, false), RIGHT[0].2)),
                };
                self.wrong(line.at(), "this login needs the client ID that the provider has given to this website", fix);
            }
            return None;
        };
        Some(SignIn { at: line.at(), issuer: issuer.text.clone(), client, secret, scopes, needs, keep, back, key })
    }

    /// Looks whether this can be the address of a provider.
    fn is_provider(&mut self, issuer: &Word) {
        let text = &*issuer.text;
        let front = text.split_once("/.well-known/").map(|(front, _)| front);
        let (scheme, rest) = front.unwrap_or(text).split_once("://").unwrap_or(("", front.unwrap_or(text)));
        let says = match (is_safe(text), front) {
            (true, None) => return,
            (true, Some(front)) => {
                let end = &text[front.len()..];
                self.wrong(
                    issuer.at,
                    format!("the file about a provider is found by itself, so \"{end}\" is left out"),
                    Fix::Here(front.to_owned()),
                );
                return;
            }
            (false, _) if scheme == "http" => "a provider is asked only over https, because anybody on the way could answer in its place",
            (false, _) => "a provider is named by its address, with https:// and the name of its host",
        };
        let safe = Some(format!("https://{rest}")).filter(|safe| is_safe(safe) && rest.contains('.'));
        self.wrong(issuer.at, says, Fix::Here(safe.unwrap_or_else(|| "https://accounts.example.com".to_owned())));
    }

    /// Whether keys can come from this issuer, and from the address of its key set, if the block names one.
    fn is_issuer(&mut self, issuer: &Word, set: Option<&Word>) -> bool {
        let before = self.problems.len();
        for (word, example) in [(Some(issuer), "https://accounts.example.com"), (set, "https://accounts.example.com/keys.json")] {
            let Some(word) = word.filter(|word| !is_safe(&word.text)) else { continue };
            let safe = word.text.split_once("://").map(|(_, rest)| format!("https://{rest}")).filter(|safe| is_safe(safe));
            let text = match safe {
                Some(_) => "keys come only over https, because anybody on the way could put in their own",
                None => "keys cannot come from here: this takes https and the name of a host",
            };
            self.wrong(word.at, text, Fix::Here(safe.unwrap_or_else(|| example.to_owned())));
        }
        // The issuer is asked below its address where its keys are. The address of a file would only ever get a no.
        let text = &issuer.text;
        let front = match text.split_once("/.well-known/") {
            Some((front, _)) => Some(front),
            None => text.match_indices('/').nth(2).filter(|_| text.ends_with(".json")).map(|(at, _)| &text[..at]),
        };
        if let Some(front) = front.filter(|_| self.problems.len() == before) {
            let is_about = text.ends_with("/openid-configuration");
            let right = if is_about { front.to_owned() } else { format!("{front} {{ keys {text} }}") };
            self.wrong(
                issuer.at,
                "this is a file of the issuer, and its name belongs here, as in the claim iss of its tokens",
                Fix::Here(right),
            );
        }
        self.problems.len() == before
    }

    /// Reads who is asked before a request may pass, and who gets a copy of it. Returns whether the line says so.
    fn second(&mut self, line: &Line, own: &mut Base, head: Option<&Head>) -> bool {
        let words = &line.words[1..];
        let is_off = words.first().is_some_and(|word| word.text == "off");
        match line.name() {
            "ask" if is_off => own.ask = None,
            "ask" => {
                // The question goes to one path, whatever the visitor wants.
                let who = match self.who(line, words, None) {
                    Some(Second::App(App { path: Some(NewPath::Start { by, .. }), to, tls, speaks })) => {
                        Some(Second::App(App { path: Some(NewPath::Whole(Text::fixed(&by))), to, tls, speaks }))
                    }
                    who => who,
                };
                let mut sets = Vec::new();
                for line in line.block.iter().flatten() {
                    match (line.name(), line.words.get(1)) {
                        ("set", Some(name)) if line.words.len() > 2 => {
                            sets.push((self.slot(name.text.trim_matches(['{', '}'])), self.joined(&line.words[2..])));
                        }
                        ("pass", Some(_)) if line.words[1..].iter().all(|word| is_token(&word.text)) => {
                            // What the visitor sends under these names never gets to the application, also if the answer has none.
                            for word in &line.words[1..] {
                                let name = word.text.to_ascii_lowercase();
                                let slot = self.slot(&format!("ask.{name}"));
                                sets.push((slot, Value::AppHeader(name).into()));
                                own.settings.app_headers.retain(|(known, _)| !known.eq_ignore_ascii_case(&word.text));
                                own.settings.app_headers.push((word.text.clone(), Some(Value::Slot(slot).into())));
                            }
                        }
                        _ => {
                            let fix = Fix::Line("pass Remote-User Remote-Groups".to_owned());
                            let text = "this block says what of the answer goes on: \"pass\" with names of headers, or \"set\"";
                            self.wrong(line.at(), text, fix);
                        }
                    }
                }
                own.ask = who.map(|who| (who, sets)).or(own.ask.take());
                own.settings.lines.ask = Some(line.at());
            }
            "copy" if is_off => own.copies.clear(),
            "copy" => {
                let without = [&words.get(words.len().wrapping_sub(2)), &words.last()].map(|word| word.map_or("", |word| &*word.text));
                let (words, with_body) = match without {
                    ["without", "body"] => (&words[..words.len() - 2], false),
                    _ => (words, true),
                };
                own.copies.extend(self.who(line, words, head).map(|who| (who, with_body)));
            }
            _ => return false,
        }
        true
    }

    fn who(&mut self, line: &Line, words: &[Word], head: Option<&Head>) -> Option<Second> {
        match words {
            [] => self.needs(line, None, "a path of this site, or the address of an application"),
            [path] if path.text.starts_with('/') => Some(Second::Path(self.text(path))),
            [path, more, ..] if path.text.starts_with('/') => self.needs(line, Some(more), "nothing more behind the path"),
            _ => self.app(line, words, head).map(Second::App),
        }
    }

    /// Gives an application that is asked beside another one a block of its own. It is asked in the same way.
    fn beside(&mut self, who: &Second, settings: &Settings, title: &str) -> Beside {
        let app = match who {
            Second::Path(path) => return Beside::Path(path.clone()),
            Second::App(app) => app.clone(),
        };
        // What has to come before an answer has been done for the visitor.
        let settings = Settings {
            errors: Vec::new(),
            tries: None,
            access: Vec::new(),
            login: None,
            ask: None,
            copies: Vec::new(),
            other_methods: None,
            internal: false,
            limits: Vec::new(),
            rules: None,
            cache: Cache::default(),
            logs: Vec::new(),
            ..settings.clone()
        };
        self.config.areas += 1;
        let (number, title, settings) = (self.config.areas - 1, format!("{title} beside"), Arc::new(settings));
        Beside::App(Arc::new(Area { number, block: number, title, settings, answer: Answer::App(app), ..Area::default() }))
    }

    fn answer(&mut self, line: &Line, settings: &mut Settings, head: Option<&Head>) -> Option<Answer> {
        let words = &line.words[1..];
        let first = words.first();
        match line.name() {
            "files" | "file" => {
                let Some(root) = first else { return self.needs(line, None, "a folder") };
                let is_file = line.name() == "file";
                // The part of the path that the block has named is left out. The slash stays, except after `/a*`.
                let skip = match head {
                    Some(Head::Start(path, _)) if path.ends_with('/') => path.len() - 1,
                    Some(Head::Start(path, _)) => path.len(),
                    Some(Head::Exact(path)) => path.rfind('/').unwrap_or(0),
                    _ => 0,
                };
                self.file(root);
                if !is_file {
                    self.whole_machine(root);
                }
                let is_plain = self.alone && !is_file && skip > 0 && !root.text.ends_with('/');
                let mut root = self.text(root);
                if !is_file && let Some(crate::value::Piece::Fixed(end)) = root.0.last_mut() {
                    let short = end.trim_end_matches('/').len();
                    end.truncate(short);
                }
                settings.root = Some(Folder { root, skip, is_file, is_plain });
                Some(Answer::Files)
            }
            "app" if words.first().is_some_and(|first| is_grpc(&first.text)) => self.grpc(line, words).map(Answer::App),
            "app" => self.app(line, words, head).map(Answer::App),
            "php" | "fastcgi" | "uwsgi" | "scgi" | "memcached" => {
                let (name, dialect) = (line.name(), Dialect::of(line.name()).unwrap_or_default());
                if words.is_empty() {
                    return self.needs(line, None, "an address or a socket");
                }
                // Behind the address of memcached stands the key.
                let address = if dialect == Dialect::Memcached { &words[..1] } else { words };
                let (to, _, _) = self.target(line, address)?;
                if let To::Group(number) = to
                    && let Some(check) = &self.config.groups[number].check
                    && let Some(path) = check.path.clone().or_else(|| check.grpc.as_ref().map(|_| "grpc".to_owned()))
                {
                    let text = format!(
                        "this group is checked with \"{path}\", which is a question in HTTP, and here it is asked in {}",
                        dialect.name()
                    );
                    let cure = "Write \"check\" without a path in the group. A connection is enough then.";
                    self.wrong(line.at(), text, Fix::Do(cure.to_owned()));
                }
                if dialect == Dialect::Memcached {
                    return self.memcached(line, to, &words[1..]);
                }
                let is_php = name == "php";
                let mut fcgi = Fcgi { dialect, ..Fcgi::default() };
                if is_php {
                    fcgi.index = Some(Text::fixed("index.php"));
                    fcgi.split = Pattern::new("^(.+?\\.php)(/.*)$", false).ok();
                }
                for line in line.block.iter().flatten() {
                    match (line.name(), line.words.get(1), line.words.get(2)) {
                        ("index", Some(word), _) => fcgi.index = Some(self.text(word)),
                        ("split", Some(word), _) => fcgi.split = self.pattern(word, false),
                        ("root", Some(word), _) => fcgi.root = Some(self.text(word)),
                        ("keep", ..) if dialect != Dialect::FastCgi => {
                            let text = format!("with {}, the connection ends with each answer, so there is none to keep", dialect.name());
                            self.wrong(line.at(), text, Fix::Do("Take this line out.".to_owned()));
                        }
                        ("keep", None, _) => fcgi.keeps = true,
                        ("modifier", Some(first), second) if dialect == Dialect::Uwsgi => {
                            let numbers = [Some(first), second].map(|word| word.map_or(Ok(0), |word| word.text.parse::<u8>()));
                            match numbers {
                                [Ok(first), Ok(second)] => fcgi.modifiers = [first, second],
                                _ => self.needs(line, None, "one or two numbers from 0 to 255").unwrap_or_default(),
                            }
                        }
                        ("param", Some(name), Some(value)) => {
                            let only_if_there = line.words.get(3).is_some_and(|word| word.text == "if-not-empty");
                            fcgi.params.push((name.text.clone(), self.text(value), only_if_there));
                        }
                        _ => {
                            let more = match dialect {
                                Dialect::FastCgi => ", keep",
                                Dialect::Uwsgi => ", modifier NUMBER",
                                Dialect::Scgi | Dialect::Memcached => "",
                            };
                            let cure =
                                format!("Only these can: root /var/www/html, index index.php, split PATTERN, param NAME VALUE{more}.");
                            self.wrong(line.at(), format!("this cannot stand in the block of {name}"), Fix::Do(cure));
                        }
                    }
                }
                fcgi.is_whole = self.alone;
                if is_php && !self.alone && fcgi.root.is_none() {
                    // It sees the same folder as this server. A new version behind a link holds at once, also for what PHP keeps.
                    (fcgi.root, fcgi.is_checked) = (Some(Text::from(Value::RealRoot)), true);
                }
                Some(Answer::App(App { to, tls: false, path: None, speaks: Speaks::Fcgi(Box::new(fcgi)) }))
            }
            "redirect" | "respond" => self.respond(line).map(Answer::Respond),
            "metrics" => match first.map(|word| &*word.text) {
                None => Some(Answer::Metrics { short: false }),
                Some("short") => Some(Answer::Metrics { short: true }),
                Some(_) => self.needs(line, first, "nothing more, or the word short"),
            },
            "purge" => self.take_out(line).map(Answer::Purge),
            _ => None,
        }
    }

    /// Pages from memcached. Behind the address stand the key and the flag of packed pages.
    fn memcached(&mut self, line: &Line, to: To, words: &[Word]) -> Option<Answer> {
        let (key, flag) = match words {
            [] => (None, None),
            [key] if key.text != "gzip" => (Some(key), None),
            [gzip, flag] if gzip.text == "gzip" => (None, Some(flag)),
            [key, gzip, flag] if gzip.text == "gzip" => (Some(key), Some(flag)),
            _ => return self.needs(line, words.last(), "a key such as page:{uri}, and then gzip with the flag of packed pages"),
        };
        let gzip = match flag.map(|flag| flag.text.parse::<u32>()) {
            None => 0,
            Some(Ok(number)) if number > 0 => number,
            Some(_) => {
                let at = flag.map_or(line.at(), |flag| flag.at);
                self.wrong(at, "behind gzip stands the flag of packed pages, a number", Fix::Here("2".to_owned()));
                return None;
            }
        };
        let key = Some(key.map_or_else(|| Text::from(Value::Uri), |key| self.text(key)));
        let fcgi = Fcgi { dialect: Dialect::Memcached, keeps: true, key, gzip, ..Fcgi::default() };
        Some(Answer::App(App { to, tls: false, path: None, speaks: Speaks::Fcgi(Box::new(fcgi)) }))
    }

    fn respond(&mut self, line: &Line) -> Option<Respond> {
        let words = &line.words[1..];
        let number = words.first().and_then(|word| status(&word.text));
        let rest = &words[usize::from(number.is_some())..];
        let text = if rest.is_empty() { None } else { Some(self.joined(rest)) };
        if line.name() == "redirect" {
            if let Some(word) = rest.get(1) {
                return self.needs(line, Some(word), "one address, and a number like 302 before it if it is not 301");
            }
            if text.is_none() || number.is_some_and(|number| !matches!(number, 301 | 302 | 303 | 307 | 308)) {
                return self.needs(line, words.first(), "an address");
            }
            return Some(Respond { status: number.unwrap_or(301), text, at: Written(line.at()) });
        }
        match number {
            Some(code @ 100..=199) => {
                self.wrong(
                    words[0].at,
                    format!("{code} is an interim response. Use a final status from 200 to 599"),
                    Fix::Here("200".to_owned()),
                );
                None
            }
            Some(status) => Some(Respond { status, text, at: Written(line.at()) }),
            None => self.needs(line, words.first(), "a number like 404"),
        }
    }

    /// Reads a line that is done before anybody answers.
    fn step(&mut self, line: &Line) -> Option<Step> {
        let words = &line.words[1..];
        match line.name() {
            "set" => {
                let (Some(name), Some(_)) = (words.first(), words.get(1)) else { return self.needs(line, None, "a name and a value") };
                let slot = self.slot(name.text.trim_matches(['{', '}']));
                let text = self.joined(&words[1..]);
                if self.comes_too_early(&text) {
                    let what =
                        format!("\"set\" is done before there is an answer, so \"{}\" is not known yet", as_written(&words[1..], false));
                    let fix = "Write the value itself into the line that needs it, for example into \"log\" or \"header\"";
                    self.wrong(words[1].at, what, Fix::Do(fix.to_owned()));
                }
                Some(Step::Set(slot, text))
            }
            "rewrite" => {
                let (Some(pattern), Some(to)) = (words.first(), words.get(1)) else {
                    return self.needs(line, None, "a pattern and a path");
                };
                let then = match words.get(2).map(|word| &*word.text) {
                    None | Some("again") => Then::Again,
                    Some("go-on") => Then::GoOn,
                    Some("stop") => Then::Stop,
                    Some(number) if matches!(number, "301" | "302" | "303" | "307" | "308") => Then::Redirect(status(number)?),
                    _ => return self.needs(line, words.get(2), "nothing more, or again, go-on, stop, 301 or 302"),
                };
                let any_case = pattern.text.starts_with("(?i)");
                let pattern = Word { text: pattern.text.trim_start_matches("(?i)").to_owned(), ..pattern.clone() };
                self.note_vain(&pattern, true);
                let pattern = self.pattern(&pattern, any_case)?;
                Some(Step::Rewrite { pattern, to: self.text(to), then })
            }
            "redirect" | "respond" => self.respond(line).map(Step::Respond),
            _ => Some(Step::Break),
        }
    }

    /// One condition, or several with `and` and `or` between them. What `and` joins belongs together.
    fn tests(&mut self, line: &Line, words: &[Word], is_of_nginx: bool) -> Option<Test> {
        let mut any = Vec::new();
        for part in words.split(|word| !word.quoted && word.text == "or") {
            any.push(self.all_of(line, part, is_of_nginx)?);
        }
        if any.len() > 1 { Some(Test::Any(any)) } else { any.pop() }
    }

    fn all_of(&mut self, line: &Line, words: &[Word], is_of_nginx: bool) -> Option<Test> {
        let mut all = Vec::new();
        for part in words.split(|word| !word.quoted && word.text == "and") {
            let test = self.test(line, part, is_of_nginx)?;
            if !self.alone && test.is_always_the_same() {
                let text = format!("\"{}\" is the same for all requests, so nothing is asked here", as_written(part, false));
                let fix = "Values stand behind each other, without a word between them: {method} is GET POST. \
                           What is asked for stands in braces, such as {path} or {header.x-name}.";
                self.wrong(part[0].at, text, Fix::Do(fix.to_owned()));
                return None;
            }
            all.push(test);
        }
        if all.len() > 1 { Some(Test::All(all)) } else { all.pop() }
    }

    /// `{method} is GET HEAD`, `{path} ~ ^/a`, `file {file} exists`, `{cookie.x}`, each with `not` in it or before it.
    fn test(&mut self, line: &Line, words: &[Word], is_of_nginx: bool) -> Option<Test> {
        let what = "a condition";
        let Some((first, rest)) = words.split_first() else { return self.needs(line, None, what) };
        if first.text == "not" && !first.quoted {
            return self.test(line, rest, is_of_nginx).map(|test| Test::Not(Box::new(test)));
        }
        let kind = match &*first.text {
            "exists" => Some(Kind::Anything),
            "file" => Some(Kind::File),
            "folder" => Some(Kind::Folder),
            "program" => Some(Kind::Program),
            _ => None,
        };
        if let (Some(kind), Some((path, more))) = (kind, rest.split_first()) {
            let more = more.iter().find(|word| word.text != "exists");
            let advice = "Ask for each file in a condition of its own, and put quotes around a name with spaces.";
            return self.is_last(path, more, advice).then(|| Test::Exists(self.asked(line, path), kind));
        }
        let value = self.asked(line, first);
        let is_path = matches!(&value.0[..], [Piece::Value(Value::Path)]);
        let sign = rest.first().map_or("", |word| &word.text);
        let (sign, rest) = match (sign, rest.get(1)) {
            ("is", Some(word)) if word.text == "not" && !word.quoted => ("!=", &rest[1..]),
            _ => (sign, rest),
        };
        let (is_not, sign) = sign.strip_prefix('!').filter(|sign| !sign.is_empty()).map_or((false, sign), |sign| (true, sign));
        let test = match (sign, rest.get(1)) {
            ("", _) => Test::Holds(value),
            ("is" | "=", Some(_)) => {
                let (mut nets, mut others) = (Vec::new(), Vec::new());
                for word in &rest[1..] {
                    if is_path {
                        self.note_vain(word, false);
                    }
                    let is_text = is_of_nginx || word.quoted || word.text.contains('{');
                    match net(&word.text).filter(|_| value.is_address() || word.text.contains('/')) {
                        _ if is_text => others.push(self.asked(line, word)),
                        Some(net) => nets.push(net),
                        None if !value.is_address() => others.push(self.asked(line, word)),
                        None if word.text == "private" => nets.extend(PRIVATE.iter().filter_map(|text| net(text))),
                        None => {
                            let text = format!("{} is neither an address nor a network, so this would never be met", word.text);
                            let fix = format!("Compare it with those: {} is 192.0.2.7 10.0.0.0/8 private", first.text);
                            self.wrong(word.at, text, Fix::Do(fix));
                            return None;
                        }
                    }
                }
                match (nets.is_empty(), others.is_empty()) {
                    (true, _) => Test::Is(value, others),
                    (_, true) => Test::Within(value, nets),
                    _ => Test::Any(vec![Test::Within(value.clone(), nets), Test::Is(value, others)]),
                }
            }
            ("~" | "~*", Some(pattern)) => {
                let advice = "Write several patterns as one, with | between them, and put quotes around a pattern with spaces.";
                if !self.is_last(pattern, rest.get(2), advice) {
                    return None;
                }
                if is_path {
                    self.note_vain(pattern, true);
                }
                let pattern = self.pattern(pattern, sign == "~*")?;
                // With nginx, even a pattern without groups makes those of another one go away.
                if pattern.has_groups() || is_of_nginx { Test::Matches(value, pattern) } else { Test::Fits(value, pattern) }
            }
            _ => return self.needs(line, words.get(1), what),
        };
        Some(if is_not { Test::Not(Box::new(test)) } else { test })
    }

    /// Whether requests come into this block that have an answer already, such as those for an error page.
    fn follows_an_answer(&self, head: &Head, lines: &[Line]) -> bool {
        let is_internal = |line: &Line| line.name() == "internal" && line.words.get(1).is_none_or(|word| word.text != "off");
        let is_led_here = |path: &String| {
            // A value may stand in it, as in /errors/{status}.html.
            let (start, is_open) = path.split_once('{').map_or((&**path, false), |(start, _)| (start, true));
            match head {
                Head::Exact(own) => start == own || is_open && own.starts_with(start),
                Head::Start(own, _) => start.starts_with(&**own) || is_open && own.starts_with(start),
                Head::Pattern(pattern) => is_open || pattern.is_match(start.as_bytes()),
                Head::Named(_) => true,
            }
        };
        matches!(head, Head::Named(_)) || lines.iter().any(is_internal) || self.error_paths.iter().any(is_led_here)
    }

    /// A text in a condition. As long as there is no answer, it cannot ask about one.
    fn asked(&mut self, line: &Line, word: &Word) -> Text {
        let text = self.text(word);
        if self.comes_too_early(&text) {
            let condition = &line.words[1 + usize::from(line.name() == "else")..];
            let condition = as_written(condition, false);
            let fix = format!(
                "A log can have this condition: log FILE if {condition}. A page for an error has a line of its own: errors 404 /lost.html"
            );
            let is_direct = text.values().any(|value| value.is_of_the_answer());
            let so = if is_direct { "so \"{}\" is always empty here" } else { "and \"{}\" depends on the answer" };
            let text = format!("this condition is decided before there is an answer, {}", so.replace("{}", &word.text));
            self.wrong(word.at, text, Fix::Do(fix));
        }
        text
    }

    /// Whether a text has to do with the answer, in a place where there is none yet.
    fn comes_too_early(&self, text: &Text) -> bool {
        !self.alone && !self.is_answered && self.depends_on_the_answer(text, 0)
    }

    fn depends_on_the_answer(&self, text: &Text, depth: usize) -> bool {
        text.values().any(|value| match value {
            // One map may ask another one, and in the end itself.
            Value::Map(number) if depth < 8 => {
                let map = &self.config.maps[*number];
                [&map.from, &map.other].into_iter().chain(&map.values).any(|text| self.depends_on_the_answer(text, depth + 1))
            }
            value => value.is_of_the_answer(),
        })
    }

    /// Whether nothing comes after this word of a condition.
    fn is_last(&mut self, word: &Word, more: Option<&Word>, advice: &str) -> bool {
        if let Some(more) = more {
            self.wrong(more.at, format!("nothing may follow \"{}\" here", word.text), Fix::Do(advice.to_owned()));
        }
        more.is_none()
    }

    fn map(&mut self, line: &Line) {
        let words = &line.words[1..];
        let name = words[0].text.trim_matches(['{', '}']).to_owned();
        let (Some(from), Some(block)) = (words.get(2).filter(|_| words[1].text == "from"), &line.block) else {
            return self.needs(line, None, "a name, the word from, a value and a block").unwrap_or_default();
        };
        let kind = words.get(3).map(|_| words[3..].iter().map(|word| &*word.text).collect::<Vec<_>>().join(" "));
        let from = self.text(from);
        let Some(number) = self.config.maps.iter().position(|map| map.name == name) else { return };
        let mut map = self.config.maps[number].clone();
        map.from = from;
        let (by_address, by_share) = match kind.as_deref() {
            None => (false, false),
            Some("by address") => (true, false),
            Some("by share") => (false, true),
            _ => {
                let near = nearest(line.words.last().map_or("", |word| &word.text), ["address", "share"]).unwrap_or("address");
                let mut right = line.words[..4].to_vec();
                right.extend([like(&words[0], "by"), like(&words[0], near)]);
                let text = "after the value there may be \"by address\" or \"by share\"";
                return self.wrong(line.at(), text, Fix::Line(as_written(&right, true)));
            }
        };
        let (mut shared, parts) = (0.0, self.parts);
        for line in block {
            let (word, value) = match &line.words[..] {
                [tilde, pattern, value] if matches!(&*tilde.text, "~" | "~*") => {
                    (Word { text: format!("{}{}", tilde.text, pattern.text), quoted: false, ..pattern.clone() }, value)
                }
                [word, value] => (word.clone(), value),
                _ => {
                    let first = line.words.first().map_or("else", |word| &*word.text);
                    let text = "a line in this block has two parts: a value, and what it becomes";
                    self.wrong(line.at(), text, Fix::Line(format!("{first} 1")));
                    continue;
                }
            };
            let value = self.text(value);
            if word.text == "default" && !word.quoted {
                let text = "what counts for everything else is called \"else\" here. The word \"default\" itself is written with quotes";
                self.wrong(word.at, text, Fix::Here("else".to_owned()));
                continue;
            }
            if word.text == "else" && !word.quoted {
                map.other = value;
                continue;
            }
            let next = map.values.len();
            map.values.push(value);
            let text = if word.quoted { &word.text } else { word.text.strip_prefix('=').unwrap_or(&word.text) };
            if by_address {
                self.nets(line, &word, &mut |net| map.nets.push((net.unwrap_or(ALL), next)));
            } else if by_share {
                let Some(part) = text.strip_suffix('%').and_then(|text| text.parse::<f64>().ok()) else {
                    let right = if text.parse::<f64>().is_ok() { format!("{text}%") } else { "12.5%".to_owned() };
                    self.wrong(word.at, "this is not a share of all requests", Fix::Here(right));
                    continue;
                };
                shared += part;
                map.shares.push(((shared.min(100.0) / 100.0 * (1u64 << 32) as f64) as u64, next));
            } else if let Some(pattern) = word.text.strip_prefix('~').filter(|_| !word.quoted) {
                let any_case = pattern.starts_with('*');
                let word = Word { text: pattern.trim_start_matches('*').to_owned(), ..word.clone() };
                if let Some(pattern) = self.pattern(&word, any_case) {
                    map.patterns.push((pattern, next));
                }
            } else if let Some(end) = text.strip_prefix("*.") {
                map.ends.push((format!(".{}", end.to_lowercase()).into_bytes(), next));
            } else if let Some(start) = text.strip_suffix(".*") {
                map.starts.push((format!("{}.", start.to_lowercase()).into_bytes(), next));
            } else {
                map.exact.insert(text.to_lowercase().into_bytes(), next);
            }
        }
        // These parts are those of its own patterns.
        self.parts = parts;
        map.nets.sort_by_key(|(net, _)| std::cmp::Reverse(net.bits));
        map.ends.sort_by_key(|(end, _)| std::cmp::Reverse(end.len()));
        map.starts.sort_by_key(|(start, _)| std::cmp::Reverse(start.len()));
        self.config.maps[number] = map;
    }
}

const ALL: Net = Net { address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), bits: 0 };

fn status(text: &str) -> Option<u16> {
    text.parse().ok().filter(|status| text.len() == 3 && (100..600).contains(status))
}

/// `200`, or all from one to another: `200-299`.
pub(crate) fn statuses(text: &str) -> Option<(u16, u16)> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    Some((status(first)?, status(last)?)).filter(|(first, last)| first <= last)
}

/// Reads a status of gRPC that is not 0, or some in a row.
fn statuses_of_grpc(text: &str) -> Option<(u16, u16)> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let read = |text: &str| text.parse().ok().filter(|number| (1..=16).contains(number));
    Some((read(first)?, read(last)?)).filter(|(first, last)| first <= last)
}

/// Whether a provider asks for the login. A file with the name "with" stands in quotation marks.
fn is_sign_in(line: &Line) -> bool {
    line.words.get(1).is_some_and(|word| word.text == "with" && !word.quoted)
}

/// Whether the names of a login stand in its own block.
fn has_users(line: &Line) -> bool {
    !is_sign_in(line) && line.block.iter().flatten().any(|line| line.name() == "user")
}

/// Why no path looks like this when it is compared, and how it is written if that is clear.
fn vain(text: &str, is_pattern: bool) -> Option<(&'static str, Option<String>)> {
    const QUERY: &str = "a path ends before the question mark";
    const SLASH: &str = "every path begins with a slash";
    const CODES: &str = "codes such as %20 are decoded before paths are compared";
    const WAYS: &str = "\"//\", \"/./\" and \"/../\" are resolved before paths are compared";
    let plain = decoded(text)?;
    if is_pattern {
        // What a sign makes optional says nothing about the beginning.
        let is_name = |rest: &&str| {
            let mut signs = rest.chars();
            signs.next().is_some_and(|c| c.is_ascii_alphanumeric()) && !matches!(signs.next(), Some('?' | '*' | '{')) && !rest.contains('|')
        };
        return match text.strip_prefix('^').filter(is_name) {
            _ if text.starts_with("~^") || text.starts_with("~*^") => {
                Some(("the sign ~ is not a part of the pattern", Some(text.trim_start_matches(['~', '*']).to_owned())))
            }
            _ if text.contains("\\?") => Some((QUERY, None)),
            _ if plain != text => Some((CODES, Some(plain))),
            Some(rest) => Some((SLASH, Some(format!("^/{rest}")))),
            None => None,
        };
    }
    // A value may stand for anything.
    if text.contains(['?', '{']) {
        return (!text.contains('{')).then_some((QUERY, None));
    }
    let mut names: Vec<&str> = Vec::new();
    for name in plain.split('/') {
        match name {
            "" | "." => {}
            ".." => _ = names.pop(),
            name => names.push(name),
        }
    }
    let clean = format!("/{}{}", names.join("/"), if plain.ends_with('/') && !names.is_empty() { "/" } else { "" });
    let why = if plain != text {
        CODES
    } else if !text.starts_with('/') {
        SLASH
    } else {
        WAYS
    };
    (clean != text).then_some((why, Some(clean)))
}

/// Resolves the codes in a path. Nothing if what comes out is no text.
fn decoded(text: &str) -> Option<String> {
    let (mut out, mut rest) = (Vec::new(), text.as_bytes());
    while let [first, more @ ..] = rest {
        let code = more.get(..2).filter(|code| *first == b'%' && code.iter().all(u8::is_ascii_hexdigit));
        let code = code.and_then(|code| u8::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok());
        out.push(code.unwrap_or(*first));
        rest = if code.is_some() { &more[2..] } else { more };
    }
    String::from_utf8(out).ok()
}

/// Whether only this machine itself can mean this name.
fn is_this_machine(name: &str) -> bool {
    let is_loopback = |name: &str| name.trim_start_matches('[').trim_end_matches(']').parse().is_ok_and(|ip: IpAddr| ip.is_loopback());
    name == "localhost" || name.ends_with(".localhost") || is_loopback(name)
}

/// Whether this can be the name of a header.
fn is_token(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Puts the files that `include` names into the place of the line.
pub fn include(sources: &mut crate::tree::Sources, lines: Vec<Line>, base: &Path, depth: usize) -> Result<Vec<Line>, Problem> {
    let mut all = Vec::new();
    for line in lines {
        if line.name() != "include" {
            all.push(line);
            continue;
        }
        if depth > 8 {
            let fix = Fix::Do("Delete one of these \"include\" lines.".to_owned());
            return Err(Problem::new(line.at(), "these files include each other without end", fix));
        }
        for word in &line.words[1..] {
            let found = sources.find(word.at, base, &word.text);
            if found.is_empty() && !word.text.contains('*') {
                return Err(no_file(base, word));
            }
            for path in found {
                let file = sources.read(&path).map_err(|why| cannot_read(word.at, &path, why))?;
                let lines = crate::tree::parse(sources, file)?;
                all.extend(include(sources, lines, path.parent().unwrap_or(base), depth + 1)?);
            }
        }
    }
    Ok(all)
}

/// Somebody names a file that is not there. Perhaps another one has almost this name.
pub(crate) fn no_file(base: &Path, word: &Word) -> Problem {
    let path = base.join(&word.text);
    let folder = path.parent().unwrap_or(base);
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let files = named::list(folder).unwrap_or_default();
    let files: Vec<String> = files.iter().filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned())).collect();
    let near = nearest(&name, files.iter().map(|file| &**file)).map(|near| word.text.replacen(&name, near, 1));
    let otherwise = Fix::Do("Create it, or delete this line.".to_owned());
    Problem::new(word.at, format!("there is no file {}", path.display()), near_or(near.as_deref(), otherwise))
}

pub(crate) fn cannot_read(at: At, path: &Path, why: String) -> Problem {
    cannot_read_of(From::Server, at, path, why)
}

/// The same for a file that the server or a site has named.
pub(crate) fn cannot_read_of(from: From, at: At, path: &Path, why: String) -> Problem {
    let fix = if from.exists(path) {
        format!("Let the server read it: sudo chmod a+r {}", path.display())
    } else {
        "Write the path of a file that is there.".to_owned()
    };
    Problem::new(at, why, Fix::Do(fix))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_files_of_countries_and_what_is_asked_of_them() {
        let mut sources = crate::tree::Sources::default();
        let text = "countries a.mmdb b.mmdb\nexample.com {\nfiles /var/www\nheader X \"in {client.city}\"\nheader Y {client.city}{client.country}\n}";
        let file = sources.add(Path::new("x"), text.to_owned());
        let lines = crate::tree::parse(&sources, file).ok().unwrap();
        let (config, _) = load(&lines, Path::new("")).ok().unwrap();
        assert_eq!(config.countries, [Path::new("a.mmdb"), Path::new("b.mmdb")]);
        let places: Vec<_> = config.places.iter().map(|(at, value)| (at.line, at.column, at.length, value.to_string())).collect();
        assert_eq!(places, [(4, 13, 13, "{client.city}".to_owned()), (5, 22, 16, "{client.country}".to_owned())]);
    }

    #[test]
    fn looks_for_an_unreadable_file_in_the_name_of_who_named_it() {
        let paths = ["/nowhere/of-the-server", "/nowhere/of-a-site"].map(Path::new);
        named::note();
        let _ = cannot_read(At::default(), paths[0], String::new());
        let _ = cannot_read_of(From::Site, At::default(), paths[1], String::new());
        let noted = named::noted();
        let whose = |path| noted.iter().filter(|(found, ..)| found == path).map(|(_, from, _)| *from).collect::<Vec<_>>();
        assert_eq!(paths.map(whose), [[From::Server], [From::Site]]);
    }

    #[test]
    fn nobody_ignores_a_word() {
        // These take a text with spaces, or as many words as people like.
        let free = "countries index type header set hide app-header rules respond user login cache-key cache-private cache-skip cache-leave-out cache-ignore";
        let mut accepted = Vec::new();
        for (text, place) in words::all()
            .filter(|(name, ..)| *name != "include")
            .flat_map(|(name, text, _)| text.lines().map(move |l| (l, words::place(name).unwrap())))
        {
            let mut sources = crate::tree::Sources::default();
            let whole = match place {
                Place::Top => format!("{text} nonsense\nexample.com files /var/www"),
                Place::Stream if text.starts_with("answers") => format!("udp://:53 {{\napp 1\n{text} nonsense\n}}"),
                Place::Stream => format!("tcp://example.com {{\napp 1\n{text} nonsense\n}}"),
                _ => format!("example.com {{\nfiles /var/www\n{text} nonsense\n}}"),
            };
            let file = sources.add(Path::new("x"), whole);
            let is_free = free.split(' ').any(|name| text.split(' ').next() == Some(name));
            if !is_free && crate::tree::parse(&sources, file).is_ok_and(|lines| load(&lines, Path::new("")).is_ok()) {
                accepted.push(text);
            }
        }
        assert!(accepted.is_empty(), "{}", accepted.join("\n"));
    }

    #[test]
    fn only_conditions_on_the_paths_of_a_drive_are_in_its_way() {
        let is_good = |lines: &str| {
            let mut sources = crate::tree::Sources::default();
            let drive = "/share/* {\nfiles /var/www/share\nlogin /etc/jetgate/users\nwebdav on\n}";
            let file = sources.add(Path::new("x"), format!("example.com {{\nfiles /var/www\n{lines}\n{drive}\n}}"));
            load(&crate::tree::parse(&sources, file).ok().unwrap(), Path::new("")).is_ok()
        };
        for test in ["is /xmlrpc.php", "is /xmlrpc.php /", "~ ^/wp-", "~* ^/Admin/", "~ ^/old/.*[.]zip$"] {
            assert!(is_good(&format!("if {{path}} {test} {{ respond 403 }}")), "{test}");
        }
        for test in [
            "is /a /share/b",
            "is /share",
            "~ private",
            "~ ^/share/private",
            "~* ^/Share/",
            "~ ^/sh?elf",
            "~ ^/wp-|^/share/a",
            "~ ^/s",
            "~ ^/x?share",
        ] {
            assert!(!is_good(&format!("if {{path}} {test} {{ respond 403 }}")), "{test}");
        }
        // These judge something else, or turn nobody away.
        assert!(is_good("if {path} ~ private { set {x} 1 }") && is_good("if {method} is POST { respond 405 }"));
        assert!(is_good("if {method} is COPY and {path} ~ ^/old/ { respond 403 }"));
        assert!(!is_good("if {method} is COPY and {path} ~ /old/ { respond 403 }"));
    }

    #[test]
    fn everybody_waits_for_as_much_as_is_said() {
        let settings = |lines: &str| {
            let mut sources = crate::tree::Sources::default();
            let file = sources.add(Path::new("x"), format!("example.com {{\napp 1\n{lines}\n}}"));
            let config = load(&crate::tree::parse(&sources, file).unwrap(), Path::new(""))
                .unwrap_or_else(|all| panic!("{}", sources.show(&all[0])))
                .0;
            config.sites[0].area.settings.clone()
        };
        let megabyte = 1 << 20;
        for (lines, script, known, unknown, answers) in [
            ("", u64::MAX, megabyte, 0, megabyte),
            ("buffer off", 0, 0, 0, 0),
            ("buffer requests off", 0, 0, 0, megabyte),
            ("buffer requests 10MB\nbuffer answers 1GB", 10 * megabyte, 10 * megabyte, 10 * megabyte, 1024 * megabyte),
            ("buffer requests unlimited\nbuffer answers off", u64::MAX, u64::MAX, u64::MAX, 0),
            ("match like nginx", u64::MAX, u64::MAX, u64::MAX, 1024 * megabyte),
        ] {
            let settings = settings(lines);
            let found =
                [(true, true), (false, true), (false, false)].map(|(is_script, has_length)| settings.held_request(is_script, has_length));
            assert_eq!((found, settings.ahead()), ([script, known, unknown], answers), "{lines}");
        }
    }

    #[test]
    fn every_example_is_right() {
        let lines: Vec<(&str, Place)> = words::all()
            .filter(|(name, ..)| *name != "include")
            .flat_map(|(name, text, _)| text.lines().map(move |line| (line, words::place(name).unwrap())))
            .collect();
        for (text, place) in lines {
            let mut sources = crate::tree::Sources::default();
            let whole = match place {
                // This one stands above the sites, although other lines with this word may stand in them.
                _ if place == Place::Top || text.starts_with("rules update") => format!("{text}\nexample.com files /var/www"),
                Place::Stream if text.starts_with("answers") => format!("udp://:53 {{\napp 1\n{text}\n}}"),
                Place::Stream => format!("tcp://example.com {{\napp 1\n{text}\n}}"),
                _ if text.starts_with("files") || text.starts_with("app grpc") => format!("example.com {{\n{text}\n}}"),
                _ if text.starts_with("else") => {
                    format!("example.com {{\nfiles /var/www\nif {{method}} is GET {{ header X-Get 1 }}\n{text}\n}}")
                }
                _ if text.starts_with("webdav") => format!("example.com {{\nfiles /var/www\nallow 10.0.0.0/8\n{text}\n}}"),
                _ => format!("example.com {{\nfiles /var/www\n{text}\n}}"),
            };
            let file = sources.add(Path::new("x"), whole);
            let lines = crate::tree::parse(&sources, file).unwrap();
            // There is a file with keys.
            let base = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests"));
            if let Err(problems) = load(&lines, base) {
                panic!("{text}: {}", sources.show(&problems[0]));
            }
        }
    }

    #[test]
    fn a_cluster_knows_its_servers() {
        let read = |text: &str| {
            let mut sources = crate::tree::Sources::default();
            let file = sources.add(Path::new("x"), format!("{text}\nexample.com files /var/www"));
            let lines = crate::tree::parse(&sources, file).unwrap();
            let Ok((config, _)) = load(&lines, Path::new("/")) else { panic!("{text}") };
            let Cluster { members, key, port, .. } = config.cluster.unwrap();
            assert_eq!(key, Path::new("/etc/jetgate/cluster.key"));
            (members.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(" "), port)
        };
        let usual = read("cluster 10.0.0.2 10.0.0.1 { key /etc/jetgate/cluster.key }");
        assert_eq!(usual, ("10.0.0.2 10.0.0.1".to_owned(), 7443));
        let other = read("cluster 2001:db8::1 [2001:db8::2] {\n    port 7000\n    key /etc/jetgate/cluster.key\n}");
        assert_eq!(other, ("2001:db8::1 2001:db8::2".to_owned(), 7000));
    }

    use super::*;
    use crate::tree::{Sources, parse};

    fn read(text: &str) -> Result<(Config, Vec<Problem>), String> {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("test.conf"), text.to_owned());
        let lines = parse(&sources, file).map_err(|problem| sources.show(&problem).to_string())?;
        load(&lines, Path::new(""))
            .map_err(|problems| problems.iter().map(|problem| sources.show(problem).to_string()).collect::<Vec<_>>().join("\n"))
    }

    fn good(text: &str) -> Config {
        read(text).unwrap_or_else(|problems| panic!("{problems}")).0
    }

    /// The title of the block that answers a path.
    fn who(config: &Config, site: usize, path: &str) -> String {
        config.sites[site].find(path.as_bytes()).title.clone()
    }

    fn port(config: &Config, port: u16) -> &Listener {
        let address = Address::Ip(IpAddr::from([0; 4]), port);
        config.listeners.iter().find(|listener| listener.address == address).unwrap_or_else(|| panic!("nobody listens on {port}"))
    }

    #[test]
    fn an_interim_response_cannot_end_a_request() {
        let message = read("localhost { respond 103 }").err().unwrap();
        assert!(message.contains("a final status") && message.contains("respond 200"), "{message}");
        good("localhost { respond 200 }");
    }

    #[test]
    fn a_public_name_is_enough_for_https() {
        let config = good("example.com { files /var/www }");
        let (plain, tls) = (port(&config, 80), port(&config, 443));
        assert!(tls.tls && !plain.tls);
        assert!(plain.hosts.find("example.com").is_some_and(|target| target.to_https));
        assert!(tls.hosts.find("example.com").is_some_and(|target| !target.to_https));
        assert!(matches!(&config.sites[0].tls.certificate, Certificate::Automatic { names, .. } if names == &["example.com"]));
        assert!(matches!(config.sites[0].area.answer, Answer::Files));
    }

    #[test]
    fn https_in_the_house_has_a_certificate_of_this_machine() {
        let near = "localhost shop.localhost *.shop.localhost nas.local a.b.internal a.test nas.lan nas.home a.corp nas.home.arpa \
                    127.0.0.1 10.1.2.3 172.16.0.1 192.168.1.5 [::1] [fd00::1]";
        for name in near.split_whitespace() {
            let config = good(&format!("https://{name} {{ respond 200 ok }}"));
            let own = name.trim_matches(['[', ']']);
            let certificate = &config.sites[0].tls.certificate;
            assert!(matches!(certificate, Certificate::Local { names } if names == &[own]), "{name}: {certificate:?}");
            let is_tls = |port| config.listeners.iter().filter(|one| one.address.to_string().ends_with(port)).all(|one| one.tls);
            assert!(config.listeners.len() == 4 && is_tls(":443") && !is_tls(":80"), "{name}");
        }
        let far = "nas local lan 100.64.0.1 192.0.2.1 169.254.1.1 [fe80::1] a.example a.invalid a.arpa a.onion";
        for name in far.split_whitespace() {
            assert!(read(&format!("https://{name} {{ respond 200 ok }}")).is_err(), "{name}");
            assert!(read(&format!("https://{name}, https://nas.lan {{ respond 200 ok }}")).is_err(), "{name}");
        }
        assert!(read("tls://nas.lan { app :3000 }").is_err() && read("nas.lan:443 { respond 200 ok }").is_err());
        let both = good("https://nas.lan, https://nas.lan:8443, https://192.168.1.5, http://nas.home { respond 200 ok }");
        let certificate = &both.sites[0].tls.certificate;
        assert!(matches!(certificate, Certificate::Local { names } if names == &["nas.lan", "192.168.1.5"]), "{certificate:?}");
        // Only this machine itself can ask for these, also with TLS.
        let config = good("https://localhost, https://a.localhost { respond 200 ok }");
        let mut open: Vec<_> = config.listeners.iter().map(|one| (one.address.to_string(), one.tls)).collect();
        open.sort();
        assert_eq!(
            open,
            [("127.0.0.1:443", true), ("127.0.0.1:80", false), ("[::1]:443", true), ("[::1]:80", false)].map(|(a, b)| (a.to_owned(), b))
        );
    }

    #[test]
    fn only_names_that_listen_for_https_belong_on_the_certificate() {
        for aliases in [
            "https://shop.localhost, http://shop.example.com",
            "http://shop.example.com, https://shop.localhost",
            "https://shop.localhost, kiosk.lan",
        ] {
            let config = good(&format!("{aliases} {{ respond 200 ok }}"));
            let certificate = &config.sites[0].tls.certificate;
            assert!(matches!(certificate, Certificate::Local { names } if names == &["shop.localhost"]), "{aliases}: {certificate:?}");
        }
        let (_, notes) = read("shop.example.com, https://nas.lan { respond 200 ok }").unwrap();
        assert!(matches!(&notes[..], [note] if note.text.starts_with("nas.lan has no certificate here")), "{notes:?}");
        assert!(read("shop.example.com, http://nas.lan { respond 200 ok }").unwrap().1.is_empty());
        let config = good("shop.example.com, http://legacy.example.com, docs.example.com:8080 { respond 200 ok }");
        let certificate = &config.sites[0].tls.certificate;
        assert!(matches!(certificate, Certificate::Automatic { names, .. } if names == &["shop.example.com"]), "{certificate:?}");
    }

    #[test]
    fn names_of_this_machine_have_no_certificate() {
        for name in ["localhost", "192.0.2.1", "app.internal", "http://example.com", ":8080", "*"] {
            let config = good(&format!("{name} {{ respond 200 ok }}"));
            assert!(config.listeners.iter().all(|listener| !listener.tls), "{name}");
        }
        let config = good("http://localhost:3000, http://127.0.0.1:3001 { respond 200 }");
        for (address, name) in [("127.0.0.1:3000", "localhost"), ("[::1]:3000", "localhost"), ("127.0.0.1:3001", "127.0.0.1")] {
            let listener = config.listeners.iter().find(|listener| listener.address.to_string() == address);
            assert!(listener.is_some_and(|listener| listener.hosts.find(name).is_some()), "{address}");
        }
    }

    #[test]
    fn only_names_of_this_machine_keep_others_out() {
        let cases = [
            ("localhost:81 { respond 200 }", ["127.0.0.1:81", "[::1]:81"]),
            ("a.localhost:81, *.localhost:81 { respond 200 }", ["127.0.0.1:81", "[::1]:81"]),
            ("[::1]:81, 127.0.0.1:81 { respond 200 }", ["127.0.0.1:81", "[::1]:81"]),
            // Others may come for one of the names.
            ("localhost:81, 10.0.0.1:81 { respond 200 }", ["0.0.0.0:81", "[::]:81"]),
            ("localhost:81 { respond 200 }\n:81 { respond 200 }", ["0.0.0.0:81", "[::]:81"]),
            ("localhost.example:81 { respond 200 }", ["0.0.0.0:81", "[::]:81"]),
            // Somebody has said so.
            ("localhost { listen 0.0.0.0:81; listen [::]:81; respond 200 }", ["0.0.0.0:81", "[::]:81"]),
        ];
        for (text, expected) in cases {
            let mut all: Vec<String> = good(text).listeners.iter().map(|listener| listener.address.to_string()).collect();
            all.sort();
            assert_eq!(all, expected, "{text}");
        }
    }

    #[test]
    fn rules_that_nobody_uses_are_not_loaded() {
        let sets = |text: &str| good(text).rules.iter().map(|set| (set.built_in.is_some(), set.files.len())).collect::<Vec<_>>();
        assert_eq!(sets("rules off\na.test {\nfiles /a\n}\n"), []);
        assert_eq!(sets("a.test {\nfiles /a\n/b {\nrules off\n}\n}\n"), [(true, 0)]);
        assert_eq!(sets("a.test {\nrules on own.conf\nfiles /a\n/b {\nrules own.conf\n}\n}\n"), [(true, 1), (false, 1)]);
        // Two files for records need no second set, and a site without a record needs one.
        let text = "rules log a.log\na.test { files /a }\nb.test { rules log b.log; rules responses on; files /a }\n";
        let config = good(&format!("{text}c.test {{ rules log b.log; files /a; /b {{ rules log off }} }}\n"));
        let sets: Vec<_> = config.rules.iter().map(|set| (set.is_logged, set.responses)).collect();
        assert_eq!(sets, [(true, None), (true, Some(true)), (false, None)]);
        assert_eq!(config.rule_logs, [PathBuf::from("a.log"), PathBuf::from("b.log")]);
        let logs: Vec<_> = config.sites.iter().map(|site| site.area.settings.rule_log).collect();
        assert_eq!(logs, [Some(0), Some(1), Some(1)]);
    }

    #[test]
    fn one_word_says_who_checks() {
        for (line, built_in, files, watch) in [
            ("rules on", Some(BuiltIn::Engine), 0, false),
            ("rules watch", Some(BuiltIn::Engine), 0, true),
            ("rules owasp", Some(BuiltIn::Owasp), 0, false),
            ("rules watch owasp", Some(BuiltIn::Owasp), 0, true),
            ("rules owasp own.conf", Some(BuiltIn::Owasp), 1, false),
            ("rules on own.conf", Some(BuiltIn::Engine), 1, false),
            ("rules own.conf", None, 1, false),
            ("rules \"owasp\"", None, 1, false),
        ] {
            let config = good(&format!("a.test {{\n{line}\nfiles /a\n}}\n"));
            let set = &config.rules[0];
            let is_watching = config.sites[0].area.settings.watch;
            assert_eq!((set.built_in, set.files.len(), is_watching), (built_in, files, watch), "{line}");
        }
    }

    #[test]
    fn messages_are_read_where_a_line_says_so() {
        for (text, expected) in [
            ("", Messages::Unread),
            ("rules websocket on", Messages::Texts),
            ("rules websocket on binary", Messages::All),
            ("rules websocket on; rules websocket off", Messages::Unread),
        ] {
            let config = good(&format!("rules websocket off\na.test {{ files /a; {text} }}\n"));
            assert_eq!(config.sites[0].area.settings.rule_messages, expected, "{text}");
            // The rules are the same ones, whether they read messages or not.
            assert_eq!(config.rules.len(), 1);
        }
    }

    #[test]
    fn the_first_site_speaks_for_a_port() {
        let names = |text: &str| {
            let config = good(text);
            config.sites[config.listeners[0].hosts.any().unwrap().site].names[0].clone()
        };
        let sites: String = ('b'..='z').map(|name| format!("{name}.test:81 {{ respond 200 }}\n")).collect();
        assert_eq!(names(&sites), "b.test:81");
        assert_eq!(names(&format!("{sites}* {{ listen :81; respond 200 }}")), "*");
    }

    #[test]
    fn blocks_have_what_is_around_them_and_what_shorter_paths_have() {
        let config = good(
            "localhost {
                header X-Site yes
                app 127.0.0.1:3000
                /admin/* { allow 10.0.0.0/8 }
                /admin/export/* { timeout answer 10m; timeout half-closed 5s }
                /login limit 5/m per client
                *.png, *.jpg expires 30d
                /api/* app 127.0.0.1:4000
            }",
        );
        let find = |path: &str| config.sites[0].find(path.as_bytes()).clone();
        let export = find("/admin/export/all");
        assert_eq!(export.settings.access.len(), 2, "the shorter path protects the longer one");
        assert_eq!(export.settings.times.answer, Duration::from_secs(600));
        assert_eq!(find("/admin/").settings.times.answer, Settings::default().times.answer);
        assert_eq!(export.settings.times.half_closed, Duration::from_secs(5));
        assert_eq!(find("/admin/").settings.times.half_closed, Duration::from_secs(10));
        assert!(find("/").settings.access.is_empty());
        for path in ["/", "/admin/x", "/admin/export/x", "/login", "/a.png", "/api/x"] {
            let area = find(path);
            assert!(matches!(area.answer, Answer::App(_)), "{path}");
            assert_eq!(area.settings.headers.len(), 1, "{path}");
        }
        assert_eq!((find("/login").settings.limits.len(), find("/login/x").settings.limits.len()), (1, 0));
        assert_eq!(find("/a/b.JPG").settings.expires, Some(Expires::In(30 * 86400)));
        let times = ["03:00", "23:59:30", "00:00", "24:00", "3:00", "03:60", "03:00:00:00", "03", "+3:00", ""];
        assert_eq!(times.map(time_of_day), [Some(10800), Some(86370), Some(0), None, None, None, None, None, None, None]);
        // The longest beginning is taken before a pattern.
        assert_eq!(find("/api/a.png").settings.expires, None);
    }

    #[test]
    fn a_list_says_nothing_about_the_others_if_a_line_says_so() {
        let short = |list: &Access| list.iter().map(|(allow, net, _)| (*allow, net.is_some())).collect::<Vec<_>>();
        let (some, others, one) = ((true, true), (false, false), (false, true));
        for (lines, wanted) in [
            ("allow 10.0.0.0/8", vec![some, others]),
            ("allow 10.0.0.0/8\ndeny none", vec![some]),
            ("deny none\nallow 10.0.0.0/8", vec![some]),
            // A block has a list of its own, and it may be empty.
            ("allow 10.0.0.0/8\n/a/* deny none", vec![]),
            ("deny 192.0.2.1\n/a/* { allow 10.0.0.0/8; deny none }", vec![some]),
            ("allow 10.0.0.0/8\ndeny none\n/a/* { timeout answer 1m }", vec![some]),
        ] {
            let config = good(&format!("example.com {{\nrespond 200\n{lines}\n}}"));
            assert_eq!(short(&config.sites[0].find(b"/a/").settings.access), wanted, "{lines}");
            // What stands above the sites holds for all of them.
            let above = good(
                &format!("{lines}\nexample.com {{ respond 200 }}").replace("\n/a/* {", "\nb.test {").replace("/a/*", "deny 192.0.2.1\n"),
            );
            assert_eq!(short(&above.sites[0].area.settings.access).contains(&others), lines == "allow 10.0.0.0/8", "{lines}");
        }
        // A condition comes before the list of its block, and changes nothing for those whom neither names.
        for (block, wanted) in [("deny none", vec![one, some]), ("", vec![one, some, others])] {
            let config =
                good(&format!("example.com {{\nrespond 200\nallow 10.0.0.0/8\n{block}\nif {{method}} is POST {{ deny 192.0.2.1 }}\n}}"));
            assert_eq!(short(&config.sites[0].area.cases[0].settings.access), wanted);
        }
        for (lines, wanted) in
            [("allow 10.0.0.0/8", vec![some, others]), ("allow 10.0.0.0/8; deny none", vec![some]), ("deny none", vec![])]
        {
            let config = good(&format!("deny 192.0.2.1\ntcp://:3306 {{ app 10.0.0.5:3306; {lines} }}"));
            assert_eq!(short(&config.streams[0].access), wanted, "{lines}");
        }
        for (wrong, why) in [("deny none 10.0.0.0/8", "nothing may follow \"none\""), ("allow none", "addresses like 10.0.0.0/8")] {
            let problems = read(&format!("example.com {{\nrespond 200\n{wrong}\n}}")).err().unwrap();
            assert!(problems.contains(why), "{problems}");
        }
    }

    #[test]
    fn a_line_that_lets_in_everybody_is_named_where_one_condition_is_enough() {
        let notes = |lines: &str| {
            let (config, notes) = read(&format!("example.com {{\nrespond 200\n{lines}\n/a/* {{ timeout answer 1m }}\n}}")).unwrap();
            let list = config.sites[0].area.settings.access.len();
            (list, notes.into_iter().map(|note| note.text).collect::<Vec<_>>())
        };
        let (count, said) = notes("need any\nallow 10.0.0.0/8\nallow all\nask 127.0.0.1:1");
        assert_eq!((count, said.len()), (2, 1), "{said:?}");
        assert!(said[0].starts_with("with \"need any\" this line lets in everybody, and nobody is asked for a password here."), "{said:?}");
        // This is what version 1.0.0 has made of a file of nginx.
        let (count, said) = notes("match like nginx\nneed any\nallow 10.0.0.0/8\nallow all\nask 127.0.0.1:1");
        assert_eq!((count, said.len()), (1, 1), "{said:?}");
        assert!(said[0].starts_with("this line is left out, because") && said[0].contains("Write \"deny none\" here"), "{said:?}");
        for fine in [
            "need any\nallow 10.0.0.0/8\nask 127.0.0.1:1",
            "need any\nallow 10.0.0.0/8\ndeny none\nask 127.0.0.1:1",
            "need any\ndeny all\nask 127.0.0.1:1",
            "need any\nallow all",
            "need all\nallow all\nask 127.0.0.1:1",
        ] {
            assert_eq!(notes(fine).1, [""; 0], "{fine}");
        }
    }

    #[test]
    fn a_rule_that_a_folder_keeps_from_its_paths_is_named() {
        let notes = |lines: &str| {
            let (_, notes) = read(&format!("example.com {{\nfiles /var/www\n{lines}\n}}")).unwrap();
            // Whoever has such a file already can still start the server.
            assert!(notes.iter().all(|note| matches!(note.fix, Fix::Nothing)), "{lines}");
            notes.into_iter().map(|note| (note.at.line, note.text)).collect::<Vec<_>>()
        };
        for rule in ["deny all", "login /etc/users", "respond 403", "internal", "allow 10.0.0.0/8", "ask 127.0.0.1:1"] {
            let said = notes(&format!("*.sec {rule}\n/dl/* expires 30d\n/open/* expires 1d"));
            assert_eq!((said.len(), said[0].0), (1, 3), "{rule} {said:?}");
            assert!(said[0].1.contains("the block /dl/*, /open/*, because"), "{said:?}");
            assert!(said[0].1.ends_with("inside that block: /dl/* { ... }"), "{said:?}");
        }
        assert_eq!(notes("~* ^/(a|b)/x deny all\n/dl/* expires 30d").len(), 1);
        for fine in [
            "*.sec deny all",
            "*.sec expires 1d\n/dl/* expires 30d",
            "*.sec deny all\n/dl/* {\nexpires 30d\n*.sec deny all\n}",
            "*.sec deny all\n/dl/* deny all",
            "*.sec deny all\n/dl/* internal",
            "*.sec deny all\n/dl/* respond 204",
            "login /etc/users\n*.sec expires 1d\n/dl/* expires 30d",
            "~ ^/other/.*[.]sec$ deny all\n/dl/* expires 30d",
            "~* ^/other/.*[.]sec$ deny all\n/dl/* expires 30d",
            "match like nginx\n~ [.]sec$ deny all\n/dl/* expires 30d",
        ] {
            assert_eq!(notes(fine), [], "{fine}");
        }
        assert_eq!(notes("~ ^/dl?/.*[.]sec$ deny all\n/dl/* expires 30d").len(), 1);
        // A condition in the rule decides here, also below another one.
        for rule in [
            "if {client} is not 192.0.2.1 { deny all }",
            "if {client} is not 192.0.2.1 { respond 403 }",
            "if {client} is not 192.0.2.1 { login /etc/users }",
            "if {method} is POST { expires 1d }\nif {method} is GET { expires 2d\nif {client} is not 192.0.2.1 { deny all } }",
        ] {
            let rule = rule.replace(" {", " {\n").replace(" }", "\n}").replace("{\nclient", "{client").replace("{\nmethod", "{method");
            let said = notes(&format!("~ [.]sec$ {{\n{rule}\n}}\n/dl/* expires 30d"));
            assert_eq!((said.len(), said.first().map(|note| note.0)), (1, Some(3)), "{rule} {said:?}");
        }
        let inner = "if {client} is not 192.0.2.1 {\ndeny all\n}";
        let other = "if {client} is not 192.0.2.1 {\nexpires 1d\n}";
        assert_eq!(notes(&format!("~ [.]sec$ {{\n{inner}\n}}\n/dl/* {{\n{other}\n}}")).len(), 1);
        for fine in [
            format!("~ [.]sec$ {{\n{inner}\n}}"),
            format!("~ [.]sec$ {{\n{inner}\n}}\n/dl/* deny all"),
            format!("~ [.]sec$ {{\n{inner}\n}}\n/dl/* {{\nexpires 30d\n{inner}\n}}"),
            "*.sec allow 10.0.0.0/8\n/dl/* allow 10.0.0.0/8".to_owned(),
            // This one counts in every block.
            format!("{inner}\n~ [.]sec$ expires 1d\n/dl/* expires 30d"),
            format!("{inner}\n~ [.]sec$ {{\nif {{method}} is POST {{\nexpires 1d\n}}\n}}\n/dl/* expires 30d"),
        ] {
            assert_eq!(notes(&fine), [], "{fine}");
        }
    }

    #[test]
    fn a_name_with_https_that_listens_without_tls_is_named() {
        let notes = |names: &str, listen: &str| {
            let (_, notes) = read(&format!("{names} {{\nrespond 200\n{listen}\n}}")).unwrap();
            notes.into_iter().map(|note| (note.at.line, format!("{} {:?}", note.text, note.fix))).collect::<Vec<_>>()
        };
        let said = notes("shop.lan https://a.example.com:8443", "listen 127.0.0.1:8443 proxy");
        assert_eq!((said.len(), said[0].0), (1, 3), "{said:?}");
        assert!(said[0].1.contains("a.example.com is written with https://"), "{said:?}");
        assert!(said[0].1.contains("listen 127.0.0.1:8443 proxy tls"), "{said:?}");
        for (names, listen) in [
            ("https://a.example.com:8443", "listen 127.0.0.1:8443 tls"),
            ("https://a.example.com", "listen 80\nlisten 443 tls"),
            ("a.example.com", "listen 127.0.0.1:8080"),
            ("http://a.example.com", "listen 127.0.0.1:8080"),
        ] {
            assert_eq!(notes(names, listen), [], "{names} {listen}");
        }
    }

    #[test]
    fn like_nginx_patterns_come_first_and_blocks_stand_alone() {
        let config = good(
            "localhost {
                match like nginx
                app 127.0.0.1:3000
                /admin/* { allow 10.0.0.0/8; app 127.0.0.1:3000 }
                /admin/export/* { app 127.0.0.1:3000 }
                ^~ /static/* { files /var/static }
                ~ \\.png$ { files /var/pictures }
                = /admin/a.png { respond 204 }
            }",
        );
        let find = |path: &str| config.sites[0].find(path.as_bytes()).clone();
        assert!(find("/admin/export/x").settings.access.is_empty());
        assert_eq!(who(&config, 0, "/admin/b.png"), "~ \\.png$");
        assert_eq!(who(&config, 0, "/admin/a.png"), "= /admin/a.png");
        assert_eq!(who(&config, 0, "/static/a.png"), "^~ /static/*");
    }

    #[test]
    fn files_come_before_the_application() {
        for text in ["localhost { files /var/www; app :3000 }", "localhost { app :3000; files /var/www }"] {
            let config = good(text);
            let area = &config.sites[0].area;
            assert!(matches!(area.answer, Answer::Files), "{text}");
            assert!(matches!(&area.settings.tries, Some((_, Otherwise::Answer(other))) if matches!(**other, Answer::App(_))), "{text}");
        }
        let config = good("localhost { files /var/www; app :3000; /api/* app :4000 }");
        let api = config.sites[0].find(b"/api/x");
        assert!(matches!(api.answer, Answer::App(_)) && api.settings.tries.is_none(), "files do not come before another application");
    }

    #[test]
    fn a_group_finds_out_who_is_well() {
        let check = |line: &str| {
            let config = good(&format!("group shop {{\n10.0.0.5:8080\n{line}\n}}\nexample.com app shop"));
            config.groups[0].check.clone()
        };
        let seconds = Duration::from_secs;
        assert_eq!(check(""), None);
        let usual =
            Check { path: None, grpc: None, every: seconds(2), within: seconds(2), statuses: vec![], host: None, fails: 2, passes: 2 };
        assert_eq!(check("check"), Some(usual.clone()));
        assert_eq!(check("check /health"), Some(Check { path: Some("/health".into()), ..usual.clone() }));
        let slower = Check { path: Some("/health".into()), every: seconds(10), within: seconds(10), ..usual.clone() };
        assert_eq!(check("check /health every 10s"), Some(slower.clone()));
        let all = Check { within: seconds(1), statuses: vec![(200, 200), (301, 399)], fails: 3, passes: 1, ..slower };
        assert_eq!(
            check("check /health status 200 301-399 host shop.test passes 1 within 1s fails 3 every 10s"),
            Some(Check { host: Some("shop.test".into()), ..all })
        );
        let grpc = Check { grpc: Some(String::new()), ..usual.clone() };
        assert_eq!(check("check grpc"), Some(grpc.clone()));
        assert_eq!(check("check grpc status 12"), Some(Check { statuses: vec![(12, 12)], ..grpc.clone() }));
        let service = Check { grpc: Some("shop.v1.Cart".into()), host: Some("shop.test".into()), fails: 3, ..grpc };
        assert_eq!(check("check grpc shop.v1.Cart host shop.test fails 3"), Some(service));
        // A script in FastCGI cannot be asked for a path, and a connection is enough.
        let text = |line: &str| format!("group php {{\n127.0.0.1:9000\n{line}\n}}\nexample.com {{\nfiles /var/www\nphp php\n}}");
        assert_eq!(good(&text("check every 5s")).groups[0].check, Some(Check { every: seconds(5), within: seconds(5), ..usual }));
        for line in ["check /health", "check grpc"] {
            let refused = read(&text(line)).err().unwrap();
            assert!(refused.contains("a question in HTTP"), "{refused}");
        }
    }

    #[test]
    fn php_in_one_line() {
        let config = good("localhost { files /var/www; php /run/php.sock }");
        let find = |path: &str| config.sites[0].find(path.as_bytes()).clone();
        assert!(matches!(find("/").answer, Answer::Files));
        assert!(find("/index.php").answer.fcgi().is_some_and(|fcgi| fcgi.is_checked && !fcgi.keeps));
        assert!(find("/blog/x.php/y").answer.fcgi().is_some());
        assert!(matches!(find("/").settings.tries, Some((_, Otherwise::Path(_)))));
    }

    #[test]
    fn the_files_for_a_folder_beside_php() {
        let index = |lines: &str| {
            let config = good(&format!("localhost {{ files /var/www; {lines} }}"));
            config.sites[0].find(b"/").settings.index.clone()
        };
        assert_eq!(index("php /run/php.sock"), [Text::fixed("index.php"), Text::fixed("index.html")]);
        for lines in ["index start.php; php /run/php.sock", "php /run/php.sock; index start.php"] {
            assert_eq!(index(lines), [Text::fixed("start.php")], "{lines}");
        }
    }

    #[test]
    fn blocks_have_the_rules_of_shorter_paths() {
        let text =
            "rules on\nexample.com {\n rules on /own.conf\n app 127.0.0.1:1\n /a/* {\n rules on /a.conf\n }\n /a/b/* app 127.0.0.1:2\n}";
        let config = good(text);
        let files = |path: &str| {
            let rules = config.sites[0].find(path.as_bytes()).settings.rules.unwrap();
            config.rules[rules].files.iter().map(|file| file.display().to_string()).collect::<Vec<_>>()
        };
        assert_eq!([files("/"), files("/a/x"), files("/a/b/x")], [["/own.conf"], ["/a.conf"], ["/a.conf"]]);
    }

    #[test]
    fn a_question_above_the_sites_holds_for_all_of_them() {
        let config = good("ask 127.0.0.1:9/verify { pass X-Role }\na.example {\n files /var/www\n}\nb.example {\n files /var/www\n}");
        assert_eq!(config.sites.len(), 2);
        assert!(config.sites.iter().all(|site| site.area.settings.ask.as_ref().is_some_and(|ask| ask.sets.len() == 1)));
    }

    #[test]
    fn headers_of_an_answer_replace_those_of_the_visitor() {
        let text = "example.com {\n app-header Remote-User nobody\n ask 127.0.0.1:9/verify { pass Remote-User X-Role }\n app 127.0.0.1:1
            /open/* {\n ask off\n }\n}";
        let config = good(text);
        for path in ["/", "/open/x"] {
            let settings = &config.sites[0].find(path.as_bytes()).settings;
            let own =
                |name: &str| settings.app_headers.iter().filter(|(own, _)| own == name).map(|(_, text)| text.clone()).collect::<Vec<_>>();
            let slot = |name: &str| config.slots.iter().position(|slot| slot == name).unwrap();
            assert_eq!(own("Remote-User"), [Some(Value::Slot(slot("ask.remote-user")).into())], "{path}");
            assert_eq!(own("X-Role"), [Some(Value::Slot(slot("ask.x-role")).into())], "{path}");
        }
        let ask = config.sites[0].area.settings.ask.as_ref().unwrap();
        let Beside::App(asked) = &ask.who else { panic!() };
        assert!(asked.settings.app_headers.iter().any(|(name, text)| name == "Remote-User" && text.is_none()));
        assert_eq!(
            ask.sets.iter().map(|(_, text)| text.clone()).collect::<Vec<_>>(),
            ["remote-user", "x-role"].map(|name| { Text::from(Value::AppHeader(name.to_owned())) })
        );
    }

    #[test]
    fn a_second_one_is_asked_like_the_application() {
        let text =
            "example.com {\n ask 127.0.0.1:9/verify { set {who} {app.header.x-user} }\n copy 127.0.0.1:4000 without body\n app 127.0.0.1:1
            app-header X-Who {who}\n /open/* {\n ask off\n copy /second\n }\n /none/* {\n ask /check\n copy off\n }\n}";
        let config = good(text);
        let whom = |who: &Beside| match who {
            Beside::Path(path) => path.as_fixed().unwrap().to_owned(),
            Beside::App(area) => {
                let Answer::App(app) = &area.answer else { panic!() };
                assert!(area.settings.app_headers.iter().any(|(name, _)| name == "X-Who") && area.settings.ask.is_none());
                let path = if let Some(NewPath::Whole(path)) = &app.path { path.as_fixed().unwrap() } else { "" };
                format!("{}{path}", config.groups[if let To::Group(number) = app.to { number } else { 9 }].name)
            }
        };
        let all = |path: &str| {
            let settings = &config.sites[0].find(path.as_bytes()).settings;
            let copies = settings.copies.iter().map(|copy| format!("{} {}", whom(&copy.who), copy.with_body));
            (settings.ask.as_ref().map(|ask| whom(&ask.who)), copies.collect::<Vec<_>>().join(", "))
        };
        assert_eq!(all("/"), (Some("127.0.0.1:9/verify".to_owned()), "127.0.0.1:4000 false".to_owned()));
        assert_eq!(all("/open/x"), (None, "127.0.0.1:4000 false, /second true".to_owned()));
        assert_eq!(all("/none/x"), (Some("/check".to_owned()), String::new()));
    }

    #[test]
    fn files_are_only_tried_where_they_are() {
        let config = good(
            "localhost {
                files /var/www
                try {path} /index.html
                /api/* app 127.0.0.1:3000
                /own/* { try {path} @last; app 127.0.0.1:3000 }
                /deep/* index a.html
                @last respond 404
            }",
        );
        let tries = |path: &str| config.sites[0].find(path.as_bytes()).settings.tries.clone();
        assert!(tries("/").is_some() && tries("/deep/x").is_some() && tries("/own/x").is_some());
        assert!(tries("/api/x").is_none(), "the application would never be asked");
    }

    #[test]
    fn scripts_are_never_files() {
        for text in [
            "localhost { ~ \\.php$ { files /var/www; php /run/php.sock } }",
            "localhost { ~ \\.php$ { php /run/php.sock; files /var/www } }",
            "localhost { files /var/www; php /run/php.sock }",
            "localhost { files /var/www; ~ \\.php$ fastcgi 127.0.0.1:9000 }",
        ] {
            let config = good(text);
            let area = config.sites[0].find(b"/a/x.php");
            assert!(area.answer.fcgi().is_some() && area.settings.root.is_some(), "{text}");
        }
    }

    #[test]
    fn a_star_gets_a_certificate_with_a_program_for_the_dns() {
        for text in [
            "certificates letsencrypt dns run /bin/my-dns\nexample.com, *.example.com { files /var/www }",
            "example.com, *.example.com { certificates letsencrypt dns run /bin/my-dns; files /var/www }",
        ] {
            let config = good(text);
            let Certificate::Automatic { issuer, names, .. } = &config.sites[0].tls.certificate else { panic!("{text}") };
            assert_eq!(names, &["example.com", "*.example.com"]);
            assert_eq!(config.issuers[*issuer].dns, Some(Dns::Run("/bin/my-dns".into())));
        }
        let config = good("certificates letsencrypt dns cloudflare /etc/a.token\n*.example.com { files /var/www }");
        assert_eq!(config.issuers.last().unwrap().dns, Some(Dns::Token(DnsHost::Cloudflare, "/etc/a.token".into())));
        for (word, host) in [("hetzner", DnsHost::Hetzner), ("digitalocean", DnsHost::DigitalOcean)] {
            let config = good(&format!("certificates letsencrypt dns {word} /etc/a.token\n*.example.com {{ files /var/www }}"));
            assert_eq!(config.issuers.last().unwrap().dns, Some(Dns::Token(host, "/etc/a.token".into())));
        }
        let config = good("certificates letsencrypt dns route53 /etc/a.key\n*.example.com { files /var/www }");
        assert_eq!(config.issuers.last().unwrap().dns, Some(Dns::Route53("/etc/a.key".into())));
        assert!(config.secrets.contains(&"/etc/a.key".into()));
        for server in ["192.0.2.53", "192.0.2.53:5353", "ns1.example.com", "[2001:db8::1]:53"] {
            let config =
                good(&format!("certificates letsencrypt me@example.com dns rfc2136 {server} a.key\n*.example.com {{ files /var/www }}"));
            assert_eq!(config.issuers.last().unwrap().dns, Some(Dns::Update(server.to_owned(), "a.key".into())));
        }
        for wrong in
            ["route53 wJalrXUtnFEMI/K7MDENG/bPx", "rfc2136 192.0.2.53", "rfc2136 192.0.2.53 abc/def==", "rfc2136 /etc/a.key 192.0.2.53"]
        {
            assert!(read(&format!("certificates letsencrypt dns {wrong}\n*.example.com {{ files /var/www }}")).is_err(), "{wrong}");
        }
    }

    #[test]
    fn public_addresses_have_certificates_too() {
        let public = ["example.com", "a.b.example.org", "*.example.com", "8.8.8.8", "[2606:4700::1111]"];
        let others = ["localhost", "nas", "a.local", "10.0.0.1", "192.0.2.1", "[::1]", "[fd00::1]", "100.64.0.1", "~^a", ""];
        assert!(public.iter().all(|name| is_public(name)) && !others.iter().any(|name| is_public(name)));
    }

    #[test]
    fn a_link_does_not_say_by_itself_how_long_it_is_good() {
        let site = |rest: &str| read(&format!("localhost {{\nfiles /var/www\nsigned {{query.s}} until {{query.until}} of {rest}\n}}"));
        for text in ["\"{query.until}{path} key\"", "\"{path} {signed.until} key\""] {
            assert!(site(text).is_ok(), "{text}");
        }
        let said = site("\"{path} key\"").err().unwrap();
        assert!(said.contains("anybody can write a later one"), "{said}");
    }

    #[test]
    fn a_block_leaves_its_path_out() {
        let config = good(
            "localhost {
                /old/* files /var/old
                /data* files /var/data
                /api/* app 10.0.0.1:80/v1/
                /same/* app 10.0.0.1:80
            }",
        );
        let find = |path: &str| config.sites[0].find(path.as_bytes()).clone();
        assert_eq!(find("/old/a").settings.root.as_ref().map(|root| root.skip), Some(4));
        assert_eq!(find("/data1").settings.root.as_ref().map(|root| root.skip), Some(5));
        assert!(matches!(&find("/api/a").answer, Answer::App(App { path: Some(NewPath::Start { skip: 5, by }), .. }) if by == "/v1/"));
        assert!(matches!(find("/same/a").answer, Answer::App(App { path: None, .. })));
    }

    #[test]
    fn values_get_names() {
        let config = good(
            "map {app-of} from {host} { shop.test 10.0.0.1:80; *.shop.test 10.0.0.2:80; ~^x(?<n>\\d+) 10.0.0.3:80; else 10.0.0.4:80 }
            map {side} from {client} by share { 10% a; else b }
            map {inside} from {client} by address { 10.0.0.0/8 1; 10.1.0.0/16 2; else 0 }
            * {
                set {brand} {header.x-brand}
                if {brand} is \"\" { set {brand} none }
                if {inside} = 0 { respond 403 }
                app-header X-Brand {brand}
                app {app-of}
            }",
        );
        assert_eq!(config.maps.len(), 3);
        assert!(config.slots.contains(&"brand".to_owned()) && config.slots.contains(&"n".to_owned()));
        assert_eq!(config.maps[2].nets[0].0.bits, 16, "the narrowest comes first");
        assert_eq!(config.maps[1].shares[0].0, (1u64 << 32) / 10);
        let find = |map: usize, value: &str| config.maps[map].find(value.as_bytes()).0.as_fixed().unwrap().to_owned();
        for (name, last) in [("Shop.test", 1), ("a.shop.test", 2), ("x12", 3), ("other.test", 4)] {
            assert_eq!(find(0, name), format!("10.0.0.{last}:80"));
        }
        assert_eq!(["10.1.2.3", "10.2.2.3", "11.0.0.1", "no address"].map(|address| find(2, address)), ["2", "1", "0", "0"]);
        let share = (0..1000).filter(|n| find(1, &format!("10.0.{}.{}", n / 256, n % 256)) == "a").count();
        assert!((60..140).contains(&share), "{share} of 1000 are not 10%");
        assert_eq!(config.sites[0].steps.len(), 3);
        assert!(matches!(&config.sites[0].area.answer, Answer::App(App { to: To::Text(_), .. })));
    }

    #[test]
    fn limits_and_caches_are_shared_by_name() {
        let config = good(
            "limit 100/s per client as all
            a.test { /x limit 5/m per {header.x-key} burst 10 wait 5; respond 200 }
            b.test { cache 200 301 10m any 1m; cache-stale updating failure 502; app :1; limit 3 connections per client }",
        );
        assert_eq!(config.counters.len(), 3);
        assert_eq!(
            config.counters.iter().map(|counter| (counter.rate, counter.burst)).collect::<Vec<_>>(),
            [(Rate::new(100, 1), 100), (Rate::new(1, 12), 10), (None, 3)]
        );
        let x = config.sites[0].find(b"/x");
        assert_eq!(x.settings.limits.iter().map(|limit| (limit.burst, limit.waiting)).collect::<Vec<_>>(), [(100, 0), (10, 5)]);
        let cache = &config.sites[1].area.settings.cache;
        assert_eq!(cache.times, [(vec![200, 301], Duration::from_secs(600)), (vec![0], Duration::from_secs(60))]);
        assert_eq!(config.caches.len(), 1);
    }

    #[test]
    fn the_first_site_has_a_name_that_two_want() {
        let (config, notes) = read("http://a.test { respond 200 }\nhttp://a.test, http://b.test { respond 201 }").unwrap();
        assert_eq!(port(&config, 80).hosts.find("a.test").map(|target| target.site), Some(0));
        assert_eq!(port(&config, 80).hosts.find("b.test").map(|target| target.site), Some(1));
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn reads_sizes_times_rates_and_nets() {
        assert_eq!(time("18446744073709551615s1000ms"), None);
        assert_eq!(time("1s1000ms"), Some(Duration::from_secs(2)));
        assert_eq!((size("512KB"), size("1g"), size("7"), size("x")), (Some(512 << 10), Some(1 << 30), Some(7), None));
        assert_eq!(
            (time("1h30m"), time("500ms"), time("5"), time("x")),
            (Some(Duration::from_secs(5400)), Some(Duration::from_millis(500)), Some(Duration::from_secs(5)), None)
        );
        assert_eq!((rate("20/s"), rate("10r/m"), rate("0/s")), (Rate::new(20, 1).zip(Some(20)), Rate::new(1, 6).zip(Some(10)), None));
        assert!(net("10.0.0.0/8").is_some_and(|net| net.holds(IpAddr::from([10, 1, 2, 3])) && !net.holds(IpAddr::from([11, 0, 0, 0]))));
        assert!(net("10.0.0.0/33").is_none() && net("::1").is_some());
    }

    #[test]
    fn an_application_can_speak_grpc() {
        let all = [("grpc://10.0.0.1", false, 80), ("grpcs://10.0.0.1", true, 443), ("grpc://10.0.0.1:50051", false, 50051)];
        for (address, tls, port) in all {
            let config = good(&format!("http://a.test {{\n  app {address}\n}}\n"));
            let Answer::App(app) = &config.sites[0].area.answer else { panic!("{address}") };
            assert!(app.is_grpc() && app.tls == tls, "{address}");
            assert!(matches!(config.groups[0].members[0].address, Address::Ip(_, own) if own == port), "{address}");
        }
    }

    #[test]
    fn an_application_can_be_asked_with_http2() {
        let all =
            [("h2c://10.0.0.1", false, 80), ("h2://10.0.0.1/shop/", true, 443), ("h2c://10.0.0.1:8080, h2c://10.0.0.2:8080", false, 8080)];
        for (address, tls, port) in all {
            let config = good(&format!("http://a.test {{\n  app {address}\n}}\n"));
            let Answer::App(app) = &config.sites[0].area.answer else { panic!("{address}") };
            assert!(app.is_http2() && app.tls == tls && app.path.is_some() == address.contains("/shop/"), "{address}");
            assert!(
                config.groups[0].members.iter().all(|member| matches!(member.address, Address::Ip(_, own) if own == port)),
                "{address}"
            );
        }
    }

    #[test]
    fn a_login_with_a_provider_needs_only_the_client() {
        let config = good("example.com {\n  login with https://accounts.example.com { client my-shop }\n  app :3000\n}");
        let own = config.sites[0].area.settings.sign_in.clone().unwrap();
        let usual = SignIn {
            at: own.at,
            issuer: "https://accounts.example.com".to_owned(),
            client: "my-shop".to_owned(),
            secret: None,
            scopes: vec!["openid".to_owned()],
            needs: Vec::new(),
            keep: Duration::from_secs(12 * 60 * 60),
            back: "/.jetgate/login".to_owned(),
            key: None,
        };
        assert_eq!(*own, usual);
    }

    #[test]
    fn a_login_with_a_provider_keeps_what_its_block_says() {
        let config = good(
            "example.com {
                login with http://localhost:8080/realms/shop/ {
                    client my-shop
                    secret file shop.secret
                    scope email openid
                    scope \"profile email\"
                    for groups staff admin
                    for email_verified true
                    keep 1h30m
                    back /welcome
                    key file /etc/jetgate/session.key
                }
                app :3000
                app-header remote-user {login.email}
            }",
        );
        let own = config.sites[0].area.settings.sign_in.clone().unwrap();
        assert_eq!((&*own.issuer, &*own.back), ("http://localhost:8080/realms/shop/", "/welcome"));
        assert_eq!(
            (own.secret.as_deref(), own.key.as_deref()),
            (Some(Path::new("shop.secret")), Some(Path::new("/etc/jetgate/session.key")))
        );
        assert_eq!(own.scopes, ["openid", "email", "profile"]);
        let need = |claim: &str, values: &[&str]| (claim.to_owned(), values.iter().map(|value| (*value).to_owned()).collect::<Vec<_>>());
        assert_eq!(own.needs, [need("groups", &["staff", "admin"]), need("email_verified", &["true"])]);
        assert_eq!(own.keep, Duration::from_secs(90 * 60));
        let email = Text::from(Value::Login("email".to_owned()));
        assert!(config.sites[0].area.settings.app_headers.iter().any(|(_, text)| text.as_ref() == Some(&email)));
    }

    #[test]
    fn of_two_logins_the_inner_one_counts() {
        let config = good(
            "a.example.com {
                login with https://accounts.example.com { client all }
                app :3000
                /shop/* login with https://accounts.example.com { client shop }
                /staff/* login /etc/jetgate/users
                /public/* login off
            }
            b.example.com {
                login /etc/jetgate/users
                app :3000
                /shop/* login with https://accounts.example.com { client shop }
                /file/* login \"with\"
                /public/* login off
            }",
        );
        for (site, path, file, client) in [
            (0, "/", None, Some("all")),
            (0, "/shop/a", None, Some("shop")),
            (0, "/staff/a", Some("/etc/jetgate/users"), None),
            (0, "/public/a", None, None),
            (1, "/", Some("/etc/jetgate/users"), None),
            (1, "/shop/a", None, Some("shop")),
            (1, "/file/a", Some("with"), None),
            (1, "/public/a", None, None),
        ] {
            let settings = &config.sites[site].find(path.as_bytes()).settings;
            assert_eq!(settings.login.as_ref().and_then(Login::file), file.map(Path::new), "{site} {path}");
            assert_eq!(settings.sign_in.as_ref().map(|sign_in| &*sign_in.client), client, "{site} {path}");
        }
    }

    #[test]
    fn a_session_does_not_travel_in_the_open() {
        let site = |head: &str, line: &str| {
            read(&format!("{head} {{\n  {line}\n  login with https://accounts.example.com {{ client my-shop }}\n  app :3000\n}}"))
        };
        for head in ["http://example.com", "example.com:80", "http://192.0.2.1", ":8080"] {
            assert!(site(head, "").is_err_and(|text| text.contains("in the open")), "{head}");
        }
        for head in ["example.com", "http://example.com, https://example.com", "localhost", "http://127.0.0.1:81", "http://a.localhost:81"]
        {
            assert!(site(head, "").is_ok(), "{head}");
        }
        // Another server has the TLS.
        for (head, line) in [("example.com", "listen 127.0.0.1:81"), ("http://example.com", "trust 10.0.0.1")] {
            assert!(site(head, line).is_ok(), "{line}");
        }
    }

    #[test]
    fn a_page_behind_a_login_with_a_provider_is_kept_only_with_a_claim_in_the_key() {
        for (key, is_kept) in [("", false), ("cache-key {host}{uri}{token.sub}", false), ("cache-key {host}{uri}{login.sub}", true)] {
            let login = "login with https://accounts.example.com { client my-shop }";
            let (config, notes) = read(&format!("example.com {{\n  {login}\n  app :3000\n  cache 1m\n  {key}\n}}")).unwrap();
            assert_eq!(config.sites[0].area.settings.cache.store.is_some(), is_kept, "{key}");
            assert_eq!(notes.len(), usize::from(!is_kept), "{key}");
        }
    }
}
