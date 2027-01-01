//! What a configuration means. The server follows this and nothing else, whatever language it was written in.
use crate::{
    allowed::Allowed,
    pattern::Pattern,
    quick::Quick,
    spelling::Spelling,
    tree::At,
    value::{Piece, Text, Value},
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Default)]
pub struct Config {
    pub workers: Option<usize>,
    /// The most memory for visitors. Otherwise it is as much as the system can give.
    pub memory: Option<u64>,
    /// The words that name a file from the folder of the configuration.
    pub relative: Vec<(At, String)>,
    /// The files with keys, passwords and other secrets, as the configuration names them.
    pub secrets: Vec<PathBuf>,
    /// The files that it was read from, with their full paths. No visitor gets them.
    pub read: std::sync::Arc<[PathBuf]>,
    /// Where the files of `include` and the like were looked for, with stars.
    pub sought: std::sync::Arc<[PathBuf]>,
    /// The claims that a text of this configuration names as `{login.NAME}`. A session has to keep them.
    pub login_claims: Vec<String>,
    /// Who the server becomes once it has opened its ports.
    pub user: Option<(String, Option<String>)>,
    /// Where the number of the process is written for scripts.
    pub pid_file: Option<PathBuf>,
    /// How long the last answers may take when the server ends.
    pub finish: Option<Duration>,
    /// Where files are made for what does not fit into memory.
    pub temporary: Option<PathBuf>,
    /// They say where an address is. The first one that has an answer counts.
    pub countries: Vec<PathBuf>,
    /// The values that only these files can say, each with the first place where it stands.
    pub places: Vec<(At, crate::value::Value)>,
    /// Each message of the server is one line of JSON.
    pub messages_json: bool,
    pub listeners: Vec<Listener>,
    pub sites: Vec<Site>,
    /// Sites with `tcp://`, `tls://` or `udp://` in their head.
    pub streams: Vec<Stream>,
    /// The ports for datagrams. One for connections with the same number stands in `listeners`, and the two do not meet.
    pub datagrams: Vec<DatagramPort>,
    pub groups: Vec<Group>,
    /// Counters that limits use.
    pub counters: Vec<Counter>,
    pub maps: Vec<Map>,
    /// The names that `set`, and the names in patterns, give to values.
    pub slots: Vec<String>,
    pub formats: Vec<(String, LogFormat)>,
    pub logs: Vec<LogFile>,
    /// Every set of rules that a block uses.
    pub rules: Vec<RuleSet>,
    /// The files for records about what rules find.
    pub rule_logs: Vec<PathBuf>,
    /// The rules that the server brings with it stay as they are, and no newer ones are fetched.
    pub keeps_rules: bool,
    pub caches: Vec<CacheStore>,
    pub issuers: Vec<Issuer>,
    pub dns: Vec<IpAddr>,
    pub cluster: Option<Cluster>,
    /// Containers may ask for sites with their labels.
    pub docker: Option<Docker>,
    /// How many blocks there are.
    pub areas: usize,
}

/// Whom to ask which containers run.
#[derive(Debug, Clone, Default)]
pub struct Docker {
    pub place: DockerPlace,
    /// Nobody has named the place, so it is no mistake if nothing is there.
    pub is_usual: bool,
    /// The sites of the containers in our own words, as they came into this configuration.
    pub sites: String,
    /// The number of the file that this text counts as.
    pub file: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerPlace {
    Socket(PathBuf),
    /// A name or an address with its port, where something stands in front of the socket and passes on only what may be asked.
    Tcp(String),
}

impl Default for DockerPlace {
    fn default() -> Self {
        Self::Socket(crate::containers::USUAL.into())
    }
}

/// Several servers that share their limits and purges. Each of them has the same lines.
#[derive(Debug, Clone)]
pub struct Cluster {
    pub at: At,
    /// All of them, this server too.
    pub members: Vec<IpAddr>,
    /// The file with the key that only they have.
    pub key: PathBuf,
    /// Where they hear each other, over UDP.
    pub port: u16,
}

impl Config {
    /// The TLS of a site by its number. Those whose connections are sent on have their numbers behind the websites, and only
    /// `tls://` has any.
    pub fn tls(&self, number: usize) -> Option<&Tls> {
        match self.sites.get(number) {
            Some(site) => Some(&site.tls),
            None => self.streams.get(number - self.sites.len())?.tls.as_ref(),
        }
    }

    /// The TLS of all who have some, with their numbers.
    pub fn all_tls(&self) -> impl Iterator<Item = (usize, &Tls)> {
        (0..self.sites.len() + self.streams.len()).filter_map(|number| Some((number, self.tls(number)?)))
    }
}

/// An address where clients come in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub address: Address,
    pub tls: bool,
    /// Another server in front says who the client is, with the PROXY protocol.
    pub proxy: bool,
    pub hosts: Hosts,
    /// The names whose connections are sent on, beside those of the websites.
    pub streams: Streams,
}

/// Which connections are sent on, by the name in their TLS greeting. The numbers are places in `Config::streams`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Streams {
    pub exact: Quick<String, usize>,
    /// `*.example.com` without the star, the longest first.
    pub ends: Vec<(String, usize)>,
    /// Who gets everybody else. Such a port has no websites.
    pub other: Option<usize>,
}

impl Streams {
    pub fn is_empty(&self) -> bool {
        !self.has_names() && self.other.is_none()
    }

    /// Whether somebody has to read the greeting to know where a connection goes.
    pub fn has_names(&self) -> bool {
        !self.exact.is_empty() || !self.ends.is_empty()
    }
}

impl Listener {
    /// The stream for the name in a greeting, in small letters, or for a connection without a name. If there is none, the connection
    /// is for the websites of this port, and if there are none either, for nobody.
    pub fn stream(&self, name: Option<&str>) -> Option<usize> {
        let Streams { exact, ends, other } = &self.streams;
        let Some(name) = name else { return *other };
        if let Some(&number) = exact.get(name) {
            return Some(number);
        }
        let is_end = |end: &str| name.len() > end.len() && name.ends_with(end);
        let found = ends.iter().find(|(end, _)| is_end(end));
        // A website that has the whole name, or more of it, comes first.
        let has_more = |end: &str| found.is_none_or(|(own, _)| end.len() > own.len());
        if self.hosts.exact.contains_key(name.as_bytes()) || self.hosts.ends.iter().any(|(end, _)| is_end(end) && has_more(end)) {
            return None;
        }
        found.map(|&(_, number)| number).or(*other)
    }
}

/// Which site belongs to a name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hosts {
    pub exact: Quick<Vec<u8>, Target>,
    /// `*.example.com` without the star, the longest first.
    pub ends: Vec<(String, Target)>,
    /// `www.example.*` without the star, the longest first.
    pub starts: Vec<(String, Target)>,
    pub patterns: Vec<(Pattern, Target)>,
    pub other: Option<Target>,
    pub first: Option<Target>,
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Ip(ip, port) => write!(f, "{}", SocketAddr::new(*ip, *port)),
            Self::Name(name, port) => write!(f, "{name}:{port}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// The number of a site, and whether this port only sends people to HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub site: usize,
    pub to_https: bool,
}

impl Hosts {
    /// The site that speaks for this port as long as nobody has said a name.
    pub fn any(&self) -> Option<Target> {
        self.other.or(self.first)
    }

    /// All that a name can lead to.
    pub fn all(&self) -> impl Iterator<Item = Target> {
        let named = self.exact.values().chain(self.ends.iter().chain(&self.starts).map(|(_, target)| target));
        named.chain(self.patterns.iter().map(|(_, target)| target)).chain(&self.other).chain(&self.first).copied()
    }

    /// The site for a name in small letters.
    pub fn find(&self, host: impl AsRef<[u8]>) -> Option<Target> {
        let host = host.as_ref();
        if let Some(&target) = self.exact.get(host) {
            return Some(target);
        }
        let host = std::str::from_utf8(host).ok()?;
        let end = self.ends.iter().find(|(end, _)| host.len() > end.len() && host.ends_with(&**end));
        let start = || self.starts.iter().find(|(start, _)| host.len() > start.len() && host.starts_with(&**start));
        if let Some(&(_, target)) = end.or_else(start) {
            return Some(target);
        }
        let pattern = self.patterns.iter().find(|(pattern, _)| pattern.is_match(host.as_bytes()));
        pattern.map(|&(_, target)| target).or(self.other)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(IpAddr, u16),
    Name(String, u16),
    Unix(PathBuf),
}

/// An address of this machine that gets datagrams. They carry no name, so all of them go to one site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramPort {
    pub address: SocketAddr,
    /// The place in `Config::streams`.
    pub stream: usize,
}

/// What holds for the datagrams of a site with `udp://`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagrams {
    /// After so many answers to one datagram, the way back to its visitor is over. None: only when nothing has moved for `Stream::idle`.
    pub answers: Option<u32>,
}

/// A site with `tcp://`, `tls://` or `udp://`: its connections or datagrams go on to an application, whatever is spoken in them.
#[derive(Debug, Clone)]
pub struct Stream {
    pub at: At,
    /// As they were written.
    pub names: Vec<String>,
    /// With it, jetgate opens TLS and sends on what is inside. Without it, a connection goes on as it came.
    pub tls: Option<Tls>,
    /// With it, datagrams are sent on, and no connections: a site with `udp://`.
    pub udp: Option<Datagrams>,
    /// The number of the group that it goes to.
    pub app: usize,
    /// The address of this machine that its connections to the application come from.
    pub app_from: Option<IpAddr>,
    /// Tells the application who the visitor is.
    pub app_proxy: Option<ProxyProtocol>,
    /// See `Settings::trust_front`.
    pub trust_front: Option<Vec<Net>>,
    /// How long the application may take to accept a connection.
    pub connect: Duration,
    /// A connection on which nothing has moved for so long is ended, and so is the way back of a visitor's datagrams.
    pub idle: Duration,
    /// For TCP and TLS, the time without traffic once either side has finished writing.
    pub idle_after_fin: Duration,
    pub access: Access,
    /// The files that get a line for every connection.
    pub logs: Vec<PathBuf>,
}

/// The versions of the PROXY protocol: one line of text, or a few bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    V1,
    V2,
}

#[derive(Clone, Debug)]
pub struct Site {
    pub at: At,
    /// As they were written.
    pub names: Vec<String>,
    pub tls: Tls,
    pub steps: Vec<Step>,
    /// What answers when no block does, and the blocks.
    pub area: Arc<Area>,
    /// Blocks that are only called by others.
    pub named: HashMap<String, Arc<Area>>,
    /// Those of its names of which it fills in what they have found.
    pub patterns: Vec<Pattern>,
    /// Some of its steps, or of those in its blocks, are late.
    pub asks_who: bool,
    /// The blocks that open as a drive while a condition judges the path, and where it stands. It has to be looked at for each path that a program
    /// means.
    pub judging: Vec<(usize, At)>,
    pub by_method: ByMethod,
    /// What its rules have to know about other spellings of a path. Nothing if they do not go by the path, or if no program answers.
    pub readings: Option<Box<Readings>>,
    /// The headers, in small letters, in which its applications learn from this server who the visitor is. They believe them, so no visitor brings
    /// one along, whichever block answers.
    pub told: Vec<String>,
}

/// What programs may take for the same path, as far as the names of the blocks in a site tell it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Readings {
    /// Conditions judge the path, so each spelling has to be judged by itself.
    pub judges: bool,
    /// The names of blocks for just one path, as they are written. Whoever asks for one of them gets it, and nothing else is meant.
    pub exact: HashSet<Vec<u8>>,
    /// The blocks for just one path whose names have capitals: those of each block by their names in small letters.
    pub small: HashMap<usize, HashMap<Vec<u8>, usize>>,
    /// Some names or patterns have capitals, or one of the patterns has.
    pub has_capitals: bool,
    pub has_pattern: bool,
    /// The numbers of the blocks whose rules need a part that a pattern has found in the path, such as `limit 5/m per {1}`.
    pub parts: HashSet<usize>,
    /// Paths in small letters that lead to other rules with a slash at the end more or less.
    pub slashes: HashSet<Vec<u8>>,
    /// The same may hold for any path because of a pattern: with a slash more, or with one less.
    pub adds: bool,
    pub takes: bool,
}

/// Whether rules of a site go by the method, and then for which requests a method counts too that a header or the query names for the application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ByMethod {
    #[default]
    No,
    /// For those that say that they only read.
    Reading,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// Where the certificate was named.
    pub at: At,
    pub certificate: Certificate,
    pub oldest: Version,
    pub newest: Version,
    pub ciphers: Vec<String>,
    /// Only visitors whose key exchange holds against a quantum computer get in.
    pub quantum_safe: bool,
    /// Visitors may come with HTTP/3.
    pub http3: bool,
    /// Who has to have signed the certificates of clients, and whether every client needs one.
    pub clients: Option<(PathBuf, bool)>,
    /// The lists of those certificates that their authorities have taken back.
    pub revoked: Option<PathBuf>,
}

impl Default for Tls {
    fn default() -> Self {
        Self {
            at: At::default(),
            certificate: Certificate::None,
            oldest: Version::V12,
            newest: Version::V13,
            ciphers: Vec::new(),
            quantum_safe: false,
            http3: true,
            clients: None,
            revoked: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    V12,
    V13,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Certificate {
    /// None was asked for.
    #[default]
    None,
    /// Ordered from this issuer, for these names. Pairs of chain and key that are there already are used until a new one is due.
    Automatic {
        issuer: usize,
        names: Vec<String>,
        files: Vec<Pair>,
    },
    Files(Vec<Pair>),
    /// Made by this machine itself, because these names are only known here or in its network. Addresses have no brackets.
    Local {
        names: Vec<String>,
    },
}

/// The files of a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pair {
    pub chain: PathBuf,
    pub key: PathBuf,
    /// For a key that is locked: a file with one password in each line.
    pub password: Option<PathBuf>,
}

impl Pair {
    /// The same files, those with a relative path in this folder.
    pub fn below(&self, base: &std::path::Path) -> Self {
        let password = self.password.as_ref().map(|file| base.join(file));
        Self { chain: base.join(&self.chain), key: base.join(&self.key), password }
    }
}

/// Someone who gives certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    pub url: String,
    pub email: Option<String>,
    /// A key that binds the account to one that exists already.
    pub account: Option<(String, String)>,
    /// Who changes the DNS of the domains, so that names are proven there.
    pub dns: Option<Dns>,
    /// Where `dns` stands.
    pub at: At,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns {
    /// A program.
    Run(PathBuf),
    /// A company that hosts the DNS, with the file that holds a token.
    Token(DnsHost, PathBuf),
    /// Amazon Route 53, with the file that holds a key.
    Route53(PathBuf),
    /// A DNS server that takes changes itself (RFC 2136), with the file that holds the key for them.
    Update(String, PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsHost {
    Cloudflare,
    Hetzner,
    DigitalOcean,
}

/// A part of a site: the site itself, or a block for some paths.
#[derive(Debug, Clone, Default)]
pub struct Area {
    pub at: At,
    /// No other block of the configuration has the same.
    pub number: usize,
    /// Its first words, for people.
    pub title: String,
    /// Blocks that say nothing else than the one around them share its settings.
    pub settings: Arc<Settings>,
    pub steps: Vec<Step>,
    pub answer: Answer,
    pub below: Vec<Arc<Area>>,
    /// Which of those below answers which path.
    pub exact: Quick<Vec<u8>, usize>,
    /// The longest first. The last word says whether it is taken before any pattern.
    pub starts: Vec<(Vec<u8>, usize, bool)>,
    pub patterns: Vec<(Pattern, usize)>,
    /// It fills in parts that a pattern has found, or a block below does.
    pub keeps_parts: bool,
    /// The same block in each case in which a condition is met, one in it or one around it.
    pub cases: Vec<Arc<Area>>,
    /// The number of the block that this is a case of, or its own.
    pub block: usize,
}

/// Who answers.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Answer {
    #[default]
    Nobody,
    /// The folder is in the settings.
    Files,
    App(App),
    Respond(Respond),
    /// The numbers of the server, for people or for Prometheus.
    Metrics {
        short: bool,
    },
    Purge(TakeOut),
}

/// Takes the pages with this key out of a store, or with a star at its end all whose keys begin so.
#[derive(Debug, Clone, PartialEq)]
pub struct TakeOut {
    pub store: usize,
    pub key: Text,
    /// The number of the answer if there were none.
    pub missing: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    pub root: Text,
    /// So many bytes of the path are left out: the block's own.
    pub skip: usize,
    /// The root names the file itself.
    pub is_file: bool,
    /// The rest of the path follows without a slash, as nginx has it: `/docs.html` for a `location /docs`.
    pub is_plain: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub to: To,
    pub tls: bool,
    /// The path the application gets. Without it, it gets the client's.
    pub path: Option<NewPath>,
    pub speaks: Speaks,
}

/// The language of an application.
#[derive(Debug, Clone, PartialEq)]
pub enum Speaks {
    /// HTTP/1.1.
    Http,
    Fcgi(Box<Fcgi>),
    /// gRPC, and so HTTP/2.
    Grpc,
    /// HTTP/2. All else is as with HTTP/1.1.
    Http2,
}

impl App {
    pub fn fcgi(&self) -> Option<&Fcgi> {
        if let Speaks::Fcgi(fcgi) = &self.speaks { Some(fcgi) } else { None }
    }

    pub fn is_grpc(&self) -> bool {
        matches!(self.speaks, Speaks::Grpc)
    }

    pub fn is_http2(&self) -> bool {
        matches!(self.speaks, Speaks::Http2)
    }
}

/// Where requests are sent.
#[derive(Debug, Clone, PartialEq)]
pub enum To {
    Group(usize),
    /// Known only when the request is.
    Text(Text),
}

#[derive(Debug, Clone, PartialEq)]
pub enum NewPath {
    /// The first bytes of the path are replaced.
    Start {
        skip: usize,
        by: String,
    },
    Whole(Text),
}

/// The protocol of an application that does not speak HTTP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Dialect {
    #[default]
    FastCgi,
    Uwsgi,
    Scgi,
    /// It is asked for a key, and sends the page that is stored there.
    Memcached,
}

impl Dialect {
    /// What an application behind a line of this name speaks.
    pub fn of(line: &str) -> Option<Self> {
        Some(match line {
            "php" | "fastcgi" => Self::FastCgi,
            "uwsgi" => Self::Uwsgi,
            "scgi" => Self::Scgi,
            "memcached" => Self::Memcached,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::FastCgi => "FastCGI",
            Self::Uwsgi => "uwsgi",
            Self::Scgi => "SCGI",
            Self::Memcached => "memcached",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Fcgi {
    pub dialect: Dialect,
    /// What stands for a folder.
    pub index: Option<Text>,
    /// Finds the script and what follows it in a path.
    pub split: Option<Pattern>,
    /// Where the application sees the folder, if that is another place.
    pub root: Option<Text>,
    /// The whole path lies below that place, also what the block leaves out.
    pub is_whole: bool,
    /// A script that is not there is not asked for.
    pub is_checked: bool,
    /// Its connections stay open for the next request.
    pub keeps: bool,
    /// Which plugin of uWSGI runs the program.
    pub modifiers: [u8; 2],
    /// What memcached is asked for.
    pub key: Option<Text>,
    /// The bits in the flags of a page from memcached that say it is packed with gzip.
    pub gzip: u32,
    pub params: Vec<(String, Text, bool)>,
}

impl Answer {
    /// The application, if it speaks FastCGI, uwsgi or SCGI.
    pub fn fcgi(&self) -> Option<&Fcgi> {
        if let Self::App(app) = self { app.fcgi() } else { None }
    }
}

impl PartialEq for Area {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}

impl Area {
    /// The application of this block that speaks FastCGI, uwsgi or SCGI.
    pub fn fcgi(&self) -> Option<&Fcgi> {
        let other = || if let Some((_, Otherwise::Answer(answer))) = &self.settings.tries { answer.fcgi() } else { None };
        self.answer.fcgi().or_else(other)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Respond {
    /// 444 ends the connection without a word.
    pub status: u16,
    /// Where a redirect leads, or what the answer says.
    pub text: Option<Text>,
    pub at: Written,
}

/// Several addresses that do the same work.
#[derive(Debug, Clone, Default)]
pub struct Group {
    pub name: String,
    pub members: Vec<Member>,
    pub pick: Pick,
    /// How many idle connections each worker keeps.
    pub keep: usize,
    pub keep_time: Duration,
    pub check: Option<Check>,
    /// While all members are at their limit, so many requests wait for one of them, for so long at most.
    pub queue: Option<(usize, Duration)>,
    /// A visitor stays with the member that answered first. This is the name of the cookie that says which, and how long it is kept.
    pub sticky: Option<(String, Option<Duration>)>,
}

/// How the server finds out by itself whether the members of a group are well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// What it asks for. Without a path, a connection is enough.
    pub path: Option<String>,
    /// It asks in gRPC instead, for this service or, if there is no name, for the application as a whole.
    pub grpc: Option<String>,
    pub every: Duration,
    /// How long an answer may take.
    pub within: Duration,
    /// The answers that are good, each from the first to the last status. None: from 200 to 399. In gRPC, what is good beside a service that
    /// is well.
    pub statuses: Vec<(u16, u16)>,
    /// The name that it asks for, if it is not the address.
    pub host: Option<String>,
    /// So many checks in a row have to go wrong until a member is left out, and so many have to pass until it is back.
    pub fails: u32,
    pub passes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub address: Address,
    pub weight: u32,
    pub backup: bool,
    pub down: bool,
    /// So many failures within this time take it out for this time. Zero: never.
    pub failures: u32,
    pub pause: Duration,
    /// So many requests at a time at most, in all workers together. Zero: any number.
    pub limit: u32,
    /// Once it is back, its share of the requests grows from nothing to its weight within this time. Zero: it has all of it at once.
    pub slow_start: Duration,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum Pick {
    #[default]
    Turns,
    LeastBusy,
    /// The one that is likely to answer first, by how long it has taken lately and how much it has to do.
    Fastest,
    Random,
    /// The same value always leads to the same member.
    By(Text),
}

/// What happens before a block answers, in this order.
#[derive(Debug, Clone)]
pub enum Step {
    Set(usize, Text),
    Rewrite {
        pattern: Pattern,
        to: Text,
        then: Then,
    },
    /// Only the first of them that is met counts.
    If(Vec<Branch>),
    Respond(Respond),
    /// Leaves out the steps that follow.
    Break,
    /// One that asks who the visitor is. It is only done once that is known.
    Late(Box<Step>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// The steps go on.
    GoOn,
    /// The blocks are looked at again.
    Again,
    Stop,
    Redirect(u16),
}

impl Step {
    /// Whether some visitors get an error here instead of an answer.
    pub fn turns_away(&self) -> bool {
        match self {
            Self::Respond(said) => said.status >= 400,
            Self::If(branches) => branches.iter().any(|branch| branch.steps.iter().any(Self::turns_away)),
            Self::Late(step) => step.turns_away(),
            _ => false,
        }
    }

    /// The step itself, whenever it is done.
    pub fn inner(&self) -> &Self {
        if let Self::Late(step) = self { step } else { self }
    }
}

/// What is done if a condition is met.
#[derive(Debug, Clone)]
pub struct Branch {
    pub at: At,
    /// Without one it is for all requests that are left.
    pub test: Option<Test>,
    pub steps: Vec<Step>,
    /// If there is more in it than steps, the block has cases for it. This is added to the number of the case, so all conditions that are met
    /// count together. With `match like nginx` it is the number itself, because only the last one counts there.
    pub case: Option<usize>,
}

/// What becomes of the cookies of an application before visitors get them. Of each list the first one that fits counts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Cookies {
    /// The domain that has to be there, and the one that comes instead.
    pub domains: Vec<(Fits, Text)>,
    /// The same for the start of a path.
    pub paths: Vec<(Fits, Text)>,
    /// The name of a cookie. An empty pattern fits all.
    pub flags: Vec<(Fits, CookieFlags)>,
}

/// What a value has to be.
#[derive(Debug, Clone, PartialEq)]
pub enum Fits {
    Text(Text),
    Pattern(Pattern),
}

/// What a cookie says about itself. Nothing: as the application has written it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieFlags {
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    /// An empty text takes it away.
    pub same_site: Option<&'static str>,
}

/// What everything that fits a pattern begins with, if that can be seen at once.
pub fn beginning(pattern: &str) -> &str {
    let pattern = pattern.strip_prefix("(?i)").unwrap_or(pattern);
    let Some(rest) = pattern.strip_prefix('^').filter(|rest| !rest.contains('|')) else { return "" };
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '/' | '-' | '_')).unwrap_or(rest.len());
    // The last sign may be one that does not have to be there.
    let is_free = rest[end..].starts_with(['?', '*', '{']);
    &rest[..end.saturating_sub(is_free.into())]
}

/// Whether one of two paths begins like the other one, as far as both go.
pub fn is_near(own: impl AsRef<[u8]>, start: &[u8]) -> bool {
    let (own, length) = (own.as_ref(), own.as_ref().len().min(start.len()));
    own[..length].eq_ignore_ascii_case(&start[..length])
}

#[derive(Debug, Clone, PartialEq)]
pub enum Test {
    /// Neither empty nor `0`.
    Holds(Text),
    /// Is one of these.
    Is(Text, Vec<Text>),
    /// Is an address in one of these networks.
    Within(Text, Vec<Net>),
    Matches(Text, Pattern),
    /// The same, but what the groups of another pattern have found stays.
    Fits(Text, Pattern),
    Exists(Text, Kind),
    Not(Box<Test>),
    /// Each of these holds.
    All(Vec<Test>),
    /// At least one of these holds.
    Any(Vec<Test>),
}

impl Test {
    /// Everything that it looks at.
    pub fn texts(&self) -> Vec<&Text> {
        match self {
            Self::Holds(text) | Self::Within(text, _) | Self::Matches(text, _) | Self::Fits(text, _) | Self::Exists(text, _) => vec![text],
            Self::Is(one, others) => std::iter::once(one).chain(others).collect(),
            Self::Not(test) => test.texts(),
            Self::All(tests) | Self::Any(tests) => tests.iter().flat_map(Self::texts).collect(),
        }
    }

    /// The same, but what the groups of another pattern have found stays.
    pub fn without_groups(self) -> Self {
        match self {
            Self::Matches(text, pattern) => Self::Fits(text, pattern),
            Self::Not(test) => Self::Not(Box::new(test.without_groups())),
            Self::All(tests) => Self::All(tests.into_iter().map(Self::without_groups).collect()),
            Self::Any(tests) => Self::Any(tests.into_iter().map(Self::without_groups).collect()),
            other => other,
        }
    }

    /// Whether it looks at the path of a request, or at the file that belongs to it.
    pub fn reads_path(&self) -> bool {
        self.texts().iter().any(|text| text.reads_path())
    }

    /// Whether it judges the path of some requests that begin like this.
    pub fn judges_below(&self, start: &[u8]) -> bool {
        match self {
            Self::Is(text, others) => {
                let is_below = |own: &str| own.len() + 1 >= start.len() && is_near(own, start);
                text.reads_path() && others.iter().any(|other| other.as_fixed().is_none_or(is_below))
            }
            Self::Matches(text, pattern) | Self::Fits(text, pattern) => text.reads_path() && is_near(beginning(pattern.text()), start),
            Self::All(tests) => self.reads_path() && tests.iter().filter(|test| test.reads_path()).all(|test| test.judges_below(start)),
            Self::Any(tests) => self.reads_path() && tests.iter().any(|test| !test.reads_path() || test.judges_below(start)),
            _ => self.reads_path(),
        }
    }

    /// Whether nothing in it depends on a request.
    pub fn is_always_the_same(&self) -> bool {
        let is_fixed = |text: &Text| text.as_fixed().is_some();
        match self {
            Self::Holds(text) | Self::Within(text, _) | Self::Matches(text, _) | Self::Fits(text, _) => is_fixed(text),
            Self::Is(one, others) => is_fixed(one) && others.iter().all(is_fixed),
            Self::Exists(..) => false,
            Self::Not(test) => test.is_always_the_same(),
            Self::All(tests) | Self::Any(tests) => tests.iter().all(Self::is_always_the_same),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Anything,
    File,
    Folder,
    Program,
}

/// Gives a value for a value.
#[derive(Debug, Clone)]
pub struct Map {
    pub name: String,
    pub from: Text,
    /// In small letters.
    pub exact: Quick<Vec<u8>, usize>,
    pub ends: Vec<(Vec<u8>, usize)>,
    pub starts: Vec<(Vec<u8>, usize)>,
    pub patterns: Vec<(Pattern, usize)>,
    /// The narrowest first.
    pub nets: Vec<(Net, usize)>,
    /// Shares of the whole in 1/2^32, for tests with a part of the visitors.
    pub shares: Vec<(u64, usize)>,
    pub values: Vec<Text>,
    pub other: Text,
}

impl Map {
    /// Whether it has different values for some of the paths that begin like this.
    pub fn tells_apart(&self, start: &[u8]) -> bool {
        let near = |own: &[u8]| is_near(own, start);
        let others = !self.ends.is_empty() || !self.nets.is_empty() || !self.shares.is_empty();
        others
            || self.exact.keys().any(|own| near(own))
            || self.starts.iter().any(|(own, _)| near(own))
            || self.patterns.iter().any(|(pattern, _)| near(beginning(pattern.text()).as_bytes()))
    }

    /// The value that belongs to this one, and the pattern that has found it.
    pub fn find(&self, value: &[u8]) -> (&Text, Option<&Pattern>) {
        self.find_without(value, |_| false)
    }

    /// The same, when some of its patterns do not count.
    pub fn find_without(&self, value: &[u8], is_out: impl Fn(&Pattern) -> bool) -> (&Text, Option<&Pattern>) {
        if let Some(number) = self.listed(value) {
            return (&self.values[number], None);
        }
        let found = self.patterns.iter().find(|(pattern, _)| pattern.is_match(value) && !is_out(pattern));
        found.map_or((&self.other, None), |(pattern, number)| (&self.values[*number], Some(pattern)))
    }

    /// The number of the value if this one is listed without a pattern.
    fn listed(&self, value: &[u8]) -> Option<usize> {
        if !self.nets.is_empty() {
            let address = std::str::from_utf8(value).ok()?.parse().ok()?;
            return self.nets.iter().find(|(net, _)| net.holds(address)).map(|&(_, number)| number);
        }
        if !self.shares.is_empty() {
            let share = u64::from(share(value));
            return self.shares.iter().find(|&&(end, _)| share < end).map(|&(_, number)| number);
        }
        let small = value.to_ascii_lowercase();
        let end = || self.ends.iter().find(|(end, _)| small.ends_with(end)).map(|&(_, number)| number);
        let start = || self.starts.iter().find(|(start, _)| small.starts_with(start)).map(|&(_, number)| number);
        self.exact.get(&small).copied().or_else(end).or_else(start)
    }
}

/// Where a value lies among all, evenly spread. It is the one that nginx takes, so everybody stays in the part where they were.
fn share(value: &[u8]) -> u32 {
    const MIX: u32 = 0x5bd1_e995;
    let mut hash = value.len() as u32;
    let mut words = value.chunks_exact(4);
    for word in &mut words {
        let mut k = u32::from_le_bytes([word[0], word[1], word[2], word[3]]).wrapping_mul(MIX);
        k ^= k >> 24;
        hash = hash.wrapping_mul(MIX) ^ k.wrapping_mul(MIX);
    }
    let rest = words.remainder();
    if !rest.is_empty() {
        hash ^= rest.iter().rev().fold(0, |all, &c| all << 8 | u32::from(c));
        hash = hash.wrapping_mul(MIX);
    }
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(MIX);
    hash ^ hash >> 15
}

/// A range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    pub address: IpAddr,
    pub bits: u8,
}

impl Net {
    pub fn new(address: IpAddr, bits: u8) -> Option<Self> {
        (bits <= if address.is_ipv4() { 32 } else { 128 }).then_some(Self { address, bits })
    }

    pub fn holds(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(address)) => {
                (u32::from(net) ^ u32::from(address)).checked_shr(32 - u32::from(self.bits)).unwrap_or(0) == 0
            }
            (IpAddr::V6(net), IpAddr::V6(address)) => {
                (u128::from(net) ^ u128::from(address)).checked_shr(128 - u32::from(self.bits)).unwrap_or(0) == 0
            }
            _ => false,
        }
    }
}

#[derive(Clone, Default)]
pub struct LogFormat {
    pub text: Text,
    pub is_json: bool,
}

impl LogFormat {
    pub fn new(text: Text) -> Self {
        let is_json = matches!(text.0.first(), Some(Piece::Fixed(start)) if start.starts_with('{'));
        Self { text, is_json }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFile {
    pub path: PathBuf,
    pub format: usize,
}

/// Counts requests or connections for a limit.
#[derive(Debug, Clone, PartialEq)]
pub struct Counter {
    pub name: String,
    pub key: Text,
    /// None: it counts connections.
    pub rate: Option<Rate>,
    /// The largest burst of the lines that use it.
    pub burst: u32,
}

impl Counter {
    /// Whether it counts the same. What was counted stays when only the burst is another one.
    pub fn is_like(&self, other: &Self) -> bool {
        (&self.name, &self.key, self.rate) == (&other.name, &other.key, other.rate)
    }
}

/// So many requests in so many seconds, in the smallest numbers that say it. Neither is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    requests: u32,
    seconds: u32,
}

impl Rate {
    pub fn new(requests: u32, seconds: u32) -> Option<Self> {
        let (mut common, mut rest) = (requests, seconds);
        while rest > 0 {
            (common, rest) = (rest, common % rest);
        }
        (requests > 0 && seconds > 0).then(|| Self { requests: requests / common, seconds: seconds / common })
    }

    /// What it makes up for in so many thousandths of a second, in thousandths of a request.
    pub fn forgives(self, time: u64) -> u64 {
        time.saturating_mul(self.requests.into()) / u64::from(self.seconds)
    }

    /// How many thousandths of a second it takes for so many thousandths of a request.
    pub fn takes(self, count: u64) -> u64 {
        count.saturating_mul(self.seconds.into()) / u64::from(self.requests)
    }

    /// In a second, in thousandths and rounded up. Servers of a cluster with version 1.0.0 know it like this.
    pub fn rounded(self) -> u64 {
        (u64::from(self.requests) * 1000).div_ceil(self.seconds.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStore {
    pub name: String,
    pub size: u64,
    /// Forgotten if nobody has asked for it this long.
    pub idle: Duration,
    pub disk: Option<CacheDisk>,
    /// One address may have several pages here, whose keys end with different lines.
    pub has_forms: bool,
}

/// Where the pages of a store stay that have no room in memory, and all of them while no server runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheDisk {
    pub folder: PathBuf,
    pub size: u64,
}

/// What the rules do with the messages of WebSocket connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Messages {
    #[default]
    Unread,
    /// They read texts, and binary messages end the connection.
    Texts,
    /// Binary messages pass too. The rules read those that are texts.
    All,
}

/// Everything that holds for a block, also what it has from the site and from those around it.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    // What is sent to clients.
    pub headers: Vec<HeaderLine>,
    pub errors: Vec<ErrorPage>,
    /// Errors of the application are answered with the pages above.
    pub errors_of_app: bool,
    /// Applications also get the headers of a request whose names have an underscore.
    pub underscores: bool,
    pub compress: Compress,
    pub expires: Option<Expires>,
    pub charset: Option<String>,
    pub recode: Option<Recode>,
    pub types: Arc<crate::types::Types>,
    pub type_of_others: String,
    /// Bytes in a second, for each answer. Zero: as fast as it goes.
    pub speed: u64,
    /// So many bytes of it leave as fast as they can before that.
    pub speed_after: u64,
    pub replace: Vec<Replace>,
    pub includes: Option<Includes>,
    /// The folder opens as a drive.
    pub drive: Option<Drive>,

    // Files.
    pub root: Option<Folder>,
    pub index: Vec<Text>,
    /// What is looked for, and what is done if nothing is there.
    pub tries: Option<(Vec<Text>, Otherwise)>,
    /// A path that is looked for is a folder if a slash ends it, and only a file without one.
    pub exact_tries: bool,
    /// Without the condition of this case, the block tries something else.
    pub tries_by_case: bool,
    /// What is looked for is a folder only if it ends with a slash, and nobody may see a folder without an index.
    pub like_nginx: bool,
    pub list: List,
    /// What stays closed although it lies in the folder.
    pub guard: Guard,
    /// Whether files may be links, and below which folder that counts. Nothing: below that of the site.
    pub links: Links,
    pub links_from: Option<Text>,

    // Who may do what.
    pub signed: Option<Signed>,
    pub access: Access,
    pub login: Option<Login>,
    /// Never beside a `login`: the inner one of the two counts.
    pub sign_in: Option<Arc<SignIn>>,
    pub token: Option<Arc<Token>>,
    pub ask: Option<Ask>,
    /// One of the four above is enough.
    pub any: bool,
    /// Rules for all methods but these.
    pub other_methods: Option<(Vec<String>, Access)>,
    pub internal: bool,
    /// Zero: any size.
    pub upload: u64,
    /// Somebody has chosen it. The messages of a call with gRPC count together only then, because a call may last for days.
    pub is_upload_chosen: bool,
    pub limits: Vec<Limit>,
    pub limit_status: u16,
    pub rules: Option<usize>,
    /// Where those of the above are written that do not say it themselves.
    pub lines: Lines,
    /// The rules only write into the log, and let everybody pass.
    pub watch: bool,
    /// Which file gets a record about each request that the rules find something in.
    pub rule_log: Option<usize>,
    /// Whether the rules read the answers as well. Nothing: as their files say.
    pub rule_responses: Option<bool>,
    /// The applications for which they make exceptions.
    pub profiles: Vec<Profile>,
    /// Whether they read what visitors send over WebSocket.
    pub rule_messages: Messages,
    /// Who is believed about the address of a visitor when a header says it, and that header.
    pub trust: Vec<Net>,
    pub trust_header: Option<String>,
    /// Only the last address of this header counts, even if it is that of somebody who is believed too.
    pub trust_last: bool,
    /// Who of them may say that a visitor has a private address. Nothing: everybody of them. See `Settings::may_name_private`.
    pub trust_private: Option<Vec<Net>>,
    /// Who is believed when the PROXY protocol says it. Without a line about that, it is everybody who reaches such a port.
    pub trust_front: Option<Vec<Net>>,

    // The application.
    pub app_headers: Vec<(String, Option<Text>)>,
    /// See `Settings::checked`.
    pub app_certificate: Option<Checked>,
    /// The name that is asked for and checked with TLS. Without it, that of the address.
    pub app_name: Option<Text>,
    /// The address of this machine that connections to an application come from.
    pub app_from: Option<Text>,
    /// Tells an application who the visitor is, before the request.
    pub app_proxy: Option<ProxyProtocol>,
    /// What this server shows to an application that asks for a certificate: the file with it, and the one with its key.
    pub app_identity: Option<Pair>,
    pub hidden: Vec<String>,
    pub retry: Retry,
    /// Rewrites the start of redirects, or all of one if a pattern fits.
    pub redirects: Vec<(Fits, Text)>,
    pub redirects_as_usual: bool,
    pub cookies: Cookies,
    pub cache: Cache,
    pub copies: Vec<CopyTo>,
    /// It finishes what it has begun, also once the visitor has left.
    pub app_finishes: bool,
    /// Browsers hear what a page needs before the page comes.
    pub early_hints: bool,
    /// What `held_request` and `ahead` say, if somebody has written it down.
    pub hold_requests: Option<u64>,
    pub hold_answers: Option<u64>,

    pub times: Times,
    pub logs: Vec<(usize, Option<Test>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderLine {
    pub name: String,
    pub change: Change,
    /// Also with errors.
    pub always: bool,
}

impl HeaderLine {
    /// A digest describes the original bytes. A variable Cache-Control is checked with the request.
    pub fn keeps_body(&self) -> bool {
        let (Change::Set(text) | Change::Add(text)) = &self.change else { return false };
        let [coding, control, digests @ ..] = &Compress::FIXED;
        let is = |name: &&[u8]| self.name.as_bytes().eq_ignore_ascii_case(name);
        is(coding)
            || digests.iter().any(is)
            || is(control)
                && text.as_fixed().is_some_and(|list| list.split(',').any(|word| word.trim().eq_ignore_ascii_case("no-transform")))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Set(Text),
    Add(Text),
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Links {
    #[default]
    Followed,
    /// Only if the link and what it leads to belong to the same user.
    OfOneOwner,
    Refused,
}

/// Which files are never sent, because nobody wants to show them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Guard {
    Off,
    /// The source of programs. The files of other servers have no word to send backups and keys all the same.
    Scripts,
    /// Backups, keys and copies of databases too.
    #[default]
    On,
}

/// What somebody gets who opens a folder without an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum List {
    /// An error.
    #[default]
    No,
    /// A page, or JSON if a program asks for it.
    Page,
    Json,
}

/// Links that this server lets in only with the right signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    /// The signature in the link, and behind a comma until when it is good.
    pub signature: Text,
    /// What has to be signed.
    pub of: Text,
    pub is_md5: bool,
    /// Nobody is kept out: `{signed}` says how it is, and the steps of the configuration decide.
    pub lets_pass: bool,
}

/// What can be done with the files of a folder over WebDAV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drive {
    pub at: At,
    /// One bit for each of `METHODS`.
    pub methods: u16,
    /// The rights of new files. Whoever may read a file may enter a folder.
    pub mode: Option<u32>,
    /// Folders on the way to a new file are made.
    pub makes_parents: bool,
    /// So many levels of the folder stay: nothing there is deleted or moved away.
    pub keeps: u8,
}

impl Drive {
    pub const METHODS: [&str; 9] = ["PROPFIND", "PUT", "DELETE", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "PROPPATCH"];

    /// The methods that count here.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::METHODS.into_iter().enumerate().filter(move |(at, _)| self.methods >> at & 1 != 0).map(|(_, name)| name)
    }

    pub fn takes(self, method: &[u8]) -> bool {
        self.names().any(|name| name.as_bytes() == method)
    }
}

/// Pages have commands in comments that the server carries out (server-side includes).
#[derive(Debug, Clone, PartialEq)]
pub struct Includes {
    /// Also in the answers of applications. A visitor may have written a part of them.
    pub of_apps: bool,
    /// The types of pages in small letters, or `*`.
    pub types: Vec<String>,
}

/// Texts in another encoding leave as UTF-8.
#[derive(Debug, Clone, PartialEq)]
pub struct Recode {
    /// What they are in if nothing says it.
    pub from: String,
    /// Also if the application says something else.
    pub is_always: bool,
}

/// A text in answers that another one takes the place of. Small and capital letters are the same.
#[derive(Debug, Clone, PartialEq)]
pub struct Replace {
    pub from: Text,
    pub to: Text,
    /// Only the first one in an answer.
    pub is_once: bool,
    /// The types of answers in small letters, or `*`.
    pub types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorPage {
    pub statuses: Vec<u16>,
    /// The status that the client gets instead, or that of the page itself.
    pub status: Option<NewStatus>,
    pub to: Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewStatus {
    Is(u16),
    OfThePage,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Otherwise {
    Status(u16),
    Path(Text),
    Named(String),
    /// Someone else answers.
    Answer(Box<Answer>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compress {
    /// The level of each, or nothing.
    pub gzip: Option<u8>,
    pub brotli: Option<u8>,
    pub zstd: Option<u8>,
    /// Shorter answers stay as they are.
    pub least: usize,
    /// More types than those that are texts anyway, in small letters.
    pub types: Vec<String>,
    /// Files that lie there already, as `style.css.br`.
    pub ready_made: bool,
    /// Whether the server finds out what answers have in common, so that only what is new gets compressed.
    pub learn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expires {
    /// Seconds from now. Negative: do not keep it.
    In(i64),
    /// Until this second of the day comes next.
    At(u32),
    Never,
    Always,
}

/// Who may come in and who may not, in this order. No addresses: everybody.
pub type Access = Vec<(bool, Option<Net>, Written)>;

/// Where a rule is written. Two rules are the same wherever they stand.
#[derive(Debug, Clone, Copy, Default, Eq)]
pub struct Written(pub At);

impl PartialEq for Written {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// The lines of the rules that can keep a visitor out. Each one counts only as long as its rule holds.
/// `access`, `limits`, `token` and `sign_in` know theirs themselves.
#[derive(Debug, Clone, Copy, Default, Eq)]
pub struct Lines {
    pub login: Option<At>,
    pub ask: Option<At>,
    pub signed: Option<At>,
    pub internal: Option<At>,
    /// Nothing: nobody has chosen a size.
    pub upload: Option<At>,
    /// Nothing: nobody has asked for the rules.
    pub rules: Option<At>,
}

impl PartialEq for Lines {
    /// Blocks are the same wherever their lines stand.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Lines {
    /// Whether they are the very same lines. A block that repeats a rule has one of its own.
    pub fn are(&self, others: &Self) -> bool {
        let all = |lines: &Self| [lines.login, lines.ask, lines.signed, lines.internal, lines.upload, lines.rules];
        all(self) == all(others)
    }
}

/// Which of the two firewalls that come with the server checks a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltIn {
    Engine,
    Owasp,
}

/// Rules that a request has to pass.
#[derive(Debug, Clone, Eq)]
pub struct RuleSet {
    /// Those that the server brings with it. Nothing: only the files count.
    pub built_in: Option<BuiltIn>,
    pub files: Vec<PathBuf>,
    /// What they let through although they find something in it.
    pub allowed: Vec<Allowed>,
    pub profiles: Vec<Profile>,
    /// Whether they read the answers as well. Nothing: as the files say.
    pub responses: Option<bool>,
    /// They write records about what they find.
    pub is_logged: bool,
    /// The first line that asks for them.
    pub at: At,
}

impl PartialEq for RuleSet {
    /// They are the same wherever they are written.
    fn eq(&self, other: &Self) -> bool {
        let same = |set: &Self| (set.built_in, set.responses, set.is_logged);
        same(self) == same(other) && self.files == other.files && self.allowed == other.allowed && self.profiles == other.profiles
    }
}

/// The exceptions for an application, by a name that `firewall::profiles` knows.
#[derive(Debug, Clone, Copy, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub at: At,
}

impl PartialEq for Profile {
    /// They are the same wherever they are written.
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

/// Somebody who gets a request beside the one who answers it.
#[derive(Debug, Clone, PartialEq)]
pub enum Beside {
    /// Whoever answers this path of the site.
    Path(Text),
    /// An application, in a block that says how it is asked.
    App(Arc<Area>),
}

/// The tokens (JSON Web Tokens, RFC 7519) that let a visitor in.
#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub at: At,
    pub keys: TokenKeys,
    pub wanted: tokens::Wanted,
    /// Claims, each with the values of which it has to have one.
    pub needs: Vec<(String, Vec<String>)>,
    /// Texts that must not be empty or `0`, each with the status for whoever stays out because of it.
    pub must: Vec<(Text, u16)>,
    pub from: Carrier,
    /// What the tokens are for, as the visitor is told.
    pub title: Option<Text>,
}

/// Where the keys come from that tokens are checked with.
#[derive(Clone, Debug)]
pub enum TokenKeys {
    /// From a file, which has been read.
    File(std::sync::Arc<tokens::Keys>),
    /// From an issuer, which publishes them.
    Issuer(tokens::issuer::Place),
}

impl PartialEq for TokenKeys {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::File(one), Self::File(other)) => Arc::ptr_eq(one, other),
            (Self::Issuer(one), Self::Issuer(other)) => one == other,
            _ => false,
        }
    }
}

/// Where a token stands in a request.
#[derive(Clone, Debug, PartialEq)]
pub enum Carrier {
    /// `Authorization: Bearer ...`
    Bearer,
    Cookie(String),
    Header(String),
    /// A field of the query.
    Query(String),
    /// Whatever this says.
    Text(Text),
}

/// Who is asked whether a request may pass.
#[derive(Debug, Clone, PartialEq)]
pub struct Ask {
    pub who: Beside,
    /// What is kept from the answer.
    pub sets: Vec<(usize, Text)>,
    /// A no is only a number, as with nginx. Otherwise the visitor gets all of the answer, for example the way to a login.
    pub is_short: bool,
}

/// Who gets a copy of each request.
#[derive(Debug, Clone, PartialEq)]
pub struct CopyTo {
    pub who: Beside,
    pub with_body: bool,
}

/// How the certificate of an application is checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Checked {
    No,
    ByKnown,
    /// The authorities, and the lists of those certificates that they have taken back.
    ByFile(PathBuf, Option<PathBuf>),
}

/// The head of a request may be this long: its first line and all its headers. It is the same for every version of HTTP, so that a page
/// does not depend on it.
pub const REQUEST_HEAD: usize = 48 << 10;

/// What an application says to the server in front of it, and about the software that it runs on. That is nothing for visitors, and
/// useful for whoever looks for a version with a known hole.
pub const USUALLY_HIDDEN: [&str; 12] = [
    "server",
    "x-accel-buffering",
    "x-accel-charset",
    "x-accel-expires",
    "x-accel-limit-rate",
    "x-accel-redirect",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-pad",
    "x-powered-by",
    // How long it has thought, which can give away what it has found.
    "x-runtime",
];

pub fn usually_hidden() -> Vec<String> {
    USUALLY_HIDDEN.map(str::to_owned).to_vec()
}

/// What an application is told about a visitor. The connection comes from this server, so it could not know otherwise. Many applications believe
/// the first address, so the one of the visitor stands alone, without what the visitor has sent.
pub fn usual_app_headers() -> Vec<(String, Option<Text>)> {
    let host = || Value::Header("host".to_owned());
    let usual = [("Host", host()), ("X-Forwarded-For", Value::Client), ("X-Forwarded-Proto", Value::Scheme), ("X-Forwarded-Host", host())];
    usual.map(|(name, value)| (name.to_owned(), Some(Text(vec![Piece::Value(value)])))).to_vec()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Login {
    pub realm: Text,
    pub users: Users,
    /// The only names that get in, each with its own password. Without any it is everybody in the file.
    pub names: Vec<String>,
}

/// Where the names and the hashes of their passwords stand, one `name:hash` in a line.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Users {
    File(PathBuf),
    /// The configuration itself has them.
    Here(String),
}

impl Login {
    pub fn file(&self) -> Option<&Path> {
        match &self.users {
            Users::File(file) => Some(file),
            Users::Here(_) => None,
        }
    }
}

/// A login with a provider that speaks OpenID Connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    pub at: At,
    /// The address of the provider, letter by letter as it was written: its tokens have to name the same one.
    pub issuer: String,
    pub client: String,
    /// The file with the secret of the client, as it was written. A client can also have none.
    pub secret: Option<PathBuf>,
    /// What the provider is asked for. `openid` always stands first.
    pub scopes: Vec<String>,
    /// Claims with their good values. One value of each has to be there.
    pub needs: Vec<(String, Vec<String>)>,
    /// So long a session holds.
    pub keep: Duration,
    /// The path to which the provider sends the visitor back.
    pub back: String,
    /// The file with the key of the sessions, as it was written, if several servers share them.
    pub key: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    pub counter: usize,
    /// So many may come at once: requests over the rate, or connections.
    pub burst: u32,
    /// So many of those wait until it is their turn.
    pub waiting: u32,
    /// Only requests that end with one of these numbers count, from one to another. Empty: all of them.
    pub statuses: Vec<(u16, u16)>,
    pub at: Written,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retry {
    /// Tried again when the application is gone or too slow.
    pub on_failure: bool,
    pub on_timeout: bool,
    pub statuses: Vec<u16>,
    /// Requests that change something are never sent twice unless this is set.
    pub unsafe_too: bool,
    /// Zero: as many as there are.
    pub tries: u32,
    pub time: Duration,
}

/// A cookie or a field of the query that decides what a cache keeps and for whom.
#[derive(Clone, Debug, PartialEq)]
pub struct Asked {
    pub value: Value,
    /// Its name as the most generous application reads it.
    pub like: String,
    /// The key tells an empty value from a missing one.
    pub is_apart: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cache {
    /// Nothing is kept without it.
    pub store: Option<usize>,
    pub key: Option<Text>,
    /// How long answers with these statuses are kept if they do not say so themselves. None: 200, 301 and 302.
    pub times: Vec<(Vec<u16>, Duration)>,
    /// Not taken from the cache if one of these holds.
    pub skip: Vec<Text>,
    /// Not kept if one of these holds.
    pub leave_out: Vec<Text>,
    /// An old answer is good enough while the application is gone, or while a new one is fetched.
    pub stale: Vec<Stale>,
    /// Many who want the same wait for one of them, this long.
    pub together: Option<Duration>,
    pub ignore: Vec<String>,
    /// Kept only once it was asked for so often.
    pub uses: u32,
    /// Larger files are kept in parts of so many bytes, or of less in a small store.
    pub parts: Option<u64>,
    pub purge: Option<Purge>,
    /// What tells the application who the visitor is and is not in the key, each with what stands in the key for the same. Nothing is
    /// kept for a visitor who has one of these and none of those.
    pub named: Vec<(Value, Vec<Value>)>,
    /// The cookies and the fields of the query that decide here what is kept and for whom.
    pub asked: Vec<Asked>,
    /// What the configuration chooses to tell the application here, by the name of the line: it belongs to every key, so that nobody gets a
    /// page that was made for others.
    pub apart: Vec<(String, Text)>,
    /// The same address may have pages with other such lines.
    pub has_forms: bool,
    /// The login that the application gets does not come from the visitor.
    pub has_own_login: bool,
}

/// Who may take a page out by asking for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Purge {
    /// These addresses with the method PURGE. None is everybody.
    pub from: Vec<Option<Net>>,
    /// Every request for which one of these holds.
    pub when: Vec<Text>,
    /// The number of the answer if there was no page.
    pub missing: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stale {
    Failure,
    Timeout,
    Updating,
    Status(u16),
}

/// How long something may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Times {
    /// The head of a request, a part of its body, the next request, a part of the answer.
    pub head: Duration,
    pub body: Duration,
    pub idle: Duration,
    pub send: Duration,
    /// The application: to connect, to take a part, to send a part.
    pub connect: Duration,
    pub app_send: Duration,
    pub answer: Duration,
    /// Somebody has chosen that one. A call with gRPC has no other limit, because the visitor sets its own.
    pub is_answer_chosen: bool,
    /// A connection that speaks something else than HTTP. Without a time that somebody has chosen it may be silent for as long as an
    /// application may take for an answer, and at least for five minutes.
    pub websocket: Option<Duration>,
    /// The same, once one of its two sides is done.
    pub half_closed: Duration,
}

impl Default for Times {
    fn default() -> Self {
        let seconds = Duration::from_secs;
        Self {
            head: seconds(15),
            body: seconds(60),
            idle: seconds(60),
            send: seconds(60),
            connect: seconds(5),
            app_send: seconds(60),
            answer: seconds(60),
            is_answer_chosen: false,
            websocket: None,
            half_closed: seconds(10),
        }
    }
}

impl Compress {
    /// Headers that can rule out compression, whether set here or by the application.
    pub const FIXED: [&[u8]; 6] = [b"content-encoding", b"cache-control", b"digest", b"repr-digest", b"content-md5", b"content-digest"];
}

impl Default for Compress {
    fn default() -> Self {
        Self { gzip: Some(5), brotli: Some(5), zstd: Some(3), least: 1000, types: Vec::new(), ready_made: true, learn: true }
    }
}

impl Default for Retry {
    fn default() -> Self {
        let (statuses, time) = (Vec::new(), Duration::ZERO);
        Self { on_failure: true, on_timeout: true, statuses, unsafe_too: false, tries: 0, time }
    }
}

impl Default for Cache {
    fn default() -> Self {
        let empty = Vec::new;
        let together = Some(Duration::from_secs(5));
        let stale = vec![Stale::Updating, Stale::Failure, Stale::Timeout];
        Self {
            store: None,
            key: None,
            times: empty(),
            skip: Vec::new(),
            leave_out: Vec::new(),
            stale,
            together,
            ignore: Vec::new(),
            uses: 1,
            parts: None,
            purge: None,
            named: Vec::new(),
            apart: Vec::new(),
            has_forms: false,
            asked: Vec::new(),
            has_own_login: false,
        }
    }
}

impl Settings {
    /// Whether a trusted server may say that a visitor has a private address. Behind `public`, only the servers behind `except` may. Where two
    /// networks hold the same server, the smaller one decides.
    pub fn may_name_private(&self, server: IpAddr) -> bool {
        let Some(private) = &self.trust_private else { return true };
        let smallest = |nets: &[Net]| nets.iter().filter(|net| net.holds(server)).map(|net| net.bits).max();
        smallest(private) >= smallest(&self.trust)
    }

    /// Whether a header of the application counts here. The name is in small letters.
    pub fn listens_to(&self, name: &str) -> bool {
        !self.cache.ignore.iter().any(|ignored| ignored == name)
    }

    /// Whether a visitor has to show something before this block answers, or its author has written that nobody has to.
    pub fn is_asked(&self) -> bool {
        self.login.is_some()
            || self.sign_in.is_some()
            || self.token.is_some()
            || self.signed.is_some()
            || self.ask.is_some()
            || self.internal
            || !self.access.is_empty()
    }

    /// Whether both ask a visitor for just the same.
    pub fn asks_like(&self, other: &Self) -> bool {
        self.login == other.login
            && self.sign_in == other.sign_in
            && self.token == other.token
            && self.signed == other.signed
            && self.ask == other.ask
            && self.any == other.any
            && self.internal == other.internal
            && self.access == other.access
            && self.other_methods == other.other_methods
    }

    /// The blocks of those who get a request beside the one who answers it.
    pub fn beside(&self) -> impl Iterator<Item = &Arc<Area>> {
        let asked = self.ask.iter().map(|ask| &ask.who);
        asked.chain(self.copies.iter().map(|copy| &copy.who)).filter_map(|who| if let Beside::App(area) = who { Some(area) } else { None })
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            errors: Vec::new(),
            errors_of_app: false,
            underscores: false,
            compress: Compress::default(),
            expires: None,
            charset: None,
            recode: None,
            types: Arc::default(),
            type_of_others: "application/octet-stream".to_owned(),
            speed: 0,
            speed_after: 0,
            replace: Vec::new(),
            includes: None,
            drive: None,
            root: None,
            index: Vec::new(),
            tries: None,
            like_nginx: false,
            exact_tries: false,
            tries_by_case: false,
            list: List::No,
            guard: Guard::On,
            links: Links::Followed,
            links_from: None,
            signed: None,
            access: Vec::new(),
            login: None,
            sign_in: None,
            token: None,
            ask: None,
            copies: Vec::new(),
            app_finishes: false,
            early_hints: true,
            hold_requests: None,
            hold_answers: None,
            any: false,
            other_methods: None,
            lines: Lines::default(),
            internal: false,
            upload: 100 << 20,
            is_upload_chosen: false,
            limits: Vec::new(),
            limit_status: 429,
            rules: Some(0),
            watch: false,
            rule_log: None,
            rule_responses: None,
            profiles: Vec::new(),
            rule_messages: Messages::Unread,
            trust: Vec::new(),
            trust_header: None,
            trust_last: false,
            trust_private: None,
            trust_front: None,
            app_headers: usual_app_headers(),
            app_certificate: None,
            app_name: None,
            app_from: None,
            app_proxy: None,
            app_identity: None,
            hidden: usually_hidden(),
            retry: Retry::default(),
            redirects: Vec::new(),
            redirects_as_usual: true,
            cookies: Cookies::default(),
            cache: Cache::default(),
            times: Times::default(),
            logs: Vec::new(),
        }
    }
}

/// So much of a request or of an answer waits in memory for a slow visitor.
pub const IN_MEMORY: u64 = 1 << 20;

impl Settings {
    /// How the certificate of an application is checked. In files of nginx nobody checks it until a line says so. In ours it is the other
    /// way round.
    pub fn checked(&self) -> &Checked {
        match &self.app_certificate {
            Some(how) => how,
            None if self.like_nginx => &Checked::No,
            None => &Checked::ByKnown,
        }
    }

    /// An application gets a request once all of its body is here, up to this size. A script can do nothing before that. Others may
    /// want to answer while a body comes in that nobody knows the length of.
    pub fn held_request(&self, is_script: bool, has_length: bool) -> u64 {
        self.hold_requests.unwrap_or(match (is_script || self.like_nginx, has_length) {
            (true, _) => u64::MAX,
            (false, true) => IN_MEMORY,
            (false, false) => 0,
        })
    }

    /// So much of an answer is taken off the application's hands if the visitor is slow.
    pub fn ahead(&self) -> u64 {
        self.hold_answers.unwrap_or(if self.like_nginx { 1 << 30 } else { IN_MEMORY })
    }
}

impl Site {
    /// The innermost block that answers a path, or the site itself.
    pub fn find(&self, path: &[u8]) -> &Arc<Area> {
        self.find_by(path, |_| {})
    }

    /// The same. `each` gets the patterns that have led there, if somebody wants to know what they have found.
    pub fn find_by<'a>(&'a self, path: &[u8], mut each: impl FnMut(&'a Pattern)) -> &'a Arc<Area> {
        let mut area = &self.area;
        while let Some((below, pattern, _)) = area.find(path) {
            area = below;
            pattern.filter(|pattern| below.keeps_parts || !pattern.names().is_empty()).into_iter().for_each(&mut each);
        }
        area
    }

    /// The same for another spelling of a path.
    pub fn find_alike<'a>(&'a self, readings: &Readings, spelling: &Spelling, mut each: impl FnMut(&'a Pattern)) -> &'a Arc<Area> {
        let mut area = &self.area;
        while let Some((below, pattern, _)) = area.find_as(&Alike(readings, spelling)) {
            area = below;
            pattern.filter(|pattern| below.keeps_parts || !pattern.names().is_empty()).into_iter().for_each(&mut each);
        }
        area
    }

    /// Whether a path would lead to one of the blocks as well if the others were not there: each one on the way to it has a name that fits.
    pub fn may_lead_to(&self, block: &Area, readings: &Readings, spelling: &Spelling) -> bool {
        self.area.may_lead_to(block, &Alike(readings, spelling))
    }

    /// The block for a script, when something follows its name in the path. Nothing if a block names more of the path than the script itself.
    pub fn find_script<'a>(&'a self, path: &[u8], script: &[u8], each: impl FnMut(&'a Pattern)) -> Option<&'a Arc<Area>> {
        let mut area = &self.area;
        loop {
            let is_longer = |start: &[u8]| start.len() > script.len() && path.starts_with(start);
            if area.exact.contains_key(path) || area.starts.iter().any(|(start, ..)| is_longer(start)) {
                return None;
            }
            let Some((below, pattern, _)) = area.find(path) else { return Some(self.find_by(script, each)) };
            if pattern.is_some_and(|pattern| beginning(pattern.text()).len() > script.len()) {
                return None;
            }
            area = below;
        }
    }

    /// All its blocks, the site itself first.
    pub fn areas(&self) -> Vec<&Arc<Area>> {
        let mut all = vec![&self.area];
        all.extend(self.named.values());
        let mut at = 0;
        while at < all.len() {
            let area: &Arc<Area> = all[at];
            all.extend(&area.below);
            all.extend(&area.cases);
            all.extend(area.settings.beside());
            at += 1;
        }
        all
    }
}

/// How a path is compared with the names of the blocks in one.
trait Compare {
    fn exact(&self, area: &Area) -> Option<usize>;
    /// The place in the list of the longest beginning.
    fn start(&self, area: &Area) -> Option<usize>;
    fn is_match(&self, pattern: &Pattern) -> bool;
}

impl Compare for &[u8] {
    fn exact(&self, area: &Area) -> Option<usize> {
        area.exact.get(*self).copied()
    }

    fn start(&self, area: &Area) -> Option<usize> {
        area.starts.iter().position(|(start, ..)| self.starts_with(start))
    }

    fn is_match(&self, pattern: &Pattern) -> bool {
        pattern.is_match(self)
    }
}

/// Without a difference between capitals and small letters. If two names differ only by them, the one that is written like the path counts, and
/// then the one in small letters.
struct Alike<'a>(&'a Readings, &'a Spelling<'a>);

impl Alike<'_> {
    fn starts_with(&self, start: &[u8]) -> bool {
        self.1.path.get(..start.len()).is_some_and(|own| own.eq_ignore_ascii_case(start))
    }
}

impl Compare for Alike<'_> {
    fn exact(&self, area: &Area) -> Option<usize> {
        let Self(readings, Spelling { path, small, .. }) = self;
        let found = area.exact.get(*path).or_else(|| area.exact.get(*small)).copied();
        found.or_else(|| readings.small.get(&area.number)?.get(*small).copied())
    }

    fn start(&self, area: &Area) -> Option<usize> {
        let first = area.starts.iter().position(|(start, ..)| self.starts_with(start))?;
        let length = area.starts[first].0.len();
        let same = || area.starts[first..].iter().take_while(|(start, ..)| start.len() == length);
        let place = [self.1.path, self.1.small].into_iter().find_map(|path| same().position(|(start, ..)| path.starts_with(start)));
        Some(first + place.unwrap_or_default())
    }

    fn is_match(&self, pattern: &Pattern) -> bool {
        self.1.is_matched(pattern)
    }
}

impl Area {
    /// The block as it is in one of its cases. In the first one no condition is met.
    pub fn in_case(&self, case: usize) -> &Self {
        case.checked_sub(1).and_then(|number| self.cases.get(number)).map_or(self, |area| area)
    }

    /// Whether everybody who gets in where these settings count also gets the files here, whatever the request looks like.
    pub fn is_open_like(&self, settings: &Settings) -> bool {
        let is_same =
            |area: &Self| area.answer == Answer::Files && area.settings.asks_like(settings) && !area.steps.iter().any(Step::turns_away);
        is_same(self) && self.cases.iter().all(|case| is_same(case))
    }

    fn may_lead_to(&self, block: &Self, path: &Alike) -> bool {
        let is_named = |below: usize| {
            path.exact(self) == Some(below)
                || self.starts.iter().any(|(start, number, _)| *number == below && path.starts_with(start))
                || self.patterns.iter().any(|(pattern, number)| *number == below && path.is_match(pattern))
        };
        let mut below = self.below.iter().enumerate();
        self.number == block.number || below.any(|(n, below)| below.may_lead_to(block, path) && is_named(n))
    }

    /// An exact or pattern match settles the choice. A prefix alone can still yield to a pattern one level up.
    fn find(&self, path: &[u8]) -> Option<(&Arc<Self>, Option<&Pattern>, bool)> {
        self.find_as(&path)
    }

    fn find_as(&self, path: &impl Compare) -> Option<(&Arc<Self>, Option<&Pattern>, bool)> {
        if let Some(number) = path.exact(self) {
            return Some((&self.below[number], None, true));
        }
        let mut prefix = None;
        if let Some(&(_, number, first)) = path.start(self).map(|place| &self.starts[place]) {
            let below = &self.below[number];
            prefix = Some((below, None, false));
            if self.settings.like_nginx
                && !below.below.is_empty()
                && let Some(found) = below.find_as(path)
            {
                if found.2 {
                    return Some(found);
                }
                prefix = Some(found);
            }
            if first {
                return prefix;
            }
        }
        if let Some((pattern, number)) = self.patterns.iter().find(|(pattern, _)| path.is_match(pattern)) {
            return Some((&self.below[*number], Some(pattern), true));
        }
        prefix
    }
}
