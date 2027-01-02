//! `jetgate try`: answers for the sites of the other web servers beside them, on ports that only this machine reaches, and compares.
use super::{
    DOCS,
    around::{self, Listener},
    asking::{self, Page},
    fail,
    found::{One, Source},
    screen::Screen,
    switch::{self, names, shown},
};
use crate::containers;
use config::{
    model::{Address, Certificate, Config},
    report::count,
    tree::{self, Line},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use tokens::json::quote;

/// Tells a server that it only stands beside another one, and into which file it writes its ports.
const TRY: &str = "JETGATE_TRY";
/// How long the new server may take to begin. The rules of the firewall and hundreds of sites take a moment.
const START: Duration = Duration::from_secs(30);
/// How long one answer may take, and all those of a site.
const ANSWER: Duration = Duration::from_secs(10);
const SITE: Duration = Duration::from_secs(20);
/// So many addresses are asked for each site, and so many differences are shown.
const MOST: usize = 24;
const SHOWN: usize = 4;
/// So much of a log is read, from its end.
const LOG: u64 = 1024 * 1024;
/// Nobody has this page. It shows what a site does with an address that is not there.
const NOWHERE: &str = "/jetgate-try/not-there?a=1";

/// Somebody has pressed Ctrl+C.
static IS_OVER: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    IS_OVER.store(true, Ordering::Relaxed);
}

/// What came of a site.
struct Outcome<'a> {
    site: &'a One,
    /// Each address that was asked, with what is different there.
    asked: Vec<(String, Vec<String>)>,
    /// Why nothing was compared.
    why: Option<String>,
}

impl Outcome<'_> {
    fn result(&self) -> &'static str {
        match &self.why {
            Some(_) if self.site.piece.is_none() => "cannot move",
            Some(_) => "not compared",
            None if self.asked.iter().all(|(_, different)| different.is_empty()) => "same",
            None => "different",
        }
    }
}

/// A file can fail before it yields a single site to compare.
fn unavailable(source: &Source) -> Option<&str> {
    source.trouble.as_deref().or_else(|| source.sites.is_empty().then_some("No site in this file. Give the file that lists the sites."))
}

pub fn run(words: &[String], is_json: bool) -> bool {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } != 0 {
        fail("This reads the files and certificates of other servers, so it needs root: sudo jetgate try");
    }
    // SAFETY: the function only sets a flag, which a signal may do at any time.
    unsafe { libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t) };
    let screen = Screen::open();
    let (sources, wanted) = switch::wanted(words);
    if let Some(name) = wanted.iter().find(|name| !sources.iter().flat_map(|source| &source.sites).any(|site| is_called(site, name))) {
        fail(format_args!("No server here has a site with the name {name}. See all of them with: jetgate try"));
    }
    if !is_json {
        println!("\n  {}  {}\n", screen.badge(" jetgate try "), screen.quiet("Compares, and changes nothing. Ctrl+C ends it."));
        if sources.iter().all(|source| source.sites.is_empty()) {
            return switch::nothing(&screen, &sources);
        }
    }
    let open = around::listeners();
    let names_only = !wanted.is_empty() && wanted.len() == words.len();
    let is_wanted = |site: &&One| wanted.is_empty() || wanted.iter().any(|name| is_called(site, name));
    let width = sources.iter().flat_map(|source| &source.sites).filter(is_wanted).map(|site| shown(site).chars().count()).max();
    let mut all = Vec::new();
    for source in &sources {
        let sites: Vec<&One> = source.sites.iter().filter(is_wanted).collect();
        if sites.is_empty() && (names_only || unavailable(source).is_none()) {
            continue;
        }
        if !is_json {
            println!("  {}  {}", screen.bold(&source.name), screen.quiet(source.place()));
            if let Some(why) = unavailable(source) {
                screen.warn(format_args!("cannot compare: {why}"));
            }
        }
        let beside = if sites.iter().any(|site| has_pages(site)) {
            let begin = || Beside::start(&text(source, &sites));
            if is_json { begin() } else { screen.during(format_args!("Starts jetgate beside {}", source.name), begin) }
        } else {
            Err(String::new())
        };
        let mut outcomes = Vec::new();
        for site in sites {
            let look = || compare(source, site, beside.as_ref(), &open);
            let outcome = if is_json { look() } else { screen.during(shown(site), look) };
            if IS_OVER.load(Ordering::Relaxed) {
                drop(beside);
                println!("\n  Nothing was changed.");
                std::process::exit(130);
            }
            if !is_json {
                say(&screen, &outcome, width.unwrap_or(0).min(44));
            }
            outcomes.push(outcome);
        }
        all.push((source, outcomes));
        if !is_json {
            println!();
        }
    }
    let same = !all.is_empty()
        && all.iter().all(|(source, _)| unavailable(source).is_none())
        && all_of(&all).all(|outcome| outcome.result() == "same");
    if is_json {
        println!("{}", json(&all));
    } else {
        end(&screen, &all, same);
    }
    same
}

fn is_called(site: &One, name: &str) -> bool {
    names(&site.names).any(|one| one == name)
}

/// Whether it answers requests for pages, so that there is something to compare.
fn has_pages(site: &One) -> bool {
    site.piece.is_some() && !switch::web_ports(site).is_empty()
}

fn say(screen: &Screen, outcome: &Outcome, width: usize) {
    let name = shown(outcome.site);
    let asked = outcome.asked.len();
    let asked = format!("{asked} {}", if asked == 1 { "address" } else { "addresses" });
    match (&outcome.why, outcome.result()) {
        (Some(why), "cannot move") => screen.warn(format_args!("{name:<width$}   cannot move: {why}")),
        (Some(why), _) => screen.warn(format_args!("{name:<width$}   {why}")),
        (None, "same") => screen.good(format_args!("{name:<width$}   the same, {asked} compared")),
        (None, _) => {
            let different: Vec<_> = outcome.asked.iter().filter(|(_, different)| !different.is_empty()).collect();
            screen.warn(format_args!("{name:<width$}   different at {} of {asked}", different.len()));
            for (address, different) in different.iter().take(SHOWN) {
                println!("      {address}");
                different.iter().for_each(|what| println!("        {}", screen.quiet(what)));
            }
            if different.len() > SHOWN {
                let first = names(&outcome.site.names).next().unwrap_or("NAME");
                println!("      and {} more: jetgate try {first} --json", different.len() - SHOWN);
            }
        }
    }
}

fn all_of<'a, 's>(all: &'a [(&Source, Vec<Outcome<'s>>)]) -> impl Iterator<Item = &'a Outcome<'s>> {
    all.iter().flat_map(|(_, outcomes)| outcomes)
}

/// How it went, and the one thing to do next.
fn end(screen: &Screen, all: &[(&Source, Vec<Outcome>)], whole_server: bool) {
    let of = |result: &str| all_of(all).filter(|outcome| outcome.result() == result).collect::<Vec<_>>();
    let (same, different, others) = (of("same"), of("different"), of("not compared").len() + of("cannot move").len());
    let parts = [(same.len(), "the same"), (different.len(), "different"), (others, "not compared")];
    let parts: Vec<String> = parts.iter().filter(|(number, _)| *number > 0).map(|(number, what)| format!("{number} {what}")).collect();
    let number = count(all_of(all).count(), "site");
    let mut servers: Vec<&str> = all.iter().map(|(source, _)| source.name.as_str()).collect();
    servers.dedup();
    let stay = format!("Nothing was changed, all sites stay with {}.", servers.join(" and "));
    println!("  {} {}. {stay}", screen.strong(format_args!("{number}:")), parts.join(", "));
    let first = |outcome: &&Outcome| names(&outcome.site.names).next().unwrap_or("*").to_owned();
    // A name can stand at several sites, one for each port. It moves with all of them.
    let whole = |outcome: &&Outcome| !all_of(all).any(|other| other.result() != "same" && is_called(other.site, &first(outcome)));
    let same: Vec<_> = same.into_iter().filter(whole).collect();
    let mut next = Vec::new();
    if !same.is_empty() {
        next.push(match &*same {
            _ if whole_server => "Move them: jetgate switch".to_owned(),
            few if few.len() <= 3 => {
                format!("Move what is the same: jetgate switch {}", few.iter().map(first).collect::<Vec<_>>().join(" "))
            }
            _ => "Move what is the same: jetgate switch, and tick these sites".to_owned(),
        });
        next.push("The way back, at any time: jetgate switch back".to_owned());
    }
    if !whole_server {
        next.push(format!("What each result means: {DOCS}switching/#try-it-first"));
    }
    println!("  {}\n", next.join("\n  "));
}

fn json(all: &[(&Source, Vec<Outcome>)]) -> String {
    let list = |all: &mut dyn Iterator<Item = String>| all.collect::<Vec<_>>().join(",");
    let site = |outcome: &Outcome| {
        let asked = list(&mut outcome.asked.iter().map(|(address, different)| {
            format!("{{\"address\":{},\"differences\":[{}]}}", quote(address), list(&mut different.iter().map(|what| quote(what))))
        }));
        format!(
            "{{\"names\":[{}],\"result\":{},\"why\":{},\"addresses\":[{asked}]}}",
            list(&mut names(&outcome.site.names).map(quote)),
            quote(outcome.result()),
            outcome.why.as_deref().map_or_else(|| "null".to_owned(), quote)
        )
    };
    let server = |(source, outcomes): &(&Source, Vec<Outcome>)| {
        let file = quote(&source.place());
        let why = unavailable(source).map_or_else(String::new, |why| format!(",\"why\":{}", quote(why)));
        format!("{{\"server\":{},\"file\":{file}{why},\"sites\":[{}]}}", quote(&source.name), list(&mut outcomes.iter().map(site)))
    };
    format!("[{}]", list(&mut all.iter().map(server)))
}

/// What the new server gets: these sites, with the port that the visitor reached in the place of its own.
fn text(source: &Source, sites: &[&One]) -> String {
    let sends_on = |line: &&Line| ["tcp://", "tls://", "udp://"].iter().any(|scheme| line.name().starts_with(scheme));
    let own = sites.iter().filter(|site| has_pages(site)).filter_map(|site| site.piece.as_ref()).flat_map(|piece| &piece.lines);
    let lines: Vec<Line> = source.shared.iter().chain(own.filter(|line| !sends_on(line))).cloned().collect();
    tree::write(&lines).replace("{port}", "{front.port}").replace("{server.address}", "{front.address}")
}

/// The new server, beside the old one.
struct Beside {
    child: Child,
    folder: PathBuf,
    /// Where it would listen, whether with TLS, and where it does.
    doors: Vec<(Option<SocketAddr>, bool, SocketAddr)>,
}

impl Beside {
    fn start(text: &str) -> Result<Self, String> {
        let folder = PathBuf::from(format!("/run/jetgate-try-{}", std::process::id()));
        let trouble = |e| format!("the folder {} cannot be used: {e}", folder.display());
        fs::DirBuilder::new().mode(0o700).create(&folder).map_err(trouble)?;
        let begin = || {
            let (file, ports) = (folder.join("jetgate.conf"), folder.join("ports"));
            // It may have passwords in it.
            let mut new = File::options().write(true).create_new(true).mode(0o600).open(&file)?;
            new.write_all(text.as_bytes())?;
            Command::new(env::current_exe()?)
                .arg(&file)
                .env(TRY, &ports)
                .env("JETGATE_STATE", &folder)
                .env_remove("NOTIFY_SOCKET")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(File::create(folder.join("messages"))?)
                .spawn()
        };
        let child = match begin() {
            Ok(child) => child,
            Err(e) => {
                let _ = fs::remove_dir_all(&folder);
                return Err(trouble(e));
            }
        };
        let mut beside = Self { child, folder, doors: Vec::new() };
        let since = Instant::now();
        while since.elapsed() < START && !IS_OVER.load(Ordering::Relaxed) {
            if beside.child.try_wait().map_or(true, |end| end.is_some()) {
                break;
            }
            if beside.is_ready() {
                return Ok(beside);
            }
            thread::sleep(Duration::from_millis(20));
        }
        let said = fs::read_to_string(beside.folder.join("messages")).unwrap_or_default();
        Err(format!("jetgate does not start with these sites: {}", said.trim()))
    }

    /// Whether it answers.
    fn is_ready(&mut self) -> bool {
        if self.doors.is_empty() {
            let text = fs::read_to_string(self.folder.join("ports")).unwrap_or_default();
            // The last line shows that all of it is there.
            let Some(lines) = text.strip_suffix("end\n") else { return false };
            let door = |line: &str| {
                let mut words = line.split(' ');
                Some((words.next()?.parse().ok(), words.next()? == "tls", words.next()?.parse().ok()?))
            };
            self.doors = lines.lines().filter_map(door).collect();
        }
        self.doors.iter().all(|(_, _, door)| TcpStream::connect(door).is_ok())
    }

    /// Where it answers what would come to this address.
    fn door(&self, to: SocketAddr, is_encrypted: bool) -> Option<SocketAddr> {
        let own = || self.doors.iter().filter(|door| door.1 == is_encrypted).filter_map(|door| Some((door.0?, door.2)));
        let is_wider = |own: SocketAddr| own.port() == to.port() && own.ip().is_unspecified() && own.is_ipv4() == to.is_ipv4();
        own().find(|(own, _)| *own == to).or_else(|| own().find(|(own, _)| is_wider(*own))).map(|(_, door)| door)
    }
}

impl Drop for Beside {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// Whoever has started a server to try something may be killed, and it would stay.
pub fn end_together() {
    if env::var_os(TRY).is_some() {
        // SAFETY: the call takes no pointer.
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    }
}

/// Makes of the server that is about to start one that only stands beside another, if that is what it is for. It opens no port that
/// others reach, orders no certificate, and writes into no log or cache of the sites.
pub fn settle(config: &mut Config) {
    let Some(file) = env::var_os(TRY) else { return };
    end_together();
    (config.workers, config.pid_file, config.temporary) = (Some(1), None, None);
    config.docker.take().iter().for_each(containers::look_once);
    (config.cluster, config.keeps_rules) = (None, true);
    config.logs.iter_mut().for_each(|log| log.path = "/dev/null".into());
    config.rule_logs.iter_mut().for_each(|path| *path = "/dev/null".into());
    config.caches.iter_mut().for_each(|cache| cache.disk = None);
    for site in &mut config.sites {
        site.tls.certificate = match std::mem::take(&mut site.tls.certificate) {
            Certificate::Automatic { names, files, .. } if files.is_empty() => Certificate::Local { names },
            Certificate::Automatic { files, .. } => Certificate::Files(files),
            other => other,
        };
    }
    // All of them are taken before the first one is free again, so that no port comes twice.
    let taken: Vec<_> = config.listeners.iter().map_while(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()).collect();
    let ports = taken.iter().map(|own| own.local_addr().map(|address| address.port()));
    let Ok(ports) = ports.collect::<Result<Vec<u16>, _>>() else { fail("the system has no free port") };
    if ports.len() < config.listeners.len() {
        fail("the system has no free port");
    }
    drop(taken);
    let mut said = String::new();
    for (listener, port) in config.listeners.iter_mut().zip(ports) {
        let before = std::mem::replace(&mut listener.address, Address::Ip(Ipv4Addr::LOCALHOST.into(), port));
        let before = if let Address::Ip(ip, port) = before { SocketAddr::new(ip, port).to_string() } else { "-".to_owned() };
        said += &format!("{before} {} 127.0.0.1:{port}\n", if listener.tls { "tls" } else { "plain" });
        // Each request says where it would have come in.
        listener.proxy = true;
    }
    if let Err(e) = fs::write(&file, said + "end\n") {
        fail(format_args!("{} cannot be written: {e}", Path::new(&file).display()));
    }
}

/// One way into a site: its name, and both servers.
struct Way {
    host: String,
    is_encrypted: bool,
    old: SocketAddr,
    new: SocketAddr,
}

impl Way {
    fn address(&self, path: &str) -> String {
        let scheme = if self.is_encrypted { "https" } else { "http" };
        format!("{scheme}://{}{path}", self.authority())
    }

    fn authority(&self) -> String {
        match (self.is_encrypted, self.old.port()) {
            (false, 80) | (true, 443) => self.host.clone(),
            (_, port) => format!("{}:{port}", self.host),
        }
    }

    fn ask(&self, path: &str, is_new: bool) -> Option<Page> {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: jetgate try\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.authority()
        );
        let (ip, port) = (self.old.ip(), self.old.port());
        let first =
            if is_new { format!("PROXY TCP{} {ip} {ip} 40000 {port}\r\n", if ip.is_ipv4() { 4 } else { 6 }) } else { String::new() };
        let name = self.is_encrypted.then_some(&*self.host);
        asking::ask(if is_new { self.new } else { self.old }, ANSWER, first.as_bytes(), name, request.as_bytes(), Page::read)
    }

    /// What is different at this address, and the page as it is today. Nothing if the old server has none there.
    fn compare(&self, path: &str, server: &str, is_worth: impl Fn(&Page) -> bool) -> Option<(Page, Vec<String>)> {
        let old = self.ask(path, false).filter(is_worth)?;
        let Some(new) = self.ask(path, true) else { return Some((old, vec!["jetgate does not answer".to_owned()])) };
        let mut different = differences(&old, None, &new, server);
        // Many pages are not the same twice.
        if !different.is_empty()
            && let Some(again) = self.ask(path, false)
        {
            different = differences(&old, Some(&again), &new, server);
        }
        Some((old, different))
    }
}

fn compare<'a>(source: &Source, site: &'a One, beside: Result<&Beside, &String>, open: &[Listener]) -> Outcome<'a> {
    let not = |why: String| Outcome { site, asked: Vec::new(), why: Some(why) };
    if let Some(why) = &site.why {
        return not(why.clone());
    }
    if source.is_for_the_rest(site) {
        return not(format!("jetgate answers 404 for a name that no site has. {} has a page of its own there", source.name));
    }
    if !has_pages(site) {
        return not("sends connections on as they are, so there is no page to compare".to_owned());
    }
    let beside = match beside {
        Ok(beside) => beside,
        Err(why) => return not(why.clone()),
    };
    let host = switch::host(site);
    let way = |(is_encrypted, port)| {
        let old = asking::reached(open, port);
        Some(Way { host: host.clone(), is_encrypted, old, new: beside.door(old, is_encrypted)? })
    };
    let ways: Vec<Way> = switch::web_ports(site).into_iter().filter_map(way).collect();
    let (mut asked, mut alone) = (Vec::new(), None);
    let since = Instant::now();
    for (number, way) in ways.iter().enumerate() {
        let Some((page, different)) = way.compare("/", &source.name, |_| true) else {
            alone = alone.or_else(|| way.ask("/", true).map(|page| page.status));
            continue;
        };
        asked.push((way.address("/"), different));
        let mut others = BTreeSet::from([NOWHERE.to_owned()]);
        // The first one is that with TLS, if there is one. The others mostly lead there.
        if number == 0 {
            others.extend(links(&page.body, &host));
            others.extend(visited(site, &source.name));
        }
        others.remove("/");
        for path in others {
            if asked.len() >= MOST || since.elapsed() > SITE || IS_OVER.load(Ordering::Relaxed) {
                break;
            }
            let is_worth = |page: &Page| path == NOWHERE || page.status < 400;
            asked.extend(way.compare(&path, &source.name, is_worth).map(|(_, different)| (way.address(&path), different)));
        }
    }
    match (asked.is_empty(), alone) {
        (false, _) => Outcome { site, asked, why: None },
        (true, Some(status)) => {
            not(format!("{} does not answer here, so there is nothing to compare. jetgate answers {status}", source.name))
        }
        (true, None) => not(format!("neither {} nor jetgate answers here", source.name)),
    }
}

/// These belong to the server and the connection, or are written differently by each server.
const OF_THE_SERVER: &[&str] = &[
    "server",
    "x-powered-by",
    "date",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "etag",
    "accept-ranges",
    "alt-svc",
    "vary",
    "age",
    "via",
];
/// These say something new each time, so only that they are there counts.
const NEW_EACH_TIME: &[&str] = &["expires", "set-cookie", "request-id", "cache-status", "x-cache", "runtime", "response-time"];

/// A type without what means the same. A text that jetgate itself writes says that it is UTF-8, which it is.
fn kind(value: &str) -> String {
    let value = value.to_ascii_lowercase().replace([' ', '\t', '"'], "").replace("application/x-javascript", "text/javascript");
    value.replace("application/javascript", "text/javascript")
}

/// A line may move or be repeated even if there are just as many lines on all three visits.
fn shifted(before: &[&str], repeated: &[&str], after: &[&str]) -> bool {
    if before.len() != repeated.len() || before.len() != after.len() {
        return true;
    }
    if before.len() < 2 || before == repeated {
        return false;
    }
    // Either visit may be the one that shares a value with the answer from jetgate.
    let moved = |one: &[&str], two: &[&str]| {
        let values = one.iter().copied().collect::<BTreeSet<_>>();
        one.iter()
            .zip(two)
            .zip(after)
            .any(|((&value, &other), &now)| value != other && (values.contains(other) || (now != value && values.contains(now))))
    };
    moved(before, repeated) || moved(repeated, before)
}

/// Positions no longer tell us which values were sent both times.
fn variable_count(name: &str, before: &[&str], repeated: &[&str], after: &[&str], all: &mut Vec<String>) {
    if before.is_empty() != repeated.is_empty() {
        return;
    }
    let mut counts = BTreeMap::new();
    for (visit, values) in [before, repeated, after].into_iter().enumerate() {
        for &value in values {
            counts.entry(value).or_insert([0usize; 3])[visit] += 1;
        }
    }
    let start = all.len();
    for (value, [a, b, now]) in counts {
        if now < a.min(b) {
            all.push(format!("the header {name} is missing: {value}"));
        } else if now > a.max(b) {
            all.push(format!("the header {name} is new: {value}"));
        }
    }
    if all.len() == start {
        let (min, max, now) = (before.len().min(repeated.len()), before.len().max(repeated.len()), after.len());
        if now == 0
            && let Some(value) = before.first()
        {
            // The first response still gives the reader an example of the missing header.
            all.push(format!("the header {name} is missing: {value}"));
        } else if now < min || now > max {
            let times = if now == 1 { "time" } else { "times" };
            let visits = if min == max { format!("{min} on both visits") } else { format!("{} and {}", before.len(), repeated.len()) };
            all.push(format!("the header {name} appears {now} {times}, compared with {visits}"));
        }
    }
}

/// What a visitor would notice, or an application that asks. `again` is the old page a second time: what is different there too does
/// not come from the server.
fn differences(old: &Page, again: Option<&Page>, new: &Page, server: &str) -> Vec<String> {
    if old.status != new.status {
        let is_steady = again.is_none_or(|again| again.status == old.status);
        return if is_steady { vec![format!("jetgate answers {}, {server} {}", new.status, old.status)] } else { Vec::new() };
    }
    let mut all = Vec::new();
    let counts = |name: &str| !OF_THE_SERVER.contains(&name) && (old.status < 300 || !matches!(name, "content-type" | "last-modified"));
    let even = |name: &str, value: &str| if name == "content-type" { kind(value) } else { value.to_owned() };
    for name in old.headers.iter().chain(&new.headers).map(|(name, _)| &**name).filter(|name| counts(name)).collect::<BTreeSet<_>>() {
        let changing = NEW_EACH_TIME.iter().any(|part| name.contains(part));
        // For a value such as a session cookie, only the presence of the header counts.
        let limit = if changing { 1 } else { usize::MAX };
        let (before, after) = (old.values(name, limit), new.values(name, limit));
        let retry = again.map(|page| page.values(name, limit));
        let repeated = retry.as_deref().unwrap_or(&before);
        if shifted(&before, repeated, &after) {
            variable_count(name, &before, repeated, &after, &mut all);
            continue;
        }
        if changing {
            continue;
        }
        for ((before, other), now) in before.iter().zip(repeated).zip(&after) {
            if name == "content-type" && format!("{};charset=utf-8", kind(before)) == kind(now) {
                continue;
            }
            if even(name, before) != even(name, now) && even(name, other) == even(name, before) {
                all.push(format!("the header {name} is \"{now}\", {server} says \"{before}\""));
            }
        }
    }
    // A redirect and an error have a page that the server makes itself.
    if old.status < 300 && old.body != new.body {
        let parts = |page: &Page| page.body.split(|byte| matches!(byte, b'\n' | b'>')).map(<[u8]>::to_vec).collect::<BTreeSet<_>>();
        let (now, twice) = (parts(new), again.map(parts));
        let lost =
            parts(old).into_iter().filter(|part| twice.as_ref().is_none_or(|twice| twice.contains(part)) && !now.contains(part)).count();
        if again.is_none_or(|again| again.body == old.body) || lost > 0 {
            all.push(format!("the content is not the same: {} bytes, {server} sends {}", new.body.len(), old.body.len()));
        }
    }
    all
}

/// Words in an address that may do something, although only looking at a page should not.
const DOES_SOMETHING: &[&str] = &[
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "delete",
    "remove",
    "unsubscribe",
    "confirm",
    "verify",
    "activate",
    "reset",
    "cancel",
    "cron",
    "token",
    "purge",
    "clear",
    "restart",
    "reboot",
    "shutdown",
    "install",
    "approve",
    "accept",
    "reject",
    "callback",
    "hook",
    "export",
    "backup",
    "run",
    "send",
    "invite",
    "unlock",
    "admin",
];
const FILES: &[&str] =
    &[".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".webmanifest"];

/// Whether an address can be asked without a second thought: files of a page, and pages without a question or a secret in them.
fn is_harmless(address: &str) -> bool {
    let path = address.split('?').next().unwrap_or(address).to_ascii_lowercase();
    if !address.starts_with('/') || address.len() > 500 || !address.bytes().all(|byte| byte.is_ascii_graphic()) {
        return false;
    }
    if FILES.iter().any(|ending| path.ends_with(ending)) {
        return true;
    }
    let is_secret = |part: &str| {
        part.len() >= 20
            && part.bytes().any(|byte| byte.is_ascii_digit())
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_=.".contains(&byte))
            && !part.split(['-', '_', '.']).all(|word| word.len() < 16)
    };
    !address.contains('?') && !DOES_SOMETHING.iter().any(|word| path.contains(word)) && !path.split('/').any(is_secret)
}

/// The files and pages of this site that its first page names.
fn links(body: &[u8], host: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut found = Vec::new();
    for start in ["src=", "href="] {
        for part in text.split(start).skip(1) {
            let Some(sign) = part.chars().next().filter(|sign| matches!(sign, '"' | '\'')) else { continue };
            let link = part[1..].split(sign).next().unwrap_or_default().split('#').next().unwrap_or_default().replace("&amp;", "&");
            let bare = ["https://", "http://", "//"].iter().find_map(|scheme| link.strip_prefix(scheme));
            let path = match bare {
                Some(rest) => rest.strip_prefix(host).filter(|path| path.starts_with('/')).map(str::to_owned),
                None if link.starts_with('/') => Some(link),
                None if link.is_empty() || link.contains(':') || link.starts_with(['?', '.']) => None,
                None => Some(format!("/{link}")),
            };
            let is_new = |path: &String| is_harmless(path) && !found.contains(path);
            found.extend(path.filter(is_new));
        }
    }
    // Both kinds, also when there are many files.
    let (files, pages): (Vec<String>, Vec<String>) =
        found.into_iter().partition(|path| FILES.iter().any(|ending| path.split('?').next().unwrap_or(path).ends_with(ending)));
    files.into_iter().take(MOST / 3).chain(pages.into_iter().take(MOST / 3)).collect()
}

/// What visitors have asked for most, out of the logs that the site has today.
fn visited(site: &One, server: &str) -> Vec<String> {
    fn logs(lines: &[Line], found: &mut BTreeSet<PathBuf>) {
        for line in lines {
            if line.name() == "log" {
                found.extend(line.words.get(1).map(|word| PathBuf::from(&word.text)).filter(|path| path.is_absolute()));
            }
            logs(line.block.as_deref().unwrap_or_default(), found);
        }
    }
    let mut files = BTreeSet::new();
    site.piece.iter().for_each(|piece| logs(&piece.lines, &mut files));
    if files.is_empty() {
        let usual = match server {
            "Apache" => ["/var/log/apache2/access.log", "/var/log/httpd/access_log"],
            "Angie" => ["/var/log/angie/access.log", ""],
            _ => ["/var/log/nginx/access.log", ""],
        };
        files.extend(usual.iter().filter(|path| !path.is_empty()).map(PathBuf::from));
    }
    let text: Vec<String> = files.iter().filter_map(|file| tail(file)).collect();
    most(text.iter().flat_map(|text| text.lines()))
}

/// The end of a log.
fn tail(path: &Path) -> Option<String> {
    // The folder can belong to the owner of a site, whose link would show the addresses of another one.
    let is_foreign = |part: &Path| part.symlink_metadata().is_ok_and(|about| about.is_symlink() && about.uid() != 0);
    if path.ancestors().any(is_foreign) {
        return None;
    }
    // A pipe with a name in the place of a log would hold this up.
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let length = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(LOG))).ok()?;
    let mut bytes = Vec::new();
    file.take(LOG).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The addresses that these lines name most often, of those that were answered with a page.
fn most<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut known = std::collections::BTreeMap::<&str, usize>::new();
    for line in lines {
        let Some((path, rest)) = line.split_once("\"GET ").and_then(|(_, rest)| rest.split_once(" HTTP/")) else { continue };
        let status = rest.split_once("\" ").map_or("", |(_, rest)| rest);
        if status.starts_with("200 ") && is_harmless(path) {
            *known.entry(path).or_default() += 1;
        }
    }
    let mut all: Vec<(&str, usize)> = known.into_iter().collect();
    all.sort_by_key(|(_, times)| std::cmp::Reverse(*times));
    all.into_iter().take(MOST / 3).map(|(path, _)| path.to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{lchown, symlink};

    fn page(status: u16, headers: &[(&str, &str)], body: &str) -> Page {
        let headers = headers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        Page { status, headers, body: body.into() }
    }

    #[test]
    fn the_second_link_counts_too() {
        let one = page(200, &[("link", "</a>")], "");
        let both = page(200, &[("link", "</a>"), ("link", "</b>")], "");
        let changed = page(200, &[("link", "</a>"), ("link", "</c>")], "");
        let last = page(200, &[("link", "</b>")], "");
        let three = page(200, &[("link", "</a>"), ("link", "</b>"), ("link", "</c>")], "");
        let missing = ["the header link is missing: </b>"];
        assert_eq!(differences(&both, Some(&both), &last, "nginx"), ["the header link is missing: </a>"]);
        assert_eq!(differences(&last, Some(&last), &both, "nginx"), ["the header link is new: </a>"]);
        assert_eq!(differences(&both, Some(&last), &one, "nginx"), missing);
        assert_eq!(differences(&three, Some(&three), &changed, "nginx"), missing);
        assert_eq!(differences(&both, None, &one, "nginx"), missing);
        assert_eq!(differences(&both, Some(&both), &one, "nginx"), missing);
        assert_eq!(differences(&one, Some(&one), &both, "nginx"), ["the header link is new: </b>"]);
        assert_eq!(differences(&both, Some(&both), &changed, "nginx"), [r#"the header link is "</c>", nginx says "</b>""#]);
        assert!(differences(&both, Some(&one), &one, "nginx").is_empty());
        assert!(differences(&one, Some(&both), &both, "nginx").is_empty());
        assert!(differences(&both, Some(&changed), &changed, "nginx").is_empty());

        let extra = page(200, &[("link", "</b>"), ("link", "</c>")], "");
        assert_eq!(differences(&both, Some(&last), &extra, "nginx"), ["the header link is new: </c>"]);
        let swapped = page(200, &[("link", "</b>"), ("link", "</a>")], "");
        assert_eq!(differences(&three, Some(&three), &swapped, "nginx"), ["the header link is missing: </c>"]);
        assert_eq!(differences(&swapped, Some(&swapped), &three, "nginx"), ["the header link is new: </c>"]);
        let duplicate = page(200, &[("link", "</a>"), ("link", "</a>")], "");
        assert_eq!(differences(&both, Some(&changed), &duplicate, "nginx"), ["the header link is new: </a>"]);
        let different = page(200, &[("link", "</c>"), ("link", "</d>")], "");
        for (first, second) in [(&different, &both), (&both, &different)] {
            assert_eq!(differences(first, Some(second), &duplicate, "nginx"), ["the header link is new: </a>"]);
        }
        assert!(differences(&both, Some(&swapped), &swapped, "nginx").is_empty());
        assert!(differences(&both, Some(&swapped), &changed, "nginx").iter().any(|line| line == missing[0]));
        let more = page(200, &[("link", "</a>"), ("link", "</c>"), ("link", "</d>")], "");
        assert_eq!(differences(&both, Some(&more), &one, "nginx"), ["the header link appears 1 time, compared with 2 and 3"]);
        assert_eq!(differences(&one, Some(&extra), &three, "nginx"), ["the header link appears 3 times, compared with 1 and 2"]);
        assert_eq!(
            differences(&both, Some(&changed), &three, "nginx"),
            ["the header link appears 3 times, compared with 2 on both visits"]
        );
        let inserted = page(200, &[("link", "</a>"), ("link", "</d>"), ("link", "</c>")], "");
        assert_eq!(differences(&both, Some(&changed), &inserted, "nginx"), ["the header link is new: </d>"]);
        assert_eq!(differences(&both, Some(&changed), &more, "nginx"), ["the header link is new: </d>"]);
        let other = page(200, &[("link", "</x>"), ("link", "</a>"), ("link", "</c>")], "");
        let changed = differences(&both, Some(&last), &other, "nginx");
        assert!(changed.iter().any(|line| line == missing[0]), "{changed:?}");
        assert!(differences(&both, Some(&last), &last, "nginx").is_empty());
        assert!(differences(&both, Some(&page(200, &[], "")), &extra, "nginx").is_empty());

        let cookies = page(200, &[("set-cookie", "theme=dark"), ("set-cookie", "lang=en")], "");
        let one = page(200, &[("set-cookie", "lang=en")], "");
        assert!(differences(&cookies, Some(&cookies), &one, "nginx").is_empty());
        assert!(differences(&one, Some(&one), &cookies, "nginx").is_empty());
    }

    #[test]
    fn a_header_that_comes_and_goes_is_not_a_difference_between_servers() {
        let present = page(200, &[("x-flavour", "pea")], "same");
        let changed = page(200, &[("x-flavour", "lime")], "same");
        let absent = page(200, &[], "same");
        for (first, again, new) in [(&present, &absent, &absent), (&absent, &present, &present), (&present, &changed, &changed)] {
            assert!(!differences(first, None, new, "nginx").is_empty());
            assert!(differences(first, Some(again), new, "nginx").is_empty());
        }
        assert_eq!(differences(&present, Some(&present), &absent, "nginx"), ["the header x-flavour is missing: pea"]);
        assert_eq!(differences(&present, Some(&changed), &absent, "nginx"), ["the header x-flavour is missing: pea"]);
        let a = page(200, &[("x-request-id", "one")], "same");
        let b = page(200, &[("x-request-id", "two")], "same");
        assert_eq!(differences(&a, Some(&b), &absent, "nginx"), ["the header x-request-id is missing: one"]);
        assert_eq!(differences(&absent, Some(&absent), &present, "nginx"), ["the header x-flavour is new: pea"]);
        let script = |value: &str| page(200, &[("content-type", value)], "same");
        let old = script("application/javascript; charset=utf-8");
        assert!(differences(&old, None, &script("text/javascript;\tcharset=UTF-8"), "nginx").is_empty());
        assert!(!differences(&old, None, &script("text/javascript;\tcharset=ascii"), "nginx").is_empty());
        let again = script("text/javascript;\tcharset=UTF-8");
        assert!(!differences(&old, Some(&again), &script("text/javascript; charset=ascii"), "nginx").is_empty());
    }

    #[test]
    fn only_what_the_server_makes_counts_as_different() {
        let old = page(200, &[("server", "nginx"), ("content-type", "application/javascript"), ("set-cookie", "a=1")], "<p>1</p>\n<i>");
        let new =
            page(200, &[("server", "jetgate"), ("content-type", "text/javascript; charset=UTF-8"), ("set-cookie", "a=2")], "<p>1</p>\n<i>");
        assert_eq!(differences(&old, None, &new, "nginx"), Vec::<String>::new());
        // The old server gives another number each time, and the new one gives a third.
        let (again, third) = (page(200, &old_headers(&old), "<p>2</p>\n<i>"), page(200, &old_headers(&old), "<p>3</p>\n<i>"));
        assert_eq!(differences(&old, Some(&again), &third, "nginx"), Vec::<String>::new());
        let lost = page(200, &old_headers(&old), "<p>3</p>");
        assert_eq!(differences(&old, Some(&again), &lost, "nginx"), ["the content is not the same: 8 bytes, nginx sends 12"]);
        let moved = page(301, &[("location", "/new")], "");
        assert_eq!(differences(&moved, None, &old, "nginx"), ["jetgate answers 200, nginx 301"]);
        let elsewhere = page(301, &[("location", "/other"), ("content-type", "text/html")], "text");
        assert_eq!(differences(&moved, None, &elsewhere, "nginx"), ["the header location is \"/other\", nginx says \"/new\""]);
        let bare = page(200, &[("content-type", "text/html")], "");
        let caddy = page(200, &[("content-type", "text/html; charset=utf-8"), ("x-frame-options", "DENY")], "");
        let wanted = [
            "the header content-type is \"text/html\", Caddy says \"text/html; charset=utf-8\"",
            "the header x-frame-options is missing: DENY",
        ];
        assert_eq!(differences(&caddy, None, &bare, "Caddy"), wanted);
    }

    fn old_headers(page: &Page) -> Vec<(&str, &str)> {
        page.headers.iter().map(|(name, value)| (&**name, &**value)).collect()
    }

    #[test]
    fn only_harmless_addresses_are_asked() {
        for good in ["/about", "/a/style.css?ver=6.1", "/news/2026/a-long-title-of-a-page-that-people-read-in-2026", "/app.js"] {
            assert!(is_harmless(good), "{good}");
        }
        for bad in ["/logout", "/a?b=1", "about", "/users/7/delete", "/r/9f8a7b6c5d4e3f2a1b0c9d8e", "/wp-cron.php", "/a b"] {
            assert!(!is_harmless(bad), "{bad}");
        }
        let body = br##"<link href="/s.css?v=1"><a href='https://shop.test/a#top'>a</a><a href="//other.test/x"><a href="b/c"><a href="mailto:a@b"><a href="/logout"><a href="/s.css?v=1">"##;
        assert_eq!(links(body, "shop.test"), ["/s.css?v=1", "/a", "/b/c"]);
    }

    /// The owner of a site can put something else in the place of its log.
    #[test]
    fn only_a_log_of_the_site_itself_is_read() {
        let folder = env::temp_dir().join(format!("jetgate-try-logs-{}", std::process::id()));
        fs::create_dir_all(folder.join("other")).unwrap();
        fs::write(folder.join("other/access.log"), "a line").unwrap();
        symlink("other", folder.join("link")).unwrap();
        symlink("other/access.log", folder.join("linked.log")).unwrap();
        let pipe = std::ffi::CString::new(folder.join("pipe.log").to_str().unwrap()).unwrap();
        // SAFETY: the path is a string with an end.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        let read = ["other/access.log", "pipe.log", "link/access.log", "linked.log"].map(|name| tail(&folder.join(name)).is_some());
        let own = fs::metadata(&folder).unwrap().uid();
        // Only root can give a link away.
        let given = ["link", "linked.log"].map(|name| lchown(folder.join(name), Some(65534), None).is_ok());
        let foreign = ["link/access.log", "linked.log"].map(|name| tail(&folder.join(name)).is_some());
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(read, [true, false, own == 0, own == 0]);
        assert!(given != [true; 2] || foreign == [false; 2], "{foreign:?}");
    }

    #[test]
    fn the_addresses_most_asked_for_come_out_of_a_log() {
        let line =
            |path: &str, status: u16| format!("192.0.2.1 - - [31/Dec/2026:06:00:00 +0000] \"GET {path} HTTP/1.1\" {status} 5 \"-\" \"a\"");
        let lines = [line("/b", 200), line("/a", 200), line("/a", 200), line("/gone", 404), line("/find?q=me", 200), "broken".to_owned()];
        assert_eq!(most(lines.iter().map(|line| &**line)), ["/a", "/b"]);
    }
}
