//! `jetgate setup`: leads somebody from a fresh installation to a site that answers, without a word of the configuration.
mod around;
mod screen;

use crate::{USUAL, commands::Place, control::Server, fail};
use around::{Care, Holder, Listener};
use config::{report::count, secret};
use screen::{Choice, Screen};
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

/// The configuration that a package brings, for a program that came without one.
const FIRST: &str = include_str!("../../../packaging/files/jetgate.conf");
/// Where the part of it begins that shows the start page.
const START_PAGE: &str = "\n# Answers until a site takes its place.";
const ANYBODY: &str = ":80";
const DOCS: &str = "https://jetgate.io/docs/";

/// A site that is wanted.
struct Site {
    /// Without one, it answers whatever name somebody writes.
    name: Option<String>,
    /// The same with "www.", if that leads to the same place.
    other: Option<String>,
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    App(String),
    Files { folder: PathBuf, php: Option<PathBuf>, is_new: bool },
}

/// Where a name leads.
enum Leads {
    Here,
    Elsewhere(Vec<IpAddr>),
    Nowhere,
}

/// What has been changed so far, to take it back if something goes wrong.
#[derive(Default)]
struct Changes {
    made: Vec<PathBuf>,
    before: Option<(PathBuf, String)>,
}

/// Does all of it. `words` are what stands behind the command, and with `is_agreed` nobody is asked for consent.
pub fn run(words: &[String], is_agreed: bool) -> bool {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } != 0 {
        fail("This writes to /etc/jetgate and starts the server, so it needs root: sudo jetgate setup");
    }
    let screen = Screen::open();
    if words.len() < 2 && !screen.is_there() && !words.first().is_some_and(|word| Path::new(word).exists()) {
        fail(
            "Nobody can answer questions here. Say it in one line, for example:\n  jetgate setup shop.example.com 3000\n  jetgate setup shop.example.com /var/www/shop",
        );
    }
    println!("\n  {}  {}\n", screen.badge(" jetgate setup "), screen.quiet("A site with HTTPS, firewall and cache. Ctrl+C ends it."));
    let all = around::listeners();
    let holder = around::holder(&all);
    match words {
        [path] if Path::new(path).exists() => move_here(&screen, Path::new(path), holder, is_agreed),
        [_, _, more, ..] => fail(format_args!("A name and what it shows are enough, and \"{more}\" is one more.")),
        _ => match holder {
            Some(holder) => meet(&screen, holder, is_agreed),
            None => new_site(&screen, &all, words, is_agreed),
        },
    }
}

/// Another program has the ports of the web.
fn meet(screen: &Screen, holder: Holder, is_agreed: bool) -> bool {
    let ports = holder.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(" and ");
    screen.warn(format_args!("{} answers on port {ports} of this server (process {}).", holder.name, holder.process));
    let Some(path) = holder.path.clone() else {
        screen.warn(" \nTwo servers cannot share a port. Stop that one, then come back with: jetgate setup");
        return false;
    };
    if !screen.is_there() {
        screen.warn(format_args!(" \nMove its sites to jetgate first: jetgate setup {}", path.display()));
        return false;
    }
    println!();
    let choices = [
        Choice { what: "Move its sites to jetgate".to_owned(), more: format!("{} is checked first, and stays as it is", path.display()) },
        Choice { what: "Leave everything as it is".to_owned(), more: String::new() },
    ];
    match screen.choose("", "What should happen?", &choices) {
        0 => move_here(screen, &path, Some(holder), is_agreed),
        _ => {
            println!("  Nothing was changed.");
            false
        }
    }
}

fn new_site(screen: &Screen, all: &[Listener], words: &[String], is_agreed: bool) -> bool {
    let name = match words.first() {
        Some(word) => match site_name(word) {
            Ok((name, shown)) => {
                screen.done("Domain", shown);
                name
            }
            Err(why) => fail(why),
        },
        None => screen.write(
            "Domain",
            "What is the domain of your site?",
            "For example shop.example.com. Press Enter to go without one: the site then answers on the address of this server.",
            "",
            site_name,
        ),
    };
    let leads = name.as_deref().map(leads);
    if let Some(leads) = &leads {
        screen.note(leads.text());
    }
    let what = match words.get(1) {
        Some(word) => match content(word) {
            Ok((what, shown)) => {
                screen.done("Shows", shown);
                what
            }
            Err(why) => fail(why),
        },
        None => ask_what(screen, all, name.as_deref()),
    };
    if let What::App(address) = &what
        && !answers(address)
    {
        screen.note(format!("Nothing answers at {address} yet. Start the application at any time, and jetgate finds it."));
    }
    let other =
        name.as_ref().map(|name| format!("www.{name}")).filter(|_| name.as_ref().is_some_and(|name| name.matches('.').count() == 1));
    let other = other.filter(|other| matches!((&leads, self::leads(other)), (Some(Leads::Here), Leads::Here)));
    let site = Site { name, other, what };
    let file = Path::new(USUAL).join("sites").join(format!("{}.conf", site.name.as_deref().unwrap_or("default")));
    if file.exists() {
        fail(format_args!(
            "This site is there already. Change it in {}, then apply that with: jetgate reload\nIts words are explained at {DOCS}configuration/",
            file.display()
        ));
    }
    let text = site.text();
    let gate = around::gate();
    let is_running = running().is_some();
    println!("\n  {}\n", screen.bold(format_args!("Write {}", file.display())));
    text.lines().filter(|line| !line.starts_with('#')).for_each(|line| println!("      {line}"));
    println!();
    if let What::Files { folder, is_new: true, .. } = &site.what {
        println!("  Make the folder {} with a first page", folder.display());
    }
    println!(
        "  {}",
        if is_running { "Apply it, while visitors stay connected" } else { "Start jetgate, now and whenever this machine starts" }
    );
    // Whoever has said everything in one line has not said this.
    let opens = gate.as_ref().filter(|_| is_agreed || words.len() < 2);
    if let Some(gate) = opens {
        println!("  Open ports 80 and 443 in {}", gate.name);
    }
    if words.len() < 2 && !is_agreed && !screen.agree("Go ahead?", "Yes", "No. Nothing is changed") {
        println!("  Nothing was changed.");
        return false;
    }
    println!();
    let mut changes = Changes::default();
    if let Err(why) = site.write(&file, &text, &mut changes).and_then(|()| check(screen, &file)) {
        return give_up(screen, changes, &why);
    }
    screen.done("Written", file.display());
    match (opens, &gate) {
        (Some(gate), _) => match gate.open() {
            Ok(()) => screen.done("Open", format_args!("ports 80 and 443 in {}", gate.name)),
            Err(why) => screen.warn(format_args!("{} is still closed: {why}", gate.name)),
        },
        (None, Some(gate)) => {
            screen.warn(format_args!("{} lets nobody in to ports 80 and 443. Open them with: {}", gate.name, gate.by_hand()))
        }
        _ => {}
    }
    if !go(screen, Care::find()) {
        return false;
    }
    let is_ready = site.name.as_deref().is_none_or(|name| certificate(screen, name, leads.as_ref()));
    site.farewell(screen, &file, is_ready);
    true
}

/// Asks what a site shows. What is there on this machine stands first.
fn ask_what(screen: &Screen, all: &[Listener], name: Option<&str>) -> What {
    let found = around::applications(all);
    let found = &found[..found.len().min(8)];
    let mut choices: Vec<Choice> =
        found.iter().map(|one| Choice { what: format!("The application on port {}", one.port), more: around::place(one) }).collect();
    choices.push(Choice { what: "A folder".to_owned(), more: "pages, a finished front end, or PHP like WordPress and Laravel".to_owned() });
    choices.push(Choice { what: "Another application".to_owned(), more: "a port, or an address like 10.0.0.5:8080".to_owned() });
    let at = screen.choose("Shows", "What should it show?", &choices);
    if let Some(one) = found.get(at) {
        // One that listens everywhere is also here.
        let address = if one.address.is_loopback() || one.address.is_unspecified() {
            "127.0.0.1".parse().unwrap_or(one.address)
        } else {
            one.address
        };
        let address = if one.address.is_loopback() && one.address.is_ipv6() { one.address } else { address };
        return What::App(std::net::SocketAddr::new(address, one.port).to_string());
    }
    if at == found.len() {
        let usual = format!("/var/www/{}", name.unwrap_or("html"));
        return screen.write(
            "Folder",
            "Where are its files?",
            "A folder that is not there yet is made, with a first page.",
            &usual,
            |word| {
                if word.starts_with('/') { content(word) } else { Err("Write the whole path, beginning with a slash.".to_owned()) }
            },
        );
    }
    screen.write("Application", "Where does it listen?", "A port on this server, or an address with its port.", "3000", |word| {
        content(word)
            .and_then(|found| if matches!(found.0, What::App(_)) { Ok(found) } else { Err("Write a port, for example 3000.".to_owned()) })
    })
}

/// The name of a site as somebody writes it, also with what a browser shows in front of it.
fn site_name(word: &str) -> Result<(Option<String>, String), String> {
    let bare = word.trim().trim_start_matches("https://").trim_start_matches("http://");
    let bare = bare.split('/').next().unwrap_or_default().trim_end_matches('.').to_lowercase();
    if bare.is_empty() || bare == ANYBODY || bare.parse::<IpAddr>().is_ok() {
        return Ok((None, "none, it answers on the address of this server".to_owned()));
    }
    let is_label = |label: &str| {
        !label.is_empty()
            && label.len() < 64
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if !bare.contains('.') || bare.len() > 253 || !bare.split('.').all(is_label) {
        return Err(format!("\"{bare}\" is no domain. Write it like this: shop.example.com"));
    }
    Ok((Some(bare.clone()), bare))
}

/// What a port, an address or a folder stands for.
fn content(word: &str) -> Result<(What, String), String> {
    let app = |address: String| Ok((What::App(address.clone()), format!("the application at {address}")));
    if let Ok(port) = word.trim_start_matches(':').parse::<u16>() {
        return if port == 0 { Err("A port is a number from 1 to 65535.".to_owned()) } else { app(format!("127.0.0.1:{port}")) };
    }
    if ["http://", "https://", "h2c://", "unix:"].iter().any(|start| word.starts_with(start)) && !word.contains(char::is_whitespace) {
        return app(word.trim_end_matches('/').to_owned());
    }
    let is_path = word.starts_with(['/', '.', '~']) || Path::new(word).is_dir();
    if !is_path {
        return match word.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !host.contains(['/', ' ']) && port.parse::<u16>().is_ok_and(|port| port > 0) => {
                app(word.to_owned())
            }
            _ => Err(format!("\"{word}\" is no port, address or folder. For example: 3000, 10.0.0.5:8080 or /var/www/shop")),
        };
    }
    let folder = std::path::absolute(word).map_err(|e| e.to_string())?;
    if folder.is_file() {
        return Err(format!("{} is a file. Write the folder that it lies in.", folder.display()));
    }
    if folder.parent().is_none() || ["/etc", "/root", "/home", "/var", "/usr"].iter().any(|own| folder == Path::new(own)) {
        return Err(format!("Everybody could read {} then. Write a folder that has only the site in it.", folder.display()));
    }
    // Laravel, Symfony and Drupal have what is for visitors in a folder of its own.
    let inner = ["", "public", "web"].iter().map(|inner| folder.join(inner)).find(|folder| folder.join("index.php").is_file());
    let Some(php_folder) = inner else {
        let is_new = !folder.exists();
        let shown = format!("the files in {}{}", folder.display(), if is_new { ", a new folder" } else { "" });
        return Ok((What::Files { folder, php: None, is_new }, shown));
    };
    let folder: PathBuf = php_folder.components().collect();
    let Some(php) = around::php() else {
        return Err(format!(
            "{} is PHP, and PHP-FPM does not run here. Install it (php-fpm), then come back with: jetgate setup",
            folder.join("index.php").display()
        ));
    };
    let shown = format!("PHP in {}, with {}", folder.display(), php.display());
    Ok((What::Files { folder, php: Some(php), is_new: false }, shown))
}

fn leads(name: &str) -> Leads {
    let Ok(found) = (name, 443).to_socket_addrs() else { return Leads::Nowhere };
    let (own, mut found) = (around::addresses(), found.map(|address| address.ip()).collect::<Vec<_>>());
    found.dedup();
    match &found[..] {
        [] => Leads::Nowhere,
        all if all.iter().any(|address| own.contains(address)) => Leads::Here,
        _ => Leads::Elsewhere(found),
    }
}

impl Leads {
    fn text(&self) -> String {
        match self {
            Self::Here => "The name leads to this server, so its certificate comes by itself.".to_owned(),
            Self::Elsewhere(found) => {
                let all = found.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
                format!("The name leads to {all}. That is right if a router or a cloud\npasses ports 80 and 443 from there to this server.")
            }
            Self::Nowhere => "The name leads nowhere yet. That can wait until the end.".to_owned(),
        }
    }
}

/// What to write at the provider of a domain.
fn advice() -> String {
    let own = around::addresses().into_iter().find(|address| address.is_ipv4() && around::is_public(address));
    let address = own.map_or_else(|| "the public address of this server".to_owned(), |address| address.to_string());
    format!("Where you manage the domain, add an A record with {address}.")
}

/// Whether somebody takes a connection there.
fn answers(address: &str) -> bool {
    let bare = ["http://", "https://", "h2c://"].iter().find_map(|start| address.strip_prefix(start)).unwrap_or(address);
    if let Some(path) = address.strip_prefix("unix:") {
        return std::os::unix::net::UnixStream::connect(path).is_ok();
    }
    let bare = bare.split('/').next().unwrap_or(bare);
    let whole =
        if bare.contains(':') { bare.to_owned() } else { format!("{bare}:{}", if address.starts_with("https") { 443 } else { 80 }) };
    let all = whole.to_socket_addrs().into_iter().flatten();
    all.into_iter().any(|address| TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok())
}

fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    let is_plain = text.chars().all(|c| c.is_alphanumeric() || "/._-+@".contains(c));
    if is_plain { text } else { format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"").replace('{', "\\{")) }
}

impl Site {
    fn text(&self) -> String {
        let names = self.name.iter().chain(&self.other).cloned().collect::<Vec<_>>().join(", ");
        let mut text = format!("# Written by \"jetgate setup\". What else can stand here: {DOCS}configuration/\n");
        let _ = writeln!(text, "{} {{", if names.is_empty() { ANYBODY } else { &names });
        match &self.what {
            What::App(address) => _ = writeln!(text, "  app {address}"),
            What::Files { folder, php, .. } => {
                let _ = writeln!(text, "  files {}", quoted(folder));
                php.iter().for_each(|php| _ = writeln!(text, "  php {}", quoted(php)));
            }
        }
        text + "}\n"
    }

    fn write(&self, file: &Path, text: &str, changes: &mut Changes) -> Result<(), String> {
        if let What::Files { folder, is_new: true, .. } = &self.what {
            changes.folder(folder, 0o755)?;
            let title = self.name.as_deref().unwrap_or("Your site");
            let page = format!(
                "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width\">\n<title>{title}</title>\n<h1>{title}</h1>\n<p>This page is {}.</p>\n</html>\n",
                folder.join("index.html").display()
            );
            changes.file(&folder.join("index.html"), &page)?;
        }
        changes.main(self.name.is_none())?;
        changes.file(file, text)
    }

    fn farewell(&self, screen: &Screen, file: &Path, is_ready: bool) {
        let own = around::addresses();
        let address =
            own.iter().find(|address| address.is_ipv4()).or(own.first()).map_or_else(|| "localhost".to_owned(), IpAddr::to_string);
        let place = self.name.as_ref().map_or_else(|| format!("http://{address}"), |name| format!("https://{name}"));
        println!("\n  {} {}\n", screen.strong(place), if is_ready { "is ready." } else { "is ready as soon as its certificate is there." });
        for (what, how) in [
            ("Change it", format!("{}, then: jetgate reload", file.display())),
            ("Next site", "jetgate setup".to_owned()),
            ("Look at it", "jetgate status, jetgate certificates".to_owned()),
            ("Read more", DOCS.to_owned()),
        ] {
            println!("  {}{how}", screen.quiet(format_args!("{what:<14}")));
        }
        println!();
    }
}

impl Changes {
    fn folder(&mut self, folder: &Path, mode: u32) -> Result<(), String> {
        // Those above it that are missing go away again too.
        let missing: Vec<_> = folder.ancestors().take_while(|folder| !folder.exists()).map(Path::to_path_buf).collect();
        let made = fs::DirBuilder::new().recursive(true).mode(mode).create(folder);
        self.made.extend(missing.into_iter().rev());
        made.map_err(|e| format!("The folder {} cannot be made: {e}", folder.display()))
    }

    /// A new file. One that is there stays as it is.
    fn file(&mut self, path: &Path, text: &str) -> Result<(), String> {
        let has_secret = text.lines().any(|line| !secret::find(line).is_empty());
        let mode = if has_secret { 0o600 } else { 0o644 };
        let file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path);
        let written = file.and_then(|mut file| {
            self.made.push(path.to_owned());
            file.write_all(text.as_bytes())
        });
        written.map_err(|e| format!("{} cannot be written: {e}", path.display()))
    }

    /// Sees to it that the configuration reads the folder of the sites. `is_for_all`: the start page would be in the way.
    fn main(&mut self, is_for_all: bool) -> Result<(), String> {
        self.folder(&Path::new(USUAL).join("sites"), 0o755)?;
        let path = Path::new(USUAL).join("jetgate.conf");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return self.file(&path, &without_start_page(FIRST).unwrap_or_default()),
            Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
        };
        if !text.lines().any(|line| line.trim_start().starts_with("include") && line.contains("sites/")) {
            return Err(format!("{} does not read the folder of the sites. Add this line to it: include sites/*.conf", path.display()));
        }
        if let Some(new) = without_start_page(&text).filter(|_| is_for_all) {
            replace(&path, &new)?;
            self.before = Some((path, text));
        }
        Ok(())
    }

    /// Everything is as it was.
    fn undo(self) {
        if let Some((path, text)) = self.before {
            let _ = replace(&path, &text);
        }
        for path in self.made.iter().rev() {
            // A folder that has got something else in it stays.
            let _ = if path.is_dir() { fs::remove_dir(path) } else { fs::remove_file(path) };
        }
    }
}

fn replace(path: &Path, text: &str) -> Result<(), String> {
    let new = path.with_extension("conf.new");
    let mode = fs::metadata(path).map(|about| about.permissions());
    let done =
        fs::write(&new, text).and_then(|()| mode.and_then(|mode| fs::set_permissions(&new, mode))).and_then(|()| fs::rename(&new, path));
    done.map_err(|e| format!("{} cannot be written: {e}", path.display()))
}

/// The configuration without the page that a package shows at first, if it still has that.
fn without_start_page(text: &str) -> Option<String> {
    let page = &FIRST[FIRST.find(START_PAGE)?..];
    text.contains(page).then(|| text.replacen(page, "", 1))
}

/// Reads all of the configuration, as a start does.
fn check(screen: &Screen, file: &Path) -> Result<(), String> {
    let mut found = Place::usual().read();
    if found.prepare(true, None).is_none() {
        return Err(found.checked.report(&found.path, false).trim_end().to_owned());
    }
    let sources = &found.checked.sources;
    for note in &found.checked.notes {
        if note.at.line == 0 || sources.path(note.at.file) == file {
            screen.warn(sources.hide(note.at, &note.text));
        }
    }
    Ok(())
}

fn give_up(screen: &Screen, changes: Changes, why: &str) -> bool {
    changes.undo();
    screen.warn(why);
    println!("\n  Nothing was changed.");
    false
}

/// The server with the usual configuration, if it runs.
fn running() -> Option<Server> {
    let is_usual = |path: &str| path.trim_end_matches('/') == USUAL || path == format!("{USUAL}/jetgate.conf");
    Server::all().into_iter().find(|server| server.path.as_deref().is_ok_and(is_usual))
}

/// Has the server take over the configuration, or starts it.
fn go(screen: &Screen, care: Care) -> bool {
    if let Some(server) = running() {
        return match server.ask("reload") {
            Ok(Ok(_)) => {
                screen.done("Running", "jetgate has taken it over");
                true
            }
            Ok(Err(why)) => {
                screen.warn(why.trim_end());
                false
            }
            Err(e) => {
                screen.warn(format_args!("The server has not answered: {e}"));
                false
            }
        };
    }
    if care == Care::Nobody {
        screen.warn("Nothing on this machine starts services. Start jetgate with: jetgate");
        return false;
    }
    match care.start("jetgate") {
        Ok(()) => {
            screen.done("Running", "now and whenever this machine starts");
            true
        }
        Err(why) => {
            screen.warn(format_args!("jetgate has not started: {why}\n{}", care.said("jetgate").trim_end()));
            false
        }
    }
}

/// Waits for the certificate of a name, as far as that makes sense, and says how it stands.
fn certificate(screen: &Screen, name: &str, leads: Option<&Leads>) -> bool {
    let look = || {
        let said = running()?.ask("certificates").ok()?.unwrap_or_else(|text| text);
        state(&said, name)
    };
    let most = match leads {
        Some(Leads::Here) => 90,
        Some(Leads::Elsewhere(_)) => 30,
        _ => 0,
    };
    let text = format!("The certificate for {name} is on its way");
    match screen.wait(&text, Duration::from_secs(most), || look().filter(|state| !matches!(state, State::Coming))) {
        Some(State::Good(until)) => {
            screen.done("Certificate", format_args!("good until {until}, and renewed by itself"));
            true
        }
        Some(State::Trouble(why)) => {
            screen.warn(format_args!("There is no certificate yet: {why}\njetgate goes on trying by itself."));
            false
        }
        Some(State::Coming) | None => {
            let next = if matches!(leads, Some(Leads::Nowhere)) {
                advice()
            } else {
                "Ports 80 and 443 have to be open from the internet.".to_owned()
            };
            screen.warn(format_args!(
                "There is no certificate yet. {next}\njetgate then gets it by itself. See how it stands with: jetgate certificates"
            ));
            false
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Good(String),
    Coming,
    Trouble(String),
}

/// How the certificate of a name stands, from what `jetgate certificates` shows.
fn state(said: &str, name: &str) -> Option<State> {
    let row = said.lines().find(|line| line.split_whitespace().next() == Some(name))?;
    let words: Vec<&str> = row.split_whitespace().collect();
    if words.get(1) != Some(&"-") {
        return words.get(2).map(|until| State::Good((*until).to_owned()));
    }
    let trouble = said.lines().filter_map(|line| line.split_once(": ")).find(|(names, _)| names.split(", ").any(|one| one == name));
    match trouble {
        Some((_, why)) if !why.contains("not here yet") => Some(State::Trouble(why.to_owned())),
        _ => Some(State::Coming),
    }
}

/// Takes over the sites of another server.
fn move_here(screen: &Screen, path: &Path, holder: Option<Holder>, is_agreed: bool) -> bool {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut found = Place::of(&path).read();
    let live = found.prepare(true, None);
    found.checked.config = live.map(|live| live.config);
    let base = found.base.clone();
    let text = match found.checked.is_fine() {
        true if found.checked.kind.name().is_none() => {
            fail(format_args!("{} is written in the words of jetgate already. Start it with: jetgate {}", path.display(), path.display()))
        }
        true => found.checked.converted(&base),
        false => Err(Vec::new()),
    };
    let text = match text {
        Ok(text) => text,
        Err(problems) => {
            found.checked.problems.extend(problems);
            println!("{}\n", found.checked.report(&found.path, false).trim_end());
            println!("  Nothing was changed. Correct these lines, then come back with: jetgate setup {}", path.display());
            return false;
        }
    };
    let kind = found.checked.kind.name().unwrap_or("other");
    let sites = found.checked.config.as_ref().map_or(0, |config| config.sites.len() + config.streams.len());
    let file = Path::new(USUAL).join("sites").join(format!("{kind}.conf"));
    if file.exists() {
        fail(format_args!("These sites are there already, in {}. Apply a change in it with: jetgate reload", file.display()));
    }
    screen.done("Checked", format_args!("{} in {}, no mistakes", count(sites, "site"), count(found.checked.files().len(), "file")));
    let care = Care::find();
    // The one that has the ports, if it is the one with these files.
    let other = holder.as_ref().and_then(|holder| Some((holder, holder.service.as_deref()?))).filter(|_| care != Care::Nobody);
    let blocked = holder.as_ref().filter(|_| other.is_none());
    println!("\n  {}", screen.bold(format_args!("Write {}", file.display())));
    println!("  {}", screen.quiet(format_args!("{} stays as it is.", path.display())));
    if let Some((holder, _)) = other {
        println!("  Stop {}, then start jetgate", holder.name);
        println!(
            "  {}",
            screen.quiet(format_args!(
                "For a moment nobody gets an answer. If jetgate does not start, {} comes back by itself.",
                holder.name
            ))
        );
    } else if blocked.is_none() {
        println!("  Start jetgate, now and whenever this machine starts");
    }
    if !is_agreed && !screen.is_there() {
        screen.warn("Nobody can agree here, so nothing was changed. To do it without a question, add --yes");
        return false;
    }
    if !is_agreed && !screen.agree("Go ahead?", "Yes", "No. Nothing is changed") {
        println!("  Nothing was changed.");
        return false;
    }
    println!();
    let mut changes = Changes::default();
    if let Err(why) = changes.main(true).and_then(|()| changes.file(&file, &text)).and_then(|()| check(screen, &file)) {
        return give_up(screen, changes, &why);
    }
    screen.done("Written", file.display());
    if let Some(holder) = blocked {
        screen.warn(format_args!("{} still has the ports (process {}). Stop it, then start jetgate.", holder.name, holder.process));
        return false;
    }
    if let Some((holder, service)) = other {
        if let Err(why) = care.stop(service) {
            return give_up(screen, changes, &format!("{} does not stop: {why}", holder.name));
        }
        if !go(screen, care) {
            changes.undo();
            let _ = care.stop("jetgate").and_then(|()| care.forget("jetgate"));
            match care.start(service) {
                Ok(()) => screen.done("Back", format_args!("{} answers again, and nothing was changed", holder.name)),
                Err(why) => screen.warn(format_args!("{} has to be started by hand: {why}", holder.name)),
            }
            return false;
        }
        if let Err(why) = care.forget(service) {
            screen.warn(format_args!("{} would come back with the next start of this machine: {why}", holder.name));
        }
        screen.note(format_args!("Back to {}: {}", holder.name, care.change("jetgate", service)));
    } else if !go(screen, care) {
        return false;
    }
    println!("\n  {} jetgate now.\n", screen.strong(format_args!("{} on", count(sites, "site"))));
    println!("  {}jetgate certificates", screen.quiet(format_args!("{:<14}", "Look at them")));
    println!("  {}{DOCS}switching/\n", screen.quiet(format_args!("{:<14}", "Read more")));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_taken_as_people_write_it() {
        let name = |word: &str| site_name(word).map(|(name, _)| name);
        for word in ["shop.example.com", "https://shop.example.com/", " Shop.Example.com. ", "http://shop.example.com/cart?a=b"] {
            assert_eq!(name(word), Ok(Some("shop.example.com".to_owned())), "{word}");
        }
        assert!(["", "203.0.113.5", ":80", "2001:db8::1"].iter().all(|word| name(word) == Ok(None)));
        assert!(["shop", "shop..com", "-a.com", "a b.com", "shop.com:8080", "a{b}.com"].iter().all(|word| name(word).is_err()));
    }

    #[test]
    fn what_a_site_shows_needs_one_word() {
        let what = |word: &str| content(word).map(|(what, _)| what);
        for (word, address) in [
            ("3000", "127.0.0.1:3000"),
            (":3000", "127.0.0.1:3000"),
            ("app:8080", "app:8080"),
            ("http://10.0.0.5:80/", "http://10.0.0.5:80"),
        ] {
            assert_eq!(what(word), Ok(What::App(address.to_owned())), "{word}");
        }
        assert!(["0", "70000", "shop", "/", "/etc", "/etc/passwd", "app:x"].iter().all(|word| what(word).is_err()));
        let folder = std::env::temp_dir().join(format!("jetgate guide-{}", std::process::id()));
        let new = What::Files { folder: folder.clone(), php: None, is_new: true };
        assert_eq!(what(folder.to_str().unwrap()), Ok(new));
        let site = Site {
            name: Some("example.com".to_owned()),
            other: Some("www.example.com".to_owned()),
            what: what(folder.to_str().unwrap()).unwrap(),
        };
        assert!(site.text().contains(&format!("example.com, www.example.com {{\n  files \"{}\"\n}}", folder.display())), "{}", site.text());
    }

    /// Every file that it can write is one that jetgate reads.
    #[test]
    fn what_it_writes_is_right() {
        let files = |php| What::Files { folder: "/var/www/a shop".into(), php, is_new: false };
        for what in [
            What::App("127.0.0.1:3000".to_owned()),
            What::App("unix:/run/app.sock".to_owned()),
            files(None),
            files(Some("/run/php/php8.4-fpm.sock".into())),
        ] {
            for name in [None, Some("shop.example.com".to_owned())] {
                let site = Site {
                    name,
                    other: None,
                    what: match &what {
                        What::App(text) => What::App(text.clone()),
                        What::Files { folder, php, .. } => What::Files { folder: folder.clone(), php: php.clone(), is_new: false },
                    },
                };
                let checked = config::report::check_text("site.conf", site.text(), "");
                assert!(checked.is_fine(), "{}", checked.report(Path::new("site.conf"), true));
            }
        }
    }

    #[test]
    fn the_start_page_goes_and_the_rest_stays() {
        let rest = without_start_page(FIRST).unwrap();
        assert!(rest.contains("\ninclude sites/*.conf\n") && !rest.contains(":80") && rest.starts_with("# The configuration"), "{rest}");
        assert_eq!(without_start_page(&rest), None);
        assert_eq!(without_start_page(&FIRST.replace("welcome", "mine")), None);
    }

    #[test]
    fn the_state_of_a_certificate_is_read() {
        let said = "  Name              Days  Good until  Renewed\n  a.example.com       89  2027-03-30  by jetgate, about 2027-02-28\n  \
                    b.example.com        -  not there   by jetgate\n  c.example.com        -  not there   by jetgate\n\nb.example.com: the certificate is \
                    ordered, and not here yet. The log says it when it comes.\nc.example.com: port 80 cannot be reached\n";
        assert_eq!(state(said, "a.example.com"), Some(State::Good("2027-03-30".to_owned())));
        assert_eq!(state(said, "b.example.com"), Some(State::Coming));
        assert_eq!(state(said, "c.example.com"), Some(State::Trouble("port 80 cannot be reached".to_owned())));
        assert_eq!(state(said, "d.example.com"), None);
    }
}
