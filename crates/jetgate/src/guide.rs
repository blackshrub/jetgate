//! `jetgate setup`: leads somebody from a fresh installation to a site that answers, without a word of the configuration.
mod around;
mod asking;
pub mod attempt;
mod beside;
mod found;
mod inside;
pub mod screen;
mod signals;
pub mod switch;

use crate::{USUAL, commands::Place, control::Server, fail};
use around::{Care, Holder, Listener};
use config::secret;
use screen::{Choice, Screen};
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, fchown},
    path::{Path, PathBuf},
    time::Duration,
};

/// The configuration that a package brings, for a program that came without one.
const FIRST: &str = include_str!("../../../packaging/files/jetgate.conf");
/// Where the part of it begins that shows the start page.
const START_PAGE: &str = "\n# Answers until a site takes its place.";
const ANYBODY: &str = ":80";
pub const DOCS: &str = "https://jetgate.io/docs/";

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
    before: Vec<(PathBuf, String)>,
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
        [path] if Path::new(path).exists() => switch::run(&switch::Wish { words, all: true, is_agreed, json: false }),
        [_, _, more, ..] => fail(format_args!("A name and what it shows are enough, and \"{more}\" is one more.")),
        _ => match holder {
            Some(holder) => meet(&screen, &holder, is_agreed),
            None => new_site(&screen, &all, words, is_agreed),
        },
    }
}

/// Another program has the ports of the web.
fn meet(screen: &Screen, holder: &Holder, is_agreed: bool) -> bool {
    let ports = holder.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(" and ");
    screen.warn(format_args!("{} answers on port {ports} of this server (process {}).", holder.name, holder.process));
    if !holder.is_known() {
        screen.warn(" \nTwo servers cannot share a port. Stop that one, then come back with: jetgate setup");
        return false;
    }
    if !screen.is_there() {
        screen.warn(" \nMove its sites to jetgate first: jetgate switch");
        return false;
    }
    println!();
    let choices = [
        Choice { what: "Move sites from it to jetgate".to_owned(), more: "you choose which, and its files stay as they are".to_owned() },
        Choice { what: "Leave everything as it is".to_owned(), more: String::new() },
    ];
    match screen.choose("", "What should happen?", &choices) {
        0 => switch::run(&switch::Wish { words: &[], all: false, is_agreed, json: false }),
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
    if let Err(why) = site.write(&file, &text, &mut changes).and_then(|()| check(screen, std::slice::from_ref(&file))) {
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

/// Even a listener beyond the first eight can share a port with one that is shown.
fn application_choices(found: &[&Listener]) -> Vec<Choice> {
    found
        .iter()
        .take(8)
        .map(|one| {
            let shared = found.iter().filter(|other| other.port == one.port).nth(1).is_some();
            let destination = one.destination();
            let what = if shared || destination.ip() != std::net::Ipv4Addr::LOCALHOST {
                destination.to_string()
            } else {
                format!("Port {}", one.port)
            };
            Choice { what, more: around::place(one) }
        })
        .collect()
}

/// Asks what a site shows. What is there on this machine stands first.
fn ask_what(screen: &Screen, all: &[Listener], name: Option<&str>) -> What {
    let found = around::applications(all);
    let mut choices = application_choices(&found);
    let found = &found[..choices.len()];
    choices.push(Choice { what: "A folder".to_owned(), more: "pages, a finished front end, or PHP like WordPress and Laravel".to_owned() });
    choices.push(Choice { what: "Another application".to_owned(), more: "a port, or an address like 10.0.0.5:8080".to_owned() });
    let at = screen.choose("Shows", "What should it show?", &choices);
    if let Some(one) = found.get(at) {
        return What::App(one.destination().to_string());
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

/// The address after an application protocol, and its usual port.
fn application_address(word: &str) -> Option<(&str, u16)> {
    let (scheme, address) = word.split_once("://")?;
    let port = match scheme {
        "http" | "h2c" | "grpc" => 80,
        "https" | "h2" | "grpcs" => 443,
        _ => return None,
    };
    Some((address, port))
}

/// What a port, an address or a folder stands for.
fn content(word: &str) -> Result<(What, String), String> {
    let app = |address: String| Ok((What::App(address.clone()), format!("the application at {address}")));
    if let Ok(port) = word.trim_start_matches(':').parse::<u16>() {
        return if port == 0 { Err("A port is a number from 1 to 65535.".to_owned()) } else { app(format!("127.0.0.1:{port}")) };
    }
    if !word.contains(char::is_whitespace) {
        if let Some((address, _)) = application_address(word) {
            // A final slash in a path is part of the replacement prefix.
            return app(if address.split_once('/').is_some_and(|(_, path)| path.is_empty()) {
                word.trim_end_matches('/').to_owned()
            } else {
                word.to_owned()
            });
        }
        if word.starts_with("unix:") {
            return app(word.trim_end_matches('/').to_owned());
        }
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
    let (bare, port) = application_address(address).unwrap_or((address, 80));
    if let Some(path) = bare.strip_prefix("unix:") {
        return std::os::unix::net::UnixStream::connect(path).is_ok();
    }
    let bare = bare.split('/').next().unwrap_or(bare);
    let all = if bare.contains(':') && !bare.ends_with(']') {
        bare.to_socket_addrs()
    } else {
        (bare.trim_start_matches('[').trim_end_matches(']'), port).to_socket_addrs()
    }
    .into_iter()
    .flatten();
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
        self.new_file(path, text, if has_secret { 0o600 } else { 0o644 })
    }

    /// A file that only root can read, such as the key of a certificate, in a folder that only root can open.
    fn secret(&mut self, path: &Path, text: &str) -> Result<(), String> {
        self.folder(path.parent().unwrap_or(Path::new("/")), 0o700)?;
        if path.exists() { self.write(path, text) } else { self.new_file(path, text, 0o600) }
    }

    fn new_file(&mut self, path: &Path, text: &str, mode: u32) -> Result<(), String> {
        let file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path);
        let written = file.and_then(|mut file| {
            self.made.push(path.to_owned());
            file.write_all(text.as_bytes())
        });
        written.map_err(|e| format!("{} cannot be written: {e}", path.display()))
    }

    /// A file with a text of its own, whether it is there or not.
    fn write(&mut self, path: &Path, text: &str) -> Result<(), String> {
        let Ok(old) = fs::read_to_string(path) else { return self.file(path, text) };
        self.before.push((path.to_owned(), old));
        replace(path, text)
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
        if let Some(new) = without_start_page(&text).filter(|_| is_for_all) {
            replace(&path, &new)?;
            self.before.push((path, text));
        }
        Ok(())
    }

    /// Everything is as it was.
    fn undo(self) {
        for (path, text) in self.before.iter().rev() {
            let _ = replace(path, text);
        }
        for path in self.made.iter().rev() {
            // A folder that has got something else in it stays.
            let _ = if path.is_dir() { fs::remove_dir(path) } else { fs::remove_file(path) };
        }
    }
}

fn replace(path: &Path, text: &str) -> Result<(), String> {
    let new = path.with_extension("conf.new");
    let write = || {
        let about = fs::metadata(path)?;
        // One that was interrupted has left it.
        let _ = fs::remove_file(&new);
        // Nobody else may read a password in it before it has the rights of the old file.
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
        file.write_all(text.as_bytes())?;
        fchown(&file, Some(about.uid()), Some(about.gid()))?;
        file.set_permissions(about.permissions())?;
        fs::rename(&new, path)
    };
    write().map_err(|e| format!("{} cannot be written: {e}", path.display()))
}

/// The configuration without the page that a package shows at first, if it still has that.
fn without_start_page(text: &str) -> Option<String> {
    let page = &FIRST[FIRST.find(START_PAGE)?..];
    text.contains(page).then(|| text.replacen(page, "", 1))
}

/// A valid configuration may still leave out a file that setup or switch just wrote.
fn includes_sites(sources: &config::tree::Sources, files: &[PathBuf]) -> Result<(), String> {
    // Another include can lead back to the same file through ".." or a link.
    let full = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let read: std::collections::HashSet<_> = sources.paths().map(full).collect();
    if let Some(file) = files.iter().find(|file| !read.contains(&full(file))) {
        return Err(format!(
            "{USUAL}/jetgate.conf does not load {}. The site cannot start. Use `include sites/*.conf` for the sites and try again.",
            file.display()
        ));
    }
    Ok(())
}

/// Reads all of the configuration, as a start does.
fn check(screen: &Screen, files: &[PathBuf]) -> Result<(), String> {
    let mut found = Place::usual().read();
    if found.prepare(true, None).is_none() {
        return Err(found.checked.report(&found.path, false).trim_end().to_owned());
    }
    let sources = &found.checked.sources;
    includes_sites(sources, files)?;
    let mut said = Vec::new();
    for note in &found.checked.notes {
        // Many sites from one server often have the same one. That the firewall watches at first stands below all of it.
        let is_new = !said.contains(&&note.text) && !note.text.starts_with("the firewall only watches");
        if is_new && (note.at.line == 0 || files.iter().any(|file| sources.path(note.at.file) == file)) {
            screen.warn(sources.hide(note.at, &note.text));
            said.push(&note.text);
        }
    }
    Ok(())
}

fn give_up(screen: &Screen, changes: Changes, why: &str) -> bool {
    changes.undo();
    screen.warn(why);
    screen::put("\n  Nothing was changed.\n");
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
    fn an_application_on_all_addresses_of_both_families_is_one_choice() {
        let mut all = ["0.0.0.0", "::"].map(|ip| Listener { address: ip.parse().unwrap(), port: 3000, process: 1, program: "node".into() });
        let addresses =
            |all: &[Listener]| around::applications(all).into_iter().map(|one| one.destination().to_string()).collect::<Vec<_>>();
        assert_eq!(addresses(&all), ["127.0.0.1:3000"]);
        assert_eq!(addresses(&all[1..]), ["[::1]:3000"]);
        let more = ["0.0.0.0", "127.0.0.2", "::"].map(|ip| Listener {
            address: ip.parse().unwrap(),
            port: 3000,
            process: 1,
            program: "node".into(),
        });
        assert_eq!(addresses(&more), ["127.0.0.1:3000", "127.0.0.2:3000"]);
        all[1].process = 2;
        assert_eq!(addresses(&all), ["127.0.0.1:3000", "[::1]:3000"]);
    }

    #[test]
    fn applications_on_the_same_port_can_have_different_addresses() {
        let all = ["127.0.0.1", "127.0.0.2", "::"].map(|ip| Listener {
            address: ip.parse().unwrap(),
            port: 3000,
            process: 1,
            program: "node".into(),
        });
        let addresses: Vec<_> = around::applications(&all).iter().map(|one| one.destination().to_string()).collect();
        assert_eq!(addresses, ["127.0.0.1:3000", "127.0.0.2:3000", "[::1]:3000"]);
    }

    #[test]
    fn the_last_address_can_share_a_port_with_one_beyond_the_list() {
        let all: Vec<Listener> = (0..9)
            .map(|i| Listener {
                address: if i == 8 { "127.0.0.3" } else { "127.0.0.1" }.parse().unwrap(),
                port: 3200 + i.min(7),
                process: 1,
                program: "node".into(),
            })
            .collect();
        let choices = application_choices(&around::applications(&all));
        assert_eq!(choices.len(), 8);
        assert_eq!(choices[6].what, "Port 3206");
        assert_eq!(choices[7].what, "127.0.0.1:3207");
        assert_eq!(application_choices(&around::applications(&all[..8]))[7].what, "Port 3207");
        // Typing just the port would reach 127.0.0.1, even when the other application is the only one.
        assert_eq!(application_choices(&[&all[8]])[0].what, "127.0.0.3:3207");
    }

    #[test]
    fn what_a_site_shows_needs_one_word() {
        let what = |word: &str| content(word).map(|(what, _)| what);
        for (word, address) in [
            ("3000", "127.0.0.1:3000"),
            (":3000", "127.0.0.1:3000"),
            ("app:8080", "app:8080"),
            ("http://10.0.0.5:80/", "http://10.0.0.5:80"),
            ("https://orders.example.com/api/", "https://orders.example.com/api/"),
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

    #[test]
    fn setup_checks_the_application_at_the_address_it_writes() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for (scheme, port) in [("http", 80), ("https", 443), ("h2c", 80), ("h2", 443), ("grpc", 80), ("grpcs", 443)] {
            let address = format!("{scheme}://{}", socket.local_addr().unwrap());
            assert_eq!(application_address(&format!("{scheme}://shop.example.com")), Some(("shop.example.com", port)));
            let (what, _) = content(&address).unwrap();
            assert_eq!(what, What::App(address.clone()));
            assert!(answers(&address), "{address}");
            let text = Site { name: None, other: None, what }.text();
            assert!(config::report::check_text("site.conf", text, "").is_fine(), "{address}");
        }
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
    fn each_new_site_must_be_in_the_configuration() {
        let folder = std::env::temp_dir().join(format!("jetgate-includes-{}", std::process::id()));
        let main = folder.join("jetgate.conf");
        let files = [folder.join("sites/shop.conf"), folder.join("sites/blog.conf")];
        let mut changes = Changes::default();
        changes.folder(&folder, 0o700).unwrap();
        changes.folder(&folder.join("sites"), 0o700).unwrap();
        changes.file(&files[0], "shop.example.com respond 200 shop\n").unwrap();
        changes.file(&files[1], "blog.example.com respond 200 blog\n").unwrap();
        changes.file(&main, "include sites/shop.conf\n").unwrap();
        let check = || {
            let checked = config::report::check(&folder);
            assert!(checked.is_fine(), "{}", checked.report(&folder, false));
            includes_sites(&checked.sources, &files)
        };
        let why = check().unwrap_err();
        assert!(why.contains("sites/blog.conf") && why.contains("include sites/*.conf"), "{why}");
        fs::write(&main, "include sites/*.conf\n").unwrap();
        check().unwrap();
        changes.file(&folder.join("sites/index.inc"), "include ../sites/*.conf\n").unwrap();
        fs::write(&main, "include sites/index.inc\n").unwrap();
        check().unwrap();
        changes.undo();
        assert!(!folder.exists());
    }

    #[test]
    fn a_file_keeps_its_rights_and_nobody_else_gets_its_text() {
        let folder = std::env::temp_dir().join(format!("jetgate-replace-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (file, new, other) = (folder.join("shop.conf"), folder.join("shop.conf.new"), folder.join("other"));
        fs::write(&file, "old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        // Left by one that was interrupted, or put there by somebody else.
        fs::write(&other, "other").unwrap();
        std::os::unix::fs::symlink(&other, &new).unwrap();
        replace(&file, "password").unwrap();
        let about = fs::symlink_metadata(&file).unwrap();
        let said = (fs::read_to_string(&file).unwrap(), fs::read_to_string(&other).unwrap(), about.is_file(), about.mode() & 0o777);
        let is_left = new.symlink_metadata().is_ok();
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(said, ("password".to_owned(), "other".to_owned(), true, 0o640));
        assert!(!is_left);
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
