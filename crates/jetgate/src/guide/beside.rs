//! A server that keeps some of its sites goes on behind this one, on ports of its own. It runs from a copy of its files with other
//! `listen` lines. The copy is made anew whenever its files change, so whoever works on them goes on as before.
use super::{
    Changes,
    around::{self, Care},
    fail,
    found::{self, One, Source},
    replace, running,
    switch::{KEPT, Record},
};
use crate::USUAL;
use config::glob;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
};

/// What a copy has behind the name of the file.
const ENDING: &str = ".jetgate";
/// Where the units of systemd are that somebody writes.
const UNITS: &str = "/etc/systemd/system";

pub struct Beside {
    service: String,
}

/// A server beside this one, as it is written down.
struct Known {
    file: PathBuf,
    http: u16,
    https: u16,
    /// The name of the server.
    name: String,
}

/// Whether this server can go on with the rest of its sites, while this one has the ports in `needed`.
pub fn can(source: &Source, rest: &[&One], needed: &[u16], care: Care) -> Result<(), String> {
    if source.holder.as_ref().is_some_and(|holder| holder.container.is_some()) {
        return Err("it runs in a container, and the ports of that cannot change".to_owned());
    }
    if care != Care::Systemd {
        return Err("this needs systemd".to_owned());
    }
    let own = source.holder.iter().flat_map(|holder| &holder.ports);
    if let Some(port) = own.into_iter().find(|port| !matches!(port, 80 | 443) && needed.contains(port)) {
        return Err(format!("it shares port {port} with a site that you have ticked, and only ports 80 and 443 can be shared"));
    }
    let is_named = |site: &One, kind: &str| !handed_on(site, kind, &source.name).is_empty();
    let is_lost = |site: &&&One| match site.piece {
        Some(_) => ["http", "https"].iter().any(|kind| has(site, kind) && !is_named(site, kind)),
        None => !is_named(site, "http") && !is_named(site, "https") && !has_own_port(site),
    };
    if let Some(site) = rest.iter().find(is_lost) {
        let names =
            if site.names == "*" { "one of its sites has no name".to_owned() } else { format!("{} is not a plain name", site.names) };
        return Err(format!("{names}, and jetgate hands sites on by their names"));
    }
    let text = whole(&source.path, &mut BTreeSet::new());
    match &*source.name {
        "nginx" | "Angie" => {
            if let Some(word) = ["real_ip_header", "set_real_ip_from"].iter().find(|word| text.contains(*word)) {
                return Err(format!("it has a \"{word}\" for a server in front of it, and there would be two of them"));
            }
            let about = Command::new(source.name.to_lowercase()).arg("-V").output().map(|out| out.stderr).unwrap_or_default();
            if !String::from_utf8_lossy(&about).contains("http_realip_module") {
                return Err("it would not learn who the visitor is, because it was built without http_realip_module".to_owned());
            }
        }
        "Caddy" => {
            let modules = Command::new("caddy").arg("list-modules").output().map(|out| out.stdout).unwrap_or_default();
            if !String::from_utf8_lossy(&modules).contains("caddy.listeners.proxy_protocol") {
                return Err("it would not learn who the visitor is, because that needs Caddy 2.7 or newer".to_owned());
            }
            let own = ["http_port", "https_port", "listener_wrappers", "default_bind"];
            if let Some(word) = own.iter().find(|word| text.contains(*word)) {
                return Err(format!("it has a \"{word}\" of its own"));
            }
            let is_port = |word: &str| [":80", ":443"].iter().any(|port| word.trim_end_matches(',').ends_with(port));
            if let Some(line) = text.lines().find(|line| line.trim_end().ends_with('{') && line.split_whitespace().any(is_port)) {
                return Err(format!("a site names its port: {}", line.trim()));
            }
        }
        _ => return Err("only nginx, Angie and Caddy can do that".to_owned()),
    }
    Ok(())
}

/// Whether it answers on 80, which is "http", or on 443, which is "https". Nobody takes another port away from it.
fn has(site: &One, kind: &str) -> bool {
    let mut ports = site.piece.iter().flat_map(|piece| &piece.parts).flat_map(|(ports, _)| ports.split(' '));
    site.piece.is_none() || ports.any(|port| port == kind)
}

/// Whether a site that cannot move is only at ports that nobody takes away from it.
fn has_own_port(site: &One) -> bool {
    site.names.split(", ").all(|name| {
        let port = name.strip_prefix("port ").or_else(|| name.rsplit_once(':').map(|(_, port)| port));
        port.and_then(|port| port.parse::<u16>().ok()).is_some_and(|port| !matches!(port, 80 | 443))
    })
}

/// The names of a site that can be handed on, in our own words. Caddy answers without encryption only for names with `http://`.
fn handed_on(site: &One, kind: &str, server: &str) -> Vec<String> {
    // Who comes with encryption and asks for no name that somebody here has gets an answer from jetgate.
    let is_plain = |name: &&str| !name.starts_with('~') && !name.contains([':', ' ', '/']) && !(*name == "*" && kind == "https");
    // A single site can have separate blocks for HTTP and HTTPS, each with aliases of its own.
    let mut names = Vec::new();
    if let Some(piece) = &site.piece {
        for (line, (ports, _)) in piece.lines.iter().zip(&piece.parts) {
            if !ports.split(' ').any(|port| port == kind) {
                continue;
            }
            let explicit = line.block.iter().flatten().any(|line| line.name() == "listen");
            for word in &line.words {
                match word.text.split_once("://") {
                    Some((scheme, name)) if explicit || scheme == kind => names.push(name),
                    Some(_) => {}
                    None => names.push(&word.text),
                }
            }
        }
    } else {
        for name in site.names.split(", ") {
            match name.split_once("://") {
                Some((scheme, name)) if scheme == kind => names.push(name),
                None if server != "Caddy" || kind == "https" => names.push(name),
                _ => {}
            }
        }
    }
    names
        .into_iter()
        .filter(is_plain)
        .flat_map(|name| match name.strip_prefix('.') {
            Some(name) => vec![name.to_owned(), format!("*.{name}")],
            None => vec![name.to_owned()],
        })
        .collect()
}

/// The file here that hands its sites on.
pub fn hands_on(service: &str) -> PathBuf {
    Path::new(USUAL).join("sites").join(format!("beside-{service}.conf"))
}

/// Writes the copy, what starts the server with it, and the lines that hand its sites on. `taken`: names that somebody else has.
pub fn prepare(
    source: &Source,
    service: &str,
    rest: &[&One],
    taken: &mut BTreeSet<String>,
    changes: &mut Changes,
) -> Result<Option<Beside>, String> {
    if let Some(known) = Known::read(service) {
        return changes.write(&hands_on(service), &hand_on(&known, rest, taken)).map(|()| None);
    }
    let known = Known { file: source.path.clone(), http: free(18080)?, https: free(18443)?, name: source.name.clone() };
    changes.write(&hands_on(service), &hand_on(&known, rest, taken))?;
    let copy = with_ending(&known.file);
    changes.write(&copy, &known.copy()?)?;
    try_it(&known.name, &copy)?;
    changes.folder(Path::new(KEPT), 0o700)?;
    changes.write(&Known::path(service), &format!("{}\n{}\n{}\n{}\n", known.file.display(), known.http, known.https, known.name))?;
    let units = Path::new(UNITS);
    changes.folder(&units.join(format!("{service}.service.d")), 0o755)?;
    changes.write(&drop_in(service), &how_to_start(service, &known.name, &known.file, &copy)?)?;
    let program = program();
    let mut folders = BTreeSet::new();
    whole(&known.file, &mut folders);
    let watched: String = folders.iter().map(|folder| format!("PathModified={}\n", folder.display())).collect();
    let name = &known.name;
    changes.write(
        &units.join(format!("jetgate-beside-{service}.path")),
        &format!(
            "# Written by \"jetgate switch\".\n[Unit]\nDescription=Changes in the files of {name}\n\n[Path]\n{watched}\n[Install]\nWantedBy=multi-user.target\n"
        ),
    )?;
    changes.write(
        &units.join(format!("jetgate-beside-{service}.service")),
        &format!(
            "# Written by \"jetgate switch\".\n[Unit]\nDescription={name} takes over changes in its files\nStartLimitIntervalSec=0\n\n[Service]\nType=oneshot\nExecStart={program} switch follow {service}\n"
        ),
    )?;
    Ok(Some(Beside { service: service.to_owned() }))
}

impl Beside {
    pub fn service(&self) -> String {
        self.service.clone()
    }

    pub fn start(&self, care: Care) -> Result<(), String> {
        systemctl(&["daemon-reload"])?;
        care.start(&self.service)?;
        systemctl(&["enable", "--now", &format!("jetgate-beside-{}.path", self.service)])
    }

    /// Its files are gone already.
    pub fn undo(self) {
        let _ = systemctl(&["disable", "--now", &format!("jetgate-beside-{}.path", self.service)]);
        let _ = systemctl(&["daemon-reload"]);
    }
}

/// The server starts from its own files again the next time.
pub fn forget(service: &str) {
    let path = format!("jetgate-beside-{service}.path");
    let _ = systemctl(&["disable", "--now", &path]);
    if let Some(known) = Known::read(service) {
        let _ = fs::remove_file(with_ending(&known.file));
    }
    let units = Path::new(UNITS);
    for file in [drop_in(service), units.join(path), units.join(format!("jetgate-beside-{service}.service")), Known::path(service)] {
        let _ = fs::remove_file(file);
    }
    // Somebody may have a file of their own in it.
    let _ = fs::remove_dir(units.join(format!("{service}.service.d")));
    let _ = systemctl(&["daemon-reload"]);
}

/// `jetgate switch copy NAME`, which the server runs before each start and reload.
pub fn copy(service: &str) -> bool {
    let known = Known::of(service);
    let text = known.copy().unwrap_or_else(|why| fail(why));
    let copy = with_ending(&known.file);
    if !is_same(&copy, &text)
        && let Err(e) = fs::write(&copy, text)
    {
        fail(format_args!("{} cannot be written: {e}", copy.display()));
    }
    true
}

/// `jetgate switch follow NAME`, when somebody has changed its files.
pub fn follow(service: &str) -> bool {
    let known = Known::of(service);
    let record = Record::read();
    let text = known.copy().unwrap_or_else(|why| fail(why));
    let copy = with_ending(&known.file);
    // The copy of Caddy's file still reads the others that belong to it.
    if known.name == "Caddy" || !is_same(&copy, &text) {
        let new = PathBuf::from(format!("{}-new", copy.display()));
        let tried = fs::write(&new, &text).map_err(|e| e.to_string()).and_then(|()| try_it(&known.name, &new));
        let _ = fs::remove_file(&new);
        if let Err(why) = tried {
            fail(format_args!("{} goes on as before, because its files have a mistake.\n{why}", known.name));
        }
        // It makes the copy itself.
        if let Err(why) = systemctl(&["reload", service]) {
            fail(why);
        }
    }
    // The other server may already have the change while jetgate still has its previous list.
    let reload = || running().map_or_else(|| Ok(Ok(String::new())), |server| server.ask("reload"));
    follow_sites(&known, service, &record, &hands_on(service), reload)
        .unwrap_or_else(|why| fail(format_args!("{why}\nCheck the configuration and run jetgate switch follow {service} again.")));
    println!("{} has taken over the change in its files.", known.name);
    true
}

fn follow_sites(
    known: &Known,
    service: &str,
    record: &Record,
    file: &Path,
    reload: impl FnOnce() -> std::io::Result<Result<String, String>>,
) -> Result<(), String> {
    let source = found::of_file(&known.file);
    if let Some(why) = source.trouble {
        return Err(format!("jetgate cannot list the sites in {}: {why}\nThe previous site list stays in place.", known.file.display()));
    }
    let rest: Vec<&One> = source.sites.iter().filter(|site| !record.has(service, &site.names)).collect();
    let text = hand_on(known, &rest, &mut record.names());
    if !is_same(file, &text) {
        update_sites(file, &text, reload)?;
    }
    Ok(())
}

fn update_sites(file: &Path, text: &str, reload: impl FnOnce() -> std::io::Result<Result<String, String>>) -> Result<(), String> {
    let old = fs::read_to_string(file).map_err(|e| format!("{} cannot be read: {e}", file.display()))?;
    replace(file, text)?;
    let why = match reload() {
        Ok(Ok(_)) => return Ok(()),
        Ok(Err(why)) => why,
        Err(error) => format!("jetgate did not answer: {error}"),
    };
    replace(file, &old).map_err(|trouble| format!("{why}\nThe previous site list could not be restored: {trouble}"))?;
    Err(why)
}

fn is_same(path: &Path, text: &str) -> bool {
    fs::read_to_string(path).is_ok_and(|old| old == text)
}

/// The file that a server reads itself, if it was told to read a copy.
pub fn original(path: &Path) -> Option<PathBuf> {
    path.to_str()?.strip_suffix(ENDING).map(PathBuf::from).filter(|path| path.is_file())
}

fn with_ending(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}{ENDING}", path.display()))
}

fn drop_in(service: &str) -> PathBuf {
    Path::new(UNITS).join(format!("{service}.service.d/jetgate.conf"))
}

fn program() -> String {
    std::env::current_exe().map_or_else(|_| "/usr/bin/jetgate".to_owned(), |path| path.display().to_string())
}

fn systemctl(words: &[&str]) -> Result<(), String> {
    around::run(&[&["systemctl"], words].concat())
}

fn free(from: u16) -> Result<u16, String> {
    (from..from + 200)
        .find(|&port| TcpListener::bind(("127.0.0.1", port)).is_ok())
        .ok_or_else(|| "no port is free on this machine".to_owned())
}

/// Has the server itself look at the copy.
fn try_it(name: &str, copy: &Path) -> Result<(), String> {
    let copy = copy.display().to_string();
    let words: Vec<&str> = match name {
        "Caddy" => vec!["caddy", "adapt", "--adapter", "caddyfile", "--config", &copy],
        "Angie" => vec!["angie", "-t", "-q", "-c", &copy],
        _ => vec!["nginx", "-t", "-q", "-c", &copy],
    };
    let out = Command::new(words[0]).args(&words[1..]).output().map_err(|e| format!("{} does not run: {e}", words[0]))?;
    let said = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status.success() { Ok(()) } else { Err(format!("{name} does not take the copy of its files:\n{said}")) }
}

/// The lines of a unit that begin the server, with the copy in the place of its own file.
fn how_to_start(service: &str, name: &str, file: &Path, copy: &Path) -> Result<String, String> {
    let out = Command::new("systemctl").args(["cat", service]).output().map_err(|e| format!("systemctl does not run: {e}"))?;
    start_lines(&String::from_utf8_lossy(&out.stdout), service, name, file, copy)
        .ok_or_else(|| format!("the service {service} starts {name} in a way that jetgate cannot change"))
}

fn start_lines(unit: &str, service: &str, name: &str, file: &Path, copy: &Path) -> Option<String> {
    let (file, copy) = (file.to_str()?, copy.to_str()?);
    let program = name.to_lowercase();
    let renew = format!("+{} switch copy {service}", self::program());
    let mut text = format!(
        "# Written by \"jetgate switch\": {name} runs from a copy of its files, with other ports. The copy is made anew\n# at each start and reload. \"jetgate switch back\" takes this away.\n[Service]\n"
    );
    let mut is_told = false;
    let mut lines: Vec<(&str, Vec<String>)> =
        vec![("ExecStartPre", vec![renew.clone()]), ("ExecStart", Vec::new()), ("ExecReload", vec![renew])];
    for line in unit.lines().map(str::trim) {
        let Some((key, value)) = line.split_once('=') else { continue };
        if key == "Environment" && value.contains(file) {
            is_told = true;
            let _ = writeln!(text, "Environment={}", value.replace(file, copy));
        }
        let Some((_, all)) = lines.iter_mut().find(|(known, _)| *known == key) else { continue };
        // An empty one takes away what stands above it.
        if value.is_empty() {
            all.truncate(usize::from(key != "ExecStart"));
            continue;
        }
        let first = value.split_whitespace().next()?;
        let is_own = first.trim_start_matches(['-', '+', '!', ':', '@']).rsplit('/').next() == Some(&*program);
        let new = match (value.contains(file), is_own && program != "caddy") {
            (true, _) => value.replace(file, copy),
            (false, true) if !value.contains(" -c ") => value.replacen(first, &format!("{first} -c {copy}"), 1),
            _ => value.to_owned(),
        };
        is_told |= key == "ExecStart" && new.contains(copy);
        all.push(new);
    }
    for (key, all) in lines {
        let _ = writeln!(text, "{key}=");
        all.iter().for_each(|line| _ = writeln!(text, "{key}={line}"));
    }
    is_told.then_some(text)
}

/// Sends the names of its sites on, without opening what is encrypted.
fn hand_on(known: &Known, rest: &[&One], taken: &mut BTreeSet<String>) -> String {
    let mut text =
        format!("# {} keeps these sites, and jetgate hands them on by their names. To move them too: jetgate switch\n", known.name);
    let names = |kind: &str| -> BTreeSet<String> {
        let all = rest.iter().flat_map(|site| handed_on(site, kind, &known.name));
        all.filter(|name| !taken.contains(name)).collect()
    };
    let (mut http, https) = (names("http"), names("https"));
    // Only Caddy's automatic HTTP redirects need the connection without a PROXY header.
    let redirects = if known.name == "Caddy" {
        https.difference(&http).cloned().collect()
    } else {
        http.extend(https.iter().cloned());
        BTreeSet::new()
    };
    let more = "    rules off\n    compress off\n    upload unlimited\n";
    let parts = [
        ("tcp://", ":443", known.https, "    app-proxy v2\n", "", https),
        ("http://", "", known.http, "    app-proxy v2\n", more, http),
        ("http://", "", known.http, "", more, redirects),
    ];
    for (start, end, port, proxy, more, names) in &parts {
        if !names.is_empty() {
            let heads = names.iter().map(|name| format!("{start}{name}{end}")).collect::<Vec<_>>().join(", ");
            let _ = write!(text, "{heads} {{\n    app 127.0.0.1:{port}\n{proxy}{more}}}\n");
        }
    }
    taken.extend(parts.into_iter().flat_map(|(.., names)| names));
    text
}

impl Known {
    fn path(service: &str) -> PathBuf {
        Path::new(KEPT).join(format!("beside-{service}"))
    }

    fn read(service: &str) -> Option<Self> {
        let text = fs::read_to_string(Self::path(service)).ok()?;
        let mut lines = text.lines();
        Some(Self {
            file: lines.next()?.into(),
            http: lines.next()?.parse().ok()?,
            https: lines.next()?.parse().ok()?,
            name: lines.next()?.to_owned(),
        })
    }

    fn of(service: &str) -> Self {
        Self::read(service).unwrap_or_else(|| fail(format_args!("{service} does not run beside jetgate.")))
    }

    /// The files of the server as one, with other ports.
    fn copy(&self) -> Result<String, String> {
        let begin =
            format!("# Made by jetgate out of {}, and made anew at each change. Change that file, not this one.\n", self.file.display());
        if self.name == "Caddy" {
            let text = fs::read_to_string(&self.file).map_err(|e| format!("{} cannot be read: {e}", self.file.display()))?;
            return Ok(begin + &of_caddy(&text, self.http, self.https));
        }
        let base = self.file.parent().unwrap_or(Path::new("/"));
        let mut copy = Copy { base, http: self.http, https: self.https, inside: Vec::new(), out: begin };
        copy.file(&self.file, 0)?;
        Ok(copy.out)
    }
}

/// All text of a server's files, and the folders that they are in.
fn whole(path: &Path, folders: &mut BTreeSet<PathBuf>) -> String {
    let base = path.parent().unwrap_or(Path::new("/")).to_path_buf();
    let (mut text, mut open, mut known) = (String::new(), vec![path.to_path_buf()], BTreeSet::new());
    folders.insert(base.clone());
    while let Some(path) = open.pop() {
        if !known.insert(path.clone()) || known.len() > 2000 {
            continue;
        }
        let part = fs::read(&path).map(|part| String::from_utf8_lossy(&part).into_owned()).unwrap_or_default();
        for line in part.lines().map(|line| line.split('#').next().unwrap_or_default().trim()) {
            let _ = writeln!(text, "{line}");
            let pattern =
                line.strip_prefix("include ").or_else(|| line.strip_prefix("import ")).map(|rest| rest.trim_matches([' ', ';', '"', '\'']));
            let Some(pattern) = pattern else { continue };
            // A new file in this folder counts too.
            if let Some(folder) = base.join(pattern).parent().filter(|folder| folder.is_dir()) {
                folders.insert(folder.to_path_buf());
            }
            open.extend(glob::find(&base, pattern).0.into_iter().filter(|path| path.is_file()));
        }
        // What is only linked from here lies in another folder.
        if let Some(folder) = fs::canonicalize(&path).ok().and_then(|path| path.parent().map(Path::to_path_buf)) {
            folders.insert(folder);
        }
    }
    text
}

/// The options that stand above all sites get three more.
fn of_caddy(text: &str, http: u16, https: u16) -> String {
    let own = format!(
        "\thttp_port {http}\n\thttps_port {https}\n\tdefault_bind 127.0.0.1\n\tservers {{\n\t\tlistener_wrappers {{\n\t\t\tproxy_protocol {{\n\t\t\t\tallow 127.0.0.1/32\n\t\t\t}}\n\t\t\ttls\n\t\t}}\n\t}}\n"
    );
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        match line.trim() {
            "" => {}
            line if line.starts_with('#') => {}
            "{" => return format!("{}{own}{}", &text[..at + line.len()], &text[at + line.len()..]),
            _ => break,
        }
        at += line.len();
    }
    format!("{{\n{own}}}\n{text}")
}

/// Writes the files of nginx as one text.
struct Copy<'a> {
    base: &'a Path,
    http: u16,
    https: u16,
    /// The blocks that are open.
    inside: Vec<Block>,
    out: String,
}

struct Block {
    name: String,
    /// Those of a site: the port, and the words behind it.
    listens: BTreeMap<u16, BTreeSet<String>>,
    /// It has one for another port.
    has_other: bool,
}

impl Copy<'_> {
    fn file(&mut self, path: &Path, depth: usize) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        if depth > 16 {
            return Err(format!("{} is included without end", path.display()));
        }
        let bytes = text.as_bytes();
        // Where the line begins that is read now, and its words.
        let (mut at, mut start, mut words) = (0, 0, Vec::<String>::new());
        while at < bytes.len() {
            match bytes[at] {
                b'#' => {
                    let end = text[at..].find('\n').map_or(bytes.len(), |end| at + end);
                    // A listen or include can continue on the next line. Keep it together until we know what replaces it.
                    if words.is_empty() {
                        self.out.push_str(&text[start..at]);
                        start = end;
                    }
                    at = end;
                }
                b';' => {
                    at += 1;
                    self.line(&text[start..at], &words, depth)?;
                    (start, words) = (at, Vec::new());
                }
                b'{' => {
                    at += 1;
                    let name = words.first().cloned().unwrap_or_default();
                    if name.ends_with("_by_lua_block") {
                        at = end_of_lua(bytes, at);
                        self.out.push_str(&text[start..at]);
                    } else {
                        self.words(&text[start..at]);
                        if name == "http" {
                            self.out.push_str("\nport_in_redirect off;\nset_real_ip_from 127.0.0.1;\nreal_ip_header proxy_protocol;\n\
                                 map $proxy_protocol_server_port $jetgate_port { \"\" $server_port; default $proxy_protocol_server_port; }\n\
                                 map $proxy_protocol_server_addr $jetgate_address { \"\" $server_addr; default $proxy_protocol_server_addr; }\n");
                        }
                        self.inside.push(Block { name, listens: BTreeMap::new(), has_other: false });
                    }
                    (start, words) = (at, Vec::new());
                }
                b'}' => {
                    self.out.push_str(&text[start..at]);
                    self.close();
                    self.out.push('}');
                    at += 1;
                    (start, words) = (at, Vec::new());
                }
                quote @ (b'"' | b'\'') => {
                    let begin = at;
                    at += 1;
                    while at < bytes.len() && bytes[at] != quote {
                        at += if bytes[at] == b'\\' { 2 } else { 1 };
                    }
                    at = (at + 1).min(bytes.len());
                    words.push(text.get(begin + 1..at - 1).unwrap_or_default().to_owned());
                }
                byte if byte.is_ascii_whitespace() => at += 1,
                _ => {
                    let begin = at;
                    // A name in braces belongs to its word: ${host}
                    while at < bytes.len() && !bytes[at].is_ascii_whitespace() && !matches!(bytes[at], b';' | b'{' | b'}') {
                        at += match bytes[at] {
                            b'\\' => 2,
                            b'$' if bytes.get(at + 1) == Some(&b'{') => text[at..].find('}').map_or(1, |end| end + 1),
                            _ => 1,
                        };
                    }
                    at = at.min(bytes.len());
                    words.push(text.get(begin..at).unwrap_or_default().to_owned());
                }
            }
        }
        self.out.push_str(&text[start..]);
        self.out.push('\n');
        Ok(())
    }

    fn line(&mut self, text: &str, words: &[String], depth: usize) -> Result<(), String> {
        let is_site = self.inside.len() > 1
            && self.inside[self.inside.len() - 2].name == "http"
            && self.inside.last().is_some_and(|block| block.name == "server");
        match words.first().map(String::as_str) {
            Some("include") if words.len() == 2 => {
                self.out.push('\n');
                for path in glob::find(self.base, &words[1]).0.into_iter().filter(|path| path.is_file()) {
                    self.file(&path, depth + 1)?;
                }
            }
            Some("listen") if is_site && words.len() > 1 => {
                let new = self.listen(&words[1], &words[2..]);
                let Some(site) = self.inside.last_mut() else { return Ok(()) };
                match new {
                    Listen::Same => {
                        site.has_other = true;
                        self.out.push_str(text);
                    }
                    // Two addresses of this machine are one now.
                    Listen::New(port, words) => site.listens.entry(port).or_default().extend(words),
                    Listen::Gone => {}
                }
            }
            _ => self.words(text),
        }
        Ok(())
    }

    /// Applications build addresses with the port. They get the one that the visitor has asked.
    fn words(&mut self, text: &str) {
        if self.inside.first().is_none_or(|block| block.name != "http") {
            return self.out.push_str(text);
        }
        let mut text = text.to_owned();
        for (own, new) in [("server_port", "jetgate_port"), ("server_addr", "jetgate_address")] {
            text = text.replace(&format!("${{{own}}}"), &format!("${{{new}}}")).replace(&format!("${own}"), &format!("${new}"));
        }
        self.out.push_str(&text);
    }

    fn listen(&self, address: &str, words: &[String]) -> Listen {
        let port = match address.rsplit_once(':') {
            _ if address.starts_with("unix:") => return Listen::Same,
            Some((_, port)) if !port.contains(']') => port,
            // An address without a port means port 80.
            _ if address.contains(['.', ']']) || address.parse::<u16>().is_err() => "80",
            _ => address,
        };
        let port = match port {
            "80" => self.http,
            "443" => self.https,
            _ => return Listen::Same,
        };
        if words.iter().any(|word| word == "quic") {
            return Listen::Gone;
        }
        let is_kept = |word: &&String| matches!(&***word, "ssl" | "http2" | "default_server" | "default");
        Listen::New(port, words.iter().filter(is_kept).cloned().collect())
    }

    fn close(&mut self) {
        let Some(block) = self.inside.pop() else { return };
        if block.name != "server" || self.inside.last().is_none_or(|around| around.name != "http") {
            return;
        }
        for (port, words) in &block.listens {
            let words: String = words.iter().map(|word| format!(" {word}")).collect();
            let _ = write!(self.out, "\nlisten 127.0.0.1:{port}{words} proxy_protocol;\n");
        }
        if block.listens.is_empty() && !block.has_other {
            let _ = write!(self.out, "\nlisten 127.0.0.1:{} proxy_protocol;\n", self.http);
        }
    }
}

enum Listen {
    /// It is for another port, and nobody needs that one.
    Same,
    New(u16, Vec<String>),
    Gone,
}

/// Where the last brace of a block in Lua ends.
fn end_of_lua(text: &[u8], mut at: usize) -> usize {
    let mut depth = 1;
    while at < text.len() && depth > 0 {
        match text[at] {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            quote @ (b'"' | b'\'') => {
                at += 1;
                while at < text.len() && text[at] != quote && text[at] != b'\n' {
                    at += if text[at] == b'\\' { 2 } else { 1 };
                }
            }
            b'-' if text[at..].starts_with(b"--") => at += text[at..].iter().position(|&byte| byte == b'\n').unwrap_or(text.len() - at),
            _ => {}
        }
        at += 1;
    }
    at.min(text.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::apart::Piece;

    #[test]
    fn a_failed_site_listing_is_reported_and_keeps_the_old_list() {
        let folder = std::env::temp_dir().join(format!("jetgate-follow-list-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("sites.conf");
        fs::write(&file, "old").unwrap();
        let known = Known { file: folder.join("nginx.conf"), http: 1, https: 2, name: "nginx".to_owned() };
        let record = Record::default();
        let result = follow_sites(&known, "nginx", &record, &file, || panic!("no new list to load"));
        let kept = fs::read_to_string(&file).unwrap();
        fs::write(&known.file, "events {}\nhttp { server { listen 80; server_name active.test; return 200 active; } }\n").unwrap();
        follow_sites(&known, "nginx", &record, &file, || Ok(Ok(String::new()))).unwrap();
        let retried = fs::read_to_string(&file).unwrap();
        follow_sites(&known, "nginx", &record, &file, || panic!("the list did not change")).unwrap();
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(kept, "old");
        assert!(result.is_err_and(|why| why.contains("nginx.conf")));
        assert!(retried.contains("http://active.test"), "{retried}");
    }

    #[test]
    fn a_refused_reload_restores_the_previous_site_list() {
        let file = std::env::temp_dir().join(format!("jetgate-beside-sites-{}.conf", std::process::id()));
        fs::write(&file, "one").unwrap();
        let result = update_sites(&file, "two", || Ok(Err("reload refused".to_owned())));
        let kept = fs::read_to_string(&file).unwrap();
        let lost = update_sites(&file, "two", || Err(std::io::ErrorKind::BrokenPipe.into()));
        let after = fs::read_to_string(&file).unwrap();
        update_sites(&file, "two", || Ok(Ok(String::new()))).unwrap();
        let retried = fs::read_to_string(&file).unwrap();
        fs::remove_file(file).unwrap();
        assert_eq!(result, Err("reload refused".to_owned()));
        assert_eq!(kept, "one");
        assert!(lost.is_err());
        assert_eq!(after, "one");
        assert_eq!(retried, "two");
    }

    #[test]
    fn nginx_gets_other_ports_and_nothing_else_changes() {
        let folder = std::env::temp_dir().join(format!("jetgate-beside-{}", std::process::id()));
        fs::create_dir_all(folder.join("sites")).unwrap();
        let main = "events { }\nhttp {\n  include # from here\n  sites/*; # all { of; them\n  log_format own '$server_port \"{;}\"';\n}\nstream { server { listen 443; } }\n";
        let site = "server {\n  listen 80; listen # IPv6\n  [::]:80; listen 10.0.0.5:443 # TLS\n  ssl http2 reuseport default_server; listen 443 quic; listen 8081;\n  \
                    server_name a.example.com;\n  content_by_lua_block { local a = \"}\" -- }\n ngx.say({1}) }\n  proxy_set_header Port $server_port;\n  \
                    if ($host ~ \"^a{2}\") { return 301 https://${host}:${server_port}/; }\n}\nserver { server_name b.example.com; }\n";
        fs::write(folder.join("nginx.conf"), main).unwrap();
        fs::write(folder.join("sites/a"), site).unwrap();
        let text = Known { file: folder.join("nginx.conf"), http: 18080, https: 18443, name: "nginx".to_owned() }.copy().unwrap();
        fs::remove_dir_all(&folder).unwrap();
        let count = |part: &str| text.matches(part).count();
        assert_eq!(count("listen 127.0.0.1:18080 proxy_protocol;"), 2, "{text}");
        assert_eq!(count("listen 127.0.0.1:18443 default_server http2 ssl proxy_protocol;"), 1, "{text}");
        assert_eq!(
            (count("quic"), count("reuseport"), count("listen 8081;"), count("stream { server { listen 443; } }")),
            (0, 0, 1, 1),
            "{text}"
        );
        assert_eq!(
            (count("$server_port"), count("{jetgate_port}"), count("Port $jetgate_port;"), count("ngx.say({1}) }")),
            (1, 1, 1, 1),
            "{text}"
        );
        assert!(text.contains("real_ip_header proxy_protocol;") && !text.contains("include"), "{text}");
        assert!(!text.contains("10.0.0.5:443") && !text.contains("[::]:80") && !text.contains("listen #"), "{text}");
    }

    #[test]
    fn caddy_gets_other_ports() {
        let new = of_caddy("# mine\n{\n\temail me@example.com\n}\na.example.com {\n}\n", 1, 2);
        assert!(
            new.starts_with("# mine\n{\n\thttp_port 1\n\thttps_port 2\n") && new.contains("\temail me@example.com\n}\na.example.com {"),
            "{new}"
        );
        let new = of_caddy("a.example.com {\n}\n", 1, 2);
        assert!(new.starts_with("{\n\thttp_port 1\n") && new.ends_with("}\na.example.com {\n}\n"), "{new}");
    }

    #[test]
    fn the_names_handed_on_follow_their_own_ports() {
        let text = "events {}\nhttp {\nserver { listen 80; server_name shop.test plain.test; return 200 one; }\n\
                    server { listen 443 ssl; server_name shop.test secure.test; ssl_certificate a.pem; ssl_certificate_key a.key; return 200 two; }\n}\n";
        let folder = std::env::temp_dir().join(format!("jetgate-beside-names-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("nginx.conf");
        fs::write(&file, text).unwrap();
        let checked = config::report::check(&file);
        let mut pieces = checked.pieces(&folder).map_err(|problems| problems[0].text.clone()).unwrap();
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(pieces.sites.len(), 1);
        let piece = pieces.sites.remove(0);
        let site = One { names: piece.names.clone(), piece: Some(piece), ..One::default() };
        let known = Known { file: PathBuf::new(), http: 1, https: 2, name: "nginx".to_owned() };
        let text = hand_on(&known, &[&site], &mut BTreeSet::new());
        assert!(text.contains("tcp://secure.test:443") && text.contains("tcp://shop.test:443"), "{text}");
        assert!(!text.contains("tcp://plain.test"), "{text}");
        assert!(text.contains("http://plain.test") && text.contains("http://secure.test"), "{text}");
    }

    #[test]
    fn only_caddys_own_sites_get_the_address_of_the_visitor_before_the_request() {
        let site = |name: &str, port: &str| {
            let parts = vec![(port.to_owned(), String::new())];
            let lines = vec![config::tree::Line::new(Default::default(), [name])];
            let piece = Piece { name: name.to_owned(), names: name.to_owned(), parts, at: String::new(), lines };
            One { names: name.to_owned(), piece: Some(piece), ..One::default() }
        };
        let (safe, plain) = (site("safe.example.com", "https"), site("plain.example.com", "http"));
        let known = |name: &str| Known { file: PathBuf::new(), http: 1, https: 2, name: name.to_owned() };
        let of = |name: &str| hand_on(&known(name), &[&safe, &plain], &mut BTreeSet::new());
        let caddy = of("Caddy");
        assert!(caddy.contains("tcp://safe.example.com:443 {\n    app 127.0.0.1:2\n    app-proxy v2\n"), "{caddy}");
        assert!(caddy.contains("http://plain.example.com {\n    app 127.0.0.1:1\n    app-proxy v2\n"), "{caddy}");
        assert!(caddy.contains("http://safe.example.com {\n    app 127.0.0.1:1\n    rules off\n"), "{caddy}");
        assert!(of("nginx").contains("http://plain.example.com, http://safe.example.com {\n    app 127.0.0.1:1\n    app-proxy v2\n"));
        // Of a site that cannot move only the names are known.
        let left = |names: &str| One { names: names.to_owned(), ..One::default() };
        let (safe, own) = (left("safe.example.com, http://plain.example.com, own.example.com:8443"), left("port 8081"));
        let text = hand_on(&known("Caddy"), &[&safe, &own], &mut BTreeSet::new());
        assert_eq!(text.split_once('\n').unwrap().1, caddy.split_once('\n').unwrap().1);
        assert!(has_own_port(&own) && !has_own_port(&safe) && !has_own_port(&left("*")));
    }

    #[test]
    fn a_service_starts_with_the_copy() {
        let lines = |unit: &str, name: &str, file: &str| {
            start_lines(unit, name, name, Path::new(file), Path::new("/copy"))
                .map(|text| text.split_once("[Service]\n").unwrap().1.to_owned())
        };
        let debian = "[Service]\nExecStartPre=/usr/sbin/nginx -t -q -g 'daemon on;'\nExecStart=/usr/sbin/nginx -g 'daemon on;'\nExecReload=/usr/sbin/nginx -s reload\n";
        let said = lines(debian, "nginx", "/etc/nginx/nginx.conf").unwrap();
        assert!(said.contains("switch copy nginx\nExecStartPre=/usr/sbin/nginx -c /copy -t -q -g 'daemon on;'\n"), "{said}");
        assert!(said.contains("ExecStart=\nExecStart=/usr/sbin/nginx -c /copy -g 'daemon on;'\n"), "{said}");
        let own = "Environment=\"CONFFILE=/etc/nginx/nginx.conf\"\nExecStart=/usr/sbin/nginx -c ${CONFFILE}\nExecReload=/bin/sh -c \"/bin/kill -s HUP 1\"\n";
        let said = lines(own, "nginx", "/etc/nginx/nginx.conf").unwrap();
        assert!(said.contains("Environment=\"CONFFILE=/copy\"\n") && said.contains("ExecStart=/usr/sbin/nginx -c ${CONFFILE}\n"), "{said}");
        let caddy = "ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile\nExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force\n";
        assert!(
            lines(caddy, "caddy", "/etc/caddy/Caddyfile").unwrap().contains("ExecReload=/usr/bin/caddy reload --config /copy --force\n")
        );
        assert_eq!(lines("ExecStart=/opt/start.sh\n", "nginx", "/etc/nginx/nginx.conf"), None);
    }
}
