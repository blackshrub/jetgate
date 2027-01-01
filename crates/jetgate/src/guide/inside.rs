//! A web server in a container, such as Nginx Proxy Manager. What it reads there is put together as files of this machine, so that its
//! sites move like those of any other server.
use super::around::Holder;
use crate::containers;
use config::{
    containers::USUAL,
    model::DockerPlace,
    nginx,
    tree::{Line, Sources, Word},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    os::{fd::AsRawFd, unix::fs::DirBuilderExt, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process, thread,
    time::Duration,
};
use tokens::json::Value;

/// A service with this before its name is a container.
pub const SERVICE: &str = "container:";
const PATIENCE: Duration = Duration::from_secs(5);
/// Docker gives the programs in a container ten seconds to end, and somebody may have set more.
const UNTIL_IT_STOPS: Duration = Duration::from_secs(60);
/// Programs that hold a port for a container.
const KEEPERS: &[&str] = &["docker-proxy", "dockerd", "conmon", "rootlessport", "podman"];
/// No certificate and no list of passwords is longer than this.
const LONGEST: u64 = 4 << 20;
/// Where files are said to be that exist only in the container.
const MISSING: &str = "only-in-the-container";
/// Folders of jetgate itself, for what a server writes in its container. Until the move they are in the folder of the look.
pub const WRITTEN: [&str; 2] = ["/var/log/jetgate", "/var/cache/jetgate"];
const PROXY_MANAGER: &str = "Nginx Proxy Manager";

/// Lines whose word after the name is a file that the server reads when it starts. Those about TLS to an application have the name of its
/// protocol before them.
const FILES: &[&str] = &[
    "auth_basic_user_file",
    "auth_jwt_key_file",
    "ssl_certificate",
    "ssl_certificate_key",
    "ssl_client_certificate",
    "ssl_crl",
    "ssl_dhparam",
    "ssl_password_file",
    "ssl_session_ticket_key",
    "ssl_stapling_file",
    "ssl_trusted_certificate",
];
/// Lines about the process in the container, which ends.
const OF_THE_PROCESS: &[&str] =
    &["user", "pid", "error_log", "client_body_temp_path", "proxy_temp_path", "fastcgi_temp_path", "scgi_temp_path", "uwsgi_temp_path"];
const APPLICATIONS: &[&str] = &["proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass"];

/// What its site for all other names is called.
const GREETER: &str = "localhost-nginx-proxy-manager";

/// A container that has a port of the web.
#[derive(Clone, Debug)]
pub struct Container {
    pub name: String,
    place: DockerPlace,
    id: String,
    image: String,
    /// The first process of its web server, if jetgate reads the files of that.
    process: Option<u32>,
    /// Its programs see the network of this machine.
    is_host: bool,
    ports: Vec<Published>,
    /// What is here under a path of the container: the path, and the folder or file of this machine.
    mounts: Vec<(String, String)>,
    /// The numbers of its networks, and its own addresses there.
    networks: Vec<(String, String)>,
    /// What it is called there.
    names: Vec<String>,
}

/// A port of the container that is one of this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Published {
    inside: u16,
    is_udp: bool,
    /// Only at this address.
    address: Option<IpAddr>,
    outside: u16,
}

/// The files of a server in a container, put together here.
pub struct Files {
    /// Its configuration in one file, with everything around it that has to come along.
    pub main: PathBuf,
    pub look: PathBuf,
    /// Where they stay when the sites move.
    pub to: PathBuf,
    /// The files beside the configuration, by their path in the container without its first slash.
    pub copied: Vec<PathBuf>,
    /// Those of them with passwords of visitors.
    pub passwords: BTreeSet<PathBuf>,
    /// Sites that only the container can show.
    pub lost: Vec<Lost>,
    /// The folders of certificates that were proved through a DNS service, with its name.
    pub by_dns: Vec<(String, String)>,
    /// An application has the name of a container.
    pub needs_docker: bool,
    /// Where it has a page to change its sites: " on port 81".
    pub own_page: Option<String>,
    /// Where each line of the configuration comes from.
    places: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lost {
    pub names: String,
    pub why: &'static str,
    /// It shows the server itself, and nobody misses it afterwards.
    pub ends: bool,
}

impl Files {
    /// A text with the places in the files of the container, and not in those that were put together here.
    pub fn placed(&self, text: &str) -> String {
        self.with_places(text).replace(&self.look.display().to_string(), "")
    }

    /// The same, and other files keep the name that they have here.
    pub fn with_places(&self, text: &str) -> String {
        let main = format!("{}:", self.main.display());
        let mut parts = text.split(&*main);
        let mut out = parts.next().unwrap_or("").to_owned();
        for part in parts {
            let end = part.find(|c: char| !c.is_ascii_digit()).unwrap_or(part.len());
            let place = part[..end].parse::<usize>().ok().and_then(|line| self.places.get(line.checked_sub(1)?));
            out.push_str(place.map_or("", |place| place));
            out.push_str(&part[end..]);
        }
        out
    }

    /// Why a site cannot move whose files are only in the container, if this line of our own language names one.
    pub fn missing(&self, line: &Line) -> Option<String> {
        let folder = self.look.join(MISSING).display().to_string();
        let path = line.words.iter().find_map(|word| word.text.strip_prefix(&*folder));
        path.map(|path| format!("its files are in {path} of the container, and in no folder of this machine"))
            .or_else(|| line.block.iter().flatten().find_map(|line| self.missing(line)))
    }
}

impl Container {
    /// The one that has this port, if one of Docker or Podman does.
    pub fn of(process: u32, program: &str, port: u16) -> Option<Self> {
        let group = fs::read_to_string(format!("/proc/{process}/cgroup")).unwrap_or_default();
        let id = number_in(&group).filter(|_| number_in(&fs::read_to_string("/proc/self/cgroup").unwrap_or_default()).is_none());
        if id.is_none() && !KEEPERS.contains(&program) {
            return None;
        }
        let place = DockerPlace::Socket([USUAL, "/run/podman/podman.sock"].map(PathBuf::from).into_iter().find(|path| path.exists())?);
        let list = ask(&place, "/containers/json").ok()?;
        let has_port = |container: &&Value| {
            let is_it = |one: &Value| one.get("PublicPort").number() == Some(port.into()) && one.get("Type").text() == Some("tcp");
            container.get("Ports").list().iter().any(is_it)
        };
        let is_it = |container: &&Value| id.as_ref().is_some_and(|id| container.get("Id").text() == Some(id));
        let found = list.list().iter().find(is_it).or_else(|| list.list().iter().find(has_port))?;
        let id = found.get("Id").text().filter(|id| id.bytes().all(|byte| byte.is_ascii_alphanumeric()))?;
        Self::read(&ask(&place, &format!("/containers/{id}/json")).ok()?, place)
    }

    fn read(about: &Value, place: DockerPlace) -> Option<Self> {
        let text = |value: &Value| value.text().unwrap_or("").to_owned();
        let settings = about.get("NetworkSettings");
        let name = about.get("Name").text()?.trim_start_matches('/').to_owned();
        let (mut networks, mut names) = (Vec::new(), vec![name.clone()]);
        if let Value::Object(all) = settings.get("Networks") {
            for (_, one) in all {
                networks.push((text(one.get("NetworkID")), text(one.get("IPAddress"))));
                names.extend(names_in(one));
            }
        }
        let mounts = about.get("Mounts").list().iter().map(|one| (text(one.get("Destination")), text(one.get("Source"))));
        let first = about.get("State").get("Pid").number().and_then(|number| u32::try_from(number).ok()).filter(|number| *number > 0);
        Some(Self {
            name,
            place,
            id: about.get("Id").text()?.to_owned(),
            image: text(about.get("Config").get("Image")),
            process: first.and_then(nginx_beside),
            is_host: about.get("HostConfig").get("NetworkMode").text() == Some("host"),
            ports: published(settings.get("Ports")),
            mounts: mounts.filter(|(inside, here)| inside.starts_with('/') && here.starts_with('/')).collect(),
            networks,
            names,
        })
    }

    /// Whether jetgate can read its files.
    pub fn is_known(&self) -> bool {
        self.process.is_some()
    }

    fn is_proxy_manager(&self) -> bool {
        self.image.contains("nginx-proxy-manager") || self.image.contains("nginxproxymanager")
    }

    fn page_of_proxy_manager(&self) -> String {
        let page = self.ports.iter().find(|port| port.inside == 81 && !port.is_udp);
        page.map_or_else(String::new, |port| format!(" on port {}", port.outside))
    }

    /// How people call what runs in it.
    pub fn server(&self) -> String {
        match self.process {
            Some(_) if self.is_proxy_manager() => PROXY_MANAGER.to_owned(),
            Some(_) => "nginx".to_owned(),
            None => format!("{} in the container {}", self.image, self.name),
        }
    }

    /// The ports of this machine that it has over TCP. `None` if it sees the network of this machine, and has what its programs have.
    pub fn ports(&self) -> Option<Vec<u16>> {
        let ports: BTreeSet<u16> = self.ports.iter().filter(|port| !port.is_udp).map(|port| port.outside).collect();
        (!self.is_host).then(|| ports.into_iter().collect())
    }

    /// Puts its files together below a folder that only root can open.
    pub fn files(&self) -> Result<Files, String> {
        let process = self.process.ok_or("jetgate does not read the files of this server")?;
        let look = look_folder()?.join(&self.name);
        let cannot = |error: &dyn std::fmt::Display| format!("the files in the container {} cannot be read: {error}", self.name);
        let is_proxy_manager = self.is_proxy_manager();
        let (sources, lines, base, hosts) = within(process, move || {
            let main = ["/etc/nginx/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf", "/etc/angie/angie.conf"];
            let main = main.into_iter().find(|path| Path::new(path).is_file()).ok_or("there is no nginx.conf")?;
            let mut sources = Sources::default();
            let mut lines = nginx::read(&mut sources, Path::new(main))
                .map_err(|problem| format!("{} ({})", problem.text, sources.place(problem.at)))?;
            if is_proxy_manager {
                // Its page for the administrator comes with the program. Sites are data, and one file is for names that no site has.
                let is_wanted = |path: &Path| path.starts_with("/data") || path == Path::new("/etc/nginx/conf.d/default.conf");
                keep_servers(&mut lines, &mut |line| is_wanted(sources.path(line.at().file)));
            }
            let base = main.trim_end_matches(|c| c != '/').trim_end_matches('/').to_owned();
            Ok((sources, lines, base, fs::read_to_string("/etc/hosts").unwrap_or_default()))
        })
        .map_err(|e| cannot(&e))?
        .map_err(|why: String| cannot(&why))?;

        let to = kept(&self.name);
        let mut rewrite = Rewrite {
            container: self,
            look: &look,
            base: &base,
            hosts: hosts_in(&hosts),
            known: self.neighbours(),
            own: Vec::new(),
            files: BTreeSet::new(),
            passwords: BTreeSet::new(),
            lost: Vec::new(),
            needs_docker: false,
        };
        let lines = rewrite.all(lines);
        let Rewrite { files, passwords, lost, needs_docker, .. } = rewrite;
        let read = move || {
            let by_dns: BTreeSet<_> = files.iter().filter_map(|path| proved_by_dns(path)).collect();
            (files.into_iter().map(|path| (read_file(&path), path)).collect::<Vec<_>>(), by_dns.into_iter().collect())
        };
        let (read, by_dns) = within(process, read).map_err(|e| cannot(&e))?;
        // Another look may have left something.
        let _ = fs::remove_dir_all(&look);
        let mut copied = Vec::new();
        for (text, path) in read {
            // A file that is missing is a mistake in its line, and that says so.
            let Ok(text) = text else { continue };
            let path = PathBuf::from(path.trim_start_matches('/'));
            put(&look.join(&path), &text)?;
            copied.push(path);
        }
        for folder in WRITTEN {
            let made = DirBuilder::new().recursive(true).mode(0o700).create(format!("{}{folder}", look.display()));
            made.map_err(|e| format!("{} cannot be written: {e}", look.display()))?;
        }
        let main = look.join("nginx.conf");
        let (text, places) = nginx::write(&lines);
        put(&main, text.as_bytes())?;
        let places = places.into_iter().map(|at| sources.place(at)).collect();
        let own_page = is_proxy_manager.then(|| self.page_of_proxy_manager());
        Ok(Files { main, look, to, copied, passwords, lost, by_dns, needs_docker, own_page, places })
    }

    /// The containers in its networks, by every name that they have there, with the name that they have on this machine.
    fn neighbours(&self) -> HashMap<String, String> {
        let mut known = HashMap::new();
        let list = ask(&self.place, "/containers/json").unwrap_or(Value::Null);
        for id in list.list().iter().filter_map(|one| one.get("Id").text()).filter(|id| *id != self.id) {
            let Ok(about) = ask(&self.place, &format!("/containers/{id}/json")) else { continue };
            let Some(name) = about.get("Name").text().map(|name| name.trim_start_matches('/').to_owned()) else { continue };
            let Value::Object(networks) = about.get("NetworkSettings").get("Networks") else { continue };
            for (_, network) in
                networks.iter().filter(|(_, one)| self.networks.iter().any(|(number, _)| one.get("NetworkID").text() == Some(number)))
            {
                for other in names_in(network) {
                    known.entry(other).or_insert_with(|| name.clone());
                }
                known.insert(name.clone(), name.clone());
            }
        }
        known
    }
}

/// Where certificates and lists of passwords stay whose container has ended.
pub fn kept(name: &str) -> PathBuf {
    Path::new(crate::USUAL).join(format!("from-{name}"))
}

pub fn start(name: &str) -> Result<(), String> {
    order(name, "start", "")
}

pub fn stop(name: &str) -> Result<(), String> {
    order(name, "stop", "")
}

/// Docker starts a container with "always" again after a restart of the machine, even if somebody has stopped it.
pub fn forget(name: &str) -> Result<(), String> {
    let place = here()?;
    let about = ask(&place, &format!("/containers/{name}/json"))?;
    if about.get("HostConfig").get("RestartPolicy").get("Name").text() != Some("always") {
        return Ok(());
    }
    order(name, "update", r#"{"RestartPolicy":{"Name":"unless-stopped"}}"#)
}

fn order(name: &str, what: &str, body: &str) -> Result<(), String> {
    let (status, answer) = containers::request(&here()?, "POST", &format!("/containers/{name}/{what}"), body, UNTIL_IT_STOPS)?;
    // 304: it is so already.
    match status {
        200..300 | 304 => Ok(()),
        _ => Err(answer.get("message").text().map_or_else(|| format!("Docker answers with the status {status}"), str::to_owned)),
    }
}

fn here() -> Result<DockerPlace, String> {
    let all = [USUAL, "/run/podman/podman.sock"].map(PathBuf::from);
    all.into_iter().find(|path| path.exists()).map(DockerPlace::Socket).ok_or_else(|| "Docker does not run here".to_owned())
}

fn ask(place: &DockerPlace, path: &str) -> Result<Value, String> {
    match containers::request(place, "GET", path, "", PATIENCE)? {
        (200, answer) => Ok(answer),
        (status, _) => Err(format!("Docker answers with the status {status}")),
    }
}

/// What a container is called in one of its networks.
fn names_in(network: &Value) -> impl Iterator<Item = String> {
    ["DNSNames", "Aliases"].into_iter().flat_map(|field| network.get(field).list()).filter_map(Value::text).map(str::to_owned)
}

/// The number of the container that a process belongs to.
fn number_in(group: &str) -> Option<String> {
    let mut parts = group.split(['/', '-', '.', ':', '\n']);
    parts.find(|part| part.len() == 64 && part.bytes().all(|byte| byte.is_ascii_hexdigit())).map(str::to_owned)
}

/// The first nginx that sees the same files as this process.
fn nginx_beside(first: u32) -> Option<u32> {
    let files = |process: u32| fs::read_link(format!("/proc/{process}/ns/mnt")).ok();
    let own = files(first)?;
    let all = fs::read_dir("/proc").ok()?.flatten().filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok());
    let is_nginx = |process: &u32| {
        let name = fs::read_to_string(format!("/proc/{process}/comm")).unwrap_or_default();
        matches!(name.trim(), "nginx" | "openresty" | "angie") && files(*process).as_ref() == Some(&own)
    };
    all.filter(is_nginx).min()
}

fn published(ports: &Value) -> Vec<Published> {
    let Value::Object(all) = ports else { return Vec::new() };
    let mut found = Vec::new();
    for (inside, outside) in all {
        let Some((number, kind)) = inside.split_once('/') else { continue };
        let is_udp = match kind {
            "tcp" => false,
            "udp" => true,
            _ => continue,
        };
        for one in outside.list() {
            let port = |text: &str| text.parse::<u16>().ok();
            let (Some(inside), Some(outside)) = (port(number), one.get("HostPort").text().and_then(port)) else { continue };
            let address = one.get("HostIp").text().and_then(|text| text.parse::<IpAddr>().ok()).filter(|address| !address.is_unspecified());
            let new = Published { inside, is_udp, address, outside };
            if !found.contains(&new) {
                found.push(new);
            }
        }
    }
    found
}

/// The names in /etc/hosts that lead somewhere else than to the container itself.
fn hosts_in(text: &str) -> HashMap<String, IpAddr> {
    let lines = text.lines().map(|line| line.split('#').next().unwrap_or("").split_whitespace());
    let mut found = HashMap::new();
    for mut words in lines {
        let Some(address) = words.next().and_then(|word| word.parse::<IpAddr>().ok()).filter(|address| !address.is_loopback()) else {
            continue;
        };
        words.for_each(|name| _ = found.entry(name.to_owned()).or_insert(address));
    }
    found
}

/// Does something in a thread that sees the files of a container, and nothing else. Links there cannot lead out. Only plain reading
/// belongs into it: looking up a user or a name would load programs of the container.
fn within<T: Send + 'static>(process: u32, read: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
    let enter = move || -> io::Result<T> {
        let root = File::open(format!("/proc/{process}/root"))?;
        let is_done = |result: libc::c_int| if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
        // SAFETY: from here on this thread has a root folder of its own, and the others keep theirs. The path is a string with an end.
        unsafe {
            is_done(libc::unshare(libc::CLONE_FS))?;
            is_done(libc::fchdir(root.as_raw_fd()))?;
            is_done(libc::chroot(c".".as_ptr()))?;
        }
        Ok(read())
    };
    thread::spawn(enter).join().unwrap_or_else(|_| Err(io::Error::other("the reader has failed")))
}

fn read_file(path: &str) -> io::Result<Vec<u8>> {
    // Not one that never ends or that waits for somebody.
    if !fs::metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut text = Vec::new();
    File::open(path)?.take(LONGEST).read_to_end(&mut text)?;
    Ok(text)
}

/// The folder of a certificate of certbot and the DNS service that has proved its names, if one has.
fn proved_by_dns(path: &str) -> Option<(String, String)> {
    let (start, end) = path.split_once("/live/")?;
    let name = end.split('/').next()?;
    let text = fs::read_to_string(format!("{start}/renewal/{name}.conf")).ok()?;
    let mut ways = text.lines().filter_map(|line| line.split_once('=')).filter(|(word, _)| word.trim() == "authenticator");
    let service = ways.next()?.1.trim().strip_prefix("dns-")?.to_owned();
    Some((format!("{start}/live/{name}/"), service))
}

fn put(path: &Path, text: &[u8]) -> Result<(), String> {
    let written = || {
        DirBuilder::new().recursive(true).mode(0o700).create(path.parent().unwrap_or(Path::new("/")))?;
        OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?.write_all(text)
    };
    written().map_err(|e| format!("{} cannot be written: {e}", path.display()))
}

/// A folder in memory that goes when this program ends.
fn look_folder() -> Result<PathBuf, String> {
    let name = |number: u32| PathBuf::from(format!("/run/jetgate-look-{number}"));
    extern "C" fn tidy() {
        let _ = fs::remove_dir_all(format!("/run/jetgate-look-{}", process::id()));
    }
    let own = name(process::id());
    if own.is_dir() {
        return Ok(own);
    }
    // One that was interrupted has left its folder.
    let old = fs::read_dir("/run").into_iter().flatten().flatten().filter_map(|entry| {
        let number = entry.file_name().to_str()?.strip_prefix("jetgate-look-")?.parse::<u32>().ok()?;
        (!Path::new(&format!("/proc/{number}")).exists()).then(|| name(number))
    });
    old.for_each(|folder| _ = fs::remove_dir_all(folder));
    DirBuilder::new().mode(0o700).create(&own).map_err(|e| format!("{} cannot be made: {e}", own.display()))?;
    // SAFETY: the function belongs to this program and needs nothing from it.
    unsafe { libc::atexit(tidy) };
    Ok(own)
}

/// Keeps the servers of which this is true.
fn keep_servers(lines: &mut Vec<Line>, is_wanted: &mut dyn FnMut(&Line) -> bool) {
    lines.retain(|line| line.name() != "server" || line.block.is_none() || is_wanted(line));
    for line in lines.iter_mut().filter(|line| matches!(line.name(), "http" | "stream")) {
        line.block.iter_mut().for_each(|block| keep_servers(block, is_wanted));
    }
}

/// Turns what the server reads in its container into what is true on this machine.
struct Rewrite<'a> {
    container: &'a Container,
    look: &'a Path,
    /// The folder of its configuration in the container, where paths begin that have no slash before them.
    base: &'a str,
    hosts: HashMap<String, IpAddr>,
    known: HashMap<String, String>,
    /// Groups of applications that lead into the container.
    own: Vec<String>,
    /// To be copied.
    files: BTreeSet<String>,
    passwords: BTreeSet<PathBuf>,
    lost: Vec<Lost>,
    needs_docker: bool,
}

impl Rewrite<'_> {
    fn all(&mut self, lines: Vec<Line>) -> Vec<Line> {
        let mut all = Vec::new();
        for line in lines {
            // A link in a folder of the container means a file in there. Followed from here, it would show one of this machine.
            let folder = line.words.get(1).filter(|_| matches!(line.name(), "root" | "alias"));
            let mount = folder.and_then(|folder| self.on_this_machine(&self.folder(&folder.text))).map(|(mount, _)| mount);
            let links = mount.map(|mount| Line::new(line.at(), ["disable_symlinks", "on", &format!("from={mount}")]));
            all.extend(self.line(line));
            all.extend(links);
        }
        all
    }

    fn line(&mut self, mut line: Line) -> Option<Line> {
        let name = line.name().to_owned();
        let first = line.words.get(1).map_or(String::new(), |word| word.text.clone());
        let is_challenge = line.words.iter().any(|word| word.text.contains("/.well-known/acme-challenge"));
        let mut change = |text: String| line.words[1].text = text;
        match &*name {
            name if OF_THE_PROCESS.contains(&name) => return None,
            "resolver" if first.starts_with("127.") => return None,
            "disable_symlinks" => return None,
            // The requests of the authority come to whoever orders the certificates, and that is jetgate from now on.
            "location" if self.container.is_proxy_manager() && is_challenge => return None,
            // Its own form of the log has the parts of its own variables.
            "log_format" if self.container.is_proxy_manager() => return None,
            "access_log" if !matches!(&*first, "" | "off" | "/dev/null") && !first.starts_with("syslog:") => {
                let end = first.rsplit('/').next().filter(|end| !matches!(*end, "" | "stdout" | "stderr")).unwrap_or("access.log");
                change(format!("{}{}/{}-{end}", self.look.display(), WRITTEN[0], self.container.name));
                if self.container.is_proxy_manager() {
                    line.words.truncate(2);
                }
            }
            name if name.ends_with("_cache_path") && !first.is_empty() => {
                let end = first.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                change(format!("{}{}/{}-{end}", self.look.display(), WRITTEN[1], self.container.name));
            }
            // Rules name more files, and one with a variable in its name is not known before a request.
            name if name == "modsecurity_rules_file" || is_file(name) && first.contains('$') => {
                change(format!("{}/{MISSING}{}", self.look.display(), self.whole(&first)));
            }
            name if is_file(name) && !first.is_empty() => {
                let path = self.whole(&first);
                change(format!("{}{path}", self.look.display()));
                if name == "auth_basic_user_file" {
                    self.passwords.insert(path.trim_start_matches('/').into());
                }
                self.files.insert(path);
            }
            "root" | "alias" if !first.is_empty() => {
                let path = self.folder(&first);
                let here = self.on_this_machine(&path).map(|(_, here)| here);
                change(here.unwrap_or_else(|| format!("{}/{MISSING}{path}", self.look.display())));
            }
            "server" if line.block.is_some() => return self.server(line),
            "upstream" => {
                let inside = line.block.iter().flatten().filter(|line| line.name() == "server").filter_map(|line| line.words.get(1));
                if inside.into_iter().any(|word| self.is_own(&word.text)) {
                    self.own.push(first);
                }
                for word in line.block.iter_mut().flatten().filter(|line| line.name() == "server").filter_map(|line| line.words.get_mut(1))
                {
                    word.text = self.application(&word.text);
                }
            }
            name if APPLICATIONS.contains(&name) && !first.is_empty() => change(self.application(&first)),
            // A variable may name an application too, and a socket of the container is none of this machine.
            _ => {
                let socket = format!("unix:{}/{MISSING}/", self.look.display());
                line.words.iter_mut().skip(1).for_each(|word| word.text = word.text.replace("unix:/", &socket));
            }
        }
        if let Some(block) = line.block.take() {
            line.block = Some(self.all(block));
        }
        Some(line)
    }

    /// A site, unless nobody can reach it from outside of the container, or it shows the server itself.
    fn server(&mut self, mut line: Line) -> Option<Line> {
        let mut block = self.listens(line.block.take()?)?;
        if self.container.is_proxy_manager() {
            fill_in(&mut block);
            // Its page for names without a site says hello from a server that is not there any more.
            if let Some(name) = block.iter_mut().find(|line| line.words.get(1).is_some_and(|word| word.text == GREETER)) {
                name.words[1].text = "_".to_owned();
                let at = name.at();
                block.retain(|line| matches!(line.name(), "listen" | "server_name" | "access_log"));
                block.push(Line::new(at, ["return", "404"]));
            }
        }
        let ends = self.container.is_proxy_manager() && leads(&block, &|text| self.is_own(text) && matches!(port_in(text), "81" | "3000"));
        let is_own = |line: &Line| match line.name() {
            "set" => {
                !self.container.is_host
                    && line
                        .words
                        .get(2)
                        .is_some_and(|word| host_in(&word.text).is_some_and(|(start, end)| is_this_machine(&word.text[start..end])))
            }
            name => APPLICATIONS.contains(&name) && line.words.get(1).is_some_and(|word| self.is_own(&word.text)),
        };
        if ends || has(&block, &is_own) {
            let names = block.iter().filter(|line| line.name() == "server_name").flat_map(|line| &line.words[1..]);
            let names = names.map(|word| if word.text == "_" { "*" } else { &*word.text }).collect::<Vec<_>>().join(", ");
            let why = match ends {
                true => "it shows the pages of Nginx Proxy Manager, which end with it",
                false => "its application runs in the same container, and would end with it",
            };
            self.lost.push(Lost { names: if names.is_empty() { "*".to_owned() } else { names }, why, ends });
            return None;
        }
        line.block = Some(self.all(block));
        Some(line)
    }

    /// The ports of a site as this machine has them. `None` if it has none.
    fn listens(&self, block: Vec<Line>) -> Option<Vec<Line>> {
        let is_socket = |line: &Line| line.name() == "listen" && line.words.get(1).is_some_and(|word| word.text.starts_with("unix:"));
        if self.container.is_host {
            // Nobody outside of the container comes through its sockets.
            let had_any = block.iter().any(is_socket);
            let block: Vec<Line> = block.into_iter().filter(|line| !is_socket(line)).collect();
            return (!had_any || block.iter().any(|line| line.name() == "listen")).then_some(block);
        }
        let (mut listens, mut rest): (Vec<Line>, Vec<Line>) = block.into_iter().partition(|line| line.name() == "listen");
        if listens.is_empty() {
            listens.push(Line::new(rest.first().map(Line::at).unwrap_or_default(), ["listen", "80"]));
        }
        let uses_udp = |line: &Line| line.words[2..].iter().any(|word| matches!(&*word.text, "quic" | "udp"));
        let mut new: Vec<Line> = Vec::new();
        for line in &listens {
            let Some(place) = line.words.get(1) else { continue };
            let (before, port) = match place.text.rsplit_once(':').filter(|(_, port)| !port.ends_with(']')) {
                Some((address, port)) => (address, port.parse().ok()),
                None => match place.text.parse::<u16>() {
                    Ok(port) => ("", Some(port)),
                    Err(_) => (&*place.text, Some(80)),
                },
            };
            let is_udp = uses_udp(line);
            let is_v6 = before.starts_with('[');
            for one in self.container.ports.iter().filter(|one| Some(one.inside) == port && one.is_udp == is_udp) {
                let text = match one.address {
                    Some(address) if address.is_ipv6() == is_v6 => match address {
                        IpAddr::V4(address) => format!("{address}:{}", one.outside),
                        IpAddr::V6(address) => format!("[{address}]:{}", one.outside),
                    },
                    Some(_) => continue,
                    None if is_v6 => format!("[::]:{}", one.outside),
                    None => one.outside.to_string(),
                };
                if new.iter().any(|line| line.words[1].text == text && uses_udp(line) == is_udp) {
                    continue;
                }
                let mut line = line.clone();
                line.words[1].text = text;
                new.push(line);
            }
        }
        if new.is_empty() {
            return None;
        }
        new.append(&mut rest);
        Some(new)
    }

    /// Whether an application is in the container itself.
    fn is_own(&self, text: &str) -> bool {
        if text.starts_with("unix:") || text.contains("//unix:") {
            return true;
        }
        let Some((start, end)) = host_in(text) else { return false };
        let host = &text[start..end];
        let address = host.parse::<IpAddr>().ok();
        // "127.1" and "2130706433" are addresses as well.
        let end = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        let is_odd = address.is_none() && (is_number(end) || end.starts_with("0x") || end.starts_with("0X"));
        let is_here = is_this_machine(host) || is_odd;
        if self.own.iter().any(|name| name == host) {
            return true;
        }
        if self.container.is_host {
            return is_here && self.container.is_proxy_manager() && matches!(port_in(text), "81" | "3000");
        }
        let is_own_address = |address: IpAddr| self.container.networks.iter().any(|(_, own)| own.parse() == Ok(address));
        is_here
            || self.container.names.iter().any(|name| name == host)
            || address.or_else(|| self.hosts.get(host).copied()).is_some_and(is_own_address)
    }

    /// A path as the container has it, from its first folder on.
    fn whole(&self, path: &str) -> String {
        if path.starts_with('/') { plain(path) } else { plain(&format!("{}/{path}", self.base)) }
    }

    /// The same for a folder with files for visitors. One that begins with a variable can be any, and is in none of the container then.
    fn folder(&self, path: &str) -> String {
        match path.as_bytes().first() {
            Some(b'/') => plain(path),
            Some(b'$') => format!("/{path}"),
            _ => plain(&format!("{}/{path}", self.base.trim_end_matches("/conf"))),
        }
    }

    /// The same application, as this machine reaches it.
    fn application(&mut self, text: &str) -> String {
        let Some((start, end)) = host_in(text) else { return text.to_owned() };
        let host = &text[start..end];
        let new = match (self.hosts.get(host), self.known.get(host)) {
            (Some(IpAddr::V6(address)), _) => format!("[{address}]"),
            (Some(address), _) => address.to_string(),
            (None, Some(name)) => {
                self.needs_docker = true;
                name.clone()
            }
            _ => return text.to_owned(),
        };
        format!("{}{new}{}", &text[..start], &text[end..])
    }

    /// Where a file of the container is on this machine, after the folder that the container has from here. `None` if it is only in there.
    fn on_this_machine(&self, path: &str) -> Option<(String, String)> {
        let is_open = path.starts_with("/$");
        let below = |(inside, here): &(String, String)| {
            let rest = path.strip_prefix(inside.trim_end_matches('/'))?;
            (rest.is_empty() || rest.starts_with('/')).then(|| (inside.len(), here.clone(), format!("{here}{rest}")))
        };
        self.container.mounts.iter().filter(|_| !is_open).filter_map(below).max().map(|(_, mount, path)| (mount, path))
    }
}

/// Whether a line names a file that the server reads.
fn is_file(name: &str) -> bool {
    let start =
        ["proxy_", "grpc_", "uwsgi_"].into_iter().find_map(|start| name.strip_prefix(start)).filter(|rest| rest.starts_with("ssl_"));
    FILES.contains(&start.unwrap_or(name))
}

/// Whether a host is the machine itself that asks for it: a container means itself with that, and nothing here.
fn is_this_machine(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    let address = host.parse::<IpAddr>().map(|address| address.to_canonical());
    name == "localhost" || name.ends_with(".localhost") || address.is_ok_and(|address| address.is_loopback() || address.is_unspecified())
}

/// A path without the steps back in it. Below another folder these would lead out of that.
fn plain(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => _ = parts.pop(),
            part => parts.push(part),
        }
    }
    let end = if path.ends_with('/') && !parts.is_empty() { "/" } else { "" };
    format!("/{}{end}", parts.join("/"))
}

/// Where the host stands in the address of an application, without brackets. `None` if a value of the request decides, or if it is a socket.
fn host_in(text: &str) -> Option<(usize, usize)> {
    let start = text.find("://").map_or(0, |at| at + 3);
    let rest = &text[start..];
    if rest.starts_with("unix:") {
        return None;
    }
    if let Some(inner) = rest.strip_prefix('[') {
        return inner.find(']').map(|end| (start + 1, start + 1 + end));
    }
    let end = rest.find(['/', ':', '?', '$']).unwrap_or(rest.len());
    (end > 0 && !rest[end..].starts_with('$')).then_some((start, start + end))
}

fn port_in(text: &str) -> &str {
    let rest = host_in(text).map_or("", |(_, end)| text[end..].trim_start_matches([']', ':']));
    &rest[..rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len())]
}

/// Whether the address of a site leads to an application of this kind.
fn leads(lines: &[Line], is_it: &dyn Fn(&str) -> bool) -> bool {
    // A path of its own may show something else. The site is what its whole address shows.
    let is_main = |line: &&Line| line.name() == "location" && line.words.len() == 2 && line.words[1].text == "/";
    let inside = lines.iter().filter(is_main).filter_map(|line| line.block.as_ref()).flatten();
    let mut all = lines.iter().chain(inside).filter(|line| APPLICATIONS.contains(&line.name()));
    all.any(|line| line.words.get(1).is_some_and(|word| is_it(&word.text)))
}

/// Nginx Proxy Manager writes the application of a site into three variables, and one line for all sites that uses them. What they say is
/// better in its place.
fn fill_in(block: &mut Vec<Line>) {
    let value = |name: &str| {
        let mut all = block.iter().filter(|line| line.name() == "set" && line.words.len() == 3 && line.words[1].text == name);
        all.next().map(|line| line.words[2].text.clone())
    };
    let (Some(scheme), Some(server), Some(port)) = (value("$forward_scheme"), value("$server"), value("$port")) else { return };
    // With another path than that of the visitor, the line means something else.
    if has(block, &|line| line.name() == "rewrite") {
        return;
    }
    let server = if server.contains(':') { format!("[{server}]") } else { server };
    let whole = format!("{scheme}://{server}:{port}");
    each(block, &mut |line| {
        if line.name() == "proxy_pass" && line.words.get(1).is_some_and(|word| word.text == "$forward_scheme://$server:$port$request_uri") {
            line.words[1] = Word { text: whole.clone(), ..line.words[1].clone() };
        }
    });
    let names = ["$forward_scheme", "$server", "$port"];
    let is_set = |line: &Line| line.name() == "set" && line.words.len() == 3 && names.contains(&&*line.words[1].text);
    // Somebody may have written more with them.
    let is_used = |line: &Line| !is_set(line) && line.words.iter().any(|word| uses(&word.text, &names));
    if !has(block, &is_used) {
        block.retain(|line| !is_set(line));
    }
}

/// Whether a text has one of these variables, and not one whose name only begins like that.
fn uses(text: &str, names: &[&str]) -> bool {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let text = text.replace("${", "$");
    names.iter().any(|name| text.match_indices(name).any(|(at, _)| !text[at + name.len()..].starts_with(is_name)))
}

fn has(lines: &[Line], is_it: &dyn Fn(&Line) -> bool) -> bool {
    lines.iter().any(|line| is_it(line) || line.block.as_ref().is_some_and(|block| has(block, is_it)))
}

fn each(lines: &mut [Line], change: &mut dyn FnMut(&mut Line)) {
    for line in lines {
        change(line);
        line.block.iter_mut().for_each(|block| each(block, change));
    }
}

/// Holders of the same container are one: Docker has a program for each of its ports.
pub fn together(all: Vec<Holder>) -> Vec<Holder> {
    let mut found: Vec<Holder> = Vec::new();
    let mut known: BTreeMap<String, usize> = BTreeMap::new();
    for one in all {
        let id = one.container.as_ref().map(|container| container.id.clone());
        match id.as_ref().and_then(|id| known.get(id)) {
            Some(&at) => {
                let new: Vec<u16> = one.ports.into_iter().filter(|port| !found[at].ports.contains(port)).collect();
                found[at].ports.extend(new);
                found[at].ports.sort_unstable();
            }
            None => {
                id.into_iter().for_each(|id| _ = known.insert(id, found.len()));
                found.push(one);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABOUT: &str = r#"{"Id":"aa","Name":"/npm","State":{"Pid":0},"Config":{"Image":"jc21/nginx-proxy-manager:2"},
        "HostConfig":{"NetworkMode":"web"},
        "Mounts":[{"Source":"/opt/npm/data","Destination":"/data"},{"Source":"/opt/npm/le","Destination":"/etc/letsencrypt"}],
        "NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"},{"HostIp":"::","HostPort":"80"}],
            "443/tcp":[{"HostIp":"192.0.2.7","HostPort":"8443"}],"81/tcp":[{"HostIp":"127.0.0.1","HostPort":"8181"}],"9000/tcp":null},
            "Networks":{"web":{"NetworkID":"n1","IPAddress":"172.18.0.2","DNSNames":["npm","app","aa"]}}}}"#;

    fn container(about: &str) -> Container {
        Container::read(&Value::read(about.as_bytes()).unwrap(), DockerPlace::Socket(USUAL.into())).unwrap()
    }

    /// What becomes of a configuration, with the sites that cannot come along.
    fn rewritten(container: &Container, text: &str) -> (String, Vec<Lost>, BTreeSet<String>, bool) {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("/etc/nginx/nginx.conf"), text.to_owned());
        let lines = nginx::parse(&sources, file).unwrap();
        let mut rewrite = Rewrite {
            container,
            look: Path::new("/look"),
            base: "/etc/nginx",
            hosts: hosts_in("127.0.0.1 localhost\n172.17.0.1 host.docker.internal # the machine\n172.18.0.2 aa"),
            known: HashMap::from([("web".to_owned(), "shop-web-1".to_owned())]),
            own: Vec::new(),
            files: BTreeSet::new(),
            passwords: BTreeSet::new(),
            lost: Vec::new(),
            needs_docker: false,
        };
        let lines = rewrite.all(lines);
        (nginx::write(&lines).0, rewrite.lost, rewrite.files, rewrite.needs_docker)
    }

    #[test]
    fn a_site_of_nginx_proxy_manager_is_true_on_this_machine() {
        let (text, lost, files, needs_docker) = rewritten(
            &container(ABOUT),
            r#"user npm; pid /run/nginx.pid;
            http {
                log_format proxy '$server'; resolver 127.0.0.11 valid=10s;
                proxy_cache_path /var/lib/nginx/cache/public levels=1:2 keys_zone=public-cache:30m;
                server {
                    set $forward_scheme http; set $server "web"; set $port 3000;
                    listen 80; listen [::]:80; listen 443 ssl; listen [::]:443 ssl; listen 9000;
                    server_name shop.test;
                    ssl_certificate /etc/letsencrypt/live/npm-1/fullchain.pem;
                    access_log /data/logs/proxy-host-1_access.log proxy;
                    location ^~ /.well-known/acme-challenge/ { root /data/letsencrypt-acme-challenge; }
                    location /img/ { alias /data/img/; }
                    location /old/ { root /usr/share/nginx/html; }
                    location / { proxy_pass $forward_scheme://$server:$port$request_uri; }
                }
                server { listen 80; server_name home.test; location / { proxy_pass http://host.docker.internal:8123; } }
                server { listen 80; server_name npm.test; location / { proxy_pass http://127.0.0.1:81; } }
                server { listen 80; server_name own.test; location /api { proxy_pass http://app:9000; } }
                server { listen 9000; server_name nobody.test; return 200; }
            }"#,
        );
        assert_eq!(
            text,
            r#"http {
    proxy_cache_path /look/var/cache/jetgate/npm-public levels=1:2 keys_zone=public-cache:30m;
    server {
        listen 80;
        listen [::]:80;
        listen 192.0.2.7:8443 ssl;
        server_name shop.test;
        ssl_certificate /look/etc/letsencrypt/live/npm-1/fullchain.pem;
        access_log /look/var/log/jetgate/npm-proxy-host-1_access.log;
        location /img/ {
            alias /opt/npm/data/img/;
            disable_symlinks on from=/opt/npm/data;
        }
        location /old/ {
            root /look/only-in-the-container/usr/share/nginx/html;
        }
        location / {
            proxy_pass http://shop-web-1:3000;
        }
    }
    server {
        listen 80;
        server_name home.test;
        location / {
            proxy_pass http://172.17.0.1:8123;
        }
    }
}
"#
        );
        let names: Vec<(&str, bool)> = lost.iter().map(|lost| (&*lost.names, lost.ends)).collect();
        assert_eq!(names, [("npm.test", true), ("own.test", false)]);
        assert_eq!(
            (files.into_iter().collect::<Vec<_>>(), needs_docker),
            (vec!["/etc/letsencrypt/live/npm-1/fullchain.pem".to_owned()], true)
        );
    }

    #[test]
    fn a_name_without_a_site_gets_no_page_of_the_server_that_has_ended() {
        let (text, ..) = rewritten(
            &container(ABOUT),
            r"http { server { listen 80; server_name localhost-nginx-proxy-manager; include x.conf;
                location / { index index.html; root /var/www/html; } } }",
        );
        assert_eq!(text, "http {\n    server {\n        listen 80;\n        server_name _;\n        return 404;\n    }\n}\n");
    }

    #[test]
    fn no_path_of_a_container_leads_out_of_its_folders() {
        let (text, _, files, _) = rewritten(
            &container(ABOUT),
            r"http { server { listen 80; server_name a.test; ssl_certificate /data/x/../../../../etc/cron.d/y; disable_symlinks off;
                root /data/../../etc; location /b/ { alias /data/./b/../c//; } location /d/ { root /data; disable_symlinks off; } } }",
        );
        assert_eq!(files, BTreeSet::from(["/etc/cron.d/y".to_owned()]));
        assert!(!text.contains("..") && !text.contains("symlinks off"), "{text}");
        assert!(text.contains("ssl_certificate /look/etc/cron.d/y;") && text.contains("root /look/only-in-the-container/etc;"), "{text}");
        assert!(text.contains("alias /opt/npm/data/c/;"), "{text}");
        assert_eq!(text.matches("disable_symlinks on from=/opt/npm/data;").count(), 2, "{text}");

        // Paths without a slash before them, and those that begin with a variable.
        let (text, _, files, _) = rewritten(
            &container(ABOUT),
            r#"http { access_log ../../etc/cron.d/x; proxy_cache_path ../../srv keys_zone=a:1m; uwsgi_temp_path ../x;
                map $host $to { default unix:/run/docker.sock; }
                server { listen 80; server_name a.test; root ../../etc; set $where /etc; set $to http://unix:/run/docker.sock;
                    ssl_certificate ../../home/a.pem; ssl_certificate_key /data/$host.key; auth_basic_user_file ../../etc/shadow;
                    grpc_ssl_certificate_key ../../home/b.key; modsecurity_rules_file ../../etc/rules.conf; auth_jwt_key_file /data/k;
                    access_log $where; access_log off; location /b/ { alias $where/; } location /c/ { root ${where}; }
                    location /d/ { root html; } location /e/ { root /data/$host; } } }"#,
        );
        let names = ["/data/k", "/etc/shadow", "/home/a.pem", "/home/b.key"];
        assert_eq!(files, BTreeSet::from(names.map(str::to_owned)));
        assert!(!text.contains("..") && !text.contains("_temp_path"), "{text}");
        let own = "/look/only-in-the-container";
        for line in [
            format!("root {own}/etc;"),
            format!("alias {own}/$where/;"),
            format!("root \"{own}/${{where}}\";"),
            format!("root {own}/etc/nginx/html;"),
            format!("ssl_certificate_key {own}/data/$host.key;"),
            format!("modsecurity_rules_file {own}/etc/rules.conf;"),
            format!("default unix:{own}/run/docker.sock;"),
            format!("set $to http://unix:{own}/run/docker.sock;"),
            "root /opt/npm/data/$host;".to_owned(),
            "ssl_certificate /look/home/a.pem;".to_owned(),
            "auth_basic_user_file /look/etc/shadow;".to_owned(),
            "access_log /look/var/log/jetgate/npm-x;".to_owned(),
            "access_log /look/var/log/jetgate/npm-$where;".to_owned(),
            "access_log off;".to_owned(),
            "proxy_cache_path /look/var/cache/jetgate/npm-srv keys_zone=a:1m;".to_owned(),
        ] {
            assert!(text.contains(&line), "{line}\n{text}");
        }
        assert_eq!(text.matches("disable_symlinks on from=/opt/npm/data;").count(), 1, "{text}");
    }

    #[test]
    fn what_a_container_calls_itself_is_nothing_of_this_machine() {
        let own =
            ["127.0.0.1:81", "127.1:9000", "2130706433", "0x7f.1:80", "0.0.0.0:22", "[::1]:80", "[::ffff:127.0.0.1]:80", "LocalHost.:80"];
        for host in own {
            for (line, zone) in [(format!("proxy_pass http://{host};"), ""), ("proxy_pass http://b;".into(), host)] {
                let zone = if zone.is_empty() { String::new() } else { format!("upstream b {{ server {zone}; }}") };
                let text = format!("http {{ {zone} server {{ listen 80; server_name a.test; location / {{ {line} }} }} }}");
                assert_eq!(rewritten(&container(ABOUT), &text).1.len(), 1, "{text}");
            }
        }
        let with =
            |value: &str| format!("http {{ server {{ listen 80; set $a \"{value}\"; location / {{ proxy_pass http://$a:81; }} }} }}");
        assert_eq!(rewritten(&container(ABOUT), &with("127.0.0.1")).1.len(), 1);
        for value in ["0", "1", "10.0.0.7", "shop"] {
            assert!(rewritten(&container(ABOUT), &with(value)).1.is_empty(), "{value}");
        }
        // In the network of this machine, both mean the same, but for its sockets.
        let host = container(&ABOUT.replace("\"web\"}", "\"host\"}"));
        let text =
            "http { server { listen 80; listen unix:/x; location / { proxy_pass http://127.0.0.1:9000; } } server { listen unix:/y; } }";
        let (text, lost, ..) = rewritten(&host, text);
        assert!(lost.is_empty() && !text.contains("unix:") && text.matches("server {").count() == 1, "{text}");
    }

    #[test]
    fn a_path_that_changes_keeps_the_variables() {
        let text = r#"server {
    listen 80;
    set $forward_scheme http;
    set $server "10.0.0.9";
    set $port 80;
    location / {
        rewrite ^/a/(.*)$ /$1 break;
        proxy_pass $forward_scheme://$server:$port$request_uri;
    }
}
"#;
        let (new, ..) = rewritten(&container(ABOUT), text);
        assert!(new.contains("proxy_pass $forward_scheme://$server:$port$request_uri;") && new.contains("set $port 80;"), "{new}");
    }

    #[test]
    fn the_page_of_proxy_manager_uses_the_tcp_port() {
        let udp = r#""81/udp":[{"HostIp":"127.0.0.1","HostPort":"9181"}]"#;
        let tcp = r#""81/tcp":[{"HostIp":"127.0.0.1","HostPort":"8181"}]"#;
        let page = |ports: &str| container(&ABOUT.replace(tcp, ports)).page_of_proxy_manager();
        assert_eq!(page(&format!("{udp},{tcp}")), " on port 8181");
        assert_eq!(page(udp), "");
    }

    #[test]
    fn published_ports_keep_their_protocol() {
        for kind in ["tcp", "udp", "sctp"] {
            let ports = format!("\"9001/{kind}\":[{{\"HostIp\":\"0.0.0.0\",\"HostPort\":\"9001\"}}]");
            let one = container(&ABOUT.replace("\"9000/tcp\":null", &ports));
            let tcp = one.ports().unwrap();
            assert_eq!(tcp.contains(&9001), kind == "tcp");
            assert_eq!(one.ports.iter().any(|port| port.outside == 9001 && port.is_udp), kind == "udp");
        }
    }

    #[test]
    fn a_container_can_publish_the_same_port_for_udp_and_tcp() {
        let ports = r#""53/udp":[{"HostIp":"0.0.0.0","HostPort":"5353"}],"53/tcp":[{"HostIp":"0.0.0.0","HostPort":"5353"}]"#;
        let one = container(&ABOUT.replace("\"9000/tcp\":null", ports));
        for pair in ["listen 53 udp reuseport; listen 53;", "listen 53; listen 53 udp reuseport;"] {
            let stream = format!("stream {{ server {{ {pair} proxy_pass 10.0.0.5:53; }} }}");
            let (new, ..) = rewritten(&one, &stream);
            assert_eq!(new.matches("listen 5353 udp reuseport;").count(), 1, "{new}");
            assert_eq!(new.matches("listen 5353;").count(), 1, "{new}");
        }
    }

    #[test]
    fn a_container_has_the_ports_of_this_machine() {
        let one = container(ABOUT);
        assert_eq!((one.ports(), one.is_known(), &*one.name), (Some(vec![80, 8181, 8443]), false, "npm"));
        assert_eq!(container(&ABOUT.replace("\"web\"}", "\"host\"}")).ports(), None);
        let id = "0123456789abcdef".repeat(4);
        for group in
            [format!("0::/system.slice/docker-{id}.scope"), format!("0::/docker/{id}\n"), format!("1:cpu:/machine.slice/libpod-{id}.scope")]
        {
            assert_eq!(number_in(&group).as_ref(), Some(&id), "{group}");
        }
        assert_eq!(number_in("0::/system.slice/nginx.service"), None);
    }

    #[test]
    fn a_place_is_that_in_the_container() {
        let files = Files {
            main: "/look/nginx.conf".into(),
            look: "/look".into(),
            to: "/etc/jetgate/from-npm".into(),
            copied: Vec::new(),
            passwords: BTreeSet::new(),
            lost: Vec::new(),
            by_dns: Vec::new(),
            needs_docker: false,
            own_page: None,
            places: vec!["/data/nginx/proxy_host/1.conf:12".to_owned()],
        };
        assert_eq!(files.placed("no file /look/data/a.pem (/look/nginx.conf:1)"), "no file /data/a.pem (/data/nginx/proxy_host/1.conf:12)");
    }

    #[test]
    fn a_reader_leaves_the_folders_of_the_others_alone() {
        // SAFETY: this call only reads.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let look = || (fs::read_to_string("/proc/self/comm").is_ok(), std::env::current_dir().unwrap());
        let Ok(there) = within(process::id(), look) else { return };
        assert_eq!(there, (true, "/".into()));
        // Another test may change the folder in the meantime, but none goes to this one.
        assert_ne!(std::env::current_dir().unwrap(), Path::new("/"));
    }
}
