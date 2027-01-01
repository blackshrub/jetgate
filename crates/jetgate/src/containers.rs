//! Sites from the labels of containers. One thread hears from Docker or Podman when a container starts or ends, and hands the list of
//! the sites to the server in our own words.
use crate::{application, faults, rules, say, setup::Live};
use certificates::{Control, write};
use config::{
    containers::{FILE, FOLDER, state},
    model::{Config, DockerPlace},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokens::json::Value;

/// So long the site of a container that is gone stays. A new version of it starts within this time, and visitors do not hear in between
/// that there is no such site.
const STAYS: Duration = Duration::from_secs(60);
/// Several containers start together, and the server takes them over together.
const TOGETHER: Duration = Duration::from_millis(300);
/// The list is asked for again after this time, also if nobody has said that something is new.
const SILENCE: Duration = Duration::from_secs(5 * 60);
/// So long an answer may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long it waits before it asks again when something is wrong, at first and at most.
const PAUSES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(30)];
/// A list is never longer than this, and has no more values.
const LONGEST: u64 = 64 << 20;
const MOST: usize = 2_000_000;

const LIST: &str = "/containers/json?filters=";
const EVENTS: &str = "/events?filters=";
const ALL: &str = "{}";
const CHANGES: &str =
    r#"{"type":["container","network"],"event":["start","die","rename","pause","unpause","health_status","connect","disconnect"]}"#;

/// The sites that the server is to take over. Whoever puts them in sends it the signal for news.
static NEW: Mutex<Option<String>> = Mutex::new(None);
/// The addresses of the containers, by the names that applications have in a configuration.
static KNOWN: RwLock<BTreeMap<String, Vec<IpAddr>>> = RwLock::new(BTreeMap::new());
static REVISION: AtomicU64 = AtomicU64::new(0);

/// Names that come with a request need another look only after a change.
pub fn revision() -> u64 {
    REVISION.load(Ordering::Acquire)
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sites of the containers, if they are not the same any more.
pub fn news() -> Option<String> {
    lock(&NEW).take()
}

/// Where the containers with this name are. Only a configuration with the line `docker` knows them.
pub fn addresses(name: &str) -> Vec<IpAddr> {
    // A name with a dot belongs to the DNS.
    if name.contains('.') {
        return Vec::new();
    }
    KNOWN.read().unwrap_or_else(PoisonError::into_inner).get(name).cloned().unwrap_or_default()
}

/// Looks once where the containers are. For a server that only stands beside another for a moment.
pub fn look_once(docker: &config::model::Docker) {
    let list = request(&docker.place, "GET", "/containers/json", "", PATIENCE);
    know(list.map_or_else(|_| BTreeMap::new(), |(_, list)| names(&list, None)));
}

fn know(names: BTreeMap<String, Vec<IpAddr>>) {
    let mut known = KNOWN.write().unwrap_or_else(PoisonError::into_inner);
    if *known != names {
        *known = names;
        REVISION.fetch_add(1, Ordering::Release);
        drop(known);
        application::look_again();
    }
}

/// The thread, and what it and the server know of each other.
pub struct Running {
    control: Arc<Control>,
    place: DockerPlace,
    talk: Arc<Mutex<Talk>>,
    thread: thread::JoinHandle<()>,
}

#[derive(Default)]
struct Talk {
    /// What the configuration in use has from the containers.
    used: String,
    /// What the containers ask for, once that is known.
    wanted: Option<String>,
    /// What the server was told last. It may have refused that.
    told: Option<String>,
    /// The connection on which the thread waits.
    held: Option<UnixStream>,
}

impl Talk {
    fn tell(&mut self) {
        let Some(wanted) = &self.wanted else { return };
        if *wanted == self.used {
            // A return to the active sites cancels any outstanding change, even one the server refused.
            if self.told.take().is_some() {
                lock(&NEW).take();
            }
        } else if self.told.as_ref() != Some(wanted) {
            self.told = Some(wanted.clone());
            *lock(&NEW) = Some(wanted.clone());
            // SAFETY: the server waits for this signal, and whoever does not know it ignores it.
            unsafe { libc::kill(libc::getpid(), rules::NEWS) };
        }
    }
}

impl Running {
    /// It ends at once unless an answer is under way, and nobody has to wait for it.
    pub fn stop(&self) {
        self.control.stop();
        if let Some(held) = lock(&self.talk).held.take() {
            let _ = held.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Has a thread listen to the Docker of this configuration. The one from `before` goes on if that is still the same.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    let docker = live.config.docker.as_ref();
    let is_same = |before: &&Running| {
        docker.is_some_and(|docker| docker.place == before.place) && !before.control.stopped() && !before.thread.is_finished()
    };
    if let (Some(running), Some(docker)) = (before.as_ref().filter(is_same), docker) {
        let mut talk = lock(&running.talk);
        (talk.used, talk.told) = (docker.sites.clone(), None);
        talk.tell();
        drop(talk);
        return before;
    }
    before.iter().for_each(Running::stop);
    // What it has said last is about a configuration that is not in use any more.
    lock(&NEW).take();
    let Some(docker) = docker else {
        know(BTreeMap::new());
        return None;
    };
    let talk = Arc::new(Mutex::new(Talk { used: docker.sites.clone(), ..Talk::default() }));
    let control = Arc::<Control>::default();
    let mut listener = Listener {
        place: docker.place.clone(),
        is_usual: docker.is_usual,
        talk: talk.clone(),
        control: control.clone(),
        kept: Vec::new(),
        said: HashSet::new(),
        trouble: String::new(),
        ports: HashMap::new(),
    };
    let own = control.clone();
    let thread = thread::spawn(move || {
        before.into_iter().for_each(|before| _ = before.thread.join());
        faults::again(|| listener.run(), |pause| _ = own.wait(pause));
    });
    Some(Running { control, place: docker.place.clone(), talk, thread })
}

/// A site that containers ask for.
#[derive(Clone, Debug, PartialEq)]
struct Site {
    names: Vec<String>,
    /// In our own words.
    text: String,
    /// The names of the containers, for people.
    by: String,
}

struct Listener {
    place: DockerPlace,
    is_usual: bool,
    talk: Arc<Mutex<Talk>>,
    control: Arc<Control>,
    /// The sites as they are now, and until when those stay whose containers are gone.
    kept: Vec<(Site, Option<Instant>)>,
    /// The warnings that hold at the moment. Each is said once.
    said: HashSet<String>,
    /// Why there was no answer, if that was so.
    trouble: String,
    /// The ports that the image of a container names, by the number of the container. They stay the same for as long as it exists.
    ports: HashMap<String, Vec<Value>>,
}

impl Listener {
    fn run(&mut self) {
        let [first, longest] = PAUSES;
        let mut pause = first;
        while !self.control.stopped() {
            let begin = Instant::now();
            let why = self.listen();
            if self.control.stopped() {
                return;
            }
            // Something in between, like a proxy, may end a quiet connection. That is nothing to talk about.
            let was_fine = begin.elapsed() > PATIENCE;
            match why {
                Err(why) if self.trouble != why => {
                    if self.is_usual && self.trouble.is_empty() && is_missing(&self.place) {
                        say::info!("There is no Docker here, so no sites come from containers. {why}");
                    } else {
                        say::warning!("{why} The sites of containers stay as they are, and jetgate asks again.");
                    }
                    self.trouble = why;
                }
                _ => {}
            }
            pause = if was_fine { first } else { (2 * pause).min(longest) };
            self.control.wait(pause);
        }
    }

    /// Takes over the list, and again after each change, until the connection ends.
    fn listen(&mut self) -> Result<(), String> {
        // First the changes and then the list, so that nothing is lost in between.
        let mut changes = self.ask(EVENTS, CHANGES)?;
        let stream = changes.get_ref().try_clone().map_err(|e| self.lost(&e))?;
        lock(&self.talk).held = Some(changes.get_ref().try_clone().map_err(|e| self.lost(&e))?);
        while !self.control.stopped() {
            self.look()?;
            let next = self.kept.iter().filter_map(|(_, until)| *until).min();
            let wait = next.map_or(SILENCE, |until| until.saturating_duration_since(Instant::now()).min(SILENCE));
            let wait = wait.max(Duration::from_millis(1));
            let time = |time| stream.set_read_timeout(Some(time)).map_err(|e| self.lost(&e));
            time(wait)?;
            let is_new = |changes: &mut BufReader<UnixStream>| match changes.fill_buf().map(<[u8]>::len) {
                Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                // What has happened is in the list.
                Ok(length) => {
                    changes.consume(length);
                    Ok(true)
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => Ok(false),
                Err(e) => Err(e),
            };
            match is_new(&mut changes) {
                Ok(true) => {
                    time(TOGETHER)?;
                    // Not longer than a few times, because something may start and end all the time.
                    let mut times = 0;
                    while times < 5 && is_new(&mut changes).map_err(|e| self.lost(&e))? {
                        times += 1;
                    }
                }
                Ok(false) => {}
                // The next connection begins with the list.
                Err(_) => return Ok(()),
            }
        }
        Ok(())
    }

    /// Asks for the list, and tells the server if it is another one.
    fn look(&mut self) -> Result<(), String> {
        let mut list = self.list(ALL)?;
        self.add_ports(&mut list);
        let own = own_number().map(|number| self.list(&format!(r#"{{"id":["{number}"]}}"#))).transpose()?;
        let own = own.as_ref().and_then(|list| list.list().first()).map(Networks::of);
        know(names(&list, own.as_ref()));
        let (sites, warnings) = sites(&list, own.as_ref(), &firewall::profiles::names().collect::<Vec<_>>());
        for warning in &warnings {
            if !self.said.contains(warning) {
                say::warning!("{warning}");
            }
        }
        self.said = warnings.into_iter().collect();
        if !self.trouble.is_empty() {
            say::info!("The containers are heard again.");
            self.trouble.clear();
        }
        self.keep(sites, Instant::now());
        let text = write_down(self.kept.iter().map(|(site, _)| site));
        let mut talk = lock(&self.talk);
        if talk.wanted.as_ref() != Some(&text) {
            let folder = state().join(FOLDER);
            // It is there for the next start, and this server gets it without the file.
            if fs::read(folder.join(FILE)).ok().as_deref() != Some(text.as_bytes())
                && let Err(why) = write(&folder, &[(FILE, text.clone())])
            {
                say::warning!("{why} After a restart, the sites of containers are there as soon as Docker has answered.");
            }
            talk.wanted = Some(text);
        }
        talk.tell();
        Ok(())
    }

    /// Puts these sites in the place of those from before. One that is gone stays for a while.
    fn keep(&mut self, sites: Vec<Site>, now: Instant) {
        let names: HashSet<_> = sites.iter().flat_map(|site| site.names.iter().map(|name| bare(name))).collect();
        let mut kept: Vec<_> = std::mem::take(&mut self.kept);
        kept.retain_mut(|(site, until)| {
            if site.names.iter().any(|name| names.contains(bare(name))) {
                return false;
            }
            let end = *until.get_or_insert(now + STAYS);
            if end <= now {
                say::info!("{} is gone, because its container ({}) has not come back.", site.names.join(", "), site.by);
            }
            end > now
        });
        kept.extend(sites.into_iter().map(|site| (site, None)));
        kept.sort_by(|(a, _), (b, _)| a.names.cmp(&b.names));
        self.kept = kept;
    }

    /// Podman lists only the ports that are published, so the container itself is asked for those that its image names.
    fn add_ports(&mut self, list: &mut Value) {
        let Value::List(containers) = list else { return };
        let mut known = HashMap::new();
        for container in containers {
            let labels = container.get("Labels");
            let needs_port = labels.get("jetgate.site").text().is_some()
                && labels.get("jetgate.port").text().is_none()
                && listed_ports(container).next().is_none();
            let Some(number) = container.get("Id").text().filter(|_| needs_port).map(str::to_owned) else { continue };
            // Without an answer, what the list says has to be enough, and the next look asks again.
            let Some(named) = self.ports.remove(&number).or_else(|| self.named_ports(&number)) else { continue };
            if let Value::Object(about) = container
                && let Some((_, Value::List(ports))) = about.iter_mut().find(|(name, _)| name == "Ports")
            {
                ports.extend(named.iter().cloned());
            }
            known.insert(number, named);
        }
        self.ports = known;
    }

    /// The ports that the image of this container names, as a list would show them.
    fn named_ports(&self, number: &str) -> Option<Vec<Value>> {
        let (status, about) = request(&self.place, "GET", &format!("/containers/{number}/json"), "", PATIENCE).ok()?;
        let Value::Object(ports) = about.get("Config").get("ExposedPorts") else { return (status == 200).then(Vec::new) };
        let port = |name: &str| {
            let (port, kind) = name.split_once('/')?;
            let port = ("PrivatePort".to_owned(), Value::Number(port.to_owned()));
            Some(Value::Object(vec![port, ("Type".to_owned(), Value::Text(kind.to_owned()))]))
        };
        Some(ports.iter().filter_map(|(name, _)| port(name)).collect())
    }

    fn list(&self, filter: &str) -> Result<Value, String> {
        let mut text = Vec::new();
        self.ask(LIST, filter)?.take(LONGEST).read_to_end(&mut text).map_err(|e| self.lost(&e))?;
        let list = Value::read_most(&text, MOST).filter(|list| matches!(list, Value::List(_)));
        list.ok_or_else(|| format!("{} does not answer like Docker or Podman.", shown(&self.place)))
    }

    fn lost(&self, error: &io::Error) -> String {
        format!("{} does not answer: {error}.", shown(&self.place))
    }

    /// Asks one question. The answer goes to its end, because nobody says in HTTP/1.0 how long it is.
    fn ask(&self, path: &str, filter: &str) -> Result<BufReader<UnixStream>, String> {
        let stream = connect(&self.place).map_err(|error| {
            let cure = match error.kind() {
                io::ErrorKind::PermissionDenied => " Only root and the group of the socket may ask there.",
                _ => "",
            };
            format!("{} cannot be reached: {error}.{cure}", shown(&self.place))
        })?;
        let ask = || {
            stream.set_read_timeout(Some(PATIENCE))?;
            stream.set_write_timeout(Some(PATIENCE))?;
            (&stream).write_all(format!("GET {path}{} HTTP/1.0\r\nHost: docker\r\n\r\n", escaped(filter)).as_bytes())
        };
        ask().map_err(|e| self.lost(&e))?;
        let mut answer = BufReader::new(stream);
        let mut status = None;
        let mut head = (&mut answer).take(64 << 10);
        loop {
            let mut line = String::new();
            head.read_line(&mut line).map_err(|e| self.lost(&e))?;
            if status.is_none() {
                status = Some(line.split(' ').nth(1).unwrap_or("").to_owned());
            }
            if line.trim_end().is_empty() {
                break;
            }
        }
        match status.as_deref() {
            Some("200") => Ok(answer),
            Some("403") => Err(format!(
                "{} does not let jetgate see the containers. It has to pass on GET /containers/json and GET /events.",
                shown(&self.place)
            )),
            status => Err(format!("{} does not answer like Docker or Podman (status {}).", shown(&self.place), status.unwrap_or(""))),
        }
    }
}

fn shown(place: &DockerPlace) -> String {
    match place {
        DockerPlace::Socket(path) => path.display().to_string(),
        DockerPlace::Tcp(at) => format!("tcp://{at}"),
    }
}

fn is_missing(place: &DockerPlace) -> bool {
    matches!(place, DockerPlace::Socket(path) if !path.exists())
}

fn connect(place: &DockerPlace) -> io::Result<UnixStream> {
    match place {
        DockerPlace::Socket(path) => UnixStream::connect(path),
        DockerPlace::Tcp(at) => {
            let mut last = io::ErrorKind::NotFound.into();
            for address in at.to_socket_addrs()? {
                match TcpStream::connect_timeout(&address, PATIENCE) {
                    // To read, write and end a connection, it does not matter which kind it is.
                    Ok(stream) => return Ok(OwnedFd::from(stream).into()),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}

/// Asks Docker or Podman one question for a command. Returns the status and the answer.
pub fn request(place: &DockerPlace, method: &str, path: &str, body: &str, patience: Duration) -> Result<(u16, Value), String> {
    let ask = || -> io::Result<Vec<u8>> {
        let mut stream = connect(place)?;
        stream.set_read_timeout(Some(patience))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let length = body.len();
        let head = "HTTP/1.0\r\nHost: docker\r\nContent-Type: application/json";
        stream.write_all(format!("{method} {path} {head}\r\nContent-Length: {length}\r\n\r\n{body}").as_bytes())?;
        let mut answer = Vec::new();
        stream.take(LONGEST).read_to_end(&mut answer)?;
        Ok(answer)
    };
    let answer = ask().map_err(|error| format!("{} does not answer: {error}", shown(place)))?;
    let end = answer.windows(4).position(|bytes| bytes == b"\r\n\r\n").unwrap_or(answer.len());
    let head = String::from_utf8_lossy(&answer[..end]);
    let status = head.split(' ').nth(1).and_then(|text| text.parse().ok());
    let status = status.ok_or_else(|| format!("{} does not answer like Docker or Podman", shown(place)))?;
    Ok((status, answer.get(end + 4..).and_then(|text| Value::read_most(text, MOST)).unwrap_or(Value::Null)))
}

fn escaped(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, byte| {
        if byte.is_ascii_alphanumeric() {
            out.push(byte.into())
        } else {
            _ = write!(out, "%{byte:02X}")
        }
        out
    })
}

/// The number of the container in which this server runs, if it runs in one.
fn own_number() -> Option<String> {
    number_in(&fs::read_to_string("/proc/self/mountinfo").ok()?)
}

/// Docker and Podman put the file with the name of the host into the container, out of a folder with its number.
fn number_in(mounts: &str) -> Option<String> {
    let mut lines = mounts.lines().map(|line| line.split(' ').collect::<Vec<_>>());
    let line = lines.find(|line| line.get(4) == Some(&"/etc/hostname"))?;
    let number = line[3].split('/').find(|part| part.len() == 64 && part.bytes().all(|byte| byte.is_ascii_hexdigit()));
    number.map(str::to_owned)
}

/// The networks of a container, with its address in each.
#[derive(Debug, Default)]
struct Networks {
    /// It has the network of the machine.
    is_host: bool,
    /// The name, the number and the address.
    all: Vec<(String, String, String)>,
}

impl Networks {
    fn of(container: &Value) -> Self {
        let mode = container.get("HostConfig").get("NetworkMode").text().unwrap_or("");
        let Value::Object(networks) = container.get("NetworkSettings").get("Networks") else {
            return Self { is_host: mode == "host", ..Self::default() };
        };
        let address = |network: &Value| {
            let text = |name| network.get(name).text().filter(|text| !text.is_empty());
            text("IPAddress").map(str::to_owned).or_else(|| text("GlobalIPv6Address").map(|address| format!("[{address}]")))
        };
        let mut all: Vec<_> = networks
            .iter()
            .filter_map(|(name, network)| Some((name.clone(), network.get("NetworkID").text().unwrap_or("").to_owned(), address(network)?)))
            .collect();
        all.sort();
        Self { is_host: mode == "host" || networks.iter().any(|(name, _)| name == "host"), all }
    }

    /// Where `own` reaches this container. `None` for `own`: it runs on the machine itself.
    fn address(&self, own: Option<&Self>) -> Result<&str, String> {
        let own = own.filter(|own| !own.is_host);
        if self.is_host {
            let why = "it has the network of the machine, and jetgate has not. Give both the same network";
            return if own.is_none() { Ok("127.0.0.1") } else { Err(why.to_owned()) };
        }
        let Some((_, _, first)) = self.all.first() else {
            return Err("it has no network of its own. Write its site into a file, with the address where it answers".to_owned());
        };
        let Some(own) = own else { return Ok(first) };
        let is_shared = |(name, number, _): &&(String, String, String)| {
            own.all.iter().any(|(own_name, own_number, _)| if number.is_empty() { name == own_name } else { number == own_number })
        };
        self.all.iter().find(is_shared).map(|(.., address)| &**address).ok_or_else(|| {
            let names: Vec<_> = self.all.iter().map(|(name, ..)| &**name).collect();
            format!("it shares no network with jetgate. Give the container of jetgate this network too: {}", names.join(" or "))
        })
    }
}

/// "docker compose run" gives a container for one command the labels of its service.
fn is_one_off(labels: &Value) -> bool {
    labels.get("com.docker.compose.oneoff").text().is_some_and(|text| text.trim().eq_ignore_ascii_case("true"))
}

/// The addresses of all containers by name. The name of a service in a file of Compose counts too, unless two projects have it.
fn names(list: &Value, own: Option<&Networks>) -> BTreeMap<String, Vec<IpAddr>> {
    let mut names = BTreeMap::new();
    let mut services: BTreeMap<&str, (&str, Vec<IpAddr>, bool)> = BTreeMap::new();
    for container in list.list() {
        let networks = Networks::of(container);
        let Some(address) = networks.address(own).ok().and_then(|text| text.trim_matches(['[', ']']).parse().ok()) else { continue };
        for name in container.get("Names").list().iter().filter_map(Value::text) {
            names.insert(name.trim_start_matches('/').to_owned(), vec![address]);
        }
        let labels = container.get("Labels");
        if is_one_off(labels) {
            continue;
        }
        let label = |name: &str| labels.get(name).text();
        if let (Some(service), Some(project)) = (label("com.docker.compose.service"), label("com.docker.compose.project")) {
            let (first, addresses, is_clear) = services.entry(service).or_insert((project, Vec::new(), true));
            *is_clear &= *first == project;
            addresses.push(address);
        }
    }
    for (service, (_, addresses, is_clear)) in services {
        if is_clear && !names.contains_key(service) {
            names.insert(service.to_owned(), addresses);
        }
    }
    names
}

/// What a container asks for.
struct Wish<'a> {
    names: Vec<String>,
    address: String,
    profile: Option<&'a str>,
    /// Containers with the same words here do the same work.
    owner: String,
    is_ready: bool,
    by: &'a str,
}

/// The sites that these containers ask for, and what is wrong with their labels. `own` are the networks of the container in which
/// jetgate runs.
fn sites(list: &Value, own: Option<&Networks>, profiles: &[&str]) -> (Vec<Site>, Vec<String>) {
    let mut warnings = Vec::new();
    // Also check spelling when the misspelled label is the only one.
    let mut containers: Vec<&Value> = list
        .list()
        .iter()
        .filter(|one| matches!(one.get("Labels"), Value::Object(labels) if labels.iter().any(|(name, _)| name.starts_with("jetgate."))))
        .collect();
    let name = |container: &'_ Value| {
        container.get("Names").list().first().and_then(Value::text).map(|name| name.trim_start_matches('/').to_owned())
    };
    // The one that was there first keeps a name.
    containers.sort_by_key(|container| (container.get("Created").number(), name(container)));
    let mut wishes: Vec<Wish> = Vec::new();
    for container in containers {
        let by = container.get("Names").list().first().and_then(Value::text).unwrap_or("?").trim_start_matches('/');
        match wish(container, by, own, profiles, &mut |text| warnings.push(format!("Container {by}: {text}."))) {
            Ok(Some(wish)) => wishes.push(wish),
            Ok(None) => {}
            Err(why) => warnings.push(format!("Container {by} gets no visitors: {why}.")),
        }
    }
    let mut owners: HashMap<String, (String, &str)> = HashMap::new();
    for wish in &mut wishes {
        let Wish { names, owner, by, .. } = wish;
        names.retain(|name| {
            // The same name with http:// and without is one name.
            let (first, other) = owners.entry(bare(name).to_owned()).or_insert_with(|| (owner.clone(), by));
            let is_own = first == owner;
            if !is_own {
                warnings.push(format!("Container {by} gets no visitors for {name}, because the container {other} has this name already."));
            }
            is_own
        });
    }
    let mut groups: BTreeMap<(&[String], &str), Vec<&Wish>> = BTreeMap::new();
    for wish in wishes.iter().filter(|wish| !wish.names.is_empty()) {
        groups.entry((&wish.names, &wish.owner)).or_default().push(wish);
    }
    let sites = groups.into_iter().map(|((names, _), all)| {
        // While one of them starts, the others do the work. If none is ready, visitors should at least hear from the application.
        let is_one_ready = all.iter().any(|wish| wish.is_ready);
        let used: Vec<_> = all.iter().filter(|wish| wish.is_ready || !is_one_ready).collect();
        let mut addresses: Vec<_> = used.iter().map(|wish| &*wish.address).collect();
        addresses.sort_unstable();
        let mut text = format!("{} {{\n", names.join(", "));
        all[0].profile.iter().for_each(|profile| _ = writeln!(text, "  profile {profile}"));
        if own.is_some_and(|own| !own.is_host) && names.iter().all(|name| is_local(name)) {
            // By itself, such a site answers only inside of the container.
            text += if names.iter().all(|name| name.starts_with("https://")) { "  listen 443 tls\n" } else { "  listen 80\n" };
        }
        _ = write!(text, "  app {}\n}}\n", addresses.join(", "));
        let by: Vec<_> = used.iter().map(|wish| wish.by).collect();
        Site { names: names.to_vec(), text, by: by.join(", ") }
    });
    (sites.collect(), warnings)
}

fn bare(name: &str) -> &str {
    name.split_once("://").map_or(name, |(_, name)| name)
}

fn is_local(name: &str) -> bool {
    let name = bare(name);
    name == "localhost" || name.ends_with(".localhost")
}

/// The TCP ports inside of a container, as the list names them.
fn listed_ports(container: &Value) -> impl Iterator<Item = u64> {
    let ports = container.get("Ports").list().iter().filter(|port| port.get("Type").text() == Some("tcp"));
    ports.filter_map(|port| port.get("PrivatePort").number())
}

/// Reads the labels of one container. `None` if it is not there for visitors.
fn wish<'a>(
    container: &'a Value,
    by: &'a str,
    own: Option<&Networks>,
    profiles: &[&str],
    warn: &mut dyn FnMut(String),
) -> Result<Option<Wish<'a>>, String> {
    let labels = container.get("Labels");
    let label = |name: &str| labels.get(name).text().map(str::trim).filter(|text| !text.is_empty());
    if is_one_off(labels) {
        return Ok(None);
    }
    if let Value::Object(all) = labels {
        for (name, _) in all.iter().filter(|(name, _)| name.starts_with("jetgate.")) {
            if !["jetgate.site", "jetgate.port", "jetgate.profile"].contains(&&**name) {
                warn(format!("the label {name} is unknown. There are jetgate.site, jetgate.port and jetgate.profile"));
            }
        }
    }
    let Some(site) = labels.get("jetgate.site").text().map(str::trim) else { return Ok(None) };
    if site.is_empty() {
        return Err("the label jetgate.site is empty. It needs a name like shop.example.com".to_owned());
    }
    let mut names: Vec<String> = Vec::new();
    for name in site.split([',', ' ']).map(str::trim).filter(|name| !name.is_empty()) {
        let name = name_of(name)?;
        if !names.iter().any(|known| bare(known) == bare(&name)) {
            names.push(name);
        }
    }
    if names.is_empty() {
        return Err("the label jetgate.site has no name. It needs one like shop.example.com".to_owned());
    }
    // The first name identifies the site. A different order of its aliases is still the same site.
    names[1..].sort_unstable();
    let port = match label("jetgate.port") {
        Some(text) => match text.parse::<u16>() {
            Ok(port @ 1..) => u64::from(port),
            _ => {
                return Err(format!(
                    "jetgate.port is \"{text}\". It needs the number of the port inside of the container, for example 3000"
                ));
            }
        },
        None => {
            let mut ports: Vec<_> = listed_ports(container).collect();
            ports.sort_unstable();
            ports.dedup();
            match ports[..] {
                [port] => port,
                [] => return Err("its image names no port. Add the label jetgate.port, for example jetgate.port=3000".to_owned()),
                [first, ..] => {
                    let all: Vec<_> = ports.iter().map(u64::to_string).collect();
                    let text = format!("its image names several ports ({}). Say which one: jetgate.port={first}", all.join(", "));
                    return Err(text);
                }
            }
        }
    };
    let profile = label("jetgate.profile").filter(|name| {
        let is_known = profiles.contains(name);
        if !is_known {
            warn(format!("there is no profile \"{name}\". The site works without one. Known are: {}", profiles.join(", ")));
        }
        is_known
    });
    let address = format!("{}:{port}", Networks::of(container).address(own)?);
    let is_ready = container.get("State").text().is_none_or(|state| state == "running")
        && container.get("Status").text().is_none_or(|status| !status.ends_with("starting)") && !status.ends_with("(unhealthy)"));
    let service = label("com.docker.compose.project").zip(label("com.docker.compose.service"));
    let service = service
        .map(|(project, service)| format!("{project}/{service}"))
        .or_else(|| label("com.docker.swarm.service.name").map(str::to_owned));
    let service = service.unwrap_or_else(|| container.get("Id").text().unwrap_or(by).to_owned());
    // One of the same service with other labels is its next version, and comes when the one before is gone.
    let owner = format!("{service} {names:?} {profile:?}");
    Ok(Some(Wish { names, address, profile, owner, is_ready, by }))
}

/// A name from a label as it may stand in the head of a site. Nothing else may come from there.
fn name_of(text: &str) -> Result<String, String> {
    let name = text.to_lowercase();
    let (scheme, rest) = match name.split_once("://") {
        Some((scheme @ ("http" | "https"), rest)) => (Some(scheme), rest),
        Some(_) => return Err(format!("jetgate.site is \"{text}\". Only http:// or https:// may stand before a name")),
        None => (None, &*name),
    };
    let rest = rest.trim_end_matches('/');
    let inner = rest.strip_prefix("*.").unwrap_or(rest);
    let is_fine = !inner.is_empty() && inner.chars().all(|sign| sign.is_alphanumeric() || matches!(sign, '-' | '.' | '_'));
    if !is_fine || inner.starts_with(['.', '-']) || !(inner.contains('.') || inner == "localhost" || scheme.is_some()) {
        let cure = if rest.contains(':') { " without a port. The port of the container belongs into jetgate.port" } else { "" };
        return Err(format!("jetgate.site is \"{text}\". It needs a name like shop.example.com{cure}"));
    }
    Ok(scheme.map_or_else(|| rest.to_owned(), |scheme| format!("{scheme}://{rest}")))
}

/// All sites on one page, in our own words.
fn write_down<'a>(sites: impl Iterator<Item = &'a Site>) -> String {
    let head = "# The sites of containers, out of their labels. jetgate writes this file, so nothing that you change here stays.\n";
    let text: String = sites.map(|site| &*site.text).collect();
    if text.is_empty() { text } else { head.to_owned() + &text }
}

/// What is new for visitors, in one line.
pub fn difference(before: &Config, now: &Config) -> String {
    // Only what is in use: a name can belong to a site of the person who runs the server, and a container can be left out.
    let all = |config: &Config| -> BTreeMap<String, String> {
        let Some(docker) = &config.docker else { return BTreeMap::new() };
        let sites = config.sites.iter().filter(|site| site.at.file == docker.file);
        let app = |line: u32| {
            let mut lines = docker.sites.lines().skip(line as usize).take_while(|line| *line != "}");
            lines.find_map(|line| line.trim_start().strip_prefix("app ")).unwrap_or("").to_owned()
        };
        sites.map(|site| (site.names.join(", "), app(site.at.line))).collect()
    };
    let (before, now) = (all(before), all(now));
    let new = now.iter().filter(|(names, app)| before.get(*names) != Some(app)).map(|(names, app)| format!("{names} goes to {app}"));
    let gone = before.keys().filter(|names| !now.contains_key(*names)).map(|names| format!("{names} is gone"));
    let parts: Vec<_> = new.chain(gone).collect();
    if parts.is_empty() {
        "What the containers ask for has changed, and the sites are the same.".to_owned()
    } else {
        format!("Containers: {}.", parts.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_request_name_that_moves_needs_a_new_connection() {
        let group = application::single("shop-floor:8077").unwrap();
        let member = &group.members()[0];
        let current = || member.revision();
        let old = current();
        let here = "127.0.0.1".parse().unwrap();
        let there = "127.0.0.2".parse().unwrap();
        let mut names = BTreeMap::from([("shop-floor".into(), vec![here])]);
        know(names.clone());
        let first = current();
        assert_ne!(first, old);
        assert!(group.is_found());
        names.insert("warehouse".into(), vec![there]);
        know(names.clone());
        assert_eq!(current(), first);
        names.insert("shop-floor".into(), vec![there]);
        know(names);
        let second = current();
        assert_ne!(second, first);
        know(BTreeMap::new());
        assert_ne!(current(), second);
        assert!(!group.is_found());
    }

    #[test]
    fn a_replacement_can_change_the_scheme_without_waiting_for_the_old_address() {
        let mut listener = Listener {
            place: DockerPlace::default(),
            is_usual: true,
            talk: Arc::default(),
            control: Arc::default(),
            kept: Vec::new(),
            said: HashSet::new(),
            trouble: String::new(),
            ports: HashMap::new(),
        };
        let site = |name: &str, by: &str| Site { names: vec![name.into()], text: String::new(), by: by.into() };
        let now = Instant::now();
        listener.keep(vec![site("http://shop.example.org", "old"), site("news.example.org", "news")], now);
        listener.keep(vec![site("shop.example.org", "new")], now);
        let by: Vec<_> = listener.kept.iter().map(|(site, until)| (site.by.as_str(), until.is_some())).collect();
        assert_eq!(by, [("news", true), ("new", false)]);
    }

    #[test]
    fn applications_are_found_by_the_names_of_containers_and_services() {
        let one = |name: &str, project: &str, service: &str, address: &str| {
            format!(
                r#"{{"Names":["/{name}"],"Labels":{{"com.docker.compose.project":"{project}","com.docker.compose.service":"{service}"}},
                "NetworkSettings":{{"Networks":{{"n":{{"NetworkID":"1","IPAddress":"{address}"}}}}}}}}"#
            )
        };
        let all = [
            one("shop-web-1", "shop", "web", "10.0.0.2"),
            one("shop-web-2", "shop", "web", "10.0.0.3"),
            one("shop-db-1", "shop", "db", "10.0.0.4"),
            one("blog-db-1", "blog", "db", "10.0.0.5"),
            one("cron", "blog", "cron", ""),
        ];
        let list = Value::read(format!("[{}]", all.join(",")).as_bytes()).unwrap();
        let known: Vec<_> = names(&list, None).into_iter().map(|(name, all)| (name, all.len())).collect();
        assert_eq!(
            known.iter().map(|(name, count)| (name.as_str(), *count)).collect::<Vec<_>>(),
            [("blog-db-1", 1), ("shop-db-1", 1), ("shop-web-1", 1), ("shop-web-2", 1), ("web", 2)]
        );
    }

    #[test]
    fn a_refused_change_can_be_requested_again_after_a_return_to_the_active_sites() {
        let mut talk = Talk { used: "one".into(), wanted: Some("one".into()), told: Some("two".into()), ..Talk::default() };
        talk.tell();
        assert!(talk.told.is_none());
    }

    /// A container with these labels, and other fields that come before the usual ones.
    fn container(name: &str, labels: &str, more: &str) -> String {
        let usual = [
            ("Created", "1"),
            ("State", r#""running""#),
            ("Status", r#""Up 2 minutes""#),
            ("Ports", r#"[{"PrivatePort":3000,"Type":"tcp"}]"#),
            ("HostConfig", r#"{"NetworkMode":"shop"}"#),
            ("NetworkSettings", r#"{"Networks":{"shop":{"NetworkID":"n1","IPAddress":"172.18.0.3"}}}"#),
        ];
        let rest =
            usual.iter().filter(|(field, _)| !more.contains(&format!("\"{field}\""))).map(|(field, value)| format!(",\"{field}\":{value}"));
        let more = if more.is_empty() { String::new() } else { format!(",{more}") };
        format!("{{\"Id\":\"{name}\",\"Names\":[\"/{name}\"],\"Labels\":{{{labels}}}{more}{}}}", rest.collect::<String>())
    }

    fn at(address: &str) -> String {
        format!(r#""NetworkSettings":{{"Networks":{{"shop":{{"NetworkID":"n1","IPAddress":"{address}"}}}}}}"#)
    }

    fn read_with(containers: &[String], own: Option<&str>) -> (String, Vec<String>) {
        let value = |text: &str| Value::read(text.as_bytes()).unwrap_or_else(|| panic!("{text}"));
        let own = own.map(|own| Networks::of(&value(own)));
        let (sites, warnings) = sites(&value(&format!("[{}]", containers.join(","))), own.as_ref(), &["wordpress"]);
        (sites.iter().map(|site| &*site.text).collect(), warnings)
    }

    fn read(containers: &[String]) -> (String, Vec<String>) {
        read_with(containers, None)
    }

    const SITE: &str = r#""jetgate.site":"shop.example.com""#;

    #[test]
    fn labels_become_a_site() {
        let labels = r#""jetgate.site":"Shop.example.com, www.shop.example.com, http://shop.example.com","jetgate.profile":"wordpress","jetgate.port":"8080""#;
        let (text, warnings) = read(&[container("web", labels, "")]);
        assert_eq!(text, "shop.example.com, www.shop.example.com {\n  profile wordpress\n  app 172.18.0.3:8080\n}\n");
        assert!(warnings.is_empty(), "{warnings:?}");
        let ipv6 = r#""NetworkSettings":{"Networks":{"shop":{"NetworkID":"n1","IPAddress":"","GlobalIPv6Address":"fd00::3"}}}"#;
        assert_eq!(read(&[container("web", SITE, ipv6)]).0, "shop.example.com {\n  app [fd00::3]:3000\n}\n");
    }

    #[test]
    fn the_order_of_aliases_does_not_split_a_service() {
        for service in
            [r#""com.docker.compose.project":"shop","com.docker.compose.service":"web""#, r#""com.docker.swarm.service.name":"shop_web""#]
        {
            let one = |name, address, names| {
                let labels = format!(r#""jetgate.site":"{names}",{service}"#);
                container(name, &labels, &at(address))
            };
            let first = one("a", "172.18.0.3", "shop.test, www.test, buy.test");
            let second = one("b", "172.18.0.4", "shop.test, buy.test, www.test");
            let (text, warnings) = read(&[first.clone(), second]);
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(text, "shop.test, buy.test, www.test {\n  app 172.18.0.3:3000, 172.18.0.4:3000\n}\n");
            let other = one("b", "172.18.0.4", "www.test, shop.test, buy.test");
            let (text, warnings) = read(&[first, other]);
            assert!(!text.contains("172.18.0.4") && warnings.len() == 3, "{text} {warnings:?}");
        }
    }

    #[test]
    fn whoever_is_ready_does_the_work() {
        let service = format!(r#"{SITE},"com.docker.compose.project":"shop","com.docker.compose.service":"web""#);
        let one = |name: &str, address: &str, status: &str| container(name, &service, &format!(r#"{},"Status":"{status}""#, at(address)));
        let old = one("a", "172.18.0.9", "Up 2 hours (healthy)");
        let app = |containers: &[String]| {
            read(containers).0.lines().find_map(|line| line.trim().strip_prefix("app ").map(str::to_owned)).unwrap()
        };
        assert_eq!(app(&[old.clone(), one("b", "172.18.0.4", "Up 1 second (health: starting)")]), "172.18.0.9:3000");
        assert_eq!(app(&[old.clone(), one("b", "172.18.0.4", "Up 9 seconds (unhealthy)")]), "172.18.0.9:3000");
        assert_eq!(app(&[old, one("b", "172.18.0.4", "Up 9 seconds (healthy)")]), "172.18.0.4:3000, 172.18.0.9:3000");
        assert_eq!(app(&[one("b", "172.18.0.4", "Up 1 second (health: starting)")]), "172.18.0.4:3000");
        // One command in a container of its own is no part of the service.
        let once = container("run", &format!(r#"{service},"com.docker.compose.oneoff":"True""#), "");
        let regular = one("a", "172.18.0.9", "Up 2 hours (healthy)");
        let list = Value::read(format!("[{regular},{once}]").as_bytes()).unwrap();
        let known = names(&list, None);
        assert_eq!(known["web"], ["172.18.0.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(known["run"], ["172.18.0.3".parse::<IpAddr>().unwrap()]);
        assert_eq!(read(&[once]), (String::new(), Vec::new()));
    }

    #[test]
    fn the_first_one_keeps_a_name() {
        let newer = container("newer", r#""jetgate.site":"http://shop.example.com, new.example.com""#, r#""Created":2"#);
        let (text, warnings) = read(&[newer, container("older", SITE, "")]);
        assert_eq!(text, "new.example.com {\n  app 172.18.0.3:3000\n}\nshop.example.com {\n  app 172.18.0.3:3000\n}\n");
        assert_eq!(
            warnings,
            ["Container newer gets no visitors for http://shop.example.com, because the container older has this name already."]
        );
    }

    #[test]
    fn a_label_says_nothing_but_names() {
        for (label, why) in [
            ("shop.example.com { rules off }", "It needs a name like"),
            ("shop.example.com:3000", "without a port"),
            ("*", "It needs a name like"),
            ("shop", "It needs a name like"),
            ("login", "It needs a name like"),
            ("a.*.example.com", "It needs a name like"),
            ("tcp://shop.example.com", "Only http:// or https://"),
            ("~^.*$", "It needs a name like"),
            ("shop.example.com\\nrules off", "It needs a name like"),
            (" ", "is empty"),
            (",", "has no name"),
        ] {
            let (text, warnings) = read(&[container("web", &format!(r#""jetgate.site":"{label}""#), "")]);
            assert!(text.is_empty() && warnings.len() == 1 && warnings[0].contains(why), "{label}: {text} {warnings:?}");
        }
        let (text, _) = read(&[container("web", r#""jetgate.site":"*.example.com http://nas""#, "")]);
        assert!(text.starts_with("*.example.com, http://nas {\n"), "{text}");
    }

    #[test]
    fn a_label_can_be_misspelled_even_when_it_is_the_only_one() {
        let typo = r#""jetgate.siet":"shop.example.com""#;
        let (text, warnings) = read(&[
            container("shop", typo, ""),
            container("port", r#""jetgate.port":"3000""#, ""),
            container("other", r#""other.siet":"shop.example.com""#, ""),
            container("once", &format!(r#""com.docker.compose.oneoff":"True",{typo}"#), ""),
        ]);
        assert!(text.is_empty());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warning = &warnings[0];
        assert!(warning.contains("shop") && warning.contains("jetgate.siet") && warning.contains("jetgate.site"), "{warning}");
    }

    #[test]
    fn what_is_missing_is_said() {
        let ports = |ports: &str| container("web", SITE, &format!(r#""Ports":[{ports}]"#));
        let say = |container: String| {
            let (text, warnings) = read(&[container]);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            (text.is_empty(), warnings[0].clone())
        };
        assert!(say(ports("")).1.contains("Add the label jetgate.port"));
        let two = r#"{"PrivatePort":80,"Type":"tcp"},{"PrivatePort":443,"Type":"tcp"},{"PrivatePort":443,"Type":"udp"},{"IP":"::","PrivatePort":80,"Type":"tcp"}"#;
        assert!(say(ports(two)).1.contains("several ports (80, 443). Say which one: jetgate.port=80"));
        let label = |label: &str| container("web", &format!("{SITE},{label}"), "");
        assert!(say(label(r#""jetgate.port":"http""#)).0);
        assert_eq!(
            say(label(r#""jetgate.profile":"wordpres""#)),
            (false, "Container web: there is no profile \"wordpres\". The site works without one. Known are: wordpress.".to_owned())
        );
        assert!(!say(label(r#""jetgate.host":"a""#)).0);
    }

    #[test]
    fn the_address_is_one_that_can_be_reached() {
        let two = r#""NetworkSettings":{"Networks":{"back":{"NetworkID":"n1","IPAddress":"172.18.0.3"},"front":{"NetworkID":"n2","IPAddress":"172.19.0.3"}}}"#;
        let own = |networks: &str| format!(r#"{{"HostConfig":{{"NetworkMode":"x"}},"NetworkSettings":{{"Networks":{{{networks}}}}}}}"#);
        let front = own(r#""front":{"NetworkID":"n2","IPAddress":"172.19.0.2"}"#);
        assert!(read_with(&[container("web", SITE, two)], Some(&front)).0.contains("app 172.19.0.3:3000"));
        assert!(read(&[container("web", SITE, two)]).0.contains("app 172.18.0.3:3000"));
        let other = own(r#""other":{"NetworkID":"n3","IPAddress":"172.20.0.2"}"#);
        let (text, warnings) = read_with(&[container("web", SITE, two)], Some(&other));
        assert!(text.is_empty() && warnings[0].contains("Give the container of jetgate this network too: back or front"), "{warnings:?}");
        // jetgate or the application may have the network of the machine.
        let host = r#""HostConfig":{"NetworkMode":"host"},"NetworkSettings":{"Networks":{"host":{"NetworkID":"h","IPAddress":""}}}"#;
        assert!(read_with(&[container("web", SITE, two)], Some(&format!("{{{host}}}"))).0.contains("app 172.18.0.3:3000"));
        assert!(read(&[container("web", SITE, host)]).0.contains("app 127.0.0.1:3000"));
        assert!(read_with(&[container("web", SITE, host)], Some(&front)).1[0].contains("Give both the same network"));
        let of_another = r#""HostConfig":{"NetworkMode":"container:abc"},"NetworkSettings":{"Networks":{}}"#;
        assert!(read(&[container("web", SITE, of_another)]).1[0].contains("no network of its own"));
        // A site for trials has to be reached from outside of the container.
        let local = container("web", r#""jetgate.site":"http://shop.localhost""#, two);
        assert!(read_with(std::slice::from_ref(&local), Some(&front)).0.contains("  listen 80\n"));
        assert!(!read(&[local]).0.contains("listen"));
    }

    #[test]
    fn a_site_waits_for_the_next_version_of_its_container() {
        let mut listener = Listener {
            place: DockerPlace::default(),
            is_usual: true,
            talk: Arc::default(),
            control: Arc::default(),
            kept: Vec::new(),
            said: HashSet::new(),
            trouble: String::new(),
            ports: HashMap::new(),
        };
        let site = |name: &str, by: &str| Site { names: vec![name.to_owned()], text: format!("{name} {by}\n"), by: by.to_owned() };
        let start = Instant::now();
        let mut keep = |sites: &[Site], seconds: u64| {
            listener.keep(sites.to_vec(), start + Duration::from_secs(seconds));
            listener.kept.iter().map(|(site, _)| &*site.text).collect::<String>()
        };
        assert_eq!(keep(&[site("a", "1"), site("b", "1")], 0), "a 1\nb 1\n");
        assert_eq!(keep(&[site("b", "1")], 10), "a 1\nb 1\n");
        assert_eq!(keep(&[site("b", "1")], 69), "a 1\nb 1\n");
        assert_eq!(keep(&[site("b", "1")], 70), "b 1\n");
        keep(&[], 80);
        assert_eq!(keep(&[site("b", "2")], 90), "b 2\n");
        assert_eq!(keep(&[site("b", "2")], 1000), "b 2\n");
    }

    #[test]
    fn the_own_container_is_known_by_its_files() {
        let number = "4".repeat(64);
        let line = |root: &str| format!("36 35 98:0 {root} /etc/hostname rw,relatime - ext4 /dev/sda1 rw");
        let docker = format!("22 1 0:21 / / rw - overlay overlay rw\n{}", line(&format!("/var/lib/docker/containers/{number}/hostname")));
        assert_eq!(number_in(&docker), Some(number.clone()));
        assert_eq!(number_in(&line(&format!("/containers/storage/overlay-containers/{number}/userdata/hostname"))), Some(number));
        assert_eq!(number_in(&line("/etc/hostname")), None);
        assert_eq!(number_in("22 1 0:21 / / rw - ext4 /dev/sda1 rw"), None);
    }
}
