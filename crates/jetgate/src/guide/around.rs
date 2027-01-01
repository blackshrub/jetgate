//! What is there on this machine already: applications that listen, PHP, another web server, and who starts services.
use super::inside::{self, Container};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::{net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

/// Somebody who waits for connections.
#[derive(Clone, Debug)]
pub struct Listener {
    pub address: IpAddr,
    pub port: u16,
    pub process: u32,
    pub program: String,
}

impl Listener {
    /// A listener on every address also accepts connections on the loopback address of the same family.
    pub fn destination(&self) -> SocketAddr {
        let address = match self.address {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            address => address,
        };
        SocketAddr::new(address, self.port)
    }
}

/// Programs that wait for something else than HTTP, and those that are part of a system.
const OTHERS: &[&str] = &[
    "sshd",
    "systemd",
    "systemd-resolve",
    "postgres",
    "mysqld",
    "mariadbd",
    "redis-server",
    "valkey-server",
    "memcached",
    "mongod",
    "named",
    "dnsmasq",
    "unbound",
    "master",
    "exim4",
    "exim",
    "dovecot",
    "cupsd",
    "chronyd",
    "ntpd",
    "rpcbind",
    "rpc.statd",
    "containerd",
    "dockerd",
    "snapd",
    "vsftpd",
    "proftpd",
    "php-fpm",
    "epmd",
    "smbd",
    "slapd",
    "turnserver",
    "jetgate",
];
const OTHER_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 110, 111, 143, 389, 445, 465, 587, 631, 636, 873, 993, 995, 1433, 1521, 2049, 3306, 5432, 5672, 6379, 9042, 11211,
    27017,
];

/// Web servers whose configuration jetgate reads: the program, its name, and where it has its files.
const SERVERS: &[(&str, &str, &[&str])] = &[
    ("nginx", "nginx", &["/etc/nginx/nginx.conf"]),
    ("openresty", "OpenResty", &["/usr/local/openresty/nginx/conf/nginx.conf"]),
    ("angie", "Angie", &["/etc/angie/angie.conf"]),
    ("apache2", "Apache", &["/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf"]),
    ("httpd", "Apache", &["/etc/httpd/conf/httpd.conf", "/etc/apache2/httpd.conf"]),
    ("httpd-prefork", "Apache", &["/etc/apache2/httpd.conf"]),
    ("haproxy", "HAProxy", &["/etc/haproxy/haproxy.cfg"]),
    ("caddy", "Caddy", &["/etc/caddy/Caddyfile"]),
];

/// Who has a port of the web.
#[derive(Clone)]
pub struct Holder {
    pub name: String,
    pub process: u32,
    pub ports: Vec<u16>,
    /// Its configuration, if jetgate can read it.
    pub path: Option<PathBuf>,
    pub service: Option<String>,
    /// It has the server and its files.
    pub container: Option<Container>,
}

/// Who starts and stops services here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Care {
    Systemd,
    OpenRc,
    Nobody,
}

/// A firewall of the system that lets nobody in to the ports of the web.
pub struct Gate {
    pub name: &'static str,
    pub commands: &'static [&'static [&'static str]],
}

/// Everybody who waits for connections over TCP, by port.
pub fn listeners() -> Vec<Listener> {
    let mut sockets = HashMap::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = fs::read_to_string(file).unwrap_or_default();
        sockets.extend(text.lines().filter_map(waiting).map(|(socket, address, port)| (socket, (address, port))));
    }
    let mut found = BTreeMap::new();
    let numbers = fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok());
    for process in numbers {
        for file in fs::read_dir(format!("/proc/{process}/fd")).into_iter().flatten().flatten() {
            let Ok(target) = fs::read_link(file.path()) else { continue };
            let socket = target.to_str().and_then(|text| text.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok());
            let Some(&(address, port)) = socket.and_then(|socket| sockets.get(&socket)) else { continue };
            // The first process of a service has the lowest number.
            found.entry((port, address)).or_insert_with(|| Listener { address, port, process, program: name(process) });
        }
    }
    found.into_values().collect()
}

/// The socket, address and port of a line in /proc/net/tcp, if somebody waits there.
fn waiting(line: &str) -> Option<(u64, IpAddr, u16)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (address, port) = words.get(1)?.split_once(':')?;
    if *words.get(3)? != "0A" {
        return None;
    }
    let part = |at: usize| u32::from_str_radix(address.get(at * 8..at * 8 + 8)?, 16).ok().map(u32::to_ne_bytes);
    let address = if address.len() == 8 {
        IpAddr::V4(Ipv4Addr::from(part(0)?))
    } else {
        let mut all = [0; 16];
        for (at, bytes) in all.chunks_exact_mut(4).enumerate() {
            bytes.copy_from_slice(&part(at)?);
        }
        IpAddr::V6(Ipv6Addr::from(all))
    };
    Some((words.get(9)?.parse().ok()?, address.to_canonical(), u16::from_str_radix(port, 16).ok()?))
}

fn name(process: u32) -> String {
    fs::read_to_string(format!("/proc/{process}/comm")).unwrap_or_default().trim().to_owned()
}

/// Those that may be applications with pages, one for each address and port.
pub fn applications(all: &[Listener]) -> Vec<&Listener> {
    let is_other = |one: &Listener| {
        let is_known = OTHERS.iter().any(|name| one.program == *name || (one.program.len() == 15 && name.starts_with(&one.program)));
        is_known || one.program.starts_with("php-fpm") || OTHER_PORTS.contains(&one.port) || matches!(one.port, 80 | 443)
    };
    let mut found: Vec<&Listener> = all.iter().filter(|one| !is_other(one)).collect();
    // Listeners come in port order. There may be other IPv4 addresses between 0.0.0.0 and ::.
    let mut all_v4 = None;
    found.retain(|one| {
        if one.address.is_unspecified() {
            if one.address.is_ipv4() {
                all_v4 = Some(*one);
            } else if let Some(v4) = all_v4
                && v4.port == one.port
                && (v4.process == one.process || same_container(one, v4))
            {
                return false;
            }
        }
        true
    });
    found.dedup_by_key(|one| one.destination());
    found
}

/// Docker can start two processes for one port. Only combine them when both lead to the same application.
fn same_container(one: &Listener, other: &Listener) -> bool {
    let target = |one: &Listener| {
        let args = fs::read_to_string(format!("/proc/{}/cmdline", one.process)).ok()?;
        container_address(&args)
    };
    one.program == "docker-proxy" && other.program == "docker-proxy" && target(one).is_some_and(|address| target(other) == Some(address))
}

fn container_address(args: &str) -> Option<SocketAddr> {
    let value = |name: &str| args.split('\0').skip_while(|word| *word != name).nth(1);
    Some(SocketAddr::new(value("-container-ip")?.parse().ok()?, value("-container-port")?.parse().ok()?))
}

/// Where a program runs, in words: its folder, or that a container has it.
pub fn place(one: &Listener) -> String {
    if one.program == "docker-proxy" {
        return "in a container".to_owned();
    }
    match fs::read_link(format!("/proc/{}/cwd", one.process)) {
        Ok(folder) if folder != Path::new("/") => format!("{} in {}", one.program, folder.display()),
        _ => one.program.clone(),
    }
}

/// Every web server that runs here, and whoever else has a port of the web. One with the ports of the web comes first.
pub fn servers(all: &[Listener]) -> Vec<Holder> {
    let mut found: Vec<Holder> = Vec::new();
    for one in all.iter().filter(|one| one.program != "jetgate") {
        let is_server = matches!(one.port, 80 | 443) || SERVERS.iter().any(|(program, ..)| *program == one.program);
        if is_server && found.iter().all(|known| known.process != one.process) {
            let mut ports: Vec<u16> = all.iter().filter(|other| other.process == one.process).map(|other| other.port).collect();
            ports.dedup();
            found.push(holder_of(one, ports));
        }
    }
    let mut found = inside::together(found);
    found.sort_by_key(|one| !one.is_on_web());
    found
}

/// Who else has a port of the web.
pub fn holder(all: &[Listener]) -> Option<Holder> {
    let mut first = servers(all).into_iter().find(Holder::is_on_web)?;
    first.ports.retain(|port| matches!(port, 80 | 443));
    Some(first)
}

impl Holder {
    pub fn is_on_web(&self) -> bool {
        self.ports.iter().any(|port| matches!(port, 80 | 443))
    }

    /// Whether jetgate can read its files.
    pub fn is_known(&self) -> bool {
        self.path.is_some() || self.container.as_ref().is_some_and(Container::is_known)
    }
}

fn holder_of(first: &Listener, ports: Vec<u16>) -> Holder {
    if let Some(container) = Container::of(first.process, &first.program, first.port) {
        return Holder {
            name: container.server(),
            process: first.process,
            ports: container.ports().unwrap_or(ports),
            path: None,
            service: container.is_known().then(|| format!("{}{}", inside::SERVICE, container.name)),
            container: Some(container),
        };
    }
    let link = |what: &str| fs::read_link(format!("/proc/{}/{what}", first.process)).ok();
    // One in a container has files that are not here.
    let is_here = link("ns/mnt") == fs::read_link("/proc/self/ns/mnt").ok() || link("root").is_some_and(|root| root == Path::new("/"));
    let group = fs::read_to_string(format!("/proc/{}/cgroup", first.process)).unwrap_or_default();
    let is_here =
        is_here && !["docker", "libpod", "kubepods", "lxc"].iter().any(|name| group.contains(name) && !own_group().contains(name));
    let is_open_resty = link("exe").is_some_and(|path| path.starts_with("/usr/local/openresty"));
    let program = if is_open_resty { "openresty" } else { &first.program };
    let known = SERVERS.iter().find(|(known, ..)| *known == program).filter(|_| is_here);
    let service = group.lines().find_map(|line| line.rsplit('/').find_map(|part| part.strip_suffix(".service")).map(str::to_owned));
    let usual = |(.., paths): &(&str, &str, &[&str])| paths.iter().map(PathBuf::from).find(|path| path.is_file());
    Holder {
        name: known.map_or_else(|| first.program.clone(), |(_, name, _)| (*name).to_owned()),
        process: first.process,
        ports,
        path: known.and_then(|known| told(first.process, known.0).or_else(|| usual(known))),
        service: service.or_else(|| known.map(|(program, ..)| (*program).to_owned())).filter(|_| is_here),
        container: None,
    }
}

/// The file that a running server was told to read, if somebody has said that.
fn told(process: u32, program: &str) -> Option<PathBuf> {
    let text = fs::read(format!("/proc/{process}/cmdline")).ok()?;
    let folder = fs::read_link(format!("/proc/{process}/cwd")).unwrap_or_default();
    told_in(&String::from_utf8_lossy(&text), program).map(|path| folder.join(path)).filter(|path| path.is_file())
}

fn told_in(line: &str, program: &str) -> Option<PathBuf> {
    // nginx writes a title over it, in which spaces stand between the words.
    let words: Vec<&str> = line.split(['\0', ' ']).filter(|word| !word.is_empty()).collect();
    let option = match program {
        "caddy" => "--config",
        "haproxy" | "apache2" | "httpd" | "httpd-prefork" => "-f",
        _ => "-c",
    };
    let long = format!("{option}=");
    words.iter().enumerate().find_map(|(at, word)| match word.strip_prefix(&*long) {
        Some(path) => Some(path.into()),
        None if *word == option => words.get(at + 1).map(PathBuf::from),
        None => None,
    })
}

/// How people write the name of a server.
pub fn proper(name: &str) -> &str {
    let name = name.strip_prefix(inside::SERVICE).unwrap_or(name);
    SERVERS.iter().map(|(_, proper, _)| *proper).find(|proper| proper.eq_ignore_ascii_case(name)).unwrap_or(name)
}

/// Servers that are installed here and do not run, with their files.
pub fn asleep(running: &[Holder]) -> Vec<(&'static str, PathBuf)> {
    let mut found: Vec<(&str, PathBuf)> = Vec::new();
    for (program, name, paths) in SERVERS {
        let runs = running.iter().any(|one| one.name == *name) || found.iter().any(|(known, _)| known == name);
        if let Some(path) = paths.iter().map(PathBuf::from).find(|path| path.is_file()).filter(|_| !runs && is_there(program)) {
            found.push((name, path));
        }
    }
    found
}

fn own_group() -> String {
    fs::read_to_string("/proc/self/cgroup").unwrap_or_default()
}

/// The addresses of this machine that others can reach.
pub fn addresses() -> Vec<IpAddr> {
    let (mut all, mut first) = (Vec::new(), std::ptr::null_mut::<libc::ifaddrs>());
    // SAFETY: the list belongs to us until it is given back, and an address is only read as what its family says it is.
    unsafe {
        if libc::getifaddrs(&raw mut first) != 0 {
            return all;
        }
        let mut at = first;
        while let Some(one) = at.as_ref() {
            at = one.ifa_next;
            match one.ifa_addr.as_ref().map(|address| i32::from(address.sa_family)) {
                Some(libc::AF_INET) => {
                    let address = one.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    all.push(IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())));
                }
                Some(libc::AF_INET6) => {
                    let address = one.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    all.push(IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(first);
    }
    all.retain(|address| !address.is_loopback() && !matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80));
    all
}

/// Whether the whole internet can reach this address, as far as its number says it.
pub fn is_public(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [one, two, ..] = v4.octets();
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || (one == 100 && two & 0xc0 == 64) || v4.is_unspecified())
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    }
}

/// The socket on which PHP-FPM answers, and that of the newest version if there are several.
pub fn php() -> Option<PathBuf> {
    let mut all: Vec<PathBuf> = Vec::new();
    for folder in ["/run/php", "/run/php-fpm", "/var/run/php"] {
        let files = fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path());
        // Debian leaves a link there while PHP-FPM is not running, and a socket stays when it has crashed.
        all.extend(files.filter(|path| path.extension().is_some_and(|end| end == "sock") && UnixStream::connect(path).is_ok()));
    }
    // php8.10 is newer than php8.9.
    let version = |path: &PathBuf| {
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let numbers = name.split(|c: char| !c.is_ascii_digit()).filter_map(|number| number.parse::<u32>().ok());
        numbers.collect::<Vec<_>>()
    };
    let is_usual = |path: &PathBuf| path.ends_with("php-fpm.sock") || path.ends_with("www.sock");
    all.iter().find(|path| is_usual(path)).cloned().or_else(|| all.into_iter().max_by_key(version))
}

impl Care {
    pub fn find() -> Self {
        if Path::new("/run/systemd/system").is_dir() {
            Self::Systemd
        } else if Path::new("/run/openrc").is_dir() && is_there("rc-service") {
            Self::OpenRc
        } else {
            Self::Nobody
        }
    }

    pub fn start(self, service: &str) -> Result<(), String> {
        if let Some(container) = service.strip_prefix(inside::SERVICE) {
            return inside::start(container);
        }
        match self {
            Self::Systemd => run(&["systemctl", "enable", "--now", service]),
            Self::OpenRc => run(&["rc-update", "add", service]).and_then(|()| run(&["rc-service", service, "start"])),
            Self::Nobody => Err("nothing here starts services".to_owned()),
        }
    }

    pub fn stop(self, service: &str) -> Result<(), String> {
        if let Some(container) = service.strip_prefix(inside::SERVICE) {
            return inside::stop(container);
        }
        match self {
            Self::Systemd => run(&["systemctl", "stop", service]),
            Self::OpenRc => run(&["rc-service", service, "stop"]),
            Self::Nobody => Err("nothing here stops services".to_owned()),
        }
    }

    /// It does not come back when the machine starts again.
    pub fn forget(self, service: &str) -> Result<(), String> {
        if let Some(container) = service.strip_prefix(inside::SERVICE) {
            return inside::forget(container);
        }
        match self {
            Self::Systemd => run(&["systemctl", "disable", service]),
            Self::OpenRc => run(&["rc-update", "del", service]),
            Self::Nobody => Ok(()),
        }
    }

    /// What a service has said last.
    pub fn said(self, service: &str) -> String {
        if self != Self::Systemd || service.starts_with(inside::SERVICE) {
            return String::new();
        }
        let out = Command::new("journalctl").args(["-u", service, "-n", "12", "--no-pager", "-o", "cat"]).output();
        out.map_or_else(|_| String::new(), |out| String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// The firewall of the system, if it runs and has no line for the web.
pub fn gate() -> Option<Gate> {
    let says = |command: &[&str]| {
        let out = Command::new(command[0]).args(&command[1..]).env("LC_ALL", "C").output().ok()?;
        Some((out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned()))
    };
    if says(&["firewall-cmd", "--state"]).is_some_and(|(is_on, _)| is_on) {
        let is_open = |what: &str| says(&["firewall-cmd", what]).is_some_and(|(is_open, _)| is_open);
        let has =
            |service: &str, port: &str| is_open(&format!("--query-service={service}")) || is_open(&format!("--query-port={port}/tcp"));
        return (!has("http", "80") || !has("https", "443")).then_some(Gate {
            name: "firewalld",
            commands: &[
                &["firewall-cmd", "--quiet", "--add-service=http", "--add-service=https", "--add-port=443/udp"],
                &["firewall-cmd", "--quiet", "--permanent", "--add-service=http", "--add-service=https", "--add-port=443/udp"],
            ],
        });
    }
    let (_, text) = says(&["ufw", "status"])?;
    let is_open = |port: &str| text.lines().any(|line| line.contains("ALLOW") && (line.starts_with(port) || line.contains(" Full")));
    (text.contains("Status: active") && (!is_open("80") || !is_open("443")))
        .then_some(Gate { name: "ufw", commands: &[&["ufw", "allow", "80/tcp"], &["ufw", "allow", "443"]] })
}

impl Gate {
    pub fn open(&self) -> Result<(), String> {
        self.commands.iter().try_for_each(|command| run(command))
    }

    pub fn by_hand(&self) -> String {
        self.commands.iter().map(|command| command.join(" ")).collect::<Vec<_>>().join(" && ")
    }
}

fn is_there(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|folder| folder.join(program).is_file()))
}

/// Ctrl+C reaches every program of the terminal, and would end this one between two services. In a group of its own it goes on.
pub fn run(command: &[&str]) -> Result<(), String> {
    let done = Command::new(command[0]).args(&command[1..]).process_group(0).output();
    let text = command.join(" ");
    match done {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(format!("\"{text}\" says: {}", String::from_utf8_lossy(&out.stderr).trim())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(format!("there is no program {}", command[0])),
        Err(e) => Err(format!("\"{text}\" does not run: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn lines_of_the_kernel_are_understood() {
        let line = "   1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 100 0 0 10 0";
        assert_eq!(waiting(line), Some((34567, "127.0.0.1".parse().unwrap(), 3000)));
        let line = "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0:0 00:0 0 0 0 7 1 0 100";
        assert_eq!(waiting(line), Some((7, "::1".parse().unwrap(), 8080)));
        assert_eq!(waiting(&line.replace(" 0A ", " 01 ")), None);
        assert_eq!(waiting("  sl  local_address rem_address   st"), None);
    }

    #[test]
    fn the_address_in_a_container_includes_its_port() {
        let line = "docker-proxy\0-host-port\x003000\0-container-ip\x00172.17.0.5\0-container-port\x0080\0";
        assert_eq!(container_address(line), Some("172.17.0.5:80".parse().unwrap()));
        assert_eq!(container_address("docker-proxy\0-host-port\x003000"), None);
    }

    #[test]
    fn a_server_says_which_file_it_reads() {
        let told = |line: &str, program: &str| told_in(line, program).map(|path| path.display().to_string());
        assert_eq!(
            told("nginx: master process /usr/sbin/nginx -c /opt/nginx.conf -g daemon on;", "nginx").as_deref(),
            Some("/opt/nginx.conf")
        );
        assert_eq!(told("nginx: master process /usr/sbin/nginx -g daemon on; master_process on;\0", "nginx"), None);
        assert_eq!(
            told("/usr/bin/caddy\0run\0--environ\0--config\0/etc/caddy/Caddyfile\0", "caddy").as_deref(),
            Some("/etc/caddy/Caddyfile")
        );
        assert_eq!(told("caddy\0run\0--config=site/Caddyfile\0", "caddy").as_deref(), Some("site/Caddyfile"));
        assert_eq!(told("/usr/sbin/haproxy\0-Ws\0-f\0/etc/haproxy/haproxy.cfg\0", "haproxy").as_deref(), Some("/etc/haproxy/haproxy.cfg"));
    }

    #[test]
    fn this_program_finds_itself() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = open.local_addr().unwrap().port();
        let all = listeners();
        assert!(all.iter().any(|one| one.port == port && one.process == std::process::id()), "{all:?}");
    }

    #[test]
    fn addresses_of_a_house_are_not_public() {
        let is = |text: &str| is_public(&text.parse().unwrap());
        assert!(is("203.0.113.5") && is("2001:db8::1"));
        assert!(!is("10.0.0.1") && !is("192.168.1.1") && !is("100.64.0.1") && !is("127.0.0.1") && !is("fd00::1"));
    }
}
