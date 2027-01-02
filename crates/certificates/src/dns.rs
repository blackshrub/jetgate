//! Proofs in the DNS (RFC 8555, section 8.4). A TXT record shows the issuer that a domain belongs to whoever runs this server. That
//! works for names with a star too, and for servers that nobody reaches from outside.

use crate::{
    Control,
    hosts::{Account, DnsHost, Place},
    route53::Route53,
    update::Server,
};
use std::{
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

/// Who changes the DNS of the domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dns {
    pub way: Way,
    /// The server that has to show the record. Without one these are the name servers of the domain.
    pub seen_at: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// A program of the owner. It is called with `add NAME VALUE` and later with `remove NAME VALUE`.
    Run(PathBuf),
    /// A company that hosts the DNS, with the file that holds a token for the zone. Only tests ask another address than its own.
    Token { host: DnsHost, token: PathBuf, api: Option<String> },
    /// Amazon Route 53, with the file that holds a key, in the form of `~/.aws/credentials`.
    Route53 { key: PathBuf, api: Option<String> },
    /// A DNS server of the owner that takes changes (RFC 2136), such as BIND, Knot or PowerDNS, with the file that holds the key for them.
    /// The server is a name or an address, with a port if it is not 53.
    Update { server: String, key: PathBuf },
}

/// How long the program may take for one record.
const RUN: Duration = Duration::from_secs(120);
/// The same for taking it away.
const REMOVE: Duration = Duration::from_secs(30);
/// How long the name servers may take to show the records.
const SEEN: Duration = Duration::from_secs(120);
const ANSWER: Duration = Duration::from_secs(2);
/// So many of them are asked. Most domains have two to six, and one that names hundreds must not hold up all other certificates.
const SERVERS: usize = 12;

const A: u16 = 1;
const NS: u16 = 2;
pub(crate) const TXT: u16 = 16;
const AAAA: u16 = 28;

/// The kind of a record and what it says.
type Found = Vec<(u16, String)>;

/// Records that are in the DNS until this is dropped.
pub struct Records<'a> {
    dns: &'a Dns,
    control: &'a Arc<Control>,
    set: Vec<Record>,
}

struct Record {
    name: String,
    value: String,
    /// Where it is at the company that hosts the DNS.
    place: Option<Place>,
    /// The zone it is in at a server of the owner, as soon as it may be there.
    zone: Option<String>,
}

impl<'a> Records<'a> {
    pub fn new(dns: &'a Dns, control: &'a Arc<Control>) -> Self {
        Self { dns, control, set: Vec::new() }
    }

    pub fn add(&mut self, domain: &str, value: String) -> Result<(), String> {
        let name = format!("_acme-challenge.{domain}");
        let (mut place, mut zone) = (None, None);
        self.control.count_record();
        let unable = |why| format!("The record {name} could not be added. {why}");
        let added = match &self.dns.way {
            Way::Run(program) => run(program, "add", &name, &value, RUN, Some(self.control)),
            Way::Token { host, token, api } => Account::new(*host, token, api.as_deref(), self.control.clone())
                .and_then(|account| account.add(domain, &name, &value, &mut place))
                .map_err(unable),
            Way::Route53 { key, api } => Route53::new(key, api.as_deref(), self.control.clone())
                .and_then(|account| account.add(domain, &name, &value, &mut place))
                .map_err(unable),
            Way::Update { server, key } => {
                Server::new(server, key, self.control.clone()).and_then(|server| server.add(&name, &value, &mut zone)).map_err(unable)
            }
        };
        // Also what fails halfway is taken away again.
        self.set.push(Record { name, value, place, zone });
        added
    }

    /// Takes all records away. Returns what somebody should know about those that stay.
    pub fn remove(&mut self) -> Vec<String> {
        let remove = |Record { name, value, place, zone }: Record| {
            let removed = match (&self.dns.way, place) {
                (Way::Run(program), _) => run(program, "remove", &name, &value, REMOVE, None),
                // Not with the control of the server: this happens also when the server stops.
                (Way::Token { host, token, api }, Some(place)) => {
                    Account::new(*host, token, api.as_deref(), Arc::default()).and_then(|account| account.remove(&name, &value, &place))
                }
                (Way::Route53 { key, api }, Some(place)) => {
                    Route53::new(key, api.as_deref(), Arc::default()).and_then(|account| account.remove(&name, &value, &place))
                }
                (Way::Update { server, key }, _) if zone.is_some() => {
                    Server::new(server, key, Arc::default()).and_then(|server| server.remove(&zone.unwrap_or_default(), &name, &value))
                }
                (Way::Token { .. } | Way::Route53 { .. } | Way::Update { .. }, _) => Ok(()),
            };
            Some(format!("Check the DNS record {name} and remove it if it is still there. {}", removed.err()?))
        };
        let set = mem::take(&mut self.set);
        let number = set.len();
        let left = set.into_iter().filter_map(remove).collect();
        self.control.forget_records(number);
        left
    }

    /// Waits until the name servers show all records. An issuer that looks too early counts it as a failure.
    pub fn wait(&self) -> Result<(), String> {
        let until = Instant::now() + SEEN;
        for Record { name, value, .. } in &self.set {
            let mut servers = Vec::from_iter(self.dns.seen_at);
            let mut silent = 0;
            loop {
                if servers.is_empty() {
                    servers = servers_of(&resolvers(), name, &|| self.control.stopped() || Instant::now() >= until);
                }
                let questions: Vec<_> = servers.iter().map(|server| (*server, name.as_str(), TXT)).collect();
                let shows = |found: Found| found.iter().any(|(kind, text)| *kind == TXT && text == value);
                let answers: Vec<_> =
                    servers.iter().zip(ask(&questions)).filter_map(|(server, found)| Some((*server, shows(found?)))).collect();
                if !answers.is_empty() && answers.iter().all(|(_, shows)| *shows) {
                    break;
                }
                if answers.is_empty() {
                    silent += 1;
                    // Perhaps this machine may not ask them. Then only the issuer can tell.
                    if silent == 3 {
                        break;
                    }
                } else {
                    // Some have an address that cannot be reached from here.
                    servers = answers.into_iter().map(|(server, _)| server).collect();
                }
                if Instant::now() >= until {
                    let time = SEEN.as_secs() / 60;
                    return Err(format!("The name servers do not show the record {name} after {time} minutes, so nobody was asked."));
                }
                if self.control.wait(Duration::from_secs(1)) {
                    return Err("The server stops.".to_string());
                }
            }
        }
        Ok(())
    }
}

impl Drop for Records<'_> {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Runs the program. What it writes to its error output goes where the messages of the server go.
fn run(program: &Path, what: &str, name: &str, value: &str, limit: Duration, control: Option<&Control>) -> Result<(), String> {
    let mut command = Command::new(program);
    let program = program.display();
    command.args([what, name, value]).stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = command.spawn().map_err(|error| format!("{program} cannot be started: {error}."))?;
    let until = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!("{program} could not {what} the record {name} ({status}). Its own messages are in the log."));
            }
            Ok(None) => {}
            Err(error) => return Err(format!("{program}: {error}.")),
        }
        let stops = control.is_some_and(Control::stopped);
        if stops || Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            let why = if stops { "was ended, because the server stops".into() } else { format!("took over {} seconds", limit.as_secs()) };
            return Err(format!("{program} {why}."));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The servers that this machine asks for names.
fn resolvers() -> Vec<SocketAddr> {
    let known = plain::named::read_to_string(Path::new("/etc/resolv.conf")).unwrap_or_default();
    let known = known.lines().filter_map(|line| line.trim().strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok());
    known.map(|address| SocketAddr::new(address, 53)).collect()
}

/// The name servers of the zone that this name is in, each once. None if it `ends` before they are known.
fn servers_of(known: &[SocketAddr], name: &str, ends: &dyn Fn() -> bool) -> Vec<SocketAddr> {
    let mut zone = name;
    while zone.contains('.') {
        let first = known.iter().take_while(|_| !ends()).find_map(|server| Some((*server, ask(&[(*server, zone, NS)]).pop()??)));
        if let Some((server, records)) = first {
            let hosts = records.iter().filter(|(kind, _)| *kind == NS).take(SERVERS);
            let questions: Vec<_> = hosts.flat_map(|(_, host)| [A, AAAA].map(|kind| (server, host.as_str(), kind))).collect();
            if !questions.is_empty() {
                let addresses = ask(&questions).into_iter().flatten().flatten().filter_map(|(_, text)| text.parse::<IpAddr>().ok());
                let mut servers = Vec::new();
                for address in addresses.map(|address| SocketAddr::new(address, server.port())) {
                    if servers.len() < SERVERS && !servers.contains(&address) {
                        servers.push(address);
                    }
                }
                return servers;
            }
        }
        zone = zone.split_once('.').map_or("", |(_, above)| above);
    }
    Vec::new()
}

/// Asks each of these servers one question over UDP, all at the same time: many that are silent take no longer than one.
/// `None` stands for no answer.
fn ask(questions: &[(SocketAddr, &str, u16)]) -> Vec<Option<Found>> {
    let asked: Vec<_> = questions.iter().map(|(server, name, kind)| send(*server, name, *kind)).collect();
    let until = Instant::now() + ANSWER;
    asked.into_iter().map(|asked| asked.and_then(|(socket, id)| receive(&socket, id, until))).collect()
}

fn send(server: SocketAddr, name: &str, kind: u16) -> Option<(UdpSocket, [u8; 2])> {
    let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(server).ok()?;
    let mut id = [0; 2];
    aws_lc_rs::rand::fill(&mut id).ok()?;
    // One question, and the server may ask others.
    let mut question = [&id[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
    question.extend(wire(name)?);
    question.extend(kind.to_be_bytes());
    question.extend([0, 1]);
    socket.send(&question).ok()?;
    Some((socket, id))
}

fn receive(socket: &UdpSocket, id: [u8; 2], until: Instant) -> Option<Found> {
    let mut answer = [0; 4096];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        // What came during the wait for another server is here already, also when the time is over.
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1)))).ok()?;
        let length = socket.recv(&mut answer).ok()?;
        if answer[..length].starts_with(&id) {
            return read(&answer[..length]);
        }
        if left.is_zero() {
            return None;
        }
    }
}

/// The records of an answer. `None` for one that is broken, cut off or a refusal. That there is no such name is an answer.
fn read(answer: &[u8]) -> Option<Found> {
    let number = |at: usize| Some(u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?]));
    let flags = number(2)?;
    if flags & 0x8200 != 0x8000 || !matches!(flags & 15, 0 | 3) {
        return None;
    }
    let mut at = 12;
    for _ in 0..number(4)? {
        at = name_at(answer, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..number(6)? {
        at = name_at(answer, at)?.1;
        let (kind, start) = (number(at)?, at + 10);
        at = start + usize::from(number(at + 8)?);
        let mut data = answer.get(start..at)?;
        match kind {
            A => records.push((kind, Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).to_string())),
            AAAA => records.push((kind, Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).to_string())),
            NS => records.push((kind, name_at(answer, start)?.0)),
            TXT => {
                let mut text = Vec::new();
                while let Some((length, rest)) = data.split_first() {
                    let (part, rest) = rest.split_at_checked(usize::from(*length))?;
                    text.extend(part);
                    data = rest;
                }
                records.push((kind, String::from_utf8_lossy(&text).into_owned()));
            }
            _ => {}
        }
    }
    Some(records)
}

/// A name as it stands in a message. `None` if it is none.
pub(crate) fn wire(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for part in name.split('.') {
        out.push(u8::try_from(part.len()).ok().filter(|length| (1..64).contains(length))?);
        out.extend(part.as_bytes());
    }
    out.push(0);
    (out.len() < 256).then_some(out)
}

/// The name that begins here, and where the next field begins.
pub(crate) fn name_at(answer: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut end) = (String::new(), None);
    // No name has more parts, so one that leads in a circle ends too.
    for _ in 0..128 {
        let length = usize::from(*answer.get(at)?);
        match length {
            0 => return Some((name, end.unwrap_or(at + 1))),
            1..64 => {
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(answer.get(at + 1..at + 1 + length)?));
                at += 1 + length;
            }
            192.. => {
                end = end.or(Some(at + 2));
                at = (length & 63) << 8 | usize::from(*answer.get(at + 1)?);
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    #[test]
    fn answers_are_read_and_broken_ones_are_not() {
        let question = b"\x00\x01\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00\x07example\x03com\x00\x00\x10\x00\x01";
        let text = b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x07\x03one\x02-2";
        let server = b"\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x05\x02ns\xc0\x0c";
        let answer = [&question[..], text, server].concat();
        assert_eq!(read(&answer), Some(vec![(TXT, "one-2".to_string()), (NS, "ns.example.com".to_string())]));
        (0..answer.len()).for_each(|length| assert_eq!(read(&answer[..length]), None, "{length}"));
        // A name that leads to itself, an answer that was cut off, a refusal.
        assert_eq!(name_at(b"\xc0\x00", 0), None);
        for (at, flags) in [(2, 0x83), (3, 0x85)] {
            let mut answer = answer.clone();
            answer[at] = flags;
            assert_eq!(read(&answer), None);
        }
    }

    /// Answers what the closure knows, and is silent otherwise. It gets the name and the kind of record.
    fn server_at(at: &str, known: impl Fn(&str, u16) -> Option<Vec<(u16, Vec<u8>)>> + Send + 'static) -> SocketAddr {
        let socket = UdpSocket::bind(at).unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut question = [0; 512];
            while let Ok((length, from)) = socket.recv_from(&mut question) {
                let question = &question[..length];
                let (name, end) = name_at(question, 12).unwrap();
                let Some(records) = known(&name, u16::from_be_bytes([question[end], question[end + 1]])) else { continue };
                let number = u16::try_from(records.len()).unwrap().to_be_bytes();
                let mut answer = [&question[..2], &[0x81, 0x80, 0, 1], &number, &[0; 4], &question[12..end + 4]].concat();
                for (kind, data) in records {
                    let length = u16::try_from(data.len()).unwrap().to_be_bytes();
                    answer.extend([&[0xc0, 12][..], &kind.to_be_bytes(), &[0, 1, 0, 0, 0, 60], &length, &data].concat());
                }
                let _ = socket.send_to(&answer, from);
            }
        });
        address
    }

    #[test]
    fn name_servers_are_found_and_each_is_asked_once() {
        let names = |name: &str, kind: u16| match (name, kind) {
            ("example.com", NS) => Some(["a.example.net", "b.example.net"].map(|host| (NS, wire(host).unwrap())).to_vec()),
            ("a.example.net", A) => Some(vec![(A, vec![127, 0, 1, 1]), (A, vec![127, 0, 1, 2])]),
            ("b.example.net", A) => Some(vec![(A, vec![127, 0, 1, 2])]),
            ("b.example.net", AAAA) => Some(vec![(AAAA, Ipv6Addr::LOCALHOST.octets().to_vec())]),
            _ => Some(Vec::new()),
        };
        let resolver = server_at("127.0.0.1:0", names);
        let servers = servers_of(&[resolver], "_acme-challenge.www.example.com", &|| false);
        let at = |address: &str| SocketAddr::new(address.parse().unwrap(), resolver.port());
        assert_eq!(servers, [at("127.0.1.1"), at("127.0.1.2"), at("::1")]);
        assert_eq!(servers_of(&[resolver], "_acme-challenge.www.example.com", &|| true), []);

        // One that is silent does not hide the answer of the next.
        let silent = server_at("127.0.0.1:0", |_, _| None);
        let answers = ask(&[(silent, "a.example.net", A), (resolver, "b.example.net", A)]);
        assert_eq!(answers, [None, Some(vec![(A, "127.0.1.2".to_string())])]);
    }

    #[test]
    fn many_silent_name_servers_hold_up_nothing() {
        // It names 30 servers with 20 addresses each, and none of them answers.
        let names = |_: &str, kind: u16| match kind {
            NS => Some((0..30).map(|number| (NS, wire(&format!("ns{number}.example.net")).unwrap())).collect()),
            A => Some((1..=20).map(|number| (A, vec![127, 0, 1, number])).collect()),
            AAAA => Some(Vec::new()),
            _ => None,
        };
        let resolver = server_at("0.0.0.0:0", names);
        let resolver = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), resolver.port());
        let servers = servers_of(&[resolver], "_acme-challenge.example.com", &|| false);
        assert_eq!(servers.len(), SERVERS);
        let questions: Vec<_> = servers.iter().map(|server| (*server, "_acme-challenge.example.com", TXT)).collect();
        let start = Instant::now();
        assert!(ask(&questions).iter().all(Option::is_none));
        assert!(start.elapsed() < 2 * ANSWER, "{:?}", start.elapsed());
    }

    #[test]
    fn a_program_that_fails_is_named() {
        let run =
            |program: &str| super::run(Path::new(program), "add", "_acme-challenge.example.com", "x", Duration::from_millis(200), None);
        assert_eq!(run("/bin/true"), Ok(()));
        let why = run("/bin/false").unwrap_err();
        assert!(why.starts_with("/bin/false could not add the record _acme-challenge.example.com (exit status: 1)."), "{why}");
        assert!(run("/nowhere/my-dns").unwrap_err().starts_with("/nowhere/my-dns cannot be started: "));
        // "yes" goes on for ever.
        assert!(run("/usr/bin/yes").unwrap_err().starts_with("/usr/bin/yes took over"));
    }

    /// Gives these answers, one request after the other. Returns its address and what it was asked.
    fn answering(answers: &'static [(&str, &str)]) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = format!("http://{}/client/v4", listener.local_addr().unwrap());
        let asked = thread::spawn(move || {
            let answer = |(status, body): &(&str, &str)| {
                // Some machines have a program that asks every new port for its front page, and then the next one is meant.
                let (mut socket, request) = loop {
                    let (mut socket, mut request) = (BufReader::new(listener.accept().unwrap().0), String::new());
                    while !request.ends_with("\r\n\r\n") && socket.read_line(&mut request).is_ok_and(|length| length > 0) {}
                    if request.contains(" /client/v4") {
                        break (socket, request);
                    }
                };
                assert!(request.contains("\r\nAuthorization: Bearer top-secret\r\n"), "{request}");
                let length = request.split_once("Content-Length: ").unwrap().1.split_once("\r\n").unwrap().0.parse().unwrap();
                let mut json = vec![0; length];
                socket.read_exact(&mut json).unwrap();
                // An answer without a status is one that gets lost.
                if !status.is_empty() {
                    let answer = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    socket.get_mut().write_all(answer.as_bytes()).unwrap();
                }
                let line = request.split_once(" HTTP/1.1").unwrap().0.replace("/client/v4", "");
                format!("{line} {}", String::from_utf8(json).unwrap()).trim_end().to_string()
            };
            answers.iter().map(answer).collect()
        });
        (api, asked)
    }

    /// Adds a record for www.example.com and removes it. Returns both results and what the API was asked.
    fn change(host: DnsHost, name: &str, answers: &'static [(&str, &str)]) -> (Result<(), String>, Vec<String>, Vec<String>) {
        let token = std::env::temp_dir().join(format!("jetgate-dns-{}-{host}-{name}", std::process::id()));
        fs::write(&token, "top-secret\n").unwrap();
        let (api, asked) = answering(answers);
        let (dns, control) = (Dns { way: Way::Token { host, token: token.clone(), api: Some(api) }, seen_at: None }, Arc::default());
        let mut records = Records::new(&dns, &control);
        let added = records.add("www.example.com", "abc".to_string());
        // The record goes also when the server stops.
        control.stop();
        let left = records.remove();
        fs::remove_file(token).unwrap();
        (added, left, asked.join().unwrap())
    }

    const NO_ZONE: (&str, &str) = ("200 OK", r#"{"success":true,"errors":[],"result":[]}"#);
    const ZONE: (&str, &str) = ("200 OK", r#"{"success":true,"errors":[],"result":[{"id":"z1","name":"example.com"}]}"#);
    const RECORD: (&str, &str) = ("200 OK", r#"{"success":true,"errors":[],"result":{"id":"r1"}}"#);
    const REFUSED: (&str, &str) =
        ("403 Forbidden", r#"{"success":false,"errors":[{"code":1,"message":"No top-secret\nhere"}],"result":null}"#);
    const POST: &str = r#"POST /zones/z1/dns_records {"type":"TXT","name":"_acme-challenge.www.example.com","content":"abc","ttl":60}"#;

    #[test]
    fn a_record_at_cloudflare_comes_and_goes() {
        let (added, left, asked) = change(DnsHost::Cloudflare, "good", &[NO_ZONE, ZONE, RECORD, RECORD]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let zones = ["GET /zones?name=www.example.com", "GET /zones?name=example.com"];
        assert_eq!(asked, [zones[0], zones[1], POST, "DELETE /zones/z1/dns_records/r1"]);

        // The answer with the number of the record is lost: it is looked for, and the one of somebody else stays.
        const FOUND: (&str, &str) =
            ("200 OK", r#"{"success":true,"result":[{"id":"r7","content":"\"other\""},{"id":"r8","content":"\"abc\""}]}"#);
        let (added, left, asked) = change(DnsHost::Cloudflare, "lost", &[ZONE, ("", ""), FOUND, RECORD]);
        assert!(added.unwrap_err().starts_with("The record _acme-challenge.www.example.com could not be added. "));
        assert_eq!(left, Vec::<String>::new());
        assert_eq!(asked[2], "GET /zones/z1/dns_records?type=TXT&name=_acme-challenge.www.example.com");
        assert_eq!(asked[3], "DELETE /zones/z1/dns_records/r8");
    }

    #[test]
    fn a_refusal_of_cloudflare_is_told_without_the_token() {
        let (added, left, _) = change(DnsHost::Cloudflare, "stays", &[ZONE, RECORD, REFUSED]);
        assert_eq!(added, Ok(()));
        let why = "Cloudflare refuses DELETE /zones/z1/dns_records/r1 (status 403): No ... here. Check the token in ";
        let left = left[0].strip_prefix("Check the DNS record _acme-challenge.www.example.com and remove it if it is still there. ");
        assert!(left.unwrap().starts_with(why), "{left:?}");

        let (added, left, _) = change(DnsHost::Cloudflare, "closed", &[REFUSED]);
        let why = added.unwrap_err();
        let (said, file) = why.split_once(" Check the token in ").unwrap();
        assert!(said.ends_with("Cloudflare refuses GET /zones?name=www.example.com (status 403): No ... here."), "{why}");
        assert!(file.ends_with("-Cloudflare-closed and its permissions."), "{why}");
        assert_eq!(left, Vec::<String>::new());
        // What the real Cloudflare says about a token that is not even the length of one.
        const NO_TOKEN: (&str, &str) =
            ("400 Bad Request", r#"{"success":false,"errors":[{"code":6003,"message":"Invalid request headers"}],"result":null}"#);
        let why = change(DnsHost::Cloudflare, "short", &[NO_TOKEN]).0.unwrap_err();
        assert!(why.contains("(status 400): Invalid request headers. Check the token in ") && why.ends_with("-Cloudflare-short."), "{why}");
        let (added, ..) = change(DnsHost::Cloudflare, "none", &[NO_ZONE, NO_ZONE]);
        assert!(added.unwrap_err().ends_with("Cloudflare has no zone for www.example.com that this token may read."));
    }

    const NO_ZONES: (&str, &str) = ("200 OK", r#"{"zones":[],"meta":{}}"#);
    const ZONES: (&str, &str) = ("200 OK", r#"{"zones":[{"id":42,"name":"example.com"}],"meta":{}}"#);
    const NOTHING: (&str, &str) = ("404 Not Found", r#"{"error":{"code":"not_found","message":"not found","details":null}}"#);
    const RUNNING: (&str, &str) = ("201 Created", r#"{"action":{"id":7,"status":"running","error":null}}"#);
    const DONE: (&str, &str) = ("200 OK", r#"{"action":{"id":7,"status":"success","error":null}}"#);
    const LOCKED: (&str, &str) = ("423 Locked", r#"{"error":{"code":"locked","message":"busy","details":null}}"#);

    #[test]
    fn a_record_at_hetzner_comes_and_goes() {
        const REMOVE: &str = r#"POST /zones/42/rrsets/_acme-challenge.www/TXT/actions/remove_records {"records":[{"value":"\"abc\""}]}"#;
        let (added, left, asked) = change(DnsHost::Hetzner, "good", &[NO_ZONES, ZONES, NOTHING, LOCKED, RUNNING, DONE, RUNNING, DONE]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let set = "GET /zones/42/rrsets/_acme-challenge.www/TXT";
        let add = r#"POST /zones/42/rrsets/_acme-challenge.www/TXT/actions/add_records {"ttl":60,"records":[{"value":"\"abc\""}]}"#;
        let zones = ["GET /zones?name=www.example.com", "GET /zones?name=example.com"];
        assert_eq!(asked, [zones[0], zones[1], set, add, add, "GET /zones/actions/7", REMOVE, "GET /zones/actions/7"]);

        // Somebody else has a value there with a lifetime of its own, and the answer is lost: only our value goes.
        const OTHER: (&str, &str) = ("200 OK", r#"{"rrset":{"ttl":300,"records":[{"value":"\"other\""}]}}"#);
        const BOTH: (&str, &str) = ("200 OK", r#"{"rrset":{"ttl":300,"records":[{"value":"\"other\""},{"value":"\"abc\""}]}}"#);
        let (added, left, asked) = change(DnsHost::Hetzner, "lost", &[NO_ZONES, ZONES, OTHER, ("", ""), BOTH, DONE]);
        assert!(added.unwrap_err().starts_with("The record _acme-challenge.www.example.com could not be added. "));
        assert_eq!(left, Vec::<String>::new());
        assert!(asked[3].contains(r#" {"ttl":300,"records":["#), "{}", asked[3]);
        assert_eq!(asked[4..], [set, REMOVE]);

        // The change is taken on, but it fails. There is nothing to take away.
        const FAILED: (&str, &str) = ("200 OK", r#"{"action":{"id":7,"status":"error","error":{"code":"x","message":"No room"}}}"#);
        let (added, left, _) = change(DnsHost::Hetzner, "failed", &[ZONES, OTHER, RUNNING, FAILED, OTHER]);
        assert!(added.unwrap_err().ends_with("Hetzner has not made the change: No room"));
        assert_eq!(left, Vec::<String>::new());
    }

    #[test]
    fn a_pending_removal_is_not_confirmed() {
        const ANSWERS: [(&str, &str); crate::hosts::TRIES + 4] = {
            let mut list = [RUNNING; crate::hosts::TRIES + 4];
            list[0] = ZONES;
            list[1] = NOTHING;
            list[2] = DONE;
            list
        };
        let (added, left, _) = change(DnsHost::Hetzner, "pending", &ANSWERS);
        assert_eq!(added, Ok(()));
        assert_eq!(left.len(), 1);
        assert!(left[0].contains("_acme-challenge.www.example.com") && left[0].contains("Hetzner"), "{left:?}");
    }

    const DOMAIN: (&str, &str) = ("200 OK", r#"{"domain":{"name":"example.com","ttl":1800}}"#);
    const NO_DOMAIN: (&str, &str) = ("404 Not Found", r#"{"id":"not_found","message":"The resource you requested could not be found."}"#);

    #[test]
    fn a_record_at_digitalocean_comes_and_goes() {
        const MADE: (&str, &str) = ("201 Created", r#"{"domain_record":{"id":28448429,"type":"TXT","data":"abc"}}"#);
        const GONE: (&str, &str) = ("204 No Content", "");
        let (added, left, asked) = change(DnsHost::DigitalOcean, "good", &[NO_DOMAIN, DOMAIN, MADE, GONE]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let domains = ["GET /domains/www.example.com", "GET /domains/example.com"];
        let post = r#"POST /domains/example.com/records {"type":"TXT","name":"_acme-challenge.www","data":"abc","ttl":60}"#;
        assert_eq!(asked, [domains[0], domains[1], post, "DELETE /domains/example.com/records/28448429"]);

        const FOUND: (&str, &str) = ("200 OK", r#"{"domain_records":[{"id":7,"data":"other"},{"id":8,"data":"abc"}],"meta":{"total":2}}"#);
        let (added, left, asked) = change(DnsHost::DigitalOcean, "lost", &[NO_DOMAIN, DOMAIN, ("", ""), FOUND, GONE]);
        assert!(added.unwrap_err().starts_with("The record _acme-challenge.www.example.com could not be added. "));
        assert_eq!(left, Vec::<String>::new());
        let found = "GET /domains/example.com/records?type=TXT&name=_acme-challenge.www.example.com&per_page=200";
        assert_eq!(asked[3..], [found, "DELETE /domains/example.com/records/8"]);
    }

    #[test]
    fn a_refusal_of_the_others_is_told_without_the_token() {
        const HETZNER: (&str, &str) = ("403 Forbidden", r#"{"error":{"code":"forbidden","message":"No top-secret\nhere"}}"#);
        const OCEAN: (&str, &str) = ("403 Forbidden", r#"{"id":"forbidden","message":"No top-secret\nhere"}"#);
        let why = |host, name: &str, answers| change(host, name, answers).0.unwrap_err();
        let said = why(DnsHost::Hetzner, "closed", &[HETZNER]);
        assert!(said.contains("Hetzner refuses GET /zones?name=www.example.com (status 403): No ... here. Check the token in "), "{said}");
        let said = why(DnsHost::DigitalOcean, "closed", &[OCEAN]);
        assert!(
            said.contains("DigitalOcean refuses GET /domains/www.example.com (status 403): No ... here. Check the token in "),
            "{said}"
        );
        let said = why(DnsHost::Hetzner, "none", &[NO_ZONES, NO_ZONES]);
        assert!(said.ends_with("Hetzner has no zone for www.example.com that this token may read."), "{said}");
        let said = why(DnsHost::DigitalOcean, "none", &[NO_DOMAIN, NO_DOMAIN]);
        assert!(said.ends_with("DigitalOcean has no zone for www.example.com that this token may read."), "{said}");

        let (added, left, _) = change(DnsHost::Hetzner, "stays", &[ZONES, NOTHING, DONE, HETZNER]);
        assert_eq!((added, left.len()), (Ok(()), 1));
        assert!(left[0].contains("remove it if it is still there. Hetzner refuses POST "), "{}", left[0]);
    }
}
