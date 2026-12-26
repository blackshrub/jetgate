//! Which certificate and which rules of TLS hold at which port.
use certificates::Answers;
use config::{
    model::{self, Config, Hosts},
    tree::At,
};
use protocols::http3::Handshake;
use std::{
    collections::HashMap,
    fmt::Write,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
    time::SystemTime,
};
use tls::rustls::NamedGroup;
use tls::{Certificate, Clients, Connection, Identity, Rules, Site, Sites, Tls, Version};

/// A port that speaks TLS.
pub struct Port {
    pub tls: Tls,
    /// The number that each of its sites has in the configuration, and that of its main block.
    sites: Vec<usize>,
    areas: Vec<usize>,
}

/// All ports, and what is the same for them.
pub struct Ports {
    /// One place for each listener.
    ports: Vec<Option<Arc<Port>>>,
    /// Sites with the same number have the same rules.
    rules: Vec<usize>,
    /// The names of each site that its certificate does not have. Nothing as long as the server still waits for the certificate.
    lacks: Vec<RwLock<Option<Vec<String>>>>,
    /// What the server says when an issuer of certificates checks its names.
    pub answers: Arc<Answers>,
    /// What the owner should know.
    pub notes: Vec<String>,
}

/// What is known about an encrypted connection.
#[derive(Clone)]
pub struct Secure {
    /// The site whose certificate the visitor has seen.
    pub site: usize,
    pub name: Option<Box<str>>,
    pub version: &'static str,
    pub cipher: &'static str,
    pub group: Option<NamedGroup>,
    pub is_resumed: bool,
    /// Who the visitor is, if it has shown a certificate.
    pub identity: Option<Box<Identity>>,
}

impl Ports {
    /// Reads all certificates. The problems come with the lines that name the files.
    pub fn new(config: &Config, base: &Path, place: &dyn Fn(At) -> String) -> Result<Self, String> {
        let mut reader = Reader { base, files: HashMap::new(), problems: String::new(), notes: Vec::new() };
        let mut found: HashMap<usize, Site> = HashMap::new();
        let mut kinds: Vec<Rules> = Vec::new();
        let mut rules = vec![0; config.sites.len()];
        for target in config.listeners.iter().filter(|listener| listener.tls).flat_map(|listener| listener.hosts.all()) {
            let number = target.site;
            found.entry(number).or_insert_with(|| {
                let site = reader.site(&config.sites[number].tls, place);
                // Which protocols a site speaks says nothing about how strict it is.
                let own = Rules { protocols: Vec::new(), ..site.rules.clone() };
                rules[number] = kinds.iter().position(|known| *known == own).unwrap_or(kinds.len());
                if rules[number] == kinds.len() {
                    kinds.push(own);
                }
                site
            });
        }
        let mut ports: Vec<Option<Arc<Port>>> = Vec::new();
        let answers = Arc::<Answers>::default();
        for (number, listener) in config.listeners.iter().enumerate() {
            let hosts = &listener.hosts;
            let Some(first) = hosts.any().filter(|_| listener.tls && reader.problems.is_empty()) else {
                ports.push(None);
                continue;
            };
            // Most sites listen at an address of each kind. Both then share all there is.
            let same = config.listeners[..number].iter().zip(&ports).find(|(other, port)| port.is_some() && other.hosts == *hosts);
            if let Some((_, port)) = same {
                ports.push(port.clone());
                continue;
            }
            let mut sites = vec![first.site];
            let mut places = HashMap::from([(first.site, 0)]);
            for target in hosts.all() {
                places.entry(target.site).or_insert_with(|| {
                    sites.push(target.site);
                    sites.len() - 1
                });
            }
            let list = sites.iter().map(|number| found[number].clone()).collect();
            let by_name = finder(hosts.clone(), places);
            match Sites::new(list, by_name) {
                Ok(ready) => {
                    let areas = sites.iter().map(|&number| config.sites[number].area.number).collect();
                    let answers = answers.clone();
                    let tls = Tls::new(ready.answering(move |name| answers.name(name)));
                    ports.push(Some(Arc::new(Port { tls, sites, areas })));
                }
                Err((number, problem)) => {
                    reader.say(place(config.sites[sites[number]].tls.at), &problem);
                    ports.push(None);
                }
            }
        }
        let is_waiting = |site: &model::Site| matches!(site.tls.certificate, model::Certificate::Automatic { .. });
        let lacks = config.sites.iter().map(|site| RwLock::new((!is_waiting(site)).then(Vec::new))).collect();
        if reader.problems.is_empty() { Ok(Self { ports, rules, lacks, answers, notes: reader.notes }) } else { Err(reader.problems) }
    }

    /// What a listener needs, if it speaks TLS.
    pub fn at(&self, listener: usize) -> Option<&Arc<Port>> {
        self.ports[listener].as_ref()
    }

    /// New visitors of a site get this certificate from now on, however they come. It lacks these names.
    pub fn renew(&self, site: usize, certificate: &Certificate, lacks: Vec<String>) {
        for port in self.ports.iter().flatten() {
            if let Some(place) = port.sites.iter().position(|&own| own == site) {
                port.tls.renew(place, vec![certificate.clone()]);
            }
        }
        *self.lacks[site].write().unwrap_or_else(PoisonError::into_inner) = Some(lacks);
    }

    /// Whether the site has a certificate for this name.
    pub fn covers(&self, site: usize, name: &[u8]) -> bool {
        let lacks = self.lacks[site].read().unwrap_or_else(PoisonError::into_inner);
        lacks.as_ref().is_some_and(|lacks| !lacks.iter().any(|lack| lack.as_bytes().eq_ignore_ascii_case(name)))
    }

    /// Whether somebody who was let in at one site may also ask for the other one. The rules of the second could be stricter.
    pub fn fits(&self, one: usize, other: usize) -> bool {
        self.rules[one] == self.rules[other]
    }
}

fn finder(hosts: Hosts, places: HashMap<usize, usize>) -> impl Fn(&str) -> Option<usize> + Send + Sync {
    move |name| places.get(&hosts.find(name)?.site).copied()
}

/// Reads files. Each is read once, however many sites use it.
struct Reader<'a> {
    base: &'a Path,
    files: HashMap<(&'a PathBuf, &'a PathBuf), Option<Certificate>>,
    problems: String,
    notes: Vec<String>,
}

impl<'a> Reader<'a> {
    fn say(&mut self, place: String, problem: &tls::Problem) {
        let _ = writeln!(self.problems, "{place}: {problem}");
    }

    fn site(&mut self, tls: &'a model::Tls, place: &dyn Fn(At) -> String) -> Site {
        let mut certificates = Vec::new();
        if let model::Certificate::Files(files) = &tls.certificate {
            for (chain, key) in files {
                let known = match self.files.get(&(chain, key)) {
                    Some(known) => known.clone(),
                    None => {
                        let read = Certificate::from_files(&self.base.join(chain), &self.base.join(key));
                        let read = read.map_err(|problem| self.say(place(tls.at), &problem)).ok();
                        if let Some(warning) = read.as_ref().and_then(|read| read.warning(SystemTime::now())) {
                            self.notes.push(format!("{}: {warning}", place(tls.at)));
                        }
                        self.files.insert((chain, key), read.clone());
                        read
                    }
                };
                certificates.extend(known);
            }
        }
        let clients = match &tls.clients {
            None => Clients::NotAsked,
            Some((path, is_needed)) => match tls::authorities(&self.base.join(path)) {
                Ok(roots) if *is_needed => Clients::Required(roots),
                Ok(roots) => Clients::Optional(roots),
                Err(problem) => {
                    self.say(place(tls.at), &problem);
                    Clients::NotAsked
                }
            },
        };
        let version = |version| if version == model::Version::V12 { Version::Tls12 } else { Version::Tls13 };
        let (oldest, newest, ciphers) = (version(tls.oldest), version(tls.newest), tls.ciphers.clone());
        let protocols = ["h3", "h2", "http/1.1"].into_iter().filter(|&protocol| tls.http3 || protocol != "h3").map(str::to_owned).collect();
        Site { certificates, rules: Rules { oldest, newest, ciphers, quantum_safe: tls.quantum_safe, clients, protocols } }
    }
}

impl Port {
    /// Whether HTTP/3 can serve any of its sites.
    pub fn has_quic(&self) -> bool {
        (0..self.sites.len()).any(|site| self.tls.has_quic(site))
    }

    /// Whether it can serve the site with this main block.
    pub fn serves_with_quic(&self, area: usize) -> bool {
        self.areas.iter().position(|&own| own == area).is_some_and(|site| self.tls.has_quic(site))
    }
}

impl Secure {
    /// The same for a visitor who speaks HTTP/3, which always has the newest TLS and asks nobody for a certificate.
    pub fn with_quic(handshake: Handshake, port: &Port) -> Self {
        Self {
            site: port.sites[port.tls.quic_site(handshake.name.as_deref())],
            name: handshake.name,
            version: "TLSv1.3",
            cipher: handshake.cipher.map_or("", tls::cipher_name),
            group: handshake.group,
            is_resumed: handshake.is_resumed,
            identity: None,
        }
    }

    pub fn new(connection: &Connection, port: &Port) -> Self {
        Self {
            site: port.sites[connection.site()],
            name: connection.server_name().map(Into::into),
            version: connection.version_name(),
            cipher: connection.cipher_name(),
            group: connection.group(),
            is_resumed: connection.is_resumed(),
            identity: connection.client_certificate().map(|certificate| Box::new(Identity::of(certificate).unwrap_or_default())),
        }
    }
}
