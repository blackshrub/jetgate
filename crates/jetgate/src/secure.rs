//! Which certificate and which rules of TLS hold at which port.
use crate::{certificates::Troubles, clock};
use certificates::Answers;
use config::{
    model::{self, Config, Hosts},
    tree::At,
};
use protocols::http3::Handshake;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
    time::SystemTime,
};
use tls::rustls::{NamedGroup, pki_types::CertificateDer};
use tls::{Certificate, Clients, Connection, Identity, Rules, Site, Sites, Tls, Version};

/// A port that speaks TLS.
pub struct Port {
    pub tls: Tls,
    /// The number that each of its sites has in the configuration, and the rules of each.
    sites: Vec<usize>,
    rules: Vec<Arc<Rules>>,
    /// The numbers of the main blocks of those that HTTP/3 can serve.
    quic: HashSet<usize>,
}

/// All ports, and what is the same for them.
pub struct Ports {
    /// One place for each listener.
    ports: Vec<Option<Arc<Port>>>,
    /// Those of each site that somebody can ask for with TLS. Sites with the same rules share them.
    rules: HashMap<usize, Arc<Rules>>,
    /// The names of each site that its certificate does not have. Nothing as long as the server still waits for the certificate.
    lacks: Vec<RwLock<Option<Vec<String>>>>,
    /// What the server says when an issuer of certificates checks its names.
    pub answers: Arc<Answers>,
    /// What stands in the way of new certificates.
    pub troubles: Troubles,
    /// What the owner should know.
    pub notes: Vec<String>,
}

/// What is known about an encrypted connection.
#[derive(Clone)]
pub struct Secure {
    /// The rules of the site whose certificate the visitor has seen, at the time when it came.
    rules: Arc<Rules>,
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
        let mut kinds: Vec<Arc<Rules>> = Vec::new();
        let mut rules = HashMap::new();
        for target in config.listeners.iter().filter(|listener| listener.tls).flat_map(|listener| listener.hosts.all()) {
            let number = target.site;
            found.entry(number).or_insert_with(|| {
                let site = reader.site(&config.sites[number].tls, place);
                // Which protocols a site speaks says nothing about how strict it is.
                let own = Rules { protocols: Vec::new(), ..site.rules.clone() };
                let kind = kinds.iter().position(|known| **known == own).unwrap_or(kinds.len());
                if kind == kinds.len() {
                    kinds.push(Arc::new(own));
                }
                rules.insert(number, kinds[kind].clone());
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
                    let answers = answers.clone();
                    let tls = Tls::new(ready.answering(move |name| answers.name(name)));
                    let has_quic = sites.iter().enumerate().filter(|(place, _)| tls.has_quic(*place));
                    let quic = has_quic.map(|(_, &number)| config.sites[number].area.number).collect();
                    let rules = sites.iter().map(|number| rules[number].clone()).collect();
                    ports.push(Some(Arc::new(Port { tls, sites, rules, quic })));
                }
                Err((number, problem)) => {
                    reader.say(place(config.sites[sites[number]].tls.at), &problem);
                    ports.push(None);
                }
            }
        }
        for site in &config.sites {
            let model::Certificate::Automatic { names, files, .. } = &site.tls.certificate else { continue };
            let files: Vec<_> = files.iter().map(|(chain, key)| (base.join(chain), base.join(key))).collect();
            if files.is_empty() {
                continue;
            }
            if let Err(why) = certificates::check(&files, names, clock::since_1970() / 1000) {
                let then =
                    "jetgate orders a new one when it starts. Until that is here, visitors of these names get the site with http:// only.";
                reader.notes.push(format!("{}: {why} {then}", place(site.tls.at)));
            }
        }
        let is_waiting = |site: &model::Site| matches!(site.tls.certificate, model::Certificate::Automatic { .. });
        let lacks = config.sites.iter().map(|site| RwLock::new((!is_waiting(site)).then(Vec::new))).collect();
        if !reader.problems.is_empty() {
            return Err(reader.problems);
        }
        Ok(Self { ports, rules, lacks, answers, troubles: Troubles::default(), notes: reader.notes })
    }

    /// What a listener needs, if it speaks TLS.
    pub fn at(&self, listener: usize) -> Option<&Arc<Port>> {
        self.ports[listener].as_ref()
    }

    /// New visitors of a site get these certificates from now on, however they come. They lack these names.
    pub fn renew(&self, site: usize, certificates: &[Certificate], lacks: Vec<String>) {
        for port in self.ports.iter().flatten() {
            if let Some(place) = port.sites.iter().position(|&own| own == site) {
                port.tls.renew(place, certificates.to_vec());
            }
        }
        *self.lacks[site].write().unwrap_or_else(PoisonError::into_inner) = Some(lacks);
    }

    /// The certificates that new visitors of a site get, without those of their authorities.
    pub fn shown(&self, site: usize) -> Vec<CertificateDer<'static>> {
        let place = |port: &Arc<Port>| Some(port.tls.shown(port.sites.iter().position(|&own| own == site)?));
        self.ports.iter().flatten().find_map(place).unwrap_or_default()
    }

    /// Whether the site has a certificate for this name.
    pub fn covers(&self, site: usize, name: &[u8]) -> bool {
        let lacks = self.lacks[site].read().unwrap_or_else(PoisonError::into_inner);
        lacks.as_ref().is_some_and(|lacks| !lacks.iter().any(|lack| lack.as_bytes().eq_ignore_ascii_case(name)))
    }

    /// Whether somebody who was let in may also ask for this site. Its rules could be stricter, or could have become so.
    pub fn fits(&self, secure: &Secure, site: usize) -> bool {
        self.rules.get(&site).is_some_and(|rules| Arc::ptr_eq(rules, &secure.rules) || **rules == *secure.rules)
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
        !self.quic.is_empty()
    }

    /// Whether it can serve the site with this main block.
    pub fn serves_with_quic(&self, area: usize) -> bool {
        self.quic.contains(&area)
    }
}

impl Secure {
    /// The same for a visitor who speaks HTTP/3, which always has the newest TLS and asks nobody for a certificate.
    pub fn with_quic(handshake: Handshake, port: &Port) -> Self {
        Self {
            rules: port.rules[port.tls.quic_site(handshake.name.as_deref())].clone(),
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
            rules: port.rules[connection.site()].clone(),
            name: connection.server_name().map(Into::into),
            version: connection.version_name(),
            cipher: connection.cipher_name(),
            group: connection.group(),
            is_resumed: connection.is_resumed(),
            identity: connection.client_certificate().map(|certificate| Box::new(Identity::of(certificate).unwrap_or_default())),
        }
    }
}
