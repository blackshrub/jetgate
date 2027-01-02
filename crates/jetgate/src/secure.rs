//! Which certificate and which rules of TLS hold at which port.
use crate::{
    certificates::{Stamp, Troubles, stamp},
    clock,
    runtime::here,
    setup::blocks,
};
use certificates::Answers;
use config::{
    model::{self, Config, Listener},
    tree::At,
};
use protocols::http3::Found;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
    time::SystemTime,
};
use tls::rustls::{
    NamedGroup,
    pki_types::{CertificateDer, CertificateRevocationListDer},
};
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
    /// Those who ask applications with the help of files: for what is shown to them, one for each check. Nothing when a file was wrong.
    pub clients: HashMap<Option<model::Pair>, Checks>,
    /// The files that were read, except those with the certificates of sites, and how each of them was just before.
    pub read: Vec<(PathBuf, Option<Stamp>)>,
    /// The lists of revoked certificates in these files.
    pub lists: Vec<List>,
    /// The files that this server goes on without, those that only work together in one place.
    missing: RwLock<HashSet<Vec<PathBuf>>>,
    /// The sites that let nobody in, because the files that say who may come are no good.
    closed: HashSet<usize>,
}

/// Lists of revoked certificates in a file, by the one that ends first.
#[derive(Clone)]
pub struct List {
    path: PathBuf,
    begin: u64,
    end: u64,
}

impl List {
    /// What the owner should know about the time that is left.
    pub fn note(&self) -> Option<String> {
        self.note_at(clock::since_1970() / 1000)
    }

    fn note_at(&self, now: u64) -> Option<String> {
        let (path, date) = (self.path.display(), clock::date(self.end));
        // Authorities write the next list long before this.
        let last_part = (self.end.saturating_sub(self.begin) / 10).min(7 * 86_400);
        if now >= self.end {
            Some(format!(
                "A list of revoked certificates in {path} ended on {date}, so no certificate of its authority is good. Put the next list there."
            ))
        } else if now >= self.end - last_part {
            Some(format!(
                "A list of revoked certificates in {path} ends on {date}. From then on, no certificate of its authority is good. Put the next list there before."
            ))
        } else {
            None
        }
    }
}

type Checks = HashMap<model::Checked, Option<tls::Client>>;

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
    /// Reads all certificates. The problems come with the lines that name the files. Files that are no good stop a running server from
    /// taking this over, and a strict start. Any other start goes on without them, as long as a site is left, and so does the server
    /// that has started like that: `before` is what it has until now.
    pub fn new(config: &Config, base: &Path, place: &dyn Fn(At) -> String, before: Option<&Self>, is_strict: bool) -> Result<Self, String> {
        let known = before.map(|before| before.missing.read().unwrap_or_else(PoisonError::into_inner).clone());
        let mut reader = Reader {
            base,
            files: HashMap::new(),
            read: Vec::new(),
            lists: Vec::new(),
            problems: String::new(),
            notes: Vec::new(),
            known,
            is_strict,
            missing: HashSet::new(),
            lacking: Vec::new(),
        };
        let mut closed = HashSet::new();
        let mut found: HashMap<usize, Site> = HashMap::new();
        let mut kinds: Vec<Arc<Rules>> = Vec::new();
        let mut rules = HashMap::new();
        for number in config.listeners.iter().flat_map(|listener| ending_at(config, listener)) {
            let Some(tls) = config.tls(number) else { continue };
            found.entry(number).or_insert_with(|| {
                let (mut site, is_closed) = reader.site(tls, place);
                closed.extend(is_closed.then_some(number));
                // What is sent on has a protocol of its own, which jetgate does not know.
                if number >= config.sites.len() {
                    site.rules.protocols.clear();
                }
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
        let mut clients = HashMap::<_, Checks>::new();
        for (_, area) in blocks(config) {
            let (how, shown) = (area.settings.checked(), &area.settings.app_identity);
            let has_file = shown.is_some() || matches!(how, model::Checked::ByFile(..));
            if !has_file || clients.get(shown).is_some_and(|known| known.contains_key(how)) {
                continue;
            }
            let mut client = match how {
                model::Checked::No => Some(tls::Client::any()),
                model::Checked::ByKnown => Some(tls::Client::known()),
                model::Checked::ByFile(roots, lists) => {
                    let read = reader.authorities(roots, lists.as_ref(), &|| place(area.at));
                    let client = read.and_then(|(roots, lists)| tls::Client::trusting(roots, lists));
                    let files = [Some(roots), lists.as_ref()];
                    client.map_err(|problem| reader.lack(files, &|| place(area.at), &problem, NO_CONNECTION)).ok()
                }
            };
            if let Some(pair) = shown {
                [Some(&pair.chain), Some(&pair.key), pair.password.as_ref()].into_iter().flatten().for_each(|path| _ = reader.path(path));
                let own = reader.certificate(pair, &|| place(area.at), NO_CONNECTION);
                client = client.zip(own).map(|(client, own)| client.showing(&own));
            }
            clients.entry(shown.clone()).or_default().insert(how.clone(), client);
        }
        let mut ports: Vec<Option<Arc<Port>>> = Vec::new();
        let answers = Arc::<Answers>::default();
        for (number, listener) in config.listeners.iter().enumerate() {
            let sites = ending_at(config, listener);
            if sites.is_empty() || !reader.problems.is_empty() {
                ports.push(None);
                continue;
            }
            // Most sites listen at an address of each kind. Both then share all there is.
            let is_same = |other: &Listener| other.hosts == listener.hosts && other.streams == listener.streams;
            let same = config.listeners[..number].iter().zip(&ports).find(|(other, port)| port.is_some() && is_same(other));
            if let Some((_, port)) = same {
                ports.push(port.clone());
                continue;
            }
            let list = sites.iter().map(|number| found[number].clone()).collect();
            let places = sites.iter().enumerate().map(|(place, &number)| (number, place)).collect();
            match Sites::new(list, finder(listener.clone(), config.sites.len(), places)) {
                Ok(ready) => {
                    let answers = answers.clone();
                    let tls = Tls::new(ready.answering(move |name| answers.name(name)));
                    let has_quic = sites.iter().enumerate().filter(|(place, _)| tls.has_quic(*place));
                    let quic = has_quic.filter_map(|(_, &number)| Some(config.sites.get(number)?.area.number)).collect();
                    let rules = sites.iter().map(|number| rules[number].clone()).collect();
                    ports.push(Some(Arc::new(Port { tls, sites, rules, quic })));
                }
                Err((number, problem)) => {
                    reader.say(place(config.tls(sites[number]).map_or_else(At::default, |tls| tls.at)), &problem);
                    ports.push(None);
                }
            }
        }
        for (number, tls) in config.all_tls() {
            let model::Certificate::Automatic { names, files, .. } = &tls.certificate else { continue };
            let sent_on = number.checked_sub(config.sites.len()).map(|number| &config.streams[number]);
            if let Some(stream) = sent_on.filter(|_| !config.listeners.iter().any(is_for_proof)) {
                let why = "the certificate cannot come, because the proof for it is looked for at port 80 or 443, and nobody listens there";
                let fix = format!("Write a line \"http://{} respond 404\" beside this site, and jetgate opens port 80", names[0]);
                reader.notes.push(format!("{}: {why}. {fix}.", place(stream.at)));
            }
            let files = files.iter().map(|pair| pair.below(base)).map(|pair| (pair.chain, pair.key, pair.password));
            let files: Vec<_> = files.collect();
            if files.is_empty() {
                continue;
            }
            if let Err(why) = certificates::check(&files, names, clock::since_1970() / 1000) {
                let visitors = match config.sites.get(number) {
                    Some(_) => "visitors of these names get the site with http:// only",
                    None => "nobody gets in with these names",
                };
                let then = format!("jetgate orders a new one when it starts. Until that is here, {visitors}.");
                reader.notes.push(format!("{}: {why} {then}", place(tls.at)));
            }
        }
        let is_waiting =
            |tls: &model::Tls| matches!(tls.certificate, model::Certificate::Automatic { .. } | model::Certificate::Local { .. });
        let all = (0..config.sites.len() + config.streams.len()).map(|number| (number, config.tls(number)));
        // Visitors of a closed site hear that with https:// too, and do not get it without.
        let lacks = all.map(|(number, tls)| RwLock::new((closed.contains(&number) || !tls.is_some_and(is_waiting)).then(Vec::new)));
        let lacks = lacks.collect();
        // Somebody who starts a server for these sites alone should not look for the reason later.
        let is_shut = |(number, site): (&usize, &Site)| {
            closed.contains(number) || site.certificates.is_empty() && !config.tls(*number).is_some_and(is_waiting)
        };
        if before.is_none() && found.len() == config.sites.len() + config.streams.len() && found.iter().all(is_shut) {
            reader.problems.extend(reader.lacking.iter().map(|(problem, _)| format!("{problem}\n")));
        }
        if !reader.problems.is_empty() {
            return Err(reader.problems);
        }
        let Reader { read, lists, mut notes, missing, lacking, .. } = reader;
        notes.extend(lacking.into_iter().map(|(problem, then)| format!("{problem} {then}")));
        let (troubles, missing) = (Troubles::default(), RwLock::new(missing));
        Ok(Self { clients, ports, rules, lacks, answers, troubles, notes, read, lists, missing, closed })
    }

    /// What a listener needs, if it speaks TLS.
    pub fn at(&self, listener: usize) -> Option<&Arc<Port>> {
        self.ports[listener].as_ref()
    }

    /// New visitors of a site get these certificates from now on, however they come. They lack these names.
    pub fn renew(&self, site: usize, certificates: &[Certificate], lacks: Vec<String>) {
        if self.closed.contains(&site) {
            return;
        }
        for port in self.ports.iter().flatten() {
            if let Some(place) = port.sites.iter().position(|&own| own == site) {
                port.tls.renew(place, certificates.to_vec());
            }
        }
        *self.lacks[site].write().unwrap_or_else(PoisonError::into_inner) = Some(lacks);
    }

    fn serving(&self, site: usize) -> Option<(&Tls, usize)> {
        self.ports.iter().flatten().find_map(|port| Some((&port.tls, port.sites.iter().position(|&own| own == site)?)))
    }

    /// Whether somebody looks after the certificates of this site in its files. Nobody does without a port for TLS, or for a closed site.
    pub fn is_open(&self, site: usize) -> bool {
        !self.closed.contains(&site) && self.serving(site).is_some()
    }

    /// These files are good now.
    pub fn found(&self, pair: &model::Pair) {
        self.missing.write().unwrap_or_else(PoisonError::into_inner).remove(&together(pair));
    }

    /// Whether the server goes on without this file.
    pub fn lacks_file(&self, path: &Path) -> bool {
        self.missing.read().unwrap_or_else(PoisonError::into_inner).iter().flatten().any(|missing| missing == path)
    }

    /// Whether visitors already receive these complete chains.
    pub fn shows(&self, site: usize, certificates: &[Certificate]) -> bool {
        self.serving(site).is_some_and(|(tls, place)| tls.shows(place, certificates))
    }

    /// The certificates that new visitors of a site get, without those of their authorities.
    pub fn shown(&self, site: usize) -> Vec<CertificateDer<'static>> {
        self.serving(site).map(|(tls, place)| tls.shown(place)).unwrap_or_default()
    }

    /// Whether the site has a certificate for this name.
    pub fn covers(&self, site: usize, name: &[u8]) -> bool {
        let lacks = self.lacks[site].read().unwrap_or_else(PoisonError::into_inner);
        lacks.as_ref().is_some_and(|lacks| !lacks.iter().any(|lack| lack.as_bytes().eq_ignore_ascii_case(name)))
    }

    /// What would be known about a visitor who has come over TLS to this site, for a request that is only tried.
    pub fn tried(&self, site: usize) -> Option<Secure> {
        let rules = self.rules.get(&site)?.clone();
        let (version, cipher) = ("TLSv1.3", "TLS_AES_128_GCM_SHA256");
        Some(Secure { rules, name: None, version, cipher, group: None, is_resumed: false, identity: None })
    }

    /// Whether somebody who was let in may also ask for this site. Its rules could be stricter, or could have become so.
    pub fn fits(&self, secure: &Secure, site: usize) -> bool {
        !self.closed.contains(&site)
            && self.rules.get(&site).is_some_and(|rules| Arc::ptr_eq(rules, &secure.rules) || **rules == *secure.rules)
    }
}

/// Whether those who give out certificates find the proof here that a name belongs to this server.
fn is_for_proof(listener: &Listener) -> bool {
    match listener.address {
        model::Address::Ip(_, 80) => !listener.tls && listener.hosts.any().is_some(),
        model::Address::Ip(_, 443) => listener.tls,
        _ => false,
    }
}

/// The numbers of all whose TLS ends at a port, each once. The first one speaks for the port as long as nobody has said a name.
fn ending_at(config: &Config, listener: &Listener) -> Vec<usize> {
    if !listener.tls {
        return Vec::new();
    }
    let (hosts, streams) = (&listener.hosts, &listener.streams);
    let websites = hosts.any().into_iter().chain(hosts.all()).map(|target| target.site);
    let sent_on = |number: &usize| config.sites.len() + number;
    let named = streams.exact.values().chain(streams.ends.iter().map(|(_, number)| number));
    let mut known = HashSet::new();
    let all = streams.other.iter().map(sent_on).chain(websites).chain(named.map(sent_on));
    all.filter(|&number| config.tls(number).is_some() && known.insert(number)).collect()
}

/// Finds the place of a site in its port. It asks as `tcp::sort` does, so that nobody gets the certificate of one and the application
/// of another.
fn finder(listener: Listener, websites: usize, places: HashMap<usize, usize>) -> impl Fn(&str) -> Option<usize> + Send + Sync {
    move |name| {
        let sent_on = listener.stream(Some(name)).and_then(|number| places.get(&(websites + number)));
        sent_on.or_else(|| places.get(&listener.hosts.find(name)?.site)).copied()
    }
}

/// What follows from files that are no good, for the certificate of a site, for all of a site, and for an application.
const NOT_SHOWN: &str = "Until that is right, visitors do not get this certificate, and a site without another one lets nobody in.";
const NOBODY_COMES: &str = "Until that is right, nobody gets in here.";
const NO_CONNECTION: &str = "Until that is right, there is no connection to this application.";

fn together(pair: &model::Pair) -> Vec<PathBuf> {
    [Some(&pair.chain), Some(&pair.key), pair.password.as_ref()].into_iter().flatten().cloned().collect()
}

/// Reads files. Each is read once, however many sites use it.
struct Reader<'a> {
    base: &'a Path,
    files: HashMap<&'a model::Pair, Option<Certificate>>,
    read: Vec<(PathBuf, Option<Stamp>)>,
    lists: Vec<List>,
    problems: String,
    notes: Vec<String>,
    /// What a running server goes on without until now.
    known: Option<HashSet<Vec<PathBuf>>>,
    is_strict: bool,
    missing: HashSet<Vec<PathBuf>>,
    /// Why, and what follows from that.
    lacking: Vec<(String, &'static str)>,
}

type Authorities = (Vec<CertificateDer<'static>>, Vec<CertificateRevocationListDer<'static>>);

impl<'a> Reader<'a> {
    fn say(&mut self, place: String, problem: &tls::Problem) {
        let _ = writeln!(self.problems, "{place}: {problem}");
    }

    /// Says that files are no good, and whether that is the end or something is missing from now on. `then` is what follows from that.
    fn lack<'f>(
        &mut self,
        files: impl IntoIterator<Item = Option<&'f PathBuf>>,
        place: &dyn Fn() -> String,
        problem: &tls::Problem,
        then: &'static str,
    ) {
        let files: Vec<_> = files.into_iter().flatten().map(|path| self.base.join(path)).collect();
        if self.is_strict || self.known.as_ref().is_some_and(|known| !known.contains(&files)) {
            return self.say(place(), problem);
        }
        self.lacking.push((format!("{}: {problem}", place()), then));
        self.missing.insert(files);
    }

    /// The path of a file that is read next. When it is another one later, somebody notices.
    fn path(&mut self, path: &Path) -> PathBuf {
        let path = self.base.join(path);
        if !self.read.iter().any(|(known, _)| *known == path) {
            self.read.push((path.clone(), stamp(&path)));
        }
        path
    }

    /// The certificates of authorities, and the lists of those that they have taken back.
    fn authorities(&mut self, roots: &Path, lists: Option<&PathBuf>, place: &dyn Fn() -> String) -> Result<Authorities, tls::Problem> {
        let roots = tls::authorities(&self.path(roots))?;
        let Some(path) = lists.map(|path| self.path(path)) else { return Ok((roots, Vec::new())) };
        let lists = tls::revoked(&path, &roots)?;
        if let Some((begin, end)) = tls::time_of(&lists).filter(|_| !self.lists.iter().any(|known| known.path == path)) {
            let list = List { path, begin, end };
            self.notes.extend(list.note().map(|note| format!("{}: {note}", place())));
            self.lists.push(list);
        }
        Ok((roots, lists))
    }

    fn certificate(&mut self, pair: &'a model::Pair, place: &dyn Fn() -> String, then: &'static str) -> Option<Certificate> {
        if let Some(known) = self.files.get(pair) {
            return known.clone();
        }
        let files = pair.below(self.base);
        let read = Certificate::from_files(&files.chain, &files.key, files.password.as_deref());
        let read =
            read.map_err(|problem| self.lack([Some(&pair.chain), Some(&pair.key), pair.password.as_ref()], place, &problem, then)).ok();
        if let Some(warning) = read.as_ref().and_then(|read| read.warning(SystemTime::now())) {
            self.notes.push(format!("{}: {warning}", place()));
        }
        self.files.insert(pair, read.clone());
        read
    }

    /// What a site needs, and whether it stays closed, because nobody can say who may come.
    fn site(&mut self, tls: &'a model::Tls, place: &dyn Fn(At) -> String) -> (Site, bool) {
        let mut certificates = Vec::new();
        if let model::Certificate::Files(files) = &tls.certificate {
            for pair in files {
                certificates.extend(self.certificate(pair, &|| place(tls.at), NOT_SHOWN));
            }
        }
        let (mut revoked, mut is_closed) = (Vec::new(), false);
        let clients = match &tls.clients {
            None => Clients::NotAsked,
            Some((path, is_needed)) => {
                let read = self.authorities(path, tls.revoked.as_ref(), &|| place(tls.at)).and_then(|(roots, lists)| {
                    let clients = if *is_needed { Clients::Required(roots) } else { Clients::Optional(roots) };
                    clients.check(&lists).map(|()| (clients, lists))
                });
                read.map_or_else(
                    |problem| {
                        self.lack([Some(path), tls.revoked.as_ref()], &|| place(tls.at), &problem, NOBODY_COMES);
                        (certificates, is_closed) = (Vec::new(), true);
                        Clients::NotAsked
                    },
                    |(clients, lists)| {
                        revoked = lists;
                        clients
                    },
                )
            }
        };
        let version = |version| if version == model::Version::V12 { Version::Tls12 } else { Version::Tls13 };
        let (oldest, newest, ciphers) = (version(tls.oldest), version(tls.newest), tls.ciphers.clone());
        let protocols = ["h3", "h2", "http/1.1"].into_iter().filter(|&protocol| tls.http3 || protocol != "h3").map(str::to_owned).collect();
        let rules = Rules { oldest, newest, ciphers, quantum_safe: tls.quantum_safe, clients, revoked, protocols };
        (Site { certificates, rules }, is_closed)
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
    /// Whether the certificate that the visitor has shown has ended since. Nobody who comes now gets in with it.
    pub fn has_ended(&self) -> bool {
        self.identity.as_ref().and_then(|shown| shown.until).is_some_and(|until| here().second() > until)
    }

    /// The same for a visitor who speaks HTTP/3, which always has the newest TLS and asks nobody for a certificate.
    pub fn with_quic(found: Found, port: &Port) -> Self {
        Self {
            rules: port.rules[port.tls.quic_site(found.name.as_deref())].clone(),
            name: found.name,
            version: "TLSv1.3",
            cipher: found.suite.map_or("", |suite| tls::cipher_name((suite as u16).into())),
            group: found.group.map(|group| (group as u16).into()),
            is_resumed: found.is_resumed,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_revoked_certificates_is_named_before_it_ends() {
        const DAY: u64 = 86_400;
        // A list for a year is named a week before its end, and one for a day some hours before.
        for (length, left) in [(365 * DAY, 7 * DAY), (30 * DAY, 3 * DAY), (DAY, DAY / 10)] {
            let list = List { path: "/etc/ssl/revoked.pem".into(), begin: DAY, end: DAY + length };
            let said = |left| list.note_at(list.end - left);
            assert_eq!(said(left + 1), None);
            assert!(said(left).is_some_and(|note| note.contains("/etc/ssl/revoked.pem ends on ")));
            assert!(said(0).is_some_and(|note| note.contains("/etc/ssl/revoked.pem ended on ")));
        }
    }
}
