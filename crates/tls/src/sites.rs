use crate::certificate::{Certificate, Problem};
use crate::connection::Connection;
use rustls::compress::CompressionCache;
use rustls::crypto::aws_lc_rs::{ALL_CIPHER_SUITES, Ticketer, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, NoServerSessionStorage, ProducesTickets, ResolvesServerCert, ServerConfig, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, RootCertStore, SupportedCipherSuite};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

const CHALLENGE: &str = "acme-tls/1";

/// The groups that browsers send a key for. The first one also holds against a quantum computer of the future.
/// P-384 is left out on purpose: rustls ranks it above X25519 without a look at the keys that were sent, so browsers
/// without the first group would need a second round trip.
const GROUPS: [&dyn SupportedKxGroup; 3] = [kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    Tls12,
    Tls13,
}

/// Whether a site asks its visitors for a certificate, and which authorities may have issued it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Clients {
    #[default]
    NotAsked,
    /// A visitor may come without one. A wrong one still ends the handshake.
    Optional(Vec<CertificateDer<'static>>),
    Required(Vec<CertificateDer<'static>>),
}

/// What may differ from site to site besides the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub oldest: Version,
    pub newest: Version,
    /// IANA names such as `TLS_AES_128_GCM_SHA256`. A TLS version without a cipher in the list keeps all of its own.
    pub ciphers: Vec<String>,
    pub clients: Clients,
    /// The protocols for ALPN, the most wanted first.
    pub protocols: Vec<String>,
}

impl Default for Rules {
    fn default() -> Self {
        let protocols = vec!["h2".into(), "http/1.1".into()];
        Self { oldest: Version::Tls12, newest: Version::Tls13, ciphers: Vec::new(), clients: Clients::NotAsked, protocols }
    }
}

#[derive(Debug, Clone)]
pub struct Site {
    /// `example.com`, or `*.example.com` for all names below it.
    pub names: Vec<String>,
    /// One is enough. With more, such as P-256 and RSA, the first that the visitor can check is used.
    pub certificates: Vec<Certificate>,
    pub rules: Rules,
}

/// All sites of the server, ready for use. The first one also answers visitors that name no site or an unknown one.
#[derive(Debug)]
pub struct Sites {
    lookup: Arc<Lookup>,
    configs: Vec<Arc<ServerConfig>>,
    quic: Arc<ServerConfig>,
}

impl Sites {
    pub fn new(sites: Vec<Site>) -> Result<Self, Problem> {
        if sites.is_empty() {
            return Err(Problem::new("There is no site with a certificate", "Add a certificate and its key to a site"));
        }
        let mut lookup = Lookup::default();
        let mut rules: Vec<Rules> = Vec::new();
        for site in sites {
            if site.certificates.is_empty() {
                let name = site.names.first().map_or("without a name", String::as_str);
                return Err(Problem::new(format!("The site {name} has no certificate"), "Add a certificate and its key"));
            }
            for name in &site.names {
                let name = name.to_ascii_lowercase();
                let index = lookup.sites.len();
                match name.strip_prefix("*.") {
                    Some(parent) => lookup.stars.entry(parent.into()).or_insert(index),
                    None => lookup.names.entry(name).or_insert(index),
                };
            }
            let quic = fits_quic(&site.rules)?;
            let config = rules.iter().position(|known| *known == site.rules).unwrap_or_else(|| {
                rules.push(site.rules);
                rules.len() - 1
            });
            lookup.sites.push(Entry { keys: site.certificates.into_iter().map(|certificate| certificate.key).collect(), config, quic });
        }
        let lookup = Arc::new(lookup);
        // Every certificate is compressed once per method, brotli and zlib.
        let compressed = Arc::new(CompressionCache::new(2 * lookup.sites.iter().map(|site| site.keys.len()).sum::<usize>()));
        let build = |rules: &Rules, quic| build(rules, Resolver { lookup: lookup.clone(), quic }, &compressed);
        let configs = rules.iter().map(|rules| build(rules, false)).collect::<Result<_, _>>()?;
        let quic = build(&Rules { oldest: Version::Tls13, protocols: vec!["h3".into()], ..Rules::default() }, true)?;
        Ok(Self { lookup, configs, quic })
    }
}

/// HTTP/3 has one configuration for all sites. A site with stricter rules must not be reachable through it.
fn fits_quic(rules: &Rules) -> Result<bool, Problem> {
    let own = ciphers(&rules.ciphers)?;
    let all = ALL_CIPHER_SUITES.iter().filter(|suite| suite.tls13().is_some()).all(|suite| own.contains(suite));
    Ok(all && rules.newest == Version::Tls13 && rules.clients == Clients::NotAsked)
}

fn build(rules: &Rules, resolver: Resolver, compressed: &Arc<CompressionCache>) -> Result<Arc<ServerConfig>, Problem> {
    let provider = CryptoProvider { cipher_suites: ciphers(&rules.ciphers)?, kx_groups: GROUPS.to_vec(), ..default_provider() };
    let provider = Arc::new(provider);
    let versions: &[_] = match (rules.oldest, rules.newest) {
        (Version::Tls12, Version::Tls12) => &[&TLS12],
        (Version::Tls12, Version::Tls13) => &[&TLS13, &TLS12],
        (Version::Tls13, Version::Tls13) => &[&TLS13],
        (Version::Tls13, Version::Tls12) => {
            return Err(Problem::new("The oldest TLS version is above the newest", "Exchange the two, or leave them away for 1.2 to 1.3"));
        }
    };
    let internal = |error: rustls::Error| Problem::new(format!("TLS cannot start: {error}"), "Report this as a fault of the server");
    let verifier = match &rules.clients {
        Clients::NotAsked => WebPkiClientVerifier::no_client_auth(),
        Clients::Optional(roots) | Clients::Required(roots) => {
            let mut store = RootCertStore::empty();
            store.add_parsable_certificates(roots.iter().cloned());
            let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider.clone());
            if matches!(rules.clients, Clients::Optional(_)) {
                builder = builder.allow_unauthenticated();
            }
            builder.build().map_err(|_| {
                let cure = "Give the file with the certificates of the authorities that issue them";
                Problem::new("No authority for the certificates of visitors can be read", cure)
            })?
        }
    };
    let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).map_err(internal)?;
    let mut config = builder.with_client_cert_verifier(verifier).with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = rules.protocols.iter().map(|protocol| protocol.clone().into_bytes()).collect();
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.ticketer = ticketer(&rules.clients).map_err(internal)?;
    config.send_tls13_tickets = 1;
    config.cert_compression_cache = compressed.clone();
    // Only a permission for `Connection::into_kernel`. Nothing changes for the visitor.
    config.enable_secret_extraction = true;
    Ok(Arc::new(config))
}

fn ciphers(names: &[String]) -> Result<Vec<SupportedCipherSuite>, Problem> {
    // rustls has its own prefix for the ciphers of TLS 1.3.
    let name = |suite: &SupportedCipherSuite| format!("{:?}", suite.suite()).replace("TLS13_", "TLS_");
    let all = default_provider().cipher_suites;
    if let Some(unknown) = names.iter().find(|wanted| !all.iter().any(|suite| name(suite) == **wanted)) {
        let known = all.iter().map(name).collect::<Vec<_>>().join(", ");
        return Err(Problem::new(format!("The cipher {unknown} is unknown or no longer safe"), format!("Choose from {known}")));
    }
    let listed = |suite: &SupportedCipherSuite| names.contains(&name(suite));
    let restricted = |version| all.iter().any(|suite| suite.version().version == version && listed(suite));
    let (old, new) = (restricted(ProtocolVersion::TLSv1_2), restricted(ProtocolVersion::TLSv1_3));
    let keep = |suite: &SupportedCipherSuite| listed(suite) || !if suite.tls13().is_some() { new } else { old };
    Ok(all.iter().copied().filter(keep).collect())
}

/// The keys for tickets. All workers and all sites share them, so a visitor can resume anywhere, and rustls replaces
/// them every six hours. Sites that ask for a certificate have their own keys for each list of authorities: a ticket
/// from before the question was asked must not answer it.
fn ticketer(clients: &Clients) -> Result<Arc<dyn ProducesTickets>, rustls::Error> {
    type Keys = Vec<(Clients, Arc<dyn ProducesTickets>)>;
    static KEYS: Mutex<Keys> = Mutex::new(Vec::new());
    let mut keys = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, known)) = keys.iter().find(|(of, _)| of == clients) {
        return Ok(known.clone());
    }
    let new = Ticketer::new()?;
    keys.push((clients.clone(), new.clone()));
    Ok(new)
}

#[derive(Debug, Default)]
struct Lookup {
    names: HashMap<String, usize>,
    stars: HashMap<String, usize>,
    sites: Vec<Entry>,
}

#[derive(Debug)]
struct Entry {
    keys: Vec<Arc<CertifiedKey>>,
    config: usize,
    quic: bool,
}

impl Lookup {
    /// The exact name wins, then the longest name with a star, then the first site.
    fn find(&self, name: Option<&str>) -> &Entry {
        let mut index = name.and_then(|name| self.names.get(name));
        let mut rest = name.filter(|_| !self.stars.is_empty());
        while let (None, Some((_, parent))) = (index, rest.and_then(|rest| rest.split_once('.'))) {
            index = self.stars.get(parent);
            rest = Some(parent);
        }
        &self.sites[index.copied().unwrap_or(0)]
    }
}

#[derive(Debug)]
struct Resolver {
    lookup: Arc<Lookup>,
    quic: bool,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let site = self.lookup.find(hello.server_name());
        if self.quic && !site.quic {
            return None;
        }
        let fits = |key: &&Arc<CertifiedKey>| key.key.choose_scheme(hello.signature_schemes()).is_some();
        site.keys.iter().find(fits).or(site.keys.first()).cloned()
    }
}

/// The one certificate that answers an ACME challenge.
#[derive(Debug)]
struct Single(Arc<CertifiedKey>);

impl ResolvesServerCert for Single {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// What all workers of the process share.
#[derive(Debug)]
pub struct Tls {
    current: RwLock<Current>,
}

#[derive(Debug, Clone)]
pub(crate) struct Current {
    sites: Arc<Sites>,
    challenges: Arc<HashMap<String, Arc<ServerConfig>>>,
}

impl Current {
    pub(crate) fn choose(&self, hello: &ClientHello<'_>) -> Arc<ServerConfig> {
        let name = hello.server_name();
        let asked = hello.alpn().is_some_and(|mut protocols| protocols.any(|protocol| protocol == CHALLENGE.as_bytes()));
        if let Some(challenge) = name.filter(|_| asked).and_then(|name| self.challenges.get(name)) {
            return challenge.clone();
        }
        self.sites.configs[self.sites.lookup.find(name).config].clone()
    }
}

impl Tls {
    pub fn new(sites: Sites) -> Self {
        Self { current: RwLock::new(Current { sites: Arc::new(sites), challenges: Arc::default() }) }
    }

    /// New visitors get these sites from now on. Connections that exist go on as they are.
    pub fn replace(&self, sites: Sites) {
        self.change(|current| current.sites = Arc::new(sites));
    }

    /// Answers `acme-tls/1` for this name with a certificate and key in DER, before any site, until `end_challenge`.
    pub fn challenge(&self, name: &str, certificate: Vec<u8>, key: Vec<u8>) -> Result<(), Problem> {
        let damaged = |_| Problem::new("The key for the challenge cannot be read", "Give it in DER, as PKCS#8");
        let key = PrivateKeyDer::try_from(key).map_err(damaged)?;
        let certificate = Certificate::from_der(vec![certificate.into()], &key)?;
        let rules = Rules { protocols: vec![CHALLENGE.into()], ..Rules::default() };
        let lookup = Arc::default();
        let mut config = Arc::unwrap_or_clone(build(&rules, Resolver { lookup, quic: false }, &Arc::new(CompressionCache::Disabled))?);
        config.cert_resolver = Arc::new(Single(certificate.key));
        self.change(|current| {
            Arc::make_mut(&mut current.challenges).insert(name.to_ascii_lowercase(), Arc::new(config));
        });
        Ok(())
    }

    pub fn end_challenge(&self, name: &str) {
        self.change(|current| {
            Arc::make_mut(&mut current.challenges).remove(&name.to_ascii_lowercase());
        });
    }

    /// The TLS side for one new visitor.
    pub fn connection(&self) -> Connection {
        Connection::new(self.current.read().unwrap_or_else(PoisonError::into_inner).clone())
    }

    /// The configuration for HTTP/3: TLS 1.3 with the protocol `h3` and the certificates of all sites. The handshake
    /// fails for a site that asks for certificates of visitors, ends at TLS 1.2 or leaves out a cipher of TLS 1.3,
    /// because one configuration cannot keep those rules. Browsers then use TCP. Ask again after `replace`.
    pub fn quic(&self) -> Arc<ServerConfig> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).sites.quic.clone()
    }

    fn change(&self, change: impl FnOnce(&mut Current)) {
        change(&mut self.current.write().unwrap_or_else(PoisonError::into_inner));
    }
}
