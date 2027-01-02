use crate::certificate::{Certificate, Problem};
use crate::client::unusable;
use crate::connection::Connection;
use crate::quic::{self, ByName};
use crate::tickets::ticketer;
use rustls::client::verify_server_name;
use rustls::compress::CompressionCache;
use rustls::crypto::aws_lc_rs::{ALL_CIPHER_SUITES, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert, ServerConfig, VerifierBuilderError, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{CipherSuite, NamedGroup, ProtocolVersion, RootCertStore, SupportedCipherSuite};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard};

const CHALLENGE: &str = "acme-tls/1";

/// The groups for the key exchange. The first three also hold against a quantum computer. Each of them is two exchanges in
/// one, a curve and ML-KEM, and whoever wants to read along has to break both. rustls takes one of them whenever the visitor
/// knows one, also if the visitor has only sent a key for a curve and has to be asked again.
/// P-384 alone is left out on purpose: rustls ranks it above X25519 without a look at the keys that were sent, so browsers
/// without the first groups would need a second round trip.
const GROUPS: [&dyn SupportedKxGroup; 5] =
    [kx_group::X25519MLKEM768, kx_group::SECP384R1MLKEM1024, kx_group::SECP256R1MLKEM768, kx_group::X25519, kx_group::SECP256R1];

/// Whether what is recorded today stays closed when there is a quantum computer. rustls has a function for this too, which
/// leaves out the group with ML-KEM-1024.
pub fn is_quantum_safe(group: NamedGroup) -> bool {
    use NamedGroup::{MLKEM512, MLKEM768, MLKEM1024, X25519MLKEM768, secp256r1MLKEM768, secp384r1MLKEM1024};
    matches!(group, X25519MLKEM768 | secp384r1MLKEM1024 | secp256r1MLKEM768 | MLKEM512 | MLKEM768 | MLKEM1024)
}

/// The name that openssl has for the group, which is the one in most logs.
pub fn group_name(group: NamedGroup) -> &'static str {
    match group {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::secp384r1MLKEM1024 => "SecP384r1MLKEM1024",
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768",
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "prime256v1",
        NamedGroup::secp384r1 => "secp384r1",
        _ => "",
    }
}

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

impl Clients {
    /// Whether these authorities and the lists of what they have taken back can be used.
    pub fn check(&self, revoked: &[CertificateRevocationListDer<'static>]) -> Result<(), Problem> {
        self.judge(revoked, Arc::new(default_provider())).map(|_| ())
    }

    fn judge(
        &self,
        revoked: &[CertificateRevocationListDer<'static>],
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>, Problem> {
        let (Self::Optional(roots) | Self::Required(roots)) = self else { return Ok(WebPkiClientVerifier::no_client_auth()) };
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(roots.iter().cloned());
        let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider);
        // Nobody knows what has been taken back since a list ended, so it lets nobody in.
        builder = builder.with_crls(revoked.iter().cloned()).enforce_revocation_expiration();
        if matches!(self, Self::Optional(_)) {
            builder = builder.allow_unauthenticated();
        }
        builder.build().map_err(|error| match error {
            VerifierBuilderError::InvalidCrl(why) => unusable(&why),
            _ => {
                let cure = "Give the file with the certificates of the authorities that issue them";
                Problem::new("No authority for the certificates of visitors can be read", cure)
            }
        })
    }
}

/// What may differ from site to site besides the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub oldest: Version,
    pub newest: Version,
    /// IANA names such as `TLS_AES_128_GCM_SHA256`. A TLS version without a cipher in the list keeps all of its own.
    pub ciphers: Vec<String>,
    /// Refuses visitors whose key exchange a quantum computer could undo. TLS 1.2 has no other, so it is refused as well.
    pub quantum_safe: bool,
    pub clients: Clients,
    /// The certificates of visitors that their authorities have taken back. With a list, each authority up to the root needs one.
    pub revoked: Vec<CertificateRevocationListDer<'static>>,
    /// The protocols for ALPN, the most wanted first. `h3` is for the visitors who come over UDP.
    pub protocols: Vec<String>,
}

impl Default for Rules {
    fn default() -> Self {
        let protocols = vec!["h3".into(), "h2".into(), "http/1.1".into()];
        let (oldest, newest, clients) = (Version::Tls12, Version::Tls13, Clients::NotAsked);
        Self { oldest, newest, ciphers: Vec::new(), quantum_safe: false, clients, revoked: Vec::new(), protocols }
    }
}

/// What a site shows to its visitors.
#[derive(Debug, Clone)]
pub struct Site {
    /// One is enough. With more, such as P-256 and RSA, the first that the visitor can check is used. A site without one
    /// refuses its visitors.
    pub certificates: Vec<Certificate>,
    pub rules: Rules,
}

/// The rules of a site, ready for use.
#[derive(Clone)]
struct Config {
    /// With the ciphers in our order: the fastest one that is safe comes first.
    usual: Arc<ServerConfig>,
    /// For visitors who do better with their own order.
    theirs: Arc<ServerConfig>,
}

/// Which site belongs to a name, or to the address that a visitor without a name has reached.
pub(crate) type Find = dyn Fn(&str) -> Option<usize> + Send + Sync;

/// The certificate that answers a challenge for a name.
type Answer = dyn Fn(&str) -> Option<Arc<CertifiedKey>> + Send + Sync;

/// All sites of a port, ready for use.
pub struct Sites {
    find: Arc<Find>,
    configs: Vec<Config>,
    keys: Vec<Arc<Keys>>,
    answer: Option<Box<Answer>>,
    /// Those that HTTP/3 can serve.
    quic: Arc<ByName>,
}

impl fmt::Debug for Sites {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} sites", self.configs.len())
    }
}

impl Sites {
    /// `find` gives the number of a site in the list. The first one gets all that it does not know. A problem comes with the
    /// number of the site that has it.
    pub fn new(sites: Vec<Site>, find: impl Fn(&str) -> Option<usize> + Send + Sync + 'static) -> Result<Self, (usize, Problem)> {
        if sites.is_empty() {
            return Err((0, Problem::new("There is no site", "Add one with a certificate and its key")));
        }
        let find: Arc<Find> = Arc::new(find);
        // Every certificate is compressed once per method, brotli and zlib.
        let compressed = Arc::new(CompressionCache::new(2 * sites.iter().map(|site| site.certificates.len().max(1)).sum::<usize>()));
        // Most sites have the same rules, and what is the same is there once.
        let mut known: Vec<(Rules, Config)> = Vec::new();
        let (mut configs, mut open, mut all) = (Vec::new(), Vec::new(), Vec::new());
        for (number, mut site) in sites.into_iter().enumerate() {
            let with_number = |problem| (number, problem);
            let keys = Arc::new(Keys::new(site.certificates));
            all.push(keys.clone());
            open.push(fits_quic(&site.rules).map_err(with_number)?.then(|| (keys.clone(), site.rules.quantum_safe)));
            site.rules.protocols.retain(|protocol| protocol != "h3");
            let same = known.iter().find(|(rules, _)| *rules == site.rules).map(|(_, config)| config.clone());
            let mut config = match same {
                Some(config) => config,
                None => {
                    let theirs = build(&site.rules, keys.clone(), &compressed).map_err(with_number)?;
                    let mut usual = theirs.clone();
                    Arc::make_mut(&mut usual).ignore_client_order = true;
                    let config = Config { usual, theirs };
                    known.push((site.rules, config.clone()));
                    config
                }
            };
            Arc::make_mut(&mut config.usual).cert_resolver = keys.clone();
            Arc::make_mut(&mut config.theirs).cert_resolver = keys;
            configs.push(config);
        }
        let quic = Arc::new(ByName { find: find.clone(), open });
        Ok(Self { find, configs, keys: all, answer: None, quic })
    }

    /// Visitors with `acme-tls/1` get the certificate that this has for their name, before any site.
    pub fn answering(self, answer: impl Fn(&str) -> Option<Arc<CertifiedKey>> + Send + Sync + 'static) -> Self {
        Self { answer: Some(Box::new(answer)), ..self }
    }

    fn answer(&self, name: &str) -> Option<Arc<ServerConfig>> {
        let key = self.answer.as_ref()?(name)?;
        let rules = Rules { protocols: vec![CHALLENGE.into()], ..Rules::default() };
        build(&rules, Arc::new(Keys::of(vec![key])), &Arc::new(CompressionCache::Disabled)).ok()
    }
}

/// HTTP/3 has the same rules for all sites. A site with stricter ones must not be reachable through it.
fn fits_quic(rules: &Rules) -> Result<bool, Problem> {
    let own = ciphers(&rules.ciphers)?;
    let all = ALL_CIPHER_SUITES.iter().filter(|suite| suite.tls13().is_some()).all(|suite| own.contains(suite));
    let is_wanted = rules.protocols.iter().any(|protocol| protocol == "h3");
    Ok(all && is_wanted && rules.newest == Version::Tls13 && rules.clients == Clients::NotAsked)
}

fn build(rules: &Rules, resolver: Arc<dyn ResolvesServerCert>, compressed: &Arc<CompressionCache>) -> Result<Arc<ServerConfig>, Problem> {
    let kx_groups = GROUPS.into_iter().filter(|group| !rules.quantum_safe || is_quantum_safe(group.name())).collect();
    let provider = Arc::new(CryptoProvider { cipher_suites: ciphers(&rules.ciphers)?, kx_groups, ..default_provider() });
    let versions: &[_] = match (rules.oldest, rules.newest) {
        (_, Version::Tls12) if rules.quantum_safe => {
            return Err(Problem::new("TLS 1.2 has no key exchange that is safe from quantum computers", "Allow TLS 1.3"));
        }
        (_, Version::Tls13) if rules.quantum_safe => &[&TLS13],
        (Version::Tls12, Version::Tls12) => &[&TLS12],
        (Version::Tls12, Version::Tls13) => &[&TLS13, &TLS12],
        (Version::Tls13, Version::Tls13) => &[&TLS13],
        (Version::Tls13, Version::Tls12) => {
            return Err(Problem::new("The oldest TLS version is above the newest", "Exchange the two, or leave them away for 1.2 to 1.3"));
        }
    };
    let internal = |error: rustls::Error| Problem::new(format!("TLS cannot start: {error}"), "Report this as a fault of the server");
    let verifier = rules.clients.judge(&rules.revoked, provider.clone())?;
    let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).map_err(internal)?;
    let mut config = builder.with_client_cert_verifier(verifier).with_cert_resolver(resolver);
    config.alpn_protocols = rules.protocols.iter().map(|protocol| protocol.clone().into_bytes()).collect();
    config.session_storage = Arc::new(NoServerSessionStorage {});
    let tickets = ticketer(rules).ok_or(rustls::Error::FailedToGetRandomBytes).map_err(internal)?;
    config.ticketer = Arc::new(tickets);
    config.send_tls13_tickets = 1;
    config.cert_compression_cache = compressed.clone();
    // Only a permission for `Connection::into_kernel`. Nothing changes for the visitor.
    config.enable_secret_extraction = true;
    Ok(Arc::new(config))
}

/// Small devices without hardware for AES put ChaCha20 first. For all others AES with the shorter key is the fastest.
fn prefers_chacha(offered: &[CipherSuite]) -> bool {
    use CipherSuite::{
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 as ECDSA, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 as RSA,
        TLS13_CHACHA20_POLY1305_SHA256 as NEW,
    };
    // Browsers begin with a number that nobody knows, so that servers get used to such numbers.
    let first = offered.iter().find(|suite| u16::from(**suite) & 0x0f0f != 0x0a0a);
    matches!(first, Some(&(ECDSA | RSA | NEW)))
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
    let mut kept: Vec<_> = all.iter().copied().filter(keep).collect();
    // Both kinds of AES are safe, and this one needs four rounds less for each block.
    kept.sort_by_key(|suite| !name(suite).contains("AES_128"));
    Ok(kept)
}

/// The certificates of one site. TCP and HTTP/3 have the same ones, so a new one is in use everywhere at once.
#[derive(Debug)]
pub(crate) struct Keys(RwLock<Shown>);

struct Shown {
    keys: Vec<Arc<CertifiedKey>>,
    /// The same for HTTP/3, made when the first visitor asks for it: one for each certificate, which that one leads.
    quic: OnceLock<Vec<Arc<handshake::Site>>>,
}

impl fmt::Debug for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.keys.fmt(f)
    }
}

impl Keys {
    fn new(certificates: Vec<Certificate>) -> Self {
        Self::of(certificates.into_iter().map(|certificate| certificate.key).collect())
    }

    fn of(keys: Vec<Arc<CertifiedKey>>) -> Self {
        Self(RwLock::new(Shown { keys, quic: OnceLock::new() }))
    }

    fn shown(&self) -> RwLockReadGuard<'_, Shown> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn for_quic(&self, name: Option<&str>, is_quantum_safe: bool) -> Option<Arc<handshake::Site>> {
        let shown = self.shown();
        shown.quic.get_or_init(|| quic::sites(&shown.keys, is_quantum_safe)).get(leader(&shown.keys, name)).cloned()
    }
}

/// The place of the first certificate with this name. Another program may have got one for each name of a site.
fn leader(keys: &[Arc<CertifiedKey>], name: Option<&str>) -> usize {
    let Some(name) = name.filter(|_| keys.len() > 1).and_then(|name| ServerName::try_from(name).ok()) else { return 0 };
    let has_name = |key: &Arc<CertifiedKey>| {
        let own = key.cert.first().and_then(|own| ParsedCertificate::try_from(own).ok());
        own.is_some_and(|own| verify_server_name(&own, &name).is_ok())
    };
    keys.iter().position(has_name).unwrap_or(0)
}

impl ResolvesServerCert for Keys {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let fits = |key: &&Arc<CertifiedKey>| key.key.choose_scheme(hello.signature_schemes()).is_some();
        let keys = &self.shown().keys;
        // With one certificate the handshake itself chooses the signature scheme.
        match keys.as_slice() {
            [only] => Some(only.clone()),
            _ => {
                let (before, from) = keys.split_at(leader(keys, hello.server_name()));
                from.iter().chain(before).find(fits).or(from.first()).cloned()
            }
        }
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
    /// The rules for a visitor, and the number of the site. `address` is what it has reached.
    pub(crate) fn choose(&self, hello: &ClientHello<'_>, address: Option<IpAddr>) -> (Arc<ServerConfig>, usize) {
        let name = hello.server_name();
        let find = &self.sites.find;
        // Browsers send no name when the address in their address bar is a number.
        let number = name.map_or_else(|| address.and_then(|address| find(&address.to_string())), |name| find(name));
        let number = number.filter(|&number| number < self.sites.configs.len()).unwrap_or(0);
        let asked = hello.alpn().is_some_and(|mut protocols| protocols.any(|protocol| protocol == CHALLENGE.as_bytes()));
        let challenge = name.filter(|_| asked).and_then(|name| self.challenges.get(name).cloned().or_else(|| self.sites.answer(name)));
        let Config { usual, theirs } = &self.sites.configs[number];
        let config = if prefers_chacha(hello.cipher_suites()) { theirs } else { usual };
        (challenge.unwrap_or_else(|| config.clone()), number)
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

    /// New visitors of this site get these certificates from now on, also those with HTTP/3. Nobody has to ask for `quic` again.
    pub fn renew(&self, site: usize, certificates: Vec<Certificate>) {
        let new = Keys::new(certificates).0.into_inner().unwrap_or_else(PoisonError::into_inner);
        if let Some(keys) = self.current.read().unwrap_or_else(PoisonError::into_inner).sites.keys.get(site) {
            *keys.0.write().unwrap_or_else(PoisonError::into_inner) = new;
        }
    }

    /// Whether visitors already receive these chains, including all intermediate certificates.
    pub fn shows(&self, site: usize, certificates: &[Certificate]) -> bool {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        let Some(keys) = current.sites.keys.get(site) else { return false };
        keys.shown().keys.iter().map(|key| key.cert.as_slice()).eq(certificates.iter().map(Certificate::chain))
    }

    /// The certificates that new visitors of this site get, without those of their authorities.
    pub fn shown(&self, site: usize) -> Vec<CertificateDer<'static>> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        let keys = current.sites.keys.get(site).map(|keys| keys.shown());
        keys.iter().flat_map(|shown| &shown.keys).filter_map(|key| key.cert.first().cloned()).collect()
    }

    /// Answers `acme-tls/1` for this name with a certificate and key in DER, before any site, until `end_challenge`.
    pub fn challenge(&self, name: &str, certificate: Vec<u8>, key: Vec<u8>) -> Result<(), Problem> {
        let damaged = |_| Problem::new("The key for the challenge cannot be read", "Give it in DER, as PKCS#8");
        let key = PrivateKeyDer::try_from(key).map_err(damaged)?;
        let certificate = Certificate::from_der(vec![certificate.into()], &key)?;
        let rules = Rules { protocols: vec![CHALLENGE.into()], ..Rules::default() };
        let config = build(&rules, Arc::new(Keys::new(vec![certificate])), &Arc::new(CompressionCache::Disabled))?;
        self.change(|current| {
            Arc::make_mut(&mut current.challenges).insert(name.to_ascii_lowercase(), config);
        });
        Ok(())
    }

    pub fn end_challenge(&self, name: &str) {
        self.change(|current| {
            Arc::make_mut(&mut current.challenges).remove(&name.to_ascii_lowercase());
        });
    }

    /// The TLS side for one new visitor, who has reached this address.
    pub fn connection(&self, address: Option<IpAddr>) -> Connection {
        Connection::new(self.current.read().unwrap_or_else(PoisonError::into_inner).clone(), address)
    }

    /// The sites for HTTP/3: TLS 1.3 with the protocol `h3` and the certificates of all sites. The handshake fails for a
    /// site that asks for certificates of visitors, ends at TLS 1.2 or leaves out a cipher of TLS 1.3, because these rules
    /// do not hold there. Browsers then use TCP. Ask again after `replace`.
    pub fn quic(&self) -> Arc<dyn handshake::Sites> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).sites.quic.clone()
    }

    /// The site whose certificate a visitor with HTTP/3 gets who asks for this name.
    pub fn quic_site(&self, name: Option<&str>) -> usize {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.sites.quic.number(name)
    }

    /// Whether HTTP/3 can serve this site.
    pub fn has_quic(&self, site: usize) -> bool {
        self.current.read().unwrap_or_else(PoisonError::into_inner).sites.quic.open.get(site).is_some_and(Option::is_some)
    }

    fn change(&self, change: impl FnOnce(&mut Current)) {
        change(&mut self.current.write().unwrap_or_else(PoisonError::into_inner));
    }
}
