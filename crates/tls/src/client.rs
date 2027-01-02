//! The side that opens a connection: this server towards an application.
use crate::{Certificate, Connection, Error, Problem, time_of};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        ResolvesClientCert, Resumption, UnbufferedClientConnection, VerifierBuilderError, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, aws_lc_rs::default_provider},
    pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime},
    sign::SingleCertAndKey,
};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Which certificates the other side may show. There is one for each kind of check in the whole process, so that a new
/// connection goes on with the session of an older one, and never with one that was checked less strictly.
#[derive(Clone)]
pub struct Client {
    /// For applications that speak HTTP/1.1, and for those that speak HTTP/2.
    ways: Arc<[Arc<ClientConfig>; 2]>,
    is_http2: bool,
    /// When the first list of revoked certificates ends. From then on every connection is checked anew.
    until: Option<SystemTime>,
}

static ANY: LazyLock<Client> = LazyLock::new(|| Client::new(Err(true)));
static NOBODY: LazyLock<Client> = LazyLock::new(|| Client::new(Err(false)));
static KNOWN: LazyLock<Client> = LazyLock::new(|| {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider())).build();
    Client::new(Ok(verifier.expect("there are authorities")))
});
type Lists = Vec<CertificateRevocationListDer<'static>>;
type Own = (Vec<CertificateDer<'static>>, Lists, Weak<[Arc<ClientConfig>; 2]>);
/// Those with authorities of their own, for as long as somebody has them.
static OWN: Mutex<Vec<Own>> = Mutex::new(Vec::new());
type Showing = (Client, Vec<CertificateDer<'static>>, Weak<[Arc<ClientConfig>; 2]>);
/// Those that show a certificate of this server, for as long as somebody has them.
static SHOWING: Mutex<Vec<Showing>> = Mutex::new(Vec::new());

impl Client {
    /// Takes every certificate, also one that has expired or that the other side has made itself. The other side still has
    /// to show that the key is its own.
    pub fn any() -> Self {
        ANY.clone()
    }

    /// Takes no certificate at all, for when nobody can say which ones are good. No connection comes about with it.
    pub fn nobody() -> Self {
        NOBODY.clone()
    }

    /// Trusts the authorities that browsers trust.
    pub fn known() -> Self {
        KNOWN.clone()
    }

    /// Trusts these authorities and no others, and none of the certificates on these lists. With a list, each authority up to the root
    /// needs one.
    pub fn trusting(roots: Vec<CertificateDer<'static>>, revoked: Lists) -> Result<Self, Problem> {
        let until = time_of(&revoked).map(|(_, end)| UNIX_EPOCH + Duration::from_secs(end));
        let mut own = OWN.lock().unwrap_or_else(PoisonError::into_inner);
        own.retain(|(.., client)| client.strong_count() > 0);
        let known = own.iter().find(|(known, lists, _)| *known == roots && *lists == revoked);
        if let Some(ways) = known.and_then(|(.., client)| client.upgrade()) {
            return Ok(Self { ways, is_http2: false, until });
        }
        let mut store = RootCertStore::empty();
        for root in &roots {
            store.add(root.clone()).map_err(|error| {
                Problem::new(format!("The certificate of an authority cannot be used: {error}"), "Ask the authority for a new copy")
            })?;
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::new(default_provider()));
        // Nobody knows what has been taken back since a list ended, so its authority is not believed any more.
        let verifier =
            verifier.with_crls(revoked.iter().cloned()).enforce_revocation_expiration().build().map_err(|error| match error {
                VerifierBuilderError::InvalidCrl(why) => unusable(&why),
                _ => Problem::new("There is no authority for the certificate of an application", "Give the file with its certificate"),
            })?;
        let client = Self { until, ..Self::new(Ok(verifier)) };
        own.push((roots, revoked, Arc::downgrade(&client.ways)));
        Ok(client)
    }

    /// Checks the same, and shows this certificate to an application that asks for one. It shares neither connections nor sessions with those
    /// that show another one or none: a session goes on as the one it was begun by.
    pub fn showing(&self, certificate: &Certificate) -> Self {
        let chain = &certificate.key.cert;
        let mut showing = SHOWING.lock().unwrap_or_else(PoisonError::into_inner);
        showing.retain(|(.., ways)| ways.strong_count() > 0);
        let known = showing.iter().find(|(checks, shown, _)| Arc::ptr_eq(&checks.ways, &self.ways) && shown == chain);
        if let Some(ways) = known.and_then(|(.., ways)| ways.upgrade()) {
            return Self { ways, ..self.clone() };
        }
        let resolver: Arc<dyn ResolvesClientCert> = Arc::new(SingleCertAndKey::from(certificate.key.clone()));
        let ways = Arc::new(self.ways.each_ref().map(|way| {
            let mut way = ClientConfig::clone(way);
            (way.client_auth_cert_resolver, way.resumption) = (resolver.clone(), Resumption::default());
            Arc::new(way)
        }));
        showing.push((self.clone(), chain.clone(), Arc::downgrade(&ways)));
        Self { ways, ..self.clone() }
    }

    /// Without somebody who checks, every certificate is taken, or none.
    fn new(verifier: Result<Arc<WebPkiServerVerifier>, bool>) -> Self {
        let provider = default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let builder = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions();
        let builder = builder.expect("the ciphers of the provider fit both versions");
        let mut config = match verifier {
            Ok(verifier) => builder.with_webpki_verifier(verifier),
            Err(takes_all) => builder.dangerous().with_custom_certificate_verifier(Arc::new(Unchecked { algorithms, takes_all })),
        }
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut other = config.clone();
        other.alpn_protocols = vec![b"h2".to_vec()];
        Self { ways: Arc::new([Arc::new(config), Arc::new(other)]), is_http2: false, until: None }
    }

    /// Checks the same, and asks for HTTP/2. Whether the other side agrees is in `alpn`. A connection of one kind is never
    /// taken for one of the other.
    pub fn for_http2(&self) -> Self {
        Self { is_http2: true, ..self.clone() }
    }

    pub fn is_for_http2(&self) -> bool {
        self.is_http2
    }

    /// Begins a connection to the application with this name. An address is not sent along, and the certificate has to be
    /// for it. This side speaks first: `receive` without input says what has to be sent.
    pub fn connect(&self, name: &str) -> Result<Connection, Error> {
        let server = ServerName::try_from(name).map_err(|_| Error::Name)?.to_owned();
        let mut way = self.ways[usize::from(self.is_http2)].clone();
        if self.until.is_some_and(|until| SystemTime::now() >= until) {
            Arc::make_mut(&mut way).resumption = Resumption::disabled();
        }
        let connection = UnbufferedClientConnection::new(way, server).map_err(Error::Tls)?;
        Ok(Connection::begun(connection, self.clone(), name))
    }

    /// Whether both check in the same way and share their sessions.
    pub fn is_same(&self, other: &Self) -> bool {
        self.is_http2 == other.is_http2 && Arc::ptr_eq(&self.ways, &other.ways)
    }
}

/// A list of revoked certificates that nobody can use.
pub(crate) fn unusable(why: &dyn fmt::Debug) -> Problem {
    let cure = "Let the authority write a complete list of version 2, as \"openssl ca -gencrl\" does with \"crlnumber\"";
    Problem::new(format!("A list of revoked certificates has a form that cannot be used ({why:?})"), cure)
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// Takes whoever answers, or nobody. So a signature that fits the certificate says nothing either, and is not looked at: certificates of an old form,
/// which many applications have made for themselves, could not even be read for that.
#[derive(Debug)]
struct Unchecked {
    algorithms: WebPkiSupportedAlgorithms,
    takes_all: bool,
}

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.takes_all { Ok(ServerCertVerified::assertion()) } else { Err(CertificateError::UnknownIssuer.into()) }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
