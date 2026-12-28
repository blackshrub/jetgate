//! The side that opens a connection: this server towards an application.
use crate::{Certificate, Connection, Error, Problem};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        ResolvesClientCert, Resumption, UnbufferedClientConnection,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, aws_lc_rs::default_provider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    sign::SingleCertAndKey,
};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

/// Which certificates the other side may show. There is one for each kind of check in the whole process, so that a new
/// connection goes on with the session of an older one, and never with one that was checked less strictly.
#[derive(Clone)]
pub struct Client {
    /// For applications that speak HTTP/1.1, and for those that speak HTTP/2.
    ways: Arc<[Arc<ClientConfig>; 2]>,
    is_http2: bool,
}

static ANY: LazyLock<Client> = LazyLock::new(|| Client::new(None));
static KNOWN: LazyLock<Client> = LazyLock::new(|| Client::new(Some(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect())));
type Own = (Vec<CertificateDer<'static>>, Weak<[Arc<ClientConfig>; 2]>);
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

    /// Trusts the authorities that browsers trust.
    pub fn known() -> Self {
        KNOWN.clone()
    }

    /// Trusts these authorities and no others.
    pub fn trusting(roots: Vec<CertificateDer<'static>>) -> Result<Self, Problem> {
        let mut own = OWN.lock().unwrap_or_else(PoisonError::into_inner);
        own.retain(|(_, client)| client.strong_count() > 0);
        if let Some(client) = own.iter().find(|(known, _)| *known == roots).and_then(|(_, client)| client.upgrade()) {
            return Ok(Self { ways: client, is_http2: false });
        }
        let mut store = RootCertStore::empty();
        for root in &roots {
            store.add(root.clone()).map_err(|error| {
                Problem::new(format!("The certificate of an authority cannot be used: {error}"), "Ask the authority for a new copy")
            })?;
        }
        let client = Self::new(Some(store));
        own.push((roots, Arc::downgrade(&client.ways)));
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

    /// Without authorities nothing is checked.
    fn new(roots: Option<RootCertStore>) -> Self {
        let provider = default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let builder = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions();
        let builder = builder.expect("the ciphers of the provider fit both versions");
        let mut config = match roots {
            Some(roots) => builder.with_root_certificates(roots).with_no_client_auth(),
            None => builder.dangerous().with_custom_certificate_verifier(Arc::new(Any(algorithms))).with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut other = config.clone();
        other.alpn_protocols = vec![b"h2".to_vec()];
        Self { ways: Arc::new([Arc::new(config), Arc::new(other)]), is_http2: false }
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
        let connection = UnbufferedClientConnection::new(self.ways[usize::from(self.is_http2)].clone(), server).map_err(Error::Tls)?;
        Ok(Connection::begun(connection, self.clone(), name))
    }

    /// Whether both check in the same way and share their sessions.
    pub fn is_same(&self, other: &Self) -> bool {
        self.is_http2 == other.is_http2 && Arc::ptr_eq(&self.ways, &other.ways)
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// Takes whoever answers. So a signature that fits the certificate says nothing either, and is not looked at: certificates of an old form,
/// which many applications have made for themselves, could not even be read for that.
#[derive(Debug)]
struct Any(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
        self.0.supported_schemes()
    }
}
