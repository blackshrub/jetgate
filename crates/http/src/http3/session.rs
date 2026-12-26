//! TLS as QUIC uses it. The keys come from rustls and go to quinn, and the server can ask what the handshake has found out.
use quinn_proto::{
    ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{
        self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
        rustls::{NoInitialCipherSuite, QuicServerConfig},
    },
    transport_parameters::TransportParameters,
};
use rustls::{
    CipherSuite, HandshakeKind, NamedGroup, ServerConfig,
    quic::{KeyChange, Secrets, ServerConnection, Space, Version},
};
use std::{any::Any, sync::Arc};

/// The only version of QUIC that the endpoint accepts.
pub const VERSION: u32 = 1;

/// What a handshake has found out.
#[derive(Clone, Debug, Default)]
pub struct Handshake {
    /// The site that the client wants.
    pub name: Option<Box<str>>,
    pub cipher: Option<CipherSuite>,
    pub group: Option<NamedGroup>,
    pub is_resumed: bool,
}

/// Starts the handshakes.
pub struct Tls {
    /// With the ciphers in the order of the server, which puts the fastest one first.
    config: Arc<ServerConfig>,
    /// With those of the client in its own order.
    theirs: Arc<ServerConfig>,
    /// For what every server does in the same way.
    usual: QuicServerConfig,
}

impl Tls {
    pub fn new(theirs: Arc<ServerConfig>) -> Result<Self, NoInitialCipherSuite> {
        let mut config = theirs.clone();
        Arc::make_mut(&mut config).ignore_client_order = true;
        Ok(Self { usual: QuicServerConfig::try_from(theirs.clone())?, config, theirs })
    }
}

/// It only fails without TLS 1.3, and then there is no cipher suite for the first keys either.
fn begin(config: &Arc<ServerConfig>, ours: Vec<u8>) -> ServerConnection {
    ServerConnection::new(config.clone(), Version::V1, ours).expect("the configuration has TLS 1.3")
}

/// Whether the first message of a client names ChaCha20 before the other ciphers. Devices without hardware for AES do that.
fn prefers_chacha(hello: &[u8]) -> bool {
    // Before the list come the kind, the length, the version, 32 random bytes, a session id and the length of the list.
    let start = hello.get(38).map_or(0, |id| 41 + usize::from(*id));
    let mut offered = hello.get(start..).unwrap_or_default().chunks_exact(2).map(|suite| u16::from_be_bytes([suite[0], suite[1]]));
    // Browsers begin with a number that nobody knows, so that servers get used to such numbers.
    offered.find(|suite| suite & 0x0f0f != 0x0a0a) == Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256.into())
}

impl crypto::ServerConfig for Tls {
    fn initial_keys(&self, version: u32, id: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        self.usual.initial_keys(version, id)
    }

    fn retry_tag(&self, version: u32, id: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.usual.retry_tag(version, id, packet)
    }

    fn start_session(self: Arc<Self>, _: u32, parameters: &TransportParameters) -> Box<dyn crypto::Session> {
        let mut ours = Vec::new();
        parameters.write(&mut ours);
        let tls = begin(&self.config, ours.clone());
        Box::new(Session { config: self, tls, ours, secrets: None, has_keys: false, is_known: false })
    }
}

struct Session {
    config: Arc<Tls>,
    tls: ServerConnection,
    /// The parameters of the server, until the first bytes of the client are here.
    ours: Vec<u8>,
    /// For the keys after the present ones.
    secrets: Option<Secrets>,
    /// The first packets are over, whose keys everybody knows.
    has_keys: bool,
    /// quinn has heard that the first message of the client is here.
    is_known: bool,
}

fn both<From, To: ?Sized>(local: From, remote: From, boxed: impl Fn(From) -> Box<To>) -> KeyPair<Box<To>> {
    KeyPair { local: boxed(local), remote: boxed(remote) }
}

impl crypto::Session for Session {
    fn initial_keys(&self, id: &ConnectionId, side: Side) -> Keys {
        debug_assert!(side == Side::Server);
        crypto::ServerConfig::initial_keys(&*self.config, VERSION, id).unwrap_or_else(|_| unreachable!("quinn knows this version"))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let handshake = Handshake {
            name: self.tls.server_name().map(Into::into),
            cipher: self.tls.negotiated_cipher_suite().map(|suite| suite.suite()),
            group: self.tls.negotiated_key_exchange_group().map(|group| group.name()),
            is_resumed: self.tls.handshake_kind() == Some(HandshakeKind::Resumed),
        };
        self.is_known.then(|| Box::new(handshake) as _)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let keys = self.tls.zero_rtt_keys()?;
        Some((Box::new(keys.header), Box::new(keys.packet)))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    fn read_handshake(&mut self, bytes: &[u8]) -> Result<bool, TransportError> {
        let ours = std::mem::take(&mut self.ours);
        if !ours.is_empty() && prefers_chacha(bytes) {
            self.tls = begin(&self.config.theirs, ours);
        }
        // quinn only takes what comes in the kind of packets that belongs to this moment.
        let space = match self.has_keys {
            false => Space::Initial,
            true if self.tls.is_handshaking() => Space::Handshake,
            true => Space::ApplicationData,
        };
        self.tls.read_hs_in_space(bytes, space).map_err(|error| TransportError {
            code: self.tls.alert().map_or(TransportErrorCode::PROTOCOL_VIOLATION, |alert| TransportErrorCode::crypto(alert.into())),
            frame: None,
            reason: error.to_string(),
        })?;
        let is_read = self.tls.alpn_protocol().is_some() || self.tls.server_name().is_some() || !self.tls.is_handshaking();
        Ok(is_read && !std::mem::replace(&mut self.is_known, true))
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(mut theirs) = self.tls.quic_transport_parameters() else { return Ok(None) };
        Ok(Some(TransportParameters::read(Side::Server, &mut theirs)?))
    }

    fn write_handshake(&mut self, bytes: &mut Vec<u8>) -> Option<Keys> {
        let change = self.tls.write_hs(bytes)?;
        self.has_keys = true;
        let keys = match change {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.secrets = Some(next);
                keys
            }
        };
        Some(Keys {
            header: both(keys.local.header, keys.remote.header, |key| Box::new(key) as _),
            packet: both(keys.local.packet, keys.remote.packet, |key| Box::new(key) as _),
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let keys = self.secrets.as_mut()?.next_packet_keys();
        Some(both(keys.local, keys.remote, |key| Box::new(key) as _))
    }

    /// Only clients get such packets.
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    /// HTTP/3 has no use for it.
    fn export_keying_material(&self, _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}
