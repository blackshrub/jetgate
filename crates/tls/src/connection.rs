use crate::Client;
use crate::sites::Current;
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::kernel::KernelConnection;
use rustls::pki_types::CertificateDer;
use rustls::server::{Acceptor, ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus, WriteTraffic};
use rustls::{CipherSuite, CommonState, ExtractedSecrets, HandshakeKind, InvalidMessage, NamedGroup, ProtocolVersion};
use std::fmt;
use std::net::IpAddr;
use std::ops::Range;
use std::time::{Duration, Instant};

const HEADER: usize = 5;
/// The longest record that TLS 1.2 allows. A caller needs room for one in its input buffer.
const LONGEST: usize = HEADER + 16_384 + 2_048;
/// The most that a cipher adds to a record, the header included.
const OVERHEAD: usize = 32;

/// The alert for something that is no greeting, which rustls ends without a word.
const UNEXPECTED: [u8; 7] = [21, 3, 3, 0, 2, 2, 10];

/// A browser can only use a record when all of it has arrived. At the beginning of an answer each one therefore fits
/// into one packet, also behind the smaller packets of DSL lines. Later, full records cost less.
const SMALL: usize = 1_390;
const LARGE: usize = 16_384;
const SMALL_UNTIL: usize = 64 * 1024;
/// After a pause this long the network path is taken as cold again.
const PAUSE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// The other side broke the rules of TLS, or the two have nothing in common. The alert is in the output.
    Tls(rustls::Error),
    /// No certificate can be for a name like this.
    Name,
    /// Nothing can be sent before the end of the handshake or after `close`.
    NotReady,
}

impl Error {
    /// The other side speaks none of the protocols it was asked for.
    pub fn is_about_protocols(&self) -> bool {
        matches!(self, Self::Tls(rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "TLS failed: {error}"),
            Self::Name => f.write_str("this is no name that a certificate can have"),
            Self::NotReady => f.write_str("the TLS connection cannot send now"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// So many bytes at the front of the input are done with. The rest has to be at the front the next time, with
    /// what arrived since then behind it.
    pub used: usize,
    /// The handshake is over: requests can be read and answers sent.
    pub ready: bool,
    /// The visitor said that nothing more will come.
    pub closed: bool,
}

/// The TLS side of one visitor, or of one connection to an application. After every call, what is in the output has to be sent, also after an error.
pub struct Connection {
    state: State,
    /// Where it has arrived.
    address: Option<IpAddr>,
    name: Option<Box<str>>,
    site: usize,
    /// The front of the input that rustls has read but still needs: a message that goes on in the next record.
    held: Vec<u8>,
    /// Bytes sent since the last pause.
    sent: usize,
    last: Option<Instant>,
    closing: bool,
}

enum State {
    /// The rules depend on the name, so the first message is read before rustls gets its configuration.
    Waiting(Box<(Current, Acceptor)>),
    Open(Box<UnbufferedServerConnection>),
    /// The other way round: this server has opened the connection, with this kind of check.
    Client(Box<UnbufferedClientConnection>, Client),
    Failed(rustls::Error),
}

impl Connection {
    pub(crate) fn new(current: Current, address: Option<IpAddr>) -> Self {
        Self::of(State::Waiting(Box::new((current, Acceptor::default()))), address, None)
    }

    pub(crate) fn begun(connection: UnbufferedClientConnection, by: Client, name: &str) -> Self {
        Self::of(State::Client(Box::new(connection), by), None, Some(name.into()))
    }

    fn of(state: State, address: Option<IpAddr>, name: Option<Box<str>>) -> Self {
        Self { state, address, name, site: 0, held: Vec::new(), sent: 0, last: None, closing: false }
    }

    /// Takes what arrived. The text is decrypted in place, and `plain` says where in the input it lies. Handshake
    /// messages and alerts for the visitor are added to `output`.
    ///
    /// The input buffer needs room for one record of 18,437 bytes, and must grow when it is full and nothing is used.
    pub fn receive(&mut self, input: &mut [u8], plain: &mut Vec<Range<usize>>, output: &mut Vec<u8>) -> Result<Received, Error> {
        plain.clear();
        let (mut start, mut end, mut closed) = (0, self.held.len(), false);
        if let State::Client(connection, _) = &mut self.state
            && input.is_empty()
        {
            // The greeting is ready since the beginning, so nothing can go wrong here.
            read(&mut **connection, input, 0, plain, output);
        }
        // rustls gets one more record each time. So it is known which record a text came from, and where it lies.
        while let Some(length) = input.get(end..).and_then(record_length).filter(|_| !closed) {
            let record = end;
            end += length;
            if !self.choose(&input[record..end], output)? {
                continue;
            }
            let text = record + HEADER + self.opened().map_or(0, nonce_length);
            let window = &mut input[start..end];
            let (used, is_last, failure) = match &mut self.state {
                State::Open(connection) => read(&mut **connection, window, text, plain, output),
                State::Client(connection, _) => read(&mut **connection, window, text, plain, output),
                _ => break,
            };
            start += used;
            closed |= is_last;
            if let Some(error) = failure {
                self.held = Vec::new();
                self.state = State::Failed(error.clone());
                return Err(Error::Tls(error));
            }
        }
        if closed {
            (start, end) = (input.len(), input.len());
        }
        if start != 0 || end > self.held.len() {
            self.held = input[start..end].to_vec();
        }
        Ok(Received { used: start, ready: self.ready(), closed })
    }

    /// True as soon as rustls has its configuration.
    fn choose(&mut self, record: &[u8], output: &mut Vec<u8>) -> Result<bool, Error> {
        let waiting = match &mut self.state {
            State::Open(_) | State::Client(..) => return Ok(true),
            State::Failed(error) => return Err(Error::Tls(error.clone())),
            State::Waiting(waiting) => waiting,
        };
        if !is_record(record) {
            // rustls would wait for the rest of some of them. But nobody can say where in these bytes the next record begins.
            output.extend_from_slice(&UNEXPECTED);
            let error = rustls::Error::InvalidMessage(InvalidMessage::UnknownProtocolVersion);
            self.state = State::Failed(error.clone());
            return Err(Error::Tls(error));
        }
        let (current, acceptor) = &mut **waiting;
        let mut rest = record;
        while !rest.is_empty() && acceptor.read_tls(&mut rest).is_ok_and(|read| read > 0) {}
        match acceptor.accept() {
            Ok(None) => Ok(false),
            Ok(Some(accepted)) => {
                let hello = accepted.client_hello();
                self.name = hello.server_name().map(Into::into);
                let (config, site) = current.choose(&hello, self.address);
                self.site = site;
                let connection = UnbufferedServerConnection::new(config).map_err(Error::Tls)?;
                self.state = State::Open(Box::new(connection));
                Ok(true)
            }
            Err((error, mut alert)) => {
                // Writing to memory does not fail.
                let before = output.len();
                let _ = alert.write_all(output);
                if output.len() == before {
                    output.extend_from_slice(&UNEXPECTED);
                }
                self.state = State::Failed(error.clone());
                Err(Error::Tls(error))
            }
        }
    }

    /// Encrypts the parts one after the other and adds the records to `output`. Pass everything that is ready in one
    /// call: small parts, such as a head and a short body, then share a record.
    pub fn send(&mut self, parts: &[&[u8]], output: &mut Vec<u8>) -> Result<(), Error> {
        let now = Instant::now();
        let cold = self.last.is_none_or(|last| now.duration_since(last) >= PAUSE);
        let mut sent = match self.state {
            // An application shows nothing while a request comes in.
            State::Client(..) => SMALL_UNTIL,
            _ if cold => 0,
            _ => self.sent,
        };
        let mut writer = self.writer()?;
        let total: usize = parts.iter().map(|part| part.len()).sum();
        output.reserve(total + (SMALL_UNTIL.min(total) / SMALL + total / LARGE + 2) * OVERHEAD);
        let mut parts = parts.iter().copied().filter(|part| !part.is_empty()).peekable();
        let mut joined = Vec::new();
        while let Some(mut part) = parts.next() {
            while !part.is_empty() {
                let size = if sent < SMALL_UNTIL { SMALL } else { LARGE };
                if part.len() >= size || parts.peek().is_none() {
                    // Straight from the memory of the caller. rustls cuts a long text into full records by itself.
                    let taken = if size == LARGE && part.len() > LARGE { part.len() - part.len() % LARGE } else { size.min(part.len()) };
                    encrypt(&mut writer, &part[..taken], output)?;
                    part = &part[taken..];
                    sent += taken;
                    continue;
                }
                joined.clear();
                joined.extend_from_slice(part);
                part = &[];
                while let Some(next) = parts.peek_mut().filter(|_| joined.len() < size) {
                    let (now, rest) = next.split_at(next.len().min(size - joined.len()));
                    joined.extend_from_slice(now);
                    *next = rest;
                    if rest.is_empty() {
                        parts.next();
                    }
                }
                encrypt(&mut writer, &joined, output)?;
                sent += joined.len();
            }
        }
        self.sent = sent;
        self.last = Some(now);
        Ok(())
    }

    /// Tells the visitor that nothing more will come. What it still sends can be received.
    pub fn close(&mut self, output: &mut Vec<u8>) {
        let at = output.len();
        if let Ok(mut writer) = self.writer() {
            output.resize(at + 8 * OVERHEAD, 0);
            let written = writer.close(&mut output[at..]).unwrap_or(0);
            output.truncate(at + written);
        }
        self.closing = true;
    }

    /// rustls gives the right to send only together with a look at the input, so it sees again what it still needs.
    fn writer(&mut self) -> Result<Writer<'_>, Error> {
        match &mut self.state {
            _ if self.closing => Err(Error::NotReady),
            State::Open(connection) => match connection.process_tls_records(&mut self.held).state {
                Ok(ConnectionState::WriteTraffic(writer)) => Ok(Writer::Server(writer)),
                _ => Err(Error::NotReady),
            },
            State::Client(connection, _) => match connection.process_tls_records(&mut self.held).state {
                Ok(ConnectionState::WriteTraffic(writer)) => Ok(Writer::Client(writer)),
                _ => Err(Error::NotReady),
            },
            _ => Err(Error::NotReady),
        }
    }

    fn opened(&self) -> Option<&CommonState> {
        match &self.state {
            State::Open(connection) => Some(connection),
            State::Client(connection, _) => Some(connection),
            _ => None,
        }
    }

    /// Whether this server has opened the connection.
    pub fn is_client(&self) -> bool {
        matches!(self.state, State::Client(..))
    }

    /// Whether this client has opened it, to the application with this name.
    pub fn is_by(&self, client: &Client, name: &str) -> bool {
        matches!(&self.state, State::Client(_, by) if by.is_same(client)) && self.name.as_deref() == Some(name)
    }

    pub fn ready(&self) -> bool {
        self.opened().is_some_and(|connection| !connection.is_handshaking())
    }

    /// The number of the site whose certificate and rules hold for this visitor.
    pub fn site(&self) -> usize {
        self.site
    }

    /// The name of the site that the visitor asked for, in lower case. Towards an application, the name it was asked for.
    pub fn server_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The protocol that was agreed, such as `h2`.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.opened()?.alpn_protocol()
    }

    pub fn version(&self) -> Option<ProtocolVersion> {
        self.opened()?.protocol_version()
    }

    pub fn cipher(&self) -> Option<CipherSuite> {
        Some(self.opened()?.negotiated_cipher_suite()?.suite())
    }

    /// As logs know it.
    pub fn version_name(&self) -> &'static str {
        match self.version() {
            Some(ProtocolVersion::TLSv1_3) => "TLSv1.3",
            Some(ProtocolVersion::TLSv1_2) => "TLSv1.2",
            _ => "",
        }
    }

    pub fn cipher_name(&self) -> &'static str {
        self.cipher().map_or("", cipher_name)
    }

    /// The group of the key exchange, once the handshake is over. A TLS 1.2 session that goes on has none.
    pub fn group(&self) -> Option<NamedGroup> {
        Some(self.opened()?.negotiated_key_exchange_group()?.name())
    }

    pub fn is_resumed(&self) -> bool {
        self.handshake() == Some(HandshakeKind::Resumed)
    }

    /// Whether the handshake was full, resumed, or needed a second round.
    pub fn handshake(&self) -> Option<HandshakeKind> {
        self.opened()?.handshake_kind()
    }

    /// The certificate of the visitor in DER, checked against the authorities of the site.
    pub fn client_certificate(&self) -> Option<&CertificateDer<'static>> {
        self.opened()?.peer_certificates()?.first()
    }

    /// The keys, for a kernel that takes over the encryption (kTLS), and what rustls needs to follow a change of keys.
    /// Everything received has to be used and everything in the output sent before.
    pub fn into_kernel(self) -> Result<(ExtractedSecrets, KernelConnection<ServerConnectionData>), Error> {
        match self.state {
            State::Open(connection) if self.held.is_empty() && !connection.is_handshaking() => {
                (*connection).dangerous_into_kernel_connection().map_err(Error::Tls)
            }
            _ => Err(Error::NotReady),
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").field("name", &self.server_name()).field("ready", &self.ready()).finish_non_exhaustive()
    }
}

/// rustls has a type for each side, with the same methods.
trait Side {
    type Data;
    fn process<'c, 'i>(&'c mut self, input: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data>;
}

impl Side for UnbufferedServerConnection {
    type Data = ServerConnectionData;
    fn process<'c, 'i>(&'c mut self, input: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(input)
    }
}

impl Side for UnbufferedClientConnection {
    type Data = ClientConnectionData;
    fn process<'c, 'i>(&'c mut self, input: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(input)
    }
}

/// Has rustls read a window that ends with one new record, whose text would begin at `text`. Returns how much of the front
/// is done with, whether nothing more will come, and what went wrong.
fn read<S: Side>(
    side: &mut S,
    window: &mut [u8],
    text: usize,
    plain: &mut Vec<Range<usize>>,
    output: &mut Vec<u8>,
) -> (usize, bool, Option<rustls::Error>) {
    let (mut used, mut closed, mut failure, mut messages) = (0, false, None, usize::MAX);
    while messages > 0 {
        let UnbufferedStatus { discard, state } = side.process(&mut window[used..]);
        match state {
            Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                while let Some(Ok(found)) = traffic.next_record() {
                    plain.push(text..text + found.payload.len());
                }
            }
            Ok(ConnectionState::EncodeTlsData(mut message)) => {
                append(&mut message, output);
                messages -= 1;
            }
            Ok(ConnectionState::TransmitTlsData(sent)) => sent.done(),
            Ok(ConnectionState::PeerClosed) => closed = true,
            // The next rounds take the alert. A record that could not be opened is still in the window, and rustls
            // must not see it twice. In that case the alert is the only message.
            Err(error) if failure.is_none() => {
                messages = if used + discard == window.len() { usize::MAX } else { 1 };
                failure = Some(error);
            }
            _ => {
                used += discard;
                break;
            }
        }
        used += discard;
    }
    (used, closed, failure)
}

/// The right to send, on either side.
enum Writer<'c> {
    Server(WriteTraffic<'c, ServerConnectionData>),
    Client(WriteTraffic<'c, ClientConnectionData>),
}

impl Writer<'_> {
    fn encrypt(&mut self, text: &[u8], output: &mut [u8]) -> Result<usize, EncryptError> {
        match self {
            Self::Server(writer) => writer.encrypt(text, output),
            Self::Client(writer) => writer.encrypt(text, output),
        }
    }

    fn close(&mut self, output: &mut [u8]) -> Result<usize, EncryptError> {
        match self {
            Self::Server(writer) => writer.queue_close_notify(output),
            Self::Client(writer) => writer.queue_close_notify(output),
        }
    }
}

/// The length of the first record when all of it is there. What cannot be a record is taken at once, to refuse it.
fn record_length(bytes: &[u8]) -> Option<usize> {
    let header = bytes.first_chunk()?;
    if !is_record(header) {
        return Some(bytes.len());
    }
    let length = length_of(header);
    (bytes.len() >= length).then_some(length)
}

/// Whether a record can begin like this.
fn is_record(bytes: &[u8]) -> bool {
    bytes.first_chunk().is_some_and(|header| (20..=24).contains(&header[0]) && header[1] == 3 && length_of(header) <= LONGEST)
}

fn length_of(header: &[u8; HEADER]) -> usize {
    HEADER + u16::from_be_bytes([header[3], header[4]]) as usize
}

/// What lies between the header of a record and its text: AES in TLS 1.2 sends a part of the nonce along.
fn nonce_length(connection: &CommonState) -> usize {
    use CipherSuite::{TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 as ECDSA, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 as RSA};
    match connection.negotiated_cipher_suite() {
        Some(suite) if suite.tls13().is_none() && !matches!(suite.suite(), ECDSA | RSA) => 8,
        _ => 0,
    }
}

fn append<Data>(message: &mut EncodeTlsData<'_, Data>, output: &mut Vec<u8>) {
    let at = output.len();
    // The first try only asks for the size.
    if let Err(EncodeError::InsufficientSize(needed)) = message.encode(&mut []) {
        output.resize(at + needed.required_size, 0);
        let written = message.encode(&mut output[at..]).unwrap_or(0);
        output.truncate(at + written);
    }
}

fn encrypt(writer: &mut Writer<'_>, text: &[u8], output: &mut Vec<u8>) -> Result<(), Error> {
    let at = output.len();
    let mut room = text.len() + (text.len() / LARGE + 1) * OVERHEAD;
    loop {
        output.resize(at + room, 0);
        let result = writer.encrypt(text, &mut output[at..]);
        output.truncate(at + *result.as_ref().unwrap_or(&0));
        match result {
            Ok(_) => return Ok(()),
            // The answer to new keys of the visitor goes first and needs more room.
            Err(EncryptError::InsufficientSize(needed)) if needed.required_size > room => room = needed.required_size,
            Err(_) => return Err(Error::NotReady),
        }
    }
}

/// The name that openssl has for the cipher, which is the one in most logs.
pub fn cipher_name(suite: CipherSuite) -> &'static str {
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => "ECDHE-ECDSA-AES128-GCM-SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => "ECDHE-ECDSA-AES256-GCM-SHA384",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => "ECDHE-RSA-AES128-GCM-SHA256",
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => "ECDHE-RSA-AES256-GCM-SHA384",
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE-RSA-CHACHA20-POLY1305",
        _ => "",
    }
}
