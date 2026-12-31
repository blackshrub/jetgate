//! What ends a connection, RFC 9000 section 20.1.

/// Sent to the client in CONNECTION_CLOSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    No = 0x0,
    Internal = 0x1,
    ConnectionRefused = 0x2,
    FlowControl = 0x3,
    StreamLimit = 0x4,
    StreamState = 0x5,
    FinalSize = 0x6,
    FrameEncoding = 0x7,
    TransportParameter = 0x8,
    ConnectionIdLimit = 0x9,
    ProtocolViolation = 0xa,
    InvalidToken = 0xb,
    /// The application closes during the handshake, and strangers may read along: it does not say why.
    Application = 0xc,
    CryptoBufferExceeded = 0xd,
    KeyUpdate = 0xe,
    AeadLimitReached = 0xf,
}
