//! HTTP/3 for one worker, RFC 9114 and RFC 9204 on quinn-proto.
mod addresses;
mod connection;
mod endpoint;
mod frame;
mod pace;
pub mod qpack;
mod session;
mod table;

pub use connection::{Arrival, Body, Handler, Map, Stream};
pub use endpoint::{Endpoint, Home, Transmit, home};
pub use session::Handshake;

use std::time::Duration;

/// What one client, or all of them together, may use of a worker.
#[derive(Clone, Debug)]
pub struct Limits {
    pub connections: usize,
    /// With this many handshakes open, a client has to show first that its address is its own.
    pub handshakes: usize,
    pub streams: u32,
    pub stream_window: u32,
    /// What the server keeps for one client before it is read, also the heads that are not complete yet. At least `fields`.
    pub connection_window: u32,
    /// How much of the answers on one connection may wait for the client.
    pub send_window: u32,
    /// The size of all fields of a request, with 32 bytes more for each. The server does not hear of a head with more, the
    /// client gets 431.
    pub fields: u32,
    pub idle: Duration,
    /// How long the head of a request may take.
    pub head: Duration,
    pub extended_connect: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 20_000,
            handshakes: 200,
            streams: 100,
            stream_window: 256 << 10,
            connection_window: 1 << 20,
            send_window: 1 << 20,
            fields: 32 << 10,
            idle: Duration::from_secs(30),
            head: Duration::from_secs(10),
            extended_connect: false,
        }
    }
}

/// RFC 9114 section 8.1 and RFC 9204 section 6.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u32)]
pub enum Code {
    NoError = 0x100,
    InternalError = 0x102,
    StreamCreation = 0x103,
    ClosedCriticalStream = 0x104,
    FrameUnexpected = 0x105,
    Frame = 0x106,
    ExcessiveLoad = 0x107,
    Id = 0x108,
    Settings = 0x109,
    MissingSettings = 0x10a,
    RequestRejected = 0x10b,
    RequestCancelled = 0x10c,
    RequestIncomplete = 0x10d,
    Message = 0x10e,
    Connect = 0x10f,
    Decompression = 0x200,
    EncoderStream = 0x201,
    DecoderStream = 0x202,
}

impl From<Code> for quinn_proto::VarInt {
    fn from(code: Code) -> Self {
        Self::from_u32(code as u32)
    }
}

/// What a broken rule ends.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    Connection(Code),
    Stream(Code),
}
