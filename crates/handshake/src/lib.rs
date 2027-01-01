//! The handshake of TLS 1.3, RFC 8446, on the side of the server, without any I/O and without records: QUIC carries the messages
//! in frames of its own, TCP in records. Written from the RFC. The arithmetic of the ciphers comes from AWS-LC.
//!
//! [`Server::read`] takes the messages of the client. [`Server::step`] gives what follows from them, step by step, so that the first
//! answer is on its way before the signature is made, which takes the longest.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod certificate;
mod exchange;
mod hello;
mod schedule;
mod server;

pub use certificate::{Identity, Key, Signer};
pub use exchange::Group;
pub use hello::{Hello, Numbers};
pub use schedule::{Expander, Hash, Secret, Suite};
pub use server::{Found, Keys, Level, One, Server, Site, Sites, Step, Tickets};

/// Why a handshake ends, RFC 8446 section 6.2. The numbers go to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Alert {
    UnexpectedMessage = 10,
    HandshakeFailure = 40,
    IllegalParameter = 47,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InternalError = 80,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    UnrecognizedName = 112,
    NoApplicationProtocol = 120,
}
