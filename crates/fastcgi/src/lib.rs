//! Speaks with application servers: FastCGI (PHP-FPM), SCGI and uwsgi. Only the bytes: the server moves them.
//!
//! [`Params`] writes a request. The body follows it: in records with FastCGI ([`stdin`], then [`body_end`]), as it is
//! with the others. An answer from FastCGI goes through a [`Reader`]. The others send it plainly until the connection
//! ends. All three answer like a CGI program, with a [`head`] in front of the content.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod head;
mod reader;
mod request;

pub use head::{Field, Head, head};
pub use reader::{End, Part, Reader, Refused, log_line};
pub use request::{MAX_RECORD, Params, body_end, stdin, variable};

use std::fmt;

/// Why a request cannot be sent, or an answer cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The protocol has no room for params of this length.
    ParamsTooLong,
    /// A NUL ends a param of SCGI, so what follows it would be read as another one.
    Nul,
    /// A record does not begin with the version 1.
    Version(u8),
    /// An application never sends a record of this type.
    Record(u8),
    /// The last record has a wrong length, or a status that does not exist.
    End,
    HeadTooLong,
    /// Not a line of a head: it has no colon, or something else than a name in front of it.
    HeadLine,
    Status,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::ParamsTooLong => f.write_str("the params are too long for the protocol"),
            Self::Nul => f.write_str("a param has a NUL in it"),
            Self::Version(n) => write!(f, "the application sent a record of version {n} instead of 1"),
            Self::Record(n) => write!(f, "the application sent a record of the unexpected type {n}"),
            Self::End => f.write_str("the application ended the request with a broken record"),
            Self::HeadTooLong => f.write_str("the head of the answer is too long"),
            Self::HeadLine => f.write_str("the answer does not begin with proper header lines"),
            Self::Status => f.write_str("the answer has a wrong status"),
        }
    }
}

impl std::error::Error for Error {}
