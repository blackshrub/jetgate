//! The words of WebDAV (RFC 4918, class 1, 2 and 3): what programs ask that open a folder of the server as a drive,
//! and the XML of the answers.
//!
//! It touches no file and no socket. The time and random numbers are handed in.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod answer;
mod asked;
mod condition;
mod header;
mod locks;
mod own;
pub mod xml;

pub use answer::{Entry, end, entry, locked, patched, refused, start};
pub use asked::{Asked, Wish, lock, propfind};
pub use condition::{Tokens, conditions};
pub use header::{Depth, Method, depth, destination, method, overwrites, seconds};
pub use locks::{Blocked, Caller, Held, Locks, token};
pub use own::{Change, Properties, is_from_windows, proppatch};

/// Why a request is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    /// A header or the body is not what the protocol allows.
    Request,
    /// The target lies on another server.
    Elsewhere,
}

impl Wrong {
    pub const fn status(self) -> u16 {
        match self {
            Self::Request => 400,
            Self::Elsewhere => 502,
        }
    }
}

/// The name of a property, or of another element, as the reader of the bodies gives it.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Name {
    /// The namespace. Empty: it has none.
    pub space: Vec<u8>,
    pub name: Vec<u8>,
}

impl Name {
    /// Whether it is this name of the protocol itself.
    pub fn is(&self, name: &str) -> bool {
        self.space == b"DAV:" && self.name == name.as_bytes()
    }
}
