//! HTTP/2 for one connection, RFC 9113, without any I/O.
mod connection;
pub mod hpack;

pub use connection::{Code, Connection, Error, Handler, Limits};
