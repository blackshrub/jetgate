//! HTTP/2 for one connection, RFC 9113, without any I/O.
mod client;
mod connection;
pub mod hpack;

pub use client::{Answers, Client};
pub use connection::{Code, Connection, Error, Handler, Limits};
