//! The TLS side of a server connection, without any I/O. The caller owns the sockets and the buffers.
//!
//! [`Tls`] is shared by all workers. It holds the [`Sites`] and gives a [`Connection`] to every visitor. A new set of
//! sites can be put in place at any time: visitors that come later get it, the others go on with what they have.
//!
//! Everything in [`Rules`] may differ from site to site, because a connection reads the name in the first message of the
//! visitor before it chooses them. HTTP/3 is the exception: it has one set of rules for all sites, and a site with
//! stricter ones is not served over HTTP/3 at all (see [`Tls::quic`]).
//!
//! A visitor can name one site in the handshake and another in the request. For a site that asks for a certificate, the
//! server has to compare the site of each request with [`Connection::site`].
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod certificate;
mod client;
mod connection;
mod identity;
mod locked;
mod quic;
mod sites;
mod tickets;

pub use certificate::{Certificate, Problem, authorities, private_key, revoked, time_of};
pub use client::Client;
pub use connection::{Connection, Error, Received, cipher_name};
pub use handshake::Sites as QuicSites;
pub use identity::Identity;
pub use rustls;
pub use sites::{Clients, Rules, Site, Sites, Tls, Version, group_name, is_quantum_safe};
pub use tickets::{Seed, ticket_seed, use_ticket_seed};
