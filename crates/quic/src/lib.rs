//! The server side of QUIC, RFC 9000, 9001 and 9002, without any I/O.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod acks;
mod address;
mod arriving;
mod congestion;
mod connection;
mod endpoint;
mod error;
mod frame;
mod ids;
mod items;
mod keys;
mod packet;
mod parameters;
mod ranges;
mod recovery;
mod search;
mod sending;
mod streams;
mod varint;

pub use connection::{Connection, Event, Scratch, Settings, Transmit};
pub use endpoint::{Arrived, Endpoint, Ids, Incoming};
pub use error::Error;
pub use parameters::Limits;
pub use streams::{Event as StreamEvent, Piece, StreamId, Streams};
