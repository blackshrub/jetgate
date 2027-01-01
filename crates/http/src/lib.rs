//! The server side of HTTP/2 and HTTP/3 without any I/O. Both carry many requests at once in one connection, and share how they
//! write fields and what a request has to look like.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod fields;
pub mod http2;
pub mod http3;
pub mod huffman;
pub mod integer;
mod priority;

pub use bytes;
pub use fields::{Fields, Invalid, check_answer, check_request, check_trailers};
pub use priority::{Priority, Row};
