//! The server side of HTTP/2 without any I/O, and the parts of it that HTTP/3 needs too.
#![forbid(unsafe_code)]

mod fields;
pub mod huffman;
pub mod integer;

pub use fields::{Fields, Invalid, check_request, check_trailers};
