//! Reads the configuration of the server: its own language, and the files of other web servers.
#![forbid(unsafe_code)]

pub mod apache;
mod behind;
pub mod caddy;
mod convert;
pub mod encodings;
pub mod glob;
pub mod haproxy;
pub mod load;
pub mod model;
pub mod nginx;
pub mod pattern;
pub mod quick;
pub mod report;
pub mod secret;
mod texts;
pub mod tree;
pub mod types;
pub mod value;
pub mod words;
