//! Reads the configuration of the server: its own language, and the files of other web servers.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::unwrap_used))]

pub mod allowed;
pub mod apache;
pub mod apart;
mod behind;
pub mod caddy;
pub mod containers;
mod convert;
mod drives;
pub mod encodings;
pub mod glob;
pub mod haproxy;
mod late;
pub mod led;
pub mod load;
mod methods;
pub mod model;
pub mod nginx;
mod passed;
pub mod pattern;
pub mod quick;
pub mod report;
pub mod secret;
pub mod spelling;
mod texts;
pub mod tree;
pub mod types;
pub mod value;
mod visitor;
pub mod words;
