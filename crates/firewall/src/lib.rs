//! A web application firewall that reads ModSecurity rules and is cheap enough to leave on.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::unwrap_used))]
pub mod audit;
pub mod bits;
pub mod body;
pub mod bytes;
mod chain;
pub mod engine;
mod filter;
mod fold;
mod fuzzy;
mod geo;
pub mod injection;
pub mod inspect;
pub mod judge;
mod literals;
mod memo;
pub mod memory;
pub mod model;
pub mod operator;
pub mod pattern;
pub mod profiles;
pub mod program;
mod script;
pub mod seclang;
pub mod secret;
pub mod source;
pub mod template;
pub mod transform;
pub mod vars;
