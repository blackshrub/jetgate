//! The memory of answers, shared by all threads of the server. It follows RFC 9111 for a shared cache, and offers
//! what operators know from the `proxy_cache` of nginx.
//!
//! It does no input or output and has no clock: every call gets `now`, in milliseconds since 1970.
#![forbid(unsafe_code)]
mod dates;
mod fill;
pub mod heads;
mod room;
mod rules;
mod settings;
mod shard;
mod store;
mod stored;
mod vary;
mod wait;

pub use fill::Fill;
pub use settings::{Settings, Stale};
pub use store::{Ask, Found, Numbers, Store};
pub use stored::Stored;
pub use wait::Ticket;
