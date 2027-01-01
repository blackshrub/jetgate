//! The memory of answers, shared by all threads of the server. It follows RFC 9111 for a shared cache, and offers
//! what operators know from the `proxy_cache` of nginx.
//!
//! It does no input or output and has no clock: every call gets `now`, in milliseconds since 1970.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
mod behind;
pub mod carry;
mod coming;
mod dates;
mod fill;
mod forms;
pub mod heads;
mod near;
mod room;
mod rules;
mod settings;
mod shard;
mod store;
mod stored;
mod vary;
mod wait;
mod watch;

pub use behind::{Behind, Index, Label, Removed};
pub use carry::{Arrived, Leaving, News, PageId};
pub use coming::{Coming, More};
pub use dates::{parse as read_date, parse_signed as read_file_date};
pub use fill::Fill;
pub use forms::{FORMS, Forms, KINDS, Making, Which};
pub use near::{Held, Look, Near};
pub use room::{Budget, Room};
pub use settings::{Settings, Stale};
pub use store::{Ask, Found, Numbers, Store};
pub use stored::Stored;
pub use vary::{Head, Told};
pub use wait::Ticket;
