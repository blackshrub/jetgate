//! Sign-in with OpenID Connect (Core 1.0): the authorization code with PKCE (RFC 7636).
//!
//! It does no input or output: answers, random bytes and the time are handed in.
//!
//! An [`Attempt`] leads the visitor to the [`Provider`]. The [`Exchange`] makes an ID token of the code that comes back, and the
//! [`Session`] is what remains of the token. [`Seal`] closes attempt and session for their cookies.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod attempt;
mod encode;
mod exchange;
mod provider;
mod seal;
mod session;

pub use attempt::Attempt;
pub use encode::printable;
pub use exchange::Exchange;
pub use provider::Provider;
pub use seal::{Purpose, Seal};
pub use session::{Expected, Session};
