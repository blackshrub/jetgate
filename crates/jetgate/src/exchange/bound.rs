//! Applications that sign in a connection and not a request: NTLM does, and often Negotiate. Whatever comes over such a connection is
//! from the same visitor to them, so it belongs to the connection of that visitor and never goes back to the others.

use super::Client;
use crate::{
    application::{Connected, Seat},
    http,
    known::Known,
};
use std::rc::Rc;

/// Whether credentials, or an offer to sign in, are of this kind.
fn is_meant(value: &[u8]) -> bool {
    let scheme = value.trim_ascii().split(|&c| c == b' ').next().unwrap_or_default();
    scheme.eq_ignore_ascii_case(b"ntlm") || scheme.eq_ignore_ascii_case(b"negotiate")
}

/// Whether a request signs in the connection that brings it to the application.
pub fn signs_in(known: &Known) -> bool {
    known.header(b"authorization").any(is_meant)
}

/// Whether the application knows the visitor by the connection. The address of a page does not show that, so no store may answer.
pub fn is_personal(known: &Known) -> bool {
    known.seat().is_some() || signs_in(known)
}

/// Whether an answer offers to sign in the connection, and if so, whether it offers nothing else.
pub fn offer(r: &http::Response) -> Option<bool> {
    if r.status != 401 {
        return None;
    }
    let fields = r.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"www-authenticate"));
    let (mut is_there, mut is_all) = (false, true);
    for way in fields.flat_map(|(_, value)| value.split(|&c| c == b',')) {
        let is_meant = is_meant(way);
        (is_there, is_all) = (is_there || is_meant, is_all && is_meant);
    }
    is_there.then_some(is_all)
}

/// Gives the connection to this visitor. Where many requests come at once, it ends after the answer.
pub fn reserve(client: &Client<'_>, known: &Known<'_>, link: &Connected) {
    let seat = matches!(client, Client::One(_)).then(|| {
        known.seat().unwrap_or_else(|| {
            let seat = Rc::new(Seat::new(known.client.ip()));
            known.visitor.seat.set(seat.clone());
            seat
        })
    });
    link.reserve(seat.as_ref());
}
