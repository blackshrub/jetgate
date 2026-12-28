//! What both sides have agreed on beyond the standard (`Sec-WebSocket-Extensions`).

/// Both sides may pack their messages (permessage-deflate, RFC 7692). It says for each side whether it
/// forgets the messages before, so that every one stands for itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Packed {
    pub client_forgets: bool,
    pub server_forgets: bool,
}

/// Reads the values of `Sec-WebSocket-Extensions` in the answer with 101.
///
/// # Errors
/// Something was agreed on that this crate cannot follow: another extension, or an unknown parameter.
#[allow(clippy::result_unit_err, reason = "there is only one, and it stands above")]
pub fn agreed<'a>(values: impl Iterator<Item = &'a [u8]>) -> Result<Option<Packed>, ()> {
    let mut found = None;
    let extensions = values.flat_map(|value| value.split(|byte| *byte == b',')).map(<[u8]>::trim_ascii);
    for extension in extensions.filter(|extension| !extension.is_empty()) {
        let mut parts = extension.split(|byte| *byte == b';').map(<[u8]>::trim_ascii);
        let is_known = parts.next().is_some_and(|name| name.eq_ignore_ascii_case(b"permessage-deflate"));
        if !is_known || found.is_some() {
            return Err(());
        }
        let mut packed = Packed::default();
        for part in parts {
            let (name, value) = match part.iter().position(|byte| *byte == b'=') {
                Some(at) => (&part[..at], Some(unquoted(&part[at + 1..]))),
                None => (part, None),
            };
            match (name.trim_ascii().to_ascii_lowercase().as_slice(), value) {
                (b"client_no_context_takeover", None) => packed.client_forgets = true,
                (b"server_no_context_takeover", None) => packed.server_forgets = true,
                // We keep the largest window, which holds the smaller ones.
                (
                    b"client_max_window_bits" | b"server_max_window_bits",
                    Some(b"8" | b"9" | b"10" | b"11" | b"12" | b"13" | b"14" | b"15"),
                ) => {}
                _ => return Err(()),
            }
        }
        found = Some(packed);
    }
    Ok(found)
}

/// A value may stand in quotes.
fn unquoted(value: &[u8]) -> &[u8] {
    let value = value.trim_ascii();
    value.strip_prefix(b"\"").and_then(|value| value.strip_suffix(b"\"")).unwrap_or(value)
}
