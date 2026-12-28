//! The spellings that addresses, forms, headers and cookies need.

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const NONE: u8 = 64;

/// The place of every byte in `LETTERS`.
const PLACES: [u8; 256] = {
    let mut places = [NONE; 256];
    let mut at = 0;
    while at < LETTERS.len() {
        places[LETTERS[at] as usize] = at as u8;
        at += 1;
    }
    places
};

/// Base64url without padding (RFC 4648, 5).
pub fn base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for part in bytes.chunks(3) {
        let bits = part.iter().fold(0u32, |bits, byte| (bits << 8) | u32::from(*byte)) << (8 * (3 - part.len()));
        out.extend((0..=part.len()).map(|at| char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63])));
    }
    out
}

/// Reads it back. The same bytes have one spelling only: the bits that are left over at the end are zero.
pub fn read_base64url(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for part in text.chunks(4) {
        let mut bits = 0u32;
        for letter in part {
            let place = PLACES[usize::from(*letter)];
            if place == NONE {
                return None;
            }
            bits = (bits << 6) | u32::from(place);
        }
        let spare = 8 - 2 * part.len();
        if part.len() == 1 || bits & ((1 << spare) - 1) != 0 {
            return None;
        }
        out.extend_from_slice(&(bits >> spare).to_be_bytes()[5 - part.len()..]);
    }
    Some(out)
}

/// Base64 for a header, with `+`, `/` and padding (RFC 4648, 4).
pub fn base64(bytes: &[u8]) -> String {
    let padding = bytes.len().next_multiple_of(3) - bytes.len();
    base64url(bytes).replace('-', "+").replace('_', "/") + &"=="[..padding]
}

/// Encodes everything but the letters, digits and signs that are safe everywhere (RFC 3986, 2.3). It fits a query and a form alike,
/// since a form reads `%20` as a space too.
pub fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `name=value&name=value` with encoded values.
pub fn fields(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(name, value)| format!("{name}={}", percent(value))).collect::<Vec<_>>().join("&")
}

/// An address with more fields at its end. It may have some of its own.
pub fn with_fields(address: &str, more: &[(&str, &str)]) -> String {
    let joint = match address.split_once('?') {
        None => "?",
        Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{address}{joint}{}", fields(more))
}

/// A text with words of somebody else in it, for one line of the log: at most 200 signs, all of them printable.
pub fn printable(text: &str) -> String {
    text.chars().take(200).map(|sign| if sign == ' ' || sign.is_ascii_graphic() { sign } else { '?' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_has_one_spelling_for_the_same_bytes() {
        // RFC 4648, 10, and the two letters that differ.
        let examples: [(&[u8], _, _); 6] = [
            (b"", "", ""),
            (b"f", "Zg", "Zg=="),
            (b"fo", "Zm8", "Zm8="),
            (b"foo", "Zm9v", "Zm9v"),
            (b"foob", "Zm9vYg", "Zm9vYg=="),
            (&[0xfb, 0xff, 0xfe], "-__-", "+//+"),
        ];
        for (bytes, url, plain) in examples {
            assert_eq!((base64url(bytes).as_str(), base64(bytes).as_str()), (url, plain));
            assert_eq!(read_base64url(url.as_bytes()).as_deref(), Some(bytes));
        }
        for wrong in ["Z", "Zh", "Zm9", "Zg==", "Zm+v", "Zm9v\n"] {
            assert_eq!(read_base64url(wrong.as_bytes()), None, "{wrong}");
        }
    }

    #[test]
    fn values_are_encoded() {
        assert_eq!(fields(&[("a", "b c&d=e/ä"), ("f", "-._~+")]), "a=b%20c%26d%3De%2F%C3%A4&f=-._~%2B");
    }
}
