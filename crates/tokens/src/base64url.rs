//! The base64 of tokens and keys: letters that are safe in addresses, and no `=` at the end (RFC 7515, 2).

/// What each letter stands for. Everything else has bits above the sixth.
const VALUES: [u8; 256] = {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut values = [255; 256];
    let mut at = 0;
    while at < letters.len() {
        values[letters[at] as usize] = at as u8;
        at += 1;
    }
    values
};

/// `None` for any other letter, and for bits left over at the end that are not zero:
/// otherwise one token could be written in several ways.
pub fn read(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for part in text.chunks(4) {
        let (mut bits, mut seen) = (0u32, 0);
        for letter in part {
            let value = VALUES[usize::from(*letter)];
            seen |= value;
            bits = bits << 6 | u32::from(value);
        }
        match part.len() {
            _ if seen > 63 => return None,
            4 => out.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]),
            3 if bits & 3 == 0 => out.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
            2 if bits & 15 == 0 => out.push((bits >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}
