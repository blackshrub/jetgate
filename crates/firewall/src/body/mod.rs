//! Splits request bodies into the values rules look at.
pub mod guess;
pub mod json;
pub mod message;
pub mod multipart;
pub(crate) mod path;
pub mod schema;
pub mod xml;

use crate::transform::url_decode;

/// An error says why the rest of a body was not read. Rules see it in `REQBODY_ERROR`.
pub type Result<T = ()> = std::result::Result<T, &'static str>;

/// Receives what a body holds: a value of `var` with its name.
pub type Emit<'a> = dyn FnMut(crate::vars::Var, &[u8], &[u8]) -> Result + 'a;

// Rules compare these two texts.
pub const TOO_BIG: &str = "Request body excluding files is bigger than the maximum expected.";
pub const TOO_MANY: &str = "SecArgumentsLimit exceeded";

/// Walks `a=1&b=2`. Names and values arrive decoded. Returns whether every escape was valid.
pub fn arguments(data: &[u8], separator: u8, mut each: impl FnMut(&[u8], &[u8]) -> Result) -> Result<bool> {
    let mut valid = true;
    let (mut name, mut value) = (Vec::new(), Vec::new());
    let mut rest = data;
    while !rest.is_empty() {
        let end = memchr::memchr(separator, rest).unwrap_or(rest.len());
        let pair = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or(&[]);
        let (raw_name, raw_value) = match memchr::memchr(b'=', pair) {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        // Both, also when the name is not valid.
        valid &= decode(raw_name, &mut name) & decode(raw_value, &mut value);
        each(&name, &value)?;
    }
    Ok(valid)
}

fn decode(raw: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    if memchr::memchr2(b'%', b'+', raw).is_none() {
        out.extend_from_slice(raw);
        return true;
    }
    url_decode(raw, out);
    crate::operator::valid_url_encoding(raw)
}

/// Walks a `Cookie` header. Values are not decoded.
pub fn cookies(header: &[u8], mut each: impl FnMut(&[u8], &[u8])) {
    for part in header.split(|b| *b == b';') {
        let part = part.trim_ascii_start();
        match memchr::memchr(b'=', part) {
            Some(at) => each(&part[..at], &part[at + 1..]),
            None if !part.is_empty() => each(part, b""),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_arguments() {
        let mut got = Vec::new();
        let mut take = |n: &[u8], v: &[u8]| {
            got.push((n.to_vec(), v.to_vec()));
            if got.len() == 6 { Err("full") } else { Ok(()) }
        };
        assert_eq!(arguments(b"a=1&b=%zz", b'&', |_, _| Ok(())), Ok(false));
        assert_eq!(arguments(b"a=1&b&c=%41+%zz&=x&d=e=f&%zz=y&more", b'&', &mut take), Err("full"));
        let want: [(&[u8], &[u8]); 6] = [(b"a", b"1"), (b"b", b""), (b"c", b"A %zz"), (b"", b"x"), (b"d", b"e=f"), (b"%zz", b"y")];
        assert_eq!(got.len(), want.len());
        assert!(got.iter().zip(want).all(|((n, v), w)| (&n[..], &v[..]) == w));
    }

    #[test]
    fn splits_cookies() {
        let mut got = Vec::new();
        cookies(b"a=1; b=x y;c; =z;;", |n, v| got.push(format!("{}={}", n.escape_ascii(), v.escape_ascii())));
        assert_eq!(got, ["a=1", "b=x y", "c=", "=z"]);
    }
}
