//! Field sections, RFC 9204 section 4.5. Our dynamic table has size 0, so all fields come from the static table or are spelled
//! out.
use super::{Code, Fault, table::STATIC};
use crate::fields::{Kind, is_about_connection, is_secret};
use crate::{Fields, huffman, integer};

const BROKEN: Fault = Fault::Connection(Code::Decompression);

/// Reads the fields of one HEADERS frame. `most` limits their size with 32 bytes more for each, as RFC 9114 counts it.
pub fn decode(mut from: &[u8], most: usize) -> Result<Fields, Fault> {
    let needed = integer::decode(&mut from, 8).map_err(|_| BROKEN)?;
    // Without entries of the dynamic table the base means nothing, but it may not be negative.
    let negative = from.first().is_some_and(|byte| byte & 0x80 != 0);
    integer::decode(&mut from, 7).map_err(|_| BROKEN)?;
    if needed != 0 || negative {
        return Err(BROKEN);
    }
    let mut fields = Fields::with_capacity(most.min(2 * from.len()), 16);
    let (mut plain_name, mut plain_value) = (Vec::new(), Vec::new());
    while let Some(&first) = from.first() {
        if first & 0x80 != 0 {
            let (name, value, kind) = entry(&mut from, 6)?;
            fields.add(name, value, 0, kind);
        } else {
            let name = match first >> 5 {
                2 | 3 => entry(&mut from, 4)?.0,
                1 => string(&mut from, 3, &mut plain_name)?,
                // What is left points into the dynamic table.
                _ => return Err(BROKEN),
            };
            fields.push(name, string(&mut from, 7, &mut plain_value)?);
        }
        if fields.size() > most {
            return Err(Fault::Stream(Code::ExcessiveLoad));
        }
    }
    Ok(fields)
}

/// An entry of the static table. The bit above the index tells which table is meant.
fn entry(from: &mut &[u8], prefix: u32) -> Result<(&'static [u8], &'static [u8], Kind), Fault> {
    let is_static = from.first().is_some_and(|byte| byte >> prefix & 1 == 1);
    let index = integer::decode(from, prefix).map_err(|_| BROKEN)?;
    let index = usize::try_from(index).unwrap_or(usize::MAX);
    let (name, value) = STATIC.get(index).copied().filter(|_| is_static).ok_or(BROKEN)?;
    Ok((name, value, kind(index)))
}

/// What `check_field` says to an entry of the static table.
fn kind(index: usize) -> Kind {
    match index {
        1 => Kind::Path,
        4 => Kind::Length,
        5 => Kind::Cookie,
        15..=21 => Kind::Method,
        22 | 23 => Kind::Scheme,
        // The authority has no value here, and only an answer has a status.
        0 | 24..=28 | 63..=71 => Kind::Unchecked,
        _ => Kind::Other,
    }
}

/// The bit above the length tells whether the text is in Huffman code. `plain` is where it goes then.
fn string<'a: 'b, 'b>(from: &mut &'a [u8], prefix: u32, plain: &'b mut Vec<u8>) -> Result<&'b [u8], Fault> {
    let coded = from.first().is_some_and(|byte| byte >> prefix & 1 == 1);
    let length = integer::decode(from, prefix).map_err(|_| BROKEN)?;
    let (text, rest) = from.split_at_checked(length as usize).ok_or(BROKEN)?;
    *from = rest;
    if !coded {
        return Ok(text);
    }
    plain.clear();
    huffman::decode(text, plain).map_err(|_| BROKEN)?;
    Ok(plain)
}

/// Writes the fields of one HEADERS frame, names in lower case. Fields about one connection of HTTP/1.1 are left out, because
/// a client has to refuse an answer that has them.
pub fn encode<'a>(status: Option<u16>, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, to: &mut Vec<u8>) {
    to.extend_from_slice(&[0, 0]);
    if let Some(status) = status {
        let digits = [status / 100, status / 10 % 10, status % 10].map(|digit| b'0' + digit as u8);
        write_field(b":status", &digits, to);
    }
    let mut lower = Vec::with_capacity(32);
    for (name, value) in fields {
        lower.clear();
        lower.extend(name.iter().map(u8::to_ascii_lowercase));
        if !is_about_connection(&lower) {
            write_field(&lower, value, to);
        }
    }
}

const LONGEST: usize = 32;
/// The static table ordered by the length of the names, and where each length starts. A search then has few names to compare.
static BY_LENGTH: ([u8; STATIC.len()], [u8; LONGEST + 2]) = {
    let (mut order, mut starts) = ([0; STATIC.len()], [0; LONGEST + 2]);
    let (mut filled, mut length) = (0, 0);
    while length <= LONGEST {
        starts[length] = filled as u8;
        let mut i = 0;
        while i < STATIC.len() {
            if STATIC[i].0.len() == length {
                order[filled] = i as u8;
                filled += 1;
            }
            i += 1;
        }
        length += 1;
    }
    starts[length] = filled as u8;
    assert!(filled == STATIC.len());
    (order, starts)
};

fn write_field(name: &[u8], value: &[u8], to: &mut Vec<u8>) {
    let (order, starts) = &BY_LENGTH;
    let length = name.len().min(LONGEST);
    let mut same_name = None;
    for &index in &order[starts[length].into()..starts[length + 1].into()] {
        let entry = STATIC[usize::from(index)];
        if entry.0 == name {
            if entry.1 == value {
                return integer::encode(index.into(), 6, 0xc0, to);
            }
            same_name.get_or_insert(index);
        }
    }
    // Asks proxies on the way not to put a secret into a table of theirs.
    let secret = u8::from(is_secret(name));
    match same_name {
        Some(index) => integer::encode(index.into(), 4, 0x50 | secret << 5, to),
        None => write_string(name, 3, 0x20 | secret << 4, to),
    }
    write_string(value, 7, 0, to);
}

/// `high` holds the bits above the one for Huffman code, which is used where it is shorter.
fn write_string(text: &[u8], prefix: u32, high: u8, to: &mut Vec<u8>) {
    let coded = huffman::length(text);
    if coded < text.len() {
        integer::encode(coded as u64, prefix, high | 1 << prefix, to);
        huffman::encode(text, to);
    } else {
        integer::encode(text.len() as u64, prefix, high, to);
        to.extend_from_slice(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::check_field;

    #[test]
    fn kinds_of_the_static_table() {
        for (index, (name, value)) in STATIC.iter().enumerate() {
            assert_eq!(kind(index), check_field(name, value).unwrap_or_default(), "{index}");
        }
    }

    const MOST: usize = 32 << 10;

    fn fields(pairs: &[(&str, &str)]) -> Fields {
        let mut fields = Fields::default();
        pairs.iter().for_each(|(name, value)| fields.push(name.as_bytes(), value.as_bytes()));
        fields
    }

    fn encoded(status: Option<u16>, pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(status, fields(pairs).iter(), &mut out);
        out
    }

    #[test]
    fn examples_of_the_rfc() {
        // B.1 is the only section there that needs no dynamic table.
        assert_eq!(decode(b"\0\0\x51\x0b/index.html", MOST), Ok(fields(&[(":path", "/index.html")])));
        // B.2 and B.4 count on entries that we never allowed.
        assert_eq!(decode(b"\x03\x81\x10\x11", MOST), Err(BROKEN));
        assert_eq!(decode(b"\x05\0\x80\xc1\x81", MOST), Err(BROKEN));
    }

    #[test]
    fn written_fields_are_read_again() {
        let long = "x".repeat(5000);
        let pairs = [
            ("content-type", "text/html; charset=utf-8"),
            ("content-length", "1234"),
            ("x-new", ""),
            ("x-long", &long),
            ("set-cookie", "a=ÿ"),
        ];
        let read = decode(&encoded(None, &pairs), MOST);
        assert_eq!(read, Ok(fields(&pairs)));
        for (name, value) in STATIC {
            let pair = [(std::str::from_utf8(name).unwrap(), std::str::from_utf8(value).unwrap())];
            let whole = encoded(None, &pair);
            assert!(whole.len() <= 4, "{pair:?} is in the table");
            assert_eq!(decode(&whole, MOST), Ok(fields(&pair)));
            let other = [(pair[0].0, "other")];
            assert_eq!(decode(&encoded(None, &other), MOST), Ok(fields(&other)));
        }
    }

    #[test]
    fn answers() {
        assert_eq!(encoded(Some(200), &[]), [0, 0, 0xc0 | 25]);
        for status in [100, 206, 299, 418, 999] {
            assert_eq!(decode(&encoded(Some(status), &[]), MOST), Ok(fields(&[(":status", &status.to_string())])));
        }
        let read =
            decode(&encoded(None, &[("Content-Type", "A"), ("Connection", "close"), ("Transfer-Encoding", "chunked"), ("X-B", "C")]), MOST);
        assert_eq!(read, Ok(fields(&[("content-type", "A"), ("x-b", "C")])));
        // The first byte of a secret has the bit N, by reference to a name and with the name spelled out.
        assert_eq!(encoded(None, &[("set-cookie", "a")])[2], 0x7e);
        assert_eq!(encoded(None, &[("etag", "a")])[2], 0x57);
    }

    #[test]
    fn size_is_limited() {
        let pairs = [("a", "b"), ("c", "d")];
        assert_eq!(decode(&encoded(None, &pairs), 68), Ok(fields(&pairs)));
        assert_eq!(decode(&encoded(None, &pairs), 67), Err(Fault::Stream(Code::ExcessiveLoad)));
    }

    #[test]
    fn broken_sections() {
        let cases: [&[u8]; 14] = [
            b"",
            b"\0",
            b"\x01\0",
            // The base is negative.
            b"\0\x80",
            b"\0\xff",
            // Into the dynamic table: indexed, by name, and both after the base.
            b"\0\0\x80",
            b"\0\0\x40\x01a",
            b"\0\0\x10",
            b"\0\0\0\x01a",
            // One entry more than there is, and a number that is too large.
            b"\0\0\xff\x24",
            b"\0\0\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
            // The text ends too early, and Huffman code that is filled up with 0.
            b"\0\0\x51\x02a",
            b"\0\0\x51",
            b"\0\0\x51\x81\0",
        ];
        for case in cases {
            assert_eq!(decode(case, MOST), Err(BROKEN), "{case:x?}");
        }
        // Any value of the base that is not negative will do.
        assert_eq!(decode(b"\0\x7f\x05\xc1", MOST), Ok(fields(&[(":path", "/")])));

        let whole = encoded(Some(200), &[("x-name", "some value"), ("server", "jetgate")]);
        for end in 0..whole.len() {
            let _ = decode(&whole[..end], MOST);
        }
        // Whatever the first bytes are, nothing panics.
        for first in 0..=u16::MAX {
            let [a, b] = first.to_be_bytes();
            let _ = decode(&[0, 0, a, b, 0x83, 0xff, 0x51, 0x82, 0x1c, 0x64], 200);
        }
    }
}
