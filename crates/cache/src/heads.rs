//! Header lines as HTTP/1.1 writes them: `name: value\r\n`.
use std::io::BufRead;

/// Every line, without its end.
fn rows(mut head: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (all, mut rest) = (head, head);
        // The library looks for the byte with the fast instructions of the processor.
        let length = rest.skip_until(b'\n').unwrap_or(0);
        head = &all[length..];
        (length > 0).then(|| all[..length].trim_ascii_end())
    })
}

fn split(row: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = row.iter().position(|byte| *byte == b':')?;
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte);
    let sound = colon > 0 && row[..colon].iter().all(is_name);
    sound.then(|| (&row[..colon], row[colon + 1..].trim_ascii()))
}

/// Names and values, without the spaces around a value. Damaged lines are left out.
pub fn lines(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    rows(head).filter_map(split)
}

/// The values of all lines with this name.
pub fn values<'a>(head: &'a [u8], name: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    let fits = move |row: &&[u8]| row.get(name.len()) == Some(&b':') && row[..name.len()].eq_ignore_ascii_case(name);
    rows(head).filter(fits).map(|row| row[name.len() + 1..].trim_ascii())
}

pub fn value<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
    values(head, name.as_bytes()).next()
}

/// The parts between commas. A comma between quotes does not count, if the quotes come in pairs.
pub fn items(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    let paired = value.iter().filter(|byte| **byte == b'"').count() % 2 == 0;
    let mut quoted = false;
    let ends = move |byte: &u8| {
        quoted ^= paired && *byte == b'"';
        *byte == b',' && !quoted
    };
    value.split(ends).map(<[u8]>::trim_ascii).filter(|item| !item.is_empty())
}

/// No line is damaged, continued on the next one, or carries a byte that could end it early.
pub(crate) fn sound(head: &[u8]) -> bool {
    let printable = |byte: &u8| *byte == b'\t' || (*byte >= b' ' && *byte != 127);
    rows(head).all(|row| row.is_empty() || split(row).is_some_and(|(_, value)| value.iter().all(printable)))
}

/// Lines that hold for one connection or one visitor only, and those the store writes itself.
const LEFT_OUT: [&str; 14] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "set-cookie",
    "age",
    "content-length",
    "x-accel-expires",
];

/// The lines that are kept with a page.
pub(crate) fn lasting(head: &[u8]) -> Vec<u8> {
    let named: Vec<&[u8]> = values(head, b"connection").flat_map(items).collect();
    let left_out = |name: &[u8]| {
        LEFT_OUT.iter().any(|other| name.eq_ignore_ascii_case(other.as_bytes()))
            || named.iter().any(|other| name.eq_ignore_ascii_case(other))
    };
    let mut kept = Vec::with_capacity(head.len());
    for (name, value) in lines(head).filter(|(name, _)| !left_out(name)) {
        push(&mut kept, name, value);
    }
    kept
}

/// The old lines, with those of the new head in place of the ones with the same name.
pub(crate) fn renewed(old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut all = Vec::with_capacity(old.len() + new.len());
    // Without a Date on the 304, count from receipt of the validation, not the original response.
    let keep = |name: &[u8]| !name.eq_ignore_ascii_case(b"date") && values(new, name).next().is_none();
    for (name, value) in lines(old).filter(|(name, _)| keep(name)) {
        push(&mut all, name, value);
    }
    for (name, value) in lines(new) {
        push(&mut all, name, value);
    }
    all
}

pub(crate) fn push(head: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    for part in [name, b": ", value, b"\r\n"] {
        head.extend_from_slice(part);
    }
}
