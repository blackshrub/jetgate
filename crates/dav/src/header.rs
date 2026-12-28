//! The method and the headers of a request.

use crate::Wrong;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Options,
    Propfind,
    Proppatch,
    Mkcol,
    Put,
    Delete,
    Copy,
    Move,
    Lock,
    Unlock,
}

/// The method with this name. `None`: WebDAV has no part in it.
pub fn method(name: &[u8]) -> Option<Method> {
    Some(match name {
        b"OPTIONS" => Method::Options,
        b"PROPFIND" => Method::Propfind,
        b"PROPPATCH" => Method::Proppatch,
        b"MKCOL" => Method::Mkcol,
        b"PUT" => Method::Put,
        b"DELETE" => Method::Delete,
        b"COPY" => Method::Copy,
        b"MOVE" => Method::Move,
        b"LOCK" => Method::Lock,
        b"UNLOCK" => Method::Unlock,
        _ => return None,
    })
}

/// How far a request goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Depth {
    /// The file or folder alone.
    Zero,
    /// With its members.
    One,
    /// With all below it.
    All,
}

/// The header `Depth`, or `otherwise` without one. `None`: it is wrong (400).
pub fn depth(value: Option<&[u8]>, otherwise: Depth) -> Option<Depth> {
    match value.map(<[u8]>::trim_ascii) {
        None => Some(otherwise),
        Some(b"0") => Some(Depth::Zero),
        Some(b"1") => Some(Depth::One),
        Some(word) => word.eq_ignore_ascii_case(b"infinity").then_some(Depth::All),
    }
}

/// The header `Overwrite`: whether a file that is there may be replaced. `None`: it is wrong (400).
pub fn overwrites(value: Option<&[u8]>) -> Option<bool> {
    match value.map(<[u8]>::trim_ascii) {
        None | Some(b"T" | b"t") => Some(true),
        Some(b"F" | b"f") => Some(false),
        Some(_) => None,
    }
}

/// The path of the header `Destination`, still with its %XX. It is a whole address at `host`, or a path alone.
/// Refused are a query, a fragment, and the names `.` and `..`, also when they are written with %XX.
pub fn destination<'a>(value: &'a [u8], host: &[u8]) -> Result<&'a [u8], Wrong> {
    let value = value.trim_ascii();
    let path = if value.starts_with(b"/") {
        value
    } else {
        let (address, usual) = without(value, b"https://")
            .map(|address| (address, 443))
            .or_else(|| without(value, b"http://").map(|address| (address, 80)))
            .ok_or(Wrong::Request)?;
        let end = address.iter().position(|byte| matches!(byte, b'/' | b'?' | b'#')).unwrap_or(address.len());
        let (there, path) = address.split_at(end);
        let ((there, port), (host, own)) = (parts(there, usual), parts(host, usual));
        if port != own || !there.eq_ignore_ascii_case(host) {
            return Err(Wrong::Elsewhere);
        }
        if path.is_empty() { b"/" } else { path }
    };
    let is_path = !path.starts_with(b"//") && !path.iter().any(|byte| matches!(byte, 0..=b' ' | b'?' | b'#' | 0x7f));
    let plain = decoded(path).filter(|plain| is_path && !plain.contains(&0)).ok_or(Wrong::Request)?;
    if plain.split(|byte| *byte == b'/').any(|part| matches!(part, b"." | b"..")) {
        return Err(Wrong::Request);
    }
    Ok(path)
}

/// Name and port of a host, `usual` if it names no port.
fn parts(host: &[u8], usual: u16) -> (&[u8], u16) {
    let digits = host.iter().rev().take_while(|byte| byte.is_ascii_digit()).count();
    let (name, number) = host.split_at(host.len() - digits);
    let port = if digits == 0 { Some(usual) } else { std::str::from_utf8(number).ok().and_then(|number| number.parse().ok()) };
    match (name.strip_suffix(b":"), port) {
        (Some(name), Some(port)) => (name, port),
        _ => (host, usual),
    }
}

/// For how many seconds a lock is wanted (`Timeout: Infinite, Second-600`): the first entry that is understood counts.
/// It is `most` at most, and without the header.
pub fn seconds(timeout: Option<&[u8]>, most: u32) -> u32 {
    let wanted = timeout.unwrap_or_default().split(|byte| *byte == b',').map(<[u8]>::trim_ascii).find_map(|entry| {
        if entry.eq_ignore_ascii_case(b"infinite") {
            return Some(most);
        }
        let digits = without(entry, b"second-").filter(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))?;
        Some(digits.iter().fold(0_u32, |sum, digit| sum.saturating_mul(10).saturating_add(u32::from(digit - b'0'))))
    });
    wanted.map_or(most, |wanted| wanted.min(most))
}

/// What follows `start`, which may be written in any case.
pub(crate) fn without<'a>(value: &'a [u8], start: &[u8]) -> Option<&'a [u8]> {
    let (head, rest) = value.split_at_checked(start.len())?;
    head.eq_ignore_ascii_case(start).then_some(rest)
}

/// The bytes that %XX stand for. `None`: one of them is not complete.
pub(crate) fn decoded(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |byte: Option<&u8>| char::from(*byte?).to_digit(16);
    let mut plain = Vec::with_capacity(text.len());
    let mut rest = text.iter();
    while let Some(&byte) = rest.next() {
        plain.push(if byte == b'%' { (digit(rest.next())? << 4 | digit(rest.next())?) as u8 } else { byte });
    }
    Some(plain)
}
