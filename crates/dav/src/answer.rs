//! The XML of the answers.

use crate::header::decoded;
use crate::xml::{begin, escape, put};
use crate::{Asked, Held, Locks, Name, Properties};
use std::{collections::BTreeSet, io::Write};

const HEAD: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n";
const PROPERTIES: [&str; 9] = [
    "resourcetype",
    "getcontentlength",
    "getlastmodified",
    "getetag",
    "getcontenttype",
    "creationdate",
    "displayname",
    "supportedlock",
    "lockdiscovery",
];
/// Both dates have a four-digit year.
const FIRST: i64 = -62_135_596_800;
const LAST: i64 = 253_402_300_799;

/// A file or a folder.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// Its path with %XX. That of a folder should end with a slash.
    pub href: &'a [u8],
    pub is_folder: bool,
    pub size: u64,
    /// In seconds since 1970.
    pub changed: i64,
    /// With its quotes. Empty: it has none.
    pub etag: &'a [u8],
    /// The type of the content. Empty: it is not known.
    pub kind: &'a [u8],
    /// The locks to consult, the path on disk and the current time in seconds.
    pub locks: Option<(&'a Locks, &'a [u8], u64)>,
    /// What programs have given to it.
    pub own: &'a Properties,
}

/// Whether the server knows a property by itself, for some files at least. Nobody can set it.
pub fn is_live(name: &Name) -> bool {
    PROPERTIES.iter().any(|own| name.is(own))
}

/// Begins the body of a 207. After it comes any number of `entry`, `refused` and `patched`, then `end`.
pub fn start(out: &mut Vec<u8>) {
    put(out, HEAD);
    put(out, "<D:multistatus xmlns:D=\"DAV:\">");
}

/// What was asked about one file or folder. A property that it does not have comes with a 404.
pub fn entry(asked: &Asked, entry: &Entry, out: &mut Vec<u8>) {
    response(entry.href, out);
    let before = out.len();
    put(out, "<D:propstat><D:prop>");
    let own = PROPERTIES.iter().filter(|name| has(name, entry));
    let mut missing = Vec::new();
    let mut is_empty = true;
    match asked {
        Asked::All => {
            own.for_each(|name| property(name, entry, out));
            entry.own.iter().for_each(|(_, text)| out.extend_from_slice(text));
        }
        Asked::Names => {
            own.for_each(|name| ["<D:", name, "/>"].iter().for_each(|part| put(out, part)));
            for (name, _) in entry.own.iter() {
                begin(name, out);
                put(out, "/>");
            }
        }
        Asked::These(names) => {
            for name in names {
                if let Some(own) = PROPERTIES.iter().find(|own| name.is(own) && has(own, entry)) {
                    property(own, entry, out);
                    is_empty = false;
                } else if let Some(text) = entry.own.get(name) {
                    out.extend_from_slice(text);
                    is_empty = false;
                } else {
                    missing.push(name);
                }
            }
        }
    }
    if is_empty && !missing.is_empty() {
        out.truncate(before);
    } else {
        put(out, "</D:prop>");
        state(200, out);
        put(out, "</D:propstat>");
    }
    without_values(&missing, 404, out);
    put(out, "</D:response>");
}

/// One file or folder with which something could not be done, such as a member of a folder that is deleted.
pub fn refused(href: &[u8], status: u16, out: &mut Vec<u8>) {
    response(href, out);
    state(status, out);
    put(out, "</D:response>");
}

/// The answer to a PROPPATCH: what has become of each property.
pub fn patched(href: &[u8], said: &[(Name, u16)], out: &mut Vec<u8>) {
    response(href, out);
    for status in said.iter().map(|(_, status)| *status).collect::<BTreeSet<_>>() {
        let names: Vec<&Name> = said.iter().filter(|(_, own)| *own == status).map(|(name, _)| name).collect();
        without_values(&names, status, out);
    }
    put(out, "</D:response>");
}

/// Ends the body of a 207.
pub fn end(out: &mut Vec<u8>) {
    put(out, "</D:multistatus>\n");
}

/// The body of the answer to a LOCK. The lock still lasts for `seconds`.
pub fn locked(held: &Held, seconds: u32, out: &mut Vec<u8>) {
    put(out, HEAD);
    put(out, "<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>");
    active(held, seconds, out);
    put(out, "</D:lockdiscovery></D:prop>\n");
}

fn response(href: &[u8], out: &mut Vec<u8>) {
    put(out, "<D:response><D:href>");
    address(href, false, out);
    put(out, "</D:href>");
}

fn state(status: u16, out: &mut Vec<u8>) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        423 => "Locked",
        424 => "Failed Dependency",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        507 => "Insufficient Storage",
        _ => "",
    };
    let _ = write!(out, "<D:status>HTTP/1.1 {status} {reason}</D:status>");
}

/// These names with one status. No names: nothing.
fn without_values(names: &[&Name], status: u16, out: &mut Vec<u8>) {
    if names.is_empty() {
        return;
    }
    put(out, "<D:propstat><D:prop>");
    for name in names {
        begin(name, out);
        put(out, "/>");
    }
    put(out, "</D:prop>");
    state(status, out);
    put(out, "</D:propstat>");
}

fn has(name: &str, entry: &Entry) -> bool {
    match name {
        "getcontentlength" => !entry.is_folder,
        "getcontenttype" => !entry.is_folder && !entry.kind.is_empty(),
        "getetag" => !entry.etag.is_empty(),
        _ => true,
    }
}

fn property(name: &str, entry: &Entry, out: &mut Vec<u8>) {
    let _ = write!(out, "<D:{name}>");
    match name {
        "resourcetype" if entry.is_folder => put(out, "<D:collection/>"),
        "getcontentlength" => drop(write!(out, "{}", entry.size)),
        "getlastmodified" => modified(entry.changed, out),
        // The time at which a file was made is not known. Explorer shows this one.
        "creationdate" => created(entry.changed, out),
        "getetag" => escape(&String::from_utf8_lossy(entry.etag), out),
        "getcontenttype" => escape(&String::from_utf8_lossy(entry.kind), out),
        "displayname" => shown(entry.href, out),
        "supportedlock" => {
            for scope in ["exclusive", "shared"] {
                put(out, "<D:lockentry>");
                kind(scope, out);
                put(out, "</D:lockentry>");
            }
        }
        "lockdiscovery" => {
            if let Some((locks, path, now)) = entry.locks {
                for held in locks.over(path, now) {
                    active(held, held.left(now), out);
                }
            }
        }
        _ => {}
    }
    let _ = write!(out, "</D:{name}>");
}

fn kind(scope: &str, out: &mut Vec<u8>) {
    let _ = write!(out, "<D:lockscope><D:{scope}/></D:lockscope><D:locktype><D:write/></D:locktype>");
}

fn active(held: &Held, seconds: u32, out: &mut Vec<u8>) {
    put(out, "<D:activelock>");
    kind(if held.is_shared { "shared" } else { "exclusive" }, out);
    let _ = write!(out, "<D:depth>{}</D:depth><D:owner>", if held.is_deep { "infinity" } else { "0" });
    out.extend_from_slice(&held.owner);
    let _ = write!(out, "</D:owner><D:timeout>Second-{seconds}</D:timeout><D:locktoken><D:href>opaquelocktoken:");
    out.extend_from_slice(&held.token);
    put(out, "</D:href></D:locktoken><D:lockroot><D:href>");
    address(&held.href, false, out);
    put(out, "</D:href></D:lockroot></D:activelock>");
}

/// Writes a path as an address. `is_plain`: it has no %XX yet, so that its `%` is a sign like others.
fn address(path: &[u8], is_plain: bool, out: &mut Vec<u8>) {
    for &byte in path {
        match byte {
            b'&' => put(out, "&amp;"),
            b'%' if !is_plain => out.push(byte),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => out.push(byte),
            b'/' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' => {
                out.push(byte);
            }
            _ => drop(write!(out, "%{byte:02X}")),
        }
    }
}

/// Writes the name of a file for people. The root is `/`.
fn shown(href: &[u8], out: &mut Vec<u8>) {
    let path = href.strip_suffix(b"/").unwrap_or(href);
    let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    let name = decoded(name).unwrap_or_else(|| name.to_vec());
    escape(if name.is_empty() { "/".into() } else { String::from_utf8_lossy(&name) }.as_ref(), out);
}

/// `Sun, 09 Sep 2001 01:46:40 GMT`
fn modified(seconds: i64, out: &mut Vec<u8>) {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (days, year, month, day) = date(seconds);
    let (name, month) = (DAYS[days.rem_euclid(7) as usize], MONTHS[month as usize - 1]);
    let _ = write!(out, "{name}, {day:02} {month} {year:04} ");
    clock(seconds, out);
    put(out, " GMT");
}

/// `2001-09-09T01:46:40Z`
fn created(seconds: i64, out: &mut Vec<u8>) {
    let (_, year, month, day) = date(seconds);
    let _ = write!(out, "{year:04}-{month:02}-{day:02}T");
    clock(seconds, out);
    put(out, "Z");
}

fn clock(seconds: i64, out: &mut Vec<u8>) {
    let seconds = seconds.clamp(FIRST, LAST).rem_euclid(86_400);
    let _ = write!(out, "{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60);
}

/// The days since 1970, and the year, the month and the day.
fn date(seconds: i64) -> (i64, i64, i64, i64) {
    let days = seconds.clamp(FIRST, LAST).div_euclid(86_400);
    // Counted from March of the year 0, a leap day is the last day of its year. 400 years always have 146,097 days.
    let since = days + 719_468;
    let (era, day) = (since / 146_097, since % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (days, era * 400 + year + i64::from(month <= 2), month, day)
}
