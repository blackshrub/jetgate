//! Changes the cookies of an application, so that they fit the names and the paths that visitors use.
use crate::{http, known::Known};
use config::{
    model::{Cookies, Fits},
    value::Text,
};

const NAME: &[u8] = b"set-cookie";

/// Changes them in the head of an answer.
pub fn change(known: &Known, head: &mut Vec<u8>) {
    let cookies = &known.area.settings.cookies;
    if *cookies == Cookies::default() || http::values(head, NAME).next().is_none() {
        return;
    }
    let mut new = Vec::with_capacity(head.len() + 100);
    for line in head.split_inclusive(|&c| c == b'\n') {
        let name = line.get(..NAME.len() + 1).filter(|name| name[..NAME.len()].eq_ignore_ascii_case(NAME) && name.ends_with(b":"));
        let Some((name, mut value)) = name.and_then(|name| Some((name, changed(known, cookies, line[name.len()..].trim_ascii())?))) else {
            new.extend_from_slice(line);
            continue;
        };
        // Nothing in it can end the line.
        value.iter_mut().filter(|c| c.is_ascii_control() && **c != b'\t').for_each(|c| *c = b' ');
        [name, b" ", &value, b"\r\n"].iter().for_each(|part| new.extend_from_slice(part));
    }
    *head = new;
}

/// One cookie, `NAME=VALUE; Path=/; Secure`, with its parts changed. Nothing if it stays as it is.
fn changed(known: &Known, cookies: &Cookies, value: &[u8]) -> Option<Vec<u8>> {
    let mut parts = value.split(|&c| c == b';').map(<[u8]>::trim_ascii);
    let first = parts.next()?;
    let (name, Some(_)) = halves(first) else { return None };
    let flags = cookies.flags.iter().find(|(fits, _)| match fits {
        Fits::Text(text) => known.filled(text).eq_ignore_ascii_case(name),
        Fits::Pattern(pattern) => pattern.is_match(name),
    });
    let (mut is_new, mut out) = (flags.is_some(), first.to_vec());
    let flags = flags.map(|(_, flags)| flags.clone()).unwrap_or_default();
    for part in parts {
        let (key, text) = halves(part);
        let is = |name: &str| key.eq_ignore_ascii_case(name.as_bytes());
        // What the configuration has a word about comes at the end, or not at all.
        let has_word = is("secure") && flags.secure.is_some()
            || is("httponly") && flags.http_only.is_some()
            || is("samesite") && flags.same_site.is_some();
        if has_word {
            continue;
        }
        let new = text.and_then(|text| {
            if is("domain") {
                let is_it = |from: &[u8]| without_dot(text).eq_ignore_ascii_case(without_dot(from));
                first_of(known, &cookies.domains, text, |from, to| is_it(from).then_some(to))
            } else if is("path") {
                first_of(known, &cookies.paths, text, |from, to| moved(text, from, to))
            } else {
                None
            }
        });
        is_new |= new.is_some();
        match new {
            // Without a domain, a cookie is only for the name that the visitor has asked. Without a path, it is for the folder of the page.
            Some(new) if new.is_empty() => {}
            Some(new) => [b"; ", key, b"=", &new].iter().for_each(|part| out.extend_from_slice(part)),
            None => [b"; ", part].iter().for_each(|part| out.extend_from_slice(part)),
        }
    }
    if flags.secure == Some(true) {
        out.extend_from_slice(b"; Secure");
    }
    if flags.http_only == Some(true) {
        out.extend_from_slice(b"; HttpOnly");
    }
    if let Some(kind) = flags.same_site.filter(|kind| !kind.is_empty()) {
        out.extend_from_slice(b"; SameSite=");
        out.extend_from_slice(kind.as_bytes());
    }
    is_new.then_some(out)
}

/// What the first line that fits makes of a value.
fn first_of(known: &Known, lines: &[(Fits, Text)], value: &[u8], instead: impl Fn(&[u8], Vec<u8>) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    lines.iter().find_map(|(from, to)| match from {
        Fits::Text(from) => instead(&known.filled(from), known.filled(to)),
        Fits::Pattern(pattern) => known.with_found(pattern, value, |known| known.filled(to)),
    })
}

/// Puts another start before a path. A folder fits with its slash and without it, and `/app` does not fit `/apple`.
fn moved(path: &[u8], from: &[u8], mut to: Vec<u8>) -> Option<Vec<u8>> {
    let rest = match path.strip_prefix(from.strip_suffix(b"/").unwrap_or(from))? {
        [] => &[],
        [b'/', rest @ ..] => rest,
        _ => return None,
    };
    if !rest.is_empty() && !to.ends_with(b"/") {
        to.push(b'/');
    }
    to.extend_from_slice(rest);
    Some(to)
}

/// Browsers ignore a dot at the start of a domain.
fn without_dot(domain: &[u8]) -> &[u8] {
    domain.strip_prefix(b".").unwrap_or(domain)
}

/// What stands before the first `=`, and behind it.
fn halves(part: &[u8]) -> (&[u8], Option<&[u8]>) {
    let end = part.iter().position(|&c| c == b'=').unwrap_or(part.len());
    (part[..end].trim_ascii(), part.get(end + 1..).map(<[u8]>::trim_ascii))
}
