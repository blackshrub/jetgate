//! Takes pages out of the caches: for a request that names one, and for `jetgate purge`. The other servers of a cluster do the same.
use super::cached::{NAMELESS, address, key, own_key};
use crate::{depot, known::Known, mates, reuse::Reused, route::Next, setup::Live};
use cache::Store;
use config::model::{Purge, TakeOut};
use std::slice;

/// A page is kept under the method and the scheme of the visitors who want it, and not of the one who wants it gone.
const VISITORS: [(&[u8], bool); 4] = [(b"GET", true), (b"GET", false), (b"HEAD", true), (b"HEAD", false)];

/// Takes out what a request asks to be gone. A star at the end of its address stands for all that begin so.
pub fn purge<'s>(known: &mut Known<'s>, purge: &'s Purge, next: Next<'s>) -> Next<'s> {
    let app = match &next {
        Next::Forward(app) => Some(*app),
        // Files are not kept, but what begins like this may be.
        Next::File(_) | Next::Refuse(404) => None,
        _ => return next,
    };
    let is_many = known.target().ends_with(b"*");
    let has_forms = known.area.settings.cache.has_forms;
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for visitor in VISITORS {
        known.rare.own().stands_for = Some(visitor);
        let key = match (&known.area.settings.cache.key, app) {
            (_, Some(app)) if !is_many && !has_forms => key(known, app),
            (Some(text), _) => own_key(known, text, !is_many && !has_forms),
            (None, _) if is_many || has_forms => address(known),
            (None, _) => continue,
        };
        let key = key.to_vec();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if let Some(rare) = known.rare.there() {
        rare.stands_for = None;
    }
    let live: &Live = &known.setup.live;
    let own = known.setup.ready(known.area).cache.as_ref().map(|(number, _)| *number);
    let from_own = |key: &[u8], is_beginning| own.map_or(0, |store| everywhere(live, Some(store), key, is_beginning));
    let count = |key: &Vec<u8>| {
        let Some(end) = key.iter().rposition(|&c| c == b'*').filter(|_| is_many) else {
            // Where there are more, the page may have been made for somebody who is not like the one who wants it gone.
            let others = if has_forms { from_own(&[key, &b"\n"[..]].concat(), true) } else { 0 };
            return from_own(key, false) + others;
        };
        if known.area.settings.cache.key.is_some() {
            return from_own(&key[..end], true);
        }
        // Other blocks of the site may keep theirs somewhere else.
        everywhere(live, None, &key[..end], true)
    };
    let count = keys.iter().map(count).sum();
    // A condition says nothing about how it went, as in NGINX Plus.
    if known.method() == b"PURGE" && !purge.from.is_empty() { told(count, purge.missing) } else { Next::Say(204, "", Vec::new()) }
}

/// Answers a request to a block that takes pages out.
pub fn take_out<'s>(known: &Known<'s>, what: &TakeOut) -> Next<'s> {
    let has_forms = known.setup.config().caches[what.store].has_forms;
    told(out_of(&known.setup.live, Some(what.store), &known.filled(&what.key), has_forms), what.missing)
}

/// Waits until the disk knows what was taken out, so that nobody hears of it and gets the old page after a crash.
pub async fn once_noted<'s>(known: &Known<'s>, next: Next<'s>) -> Next<'s> {
    let live = &known.setup.live;
    if depot::is_noted(live) || Reused::room().fill(depot::noted(live)).await { next } else { Next::Refuse(500) }
}

fn told<'s>(count: usize, missing: u16) -> Next<'s> {
    Next::Say(if count == 0 { missing } else { 200 }, "text/plain", said(count).into_bytes())
}

fn said(count: usize) -> String {
    match count {
        0 => "Nothing was kept for it.\n".to_owned(),
        1 => "One page was taken out of the cache.\n".to_owned(),
        _ => format!("{count} pages were taken out of the cache.\n"),
    }
}

/// Takes the page with this key out, or with a star at its end all whose keys begin so. `has_forms`: it may be there more than once, with
/// other lines behind its key.
fn out_of(live: &Live, store: Option<usize>, key: &[u8], has_forms: bool) -> usize {
    if let Some(beginning) = key.strip_suffix(b"*") {
        return everywhere(live, store, beginning, true);
    }
    let count = everywhere(live, store, key, false) + everywhere(live, store, &[key, NAMELESS].concat(), false);
    if count > 0 && !has_forms {
        return count;
    }
    // The keys that this server makes have more lines, which say who has made the page.
    count + everywhere(live, store, &[key, b"\n"].concat(), true)
}

/// Takes them out of the store with this number, or out of all without one, and has the other servers of the cluster do the same.
fn everywhere(live: &Live, store: Option<usize>, key: &[u8], is_beginning: bool) -> usize {
    mates::tell(live, store, key, is_beginning);
    let stores = store.map_or(&live.stores[..], |number| slice::from_ref(&live.stores[number]));
    stores.iter().map(|store| take(store, key, is_beginning)).sum()
}

/// Takes the page with this key out of one store, or all whose keys begin like it.
pub fn take(store: &Store, key: &[u8], is_beginning: bool) -> usize {
    if is_beginning { store.purge_beginning(key) } else { store.purge(key) }
}

/// Takes out what somebody has named on the command line: an address, or the key of a page.
pub fn by_name(live: &Live, name: &str) -> String {
    let names = match name.split_once("://") {
        Some((scheme @ ("http" | "https"), rest)) => vec![written(scheme, rest)],
        _ => vec![name.to_owned(), written("https", name), written("http", name)],
    };
    let count = names.iter().map(|name| out_of(live, None, name.as_bytes(), true)).sum();
    let mut answer = if name == "*" && count == 0 {
        "The cache is empty already.\n".to_owned()
    } else if count > 0 || name.ends_with('*') {
        said(count)
    } else {
        format!(
            "{}Each address stands for itself, with the query behind it. For all that begin alike, put a star at the end: \
             jetgate purge 'https://example.org/news/*'\n",
            said(0)
        )
    };
    if live.mates.is_some() {
        answer.push_str("The other servers of the cluster are told as well.\n");
    }
    answer
}

/// An address as it stands in a key.
fn written(scheme: &str, rest: &str) -> String {
    let (host, path) = rest.split_at(rest.find(['/', '?', '*']).unwrap_or(rest.len()));
    let host = host.to_ascii_lowercase();
    let usual = if scheme == "https" { ":443" } else { ":80" };
    let slash = if path.is_empty() || path.starts_with('?') { "/" } else { "" };
    format!("{scheme}://{}{slash}{path}", host.strip_suffix(usual).unwrap_or(&host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_written_like_a_key() {
        for (name, wanted) in [
            ("Example.org", "https://example.org/"),
            ("example.org:443/News?a=B", "https://example.org/News?a=B"),
            ("example.org:8443?a", "https://example.org:8443/?a"),
            ("example.org/*", "https://example.org/*"),
            ("*", "https://*"),
        ] {
            assert_eq!(written("https", name), wanted);
        }
        assert_eq!(written("http", "example.org:80/a"), "http://example.org/a");
    }
}
