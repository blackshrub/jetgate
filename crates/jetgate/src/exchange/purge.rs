//! Takes pages out of the caches: for a request that names one, and for `jetgate purge`.
use super::cached::{address, key, store};
use crate::{known::Known, route::Next};
use cache::Store;
use config::model::{Purge, TakeOut};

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
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for visitor in VISITORS {
        known.stands_for = Some(visitor);
        let key = match (&known.area.settings.cache.key, app) {
            (Some(text), _) => known.filled(text),
            (None, _) if is_many => address(known).to_vec(),
            (None, Some(app)) => key(known, app).to_vec(),
            (None, None) => continue,
        };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    known.stands_for = None;
    let own = store(known);
    let count = |key: &Vec<u8>| {
        let Some(end) = key.iter().rposition(|&c| c == b'*').filter(|_| is_many) else { return own.map_or(0, |store| store.purge(key)) };
        if known.area.settings.cache.key.is_some() {
            return own.map_or(0, |store| store.purge_beginning(&key[..end]));
        }
        // Other blocks of the site may keep theirs somewhere else.
        known.setup.live.stores.iter().map(|store| store.purge_beginning(&key[..end])).sum()
    };
    let count = keys.iter().map(count).sum();
    // A condition says nothing about how it went, as in NGINX Plus.
    if known.method() == b"PURGE" && !purge.from.is_empty() { told(count, purge.missing) } else { Next::Say(204, "", Vec::new()) }
}

/// Answers a request to a block that takes pages out.
pub fn take_out<'s>(known: &Known<'s>, what: &TakeOut) -> Next<'s> {
    let (store, _) = known.setup.store(what.store);
    told(out_of(store, &known.filled(&what.key)), what.missing)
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

/// Takes the page with this key out, or with a star at its end all whose keys begin so.
fn out_of(store: &Store, key: &[u8]) -> usize {
    if let Some(beginning) = key.strip_suffix(b"*") {
        return store.purge_beginning(beginning);
    }
    match store.purge(key) {
        // The keys that this server makes have more lines, which say who has made the page.
        0 => store.purge_beginning(&[key, b"\n"].concat()),
        count => count,
    }
}

/// Takes out what somebody has named on the command line: an address, or the key of a page.
pub fn by_name(stores: &[Store], name: &str) -> String {
    let names = match name.split_once("://") {
        Some((scheme @ ("http" | "https"), rest)) => vec![written(scheme, rest)],
        _ => vec![name.to_owned(), written("https", name), written("http", name)],
    };
    let count = names.iter().flat_map(|name| stores.iter().map(|store| out_of(store, name.as_bytes()))).sum();
    if name == "*" && count == 0 {
        return "The cache is empty already.\n".to_owned();
    }
    if count > 0 || name.ends_with('*') {
        return said(count);
    }
    format!(
        "{}Each address stands for itself, with the query behind it. For all that begin alike, put a star at the end: \
         jetgate purge 'https://example.org/news/*'\n",
        said(0)
    )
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
