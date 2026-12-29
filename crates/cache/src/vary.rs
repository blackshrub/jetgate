//! Several forms of one page, chosen by the headers of the request that `Vary` names.
use crate::{Settings, heads};
use std::sync::Arc;

/// What tells the forms of one page apart: the names from `Vary`, and what this request says to them.
#[derive(Debug, Default, Clone)]
pub struct Form {
    /// None: the page has one form for all.
    pub names: Option<Arc<[u8]>>,
    pub text: Vec<u8>,
    /// Stands for the text where a number is enough.
    pub number: u64,
}

/// The names in small letters, sorted, with commas between them. Error: `*`, no request can match it.
pub fn names(answer: &[u8], settings: &Settings) -> Result<Option<Arc<[u8]>>, ()> {
    if !settings.heeds("vary") {
        return Ok(None);
    }
    let mut names: Vec<_> = heads::values(answer, b"vary").flat_map(heads::items).map(<[u8]>::to_ascii_lowercase).collect();
    if names.iter().any(|name| name == b"*") {
        return Err(());
    }
    names.retain(|name| !(settings.one_coding && name == b"accept-encoding"));
    names.sort();
    names.dedup();
    Ok((!names.is_empty()).then(|| names.join(&b',').into()))
}

/// What the request says to these names. A missing header and an empty one are not the same.
pub fn text(names: &[u8], request: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(128);
    for name in names.split(|byte| *byte == b',') {
        let mut values = heads::values(request, name).peekable();
        text.extend_from_slice(name);
        if values.peek().is_some() {
            text.push(b':');
            add(&mut text, name, values.flat_map(heads::items));
        }
        text.push(b'\n');
    }
    text
}

/// The same, but as the request says it. Equal words mean equal forms, and to compare them is much faster.
/// A boundary cannot be confused with an empty value or a value spelling a header name.
pub fn words<'a>(names: &'a [u8], request: &'a [u8]) -> impl Iterator<Item = Option<&'a [u8]>> {
    let of = move |name: &'a [u8]| std::iter::once(None).chain(heads::values(request, name).map(Some));
    names.split(|byte| *byte == b',').flat_map(of)
}

/// Spaces, and how the values are spread over lines, make no difference. Neither do capital letters where the
/// standard says so, nor the order of `Accept-Encoding`.
fn add<'a>(text: &mut Vec<u8>, name: &[u8], items: impl Iterator<Item = &'a [u8]>) {
    if !name.starts_with(b"accept") {
        return items.for_each(|item| text.extend(item.iter().chain(b",")));
    }
    let mut items: Vec<_> = items.collect();
    if name == b"accept-encoding" {
        items.sort_by(|one, other| small(one).cmp(small(other)));
        items.dedup_by(|one, other| small(one).eq(small(other)));
    }
    items.into_iter().for_each(|item| text.extend(small(item).chain(*b",")));
}

/// In small letters, without spaces.
fn small(item: &[u8]) -> impl Iterator<Item = u8> {
    item.iter().filter(|byte| **byte != b' ').map(u8::to_ascii_lowercase)
}
