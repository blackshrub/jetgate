//! Several forms of one page, chosen by the headers of the request that `Vary` names.
use crate::{Settings, heads};
use std::sync::Arc;

/// The header lines of a request, `name: value\r\n` each. `Vary` means them as the application gets them, and some may be other lines than the
/// visitor has sent.
#[derive(Clone, Copy)]
pub struct Head<'a> {
    pub sent: &'a [u8],
    pub told: Option<&'a dyn Told>,
}

/// Knows what an application gets in place of the lines of a visitor.
pub trait Told {
    /// Whether lines with this name are not passed on as they came.
    fn has(&self, name: &[u8]) -> bool;
    /// All lines as the application gets them.
    fn lines(&self) -> &[u8];
}

impl<'a> From<&'a [u8]> for Head<'a> {
    fn from(sent: &'a [u8]) -> Self {
        Self { sent, told: None }
    }
}

impl<'a> Head<'a> {
    /// The lines that say what this request says to these names. Hardly ever are they others than those of the visitor, so only then is
    /// anything written.
    pub fn for_names(&self, names: &[u8]) -> &'a [u8] {
        let told = self.told.filter(|told| names.split(|byte| *byte == b',').any(|name| told.has(name)));
        told.map_or(self.sent, Told::lines)
    }

    pub fn all(&self) -> &'a [u8] {
        self.told.map_or(self.sent, Told::lines)
    }
}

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
    if name != b"accept-encoding" {
        let language = name == b"accept-language";
        return items.for_each(|item| text.extend(small(item, language).chain(*b",")));
    }
    // Most visitors name only a few codings. Only a longer list needs a separate allocation.
    let mut few = [&[][..]; 8];
    let mut items = items;
    for (i, place) in few.iter_mut().enumerate() {
        let Some(item) = items.next() else { return codings(text, &mut few[..i]) };
        *place = item;
    }
    if let Some(next) = items.next() {
        let mut many = Vec::from(few);
        many.push(next);
        many.extend(items);
        codings(text, &mut many);
    } else {
        codings(text, &mut few);
    }
}

fn codings(text: &mut Vec<u8>, items: &mut [&[u8]]) {
    items.sort_unstable_by(|one, other| small(one, true).cmp(small(other, true)));
    for group in items.chunk_by(|one, other| small(one, true).eq(small(other, true))) {
        text.extend(small(group[0], true).chain(*b","));
    }
}

/// Language and coding lists allow a space or tab before a weight. Other fields can have quoted values.
fn small(item: &[u8], skip_tabs: bool) -> impl Iterator<Item = u8> {
    item.iter().filter(move |&&byte| byte != b' ' && (!skip_tabs || byte != b'\t')).map(u8::to_ascii_lowercase)
}
