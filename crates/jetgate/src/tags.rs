//! The names of contents, which come as `ETag`, and how visitors ask with them.
use crate::{http::Names, known::Known};
use std::{borrow::Cow, iter};

/// Stands at the end of the name of an answer that this server has made smaller. Its bytes are others, so it cannot have the same name.
/// But the application must get back the one that it has given: many compare it byte by byte, and with `If-Match` they do not change
/// anything for a weak one.
const MARK: &[u8] = b"~jet\"";

/// The name of a smaller form. One that is weak already stands for all forms. Nothing if it is no proper name.
pub fn marked(tag: &[u8]) -> Option<Cow<'_, [u8]>> {
    match tag {
        [b'W', b'/', b'"', .., b'"'] => Some(tag.into()),
        [b'"', inner @ .., b'"'] => Some([b"W/\"", inner, MARK].concat().into()),
        _ => None,
    }
}

/// A list of names as the application has given them.
pub fn unmarked(list: &[u8]) -> Cow<'_, [u8]> {
    let (mut out, mut rest) = (Vec::new(), list);
    while let Some(end) = find(rest, MARK) {
        // No name has a quote in it.
        let Some(start) = rest[..end].iter().rposition(|&c| c == b'"') else { return list.into() };
        out.extend_from_slice(rest[..start].strip_suffix(b"W/").unwrap_or(&rest[..start]));
        out.extend_from_slice(&rest[start..end]);
        out.push(b'"');
        rest = &rest[end + MARK.len()..];
    }
    if out.is_empty() { list.into() } else { [&out, rest].concat().into() }
}

/// What a visitor who has a content already is told about it: the name that the visitor knows.
/// A date or wildcard names no particular form, so use the one a full response would send.
pub fn held<'t>(known: &Known, tag: &'t [u8], compressed: bool) -> Cow<'t, [u8]> {
    let Some(marked) = marked(tag) else { return tag.into() };
    let mut named = false;
    for list in known.header(b"if-none-match") {
        if find(list, &marked).is_some() {
            return marked;
        }
        named |= list.trim_ascii() != b"*";
    }
    if compressed && !named { marked } else { tag.into() }
}

/// The header lines that an application must get in another way than they came.
pub fn given(known: &Known, replaced: &Names) -> Vec<(&'static str, Vec<u8>)> {
    if known.is_plain() {
        return Vec::new();
    }
    let names = ["if-match", "if-none-match"].into_iter().filter(|name| !replaced.has(name.as_bytes()));
    let is_marked = |name: &&str| known.header(name.as_bytes()).any(|list| find(list, MARK).is_some());
    let lists = |name: &'static str| known.header(name.as_bytes()).map(move |list| (name, unmarked(list).into_owned()));
    names.filter(is_marked).flat_map(lists).collect()
}

/// Whether a list has this very content in it.
pub fn names(list: &[u8], own: Option<&[u8]>, weak_too: bool) -> bool {
    // A name may be marked as weak, by whoever made it or by somebody in between. That makes no difference for a copy.
    let bare = |tag| if weak_too { <[u8]>::strip_prefix(tag, b"W/").unwrap_or(tag) } else { tag };
    let own = own.map(bare).filter(|own| !own.starts_with(b"W/"));
    each(list).any(|tag| tag == b"*" || Some(bare(tag)) == own)
}

/// The names in a list. There may be commas in them.
fn each(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    iter::from_fn(move || {
        rest = &rest[rest.iter().position(|c| !b", \t".contains(c))?..];
        let start = if rest.starts_with(b"W/\"") { 3 } else { 1 };
        let quoted = || rest[start..].iter().position(|&c| c == b'"').map(|end| start + end + 1);
        let end = if rest[start - 1] == b'"' { quoted() } else { None };
        let end = end.or_else(|| rest.iter().position(|&c| c == b',')).unwrap_or(rest.len());
        let (tag, after) = rest.split_at(end);
        rest = after;
        Some(tag.trim_ascii_end())
    })
}

fn find(text: &[u8], part: &[u8]) -> Option<usize> {
    text.windows(part.len()).position(|window| window == part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_names() {
        for (list, own, copy, same) in [
            ("\"a\"", "\"a\"", true, true),
            ("\"b\", W/\"a\"", "\"a\"", true, false),
            ("\"a\"", "W/\"a\"", true, false),
            ("W/\"a\"", "W/\"a\"", true, false),
            ("\"b\"", "\"a\"", false, false),
            ("*", "\"a\"", true, true),
            // There can be commas in a name, and not everything is one.
            ("\"b\", \"x,y\"", "\"x,y\"", true, true),
            ("\"b,\"a\"", "\"a\"", false, false),
            ("a, W/, \"b", "\"a\"", false, false),
            (" , ", "\"a\"", false, false),
            ("", "\"a\"", false, false),
        ] {
            let is = |weak_too| names(list.as_bytes(), Some(own.as_bytes()), weak_too);
            assert_eq!((is(true), is(false)), (copy, same), "{list} and {own}");
        }
        assert!(!names(b"\"a\"", None, true));
        assert!(names(b"*", None, true), "there is something, whatever its name is");
    }

    #[test]
    fn an_application_gets_its_own_names_back() {
        for (own, told) in [("\"a\"", "W/\"a~jet\""), ("\"x,y\"", "W/\"x,y~jet\""), ("\"\"", "W/\"~jet\""), ("W/\"a\"", "W/\"a\"")] {
            assert_eq!(marked(own.as_bytes()).unwrap(), told.as_bytes());
            assert_eq!(unmarked(told.as_bytes()), own.as_bytes());
        }
        assert!([&b"a"[..], b"\"", b"", b"W/a"].into_iter().all(|tag| marked(tag).is_none()));
        for (list, wanted) in [
            ("W/\"a~jet\", \"b\", W/\"c~jet\"", "\"a\", \"b\", \"c\""),
            // Some leave out that it is weak.
            ("\"a~jet\"", "\"a\""),
            ("W/\"b\",W/\"a~jet\" ", "W/\"b\",\"a\" "),
            ("*", "*"),
            ("a~jet\"", "a~jet\""),
        ] {
            assert_eq!(unmarked(list.as_bytes()), wanted.as_bytes());
        }
    }
}
