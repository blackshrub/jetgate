//! Finds files by names with stars in them.
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

/// All files whose names fit, in the order of their names. A star stands for any part of a name, a question mark for one letter.
pub fn find(base: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut found = paths(base, pattern);
    found.retain(|path| path.is_file());
    found
}

/// Expand the wildcards before checking what each path points to.
pub(super) fn paths(base: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut found = vec![if pattern.starts_with('/') { PathBuf::from("/") } else { base.to_owned() }];
    for part in Path::new(pattern).components() {
        let part = match part {
            Component::Normal(part) => part.to_string_lossy().into_owned(),
            Component::ParentDir => "..".to_owned(),
            _ => continue,
        };
        if !part.contains(['*', '?', '[']) {
            found.iter_mut().for_each(|path| path.push(&part));
            continue;
        }
        let mut next = Vec::new();
        for folder in found {
            let names = fs::read_dir(&folder).into_iter().flatten().flatten().map(|entry| entry.file_name());
            let mut names: Vec<_> = names.filter(|name| fits(part.as_bytes(), name.to_string_lossy().as_bytes())).collect();
            names.sort();
            next.extend(names.into_iter().map(|name| folder.join(name)));
        }
        found = next;
    }
    found
}

/// Whether something new at this path is what the pattern finds, or a folder with the content of `source` brings that along.
/// The folder around the path has to be there, without links in its name.
pub fn would_find(pattern: &Path, path: &Path, source: Option<&Path>) -> bool {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return false };
    let (name, parts) = (name.to_string_lossy(), pattern.components().collect::<Vec<_>>());
    let find = |base: &Path, parts: &[Component]| paths(base, &parts.iter().collect::<PathBuf>().to_string_lossy());
    (1..parts.len()).any(|at| {
        let rest = &parts[at + 1..];
        fits(parts[at].as_os_str().as_encoded_bytes(), name.as_bytes())
            && (rest.is_empty() || source.is_some_and(|source| find(source, rest).iter().any(|path| path.exists())))
            && find(Path::new("/"), &parts[..at]).iter().any(|path| path.canonicalize().is_ok_and(|path| path == folder))
    })
}

fn fits(pattern: &[u8], name: &[u8]) -> bool {
    // Hidden files want to be named.
    if name.first() == Some(&b'.') && pattern.first() != Some(&b'.') {
        return false;
    }
    match (pattern, name) {
        ([], []) => true,
        ([b'*', rest @ ..], _) => (0..=name.len()).any(|n| fits_rest(rest, &name[n..])),
        _ => fits_rest(pattern, name),
    }
}

fn fits_rest(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern, name) {
        ([], []) => true,
        ([b'*', rest @ ..], _) => (0..=name.len()).any(|n| fits_rest(rest, &name[n..])),
        ([b'?', pattern @ ..], [_, name @ ..]) => fits_rest(pattern, name),
        ([b'[', rest @ ..], [first, name @ ..]) => {
            let Some(end) = rest.iter().position(|&byte| byte == b']').filter(|&end| end > 0) else { return false };
            let (is_not, set) = if matches!(rest[0], b'!' | b'^') { (true, &rest[1..end]) } else { (false, &rest[..end]) };
            let in_range = set.windows(3).any(|part| part[1] == b'-' && (part[0]..=part[2]).contains(first));
            (set.contains(first) || in_range) != is_not && fits_rest(&rest[end + 1..], name)
        }
        ([a, pattern @ ..], [b, name @ ..]) => a == b && fits_rest(pattern, name),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_names() {
        for (pattern, name, expected) in [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf.tmp", false),
            ("*.conf", ".a.conf", false),
            ("a*b*c", "axxbyyc", true),
            ("a?c", "abc", true),
            ("[a-c]1", "b1", true),
            ("[!a-c]1", "b1", false),
            ("*", "", true),
        ] {
            assert_eq!(fits(pattern.as_bytes(), name.as_bytes()), expected, "{pattern} {name}");
        }
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).canonicalize().unwrap();
        for (pattern, path, source, expected) in [
            ("src/*.rs", "src/new.rs", None, true),
            ("src/*.rs", "src/new.txt", None, false),
            ("src/*.rs", "tests/new.rs", None, false),
            ("src/../src/new.rs", "src/new.rs", None, true),
            ("sr[a-c]/*.rs", "src/new.rs", None, true),
            ("*/lib.rs", "new", None, false),
            ("*/lib.rs", "new", Some("src"), true),
            ("*/lib.rs", "new", Some("tests"), false),
            ("new/*/matchers.rs", "new", Some("src/caddy"), true),
        ] {
            let source = source.map(|source| here.join(source));
            assert_eq!(would_find(&here.join(pattern), &here.join(path), source.as_deref()), expected, "{pattern} {path} {source:?}");
        }
        assert_eq!(find(Path::new(env!("CARGO_MANIFEST_DIR")), "s*c/li?.rs"), [Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")]);
    }
}
