//! Finds files by names with stars in them.
use plain::named::{self, From};
use std::{
    io::{Error, ErrorKind},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    str::Chars,
};

/// A folder that is there and cannot be listed.
pub struct Broken {
    pub folder: PathBuf,
    pub why: Error,
    /// A star has led to it, and it is in the hands of somebody else than root and whoever has the folder with the star.
    pub is_of_other: bool,
}

impl Broken {
    /// So many parts of the path were written by whoever wrote the pattern.
    fn new(folder: PathBuf, why: Error, written: usize) -> Self {
        let is_found = |path: &&Path| path.components().count() > written;
        let base = folder.ancestors().find(|path| !is_found(path)).and_then(|path| Some(named::metadata(path).ok()?.uid()));
        let mut found = folder.ancestors().take_while(is_found).filter_map(|path| From::Server.symlink_metadata(path).ok());
        let is_of_other = found.any(|about| about.uid() != 0 && Some(about.uid()) != base);
        Self { folder, why, is_of_other }
    }
}

/// All files whose names fit, in the order of their names. A star stands for any part of a name, a question mark for one letter.
pub fn find(base: &Path, pattern: &str) -> (Vec<PathBuf>, Vec<Broken>) {
    let (mut found, broken) = paths(base, pattern);
    found.retain(|path| named::is_file(path));
    (found, broken)
}

/// Expand the wildcards before checking what each path points to. Apache accepts folders too.
pub(super) fn paths(base: &Path, pattern: &str) -> (Vec<PathBuf>, Vec<Broken>) {
    let (mut broken, mut written) = (Vec::new(), None);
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
            let written = *written.get_or_insert_with(|| folder.components().count());
            let is_wanted = |path: &PathBuf| path.file_name().is_some_and(|name| fits(&part, &name.to_string_lossy()));
            let mut paths = named::list(&folder).unwrap_or_else(|why| {
                if !matches!(why.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
                    broken.push(Broken::new(folder, why, written));
                }
                Vec::new()
            });
            paths.retain(is_wanted);
            paths.sort_by(|one, other| one.file_name().cmp(&other.file_name()));
            next.extend(paths);
        }
        found = next;
    }
    (found, broken)
}

/// Whether something new at this path is what the pattern finds, or a folder with the content of `source` brings that along.
/// The folder around the path has to be there, without links in its name.
pub fn would_find(pattern: &Path, path: &Path, source: Option<&Path>) -> bool {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return false };
    let (name, parts) = (name.to_string_lossy(), pattern.components().collect::<Vec<_>>());
    let find = |base: &Path, parts: &[Component]| paths(base, &parts.iter().collect::<PathBuf>().to_string_lossy()).0;
    (1..parts.len()).any(|at| {
        let rest = &parts[at + 1..];
        fits(&parts[at].as_os_str().to_string_lossy(), &name)
            && (rest.is_empty() || source.is_some_and(|source| find(source, rest).iter().any(|path| named::exists(path))))
            && find(Path::new("/"), &parts[..at]).iter().any(|path| named::canonicalize(path).is_ok_and(|path| path == folder))
    })
}

fn fits(pattern: &str, name: &str) -> bool {
    // Hidden files want to be named.
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let (mut pattern, mut name) = (pattern.chars(), name.chars());
    let mut star = None;
    while let Some(letter) = name.next() {
        if pattern.as_str().starts_with('*') {
            pattern = pattern.as_str().trim_start_matches('*').chars();
            star = Some((pattern.clone(), name.clone()));
        }
        let matches = match pattern.next() {
            Some('?') => true,
            Some('[') => in_set(&mut pattern, letter),
            Some(literal) => literal == letter,
            None => false,
        };
        if !matches {
            // Let the last star take one more letter and try the rest of the pattern again.
            let Some((after, rest)) = &mut star else { return false };
            pattern = after.clone();
            name = rest.clone();
            rest.next();
        }
    }
    pattern.all(|letter| letter == '*')
}

fn in_set(pattern: &mut Chars<'_>, letter: char) -> bool {
    let negative = pattern.as_str().starts_with(['!', '^']);
    if negative {
        pattern.next();
    }
    let mut first = true;
    let mut found = false;
    while let Some(low) = pattern.next() {
        if low == ']' && !first {
            return found != negative;
        }
        first = false;
        if pattern.as_str().starts_with('-') && !pattern.as_str().starts_with("-]") {
            pattern.next();
            let Some(high) = pattern.next() else { return false };
            found |= (low..=high).contains(&letter);
        } else {
            found |= low == letter;
        }
    }
    false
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
            ("[a-c]1", "-1", false),
            ("[!a-c]1", "-1", true),
            ("[-a-c]", "-", true),
            ("[a-c-]", "-", true),
            ("[]a]", "]", true),
            ("[α-χ]", "γ", true),
            ("[α-χ]", "ω", false),
            ("[é京]", "京", true),
            ("?.conf", "é.conf", true),
            ("??.conf", "é.conf", false),
            ("*é?.conf", "é京éα.conf", true),
            ("*é?.conf", "αé.conf", false),
            ("**.conf", ".a.conf", false),
            ("[!a-c]1", "b1", false),
            ("*", "", true),
        ] {
            assert_eq!(fits(pattern, name), expected, "{pattern} {name}");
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
        assert_eq!(find(Path::new(env!("CARGO_MANIFEST_DIR")), "s*c/li?.rs").0, [Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")]);
    }
}
