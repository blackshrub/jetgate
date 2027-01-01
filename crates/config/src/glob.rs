//! Finds files by names with stars in them.
use std::{
    fs,
    path::{Component, Path, PathBuf},
    str::Chars,
};

/// All files whose names fit, in the order of their names. A star stands for any part of a name, a question mark for one letter.
pub fn find(base: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut found = paths(base, pattern);
    found.retain(|path| path.is_file());
    found
}

/// Expand the wildcards before checking what each path points to. Apache accepts folders too.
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
            let mut names: Vec<_> = names.filter(|name| fits(&part, &name.to_string_lossy())).collect();
            names.sort();
            next.extend(names.into_iter().map(|name| folder.join(name)));
        }
        found = next;
    }
    found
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
        assert_eq!(find(Path::new(env!("CARGO_MANIFEST_DIR")), "s*c/li?.rs"), [Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")]);
    }
}
