//! Patterns for folders on the disk, as patterns for addresses.

use std::collections::BTreeSet;

use crate::pattern::Pattern;

/// The pattern of `<DirectoryMatch>`.
pub(super) struct Folders {
    any_case: bool,
    /// Whether it is also about files with such a name.
    has_files: bool,
    /// Each one starts at the root of the disk.
    ways: BTreeSet<String>,
}

/// What such a pattern is about in the folder of an address.
pub(super) enum Reach {
    All,
    Nothing,
    /// The addresses that a pattern fits. The second pattern leaves out the names of files.
    Part(String, String),
}

/// The first piece of a pattern: a sign, a class or a group, and how often it may come.
struct Piece<'t> {
    text: &'t str,
    least: usize,
    most: Option<usize>,
    rest: &'t str,
}

impl<'t> Piece<'t> {
    fn of(pattern: &'t str) -> Option<Self> {
        let mut signs = pattern.chars();
        let end = match signs.next()? {
            '[' => class(pattern)?,
            '(' => split(&pattern[1..])?.1 + 2,
            '\\' => {
                let sign = signs.next()?;
                if sign.is_alphanumeric() && !"dDwWsS".contains(sign) {
                    return None;
                }
                1 + sign.len_utf8()
            }
            '^' | '$' | '|' | ')' | '*' | '+' | '?' | '{' => return None,
            sign => sign.len_utf8(),
        };
        let (text, rest) = pattern.split_at_checked(end)?;
        let (least, most, length) = match rest.as_bytes().first() {
            Some(b'*') => (0, None, 1),
            Some(b'+') => (1, None, 1),
            Some(b'?') => (0, Some(1), 1),
            Some(b'{') => {
                let inner = rest[1..].split_once('}')?.0;
                let (least, most) = inner.split_once(',').unwrap_or((inner, inner));
                let most = if most.is_empty() { None } else { Some(most.parse().ok()?) };
                (least.parse().ok()?, most, inner.len() + 2)
            }
            _ => (1, Some(1), 0),
        };
        let rest = &rest[length..];
        // `a*+` gives nothing back, so it can fit less than `a*`.
        if length > 0 && rest.starts_with(['+', '*', '{']) {
            return None;
        }
        let rest = rest.strip_prefix('?').filter(|_| length > 0).unwrap_or(rest);
        Some(Self { text, least, most, rest })
    }

    /// What is left of it after one time.
    fn once_less(&self) -> String {
        let text = self.text;
        match (self.least.saturating_sub(1), self.most.map(|most| most - 1)) {
            (_, Some(0)) => String::new(),
            (1, Some(1)) => text.to_owned(),
            (0, None) => format!("{text}*"),
            (least, None) => format!("{text}{{{least},}}"),
            (least, Some(most)) => format!("{text}{{{least},{most}}}"),
        }
    }
}

/// Where a class like `[a-z]` ends.
fn class(pattern: &str) -> Option<usize> {
    let mut signs = pattern.char_indices().skip(if pattern.starts_with("[^") { 2 } else { 1 });
    let mut is_first = true;
    while let Some((at, sign)) = signs.next() {
        match sign {
            '\\' => _ = signs.next()?,
            ']' if !is_first => return Some(at + 1),
            '[' => return None,
            _ => {}
        }
        is_first = false;
    }
    None
}

/// The alternatives up to the end, or up to the bracket that closes the group around them, and where that is.
/// Nothing for a pattern that goes by where a path ends or by what it has read before.
fn split(pattern: &str) -> Option<(Vec<&str>, usize)> {
    let (mut all, mut start, mut depth, mut at) = (Vec::new(), 0, 0, 0);
    while let Some(sign) = pattern[at..].chars().next() {
        let next = at + sign.len_utf8();
        at = match sign {
            '$' => return None,
            '^' if at != start || depth > 0 => return None,
            '\\' => {
                let sign = pattern[next..].chars().next()?;
                if matches!(sign, 'z' | 'Z' | 'A' | 'G' | 'k' | '1'..='9') {
                    return None;
                }
                next + sign.len_utf8()
            }
            '[' => at + class(&pattern[at..])?,
            ')' if depth == 0 => break,
            '|' if depth == 0 => {
                all.push(&pattern[start..at]);
                start = next;
                next
            }
            '(' => {
                depth += 1;
                next
            }
            ')' => {
                depth -= 1;
                next
            }
            _ => next,
        };
    }
    all.push(&pattern[start..at]);
    Some((all, at))
}

/// The rest of a pattern that may begin anywhere.
fn from_anywhere(pattern: &str) -> Option<&str> {
    pattern.strip_prefix(".*").filter(|rest| !rest.starts_with(['?', '+', '*', '{']))
}

/// Whether nothing more has to follow.
fn is_read(pattern: &str) -> bool {
    pattern.is_empty() || Piece::of(pattern).is_some_and(|piece| piece.least == 0 && is_read(piece.rest))
}

impl Folders {
    pub(super) fn of(pattern: &str) -> Option<Self> {
        let (any_case, pattern) = pattern.strip_prefix("(?i)").map_or((false, pattern), |rest| (true, rest));
        let (ways, end) = split(pattern)?;
        let one = |way: &str| match way.strip_prefix('^') {
            Some(way) => way.to_owned(),
            None => format!(".*{}", from_anywhere(way).unwrap_or(way)),
        };
        (end == pattern.len()).then(|| Self { any_case, has_files: false, ways: ways.into_iter().map(one).collect() })
    }

    /// For a folder with `*` in its name, which Apache compares with the names of files too.
    pub(super) fn with_files(pattern: &str) -> Option<Self> {
        Some(Self { has_files: true, ..Self::of(pattern)? })
    }

    /// Whether a sign or a class fits this sign.
    fn fits(&self, text: &str, sign: char) -> Option<bool> {
        let mut own = [0; 4];
        let sign = &*sign.encode_utf8(&mut own);
        if text == "." || !self.any_case && text.chars().count() == 1 {
            return Some(text == "." || text == sign);
        }
        Some(Pattern::new(&format!("^{text}$"), self.any_case).ok()?.is_match(sign.as_bytes()))
    }

    /// Adds what may follow after this sign. Nothing when this cannot tell.
    fn read(&self, pattern: &str, sign: char, out: &mut BTreeSet<String>) -> Option<()> {
        if pattern.is_empty() {
            out.insert(String::new());
            return Some(());
        }
        let piece = Piece::of(pattern)?;
        if piece.least == 0 {
            self.read(piece.rest, sign, out)?;
        }
        if let Some(group) = piece.text.strip_prefix('(') {
            let inner = &group[..group.len() - 1];
            let inner = inner.strip_prefix("?:").unwrap_or(inner);
            if piece.most != Some(1) || inner.starts_with('?') {
                return None;
            }
            for way in split(inner)?.0 {
                self.read(&format!("{way}{}", piece.rest), sign, out)?;
            }
        } else if piece.most != Some(0) && self.fits(piece.text, sign)? {
            out.insert(piece.once_less() + piece.rest);
        }
        Some(())
    }

    /// What this is about below `url`, when that address leads to `folder`. Nothing when this cannot tell.
    pub(super) fn reach(&self, url: &str, folder: &str) -> Option<Reach> {
        let folder = folder.trim_end_matches('/');
        // Where the address begins in the path of the folder, if it does. What may begin anywhere from there on needs no start.
        let same = folder.strip_suffix(url).map(str::len);
        let (mut ways, mut known) = (self.ways.clone(), BTreeSet::new());
        for (at, sign) in folder.char_indices() {
            if same == Some(at) {
                known.clone_from(&ways);
            }
            let mut next = BTreeSet::new();
            ways.iter().try_for_each(|way| self.read(way, sign, &mut next))?;
            if next.iter().any(|way| is_read(way)) {
                return Some(Reach::All);
            }
            ways = next;
        }
        if url.is_empty() {
            known.clone_from(&ways);
        }
        let (mut wide, mut narrow) = (Vec::new(), Vec::new());
        for way in ways {
            // The address goes on with a slash.
            let mut next = BTreeSet::new();
            self.read(&way, '/', &mut next)?;
            if next.iter().any(|way| is_read(way)) {
                return Some(Reach::All);
            }
            if next.is_empty() {
                continue;
            }
            let one = match from_anywhere(&way) {
                Some(rest) if known.contains(&way) => rest.to_owned(),
                _ => format!("^{}{way}", firewall::pattern::literal(url)),
            };
            if self.has_files {
                let name = one.trim_end_matches('/');
                // The start page of a folder is a file in it, so what closes all of them closes the address of the folder too.
                let inside = name.strip_suffix("/[^/]*").map_or_else(|| name.to_owned(), |around| format!("{around}/[^/]+"));
                narrow.push(format!("{inside}(?:/|$)"));
                wide.push(format!("{name}(?:/|$)"));
                continue;
            }
            narrow.push(if one.ends_with('/') { one.clone() } else { format!("{one}.*/") });
            wide.push(one);
        }
        let all = |ways: &[String]| format!("{}{}", if self.any_case { "(?i)" } else { "" }, ways.join("|"));
        Some(if wide.is_empty() { Reach::Nothing } else { Reach::Part(all(&wide), all(&narrow)) })
    }

    /// The same for an address that is one file. Nothing when it goes by the name of the file.
    pub(super) fn file(&self, path: &str) -> Option<Reach> {
        let is_all = |path: &str| Some(matches!(self.reach("", path)?, Reach::All));
        let is_inside = is_all(path.rsplit_once('/')?.0)?;
        (is_all(path)? == is_inside).then_some(if is_inside { Reach::All } else { Reach::Nothing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_gets_the_answer_that_its_file_gets() {
        let patterns = [
            "",
            "/",
            r"/\.git",
            r"/\.(git|svn)/",
            "/private/",
            "(?i)/PRIVATE/",
            "private",
            "html/private",
            "[a-z]+/private/",
            "w+/x",
            ".*/logs",
            "^/var/www",
            "^/var/www/",
            "^/var/www/.*",
            "^/var/www/.*/private/",
            "^/var/www/.+/private",
            "^/var/(.+/)?[0-9]{3}/",
            r"^/var/[^/]+/(?:files|up)/",
            "^/var/www/a|^/var/www/b",
            "^/opt/[^/]*/x",
            r"^/var/w{2,3}/\w+/files",
            "^.*?/x/",
            "/(a|b)?/",
        ];
        let folders =
            ["", "/var", "/var/www", "/var/www/html", "/var/www/private", "/var/www/x/private", "/var/x/123", "/var/12", "/opt/anna", "/a"];
        let rests = [
            "/",
            "/a.txt",
            "/private",
            "/private/a",
            "/x/private/a",
            "/private.txt",
            "/.git/config",
            "/x/.svn/a",
            "/123/a",
            "/x/123/a",
            "/html/files/a",
            "/files/a",
            "/up/logs/x",
            "/a/b",
            "/b/private.txt",
            "/PRIVATE/x",
            "/www/html/private/a",
            "/var/www/private/a",
            "/www/12/345/a",
            "/3/x/a",
        ];
        let (mut told, mut not) = (0, 0);
        for pattern in patterns {
            let whole = Pattern::new(pattern, false).unwrap();
            let all = Folders::of(pattern).unwrap();
            for (folder, url) in folders.iter().flat_map(|folder| ["", "/www", "/private", "/a.b"].map(|url| (*folder, url))) {
                let Some(reach) = all.reach(url, folder) else {
                    not += 1;
                    continue;
                };
                let part = match &reach {
                    Reach::Part(wide, narrow) => Some([wide, narrow].map(|pattern| Pattern::new(pattern, false).unwrap())),
                    _ => None,
                };
                for rest in rests {
                    let (path, address) = (format!("{folder}{rest}"), format!("{url}{rest}"));
                    let is_all = matches!(reach, Reach::All);
                    let [wide, narrow] =
                        part.as_ref().map_or([is_all; 2], |part| part.each_ref().map(|pattern| pattern.is_match(address.as_bytes())));
                    assert_eq!(wide, whole.is_match(path.as_bytes()), "{pattern} for {path} at {address}");
                    let inside = &path[..=path.rfind('/').unwrap()];
                    assert!(!narrow || whole.is_match(inside.as_bytes()), "{pattern} is not about the folder of {path}");
                    told += 1;
                }
            }
        }
        assert!(told > 15_000 && not < 60, "{told} told, {not} not");
    }

    #[test]
    fn what_goes_by_the_end_or_by_a_name_is_not_told() {
        for pattern in ["/private$", r"/private\z", "(^|/)private", r"(a)/\1", "/[[:digit:]]/", "/a)"] {
            assert!(Folders::of(pattern).is_none(), "{pattern}");
        }
        let private = Folders::of("/private").unwrap();
        assert!(private.file("/var/private.txt").is_none());
        assert!(matches!(private.file("/var/private/a"), Some(Reach::All)));
        assert!(matches!(private.file("/var/a"), Some(Reach::Nothing)));
    }
}
