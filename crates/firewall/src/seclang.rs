//! Reads rule files in the ModSecurity language into plain directives. Meaning is given to them in `program`.
use crate::source;
use plain::named;
use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug)]
pub struct Place {
    pub file: Arc<Path>,
    pub line: u32,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file.display(), self.line)
    }
}

#[derive(Debug)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub place: Place,
}

#[derive(Debug)]
pub struct Error {
    pub place: Place,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.place, self.message)
    }
}

/// Reads one file and everything it includes, in order.
pub fn read(path: &Path, out: &mut Vec<Directive>, errors: &mut Vec<Error>) {
    read_at_depth(path, path, 0, out, errors);
}

fn read_at_depth(path: &Path, root: &Path, depth: u32, out: &mut Vec<Directive>, errors: &mut Vec<Error>) {
    let file: Arc<Path> = path.into();
    match source::read(path).and_then(|text| String::from_utf8(text).map_err(io::Error::other)) {
        Ok(text) => parse_at_depth(&text, &file, root, depth, out, errors),
        Err(e) => errors.push(Error { place: Place { file, line: 0 }, message: e.to_string() }),
    }
}

/// Reads directives from text. `file` names it in messages and anchors relative paths.
pub fn parse(text: &str, file: &Arc<Path>, out: &mut Vec<Directive>, errors: &mut Vec<Error>) {
    parse_at_depth(text, file, file, 0, out, errors);
}

fn parse_at_depth(text: &str, file: &Arc<Path>, root: &Path, depth: u32, out: &mut Vec<Directive>, errors: &mut Vec<Error>) {
    let mut lines = text.split_terminator('\n').zip(1..).peekable();
    while let Some((first, line)) = lines.next() {
        let place = Place { file: file.clone(), line };
        let mut whole = first.trim().to_owned();
        if whole.is_empty() || whole.starts_with('#') {
            continue;
        }
        while whole.ends_with('\\') {
            whole.pop();
            match lines.next() {
                Some((next, _)) => whole.push_str(next.trim()),
                None => break,
            }
        }
        // A quoted literal can contain a CRLF. Never consume the next directive on a missing quote.
        if first.ends_with('\r')
            && split_args(&whole).is_err()
            && let Some((next, _)) = lines.peek()
            && !next.trim_start().starts_with(|c: char| c.is_ascii_alphabetic() || c == '#')
        {
            whole.push_str("\r\n");
            whole.push_str(next.trim_end());
            lines.next();
        }
        match split_args(&whole) {
            Ok(mut args) if !args.is_empty() => {
                let name = args.remove(0);
                if name.eq_ignore_ascii_case("Include") {
                    if depth == 16 {
                        errors.push(Error { place, message: "includes are nested too deep".into() });
                        continue;
                    }
                    match args.first().map(|p| {
                        if depth > 0 && !p.contains('*') && !named::exists(&resolve(file, p)) && named::is_file(&resolve(root, p)) {
                            expand(root, p)
                        } else {
                            expand(file, p)
                        }
                    }) {
                        Some(Ok(paths)) => paths.iter().for_each(|p| read_at_depth(p, root, depth + 1, out, errors)),
                        Some(Err(e)) => errors.push(Error { place, message: e.to_string() }),
                        None => errors.push(Error { place, message: "Include needs a path".into() }),
                    }
                } else {
                    out.push(Directive { name, args, place });
                }
            }
            Ok(_) => {}
            Err(message) => errors.push(Error { place, message }),
        }
    }
}

/// A path as written in `file`: relative paths start from the folder of that file.
pub fn resolve(file: &Path, path: &str) -> PathBuf {
    file.parent().unwrap_or(Path::new("")).join(path)
}

/// Expands `*` in the last part of a path. A pattern may match nothing, a plain path must exist.
fn expand(file: &Path, pattern: &str) -> io::Result<Vec<PathBuf>> {
    let path = resolve(file, pattern);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some((before, after)) = name.split_once('*') else { return Ok(vec![path]) };
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut found = source::list(dir)?;
    found.retain(|p| {
        let n = p.file_name().unwrap_or_default().to_string_lossy();
        n.len() >= before.len() + after.len() && n.starts_with(before) && n.ends_with(after)
    });
    found.sort();
    Ok(found)
}

fn split_args(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return Ok(args);
        }
        let mut arg = String::new();
        let mut inner = false;
        if let Some(quote) = chars.next_if(|c| matches!(c, '"' | '\'')) {
            loop {
                match chars.next() {
                    Some(c) if c == quote && (inner || arg.ends_with(':') && chars.peek().is_some_and(|ch| !ch.is_whitespace())) => {
                        inner = !inner;
                        arg.push(c);
                    }
                    Some(c) if c == quote => break,
                    Some('\\') if chars.peek() == Some(&quote) => {
                        if inner {
                            arg.push('\\');
                        }
                        arg.extend(chars.next());
                    }
                    Some('\\') => {
                        arg.push('\\');
                        arg.extend(chars.next());
                    }
                    Some(c) => arg.push(c),
                    None => return Err("a quote is not closed".into()),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                arg.push(c);
            }
        }
        args.push(arg);
    }
}

/// `name` or `name:value`, as written in the action list of a rule.
#[derive(Debug, PartialEq)]
pub struct Action {
    pub name: String,
    pub value: String,
}

pub fn actions(list: &str) -> Result<Vec<Action>, String> {
    let mut out = Vec::new();
    let mut item = String::new();
    let mut quoted = None;
    let mut chars = list.chars();
    let mut push = |item: &mut String| {
        let text = std::mem::take(item);
        let (name, value) = text.split_once(':').unwrap_or((&text, ""));
        if !name.trim().is_empty() {
            out.push(Action { name: name.trim().to_ascii_lowercase(), value: value.trim().to_owned() });
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('\'') => item.push('\''),
                Some('"') if quoted == Some('"') => item.push('"'),
                Some(next) => item.extend(['\\', next]),
                None => item.push('\\'),
            },
            '\'' | '"' if quoted == Some(c) => quoted = None,
            '\'' | '"' if quoted.is_none() && (item.is_empty() || item.trim_end().ends_with([':', '='])) => quoted = Some(c),
            ',' if quoted.is_none() => push(&mut item),
            _ => item.push(c),
        }
    }
    push(&mut item);
    if quoted.is_some() { Err("a single quote in the actions is not closed".into()) } else { Ok(out) }
}

/// One entry of a target list: `ARGS`, `!ARGS:foo`, `&REQUEST_HEADERS:Host`, `ARGS:/^x/`.
#[derive(Debug, PartialEq, Clone)]
pub struct Selector {
    pub exclude: bool,
    pub count: bool,
    pub name: String,
    pub key: Option<Key>,
}

#[derive(Debug, PartialEq, Clone)]
pub enum Key {
    Exact(String),
    Regex(String),
}

pub fn selectors(list: &str) -> Result<Vec<Selector>, String> {
    let mut out = Vec::new();
    let mut rest = list.trim();
    while !rest.is_empty() {
        let exclude = rest.starts_with('!');
        let count = rest.starts_with('&');
        rest = rest.trim_start_matches(['!', '&']);
        let end = rest.find(['|', ':', ',', '.']).unwrap_or(rest.len());
        let name = rest[..end].trim().to_ascii_uppercase();
        if name.is_empty() {
            return Err(format!("empty target in {list:?}"));
        }
        rest = &rest[end..];
        let mut key = None;
        if let Some(text) = rest.strip_prefix([':', '.']) {
            let (found, after) = split_key(text, name == "XML").ok_or_else(|| format!("a key is empty or not closed in {list:?}"))?;
            (key, rest) = (Some(found), after);
        }
        out.push(Selector { exclude, count, name, key });
        rest = rest.trim_start_matches(['|', ',']).trim_start();
    }
    Ok(out)
}

/// Splits the key of a target from what follows. It can be a pattern between slashes, and either can be in quotes.
fn split_key(s: &str, is_path: bool) -> Option<(Key, &str)> {
    let is_separator = |b: Option<&u8>| matches!(b, None | Some(b'|' | b','));
    let b = s.as_bytes();
    let (text, rest) = if let Some(quoted) = s.strip_prefix('\'') {
        quoted.split_once('\'').filter(|(_, rest)| is_separator(rest.as_bytes().first()))?
    } else if b.first() == Some(&b'/') && !is_path {
        // An escaped slash and one inside the pattern do not end it.
        let end = (2..b.len()).find(|&i| b[i] == b'/' && b[i - 1] != b'\\' && is_separator(b.get(i + 1)))?;
        s.split_at(end + 1)
    } else {
        let (text, rest) = s.split_at(s.find(['|', ',']).unwrap_or(s.len()));
        (text.trim_end(), rest)
    };
    let key = match text.strip_prefix('/').filter(|_| !is_path) {
        Some(pattern) => Key::Regex(pattern.strip_suffix('/').filter(|p| !p.is_empty())?.to_owned()),
        None => Key::Exact(Some(text).filter(|t| !t.is_empty())?.to_owned()),
    };
    Some((key, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_continued_lines_and_quotes() {
        let text = "# note\nSecRule ARGS|!ARGS:x \"@rx a\\\"b\\x5c\" \\\n    \"id:1,\\\n    msg:'one, two',\\\n    t:none\"\n";
        let (mut out, mut errors) = (Vec::new(), Vec::new());
        parse(text, &Path::new("t.conf").into(), &mut out, &mut errors);
        assert!(errors.is_empty());
        assert_eq!(out[0].args, ["ARGS|!ARGS:x", "@rx a\"b\\x5c", "id:1,msg:'one, two',t:none"]);
        let list = actions(&out[0].args[2]).unwrap();
        assert_eq!(list[1], Action { name: "msg".into(), value: "one, two".into() });
    }

    #[test]
    fn reads_targets_with_patterns() {
        let s = selectors("&ARGS|!REQUEST_COOKIES:/a|b/|ARGS:'/c/'|XML:/*|TX:x").unwrap();
        assert_eq!(s.len(), 5);
        assert!(s[0].count && s[1].exclude);
        assert_eq!(s[1].key, Some(Key::Regex("a|b".into())));
        assert_eq!(s[2].key, Some(Key::Regex("c".into())));
        assert_eq!(s[3].key, Some(Key::Exact("/*".into())));
        let s = selectors("ARGS:'a|b'|ARGS:/a\\/|b/|ARGS:c | ARGS").unwrap();
        let keys: Vec<_> = s.into_iter().map(|s| s.key).collect();
        let want = [Key::Exact("a|b".into()), Key::Regex("a\\/|b".into()), Key::Exact("c".into())];
        assert_eq!(keys, [want.map(Some).to_vec(), vec![None]].concat());
        for bad in ["ARGS:'a", "ARGS:/a", "ARGS:'//'", "ARGS:'/a'|ARGS:'/b/'", "ARGS:", "ARGS:'a'b", "|ARGS"] {
            assert!(selectors(bad).is_err(), "{bad}");
        }
    }
}
