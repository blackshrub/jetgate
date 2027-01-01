//! Other spellings of a path. Rules go by the path that jetgate has made of what was sent. A program may cut parts of it off, decode it once more or
//! ignore capitals, and answer it like the path that a rule is about.
use config::model::Readings;

/// So many bytes of paths are looked at for one request.
const MOST: usize = 128 << 10;

/// So many scripts are looked for in a path.
const SCRIPTS: usize = 8;

/// Whether every program takes a path as it is written, as far as the rules of the site can tell. Most paths are like that.
pub fn is_plain(path: &[u8], readings: &Readings) -> bool {
    let is_odd = |sign: u8| matches!(sign, b'%' | b';' | b'\\' | b'?' | b'#' | b'A'..=b'Z' | ..=b' ' | 0x7f);
    let mut has_dot = false;
    for (n, &sign) in path.iter().enumerate() {
        if is_odd(sign) || sign == b'/' && n > 0 && has_dot || sign >= 0xc0 && long_letter(&path[n..]).is_some() {
            return false;
        }
        has_dot = sign == b'.' || has_dot && sign != b'/';
    }
    !readings.judges && !readings.has_capitals && !path.ends_with(b".") && !counts_slash(path, readings)
}

/// Whether other rules may hold for a path in small letters with a slash at the end more or less.
fn counts_slash(small: &[u8], readings: &Readings) -> bool {
    let has_slash = small.ends_with(b"/");
    small != b"/" && (readings.judges || has_slash && readings.takes || !has_slash && readings.adds || readings.slashes.contains(small))
}

/// The same spellings with a slash at the end more or less, where that may lead to other rules, each with the one that it comes from.
pub fn with_slashes<'a>(all: &'a [Vec<u8>], readings: &Readings) -> Vec<(Vec<u8>, &'a [u8])> {
    let other = |path: &[u8]| path.strip_suffix(b"/").map_or_else(|| [path, b"/"].concat(), <[u8]>::to_vec);
    let counting = all.iter().filter(|path| counts_slash(&path.to_ascii_lowercase(), readings));
    counting.map(|path| (other(path), &path[..])).filter(|(other, _)| !all.contains(other)).collect()
}

fn note(all: &mut Vec<Vec<u8>>, path: Vec<u8>) {
    if !all.contains(&path) {
        all.push(path);
    }
}

/// The path as it was sent if there is a way up in it, such as `/a/../b`. Programs that do not follow it see a path that begins with `/a/`.
pub fn with_dots(sent: &[u8]) -> Option<Vec<u8>> {
    if !sent.contains(&b'%') && !sent.windows(3).any(|signs| signs == b"/..") {
        return None;
    }
    let path = decode(sent).unwrap_or_else(|| sent.to_vec());
    path.split(|&sign| sign == b'/').any(|part| part == b"..").then_some(path)
}

/// Notes what programs may take a path for. Returns false if nobody can say it: something is still written with `%` after three rounds, a part
/// leads up only for some of them, or there is too much of it. `with_scripts`: a program may run a script in the middle of the path.
pub fn read(path: &[u8], with_scripts: bool, all: &mut Vec<Vec<u8>>) -> bool {
    let first = all.len();
    let may_go_up = path.split(|&sign| sign == b'/').any(|part| part == b"..");
    let (mut text, mut rounds) = (path.to_vec(), 0);
    loop {
        for has_marks in [false, true] {
            if has_marks && !text.contains(&b'\\') {
                continue;
            }
            let Some(simple) = simplified(&text, has_marks, may_go_up) else { return false };
            note(all, simple);
        }
        let next = decode(&text).or_else(|| shorten(&text));
        note(all, text);
        match next {
            Some(_) if rounds == 2 => return false,
            Some(next) => (text, rounds) = (next, rounds + 1),
            None => break,
        }
    }
    if with_scripts {
        for n in first..all.len() {
            let path = &all[n];
            // The name of a script has its ending behind something: `.well-known` is a folder.
            let has_ending = |name: &[u8]| name.iter().skip(1).any(|&sign| sign == b'.');
            let is_script = |path: &[u8]| path.rsplit(|&sign| sign == b'/').next().is_some_and(has_ending);
            let ends = (1..path.len()).filter(|&end| path[end] == b'/' && is_script(&path[..end]));
            let scripts: Vec<Vec<u8>> = ends.take(SCRIPTS).map(|end| path[..end].to_vec()).collect();
            scripts.into_iter().for_each(|script| note(all, script));
        }
    }
    all.iter().map(Vec::len).sum::<usize>() <= MOST
}

/// The path as programs see it that cut off what follows a `;`, spaces, dots at the end of a part, and what follows a sign that ends the path in an
/// address. `has_marks`: a `\` parts it as well. Nothing if one of its parts leads up only for such a program.
fn simplified(path: &[u8], has_marks: bool, may_go_up: bool) -> Option<Vec<u8>> {
    let is_empty = |sign: &u8| *sign <= b' ' || *sign == 0x7f;
    let path = path.split(|sign| matches!(sign, b'?' | b'#' | 0)).next().unwrap_or_default();
    let mut out = Vec::with_capacity(path.len() + 1);
    let mut is_folder = false;
    for part in path.split(|&sign| sign == b'/' || has_marks && sign == b'\\') {
        let part = part.split(|&sign| sign == b';').next().unwrap_or_default();
        let from = part.iter().position(|sign| !is_empty(sign)).unwrap_or(part.len());
        let part = &part[from..];
        let end = part.iter().rposition(|sign| !is_empty(sign) && *sign != b'.').map_or(0, |last| last + 1);
        let is_up = part.starts_with(b"..") && end == 0 && part[2..].iter().all(|sign| is_empty(sign) || part.iter().any(is_empty));
        let part = match () {
            () if is_up && !may_go_up => return None,
            () if is_up => &b".."[..],
            () => &part[..end],
        };
        is_folder = part.is_empty();
        if !is_folder {
            out.push(b'/');
            out.extend_from_slice(part);
        }
    }
    if is_folder || out.is_empty() {
        out.push(b'/');
    }
    Some(out)
}

/// The text without `%XX`. What is no such sign stays. Nothing if there is none.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |at: usize| text.get(at).and_then(|&sign| char::from(sign).to_digit(16));
    let sign = |at: usize| if text[at] == b'%' { Some((digit(at + 1)? * 16 + digit(at + 2)?) as u8) } else { None };
    (0..text.len()).any(|at| sign(at).is_some()).then(|| {
        let (mut out, mut at) = (Vec::with_capacity(text.len()), 0);
        while at < text.len() {
            let found = sign(at);
            out.push(found.unwrap_or(text[at]));
            at += if found.is_some() { 3 } else { 1 };
        }
        out
    })
}

/// A letter of ASCII in two or three bytes, as `C0 AF` for `/`, and how many bytes these are. UTF-8 forbids it, so no address of today has it.
fn long_letter(text: &[u8]) -> Option<(u8, usize)> {
    match *text {
        [first @ (0xc0 | 0xc1), last @ 0x80..=0xbf, ..] => Some((first << 6 | last & 0x3f, 2)),
        [0xe0, middle @ (0x80 | 0x81), last @ 0x80..=0xbf, ..] => Some((middle << 6 | last & 0x3f, 3)),
        _ => None,
    }
}

/// The text as an old decoder reads it, which takes a letter in more bytes than it needs.
fn shorten(text: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut at) = (Vec::with_capacity(text.len()), 0);
    while at < text.len() {
        let (letter, size) = long_letter(&text[at..]).unwrap_or((text[at], 1));
        out.push(letter);
        at += size;
    }
    (out.len() < text.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(path: &str) -> Option<Vec<String>> {
        let mut all = Vec::new();
        read(path.as_bytes(), true, &mut all).then(|| all.into_iter().map(|path| String::from_utf8(path).unwrap()).collect())
    }

    #[test]
    fn a_path_has_these_other_spellings() {
        for (path, others) in [
            ("/a/b", &["/a/b"][..]),
            ("/a/b/", &["/a/b/"]),
            ("/a;x=1/b;y", &["/a/b", "/a;x=1/b;y"]),
            ("/;/a", &["/a", "/;/a"]),
            ("/a\\b", &["/a\\b", "/a/b"]),
            ("/a. /b.", &["/a/b", "/a. /b.", "/a. "]),
            ("/a%2fb", &["/a%2fb", "/a/b"]),
            ("/a%252fb", &["/a%252fb", "/a%2fb", "/a/b"]),
            ("/a?/b", &["/a", "/a?/b"]),
            ("/a.php/b/c.d/e", &["/a.php/b/c.d/e", "/a.php", "/a.php/b/c.d"]),
            ("/.well-known/a", &["/.well-known/a"]),
            ("/.a.php/b", &["/.a.php/b", "/.a.php"]),
            ("/100%", &["/100%"]),
            ("/...", &["/", "/..."]),
            ("/..a", &["/..a"]),
        ] {
            assert_eq!(all(path).unwrap(), others, "{path}");
        }
        for path in ["/a/..;/b", "/a/..\\b", "/a/%2e%2e/b", "/a/.. /b", "/a/.. ./b", "/%25252561"] {
            assert_eq!(all(path), None, "{path}");
        }
        assert_eq!(all(&format!("/{}", "A".repeat(MOST))), None);
        assert_eq!(with_dots(b"/a/%2e./b").unwrap(), b"/a/../b");
        assert_eq!(with_dots(b"/a/..b/./c"), None);
        assert_eq!(all("/a/../b").unwrap(), ["/a/../b", "/a/.."]);
    }

    /// `C0 AF` and `E0 80 AF` are `/` for GlassFish 4 and other old decoders.
    #[test]
    fn a_letter_in_too_many_bytes_is_that_letter() {
        let readings = Readings::default();
        for path in [&b"/a\xc0\xafb"[..], b"/a\xe0\x80\xafb", b"/a%C0%AFb", b"/\xc1\xa1/b"] {
            let mut all = Vec::new();
            assert!(!is_plain(path, &readings) && read(path, false, &mut all), "{path:?}");
            assert!(all.contains(&b"/a/b".to_vec()), "{path:?}: {all:?}");
        }
        // Upwards, or still encoded after two rounds: nobody can say what an application reads.
        for path in [&b"/a/\xc0\xae\xc0\xae/b"[..], b"/a/%c0%ae%c0%ae/b", b"/a%25C0%25AFb"] {
            assert!(!read(path, false, &mut Vec::new()), "{path:?}");
        }
        // Letters of other languages, also as old pages write them, stay as they are.
        for path in ["/\u{c0}-propos/\u{e9}t\u{e9}", "/\u{e01}\u{e32}\u{e23}", "/\u{65e5}\u{672c}"] {
            assert!(is_plain(path.as_bytes(), &readings) && shorten(path.as_bytes()).is_none(), "{path}");
        }
        assert!(is_plain(b"/\xc0-propos", &readings) && shorten(b"/\xc0-propos").is_none());
    }
}
