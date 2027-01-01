//! Reads a text as the path of a file, in all the ways in which servers have read one.
//!
//! `../` is easy to see. Whoever wants to get past a check writes the same thing so that only the server behind it understands: as UTF-8 that is
//! longer than it may be, with letters that are no hexadecimal digits, as the wide signs of Chinese and Japanese. So the text is decoded in all
//! these ways, one inside the other, and then read once.

/// So often one way of writing can stand in another one.
const DEEPEST: usize = 4;

/// The beginnings of paths that lead to files of a system, or to those that a server keeps for itself.
const PLACES: [&[u8]; 44] = [
    b"apache",
    b"autoexec.bat",
    b"bin",
    b"boot",
    b"boot.ini",
    b"cmd.exe",
    b"conf",
    b"config",
    b"desktop.ini",
    b"dev",
    b"documents and settings",
    b"etc",
    b"home",
    b"hosts",
    b"inetpub",
    b"lib",
    b"log",
    b"logs",
    b"meta-inf",
    b"mnt",
    b"opt",
    b"passwd",
    b"proc",
    b"program files",
    b"root",
    b"sbin",
    b"shadow",
    b"srv",
    b"sys",
    b"system",
    b"system32",
    b"tmp",
    b"users",
    b"usr",
    b"var",
    b"web-inf",
    b"web.config",
    b"win.ini",
    b"windows",
    b"winnt",
    b"wp-config.php",
    b".env",
    b".git",
    b".ssh",
];

/// What a text must hold, or `climbs` finds nothing in it.
pub fn needed() -> Vec<Vec<u8>> {
    let all: [&[u8]; 15] = [
        b"%",
        b".\0",
        b"0x2e",
        b"0x2f",
        b"0x5c",
        b"..",
        b".?",
        b"?.",
        b"??",
        b"\xc0",
        b"\xc1",
        b"\x80\xae",
        b"\x80\xaf",
        b"\xef\xbc",
        b"\\\\",
    ];
    all.iter().map(|part| part.to_vec()).collect()
}

/// A text, and which of its signs were written in a way that no program needs.
#[derive(Default)]
struct Read {
    text: Vec<u8>,
    is_strange: Vec<bool>,
}

/// Whether the text leads out of its folder, or to a file of the system, and is written so that a check does not see it.
pub fn climbs(text: &[u8]) -> bool {
    // Two dots, a disk of another machine, or a sign that is written in a way of its own. Most texts have none of these.
    let may_climb = super::has_pair(text, |a, b| {
        let is_dot = |c: u8| (c == b'.') | (c == b'?');
        let is_filler = (b < 0x20) | (b == 0x7f);
        let is_long = (a == 0xc0) | (a == 0xc1) | (a == 0xe0) | (a == 0xef) | (a == 0xf0) | (a == 0xf8) | (a == 0xfc);
        // The signs in U+2000 to U+203F are the dashes and quotes of every text, and only one of them looks like a dot.
        let is_wide = (a == 0xe2) & (b != 0x80) | (a == 0x80) & (b == 0xa4);
        is_long | is_wide | is_dot(a) & (is_dot(b) | is_filler) | (a == b'0') & (b | 0x20 == b'x') | (a == b'\\') & (b == b'\\')
    });
    // %20 and %2F are in every address. What they stand for is no part of another way of writing.
    let is_usual = |at: usize| {
        text[at + 1..].get(..2).is_some_and(|two| {
            two.iter().all(u8::is_ascii_hexdigit)
                && pair(two).is_some_and(|c| matches!(c, b' '..=b'~') && !c.is_ascii_alphanumeric() && !b".?%".contains(&c))
        })
    };
    if !may_climb && memchr::memchr_iter(b'%', text).all(is_usual) {
        return false;
    }
    if is_share(text) || is_split(text) {
        return true;
    }
    let mut read = Read { text: text.to_vec(), is_strange: vec![false; text.len()] };
    for _ in 0..=DEEPEST {
        if leads_out(&read) {
            return true;
        }
        let next = loosen(&read);
        if next.text.len() == read.text.len() {
            return false;
        }
        read = next;
    }
    false
}

/// The disks of a machine under its own name, which only those who administer it use: \\::1\c$\users
fn is_share(text: &[u8]) -> bool {
    let Some(rest) = text.strip_prefix(b"\\\\") else { return false };
    let host = rest.iter().position(|c| is_slash(*c)).unwrap_or(rest.len());
    matches!(rest[host..], [_, disk, b'$', next, ..] if disk.is_ascii_alphabetic() && is_slash(next))
}

/// `..././`, from which `../` is left when a program takes out a `../`, with a slash that only some servers know.
fn is_split(text: &[u8]) -> bool {
    memchr::memmem::find_iter(text, b".../.").any(|at| match &text[at + 5..] {
        [b'0', b'x' | b'X', ..] => true,
        [c, ..] => is_slash(*c) || *c == b'%' || !c.is_ascii(),
        [] => false,
    })
}

fn is_slash(c: u8) -> bool {
    matches!(c, b'/' | b'\\')
}

/// The value of two signs behind a percent sign. Some servers counted on behind F: %9v is %AF for them.
fn pair(two: &[u8]) -> Option<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'z' => Some(c - b'a' + 10),
        b'A'..=b'Z' => Some(c - b'A' + 10),
        _ => None,
    };
    Some(digit(*two.first()?)?.wrapping_mul(16).wrapping_add(digit(*two.get(1)?)?))
}

/// The dot or slash that a sign of Unicode looks like.
fn plain(sign: u32) -> Option<u8> {
    match sign {
        0x2024 | 0xfe52 | 0xff0e => Some(b'.'),
        0x2044 | 0x2215 | 0x29f8 | 0xff0f => Some(b'/'),
        0x2216 | 0x29f5 | 0xfe68 | 0xff3c => Some(b'\\'),
        // The signs of Unicode for private use, which Windows takes for the letters below them.
        0xefc8 | 0xf025 => Some(b'/'),
        0xf000..=0xf07f => Some((sign & 0x7f) as u8),
        0..=0x7f => Some(sign as u8),
        _ => None,
    }
}

/// The sign at the beginning of `s` that is written in a way of its own, how long it is, and whether no program writes it like that. An address
/// inside of another one has %2F for its slashes, but nobody needs %2E for a dot.
fn sign(s: &[u8]) -> Option<(u8, usize, bool)> {
    let (byte, size) = short(s)?;
    let is_common = s[0] == b'%' && size == 3 && byte != b'.' && s[1..3].iter().all(u8::is_ascii_hexdigit);
    Some((byte, size, !is_common))
}

fn short(s: &[u8]) -> Option<(u8, usize)> {
    match *s {
        [b'%', b'u' | b'U', ref rest @ ..] if rest.len() > 3 && rest[..4].iter().all(u8::is_ascii_hexdigit) => {
            let number = rest[..4].iter().fold(0, |sum, c| sum << 4 | char::from(*c).to_digit(16).unwrap_or(0));
            Some((plain(number)?, 6))
        }
        [b'%', ref rest @ ..] => Some((pair(rest)?, 3)),
        [b'0', b'x' | b'X', b'2', b'e' | b'E', ..] => Some((b'.', 4)),
        [b'0', b'x' | b'X', b'2', b'f' | b'F', ..] => Some((b'/', 4)),
        [b'0', b'x' | b'X', b'5', b'c' | b'C', ..] => Some((b'\\', 4)),
        // Two bytes for a sign that has one.
        [0xc0, 0x2e | 0x5e | 0x6e | 0xae | 0xee | 0xfe, ..] => Some((b'.', 2)),
        [0xc0, 0x2f | 0xaf, ..] => Some((b'/', 2)),
        [0xc0, 0x5c, ..] | [0xc1, 0x1c | 0x9c, ..] => Some((b'\\', 2)),
        [0xc1, 0xaf, ..] => Some((b'/', 2)),
        // Three to six bytes for it.
        [0xe0, 0x80, last @ 0x80..=0xbf, ..] => Some((last & 0x3f, 3)),
        [0xf0, 0x80, 0x80, last @ 0x80..=0xbf, ..] => Some((last & 0x3f, 4)),
        [0xf8, 0x80, 0x80, 0x80, last @ 0x80..=0xbf, ..] => Some((last & 0x3f, 5)),
        [0xfc, 0x80, 0x80, 0x80, 0x80, last @ 0x80..=0xbf, ..] => Some((last & 0x3f, 6)),
        [0xe2 | 0xef, ..] => {
            let text = std::str::from_utf8(s.get(..3)?).ok()?;
            Some((plain(u32::from(text.chars().next()?))?, 3))
        }
        _ => None,
    }
}

/// Takes away one way of writing.
fn loosen(read: &Read) -> Read {
    let length = read.text.len();
    let mut next = Read { text: Vec::with_capacity(length), is_strange: Vec::with_capacity(length) };
    let mut at = 0;
    while at < length {
        // Most signs stand for themselves.
        let same = read.text[at..].iter().position(|c| *c >= 0xc0 || matches!(c, b'%' | b'0')).unwrap_or(length - at);
        next.text.extend_from_slice(&read.text[at..at + same]);
        next.is_strange.extend_from_slice(&read.is_strange[at..at + same]);
        at += same;
        if at == length {
            break;
        }
        let (byte, size, is_strange) = match sign(&read.text[at..]) {
            Some((byte, size, is_strange)) => (byte, size, is_strange || read.is_strange[at..at + size].contains(&true)),
            None => (read.text[at], 1, read.is_strange[at]),
        };
        next.text.push(byte);
        next.is_strange.push(is_strange);
        at += size;
    }
    next
}

fn leads_out(read: &Read) -> bool {
    let s = &read.text[..];
    // Without a slash there is no other folder.
    if memchr::memchr2(b'/', b'\\', s).is_none() {
        return false;
    }
    let is_dot = |at: usize| matches!(s.get(at), Some(b'.' | b'?'));
    // What a program leaves out of the name of a file, or takes for its end.
    let is_filler = |at: usize| matches!(s.get(at), Some(0..=0x1f | 0x7f | b'%'));
    let mut at = 0;
    while at < s.len() {
        let is_start =
            at == 0 || !(s[at - 1].is_ascii_alphanumeric() || matches!(s[at - 1], b'.' | b'?' | b'_' | b'-') || s[at - 1] >= 0x80);
        // /etc/passwd with slashes of another kind
        if is_start && is_slash(s[at]) && read.is_strange[at] && is_place(&s[at + 1..], true) {
            return true;
        }
        if !is_start || !is_dot(at) {
            at += 1;
            continue;
        }
        let (mut steps, mut is_strange, mut is_loose) = (0, false, false);
        let over = loop {
            let (from, mut dots) = (at, 0);
            let mut end = at;
            while is_dot(end) || dots > 0 && is_filler(end) && s[end] != b'%' {
                is_loose |= s[end] == b'?';
                dots += usize::from(is_dot(end));
                end += 1;
            }
            let signs = end;
            while is_filler(end) {
                end += 1;
            }
            let slash = end;
            while end < s.len() && is_slash(s[end]) {
                end += 1;
            }
            if dots < 2 || slash == end {
                break slash;
            }
            is_loose |= dots > 3;
            is_strange |= signs < slash || dots < signs - from || read.is_strange[from..end].contains(&true);
            steps += 1;
            at = end;
        };
        // No slash ends these dots, so none ends what begins between them either.
        if steps == 0 {
            at = over;
            continue;
        }
        if steps > 1 && is_strange && !is_loose || (is_strange || is_loose) && is_place(&s[at..], false) {
            return true;
        }
    }
    false
}

/// Whether a path begins with a place that every system or server has. A name alone is one only behind steps out of a folder.
fn is_place(path: &[u8], is_whole: bool) -> bool {
    PLACES.iter().any(|place| {
        path.len() >= place.len()
            && path[..place.len()].eq_ignore_ascii_case(place)
            && match path.get(place.len()) {
                Some(b'/' | b'\\') => true,
                Some(c) => !is_whole && !c.is_ascii_alphanumeric(),
                None => !is_whole,
            }
    })
}

#[cfg(test)]
mod tests {
    use super::climbs;

    #[test]
    fn finds_paths_in_every_writing() {
        let paths: [&[u8]; 30] = [
            b".\0.\\etc\\issue",
            b".../.%c1%pc.../.%c1%pcetc%c1%pcissue",
            b".../.0x5cetc0x5cissue",
            b".../.\xc8etc\xc8passwd",
            b"0x2e0x2e0x2f0x2e0x2e0x2fx",
            b"0x2e0x2e0x2fetc0x2fissue",
            b"..0x5cetc0x5cissue",
            b"\xc0\xae\xc0\xae/\xc0\xae\xc0\xae/x",
            b"\xc0^\xc0^0x2fetc0x2fissue",
            b"%c0%ae%c0%ae%c0%afx%c0%af..%c0%af..%c0%af",
            b"..\xc0%9v..\xc0%9vboot.ini",
            b"..%bg%qfetc%bg%qfpasswd",
            b"..\xc1\x1cwindows\xc1\x1csystem32",
            b"..%c1%8s..%c1%pcx",
            b"%25c0%25ae%25c0%25ae%25c0%25af%25c0%25ae%25c0%25ae/x",
            b"%uff0e%uff0e/%uff0e%uff0e/x",
            "\u{ff0e}\u{ff0e}/\u{ff0e}\u{ff0e}/x".as_bytes(),
            b"..%u2215..%u2216x",
            b"\xe0\x80\xae\xe0\x80\xae/etc/passwd",
            b"\xfc\x80\x80\x80\x80\xae\xfc\x80\x80\x80\x80\xae0x2fetc0x2fissue",
            b"..\x01/..\x01/x",
            b"..\x00/etc/passwd",
            b"??/??/??/etc/passwd",
            b".?/?./boot.ini",
            b"..../..../etc/issue",
            b".%\\..%\\..%\\winnt/desktop.ini",
            b"%bg%qfetc%bg%qfpasswd",
            b"file=..%c0%af..%c0%afx",
            b"\\\\::1\\c$\\users\\default\\ntuser.dat",
            b"\\..\xc0\xaf\\..\xc0\xafx",
        ];
        for path in paths {
            assert!(climbs(path), "{}", path.escape_ascii());
        }
    }

    #[test]
    fn leaves_other_texts_alone() {
        let texts: [&[u8]; 25] = [
            b"see .../.gitignore",
            b"and so on.../.",
            b"",
            b"Loading...",
            b"What?? / Why??/because",
            b"??/??/2026",
            b"..../..../2026",
            b"wait..../etc",
            b"100%/50%",
            b"a%2Fb%2Fc",
            b"https%3A%2F%2Fexample.com%2F..%2Fa",
            b"../a.png",
            b"width:100%;height:50%",
            b"0x2e2f3a4b",
            b"C:\\Users\\Ann",
            "\u{cce8}\u{ac00}/\u{b098}".as_bytes(),
            b"\xc0\xae/\xc0\xaf",
            b"price: $\\$ 5",
            b"see .../etc/hosts",
            b"//cdn.example.com/a$/b",
            b"\\\\server\\share$\\a",
            b"%7B%22a%22%3A%22..%22%7D",
            b"release=1,transaction=%2Fusers%2Fsign_up",
            b"%252Fetc%252Fpasswd",
            b"a?b=1&c=??",
        ];
        for text in texts {
            assert!(!climbs(text), "{}", text.escape_ascii());
        }
    }
}
