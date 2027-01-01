//! Reads a text as an address, a name of a file, or a part of an answer.
use super::{names::Use, words::places};
use memchr::memmem;
use std::cell::{Cell, LazyCell};

/// So much of a line in front of the name of a file says whether people write about it.
const FRONT: usize = 512;

/// Whether a text names a file in which a system says what it is, who uses it, or what it keeps secret.
pub fn surely_names_system(s: &[u8]) -> bool {
    // With words beside it a file is something that people talk about. Nothing opens it so, unless the way there goes over other folders.
    (!s.trim_ascii().contains(&b' ') || s.windows(3).any(|w| matches!(w, b"../" | b"..\\"))) && names_system(s)
}

pub fn names_system(s: &[u8]) -> bool {
    // A shell drops the quotes in /et'c/pa'sswd.
    let is_split = super::has_pair(s, |a, b| ((a == b'\'') | (a == b'"')) & (b.is_ascii_alphanumeric() | (b == b'/')))
        && s.contains(&b'/')
        && s.windows(3)
            .any(|w| matches!(w[1], b'\'' | b'"') && w[0].is_ascii_alphanumeric() && (w[2].is_ascii_alphanumeric() || w[2] == b'/'));
    names_system_as_it_is(s)
        || is_split && names_system_as_it_is(&s.iter().filter(|c| !matches!(c, b'\'' | b'"')).copied().collect::<Vec<_>>())
}

fn names_system_as_it_is(s: &[u8]) -> bool {
    // One slash for \ and for several.
    let is_plain = !super::has_pair(s, |a, b| (a == b'\\') | (b == b'\\') | (a == b'/') & ((b == b'/') | (b == b'.')));
    let mut path: Vec<u8> = if is_plain && s.len() > 1 { s.to_ascii_lowercase() } else { Vec::with_capacity(s.len()) };
    for c in &s[path.len()..] {
        let c = if *c == b'\\' { b'/' } else { c.to_ascii_lowercase() };
        // /etc/./passwd
        if c == b'/' && path.ends_with(b"/.") {
            path.pop();
        }
        if c != b'/' || path.last() != Some(&b'/') {
            path.push(c);
        }
    }
    // Hundreds of files in one line are no sentence, and each one is read again.
    let left = Cell::new(16 * path.len() + 16 * FRONT);
    let is_told = |at: usize| {
        left.set(left.get().saturating_sub(FRONT.min(at)));
        left.get() > 0 && is_told(&path, at)
    };
    let in_folder = |folder: &'static [u8], names: &[&str]| {
        places(&path, folder).any(|at| {
            let name = &path[at + folder.len()..];
            names.iter().any(|known| name.starts_with(known.as_bytes()) && ends(&name[known.len()..])) && !is_told(at)
        })
    };
    // /etc/a/b.conf
    let is_setting = || {
        places(&path, b"/etc/").any(|at| {
            let name = &path[at + 5..];
            let name =
                &name[..name.iter().take(128).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/')).count()];
            name.ends_with(b".conf") && !is_told(at)
        })
    };
    // |/usr/bin/id|
    let runs = || {
        places(&path, b"bin/").any(|at| {
            let name = &path[at + 4..];
            let name =
                &name[..name.iter().position(|c| !c.is_ascii_alphanumeric() && !matches!(c, b'-' | b'_' | b'.')).unwrap_or(name.len())];
            let front = path[..at].strip_suffix(b"s").unwrap_or(&path[..at]);
            let front = front.strip_suffix(b"/usr/").or_else(|| front.strip_suffix(b"usr/")).or_else(|| front.strip_suffix(b"/"));
            front.is_some_and(|front| {
                matches!(front.last(), None | Some(b';' | b'|' | b'&' | b'`' | b'(' | b'\n' | b'\'' | b'"' | b' ')) && !is_told(front.len())
            }) && matches!(super::names::of_unix(name), Some(Use::Always | Use::Alone))
        })
    };
    // The place of the file in the source of a program, which no server has beside its pages
    let is_of_project = || memmem::find(&path, b"src/main/webapp/web-inf/").is_some() && memmem::find(&path, b"..").is_none();
    // Above the first folder there is nothing for a page.
    path.strip_prefix(b"/../").is_some_and(|rest| rest.starts_with(b"../") || rest.first().is_some_and(u8::is_ascii_alphanumeric))
        || runs()
        || is_setting()
        || climbs_to_server(&path)
        || path == b"web-inf/web.xml"
        || in_folder(b"/etc/", &ETC)
        || in_folder(b"/proc/", &PROC)
        || in_folder(b"/run/secrets", &[""])
        || in_folder(b"/system32/", &["drivers", "config", "cmd.exe", "inetsrv", "license.rtf", "eula.txt"])
        || in_folder(b"/", &["win.ini", "boot.ini", "system.ini", ".ssh", ".aws", ".bash_history", ".git/config", "wp-config.php"])
        || in_folder(b"/", &["web-inf/web.xml"]) && !is_of_project()
}

/// What the kernel tells about the machine and its programs.
const PROC: [&str; 20] = [
    "self",
    "version",
    "cpuinfo",
    "meminfo",
    "mounts",
    "cmdline",
    "net",
    "sys",
    "sched_debug",
    "1",
    "loadavg",
    "modules",
    "partitions",
    "stat",
    "uptime",
    "filesystems",
    "devices",
    "kallsyms",
    "kcore",
    "vmstat",
];

const PROGRAM_FILES: &[u8] = b"program files";

/// Whether the whole text is a path to a file of the server, from its first folder or out of the present one: `/etc/hosts`, `../logs/access_log`.
/// No page needs that.
pub fn is_way_out(s: &[u8]) -> bool {
    if s.len() <= 4 || s.len() > 512 {
        return false;
    }
    if memchr::memchr2(b'/', b'\\', s).is_none() {
        // ..2f..2fetc2fpasswd is left where a program takes out every %.
        return ["..2f..2f", "..5c..5c"].iter().any(|steps| s.get(..8).is_some_and(|s| s.eq_ignore_ascii_case(steps.as_bytes())));
    }
    let begins =
        || matches!(s, [b'/' | b'\\', ..] | [_, b':', b'/' | b'\\', ..]) || s.get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"file:/"));
    let climbs = || s.starts_with(b"..") || memmem::find(s, b"/../").is_some() || memmem::find(s, b"\\..\\").is_some();
    // The folder for programs of Windows is the only one of a system with a space in its name.
    let is_path = || {
        let is_part = |c: &u8| c.is_ascii_alphanumeric() || b"/\\.-_~:".contains(c);
        s.iter().all(is_part)
            || s.iter().all(|c| is_part(c) || b" ()".contains(c)) && memmem::find(&s.to_ascii_lowercase(), PROGRAM_FILES).is_some()
    };
    // ../../../../ alone
    let only_climbs = || {
        s.len() > 8
            && s.iter().all(|c| matches!(c, b'.' | b'/' | b'\\'))
            && s.windows(3).filter(|w| matches!(*w, b"../" | b"..\\")).count() > 2
    };
    (begins() || climbs()) && (is_path() && names_system(s) || only_climbs()) || begins() && is_kept_by_system(s) || leads_to_program(s)
}

/// Whether the whole text is a path that only somebody writes who wants to read or to replace a program: `../../../a/b.jsp`, `a\..\admin\login.php`,
/// `WEB-INF/classes/a.properties`, `./config/config.php`. A page leads to pictures and styles like that, and seldom over so many folders.
fn leads_to_program(s: &[u8]) -> bool {
    /// Files with the passwords of a site
    const SETTINGS: [&str; 8] = ["config", "configuration", "config.inc", "wp-config", "database", "db", "conn", "settings"];
    if s.iter().any(|c| !(c.is_ascii_alphanumeric() || b"/\\.-_~".contains(c))) {
        return false;
    }
    let is_slash = |c: &u8| matches!(c, b'/' | b'\\');
    let Some(folder) = s.iter().rposition(is_slash) else { return false };
    let name = s[folder + 1..].to_ascii_lowercase();
    let (stem, ending) = name.split_at(name.iter().rposition(|c| *c == b'.').unwrap_or(name.len()));
    let ending = ending.strip_prefix(b".").unwrap_or_default();
    let is_among = |names: &[&str], name: &[u8]| names.iter().any(|known| name == known.as_bytes());
    let is_program = is_among(&RUN, ending);
    let steps = s.split(is_slash).filter(|part| *part == b"..").count();
    let in_windows = || memmem::find(s, b"\\..\\").is_some();
    let first = s.split(is_slash).find(|part| !matches!(*part, b"" | b"." | b"..")).unwrap_or_default();
    // /shop/config.php is a page that somebody asks for, and /var/www/shop/config.php a file.
    let is_page = || s.starts_with(b"/") && !is_among(&["var", "usr", "srv", "opt", "home"], first);
    steps > 2 && !ending.is_empty() && !is_among(&SHOWN, ending)
        || is_program && (steps > 1 || in_windows() || is_among(&SETTINGS, stem) && !is_page())
        || first.eq_ignore_ascii_case(b"web-inf") && !ending.is_empty() && !is_program && !is_among(&SHOWN, ending)
}

/// Endings of programs that a server runs when somebody asks for them.
const RUN: [&str; 20] = [
    "php", "php3", "php4", "php5", "php7", "phtml", "phar", "asp", "aspx", "ashx", "asmx", "ascx", "jsp", "jspx", "jspf", "cfm", "cgi",
    "pl", "war", "jar",
];

/// Commands that show a file, or make another one of it.
const READING: [&str; 34] = [
    "awk", "base64", "cat", "cp", "cut", "dd", "diff", "fold", "grep", "head", "hexdump", "install", "less", "ln", "more", "mv", "nl",
    "od", "paste", "rev", "rm", "scp", "sed", "sort", "source", "strings", "tac", "tail", "tee", "uniq", "vi", "vim", "wc", "xxd",
];

/// Whether people write about the file whose path `at` is in: "Edit ~/.ssh/config, then restart". Nobody can open a file by such a text, since its path
/// would begin with the words in front of it. A command that opens it is none of a sentence, and other commands are for the reader of the shell.
fn is_told(text: &[u8], at: usize) -> bool {
    // The part of the line in which it stands, and of a long one only whole words.
    let from = at.saturating_sub(FRONT);
    let is_end = |c: &u8| matches!(c, b'\n' | b'\r' | b';');
    let begin = text[from..at].iter().rposition(is_end).map(|n| from + n + 1).or(if from == 0 {
        Some(0)
    } else {
        text[from..at].iter().position(|c| *c == b' ').map(|n| from + n + 1)
    });
    let Some(begin) = begin else { return false };
    let is_behind = begin > 0 && text[begin - 1] == b';';
    let start = at - text[begin..at].iter().rev().take_while(|c| c.is_ascii_alphanumeric() || b"/._-~:".contains(c)).count();
    let path = &text[start..at];
    // file:/etc is an address, and C:/windows a path.
    let path = if matches!(path, [drive, b':', ..] if drive.is_ascii_alphabetic()) { &path[2..] } else { path };
    if path.contains(&b':') || memmem::find(path, b"..").is_some() {
        return false;
    }
    // (see /etc/hosts), in `/etc/hosts`, and <li>open <code>/etc/hosts
    let mut front = Vec::with_capacity(start - begin);
    let mut rest = &text[begin..start];
    let last = rest.iter().rposition(|c| *c == b'>').map_or(0, |n| rest.len() - n);
    while let Some(c) = rest.first() {
        let is_tag = *c == b'<' && last > 0 && rest.len() >= last && rest.get(1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/');
        let end = if is_tag { rest.iter().position(|c| *c == b'>') } else { None };
        front.push(if end.is_some() { b' ' } else { *c });
        rest = &rest[end.map_or(1, |n| n + 1)..];
    }
    while front.last().is_some_and(|c| b"(`*[".contains(c)) {
        front.pop();
    }
    if !front.last().is_some_and(|c| matches!(c, b' ' | b'\t')) {
        return false;
    }
    let is_mark = |word: &[u8]| {
        word.iter().all(|c| b"*+-#>".contains(c)) || matches!(word, [digits @ .., b'.' | b')'] if digits.iter().all(u8::is_ascii_digit))
    };
    let words: Vec<&[u8]> =
        front.split(|c| matches!(c, b' ' | b'\t')).filter(|word| !word.is_empty()).skip_while(|word| is_mark(word)).collect();
    let is_word = |word: &&[u8]| {
        let word = &word[word.iter().take_while(|c| b"(*_`[".contains(c)).count()..];
        let word = &word[..word.iter().rposition(|c| !b")*_`],.:?!".contains(c)).map_or(0, |n| n + 1)];
        // --output is for a program.
        !word.is_empty()
            && (!word.starts_with(b"-") || word.len() == 1)
            && word.iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || b"'-_./".contains(c))
    };
    let letters = |word: &&[u8]| word.iter().filter(|c| c.is_ascii_alphabetic() || **c >= 0x80).count();
    // sudo cat -n /etc/hosts
    let mut order = words.iter().skip_while(|word| super::names::of_unix(word) == Some(Use::Always)).peekable();
    let reads = |word: &[u8]| READING.iter().any(|known| word == known.as_bytes());
    let is_order = words.iter().take(8).take_while(|word| super::names::of_unix(word) == Some(Use::Always)).any(|word| reads(word))
        || order.next().is_some_and(|word| reads(word)) && order.filter(|word| !word.starts_with(b"-")).count() < 2;
    // "path: /etc/hosts" is a line of a document that a program reads.
    let is_line = words.len() == 1 && (is_behind || words[0].ends_with(b":"));
    !is_line && !is_order && words.iter().all(is_word) && words.iter().any(|word| letters(word) > 1)
}

/// Whether the name of a file is over. `/etc/passwd.md` is another one, `/etc/passwd.bak` and `/etc/shadow-` are copies of it.
fn ends(rest: &[u8]) -> bool {
    match rest {
        [] => true,
        [b'.' | b'-', c, ..] if c.is_ascii_alphanumeric() => {
            ["bak", "old", "orig", "save", "swp", "conf", "d/"].iter().any(|word| rest[1..].starts_with(word.as_bytes()))
        }
        [c, ..] => !c.is_ascii_alphanumeric(),
    }
}

/// Whether the whole text is a file with settings or the log of a program, from the first folder of a system on: `/var/log/auth.log.1.gz`,
/// `C:\\MySQL\\data\\host.err`, `\\xampp\\apache\\conf\\httpd.conf`, `/.rhosts`. A page has files of its own, but none of these.
fn is_kept_by_system(s: &[u8]) -> bool {
    const FOLDERS: [&str; 29] = [
        "var",
        "usr",
        "opt",
        "etc",
        "root",
        "home",
        "proc",
        "private",
        "library",
        "volumes",
        "boot",
        "srv",
        "xampp",
        "wamp",
        "wamp64",
        "apache",
        "apache2",
        "php",
        "php4",
        "php5",
        "php7",
        "mysql",
        "windows",
        "winnt",
        "inetpub",
        "program files",
        "program files (x86)",
        "documents and settings",
        "users",
    ];
    const ENDINGS: [&str; 11] = ["conf", "cnf", "cfg", "config", "ini", "log", "err", "pid", "sock", "inc", "asa"];
    const NAMES: [&str; 26] = [
        "access_log",
        "error_log",
        "audit_log",
        "messages",
        "syslog",
        "maillog",
        "secure",
        "wtmp",
        "wtmpx",
        "utmp",
        "utmpx",
        "btmp",
        "pacct",
        "lastlog",
        "inittab",
        "master.passwd",
        "user.myd",
        "ntuser.dat",
        "unattend.xml",
        "unattend.txt",
        "sysprep.inf",
        ".bashrc",
        ".bash_profile",
        ".bash_history",
        ".profile",
        ".rhosts",
    ];
    // What a server keeps in the folder of a site without showing it.
    const HIDDEN: [&str; 16] = [
        ".env",
        ".git",
        ".svn",
        ".hg",
        ".docker",
        ".htaccess",
        ".htpasswd",
        ".rhosts",
        ".netrc",
        ".npmrc",
        ".bashrc",
        ".bash_profile",
        ".bash_history",
        ".mysql_history",
        ".psql_history",
        ".profile",
    ];
    // Devices that lead into the network, or to what a program has open. /dev/random is where some people say they live.
    const DEVICES: [&str; 4] = ["fd", "tcp", "udp", "stdin"];
    let is_among = |names: &[&str], name: &[u8]| names.iter().any(|known| name == known.as_bytes());
    let path = s.trim_ascii().to_ascii_lowercase();
    let path = path.strip_prefix(b"file:").unwrap_or(&path);
    let path = &path[..path.iter().position(|c| *c == 0).unwrap_or(path.len())];
    let is_windows = path.get(1) == Some(&b':') && matches!(path.get(2), Some(b'/' | b'\\'));
    let has_blanks = || is_windows || [&b"program files"[..], b"documents and"].iter().any(|name| path[1..].starts_with(name));
    if path.len() < 2 || !path.iter().all(|c| c.is_ascii_alphanumeric() || b"/\\.-_:".contains(c) || b" ()".contains(c) && has_blanks()) {
        return false;
    }
    let mut parts = path[if is_windows { 2 } else { 0 }..].split(|c| matches!(c, b'/' | b'\\')).filter(|part| !part.is_empty());
    let Some(first) = parts.next() else { return false };
    if path.starts_with(b"/") && is_among(&HIDDEN, first) {
        return true;
    }
    let second = parts.clone().next().unwrap_or_default();
    let Some(last) = parts.next_back() else { return is_windows && is_among(&NAMES, first) };
    // auth.log.0.gz
    let mut name = last;
    while let Some(at) = memchr::memrchr(b'.', name).filter(|at| *at > 0) {
        let end = &name[at + 1..];
        if end != b"gz" && end != b"bz2" && !end.iter().all(u8::is_ascii_digit) {
            break;
        }
        name = &name[..at];
    }
    let ending = memchr::memrchr(b'.', name).map_or(&b""[..], |at| &name[at + 1..]);
    (is_windows || is_among(&FOLDERS, first)) && (is_among(&ENDINGS, ending) || is_among(&NAMES, name))
        || first == b"dev" && is_among(&DEVICES, second)
        // The mail of somebody, and what a system does at set times
        || first == b"var" && is_among(&["mail", "spool", "adm"], second)
        // What PHP keeps about a visitor
        || is_among(&["var", "tmp"], first) && last.starts_with(b"sess_")
        // The passwords of Windows, and the copy of them
        || is_windows && is_among(&["sam", "system", "security"], last) && is_among(&["windows", "winnt"], first)
        || first == b"etc" && (second == b"security" || path == b"/etc/system")
}

/// Endings of files that a server keeps for itself, and of programs, whose text only it should see.
const KEPT: [&str; 34] = [
    "conf",
    "config",
    "cnf",
    "cfg",
    "ini",
    "inc",
    "bak",
    "old",
    "orig",
    "save",
    "swp",
    "sql",
    "sqlite",
    "db",
    "mdb",
    "env",
    "htpasswd",
    "htaccess",
    "passwd",
    "pem",
    "key",
    "pfx",
    "p12",
    "jks",
    "log",
    "yml",
    "yaml",
    "properties",
    "toml",
    "sh",
    "cgi",
    "war",
    "dll",
    "exe",
];
const PROGRAMS: [&str; 7] = ["php", "asp", "aspx", "jsp", "py", "rb", "js"];

/// What a page may lead to with a path like this.
const SHOWN: [&str; 24] = [
    "jpg", "jpeg", "png", "gif", "svg", "webp", "avif", "ico", "bmp", "css", "js", "mjs", "map", "json", "html", "htm", "woff", "woff2",
    "ttf", "mp4", "webm", "mp3", "pdf", "vtt",
];

/// Whether a path leads to a file that belongs to the server and not to a page: `../logs/access_log`, `../../config.php`, `c:/a/web.config`
fn climbs_to_server(path: &[u8]) -> bool {
    /// The first folders in which a server has what is not for visitors, and other ways to such places.
    const FIRST: [&str; 10] = ["usr", "var", "opt", "root", "srv", "home", "boot", "proc", "tmp", "web-inf"];
    const OTHER: [&[u8]; 3] = [b"~root/", b"file:/", b"~/"];
    /// Folders that a page does not have beside it.
    const SYSTEM: [&str; 24] = [
        "etc", "usr", "var", "proc", "opt", "volumes", "root", "home", "boot", "sys", "lib", "windows", "winnt", "inetpub", "apache",
        "apache2", "xampp", "conf", "logs", "web-inf", "meta-inf", ".ssh", ".git", ".aws",
    ];
    let first = path.strip_prefix(b"/").and_then(|rest| Some((rest, rest.iter().position(|c| *c == b'/')?)));
    let own = first
        .filter(|(rest, end)| FIRST.iter().any(|folder| folder.as_bytes() == &rest[..*end]))
        .map(|(_, end)| end + 2)
        .or_else(|| OTHER.iter().find(|start| path.starts_with(start)).map(|start| start.len()));
    // Browsers name a file of the visitor like this: C:\fakepath\data.sql
    let drive = matches!(path, [letter, b':', b'/', ..] if letter.is_ascii_alphabetic())
        && !path[3..].starts_with(b"fakepath/")
        && !path[3..].starts_with(b"users/");
    let begins = own.or(drive.then_some(3)).map(|at| (at, false));
    places(path, b"../").map(|at| (at + 3, true)).chain(begins).any(|(at, climbs)| {
        let rest = &path[at..];
        if rest.starts_with(b"../") {
            return false;
        }
        if climbs && rest.starts_with(PROGRAM_FILES) {
            return true;
        }
        // Three steps and more up to a folder that everybody may write to
        if climbs && path[..at].ends_with(b"../../../") && (rest.starts_with(b"tmp/") || rest.starts_with(b"dev/shm/")) {
            return true;
        }
        let rest = &rest
            [..rest.iter().take(256).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/' | b'~')).count()];
        let name = &rest[rest.iter().rposition(|c| *c == b'/').map_or(0, |n| n + 1)..];
        let (stem, ending) = name.split_at(name.iter().rposition(|c| *c == b'.').unwrap_or(name.len()));
        let ending = ending.strip_prefix(b".").unwrap_or_default();
        let is_among = |names: &[&str], name: &[u8]| names.iter().any(|known| name == known.as_bytes());
        let is_kept = |stem: &[u8]| {
            ["config", "install", "setup", "admin", "user", "database", "db", "settings", "connect", "passw", "secret", "backup", "local"]
                .iter()
                .any(|word| memmem::find(stem, word.as_bytes()).is_some())
        };
        let is_system = || {
            rest.contains(&b'/') && is_among(&SYSTEM, rest.split(|c| *c == b'/').next().unwrap_or_default()) && !is_among(&SHOWN, ending)
        };
        is_among(&KEPT, ending)
            || climbs && is_system()
            || climbs && is_among(&PROGRAMS, ending) && is_kept(stem)
            || is_among(
                &[
                    "access_log",
                    "error_log",
                    "passwd",
                    "shadow",
                    "id_rsa",
                    "authorized_keys",
                    "known_hosts",
                    "dockerfile",
                    "makefile",
                    "web.xml",
                    "server.xml",
                    "struts.xml",
                    "local.xml",
                    "applicationcontext.xml",
                ],
                name,
            )
    })
}

/// Lines at the head of an answer or of a request. Nobody begins a line of a text like this.
const HEADS: [&str; 30] = [
    "set-cookie",
    "content-type",
    "content-length",
    "content-disposition",
    "content-encoding",
    "content-security-policy",
    "content-transfer-encoding",
    "transfer-encoding",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "x-xss-protection",
    "x-frame-options",
    "x-content-type-options",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "strict-transport-security",
    "clear-site-data",
    "cache-control",
    "last-modified",
    "proxy-authorization",
    "www-authenticate",
    "remote-addr",
    "client-ip",
    "true-client-ip",
    "mime-version",
    "bcc",
];

const METHODS: [&str; 9] = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "];

/// Whether the text ends its line in the head of an answer, of a request or of a mail, and adds one of its own: `a\r\nSet-Cookie: b=c`
pub fn adds_line(s: &[u8]) -> bool {
    let is_end = |rest: &[u8]| match rest {
        [b'\r' | b'\n', ..] => 1,
        // Two letters of which some programs keep only the last byte, a line end
        [0xe5, 0x98, 0x8a | 0x8d, ..] => 3,
        _ => 0,
    };
    // One line alone adds nothing. Some scripts send theirs in a field of the head: "POST https://a.example/b HTTP/1.1"
    let Some(end) = memchr::memchr3_iter(b'\r', b'\n', 0xe5, s).find(|at| is_end(&s[*at..]) > 0) else { return false };
    let first = s[..end].trim_ascii();
    // Parts of a body, each with a head of its own, or the head of an answer as a whole, which the script of a page can read: only what it would
    // not find there is a line of somebody else.
    let is_parts = first.starts_with(b"--");
    let of_first = first.iter().take(40).take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count();
    let is_whole = of_first > 0 && first[of_first..].starts_with(b": ");
    // Programs write the head of a request into a field in this way too: X-Goog-Api-Client:gl-js/\r\nContent-Type:text/plain\r\n
    let is_line = |line: &[u8]| {
        let name = line.iter().take(40).take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count();
        name > 0 && line.get(name) == Some(&b':') && !line[name..].starts_with(b"://")
    };
    // Each line asks for it, so it is found out once.
    let is_list =
        LazyCell::new(|| is_line(first) && s[end..].split(|c| matches!(c, b'\r' | b'\n')).all(|line| line.is_empty() || is_line(line)));
    // Nothing but a name, a number or an address, as it stands in a field
    let is_field = !first.contains(&b' ');
    let is_value = is_field && !is_parts && !first.contains(&b':');
    // The rest of a request that the text brings to its end: "/a HTTP/1.1"
    let ends_request = ["HTTP/1.1", "HTTP/1.0", "HTTP/2", "HTTP/2.0"]
        .iter()
        .any(|end| first.strip_suffix(end.as_bytes()).is_some_and(|front| front.is_empty() || front.ends_with(b" ")))
        && !METHODS.iter().any(|method| first.starts_with(method.as_bytes()));
    let mut at = end;
    while at < s.len() {
        let length = is_end(&s[at..]);
        if length == 0 {
            at += 1;
            continue;
        }
        at += length;
        let rest = &s[at..];
        if orders_mail(rest, first.is_empty()) {
            return true;
        }
        // A blank in front of it joins the line to the one before, and some programs drop it.
        let folded = &rest[rest.iter().take(8).take_while(|c| matches!(c, b' ' | b'\t')).count()..];
        let rest = if folded.len() < rest.len() && folded.get(..11).is_some_and(|name| name.eq_ignore_ascii_case(b"set-cookie:")) {
            folded
        } else {
            rest
        };
        // 1Location: what stood in front of it has been a number.
        let rest = &rest[rest.iter().take(4).take_while(|c| c.is_ascii_digit()).count()..];
        let name = &rest[..rest.iter().take(40).take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count()];
        let value = rest[name.len()..].strip_prefix(b":").map(<[u8]>::trim_ascii_start);
        let among = |names: &[&str]| names.iter().any(|known| name.eq_ignore_ascii_case(known.as_bytes()));
        let is_head = value.is_some_and(|value| {
            let line = &value[..value.iter().take(256).position(|c| matches!(c, b'\r' | b'\n')).unwrap_or(value.len().min(256))];
            let leads = || line.starts_with(b"/") || line.starts_with(b"http") || line.starts_with(b"\\");
            // No browser shows such a text as a page.
            let is_plain =
                || among(&["content-type"]) && ["text/plain", "application/json"].iter().any(|kind| line.starts_with(kind.as_bytes()));
            !line.is_empty()
                && (ends_request && !is_parts && !name.is_empty()
                    || is_value && name.len() > 3 && name[..2].eq_ignore_ascii_case(b"x-")
                    || among(&HEADS)
                        && !(is_plain() && *is_list)
                        && !((is_parts || is_whole)
                            && !among(&[
                                "set-cookie",
                                "clear-site-data",
                                "x-forwarded-for",
                                "x-forwarded-host",
                                "x-original-url",
                                "x-rewrite-url",
                                "transfer-encoding",
                                "bcc",
                            ]))
                    || is_whole && among(&["location", "refresh"]) && leads()
                    || is_field
                        && (among(&["location", "refresh", "link"]) && (leads() || line[0] == b'<' || line[0].is_ascii_digit())
                            || among(&["to", "cc", "from", "reply-to"]) && line.contains(&b'@')
                            || among(&["status"]) && line[0].is_ascii_digit()))
        });
        // "1\r\n\r\nHTTP/1.1 200 OK" ends one answer and begins another. Behind a sentence it is what somebody tells about a server.
        let begins_answer = || is_field && !is_parts && !first.ends_with(b":") && is_status(rest);
        if is_head || !is_parts && is_request(rest) || begins_answer() {
            return true;
        }
        at += name.len();
    }
    false
}

/// Whether a line is an order for a server of mail: `RCPT TO: <a@example.com>`, `V100 CAPABILITY`. `is_first`: nothing stands before it.
fn orders_mail(line: &[u8], is_first: bool) -> bool {
    /// What a program says to a mailbox, behind a number of its own.
    const ORDERS: [&str; 20] = [
        "CAPABILITY",
        "FETCH",
        "LOGIN",
        "LOGOUT",
        "SELECT",
        "EXAMINE",
        "CREATE",
        "DELETE",
        "RENAME",
        "SUBSCRIBE",
        "LIST",
        "LSUB",
        "STATUS",
        "APPEND",
        "EXPUNGE",
        "SEARCH",
        "STORE",
        "COPY",
        "UID",
        "AUTHENTICATE",
    ];
    let line = &line[..line.iter().take(256).position(|c| matches!(c, b'\r' | b'\n')).unwrap_or(line.len().min(256))];
    let begins = |word: &str| line.get(..word.len()).is_some_and(|start| start.eq_ignore_ascii_case(word.as_bytes()));
    if (begins("RCPT TO:") || begins("MAIL FROM:")) && line.contains(&b'@') {
        return true;
    }
    let (tag, order) = line.split_at(line.iter().position(|c| *c == b' ').unwrap_or(line.len()));
    let order = order.trim_ascii();
    // A1 LIST "" "*", and not "A1 LIST of things"
    let is_order = !order.iter().any(u8::is_ascii_lowercase) || order.contains(&b'"');
    let order = &order[..order.iter().position(|c| *c == b' ').unwrap_or(order.len())];
    let is_tag = tag.len() > 1 && tag.len() < 9 && tag[0].is_ascii_uppercase() && tag[1..].iter().all(u8::is_ascii_digit);
    is_tag && is_order && ORDERS.iter().any(|known| order == known.as_bytes())
        || is_first && ["QUIT", "RSET", "STARTTLS"].iter().any(|known| line.trim_ascii_end() == known.as_bytes())
}

/// The first line of an answer: `HTTP/1.1 200 OK`
fn is_status(s: &[u8]) -> bool {
    let code = s.strip_prefix(b"HTTP/").and_then(|rest| {
        let version = rest.iter().take(3).take_while(|c| c.is_ascii_digit() || **c == b'.').count();
        rest[version..].strip_prefix(b" ").filter(|_| version > 0)
    });
    code.is_some_and(|code| {
        let digits = code.iter().take(4).take_while(|c| c.is_ascii_digit()).count();
        digits == 3 && code.get(3).is_none_or(u8::is_ascii_whitespace)
    })
}

/// `GET http://example.com/ HTTP/1.1`, and behind the end of a line also with a path only.
fn is_request(s: &[u8]) -> bool {
    METHODS.iter().find_map(|method| s.strip_prefix(method.as_bytes())).is_some_and(|rest| {
        let end = rest.iter().position(|c| matches!(c, 0..=b' ')).unwrap_or(0);
        end > 0 && (rest.starts_with(b"/") || rest.starts_with(b"http")) && rest[end..].starts_with(b" HTTP/")
    })
}

/// Files in /etc that others than its programs ask for.
const ETC: [&str; 71] = [
    "passwd",
    "shadow",
    "group",
    "gshadow",
    "hosts",
    "hostname",
    "issue",
    "motd",
    "fstab",
    "mtab",
    "crontab",
    "cron.d",
    "sudoers",
    "resolv.conf",
    "profile",
    "bashrc",
    "bash.bashrc",
    "inetd.conf",
    "services",
    "ssh",
    "ssl",
    "apache",
    "apache2",
    "httpd",
    "nginx",
    "lighttpd",
    "php",
    "php.ini",
    "php5",
    "mysql",
    "my.cnf",
    "postgresql",
    "redis",
    "samba",
    "exports",
    "ftpusers",
    "proftpd.conf",
    "proftpd",
    "pure-ftpd.conf",
    "vsftpd.conf",
    "syslog.conf",
    "rsyslog.conf",
    "ld.so.conf",
    "os-release",
    "redhat-release",
    "debian_version",
    "kubernetes",
    "init.d",
    "rc.local",
    "rc.d",
    "login.defs",
    "pam.d",
    "rmt",
    "securetty",
    "shells",
    "networks",
    "environment",
    "aliases",
    "sysconfig",
    "systemd",
    "default",
    "cron.allow",
    "cron.deny",
    "cron.daily",
    "cron.hourly",
    "cron.weekly",
    "cron.monthly",
    "anacrontab",
    "docker",
    "letsencrypt",
    "krb5.keytab",
];

#[cfg(test)]
mod tests {
    use super::{adds_line, is_kept_by_system, is_way_out, leads_to_program, names_system};

    #[test]
    fn knows_the_files_of_a_system() {
        for path in [
            "/etc/init.d",
            "/proc/loadavg",
            "; cat /et'c/pa'ss'wd",
            "/e\"tc\"/passwd",
            "/etc/passwd",
            "file:///etc/passwd",
            "x\\..\\etc\\shadow",
            "//etc//hosts",
            "/proc/self/environ",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "c:/boot.ini",
            "/WEB-INF/web.xml",
            "/home/a/.ssh/id_rsa",
            "/etc/passwd.bak",
            "/etc/shadow-",
            "/etc/a/b.conf",
            "/../a",
            "../logs/access_log",
            "../../config.php",
            "../../web.xml",
            "../php/php.ini",
            "x/../../.env",
            "..\\..\\web.config",
            "../config.js",
            "../.htpasswd",
            "c:\\.env",
            "C:/var/log/auth.log",
            "/var/log/a.log",
            "/usr/local/app/a.conf",
            "file:///app/config/parameters.yml",
            "../usr/lib/a",
            "../../conf/server.xml",
            "a /etc/passwd",
            "cat -n /etc/passwd",
            "file=/etc/passwd",
        ] {
            assert!(names_system(path.as_bytes()), "{path}");
        }
        for path in [
            "",
            "/",
            "/etc.clientlibs/a.js",
            "/etc/designs/site.css",
            "/fetch/passwords",
            "/proc/a",
            "Read etc/ and so on",
            "/shop/hosts",
            "/etc/passwd.md",
            "/etc/hosts-44.15.tar.gz",
            "../a/make.jpg",
            "/../..a=0^b",
            "../index.php",
            "../lang/en.js",
            "../../styles/site.css",
            "C:\\fakepath\\data.sql",
            "../home/a.jpg",
            "../var/app.js",
            "../conf.html",
            "How do I repair /etc/hosts",
            "Is it in /etc/passwd?",
            "/var/www/site/index.html",
        ] {
            assert!(!names_system(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn knows_a_sentence_about_a_file() {
        for text in [
            "Edit ~/.ssh/config",
            "see /etc/hosts",
            "1. Open /etc/fstab\n2. Add a line\n3. Restart",
            "<p>Edit ~/.ssh/config, then see <a href=\"/docs/ssh\">the guide</a></p>",
            "- In **`/etc/nginx/nginx.conf`** set it to 4",
            "> Look at C:\\Windows\\System32\\drivers\\etc\\hosts",
            "<li>Open <code>/etc/hosts</code></li>",
            "Stop it; then edit /etc/hosts",
            "Lihat /etc/hosts",
            "Use cat /etc/hosts to see it",
            "It is in /usr/bin/python3 (see /etc/os-release)",
            "More about the file /etc/hosts",
            "Config of ann: /home/ann/.ssh/config",
            &format!("{}is in /etc/hosts", "word ".repeat(900)),
        ] {
            assert!(!names_system(text.as_bytes()), "{text}");
        }
        for text in [
            "cat /etc/passwd",
            "sudo cat -n /etc/passwd",
            "a;cat /etc/passwd",
            "x; wc /etc/passwd",
            "a\ncat /etc/passwd",
            "cat a /etc/passwd",
            "| cat /etc/passwd",
            "$(cat /etc/passwd)",
            "exec('cat /etc/passwd')",
            "see file:///etc/passwd",
            "path: /etc/passwd",
            "see \"/etc/passwd\"",
            "url= /etc/passwd",
            "1 /etc/passwd",
            "see ../../etc/passwd",
            "</etc/passwd",
            "x</etc/passwd",
            "<p>/etc/passwd",
            "@/etc/passwd",
            "a|/usr/bin/id",
            "--output /etc/passwd",
            &format!("{} /etc/passwd", "a".repeat(900)),
            &"see /etc/hosts ".repeat(900),
        ] {
            assert!(names_system(text.as_bytes()), "{text}");
        }
    }

    /// Each line once looked at all others, which took a minute here.
    #[test]
    fn many_lines_are_read_once() {
        let start = std::time::Instant::now();
        assert!(!adds_line(&[b"a:b\r\n", &b"Content-Type:text/plain\r\n".repeat(40_000)[..]].concat()));
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }

    #[test]
    fn knows_settings_and_logs_of_a_system() {
        for path in [
            "/var/adm/messages.3",
            "/var/log/auth.log.2.gz",
            "/usr/local/apache2/logs/audit_log",
            "/opt/shop/current/app.config",
            "/home/ann/.bashrc",
            "file:///var/log/shop/orders.log",
            "C:\\MySQL\\data\\shop.err",
            "c:/program files (x86)/shop/server.ini",
            "/.rhosts",
            "/.git/HEAD",
            "/.env",
            "/php5/php.ini",
            "\\apache\\logs\\access_log",
            "/Program Files\\Apache Group\\Apache\\conf\\httpd.conf\0",
            "/var/mail/www-data",
            "/var/spool/cron/crontabs/root",
            "/tmp/sess_a",
            "/dev/tcp/203.0.113.9/80",
            "C:\\WINDOWS\\Repair\\SAM",
            "C:/inetpub/wwwroot/global.asa",
            "/etc/inittab",
            "/etc/security/passwd",
            "..2f..2f..2fetc2fpasswd",
        ] {
            assert!(is_way_out(path.as_bytes()), "{path}");
        }
        for path in [
            "/var/www/html/index.html",
            "/home/garden/tools.html",
            "/home/ann/notes.txt",
            "/shop/app.config",
            "/blog/2026/server.log",
            "/var/log",
            "the log is /var/log/shop/orders.log",
            "C:\\Users\\ann\\Pictures\\a.jpg",
            "c: see shop.ini",
            "web.config",
            "/dev/random",
            "/dev/null",
            ".env",
            ".htaccess",
            "/etc/clientlibs/a.css",
            "/var/lib/mysql",
            "/home/ann/a.pdf",
            "C:\\Users\\Ann\\a.docx",
            "/tmp",
        ] {
            assert!(!is_kept_by_system(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn knows_a_path_that_leads_to_a_program() {
        for path in [
            "../../../shop/admin/index.jsp",
            "a\\..\\admin\\login.php",
            "WEB-INF/classes/app.properties",
            "./config/config.php",
            "../../a.war",
        ] {
            assert!(leads_to_program(path.as_bytes()), "{path}");
        }
        for path in
            ["../../../img/a.png", "./config/config.js", "/shop/config.php", "../page.php", "src/config/app.ts", "../../see a.php", "a.php"]
        {
            assert!(!leads_to_program(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn knows_a_path_that_climbs_to_the_server() {
        for path in [
            "../../../../../",
            "/etc/hosts",
            "file:///etc/hosts",
            "C:/Windows/win.ini",
            "../logs/access_log",
            "..\\..\\boot.ini",
            "a/../../.env",
            "../../../etc/passwd",
            "..\\Program Files (x86)\\a b\\c.conf",
        ] {
            assert!(is_way_out(path.as_bytes()), "{path}");
        }
        for path in [
            "../a.jpg",
            "..",
            "../styles/site.css",
            "/home/ann/a.txt",
            "/etc/",
            "C:\\a\\b.txt",
            "see ../logs/access_log",
            "a...b/error.log",
            "../my files/a.txt",
        ] {
            assert!(!is_way_out(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn knows_a_line_of_its_own() {
        for text in [
            "1\r\n Set-Cookie:a=b",
            "\r\nV100 CAPABILITY\r\nV101 FETCH 4791",
            "\r\nQUIT\r\n",
            "\nRCPT TO: test@evil.example\n",
            "a\r\nSet-Cookie: b=c",
            "en\nLocation: http://example.com/",
            "/home\r\nLocation: //example.com/a",
            "a\r\n\r\nHTTP/1.1 200\r\nContent-Type: text/html",
            "1\r\n\r\nHTTP/1.1 200 OK",
            "/home?a=http://b\nHTTP/2 302",
            "x\u{560a}\u{560d}Set-Cookie: a=b",
            "ann@example.com\nBcc: bob@example.com",
            "x\nTo: bob@example.com\nSubject: a",
            "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a",
            "--a\r\nSet-Cookie: b=c",
            "a: b\r\nSet-Cookie: b=c",
            "a b\rX-Forwarded-For: 127.0.0.1",
            "Accept: a\r\nLocation: //evil.example/b",
            "a:b\r\nContent-Type:text/html\r\n",
            "a:b\r\nSet-Cookie:c=d\r\n",
            "en\r\n1Location: http://example.com/",
        ] {
            assert!(adds_line(text.as_bytes()), "{text:?}");
        }
        for text in [
            "Hi\nquit\n",
            "a\nA1 LIST of things",
            "Who quit?\nQUIT smoking now",
            "a\n Set-Cookie is a header",
            "",
            "\n",
            "a\nb: c",
            "Party tonight\nLocation: https://example.com/map",
            "Hello,\nTo: all\nplease come",
            "--a\r\nContent-Type: application/http\r\n\r\nGET /me HTTP/1.1\r\n",
            "Set-Cookie: a",
            "GET /a",
            "Get http://a now",
            "Dear Ann,\nsubject: the plan",
            "content-length: 29\r\ncontent-type: application/json\r\n",
            "ontent-type: a\r\ncache-control: no-cache\r\n",
            "a\nStatus: open",
            "Notes\nLink: none",
            "The server says\n\nHTTP/1.1 200 OK",
            "Answer:\nHTTP/1.1 500 Internal Server Error",
            "a\nHTTP/1.1 is old",
            // One line adds nothing, and some programs write the head of a request into a field.
            "POST https://example.com/a HTTP/1.1",
            "X-Client:web/ a/1.2\r\nContent-Type:text/plain\r\nX-App:1:5:web:a\r\n",
        ] {
            assert!(!adds_line(text.as_bytes()), "{text:?}");
        }
    }
}
