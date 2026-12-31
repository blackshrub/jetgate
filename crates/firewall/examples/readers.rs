//! Looks for texts that a reader of a language does not read in one pass, or that end it: `readers MODEL [SECONDS [SEED]]`
//!
//! It puts words of all languages together by chance, repeats them, and compares the time for a text with the time for a quarter of it. Short
//! texts, cut off anywhere, are for the mistakes that end a program. What it finds stands there with the reader and the text.
use firewall::{
    judge::{self, says},
    model::Model,
};
use std::{
    fmt, panic, process,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const WORDS: &[&str] = &[
    "a",
    "Z",
    "_",
    "1",
    "0x",
    " ",
    "\t",
    "\n",
    "\r",
    "\0",
    "'",
    "\"",
    "`",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "<",
    ">",
    "/",
    "\\",
    "|",
    "&",
    "&&",
    "||",
    ";",
    ":",
    "::",
    ",",
    ".",
    "..",
    "../",
    "..\\",
    "=",
    "==",
    "!=",
    "=~",
    "=>",
    "->",
    "+",
    "-",
    "--",
    "*",
    "**",
    "%",
    "%25",
    "%2e",
    "%00",
    "%0d%0a",
    "$",
    "$(",
    "${",
    "$((",
    "#",
    "#{",
    "@",
    "@@",
    "~",
    "^",
    "?",
    "!",
    "<!--",
    "-->",
    "/*",
    "*/",
    "/**/",
    "/*!50000",
    "{{",
    "}}",
    "{%",
    "%}",
    "<%",
    "%>",
    "<?php ",
    "<?=",
    "?>",
    "é",
    "\u{ff1c}",
    "\u{202e}",
    "&lt;",
    "&#x3c;",
    "&quot;",
    "&#0000060",
    "&Tab;",
    "\\x61",
    "\\u0061",
    "\\u{61}",
    "\\61",
    "select",
    "union",
    "all",
    "from",
    "where",
    "or",
    "and",
    "not",
    "like",
    "between",
    "in",
    "is",
    "null",
    "having",
    "group by",
    "order by",
    "limit",
    "sleep(",
    "benchmark(",
    "waitfor delay",
    "case when",
    "then",
    "else",
    "end",
    "char(",
    "concat(",
    "exec ",
    "xp_cmdshell",
    "insert into",
    "values",
    "update",
    "set",
    "delete",
    "drop table",
    "users",
    "information_schema.tables",
    "cat",
    "/etc/passwd",
    "/bin/sh",
    "ls",
    "-la",
    "curl",
    "http://",
    "https://",
    "ftp://",
    "file://",
    "gopher://",
    "wget",
    "nc",
    "bash",
    "-c",
    "-i",
    ">&",
    "2>&1",
    "<<<",
    "<<EOF",
    "EOF",
    "if ",
    "fi",
    "do",
    "done",
    "for ",
    "while ",
    "echo",
    "id",
    "whoami",
    "python3",
    "perl -e",
    "ruby",
    "powershell",
    "cmd.exe",
    "/c",
    "dir",
    "%COMSPEC%",
    "^",
    "net user",
    "<script",
    "</script>",
    "<img",
    "<svg",
    "<a href=",
    "src=",
    "onerror=",
    "onload=",
    "style=",
    "javascript:",
    "data:",
    "text/html",
    "base64,",
    "alert(",
    "document.",
    "cookie",
    "window",
    "eval(",
    "function(",
    "constructor",
    "__proto__",
    "String.fromCharCode(",
    "expression(",
    "<math>",
    "<!ENTITY",
    "SYSTEM",
    "<![CDATA[",
    "system(",
    "exec(",
    "phpinfo()",
    "$_GET[",
    "$_POST[",
    "php://input",
    "phar://",
    "include",
    "require_once",
    "base64_decode(",
    "PD9waHA",
    "O:1:\"a\":0:{",
    "s:1:\"a\";",
    "a:1:{",
    "rO0AB",
    "T(",
    "java.lang.Runtime",
    ".getClass()",
    "class.module.classLoader",
    "#cmd=",
    "%{",
    "jndi:",
    "ldap://",
    "${lower:",
    "${::-",
    "__class__",
    "__import__(",
    "self",
    "config",
    "7*7",
    "|attr(",
    "|",
    "sprintf",
    "*)(",
    "(uid=",
    "objectClass",
    ")(|",
    "//",
    "[@",
    "name()",
    "count(",
    "contains(",
    "text()",
    "$ne",
    "$where",
    "$regex",
    "this.",
    "Set-Cookie:",
    "HTTP/1.1",
    "GET ",
    "Host:",
    "Content-Length:",
    "169.254.169.254",
    "localhost",
    "127.0.0.1",
    "[::1]",
    "0177.0.0.1",
    "2130706433",
    "admin",
    "boot.ini",
    "c:\\",
    "\\\\",
    "WEB-INF/",
    ".env",
    ".git/",
    "() { :; };",
    "query",
    "{\"a\":",
    "a=b&",
    "%26",
];

/// Numbers by chance, the same ones for the same seed.
struct Chance(u64);

impl Chance {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % end
    }

    /// A few words in a row.
    fn words(&mut self, most: usize) -> Vec<u8> {
        let count = self.below(most + 1);
        (0..count).flat_map(|_| WORDS[self.below(WORDS.len())].bytes()).collect()
    }
}

/// A text that goes on in the same way for as long as somebody wants.
#[derive(Clone)]
struct Shape {
    before: Vec<u8>,
    first: Vec<u8>,
    then: Vec<u8>,
    after: Vec<u8>,
}

impl fmt::Debug for Shape {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let parts = [&self.before, &self.first, &self.then, &self.after].map(|part| part.escape_ascii().to_string());
        write!(f, "{parts:?}")
    }
}

impl Shape {
    fn new(chance: &mut Chance) -> Self {
        let mut first = chance.words(4);
        if first.is_empty() {
            first = b"a".to_vec();
        }
        let then = if chance.below(3) == 0 { chance.words(3) } else { Vec::new() };
        Self { before: chance.words(3), first, then, after: chance.words(2) }
    }

    fn text(&self, size: usize) -> Vec<u8> {
        let fill = |text: &[u8], size: usize| text.iter().copied().cycle().take(size).collect::<Vec<_>>();
        let half = if self.then.is_empty() { size } else { size / 2 };
        [self.before.clone(), fill(&self.first, half), fill(&self.then, size - half), self.after.clone()].concat()
    }
}

/// How long a reader needs for each sign of a text, in nanoseconds: the fastest of some runs.
fn time(runs: usize, reader: fn(&[u8]) -> bool, text: &[u8]) -> f64 {
    let one = || {
        let start = Instant::now();
        std::hint::black_box(says(reader, std::hint::black_box(text)));
        start.elapsed().as_secs_f64() * 1e9 / text.len() as f64
    };
    (0..runs).map(|_| one()).fold(f64::MAX, f64::min)
}

/// How long the engine needs for a text, in nanoseconds.
fn time_of_all(model: &Model, text: &[u8]) -> f64 {
    let start = Instant::now();
    std::hint::black_box(judge::kinds(model, std::hint::black_box(text)));
    start.elapsed().as_secs_f64() * 1e9
}

fn main() {
    const SIZE: usize = 16 << 10;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let model = std::fs::read(args.first().expect("usage: readers MODEL [SECONDS [SEED]]")).unwrap();
    let model = Model::from_bytes(&model).unwrap();
    let limit = Duration::from_secs(args.get(1).map_or(20, |text| text.parse().unwrap()));
    let seed: u64 = args.get(2).map_or(1, |text| text.parse().unwrap());
    let readers: Vec<_> = judge::readers().enumerate().map(|(number, (kind, reader))| (format!("{number} {kind:?}"), reader)).collect();
    let (long, short) = (AtomicU64::new(0), AtomicU64::new(0));
    // What each thread reads now, and since when.
    let now: [Mutex<(Instant, String)>; 8] = std::array::from_fn(|_| Mutex::new((Instant::now(), String::new())));
    let slow = Mutex::new(Vec::new());
    // Every mistake is told below, with the text that shows it.
    panic::set_hook(Box::new(|_| ()));
    let search = |worker: u64, now: &Mutex<(Instant, String)>| {
        let mut chance = Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (worker + 1) << 40);
        let start = Instant::now();
        let mut shorts: Vec<(f64, Vec<u8>)> = Vec::new();
        while start.elapsed() < limit {
            for _ in 0..200 {
                let mut text = chance.words(12);
                text.truncate(chance.below(text.len() + 1));
                let shown = String::from_utf8_lossy(&text).escape_debug().to_string();
                *now.lock().unwrap() = (Instant::now(), shown.clone());
                match panic::catch_unwind(|| (0..3).map(|_| time_of_all(&model, &text)).fold(f64::MAX, f64::min)) {
                    Ok(took) if text.len() >= 8 => shorts.push((took, text.clone())),
                    Ok(_) => {}
                    Err(_) => println!("ends the program: {shown}"),
                }
                for (name, _) in readers.iter().filter(|(_, reader)| panic::catch_unwind(|| says(*reader, &text)).is_err()) {
                    println!("ends {name}: {shown}");
                }
                // A reader is only asked about a text that has a sign it needs, so it must find nothing in others.
                for kind in panic::catch_unwind(|| judge::overlooked(&text).collect::<Vec<_>>()).unwrap_or_default() {
                    println!("{kind:?} is not asked: {shown}");
                }
                short.fetch_add(1, Ordering::Relaxed);
            }
            let shape = Shape::new(&mut chance);
            let text = shape.text(SIZE);
            for (number, (name, reader)) in readers.iter().enumerate() {
                *now.lock().unwrap() = (Instant::now(), format!("{name}: {shape:?}"));
                match panic::catch_unwind(|| time(1, *reader, &text)) {
                    Ok(took) => slow.lock().unwrap().push((took, number, shape.clone())),
                    Err(_) => println!("ends {name}: {:?}", shape.text(200).escape_ascii().to_string()),
                }
            }
            long.fetch_add(1, Ordering::Relaxed);
            shorts.sort_by(|a, b| (b.0 / b.1.len() as f64).total_cmp(&(a.0 / a.1.len() as f64)));
            shorts.truncate(3);
        }
        for (took, text) in shorts {
            println!("{took:5.0} ns for {} signs: {}", text.len(), text.escape_ascii());
        }
    };
    thread::scope(|scope| {
        let ends: Vec<_> = (0..).zip(&now).map(|(worker, now)| scope.spawn(move || search(worker, now))).collect();
        while !ends.iter().all(thread::ScopedJoinHandle::is_finished) {
            thread::sleep(Duration::from_millis(100));
            for (end, now) in ends.iter().zip(&now) {
                let now = now.lock().unwrap();
                if !end.is_finished() && now.0.elapsed() > Duration::from_secs(10) {
                    println!("does not end {}", now.1);
                    process::exit(1);
                }
            }
        }
    });
    println!("{} short texts and {} long ones, {} readers", short.into_inner(), long.into_inner(), readers.len());
    // The slowest texts of each reader once more, one after the other, also eight times as long.
    let mut slow = slow.into_inner().unwrap();
    slow.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (number, (name, reader)) in readers.iter().enumerate() {
        let mut worst: Vec<_> = slow
            .iter()
            .filter(|(_, of, _)| *of == number)
            .take(12)
            .map(|(_, _, shape)| (time(5, *reader, &shape.text(SIZE)), time(3, *reader, &shape.text(8 * SIZE)), shape))
            .collect();
        worst.sort_by(|a, b| b.0.max(b.1).total_cmp(&a.0.max(a.1)));
        for (took, longer, shape) in worst.iter().take(3) {
            let work = judge::work(*reader, &shape.text(SIZE));
            println!("{name}: {took:.0} ns for each sign, {longer:.0} ns in a text eight times as long, {work:.2} of the work: {shape:?}");
        }
    }
}
