//! Runs the regression tests of the OWASP Core Rule Set, each with and without the filter.
//!
//! `CRS_DIR` is a checkout of coreruleset, and `MODSECURITY_DIR` one of ModSecurity, for its recommended settings.
//! Without them the tests do nothing.
mod common;

use common::{Parsed, Stage, Test, Thread, parse, rules, send, tests};
use firewall::{engine::Firewall, program::load_text};
use regex::Regex;
use std::{path::Path, thread};

enum Instead {
    /// The parser refuses the request with this status before any rule runs.
    Refused(u16),
    /// This rule matches.
    Matches(i64),
}
use Instead::{Matches, Refused};

/// Tests with another result here than on Apache, and why.
const DEVIATIONS: &[(&str, Instead, &str)] = &[
    ("920100-4", Refused(400), "CONNECT is for forward proxies"),
    ("920100-6", Refused(400), "CONNECT is for forward proxies"),
    ("920100-7", Refused(400), "a request target has no fragment"),
    ("920181-1", Refused(400), "Content-Length next to chunked is how requests are smuggled"),
    ("920290-2", Refused(400), "no host name contains a percent sign"),
    ("920290-4", Refused(400), "Host needs a value"),
    ("920300-3", Refused(400), "CONNECT is for forward proxies"),
    ("920430-5", Refused(400), "a request line without a version is HTTP/0.9"),
    ("920430-8", Refused(505), "HTTP/4.0 does not exist"),
    ("920430-11", Refused(400), "HTTP/1.2 does not exist"),
    ("920620-1", Matches(920620), "Apache joins two Content-Type headers, here the rule sees both"),
    ("901630-1", Refused(400), "HTTP/1.2 does not exist"),
    ("901630-2", Refused(400), "HTTP/1.2 does not exist"),
];

/// Two rules only run with limits that the settings of the test run leave out.
const LIMITS: &str = "SecAction \"id:900997,phase:1,pass,nolog,setvar:tx.arg_name_length=100,setvar:tx.max_num_args=255\"";
const WITH_LIMITS: &[&str] = &["920360-1", "920380-1"];

/// These stand for requests over HTTP/2, which have no version in their text.
const OVER_HTTP2: &[&str] = &["920180-4", "920430-4"];

const THREADS: usize = 12;

fn load(text: &str) -> Firewall {
    let program = load_text(text, Path::new("crs.conf"));
    Firewall::new(program.unwrap_or_else(|e| panic!("{}", e.iter().map(|e| format!("{e}\n")).collect::<String>())))
}

/// The status and the log, which have to be the same with and without the filter.
fn run(f: &Firewall, t: &mut Thread, r: &Parsed) -> Result<(u16, String), String> {
    let filtered = send(f, t, r, true);
    let plain = send(f, t, r, false);
    if plain == filtered {
        return Ok(filtered);
    }
    let request = String::from_utf8_lossy(&r.target);
    Err(format!("the filter changes the result of {request:?}\n{}--- with the filter\n{}", plain.1, filtered.1))
}

fn verdict(s: &Stage, status: u16, log: &str) -> Result<(), String> {
    if s.status.is_some_and(|want| want != i64::from(status)) {
        return Err(format!("status {status} instead of {}", s.status.unwrap()));
    }
    let has = |id: &i64| log.contains(&format!("[id \"{id}\"]"));
    if let Some(id) = s.expect_ids.iter().find(|id| !has(id)) {
        return Err(format!("{id} did not match"));
    }
    if let Some(id) = s.no_expect_ids.iter().find(|id| has(id)) {
        return Err(format!("{id} matched"));
    }
    let find = |p: &Option<String>| p.as_ref().map(|p| Regex::new(p).unwrap().is_match(log));
    if find(&s.match_regex) == Some(false) || find(&s.no_match_regex) == Some(true) {
        return Err(format!("the log does not look as expected\n{log}"));
    }
    Ok(())
}

fn check(f: &Firewall, t: &mut Thread, test: &Test, stage: &Stage) -> Result<(), String> {
    let instead = DEVIATIONS.iter().find(|d| d.0 == test.name).map(|d| &d.1);
    let request = if OVER_HTTP2.contains(&&test.name[..]) {
        let text = String::from_utf8(stage.raw.clone()).unwrap();
        parse(text.replace("HTTP/2.0", "HTTP/1.1").replace("HTTP/2\r", "HTTP/1.1\r").as_bytes())
            .map(|r| Parsed { protocol: b"HTTP/2.0".to_vec(), ..r })
    } else {
        parse(&stage.raw)
    };
    match (request, instead) {
        (Err(status), Some(Refused(want))) if status == *want => Ok(()),
        // A refusal is only right when the test asks for that status.
        (Err(status), None) if stage.status == Some(i64::from(status)) => Ok(()),
        (Err(status), _) => Err(format!("refused with {status}")),
        (Ok(r), None) => run(f, t, &r).and_then(|(status, log)| verdict(stage, status, &log)),
        (Ok(r), Some(Matches(id))) => {
            let log = run(f, t, &r)?.1;
            if log.contains(&format!("[id \"{id}\"]")) { Ok(()) } else { Err(format!("{id} did not match")) }
        }
        (Ok(_), Some(Refused(_))) => Err("not refused".into()),
    }
}

/// Runs `work` on every test, spread over the cores, and collects what it reports.
fn everywhere(tests: &[Test], work: impl Fn(&Test, &mut Thread, &mut Vec<String>) + Sync) -> Vec<String> {
    thread::scope(|s| {
        let work = &work;
        let part = |n| {
            move || {
                let (mut t, mut out) = (Thread::default(), Vec::new());
                tests.iter().skip(n).step_by(THREADS).for_each(|test| work(test, &mut t, &mut out));
                out
            }
        };
        let threads: Vec<_> = (0..THREADS).map(|n| s.spawn(part(n))).collect();
        threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
    })
}

fn report(wrong: Vec<String>) {
    wrong.iter().take(20).for_each(|w| println!("{w}"));
    assert!(wrong.is_empty(), "{} are wrong", wrong.len());
}

#[test]
fn regression_tests() {
    let Some((dir, text)) = rules("") else { return };
    let (usual, limited) = (load(&text), load(&rules(LIMITS).unwrap().1));
    let tests = tests(&dir);
    println!("{} tests with {} requests", tests.len(), tests.iter().map(|t| t.stages.len()).sum::<usize>());
    report(everywhere(&tests, |test, t, wrong| {
        let f = if WITH_LIMITS.contains(&&test.name[..]) { &limited } else { &usual };
        for stage in &test.stages {
            if let Err(e) = check(f, t, test, stage) {
                wrong.push(format!("{}: {e}", test.name));
            }
        }
    }));
}

/// A small generator with a fixed start, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }
}

/// Changes a text the way attackers do, and in ways nobody would.
fn mutate(s: &mut Vec<u8>, other: &[u8], r: &mut Random) {
    const PIECES: &[&[u8]] = &[
        b"%00",
        b"%",
        b"%u0041",
        b"&#x3c;",
        b"&lt",
        b"\\x41",
        b"\\u003c",
        b"/**/",
        b"/*!",
        b"-- ",
        b"'",
        b"\"",
        b"<",
        b">",
        b"=",
        b"(",
        b")",
        b";",
        b"|",
        b"`",
        b"$",
        b"{",
        b"}",
        b"\\",
        b"/../",
        b"//",
        b" ",
        b"\t",
        b"\x00",
        b"\xff",
        b"\xc0\xaf",
        b"\xef\xbc\x9c",
        b"+",
        b"&",
        b"^",
        b"0x3c",
        b"%25%33%43",
        b"@",
        b"#",
        b"%0a",
        b",",
    ];
    for _ in 0..=r.below(4) {
        let at = r.below(s.len() + 1);
        let end = (at + r.below(12)).min(s.len());
        match r.below(8) {
            0 => drop(s.splice(at..at, PIECES[r.below(PIECES.len())].iter().copied())),
            1 => drop(s.splice(at..end, PIECES[r.below(PIECES.len())].iter().copied())),
            2 => drop(s.drain(at..end)),
            3 => s[at..end].iter_mut().for_each(|b| *b ^= if b.is_ascii_alphabetic() { 0x20 } else { 0 }),
            4 => {
                let encoded: Vec<u8> = s[at..end].iter().flat_map(|b| format!("%{b:02x}").into_bytes()).collect();
                s.splice(at..end, encoded);
            }
            5 => {
                let from = r.below(other.len() + 1);
                let to = (from + r.below(40)).min(other.len());
                s.splice(at..at, other[from..to].iter().copied());
            }
            6 => s.truncate(at),
            _ => {
                if at < s.len() {
                    s[at] = r.below(256) as u8;
                }
            }
        }
    }
}

/// `CHANGED` says how many variants of each request to try, 8 if it is not set.
#[test]
fn filter_never_changes_a_result() {
    let Some((dir, text)) = rules("") else { return };
    let variants = std::env::var("CHANGED").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let f = load(&text);
    let tests = tests(&dir);
    let requests: Vec<Parsed> = tests.iter().flat_map(|t| &t.stages).filter_map(|s| parse(&s.raw).ok()).collect();
    println!("{} changed requests", requests.len() * variants);
    report(everywhere(&tests, |test, t, wrong| {
        let seed = test.name.bytes().fold(0x9e37_79b9_7f4a_7c15u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
        let mut r = Random(seed | 1);
        for base in test.stages.iter().filter_map(|s| parse(&s.raw).ok()) {
            for _ in 0..variants {
                let mut changed = base.clone();
                let other = &requests[r.below(requests.len())];
                let source = if other.body.is_empty() { &other.target } else { &other.body };
                match r.below(3) {
                    0 if !changed.body.is_empty() => mutate(&mut changed.body, source, &mut r),
                    1 if !changed.headers.is_empty() => {
                        let n = r.below(changed.headers.len());
                        mutate(&mut changed.headers[n].1, source, &mut r);
                    }
                    _ => mutate(&mut changed.target, source, &mut r),
                }
                if let Err(e) = run(&f, t, &changed) {
                    wrong.push(format!("{}: {e}", test.name));
                }
            }
        }
    }));
}
