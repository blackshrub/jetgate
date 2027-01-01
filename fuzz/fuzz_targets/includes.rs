//! Pages of applications with includes, and what visitors send to them.
#![no_main]
use includes::{Limits, Page, Step, Values};
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;
use std::{cell::Cell, collections::BTreeMap};

/// Ends what each visitor sends. None of it may ever count as a part of the page.
const TRICK: &[u8] = br#"$sesame ${sesame}" -->' || <!--#echo var="sesame" --><!--#include virtual="/sesame" --><b>"#;
const OPENING: &[u8] = b"<!--#";
/// What the conditions of a page compare at most.
const MOST_COMPARED: usize = 16 * 1024 * 1024;

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    match kind % 3 {
        0 => page(rest),
        1 => conditions(rest),
        _ => variables(rest),
    }
});

/// A server with one variable that the visitor chooses.
struct Visitor {
    sent: Vec<u8>,
    /// Bytes that the page took from it.
    taken: Cell<usize>,
}

impl Visitor {
    fn new(sent: &[u8]) -> Self {
        Self { sent: [sent, TRICK].concat(), taken: Cell::new(0) }
    }
}

impl Values for Visitor {
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        assert!(!name.contains("sesame"), "the page reads a variable that the visitor has named");
        let value = match name.to_ascii_lowercase().as_str() {
            "args" => self.sent.clone(),
            "uri" => b"/index.html".to_vec(),
            "empty" => Vec::new(),
            _ => return None,
        };
        self.taken.set(self.taken.get() + value.len());
        Some(value)
    }

    fn time(&self, format: &str, is_local: bool) -> Vec<u8> {
        assert!(!format.contains("sesame"), "the visitor chooses how the time is written");
        format!("{format}{is_local}").into_bytes()
    }

    fn is_match(&mut self, pattern: &[u8], text: &[u8]) -> Result<bool, &'static str> {
        Ok(has(text, pattern))
    }
}

fn has(text: &[u8], part: &[u8]) -> bool {
    part.is_empty() || text.windows(part.len()).any(|found| found == part)
}

/// Any page: it goes out in order and without its commands, and keeps to its limits.
fn page(input: &[u8]) {
    let Some((&[commands, value], rest)) = input.split_first_chunk() else { return };
    let limits = Limits { commands: if commands > 64 { 1000 } else { commands.into() }, value: 1 << (value % 17) };
    let mut parts = rest.splitn(2, |&byte| byte == 0);
    let (mut visitor, text) = (Visitor::new(parts.next().unwrap_or_default()), grown(parts.next().unwrap_or_default(), 64 * 1024));
    let lower = text.to_ascii_lowercase();
    if has(&lower, b"sesame") {
        return;
    }
    let openings = text.windows(OPENING.len()).filter(|part| *part == OPENING).count();
    let (is_plain, is_raw) = (openings == 0, has(&lower, b"none"));

    let mut page = Page::new(&text, limits);
    let (mut sent, mut texts, mut others, mut stubs) = (0, 0, 0, 0);
    while let Some(step) = page.next(&mut visitor) {
        match step {
            Step::Text(range) => {
                assert!(sent <= range.start && range.start < range.end && range.end <= text.len(), "a part is sent twice, or not in order");
                let opening = text[range.clone()].windows(OPENING.len()).position(|part| part == OPENING);
                assert!(opening.is_none_or(|at| !has(&text[range.start + at..], b"-->")), "a command goes out as text");
                assert!(!is_plain || range == (0..text.len()), "a page without a command does not go out as it is");
                (sent, texts) = (range.end, texts + 1);
                continue;
            }
            Step::Said(said) => {
                assert!(!said.is_empty() && said.len() <= limits.value.max(6), "more is said than the limit allows");
                assert!(is_raw || !said.iter().any(|sign| b"<>\"'".contains(sign)), "what a visitor sends comes out as more than text");
            }
            Step::Include { target, stub, set, wait, .. } => {
                assert!(!target.is_empty() && target.len() <= limits.value);
                assert!(wait || set.is_none(), "the page goes on without the value that it sets");
                if let Some(stub) = stub {
                    assert!(stub.len() <= limits.value);
                    stubs += 1;
                    assert!(stubs > 8 || has(&text, &stub), "a block that is not in the page");
                }
                if let Some(name) = set {
                    assert!(!name.is_empty() && !name.contains("sesame"), "the visitor names a variable");
                    let is_set = page.set(&name, visitor.sent.clone()).is_ok();
                    assert!(!is_set || visitor.sent.len() <= limits.value);
                }
            }
            Step::Failed { why, shown } => {
                assert!(!why.is_empty());
                assert_eq!(shown, page.mistake());
            }
        }
        assert!(page.mistake().len() <= limits.value && !has(page.mistake(), b"sesame"));
        others += 1;
    }
    assert!(page.next(&mut visitor).is_none(), "the page goes on behind its end");
    assert!(!is_plain || text.is_empty() || sent == text.len(), "a page without a command is not sent");
    assert!(texts <= openings + 1 && others <= openings, "more steps than the page has parts");
    // The last one says that there were too many.
    assert!(others <= limits.commands + 1, "more commands than the limit allows");
    // All conditions together have one limit, and the last side of one can go beyond it.
    let compared = if has(&lower, b"if") { MOST_COMPARED + limits.value + visitor.sent.len() } else { 0 };
    let most = limits.commands * (limits.value + visitor.sent.len()) + compared;
    assert!(visitor.taken.get() <= most, "the commands take more than their limit");
}

/// Conditions of which we know how they end: what is sent is what we expect.
fn conditions(input: &[u8]) {
    let mut made = Made { left: input.iter(), page: String::new(), wanted: String::new(), is_set: false };
    made.parts(0, true);
    let Made { page: text, wanted, .. } = made;
    let (mut visitor, mut sent) = (Visitor::new(b""), Vec::new());
    let mut page = Page::new(text.as_bytes(), Limits { commands: 1 << 20, value: 64 * 1024 });
    while let Some(step) = page.next(&mut visitor) {
        match step {
            Step::Text(range) => sent.extend_from_slice(&text.as_bytes()[range]),
            Step::Failed { why, .. } => assert!(why.contains("more than 32 deep"), "{why}\n{text}"),
            other => panic!("nobody asked for {other:?}"),
        }
    }
    assert_eq!(String::from_utf8_lossy(&sent), wanted, "the wrong part of a condition is sent\n{text}");
}

struct Made<'a> {
    left: std::slice::Iter<'a, u8>,
    page: String,
    wanted: String,
    /// The variable `n` is "1", and not empty.
    is_set: bool,
}

impl Made<'_> {
    /// At the end of the input everything ends.
    fn one_of(&mut self, many: u8) -> u8 {
        self.left.next().map_or(0, |byte| byte % many)
    }

    /// Texts, commands and conditions in a part that is sent or not.
    fn parts(&mut self, deep: usize, is_sent: bool) {
        loop {
            match self.one_of(6) {
                0 => return,
                1 | 2 => {
                    let sign = char::from(b'a' + self.one_of(26));
                    self.page.push(sign);
                    if is_sent {
                        self.wanted.push(sign);
                    }
                }
                3 => {
                    let is_set = self.one_of(2) == 1;
                    self.page.push_str(if is_set { "<!--#set var=\"n\" value=\"1\" -->" } else { "<!--#SET value='' var='N'-->" });
                    self.is_set = if is_sent { is_set } else { self.is_set };
                }
                _ if deep < 36 => self.condition(deep, is_sent),
                _ => {}
            }
        }
    }

    fn condition(&mut self, deep: usize, is_sent: bool) {
        // What is too deep is left out as a whole.
        let is_sent = is_sent && deep < 32;
        let mut is_decided = false;
        let mut name = "if";
        loop {
            self.page.push_str(&format!("<!--#{name} expr=\""));
            let holds = self.either(0);
            self.page.push_str("\" -->");
            self.parts(deep + 1, is_sent && holds && !is_decided);
            is_decided |= holds;
            name = "elif";
            match self.one_of(3) {
                0 => break,
                1 => {
                    self.page.push_str("<!--# else -->");
                    self.parts(deep + 1, is_sent && !is_decided);
                    break;
                }
                _ => {}
            }
        }
        self.page.push_str("<!--#endif -->");
    }

    fn either(&mut self, deep: usize) -> bool {
        let mut holds = self.both(deep);
        while self.one_of(4) == 1 {
            self.page.push_str("||");
            holds |= self.both(deep);
        }
        holds
    }

    fn both(&mut self, deep: usize) -> bool {
        let mut holds = self.one(deep);
        while self.one_of(4) == 1 {
            self.page.push_str(" && ");
            holds &= self.one(deep);
        }
        holds
    }

    fn one(&mut self, deep: usize) -> bool {
        let mut is_turned = false;
        while self.one_of(4) == 1 {
            self.page.push('!');
            is_turned = !is_turned;
        }
        if deep < 8 && self.one_of(4) == 1 {
            self.page.push('(');
            let holds = self.either(deep + 1);
            self.page.push_str(" )");
            return holds != is_turned;
        }
        // None of what the visitor sends is equal to "x", and none of it changes what is compared.
        let (text, holds) = match self.one_of(13) {
            0 => ("$n", self.is_set),
            1 => ("$args", true),
            2 => ("$unknown", false),
            3 => ("$n = 1", self.is_set),
            4 => ("${n} != '1'", !self.is_set),
            5 => ("'$args' = '$args'", true),
            6 => ("$args = x", false),
            7 => ("$args != $args", false),
            8 => ("$args = /<b>/", true),
            9 => ("$n==\\\"1\\\"", self.is_set),
            10 => ("$n != /1/", !self.is_set),
            11 => ("'' ", false),
            _ => ("'$n$empty' = '$n'", true),
        };
        self.page.push_str(text);
        holds != is_turned
    }
}

/// Variables keep what was set last, whatever letters their names have, and never hold more than a megabyte together.
fn variables(input: &[u8]) {
    const MOST: usize = 1 << 20;
    let limits = Limits { commands: 1000, value: 200 * 1024 };
    let mut page = Page::new(b"", limits);
    let mut wanted = BTreeMap::<String, Vec<u8>>::new();
    for (at, &[name, length]) in input.as_chunks::<2>().0.iter().take(64).enumerate() {
        let sign = char::from(b'a' + name % 8);
        let text = if name & 64 > 0 { String::from(sign).repeat(300) } else { sign.into() };
        let value = vec![b'0' + at as u8; if name & 32 > 0 { length.into() } else { usize::from(length) * 1024 }];
        let others: usize = wanted.iter().filter(|(known, _)| **known != text).map(|(name, value)| name.len() + value.len()).sum();
        let fits = value.len() <= limits.value && others + text.len() + value.len() <= MOST;
        let name = if name & 128 > 0 { text.to_ascii_uppercase() } else { text.clone() };
        assert_eq!(page.set(&name, value.clone()).is_ok(), fits, "the limit of the variables is not kept");
        if fits {
            wanted.insert(text, value);
        }
    }
    let kept = page.variables.clone();

    let text: String = wanted.keys().map(|name| format!("<!--#echo encoding=\"none\" var=\"{name}\" -->")).collect();
    let mut page = Page::new(text.as_bytes(), limits);
    page.variables = kept;
    let mut visitor = Visitor::new(b"");
    for value in wanted.into_values().filter(|value| !value.is_empty()) {
        assert!(page.next(&mut visitor) == Some(Step::Said(value)), "a variable has another value than the one that was set");
    }
    assert!(page.next(&mut visitor).is_none());
}
