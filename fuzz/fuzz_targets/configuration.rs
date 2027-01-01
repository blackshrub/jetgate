//! Files that people write, for this server and for others. What we make of them is a file again, and the server loads it.
#![no_main]
use config::{
    apache, haproxy, nginx,
    nginx::Translated,
    secret,
    tree::{self, At, Fix, Line, Problem, Sources, Word},
};
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;
use std::path::{Component, Path};

/// No machine has this folder. Only files below it may be asked for, so the translation finds and opens nothing.
const NOWHERE: &str = "/nowhere";

/// A file can have a mistake in each of its lines. To show this many of each kind is enough.
const SHOWN: usize = 16;

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    let text = String::from_utf8_lossy(&grown(rest, 64 * 1024)).into_owned();
    let mut sources = Sources::default();
    let file = sources.add(&Path::new(NOWHERE).join("jetgate.conf"), text);
    match kind % 5 {
        0 => {
            if let Some(lines) = read(&sources, tree::parse(&sources, file)) {
                written(&lines, "a file of ours");
            }
        }
        1 => {
            if let Some(lines) = read(&sources, nginx::parse(&sources, file)) {
                written_for_nginx(&lines);
                translated(&sources, &nginx::translate(&lines));
            }
        }
        2 => {
            if let Some(lines) = read(&sources, apache::parse(&sources, file)).filter(|lines| !opens_files_of_apache(lines)) {
                translated(&sources, &apache::translate(&sources, &lines));
            }
        }
        3 => {
            if let Some(lines) = read(&sources, haproxy::parse(&sources, file)).filter(|lines| !opens_files_of_haproxy(lines)) {
                translated(&sources, &haproxy::translate(&lines));
            }
        }
        _ => secrets(sources.text(file)),
    }
});

/// The lines of a file, or a mistake that can be shown.
fn read(sources: &Sources, lines: Result<Vec<Line>, Problem>) -> Option<Vec<Line>> {
    sources.left_out().iter().take(SHOWN).for_each(|problem| show(sources, problem));
    lines.inspect_err(|problem| show(sources, problem)).ok()
}

/// What another server says can be written in our language, and everything that there is to say about it can be shown.
fn translated(sources: &Sources, new: &Translated) {
    for all in [&new.problems, &new.notes, &sources.left_out()] {
        all.iter().take(SHOWN).for_each(|problem| show(sources, problem));
    }
    // With a problem nobody gets a file.
    if new.problems.is_empty() {
        written(&new.lines, "a translation");
    }
}

/// The server reads the same lines that were written.
fn written(lines: &[Line], what: &str) {
    let text = tree::write(lines);
    let mut sources = Sources::default();
    let file = sources.add(Path::new("again.conf"), text);
    match tree::parse(&sources, file) {
        Ok(again) => same(lines, &again, what),
        Err(problem) => panic!("{what} cannot be read after it was written: {}", sources.show(&problem)),
    }
}

/// Files for nginx that come together out of many are written again too. Remarks stand in lines of their own there.
fn written_for_nginx(lines: &[Line]) {
    let (text, places) = nginx::write(lines);
    assert_eq!(text.matches('\n').count(), places.len(), "not every line says where it was before");
    let mut sources = Sources::default();
    let file = sources.add(Path::new("again.conf"), text);
    match nginx::parse(&sources, file) {
        Ok(again) => same(lines, &again, "a file for nginx"),
        Err(problem) => panic!("a file for nginx cannot be read after it was written: {}", sources.show(&problem)),
    }
}

fn same(one: &[Line], other: &[Line], what: &str) {
    for (one, other) in one.iter().zip(other) {
        // A pattern at the start of a line has its quotes behind its sign: `~* "a b"`.
        let has_sign_apart = one.words.len() + 1 == other.words.len() && matches!(other.name(), "~" | "~*");
        let words = |line: &Line| line.words.iter().map(|word| (word.text.clone(), word.comma)).collect::<Vec<_>>();
        let mut read = words(other);
        if has_sign_apart {
            let (sign, _) = read.remove(0);
            read[0].0.insert_str(0, &sign);
        }
        assert_eq!(words(one), read, "{what} has other words after it was written");
        let lost =
            one.words.iter().zip(&other.words[usize::from(has_sign_apart)..]).find(|(one, other)| needs_quotes(one) && !other.quoted);
        assert!(lost.is_none(), "{what} lost the quotes that make {lost:?} a text");
        assert_eq!(one.remarks, other.remarks, "{what} has other remarks after it was written");
        assert_eq!(one.block.is_some(), other.block.is_some(), "{what} has another block after it was written: {one:?}");
        same(one.block.as_deref().unwrap_or_default(), other.block.as_deref().unwrap_or_default(), what);
    }
    assert_eq!(one.len(), other.len(), "{what} has more or fewer lines after it was written");
}

/// Without its quotes this would be a switch, a word of a condition or a pattern.
fn needs_quotes(word: &Word) -> bool {
    word.quoted && (word.text.starts_with(['~', '=']) || ["on", "off", "default", "none", "and", "or", "not"].contains(&&*word.text))
}

/// Every mistake can be shown, whatever the file is. What should be written instead belongs to a part of the file, and no secret is shown.
fn show(sources: &Sources, problem: &Problem) {
    let (at, text) = (problem.at, sources.text(problem.at.file));
    let shown = sources.show(problem).to_string();
    sources.advice(problem);
    assert!(at.line == 0 || sources.place(at).starts_with(NOWHERE), "a mistake in a file that nobody has read");
    if at.line == 0 {
        return;
    }
    if matches!(problem.fix, Fix::Here(_)) {
        assert!(marked(text, at).is_some(), "the text to replace lies outside of the file: {problem:?}");
    }
    let line = text.lines().nth(at.line as usize - 1).unwrap_or_default();
    for secret in secret::find(line).into_iter().take(SHOWN).map(|range| &line[range]) {
        // Shorter ones, or plain words, may be a part of what we say.
        let is_secret =
            secret.len() >= 8 && secret.bytes().all(|c| c.is_ascii_alphanumeric()) && secret.contains(|c: char| c.is_ascii_digit());
        if is_secret && text.matches(secret).count() == 1 {
            assert!(!shown.contains(secret), "a message shows the secret {secret}: {shown}");
        }
    }
}

/// The marked part of a file, unless it lies outside or begins or ends within a letter.
fn marked(text: &str, at: At) -> Option<&str> {
    let start = text.split('\n').take(at.line as usize - 1).map(|line| line.len() + 1).sum::<usize>() + at.column as usize;
    text.get(start..start + at.length as usize)
}

/// What was found is gone from the line, and everything else is still there.
fn secrets(line: &str) {
    let (found, hidden) = (secret::find(line), secret::hide(line));
    let mut end = 0;
    for (number, range) in found.iter().enumerate() {
        assert!(end <= range.start && range.start <= range.end, "secrets that lie in each other: {found:?}");
        assert!(hidden.contains(&line[end..range.start]), "more than the secrets is hidden");
        end = range.end;
        let secret = &line[range.clone()];
        if number < SHOWN && !secret.is_empty() && !secret.contains('*') && line.matches(secret).count() == 1 {
            assert!(!hidden.contains(secret), "{secret:?} is still there: {hidden:?}");
        }
    }
    assert!(hidden.ends_with(&line[end..]), "more than the secrets is hidden");
}

/// Lines of Apache with the path of a file or folder.
const FILES: &[&str] = &[
    "authgroupfile",
    "authuserfile",
    "directory",
    "directorymatch",
    "documentroot",
    "remoteipinternalproxylist",
    "remoteiptrustedproxylist",
    "serverroot",
    "virtualdocumentroot",
];

/// Whether the translation would look for a file that somebody has.
fn opens_files_of_apache(lines: &[Line]) -> bool {
    lines.iter().any(|line| {
        let name = line.name();
        // The path of an address stands behind the address.
        let paths = if name.contains("alias") && name != "serveralias" { 2 } else { 1 };
        let is_path = paths == 2 || FILES.contains(&name);
        (is_path && line.words.iter().skip(paths).any(|word| !is_nowhere(&word.text)))
            || line.block.as_deref().is_some_and(opens_files_of_apache)
    })
}

/// The same for certificates, lists of them, and lists of values.
fn opens_files_of_haproxy(parts: &[Line]) -> bool {
    parts.iter().any(|line| {
        let is_file = |word: &str| ["crt", "default-crt", "crt-list", "-f", "crt-base", "ca-base"].contains(&word);
        line.words.windows(2).any(|two| is_file(&two[0].text) && !is_nowhere(&two[1].text))
            || line.block.as_deref().is_some_and(opens_files_of_haproxy)
    })
}

fn is_nowhere(path: &str) -> bool {
    let path = Path::new(path);
    path.starts_with(NOWHERE) && !path.components().any(|part| part == Component::ParentDir)
}
