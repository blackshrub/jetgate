//! Loads every example of the documentation, so that whatever stands there works. A new page is found by itself.
mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{self, Command},
};

/// An example, and where it stands.
struct Example {
    place: String,
    kind: String,
    text: String,
}

/// The README and all pages of the documentation, with their names.
fn pages() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = vec![root.join("README.md")];
    files.extend(fs::read_dir(root.join("docs")).unwrap().map(|entry| entry.unwrap().path()));
    files.retain(|file| file.extension().is_some_and(|end| end == "md"));
    files.sort();
    assert!(files.len() > 4, "{files:?}");
    files.iter().map(|file| (file.file_name().unwrap().to_string_lossy().into_owned(), fs::read_to_string(file).unwrap())).collect()
}

/// What stands between lines with three backticks.
fn examples(page: &str, text: &str) -> Vec<Example> {
    let mut all: Vec<Example> = Vec::new();
    let mut is_open = false;
    for (number, line) in text.lines().enumerate() {
        match line.strip_prefix("```") {
            Some(_) if is_open => is_open = false,
            Some(kind) => {
                let place = format!("{page}:{}", number + 1);
                assert!(!kind.is_empty(), "{place}: say what this is, for example ```jetgate");
                all.push(Example { place, kind: kind.to_owned(), text: String::new() });
                is_open = true;
            }
            None if is_open => all.last_mut().unwrap().text += &format!("{line}\n"),
            None => {}
        }
    }
    assert!(!is_open, "{page}: an example has no end");
    all
}

/// What stands in small backticks outside of the examples.
fn codes(text: &str) -> Vec<&str> {
    text.split("```").step_by(2).flat_map(|text| text.split('`').skip(1).step_by(2)).collect()
}

/// A folder with the files that the examples speak of.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let folder = Self(Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("docs-{name}-{}", process::id())));
        fs::create_dir_all(&folder.0).unwrap();
        for name in ["exceptions.conf", "own.conf"] {
            fs::write(folder.0.join(name), "SecRuleEngine On\n").unwrap();
        }
        folder
    }

    /// What jetgate finds wrong with a configuration.
    fn problems(&self, name: &str, text: &str) -> Vec<String> {
        let file = self.0.join(name);
        fs::write(&file, text).unwrap();
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["check", "--json"]).arg(&file).output().unwrap();
        let said = String::from_utf8([run.stdout, run.stderr].concat()).unwrap();
        // Up to the notes, everything is a problem.
        let all = said.split("\"notes\":").next().unwrap().split("\"text\":\"").skip(1);
        let mut problems: Vec<String> = all.map(|rest| rest.split("\",\"todo\"").next().unwrap().to_owned()).collect();
        assert_eq!(run.status.success(), problems.is_empty(), "{said}");
        // Only the machine of the reader has these.
        let is_of_reader =
            |problem: &str| ["No such file", " does not exist", "this machine has no user"].iter().any(|text| problem.contains(text));
        problems.retain(|problem| !is_of_reader(problem));
        problems
    }

    /// Loads one line, at the top of a configuration or in a site.
    fn check_line(&self, place: &str, line: &str) {
        // Without the OWASP rules, it is much quicker.
        let site = if line.starts_with("rules") {
            "http://example.org {\nrespond 204\n}\n"
        } else {
            "http://example.org {\nrules off\nrespond 204\n}\n"
        };
        let top = self.problems("jetgate.conf", &format!("{line}\n{site}"));
        if !top.is_empty() {
            let inside = self.problems("jetgate.conf", &site.replace("respond 204", &format!("files www\n{line}")));
            assert!(inside.is_empty(), "{place}: {line}\nat the top: {top:?}\nin a site: {inside:?}");
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_example_works() {
    let folder = Folder::new("examples");
    let mut count = 0;
    for Example { place, kind, text } in pages().iter().flat_map(|(page, text)| examples(page, text)) {
        match &*kind {
            "jetgate" if text.contains('{') && !text.lines().all(|line| line.split_whitespace().count() > 1 && !line.ends_with('{')) => {
                let problems = folder.problems("jetgate.conf", &text);
                assert!(problems.is_empty(), "{place}: {problems:?}");
            }
            "jetgate" => text.lines().for_each(|line| folder.check_line(&place, line)),
            "nginx" => {
                let problems = folder.problems("nginx.conf", &text);
                assert!(problems.is_empty(), "{place}: {problems:?}");
            }
            "sh" | "ini" | "logrotate" | "modsecurity" | "text" => continue,
            other => panic!("{place}: nobody checks examples of \"{other}\""),
        }
        count += 1;
    }
    assert!(count > 5, "{count} examples");
}

#[test]
fn every_line_in_a_table_works() {
    let folder = Folder::new("tables");
    let mut count = 0;
    for (page, text) in pages() {
        let mut is_table_of_lines = false;
        for (number, line) in text.lines().enumerate() {
            let Some(row) = line.strip_prefix("| ") else {
                is_table_of_lines = false;
                continue;
            };
            let first = row.split(" | ").next().unwrap();
            is_table_of_lines |= first == "Line";
            for code in codes(first).into_iter().filter(|_| is_table_of_lines) {
                folder.check_line(&format!("{page}:{}", number + 1), code);
                count += 1;
            }
        }
    }
    assert!(count > 10, "{count} lines");
}

#[test]
fn every_command_exists() {
    let help = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    // The last line has those that come later, which the README may promise.
    let (now, later) = help.split_once("These come with a later version").unwrap();
    let later: Vec<&str> = later.split([' ', ',', '\n']).collect();
    let knows = |word: &str| now.lines().any(|line| line.split_whitespace().next() == Some(word)) || later.contains(&word);
    for (page, text) in pages() {
        let examples = examples(&page, &text);
        let scripts = examples.iter().filter(|example| matches!(&*example.kind, "sh" | "ini" | "logrotate"));
        let lines = scripts.flat_map(|example| example.text.lines()).chain(codes(&text));
        for line in lines {
            // Whatever follows the name of the program is a command, an option, or the path of a configuration.
            let line = line.split(" #").next().unwrap();
            let mut words = line.split_whitespace().skip_while(|word| !word.ends_with("jetgate") || word.contains("://"));
            let Some(word) = words.nth(1) else { continue };
            // A sentence about the project, a path, or what a shell puts together.
            let is_path = word.contains(['/', '.', '$', '"', '\\', '&', ')', '%', '=']);
            assert!(
                is_path || line.contains("systemctl") || line.contains(" -") || knows(word),
                "{page}: jetgate has no command \"{word}\": {line}"
            );
        }
    }
}
