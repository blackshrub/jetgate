//! Loads every example of the documentation, so that whatever stands there works. A new page is found by itself.
mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{self, Command},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// An example, and where it stands.
struct Example {
    place: String,
    kind: String,
    text: String,
}

/// The folder with the README.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The README and all pages of the documentation.
fn files() -> Vec<PathBuf> {
    let root = root();
    let mut files = vec![root.join("README.md")];
    files.extend(fs::read_dir(root.join("docs")).unwrap().map(|entry| entry.unwrap().path()));
    files.retain(|file| file.extension().is_some_and(|end| end == "md"));
    files.sort();
    assert!(files.len() > 4, "{files:?}");
    files
}

/// The same with their names.
fn pages() -> Vec<(String, String)> {
    files().iter().map(|file| (file.file_name().unwrap().to_string_lossy().into_owned(), fs::read_to_string(file).unwrap())).collect()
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

/// Checks all of them, several at a time, because each one loads the rules anew.
fn side_by_side<T: Sync>(all: &[T], check: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let work = || {
        while let Some(one) = all.get(next.fetch_add(1, Ordering::Relaxed)) {
            check(one);
        }
    };
    thread::scope(|scope| (0..8).for_each(|_| _ = scope.spawn(work)));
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
        fs::write(folder.0.join("keys.json"), include_str!("../../config/tests/keys.json")).unwrap();
        folder
    }

    /// What jetgate finds wrong with a configuration.
    fn problems(&self, end: &str, text: &str) -> Vec<String> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let file = self.0.join(format!("{}.{end}", NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::write(&file, text).unwrap();
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["check", "--json"]).arg(&file).output().unwrap();
        let said = String::from_utf8([run.stdout, run.stderr].concat()).unwrap();
        // Up to the notes, everything is a problem.
        let all = said.split("\"notes\":").next().unwrap().split("\"text\":\"").skip(1);
        let mut problems: Vec<String> = all.map(|rest| rest.split("\",\"todo\"").next().unwrap().to_owned()).collect();
        assert_eq!(run.status.success(), problems.is_empty(), "{said}");
        // Only the machine of the reader has these, or may write there.
        let of_reader = ["No such file", " does not exist", "this machine has no user", "Permission denied"];
        let is_of_reader = |problem: &str| of_reader.iter().any(|text| problem.contains(text));
        problems.retain(|problem| !is_of_reader(problem));
        problems
    }

    /// Loads one line in the block of a group.
    fn check_line_of_group(&self, place: &str, line: &str) {
        let config = format!("group shop {{\n10.0.0.9:80 limit 9\n{line}\n}}\nhttp://example.org {{\nrules off\napp shop\n}}\n");
        let problems = self.problems("jetgate", &config);
        assert!(problems.is_empty(), "{place}: {line}: {problems:?}");
    }

    /// Loads one line in a site whose connections or datagrams are sent on.
    fn check_line_of_stream(&self, place: &str, line: &str) {
        let scheme = if place.starts_with("udp.md") { "udp" } else { "tcp" };
        let problems = self.problems("jetgate", &format!("{scheme}://:3306 {{\napp 10.0.0.5:3306\n{line}\n}}\n"));
        assert!(problems.is_empty(), "{place}: {line}: {problems:?}");
    }

    /// Loads one line, at the top of a configuration or in a site.
    fn check_line(&self, place: &str, line: &str) {
        // Without the OWASP rules, it is much quicker.
        let site = if line.starts_with("rules") {
            "http://example.org {\nrespond 204\n}\n"
        } else {
            "http://example.org {\nrules off\nrespond 204\n}\n"
        };
        let top = self.problems("jetgate", &format!("{line}\n{site}"));
        if !top.is_empty() {
            // Nobody opens a drive to everybody.
            let guard = if line.starts_with("webdav") { "allow private\n" } else { "" };
            let inside = self.problems("jetgate", &site.replace("respond 204", &format!("files www\n{guard}{line}")));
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
    let count = AtomicUsize::new(0);
    let all: Vec<Example> = pages().iter().flat_map(|(page, text)| examples(page, text)).collect();
    side_by_side(&all, |Example { place, kind, text }| {
        match &**kind {
            "jetgate" if text.contains('{') && !text.lines().all(|line| line.split_whitespace().count() > 1 && !line.ends_with('{')) => {
                let problems = folder.problems("jetgate", text);
                assert!(problems.is_empty(), "{place}: {problems:?}");
            }
            "jetgate" => text.lines().for_each(|line| folder.check_line(place, line)),
            "nginx" | "apache" => {
                let problems = folder.problems(kind, text);
                assert!(problems.is_empty(), "{place}: {problems:?}");
            }
            "sh" | "ini" | "html" | "json" | "logrotate" | "lua" | "modsecurity" | "text" | "yaml" => return,
            other => panic!("{place}: nobody checks examples of \"{other}\""),
        }
        count.fetch_add(1, Ordering::Relaxed);
    });
    let count = count.into_inner();
    assert!(count > 30, "{count} examples");
}

#[test]
fn the_menu_and_cart_example_works_with_and_without_the_cart() {
    let page = examples("applications.md", include_str!("../../../docs/applications.md"));
    let html = page.iter().find(|example| example.kind == "html").unwrap();
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\nincludes on\n}\n";
    let files = [("www/index.html", html.text.as_str()), ("www/menu.html", "Menu"), ("www/shop/cart", "2 items")];
    for (files, cart) in [(&files[..], "2 items"), (&files[..2], "Cart unavailable")] {
        let server = common::Server::with(config, files);
        let (status, body) = server.get("/");
        assert_eq!(status, 200, "{}", html.place);
        let text = String::from_utf8(body).unwrap();
        assert_eq!(text.lines().filter(|line| !line.is_empty()).collect::<Vec<_>>(), ["Menu", cart], "{}", html.place);
    }
}

#[test]
fn the_script_for_a_rule_works() {
    let page = examples("rules.md", include_str!("../../../docs/rules.md"));
    let script = page.iter().find(|example| example.kind == "lua").unwrap();
    let rules = "SecRuleEngine On\nSecRuleScript name.lua \"id:1,phase:1,deny,status:403\"\n";
    let config = "example.org {\nlisten 127.0.0.1:0\nrules own.conf\nfiles www\n}\n";
    let server = common::Server::with(config, &[("own.conf", rules), ("name.lua", &script.text), ("www/index.html", "Hello")]);
    for (length, status) in [(40, 200), (41, 403)] {
        assert_eq!(server.get(&format!("/?name={}", "a".repeat(length))).0, status, "{}", script.place);
    }
    assert_eq!(server.get("/").0, 200, "{}", script.place);
}

#[test]
fn every_line_in_a_table_works() {
    let folder = Folder::new("tables");
    let mut all = Vec::new();
    let pages = pages();
    for (page, text) in &pages {
        let mut title = None;
        for (number, line) in text.lines().enumerate() {
            let Some(row) = line.strip_prefix("| ") else {
                title = None;
                continue;
            };
            let first = row.split(" | ").next().unwrap();
            let title = *title.get_or_insert(first);
            for code in codes(first).into_iter().filter(|_| matches!(title, "Line" | "In its block" | "In such a site")) {
                all.push((format!("{page}:{}", number + 1), code, title));
            }
        }
    }
    side_by_side(&all, |(place, line, title)| match *title {
        "Line" => folder.check_line(place, line),
        "In its block" => folder.check_line_of_group(place, line),
        _ => folder.check_line_of_stream(place, line),
    });
    assert!(all.len() > 30, "{} lines", all.len());
}

#[test]
fn every_command_exists() {
    let help = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    let knows = |word: &str| help.lines().any(|line| line.split_whitespace().next() == Some(word));
    for (page, text) in pages() {
        let examples = examples(&page, &text);
        let scripts = examples.iter().filter(|example| matches!(&*example.kind, "sh" | "ini" | "logrotate"));
        let lines = scripts.flat_map(|example| example.text.lines()).chain(codes(&text));
        for line in lines {
            // Whatever follows the name of the program is a command, an option, or the path of a configuration.
            let line = line.split(" #").next().unwrap();
            let mut words = line.split_whitespace().skip_while(|word| matches!(*word, "$" | "sudo"));
            let Some(mut program) = words.next() else { continue };
            // In "docker exec jetgate jetgate apps" the first name belongs to the container.
            if program == "docker" {
                if words.find(|word| *word != "compose") != Some("exec") {
                    continue;
                }
                let Some(command) = words.nth(1) else { continue };
                program = command;
            }
            if program != "jetgate" && !program.ends_with("/jetgate") {
                continue;
            }
            let Some(word) = words.next() else { continue };
            // Check the first argument even when an option or another command comes later.
            let is_path = word.contains(['/', '.', '$', '"', '\\', '&', ')', '%', '=']);
            assert!(is_path || word.starts_with('-') || knows(word), "{page}: jetgate has no command \"{word}\": {line}");
        }
    }
}

/// The lines of a page that belong to no example, with their numbers.
fn prose(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut is_example = false;
    (1..).zip(text.lines()).filter(move |(_, line)| {
        let is_fence = line.trim_start().starts_with("```");
        is_example ^= is_fence;
        !is_example && !is_fence
    })
}

/// What leads to the headings of a page, as GitHub makes it from their words.
fn anchors(text: &str) -> Vec<String> {
    let mut all = Vec::new();
    for (_, line) in prose(text) {
        let title = line.trim_start_matches('#');
        if title.len() == line.len() || !title.starts_with(' ') {
            continue;
        }
        let words = title.trim().to_lowercase().replace(' ', "-");
        let anchor: String = words.chars().filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_')).collect();
        // Headings with the same words are counted.
        let (mut name, mut number) = (anchor.clone(), 0);
        while all.contains(&name) {
            number += 1;
            name = format!("{anchor}-{number}");
        }
        all.push(name);
    }
    all
}

/// Every link to a file of ours, or to a heading in it, and every picture is there. Other websites are not asked.
#[test]
fn every_link_leads_somewhere() {
    let root = root();
    let mut pages = files();
    pages.extend(["CONTRIBUTING.md", "SECURITY.md"].map(|name| root.join(name)));
    let (mut count, mut lost) = (0, Vec::new());
    for page in &pages {
        let text = fs::read_to_string(page).unwrap();
        for (number, line) in prose(&text) {
            let marks = [("](", ')'), ("href=\"", '"'), ("src=\"", '"'), ("srcset=\"", '"')];
            let links =
                marks.iter().flat_map(|&(start, end)| line.split(start).skip(1).filter_map(move |rest| rest.split([end, ' ']).next()));
            for link in links.filter(|link| !link.contains("://") && !link.starts_with("mailto:")) {
                let (file, anchor) = link.split_once('#').unwrap_or((link, ""));
                let target = if file.is_empty() { page.clone() } else { page.parent().unwrap().join(file) };
                let is_page = target.extension().is_some_and(|end| end == "md");
                let has_anchor = || anchors(&fs::read_to_string(&target).unwrap()).iter().any(|other| other == anchor);
                if !target.exists() || is_page && !anchor.is_empty() && !has_anchor() {
                    lost.push(format!("{}:{number}: {link}", page.strip_prefix(&root).unwrap().display()));
                }
                count += 1;
            }
        }
    }
    assert!(lost.is_empty(), "these links lead nowhere:\n{}", lost.join("\n"));
    assert!(count > 100, "{count} links");
}

/// The page for auditors: a standard is called ready only if each function that it asks for is there.
#[test]
fn no_standard_promises_a_function_that_is_missing() {
    let text = include_str!("../../../docs/compliance.md");
    let cells = |line: &str| -> Vec<String> { line.split('|').map(|cell| cell.trim().to_owned()).skip(1).collect() };
    let mut functions = Vec::new();
    let (mut head, mut standards) = (String::new(), 0);
    for (number, line) in (1..).zip(text.lines()) {
        if !line.starts_with("| ") {
            head.clear();
            continue;
        }
        let row = cells(line);
        if head.is_empty() {
            head.clone_from(&row[0]);
            continue;
        }
        let place = format!("compliance.md:{number}: {}", row[0]);
        let state = |name: &str| {
            let known = functions.iter().find(|(known, _): &&(String, String)| known.eq_ignore_ascii_case(name));
            known.unwrap_or_else(|| panic!("{place}: no function {name}")).1.as_str()
        };
        match &*head {
            "Function" if row[2] != "---" => functions.push((row[0].clone(), row[2].clone())),
            "Standard" if !row[0].starts_with("---") => {
                let [.., verdict, included, missing, _] = &row[..] else { panic!("{place}: {row:?}") };
                assert!(included.split(", ").all(|name| name.is_empty() || state(name) != "Missing"), "{place}: {included}");
                assert!(missing.split(", ").all(|name| name.is_empty() || state(name) == "Missing"), "{place}: {missing}");
                assert_eq!(verdict, if missing.is_empty() { "Audit-ready" } else { "Partly" }, "{place}");
                standards += 1;
            }
            "Requirement" | "Control" if row[2] == "Met" => assert_eq!(state(&row[1]), "Included", "{place}"),
            _ => {}
        }
    }
    assert!(standards > 5 && functions.len() > 10, "{standards} standards, {} functions", functions.len());
}
