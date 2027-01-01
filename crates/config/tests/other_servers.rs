//! The page that lists which lines of other servers are read: it says what the program does.
//! After a change, `WRITE=1 cargo test -p config --test other_servers` writes the page anew.
use config::report::check;
use std::{collections::BTreeMap, env, fmt::Write as _, fs, path::Path, process};

const NAMES: &str = include_str!("other-servers.txt");
/// So begins what is said about a line that is not read.
const REFUSED: [&str; 17] = [
    "does not know the line",
    "does not know the directive",
    "\", so what it does would be missing",
    " on Linux either",
    "\" yet",
    "cannot translate",
    "cannot be translated",
    "does not read",
    "has nothing like",
    "does not have",
    "cannot tell which",
    "never does that",
    "only knows",
    "no way to choose",
    "behind \"option\"",
    "in a header of its own which servers the request came through",
    "asks for it from all or from nobody",
];
/// So much is said about lines that are accepted and have no effect. Some of these notes name several lines at their end.
const WITHOUT_EFFECT: [&str; 11] = [
    "is not needed",
    "is left out: the numbers",
    "does this by itself or has no use for it: ",
    "without these lines: ",
    "in place of these lines: ",
    "where the system collects them: ",
    "only browsers from before 2010 need this",
    "about the program of HAProxy itself: ",
    "the lists of folders in its own way",
    "comes without the texts from HEADER",
    "does not say in which language a file is",
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Answer {
    Read,
    WithoutEffect,
    Refused,
}

/// The name of the file, and what stands before and after the lines.
fn frame(server: &str, part: &str) -> (&'static str, &'static str, &'static str) {
    match (server, part) {
        ("nginx", "core") => ("nginx.conf", "", "events {}\nhttp { server { listen 8000; return 204; } }\n"),
        ("nginx", part) if part.starts_with("stream") => {
            ("nginx.conf", "events {}\nstream { server { listen 9000; proxy_pass 127.0.0.1:1;\n", "} }\n")
        }
        ("nginx", _) => ("nginx.conf", "events {}\nhttp { server { listen 8000; server_name a.test; location / { root /srv;\n", "} } }\n"),
        ("apache", _) => ("httpd.conf", "Listen 8000\n<VirtualHost *:8000>\nServerName a.test\nDocumentRoot /srv\n", "</VirtualHost>\n"),
        ("haproxy", part) if part.starts_with("frontend ") => {
            ("haproxy.cfg", "defaults\n mode http\nfrontend f\n bind :8000\n", " default_backend b\nbackend b\n server s 127.0.0.1:1\n")
        }
        ("haproxy", _) => {
            ("haproxy.cfg", "defaults\n mode http\nfrontend f\n bind :8000\n default_backend b\nbackend b\n server s 127.0.0.1:1\n", "")
        }
        _ => ("Caddyfile", "a.test {\n", "}\n"),
    }
}

/// Asks about few lines at once, so that one that breaks the file does not hide the others.
fn ask(folder: &Path, server: &str, part: &str, names: &[&str], sample: Option<&str>) -> Vec<Answer> {
    let (file, before, after) = frame(server, part);
    let end = if server == "nginx" { ";" } else { "" };
    let lines: String = sample.map_or_else(
        || names.iter().map(|name| format!(" {name} on{end}\n")).collect(),
        |sample| format!(" {}\n", sample.replace("\\n", "\n")),
    );
    // A sample can have several lines, and the one that counts is not always the first.
    let more = lines.lines().count().saturating_sub(names.len()) as u32;
    let path = folder.join(file);
    fs::write(&path, format!("{before}{lines}{after}")).unwrap();
    let said = check(&path);
    let first = before.lines().count() as u32 + 1;
    let is_refused = |line: u32| {
        said.problems.iter().any(|one| (line..=line + more).contains(&one.at.line) && REFUSED.iter().any(|words| one.text.contains(words)))
    };
    let has_no_effect = |line: u32, name: &str| {
        said.notes.iter().filter(|note| WITHOUT_EFFECT.iter().any(|words| note.text.contains(words))).any(|note| {
            let named = note.text.rsplit(": ").next().unwrap().split(", ").map(|name| name.trim_matches('"'));
            (line..=line + more).contains(&note.at.line) || named.into_iter().any(|one| one == name || name.split(' ').next() == Some(one))
        })
    };
    let answer = |(line, name): (u32, &&str)| match line {
        line if is_refused(line) => Answer::Refused,
        line if has_no_effect(line, name) => Answer::WithoutEffect,
        _ => Answer::Read,
    };
    (first..).zip(names).map(answer).collect()
}

fn tables() -> BTreeMap<&'static str, String> {
    let folder = env::temp_dir().join(format!("jetgate-{}-other-servers", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let mut tables: BTreeMap<&str, String> = BTreeMap::new();
    for line in NAMES.lines().filter(|line| !line.starts_with(['#', '='])) {
        let (place, names) = line.split_once(": ").unwrap();
        let (server, part) = place.split_once(' ').unwrap();
        let names: Vec<&str> = names.split(", ").collect();
        let (mut read, mut without_effect) = (Vec::new(), Vec::new());
        let sample = |name: &str| NAMES.lines().find_map(|line| line.strip_prefix(&format!("= {place} {name}: ")));
        let (alone, plain): (Vec<&str>, Vec<&str>) = names.iter().partition(|name| sample(name).is_some());
        let mut asked: Vec<(&[&str], Option<&str>)> = plain.chunks(12).map(|few| (few, None)).collect();
        asked.extend(alone.chunks(1).map(|one| (one, sample(one[0]))));
        for (few, sample) in asked {
            // HAProxy takes some lines only before the servers are chosen.
            let first = ask(&folder, server, &format!("frontend {part}"), few, sample);
            let answers = ask(&folder, server, part, few, sample).into_iter().zip(first);
            let best = |(one, other): (Answer, Answer)| if server == "haproxy" { one.min(other) } else { one };
            for (name, answer) in few.iter().zip(answers.map(best)) {
                match answer {
                    Answer::Read => read.push(format!("`{name}`")),
                    Answer::WithoutEffect => without_effect.push(format!("`{name}`")),
                    Answer::Refused => {}
                }
            }
        }
        read.sort_unstable();
        without_effect.sort_unstable();
        if !read.is_empty() || !without_effect.is_empty() {
            writeln!(tables.entry(server).or_default(), "| {part} | {} | {} |", read.join(", "), without_effect.join(", ")).unwrap();
        }
    }
    fs::remove_dir_all(&folder).unwrap();
    tables
}

#[test]
fn the_page_lists_every_line_that_is_read() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/directives.md");
    let page = fs::read_to_string(&path).unwrap();
    let mut new = page.clone();
    for (server, rows) in tables() {
        let (begin, end) = (format!("<!-- {server} -->\n"), format!("<!-- end of {server} -->"));
        let from = new.find(&begin).unwrap() + begin.len();
        let to = new.find(&end).unwrap();
        new.replace_range(from..to, &format!("| Part | Read | Accepted without effect |\n| --- | --- | --- |\n{rows}"));
    }
    if env::var_os("WRITE").is_some() {
        fs::write(&path, &new).unwrap();
    } else if let Some((old, new)) = page.lines().zip(new.lines()).find(|(old, new)| old != new) {
        panic!(
            "docs/directives.md says\n{old}\nand the program does\n{new}\nWrite it anew: WRITE=1 cargo test -p config --test other_servers"
        );
    } else {
        assert_eq!(page.lines().count(), new.lines().count());
    }
}
