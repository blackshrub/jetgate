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
const WITHOUT_EFFECT: [&str; 18] = [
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
    "the page of a folder shows sizes in kB and MB",
    "the times in the page of a folder are in UTC",
    "jetgate still uses precompressed files",
    "a compressed file is sent only if",
    "an answer whose text is changed has no Last-Modified",
    "jetgate says the charset of a whole site or folder",
    "scripts get HTTPS, and none of the other values",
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

/// Read each name in its own file. A failed import can hide the rest of a site,
/// and some readers give one notice for several settings with the same effect.
fn ask(folder: &Path, server: &str, part: &str, name: &str, sample: Option<&str>) -> Answer {
    let (file, before, after) = frame(server, part);
    let end = if server == "nginx" { ";" } else { "" };
    let lines = sample.map_or_else(|| format!("{name} on{end}"), |sample| sample.replace("\\n", "\n"));
    let path = folder.join(file);
    fs::write(&path, format!("{before} {lines}\n{after}")).unwrap();
    let said = check(&path);
    let first = before.lines().count() as u32 + 1;
    let here = first..first + lines.lines().count() as u32;
    if said.problems.iter().any(|one| here.contains(&one.at.line) && REFUSED.iter().any(|words| one.text.contains(words))) {
        Answer::Refused
    } else if said.notes.iter().any(|one| here.contains(&one.at.line) && WITHOUT_EFFECT.iter().any(|words| one.text.contains(words))) {
        Answer::WithoutEffect
    } else {
        Answer::Read
    }
}

fn tables() -> BTreeMap<&'static str, String> {
    let folder = env::temp_dir().join(format!("jetgate-{}-other-servers", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let mut tables: BTreeMap<&str, String> = BTreeMap::new();
    let mut samples = BTreeMap::new();
    for line in NAMES.lines().filter_map(|line| line.strip_prefix("= ")) {
        let (key, sample) = line.split_once(": ").unwrap();
        assert!(samples.insert(key, sample).is_none(), "duplicate sample for {key}");
    }
    for line in NAMES.lines().filter(|line| !line.starts_with(['#', '='])) {
        let (place, names) = line.split_once(": ").unwrap();
        let (server, part) = place.split_once(' ').unwrap();
        let (mut read, mut without_effect) = (Vec::new(), Vec::new());
        for name in names.split(", ") {
            let sample = samples.remove(format!("{place} {name}").as_str());
            let mut answer = ask(&folder, server, part, name, sample);
            // HAProxy takes some lines only before the servers are chosen.
            if server == "haproxy" && answer != Answer::Read {
                answer = answer.min(ask(&folder, server, &format!("frontend {part}"), name, sample));
            }
            match answer {
                Answer::Read => read.push(format!("`{name}`")),
                Answer::WithoutEffect => without_effect.push(format!("`{name}`")),
                Answer::Refused => {}
            }
        }
        read.sort_unstable();
        without_effect.sort_unstable();
        if !read.is_empty() || !without_effect.is_empty() {
            writeln!(tables.entry(server).or_default(), "| {part} | {} | {} |", read.join(", "), without_effect.join(", ")).unwrap();
        }
    }
    fs::remove_dir_all(&folder).unwrap();
    assert!(samples.is_empty(), "samples without a matching name: {samples:?}");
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
