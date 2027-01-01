//! Checks that configurations are kept, listed and put back.
mod common;

use common::*;
use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const USERS: &str = "alice:$apr1$abcdefgh$P7ojtXM3SXvs.8zpdoqUv1\n";

fn site(answer: &str) -> String {
    format!("include more.conf\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nrespond 200 {answer}\n/staff login ./users\n}}\n")
}

fn start() -> Server {
    Server::with(&site("one"), &[("users", USERS), ("more.conf", "# more 1\n")])
}

/// Calls the server by its configuration, because a number alone could be one of a change.
fn say(server: &Server, words: &[&str]) -> (bool, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(words).arg(&server.folder).output().unwrap();
    (run.status.success(), String::from_utf8_lossy(&[run.stdout, run.stderr].concat()).into_owned())
}

/// The lines of the list below its head.
fn changes(server: &Server) -> Vec<String> {
    let (is_done, said) = say(server, &["changes"]);
    assert!(is_done, "{said}");
    said.lines().skip(1).map(str::to_owned).collect()
}

fn answer(server: &Server) -> String {
    String::from_utf8(server.get("/").1).unwrap()
}

/// Every file below a folder.
fn all_files(folder: &Path, all: &mut Vec<Vec<u8>>) {
    for entry in fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()) {
        if entry.is_dir() { all_files(&entry, all) } else { all.push(fs::read(entry).unwrap()) }
    }
}

#[test]
fn a_change_is_listed_and_taken_back() {
    let server = start();
    assert_eq!(changes(&server).len(), 1);
    // Nothing is new, so nothing is listed.
    assert!(server.say("reload").0);
    assert_eq!(changes(&server).len(), 1);

    assert!(server.change(&site("two")).0);
    let list = changes(&server);
    assert!(list.len() == 2 && list[0].trim_start().starts_with("2  20") && list[0].ends_with("  jetgate.conf"), "{list:?}");
    assert!(list[1].contains("  start ") && list[1].contains("more.conf"), "{list:?}");
    let (is_done, said) = say(&server, &["changes", "2"]);
    assert!(is_done && said.contains("-respond 200 one") && said.contains("+respond 200 two"), "{said}");

    let (is_done, said) = say(&server, &["back", "1", "--try"]);
    assert!(is_done && said.contains("+respond 200 one"), "{said}");
    assert_eq!((answer(&server), changes(&server).len()), ("two".to_owned(), 2));

    let (is_done, said) = say(&server, &["back", "1"]);
    assert!(is_done && said.contains("jetgate back 2"), "{said}");
    assert_eq!(answer(&server), "one");
    let list = changes(&server);
    assert!(list.len() == 3 && list[0].contains(", back 1 "), "{list:?}");
    assert!(say(&server, &["back", "2"]).0);
    assert_eq!(answer(&server), "two");
}

#[test]
fn a_final_slash_keeps_the_same_history_after_a_stop() {
    let mut server = start();
    assert!(server.change(&site("two")).0);
    let before = changes(&server);
    assert_eq!(before.len(), 2);
    assert!(server.say("stop").0);
    assert_eq!(server.ended().0, Some(0));
    server.folder.as_mut_os_string().push("/");
    server.again();
    assert_eq!(changes(&server), before);
}

#[test]
fn a_missing_change_points_to_the_same_servers_history() {
    let mut server = start();
    let other = start();
    assert!(server.change(&site("two")).0);
    let hint = format!("jetgate changes '{}'", server.folder.display());
    for command in [&["changes", "99"][..], &["changes", "1000000000000000000000"], &["back", "99", "--try"], &["back", "99"]] {
        let (done, said) = say(&server, command);
        assert!(!done && said.contains(&hint), "{said}");
    }
    // A slash after the folder still selects the same server.
    server.folder.as_mut_os_string().push("/");
    assert_eq!((changes(&server).len(), changes(&other).len()), (2, 1));
    assert_eq!(answer(&server), "two");
}

#[test]
fn undo_after_a_rejected_reload_returns_to_the_last_working_change() {
    let server = start();
    assert!(server.change(&site("two")).0);
    assert_eq!(changes(&server).len(), 2);
    assert!(!server.change(&site("two").replace("respond 200", "respond typo")).0);
    assert_eq!(answer(&server), "two");

    let (done, said) = say(&server, &["back", "1"]);
    assert!(done && said.contains(&format!("jetgate back 2 {}", server.number)) && !said.contains("jetgate back 3"), "{said}");
    assert_eq!(answer(&server), "one");
    // The operator can inspect the rejected edits without reloading them.
    assert!(said.contains(&format!("jetgate changes 3 {}", server.number)), "{said}");
    let (done, edits) = server.say("changes 3");
    assert!(done && edits.contains("+respond typo two"), "{edits}");
    assert!(server.say("back 2").0);
    assert_eq!(answer(&server), "two");
}

#[test]
fn a_return_that_is_refused_changes_nothing() {
    // On an address of its own, so that the port of the site itself is never the same.
    let port = TcpListener::bind("127.0.0.2:0").unwrap().local_addr().unwrap();
    let first = site("one").replace("rules off", &format!("listen {port}\nrules off"));
    let server = Server::with(&first, &[("users", USERS), ("more.conf", "# more 1\n")]);
    fs::write(server.folder.join("more.conf"), "# more 2\n").unwrap();
    assert!(server.change(&site("two")).0);
    // Somebody else has the port of the first configuration by now.
    let start = Instant::now();
    let _taken = loop {
        match TcpListener::bind(port) {
            Ok(taken) => break taken,
            Err(why) => assert!(start.elapsed() < Duration::from_secs(10), "{why}"),
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (config, list) = (fs::read(server.folder.join("jetgate.conf")).unwrap(), changes(&server));
    let (is_done, said) = say(&server, &["back", "1"]);
    assert!(!is_done && said.contains("All files are as before"), "{said}");
    assert_eq!(fs::read(server.folder.join("jetgate.conf")).unwrap(), config);
    assert_eq!(fs::read_to_string(server.folder.join("more.conf")).unwrap(), "# more 2\n");
    assert_eq!((answer(&server), changes(&server)), ("two".to_owned(), list));
    let (is_done, said) = say(&server, &["back", "99"]);
    assert!(!is_done && said.contains("There is no change 99."), "{said}");
}

#[test]
fn secrets_are_not_in_the_store() {
    let server = start();
    assert!(server.change(&site("two")).0);
    assert_eq!(changes(&server).len(), 2);
    let newer = USERS.replace("alice", "bob");
    fs::write(server.folder.join("users"), &newer).unwrap();
    assert!(server.say("reload").0);
    let list = changes(&server);
    assert!(list.len() == 3 && list[0].ends_with("  users"), "{list:?}");
    let (is_done, said) = say(&server, &["back", "1"]);
    assert!(is_done && said.contains("users is not as it was then"), "{said}");
    assert_eq!(fs::read_to_string(server.folder.join("users")).unwrap(), newer);
    // The list waits until the last change is written.
    assert_eq!(changes(&server).len(), 4);
    let mut all = Vec::new();
    all_files(&server.folder.join("state/history"), &mut all);
    let holds = |text: &str| all.iter().any(|file| file.windows(text.len()).any(|part| part == text.as_bytes()));
    assert!(holds("respond 200 one") && !holds("$apr1$") && !holds("$apr1$abcdefgh$P7ojtXM3SXvs.8zpdoqUv1"));
}
