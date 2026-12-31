//! The reason that stands under the number of a visitor whom another application, a provider, the disk or a line of its own refuses.
mod common;

use common::{provider::*, *};
use events::{Limits, Store};
use signin::Session;
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// The number in an answer, however it is written there.
fn number(answer: &str) -> Option<u64> {
    let (_, rest) = answer.split_once("Reference number: ")?;
    let digits = rest.trim_start_matches("<b>").chars().filter(|&c| c != '\u{a0}').take_while(char::is_ascii_digit);
    Some(digits.collect::<String>().parse().unwrap())
}

/// Asks until the server has its store, which it opens beside its work.
fn first_number(server: &Server, target: &str, more: &str) -> u64 {
    let start = Instant::now();
    loop {
        let answer = ask(server, target, more);
        has(&answer, &["HTTP/1.1 403 "]);
        if let Some(number) = number(&answer) {
            return number;
        }
        assert!(start.elapsed() < PATIENCE, "no number in\n{answer}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Ends the server and returns all that it has noted from this number on.
fn kept(server: &mut Server, first: u64) -> Vec<String> {
    server.signal(libc::SIGTERM);
    server.ended();
    noted(server, first)
}

/// The same once the last process has ended.
fn noted(server: &Server, first: u64) -> Vec<String> {
    let mut folders = fs::read_dir(server.folder.join("state/events")).unwrap();
    let store = Store::open(folders.next().unwrap().unwrap().path(), Limits { bytes: 64 << 20, days: 30 }).unwrap();
    let texts: Vec<_> = (first..).map_while(|number| store.find(number)).map(|event| String::from_utf8(event.text).unwrap()).collect();
    // What a rule of the firewall has found is the one thing out of a request that is kept, in a line of its own.
    let mut lines = texts.iter().flat_map(|text| text.lines()).filter(|line| !line.starts_with("found "));
    assert!(lines.all(|line| !line.contains("hidden-word")), "{texts:?}");
    texts
}

#[test]
fn the_one_that_was_asked_is_named() {
    let lines = "respond 200 open\n/shut/* {\ndeny all\n}\n/no {\nrespond 403\n}\n/who {\nrespond 401\n}\n/words {\nrespond 403 \"Not you\"\n}\n\
                 /a/* {\nask /no?key=hidden-word\n}\n/b/* {\nask /who\n}\n/c/* {\nask /words\n}";
    let mut server = Server::answering(lines, None);
    let first = first_number(&server, "/shut/0", "");
    assert_eq!(number(&ask(&server, "/a/x?key=hidden-word", "")), Some(first + 1));
    // Whoever has sent nothing is only asked who they are.
    let answer = ask(&server, "/b/x", "");
    has(&answer, &["HTTP/1.1 401 "]);
    assert_eq!(number(&answer), None);
    let answer = ask(&server, "/b/x", "Authorization: Bearer hidden-word\r\n");
    has(&answer, &["HTTP/1.1 401 "]);
    assert_eq!(number(&answer), Some(first + 2));
    // The words of the one that was asked stay as they are.
    let answer = ask(&server, "/c/x", "");
    has(&answer, &["HTTP/1.1 403 ", "Not you"]);
    assert_eq!(number(&answer), None);
    let texts = kept(&mut server, first + 1);
    assert_eq!(texts.len(), 3, "{texts:?}");
    has(
        &texts[0],
        &["kind ask\nstatus 403\n", "text ask /no?...\n", "detail /no was asked whether the request may pass, and said no with 403.\n"],
    );
    has(&texts[1], &["kind ask\nstatus 401\n", "text ask /who\n", "detail /who was asked"]);
    has(&texts[2], &["kind ask\nstatus 403\n", "/c/x\n", "detail /words was asked"]);
}

#[test]
fn a_sign_in_names_the_claim_that_was_missing() {
    let house = House::new("why");
    let mut server = house.server("for groups staff");
    let groups = tokens::json::Value::read(br#"["hidden-word"]"#).unwrap();
    let guest = house.cookie(&Session { claims: vec![("groups".to_owned(), groups)], ..anna(now() + 1000) });
    let first = first_number(&server, "/", &guest);
    let (back, cookie) = house.sign_in(&server, "/a", |claims| claims);
    let (_, state) = back.split_once("&state=").unwrap();
    let denied = format!("/.jetgate/login?error=access_denied&error_description=hidden-word&state={state}");
    let answer = come_back(&server, &denied, &cookie);
    has(&answer, &["HTTP/1.1 403 ", "You are not signed in"]);
    assert_eq!(number(&answer), Some(first + 1));
    let answer = ask(&server, "/", &format!("X-Forwarded-Proto: http\r\n{guest}"));
    has(&answer, &["HTTP/1.1 403 "]);
    assert_eq!(number(&answer), Some(first + 2));
    // Somebody who has not signed in yet is not refused.
    has(&ask(&server, "/", ""), &["HTTP/1.1 401 "]);
    let texts = kept(&mut server, first);
    assert_eq!(texts.len(), 3, "{texts:?}");
    has(&texts[0], &["kind sign-in\nstatus 403\n", "none of the values that \"for groups\" names.\n"]);
    has(&texts[1], &["kind sign-in\nstatus 403\n", "/.jetgate/login\n", "did not let them in, or they stopped there.\n"]);
    has(&texts[2], &["kind sign-in\nstatus 403\n", "detail The request came over http, and a session travels only over https.\n"]);
}

#[test]
fn what_is_closed_on_the_disk_says_so() {
    let files = [("www/closed.txt", "x"), ("www/bare/a.txt", "x")];
    let mut server = Server::with("http {\nserver {\nlisten 127.0.0.1:0;\nroot www;\nlocation /gone { return 444; }\n}\n}\n", &files);
    fs::set_permissions(server.folder.join("www/closed.txt"), fs::Permissions::from_mode(0o000)).unwrap();
    let first = first_number(&server, "/closed.txt", "");
    assert_eq!(number(&ask(&server, "/bare/", "")), Some(first + 1));
    assert_eq!(number(&ask(&server, "/none", "")), None);
    assert_eq!(ask(&server, "/gone", ""), "");
    let texts = kept(&mut server, first);
    assert_eq!(texts.len(), 3, "{texts:?}");
    has(&texts[0], &["kind file\nstatus 403\n", "detail The user of jetgate may not read what lies there"]);
    has(&texts[1], &["kind file\nstatus 403\n", "detail The folder has no index file"]);
    has(&texts[2], &["kind fixed\nstatus 444\n", "/gone\n", "text return 444\n", "detail The connection is closed without an answer."]);
}

#[test]
fn a_shared_drive_says_why_it_takes_no_file() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\n/shut/* {\ndeny all\n}\n\
                  /files/* {\nfiles www\nallow all\nwebdav on\nupload 1KB\n}\n}\n";
    let mut server = Server::with(config, &[("www/a.txt", "x")]);
    fs::set_permissions(server.folder.join("www"), fs::Permissions::from_mode(0o555)).unwrap();
    let first = first_number(&server, "/shut/0", "");
    let put = |name: &str, body: &str| {
        let head = format!("PUT /files/{name} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n");
        String::from_utf8(server.send(&format!("{head}{:x}\r\n{body}\r\n0\r\n\r\n", body.len()))).unwrap()
    };
    let answers = [put("b.txt", "hidden-word"), put(".htaccess", "x")];
    for (at, answer) in answers.iter().enumerate() {
        has(answer, &["HTTP/1.1 403 "]);
        assert_eq!(number(answer), Some(first + 1 + at as u64), "{answer}");
    }
    fs::set_permissions(server.folder.join("www"), fs::Permissions::from_mode(0o777)).unwrap();
    let answer = put("large.txt", &"x".repeat(5000));
    has(&answer, &["HTTP/1.1 413 "]);
    assert_eq!(number(&answer), Some(first + 3), "{answer}");
    let texts = kept(&mut server, first + 1);
    has(&texts[0], &["kind upload\nstatus 403\n", "The user of jetgate needs the right to read and write there\n"]);
    has(&texts[1], &["kind file\nstatus 403\n", "begins with .ht"]);
    has(&texts[2], &["kind upload\nstatus 413\n", "The file is larger than the "]);
}

#[test]
fn the_firewall_notes_whom_it_drops_or_sends_elsewhere() {
    let rules = "SecRuleEngine On\nSecRule ARGS:a \"@streq hidden-word\" \"id:18,phase:1,redirect:https://example.net/,msg:'Sent away'\"\n\
                 SecRule ARGS:b \"@streq hidden-word\" \"id:19,phase:1,drop,msg:'Cut off'\"\n";
    let mut server = Server::answering("respond 200 open\n/shut/* {\ndeny all\n}", Some(rules));
    let first = first_number(&server, "/shut/0", "");
    let answer = ask(&server, "/?a=hidden-word", "");
    has(&answer, &["HTTP/1.1 302 ", "https://example.net/"]);
    assert_eq!(number(&answer), None);
    assert_eq!(ask(&server, "/?b=hidden-word", ""), "");
    let texts = kept(&mut server, first + 1);
    assert_eq!(texts.len(), 2, "{texts:?}");
    has(&texts[0], &["kind firewall\nstatus 302\n", "\nrule 18 Sent away\n"]);
    has(&texts[1], &["kind firewall\nstatus 444\n", "\nrule 19 Cut off\n"]);
}

#[test]
fn a_second_process_waits_for_the_store_of_the_first() {
    let mut server = Server::answering("respond 200 open\n/shut/* {\ndeny all\n}", None);
    let before = first_number(&server, "/shut/before", "");
    let mut command = Command::new(env!("CARGO_BIN_EXE_jetgate"));
    command.env("JETGATE_STATE", server.folder.join("state")).arg(&server.folder).stderr(Stdio::piped());
    let mut second = command.process_group(server.first() as i32).spawn().unwrap();
    let mut said = BufReader::new(second.stderr.take().unwrap());
    server.address = loop {
        let mut line = String::new();
        assert!(said.read_line(&mut line).unwrap() > 0, "the second process ended before it listened");
        if let Some((_, address)) = line.split_once("listening on ") {
            break address.split(',').next().unwrap().trim().parse().unwrap();
        }
    };
    // It answers at once, and only the number is missing.
    let answer = ask(&server, "/shut/between", "");
    has(&answer, &["HTTP/1.1 403 "]);
    assert_eq!(number(&answer), None);
    server.signal(libc::SIGTERM);
    server.ended();
    let after = first_number(&server, "/shut/after", "");
    assert!(after > before, "{after} after {before}");
    assert_eq!(unsafe { libc::kill(second.id() as i32, libc::SIGTERM) }, 0);
    second.wait().unwrap();
    has(&noted(&server, before)[0], &["/shut/before\n"]);
    has(&noted(&server, after)[0], &["/shut/after\n"]);
}
