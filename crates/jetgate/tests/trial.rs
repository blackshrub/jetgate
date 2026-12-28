//! New OWASP rules only watch at first. Until their trial is over, the rules before have the last word.
mod common;

use common::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
};

const NOTE: &str = "not refused: the rules 4.99.0 are on trial until ";

fn form(server: &Server, form: &str) -> u16 {
    let (kind, length) = ("application/x-www-form-urlencoded", form.len());
    let head = format!("POST /bytes/10 HTTP/1.1\r\nHost: example.org\r\nContent-Type: {kind}\r\nContent-Length: {length}");
    parts(&server.send(&format!("{head}\r\nConnection: close\r\n\r\n{form}"))).0
}

/// Sends what only the new rules refuse, and what the rules before refuse as well.
fn check(server: &Server, new: [u16; 3]) {
    assert_eq!([server.get("/bytes/10?new-attack").0, form(server, "a=new-attack"), server.get("/status/500").0], new);
    assert_eq!([server.get("/bytes/10?file=../../etc/passwd").0, form(server, "file=../../etc/passwd")], [403, 403]);
    assert_eq!([server.get("/bytes/10?a=b").0, form(server, "a=b")], [200, 200]);
}

#[test]
fn new_rules_refuse_only_after_their_trial() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    for message in ["'A new attack'", "'A new attack in a form'", "'A new fault'"].map(|message| message.trim_matches('\'')) {
        assert!(server.logged(message), "{message}");
        let log = server.log.lock().unwrap();
        let is_told = |line: &str| line.contains("127.0.0.1 noticed at") && line.contains(message) && line.contains(NOTE);
        assert!(log.lines().any(is_told), "{message}: {log}");
    }
    // The trial ends without a new start, and the same configuration takes the new rules at their word.
    fs::write(server.folder.join("state/rules/state"), "used 4.99.0\n").unwrap();
    let (is_taken, said) = server.change(&guarded(application.address));
    assert!(is_taken, "{said}");
    check(&server, [403, 403, 503]);
}

#[test]
fn the_server_ends_a_trial_by_itself() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    // As if it had begun long ago. The server looks at it when it has taken over a configuration.
    let state = server.folder.join("state/rules/state");
    fs::write(&state, "used 4.99.0\ntrial 1000\n").unwrap();
    let (is_taken, said) = server.change(&guarded(application.address));
    assert!(is_taken, "{said}");
    assert!(server.logged("The OWASP rules 4.99.0 have the last word from now on. On trial they were alone in refusing"));
    // Then it loads them anew, without a word from anybody.
    let is_refused = || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        server.get("/bytes/10?new-attack").0 == 403
    };
    assert!((0..250).any(|_| is_refused()));
    check(&server, [403, 403, 503]);
    // Nobody was asked for newer rules, which would stand here.
    assert_eq!(fs::read_to_string(&state).unwrap(), "used 4.99.0\n");
}

#[test]
fn nothing_but_the_rules_changes_by_itself() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    // Somebody writes on the configuration when the time of the new rules comes. That it is not done yet harms nobody.
    server.write("example.org {\n  respond 404\n  half a li");
    fs::write(server.folder.join("state/rules/state"), "used 4.99.0\n").unwrap();
    server.signal(libc::SIGURG);
    let is_refused = || {
        thread::sleep(std::time::Duration::from_millis(20));
        server.get("/bytes/10?new-attack").0 == 403
    };
    assert!((0..250).any(|_| is_refused()));
    check(&server, [403, 403, 503]);
}

#[test]
fn the_rules_before_judge_the_answer_too() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head: Vec<_> = BufReader::new(&stream).lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let is_new = head.first().is_some_and(|line| line.contains("/new"));
            let text = if is_new { "a new-leak" } else { "You have an error in your SQL syntax; check the manual" };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}", text.len());
            let _ = write!(stream, "{head}\r\nConnection: close\r\n\r\n{text}");
        }
    });
    let server = newer_rules(address, &on_trial());
    assert_eq!(server.get("/new"), (200, b"a new-leak".to_vec()));
    assert!(server.logged("A new leak") && server.logged(NOTE));
    assert_eq!(server.get("/old").0, 403);
    let server = newer_rules(address, "used 4.99.0\n");
    assert_eq!([server.get("/new").0, server.get("/old").0], [403, 403]);
}

#[test]
fn without_rules_that_load_those_before_are_used() {
    let application = Application::start();
    let server = newer_rules(application.address, "used 4.99.0\ntrial soon\n");
    check(&server, [200, 200, 500]);
    assert!(server.logged("line 2 is \"trial soon\"") && !server.log.lock().unwrap().contains(NOTE));
    let server = newer_rules(application.address, "used 4.99.1\nbefore 4.99.0\ntrial 1\n");
    check(&server, [403, 403, 503]);
    assert!(server.logged("The OWASP rules 4.99.1 cannot be loaded, so the rules before them are used: "));
}
