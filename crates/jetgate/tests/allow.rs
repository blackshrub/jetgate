//! `jetgate allow`: a request that the firewall has refused by mistake gets through, and nothing else does.
mod common;
use common::{Application, PATIENCE, Server, ask, has};
use std::{fs, process::Command, thread, time::Duration, time::Instant};

/// What an honest visitor may write into a shop, and what a rule takes for a command for a database.
const HONEST: &str = "1' or '1'='1 is what the book explains";

fn encoded(text: &str) -> String {
    text.bytes().map(|c| if c.is_ascii_alphanumeric() { char::from(c).to_string() } else { format!("%{c:02x}") }).collect()
}

/// A form as a browser sends it.
fn send(server: &Server, host: &str, path: &str, field: &str, text: &str) -> String {
    let body = format!("{field}={}", encoded(text));
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: close\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    String::from_utf8_lossy(&server.send(&raw)).into_owned()
}

fn is_let_in(answer: &str) -> bool {
    match &answer[..12] {
        "HTTP/1.1 200" => true,
        "HTTP/1.1 403" => false,
        _ => panic!("{answer}"),
    }
}

/// The number of a refusal, once the server has its store.
fn refused(ask: impl Fn() -> String) -> String {
    let start = Instant::now();
    loop {
        let answer = ask();
        assert!(!is_let_in(&answer), "{answer}");
        if let Some((_, rest)) = answer.split_once("Reference number: <b>") {
            return rest.split_once("</b>").unwrap().0.replace('\u{a0}', " ");
        }
        assert!(start.elapsed() < PATIENCE, "no number in\n{answer}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn say(server: &Server, words: &[&str]) -> (bool, String, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(words).arg(&server.folder).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (run.status.success(), text(run.stdout), text(run.stderr))
}

fn start() -> (Application, Server) {
    start_with("modsecurity on;")
}

fn start_with(line: &str) -> (Application, Server) {
    start_named(line, "shop.test www.shop.test")
}

fn start_named(line: &str, names: &str) -> (Application, Server) {
    let application = Application::start();
    // Files of nginx, because an exception has to work beside them too.
    let site = |names: &str| {
        format!("server {{ listen 127.0.0.1:0; server_name {names}; location / {{ proxy_pass http://{}; }} }}\n", application.address)
    };
    let config = format!("events {{}}\nhttp {{\n{line}\n{}{}}}\n", site(names), site("other.test"));
    let server = Server::with(&config, &[]);
    (application, server)
}

#[test]
fn an_exception_is_as_narrow_as_the_mistake() {
    let (_application, server) = start();
    let number = refused(|| send(&server, "shop.test", "/comment/17", "text", HONEST));
    let file = server.folder.join("allowed.rules");

    // The refusal says in which field, and what to do.
    let (is_done, page, _) = say(&server, &["why", &number]);
    assert!(is_done);
    has(
        &page,
        &[
            "942100 SQL Injection Attack Detected via libinjection\n",
            "  in ARGS:text: 1' or '1'='1",
            &format!("jetgate allow {}", number.replace(' ', "")),
        ],
    );

    // Nobody is there to answer, so nothing happens without a word for it.
    let (is_done, _, wrong) = say(&server, &["allow", &number]);
    assert!(!is_done && !file.exists());
    has(&wrong, &["--try", "--yes"]);
    let (is_done, lines, _) = say(&server, &["allow", &number, "--try"]);
    assert!(is_done && !file.exists());
    has(&lines, &["shop.test/comment/* 942100 ARGS:text\n"]);

    let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes"]);
    assert!(is_done, "{said}{wrong}");
    let undo = format!("Take it back with: jetgate back 1 {}", server.number);
    has(&said, &["the field \"text\"", "This looks like a command for a database.", "Allowed", &undo]);
    let text = fs::read_to_string(&file).unwrap();
    has(&text, &["# What the firewall lets through", "\n# Refusal ", ", allowed on 20", "\nshop.test/comment/* 942100 ARGS:text\n"]);

    // The same form for the next article, and at the other name of the site.
    assert!(is_let_in(&send(&server, "shop.test", "/comment/17", "text", HONEST)));
    assert!(is_let_in(&send(&server, "www.shop.test", "/comment/18", "text", HONEST)));
    // Another field, another page, another site, and another kind of attack.
    assert!(!is_let_in(&send(&server, "shop.test", "/comment/17", "name", HONEST)));
    assert!(!is_let_in(&send(&server, "shop.test", "/login", "text", HONEST)));
    assert!(!is_let_in(&send(&server, "other.test", "/comment/17", "text", HONEST)));
    assert!(!is_let_in(&send(&server, "shop.test", "/comment/17", "text", "<script>alert(document.cookie)</script>")));

    // The second time there is nothing to write.
    let (is_done, said, _) = say(&server, &["allow", &number, "--yes"]);
    assert!(is_done);
    has(&said, &["This exception is there already."]);
    assert_eq!(fs::read_to_string(&file).unwrap(), text);
    has(&say(&server, &["allow"]).1, &["  shop.test/comment/* 942100 ARGS:text\n", "allowed.rules"]);
}

/// A visitor chooses the address and the names of the fields, so none of their signs may make an exception wider than what is shown.
#[test]
fn the_signs_of_a_visitor_stand_for_nothing_else() {
    let (_application, server) = start();
    for (path, field, line, shown) in [
        ("/%3b", "%3b", "shop.test/%3B 942100 ARGS:%3B", "At /%3B"),
        ("/*", "*", "shop.test/%2A 942100 ARGS:%2A", "At /%2A"),
        ("/%e2%80%ae7", "%22%20x", "shop.test/%E2%80%AE7 942100 ARGS:%22%20x", "At /%E2%80%AE7"),
    ] {
        let number = refused(|| send(&server, "shop.test", path, field, HONEST));
        let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes"]);
        assert!(is_done, "{said}{wrong}");
        has(&said, &[shown]);
        has(&fs::read_to_string(server.folder.join("allowed.rules")).unwrap(), &[&format!("\n{line}\n")]);
        assert!(is_let_in(&send(&server, "shop.test", path, field, HONEST)), "{line}");
        for (path, field) in [(path, "text"), ("/login", field), ("/login", "text")] {
            assert!(!is_let_in(&send(&server, "shop.test", path, field, HONEST)), "{line}: {path} {field}");
        }
    }
}

/// The name of a site may be a pattern, and then the name that the visitor has asked for stands in the file.
#[test]
fn a_site_with_a_pattern_for_its_name_gets_its_exception() {
    for (names, host) in [("www.shop.*", "www.shop.test"), (r"~^shop\d+\.test$", "shop7.test"), ("*.shop.test", "a.shop.test")] {
        let (_application, server) = start_named("modsecurity on;", names);
        let number = refused(|| send(&server, host, "/comment", "text", HONEST));
        let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes"]);
        assert!(is_done, "{said}{wrong}");
        let file = fs::read_to_string(server.folder.join("allowed.rules")).unwrap();
        assert!(is_let_in(&send(&server, host, "/comment", "text", HONEST)), "{names}: {said}{file}");
        assert!(!is_let_in(&send(&server, "other.test", "/comment", "text", HONEST)), "{names}: {file}");
    }
}

#[test]
fn what_is_only_watched_can_be_allowed_before_it_is_refused() {
    // Files of nginx begin like this, so that nobody is refused on the day of the change.
    let (_application, server) = start_with("");
    let start = Instant::now();
    let number = loop {
        assert!(is_let_in(&send(&server, "shop.test", "/search", "q", HONEST)));
        let (is_done, list, _) = say(&server, &["why"]);
        if let Some(line) = list.lines().find(|line| line.contains("  watched  ")).filter(|_| is_done) {
            has(line, &["  200 ", "POST http://shop.test/search"]);
            break line.split_whitespace().next().unwrap().to_owned();
        }
        assert!(start.elapsed() < PATIENCE, "{list}");
        thread::sleep(Duration::from_millis(20));
    };
    has(&say(&server, &["why", &number]).1, &["Let through, because the firewall only watches: ", "in ARGS:q: ", "jetgate allow "]);
    let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes"]);
    assert!(is_done, "{said}{wrong}");
    has(&said, &["Noticed", "It will not be refused when you switch the firewall on."]);
    let config = fs::read_to_string(server.folder.join("jetgate.conf")).unwrap();
    fs::write(server.folder.join("jetgate.conf"), config.replace("http {\n", "http {\nmodsecurity on;\n")).unwrap();
    assert!(say(&server, &["reload"]).0);
    assert!(is_let_in(&send(&server, "shop.test", "/search", "q", HONEST)));
    assert!(!is_let_in(&send(&server, "shop.test", "/search", "other", HONEST)));
}

#[test]
fn back_takes_the_exception_away_again() {
    let (_application, server) = start();
    let number = refused(|| send(&server, "shop.test", "/search", "q", HONEST));
    let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes", "--json"]);
    assert!(is_done, "{said}{wrong}");
    has(&said, &["\"lines\":[\"shop.test/search 942100 ARGS:q\"", "\"written\":true,\"back\":"]);
    assert!(is_let_in(&send(&server, "shop.test", "/search", "q", HONEST)));
    let back = said.split_once("\"back\":").unwrap().1.trim_end().trim_end_matches('}');
    let (is_done, said, wrong) = say(&server, &["back", back]);
    assert!(is_done, "{said}{wrong}");
    assert!(!is_let_in(&send(&server, "shop.test", "/search", "q", HONEST)));
    assert!(!server.folder.join("allowed.rules").exists());
}

#[test]
fn what_looks_like_an_attack_is_called_one() {
    let (_application, server) = start();
    let number = refused(|| send(&server, "shop.test", "/view", "file", "../../../../etc/passwd"));
    let (is_done, said, _) = say(&server, &["allow", &number, "--try", "--json"]);
    assert!(is_done);
    has(&said, &["\"doubt\":\"This looks like", "\"written\":false"]);
}

#[test]
fn only_the_firewall_has_exceptions() {
    let application = Application::start();
    let server = Server::answering(&format!("app http://{}\n/shut/* {{\ndeny all\n}}", application.address), None);
    let number = refused(|| ask(&server, "/shut/a", "Accept: text/html\r\n"));
    let (is_done, said, _) = say(&server, &["allow", &number, "--yes"]);
    assert!(!is_done && !server.folder.join("allowed.rules").exists());
    has(&said, &["The firewall has not refused this.", "deny all", "allow 127.0.0.1"]);
}

#[test]
fn a_mistake_in_the_file_changes_nothing() {
    let (_application, server) = start();
    let number = refused(|| send(&server, "shop.test", "/search", "q", HONEST));
    let file = server.folder.join("allowed.rules");
    fs::write(&file, "shop.test/x 942100 text\n").unwrap();
    let (is_done, said, wrong) = say(&server, &["allow", &number, "--yes"]);
    assert!(!is_done, "{said}");
    has(&wrong, &["Nothing was changed", "allowed.rules:1", "ARGS:text"]);
    assert_eq!(fs::read_to_string(&file).unwrap(), "shop.test/x 942100 text\n");
    assert!(!is_let_in(&send(&server, "shop.test", "/search", "q", HONEST)));
}
