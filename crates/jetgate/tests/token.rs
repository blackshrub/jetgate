//! Checks who comes in with a JSON Web Token, and what becomes of its claims.
mod common;

use common::{bearer::*, *};
use std::io::{BufReader, Write};

fn with(secret: &[u8; 32], claims: &str) -> String {
    format!("Authorization: Bearer {}\r\n", token(secret, claims))
}

#[test]
fn only_a_good_token_lets_in() {
    let house = house();
    let site = format!("example.org {{\nlisten 127.0.0.1:0\n{}}}\n", lines(&house.address.to_string()));
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    check_tokens(&house, &mut |target, fields| {
        let answer = ask(&server, target, &fields.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect::<String>());
        let how = answer.split("\r\n").find_map(|line| line.strip_prefix("www-authenticate: ")).unwrap_or_default().to_owned();
        (parts(answer.as_bytes()).0, how)
    });
}

#[test]
fn new_keys_count_from_the_next_request_on() {
    let server = Server::with(
        "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken keys.json\nrespond 200 in\n}\n",
        &[("keys.json", &keys(&SECRET))],
    );
    let mut stream = BufReader::new(server.connect());
    let mut get = |secret| {
        let text = format!("GET /a HTTP/1.1\r\nHost: example.org\r\n{}\r\n", with(secret, CLAIMS));
        stream.get_mut().write_all(text.as_bytes()).unwrap();
        next_answer(&mut stream).0
    };
    assert_eq!((get(&SECRET), get(&OTHER)), (200, 401));
    put_keys(&server, &keys(&OTHER));
    let (is_good, said) = server.say("reload");
    assert!(is_good, "{said}");
    assert_eq!((get(&SECRET), get(&OTHER)), (401, 200));
    // With a broken file, everything stays as it was.
    put_keys(&server, "{}");
    let (is_good, said) = server.say("reload");
    assert!(!is_good && said.contains("keys.json"), "{said}");
    assert_eq!(get(&OTHER), 200);
}

#[test]
fn nobody_comes_in_before_the_issuer_has_given_its_keys() {
    let site = "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken https://accounts.example.com\nrespond 200 in
        /set/* token http://127.0.0.1:9 {\nkeys http://127.0.0.1:9/set\nneed role admin\n}\n/open/* token off\n}\n";
    let server = Server::with(site, &[]);
    for (target, fields) in [("/", String::new()), ("/", with(&SECRET, CLAIMS)), ("/set/a", with(&SECRET, CLAIMS))] {
        let answer = ask(&server, target, &fields);
        has(&answer, &["HTTP/1.1 503 ", "retry-after: 5\r\n"]);
        assert!(!answer.contains("www-authenticate") && !answer.ends_with("\r\n\r\nin"), "{answer}");
    }
    has(&ask(&server, "/open/a", ""), &["HTTP/1.1 200 ", "\r\n\r\nin"]);
}

#[test]
fn claims_are_values_like_others() {
    let site = "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken keys.json { without-end }\nheader X-Who {token.sub}
        if {token.role} is chief {\nrespond 200 welcome\n}\nrespond 200 in
        /few/* limit 1/m per {token.sub}\n/any/* {\nneed any\nallow 192.0.2.1\n}\n}\n";
    let server = Server::with(site, &[("keys.json", &keys(&SECRET))]);
    let get = |target: &str, claims: &str| ask(&server, target, &with(&SECRET, claims));
    has(&get("/", r#"{"sub":"bob","role":"chief"}"#), &["HTTP/1.1 200 ", "X-Who: bob\r\n", "\r\n\r\nwelcome"]);
    // A name is no way to a header line of its own.
    let answer = get("/", r#"{"sub":"a\r\nX-Admin: 1","role":5}"#);
    has(&answer, &["HTTP/1.1 200 ", "X-Who: a  X-Admin: 1\r\n", "\r\n\r\nin"]);
    for (name, status) in [("bob", 200), ("bob", 200), ("bob", 429), ("eve", 200)] {
        assert_eq!(parts(get("/few/a", &format!(r#"{{"sub":"{name}"}}"#)).as_bytes()).0, status, "{name}");
    }
    has(&get("/any/a", r#"{"sub":"bob"}"#), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/any/a", ""), &["HTTP/1.1 401 ", "www-authenticate: Bearer\r\n"]);
}

#[test]
fn pages_are_kept_only_for_each_visitor() {
    let house = house();
    let site = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\ntoken keys.json {{ from cookie session }}\ncache 1m\nheader X-Cache {{cache}}
        app {}\n/own/* cache-key {{uri}}{{token.sub}}\n}}\n",
        house.address
    );
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    let is_kept = |target: &str, name: &str| {
        let answer = ask(&server, target, &format!("Cookie: session={}\r\n", token(&SECRET, &CLAIMS.replace("alice", name))));
        has(&answer, &["HTTP/1.1 200 "]);
        answer.contains("X-Cache: HIT\r\n")
    };
    assert_eq!([is_kept("/a", "alice"), is_kept("/a", "alice"), is_kept("/a", "bob")], [false; 3]);
    assert_eq!([is_kept("/own/a", "alice"), is_kept("/own/a", "alice"), is_kept("/own/a", "bob")], [false, true, false]);
    has(&ask(&server, "/own/a", ""), &["HTTP/1.1 401 "]);
    // The application could read the second cookie, which nobody has checked.
    let [good, bad] = [&SECRET, &OTHER].map(|secret| token(secret, CLAIMS));
    has(&ask(&server, "/a", &format!("Cookie: session={good}; session={good}\r\n")), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/a", &format!("Cookie: session={good}; session={bad}\r\n")), &["HTTP/1.1 400 ", "more than one token"]);
}
