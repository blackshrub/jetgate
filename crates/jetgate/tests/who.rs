//! Checks the conditions and values that ask who the visitor is. Only the rules of the block that a request gets to can say that, whatever way it
//! takes to there.
mod common;

use common::{
    bearer::{self, SECRET, keys, token},
    logins::basic,
    origin::*,
    provider::{HOST, House, anna, now},
    *,
};
use std::{fmt::Write as _, process::Command};

const STAFF: (&str, &str) = ("users", "alice:{PLAIN}a\nbob:{PLAIN}b\n");
const ALICE: &str = "alice:a";
const BOB: &str = "bob:b";

/// Asks a site as somebody with a password, or as nobody. A page of jetgate itself is of no interest.
fn get(server: &Server, host: &str, target: &str, who: &str) -> (u16, String) {
    let line = if who.is_empty() { String::new() } else { format!("Authorization: {}\r\n", basic(who)) };
    said(server, host, target, &line)
}

fn said(server: &Server, host: &str, target: &str, lines: &str) -> (u16, String) {
    let (status, body) = parts(&server.send(&format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{lines}\r\n")));
    let text = String::from_utf8(body).unwrap();
    (status, if text.contains("<html") || text.starts_with(&format!("{status} ")) { String::new() } else { text })
}

/// Checks what alice and bob get. Whoever has no password is asked for one.
#[track_caller]
fn check(server: &Server, host: &str, target: &str, alice: (u16, &str), bob: (u16, &str)) {
    let all = ["", "alice:b", ALICE, BOB].map(|who| get(server, host, target, who));
    let wanted = [(401, ""), (401, ""), alice, bob].map(|(status, text)| (status, text.to_owned()));
    assert_eq!(all, wanted, "{host}{target}");
}

/// A server with these sites, each of them with the line that it listens to.
fn sites(before: &str, sites: &[(&str, &str)], files: &[(&str, &str)]) -> Server {
    let mut config = format!("workers 1\n{before}\n");
    for (host, lines) in sites {
        writeln!(config, "{host} {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}").unwrap();
    }
    Server::with(&config, files)
}

#[test]
fn a_condition_about_the_visitor_holds_wherever_it_stands() {
    let server = sites(
        "map {role} from {user} {\nalice admin\nelse guest\n}",
        &[
            ("deny.test", "login ./users\nif {user} is bob { deny all }\nrespond 200 \"in {user}\""),
            ("respond.test", "login ./users\nif {user} is bob { respond 403 no }\nrespond 200 \"in {user}\""),
            ("not.test", "login ./users\nif {user} is not alice { respond 403 no }\nrespond 200 \"in {user}\""),
            ("early.test", "if {user} is bob { respond 403 no }\nlogin ./users\nrespond 200 \"in {user}\""),
            (
                "block.test",
                "login ./users\n/a/* {\nif {user} is bob { deny all }\nrespond 200 \"a {user}\"\n/a/b/* respond 200 \"b {user}\"\n}\n\
                 /c/* {\nif {user} is not alice { respond 403 no }\nrespond 200 \"c {user}\"\n}\n/* respond 200 \"all {user}\"",
            ),
            (
                "chain.test",
                "login ./users\nif {query.a} is 1 {\nrespond 200 one\n} else if {user} is alice {\nrespond 200 hers\n} else {\nrespond 200 else\n}",
            ),
            (
                "rewrite.test",
                "login ./users\nrewrite ^/me$ /of/{user}\n/of/alice respond 200 hers\n/of/bob respond 200 his\n/me respond 200 nobody",
            ),
            ("map.test", "login ./users\nif {role} is admin { respond 200 admin }\nrespond 200 \"{role}\""),
            ("set.test", "login ./users\nset {who} x-{user}\nif {who} is x-bob { deny all }\nrespond 200 {who}"),
            ("group.test", "login ./users\nif {user} ~ ^(b)ob$ { respond 403 \"no {1}\" }\nrespond 200 \"in {user}\""),
            ("inner.test", "login ./users\nif {method} is GET {\nif {user} is bob { deny all }\n}\nrespond 200 \"in {user}\""),
            // A good password is enough here, wherever somebody comes from.
            ("any.test", "need any\nallow 192.0.2.1\nlogin ./users\nif {user} is bob { respond 403 no }\nrespond 200 \"in {user}\""),
        ],
        &[STAFF],
    );
    for (host, target, alice, bob) in [
        ("deny.test", "/", (200, "in alice"), (403, "")),
        ("respond.test", "/", (200, "in alice"), (403, "no")),
        ("not.test", "/", (200, "in alice"), (403, "no")),
        ("early.test", "/", (200, "in alice"), (403, "no")),
        ("block.test", "/a/x", (200, "a alice"), (403, "")),
        ("block.test", "/a/b/x", (200, "b alice"), (403, "")),
        ("block.test", "/c/x", (200, "c alice"), (403, "no")),
        ("block.test", "/x", (200, "all alice"), (200, "all bob")),
        ("chain.test", "/?a=1", (200, "one"), (200, "one")),
        ("chain.test", "/", (200, "hers"), (200, "else")),
        ("rewrite.test", "/me", (200, "hers"), (200, "his")),
        ("map.test", "/", (200, "admin"), (200, "guest")),
        ("set.test", "/", (200, "x-alice"), (403, "")),
        ("group.test", "/", (200, "in alice"), (403, "no b")),
        ("inner.test", "/", (200, "in alice"), (403, "")),
        ("any.test", "/", (200, "in alice"), (403, "no")),
    ] {
        check(&server, host, target, alice, bob);
    }
}

/// Wherever a request is sent inside, the login there says who the visitor is, and what the site says about them holds.
#[test]
fn no_way_inside_leads_around_a_condition_about_the_visitor() {
    let origin = Origin::new(|head, _, stream| match target(head).strip_prefix("/app/") {
        Some(name) if name.starts_with('@') => reply(stream, 200, &format!("X-Accel-Redirect: {name}\r\n"), b""),
        Some(path) => reply(stream, 200, &format!("X-Accel-Redirect: /{path}\r\n"), b""),
        None => reply(stream, 404, "", b""),
    });
    let lines = format!(
        "files www
if {{user}} is bob {{ deny all }}
if {{user}} is alice {{ header X-Who alice }}
/open/* respond 200 \"open {{user}}\"
/staff/* {{
  login ./users
  respond 200 \"staff {{user}}\"
}}
/own/* {{
  login ./users
  if {{user}} is alice {{ respond 200 hers }}
  respond 200 \"own {{user}}\"
}}
/only/* {{
  login ./users
  if {{user}} is not alice {{ deny all }}
  respond 200 \"only {{user}}\"
}}
~ [.]html$ {{
  login ./users
  if {{user}} is not alice {{ deny all }}
}}
/v1/* rewrite ^/v1/(.*)$ /{{1}}
/try/* try /none /staff/x
/last/* try /none /more/x
/more/* try /none /only/x
/named/* try /none @staff
/app/* app {to}
@staff {{
  login ./users
  respond 200 \"named {{user}}\"
}}",
        to = origin.address
    );
    let server = sites("", &[("ways.test", &lines)], &[STAFF, ("www/shelf/a.html", "a"), ("www/shelf/index.html", "shelf")]);
    for (target, text) in [
        ("/staff/x", "staff alice"),
        ("/own/x", "hers"),
        ("/v1/staff/x", "staff alice"),
        ("/v1/v1/own/x", "hers"),
        ("/try/x", "staff alice"),
        ("/only/x", "only alice"),
        ("/more/x", "only alice"),
        ("/last/x", "only alice"),
        ("/v1/last/x", "only alice"),
        ("/shelf/a.html", "a"),
        ("/shelf/", "shelf"),
        ("/v1/shelf/", "shelf"),
        ("/app/last/x", "only alice"),
        ("/app/shelf/", "shelf"),
        ("/named/x", "named alice"),
        ("/app/staff/x", "staff alice"),
        ("/app/own/x", "hers"),
        ("/app/@staff", "named alice"),
    ] {
        check(&server, "ways.test", target, (200, text), (403, ""));
    }
    // Where nobody is asked for a name, nobody has one, whatever a request says.
    for who in ["", ALICE, BOB] {
        assert_eq!(get(&server, "ways.test", "/open/x", who), (200, "open ".to_owned()), "{who}");
    }
}

/// The page for an error is one that the configuration shows to anybody. Its login says for whom it is written.
#[test]
fn the_page_for_an_error_knows_who_reads_it() {
    let page = "login ./users\nif {user} is bob { respond 200 \"sorry, bob\" }\nrespond 200 \"lost, {user}\"";
    let lines = format!("files www\n/a/* errors 404 /page\n/b/* errors 404 @page\n/page {{\n{page}\n}}\n@page {{\n{page}\n}}");
    let server = sites("", &[("errors.test", &lines)], &[STAFF, ("www/index.html", "index")]);
    for target in ["/a/none", "/b/none"] {
        check(&server, "errors.test", target, (404, "lost, alice"), (404, "sorry, bob"));
    }
}

/// Two parts of a site with logins of their own, and lines of the site that ask for the name.
#[test]
fn every_login_says_who_the_visitor_is() {
    let lines = "if {user} is alice { rewrite ^/one/go$ /two/x }\nif {user} is bob { deny all }\n\
                 /one/* {\nlogin ./users One\nrespond 200 \"one {user}\"\n}\n/two/* {\nlogin ./others Two\nrespond 200 \"two {user}\"\n}";
    let server = sites("", &[("two.test", lines)], &[STAFF, ("others", "alice:{PLAIN}a\ncarol:{PLAIN}c\nbob:{PLAIN}b\n")]);
    check(&server, "two.test", "/one/x", (200, "one alice"), (403, ""));
    check(&server, "two.test", "/two/x", (200, "two alice"), (403, ""));
    check(&server, "two.test", "/one/go", (200, "two alice"), (403, ""));
    assert_eq!(get(&server, "two.test", "/two/x", "carol:c"), (200, "two carol".to_owned()));
    assert_eq!(get(&server, "two.test", "/one/x", "carol:c").0, 401);
}

/// A service that is asked whether a request may pass says who the visitor is. It has another secret for each answer.
fn gate() -> Origin {
    Origin::new(|head, count, stream| match field(head, "x-key") {
        Some("none") => reply(stream, 401, "", b"who?"),
        Some(role) => reply(stream, 200, &format!("X-Role: {role}\r\nX-Secret: {role}-{count}\r\n"), b""),
        None => reply(stream, 200, "", b""),
    })
}

#[test]
fn what_a_service_says_about_the_visitor_counts() {
    let gate = gate();
    let to = gate.address;
    let ask = format!("ask {to}/verify {{ pass X-Secret\nset {{role}} {{app.header.x-role}} }}");
    let server = sites(
        "",
        &[
            ("role.test", &format!("{ask}\nif {{role}} is guest {{ deny all }}\nrespond 200 \"in {{role}}\"")),
            ("default.test", &format!("set {{role}} nobody\n{ask}\nif {{role}} is guest {{ deny all }}\nrespond 200 \"in {{role}}\"")),
            ("passed.test", &format!("{ask}\nif {{ask.x-secret}} ~ ^guest {{ deny all }}\nrespond 200 {{ask.x-secret}}")),
            (
                "path.test",
                &format!(
                    "{ask}\nif {{role}} is boss {{ rewrite ^/x$ /all/x }}\n/x respond 200 \"in {{role}}\"\n/all/* respond 200 \"all {{role}}\""
                ),
            ),
            (
                "inside.test",
                "ask /gate\nif {role} is guest { deny all }\nrespond 200 \"in {role}\"\n/gate {\ninternal\nset {role} {header.x-key}\nif {role} is none { respond 401 }\nrespond 204\n}",
            ),
        ],
        &[],
    );
    let get = |host: &str, target: &str, key: &str| said(&server, host, target, &format!("X-Key: {key}\r\n"));
    for host in ["role.test", "default.test", "inside.test"] {
        assert_eq!(get(host, "/x", "boss"), (200, "in boss".to_owned()), "{host}");
        assert_eq!(get(host, "/x", "guest").0, 403, "{host}");
        assert_eq!(get(host, "/x", "none").0, 401, "{host}");
    }
    // Nobody is asked twice about the same, also if there is something new in each answer.
    let count = gate.count("/verify");
    let (status, secret) = get("passed.test", "/x", "boss");
    assert_eq!((status, secret.starts_with("boss-"), gate.count("/verify")), (200, true, count + 1), "{secret}");
    assert_eq!(get("passed.test", "/x", "guest").0, 403);
    assert_eq!(get("path.test", "/x", "boss"), (200, "all boss".to_owned()));
    assert_eq!(get("path.test", "/x", "guest"), (200, "in guest".to_owned()));
}

#[test]
fn a_token_says_who_the_visitor_is_for_the_whole_site() {
    let house = Origin::new(|head, _, stream| reply(stream, 200, "", field(head, "x-role").unwrap_or("-").as_bytes()));
    let lines = format!(
        "if {{token.role}} is guest {{ deny all }}\nif {{token.role}} is editor {{ app-header X-Role editor }}\n/api/* {{\ntoken keys.json\napp {0}\n}}\n\
         /* app {0}",
        house.address
    );
    // Each of these blocks says somebody else, and leads to the other one.
    let circle = "if {token.sub} is a { rewrite ^ /b/x }\nif {token.sub} is b { rewrite ^ /a/x }\n\
                  /a/* {\ntoken keys.json { from cookie a }\nrespond 200 a\n}\n/b/* {\ntoken keys.json { from cookie b }\nrespond 200 b\n}";
    let server = sites("", &[("token.test", &lines), ("circle.test", circle)], &[("keys.json", &keys(&SECRET))]);
    let get = |target: &str, role: &str| {
        let token = token(&SECRET, &bearer::CLAIMS.replace("\"editor\"", &format!("\"{role}\"")));
        said(&server, "token.test", target, &format!("Authorization: Bearer {token}\r\n"))
    };
    assert_eq!(get("/api/x", "editor"), (200, "editor".to_owned()));
    assert_eq!(get("/api/x", "reader"), (200, "-".to_owned()));
    assert_eq!(get("/api/x", "guest").0, 403);
    // Nobody looks at a token here.
    assert_eq!(get("/x", "guest"), (200, "-".to_owned()));
    let [a, b] = ["a", "b"].map(|sub| token(&SECRET, &format!("{{\"sub\":\"{sub}\",\"exp\":99999999999}}")));
    assert_eq!(said(&server, "circle.test", "/a/x", &format!("Cookie: a={a}; b={b}\r\n")).0, 500);
    assert!(server.logged("lead in a circle"));
}

#[test]
fn a_limit_counts_once_and_can_differ_for_a_visitor() {
    let server = sites(
        "",
        &[
            ("free.test", "login ./users\nlimit 1/h per {user} burst 0\nif {user} is alice { limit none }\nrespond 200 ok"),
            (
                "more.test",
                "login ./users\nlimit 1/h per {user} burst 0\nif {user} is alice {\nlimit none\nlimit 1/h per {user} burst 1\n}\nrespond 200 ok",
            ),
            ("client.test", "login ./users\nlimit 1/h per client burst 1\nif {user} is bob { deny all }\nrespond 200 ok"),
            ("tight.test", "login ./users\nif {user} is bob { limit 1/h per {user} burst 0 }\nrespond 200 ok"),
        ],
        &[STAFF],
    );
    let all = |host: &str, who: &str| [(); 3].map(|()| get(&server, host, "/", who).0);
    assert_eq!((all("free.test", ALICE), all("free.test", BOB)), ([200; 3], [200, 429, 429]));
    assert_eq!((all("more.test", ALICE), all("more.test", BOB)), ([200, 200, 429], [200, 429, 429]));
    assert_eq!(all("client.test", ALICE), [200, 200, 429]);
    assert_eq!((all("tight.test", ALICE), all("tight.test", BOB)), ([200; 3], [200, 429, 429]));
}

/// The application is told who may do more, and the key that the configuration gives does not say so.
#[test]
fn a_page_for_one_visitor_goes_to_no_other() {
    let house = Origin::new(|head, _, stream| {
        let body = format!("{} {}", target(head), field(head, "x-role").unwrap_or("-"));
        reply(stream, 200, "Cache-Control: public, max-age=600\r\n", body.as_bytes());
    });
    let site = format!("login ./users\ncache 10m\ncache-key {{host}}{{uri}}\nheader X-Cache {{cache}}\napp {}", house.address);
    let server = sites(
        "",
        &[
            ("told.test", &format!("{site}\nif {{user}} is alice {{ app-header X-Role admin }}")),
            ("path.test", &format!("{site}\nif {{user}} is alice {{ rewrite ^/page$ /admin }}")),
            ("shut.test", &format!("{site}\nif {{user}} is bob {{ deny all }}")),
        ],
        &[STAFF],
    );
    for _ in 0..2 {
        check(&server, "told.test", "/page", (200, "/page admin"), (200, "/page -"));
        check(&server, "path.test", "/page", (200, "/admin -"), (200, "/page -"));
        check(&server, "shut.test", "/page", (200, "/page -"), (403, ""));
    }
}

/// A part of a page is for the same visitor as the page.
#[test]
fn a_part_of_a_page_is_as_closed_as_alone() {
    let lines = "files www\nincludes on\nlogin ./users\n/part/* {\nif {user} is bob { deny all }\n}";
    let page = "(<!--#include virtual=\"/part/a.txt\" -->)";
    let server = sites("", &[("parts.test", lines)], &[STAFF, ("www/a.shtml", page), ("www/part/a.txt", "for alice")]);
    assert_eq!(get(&server, "parts.test", "/a.shtml", ALICE), (200, "(for alice)".to_owned()));
    let (status, text) = get(&server, "parts.test", "/a.shtml", BOB);
    assert!(status == 200 && !text.contains("alice"), "{status} {text}");
    check(&server, "parts.test", "/part/a.txt", (200, "for alice"), (403, ""));
}

/// Whoever has signed in for a page is the same visitor in all of its parts, and somebody else in the next request.
#[test]
fn a_part_of_a_page_knows_who_has_signed_in() {
    let house = House::new("parts");
    let login = house.lines(&house.address(), &house.with_key("")).split_once("\napp ").unwrap().0.to_owned();
    let lines = format!(
        "listen 127.0.0.1:0\nrules off\nfiles www\nincludes on\n/in/* {{\n{login}\n\
         /in/part/* {{\nif {{login.email}} is ben@example.com {{ deny all }}\nrespond 200 \"in {{login.email}}\"\n}}\n}}\n\
         /out/* {{\nlogin off\nrespond 200 \"out {{login.email}}\"\n}}"
    );
    let page = "(<!--#include virtual=\"/in/part/a\" -->)(<!--#include virtual=\"/out/a\" -->)";
    let server = Server::with(&format!("workers 1\n{HOST} {{\n{lines}\n}}\n"), &[("www/in/a.shtml", page), ("www/open.shtml", page)]);
    let anna = anna(now() + 600);
    let ben = signin::Session { sub: "18".to_owned(), email: Some("ben@example.com".to_owned()), ..anna.clone() };
    let [anna, ben] = [anna, ben].map(|session| house.cookie(&session));
    // The second round finds the memory that the first one has used.
    for _ in 0..2 {
        let all = [("/in/a.shtml", &anna), ("/in/a.shtml", &ben), ("/open.shtml", &anna), ("/open.shtml", &String::new())];
        let wanted = ["(in anna@example.com)(out anna@example.com)", "()(out ben@example.com)", "(in anna@example.com)(out )", "()(out )"];
        assert_eq!(all.map(|(page, cookie)| said(&server, HOST, page, cookie)), wanted.map(|text| (200, text.to_owned())));
        assert_eq!(said(&server, HOST, "/in/a.shtml", "").0, 401);
    }
}

/// nginx looks at the name that a request brings before it checks the password.
#[test]
fn files_of_nginx_have_the_name_that_a_request_brings() {
    let config = "events {}\nhttp { server {\nlisten 127.0.0.1:0;\nserver_name nginx.test;\nauth_basic Staff;\nauth_basic_user_file users;\n\
                  if ($remote_user = bob) { return 403 no; }\nlocation / { return 200 in; }\n\
                  location /in/ { if ($remote_user = alice) { return 200 hers; } return 200 all; }\n} }";
    let server = Server::with(config, &[STAFF]);
    // The answers of these lines come before the login, as with nginx.
    assert_eq!(get(&server, "nginx.test", "/", "bob:wrong"), (403, "no".to_owned()));
    assert_eq!(get(&server, "nginx.test", "/", ALICE), (200, "in".to_owned()));
    assert_eq!(get(&server, "nginx.test", "/in/", ALICE), (200, "hers".to_owned()));
    assert_eq!(get(&server, "nginx.test", "/in/", ""), (200, "all".to_owned()));
}

/// What does not ask for the visitor counts from the start on, also beside such a condition.
#[test]
fn an_address_rule_that_a_condition_opens_stays_open() {
    let lines = "/a/* {\nif {query.key} is 1 { allow all }\ndeny all\nif {user} is bob { header X-Bob 1 }\nrespond 200 a\n}\n\
                 /b/* {\nset {key} {query.key}\nif {key} is 1 { allow all }\ndeny all\nif {user} is bob { set {key} 1 }\nrespond 200 b\n}";
    let server = sites("", &[("open.test", lines)], &[]);
    for (target, status) in [("/a/x?key=1", 200), ("/a/x", 403), ("/b/x?key=1", 200), ("/b/x", 403)] {
        assert_eq!(get(&server, "open.test", target, "").0, status, "{target}");
    }
}

#[test]
fn whoever_has_signed_in_is_known_to_the_conditions() {
    let house = House::new("who");
    let app = Origin::new(|head, _, stream| reply(stream, 200, "", field(head, "x-role").unwrap_or("-").as_bytes()));
    let login = house.lines(&house.address(), &house.with_key("")).split_once("\napp ").unwrap().0.to_owned();
    let lines = format!(
        "listen 127.0.0.1:0\nrules off\napp {}\nif {{login.email}} is anna@example.com {{ app-header X-Role admin }}\n\
         if {{login.email}} is ben@example.com {{ respond 403 no }}\n/in/* {{\n{login}\n}}\n/open/* login off",
        app.address
    );
    let server = Server::with(&format!("{HOST} {{\n{lines}\n}}\n"), &[]);
    let anna = anna(now() + 600);
    let ben = signin::Session { sub: "18".to_owned(), email: Some("ben@example.com".to_owned()), ..anna.clone() };
    let [anna, ben] = [anna, ben].map(|session| house.cookie(&session));
    assert_eq!(said(&server, HOST, "/in/x", &anna), (200, "admin".to_owned()));
    assert_eq!(said(&server, HOST, "/in/x", &ben), (403, "no".to_owned()));
    // Nobody looks at the session here.
    for cookie in [&anna, &ben] {
        assert_eq!(said(&server, HOST, "/open/x", cookie), (200, "-".to_owned()));
    }
}

#[test]
fn a_refusal_names_the_line_of_the_condition() {
    let lines = "login ./users\nif {user} is bob {\ndeny 127.0.0.0/8\n}\nrespond 200 in";
    let server = sites("", &[("why.test", lines)], &[STAFF]);
    let request = format!("GET / HTTP/1.1\r\nHost: why.test\r\nConnection: close\r\nAuthorization: {}\r\n\r\n", basic(BOB));
    // The server opens its store beside its work.
    let start = std::time::Instant::now();
    let number = loop {
        let answer = String::from_utf8(server.send(&request)).unwrap();
        if let Some((_, number)) = answer.split_once("Reference number: ") {
            break number.trim().to_owned();
        }
        assert!(answer.starts_with("HTTP/1.1 403 ") && start.elapsed() < PATIENCE, "{answer}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["why", &number]).arg(&server.folder).output().unwrap();
    has(&String::from_utf8(run.stdout).unwrap(), &["\n             deny 127.0.0.0/8\n"]);
}

#[test]
fn a_condition_that_can_let_nobody_in_is_named() {
    let check = |lines: &str| {
        let server = sites("", &[("note.test", lines)], &[STAFF]);
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(server.folder.join("jetgate.conf")).output().unwrap();
        String::from_utf8([run.stdout, run.stderr].concat()).unwrap()
    };
    let note = "name them at the login: login FILE for NAME";
    for lines in [
        "login ./users\nif {user} is alice { allow all }\ndeny all\nrespond 200 in",
        "/a/* {\nlogin ./users\nif {user} is alice { allow all }\ndeny all\n}",
    ] {
        let text = check(lines);
        assert!(text.contains(note), "{lines}\n{text}");
    }
    for lines in [
        "login ./users\nif {user} is bob { deny all }\nrespond 200 in",
        "login ./users\nif {query.a} is 1 { allow all }\ndeny all\nrespond 200 in",
        "need any\nlogin ./users\nif {user} is alice { allow all }\ndeny all\nrespond 200 in",
    ] {
        let text = check(lines);
        assert!(!text.contains(note), "{lines}\n{text}");
    }
}
