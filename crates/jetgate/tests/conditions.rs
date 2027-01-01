//! Checks what holds for a request: the lines of conditions, of the blocks inside them, and of what stands around them.
mod common;

use common::{
    logins::{USERS, basic},
    origin::{Origin, reply, target},
    *,
};
use std::{fmt::Write as _, io::BufReader, io::Write as _};

/// The values of a header, in their order.
fn all<'a>(answer: &'a str, name: &str) -> Vec<&'a str> {
    let lines = answer.split("\r\n\r\n").next().unwrap().lines().filter_map(|line| line.split_once(": "));
    lines.filter(|(known, _)| known.eq_ignore_ascii_case(name)).map(|(_, value)| value).collect()
}

#[test]
fn every_condition_that_is_met_counts_also_in_blocks() {
    let application = Application::start();
    let to = application.address;
    let lines = format!(
        "app http://{to}/head/site{{uri}}\n\
         if {{query.out}} {{ deny all }}\n\
         if {{query.a}} {{ header +X-If a }}\n\
         if {{query.b}} {{\nheader +X-If b\nif {{query.c}} and not {{query.a}} {{ header +X-If c }}\n}}\n\
         /api/* {{\napp http://{to}/head/api{{uri}}\nif {{query.b}} {{ header +X-If in }}\n/api/v2/* {{ app http://{to}/head/new{{uri}} }}\n}}\n\
         /own/* {{ allow all }}"
    );
    let server = Server::answering(&lines, None);
    for (target, who, inner) in
        [("/x", "site", &[][..]), ("/api/x", "api", &["in"]), ("/api/v2/x", "new", &["in"]), ("/own/x", "site", &[])]
    {
        let say = |query: &str| ask(&server, &format!("{target}?{query}"), "");
        for (query, wanted) in [("", &[][..]), ("a=1", &["a"]), ("b=1", &["b"]), ("b=1&c=1", &["b", "c"]), ("a=1&b=1&c=1", &["a", "b"])] {
            let answer = say(query);
            has(&answer, &["HTTP/1.1 200 ", &format!("\r\n\r\nGET /head/{who}{target}?{query} HTTP/1.1\r\n")]);
            let inner = if query.contains("b=1") { inner } else { &[] };
            assert_eq!(all(&answer, "x-if"), [wanted, inner].concat(), "{target} {query}");
        }
        // A block with rules of its own has nothing of those around it.
        has(&say("out=1"), &[if target.starts_with("/own/") { "HTTP/1.1 200 " } else { "HTTP/1.1 403 " }]);
    }
}

#[test]
fn only_the_first_of_a_chain_that_is_met_counts() {
    let application = Application::start();
    let to = application.address;
    let lines = format!(
        "respond 200 none\n\
         if {{query.a}} is 1 {{ app http://{to}/head/one{{uri}} }} else if {{query.a}} is 2 {{\nheader X-Two 2\nset {{who}} two\n}}\n\
         else if {{query.a}} is \"and\" \"not\" {{ respond 201 \"words {{who}}\" }}\n\
         else {{ set {{who}} \"somebody else\" }}\n\
         /in/* {{\nrespond 200 \"in for {{who}}\"\nif {{query.a}} is 1 {{ respond 202 }} else {{ header X-Else 1 }}\n}}\n\
         /old/* {{\nif {{query.b}} {{ header X-Old 1 }}\nrewrite ^/old/(.*)$ /in/{{1}} again\n}}"
    );
    let server = Server::answering(&lines, None);
    let say = |target: &str| ask(&server, target, "");
    has(&say("/x?a=1"), &["HTTP/1.1 200 ", "\r\n\r\nGET /head/one/x?a=1 "]);
    has(&say("/x?a=2"), &["HTTP/1.1 200 ", "\r\nX-Two: 2\r\n", "\r\n\r\nnone"]);
    has(&say("/x?a=and"), &["HTTP/1.1 201 ", "\r\n\r\nwords "]);
    has(&say("/in/x?a=1"), &["HTTP/1.1 202 "]);
    has(&say("/in/x?a=2"), &["HTTP/1.1 200 ", "\r\nX-Two: 2\r\n", "\r\nX-Else: 1\r\n", "\r\n\r\nin for two"]);
    has(&say("/in/x?a=3"), &["HTTP/1.1 200 ", "\r\nX-Else: 1\r\n", "\r\n\r\nin for somebody else"]);
    // What holds for the site still does behind another path, and what holds for the first block does not.
    let old = say("/old/x?a=2&b=1");
    has(&old, &["HTTP/1.1 200 ", "\r\nX-Two: 2\r\n", "\r\nX-Else: 1\r\n", "\r\n\r\nin for two"]);
    assert_eq!(all(&old, "x-old"), [""; 0]);
}

#[test]
fn one_of_several_conditions_is_enough() {
    let lines = "respond 200 none\n\
                 if {query.a} and {query.b} or {query.c} is 1 2 { header X-First 1 }\n\
                 if not {query.a} or not {query.b} and {query.c} { header X-Second 1 }\n\
                 if {query.d} ~ ^(x+)$ or {query.d} ~ ^y(.*)$ { respond 201 \"found {1}\" }\n\
                 /in/* {\nif {path} is /in/a /in/b or {query.c} { header X-In 1 }\n}";
    let server = Server::answering(lines, None);
    for query in 0..8 {
        let (a, b, c) = (query & 1 > 0, query & 2 > 0, query & 4 > 0);
        let answer = ask(&server, &format!("/in/a?a={}&b={}&c={}", u8::from(a), u8::from(b), u8::from(c)), "");
        let is_there = |name: &str| !all(&answer, name).is_empty();
        assert_eq!([is_there("x-first"), is_there("x-second"), is_there("x-in")], [a && b || c, !a || !b && c, true], "{query}");
    }
    assert_eq!(all(&ask(&server, "/in/c", ""), "x-in"), [""; 0]);
    assert_eq!(all(&ask(&server, "/in/c?c=1", ""), "x-in"), ["1"]);
    has(&ask(&server, "/?d=xx", ""), &["HTTP/1.1 201 ", "\r\n\r\nfound xx"]);
    has(&ask(&server, "/?d=yes", ""), &["HTTP/1.1 201 ", "\r\n\r\nfound es"]);
    has(&ask(&server, "/?d=no", ""), &["HTTP/1.1 200 ", "\r\n\r\nnone"]);
}

#[test]
fn an_address_can_be_in_a_network() {
    let lines = "respond 200 {client}\ntrust 127.0.0.0/8 from X-Forwarded-For\n\
                 if {client} is 192.0.2.0/24 2001:db8::/32 198.51.100.7 { header X-In 1 }\n\
                 if {client} is not private and {peer} is private { header X-Outside 1 }\n\
                 if {header.x-own} is 10.0.0.0/8 here { header X-Own 1 }";
    let server = Server::answering(lines, None);
    for (client, is_in, is_outside) in [
        ("192.0.2.7", true, true),
        ("192.0.3.7", false, true),
        ("198.51.100.7", true, true),
        ("198.51.100.70", false, true),
        ("2001:DB8:0::5", true, true),
        ("2001:db9::5", false, true),
        ("10.1.2.3", false, false),
        ("::1", false, false),
    ] {
        let answer = ask(&server, "/", &format!("X-Forwarded-For: {client}\r\n"));
        let is_there = |name: &str| !all(&answer, name).is_empty();
        assert_eq!([is_there("x-in"), is_there("x-outside")], [is_in, is_outside], "{client}");
    }
    for (own, wanted) in [("10.200.0.1", true), ("11.0.0.1", false), ("here", true), ("10.0.0.0/8", false), ("", false)] {
        assert_eq!(!all(&ask(&server, "/", &format!("X-Own: {own}\r\n")), "x-own").is_empty(), wanted, "{own}");
    }
}

#[test]
fn a_conditional_answer_obeys_the_access_rules_and_the_limit() {
    let lines = "respond 200 ordinary\n\
                 /members/* {\ndeny all\nerrors 403 /closed\n\
                 if {query.go} { redirect 302 /next }\n\
                 rewrite ^/members/old$ /next 301\n\
                 if {method} is GET { respond 200 private }\n}\n\
                 /closed respond 200 closed\n\
                 /custom {\ndeny all\nerrors 403 as page /closed\nif {method} is GET { respond 200 private }\n}\n\
                 /limited {\nlimit 1/h per client burst 0\nif {method} is GET { respond 201 first }\n}";
    let server = Server::answering(lines, None);
    for target in ["/members/new", "/members/new?go=1", "/members/old"] {
        assert_eq!(server.get(target), (403, b"closed".to_vec()), "{target}");
    }
    assert_eq!(server.get("/custom"), (200, b"closed".to_vec()));
    assert_eq!(server.get("/limited"), (201, b"first".to_vec()));
    assert_eq!(server.get("/limited").0, 429);
}

#[test]
fn a_limit_in_several_cases_is_one_limit() {
    let lines = "respond 200 ok\nlimit 3/h per client burst 2\nif {query.a} { header X-A 1 }\nif {query.b} {\nheader X-B 1\n}\n\
                 /b/* {\nlimit none\nif {query.few} {\nlimit 3/h per client burst 1\nif {query.a} { header X-In 1 }\n}\n}";
    let server = Server::answering(lines, None);
    let say = |target: &str| ask(&server, target, "")[9..12].parse::<u16>().unwrap();
    assert_eq!(["/", "/?a=1", "/?a=1&b=1", "/?b=1", "/?a=1"].map(say), [200, 200, 200, 429, 429]);
    assert_eq!(["/b/?few=1", "/b/?a=1", "/b/?few=1&a=1", "/b/?few=1&b=1", "/b/"].map(say), [200, 200, 200, 429, 200]);
}

#[test]
fn a_condition_says_whom_to_believe_about_the_visitor() {
    let lines = "respond 200 {client}\nif {header.x-front} is known { trust 127.0.0.0/8 from X-Forwarded-For }\n\
                 if {client} is 192.0.2.7 { header X-Late 1 }\n\
                 /in/* {\nallow 192.0.2.0/24\n}\n/own/* {\ntrust 10.0.0.0/8 from X-Forwarded-For\n}";
    let server = Server::answering(lines, None);
    let say = |target: &str, front: &str| ask(&server, target, &format!("X-Forwarded-For: 192.0.2.7\r\nX-Front: {front}\r\n"));
    has(&say("/", "known"), &["HTTP/1.1 200 ", "\r\nX-Late: 1\r\n", "\r\n\r\n192.0.2.7"]);
    has(&say("/", "other"), &["HTTP/1.1 200 ", "\r\n\r\n127.0.0.1"]);
    has(&say("/in/x", "known"), &["HTTP/1.1 200 ", "\r\nX-Late: 1\r\n", "\r\n\r\n192.0.2.7"]);
    has(&say("/in/x", "other"), &["HTTP/1.1 403 "]);
    // The block believes others, and those do not hold for its neighbours.
    has(&say("/own/x", "known"), &["HTTP/1.1 200 ", "\r\n\r\n127.0.0.1"]);
}

#[test]
fn whoever_is_asked_beside_a_request_is_in_the_same_case() {
    let application = Application::start();
    let to = application.address;
    let lines = format!(
        "app http://{to}\nif {{query.a}} {{ app-header X-Case a }}\n\
         /x/* {{\nask /check\ncopy /copy\n}}\n/check {{ app http://{to}/status/200 }}\n/copy {{ app http://{to}/status/204 }}"
    );
    let server = Server::answering(&lines, None);
    has(&ask(&server, "/x/1?a=1", ""), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/x/2", ""), &["HTTP/1.1 200 "]);
    for path in ["/status/200", "/status/204"] {
        let heads = || application.seen.lock().unwrap().iter().filter(|head| head.contains(path)).cloned().collect::<Vec<_>>();
        while heads().len() < 2 {
            std::thread::yield_now();
        }
        assert_eq!(heads().iter().filter(|head| head.contains("\r\nX-Case: a\r\n")).count(), 1, "{:?}", heads());
    }
}

/// In a file of nginx, the last condition of a location that is met takes the place of the location, also one that only has steps.
#[test]
fn files_of_nginx_keep_the_rules_of_nginx() {
    let application = Application::start();
    let to = application.address;
    let config = format!(
        "events {{}}\nhttp {{ server {{\nlisten 127.0.0.1:0;\nproxy_set_header Host $host;\n\
         if ($arg_s) {{ set $s \"of the server\"; }}\n\
         location / {{ add_header X-Out 1; if ($arg_a) {{ add_header X-A 1; }} if ($arg_b) {{ set $x 1; }} proxy_pass http://{to}/head/out/; }}\n\
         location /in/ {{ if ($arg_a) {{ add_header X-A 1; }} if ($arg_b) {{ add_header X-B 1; }} proxy_pass http://{to}/head/in/; }}\n\
         location /two/ {{ add_header X-Out 1; if ($arg_a) {{ add_header X-A 1; }} location /two/in/ {{ return 200 \"$s\"; }} return 200 two; }}\n\
         location /moved {{ deny all; if ($arg_go) {{ return 302 /next; }} }}\n\
         location ~ ^/part/(.*)$ {{ if ($uri ~ part) {{ add_header X-A 1; }} return 200 \"<$1>\"; }}\n}} }}"
    );
    let server = Server::with(&config, &[]);
    let seen = |target: &str| {
        let answer = ask(&server, target, "");
        let there = ["X-Out", "X-A", "X-B"].map(|name| if all(&answer, name).is_empty() { "" } else { name });
        (there.join(" "), answer.split("\r\n\r\n").nth(1).unwrap().to_owned())
    };
    assert_eq!(["/x", "/x?a=1", "/x?a=1&b=1", "/x?b=1"].map(|target| seen(target).0), ["X-Out  ", " X-A ", "X-Out  ", "X-Out  "]);
    assert!(seen("/x?a=1&b=1").1.starts_with("GET /head/out/x?a=1&b=1 HTTP/1.1\r\n"));
    assert_eq!(["/in/x", "/in/x?a=1", "/in/x?a=1&b=1"].map(|target| seen(target).0), ["  ", " X-A ", "  X-B"]);
    assert!(seen("/in/x?a=1&b=1").1.starts_with("GET /head/in/x?a=1&b=1 HTTP/1.1\r\n"));
    assert_eq!(seen("/two/in/x?a=1&s=1"), ("X-Out  ".to_owned(), "of the server".to_owned()));
    // The pattern of the condition was the last one, and it has found no parts.
    assert_eq!(seen("/part/x").1, "<>");
    has(&ask(&server, "/moved?go=1", ""), &["HTTP/1.1 302 "]);
}

#[test]
fn a_pattern_without_groups_leaves_those_of_the_path() {
    let lines = "~ ^/u/(.*)$ {\nif {path} ~ x and {method} is GET { header X-X \"{1}\" }\nif {path} ~ (y) { set {found} \"{1}\" }\n\
                 respond 200 \"<{1}><{found}>\"\n}";
    let server = Server::answering(lines, None);
    has(&ask(&server, "/u/ax", ""), &["\r\nX-X: ax\r\n", "\r\n\r\n<ax><>"]);
    has(&ask(&server, "/u/ay", ""), &["\r\n\r\n<y><y>"]);
}

/// Pictures that only some pages may show.
#[test]
fn a_page_shows_pictures_only_where_it_may() {
    let server = Server::with(
        "events {}\nhttp { server {\nlisten 127.0.0.1:0;\nserver_name example.org;\n\
         location ~ ^/pic/(.*)$ {\n\
         valid_referers none blocked server_names *.friend.test shop.test/show/ ~search\\. ~^www\\.exact\\.test/(a|b)$|^other\\.test;\n\
         if ($invalid_referer) { return 403; }\nreturn 200 \"$1\";\n}\n\
         location /strict/ { valid_referers server_names; if ($invalid_referer) { return 403; } return 200 strict; }\n} }",
        &[],
    );
    let say = |target: &str, page: &str| ask(&server, target, page).split("\r\n\r\n").nth(1).unwrap().to_owned();
    assert_eq!(say("/pic/a.png", ""), "a.png");
    assert_eq!(say("/strict/", "Referer: https://example.org/\r\n"), "strict");
    assert!(say("/strict/", "").contains("403"));
    let may = [
        "XXXXXXXX",
        "https://example.org/a",
        "HTTP://Example.org:8080",
        "https://a.friend.test:8443/x?y",
        "http://shop.test:81/show/7",
        "https://www.search.example/?q=1",
        "https://www.exact.test/b",
        "https://other.test.example/",
    ];
    for page in may {
        assert_eq!(say("/pic/a.png", &format!("Referer: {page}\r\n")), "a.png", "{page}");
    }
    let may_not = [
        "https://example.org.evil.test/",
        "https://evil.test/https://example.org/",
        "https://friend.test/",
        "https://a.friend.test.evil.test/",
        "http://shop.test/other/",
        "https://www.exact.test/ab",
        "https://evil.test/www.exact.test/b",
        "https://not.other.test/",
    ];
    for page in may_not {
        assert!(say("/pic/a.png", &format!("Referer: {page}\r\n")).contains("403"), "{page}");
    }
}

/// What a stranger gets, and what bob gets with his password.
fn both(server: &Server, target: &str) -> [(u16, String); 2] {
    ["Accept: */*\r\n".to_owned(), format!("Authorization: {}\r\n", basic("bob:bobs"))].map(|line| {
        let (status, body) = parts(ask(server, target, &line).as_bytes());
        (status, if status == 200 { String::from_utf8(body).unwrap() } else { String::new() })
    })
}

/// Checks the status that a stranger gets, and the one of bob, who gets this text with a 200.
#[track_caller]
fn gets(server: &Server, target: &str, stranger: u16, bob: u16, text: &str) {
    let [first, second] = both(server, target);
    let text = |status: u16| if status == 200 { text.to_owned() } else { String::new() };
    assert_eq!((first, second), ((stranger, text(stranger)), (bob, text(bob))), "{target}");
}

const PLACES: [(&str, &str); 9] = [
    ("users", USERS),
    ("www/open.txt", "open"),
    ("www/index.html", "index"),
    ("www/secret.html", "secret"),
    ("www/moved.html", "moved"),
    ("www/a/s.txt", "a"),
    ("www/shut/s.txt", "shut"),
    ("www/gone/s.txt", "gone"),
    ("www/store/s.txt", "store"),
];

#[test]
fn no_way_inside_leads_around_a_condition() {
    let origin = Origin::new(|head, _, stream| match target(head).strip_prefix("/app") {
        Some(path) => reply(stream, 200, &format!("X-Accel-Redirect: {path}\r\n"), b""),
        None => reply(stream, 200, "", target(head).as_bytes()),
    });
    let lines = format!(
        "listen 127.0.0.1:0\nrules off\nfiles www
if {{path}} ~ ^/a/ {{ login ./users }}
if {{path}} ~ ^/shut/ {{ deny all }}
if {{path}} ~ ^/gone/ {{ respond 403 }}
if {{path}} ~ [.]html$ {{ login ./users }}
if {{path}} ~ ^/private/ {{ login ./users }}
if {{path}} ~ ^/(few)/ {{
  limit 1/h per client burst 0
  header X-Few {{1}}
}}
/v1/* rewrite ^/v1/(.*)$ /{{1}}
/try/* try /none /a/s.txt 404
/else/* try /none /shut/s.txt
/last/* try /none /gone/s.txt
/error/* errors 404 /a/s.txt
/page/* errors 404 /gone/s.txt
/any/* errors 404 /{{query.page}}
/app/* app {to}
/own/* {{
  rewrite ^/own/(.*)$ /{{1}} stop
  app {to}
}}
/private/* rewrite ^/private/(.*)$ /store/{{1}}
/store/* internal
/set/* {{
  set {{word}} kept
  rewrite ^/set/(.*)$ /few/{{1}}
}}
/few/* respond 200 \"{{word}} {{1}}\"",
        to = origin.address
    );
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &PLACES);
    for (target, stranger, bob, text) in [
        ("/open.txt", 200, 200, "open"),
        ("/v1/open.txt", 200, 200, "open"),
        ("/a/s.txt", 401, 200, "a"),
        ("/v1/a/s.txt", 401, 200, "a"),
        ("/v1/v1/a/s.txt", 401, 200, "a"),
        ("/shut/s.txt", 403, 403, ""),
        ("/v1/shut/s.txt", 403, 403, ""),
        ("/gone/s.txt", 403, 403, ""),
        ("/v1/gone/s.txt", 403, 403, ""),
        ("/try/x", 401, 200, "a"),
        ("/else/x", 403, 403, ""),
        ("/last/x", 403, 403, ""),
        // The page of a folder is as closed as at its own address.
        ("/index.html", 401, 200, "index"),
        ("/", 401, 200, "index"),
        ("/v1/", 401, 200, "index"),
        ("/v1/secret.html", 401, 200, "secret"),
        // What an application names.
        ("/app/open.txt", 200, 200, "open"),
        ("/app/a/s.txt", 401, 200, "a"),
        ("/app/shut/s.txt", 403, 403, ""),
        ("/app/gone/s.txt", 403, 403, ""),
        // Whatever the first address asks for counts to the end, also where nobody gets from outside.
        ("/private/s.txt", 401, 200, "store"),
        ("/v1/private/s.txt", 401, 200, "store"),
        ("/store/s.txt", 404, 404, ""),
        // Such a path is only for the application of this block.
        ("/own/a/s.txt", 200, 200, "/a/s.txt"),
    ] {
        gets(&server, target, stranger, bob, text);
    }
    // A page for an error whose name the configuration says is shown, but its password counts. A visitor chooses none.
    let status = |target: &str, more: &str| {
        let (status, body) = parts(ask(&server, target, more).as_bytes());
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    assert_eq!(status("/page/x", ""), (404, "gone".to_owned()));
    assert_eq!(status("/error/x", "").0, 401);
    assert_eq!(status("/error/x", &format!("Authorization: {}\r\n", basic("bob:bobs"))), (404, "a".to_owned()));
    assert_eq!(status("/any/x?page=open.txt", ""), (404, "open".to_owned()));
    let (number, text) = status("/any/x?page=gone/s.txt", "");
    assert!(number == 404 && text.contains("404"), "{number} {text}");
    assert_eq!(status("/any/x?page=a/s.txt", "").0, 401);
    // Values stay as they were, and what else a condition says goes by the address that was asked for. Its limit counts.
    let answer = ask(&server, "/set/one", "");
    has(&answer, &["HTTP/1.1 200 ", "\r\n\r\nkept one"]);
    assert!(all(&answer, "x-few").is_empty(), "{answer}");
    has(&ask(&server, "/set/two", ""), &["HTTP/1.1 429 "]);
}

/// The steps of a site are done in the order of the file. What a path asks for counts in any order.
#[test]
fn a_site_that_changes_a_path_goes_by_the_new_one_as_well() {
    let lines = "listen 127.0.0.1:0\nrules off\nfiles www
if {path} ~ ^/a/ { login ./users }
if {path} ~ ^/shut/ { deny all }
if {path} ~ ^/gone/ { respond 403 }
if {path} ~ ^/old/store/ { login ./users }
rewrite ^/old/(.*)$ /{1}
/store/* internal";
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &PLACES);
    let in_order = Server::with(&format!("example.org {{\n{}\n}}\n", lines.replace(" /{1}", " /{1} go-on")), &PLACES);
    for (target, stranger, bob, text) in [
        ("/old/open.txt", 200, 200, "open"),
        ("/old/a/s.txt", 401, 200, "a"),
        ("/old/shut/s.txt", 403, 403, ""),
        ("/gone/s.txt", 403, 403, ""),
        ("/old/gone/s.txt", 200, 200, "gone"),
        ("/old/store/s.txt", 401, 200, "store"),
    ] {
        gets(&server, target, stranger, bob, text);
    }
    // Whoever writes this word wants every line to see the path as it is there.
    gets(&in_order, "/old/a/s.txt", 200, 200, "a");
    gets(&in_order, "/old/store/s.txt", 401, 200, "store");
}

/// A block that sends its requests on asks those who come to it first, as it does with "try".
#[test]
fn a_rewrite_leaves_no_rule_behind() {
    let lines = "respond 200 {path}\n/in/* { respond 200 \"in {path}\" }\n\
         /login/* {\nlogin ./users Staff\nrewrite ^/login/(.*) /in/{1}\n}\n\
         /deny/* {\ndeny all\nrewrite ^/deny/(.*) /in/{1}\n}\n\
         /limit/* {\nlimit 1/h per client burst 0\nrewrite ^/limit/(.*) /in/{1}\n}\n\
         /internal/* {\ninternal\nrewrite ^/internal/(.*) /in/{1}\n}\n\
         /if/* {\nif {path} is not /if/open { deny all }\nrewrite ^/if/(.*) /in/{1}\n}\n\
         /way/* rewrite ^/way/(.*) /deny/{1}\n/way/shut/* login ./users Staff\n\
         /method/* {\nif {method} is DELETE { deny all }\nrewrite ^/method/(.*) /in/{1}\n}\n\
         /open/* rewrite ^/open/(.*) /in/{1}\n/try/* { try /none @named }\n\
         @named {\nlogin ./users Staff\nrewrite ^/try/(.*) /in/{1}\n}";
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[("users", USERS)]);
    let bob = format!("Authorization: {}\r\n", basic("bob:bobs"));
    let say = |target: &str, more: &str| does(&server, "GET", target, more);
    for target in ["/login/a", "/try/a"] {
        assert_eq!(say(target, "").0, 401, "{target}");
        let (status, answer) = say(target, &bob);
        assert!(status == 200 && answer.ends_with("in /in/a"), "{target}: {answer}");
    }
    assert_eq!(["/deny/a", "/way/a", "/if/a"].map(|target| say(target, "").0), [403; 3]);
    assert_eq!(["/way/shut/a", "/internal/a"].map(|target| say(target, "").0), [401, 404]);
    assert_eq!(["/open/a", "/if/open", "/limit/a", "/limit/a"].map(|target| say(target, "").0), [200, 200, 200, 429]);
    let delete = "X-HTTP-Method-Override: DELETE\r\n";
    assert_eq!([say("/method/a", ""), say("/method/a", delete)].map(|(status, _)| status), [200, 403]);
}

/// What the whole site asks for is up to the path that the request gets to, so that a part of it may be open.
#[test]
fn a_rewrite_may_lead_to_an_open_part_of_a_closed_site() {
    let lines = "login ./users Staff\nrespond 200 {path}\n/old/* rewrite ^/old/(.*) /public/{1}\n/public/* login off";
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[("users", USERS)]);
    assert_eq!(["/old/a", "/public/a", "/a"].map(|target| does(&server, "GET", target, "").0), [200, 200, 401]);
}

/// A file that `try` finds under another path is as closed as at its own address.
#[test]
fn a_file_with_another_name_keeps_its_rules() {
    let lines = "listen 127.0.0.1:0\nrules off\nfiles www\ntry {path} {path}.html {path}.pdf 404
/secret.html login ./users
/gone.html respond 403
/moved.html respond 301 /moved
/folder/* try /a/s.txt 404
/a/* deny all
/in/* try /store/s.txt 404
/store/* internal
/b/* {
  if {path} ~ [.]html$ { login ./users }
}
*.pdf limit 1/h per client burst 0";
    let more = [("www/gone.html", "gone"), ("www/paper.pdf", "paper"), ("www/b/index.html", "b"), ("www/b/x.html", "x")];
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[&PLACES[..], &more].concat());
    for (target, stranger, bob, text) in [
        ("/secret.html", 401, 200, "secret"),
        ("/secret", 401, 200, "secret"),
        ("/gone", 403, 403, ""),
        ("/moved.html", 301, 301, ""),
        ("/moved", 200, 200, "moved"),
        ("/folder/x", 403, 403, ""),
        ("/in/x", 200, 200, "store"),
        ("/b/x", 401, 200, "x"),
        ("/b/", 401, 200, "b"),
    ] {
        gets(&server, target, stranger, bob, text);
    }
    assert_eq!([server.get("/paper").0, server.get("/paper").0, server.get("/paper.pdf").0], [200, 429, 429]);
}

/// nginx goes through the lines of a server again if a request is sent on inside, but not after a "rewrite" in a location.
/// Asks with a method, and says what comes back.
fn does(server: &Server, method: &str, target: &str, more: &str) -> (u16, String) {
    let head = format!("{method} {target} HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n{more}\r\n");
    let answer = String::from_utf8_lossy(&server.send(&head)).into_owned();
    (answer[9..12].parse().unwrap(), answer)
}

/// Some applications carry out the method that a header or the query names, and not the one that the request begins with.
#[test]
fn a_rule_for_a_method_holds_for_one_that_the_request_names() {
    let application = Application::start();
    let app = format!("app http://{}/head{{uri}}", application.address);
    let config = format!(
        "map {{kind}} from {{method}} {{\nGET reads\nHEAD reads\nelse writes\n}}\nmap {{who}} from {{method}} {{\nPOST {{client}}\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules off\n{app}\napp-underscore on\n\
         /few/* {{ except GET, POST {{ deny all }} }}\n\
         /if/* {{ if {{method}} is DELETE {{ deny all }} }}\n\
         /line/* {{ if {{request}} ~ ^DELETE {{ respond 403 }} }}\n\
         /map/* {{ if {{kind}} is writes {{ deny all }} }}\n\
         /set/* {{\nset {{what}} \"a {{method}}\"\nif {{what}} is \"a DELETE\" {{ deny all }}\n}}\n\
         /login/* {{ if {{method}} is not GET HEAD {{ login ./users Staff }} }}\n\
         /limit/* {{ if {{method}} is POST {{ limit 1/h per client burst 0 }} }}\n\
         /key/* {{ limit 1/h per {{who}} burst 0 }}\n\
         /try/* {{\nfiles www\ntry {{path}} @app\n}}\n\
         @app {{\n{app}\nif {{method}} is DELETE {{ deny all }}\n}}\n}}\n"
    );
    let server = Server::with(&config, &[("users", USERS), ("www/other", "text")]);
    let say = |method: &str, target: &str, more: &str| does(&server, method, target, more).0;
    // Whatever carries the name, and however it is written.
    for name in ["X-HTTP-Method-Override", "x-http-method", "X-Method-Override", "X_HTTP_Method_Override"] {
        for value in ["DELETE", "delete", " Delete "] {
            let more = format!("{name}: {value}\r\n");
            assert_eq!(["GET", "POST"].map(|method| say(method, "/few/a", &more)), [403; 2], "{more}");
        }
        assert_eq!(["GET", "POST"].map(|method| say(method, "/few/a", &format!("{name}: POST\r\n"))), [200; 2], "{name}");
    }
    let delete = "X-HTTP-Method-Override: DELETE\r\n";
    for query in ["_method=DELETE", "a=1&%5fmethod=%44elete", ".method=DELETE", "+_method=DELETE", "a;_method=DELETE"] {
        assert_eq!(say("POST", &format!("/few/a?{query}"), ""), 403, "{query}");
    }
    for query in ["method=DELETE", "x_method=DELETE", "_method", "_method=", "_method=get"] {
        assert_eq!(say("POST", &format!("/few/a?{query}"), ""), 200, "{query}");
    }
    // Every kind of rule that goes by the method.
    for block in ["few", "if", "line", "map", "set", "try"] {
        let target = format!("/{block}/a");
        let seen = [say("GET", &target, ""), say("DELETE", &target, ""), say("GET", &target, delete)];
        assert_eq!(seen, [200, 403, 403], "{block}");
    }
    let post = "X-HTTP-Method-Override: POST\r\n";
    let bob = format!("{post}Authorization: {}\r\n", basic("bob:bobs"));
    assert_eq!([say("GET", "/login/a", ""), say("GET", "/login/a", post), say("GET", "/login/a", &bob)], [200, 401, 200]);
    for block in ["limit", "key"] {
        let target = format!("/{block}/a");
        let seen = [say("GET", &target, ""), say("GET", &target, post), say("GET", &target, post), say("POST", &target, "")];
        assert_eq!(seen, [200, 200, 429, 429], "{block}");
    }
    // Nobody can say which one of two an application goes by.
    assert_eq!(say("POST", "/few/a", "X-HTTP-Method: GET\r\nX-HTTP-Method-Override: DELETE\r\n"), 400);
    assert_eq!(say("POST", "/if/a", "X-HTTP-Method: GET, DELETE\r\n"), 400);
    assert_eq!(say("POST", "/few/a", "X-HTTP-Method: GET\r\nX-HTTP-Method-Override: get\r\n"), 200);
}

/// Without rules by the method, nobody has to know. But a cache on the way would keep what the application says to another method.
#[test]
fn a_method_that_the_request_names_goes_to_the_application() {
    let application = Application::start();
    let server = Server::answering(&format!("app http://{}/head{{uri}}", application.address), None);
    let more = "X-HTTP-Method: GET\r\nX-HTTP-Method-Override: DELETE\r\n";
    for (method, is_private) in [("GET", true), ("POST", false)] {
        let (status, answer) = does(&server, method, "/a?_method=PUT", more);
        assert_eq!(status, 200);
        assert!(answer.to_ascii_lowercase().contains("x-http-method-override: delete\r\n"), "{answer}");
        assert_eq!(all(&answer, "cache-control"), if is_private { &["private"][..] } else { &[] }, "{answer}");
    }
    assert!(all(&does(&server, "GET", "/a?_method=PUT", "").1, "cache-control").is_empty());
    // A file that the application has answered with is no different.
    let site = format!("/says/* app {}\n/files/* {{ internal; files files }}", application.address);
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{site}\n}}\n"), &[("files/a.txt", "a file")]);
    for (more, private) in [(more, &["private"][..]), ("", &[])] {
        let (status, answer) = does(&server, "GET", "/says/200?X-Accel-Redirect:%20/files/a.txt", more);
        assert!(status == 200 && answer.ends_with("a file"), "{answer}");
        assert_eq!(all(&answer, "cache-control"), private, "{answer}");
    }
}

/// With nginx, such a rule goes by the first line only, and the editor of WordPress saves with POST and names PUT.
#[test]
fn files_of_nginx_let_a_post_name_another_method() {
    let application = Application::start();
    let to = application.address;
    let config = format!(
        "events {{}}\nhttp {{\nmap $request_method $who {{ default \"\"; POST $binary_remote_addr; }}\nlimit_req_zone $who zone=posts:1m rate=1r/m;\n\
         server {{\nlisten 127.0.0.1:0;\n\
         location /few/ {{ limit_except GET POST {{ deny all; }} proxy_pass http://{to}/head/; }}\n\
         location /if/ {{ if ($request_method !~ ^(GET|HEAD|POST)$) {{ return 405; }} proxy_pass http://{to}/head/; }}\n\
         location /key/ {{ limit_req zone=posts; proxy_pass http://{to}/head/; }}\n}} }}"
    );
    let server = Server::with(&config, &[]);
    let say = |method: &str, target: &str, named: &str| does(&server, method, target, &format!("X-HTTP-Method-Override: {named}\r\n")).0;
    for (target, refused) in [("/few/a", 403), ("/if/a", 405)] {
        assert_eq!([say("PUT", target, "PUT"), say("POST", target, "PUT"), say("GET", target, "PUT")], [refused, 200, refused], "{target}");
        assert_eq!([say("GET", target, "POST"), say("GET", target, "")], [200; 2], "{target}");
    }
    assert_eq!([say("GET", "/key/a", ""), say("GET", "/key/a", "POST"), say("GET", "/key/a", "POST")], [200, 200, 503]);
}

/// Whoever comes from nginx may leave out the space between the sign of a pattern and the pattern.
#[test]
fn a_pattern_needs_no_space() {
    let paths = ["/private/a", "/quoted/a", "/b/any", "/old/a", "/open/a", "/x/private/a"];
    let names = paths.map(|path| format!("www{path}"));
    let files = names.each_ref().map(|name| (&**name, "text"));
    let answers = |lines: &str| {
        let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{lines}\n}}\n"), &files);
        paths.map(|path| server.get(path).0)
    };
    assert_eq!(answers("~^/private/ deny all\n\"~ ^/quoted/\" deny all\n~/any deny all"), [403, 403, 403, 200, 200, 200]);
    assert_eq!(answers("~*^/Old/ deny all"), [200, 200, 200, 403, 200, 200]);
}

#[test]
fn files_of_nginx_look_at_their_conditions_again() {
    let origin = Origin::new(|head, _, stream| {
        reply(stream, 200, &format!("X-Accel-Redirect: {}\r\n", target(head).strip_prefix("/app").unwrap()), b"");
    });
    let config = format!(
        "events {{}}\nhttp {{ server {{ listen 127.0.0.1:0; root www;
        if ($uri ~ ^/a/) {{ return 403; }}
        if ($uri ~ [.]html$) {{ return 403; }}
        error_page 404 /a/s.txt;
        location /try/ {{ try_files /none /a/s.txt; }}
        location /here/ {{ try_files /a/s.txt =404; }}
        location /v1/ {{ rewrite ^/v1/(.*)$ /$1 last; }}
        location /app/ {{ proxy_pass http://{}; }}
        location /any/ {{ error_page 404 /$arg_page; }}
        }} }}",
        origin.address
    );
    let server = Server::with(&config, &PLACES);
    let get = |target: &str| {
        let (status, body) = server.get(target);
        (status, if body.len() < 9 { String::from_utf8(body).unwrap() } else { String::new() })
    };
    let refused = (403, String::new());
    for target in ["/a/s.txt", "/", "/index.html", "/try/x", "/app/a/s.txt"] {
        assert_eq!(get(target), refused, "{target}");
    }
    let found = |status: u16, text: &str| (status, text.to_owned());
    // The first error stays.
    assert_eq!(get("/any/x?page=a/s.txt"), found(404, ""));
    assert_eq!(get("/open.txt"), found(200, "open"));
    assert_eq!(get("/app/open.txt"), found(200, "open"));
    // It sends the file by the rules of the location that has found it.
    assert_eq!(get("/here/x"), found(200, "a"));
    assert_eq!(get("/v1/a/s.txt"), found(200, "a"));
    // Nobody but the configuration names this page.
    assert_eq!(get("/none"), found(404, "a"));
    assert_eq!(get("/any/x?page=open.txt"), found(404, "open"));
}

/// What the lines of a site say, of a block, or of a condition.
#[derive(Clone, Copy)]
enum Said {
    /// Takes the place of an older line for the same header.
    Header(usize, usize),
    More(usize),
    App(usize),
    /// Whether it lets in or keeps out, and whether it means this visitor.
    Access(bool, bool),
    Set(usize, usize),
}

enum Asked {
    Query(usize),
    Is(usize, usize),
}

/// The conditions that are asked together, each with whether it has to hold. The last branch may have none.
type Branch = (Vec<(bool, Asked)>, Lines);

enum Part {
    Said(Said),
    Chain(Vec<Branch>),
    /// It may stand behind the block around it as well, because its path is longer.
    Block(bool, Lines),
}

#[derive(Default)]
struct Lines(Vec<Part>);

/// What holds for a request.
#[derive(Clone, Default)]
struct Holds {
    headers: [usize; 2],
    more: Vec<usize>,
    app: usize,
    access: Vec<(bool, bool)>,
    values: [usize; 2],
}

const QUERIES: usize = 5;

impl Lines {
    fn new(random: &mut Random, depth: usize, is_condition: bool) -> Self {
        let mut lines = Self::default();
        for _ in 0..1 + random.below(4) {
            let part = match random.below(if depth < 3 { 13 } else { 9 }) {
                0 | 1 => Part::Said(Said::Header(random.below(2), 1 + random.below(99))),
                2 | 3 => Part::Said(Said::More(random.below(99))),
                4 => Part::Said(Said::App(random.below(99))),
                5 => Part::Said(Said::Access(random.below(2) == 0, random.below(3) == 0)),
                6..9 => Part::Said(Said::Set(random.below(2), random.below(3))),
                9 | 10 if !is_condition => Part::Block(random.below(2) == 0, Self::new(random, depth + 1, false)),
                _ => {
                    let mut branches: Vec<Branch> = Vec::new();
                    for _ in 0..1 + random.below(3) {
                        let tests = (0..1 + random.below(2)).map(|_| {
                            let asked = match random.below(2) {
                                0 => Asked::Query(random.below(QUERIES)),
                                _ => Asked::Is(random.below(2), random.below(3)),
                            };
                            (random.below(3) > 0, asked)
                        });
                        branches.push((tests.collect(), Self::new(random, depth + 1, true)));
                    }
                    if random.below(2) == 0 {
                        branches.push((Vec::new(), Self::new(random, depth + 1, true)));
                    }
                    Part::Chain(branches)
                }
            };
            // Only one can answer.
            if !matches!(part, Part::Said(Said::App(_))) || !lines.has_app() {
                lines.0.push(part);
            }
        }
        lines
    }

    fn has_app(&self) -> bool {
        self.0.iter().any(|part| matches!(part, Part::Said(Said::App(_))))
    }

    fn write(&self, path: &str, to: &str, out: &mut String) {
        let mut behind = String::new();
        for (number, part) in self.0.iter().enumerate() {
            match part {
                Part::Said(Said::Header(name, value)) => writeln!(out, "header X-{name} {value}"),
                Part::Said(Said::More(value)) => writeln!(out, "header +X-More {value}"),
                Part::Said(Said::App(number)) => writeln!(out, "app {to}/head/{number}{{uri}}"),
                Part::Said(Said::Access(lets_in, is_visitor)) => {
                    let nets = if *is_visitor { "127.0.0.0/8" } else { "10.0.0.0/8" };
                    writeln!(out, "{} {nets}", if *lets_in { "allow" } else { "deny" })
                }
                Part::Said(Said::Set(name, value)) => writeln!(out, "set {{v{name}}} {value}"),
                Part::Chain(branches) => {
                    for (at, (tests, lines)) in branches.iter().enumerate() {
                        let tests = tests.iter().map(|(is_so, asked)| match asked {
                            Asked::Query(name) => format!("{}{{query.q{name}}}", if *is_so { "" } else { "not " }),
                            Asked::Is(name, value) => format!("{{v{name}}} is {}{value}", if *is_so { "" } else { "not " }),
                        });
                        let tests = tests.collect::<Vec<_>>().join(" and ");
                        let word = if at > 0 { "else " } else { "" };
                        let _ = writeln!(out, "{word}{}{tests} {{", if tests.is_empty() { "" } else { "if " });
                        lines.write(path, to, out);
                        out.push_str("}\n");
                    }
                    Ok(())
                }
                Part::Block(is_behind, lines) => {
                    let path = format!("{path}/{number}");
                    let mut block = format!("{path}/* {{\n");
                    lines.write(&path, to, &mut block);
                    block.push_str("}\n");
                    if *is_behind {
                        behind.push_str(&block)
                    } else {
                        out.push_str(&block)
                    }
                    Ok(())
                }
            }
            .unwrap();
        }
        out.push_str(&behind);
    }

    /// The paths of all blocks, with the numbers of the parts that lead to them.
    fn paths(&self, from: &[usize], all: &mut Vec<Vec<usize>>) {
        all.push(from.to_vec());
        for (number, part) in self.0.iter().enumerate() {
            if let Part::Block(_, lines) = part {
                lines.paths(&[from, &[number]].concat(), all);
            }
        }
    }

    /// What holds after these lines: first what they say, then what is done and asked in its order, then what the block for the path says.
    fn hold(&self, holds: &mut Holds, queries: usize, is_condition: bool, path: &[usize]) {
        let mut own = Vec::new();
        for part in &self.0 {
            match part {
                Part::Said(Said::Header(name, value)) => holds.headers[*name] = *value,
                Part::Said(Said::More(value)) => holds.more.push(*value),
                Part::Said(Said::App(number)) => holds.app = *number,
                Part::Said(Said::Access(lets_in, is_visitor)) => own.push((*lets_in, *is_visitor)),
                _ => {}
            }
        }
        if !own.is_empty() {
            if is_condition {
                own.append(&mut holds.access);
            }
            // Where some are let in, nobody else is.
            if own.iter().any(|(lets_in, _)| *lets_in) {
                own.push((false, true));
            }
            holds.access = own;
        }
        for part in &self.0 {
            match part {
                Part::Said(Said::Set(name, value)) => holds.values[*name] = *value,
                Part::Chain(branches) => {
                    let is_met = |(is_so, asked): &(bool, Asked)| match asked {
                        Asked::Query(name) => (queries >> name & 1 == 1) == *is_so,
                        Asked::Is(name, value) => (holds.values[*name] == *value) == *is_so,
                    };
                    if let Some((_, lines)) = branches.iter().find(|(tests, _)| tests.iter().all(is_met)) {
                        lines.hold(holds, queries, true, &[]);
                    }
                }
                _ => {}
            }
        }
        if let Some((first, rest)) = path.split_first()
            && let Part::Block(_, lines) = &self.0[*first]
        {
            lines.hold(holds, queries, false, rest);
        }
    }

    /// How many cases a block has behind these lines, if it had so many before.
    fn cases(&self, before: usize, most: &mut usize) -> usize {
        let mut cases = before;
        for part in &self.0 {
            if let Part::Chain(branches) = part {
                let around = cases;
                for (_, lines) in branches {
                    let inner = lines.cases(around, most);
                    let says = |part: &Part| matches!(part, Part::Said(said) if !matches!(said, Said::Set(..)));
                    cases += if inner > around || lines.0.iter().any(says) { inner } else { 0 };
                }
            }
        }
        *most = cases.max(*most);
        for part in &self.0 {
            if let Part::Block(_, lines) = part {
                lines.cases(cases, most);
            }
        }
        cases
    }
}

/// Any lines in each other, against a model of the rule in a few lines.
#[test]
fn conditions_and_blocks_in_each_other_hold_as_the_rule_says() {
    let application = Application::start();
    let to = format!("http://{}", application.address);
    let random = &mut Random(20_261_228);
    let mut sites = Vec::new();
    let mut config = String::new();
    while sites.len() < 150 {
        let lines = Lines::new(random, 0, false);
        let mut most = 0;
        lines.cases(1, &mut most);
        if most > 256 {
            continue;
        }
        let mut site = format!("s{}.test {{\nlisten 127.0.0.1:0\nrules off\nlog off\nset {{v0}} 0\nset {{v1}} 0\n", sites.len());
        if !lines.has_app() {
            writeln!(site, "app {to}/head/0{{uri}}").unwrap();
        }
        lines.write("", &to, &mut site);
        site.push_str("}\n");
        config.push_str(&site);
        sites.push((lines, site, most));
    }
    let start = std::time::Instant::now();
    let server = Server::with(&config, &[]);
    println!("{} cases at most in a block, ready after {:?}", sites.iter().map(|(.., most)| most).max().unwrap(), start.elapsed());
    let (mut stream, mut asked, mut refused) = (server.connect(), 0, 0);
    let mut answers = BufReader::new(stream.try_clone().unwrap());
    for (number, (lines, site, _)) in sites.iter().enumerate() {
        let mut paths = Vec::new();
        lines.paths(&[], &mut paths);
        for path in paths {
            let target: String = path.iter().map(|number| format!("/{number}")).collect::<String>() + "/x";
            for queries in 0..1 << QUERIES {
                let query: Vec<String> = (0..QUERIES).filter(|name| queries >> name & 1 == 1).map(|name| format!("q{name}=1")).collect();
                let target = format!("{target}?{}", query.join("&"));
                stream.write_all(format!("GET {target} HTTP/1.1\r\nHost: s{number}.test\r\n\r\n").as_bytes()).unwrap();
                let (head, body) = next_head(&mut answers);
                let mut holds = Holds::default();
                lines.hold(&mut holds, queries, false, &path);
                let is_in = holds.access.iter().find(|(_, is_visitor)| *is_visitor).is_none_or(|(lets_in, _)| *lets_in);
                asked += 1;
                if !is_in {
                    refused += 1;
                    assert!(head.starts_with("HTTP/1.1 403 "), "{target} is not for this visitor: {head}\n{site}");
                    continue;
                }
                let one = |number: usize| if holds.headers[number] == 0 { Vec::new() } else { vec![holds.headers[number].to_string()] };
                let more: Vec<String> = holds.more.iter().map(usize::to_string).collect();
                let found = ["X-0", "X-1", "X-More"].map(|name| all(&head, name));
                assert!(head.starts_with("HTTP/1.1 200 "), "{target}: {head}\n{site}");
                assert_eq!(found, [&one(0)[..], &one(1), &more], "{target}\n{site}");
                let first = format!("GET /head/{}{target} HTTP/1.1\r\n", holds.app);
                assert!(body.starts_with(first.as_bytes()), "{target}: {}\n{site}", String::from_utf8_lossy(&body));
            }
        }
    }
    println!("{asked} requests, {refused} of them refused, after {:?}", start.elapsed());
}
