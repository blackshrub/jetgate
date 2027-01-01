//! Checks that nobody gets a page out of the cache that was made for others.
mod common;

use common::{logins::*, origin::*, *};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
};

/// Says what it was told, and what it was asked for.
fn teller(more: &'static str) -> Origin {
    Origin::new(move |head, _, stream| {
        let told = |name| field(head, name).unwrap_or("-").to_owned();
        let body = format!("role={} login={} host={} path={}", told("x-role"), told("authorization"), told("host"), target(head));
        reply(stream, 200, more, body.as_bytes());
    })
}

const PUBLIC: &str = "Cache-Control: public, max-age=600\r\n";
const ADMIN: &str = "Cookie: role=admin\r\n";

/// A site in front of it that says what the cache had to do with an answer.
fn site(origin: &Origin, lines: &str) -> Server {
    let app = origin.address;
    Server::with(
        &format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n"),
        &[],
    )
}

#[track_caller]
fn check(server: &Server, target: &str, headers: &str, status: u16, cache: &str, body: &str) {
    check_answer(&ask(server, target, headers), &format!("{target} {headers}"), status, cache, body);
}

#[track_caller]
fn check_answer(answer: &str, what: &str, status: u16, cache: &str, body: &str) {
    let has = |text: &str| answer.to_ascii_lowercase().contains(&text.to_ascii_lowercase());
    let is_right = answer.starts_with(&format!("HTTP/1.1 {status} ")) && has(&format!("x-cache: {cache}\r\n")) && has(body);
    assert!(is_right, "{what}: not {status} {cache} {body}, but\n{answer}");
}

/// What a site tells the application about some visitors, in every way there is.
const WAYS: [&str; 9] = [
    "if {cookie.role} is admin {\napp-header X-Role admin\n}",
    "/* {\nif {cookie.role} is admin {\napp-header X-Role admin\n}\n}",
    "if {cookie.role} is admin {\napp-header X-Role admin\n}\ncache-key {host}{uri}",
    // The others are told something, and an administrator is not.
    "app-header X-Role guest\nif {cookie.role} is admin {\napp-header X-Role none\n}",
    "app-header X-Role {role}",
    "app-header X-Role {role}\ncache-key {host}{uri}",
    "app-header X-Role a-{role}-b",
    "set {who} guest\nif {cookie.role} is admin {\nset {who} admin\n}\napp-header X-Role {who}",
    "set {who} {role}\napp-header X-Role {who}",
];
const ROLES: &str = "map {role} from {cookie.role} {\nadmin admin\nelse guest\n}\n";

#[test]
fn whoever_the_application_is_told_something_else_about_gets_another_page() {
    for lines in WAYS {
        let origin = teller("");
        let app = origin.address;
        let server = Server::with(
            &format!("{ROLES}example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n"),
            &[],
        );
        let role = |headers: &str| {
            let answer = ask(&server, "/fresh", headers);
            answer.split("role=").nth(1).and_then(|rest| rest.split(' ').next()).unwrap_or_default().to_owned()
        };
        let (admin, guest) = (role(ADMIN), role(""));
        assert_ne!(admin, guest, "{lines}");
        for (headers, cache, who) in [
            (ADMIN, "MISS", &admin),
            (ADMIN, "HIT", &admin),
            ("", "MISS", &guest),
            // What the visitor says without being asked for it changes nothing.
            ("Cookie: role=other\r\n", "HIT", &guest),
            (ADMIN, "HIT", &admin),
        ] {
            let answer = ask(&server, "/page", headers);
            check_answer(&answer, &format!("{lines}\n{headers}"), 200, cache, &format!("role={who} "));
        }
        assert_eq!(origin.count("/page"), 2, "{lines}");
        // Whoever takes the page out means it for all visitors.
        let purge = |more: &str| {
            let lines = format!("{lines}\ncache-purge");
            let config = format!(
                "{ROLES}example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n"
            );
            let server = Server::with(&config, &[]);
            [ADMIN, ""].iter().for_each(|headers| check(&server, "/page/a", headers, 200, "MISS", "path=/page/a"));
            let raw = format!("PURGE /page/{more} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
            let answer = String::from_utf8(server.send(&raw)).unwrap();
            assert!(answer.ends_with("2 pages were taken out of the cache.\n"), "{lines}\n{answer}");
            [ADMIN, ""].iter().for_each(|headers| check(&server, "/page/a", headers, 200, "MISS", "path=/page/a"));
        };
        purge("a");
        purge("*");
    }
}

#[test]
fn visitors_share_a_page_if_the_configuration_makes_no_difference() {
    let origin = teller("");
    let lines = "app-header X-Client {client}\napp-header X-Id {id}\napp-header X-Role fixed\napp-header Connection {up}\n\
                 if {header.x-robot} is yes {\nheader X-Robots no\n}";
    let app = origin.address;
    let server = Server::with(
        &format!(
            "map {{up}} from {{header.x-up}} {{\n\"\" close\nelse keep-alive\n}}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n\
             header X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n"
        ),
        &[],
    );
    check(&server, "/page", "", 200, "MISS", "role=fixed ");
    for headers in ["Cookie: role=admin\r\n", "X-Up: 1\r\n", "X-Robot: yes\r\n", "X-Role: admin\r\n"] {
        check(&server, "/page", headers, 200, "HIT", "role=fixed ");
    }
    assert_eq!(origin.count("/page"), 1);
}

/// `Vary` names a header as the application has got it, whatever the visitor has sent.
#[test]
fn vary_means_the_headers_that_the_application_gets() {
    let origin = teller("Vary: X-Role\r\nCache-Control: public, max-age=600\r\n");
    let server = site(&origin, "app-header X-Role {cookie.role}\n/plain/* app-header default\n/fixed/* app-header X-Role all");
    for (headers, cache, who) in [
        (ADMIN, "MISS", "admin"),
        (ADMIN, "HIT", "admin"),
        ("", "MISS", "-"),
        ("Cookie: role=guest\r\n", "MISS", "guest"),
        // The application does not hear this one.
        ("Cookie: role=guest\r\nX-Role: admin\r\n", "HIT", "guest"),
        (ADMIN, "HIT", "admin"),
    ] {
        check(&server, "/page", headers, 200, cache, &format!("role={who} "));
    }
    // Here it gets the line of the visitor.
    for (headers, cache, who) in [("X-Role: a\r\n", "MISS", "a"), ("X-Role: b\r\n", "MISS", "b"), ("X-Role: a\r\n", "HIT", "a")] {
        check(&server, "/plain/page", headers, 200, cache, &format!("role={who} "));
    }
    // And here everybody gets the same.
    for (headers, cache) in [("X-Role: a\r\n", "MISS"), ("X-Role: b\r\n", "HIT")] {
        check(&server, "/fixed/page", headers, 200, cache, "role=all ");
    }
}

/// A login that jetgate writes for the visitor counts like one that the visitor has sent.
#[test]
fn a_page_for_a_login_that_jetgate_has_written_is_for_nobody_else() {
    let token = "app-header Authorization \"Bearer {cookie.token}\"";
    let own = teller("");
    let server = site(&own, token);
    for who in ["one", "two", "one"] {
        check(&server, "/page", &format!("Cookie: token={who}\r\n"), 200, "MISS", &format!("login=Bearer {who} "));
    }
    // Only the application can say that the page is the same for all of them.
    let open = teller(PUBLIC);
    let server = site(&open, token);
    check(&server, "/page", "Cookie: token=one\r\n", 200, "MISS", "login=Bearer one ");
    check(&server, "/page", "Cookie: token=two\r\n", 200, "HIT", "login=Bearer one ");
    // The server has its own login there, whoever asks.
    for lines in ["app-header Authorization \"Bearer all\"", "set {own} \"Bearer all\"\napp-header Authorization {own}"] {
        let origin = teller("");
        let server = site(&origin, lines);
        check(&server, "/page", "", 200, "MISS", "login=Bearer all ");
        check(&server, "/page", "Cookie: token=two\r\n", 200, "HIT", "login=Bearer all ");
        // A visitor who has one gets a page of their own, although the application does not hear of it.
        check(&server, "/other", "Authorization: Bearer mine\r\n", 200, "MISS", "login=Bearer all ");
        check(&server, "/other", "", 200, "MISS", "login=Bearer all ");
    }
    // It has two of them, and says who gets which.
    let origin = teller("");
    let server = site(&origin, "app-header Authorization Reader\nif {cookie.role} is admin {\napp-header Authorization Writer\n}");
    for (headers, cache, who) in [(ADMIN, "MISS", "Writer"), ("", "MISS", "Reader"), (ADMIN, "HIT", "Writer"), ("", "HIT", "Reader")] {
        check(&server, "/page", headers, 200, cache, &format!("login={who} "));
    }
}

#[test]
fn sites_at_different_addresses_have_pages_of_their_own() {
    let origin = teller("");
    let (app, inner) = (origin.address, TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
    for key in ["", "cache-key {host}{uri}", "cache-key {header.host}{uri}"] {
        let lines = |role: &str| format!("rules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{key}\napp-header X-Role {role}");
        let config = format!(
            "http://example.org {{\nlisten 127.0.0.1:0\n{}\n}}\nhttp://example.org {{\nlisten {inner}\n{}\n}}\n",
            lines("open"),
            lines("staff")
        );
        let server = Server::with(&config, &[]);
        // The name that a visitor asks for may have the number of another port behind it.
        let name = format!("example.org:{}", server.address.port());
        let say = |address: SocketAddr| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            write!(stream, "GET /page HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        };
        for (address, cache, role) in
            [(inner, "MISS", "staff"), (server.address, "MISS", "open"), (inner, "HIT", "staff"), (server.address, "HIT", "open")]
        {
            check_answer(&say(address), key, 200, cache, &format!("role={role} "));
        }
    }
}

/// Who may not see a page gets another one for the same address. It has the same key if the configuration gives the key, or if the same
/// application answers.
#[test]
fn the_page_for_an_error_and_the_page_itself_are_kept_apart() {
    let login = "login ./users\nheader X-Cache {cache}";
    for (key, error, teaser) in [
        ("cache-key {host}{uri}", "/teaser", "/teaser {\nlogin off\n}"),
        ("cache-key {host}{uri}", "@teaser", "@teaser {\nlogin off\napp-header X-Role teaser\n}"),
        ("", "/teaser", "/teaser {\nlogin off\n}"),
        ("", "@teaser", "@teaser {\nlogin off\napp-header X-Role teaser\n}"),
    ] {
        let origin = teller(PUBLIC);
        let app = origin.address;
        let lines = format!("{key}\n/secret {{\n{login}\nerrors 401 {error}\n}}\n{teaser}");
        let config =
            format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n");
        let server = Server::with(&config, &[("users", USERS)]);
        let bob = format!("Authorization: {}\r\n", basic("bob:bobs"));
        // The one who may see it comes first, and then the other way round.
        for _ in 0..2 {
            let answer = ask(&server, "/secret", &bob);
            assert!(
                answer.starts_with("HTTP/1.1 200 ") && answer.contains("path=/secret") && answer.contains("role=- "),
                "{lines}\n{answer}"
            );
            let answer = ask(&server, "/secret", "");
            let is_teaser = answer.contains("path=/teaser") || answer.contains("role=teaser ");
            assert!(answer.starts_with("HTTP/1.1 401 ") && is_teaser, "{lines}\n{answer}");
        }
    }
}

/// The login of a path holds for another spelling of it as well, and so does what the application is told about the visitor.
#[test]
fn a_page_at_another_spelling_is_for_the_same_visitor() {
    let bob = format!("Authorization: {}\r\n", basic("bob:bobs"));
    let alice = format!("Authorization: {}\r\n", basic("alice:secret"));
    for key in ["", "cache-key {host}{uri}"] {
        let origin = teller(PUBLIC);
        let app = origin.address;
        let lines = format!("{key}\napp-header X-Role {{user}}\n/staff/* login ./users Staff");
        let config =
            format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\n{lines}\n}}\n");
        let server = Server::with(&config, &[("users", USERS)]);
        for target in ["/STAFF/page", "/staff;a/page", "/staff/page"] {
            for (who, role) in [(&bob, "role=bob "), (&alice, "role=alice "), (&bob, "role=bob ")] {
                let answer = ask(&server, target, who);
                assert!(answer.starts_with("HTTP/1.1 200 ") && answer.contains(role), "{key} {target}\n{answer}");
            }
            assert!(ask(&server, target, "").starts_with("HTTP/1.1 401 "), "{key} {target}");
        }
    }
}

/// An application lets somebody have a page of another block. The next one who asks for the same address has to ask it again.
#[test]
fn a_page_that_an_application_has_sent_somebody_to_is_not_for_all() {
    let origin = Origin::new(|head, _, stream| match (target(head), field(head, "cookie")) {
        ("/report", Some("role=admin")) => reply(stream, 200, "Cache-Control: no-store\r\nX-Accel-Redirect: /inner/report\r\n", b""),
        ("/named", Some("role=admin")) => reply(stream, 200, "Cache-Control: no-store\r\nX-Accel-Redirect: @inner\r\n", b""),
        ("/report" | "/named", _) => reply(stream, 200, "Cache-Control: no-store\r\n", b"not for you"),
        _ => reply(stream, 200, PUBLIC, b"numbers"),
    });
    for key in ["cache-key {host}{uri}", ""] {
        let server = site(&origin, &format!("{key}\n/inner/* internal\n@inner {{\nrewrite ^ /inner/report stop\n}}"));
        for target in ["/report", "/named"] {
            for _ in 0..2 {
                has(&ask(&server, target, ADMIN), &["HTTP/1.1 200 ", "\r\n\r\nnumbers"]);
                has(&ask(&server, target, ""), &["HTTP/1.1 200 ", "\r\n\r\nnot for you"]);
            }
        }
    }
}

/// A path may hold the end of a line, and behind it the line that the key of a page for somebody else has.
#[test]
fn a_path_cannot_write_a_line_into_a_key() {
    let origin = Origin::new(|head, _, stream| match (target(head), field(head, "cookie")) {
        ("/report", Some("role=admin")) => reply(stream, 200, "Cache-Control: no-store\r\nX-Accel-Redirect: /hidden\r\n", b""),
        ("/hidden", _) => reply(stream, 200, PUBLIC, b"numbers"),
        ("/page", _) => reply(stream, 200, PUBLIC, format!("for {}", field(head, "x-role").unwrap_or("-")).as_bytes()),
        _ => reply(stream, 200, PUBLIC, b"nothing here"),
    });
    for key in ["{host}{path}", "{path}", "{scheme}{host}{path}"] {
        let lines = format!("cache-key {key}\n/hidden internal\n/page app-header X-Role {{cookie.role}}");
        for is_first in [true, false] {
            let server = site(&origin, &lines);
            let others = || {
                for target in ["/hidden%0a/hidden", "/page%0aX-Role:%20admin"] {
                    has(&ask(&server, target, ""), &["HTTP/1.1 200 ", "\r\n\r\nnothing here"]);
                }
            };
            if is_first {
                others();
            }
            has(&ask(&server, "/report", ADMIN), &["HTTP/1.1 200 ", "\r\n\r\nnumbers"]);
            has(&ask(&server, "/page", ADMIN), &["HTTP/1.1 200 ", "\r\n\r\nfor admin"]);
            others();
        }
    }
}

/// A condition sends some visitors to another path or block, and the key that the configuration gives does not say so.
#[test]
fn a_condition_that_chooses_the_path_chooses_the_page() {
    for lines in [
        "if {cookie.role} is admin {\nrewrite /page /admin\n}",
        "/page {\nif {cookie.role} is admin {\nrewrite ^ /admin stop\n}\n}",
        "files empty\n/page {\ntry {path} /open\nif {cookie.role} is admin {\ntry {path} /admin\n}\n}\n/open {\nfiles off\n}\n/admin {\nfiles off\n}",
        "files empty\n/page {\ntry {path} @open\nif {cookie.role} is admin {\ntry {path} @admin\n}\n}\n\
         @open {\nfiles off\napp-header X-Role open\n}\n@admin {\nfiles off\napp-header X-Role admin\n}",
    ] {
        let origin = teller("");
        let app = origin.address;
        let lines = lines.replace("files off", &format!("app {app}"));
        let server = site(&origin, &format!("cache-key {{host}}{{uri}}\ncache-purge\n{lines}"));
        for _ in 0..2 {
            let (admin, guest) = (ask(&server, "/page", ADMIN), ask(&server, "/page", ""));
            assert!(admin.starts_with("HTTP/1.1 200 ") && admin.contains("admin"), "{lines}\n{admin}");
            assert!(guest.starts_with("HTTP/1.1 200 ") && !guest.contains("admin"), "{lines}\n{guest}");
        }
        assert!(ask(&server, "/page", ADMIN).contains("HIT") && ask(&server, "/page", "").contains("HIT"), "{lines}");
        let purged = server.send("PURGE /page HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
        assert!(purged.ends_with(b"2 pages were taken out of the cache.\n"), "{lines}\n{}", String::from_utf8_lossy(&purged));
    }
}

/// The path and the cookie of one page, written one behind the other, can be those of another one.
#[test]
fn a_page_is_kept_for_each_value_of_its_key() {
    let named = "map {theme} from {cookie.theme} {\nelse \"{cookie.theme}\"\n}\n";
    for (lines, first, second) in [
        ("cache-key {host}{uri}{cookie.theme}", ("/", "Cookie: theme=login\r\n"), ("/login", "")),
        ("cache-key {host}{uri}|{cookie.theme}", ("/a", "Cookie: theme=b|c\r\n"), ("/a|b", "Cookie: theme=c\r\n")),
        ("cache-key {host}{path}{query.lang}", ("/?lang=login", ""), ("/login", "")),
        ("cache-key {cookie.a}{cookie.b}", ("/", "Cookie: a=12; b=3\r\n"), ("/", "Cookie: a=1; b=23\r\n")),
        ("cache-key {host}{uri}{theme}", ("/", "Cookie: theme=login\r\n"), ("/login", "")),
        ("set {mine} {uri}{cookie.theme}\ncache-key {host}{mine}", ("/", "Cookie: theme=login\r\n"), ("/login", "")),
        // An application may take a name with nothing behind it for something else than no name.
        ("cache-key {host}{uri}{cookie.theme}", ("/", "Cookie: theme=\r\n"), ("/", "")),
        ("cache-key {cookie.theme}", ("/", "Cookie: theme=\r\n"), ("/", "")),
        ("cache-key {host}{path}{query.lang}", ("/?lang=", ""), ("/", "")),
        // Many applications know no field with capitals here, and answer as if there was none.
        ("cache-key {host}{path}{query.lang}", ("/a?LANG=de", ""), ("/a?lang=de", "")),
    ] {
        let origin = Origin::new(|head, _, stream| {
            let body = format!("for {} with {}", target(head), field(head, "cookie").unwrap_or("nothing"));
            reply(stream, 200, "", body.as_bytes());
        });
        let app = origin.address;
        let site = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\napp {app}\ncache-purge\n{lines}\n}}\n"
        );
        let server = Server::with(&format!("{named}{site}"), &[]);
        for how in ["MISS", "HIT"] {
            for (path, headers) in [first, second] {
                let with = headers.strip_prefix("Cookie: ").map_or("nothing", str::trim_end);
                check(&server, path, headers, 200, how, &format!("for {path} with {with}"));
            }
        }
        // One of them leaves the cache, and the other one stays there.
        let (path, headers) = first;
        let purged = server.send(&format!("PURGE {path} HTTP/1.1\r\nHost: example.org\r\n{headers}Connection: close\r\n\r\n"));
        assert!(purged.ends_with(b"One page was taken out of the cache.\n"), "{lines}\n{}", String::from_utf8_lossy(&purged));
        check(&server, second.0, second.1, 200, "HIT", "for ");
        check(&server, first.0, first.1, 200, "MISS", "for ");
    }
}

/// PHP, ASP.NET and others take some names for the same, and do not agree which of two values counts.
#[test]
fn what_an_application_may_read_in_another_way_stays_out_of_the_cache() {
    const KEY: &str = "cache-key {host}{uri}{cookie.user_id}";
    const PRIVATE: &str = "cache-private {cookie.user_id}";
    const SET: &str = "if {cookie.user_id} {\nset {who} 1\n}\ncache-private {who}";
    const QUERY: &str = "cache-key {host}{path}{query.lang}";
    const PATH: &str = "cache-key {host}{path}\ncache-private {query.lang}";
    let odd = [
        "user.id=5",
        "user id=5",
        "user[id=5",
        "user%5Fid=5",
        "USER_ID=5",
        "user_id[a]=5",
        "a=1, user_id=5",
        "a=\"1; user_id=5\"",
        "user_id=5 ; a=1",
    ];
    let cookies = [KEY, PRIVATE, SET].into_iter().flat_map(|lines| odd.map(|cookie| (lines, "/", cookie)));
    let twice = ["user.id=5; user_id=1", "user_id=1; user_id=5", "user_id=; user_id=5"].map(|cookie| (KEY, "/", cookie));
    let begins = [("cache-private {cookie.logged_in_*}", "/", "logged.in_ab=eve")];
    let fields = ["/?lang=de&lang=xx", "/?l%61ng=xx", "/?lang=de;lang=xx", "/?lang[]=xx"].map(|path| (QUERY, path, ""));
    let site = |lines: &str| {
        let origin = Origin::new(|_, _, stream| reply(stream, 200, "", b"a page"));
        (site(&origin, lines), origin)
    };
    for (lines, path, cookie) in cookies.chain(twice).chain(begins).chain(fields) {
        let (server, origin) = site(lines);
        let headers = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
        for _ in 0..2 {
            check(&server, path, &headers, 200, "BYPASS", "a page");
        }
        assert_eq!(origin.asked(path).len(), 2, "{lines} {path} {cookie}");
        check(&server, "/", "", 200, "MISS", "a page");
        check(&server, "/", "", 200, "HIT", "a page");
    }
    // With an empty value, a visitor gets the page of those who have none, and nobody gets the one that is made for this visitor.
    for (lines, path, cookie, last) in [
        (PRIVATE, "/", "user_id=", "HIT"),
        (PRIVATE, "/", "user_id", "HIT"),
        (SET, "/", "user_id=", "HIT"),
        (KEY, "/", "user_id", "HIT"),
        ("cache-skip {cookie.user_id}", "/", "user_id=", "HIT"),
        ("cache-private {cookie.logged_in_*}", "/", "logged_in_ab=", "HIT"),
        (PATH, "/?lang=", "", "HIT"),
        (PATH, "/?lang", "", "HIT"),
        ("set {mine} {cookie.user_id}\ncache-key {host}{uri}{mine}", "/", "user_id=", "MISS"),
    ] {
        let (server, _origin) = site(lines);
        let headers = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
        for (path, headers, how) in
            [(path, &*headers, "MISS"), (path, &headers, "MISS"), ("/", "", "MISS"), ("/", "", "HIT"), (path, &headers, last)]
        {
            check(&server, path, headers, 200, how, "a page");
        }
    }
    // What everybody reads in the same way is kept as before.
    for (lines, path, cookie) in [
        (KEY, "/", "user_id=5"),
        (KEY, "/", "user_id=5; user_id=5; user=6; theme=\"a, b\""),
        (PRIVATE, "/", "user=5; id.user=6"),
        (QUERY, "/?lang=de&language=fr", ""),
        (QUERY, "/?LANG=de", ""),
        (KEY, "/", "user_id="),
        ("cache-private {query.lang}", "/?lang=", ""),
        (PRIVATE, "/", "user_id=0"),
    ] {
        let (server, _origin) = site(lines);
        for how in ["MISS", "HIT"] {
            check(&server, path, &format!("Cookie: {cookie}\r\n"), 200, how, "a page");
        }
    }
}
