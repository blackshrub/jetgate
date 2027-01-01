//! Checks pages that ask for parts in comments, as in `<!--#include virtual="/menu.html" -->`.
mod common;

use common::{origin::*, *};
use std::{
    io::{BufReader, Read, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

const HTML: &str = "Content-Type: text/html\r\n";

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").expect("an answer with a head").1
}

/// The body of a page as text.
#[track_caller]
fn page(server: &Server, target: &str, more: &str) -> String {
    let answer = server.send(&request(target, &format!("{more}Connection: close\r\n")));
    let (status, text) = parts(&answer);
    assert_eq!(status, 200, "{target}");
    String::from_utf8(text).unwrap()
}

/// An application whose answers say what they were asked, and one that takes its time.
fn application() -> Origin {
    Origin::new(|head, _, stream| {
        let target = target(head).to_owned();
        let path = target.split('?').next().unwrap();
        match path {
            "/app/slow" => {
                thread::sleep(Duration::from_millis(400));
                reply(stream, 200, HTML, format!("[{target}]").as_bytes());
            }
            "/app/none" => reply(stream, 404, HTML, b"nobody may see this"),
            "/app/empty" => reply(stream, 200, HTML, b""),
            "/app/packed" => reply(stream, 200, &format!("{HTML}Content-Encoding: gzip\r\n"), b"\x1f\x8bnothing"),
            "/app/large" => reply(stream, 200, HTML, &body_of(9 << 20)),
            "/app/values" => reply(stream, 200, HTML, br#"<!--#set var="from-app" value="yes" -->"#),
            "/app/page" => reply(stream, 200, HTML, br#"(<!--#include virtual="/menu.txt" -->|<!--#echo var="arg_x" -->)"#),
            // Compares 12 MB if the page around it has set a variable of 60,000 bytes, and sets one of its own otherwise.
            "/app/compares" => {
                let long = format!("<!--#if expr='$a' --><!--#else --><!--#set var='a' value='{}' --><!--#endif -->", "x".repeat(60_000));
                let text = format!("{long}<!--#if expr='{}$a' -->yes<!--#else -->no<!--#endif -->", "$a=$a&&".repeat(100));
                reply(stream, 200, HTML, text.as_bytes());
            }
            "/app/again" => reply(stream, 200, HTML, br#"x<!--#include virtual="/app/again" -->"#),
            "/app/kept" => reply(stream, 200, &format!("{HTML}Cache-Control: max-age=60\r\n"), br#"<!--#echo var="cookie_name" -->"#),
            _ if path.starts_with("/app/%") => reply(stream, 200, HTML, br#"<!--#include virtual="/none" -->"#),
            _ => reply(stream, 200, HTML, format!("[{target}]").as_bytes()),
        }
    })
}

fn body_of(size: usize) -> Vec<u8> {
    vec![b'a'; size]
}

/// A site with files and an application, whose answers can have includes at /app/.
fn site(origin: &Origin, more: &str, files: &[(&str, &str)]) -> Server {
    let config = format!(
        "cache-store pages 10MB\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{more}\n/app/* {{\napp {0}\nincludes responses on\n}}\n\
         /app/kept {{\napp {0}\nincludes responses on\ncache in pages\n}}\n\
         /plain/* {{\nincludes off\n}}\n/secret/* {{\ndeny all\n}}\n/inner/* {{\ninternal\n}}\n}}\n",
        origin.address
    );
    let own = [("www/menu.txt", "MENU"), ("www/secret/key.txt", "KEY"), ("www/inner/part.txt", "PART")];
    Server::with(&config, &[&own[..], files].concat())
}

#[test]
fn a_page_gets_its_parts() {
    let origin = application();
    let files = [
        (
            "www/index.html",
            concat!(
                "<h1><!--#echo var=\"arg_name\" --></h1><!--#include virtual=\"/menu.txt\" -->,<!--#include file=\"menu.txt\" -->\n",
                "<!--#include virtual=\"/app/one?a=<!--\" --><!--#include virtual=\"/app/two?b=$arg_name\" -->\n",
                "<!--#include virtual=\"deep/inner.html\" -->:<!--#echo var=\"title\" -->\n",
                "<!--#if expr=\"$REMOTE_ADDR = /^127\\.0\\.(0)\\./\" -->local <!--#echo var=\"1\" --><!--#else -->far<!--#endif -->\n",
                "<!--#echo var=\"DOCUMENT_NAME\" --> <!--#echo var=\"client.port\" encoding=\"none\" default=\"none\" --> ",
                "<!--#config timefmt=\"%Y\" --><!--#echo var=\"DATE_GMT\" -->.<!--#include virtual=\"/inner/part.txt\" -->\n",
            ),
        ),
        ("www/deep/inner.html", "<!--#set var=\"title\" value=\"Deep & wide\" --><!--#include file=\"near.txt\" -->"),
        ("www/deep/near.txt", "NEAR"),
        ("www/plain/a.html", "<!--#include virtual=\"/menu.txt\" -->"),
        ("www/a.txt", "<!--#include virtual=\"/menu.txt\" -->"),
    ];
    let server = site(&origin, "includes on", &files);
    let text = page(&server, "/?name=<b>&x=1", "Cookie: name=me\r\nIf-None-Match: \"a\"\r\nRange: bytes=0-3\r\nAccept-Encoding: gzip\r\n");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "<h1>&lt;b&gt;</h1>MENU,MENU");
    assert_eq!(lines[1], "[/app/one?a=<!--][/app/two?b=<b>]");
    assert_eq!(lines[2], "NEAR:Deep &amp; wide", "what a part sets is there for the page around it");
    assert_eq!(lines[3], "local 0");
    assert!(lines[4].starts_with("index.html ") && lines[4].ends_with(" 2026.PART") || lines[4].contains(" 20"), "{}", lines[4]);
    assert!(!lines[4].contains("none"));
    // The application knows who asks, and nothing that only concerns the page around it.
    let asked = origin.asked("/app/one?a=<!--").concat().to_ascii_lowercase();
    has(&asked, &["cookie: name=me\r\n", "get /app/one"]);
    for name in ["range", "if-none-match", "accept-encoding"] {
        assert!(!asked.contains(&format!("\r\n{name}: ")), "{name} in\n{asked}");
    }
    // Only pages change, and only where the line says so.
    assert!(page(&server, "/plain/a.html", "").starts_with("<!--#include"));
    assert!(page(&server, "/a.txt", "").starts_with("<!--#include"));
}

#[test]
fn nothing_is_said_that_was_true_for_the_file() {
    let origin = application();
    let long = format!("{}<!--#include virtual=\"/menu.txt\" -->", "<p>text of the page</p>\n".repeat(200));
    let server = site(
        &origin,
        "includes on\ncompress gzip",
        &[("www/index.html", "a<!--#include virtual=\"/menu.txt\" -->b"), ("www/long.html", &long)],
    );
    let answer = ask(&server, "/", "Range: bytes=0-1\r\n");
    has(&answer.to_ascii_lowercase(), &["http/1.1 200 ", "content-type: text/html", "content-length: 6\r\n"]);
    assert_eq!(body(&answer), "aMENUb");
    for name in ["etag", "last-modified", "accept-ranges", "content-range"] {
        assert!(!answer.to_ascii_lowercase().contains(&format!("\r\n{name}: ")), "{name} in\n{answer}");
    }
    let packed = server.send(&request("/long.html", "Accept-Encoding: gzip\r\nConnection: close\r\n"));
    let end = packed.windows(4).position(|four| four == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&packed[..end + 2]).to_ascii_lowercase();
    has(&head, &["content-encoding: gzip\r\n"]);
    let text = forms::open("gzip", &parts(&packed).1);
    assert!(text.ends_with(b"</p>\nMENU"), "{}", String::from_utf8_lossy(&text[text.len() - 40..]));
    // Whoever only asks for the head gets nothing else.
    let head = String::from_utf8(server.send("HEAD / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")).unwrap();
    has(&head, &["HTTP/1.1 200 "]);
    assert_eq!(body(&head), "");
}

#[test]
fn a_page_that_waits_for_a_part_sees_what_the_fallback_sets() {
    let origin = application();
    let page_text = r#"<!--#set var="title" value="Shop" --><!--#block name="alt" -->menu<!--#include virtual="/fallback.html" --><!--#endblock --><!--#include virtual="/app/x" --><!--#include virtual="/app/empty" stub="alt" wait="yes" -->[<!--#echo var="title" -->]"#;
    let files = [("www/index.html", page_text), ("www/fallback.html", r#"<!--#set var="title" value="Cart" -->"#)];
    let server = site(&origin, "includes on", &files);
    assert_eq!(page(&server, "/index.html", ""), "[/app/x]menu[Cart]");
}

#[test]
fn a_nested_page_and_a_fallback_share_the_limit_of_eight_parts() {
    use std::sync::{Condvar, Mutex};
    let cards: String = (1..=8).map(|n| format!(r#"<!--#include virtual="/card/{n}" -->"#)).collect();
    let fallback = format!(r#"<!--#block name="alt" -->{cards}<!--#endblock --><!--#include virtual="/empty" stub="alt" -->"#);
    let last = r#"<!--#include virtual="/card/9" -->"#;
    let wait = r#"<!--#include virtual="/card/9" wait="yes" -->"#;
    for text in [format!(r#"<!--#include virtual="/catalog" -->{last}"#), format!("{fallback}{last}"), format!("{fallback}{wait}")] {
        let list = cards.clone();
        let catalog = Origin::new(move |head, _, stream| {
            reply(stream, 200, HTML, if target(head) == "/empty" { b"" } else { list.as_bytes() });
        });
        // The first eight start together. A ninth concurrent request would have to go to the backup.
        let (arrivals, ready) = (Mutex::new(0), Condvar::new());
        let primary = Origin::new(move |head, _, stream| {
            let mut count = arrivals.lock().unwrap();
            *count += 1;
            ready.notify_all();
            let (count, _) = ready.wait_timeout_while(count, PATIENCE, |n| *n < 8).unwrap();
            assert!(*count >= 8);
            drop(count);
            reply(stream, 200, HTML, target(head).strip_prefix("/card/").unwrap().as_bytes());
        });
        let backup = Origin::new(|_, _, stream| reply(stream, 200, HTML, b"X"));
        let config = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nincludes on\n\
             /catalog {{\napp {0}\nincludes responses on\n}}\n/empty {{ app {0} }}\n/card/* {{ app cards }}\n}}\n\
             group cards {{\n{1} limit 8\n{2} backup\n}}\n",
            catalog.address, primary.address, backup.address
        );
        let server = Server::with(&config, &[("www/index.html", &text)]);
        assert_eq!(page(&server, "/index.html", ""), "123456789", "{text}");
        assert!(backup.seen.lock().unwrap().is_empty());
    }
}

#[test]
fn parts_of_applications_are_fetched_together_and_keep_their_order() {
    let origin = application();
    let parts: String = (0..6).map(|n| format!("{n}<!--#include virtual=\"/app/slow?{n}\" -->")).collect();
    let many: String = (0..40).map(|n| format!("<!--#include virtual=\"/app/n?{n}\" -->")).collect();
    let server = site(&origin, "includes on", &[("www/index.html", &format!("first{parts}last")), ("www/many.html", &many)]);
    let start = Instant::now();
    let mut stream = server.connect();
    stream.write_all(request("/", "Connection: close\r\n").as_bytes()).unwrap();
    // What stands before the first part is there at once.
    let mut some = [0; 4096];
    let mut early = Vec::new();
    while !early.windows(5).any(|window| window == b"first") {
        let length = stream.read(&mut some).unwrap();
        early.extend_from_slice(&some[..length]);
    }
    assert!(start.elapsed() < Duration::from_millis(300), "the beginning came after {:?}", start.elapsed());
    stream.read_to_end(&mut early).unwrap();
    let took = start.elapsed();
    let text = String::from_utf8(common::parts(&early).1).unwrap();
    let expected: String = (0..6).map(|n| format!("{n}[/app/slow?{n}]")).collect();
    assert_eq!(text, format!("first{expected}last"));
    assert!(took < Duration::from_millis(1200), "six parts of 0.4 s took {took:?}");
    let expected: String = (0..40).map(|n| format!("[/app/n?{n}]")).collect();
    assert_eq!(page(&server, "/many.html", ""), expected);
}

#[test]
fn a_mistake_costs_one_part_and_the_log_says_why() {
    let origin = application();
    let files = [
        (
            "www/index.html",
            concat!(
                "a<!--#include virtual=\"/none.html\" -->b<!--#include virtual=\"/app/none\" -->c<!--#include virtual=\"/secret/key.txt\" -->d",
                "<!--#include virtual=\"/app/packed\" -->e<!--#include virtual=\"/app/large\" -->f<!--#exec cmd=\"id\" -->g",
                "<!--#echo var=\"root\" --><!--#echo var=\"DOCUMENT_ROOT\" -->h",
                "<!--#config errmsg=\"(sorry)\" --><!--#include virtual=\"/app/none\" --><!--#include virtual=\"/../../etc/passwd\" -->",
                "<!--#include virtual=\"http://127.0.0.1/\" -->i",
            ),
        ),
        ("www/loop.html", "x<!--#include virtual=\"/loop.html\" -->"),
        ("www/tree.html", "y<!--#include virtual=\"/tree.html\" --><!--#include virtual=\"/tree.html\" -->"),
        (
            "www/stub.html",
            concat!(
                "<!--#block name=\"one\" -->instead <!--#include virtual=\"/menu.txt\" --><!--#endblock -->",
                "<!--#include virtual=\"/app/none\" stub=\"one\" -->,<!--#include virtual=\"/app/empty\" stub=\"one\" -->,",
                "<!--#include virtual=\"/none\" stub=\"one\" -->,<!--#include virtual=\"/app/x\" stub=\"one\" -->",
            ),
        ),
    ];
    let server = site(&origin, "includes on", &files);
    assert_eq!(page(&server, "/", ""), "abcdefg(none)(none)h(sorry)(sorry)(sorry)i");
    for text in [
        "The page /index.html: /none.html is not included: the answer is 404",
        "/app/none is not included: the answer is 404",
        "/secret/key.txt is not included: the answer is 403",
        "/app/packed is not included: the application compresses it",
        "/app/large is not included: it is larger than 8 MB",
        "a page cannot start programs",
    ] {
        assert!(server.logged(text), "{text}");
    }
    assert_eq!(page(&server, "/loop.html", ""), "x".repeat(11));
    assert!(server.logged("more than 10 deep"));
    // Two in each would be thousands.
    let text = page(&server, "/tree.html", "");
    assert!(text.bytes().all(|byte| byte == b'y') && (400..=501).contains(&text.len()), "{}", text.len());
    assert!(server.logged("more than 500 parts"));
    assert_eq!(page(&server, "/stub.html", ""), "instead MENU,instead MENU,instead MENU,[/app/x]");
    // An address can begin a line of its own in the log as little as it can clear the terminal of the reader.
    page(&server, "/app/%0Afirewall:%20client%1B[2J", "");
    assert!(server.logged(r"The page /app/\u000afirewall: client\u001b[2J: /none is not included: the answer is 404 (GET "));
}

#[test]
fn each_included_page_reads_its_own_name_and_query() {
    let origin = application();
    let files = [
        (
            "www/index.html",
            concat!(
                r#"<!--#block name="empty" -->none<!--#endblock --><!--#include virtual="/menu.html?lang=de" -->|"#,
                r#"<!--#include virtual="/menu.html?lang=de" set="menu" --><!--#echo var="menu" -->|"#,
                r#"<!--#include virtual="/menu.html?lang=de" stub="empty" -->|"#,
                r#"<!--#echo var="DOCUMENT_NAME" -->:<!--#echo var="arg_lang" -->"#,
            ),
        ),
        (
            "www/menu.html",
            concat!(
                r#"<!--#echo var="DOCUMENT_NAME" -->:<!--#echo var="arg_lang" -->"#,
                r#"<!--#block name="empty" -->/<!--#echo var="arg_lang" --><!--#endblock -->"#,
                r#"<!--#include virtual="/app/empty" stub="empty" -->"#,
            ),
        ),
    ];
    let server = site(&origin, "includes on", &files);
    assert_eq!(page(&server, "/index.html?lang=en", ""), "menu.html:de/de|menu.html:de/de|menu.html:de/de|index.html:en");
}

#[test]
fn a_part_from_an_application_sees_the_variables_at_the_time_of_the_include() {
    let origin = Origin::new(|_, _, stream| {
        let part = br#"<!--#echo var="title" default="missing" --><!--#set var="title" value="changed" -->"#;
        reply(stream, 200, HTML, part);
    });
    let index = concat!(
        r#"<!--#set var="title" value="Shop" --><!--#include virtual="/app/title" -->|"#,
        r#"<!--#set var="title" value="Cart" --><!--#include virtual="/app/title" set="part" -->"#,
        r#"<!--#echo var="part" -->|<!--#echo var="title" -->"#,
    );
    let server = site(&origin, "includes on", &[("www/index.html", index)]);
    assert_eq!(page(&server, "/", ""), "Shop|Cart|Cart");
}

#[test]
fn a_captured_file_shares_variables_and_keeps_nested_parts_in_order() {
    let origin = application();
    let files = [
        (
            "www/index.html",
            concat!(
                r#"<!--#set var="title" value="Shop" -->before<!--#include virtual="/menu.html" set="menu" -->"#,
                r#"after(<!--#echo var="menu" -->)<!--#echo var="from_menu" default="missing" -->"#,
            ),
        ),
        (
            "www/menu.html",
            concat!(
                r#"<!--#echo var="title" default="none" --><!--#include virtual="/app/one" -->!"#,
                r#"<!--#set var="from_menu" value="done" -->"#,
            ),
        ),
    ];
    let server = site(&origin, "includes on", &files);
    assert_eq!(page(&server, "/", ""), "beforeafter(Shop[/app/one]!)done");
    assert_eq!(origin.count("/app/one"), 1);
}

#[test]
fn a_fallback_uses_the_rendered_length_of_the_file() {
    let origin = application();
    let files = [
        (
            "www/index.html",
            concat!(
                r#"<!--#block name="empty" -->empty<!--#endblock -->"#,
                r#"a<!--#include virtual="/cart.html" stub="empty" -->b"#,
                r#"<!--#include virtual="/full.html" stub="empty" -->c"#,
            ),
        ),
        ("www/cart.html", r#"<!--#if expr="$arg_lang = de" -->Cart<!--#endif --><!--#include virtual="/app/empty" -->"#),
        ("www/full.html", r#"<!--#include virtual="/app/cart" -->"#),
    ];
    let server = site(&origin, "includes on", &files);
    assert_eq!(page(&server, "/", ""), "aemptyb[/app/cart]c");
}

#[test]
fn answers_of_applications_can_have_includes() {
    let origin = application();
    let server = site(
        &origin,
        "includes on",
        &[(
            "www/index.html",
            "<!--#include virtual=\"/app/values\" wait=\"yes\" --><!--#include virtual=\"/app/page?x=2\" set=\"part\" -->got <!--#echo var=\"part\" encoding=\"none\" -->",
        )],
    );
    assert_eq!(page(&server, "/app/page?x=1", ""), "(MENU|1)");
    // It stops by itself.
    assert_eq!(page(&server, "/app/again", ""), "x".repeat(11));
    // The store has the page as the application wrote it, so everybody gets an own one.
    for (name, from) in [("one", 1), ("two", 1), ("three", 1)] {
        assert_eq!(page(&server, "/app/kept", &format!("Cookie: name={name}\r\n")), name);
        assert_eq!(origin.count("/app/kept"), from);
    }
    // The part asks for x of its own address.
    assert_eq!(page(&server, "/", ""), "got (MENU|2)");
}

#[test]
fn a_visitor_who_leaves_ends_what_is_fetched_for_him() {
    let origin = application();
    let server = site(&origin, "includes on", &[("www/index.html", "<!--#include virtual=\"/app/slow?left\" -->")]);
    for _ in 0..20 {
        let mut stream = server.connect();
        stream.write_all(request("/", "").as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(5));
        drop(stream);
    }
    // The server is well, and keeps connections in use.
    let stream: TcpStream = server.connect();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    for n in 0..3 {
        (&stream).write_all(request(&format!("/menu.txt?{n}"), "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut reader), (200, b"MENU".to_vec()));
    }
    assert_eq!(page(&server, "/", ""), "[/app/slow?left]");
}

#[test]
fn a_page_shows_no_more_than_its_visitor_may_open() {
    let origin = application();
    let more = format!(
        "includes on\n/members/* {{\nlogin ./users\n}}\n/asked/* {{\nask {0}/app/ask\n}}\n/closed/* {{\nask {0}/app/none\n}}",
        origin.address
    );
    let long = "long ".repeat(400_000);
    let files = [
        ("users", "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"),
        ("www/members/a.txt", "FOR MEMBERS"),
        ("www/asked/long.txt", &*long),
        ("www/closed/a.txt", "CLOSED"),
        ("www/index.html", "a<!--#include virtual=\"/members/a.txt\" -->b<!--#include virtual=\"/closed/a.txt\" -->c"),
        ("www/asked.html", "a<!--#include virtual=\"/asked/long.txt\" -->b"),
    ];
    let server = site(&origin, &more, &files);
    assert_eq!(page(&server, "/", ""), "abc");
    assert_eq!(page(&server, "/", "Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n"), "aFOR MEMBERSbc");
    assert_eq!(page(&server, "/", "Authorization: Basic YWxpY2U6d3Jvbmc=\r\n"), "abc");
    assert!(server.logged("/members/a.txt is not included: the answer is 401"));
    assert!(page(&server, "/asked.html", "") == format!("a{long}b"));
}

#[test]
fn what_a_visitor_writes_stays_in_its_place() {
    let origin = application();
    let files = [
        ("www/index.html", "<!--#include virtual=\"/app/two?b=$arg_name&c=<!--#echo\" -->"),
        ("www/any.html", "<!--#include virtual=\"/app/two?b=$uri\" -->,<!--#include virtual=\"/app/$query.name\" -->"),
        ("www/path.html", "<!--#include virtual=\"$arg_name\" -->"),
        ("www/echo.html", "<!--#echo var=\"http_x_text\" encoding=\"none\" -->"),
    ];
    let server = site(&origin, "includes on\n/any/* {\ntry {path} /any.html\n}", &files);
    let evil = "a%20b%0d%0aX-Evil:%201%0d%0a%0d%0aGET%20/app/three%20HTTP/1.1%0d%0aHost:%20x%0d%0a%0d%0a";
    page(&server, &format!("/?name={evil}"), "");
    page(&server, &format!("/any/{evil}?name={evil}"), "");
    let seen = origin.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "{seen:#?}");
    for head in &seen {
        assert!(!head.to_ascii_lowercase().contains("\nx-evil") && !head.contains("\nGET "), "{head}");
        assert_eq!(head.lines().next().unwrap().split(' ').count(), 3, "{head}");
    }
    // It is not read again as a command.
    let line = "<!--#include virtual=\"/menu.txt\" -->";
    assert_eq!(page(&server, "/echo.html", &format!("X-Text: {line}\r\n")), line);
    for name in ["http://127.0.0.1/", "//127.0.0.1/", "/../users", "/%2e%2e/users", "/secret/key.txt", "/%73ecret/key.txt", "/%00"] {
        assert_eq!(page(&server, &format!("/path.html?name={name}"), ""), "", "{name}");
    }
}

/// Patterns have only so much to compare. A visitor who sends just so much must not be taken for somebody else behind that.
#[test]
fn a_long_cookie_does_not_turn_a_condition() {
    let origin = application();
    let themes: String = (0..40).map(|n| format!("<!--#if expr=\"$http_cookie = /theme={n};/\" -->{n}<!--#endif -->")).collect();
    let hidden = "[<!--#if expr=\"$remote_addr != /^127/\" -->hidden<!--#endif -->\
                  <!--#if expr=\"$remote_addr = /^127/\" -->open<!--#else -->hidden<!--#endif -->]";
    let wrong = "[<!--#if expr=\"$remote_addr != /^127(/\" -->hidden<!--#endif -->\
                 <!--#if expr=\"$remote_addr != /^$arg_who/\" -->hidden<!--#endif -->]";
    let server = site(&origin, "includes on", &[("www/index.html", &(themes + hidden)), ("www/wrong.html", wrong)]);
    assert_eq!(page(&server, "/", "Cookie: theme=5;\r\n"), "5[open]");
    // So many signs leave less than the patterns behind them need.
    for more in 29_930..29_960 {
        let text = page(&server, "/", &format!("Cookie: a={}\r\n", "x".repeat(more)));
        assert!(!text.contains("hidden"), "a cookie with {more} signs: {text}");
    }
    assert!(server.logged("more than 1 MB to compare"));

    assert_eq!(page(&server, "/wrong.html?who=127", ""), "[]");
    assert!(server.logged("not a regular expression"));
    assert_eq!(page(&server, &format!("/wrong.html?who={}", "1".repeat(1100)), ""), "[]");
    assert!(server.logged("more than 1,024 bytes"));
}

/// Parts that an application sends are fetched beside each other. They count together with the page around them.
#[test]
fn the_conditions_of_all_parts_count_together() {
    let origin = application();
    let parts = "<!--#include virtual='/app/compares' -->,".repeat(5);
    let long = format!("<!--#set var='a' value='{}' -->", "x".repeat(60_000));
    let server = site(&origin, "includes on", &[("www/with.html", &(long + &parts)), ("www/without.html", &parts)]);
    for path in ["/with.html", "/without.html"] {
        let text = page(&server, path, "");
        assert_eq!(text.matches("yes").count(), 1, "{path}: {text}");
        assert!(!text.contains("no"), "{path}: {text}");
    }
    assert!(server.logged("more than 16 MB"));
}

#[test]
fn a_file_for_nginx_works_as_it_is() {
    let origin = application();
    let config = format!(
        "events {{}}\nhttp {{\n    server {{\n        listen 127.0.0.1:0;\n        root www;\n        ssi on;\n        ssi_types text/plain;\n        \
         location /app/ {{ proxy_pass http://{0}; }}\n        location /off/ {{ ssi off; }}\n        location = /inner.txt {{ internal; }}\n        location /deep/ {{ deny all; }}\n    }}\n}}\n",
        origin.address
    );
    let files = [
        (
            "www/a.html",
            "<!--# include virtual=\"/app/page?x=$arg_x\" -->;<!--# include virtual=\"/inner.txt\" -->;<!--# echo var=\"uri\" -->;<!--# include file=\"deep/a.txt\" -->",
        ),
        ("www/deep/a.txt", "DEEP"),
        ("www/inner.txt", "I"),
        ("www/menu.txt", "M"),
        ("www/off/a.html", "<!--# include virtual=\"/inner.txt\" -->"),
    ];
    let server = Server::with(&config, &files);
    assert_eq!(page(&server, "/a.html?x=7", ""), "(M|7);I;/a.html;DEEP");
    assert_eq!(server.get("/deep/a.txt").0, 403);
    assert!(page(&server, "/off/a.html", "").starts_with("<!--#"));
}

#[test]
fn a_file_for_apache_works_as_it_is() {
    let origin = application();
    let folder = format!("{}/includes-{}", env!("CARGO_TARGET_TMPDIR"), std::process::id());
    let config = format!(
        "Listen 127.0.0.1:0\nAddType text/html .shtml\nAddOutputFilter INCLUDES .shtml\n<VirtualHost 127.0.0.1:0>\nServerName example.org\n\
         DocumentRoot {folder}\nDirectoryIndex index.shtml\n<Directory {folder}>\nOptions +Includes\nRequire all granted\n</Directory>\n\
         <Directory {folder}/upload>\nOptions -Includes\n</Directory>\nProxyPass /app/ http://{}/app/\n<Location /app/>\nOptions +Includes\n\
         SetOutputFilter INCLUDES\n</Location>\n</VirtualHost>\n",
        origin.address
    );
    let line = "<!--#include virtual=\"/menu.txt\" -->";
    let own = format!("[{line}<!--#if expr=\"$QUERY_STRING = /x=/\" -->x<!--#endif -->]");
    let files = [("index.shtml", &*own), ("a.html", line), ("upload/a.shtml", line), ("menu.txt", "MENU"), ("deep/a.shtml", line)];
    for (name, text) in files {
        let file = std::path::Path::new(&folder).join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    let server = Server::with(&config, &[]);
    assert_eq!(page(&server, "/", ""), "[MENU]");
    assert_eq!(page(&server, "/index.shtml?x=1", ""), "[MENUx]");
    assert_eq!(page(&server, "/deep/a.shtml", ""), "MENU");
    assert_eq!(page(&server, "/app/page?x=1", ""), "(MENU|1)");
    for target in ["/a.html", "/upload/a.shtml"] {
        assert_eq!(page(&server, target, ""), line, "{target}");
    }
    std::fs::remove_dir_all(folder).unwrap();
}
