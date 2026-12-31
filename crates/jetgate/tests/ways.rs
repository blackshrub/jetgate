//! Checks that the rules of the firewall judge a request on every way to an application, that no application gets what they have refused, and
//! that none gets a request that announces more than follows.
mod common;

use common::{origin::*, *};
use std::{
    io::{BufReader, Write},
    thread,
    time::Duration,
};

const RULES: &str = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 8000000\nSecRequestBodyNoFilesLimit 8000000\n\
                     SecRule ARGS:bad \"@streq 1\" \"id:1,phase:2,deny,status:403,msg:'A bad word'\"\n\
                     SecRule REQUEST_HEADERS:X-Bad \"@streq 1\" \"id:2,phase:1,deny,status:403,msg:'A bad header'\"\n\
                     SecRule RESPONSE_HEADERS:X-Secret \"@streq 1\" \"id:3,phase:3,deny,status:403,msg:'A secret'\"\n";
const FORM: &str = "Content-Type: application/x-www-form-urlencoded\r\n";
/// It lets the bad word pass, and knows another one.
const OTHER: &str = "SecRuleEngine On\nSecRule ARGS:strange \"@streq 1\" \"id:4,phase:2,deny,status:403,msg:'A strange word'\"\n";

/// An application that says yes to every question, and leads on whoever comes to `/sent/`.
fn house() -> Origin {
    Origin::new(|head, _, stream| match target(head) {
        path if path.starts_with("/sent/") => {
            let query = path.split_once('?').map_or("", |(_, query)| query);
            reply(stream, 200, &format!("X-Accel-Redirect: /inner/a?{query}\r\n"), b"");
        }
        path if path.starts_with("/secret") => reply(stream, 200, "X-Secret: 1\r\n", b"secret"),
        _ => reply(stream, 200, "", b"from the house"),
    })
}

fn site(lines: &str, house: &Origin) -> Server {
    let lines = lines.replace("HOUSE", &house.address.to_string());
    let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules rules.conf\n{lines}\n}}\n");
    let users = "anna:$2b$04$DN8gXTV8VMlJE.6wB3XHTu.zSDbzQSYTCxjJjYAEnBr3PdeB8FY6e\n";
    let page = "<p>no</p><!--#include virtual=\"/house/part\" -->";
    let files = [("rules.conf", RULES), ("other.conf", OTHER), ("users", users), ("www/page.html", page), ("www/plain.html", "plain page")];
    Server::with(&site, &files)
}

fn post(server: &Server, path: &str, body: &str) -> (u16, Vec<u8>) {
    let head = format!("POST {path} HTTP/1.1\r\nHost: example.org\r\n{FORM}Connection: close\r\nContent-Length: {}\r\n\r\n", body.len());
    parts(&server.send(&(head + body)))
}

/// What the application has got apart from questions.
fn got(house: &Origin) -> Vec<String> {
    let all = std::mem::take(&mut *house.seen.lock().unwrap());
    all.into_iter().filter(|text| !target(text).starts_with("/verify")).collect()
}

#[test]
fn the_rules_judge_a_request_on_every_way_to_an_application() {
    let house = house();
    let server = site(
        "app HOUSE
        /free/* {\nrules off\nfiles www\nerrors 404 @house\n}
        /asked/* {\nrules off\nask HOUSE/verify\nfiles www\ntry {path} @house\n}
        /sent/* {\nrules off\napp HOUSE\n}
        /watched/* {\nrules watch\nfiles www\nerrors 404 @house\n}
        /others/* {\nrules other.conf\nfiles www\ntry {path} @house\n}
        /shut/* {\ndeny all\nerrors 403 @house\n}
        /closed/* {\ndeny all\nerrors 403 /house/closed\n}
        /members/* {\nlogin ./users\nerrors 401 @house\n}
        /over/* {\nlimit 1/h per client burst 0\nerrors 429 @house\n}
        /down/* {\nrules off\napp 127.0.0.1:1\nerrors 502 @house\n}
        @house {\napp HOUSE\n}",
        &house,
    );
    server.get("/over/first");
    // The status without the bad word, with it, and whether the application gets a form as well.
    for (way, good, bad, has_forms) in [
        ("free", 404, 404, true),
        ("asked", 200, 403, true),
        ("sent", 200, 403, false),
        ("watched", 404, 404, true),
        ("others", 200, 403, true),
        ("shut", 403, 403, true),
        ("closed", 403, 403, false),
        ("members", 401, 401, true),
        ("over", 429, 429, true),
        ("down", 502, 502, true),
    ] {
        got(&house);
        assert_eq!(server.get(&format!("/{way}/a?good=1")), (good, b"from the house".to_vec()), "{way}");
        assert!(got(&house).iter().any(|text| text.contains("good=1")), "{way} leads to the application");
        let (status, text) = server.get(&format!("/{way}/a?bad=1"));
        assert_eq!((status, text == b"from the house"), (bad, false), "{way}");
        // The first application stands in a block without rules.
        let is_past = |text: &String| text.contains("bad=1") && !(way == "sent" && target(text).starts_with("/sent/"));
        assert_eq!(got(&house).iter().find(|text| is_past(text)), None, "{way}");
        if has_forms {
            assert_eq!(post(&server, &format!("/{way}/a"), "good=1&more=2"), (good, b"from the house".to_vec()), "{way}");
            assert!(got(&house).iter().any(|text| text.ends_with("\r\n\r\ngood=1&more=2")), "{way}: a form");
            assert_ne!(post(&server, &format!("/{way}/a"), "bad=1&more=2").1, b"from the house", "{way}");
            assert_eq!(got(&house).iter().find(|text| text.contains("bad=1")), None, "{way}: a form");
        }
    }
    // What another block lets pass, its own rules do not.
    assert_eq!(server.get("/others/a?strange=1").0, 403);
    assert!(server.logged("refused at example.org GET /shut/a:"), "it stands in the log");
}

#[test]
fn a_body_that_is_here_already_is_judged_and_arrives_whole() {
    let house = Origin::new(|_, _, stream| reply(stream, 200, "", b"from the house"));
    let lines = "/off/* {\nrules off\nbuffer requests 10MB\napp 127.0.0.1:1\nerrors 502 @house\n}
        /others/* {\nrules other.conf\nbuffer requests 10MB\napp 127.0.0.1:1\nerrors 502 @house\n}
        @house {\napp HOUSE\n}";
    let server = site(lines, &house);
    for size in [100, 100_000, 300_000, 4_000_000] {
        for way in ["off", "others"] {
            let rest = "x".repeat(size);
            assert_eq!(post(&server, &format!("/{way}/a"), &format!("good=1&more={rest}")).1, b"from the house", "{way} {size}");
            let all = got(&house);
            assert!(all.len() == 1 && all[0].ends_with(&format!("\r\n\r\ngood=1&more={rest}")), "{way} {size}");
            assert_ne!(post(&server, &format!("/{way}/a"), &format!("more={rest}&bad=1")).1, b"from the house", "{way} {size}");
            assert!(got(&house).is_empty(), "{way} {size}");
        }
    }
}

#[test]
fn what_goes_out_beside_a_request_is_judged_by_the_rules_of_its_block() {
    let house = house();
    let server = site(
        "/pages/* {\nrules off\nfiles www\nincludes on\n}
        /asks/* {\nrules off\nask /verify\nrespond 200 yes\n}
        /copies/* {\nrules off\ncopy /house/copy\nfile www/plain.html\n}
        /verify {\napp HOUSE\n}
        /house/* {\napp HOUSE\n}",
        &house,
    );
    for (header, is_good) in [("X-Good: 1\r\n", true), ("X-Bad: 1\r\n", false)] {
        house.seen.lock().unwrap().clear();
        let page = ask(&server, "/pages/page.html", header);
        assert_eq!(page.contains("from the house"), is_good, "{page}");
        assert_eq!(ask(&server, "/asks/a", header).starts_with("HTTP/1.1 200"), is_good);
        assert!(ask(&server, "/copies/a", header).ends_with("plain page"));
        // Nobody waits for a copy.
        thread::sleep(Duration::from_millis(300));
        let mut seen: Vec<_> = house.seen.lock().unwrap().iter().map(|text| target(text).to_owned()).collect();
        seen.sort();
        assert_eq!(seen, if is_good { &["/house/copy", "/house/part", "/verify"][..] } else { &[] }, "{header}");
    }
}

#[test]
fn no_application_gets_what_the_rules_have_refused() {
    let house = house();
    let app = "app HOUSE\n/secret app HOUSE\n@house {\napp HOUSE\n}\n/house/* {\napp HOUSE\n}\n/files/* {\nfiles www\n}";
    for page in ["@house", "/house/denied", "as page /house/denied"] {
        let server = site(&format!("{app}\nerrors 403 {page}"), &house);
        for (status, text) in [server.get("/a?bad=1"), post(&server, "/a", "bad=1")] {
            assert_eq!((status, text.starts_with(b"403 Forbidden")), (403, true), "{page}");
        }
        assert_eq!(got(&house), Vec::<String>::new(), "{page}");
        // The application may say again what nobody was to read.
        let (status, text) = server.get("/secret");
        assert_eq!((status, text.starts_with(b"403 Forbidden"), got(&house).len()), (403, true, 1), "{page}");
    }
    // A file or a text of the site is as good as ever, but no part of it comes from an application.
    let server = site("app HOUSE\nerrors 403 /page.html\n/page.html {\nfiles www\nincludes on\n}\n/house/* {\napp HOUSE\n}", &house);
    let (status, text) = server.get("/a?bad=1");
    assert!(status == 403 && text.starts_with(b"<p>no</p>") && !String::from_utf8(text).unwrap().contains("from the house"));
    let server = site("app HOUSE\nerrors 403 @no\n@no {\nrespond 403 \"please write to us\"\n}", &house);
    assert_eq!(server.get("/a?bad=1"), (403, b"please write to us".to_vec()));
    assert_eq!(got(&house), Vec::<String>::new());
}

#[test]
fn a_refused_request_is_not_copied() {
    let (house, second) = (house(), house());
    let lines = format!(
        "copy {}\napp HOUSE
        /shut/* {{\ndeny all\nerrors 403 /plain.html\n}}
        /plain.html file www/plain.html
        /members/* login ./users
        /over/* limit 1/h per client burst 0
        /free/* {{\nrules off\ncopy off\ntry {{path}} @house\n}}
        /later/* {{\nrules off\nask HOUSE/verify\ntry {{path}} @house\n}}
        @house {{\napp HOUSE\n}}",
        second.address
    );
    let server = site(&lines, &house);
    server.get("/over/first");
    for (way, status) in [("any", 403), ("shut", 403), ("members", 401), ("over", 429), ("free", 403), ("later", 403)] {
        assert_eq!(server.get(&format!("/{way}/a?bad=1")).0, status, "{way}");
        assert_eq!(post(&server, &format!("/{way}/a"), "bad=1").0, status, "{way}");
    }
    assert_eq!(server.get("/any/good").0, 200);
    thread::sleep(Duration::from_millis(300));
    let all: Vec<_> = got(&second).iter().map(|text| target(text).to_owned()).collect();
    assert_eq!(all, ["/over/first", "/any/good"]);
}

/// A form that never comes to its end is refused, and its page lies at the application, which must not wait for the form.
#[test]
fn the_page_for_an_error_is_asked_for_without_a_body() {
    let house = house();
    let lines = "timeout body 1s\nupload 100\napp HOUSE\nerrors 408 413 PAGE\n@house {\napp HOUSE\n}";
    for (page, has_page) in [("/house/late", true), ("@house", false)] {
        let server = site(&lines.replace("PAGE", page), &house);
        let half = format!("POST /form HTTP/1.1\r\nHost: example.org\r\n{FORM}Content-Length: 60\r\n\r\ngood=1");
        let large = format!("POST /form HTTP/1.1\r\nHost: example.org\r\n{FORM}Transfer-Encoding: chunked\r\n\r\nc8\r\n{:0>200}\r\n", "a");
        for (sent, wanted) in [(half, 408), (large, 413)] {
            got(&house);
            let mut stream = server.connect();
            stream.write_all(sent.as_bytes()).unwrap();
            let (status, text) = next_answer(&mut BufReader::new(stream));
            assert_eq!((status, text == b"from the house"), (wanted, has_page), "{page}");
            let all = got(&house);
            assert_eq!(all.len(), usize::from(has_page), "{all:?}");
            assert!(
                all.iter().all(|text| text.starts_with("GET /house/late HTTP/1.1\r\n") && field(text, "content-length").is_none()),
                "{all:?}"
            );
            // Whoever comes next is heard from the first byte on.
            for n in 0..4 {
                assert_eq!(server.get(&format!("/next/{n}")), (200, b"from the house".to_vec()));
            }
            assert_eq!(got(&house).len(), 4);
        }
    }
}

/// The rules read the body before they judge. If it does not come to its end, they judge what leads to the page for the error.
#[test]
fn the_page_for_a_body_that_was_not_read_is_judged() {
    let house = house();
    let server = site("timeout body 1s\nupload 100\napp HOUSE\nerrors 408 413 /house/late", &house);
    let head = |query: &str, length: &str| format!("POST /form?{query} HTTP/1.1\r\nHost: example.org\r\n{FORM}{length}\r\n\r\n");
    let large = format!("c8\r\n{:0>200}\r\n", "a");
    for (length, body, status) in [("Content-Length: 60", "more=1", 408), ("Transfer-Encoding: chunked", &*large, 413)] {
        for (query, has_page) in [("good=1", true), ("bad=1", false)] {
            got(&house);
            let mut stream = server.connect();
            stream.write_all((head(query, length) + body).as_bytes()).unwrap();
            let (found, text) = next_answer(&mut BufReader::new(stream));
            assert_eq!((found, text == b"from the house"), (status, has_page), "{status} {query}");
            assert_eq!(got(&house).iter().any(|text| text.contains(query)), has_page, "{status} {query}");
        }
    }
}

/// The answer to HEAD has no body, but some applications send one a moment later.
#[test]
fn a_late_body_is_no_answer_for_somebody_else() {
    let house = Origin::new(|head, _, stream| {
        if !head.starts_with("HEAD ") {
            return reply(stream, 200, "", b"mine");
        }
        let late = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", late.len()).as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(30));
        let _ = stream.write_all(late);
    });
    let server = site("app HOUSE", &house);
    let mut from = BufReader::new(server.connect());
    for _ in 0..5 {
        from.get_mut().write_all(b"HEAD /a HTTP/1.1\r\nHost: example.org\r\n\r\n").unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(std::io::BufRead::read_line(&mut from, &mut head).unwrap() > 0);
        }
        from.get_mut().write_all(request("/b", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut from), (200, b"mine".to_vec()));
    }
}
