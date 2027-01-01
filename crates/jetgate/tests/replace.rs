//! Checks texts in answers that others take the place of.
mod common;

use common::{forms::*, origin::*, *};
use std::{io::Write, thread, time::Duration};

const HTML: &str = "Content-Type: text/html; charset=utf-8\r\nETag: \"one\"\r\nLast-Modified: Sat, 26 Dec 2026 08:00:00 GMT\r\n";
const CODINGS: [&str; 4] = ["", "gzip", "br", "zstd"];

/// The page of the application, and what becomes of it.
fn page(length: usize, new: &str) -> String {
    let rows: String = (0..length / 40).map(|n| format!("<p>row {n} of the old name, {}</p>\n", n * 7919 % 1000)).collect();
    let rows = if new == "</HEAD>" { rows } else { rows.replace("old name", "new one") };
    format!("<html><head><title>Old Name</title>{new}<body>{rows}</head></body></html>")
        .replace("Old Name", if new == "</HEAD>" { "Old Name" } else { "new one" })
}

/// The head of an answer in small letters, and its body as somebody reads it.
fn read(answer: &[u8]) -> (String, String) {
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n").expect("an answer with a head") + 4;
    let head = String::from_utf8(answer[..end].to_vec()).unwrap().to_ascii_lowercase();
    let coding = head.split("content-encoding: ").nth(1).map_or("", |rest| rest.split("\r\n").next().unwrap()).to_owned();
    let body = parts(answer).1;
    (head, String::from_utf8(if body.is_empty() { body } else { open(&coding, &body) }).unwrap())
}

fn get(server: &Server, target: &str, coding: &str, lines: &str) -> (String, String) {
    let offer = if coding.is_empty() { String::new() } else { format!("Accept-Encoding: {coding}\r\n") };
    let (head, body) = read(&server.send(&request(target, &format!("{offer}{lines}Connection: close\r\n"))));
    assert_eq!(head.contains(&format!("content-encoding: {coding}\r\n")), !coding.is_empty() && body.len() > 1000, "{target}\n{head}");
    (head, body)
}

/// Nothing that was true for the bytes of the old text may be said of the new one.
#[track_caller]
fn says_nothing_old(head: &str) {
    for name in ["etag", "last-modified", "accept-ranges", "digest", "content-range"] {
        assert!(!head.contains(&format!("\r\n{name}: ")), "{name} in\n{head}");
    }
}

const LINES: &str = "replace </head> \"<script src=/{query.for}.js></script></head>\" once\nreplace \"old NAME\" \"new one\"";

#[test]
fn files_change_on_their_way() {
    for has_ring in [true, false] {
        let long = page(300_000, "</HEAD>");
        let files = [
            ("www/a.html", &page(4_000, "</HEAD>")[..]),
            ("www/a.html.gz", "not to be used"),
            ("www/long.html", &long),
            ("www/a.css", "/* old name </head> */"),
            ("www/none.html", ""),
            ("www/404.html", "<head></head> old name"),
        ];
        let lines = format!("files www\nerrors 404 /404.html\n{LINES}\n/text {{\ndefault-type text/html\nrespond 200 \"an Old Name\"\n}}");
        let server = Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &files, has_ring);
        for coding in CODINGS {
            for (path, length) in [("/a.html", 4_000), ("/long.html", 300_000)] {
                // Whoever wants only a part, or has it already, gets the whole new one.
                for more in ["", "Range: bytes=0-9\r\n", "If-None-Match: *\r\n", "If-Modified-Since: Sat, 26 Dec 2099 08:00:00 GMT\r\n"] {
                    let (head, body) = get(&server, &format!("{path}?for=me"), coding, more);
                    assert!(body == page(length, "<script src=/me.js></script></head>"), "{path} as {coding:?} {more}");
                    has(&head, &["http/1.1 200 ok\r\n", "content-type: text/html"]);
                    says_nothing_old(&head);
                }
            }
        }
        let head = String::from_utf8(server.send("HEAD /a.html HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 ") && !head.to_ascii_lowercase().contains("content-length"), "{head}");
        says_nothing_old(&head);
        // Other types stay as they are, with all that belongs to them.
        let (head, body) = get(&server, "/a.css", "", "");
        assert_eq!(body, "/* old name </head> */");
        has(&head, &["etag: ", "last-modified: ", "accept-ranges: bytes\r\n"]);
        assert_eq!(get(&server, "/none.html", "", "").1, "");
        let (head, body) = get(&server, "/nothing?for=all", "", "");
        has(&head, &["http/1.1 404 "]);
        assert_eq!(body, "<head><script src=/all.js></script></head> new one");
        let (head, body) = get(&server, "/text", "", "");
        has(&head, &["content-length: 10\r\n"]);
        assert_eq!(body, "an new one");
    }
}

/// An application with the same page in all ways in which one can come.
fn application() -> Origin {
    Origin::new(|head, _, stream| {
        let text = page(30_000, "</HEAD>");
        let bytes = text.as_bytes();
        match target(head).split('?').next().unwrap() {
            "/whole" => reply(stream, 200, &format!("{HTML}Accept-Ranges: bytes\r\n"), bytes),
            "/digest" => reply(stream, 200, &format!("{HTML}Digest: sha-256=abc\r\n"), bytes),
            "/kept" => reply(stream, 200, &format!("{HTML}Cache-Control: max-age=600\r\n"), bytes),
            "/part" if head.contains("Range: ") => {
                let lines = format!("{HTML}Content-Range: bytes 0-99/{}\r\n", bytes.len());
                reply(stream, 206, &lines, &bytes[..100]);
            }
            "/part" => reply(stream, 200, HTML, bytes),
            "/data" => reply(stream, 200, "Content-Type: application/json\r\nETag: \"two\"\r\n", b"{\"a\": \"old name\"}"),
            "/pressed" => reply(stream, 200, "Content-Type: text/html\r\nContent-Encoding: gzip\r\n", b"old name"),
            "/pieces" => {
                let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n{HTML}Transfer-Encoding: chunked\r\n\r\n").as_bytes());
                // The text comes in two parts, and the visitor has the start of the page meanwhile.
                let cut = text.find("</HEAD>").unwrap() + 3;
                for part in [&bytes[..cut], &bytes[cut..cut + 2], &bytes[cut + 2..]] {
                    let _ = stream.write_all(&chunked(part, 5_000)[..]).and_then(|()| stream.flush());
                    thread::sleep(Duration::from_millis(30));
                }
            }
            other => panic!("{other}"),
        }
    })
}

#[test]
fn answers_of_applications_change_on_their_way() {
    let origin = application();
    for has_ring in [true, false] {
        let lines = format!("app {}\ncache 1m\nheader X-Cache {{cache}}\n{LINES}", origin.address);
        let server = Server::begin(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[], has_ring);
        let wanted = |who: &str| page(30_000, &format!("<script src=/{who}.js></script></head>"));
        for coding in CODINGS {
            for path in ["/whole", "/part", "/kept"] {
                for more in ["", "Range: bytes=0-99\r\n"] {
                    let (head, body) = get(&server, &format!("{path}?for=me"), coding, more);
                    assert!(body == wanted("me"), "{path} as {coding:?} {more}\n{head}");
                    has(&head, &["http/1.1 200 "]);
                    says_nothing_old(&head);
                }
            }
        }
        let (head, body) = read(&server.send(&request("/digest?for=me", "Connection: close\r\n")));
        assert_eq!(body, wanted("me"));
        says_nothing_old(&head);
        // It is asked for without a coding, because nothing could be found in another form.
        let asked = origin.asked("/whole?for=me").concat().to_ascii_lowercase();
        assert!(!asked.contains("accept-encoding"), "{asked}");
        let (head, body) = get(&server, "/data", "", "");
        assert_eq!(body, "{\"a\": \"old name\"}");
        has(&head, &["etag: \"two\"\r\n", "content-length: 17\r\n"]);
    }
}

/// An application that has a page in parts, and says what a visitor must not see in it.
fn in_parts() -> Origin {
    Origin::new(|head, _, stream| {
        let text = b"<p>see http://10.0.0.7:3000/</p><!--#if expr=\"$remote_user = boss\" -->10.0.0.7 for the boss<!--#endif -->";
        let kind = if target(head) == "/data" { "application/json" } else { "text/html" };
        let asked = head.to_ascii_lowercase();
        let parts = match target(head) {
            "/always" => Some(format!("Content-Type: {kind}\r\n")),
            _ if !asked.contains("\r\nrange: ") => None,
            // Only who asks for several parts gets an envelope, and only who has the page already is not told its type again.
            "/several" if asked.contains(",") => Some("Content-Type: multipart/byteranges; boundary=x\r\n".to_owned()),
            "/untold" if asked.contains("\r\nif-range: ") => Some(String::new()),
            _ => Some(format!("Content-Type: {kind}\r\n")),
        };
        match parts {
            Some(kind) => reply(stream, 206, &format!("{kind}Content-Range: bytes 0-{}/{}\r\n", text.len() - 1, text.len()), text),
            None => reply(stream, 200, &format!("Content-Type: {kind}\r\nCache-Control: no-store\r\n"), text),
        }
    })
}

#[test]
fn a_part_of_a_page_shows_nothing_that_the_whole_one_hides() {
    let origin = in_parts();
    for kept in ["", "cache 1m\n", "cache 1m\ncache-parts on\n"] {
        for (line, wanted) in [
            ("replace http://10.0.0.7:3000 https://example.org\nreplace 10.0.0.7 nobody", "<p>see https://example.org/</p><!--#if"),
            ("includes responses on", "<p>see http://10.0.0.7:3000/</p>"),
        ] {
            let lines = format!("app {}\n{kept}{line}", origin.address);
            let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[]);
            for path in ["/one", "/several", "/untold"] {
                for range in ["", "Range: bytes=0-\r\n", "Range: bytes=0-3,9-\r\nIf-Range: \"a\"\r\n"] {
                    for (method, length) in [("GET", ""), ("GET", "Content-Length: 2\r\n"), ("POST", "Content-Length: 2\r\n")] {
                        let asked = format!("{method} {path} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{range}{length}\r\n");
                        let (head, body) = read(&server.send(&if length.is_empty() { asked } else { asked + "hi" }));
                        let hides = !body.contains("boss<") || line.starts_with("replace") && !body.contains("10.0.0.7");
                        assert!(
                            head.starts_with("http/1.1 200 ") && body.starts_with(wanted) && hides,
                            "{kept}{line}: {method} {path} {range}\n{head}{body}"
                        );
                    }
                }
            }
            // A part that nobody has asked for cannot be made whole. With "cache-parts", jetgate has asked for it, and puts the page together.
            let (head, body) = read(&server.send(&request("/always", "Connection: close\r\n")));
            if kept.contains("parts") {
                assert!(head.starts_with("http/1.1 200 ") && body.starts_with(wanted), "{kept}{line}\n{head}{body}");
            } else {
                assert!(head.starts_with("http/1.1 502 ") && !body.contains("10.0.0.7"), "{kept}{line}\n{head}{body}");
                assert!(server.logged("it sends a part of a page that was asked for as a whole"));
            }
            // Other types come in parts as before.
            let (head, body) = read(&server.send(&request("/data", "Range: bytes=0-\r\nConnection: close\r\n")));
            assert!(head.starts_with("http/1.1 206 ") && body.contains("10.0.0.7:3000"), "{line}\n{head}{body}");
        }
    }
}

/// Interfaces of databases such as PostgREST send 206 for some rows of a list, also if nobody has asked for a part. That is no part of a text.
#[test]
fn some_rows_of_a_list_are_a_whole_text() {
    let origin = Origin::new(|head, _, stream| {
        let asked = head.to_ascii_lowercase();
        let counted = if target(head) == "/rows" { "Content-Range: 0-1/9\r\n" } else { "" };
        let range = asked.split("\r\nrange: ").nth(1).map_or("none", |rest| rest.split("\r\n").next().unwrap());
        // The last one has parts of its bytes, and does not say which ones.
        let status = if target(head) == "/unsaid" && range == "none" { 200 } else { 206 };
        let text = format!("[{{\"at\": \"http://10.0.0.7:3000/\", \"range\": \"{range}\"}}]");
        reply(stream, status, &format!("Content-Type: application/json\r\n{counted}"), text.as_bytes());
    });
    for kept in ["", "cache 1m\n"] {
        let lines = format!("app {}\n{kept}replace http://10.0.0.7:3000 https://example.org in application/json", origin.address);
        let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[]);
        let ask = |method: &str, path: &str, range: &str| {
            let body = if method == "POST" { "Content-Length: 2\r\n\r\nhi" } else { "\r\n" };
            let (head, body) =
                read(&server.send(&format!("{method} {path} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{range}{body}")));
            assert!(body.starts_with("[{\"at\": \"https://example.org/\""), "{kept}{method} {path} {range}\n{head}{body}");
            (head, body)
        };
        for method in ["GET", "POST"] {
            for (range, name) in [("", "none"), ("Range-Unit: items\r\nRange: 0-1\r\n", "0-1"), ("Range: items=0-1\r\n", "items=0-1")] {
                for path in ["/rows", "/plain"] {
                    let (head, body) = ask(method, path, range);
                    assert!(head.starts_with("http/1.1 206 "), "{kept}{method} {path} {range}\n{head}");
                    assert_eq!(head.contains("\r\ncontent-range: 0-1/9\r\n"), path == "/rows", "{head}");
                    // A page for everybody is asked for without what this visitor wants.
                    assert!(body.contains(&format!("\"{name}\"")) || !kept.is_empty() && method == "GET", "{kept}{method} {range}\n{body}");
                }
            }
            let (head, body) = ask(method, "/unsaid", "Range: bytes=0-\r\n");
            assert!(head.starts_with("http/1.1 200 ") && body.contains("none"), "{kept}{method}\n{head}{body}");
        }
    }
}

#[test]
fn a_kept_page_changes_for_each_visitor_anew() {
    let origin = application();
    let address = origin.address;
    let lines = format!("app {address}\ncache 1m\ncache-key {{path}}\nheader X-Cache {{cache}}\n{LINES}");
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[]);
    for (number, who) in ["one", "two", "one"].into_iter().enumerate() {
        for coding in CODINGS {
            let (head, body) = get(&server, &format!("/kept?for={who}"), coding, "");
            assert!(body == page(30_000, &format!("<script src=/{who}.js></script></head>")), "{who} as {coding:?}\n{head}");
            has(&head, &[if number == 0 && coding.is_empty() { "x-cache: miss" } else { "x-cache: hit" }]);
            says_nothing_old(&head);
        }
    }
    assert_eq!(origin.seen.lock().unwrap().len(), 1, "the page is asked for once");
}

#[test]
fn a_text_may_come_in_two_parts() {
    let origin = Origin::new(|_, _, stream| {
        let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n{HTML}Transfer-Encoding: chunked\r\n\r\n").as_bytes());
        for part in ["8\r\n<head></\r\n", "2\r\nhe\r\n", "d\r\nad>an old nam\r\n", "0\r\n\r\n"] {
            let _ = stream.write_all(part.as_bytes());
            thread::sleep(Duration::from_millis(30));
        }
    });
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\n{LINES}\n}}\n", origin.address), &[]);
    let (head, body) = get(&server, "/?for=it", "", "");
    has(&head, &["transfer-encoding: chunked\r\n"]);
    // What only looks like the beginning of a text comes in the end.
    assert_eq!(body, "<head><script src=/it.js></script></head>an old nam");
}

#[test]
fn an_answer_that_is_compressed_already_stays_as_it_is() {
    let origin = application();
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\n{LINES}\n}}\n", origin.address), &[]);
    let answer = String::from_utf8(server.send(&request("/pressed", "Connection: close\r\n"))).unwrap();
    has(&answer, &["Content-Encoding: gzip\r\n", "\r\n\r\nold name"]);
    assert!(server.logged("compresses its answers with gzip although it is not asked to, and \"replace\" finds no text in them"));
}
