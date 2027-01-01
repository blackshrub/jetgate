//! Checks what somebody gets who opens a folder without an index.
mod common;

use common::{origin::*, *};
use std::{
    env,
    fs::{self, File},
    os::unix::fs::{lchown, symlink},
    path::Path,
    process,
    time::{Duration, UNIX_EPOCH},
};

const PAGE: &str = "Accept: text/html\r\n";
const JSON: &str = "Accept: application/json\r\n";

fn start(lines: &str, files: &[(&str, &str)]) -> Server {
    Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{lines}\n}}"), files)
}

/// Says that this was changed on 28 December 2026 at 14:05.
fn date(path: &Path) {
    File::open(path).unwrap().set_modified(UNIX_EPOCH + Duration::from_secs(1_798_466_700)).unwrap();
}

/// The names in a list, in their order.
#[track_caller]
fn names(server: &Server, target: &str) -> Vec<String> {
    let answer = ask(server, target, JSON);
    has(&answer, &["HTTP/1.1 200 ", "\r\ncontent-type: application/json\r\n"]);
    answer.split("{\"name\":\"").skip(1).map(|rest| rest.split("\",\"type\"").next().unwrap().to_owned()).collect()
}

#[test]
fn listings_keep_consecutive_spaces() {
    let server = start("list on", &[("www/pub/a b.txt", "one"), ("www/pub/a  b.txt", "two")]);
    let page = ask(&server, "/pub/", PAGE);
    has(
        &page,
        &["white-space:break-spaces", "<a href=\"a%20b.txt\"><span>a b.txt</span>", "<a href=\"a%20%20b.txt\"><span>a  b.txt</span>"],
    );
    assert_eq!(server.get("/pub/a%20b.txt"), (200, b"one".to_vec()));
    assert_eq!(server.get("/pub/a%20%20b.txt"), (200, b"two".to_vec()));
}

#[test]
fn a_folder_shows_what_is_in_it() {
    let files = [
        ("www/pub/b.txt", "12345"),
        ("www/pub/A.txt", ""),
        ("www/pub/a b/c.txt", "c"),
        ("www/pub/50% #1?.txt", "x"),
        ("www/pub/javascript:alert(1)", "x"),
        ("www/pub/<script>alert(1)<&\"{rows}.txt", "x"),
        ("www/pub/.hidden", "x"),
        ("www/with/index.html", "the index"),
    ];
    let server = start("list on", &files);
    let folder = server.folder.join("www/pub");
    ["b.txt", "a b"].iter().for_each(|name| date(&folder.join(name)));
    let page = ask(&server, "/pub/", PAGE);
    let parts_of_it = [
        "HTTP/1.1 200 ",
        "\r\ncontent-type: text/html; charset=utf-8\r\n",
        "\r\nvary: accept\r\n",
        "<title>Files in /pub/</title>",
        "<a href=\"../\">",
        "<a href=\"a%20b/\"><b>a b/</b> <span>28 Dec 2026 14:05</span></a>",
        "<a href=\"b.txt\"><span>b.txt</span> <span>5 B</span> <span>28 Dec 2026 14:05</span></a>",
        "<a href=\"javascript%3Aalert%281%29\">",
        "<span>&lt;script&gt;alert(1)&lt;&amp;&quot;&#123;rows}.txt</span>",
    ];
    has(&page, &parts_of_it);
    assert!(!page.contains(".hidden") && !page.contains("<script"), "{page}");
    let all = ["a b", "50% #1?.txt", "<script>alert(1)<&\\\"{rows}.txt", "A.txt", "b.txt", "javascript:alert(1)"];
    assert_eq!(names(&server, "/pub/"), all);
    // Every link leads to what it names.
    let links: Vec<&str> = page.split("href=\"").skip(1).map(|rest| rest.split('"').next().unwrap()).collect();
    assert_eq!(links.len(), all.len() + 1);
    for link in links {
        assert_eq!(server.get(&format!("/pub/{link}")).0, 200, "{link}");
    }

    has(&ask(&server, "/pub?a=1", ""), &["HTTP/1.1 301 ", "\r\nlocation: /pub/?a=1\r\n"]);
    assert!(!ask(&server, "/", PAGE).contains("href=\"../\""), "there is nothing above the first folder");
    assert_eq!(server.get("/with/"), (200, b"the index".to_vec()));
    let send = |method: &str| {
        let raw = request("/pub/", &format!("{PAGE}Content-Length: 0\r\nConnection: close\r\n")).replacen("GET", method, 1);
        String::from_utf8_lossy(&server.send(&raw)).into_owned()
    };
    let (head, length) = (send("HEAD"), page.split_once("\r\n\r\n").unwrap().1.len());
    has(&head, &["HTTP/1.1 200 ", &format!("\r\ncontent-length: {length}\r\n")]);
    assert!(head.ends_with("\r\n\r\n"), "{head}");
    has(&send("POST"), &["HTTP/1.1 405 "]);
}

#[test]
fn programs_get_json() {
    let files = [("www/a/1.txt", "one"), ("www/a/b/2.txt", "two"), ("www/json/1.txt", "one"), ("www/off/1.txt", "one")];
    let server = start("list on\n/json/* { list json }\n/off/* { list off }", &files);
    let folder = server.folder.join("www/a");
    ["1.txt", "b"].iter().for_each(|name| date(&folder.join(name)));
    let time = "\"mtime\":\"Mon, 28 Dec 2026 14:05:00 GMT\"";
    let all =
        format!("[\n{{\"name\":\"b\",\"type\":\"directory\",{time}}},\n{{\"name\":\"1.txt\",\"type\":\"file\",{time},\"size\":3}}\n]\n");
    let answer = ask(&server, "/a/", JSON);
    assert!(answer.ends_with(&all), "{answer}");
    for accept in [
        "Accept: application/json, text/html;q=0\r\n",
        "Accept: text/html;q=0.2\r\nAccept: Application/JSON;Q=0.8\r\n",
        "Accept: */*, text/html;q=0\r\n",
        "Accept: application/json;profile=\"a;q=0,b\", text/html;q=0.5\r\n",
    ] {
        assert!(ask(&server, "/a/", accept).ends_with(&all), "{accept}");
    }
    for accept in [
        "Accept: text/html, application/json;q=0.5\r\n",
        "Accept: application/json;q=0\r\n",
        "Accept: application/*, application/json;q=0, text/html;q=0.1\r\n",
        "Accept: text/html, application/json\r\n",
        "Accept: */*\r\n",
        "",
    ] {
        has(&ask(&server, "/a/", accept), &["\r\ncontent-type: text/html; charset=utf-8\r\n"]);
    }
    has(&ask(&server, "/json/", PAGE), &["\r\ncontent-type: application/json\r\n", "{\"name\":\"1.txt\""]);
    assert_eq!(server.get("/off/").0, 404);
    fs::create_dir(folder.join("empty")).unwrap();
    has(&ask(&server, "/a/empty/", PAGE), &["HTTP/1.1 200 ", "There are no files to show in this folder.", "href=\"../\""]);
    assert!(ask(&server, "/a/empty/", JSON).ends_with("\r\n\r\n[\n]\n"));
}

#[test]
fn lists_keep_dates_before_1970() {
    let server = start("list on", &[("www/pub/notes.txt", "notes")]);
    let file = File::open(server.folder.join("www/pub/notes.txt")).unwrap();
    file.set_modified(UNIX_EPOCH - Duration::from_secs(1)).unwrap();
    has(&ask(&server, "/pub/", PAGE), &["31 Dec 1969 23:59"]);
    has(&ask(&server, "/pub/", JSON), &["\"mtime\":\"Wed, 31 Dec 1969 23:59:59 GMT\""]);
}

#[test]
fn links_are_shown_if_they_may_be_followed() {
    let files = [("outside/far.txt", "1234"), ("www/on/a.txt", ""), ("www/off/a.txt", ""), ("www/own/a.txt", "")];
    let server = start("list on\n/off/* { links off }\n/own/* { links same-owner }", &files);
    for folder in ["on", "off", "own"] {
        let link = |to: &str, name: &str| symlink(to, server.folder.join("www").join(folder).join(name)).unwrap();
        link("a.txt", "near.txt");
        link("../../outside/far.txt", "out.txt");
        link("../../outside", "folder");
        link("nowhere", "broken.txt");
    }
    let all = ["folder", "a.txt", "near.txt", "out.txt"];
    assert_eq!((names(&server, "/on/"), names(&server, "/own/")), (all.map(str::to_owned).to_vec(), all.map(str::to_owned).to_vec()));
    assert_eq!(names(&server, "/off/"), ["a.txt"]);
    let answer = ask(&server, "/on/", JSON);
    assert!(answer.ends_with(",\"size\":4}\n]\n"), "the size is that of the file: {answer}");
    if lchown(server.folder.join("www/own/out.txt"), Some(12345), None).is_ok() {
        assert_eq!(names(&server, "/own/"), ["folder", "a.txt", "near.txt"]);
    }
}

#[test]
fn what_is_behind_a_login_is_not_for_everybody() {
    let login = Origin::new(|head, _, stream| {
        let is_known = head.to_ascii_lowercase().contains("cookie: session=1");
        reply(stream, if is_known { 200 } else { 401 }, "", b"");
    });
    let files = [
        ("www/members/names.txt", "x"),
        ("www/pub/open.txt", "x"),
        ("www/pub/members/a.txt", "x"),
        ("www/pub/closed/a.txt", "x"),
        ("www/pub/inner/a.txt", "x"),
        ("www/pub/signed.txt", "x"),
    ];
    let at = login.address;
    let lines = format!(
        "list on\n/members/* {{ ask {at}/check }}\n/pub/members/* {{ ask {at}/check }}\n/pub/closed/* {{ deny all }}\n/pub/inner/* {{ allow 10.0.0.0/8 }}
        /pub/signed.txt {{ signed {{query.s}} of \"{{path}} key\" }}"
    );
    let server = start(&lines, &files);
    let closed = ask(&server, "/members/", PAGE);
    assert!(closed.starts_with("HTTP/1.1 401 ") && !closed.contains("names.txt"), "{closed}");
    has(&ask(&server, "/members/", "Cookie: session=1\r\n"), &["HTTP/1.1 200 ", "names.txt"]);
    // A list that everybody can open does not name what asks for more than the list did.
    assert_eq!(names(&server, "/pub/"), ["open.txt"]);
}

#[test]
fn a_long_list_ends_and_says_so() {
    let server = start("list on", &[("www/many/more", "")]);
    let folder = server.folder.join("www/many");
    for number in 0..10_000 {
        File::create(folder.join(number.to_string())).unwrap();
    }
    let page = ask(&server, "/many/", PAGE);
    has(&page, &["\r\nx-incomplete: true\r\n", "This folder has more than 10,000 entries."]);
    assert_eq!(page.matches("<li>").count(), 10_001);
    fs::remove_file(folder.join("more")).unwrap();
    let page = ask(&server, "/many/", PAGE);
    assert!(!page.contains("x-incomplete") && !page.contains("10,000"));
}

#[test]
fn a_configuration_of_nginx_shows_what_it_showed_there() {
    let folder = env::temp_dir().join(format!("jetgate-list-{}", process::id()));
    for name in ["none", "page", "json"] {
        fs::create_dir_all(folder.join(name)).unwrap();
        fs::write(folder.join(name).join("a.txt"), "a").unwrap();
    }
    let config = format!(
        "events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nserver_name example.org;\nroot {};\nautoindex_format json;\nautoindex_exact_size on;\nautoindex_localtime on;
        location /none/ {{ }}\nlocation /page/ {{ autoindex on; autoindex_format html; }}\nlocation /json/ {{ autoindex on; }}\n}}\n}}\n",
        folder.display()
    );
    let server = Server::with(&config, &[]);
    assert_eq!(server.get("/none/").0, 403);
    has(&ask(&server, "/page/", ""), &["HTTP/1.1 200 ", "\r\ncontent-type: text/html; charset=utf-8\r\n", "<span>a.txt</span>"]);
    has(&ask(&server, "/json/", ""), &["HTTP/1.1 200 ", "\r\ncontent-type: application/json\r\n", "{\"name\":\"a.txt\""]);
    fs::remove_dir_all(folder).unwrap();
}
