//! Checks that texts in another encoding arrive as UTF-8.
mod common;

use common::{forms::*, origin::*, *};
use encoding_rs::Encoding;
use std::{env, fs, io::Write, process, thread, time::Duration};

const RUSSIAN: &str = "<p>Съешь ещё этих мягких французских булок</p>";
const JAPANESE: &str = "<p>日本語のページ、表示ソフト</p>";
const CHINESE: &str = "<p>简体中文 𠀀 网页</p>";
const FORM: &str = "<form action=/find><b>Старое имя</b></form>";

/// A text as somebody has written it long ago.
fn written(name: &str, text: &str) -> Vec<u8> {
    let (bytes, _, is_wrong) = Encoding::for_label(name.as_bytes()).unwrap().encode(text);
    assert!(!is_wrong, "{name}");
    bytes.into_owned()
}

/// The head of an answer in small letters, and its body.
fn get(server: &Server, target: &str, lines: &str) -> (String, Vec<u8>) {
    let answer = server.send(&request(target, &format!("{lines}Connection: close\r\n")));
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n").expect("an answer with a head") + 4;
    (String::from_utf8(answer[..end].to_vec()).unwrap().to_ascii_lowercase(), parts(&answer).1)
}

/// Checks a text that has to be in UTF-8. Nothing in its head may belong to the one that it was.
fn is_utf_8(server: &Server, target: &str, kind: &str, text: &str) {
    let (head, body) = get(server, target, "Range: bytes=0-9\r\n");
    has(&head, &["http/1.1 200 ", &format!("content-type: {kind}; charset=utf-8\r\n")]);
    assert_eq!(String::from_utf8(body).unwrap(), text, "{target}\n{head}");
    for name in ["\r\netag:", "\r\nlast-modified:", "\r\naccept-ranges:", "\r\ncontent-range:"] {
        assert!(!head.contains(name), "{target}\n{head}");
    }
}

fn application() -> Origin {
    Origin::new(|head, _, stream| {
        let russian = written("windows-1251", RUSSIAN);
        match target(head) {
            "/silent" => reply(stream, 200, "Content-Type: text/html\r\nETag: \"one\"\r\nAccept-Ranges: bytes\r\n", &russian),
            "/stated" => reply(stream, 200, "Content-Type: text/html; charset=koi8-r\r\n", &written("koi8-r", RUSSIAN)),
            "/utf-8" => reply(stream, 200, "Content-Type: text/html; charset=utf-8\r\n", RUSSIAN.as_bytes()),
            "/wrong" => reply(stream, 200, "Content-Type: text/html; charset=\"iso-8859-1\"; a=b\r\n", &russian),
            "/unknown" => reply(stream, 200, "Content-Type: text/html; charset=klingon\r\n", &russian),
            "/data" => reply(stream, 200, "Content-Type: application/json\r\n", &russian),
            "/pressed" => reply(stream, 200, "Content-Type: text/html\r\nContent-Encoding: gzip\r\n", b"as it is"),
            "/form" => reply(stream, 200, "Content-Type: text/html\r\nCache-Control: max-age=600\r\n", &written("windows-1251", FORM)),
            name => {
                let (name, text) = if name == "/shift_jis" { ("shift_jis", JAPANESE) } else { ("gb18030", CHINESE) };
                let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset={name}\r\nTransfer-Encoding: chunked\r\n\r\n");
                let _ = stream.write_all(head.as_bytes());
                // No letter comes as a whole.
                for byte in written(name, text) {
                    let _ = stream.write_all(&[&b"1\r\n"[..], &[byte], b"\r\n"].concat());
                    thread::sleep(Duration::from_millis(2));
                }
                let _ = stream.write_all(b"0\r\n\r\n");
            }
        }
    })
}

/// A site in front of the application.
fn site(origin: &Origin, lines: &str) -> Server {
    Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\n{lines}\n}}\n", origin.address), &[])
}

#[test]
fn files_leave_as_utf_8() {
    let folder = env::temp_dir().join(format!("jetgate-charset-{}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let long = RUSSIAN.repeat(20_000);
    let calls: String =
        ["/a.html", "/menu.txt", "/silent", "/stated", "/utf-8"].map(|part| format!("<!--#include virtual=\"{part}\" -->")).concat();
    let files = [
        ("a.html", written("windows-1251", RUSSIAN)),
        ("menu.txt", written("windows-1251", RUSSIAN)),
        ("long.txt", written("windows-1251", &long)),
        ("own.koi", written("koi8-r", RUSSIAN)),
        ("marked.html", [b"\xef\xbb\xbf", RUSSIAN.as_bytes()].concat()),
        ("page.html", written("windows-1251", &format!("<h1>Страница</h1>{calls}"))),
        ("data.json", RUSSIAN.as_bytes().to_vec()),
    ];
    files.iter().for_each(|(name, bytes)| fs::write(folder.join(name), bytes).unwrap());
    let (origin, page) = (application(), format!("<h1>Страница</h1>{}", RUSSIAN.repeat(5)));
    for includes in ["off", "on"] {
        let paths = ["/silent", "/stated", "/utf-8"].map(|path| format!("{path} app {}\n", origin.address)).concat();
        let server = Server::with(
            &format!(
                "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles {}\ntype \"text/html; charset=koi8-r\" koi\nincludes {includes}\n\
                 charset utf-8 from windows-1251\n{paths}}}\n",
                folder.display()
            ),
            &[],
        );
        is_utf_8(&server, "/a.html", "text/html", RUSSIAN);
        is_utf_8(&server, "/marked.html", "text/html", RUSSIAN);
        is_utf_8(&server, "/own.koi", "text/html", RUSSIAN);
        is_utf_8(&server, "/long.txt", "text/plain", &long);
        if includes == "on" {
            // Every part of a page is converted from its own encoding.
            is_utf_8(&server, "/page.html", "text/html", &page);
        }
        for coding in ["gzip", "br", "zstd"] {
            let (head, body) = get(&server, "/long.txt", &format!("Accept-Encoding: {coding}\r\n"));
            has(&head, &[&format!("content-encoding: {coding}\r\n"), "content-type: text/plain; charset=utf-8\r\n"]);
            assert!(open(coding, &body) == long.as_bytes(), "{coding}\n{head}");
        }
        let (head, body) = get(&server, "/data.json", "");
        has(&head, &["content-type: application/json\r\n", "\r\netag:"]);
        assert_eq!(body, RUSSIAN.as_bytes());
        let head = server.send(&request("/a.html", "Connection: close\r\n").replacen("GET", "HEAD", 1));
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        has(&head, &["content-type: text/html; charset=utf-8\r\n"]);
        assert!(head.ends_with("\r\n\r\n") && !head.contains(&format!("content-length: {}\r\n", files[0].1.len())), "{head}");
    }
    // Without conversion the file keeps the encoding in its type, however the parameter is capitalized.
    let server = Server::with(
        &format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles {}\ntype \"text/html; Charset=koi8-r\" koi\ncharset utf-8\n}}\n",
            folder.display()
        ),
        &[],
    );
    let (head, body) = get(&server, "/own.koi", "");
    has(&head, &["content-type: text/html; charset=koi8-r\r\n"]);
    assert_eq!(body, written("koi8-r", RUSSIAN));
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn answers_of_applications_leave_as_utf_8() {
    let origin = application();
    let server = site(&origin, "charset utf-8 from windows-1251");
    is_utf_8(&server, "/silent", "text/html", RUSSIAN);
    is_utf_8(&server, "/stated", "text/html", RUSSIAN);
    is_utf_8(&server, "/utf-8", "text/html", RUSSIAN);
    is_utf_8(&server, "/shift_jis", "text/html", JAPANESE);
    is_utf_8(&server, "/gb18030", "text/html", CHINESE);

    // What cannot be converted says what it is.
    let russian = written("windows-1251", RUSSIAN);
    for (target, kind, bytes) in [
        ("/unknown", "text/html; charset=klingon", &russian[..]),
        ("/data", "application/json", &russian),
        ("/pressed", "text/html; charset=windows-1251", b"as it is"),
    ] {
        let (head, body) = get(&server, target, "");
        has(&head, &[&format!("content-type: {kind}\r\n")]);
        assert_eq!(body, bytes, "{target}\n{head}");
    }
    assert!(server.logged("A text states the encoding \"klingon\", which jetgate does not know, and stays as it is"));
    assert!(server.logged("compresses its answers with gzip although it is not asked to, and \"charset\" finds no text in them"));
}

#[test]
fn a_wrong_statement_counts_only_without_always() {
    let origin = application();
    let (head, body) = get(&site(&origin, "charset utf-8 from windows-1251 always"), "/wrong", "");
    has(&head, &["content-type: text/html; charset=\"utf-8\"; a=b\r\n"]);
    assert_eq!(String::from_utf8(body).unwrap(), RUSSIAN);
    let (head, body) = get(&site(&origin, "charset utf-8 from windows-1251"), "/wrong", "");
    has(&head, &["content-type: text/html; charset=\"utf-8\"; a=b\r\n"]);
    assert!(String::from_utf8(body).unwrap().contains("Ñúåøü"));
    // Without from, everything stays as it is.
    let (head, body) = get(&site(&origin, "charset utf-8"), "/stated", "");
    has(&head, &["content-type: text/html; charset=koi8-r\r\n"]);
    assert_eq!(body, written("koi8-r", RUSSIAN));
}

#[test]
fn a_kept_page_is_converted_before_texts_are_replaced() {
    let origin = application();
    let lines = "cache 1m\nheader X-Cache {cache}\ncharset utf-8 from windows-1251 always\nreplace \"Старое имя\" \"Новое имя\"\n\
                 replace \"<form\" \"<form accept-charset=windows-1251\"";
    let server = site(&origin, lines);
    for number in 0..3 {
        is_utf_8(&server, "/form", "text/html", "<form accept-charset=windows-1251 action=/find><b>Новое имя</b></form>");
        let (head, _) = get(&server, "/form", "");
        has(&head, &["x-cache: hit\r\n"]);
        assert_eq!(origin.seen.lock().unwrap().len(), 1, "{number}: the page is asked for once");
    }
}
