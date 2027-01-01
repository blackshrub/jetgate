//! Checks folders that open as a drive (WebDAV, RFC 4918).
mod common;

use common::{logins::*, *};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    thread,
    time::{Duration, Instant},
};

/// Asks for a lock that nobody else gets as well.
const WISH: &str = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype>\
                    <D:owner><D:href>Bob &amp; Co</D:href></D:owner></D:lockinfo>";

struct Reply {
    status: u16,
    head: String,
    text: String,
}

impl Reply {
    fn field(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| line.split_once(": ").filter(|(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value))
    }

    /// The paths that a list or an error names.
    fn paths(&self) -> Vec<&str> {
        self.text.split("<D:href>").skip(1).map(|rest| rest.split_once("</D:href>").unwrap().0).collect()
    }
}

/// Sends `METHOD /path` with these lines and this body.
#[track_caller]
fn ask(server: &Server, start: &str, lines: &str, body: &str) -> Reply {
    let length = if body.is_empty() && !start.starts_with("PUT") { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
    let raw = format!("{start} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{length}{lines}\r\n{body}");
    let answer = server.send(&raw);
    let (status, text) = parts(&answer);
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    Reply { status, head: String::from_utf8(answer[..end].to_vec()).unwrap(), text: String::from_utf8(text).unwrap() }
}

#[track_caller]
fn status(server: &Server, start: &str, lines: &str, body: &str) -> u16 {
    ask(server, start, lines, body).status
}

/// A server whose user may write into `www`. Started by root, it goes on as somebody who may do nothing.
fn writable(config: &str, files: &[(&str, &str)]) -> Server {
    let server = Server::with(config, files);
    open(&server.folder.join("www"));
    server
}

fn open(place: &Path) {
    fs::set_permissions(place, fs::Permissions::from_mode(0o777)).unwrap();
    if place.is_dir() {
        fs::read_dir(place).unwrap().for_each(|entry| open(&entry.unwrap().path()));
    }
}

/// A drive at /files/ whose folder is `www`, with these lines more.
fn drive(lines: &str, files: &[(&str, &str)]) -> Server {
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n/files/* {{\nfiles www\nallow all\nwebdav on\n{lines}\n}}\n}}\n");
    writable(&config, files)
}

/// All that is below a folder: each path with the content of its file, or nothing for a folder.
fn tree(folder: &Path) -> BTreeMap<String, Option<String>> {
    let (mut all, mut next) = (BTreeMap::new(), vec![folder.to_path_buf()]);
    while let Some(around) = next.pop() {
        for entry in fs::read_dir(around).unwrap() {
            let (path, kind) = entry.map(|entry| (entry.path(), entry.file_type().unwrap())).unwrap();
            let name = path.strip_prefix(folder).unwrap().to_str().unwrap().to_owned();
            all.insert(name, if kind.is_dir() { None } else { Some(fs::read_to_string(&path).unwrap_or_else(|_| "?".to_owned())) });
            if kind.is_dir() {
                next.push(path);
            }
        }
    }
    all
}

/// Waits until a folder holds only this: whoever goes away in the middle takes the traces along a moment later.
#[track_caller]
fn holds_only(folder: &Path, names: &[&str]) {
    let start = Instant::now();
    while tree(folder).into_keys().collect::<Vec<_>>() != names {
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", tree(folder));
        thread::sleep(Duration::from_millis(5));
    }
}

/// What a program does first, and what comes back when somebody works with files.
#[test]
fn a_folder_opens_as_a_drive() {
    let server = drive("", &[("www/old.txt", "old"), ("www/.htpasswd", "secret"), ("other.txt", "outside")]);
    let www = server.folder.join("www");
    let hello = ask(&server, "OPTIONS /files/", "", "");
    assert_eq!((hello.status, hello.field("dav"), hello.field("ms-author-via")), (200, Some("1, 2, 3"), Some("DAV")));
    let methods = "GET, HEAD, OPTIONS, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK";
    let mut told: Vec<&str> = hello.field("allow").unwrap().split(", ").collect();
    let mut wanted: Vec<&str> = methods.split(", ").collect();
    told.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(told, wanted);
    assert_eq!(status(&server, "OPTIONS /files/nobody.txt", "", ""), 200);

    let new = ask(&server, "PUT /files/new%20file.txt", "", "hello");
    assert_eq!((new.status, new.text.as_str()), (201, ""));
    let seen = ask(&server, "GET /files/new%20file.txt", "", "");
    assert_eq!((seen.status, seen.text.as_str(), seen.field("etag")), (200, "hello", new.field("etag")));
    let again = ask(&server, "PUT /files/new%20file.txt", "", "hello again");
    assert_eq!(again.status, 204);
    assert_ne!(again.field("etag"), new.field("etag"));
    // Nobody gets the old one from memory.
    assert_eq!(ask(&server, "GET /files/new%20file.txt", "", "").text, "hello again");
    assert_eq!(status(&server, "PUT /files/empty", "", ""), 201);
    assert_eq!(status(&server, "PUT /files/none/new.txt", "", "x"), 409);
    assert_eq!(status(&server, "PUT /files/old.txt/new.txt", "", "x"), 409);
    assert_eq!(status(&server, "PUT /files/new/", "", "x"), 405);
    assert_eq!(status(&server, "PUT /files/", "", "x"), 405);
    assert_eq!(status(&server, "PUT /files/part", "Content-Range: bytes 0-0/2\r\n", "x"), 400);

    assert_eq!(status(&server, "MKCOL /files/folder", "", ""), 201);
    assert_eq!(status(&server, "MKCOL /files/folder/", "", ""), 405);
    assert_eq!(status(&server, "MKCOL /files/old.txt", "", ""), 405);
    assert_eq!(status(&server, "MKCOL /files/none/folder", "", ""), 409);
    assert_eq!(status(&server, "MKCOL /files/with", "", "<x/>"), 415);
    assert_eq!(status(&server, "PUT /files/folder", "", "x"), 405);
    assert_eq!(status(&server, "PUT /files/folder/a.txt", "", "a"), 201);

    assert_eq!(status(&server, "MOVE /files/folder/a.txt", "Destination: /files/folder/b.txt\r\n", ""), 201);
    assert_eq!(status(&server, "MOVE /files/folder/a.txt", "Destination: /files/folder/b.txt\r\n", ""), 404);
    assert_eq!(status(&server, "MOVE /files/old.txt", "Destination: http://example.org/files/folder/b.txt\r\nOverwrite: F\r\n", ""), 412);
    assert_eq!(status(&server, "MOVE /files/old.txt", "Destination: http://example.org/files/folder/b.txt\r\n", ""), 204);
    assert_eq!(status(&server, "COPY /files/folder/", "Destination: https://example.org/files/copy/\r\n", ""), 201);
    assert_eq!(status(&server, "COPY /files/folder/", "Destination: /files/empty-copy/\r\nDepth: 0\r\n", ""), 201);
    assert_eq!(status(&server, "MOVE /files/copy", "Destination: /files/folder/copy\r\n", ""), 201);
    for (goal, status_of) in [
        ("https://example.com/files/x", 502),
        ("/other/x", 403),
        ("/files/", 403),
        ("/files/folder", 403),
        ("/files/folder/", 403),
        ("/files/folder/copy/x", 403),
        ("/files/none/x", 409),
        ("/files/../../other.txt", 400),
        ("/files/%2e%2e/%2e%2e/other.txt", 400),
        ("/files/.htaccess", 403),
        ("/files/.jetgate-0", 403),
        ("/files/%zz", 400),
        ("", 400),
    ] {
        assert_eq!(status(&server, "COPY /files/folder", &format!("Destination: {goal}\r\n"), ""), status_of, "COPY {goal}");
        assert_eq!(status(&server, "MOVE /files/folder", &format!("Destination: {goal}\r\n"), ""), status_of, "MOVE {goal}");
    }
    assert_eq!(status(&server, "MOVE /files/folder", "", ""), 400);
    assert_eq!(status(&server, "MOVE /files/folder", "Destination: /files/x\r\nOverwrite: maybe\r\n", ""), 400);
    assert_eq!(status(&server, "MOVE /files/", "Destination: /files/x\r\n", ""), 403);

    for (path, status_of) in [("", 403), ("none", 404), (".htpasswd", 403), ("empty", 204), ("empty", 404), ("empty-copy/", 204)] {
        assert_eq!(status(&server, &format!("DELETE /files/{path}"), "", ""), status_of, "DELETE {path}");
    }
    assert_eq!(status(&server, "PUT /files/.htaccess", "", "x"), 403);
    assert_eq!(status(&server, "DELETE /files/folder", "Depth: 0\r\n", ""), 400);
    let all = ["", ".htpasswd", "folder", "folder/b.txt", "folder/copy", "folder/copy/b.txt", "new file.txt"];
    assert_eq!(tree(&www).into_keys().collect::<Vec<_>>(), all[1..]);
    assert_eq!(status(&server, "DELETE /files/folder", "", ""), 204);
    holds_only(&www, &[".htpasswd", "new file.txt"]);
    assert_eq!(fs::read_to_string(server.folder.join("other.txt")).unwrap(), "outside");
}

#[test]
fn the_drive_and_a_download_describe_the_same_file() {
    for (setting, kind, is_recoded) in [
        ("charset utf-8", "text/plain; charset=utf-8", false),
        ("charset off", "text/plain", false),
        ("charset utf-8\ntype \"text/plain; charset=us-ascii\" txt", "text/plain; charset=us-ascii", false),
        ("charset utf-8 from utf-8 always\ntype \"text/plain; charset=koi8-r\" txt", "text/plain; charset=utf-8", false),
        ("charset utf-8 from windows-1251\ntype \"text/plain; charset=koi8-r\" txt", "text/plain; charset=utf-8", true),
        ("charset utf-8 from windows-1251\ntype \"text/plain; charset=other\" txt", "text/plain; charset=other", false),
    ] {
        let server = drive(setting, &[("www/notes.txt", "notes")]);
        let file = server.folder.join("www/notes.txt");
        fs::File::open(file).unwrap().set_modified(std::time::UNIX_EPOCH - Duration::from_secs(86_400)).unwrap();
        let date = "Wed, 31 Dec 1969 00:00:00 GMT";
        let get = ask(&server, "GET /files/notes.txt", "", "");
        assert_eq!((get.status, get.field("content-type"), get.field("last-modified")), (200, Some(kind), (!is_recoded).then_some(date)));
        for (target, depth) in [("notes.txt", 0), ("", 1)] {
            let reply = ask(&server, &format!("PROPFIND /files/{target}"), &format!("Depth: {depth}\r\n"), "");
            assert_eq!(reply.status, 207);
            for (name, value) in [("getcontenttype", kind), ("getlastmodified", date)] {
                assert!(reply.text.contains(&format!("<D:{name}>{value}</D:{name}>")), "{}", reply.text);
            }
        }
    }
}

#[test]
fn an_old_file_can_change_before_1970() {
    let server = drive("", &[("www/old.txt", "old")]);
    let put = ask(&server, "PUT /files/page.txt", "X-OC-Mtime: -86400\r\n", "page");
    assert_eq!((put.status, put.field("x-oc-mtime")), (201, Some("accepted")));
    assert_eq!(fs::metadata(server.folder.join("www/page.txt")).unwrap().mtime(), -86_400);
    let before = "Tue, 30 Dec 1969 23:59:59 GMT";
    let same = "Wed, 31 Dec 1969 00:00:00 GMT";
    let get = |field: &str| status(&server, "GET /files/page.txt", field, "");
    assert_eq!(get(&format!("If-Modified-Since: {before}\r\n")), 200);
    assert_eq!(get(&format!("If-Modified-Since: {same}\r\n")), 304);
    assert_eq!(get(&format!("Range: bytes=0-1\r\nIf-Range: {before}\r\n")), 200);
    assert_eq!(get(&format!("Range: bytes=0-1\r\nIf-Range: {same}\r\n")), 206);
    let put = |when: &str| status(&server, "PUT /files/page.txt", &format!("If-Unmodified-Since: {when}\r\n"), "new");
    assert_eq!(put(before), 412);
    assert_eq!(put(same), 204);
}

#[test]
fn an_upload_keeps_the_second_that_contains_the_date() {
    let server = drive("", &[("www/old.txt", "old")]);
    for (when, seconds) in [("-1.500", -2), ("-1.000", -1), ("-0.0001", -1), ("-0.0", 0), ("0.5", 0)] {
        let put = ask(&server, "PUT /files/page.txt", &format!("X-OC-Mtime: {when}\r\n"), "page");
        assert_eq!(put.field("x-oc-mtime"), Some("accepted"), "{when}");
        assert_eq!(fs::metadata(server.folder.join("www/page.txt")).unwrap().mtime(), seconds, "{when}");
    }
}

/// Lists for programs: all properties, some, only their names, and what nobody has asked for.
#[test]
fn programs_get_a_list_of_what_is_there() {
    let files = [
        ("www/a & b.txt", "12345"),
        ("www/inner/deep.txt", "x"),
        ("www/.hidden", "x"),
        ("www/.htaccess", "x"),
        ("www/.jetgate-1", "x"),
        ("outside/x.txt", "x"),
    ];
    let server = drive("links off", &files);
    let www = server.folder.join("www");
    symlink(server.folder.join("outside"), www.join("way-out")).unwrap();
    symlink("nowhere", www.join("broken")).unwrap();
    let list = |path: &str, depth: &str, wish: &str| {
        let answer = ask(&server, &format!("PROPFIND /files/{path}"), depth, wish);
        (answer.status == 207).then_some(answer).ok_or_else(|| status(&server, &format!("PROPFIND /files/{path}"), depth, wish))
    };
    let all = list("", "Depth: 1\r\n", "").unwrap_or_else(|status| panic!("{status}"));
    assert_eq!(all.field("content-type"), Some("application/xml; charset=\"utf-8\""));
    let mut paths = all.paths();
    paths.sort_unstable();
    assert_eq!(paths, ["/files/", "/files/.hidden", "/files/a%20&amp;%20b.txt", "/files/inner/"]);
    for text in ["<D:getcontentlength>5<", "<D:getcontenttype>text/plain", "<D:collection/>", "<D:supportedlock>", "<D:getlastmodified>"] {
        assert!(all.text.contains(text), "{text} in {}", all.text);
    }
    let one = list("a%20&%20b.txt", "Depth: 1\r\n", "").unwrap_or_else(|status| panic!("{status}"));
    assert_eq!(one.paths().len(), 1);
    assert_eq!(list("", "Depth: 0\r\n", "").unwrap_or_else(|status| panic!("{status}")).paths(), ["/files/"]);
    // Nobody may ask for all that is below a folder in one go. A file has nothing below it.
    assert_eq!(list("", "", "").err(), Some(403));
    assert_eq!(list("", "Depth: infinity\r\n", "").err(), Some(403));
    assert!(list("a%20&%20b.txt", "", "").is_ok());
    assert_eq!(list("", "Depth: 2\r\n", "").err(), Some(400));
    for path in ["none", "a%20&%20b.txt/", "way-out", "broken"] {
        assert!(matches!(list(path, "Depth: 0\r\n", "").err(), Some(403 | 404)), "{path}");
    }
    assert_eq!(list(".htaccess", "Depth: 0\r\n", "").err(), Some(403));

    let wish = "<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><getcontentlength/><own xmlns=\"urn:x\"/></prop></propfind>";
    let some = list("a%20%26%20b.txt", "Depth: 0\r\n", wish).unwrap_or_else(|status| panic!("{status}"));
    assert!(some.text.contains("<D:getcontentlength>5<") && some.text.contains("404 Not Found"), "{}", some.text);
    assert!(!some.text.contains("getlastmodified"), "{}", some.text);
    assert_eq!(list("", "Depth: 0\r\n", "<propfind").err(), Some(400));
    let large = format!("<!--{}-->", "x".repeat(70 << 10));
    assert_eq!(list("", "Depth: 0\r\n", &large).err(), Some(413));

    let wish = "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><x xmlns=\"urn:x\">1</x></D:prop></D:set></D:propertyupdate>";
    let patched = ask(&server, "PROPPATCH /files/a%20%26%20b.txt", "", wish);
    assert_eq!(patched.status, 207);
    assert!(patched.text.contains("200 OK"), "{}", patched.text);
}

/// What a program says about a file stays with it, wherever it goes.
#[test]
fn a_file_takes_its_properties_along() {
    let server = drive("", &[("www/a.txt", "a"), ("www/folder/b.txt", "b")]);
    let say = |path: &str, what: &str| {
        let wish = format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:x=\"urn:x\">{what}</D:propertyupdate>");
        ask(&server, &format!("PROPPATCH /files/{path}"), "", &wish).text
    };
    let author = |path: &str, depth: &str| {
        let wish = "<propfind xmlns=\"DAV:\"><prop><x:author xmlns:x=\"urn:x\"/></prop></propfind>";
        let text = ask(&server, &format!("PROPFIND /files/{path}"), &format!("Depth: {depth}\r\n"), wish).text;
        let all = text.split("<x:author xmlns:x=\"urn:x\">").skip(1);
        let mut all: Vec<_> = all.map(|rest| rest.split('<').next().unwrap()).collect();
        // A folder lists its files in any order.
        all.sort_unstable();
        all.join(",")
    };
    let set = |name: &str| format!("<D:set><D:prop><x:author>{name}</x:author></D:prop></D:set>");
    assert!(say("a.txt", &set("Maria")).contains("200 OK"));
    assert!(say("folder/", &set("Bob")).contains("200 OK") && say("folder/b.txt", &set("Dora")).contains("200 OK"));
    assert_eq!((author("a.txt", "0"), author("", "1"), author("folder/", "1")), ("Maria".into(), "Bob,Maria".into(), "Bob,Dora".into()));
    // New content, another place, a copy.
    assert_eq!(status(&server, "PUT /files/a.txt", "", "new"), 204);
    assert_eq!(author("a.txt", "0"), "Maria");
    assert_eq!(status(&server, "MOVE /files/a.txt", "Destination: /files/moved.txt\r\n", ""), 201);
    assert_eq!(status(&server, "COPY /files/folder/", "Destination: /files/copy/\r\n", ""), 201);
    assert_eq!(status(&server, "COPY /files/folder/", "Destination: /files/shallow/\r\nDepth: 0\r\n", ""), 201);
    assert_eq!(author("shallow/", "1"), "Bob");
    assert!(!server.folder.join("www/shallow/b.txt").exists());
    assert_eq!(status(&server, "COPY /files/moved.txt", "Destination: /files/copy/b.txt\r\n", ""), 204);
    assert_eq!((author("moved.txt", "0"), author("copy/", "1")), ("Maria".into(), "Bob,Maria".into()));
    // All or nothing, and what is taken away is gone. A new file at an old place knows nothing.
    let both = "<D:remove><D:prop><x:author/></D:prop></D:remove><D:set><D:prop><D:getetag>1</D:getetag></D:prop></D:set>";
    let refused = say("moved.txt", both);
    assert!(refused.contains("403 Forbidden") && refused.contains("424 Failed Dependency"), "{refused}");
    assert_eq!(author("moved.txt", "0"), "Maria");
    say("moved.txt", "<D:remove><D:prop><x:author/><x:other/></D:prop></D:remove>");
    assert_eq!(author("moved.txt", "0"), "");
    assert_eq!(status(&server, "DELETE /files/folder/b.txt", "", ""), 204);
    assert_eq!(status(&server, "PUT /files/folder/b.txt", "", "b"), 201);
    assert_eq!(author("folder/b.txt", "0"), "");
    // More of them than one request can name.
    let some = |from: usize| (from..from + 70).map(|one| format!("<x:p{one}/>")).collect::<String>();
    for from in [0, 70] {
        assert!(say("copy/", &format!("<D:set><D:prop>{}</D:prop></D:set>", some(from))).contains("200 OK"));
    }
    let all = ask(&server, "PROPFIND /files/copy/", "Depth: 0\r\n", "").text;
    assert!(["<x:p0 ", "<x:p69 ", "<x:p139 "].iter().all(|one| all.contains(one)), "{all}");
    // More than there is room for changes nothing.
    let large = say("copy/b.txt", &set(&"x".repeat(62_000)));
    assert!(large.contains("507 Insufficient Storage"), "{large}");
    assert_eq!(author("copy/b.txt", "0"), "Maria");
    // Windows hears that its own are fine, whatever the file system says.
    let windows =
        "<D:set><D:prop><w:Win32FileAttributes xmlns:w=\"urn:schemas-microsoft-com:\">00000020</w:Win32FileAttributes></D:prop></D:set>";
    assert!(say("a%20nobody", windows).contains("404") && say("copy/b.txt", windows).contains("200 OK"));
}

/// Files are there as a whole or not at all, whatever happens on the way.
#[test]
fn nobody_sees_half_a_file() {
    let server = drive("", &[("www/kept.txt", "before")]);
    let www = server.folder.join("www");
    let large: String = (0..3 << 20).map(|i| char::from(b'a' + (i / 7 % 26) as u8)).collect();
    // The visitor goes away in the middle, with a length and without one.
    for start in ["Content-Length: 5000000\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n400000\r\n"] {
        let mut stream = server.connect();
        stream.write_all(format!("PUT /files/kept.txt HTTP/1.1\r\nHost: example.org\r\n{start}").as_bytes()).unwrap();
        stream.write_all(large.as_bytes()).unwrap();
        assert_eq!(ask(&server, "GET /files/kept.txt", "", "").text, "before");
        drop(stream);
        holds_only(&www, &["kept.txt"]);
        assert_eq!(fs::read_to_string(www.join("kept.txt")).unwrap(), "before");
    }
    let raw = format!(
        "PUT /files/new.txt HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        String::from_utf8(chunked(large.as_bytes(), 10_000)).unwrap()
    );
    assert_eq!(parts(&server.send(&raw)).0, 201);
    assert!(fs::read_to_string(www.join("new.txt")).unwrap() == large);
    // Whoever reads a file goes on reading it while another one takes its place.
    let mut stream = server.connect();
    stream.write_all(request("/files/new.txt", "Connection: close\r\n").as_bytes()).unwrap();
    let mut answer = vec![0; 1000];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(status(&server, "PUT /files/new.txt", "", "short"), 204);
    stream.read_to_end(&mut answer).unwrap();
    assert!(answer.ends_with(&large.as_bytes()[large.len() - 1000..]) && answer.len() > large.len());
    // Several at the same place: one of them is there in the end, as a whole.
    thread::scope(|scope| {
        for number in 0..8 {
            let (server, text) = (&server, format!("{number}").repeat(100_000));
            scope.spawn(move || {
                let status = status(server, "PUT /files/race.txt", "", &text);
                assert!(matches!(status, 201 | 204 | 409), "{status}");
            });
        }
    });
    let race = fs::read_to_string(www.join("race.txt")).unwrap();
    assert!(race.len() == 100_000 && race.bytes().all(|c| c == race.as_bytes()[0]));
    holds_only(&www, &["kept.txt", "new.txt", "race.txt"]);
}

/// Rights, times, folders on the way, and how large a file may be.
#[test]
fn files_get_the_rights_that_the_line_says() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nallow all\n/files/* {\nfiles www\nupload 1KB\n\
                  webdav PUT MKCOL MOVE mode 640 parents\n}\n}\n";
    let server = writable(config, &[("www/old.txt", "old")]);
    let www = server.folder.join("www");
    let mode = |name: &str| fs::metadata(www.join(name)).unwrap().permissions().mode() & 0o777;
    let put = ask(&server, "PUT /files/a/b/c.txt", "X-OC-Mtime: 1700000000.5\r\n", "c");
    assert_eq!((put.status, put.field("x-oc-mtime")), (201, Some("accepted")));
    assert_eq!((mode("a/b/c.txt"), mode("a/b"), mode("a")), (0o640, 0o750, 0o750));
    assert_eq!(fs::metadata(www.join("a/b/c.txt")).unwrap().mtime(), 1_700_000_000);
    assert_eq!(status(&server, "MKCOL /files/x/y/", "", ""), 201);
    assert_eq!(mode("x/y"), 0o750);
    assert_eq!(status(&server, "MOVE /files/old.txt", "Destination: /files/p/q/new.txt\r\n", ""), 201);
    // A part of a larger one never gets there.
    assert_eq!(status(&server, "PUT /files/large", "", &"x".repeat(1025)), 413);
    let raw = format!(
        "PUT /files/large HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        String::from_utf8(chunked(&[b'x'; 1025], 100)).unwrap()
    );
    assert_eq!(parts(&server.send(&raw)).0, 413);
    assert_eq!(status(&server, "PUT /files/large", "", &"x".repeat(1024)), 201);
    // The methods that the line does not name stay closed, and the answer says which ones are open.
    for start in ["DELETE /files/large", "COPY /files/large", "PROPFIND /files/", "LOCK /files/large"] {
        let answer = ask(&server, start, "Destination: /files/x.txt\r\n", "");
        assert_eq!((answer.status, answer.field("allow")), (405, Some("GET, HEAD, OPTIONS, PUT, MKCOL, MOVE")), "{start}");
    }
    assert_eq!(ask(&server, "OPTIONS /files/", "", "").field("dav"), Some("1, 3"));
    assert_eq!(status(&server, "PATCH /files/large", "", "x"), 405);
}

/// Links lead where the lines allow it. What is done to a link is done to the link, not to what it leads to.
#[test]
fn links_do_not_lead_out_of_a_drive() {
    let files = [("www/a.txt", "a"), ("www/folder/b.txt", "b"), ("outside/secret.txt", "secret"), ("outside/more/x.txt", "x")];
    let server = drive("links off", &files);
    let (www, outside) = (server.folder.join("www"), server.folder.join("outside"));
    let link = |to: &Path, name: &str| symlink(to, www.join(name)).unwrap();
    link(&outside, "way-out");
    link(&outside.join("secret.txt"), "secret.txt");
    link(&outside.join("more"), "folder/more");
    for (start, status_of) in [
        ("PUT /files/way-out/new.txt", 403),
        ("DELETE /files/way-out/secret.txt", 403),
        ("MKCOL /files/way-out/new", 403),
        ("PROPFIND /files/way-out/", 403),
        ("COPY /files/secret.txt", 403),
        ("COPY /files/way-out/secret.txt", 403),
        ("COPY /files/way-out", 403),
        ("MOVE /files/way-out/secret.txt", 403),
    ] {
        let depth = if start.starts_with("PROPFIND") { "Depth: 1\r\n" } else { "" };
        assert_eq!(status(&server, start, &format!("Destination: /files/stolen\r\n{depth}"), ""), status_of, "{start}");
        assert!(!www.join("stolen").exists(), "{start}");
    }
    assert_eq!(status(&server, "COPY /files/a.txt", "Destination: /files/way-out/a.txt\r\n", ""), 403);
    // Of a folder everything is copied but the link, and the answer names it.
    let copy = ask(&server, "COPY /files/folder/", "Destination: /files/copy/\r\n", "");
    assert_eq!((copy.status, copy.paths()), (207, vec!["/files/copy/more"]));
    assert_eq!(tree(&www.join("copy")).into_keys().collect::<Vec<_>>(), ["b.txt"]);
    // A new file takes the place of a link, and not of what it leads to.
    assert_eq!(status(&server, "PUT /files/secret.txt", "", "mine"), 204);
    assert!(fs::symlink_metadata(www.join("secret.txt")).unwrap().is_file());
    assert_eq!(status(&server, "DELETE /files/folder/", "", ""), 204);
    assert_eq!(status(&server, "DELETE /files/way-out", "", ""), 204);
    assert_eq!(fs::read_to_string(outside.join("secret.txt")).unwrap(), "secret");
    assert_eq!(fs::read_to_string(outside.join("more/x.txt")).unwrap(), "x");
    // Without that line, a link of the people who run the server is a way like any other.
    let server = drive("", &files);
    open(&server.folder.join("outside"));
    symlink(server.folder.join("outside"), server.folder.join("www/way-out")).unwrap();
    assert_eq!(status(&server, "PUT /files/way-out/new.txt", "", "new"), 201);
    assert_eq!(fs::read_to_string(server.folder.join("outside/new.txt")).unwrap(), "new");
}

#[test]
fn each_shared_lock_is_listed_until_released() {
    let server = drive("", &[("www/a.txt", "a")]);
    let shared = WISH.replace("exclusive", "shared");
    let take = |name: &str| {
        let reply = ask(&server, "LOCK /files/a.txt", "", &shared.replace("Bob", name));
        assert_eq!(reply.status, 200);
        reply.field("lock-token").unwrap().to_owned()
    };
    let (one, _two) = (take("Maria"), take("Dora"));
    let list = || ask(&server, "PROPFIND /files/a.txt", "Depth: 0\r\n", "").text;
    let before = list();
    assert_eq!(before.matches("<D:activelock>").count(), 2);
    assert!(before.contains("Maria") && before.contains("Dora"));
    assert_eq!(status(&server, "UNLOCK /files/a.txt", &format!("Lock-Token: {one}\r\n"), ""), 204);
    let after = list();
    assert_eq!(after.matches("<D:activelock>").count(), 1);
    assert!(!after.contains("Maria") && after.contains("Dora"));
}

/// A lock keeps all others away, also with the token, and also from the folder around it.
#[test]
fn a_locked_file_waits_for_its_owner() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\n/files/* {\nfiles www\nlogin ./users\nwebdav on\n}\n}\n";
    let server = writable(config, &[("users", USERS), ("www/a.txt", "a"), ("www/folder/b.txt", "b")]);
    let [bob, dora] = ["bob:bobs", "dora:doras"].map(|who| format!("Authorization: {}\r\n", basic(who)));
    fs::write(server.folder.join("users"), "bob:{PLAIN}bobs\ndora:{PLAIN}doras\n").unwrap();
    assert!(server.change(config).0);
    assert_eq!(status(&server, "LOCK /files/a.txt", "", WISH), 401);
    let locked = ask(&server, "LOCK /files/a.txt", &format!("{bob}Timeout: Second-600\r\n"), WISH);
    assert_eq!(locked.status, 200);
    assert!(locked.text.contains("Bob &amp; Co") && locked.text.contains("Second-600"), "{}", locked.text);
    let token = locked.field("lock-token").unwrap().to_owned();
    assert!(token.starts_with("<urn:uuid:") || token.starts_with("<opaquelocktoken:"), "{token}");
    let given = format!("If: ({token})\r\n");
    for (who, lines, status_of) in [(&dora, "", 423), (&dora, &given[..], 423), (&bob, "", 423), (&bob, &given, 204)] {
        assert_eq!(status(&server, "PUT /files/a.txt", &format!("{who}{lines}"), "new"), status_of, "{who}{lines}");
    }
    assert_eq!(status(&server, "PUT /files/a.txt", &format!("{bob}If: (<urn:uuid:0>)\r\n"), "new"), 412);
    for start in ["DELETE /files/a.txt", "MOVE /files/a.txt", "LOCK /files/a.txt", "PROPPATCH /files/a.txt"] {
        let body = match start.split_once(' ').unwrap().0 {
            "LOCK" => WISH,
            "PROPPATCH" => "<propertyupdate xmlns=\"DAV:\"><set><prop><x xmlns=\"u\"/></prop></set></propertyupdate>",
            _ => "",
        };
        assert_eq!(status(&server, start, &format!("{dora}Destination: /files/new.txt\r\n"), body), 423, "{start}");
    }
    // Reading stays free, and everybody sees the lock.
    let seen = ask(&server, "PROPFIND /files/a.txt", &format!("{dora}Depth: 0\r\n"), "");
    assert!(seen.text.contains("<D:activelock>"), "{}", seen.text);
    assert_eq!(status(&server, "COPY /files/a.txt", &format!("{dora}Destination: /files/copy.txt\r\n"), ""), 201);
    let renewed = ask(&server, "LOCK /files/a.txt", &format!("{bob}{given}Timeout: Infinite\r\n"), "");
    assert_eq!(renewed.status, 200);
    assert!(renewed.text.contains("Second-3600"), "{}", renewed.text);
    assert_eq!(status(&server, "LOCK /files/a.txt", &format!("{dora}{given}"), ""), 412);
    assert_eq!(status(&server, "UNLOCK /files/a.txt", &format!("{dora}Lock-Token: {token}\r\n"), ""), 409);
    assert_eq!(status(&server, "UNLOCK /files/a.txt", &bob, ""), 400);
    assert_eq!(status(&server, "UNLOCK /files/a.txt", &format!("{bob}Lock-Token: {token}\r\n"), ""), 204);
    assert_eq!(status(&server, "PUT /files/a.txt", &dora, "free"), 204);

    // The lock of a folder counts for all that is in it, and one inside keeps the folder where it is.
    let locked = ask(&server, "LOCK /files/folder/", &bob, WISH);
    let token = locked.field("lock-token").unwrap().to_owned();
    assert_eq!(status(&server, "PUT /files/folder/new.txt", &dora, "x"), 423);
    assert_eq!(status(&server, "PUT /files/folder/new.txt", &format!("{bob}If: </files/folder/> ({token})\r\n"), "x"), 201);
    assert_eq!(status(&server, "UNLOCK /files/folder/b.txt", &format!("{bob}Lock-Token: {token}\r\n"), ""), 204);
    let inside = ask(&server, "LOCK /files/folder/b.txt", &bob, WISH).field("lock-token").unwrap().to_owned();
    assert_eq!(status(&server, "DELETE /files/folder/", &dora, ""), 423);
    // A lock on a name that is free makes an empty file, and nobody else takes the name.
    let fresh = ask(&server, "LOCK /files/fresh.txt", &bob, WISH);
    assert_eq!((fresh.status, fs::read(server.folder.join("www/fresh.txt")).unwrap().len()), (201, 0));
    assert_eq!(status(&server, "PUT /files/fresh.txt", &dora, "x"), 423);
    // What has gone takes its locks along.
    let given = format!("{bob}If: </files/folder/b.txt> ({inside})\r\n");
    assert_eq!(status(&server, "DELETE /files/folder/", &given, ""), 204);
    assert_eq!(status(&server, "MKCOL /files/folder/", &dora, ""), 201);
    assert_eq!(status(&server, "PUT /files/folder/b.txt", &dora, "x"), 201);
}

/// With `{user}` in the name of the folder, all have the same address and each of them their own files.
#[test]
fn everybody_has_a_folder_of_their_own() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www/{user}\nlogin ./users\nwebdav on\n\
                  /office/* {\nneed any\nallow 127.0.0.1\nfiles www/{user}\n}\n}\n";
    let logins = "bob:{PLAIN}bobs\ndora:{PLAIN}doras\nbob/in:{PLAIN}x\n";
    let server = writable(config, &[("users", logins), ("www/bob/a.txt", "of bob"), ("www/dora/a.txt", "of dora")]);
    let [bob, dora] = ["bob:bobs", "dora:doras"].map(|who| format!("Authorization: {}\r\n", basic(who)));
    for (who, text) in [(&bob, "of bob"), (&dora, "of dora")] {
        assert_eq!(ask(&server, "GET /a.txt", who, "").text, text);
        assert_eq!(status(&server, "PUT /new.txt", who, text), 201);
        let list = ask(&server, "PROPFIND /", &format!("{who}Depth: 1\r\n"), "");
        let mut paths = list.paths();
        // The file system decides which one comes first.
        paths.sort_unstable();
        assert_eq!(paths, ["/", "/a.txt", "/new.txt"]);
    }
    // Nobody gets to the folder beside their own, on no way there is.
    for path in ["/../dora/a.txt", "/%2e%2e/dora/a.txt", "/..%2fdora/a.txt"] {
        assert_ne!(ask(&server, &format!("GET {path}"), &bob, "").text, "of dora", "{path}");
        assert!(status(&server, "COPY /new.txt", &format!("{bob}Destination: {path}\r\n"), "") >= 400, "{path}");
    }
    assert_eq!(fs::read_to_string(server.folder.join("www/dora/a.txt")).unwrap(), "of dora");
    assert_eq!(status(&server, "GET /a.txt", "", ""), 401);
    // Without a name nobody gets to the folders of all, and a name does not lead into the folder of another one.
    fs::create_dir(server.folder.join("www/bob/in")).unwrap();
    fs::write(server.folder.join("www/bob/in/b.txt"), "of bob").unwrap();
    for (path, who) in [("/office/", ""), ("/office/bob/a.txt", ""), ("/b.txt", basic("bob/in").as_str()), ("/", &basic("bob/in"))] {
        let who = if who.is_empty() { String::new() } else { format!("Authorization: {who}\r\n") };
        for method in ["GET", "PROPFIND", "DELETE"] {
            let answer = ask(&server, &format!("{method} {path}"), &format!("{who}Depth: 0\r\n"), "");
            assert!(answer.status >= 400, "{method} {path}: {}", answer.status);
        }
    }
}

/// Whoever has a file open can go on when the server gets a new version, and after a new start.
#[test]
fn a_lock_outlives_the_server_that_gave_it() {
    let mut server = drive("", &[("www/a.txt", "a")]);
    let lock = |server: &Server, path: &str, time: &str| {
        let locked = ask(server, &format!("LOCK {path}"), &format!("Timeout: Second-{time}\r\n"), WISH);
        assert_eq!(locked.status, 201);
        locked.field("lock-token").unwrap().to_owned()
    };
    // More than one message to the next server has room for.
    let paths: Vec<_> =
        (0..150).map(|number| format!("/files/The%20minutes%20of%20the%20meeting%20in%20December,%20part%20{number}.docx")).collect();
    let tokens: Vec<_> = paths.iter().map(|path| lock(&server, path, "900")).collect();
    let short = lock(&server, "/files/short.txt", "1");
    let hold = |server: &Server| {
        for (path, token) in paths.iter().zip(&tokens) {
            let results = ["".to_owned(), format!("If: ({token})\r\n")].map(|lines| status(server, &format!("PUT {path}"), &lines, "x"));
            assert_eq!(results, [423, 204], "{path}");
        }
        assert_eq!(status(server, "PUT /files/short.txt", &format!("If: ({short})\r\n"), "x"), 412);
    };
    thread::sleep(Duration::from_millis(1100));
    let first = server.number;
    assert!(server.restart().0);
    assert_ne!(server.number, first);
    hold(&server);
    assert!(server.say("stop").0);
    server.ended();
    server.again();
    hold(&server);
    let renewed = ask(&server, &format!("LOCK {}", paths[0]), &format!("If: ({})\r\nTimeout: Second-300\r\n", tokens[0]), "");
    assert!(renewed.text.contains("Second-300") && renewed.text.contains("Bob &amp; Co"), "{}", renewed.text);
    assert_eq!(status(&server, &format!("UNLOCK {}", paths[1]), &format!("Lock-Token: {}\r\n", tokens[1]), ""), 204);
    assert_eq!(status(&server, &format!("PUT {}", paths[1]), "", "x"), 204);
}

/// Conditions with the marks of files, so that nobody loses the work of somebody else.
#[test]
fn a_file_changes_only_if_it_is_still_the_same() {
    let server = drive("", &[("www/a.txt", "a")]);
    let etag = ask(&server, "GET /files/a.txt", "", "").field("etag").unwrap().to_owned();
    for (lines, status_of) in [
        ("If-None-Match: *\r\n".to_owned(), 412),
        (format!("If-None-Match: {etag}\r\n"), 412),
        ("If-Match: \"other\"\r\n".to_owned(), 412),
        ("If-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n".to_owned(), 412),
        ("If: ([\"other\"])\r\n".to_owned(), 412),
        (format!("If: (Not [{etag}])\r\n"), 412),
        ("If: nonsense\r\n".to_owned(), 400),
        (format!("If: ([{etag}])\r\nIf-Match: \"x\", {etag}\r\n"), 204),
        (format!("If-Match: {etag}\r\n"), 412),
        ("If-Match: *\r\n".to_owned(), 204),
    ] {
        assert_eq!(status(&server, "PUT /files/a.txt", &lines, "new"), status_of, "{lines}");
    }
    assert_eq!(status(&server, "PUT /files/b.txt", "If-Match: *\r\n", "new"), 412);
    assert_eq!(status(&server, "PUT /files/b.txt", "If-None-Match: *\r\n", "new"), 201);
    assert_eq!(status(&server, "DELETE /files/b.txt", "If-Match: \"other\"\r\n", ""), 412);
    let repeated = "If-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n".repeat(2);
    assert_eq!(status(&server, "PUT /files/b.txt", &repeated, "saved"), 204);
}

/// Whoever may change a folder does not get to a block below it that asks for something else.
#[test]
fn other_blocks_below_keep_their_own_rules() {
    let config = |more: &str| {
        format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n/files/* {{\nlogin ./users\nwebdav on\n}}\n\
             /files/a/private/* {{\nlogin ./admins\nwebdav on\n}}\n/files/a/read/* {{\nwebdav off\n}}\n/files/a/same/* {{\nheader x-same 1\n}}\n\
             /files/a/closed/* {{\ndeny all\n}}\n{more}\n}}\n"
        )
    };
    let files = [
        ("users", "bob:{PLAIN}bobs\n"),
        ("admins", "root:{PLAIN}roots\n"),
        ("www/files/a/private/x.txt", "private"),
        ("www/files/a/read/x.txt", "read"),
        ("www/files/a/same/x.txt", "same"),
        ("www/files/a/closed/x.txt", "closed"),
        ("www/files/a/own.txt", "own"),
    ];
    let server = writable(&config(""), &files);
    let bob = format!("Authorization: {}\r\n", basic("bob:bobs"));
    let to = |path: &str| format!("{bob}Destination: /files/{path}\r\n");
    let a = server.folder.join("www/files/a");
    assert_eq!(status(&server, "MOVE /files/a/", &to("b"), ""), 403);
    let copy = ask(&server, "COPY /files/a/", &to("copy"), "");
    let mut kept = copy.paths();
    kept.sort_unstable();
    assert_eq!((copy.status, kept), (207, vec!["/files/copy/closed/", "/files/copy/private/"]));
    let mut copied: Vec<_> =
        tree(&server.folder.join("www/files/copy")).into_iter().filter_map(|(name, text)| text.map(|_| name)).collect();
    copied.sort_unstable();
    assert_eq!(copied, ["own.txt", "read/x.txt", "same/x.txt"]);
    // Nothing gets in there from outside, and nobody hears more than the names that the list for people shows as well.
    assert_eq!(status(&server, "MOVE /files/a/own.txt", &to("a/private/own.txt"), ""), 403);
    assert_eq!(status(&server, "COPY /files/a/own.txt", &to("a/read/own.txt"), ""), 403);
    let seen = ask(&server, "PROPFIND /files/a/", &format!("{bob}Depth: 1\r\n"), "");
    assert!(!seen.text.contains("closed"), "{}", seen.text);
    let gone = ask(&server, "DELETE /files/a/", &bob, "");
    let mut kept = gone.paths();
    kept.sort_unstable();
    assert_eq!((gone.status, kept), (207, vec!["/files/a/closed/", "/files/a/private/", "/files/a/read/"]));
    assert_eq!(
        tree(&a).into_iter().filter_map(|(name, text)| text.map(|_| name)).collect::<Vec<_>>(),
        ["closed/x.txt", "private/x.txt", "read/x.txt"]
    );
    // The same if a condition of that block asks for more.
    let more = "/files/copy/* {\nif {method} = DELETE {\nrespond 403\n}\n}";
    assert!(server.change(&config(more)).0);
    assert_eq!(ask(&server, "DELETE /files/copy/own.txt", &bob, "").status, 403);
    assert_eq!(status(&server, "MOVE /files/", &to("x"), ""), 403);
    assert_eq!(status(&server, "MKCOL /files/up/", &bob, ""), 201);
}

/// A program that leaves out the slash at the end of a folder gets no more of what is in it.
#[test]
fn a_folder_is_as_closed_without_its_slash() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\nlogin ./users\nwebdav on\n/private/* login ./admins\n\
                  /closed/* deny all\n/same/* header x-same 1\n/exact login ./users\n/exact/* login ./admins\n}\n";
    let folders = ["private", "closed", "same", "exact"];
    let names = folders.map(|folder| format!("www/{folder}/name.txt"));
    let mut files = vec![("users", "bob:{PLAIN}bobs\n"), ("admins", "root:{PLAIN}roots\n")];
    files.extend(names.iter().map(|name| (&**name, "text")));
    let server = writable(config, &files);
    let [bob, root] = ["bob:bobs", "root:roots"].map(|who| format!("Authorization: {}\r\nDepth: 1\r\n", basic(who)));
    let seen = |folder: &str, who: &str| {
        let answer = ask(&server, &format!("PROPFIND /{folder}"), who, "");
        (answer.status, answer.text.contains("name.txt"))
    };
    assert_eq!(folders.map(|folder| seen(folder, &bob)), [(401, false), (403, false), (207, true), (403, false)]);
    assert_eq!(seen("private", &root), (207, true));
    for method in ["DELETE", "COPY", "MOVE", "LOCK", "PROPPATCH", "MKCOL"] {
        let lines = format!("Authorization: {}\r\nDestination: /other\r\n", basic("bob:bobs"));
        let answer = ask(&server, &format!("{method} /private"), &lines, if method == "LOCK" { WISH } else { "" });
        assert_eq!((answer.status, answer.text.contains("name.txt")), (401, false), "{method}");
    }
    assert!(names.iter().all(|name| server.folder.join(name).exists()) && !server.folder.join("www/other").exists());
    // Nor does a program make such a folder before whoever may do it has.
    for folder in folders {
        fs::remove_dir_all(server.folder.join("www").join(folder)).unwrap();
    }
    let to = |goal: &str| format!("Authorization: {}\r\nDestination: {goal}\r\n", basic("bob:bobs"));
    fs::create_dir_all(server.folder.join("www/full")).unwrap();
    fs::write(server.folder.join("www/full/name.txt"), "text").unwrap();
    for way in ["COPY /full", "COPY /full/name.txt", "MOVE /empty", "MOVE /full"] {
        let asked = ["/private", "/closed", "/exact", "/%70rivate"].map(|goal| {
            fs::create_dir_all(server.folder.join("www/empty")).unwrap();
            status(&server, way, &to(goal), "")
        });
        assert_eq!(asked, [403; 4], "{way}");
    }
    assert!(folders.iter().all(|folder| !server.folder.join("www").join(folder).exists()));
    assert_eq!(status(&server, "COPY /full", &to("/same"), ""), 201);
}

/// A condition that judges the path by a map or a name also holds for the goal of a file, and for what is in a folder.
#[test]
fn a_program_does_not_get_around_a_condition() {
    let shut = "if {shut} is yes and {user} is not root { deny all }";
    let ways = [
        shut.to_owned(),
        format!("set {{shut}} {{closed}}\n{shut}"),
        format!("if {{path}} ~ ^/private/ {{ set {{shut}} yes }}\n{shut}"),
        "if {path} ~ ^/([^/]+)/ { set {top} {1} }\nif {top} is private and {user} is not root { respond 403 }".to_owned(),
        "if {method} is not OPTIONS {\nif {path} ~ ^/private/ and {user} is not root { deny all }\n}".to_owned(),
        "if {path.raw} ~ ^/private/ and {user} is not root { deny all }".to_owned(),
        "if {closed} is no { header x-open 1 } else if {user} is not root { deny all }".to_owned(),
        format!("if {{asked}} is yes {{ set {{shut}} yes }}\n{shut}"),
        format!("if {{line}} is yes {{ set {{shut}} yes }}\n{shut}"),
        "~ ^/(?<top>[^/]+)/ {\nif {top} is private and {user} is not root { deny all }\n}".to_owned(),
    ];
    for way in ways {
        // The name of the map is another one where a line fills it.
        let name = if way.contains("set {shut}") || way.contains("{closed}") { "closed" } else { "shut" };
        let config = format!(
            "map {{{name}}} from {{path}} {{\n~^/private/ yes\nelse no\n}}\nmap {{asked}} from {{uri}} {{\n~^/private/ yes\n}}\n\
             map {{line}} from {{request}} {{\n~^[A-Z]+\\s/private/ yes\n}}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n\
             login ./users\nwebdav on\nif {{path}} ~ /in/ {{ header x-in 1 }}\n{way}\n}}\n"
        );
        let users = ("users", "bob:{PLAIN}bobs\nroot:{PLAIN}roots\n");
        let server =
            writable(&config, &[users, ("www/private/plan.txt", "secret"), ("www/public/own.txt", "own"), ("www/public/in/a.txt", "a")]);
        let run = |who: &str, start: &str, to: &str| {
            let to = if to.is_empty() { String::new() } else { format!("Destination: {to}\r\n") };
            let answer =
                ask(&server, start, &format!("Authorization: {}\r\n{to}", basic(who)), if start.starts_with("LOCK") { WISH } else { "" });
            (answer.status, answer.text.contains("plan.txt"))
        };
        let place = |name: &str| server.folder.join("www").join(name);
        for (start, to) in [
            ("GET /private/plan.txt", ""),
            ("COPY /private/plan.txt", "/public/got.txt"),
            ("COPY /private", "/public/got"),
            ("MOVE /private", "/public/got"),
            ("MOVE /public/own.txt", "/private/plan.txt"),
            ("MOVE /public/own.txt", "/%70rivate/plan.txt"),
            ("MOVE /public/own.txt", "/private//plan.txt"),
            ("MOVE /public/own.txt", "http://example.org/private/plan.txt"),
            ("COPY /public/own.txt", "/private/new.txt"),
            ("COPY /public/own.txt", "/private"),
            ("DELETE /private", ""),
            ("LOCK /private", ""),
        ] {
            assert_eq!(run("bob:bobs", start, to), (403, false), "{way}\n{start} {to}");
        }
        let list = |who: &str| ask(&server, "PROPFIND /private", &format!("Authorization: {}\r\nDepth: 1\r\n", basic(who)), "");
        assert_eq!((list("bob:bobs").status, list("root:roots").text.contains("plan.txt")), (403, true), "{way}");
        assert_eq!(fs::read_to_string(place("private/plan.txt")).unwrap(), "secret", "{way}");
        // Single files go wherever the visitor may be.
        assert_eq!(run("bob:bobs", "MOVE /public/own.txt", "/public/new.txt").0, 201, "{way}");
        assert_eq!(run("bob:bobs", "COPY /public/new.txt", "/public/in/new.txt").0, 201, "{way}");
        assert_eq!(run("bob:bobs", "DELETE /public/new.txt", "").0, 204, "{way}");
        assert_eq!(run("root:roots", "COPY /private/plan.txt", "/private/copy.txt").0, 201, "{way}");
        assert!(!place("public/got").exists() && !place("public/got.txt").exists() && !place("private/new.txt").exists(), "{way}");
    }
}

/// Whoever may not change files in a block does not keep others from it either.
#[test]
fn a_lock_does_not_reach_into_a_block_of_others() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\nlogin ./users\nwebdav on\n/a/private/* login ./admins\n\
                  /b/shown/* webdav off\n}\n";
    let users = [("users", "bob:{PLAIN}bobs\n"), ("admins", "root:{PLAIN}roots\n")];
    let files = [("www/a/private/plan.txt", "secret"), ("www/b/shown/x.txt", "x"), ("www/b/own.txt", "own")];
    let server = writable(config, &[&users[..], &files].concat());
    let lines = |who: &str| format!("Authorization: {}\r\n", basic(who));
    for folder in ["/", "/a/", "/a"] {
        assert_eq!(status(&server, &format!("LOCK {folder}"), &lines("bob:bobs"), WISH), 403, "{folder}");
    }
    assert_eq!(status(&server, "PUT /a/private/plan.txt", &lines("root:roots"), "new"), 204);
    // The folder itself, and one in which nobody else changes anything.
    assert_eq!(status(&server, "LOCK /a/", &format!("{}Depth: 0\r\n", lines("bob:bobs")), WISH), 200);
    assert_eq!(status(&server, "LOCK /b/", &lines("bob:bobs"), WISH), 200);
}

/// A name that begins like the block does not lead out of the drive, neither at the start nor at the end of a way.
#[test]
fn a_drive_for_a_part_of_a_name_stays_in_its_folder() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\n/files* {\nfiles www/in\nallow all\nwebdav on\n}\n}\n";
    let server = writable(config, &[("www/above.txt", "above"), ("www/in/a.txt", "a")]);
    for way in ["MOVE", "COPY"] {
        for goal in ["/files../a.txt", "/files%2e%2e/a.txt"] {
            assert_eq!(status(&server, &format!("{way} /files/a.txt"), &format!("Destination: {goal}\r\n"), ""), 403, "{way} {goal}");
        }
    }
    for start in ["PUT /files../new.txt", "DELETE /files../above.txt", "GET /files../above.txt", "PROPFIND /files../"] {
        assert_eq!(status(&server, start, "Depth: 1\r\n", ""), 404, "{start}");
    }
    assert_eq!(status(&server, "MOVE /files/a.txt", "Destination: /files/c.txt\r\n", ""), 201);
    assert_eq!(tree(&server.folder.join("www")).len(), 3);
}

/// A server that ends in the middle would otherwise leave the only copy under a name that nobody sees.
#[test]
fn a_folder_is_there_at_every_moment_while_it_is_replaced() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\n/files/* {\nfiles www\nallow all\nwebdav on\n}\n}\n";
    let server = writable(config, &[("www/new/a.txt", "a"), ("www/one.txt", "one"), ("www/goal/b.txt", "b")]);
    let (goal, is_over) = (server.folder.join("www/goal"), AtomicBool::new(false));
    let missed = thread::scope(|scope| {
        let watch = scope.spawn(|| {
            let mut missed = 0;
            while !is_over.load(SeqCst) {
                missed += usize::from(fs::symlink_metadata(&goal).is_err());
            }
            missed
        });
        for _ in 0..60 {
            assert_eq!(status(&server, "COPY /files/new/", "Destination: /files/goal/\r\n", ""), 204);
            assert_eq!(status(&server, "COPY /files/one.txt", "Destination: /files/goal\r\n", ""), 204);
            assert_eq!(status(&server, "COPY /files/new/", "Destination: /files/goal/\r\n", ""), 204);
            assert_eq!(status(&server, "COPY /files/new/", "Destination: /files/other/\r\n", ""), 201);
            assert_eq!(status(&server, "MOVE /files/other/", "Destination: /files/goal/\r\n", ""), 204);
        }
        is_over.store(true, SeqCst);
        watch.join().unwrap()
    });
    assert_eq!(missed, 0, "the folder was gone for a moment");
    assert_eq!(tree(&server.folder.join("www")).len(), 5, "{:?}", tree(&server.folder.join("www")));
}

/// Otherwise somebody who has the version before could overwrite this one, and a browser would keep what is gone.
#[test]
fn every_version_has_an_entity_tag_of_its_own() {
    let server = drive("", &[("www/a.txt", "1000")]);
    let mut stream = std::io::BufReader::new(server.connect());
    let mut tags = std::collections::BTreeSet::new();
    for round in 1001..1401 {
        let raw = format!("PUT /files/a.txt HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\n\r\n{round}");
        stream.get_mut().write_all(raw.as_bytes()).unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(read_line(&mut stream, &mut head) > 0, "{head:?}");
        }
        content(&head, &mut stream).unwrap();
        tags.insert(head.to_lowercase().split("etag: ").nth(1).unwrap().lines().next().unwrap().to_owned());
    }
    assert_eq!(tags.len(), 400);
}

/// Of two who change the same version of a file, only one gets through, and the file keeps its rights.
#[test]
fn two_at_the_same_time_do_not_overwrite_each_other() {
    let server = drive("", &[("www/a.txt", "a")]);
    let file = server.folder.join("www/a.txt");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o606)).unwrap();
    for round in 0..5 {
        let etag = ask(&server, "GET /files/a.txt", "", "").field("etag").unwrap().to_owned();
        let text = vec!["x".repeat(300_000 + round); 6];
        let said: Vec<u16> = std::thread::scope(|scope| {
            let all: Vec<_> = text
                .iter()
                .map(|text| scope.spawn(|| status(&server, "PUT /files/a.txt", &format!("If-Match: {etag}\r\n"), text)))
                .collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert_eq!(said.iter().filter(|&&status| status == 204).count(), 1, "{said:?}");
    }
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o606);
}

/// The lines of nginx, with what its module does and what it leaves out.
#[test]
fn a_folder_with_the_lines_of_nginx() {
    let config = "events {}\nhttp {\nserver {\nlisten 127.0.0.1:0;\nserver_name example.org;\nclient_max_body_size 1m;\n\
                  location /files/ {\nalias FOLDER/www/;\ndav_methods PUT DELETE MKCOL COPY MOVE;\ncreate_full_put_path on;\n\
                  dav_access user:rw group:rw all:r;\nmin_delete_depth 3;\nlimit_except GET {\nallow 127.0.0.1;\ndeny all;\n}\n}\n}\n}\n";
    let config = &config.replace("FOLDER/", "");
    let server = writable(config, &[("www/a.txt", "a")]);
    let www = server.folder.join("www");
    let put = ask(&server, "PUT /files/x/y/z.txt", "Date: Tue, 14 Nov 2023 22:13:20 GMT\r\n", "z");
    assert_eq!(put.status, 201);
    let about = fs::metadata(www.join("x/y/z.txt")).unwrap();
    assert_eq!((about.mtime(), about.permissions().mode() & 0o777), (1_700_000_000, 0o664));
    assert_eq!(status(&server, "MOVE /files/x/y/", "Destination: http://example.org/files/x/w/\r\n", ""), 201);
    assert_eq!(status(&server, "DELETE /files/x/w/", "", ""), 204);
    // Its line "min_delete_depth 3" asks for three names in the address.
    assert_eq!(status(&server, "DELETE /files/x/", "", ""), 403);
    assert_eq!(status(&server, "PUT /files/large", "", &"x".repeat(2 << 20)), 413);
    assert_eq!(status(&server, "PROPFIND /files/", "Depth: 1\r\n", ""), 405);
    holds_only(&www, &["a.txt", "x"]);
}

/// The folders of the departments stay, whatever somebody does by mistake.
#[test]
fn the_levels_that_are_kept_stay() {
    let files = [("www/sales/a.txt", "a"), ("www/sales/2026/b.txt", "b"), ("www/law/c.txt", "c"), ("www/top.txt", "t")];
    let server = drive("webdav on keep 1", &files);
    let to = |path: &str| format!("Destination: /files/{path}\r\nOverwrite: T\r\n");
    for (start, lines) in [
        ("DELETE /files/sales/", String::new()),
        ("DELETE /files/sales", String::new()),
        ("DELETE /files/top.txt", String::new()),
        ("DELETE /files/", String::new()),
        ("MOVE /files/sales/", to("law/sales/")),
        ("MOVE /files/sales/", to("old/")),
        ("MOVE /files/top.txt", to("law/top.txt")),
        // This would take the place of what is kept.
        ("COPY /files/law/", to("sales/")),
        ("MOVE /files/sales/2026/", to("law/")),
    ] {
        assert_eq!(status(&server, start, &lines, ""), 403, "{start} {lines}");
    }
    for (start, lines, status_of) in [
        ("PUT /files/top.txt", String::new(), 204),
        ("MKCOL /files/new/", String::new(), 201),
        ("MOVE /files/sales/a.txt", to("law/a.txt"), 201),
        ("DELETE /files/sales/2026/", String::new(), 204),
        ("DELETE /files/law/c.txt", String::new(), 204),
    ] {
        assert_eq!(status(&server, start, &lines, ""), status_of, "{start} {lines}");
    }
    holds_only(&server.folder.join("www"), &["law", "law/a.txt", "new", "sales", "top.txt"]);
}

/// With the rules of the firewall, files may hold anything, and what is no file is still looked at.
#[test]
fn the_firewall_lets_programs_work() {
    let config = "example.org {\nlisten 127.0.0.1:0\n/files/* {\nfiles www\nallow all\nwebdav on\n}\n/* {\nfiles other\n}\n}\n";
    let server = writable(config, &[("www/a.txt", "a"), ("other/index.html", "x")]);
    let agent = "User-Agent: rclone/v1.72\r\nAccept: */*\r\n";
    let nasty = "<?php system($_GET['x']); ?><script>alert(1)</script>' OR 1=1; DROP TABLE users; -- /etc/passwd";
    assert_eq!(status(&server, "PUT /files/report.php.txt", agent, nasty), 201);
    assert_eq!(status(&server, "PUT /files/app.config", &format!("{agent}Content-Type: application/octet-stream\r\n"), nasty), 201);
    for (start, lines, status_of) in [
        ("OPTIONS /files/", "", 200),
        ("PROPFIND /files/", "Depth: 1\r\n", 207),
        ("MKCOL /files/new", "", 201),
        ("MOVE /files/a.txt", "Destination: http://example.org/files/new/a.txt\r\n", 201),
        ("COPY /files/new", "Destination: http://example.org/files/copy\r\n", 201),
        ("DELETE /files/copy", "", 204),
        ("GET /files/report.php.txt", "", 200),
        ("GET /files/a.txt?x=../../../../etc/passwd", "", 403),
        ("PUT /files/a.txt?x=../../../../etc/passwd", "", 403),
        ("DELETE /files/a.txt?x=%27%20OR%201=1--%20-", "", 403),
        ("PROPFIND /", "Depth: 1\r\n", 405),
    ] {
        assert_eq!(status(&server, start, &format!("{agent}{lines}"), ""), status_of, "{start}");
    }
    let wish = "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>\
                <D:locktype><D:write/></D:locktype><D:owner>bob</D:owner></D:lockinfo>";
    // Many programs do not say of what kind a body is. Windows sends two headers that pages never come with.
    for lines in ["Content-Type: application/xml\r\n", "", "Translate: f\r\nTimeout: Second-3600\r\n"] {
        let locked = ask(&server, "LOCK /files/new/a.txt", &format!("{agent}{lines}"), wish);
        assert_eq!(locked.status, 200, "{lines}");
        let token = locked.field("lock-token").unwrap();
        assert_eq!(status(&server, "PUT /files/new/a.txt", &format!("{agent}{lines}If: ({token})\r\n"), nasty), 204, "{lines}");
        assert_eq!(status(&server, "UNLOCK /files/new/a.txt", &format!("{agent}Lock-Token: {token}\r\n"), ""), 204, "{lines}");
    }
}

/// Does the same thing on a drive and in memory, thousands of times, and compares.
#[test]
fn a_drive_does_what_a_model_of_it_does() {
    let server = drive("", &[("www/a", "a")]);
    let www = server.folder.join("www");
    let mut model: BTreeMap<String, Option<String>> = [("a".to_owned(), Some("a".to_owned()))].into();
    let seed = std::process::id().into();
    let mut random = Random(seed);
    let mut stream = std::io::BufReader::new(server.connect());
    let inside = |outer: &str, path: &str| path.strip_prefix(outer).is_some_and(|rest| rest.starts_with('/'));
    for round in 0..4000 {
        let mut path = || {
            let depth = random.below(3) + 1;
            (0..depth).map(|_| random.one(&["a", "b", "c"])).collect::<Vec<_>>().join("/")
        };
        let (from, to) = (path(), path());
        let has_way = |model: &BTreeMap<String, Option<String>>, path: &str| match path.rsplit_once('/') {
            Some((around, _)) => model.get(around) == Some(&None),
            None => true,
        };
        let is_lost = |path: &str| {
            // A file stands where a folder should be, or nothing.
            path.match_indices('/').any(|(at, _)| model.get(&path[..at]) != Some(&None))
        };
        let method = random.one(&["PUT", "PUT", "MKCOL", "DELETE", "MOVE", "COPY", "GET"]);
        let (old, keeps) = (model.get(&from).cloned(), random.below(4) == 0);
        let text = format!("{round}");
        let wanted = match method {
            "PUT" | "MKCOL" if !has_way(&model, &from) => 409,
            "PUT" if old == Some(None) => 405,
            "PUT" => {
                model.insert(from.clone(), Some(text.clone()));
                if old.is_some() { 204 } else { 201 }
            }
            "MKCOL" if old.is_some() => 405,
            "MKCOL" => {
                model.insert(from.clone(), None);
                201
            }
            _ if old.is_none() || is_lost(&from) => 404,
            "GET" if old == Some(None) => 0,
            "GET" => 200,
            "DELETE" => {
                model.retain(|path, _| *path != from && !inside(&from, path));
                204
            }
            _ if from == to || inside(&from, &to) || inside(&to, &from) => 403,
            _ if !has_way(&model, &to) => 409,
            _ if keeps && model.contains_key(&to) => 412,
            _ => {
                let had = model.contains_key(&to);
                model.retain(|path, _| *path != to && !inside(&to, path));
                let goes: Vec<_> =
                    model.iter().filter(|(path, _)| **path == from || inside(&from, path)).map(|(a, b)| (a.clone(), b.clone())).collect();
                for (path, content) in goes {
                    model.insert(format!("{to}{}", &path[from.len()..]), content);
                    if method == "MOVE" {
                        model.remove(&path);
                    }
                }
                if had { 204 } else { 201 }
            }
        };
        let body = if method == "PUT" { &text[..] } else { "" };
        let lines = if matches!(method, "MOVE" | "COPY") {
            format!("Destination: /files/{to}\r\nOverwrite: {}\r\n", if keeps { "F" } else { "T" })
        } else {
            String::new()
        };
        let raw = format!("{method} /files/{from} HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n{lines}\r\n{body}", body.len());
        stream.get_mut().write_all(raw.as_bytes()).unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(read_line(&mut stream, &mut head) > 0, "the connection ended after {raw}{head:?}");
        }
        let text = content(&head, &mut stream).unwrap();
        let status: u16 = head[9..12].parse().unwrap();
        assert!(wanted == 0 || status == wanted, "seed {seed}, round {round}: {status} instead of {wanted} for {raw}\n{model:?}");
        if (method, status) == ("GET", 200) {
            assert_eq!(Some(Some(String::from_utf8(text).unwrap())), old, "seed {seed}, round {round}");
        }
        if round % 100 == 99 {
            assert_eq!(tree(&www), model, "seed {seed}, round {round}");
        }
    }
}
