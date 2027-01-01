//! Checks the way to PHP and to other applications that speak FastCGI.
mod common;

use common::{logins::*, origin::*, *};
use std::{
    cell::Cell,
    fs,
    io::{BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// What a script was told, and the body it got.
#[derive(Clone, Default)]
struct Told {
    params: Vec<(String, String)>,
    body: Vec<u8>,
    /// The number of its connection.
    link: usize,
    keeps: bool,
    /// The number of the request.
    number: u16,
}

thread_local! {
    /// The number of the request that this thread answers.
    static NUMBER: Cell<u16> = const { Cell::new(1) };
}

impl Told {
    /// All params of this name, of which there may be only one.
    #[track_caller]
    fn get(&self, name: &str) -> &str {
        let mut all = self.params.iter().filter(|(own, _)| own == name);
        let first = all.next().map_or("-", |(_, value)| value);
        assert!(all.next().is_none(), "{name} is there twice");
        first
    }
}

/// An application that answers with what a test wants.
struct Scripts {
    address: SocketAddr,
    told: Arc<Mutex<Vec<Told>>>,
    links: Arc<AtomicUsize>,
    /// The names of those that have answered.
    done: Notes,
}

impl Scripts {
    /// Every piece is sent by itself. An empty one is a pause.
    fn start(answer: impl Fn(&Told) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let scripts = Self { address, told: Arc::default(), links: Arc::default(), done: Notes::default() };
        let (told, links, answer, done) = (scripts.told.clone(), scripts.links.clone(), Arc::new(answer), scripts.done.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (told, answer, done) = (told.clone(), answer.clone(), done.clone());
                let link = links.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || serve(stream.unwrap(), link, &told, &*answer, &done));
            }
        });
        scripts
    }

    fn last(&self) -> Told {
        self.told.lock().unwrap().last().expect("somebody has asked").clone()
    }

    fn count(&self) -> usize {
        self.told.lock().unwrap().len()
    }
}

fn serve(mut stream: TcpStream, link: usize, all: &Mutex<Vec<Told>>, answer: &dyn Fn(&Told) -> Vec<Vec<u8>>, done: &Notes) {
    let (mut told, mut params) = (Told { link, ..Told::default() }, Vec::new());
    let mut head = [0; 8];
    while stream.read_exact(&mut head).is_ok() && head[0] == 1 {
        let mut content = vec![0; usize::from(u16::from_be_bytes([head[4], head[5]]))];
        stream.read_exact(&mut content).unwrap();
        stream.read_exact(&mut vec![0; usize::from(head[6])]).unwrap();
        let number = u16::from_be_bytes([head[2], head[3]]);
        if head[1] == 1 {
            (told.keeps, told.number) = (content[2] & 1 == 1, number);
            NUMBER.set(number);
        }
        assert!(number > 0 && number == told.number, "a record of the request {number} in the request {}", told.number);
        match head[1] {
            1 => {}
            4 if !content.is_empty() => params.extend_from_slice(&content),
            4 => told.params = read_params(&params),
            5 if !content.is_empty() => told.body.extend_from_slice(&content),
            5 => {
                all.lock().unwrap().push(told.clone());
                for piece in answer(&told) {
                    if piece.is_empty() {
                        thread::sleep(Duration::from_millis(100));
                    } else if stream.write_all(&piece).is_err() {
                        return;
                    }
                }
                done.add(told.get("REQUEST_URI"));
                if !told.keeps {
                    return;
                }
                (told, params) = (Told { link, ..Told::default() }, Vec::new());
            }
            other => panic!("a record of the type {other}"),
        }
    }
}

fn read_params(mut rest: &[u8]) -> Vec<(String, String)> {
    let mut all = Vec::new();
    while !rest.is_empty() {
        let mut length = || {
            let long = rest[0] & 0x80 != 0;
            let (number, more) = rest.split_at(if long { 4 } else { 1 });
            rest = more;
            number.iter().enumerate().fold(0, |sum, (n, &byte)| sum << 8 | usize::from(if n == 0 { byte & 0x7f } else { byte }))
        };
        let (name, value) = (length(), length());
        let text = |part: &[u8]| String::from_utf8(part.to_vec()).unwrap();
        all.push((text(&rest[..name]), text(&rest[name..name + value])));
        rest = &rest[name + value..];
    }
    all
}

fn record(kind: u8, content: &[u8]) -> Vec<u8> {
    // Every other length has padding, as PHP does it.
    let padding = content.len().wrapping_neg() % 8;
    let (length, number) = ((content.len() as u16).to_be_bytes(), NUMBER.get().to_be_bytes());
    [&[1, kind, number[0], number[1], length[0], length[1], padding as u8, 0], content, &vec![b'!'; padding]].concat()
}

fn out(content: impl AsRef<[u8]>) -> Vec<u8> {
    content.as_ref().chunks(60_000).flat_map(|piece| record(6, piece)).collect()
}

fn log(text: &str) -> Vec<u8> {
    record(7, text.as_bytes())
}

/// The end of an answer. Something else than 0 says why there is none.
fn end(why: u8) -> Vec<u8> {
    [&record(6, b"")[..], &record(3, &[0, 0, 0, 0, why, 0, 0, 0])].concat()
}

fn page(text: &str) -> Vec<Vec<u8>> {
    vec![[out(format!("Content-Type: text/plain\r\n\r\n{text}")), end(0)].concat()]
}

/// A site with scripts, and with these lines.
/// The site of a test. Programs that ask every new port of a machine what it is get an answer from the server itself.
fn site(scripts: &Scripts, block: &str, lines: &str) -> Server {
    let strangers = "localhost 127.0.0.1 {\nlisten 127.0.0.1:0\nrules off\nrespond 404\n}";
    let own = format!("listen 127.0.0.1:0\nrules off\nfiles www\nphp {}{block}\n{lines}", scripts.address);
    let config = format!("example.org {{\n{own}\n}}\n{strangers}\n");
    let files = ["www/index.php", "www/app.php", "www/blog/index.php", "www/a.txt"].map(|name| (name, "of a file"));
    Server::with(&config, &files)
}

#[test]
fn a_large_file_of_a_script_is_kept_in_parts() {
    let all = body(5 * PART + 9);
    let scripts = Scripts::start({
        let all = all.clone();
        move |told| {
            let lines = "Cache-Control: max-age=600\r\nETag: \"one\"\r\n";
            let range = told.get("HTTP_RANGE").strip_prefix("bytes=").and_then(|range| range.split_once('-'));
            let answer = range.filter(|_| ["-", "\"one\""].contains(&told.get("HTTP_IF_RANGE"))).map_or_else(
                || [format!("{lines}Content-Length: {}\r\n\r\n", all.len()).as_bytes(), &all].concat(),
                |(from, last)| {
                    let (from, last) = (from.parse::<usize>().unwrap(), last.parse::<usize>().unwrap().min(all.len() - 1));
                    let range = format!("Content-Range: bytes {from}-{last}/{}\r\nContent-Length: {}\r\n", all.len(), last + 1 - from);
                    [format!("Status: 206 Partial Content\r\n{lines}{range}\r\n").as_bytes(), &all[from..=last]].concat()
                },
            );
            vec![[out(answer), end(0)].concat()]
        }
    });
    let server = site(&scripts, "", "cache 1m\ncache-parts 64KB");
    for _ in 0..2 {
        let (status, got) = parts(&server.send(&request("/app.php", "Connection: close\r\n")));
        assert!(status == 200 && got == all, "{status} with {} bytes", got.len());
    }
    let (status, got) = parts(&server.send(&request("/app.php", "Range: bytes=70000-80000\r\nConnection: close\r\n")));
    assert!(status == 206 && got == all[70_000..=80_000]);
    assert_eq!(scripts.count(), 6);
}

#[test]
fn a_script_learns_the_visitor_only_from_a_trusted_server_in_front() {
    let scripts = Scripts::start(|_| page("hello"));
    let (trusted, other) = (site(&scripts, "", "trust 127.0.0.0/8 from X-Forwarded-For"), site(&scripts, "", ""));
    for (server, address) in [(&trusted, "203.0.113.9"), (&other, "127.0.0.1")] {
        has(&ask(server, "/app.php", "X-Forwarded-For: 6.6.6.6, 203.0.113.9\r\nX_Forwarded_For: 6.6.6.6\r\n"), &["HTTP/1.1 200 "]);
        let told = scripts.last();
        assert_eq!((told.get("REMOTE_ADDR"), told.get("HTTP_X_FORWARDED_FOR")), (address, address));
    }
    assert!(other.logged("write into the site: trust 127.0.0.1 from X-Forwarded-For"));
    assert!(!trusted.log.lock().unwrap().contains("write into the site"));
}

/// The folder that a script is told about has the same rules as that of a site.
#[test]
fn a_script_gets_no_folder_that_a_visitor_has_chosen_outside_of_its_own() {
    let scripts = Scripts::start(|_| page("hello"));
    let server = site(&scripts, " {\nroot /var/themes/{cookie.theme}\n}", "");
    for (theme, folder) in [("a", "/var/themes/a"), ("", "-"), (".", "-"), ("..", "-"), (".git", "-"), ("a/../../b", "-"), ("/", "-")] {
        has(&ask(&server, "/app.php", &format!("Cookie: theme={theme}\r\n")), &["HTTP/1.1 200 "]);
        let told = scripts.last();
        let script = if folder == "-" { "-".to_owned() } else { format!("{folder}/app.php") };
        assert_eq!((told.get("DOCUMENT_ROOT"), told.get("SCRIPT_FILENAME")), (folder, &*script), "{theme:?}");
    }
}

#[test]
fn a_script_learns_the_protocol_from_a_trusted_server_in_front() {
    let scripts = Scripts::start(|_| page("hello"));
    let (trusted, other) = (site(&scripts, "", "trust 127.0.0.0/8 from X-Forwarded-For"), site(&scripts, "", ""));
    for (server, said, scheme, https) in [
        (&trusted, "https", "https", "on"),
        (&trusted, "http", "http", "-"),
        (&trusted, "wss", "http", "-"),
        (&other, "https", "http", "-"),
    ] {
        has(&ask(server, "/app.php", &format!("X-Forwarded-Proto: {said}\r\n")), &["HTTP/1.1 200 "]);
        let told = scripts.last();
        assert_eq!((told.get("REQUEST_SCHEME"), told.get("HTTPS")), (scheme, https), "{said}");
        // Many scripts read the header itself.
        assert_eq!(told.get("HTTP_X_FORWARDED_PROTO"), scheme, "{said}");
    }
}

#[test]
fn a_script_can_live_at_the_root_of_the_application() {
    let scripts = Scripts::start(|_| page("hello"));
    let server = site(&scripts, " {\nroot /\n}", "");
    for (path, script) in [("/app.php/more", "/app.php"), ("/blog/", "/blog/index.php")] {
        assert_eq!(server.get(path).0, 200);
        let told = scripts.last();
        assert_eq!((told.get("DOCUMENT_ROOT"), told.get("SCRIPT_FILENAME")), ("/", script));
    }
}

#[test]
fn an_explicit_script_param_is_sent_only_once() {
    let scripts = Scripts::start(|_| page("ok"));
    let server =
        site(&scripts, " { param HTTP_X_COLOR {host}; param HTTP_X_SIZE large }", "app-header X-Color blue\napp-header X-Size {host}");
    has(&ask(&server, "/app.php", "X-Color: white\r\nX-Size: small\r\n"), &["HTTP/1.1 200 "]);
    let told = scripts.last();
    assert_eq!(told.get("HTTP_X_COLOR"), "example.org");
    assert_eq!(told.get("HTTP_X_SIZE"), "large");
}

#[test]
fn a_script_is_told_what_it_needs() {
    let scripts = Scripts::start(|_| page("hello"));
    let server = site(&scripts, "", "");
    let folder = fs::canonicalize(server.folder.join("www")).unwrap().display().to_string();
    let more = "Cookie: a=1\r\nCookie: b=2\r\nAccept: x\r\nAccept: y\r\nProxy: evil\r\nTE: trailers\r\nX_Own: evil\r\nX-Own: good\r\n";
    let answer = ask(&server, "/app.php/more/of%20it?a=b&c", more).to_lowercase();
    has(&answer, &["http/1.1 200 ok\r\n", "\r\ncontent-type: text/plain\r\n", "\r\ncontent-length: 5\r\n", "\r\n\r\nhello"]);
    let told = scripts.last();
    let port = server.address.port().to_string();
    for (name, value) in [
        ("SCRIPT_FILENAME", &*format!("{folder}/app.php")),
        ("DOCUMENT_ROOT", &folder),
        ("SCRIPT_NAME", "/app.php"),
        ("PATH_INFO", "/more/of it"),
        ("DOCUMENT_URI", "/app.php/more/of it"),
        ("REQUEST_URI", "/app.php/more/of%20it?a=b&c"),
        ("QUERY_STRING", "a=b&c"),
        ("REQUEST_METHOD", "GET"),
        ("SERVER_NAME", "example.org"),
        ("SERVER_ADDR", "127.0.0.1"),
        ("SERVER_PORT", &port),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("REMOTE_ADDR", "127.0.0.1"),
        ("REQUEST_SCHEME", "http"),
        ("GATEWAY_INTERFACE", "CGI/1.1"),
        ("REDIRECT_STATUS", "200"),
        ("HTTP_HOST", "example.org"),
        ("HTTP_COOKIE", "a=1; b=2"),
        ("HTTP_ACCEPT", "x, y"),
        ("HTTP_X_OWN", "good"),
        // These are not there, or cannot be believed.
        ("HTTPS", "-"),
        ("CONTENT_TYPE", "-"),
        ("REMOTE_USER", "-"),
        ("HTTP_PROXY", "-"),
        ("HTTP_TE", "-"),
        ("HTTP_CONNECTION", "-"),
    ] {
        assert_eq!(told.get(name), value, "{name}");
    }
    assert!(!told.keeps && told.body.is_empty());
    // A folder stands for its script, and what is nowhere else goes to the first one.
    for (target, script) in [("/", "/index.php"), ("/blog/", "/blog/index.php"), ("/no/such/page?x=1", "/index.php")] {
        assert_eq!(server.get(target).0, 200);
        let told = scripts.last();
        assert_eq!((told.get("SCRIPT_NAME"), told.get("REQUEST_URI"), told.get("PATH_INFO")), (script, target, "-"));
    }
    // Files and scripts that are not there do not keep the application busy.
    let count = scripts.count();
    assert_eq!(server.get("/a.txt"), (200, b"of a file".to_vec()));
    assert_eq!(server.get("/none.php").0, 404);
    assert_eq!(server.get("/a.txt/none.php").0, 404);
    assert_eq!(scripts.count(), count);
}

#[test]
fn the_rules_of_a_block_hold_for_its_scripts() {
    let scripts = Scripts::start(|told| page(&["SCRIPT_NAME", "PATH_INFO", "REMOTE_USER"].map(|name| told.get(name)).join(" ")));
    let blocks = "/wp-login.php login ./users
/xmlrpc.php deny all
/admin/* login ./users
*.css expires 1h
~ ^/index\\.php/staff login ./users
/app.php login ./users
/app.php/open/* login off
/int/* {
  internal
  php SCRIPTS
}
/shut/* internal
/door/* try {path} /int/a.php
/other/* files www/plain
/media/* {
  expires 1h
  *.php deny all
}
/drive/* {
  webdav on
  login ./users
}";
    let lines = format!("listen 127.0.0.1:0\nrules off\nfiles www\nphp SCRIPTS\n{blocks}").replace("SCRIPTS", &scripts.address.to_string());
    let names = ["index", "app", "wp-login", "xmlrpc", "admin/index", "admin/a", "int/a", "shut/a", "plain/a", "media/a", "drive/a"];
    let names = names.map(|name| format!("www/{name}.php"));
    let mut files: Vec<_> = names.iter().map(|name| (&**name, "the source")).collect();
    files.push(("users", USERS));
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &files);
    let closed = ["401", "403", "404"];
    for (target, stranger, bob) in [
        ("/index.php", "/index.php - -", "/index.php - -"),
        ("/index.php/more", "/index.php /more -", "/index.php /more -"),
        // The script of a block, however it is called.
        ("/wp-login.php", "401", "/wp-login.php - bob"),
        ("/wp-login.php/", "401", "/wp-login.php / bob"),
        ("/wp-login.php/x.css", "401", "/wp-login.php /x.css bob"),
        ("/wp-login.php/%2e%2e/wp-login.php/a.php", "401", "/wp-login.php /a.php bob"),
        ("/xmlrpc.php", "403", "403"),
        ("/xmlrpc.php/", "403", "403"),
        ("/xmlrpc.php/x.css", "403", "403"),
        // Everything in a folder, and what goes to the first script from there.
        ("/admin/", "401", "/admin/index.php - bob"),
        ("/admin/a.php", "401", "/admin/a.php - bob"),
        ("/admin/a.php/x.css", "401", "/admin/a.php /x.css bob"),
        ("/admin/nothing", "401", "/index.php - bob"),
        // A block may name what follows the script. Its rules come on top, unless it names more of the path itself.
        ("/index.php/staff", "401", "/index.php /staff bob"),
        ("/app.php/more", "401", "/app.php /more bob"),
        ("/app.php/open/a", "/app.php /open/a -", "/app.php /open/a -"),
        // Nobody comes in from outside where only others inside may ask.
        ("/int/a.php", "404", "404"),
        ("/int/a.php/x.css", "404", "404"),
        ("/shut/a.php", "404", "404"),
        ("/door/b", "/int/a.php - -", "/int/a.php - -"),
        // Another folder, scripts that are refused, and files that visitors may change.
        ("/other/a.php", "404", "404"),
        ("/media/a.php", "403", "403"),
        ("/media/a.php/x.css", "403", "403"),
        ("/drive/a.php", "401", "the source"),
    ] {
        for (who, wanted) in [("", stranger), ("bob:bobs", bob)] {
            let line = if who.is_empty() { String::new() } else { format!("Authorization: {}\r\n", basic(who)) };
            let (status, text) = parts(ask(&server, target, &line).as_bytes());
            let got = if status == 200 { String::from_utf8(text).unwrap() } else { status.to_string() };
            assert_eq!(got, wanted, "{target} for {who:?}");
            assert!(status == 200 || closed.contains(&&*got));
        }
    }
}

/// The same for conditions: what follows the name of a script does not make another script of it.
#[test]
fn a_condition_about_a_script_holds_whatever_follows_its_name() {
    let scripts = Scripts::start(|told| page(&["SCRIPT_NAME", "PATH_INFO", "REMOTE_USER"].map(|name| told.get(name)).join(" ")));
    let lines = format!(
        "listen 127.0.0.1:0\nrules off\nfiles www\nphp {}
if {{path}} is /admin.php {{ login ./users }}
if {{path}} ~ [.]php/open$ {{ login off }}
if {{path}} is /shut.php {{ respond 403 }}
if {{path}} is /few.php {{ limit 1/h per client burst 0 }}
/in/* {{
  if {{path}} is /in/a.php {{ deny all }}
}}",
        scripts.address
    );
    let names = ["index", "admin", "shut", "few", "in/a", "in/b"].map(|name| format!("www/{name}.php"));
    let mut files: Vec<_> = names.iter().map(|name| (&**name, "the source")).collect();
    files.push(("users", USERS));
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &files);
    for (target, stranger, bob) in [
        ("/index.php/more", "/index.php /more -", "/index.php /more -"),
        ("/admin.php", "401", "/admin.php - bob"),
        ("/admin.php/", "401", "/admin.php / bob"),
        ("/admin.php/x.css", "401", "/admin.php /x.css bob"),
        ("/admin.php/open", "401", "/admin.php /open bob"),
        ("/shut.php", "403", "403"),
        ("/shut.php/x", "403", "403"),
        ("/in/a.php", "403", "403"),
        ("/in/a.php/x", "403", "403"),
        ("/in/b.php/x", "/in/b.php /x -", "/in/b.php /x -"),
        ("/few.php/x", "/few.php /x -", "429"),
        ("/few.php/y", "429", "429"),
    ] {
        for (who, wanted) in [("", stranger), ("bob:bobs", bob)] {
            let line = if who.is_empty() { String::new() } else { format!("Authorization: {}\r\n", basic(who)) };
            let (status, text) = parts(ask(&server, target, &line).as_bytes());
            let got = if status == 200 { String::from_utf8(text).unwrap() } else { status.to_string() };
            assert_eq!(got, wanted, "{target} for {who:?}");
        }
    }
}

#[test]
fn names_with_an_underscore_reach_a_script_only_if_they_may() {
    let scripts = Scripts::start(|_| page("hello"));
    let more = "X_Id: 1\r\nX-Id: 2\r\nApi_Key: k1\r\nX_Real_IP: 10.9.9.9\r\nX.Dot: 3\r\nContent_Length: 4\r\n";
    for (line, id, key) in [("", "2", "-"), ("app-underscore on", "2, 1", "k1")] {
        let server = site(&scripts, "", &format!("app-header X-Real-IP {{client}}\n{line}"));
        assert!(ask(&server, "/app.php", more).ends_with("hello"));
        let told = scripts.last();
        let names = ["HTTP_X_ID", "HTTP_API_KEY", "HTTP_X_REAL_IP", "HTTP_X_DOT", "HTTP_CONTENT_LENGTH"];
        assert_eq!(names.map(|name| told.get(name)), [id, key, "127.0.0.1", "-", "-"], "{line}");
    }
}

#[test]
fn a_new_version_behind_a_link_holds() {
    let scripts = Scripts::start(|told| page(told.get("SCRIPT_FILENAME")));
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles current\nphp {}\n}}", scripts.address);
    let start = |folder: &str| std::os::unix::fs::symlink(folder, folder.replace("one", "current"));
    let server = Server::with(&config, &[("one/index.php", ""), ("two/index.php", ""), ("current/none", "")]);
    fs::remove_dir_all(server.folder.join("current")).unwrap();
    start(&server.folder.join("one").display().to_string()).unwrap();
    let asked = |folder: &str| {
        let begun = Instant::now();
        while !String::from_utf8(server.get("/").1).unwrap().ends_with(&format!("/{folder}/index.php")) {
            assert!(begun.elapsed() < PATIENCE, "it is still another one than {folder}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    asked("one");
    fs::remove_file(server.folder.join("current")).unwrap();
    std::os::unix::fs::symlink(server.folder.join("two"), server.folder.join("current")).unwrap();
    asked("two");
}

#[test]
fn answers_of_scripts_come_as_they_should() {
    let large = body(300_000);
    let sent = large.clone();
    let scripts = Scripts::start(move |told| match told.get("QUERY_STRING") {
        "moved" => vec![[out("Location: /there\r\n\r\n"), end(0)].concat()],
        "gone" => vec![[out("Status: 410 Is gone\nX-Own: a\nX-Own: b\nConnection: x\n\nno more"), end(0)].concat()],
        "large" => vec![out("Content-Type: x/y\r\n\r\n"), out(&sent), vec![], end(0)],
        "length" => vec![out(format!("Content-Length: {}\r\n\r\n", sent.len())), out(&sent), end(0)],
        // The head comes in pieces, and what is meant for the log stands in between.
        "pieces" => vec![out("Content-"), log("PHP message: a \"note\"\nand"), vec![], out("Type: a/b\r\n\r"), out("\nyes"), end(0)],
        "slow" => vec![out("X-A: b\r\n\r\nfirst"), vec![], vec![], out("second"), end(0)],
        "too-much" => vec![[out("Content-Length: 4\r\n\r\ngoodbad"), end(0)].concat()],
        "nothing" => vec![end(0)],
        "refused" => vec![end(2)],
        "broken" => vec![b"HTTP/1.1 200 OK\r\n\r\n".to_vec()],
        "wrong" => vec![[out("<b>Fatal error</b>\n\n"), end(0)].concat()],
        "half" => vec![out("Content-Length: 10\r\n\r\nhalf")],
        "too-little" => vec![[out("Content-Length: 10\r\n\r\nhalf"), end(0)].concat()],
        _ => vec![],
    });
    let server = site(&scripts, "", "");
    has(&ask(&server, "/?moved", ""), &["HTTP/1.1 302 Found\r\n", "\r\nLocation: /there\r\n", "\r\ncontent-length: 0\r\n"]);
    let gone = ask(&server, "/?gone", "");
    has(&gone, &["HTTP/1.1 410 ", "\r\nX-Own: a\r\n", "\r\nX-Own: b\r\n", "\r\ncontent-length: 7\r\n", "\r\n\r\nno more"]);
    assert!(!gone.contains("status:"), "{gone}");
    assert_eq!(server.get("/?large"), (200, large.clone()));
    assert_eq!(server.get("/?length"), (200, large));
    assert_eq!(server.get("/?pieces"), (200, b"yes".to_vec()));
    assert!(server.logged("php: GET example.org/: PHP message: a \"note\"\n"));
    assert!(server.logged("php: GET example.org/: and\n"));
    assert_eq!(server.get("/?too-much"), (200, b"good".to_vec()));
    for (target, status) in [("/?nothing", 502), ("/?refused", 503), ("/?broken", 502), ("/?wrong", 502), ("/?", 502)] {
        assert_eq!(server.get(target).0, status, "{target}");
    }
    // The visitor learns that something is missing, one way or the other.
    assert_eq!(server.get("/?too-little").0, 502);
    let half = ask(&server, "/?half", "");
    has(&half, &["HTTP/1.1 200 ", "Content-Length: 10\r\n"]);
    assert!(half.ends_with("\r\n\r\nhalf"), "{half}");
    // What is there goes out at once.
    let mut stream = server.connect();
    stream.write_all(request("/?slow", "").as_bytes()).unwrap();
    let (mut begun, mut start) = (String::new(), Instant::now());
    let mut piece = [0; 1000];
    while !begun.contains("first") {
        let length = stream.read(&mut piece).unwrap();
        begun += std::str::from_utf8(&piece[..length]).unwrap();
        start = Instant::now();
    }
    while !begun.contains("second") {
        let length = stream.read(&mut piece).unwrap();
        begun += std::str::from_utf8(&piece[..length]).unwrap();
    }
    assert!(start.elapsed() > Duration::from_millis(100), "{begun}");
}

#[test]
fn a_script_gets_the_whole_body() {
    let scripts = Scripts::start(|told| page(&format!("{} {}", told.get("CONTENT_LENGTH"), told.body.len())));
    let server = site(&scripts, "", "upload 1MB");
    let send = |more: &str, body: &[u8]| {
        let mut stream = server.connect();
        let head = format!("POST /app.php HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nContent-Type: a/b\r\n{more}\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let body = body.to_vec();
        let sent = thread::spawn(move || body.chunks(50_000).try_for_each(|piece| writer.write_all(piece)));
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        let _ = sent.join().unwrap();
        parts(&answer)
    };
    for size in [0, 1, 7, 65_535, 65_536, 700_000] {
        let body = body(size);
        for (more, sent) in
            [(format!("Content-Length: {size}\r\n"), body.clone()), ("Transfer-Encoding: chunked\r\n".to_owned(), chunked(&body, 9000))]
        {
            assert_eq!(send(&more, &sent), (200, format!("{size} {size}").into_bytes()), "{more}");
            let told = scripts.last();
            assert_eq!((told.get("REQUEST_METHOD"), told.get("CONTENT_TYPE")), ("POST", "a/b"));
            assert!(told.body == body, "{size} bytes, {more}");
            assert_eq!(told.get("HTTP_TRANSFER_ENCODING"), "-");
        }
    }
    let count = scripts.count();
    assert_eq!(send("Transfer-Encoding: chunked\r\n", &chunked(&body(1_100_000), 9000)).0, 413);
    assert_eq!(scripts.count(), count, "nobody hears about a body that is too long");
}

#[test]
fn a_script_never_waits_for_a_visitor() {
    let scripts = Scripts::start(|told| {
        let all = body(if told.get("REQUEST_METHOD") == "GET" { LARGE } else { 0 });
        let text = format!("Content-Type: a/b\r\n\r\n{}", if all.is_empty() { told.body.len().to_string() } else { String::new() });
        vec![[out(text), out(all), end(0)].concat()]
    });
    let server = site(&scripts, "", "upload 100MB\nbuffer answers 100MB");
    // It hears of an upload once all of it is here, also of one that does not fit into memory.
    let body = body(5_000_000);
    for (line, sent) in [("Content-Length: 5000000", body.clone()), ("Transfer-Encoding: chunked", chunked(&body, 70_000))] {
        let count = scripts.count();
        let mut stream = server.connect();
        let head = format!("POST /app.php HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nContent-Type: a/b\r\n{line}\r\n\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        let (first, second) = sent.split_at(4_000_000);
        stream.write_all(first).unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(scripts.count(), count, "{line}");
        stream.write_all(second).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        assert_eq!(parts(&answer), (200, b"5000000".to_vec()), "{line}");
        let told = scripts.last();
        assert!(told.body == body && told.get("CONTENT_LENGTH") == "5000000", "{line}");
    }
    // It is done before somebody has read anything.
    let mut stream = server.connect();
    hold_little(&stream, libc::SO_RCVBUF);
    stream.write_all(request("/app.php?large", "Connection: close\r\n").as_bytes()).unwrap();
    scripts.done.wait("/app.php?large");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    assert!(parts(&answer) == (200, common::body(LARGE)));
}

#[test]
fn connections_are_kept_only_if_wanted() {
    let scripts = Scripts::start(|told| match told.get("QUERY_STRING") {
        // It has something to do when the visitor has everything.
        "later" => vec![out("Content-Length: 4\r\n\r\ndone"), vec![], [out("too late"), log("the work is done"), end(0)].concat()],
        _ => page("hello"),
    });
    for (block, is_kept) in [("", false), (" { keep }", true)] {
        let server = site(&scripts, block, "");
        let mut stream = BufReader::new(server.connect());
        let first = scripts.links.load(Ordering::Relaxed);
        for _ in 0..5 {
            stream.get_mut().write_all(request("/", "").as_bytes()).unwrap();
            assert_eq!(next_answer(&mut stream), (200, b"hello".to_vec()));
            assert_eq!(scripts.last().keeps, is_kept);
        }
        assert_eq!(scripts.links.load(Ordering::Relaxed) - first, if is_kept { 1 } else { 5 });
        stream.get_mut().write_all(request("/?later", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut stream), (200, b"done".to_vec()));
        assert!(server.logged(": the work is done"));
        stream.get_mut().write_all(request("/", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut stream), (200, b"hello".to_vec()));
        if is_kept {
            assert_eq!(scripts.last().link, first, "it was free again");
        }
    }
}

#[test]
fn a_late_answer_is_not_for_the_next_visitor() {
    let before = AtomicU16::new(0);
    let scripts = Scripts::start(move |told| {
        let last = before.swap(told.number, Ordering::Relaxed);
        if told.get("REQUEST_URI") != "/second" {
            return page("hello");
        }
        // The script before says something more when the next request is there already.
        NUMBER.set(last);
        let late = [page("not for you"), vec![vec![]]].concat();
        NUMBER.set(told.number);
        [late, page("the right one")].concat()
    });
    let server = site(&scripts, " { keep }", "");
    let mut stream = BufReader::new(server.connect());
    for (path, wanted) in [("/", "hello"), ("/second", "the right one"), ("/", "hello")] {
        stream.get_mut().write_all(request(path, "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut stream), (200, wanted.as_bytes().to_vec()));
        assert_eq!(scripts.last().link, 0);
    }
    // Who gets a connection of their own each time has always the same number.
    let server = site(&scripts, "", "");
    for _ in 0..2 {
        has(&ask(&server, "/", ""), &["hello"]);
        assert_eq!(scripts.last().number, 1);
    }
}

#[test]
fn nobody_waits_for_a_process_that_does_nothing() {
    // As PHP-FPM does it: a process belongs to one connection until that is closed.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let scripts = Scripts { address, told: Arc::default(), links: Arc::default(), done: Notes::default() };
    for _ in 0..2 {
        let (listener, told, links) = (listener.try_clone().unwrap(), scripts.told.clone(), scripts.links.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                serve(stream.unwrap(), links.fetch_add(1, Ordering::Relaxed), &told, &|_| page("hello"), &Notes::default());
            }
        });
    }
    let server = site(&scripts, " { keep }", "");
    let ask_often = |times: usize| {
        let mut stream = BufReader::new(server.connect());
        for _ in 0..times {
            stream.get_mut().write_all(request("/", "").as_bytes()).unwrap();
            assert_eq!(next_answer(&mut stream), (200, b"hello".to_vec()));
        }
        stream
    };
    // Each of these comes to one of the workers, and leaves a connection behind.
    let _visitors: Vec<_> = (0..8).map(|_| ask_often(1)).collect();
    let start = Instant::now();
    thread::scope(|scope| (0..12).for_each(|_| _ = scope.spawn(|| ask_often(50))));
    assert!(start.elapsed() < Duration::from_secs(30), "{:?} for 600 requests", start.elapsed());
    let links = scripts.links.load(Ordering::Relaxed);
    // Alone, a visitor needs no new connection.
    let last = ask_often(1);
    drop((ask_often(20), last));
    assert!(scripts.links.load(Ordering::Relaxed) <= links + 2);
}

#[test]
fn pages_of_scripts_are_kept_too() {
    let scripts = Scripts::start(|told| page(&format!("{} {}", told.get("REQUEST_METHOD"), told.get("HTTP_IF_NONE_MATCH"))));
    let server = site(&scripts, "", "cache 60s");
    let head = |more: &str| ask(&server, "/", more);
    let mut stream = server.connect();
    stream.write_all(b"HEAD / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nIf-None-Match: \"x\"\r\n\r\n").unwrap();
    let mut first = String::new();
    stream.read_to_string(&mut first).unwrap();
    // The page is for everybody, so the script makes all of it.
    has(&first, &["HTTP/1.1 200 OK\r\n", "\r\ncontent-length: 5\r\n"]);
    assert!(first.ends_with("\r\n\r\n"), "{first}");
    has(&head(""), &["\r\n\r\nGET -"]);
    has(&head("Range: bytes=0-2\r\n"), &["HTTP/1.1 206 ", "\r\n\r\nGET"]);
    assert_eq!(scripts.count(), 1);
}

#[test]
fn a_file_of_nginx_with_scripts() {
    let scripts = Scripts::start(|_| page("hello"));
    let config = format!(
        "http {{
            server {{
                listen 127.0.0.1:0;
                server_name example.org;
                root www;
                index index.php;
                location / {{ try_files $uri $uri/ /index.php?$args; }}
                location ~ [^/]\\.php(/|$) {{
                    fastcgi_split_path_info ^(.+?\\.php)(/.*)$;
                    try_files $fastcgi_script_name =404;
                    fastcgi_param PATH_INFO $fastcgi_path_info;
                    fastcgi_param SCRIPT_FILENAME /var/www/html$fastcgi_script_name;
                    fastcgi_param HTTPS on;
                    fastcgi_param HTTP_X_REQUEST_ID $request_id;
                    fastcgi_param EMPTY \"\" if_not_empty;
                    fastcgi_param EMPTY_TOO \"\";
                    fastcgi_keep_conn on;
                    fastcgi_hide_header X-Powered-By;
                    fastcgi_pass {};
                }}
            }}
        }}",
        scripts.address
    );
    let server = Server::with(&config, &[("www/index.php", ""), ("www/app.php", "")]);
    has(&ask(&server, "/app.php/more?x", "X-Request-Id: evil\r\n"), &["HTTP/1.1 200 OK\r\n", "\r\n\r\nhello"]);
    let told = scripts.last();
    assert!(told.keeps);
    assert_eq!((told.get("SCRIPT_FILENAME"), told.get("DOCUMENT_ROOT")), ("/var/www/html/app.php", "/var/www/html"));
    assert_eq!((told.get("SCRIPT_NAME"), told.get("PATH_INFO"), told.get("HTTPS")), ("/app.php", "/more", "on"));
    assert_eq!((told.get("EMPTY"), told.get("EMPTY_TOO")), ("-", ""));
    let id = told.get("HTTP_X_REQUEST_ID");
    assert!(id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()), "{id}");
    assert_eq!(server.get("/shop/7?y").0, 200);
    let told = scripts.last();
    assert_eq!((told.get("SCRIPT_NAME"), told.get("QUERY_STRING"), told.get("REQUEST_URI")), ("/index.php", "y", "/shop/7?y"));
    assert_eq!(server.get("/none.php").0, 404);
}

#[test]
fn another_application_answers_if_one_does_not() {
    let (bad, good) = (Scripts::start(|_| vec![end(2)]), Scripts::start(|_| page("hello")));
    // Nobody else gets this port while the test runs.
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    for other in [bad.address, closed] {
        let lines = format!("php {other}, {}", good.address);
        let server =
            Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n{lines}\n}}"), &[("www/index.php", "")]);
        for _ in 0..4 {
            assert_eq!(server.get("/"), (200, b"hello".to_vec()));
        }
    }
    assert!(bad.count() > 0);
}

#[test]
fn the_log_says_why_there_is_no_answer() {
    let scripts = Scripts::start(|told| match told.get("QUERY_STRING") {
        // Far longer than the limit, also when the machine is so busy that the server is late.
        "slow" => vec![vec![]; 50],
        "wrong" => vec![[out("<b>Fatal error</b>\n\n"), end(0)].concat()],
        "lengths" => vec![[out("Content-Length: 1\r\nContent-Length: 2\r\n\r\nab"), end(0)].concat()],
        "long" => vec![[out(format!("X-Long: {}\r\n\r\na", "a".repeat(80_000))), end(0)].concat()],
        "nothing" => vec![end(0)],
        _ => vec![],
    });
    // Nobody else gets this port while the test runs.
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    // Every server for HTTP says something like this when it is asked in FastCGI.
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_address = http.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in http.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let lines = format!(
        "/closed app {closed}\n/none app unix:/no/such.sock\n/http fastcgi {}\n/fastcgi app {}\ntimeout answer 250ms",
        http_address, scripts.address
    );
    let server = site(&scripts, "", &lines);
    for (target, status, why) in [
        ("/closed", 502, format!("{closed}: nobody listens there. Start the application, or correct its address (GET example.org/closed)")),
        ("/none", 502, "unix:/no/such.sock: there is no such socket. Start the application, or correct the path".to_owned()),
        ("/fastcgi", 502, format!("{}: it closed the connection without an answer", scripts.address)),
        ("/http", 502, format!("{}: the answer is not FastCGI. If it speaks HTTP, write \"app\" in front of", http_address)),
        ("/?slow", 504, "no answer within 250ms. If it needs longer, write: timeout answer 1250ms (GET example.org/)".to_owned()),
        ("/?wrong", 502, "the script has written something else in front of its headers".to_owned()),
        ("/?nothing", 502, "the script ended without an answer".to_owned()),
        ("/?lengths", 502, "the headers of the answer cannot be read: two different lengths".to_owned()),
        ("/?long", 502, "the headers of the answer are longer than 64 KB".to_owned()),
    ] {
        assert_eq!(server.get(target).0, status, "{target}");
        assert!(server.logged(&why), "{why}");
        // Nobody has to read the same line a thousand times.
        assert_eq!(server.get(target).0, status, "{target}");
        assert_eq!(server.log.lock().unwrap().matches(&why).count(), 1, "{why}");
    }
}

#[test]
fn a_visitor_stays_with_one_php_and_no_script_sees_the_cookie() {
    let all = ["first", "second"].map(|name| Scripts::start(move |told| page(&format!("{name} {}", told.get("HTTP_COOKIE")))));
    let [one, two] = all.each_ref().map(|scripts| scripts.address);
    let block = "example.org {\nlisten 127.0.0.1:0\nrules off\nfiles www\nphp shop\n}\n";
    let server = Server::with(&format!("{block}group shop {{\n{one}\n{two}\nsticky shop-server\n}}\n"), &[("www/index.php", "")]);
    let answer = ask(&server, "/index.php", "");
    let cookie = answer.split("set-cookie: ").nth(1).and_then(|line| line.split(';').next()).expect("a new visitor gets a cookie");
    let who = answer.rsplit("\r\n\r\n").next().unwrap().trim_end_matches(" -");
    for (sent, told) in [(format!("a=1; {cookie}\r\nCookie: b=2"), "a=1; b=2"), (cookie.to_owned(), "-")] {
        for _ in 0..6 {
            let again = ask(&server, "/index.php", &format!("Cookie: {sent}\r\n"));
            assert!(again.ends_with(&format!("\r\n\r\n{who} {told}")) && !again.contains("set-cookie: "), "{again}");
        }
    }
}

/// WordPress behind Apache, with the file that it writes itself and a folder for uploads where nothing may run.
#[test]
fn files_of_apache_with_wordpress() {
    let scripts = Scripts::start(|_| page("ran"));
    let folder = format!("{}/apache-wordpress", env!("CARGO_TARGET_TMPDIR"));
    let source = "<?php echo 1;";
    let rules = "RewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n\
                 RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n";
    for (name, text) in [
        ("www/index.php", source),
        ("www/wp-login.php", source),
        ("www/old.phtml", source),
        ("www/picture.png", "picture"),
        ("www/.htaccess", rules),
        ("www/wp-content/uploads/x.php", source),
        ("www/wp-content/uploads/x.phtml", source),
        ("www/wp-content/uploads/.htaccess", "php_flag engine off\n"),
        ("static/index.php", source),
    ] {
        let path = std::path::Path::new(&folder).join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let start = |lines: &str| {
        let path = format!("{folder}/httpd.conf");
        let head = format!("Listen 127.0.0.1:0\n<Directory {folder}>\nAllowOverride All\nRequire all granted\n</Directory>\n");
        fs::write(&path, format!("{head}<VirtualHost *:0>\nServerName example.org\n{lines}\n</VirtualHost>\n")).unwrap();
        let mut sources = config::tree::Sources::default();
        let Ok(lines) = config::apache::read(&mut sources, std::path::Path::new(&path)) else { panic!("{path} cannot be read") };
        Server::with(&config::tree::write(&config::apache::translate(&sources, &lines).lines), &[])
    };
    let handler = format!("SetHandler \"proxy:fcgi://{}\"", scripts.address);
    let server = start(&format!(
        "DocumentRoot {folder}/www\nDirectoryIndex index.php index.html\n<FilesMatch \"\\.ph(ar|p|tml)$\">\n{handler}\n</FilesMatch>"
    ));
    for (target, status, runs) in [
        ("/", 200, true),
        ("/a/page/", 200, true),
        ("/wp-login.php", 200, true),
        ("/index.php/a/page", 200, true),
        ("/old.phtml", 200, true),
        ("/picture.png", 200, false),
        ("/wp-content/uploads/x.php", 403, false),
        ("/wp-content/uploads/x.php/more", 403, false),
        ("/wp-content/uploads/x.phtml", 403, false),
        ("/none.php", 404, false),
    ] {
        let before = scripts.count();
        let answer = ask(&server, target, "");
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{target}: {answer}");
        assert_eq!(scripts.count() > before, runs, "{target}: {answer}");
        assert!(!answer.contains("<?php"), "{target}: {answer}");
    }
    // Without a line for PHP nobody sees a source either.
    let server = start(&format!("DocumentRoot {folder}/static"));
    for target in ["/index.php", "/index.php/a"] {
        let answer = ask(&server, target, "");
        assert!(answer.starts_with("HTTP/1.1 403 "), "{target}: {answer}");
    }
}
