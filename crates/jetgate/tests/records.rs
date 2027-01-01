//! The log of the firewall: what its rules find in requests and answers.
mod common;
use common::{
    Application, Server, ask, has,
    origin::{Origin, reply},
    packed, request,
};
use compress::{Coding, Encoder, Then};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const RULES: &str = "SecRuleEngine On\nSecRequestBodyAccess On\n\
                     SecRule ARGS:bad \"@streq 1\" \"id:1,phase:2,deny,status:403,msg:'A bad word',logdata:'%{ARGS.password}'\"\n";

/// Reads a file once it has so many lines. Records are written every second.
fn lines(path: &Path, wanted: usize) -> Vec<String> {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.lines().count() >= wanted || Instant::now() > end {
            assert_eq!(text.lines().count(), wanted, "{}: {text}", path.display());
            return text.lines().map(str::to_owned).collect();
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Every file in a folder and those below it.
fn files(folder: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).into_iter().flatten().map(|entry| entry.unwrap().path());
    entries.flat_map(|path| if path.is_dir() { files(&path) } else { vec![path] }).collect()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_record_says_what_was_found_and_holds_no_secret() {
    let application = Application::start();
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\napp {}\nrules own.conf\nrules log firewall.log\n\
         /quiet/* {{\nrules log off\n}}\n/other/* {{\nrules log other.log\n}}\n}}\n",
        application.address
    );
    let server = Server::with(&config, &[("own.conf", RULES)]);
    let (log, other) = (server.folder.join("firewall.log"), server.folder.join("other.log"));
    let form = "bad=1&name=anna&password=hidden-word";
    let head = "Cookie: sid=hidden-sid; theme=dark\r\nAuthorization: Bearer hidden-key\r\nContent-Type: application/x-www-form-urlencoded";
    let mut stream = server.connect();
    let length = form.len();
    let text = format!(
        "POST /sign-in?token=hidden-token&page=2 HTTP/1.1\r\nHost: example.org\r\n{head}\r\nContent-Length: {length}\r\n\r\n{form}"
    );
    stream.write_all(text.as_bytes()).unwrap();
    let (answer, _) = common::next_head(&mut std::io::BufReader::new(&stream));
    has(&answer, &["HTTP/1.1 403 "]);
    has(&ask(&server, "/quiet/?bad=1", ""), &["HTTP/1.1 403 "]);
    has(&ask(&server, "/other/?bad=1", ""), &["HTTP/1.1 403 "]);
    has(&ask(&server, "/other/?bad=2", ""), &["HTTP/1.1 200 "]);
    let record = lines(&log, 1).remove(0);
    let wanted =
        ["\"http_code\":403", "\"ruleId\":\"1\"", "\"message\":\"A bad word\"", "token=***&page=2", "sid=***", "\"method\":\"POST\""];
    has(&record, &wanted);
    // The answer is part of it.
    has(&record, &["\"client_ip\":\"127.0.0.1\"", "\"response\":{\"http_code\":403,\"headers\":{", "content-length"]);
    has(&lines(&other, 1)[0], &["\"uri\":\"/other/?bad=1\""]);
    assert!(server.logged("[id \"1\"]"));
    let journal = server.log.lock().unwrap().clone();
    for text in [&record, &journal] {
        assert!(!text.contains("hidden"), "{text}");
    }
    assert_eq!([mode(&log), mode(&other)], [0o640; 2]);
    // The file is moved away to be packed, and the next record goes into a new one.
    fs::rename(&log, server.folder.join("firewall.1")).unwrap();
    assert!(server.say("reopen").0);
    has(&ask(&server, "/a?bad=1", ""), &["HTTP/1.1 403 "]);
    has(&lines(&log, 1)[0], &["\"uri\":\"/a?bad=1\""]);
    assert_eq!((lines(&server.folder.join("firewall.1"), 1).len(), mode(&log)), (1, 0o640));
}

#[test]
fn the_files_of_modsecurity_decide_where_records_go() {
    let audit = "SecAuditEngine RelevantOnly\nSecAuditLogParts ABHZ\nSecAuditLog audit.log\n";
    let apart = "SecAuditLogType Concurrent\nSecAuditLogStorageDir records\nSecAuditLogFileMode 0600\n";
    for apart in ["", apart] {
        let rules = format!("{RULES}{audit}{apart}");
        let config = "example.org {\nlisten 127.0.0.1:0\nrespond 200 \"fine\"\nrules own.conf\n}\n";
        let server = Server::with(config, &[("own.conf", &rules)]);
        if !apart.is_empty() {
            assert!(server.logged("The firewall cannot keep its records in"));
            let folder = server.folder.join("records");
            fs::create_dir(&folder).unwrap();
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        }
        for target in ["/a?bad=1", "/fine", "/b?bad=1"] {
            server.get(target);
        }
        let log = server.folder.join("audit.log");
        let end = Instant::now() + Duration::from_secs(20);
        let has_both = || fs::read_to_string(&log).unwrap_or_default().matches("/b?bad=1").count() > 0;
        while !has_both() && Instant::now() < end {
            thread::sleep(Duration::from_millis(50));
        }
        let text = fs::read_to_string(&log).unwrap();
        let single = files(&server.folder.join("records"));
        if apart.is_empty() {
            assert!(text.contains("GET /a?bad=1 HTTP/1.1") && text.contains("[id \"1\"]"), "{text}");
            assert_eq!((text.matches("-Z--").count(), single.len(), mode(&log)), (2, 0, 0o640), "{text}");
            continue;
        }
        assert_eq!((text.lines().count(), single.len()), (2, 2), "{text}");
        for (file, line) in
            single.iter().flat_map(|file| text.lines().filter(|line| line.contains(file.to_str().unwrap())).map(move |l| (file, l)))
        {
            let record = fs::read_to_string(file).unwrap();
            has(line, &["example.org 127.0.0.1", " 403 ", &format!(" 0 {} md5:", record.len())]);
            has(&record, &["?bad=1 HTTP/1.1", "[id \"1\"]"]);
            assert_eq!(mode(file), 0o600);
        }
    }
}

#[test]
fn a_check_creates_no_log_and_tells_what_is_missing() {
    let folder = std::env::temp_dir().join(format!("jetgate-records-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, text: &str| fs::write(folder.join(name), text).unwrap();
    write("own.conf", "SecAuditEngine On\nSecAuditLog named.log\nSecRule ARGS:bad \"@streq 1\" \"id:1,phase:1,deny\"\n");
    write("lost.conf", "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog nowhere/named.log\n");
    write("jetgate.conf", "example.org {\nrespond 200 \"fine\"\nrules own.conf\nrules log word.log\n/a/* {\nrules lost.conf\n}\n}\n");
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(folder.join("jetgate.conf")).output().unwrap();
    let said = String::from_utf8_lossy(&run.stdout).into_owned() + &String::from_utf8_lossy(&run.stderr);
    let mut there: Vec<_> = files(&folder).iter().map(|path| path.file_name().unwrap().to_str().unwrap().to_owned()).collect();
    there.sort();
    fs::remove_dir_all(&folder).unwrap();
    assert_eq!((there, run.status.code()), (["jetgate.conf", "lost.conf", "own.conf"].map(str::to_owned).to_vec(), Some(0)), "{said}");
    has(&said, &["the rules in own.conf: SecRuleEngine is Off or missing, so no rule runs", "nowhere/named.log cannot be written"]);
}

/// A page that shows the mistake of a database.
const LEAK: &str = "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right \
                    syntax to use near '1' at line 1</p>";

#[test]
fn answers_are_checked_where_a_line_says_so() {
    let origin = Origin::new(|head, _, stream| {
        let body = if head.contains("/long") { format!("<p>{}</p>", "word ".repeat(400_000)) } else { LEAK.to_owned() };
        reply(stream, 200, "Content-Type: text/html\r\n", body.as_bytes());
    });
    let config = |lines: &str| format!("example.org {{\nlisten 127.0.0.1:0\napp {}\n{lines}\n}}\n", origin.address);
    let server = Server::with(&config("rules log firewall.log\nrules responses on\n/open/* {\nrules responses off\n}"), &[]);
    let status = |target: &str| server.get(target).0;
    assert_eq!([status("/shop"), status("/open/shop")], [403, 200]);
    let (status, body) = server.get("/long");
    assert_eq!((status, body.len()), (200, 2_000_007));
    // The rule that found it, and that which added up.
    let record = lines(&server.folder.join("firewall.log"), 1).remove(0);
    has(&record, &["\"uri\":\"/shop\"", "\"http_code\":403", "\"ruleId\":\"951230\""]);
}

/// Browsers show what came before a mistake, so the rules have to see that too.
#[test]
fn a_compressed_answer_that_breaks_off_is_checked_as_far_as_it_goes() {
    let broken = |head: &str| {
        let coding = Coding::ALL.into_iter().find(|coding| head.contains(&format!("/{}/", coding.name()))).unwrap();
        let (mut encoder, mut out) = (Encoder::new(coding, 5), Vec::new());
        encoder.begin(None);
        encoder.add(if head.contains("/leak") { LEAK } else { "<p>Good morning</p>" }.as_bytes(), Then::Pause, &mut out);
        // No coding goes on with these.
        out.extend([0x0e; 8]);
        (coding, out)
    };
    let origin = Origin::new(move |head, _, stream| {
        let (coding, bytes) = broken(head);
        reply(stream, 200, &format!("Content-Type: text/html\r\nContent-Encoding: {}\r\n", coding.name()), &bytes);
    });
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\napp {}\nrules responses on\n}}\n", origin.address), &[]);
    let status = |target: &str| Coding::ALL.map(|coding| (coding.name(), server.get(&format!("/{}/{target}", coding.name())).0));
    assert_eq!(
        (status("leak").map(|(_, status)| status), status("fine").map(|(_, status)| status)),
        ([403; 3], [200; 3]),
        "{:?}",
        status("leak")
    );
}

#[test]
fn compressed_answers_are_checked_as_well() {
    const CODINGS: [&str; 4] = ["gzip", "deflate", "br", "zstd"];
    let text = |target: &str| match target {
        "leak" => LEAK.to_owned(),
        "fine" => "<p>Good morning</p>".to_owned(),
        _ => format!("<p>{}</p>", "word ".repeat(400_000)),
    };
    let origin = Origin::new(move |head, _, stream| {
        let mut parts = head.split([' ', '/']).skip(2);
        let (coding, target) = (parts.next().unwrap(), parts.next().unwrap());
        let lines = format!("Content-Type: text/html\r\nContent-Encoding: {coding}\r\n");
        reply(stream, 200, &lines, &packed(coding, &text(target)));
    });
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\napp {}\nrules responses on\n}}\n", origin.address), &[]);
    assert_eq!(CODINGS.map(|coding| server.get(&format!("/{coding}/leak")).0), [403; 4]);
    // The visitor gets the bytes of the application.
    for (coding, target) in CODINGS.into_iter().flat_map(|coding| [(coding, "fine"), (coding, "long")]) {
        let answer = server.send(&request(&format!("/{coding}/{target}"), "Connection: close\r\n"));
        let bytes = packed(coding, &text(target));
        assert!(answer.ends_with(&bytes), "{coding} {target}");
        let head = String::from_utf8_lossy(&answer[..answer.len() - bytes.len()]).to_lowercase();
        has(&head, &["http/1.1 200 ", &format!("content-encoding: {coding}\r\n")]);
    }
}

/// A visitor can often choose how a page comes: as a part, in another format, or in another encoding.
#[test]
fn a_page_that_is_refused_is_refused_in_every_form() {
    const FINE: &str = "<p>Good morning, this is a page that everybody may read, from its first word to the last one</p>";
    let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    let forms = move |name: &str| -> (&str, Vec<u8>) {
        let plain = || LEAK.as_bytes().to_vec();
        match name {
            "json" => ("Content-Type: application/json\r\n", plain()),
            "problem" => ("Content-Type: application/problem+json; charset=utf-8\r\n", plain()),
            "xml" => ("Content-Type: text/xml\r\n", plain()),
            "xhtml" => ("Content-Type: application/xhtml+xml\r\n", plain()),
            "none" => ("", plain()),
            "any" => ("Content-Type: */*\r\n", plain()),
            "two" => ("Content-Type: text/html\r\nContent-Type: image/png\r\n", plain()),
            "list" => ("Content-Type: image/png, text/html\r\n", plain()),
            "wide" => ("Content-Type: text/html; charset=utf-16\r\n", wide(LEAK)),
            "twice" => ("Content-Type: text/html\r\nContent-Encoding: gzip, br\r\n", twice(LEAK)),
            "lines" => ("Content-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\n", twice(LEAK)),
            "picture" => ("Content-Type: image/png\r\n", plain()),
            "page" => ("Content-Type: text/html\r\n", b"<h1>Shop</h1><!--#include virtual=\"/html\" --><p>The end</p>".to_vec()),
            "fine" => ("Content-Type: text/html\r\n", FINE.as_bytes().to_vec()),
            _ => ("Content-Type: text/html\r\n", plain()),
        }
    };
    let origin = Origin::new(move |head, _, stream| {
        let name = head.split([' ', '/']).nth(2).unwrap();
        let (lines, body) = forms(name);
        // As most applications do it: one range as it is, and several as the start of an answer in parts.
        let range = head.to_lowercase().split_once("\r\nrange: bytes=").map(|(_, rest)| rest.split("\r\n").next().unwrap().to_owned());
        match range.as_deref().map(|range| range.split_once('-').unwrap()) {
            None => reply(stream, 200, lines, &body),
            Some((_, rest)) if rest.contains(',') => {
                let part = format!("--Q\r\nContent-Type: text/html\r\n\r\n{}\r\n--Q--\r\n", String::from_utf8_lossy(&body));
                reply(stream, 206, "Content-Type: multipart/byteranges; boundary=Q\r\n", part.as_bytes());
            }
            Some((from, last)) => {
                let (from, last) = (from.parse::<usize>().unwrap(), last.parse::<usize>().unwrap().min(body.len() - 1));
                let lines = format!("{lines}Content-Range: bytes {from}-{last}/{}\r\n", body.len());
                reply(stream, 206, &lines, &body[from..=last]);
            }
        }
    });
    let config =
        format!("example.org {{\nlisten 127.0.0.1:0\napp {}\nrules responses on\nincludes responses on in text/html\n}}\n", origin.address);
    let server = Server::with(&config, &[]);
    let forms = "html json problem xml xhtml none any two list wide twice lines".split(' ');
    let open: Vec<_> = forms.filter(|name| server.get(&format!("/{name}")).0 != 403).collect();
    assert!(open.is_empty(), "{open:?}");
    let part = |name: &str, range: &str| {
        let answer = server.send(&request(&format!("/{name}"), &format!("Range: bytes={range}\r\nConnection: close\r\n")));
        (String::from_utf8_lossy(&answer[9..12]).into_owned(), answer)
    };
    for range in ["5-24", "25-44", "0-9,10-200"] {
        assert_eq!(part("html", range).0, "403", "{range}");
    }
    // What the rules do not read comes as the application sends it.
    assert_eq!(server.get("/picture").0, 200);
    let (status, answer) = part("picture", "5-24");
    assert!(status == "206" && answer.ends_with(&LEAK.as_bytes()[5..25]), "{}", String::from_utf8_lossy(&answer));
    let (status, page) = server.get("/page");
    let page = String::from_utf8_lossy(&page);
    assert!(status == 200 && page.contains("Shop") && page.contains("The end") && !page.contains("SQL"), "{status} {page}");
}

/// Without the line `rules responses on`, a rule file reads plain text and HTML, and the other types that it names.
#[test]
fn a_rule_file_names_the_types_of_the_responses_that_it_reads() {
    let origin = Origin::new(|head, _, stream| {
        let kind = head.split([' ', '?']).nth(2).unwrap();
        let line = if kind == "none" { String::new() } else { format!("Content-Type: {kind}\r\n") };
        reply(stream, 200, &line, LEAK.as_bytes());
    });
    let config = format!("example.org {{\nlisten 127.0.0.1:0\napp {}\nrules own.conf\n}}\n", origin.address);
    let status = |types: &str, kind: &str| {
        let rules = format!(
            "SecRuleEngine On\nSecResponseBodyAccess On\n{types}\nSecRule RESPONSE_BODY \"@contains SQL syntax\" \"id:1,phase:4,deny,status:403\"\n"
        );
        Server::with(&config, &[("own.conf", &rules)]).get(&format!("/?{kind}")).0
    };
    let named = "SecResponseBodyMimeType text/plain text/html text/xml application/xml application/json +xml +json null";
    for kind in ["text/html", "text/plain"] {
        assert_eq!((status("", kind), status(named, kind)), (403, 403), "{kind}");
    }
    for kind in ["application/json", "application/problem+json", "text/xml", "application/xhtml+xml", "none"] {
        assert_eq!((status("", kind), status(named, kind)), (200, 403), "{kind}");
    }
}

/// Packed with gzip, and then with Brotli.
fn twice(text: &str) -> Vec<u8> {
    let (mut encoder, mut out) = (Encoder::new(Coding::Brotli, 5), Vec::new());
    encoder.begin(None);
    encoder.add(&packed("gzip", text), Then::Nothing, &mut out);
    out
}

/// Who asks for a part of a page that the rules read gets all of it, as from a server that knows no parts.
#[test]
fn a_part_of_a_page_that_the_rules_read_comes_as_the_whole_page() {
    let origin = Origin::new(|head, _, stream| match head.to_lowercase().contains("\r\nrange:") {
        true => reply(stream, 206, "Content-Type: text/plain\r\nContent-Range: bytes 5-7/12\r\n", b"mor"),
        false => reply(stream, 200, "Content-Type: text/plain\r\n", b"Good morning"),
    });
    let config = |line: &str| format!("example.org {{\nlisten 127.0.0.1:0\napp {}\n{line}\n}}\n", origin.address);
    let answer = |line: &str, method: &str| {
        let range = request("/list", "Range: bytes=5-7\r\nContent-Length: 0\r\nConnection: close\r\n").replacen("GET", method, 1);
        String::from_utf8_lossy(&Server::with(&config(line), &[]).send(&range)).into_owned()
    };
    for method in ["GET", "POST"] {
        let whole = answer("rules responses on", method);
        assert!(whole.starts_with("HTTP/1.1 200 ") && whole.ends_with("\r\n\r\nGood morning"), "{method} {whole}");
        let part = answer("rules responses off", method);
        assert!(part.starts_with("HTTP/1.1 206 ") && part.ends_with("\r\n\r\nmor"), "{method} {part}");
    }
    // A program that looks at the lines of a request asks once, and the one that has sent a part is asked again.
    assert_eq!(origin.count("/list"), 5);
}

#[test]
fn whom_the_rules_refuse_is_locked_out() {
    let origin = Origin::new(|head, _, stream| {
        let body = if head.contains("leak") { LEAK } else { "<p>fine</p>" };
        reply(stream, 200, "Content-Type: text/html\r\n", body.as_bytes());
    });
    let limits = ["head", "body", "answer"].map(|path| format!("/{path}/* {{ limit 2/m per client for 403 }}\n")).concat();
    let lines = format!("app {}\nrules responses on\n{limits}", origin.address);
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\n{lines}}}\n"), &[]);
    let status = |raw: &String| String::from_utf8_lossy(&server.send(raw)).split(' ').nth(1).unwrap_or_default().to_owned();
    let form = "q=<script>alert(1)</script>";
    let about = format!("Connection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", form.len());
    let attacks = [
        ("head", request("/head/?q=%3Cscript%3Ealert(1)%3C/script%3E", "Connection: close\r\n")),
        ("body", request("/body/", &about).replacen("GET", "POST", 1) + form),
        ("answer", request("/answer/leak", "Connection: close\r\n")),
    ];
    for (path, attack) in attacks {
        let fine = request(&format!("/{path}/fine"), "Connection: close\r\n");
        // What is let through costs nothing. After two attacks, nobody is asked any more.
        let seen = [&fine, &fine, &fine, &attack, &attack, &fine].map(status);
        assert_eq!(seen, ["200", "200", "200", "403", "403", "429"], "{path}");
    }
}
