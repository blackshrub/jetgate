//! Checks that nobody waits for rules of the administrator that take long: programs, scripts, and patterns that look around themselves.
mod common;

use common::*;
use std::{
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

/// Sends a request and waits for its end.
fn ask(server: &Server, text: &str) -> u16 {
    let mut stream = server.connect();
    stream.write_all(text.as_bytes()).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    parts(&answer).0
}

/// How long others wait in the middle while some ask for `slow` all the time. The server has one worker.
fn others_wait(server: &Server, slow: &str, status: u16) -> Duration {
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                while !is_over.load(Relaxed) {
                    assert_eq!(ask(server, slow), status, "{}", slow.lines().next().unwrap());
                }
            });
        }
        thread::sleep(Duration::from_millis(100));
        let other = "GET /free HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n";
        let mut times: Vec<_> = (0..15)
            .map(|_| {
                let begin = Instant::now();
                assert_eq!(ask(server, other), 200);
                thread::sleep(Duration::from_millis(5));
                begin.elapsed()
            })
            .collect();
        is_over.store(true, Relaxed);
        times.sort_unstable();
        times[times.len() / 2]
    })
}

fn get(target: &str, lines: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{lines}\r\n")
}

fn post(body: &str) -> String {
    let kind = "Content-Type: application/x-www-form-urlencoded";
    format!("POST / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{kind}\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

#[test]
fn nobody_waits_for_a_program_that_looks_at_a_value() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n\
                 SecRule ARGS:head \"@inspectFile /FOLDER/look.sh\" \"id:1,phase:1,deny,status:403\"\n\
                 SecRule ARGS:file \"@inspectFile /FOLDER/look.sh\" \"id:2,phase:2,deny,status:403\"\n\
                 SecRule ARGS:page \"@streq 1\" \"id:3,phase:4,deny,status:403,chain\"\nSecRule RESPONSE_BODY \"@inspectFile /FOLDER/look.sh\"\n";
    let config = "workers 1\nexample.org {\nlisten 127.0.0.1:0\nrules own.conf\nrespond 200 good\n/free { rules off\nrespond 200 free }\n}";
    let script = "#!/bin/sh\nsleep 0.1\n[ \"$1\" = good ] && echo 1 || echo 0\n";
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("patient-rules");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("look.sh"), script).unwrap();
    std::fs::set_permissions(folder.join("look.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let rules = rules.replace("/FOLDER", folder.to_str().unwrap());
    let server = Server::with(config, &[("own.conf", &rules)]);
    // The rules still decide, wherever they run.
    for (what, status) in [("good", 200), ("bad", 403)] {
        assert_eq!(ask(&server, &get(&format!("/?head={what}"), "")), status);
        assert_eq!(ask(&server, &get(&format!("/?file={what}"), "")), status);
        assert_eq!(ask(&server, &post(&format!("file={what}"))), status);
        assert_eq!(ask(&server, &post(&format!("head={what}&a=b"))), 200, "a form comes after the first phase");
    }
    for (slow, status) in [(get("/?head=good", ""), 200), (get("/?file=bad", ""), 403), (post("file=good"), 200)] {
        let wait = others_wait(&server, &slow, status);
        assert!(wait < Duration::from_millis(60), "{wait:?} for {}", slow.lines().next().unwrap());
    }
}

#[test]
fn nobody_waits_for_a_pattern_that_looks_around_itself() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@rx (?!x)\\w+=\" \"id:1,phase:2,deny,status:406\"\n";
    let config = "workers 1\nexample.org {\nlisten 127.0.0.1:0\nrules own.conf\nrespond 200 good\n/free { rules off\nrespond 200 free }\n}";
    let server = Server::with(config, &[("own.conf", rules)]);
    assert_eq!(ask(&server, &post("a=b%3D")), 406);
    assert_eq!(ask(&server, &post("a=b")), 200);
    // PCRE2 goes over the run again from each of its letters.
    let wait = others_wait(&server, &post(&format!("a={}!%3D", "a".repeat(60_000))), 403);
    assert!(wait < Duration::from_millis(60), "{wait:?}");
    assert!(server.logged("the patterns of your own rules take too long for this request"));
}

/// A line that closes something must not stay open because nobody could read a long value in time.
#[test]
fn a_pattern_of_the_configuration_that_gives_up_refuses_the_request() {
    let block = "if {header.x-mark} ~ \"^(?!free)(?:a+)+$\" { deny all }\n~ \"(?!x)a+\\.key$\" { deny all }";
    let config = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nrespond 200 good\n{block}\n}}");
    let server = Server::with(&config, &[]);
    let mark = |text: &str| ask(&server, &get("/", &format!("X-Mark: {text}\r\n")));
    assert_eq!((mark("aaa"), mark("aab"), mark("free")), (403, 200, 200));
    assert_eq!(mark(&format!("{}b", "a".repeat(5000))), 500);
    assert!(server.logged("A pattern of the configuration takes too long for this request"));
    // Nothing of that is left for the next one.
    assert_eq!((mark("aaa"), mark("aab")), (403, 200));
    assert_eq!((ask(&server, &get("/a.key", "")), ask(&server, &get("/a.kez", ""))), (403, 200));
    let begin = Instant::now();
    assert!(matches!(ask(&server, &get(&format!("/{}!.key", "a".repeat(7_000)), "")), 200 | 500));
    assert!(begin.elapsed() < Duration::from_secs(1), "{:?}", begin.elapsed());
}
