//! New rules only watch at first. Until their trial is over, the rules before have the last word.
mod common;

use common::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    thread,
};

const NOTE: &str = "not refused: the rules 4.99.0 are on trial until ";

fn form(server: &Server, form: &str) -> u16 {
    let (kind, length) = ("application/x-www-form-urlencoded", form.len());
    let head = format!("POST /bytes/10 HTTP/1.1\r\nHost: example.org\r\nContent-Type: {kind}\r\nContent-Length: {length}");
    parts(&server.send(&format!("{head}\r\nConnection: close\r\n\r\n{form}"))).0
}

/// Sends what only the new rules refuse, and what the rules before refuse as well.
fn check(server: &Server, new: [u16; 3]) {
    assert_eq!([server.get("/bytes/10?new-attack").0, form(server, "a=new-attack"), server.get("/status/500").0], new);
    assert_eq!([server.get("/bytes/10?file=../../etc/passwd").0, form(server, "file=../../etc/passwd")], [403, 403]);
    assert_eq!([server.get("/bytes/10?a=b").0, form(server, "a=b")], [200, 200]);
}

#[test]
fn new_rules_refuse_only_after_their_trial() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    for message in ["'A new attack'", "'A new attack in a form'", "'A new fault'"].map(|message| message.trim_matches('\'')) {
        assert!(server.logged(message), "{message}");
        let log = server.log.lock().unwrap();
        let is_told = |line: &str| line.contains("127.0.0.1 noticed at") && line.contains(message) && line.contains(NOTE);
        assert!(log.lines().any(is_told), "{message}: {log}");
    }
    // The trial ends without a new start, and the same configuration takes the new rules at their word.
    fs::write(server.folder.join("state/rules/state"), "used 4.99.0\n").unwrap();
    let (is_taken, said) = server.change(&guarded(application.address));
    assert!(is_taken, "{said}");
    check(&server, [403, 403, 503]);
}

/// Two sets of rules see each request during a trial, but nobody counts twice.
#[test]
fn what_rules_count_stays_when_they_change() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    let own = |more: &str| {
        let rules = "SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}\"\n\
            SecRule ARGS_NAMES \"@streq login\" \"id:2,phase:1,nolog,pass,setvar:ip.tries=+1\"\n\
            SecRule IP:TRIES \"@gt 5\" \"id:3,phase:1,deny,status:429,msg:'Too many tries'\"\n";
        fs::write(server.folder.join("own.conf"), format!("{rules}{more}")).unwrap();
        let (is_taken, said) = server.change(&guarded(application.address));
        assert!(is_taken, "{said}");
    };
    let login = || server.get("/bytes/10?login=1").0;
    own("");
    assert_eq!([login(), login(), login()], [200; 3]);
    own("SecAction \"id:4,phase:1,nolog,pass\"\n");
    assert_eq!([login(), login(), login(), server.get("/bytes/10").0], [200, 200, 429, 429]);
    // The new rules have counted for themselves, and go on with that.
    fs::write(server.folder.join("state/rules/state"), "used 4.99.0\n").unwrap();
    own("");
    assert_eq!(login(), 429);
}

#[test]
fn the_server_ends_a_trial_by_itself() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    // As if it had begun long ago. The server looks at it when it has taken over a configuration.
    let state = server.folder.join("state/rules/state");
    fs::write(&state, "used 4.99.0\ntrial 1000\n").unwrap();
    let (is_taken, said) = server.change(&guarded(application.address));
    assert!(is_taken, "{said}");
    assert!(server.logged("The OWASP rules 4.99.0 have the last word from now on. On trial they were alone in refusing"));
    // Then it loads them anew, without a word from anybody.
    let is_refused = || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        server.get("/bytes/10?new-attack").0 == 403
    };
    assert!((0..250).any(|_| is_refused()));
    check(&server, [403, 403, 503]);
    // Nobody was asked for newer rules, which would stand here.
    assert_eq!(fs::read_to_string(&state).unwrap(), "used 4.99.0\n");
}

#[test]
fn nothing_but_the_rules_changes_by_itself() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    // Somebody writes on the configuration when the time of the new rules comes. That it is not done yet harms nobody.
    server.write("example.org {\n  respond 404\n  half a li");
    fs::write(server.folder.join("state/rules/state"), "used 4.99.0\n").unwrap();
    // SAFETY: the call takes numbers only.
    assert_eq!(unsafe { libc::kill(server.serving() as i32, libc::SIGURG) }, 0);
    let is_refused = || {
        thread::sleep(std::time::Duration::from_millis(20));
        server.get("/bytes/10?new-attack").0 == 403
    };
    assert!((0..250).any(|_| is_refused()));
    check(&server, [403, 403, 503]);
}

#[test]
fn the_rules_before_judge_the_answer_too() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head: Vec<_> = BufReader::new(&stream).lines().map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let is_new = head.first().is_some_and(|line| line.contains("/new"));
            let text = if is_new { "a new-leak" } else { "You have an error in your SQL syntax; check the manual" };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}", text.len());
            let _ = write!(stream, "{head}\r\nConnection: close\r\n\r\n{text}");
        }
    });
    let server = newer_rules(address, &on_trial());
    assert_eq!(server.get("/new"), (200, b"a new-leak".to_vec()));
    assert!(server.logged("A new leak") && server.logged(NOTE));
    assert_eq!(server.get("/old").0, 403);
    let server = newer_rules(address, "used 4.99.0\n");
    assert_eq!([server.get("/new").0, server.get("/old").0], [403, 403]);
}

#[test]
fn without_rules_that_load_those_before_are_used() {
    let application = Application::start();
    let server = newer_rules(application.address, "used 4.99.0\ntrial soon\n");
    check(&server, [200, 200, 500]);
    assert!(server.logged("line 2 is \"trial soon\"") && !server.log.lock().unwrap().contains(NOTE));
    let server = newer_rules(application.address, "used 4.99.1\nbefore 4.99.0\ntrial 1\n");
    check(&server, [403, 403, 503]);
    assert!(server.logged("The OWASP rules 4.99.1 cannot be loaded, so the rules before them are used: "));
}

#[test]
fn commands_show_the_rules_and_go_back() {
    let application = Application::start();
    let server = newer_rules(application.address, &on_trial());
    check(&server, [200, 200, 500]);
    let (is_well, said) = server.say("rules");
    assert!(is_well, "{said}");
    has(
        &said,
        &["In use:     ", ", which came with jetgate\n", "On trial:   4.99.0, from github.com, until ", " at the latest. It alone would"],
    );
    has(&said, &["Newer ones: asked for once a day\n", "Last asked: not yet\n"]);
    let trial = "\"from\":\"program\",\"trial\":{\"version\":\"4.99.0\",\"until\":";
    has(
        &server.say("rules --json").1,
        &["{\"set\":\"owasp\",\"used\":\"", trial, "\"refused\":[],\"asked\":null,\"failed\":false,\"asks\":true}\n"],
    );
    // Nobody is asked now, because of the trial.
    let (is_well, said) = server.say("rules now");
    assert!(!is_well && said.contains("The OWASP rules 4.99.0 are on trial"), "{said}");

    let state = server.folder.join("state/rules/state");
    fs::write(&state, "used 4.99.0\n").unwrap();
    assert!(server.change(&guarded(application.address)).0);
    check(&server, [403, 403, 503]);
    let (is_well, said) = server.say("rules back");
    assert!(is_well, "{said}");
    has(&said, &["The OWASP rules in the program are in use again, and the version 4.99.0 is not taken any more.\n"]);
    // With the answer the rules before are in use.
    check(&server, [200, 200, 500]);
    assert_eq!(fs::read_to_string(&state).unwrap(), "refused 4.99.0\n");
    assert!(!server.folder.join("state/rules/4.99.0").exists());
    let (is_well, said) = server.say("rules back");
    assert!(!is_well && said.contains("The OWASP rules in the program are in use already"), "{said}");

    assert!(server.say("rules off").0);
    assert_eq!(fs::read_to_string(&state).unwrap(), "refused 4.99.0\nasks off\n");
    has(&server.say("rules").1, &["Not taken:  4.99.0\n", "Newer ones: not asked for, because of \"jetgate rules off\"\n"]);
    has(&server.say("rules --json").1, &["\"trial\":null,\"refused\":[\"4.99.0\"],\"asked\":null,\"failed\":false,\"asks\":false}\n"]);
    assert!(server.say("rules on").0);
    assert_eq!(fs::read_to_string(&state).unwrap(), "refused 4.99.0\n");
}

#[test]
fn the_configuration_turns_the_updates_off() {
    let application = Application::start();
    let server = newer_rules(application.address, "used 4.99.0\n");
    let (is_taken, said) = server.change(&format!("rules update off\n{}", guarded(application.address)));
    assert!(is_taken, "{said}");
    for word in ["rules now", "rules on"] {
        let (is_well, said) = server.say(word);
        assert!(!is_well && said.contains("The configuration says \"rules update off\". Remove this line first"), "{word}: {said}");
    }
    has(
        &server.say("rules").1,
        &["In use:     OWASP rules 4.99.0, from github.com\n", "because of \"rules update off\" in the configuration\n"],
    );
    // Going back is still possible.
    assert!(server.say("rules back").0);
    check(&server, [200, 200, 500]);
    // Without these rules there is nothing to do.
    assert!(server.change(&guarded(application.address).replace("rules owasp own.conf", "rules off")).0);
    for word in ["rules", "rules now", "rules off"] {
        let (is_well, said) = server.say(word);
        assert!(!is_well && said.contains("there is nothing to renew"), "{word}: {said}");
    }
    assert_eq!(server.say("rules --json"), (true, "null\n".to_owned()));
}

/// The engine renews itself as the OWASP rules do, and each site only has its own rules on trial.
#[test]
fn a_new_engine_is_on_trial_beside_the_owasp_rules() {
    let application = Application::start();
    let site = |name: &str, lines: &str| format!("{name} {{\nlisten 127.0.0.1:0\n{lines}\napp http://{}\n}}\n", application.address);
    let both = site("example.org", "/numbers {\nmetrics\n}") + &site("old.example", "rules owasp");
    let server = Server::with(&both, &[]);
    let says = |more: &str| {
        let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("../firewall/crs");
        let new = server.folder.join("state/engine/1.99.0");
        fs::create_dir_all(&new).unwrap();
        fs::copy(own.join("engine.model"), new.join("engine.model")).unwrap();
        let rule = "SecRule ARGS \"@contains new-attack\" \"id:202999,phase:1,deny,status:403,log,msg:'A new attack'\"\n";
        fs::write(new.join("engine.conf"), fs::read_to_string(own.join("engine.conf")).unwrap() + rule).unwrap();
        fs::write(server.folder.join("state/engine/state"), format!("used 1.99.0\n{more}")).unwrap();
        let (is_taken, said) = server.change(&both);
        assert!(is_taken, "{said}");
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    says(&format!("trial {now}\n"));
    assert_eq!([server.get("/bytes/10?a=new-attack").0, server.get("/bytes/10?file=../../etc/passwd").0], [200, 403]);
    assert!(server.logged("not refused: the rules 1.99.0 are on trial until "));
    let said = server.say("rules").1;
    has(&said, &["In use:     OWASP rules 4.", "\n\nIn use:     engine rules 1.", "On trial:   1.99.0, from jetgate.io, until "]);
    has(&said, &["It alone would have refused 1 request.", "asked for once a day\n", "asked for every 15 minutes\n"]);
    has(&server.say("rules --json").1, &["{\"set\":\"owasp\"", ",\"engine\":{\"set\":\"engine\"", "\"disagreements\":1}"]);
    let numbers = String::from_utf8(server.get("/numbers").1).unwrap();
    has(
        &numbers,
        &["jetgate_rules_info{set=\"engine\",version=\"1.99.0\",state=\"trial\"} 1", "jetgate_rules_info{set=\"owasp\",version=\"4."],
    );
    has(&numbers, &["jetgate_rules_trial_refusals{set=\"engine\"} 1", "jetgate_rules_trial_refusals{set=\"owasp\"} 0"]);

    says("");
    assert_eq!([server.get("/bytes/10?a=new-attack").0, server.get("/bytes/10?file=../../etc/passwd").0], [403, 403]);
    let (is_well, said) = server.say("rules back");
    assert!(is_well, "{said}");
    has(
        &said,
        &["The OWASP rules in the program are in use already", "The engine rules in the program are in use again, and the version 1.99.0"],
    );
    assert_eq!(server.get("/bytes/10?a=new-attack").0, 200);
    // The program takes an engine only if it understands it.
    fs::remove_file(server.folder.join("state/engine/state")).unwrap();
    says("");
    fs::write(server.folder.join("state/engine/1.99.0/engine.conf"), "SecRule ARGS \"@later\" \"id:1\"\n").unwrap();
    assert!(server.change(&both).0);
    assert!(server.logged("The engine rules 1.99.0 cannot be loaded, so the rules before them are used: "));
    assert_eq!([server.get("/bytes/10?a=new-attack").0, server.get("/bytes/10?file=../../etc/passwd").0], [200, 403]);
}

#[test]
fn a_failed_rollback_does_not_report_success() {
    let application = Application::start();
    let server = newer_rules(application.address, "used 4.99.0\n");
    let file = server.folder.join("own.conf");
    let own = fs::read(&file).unwrap();
    fs::remove_file(&file).unwrap();
    let (ok, said) = server.say("rules back");
    assert!(!ok && said.contains("own.conf") && said.contains("jetgate reload"), "{said}");
    has(&server.say("rules").1, &["In use:     OWASP rules 4.99.0, from github.com\n"]);
    has(&server.say("rules --json").1, &[r#""used":"4.99.0""#]);
    check(&server, [403, 403, 503]);

    fs::write(file, own).unwrap();
    assert!(server.change(&guarded(application.address)).0);
    check(&server, [200, 200, 500]);
}
