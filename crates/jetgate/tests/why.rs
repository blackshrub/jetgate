//! The number that a refused visitor sees, and what stands under it for the people who run the server.
mod common;
use common::{
    Application, PATIENCE, Server, ask,
    bearer::keys,
    has,
    logins::{USERS, basic},
};
use events::{Limits, Store};
use std::{fs, process::Command, thread, time::Duration, time::Instant};

const HTML: &str = "Accept: text/html\r\n";
const JSON: &str = "Accept: application/json\r\n";
const RULES: &str = "SecRuleEngine On\nSecRule ARGS:bad \"@streq hidden-word\" \
                     \"id:17,phase:1,deny,status:403,msg:'A bad word: %{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'\"\n";

/// The number in an answer, however it is written there.
fn number(answer: &str) -> Option<u64> {
    let rest = ["Reference number: <b>", "Reference number: ", "\"number\":\""].iter().find_map(|mark| Some(answer.split_once(mark)?.1))?;
    let digits: String = rest.chars().filter(|&c| c != '\u{a0}').take_while(char::is_ascii_digit).collect();
    Some(digits.parse().unwrap())
}

/// Asks until the server has its store, which it opens beside its work, and later still if one before it had it.
fn first_number(server: &Server, target: &str) -> u64 {
    let start = Instant::now();
    loop {
        let answer = ask(server, target, "");
        has(&answer, &["HTTP/1.1 403 "]);
        if let Some(number) = number(&answer) {
            return number;
        }
        assert!(start.elapsed() < PATIENCE, "no number in\n{answer}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Ends the server and opens what it has kept.
fn kept(server: &mut Server) -> Store {
    server.signal(libc::SIGTERM);
    server.ended();
    let mut folders = fs::read_dir(server.folder.join("state/events")).unwrap();
    Store::open(folders.next().unwrap().unwrap().path(), Limits { bytes: 64 << 20, days: 30 }).unwrap()
}

/// Whether the words of an event stand in the line that it names.
fn stands(text: &str) {
    let value = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_else(|| panic!("no {name}in\n{text}"));
    let (path, number) = value("line ").rsplit_once(':').unwrap();
    let file = fs::read_to_string(path).unwrap();
    let line = file.lines().nth(number.parse::<usize>().unwrap() - 1).unwrap();
    assert!(line.contains(value("text ").trim_end_matches(" ...")), "{line:?} is not the line of\n{text}");
}

fn text(store: &Store, number: u64) -> String {
    String::from_utf8(store.find(number).unwrap_or_else(|| panic!("{number} is not in the store")).text).unwrap()
}

#[test]
fn whoever_is_refused_by_address_gets_a_number() {
    let application = Application::start();
    let lines = format!(
        "app http://{}\n/shut/* {{\ndeny all\n}}\n/get/* {{\nexcept GET {{ deny all }}\n}}\n\
         /own/* {{\ndeny all\nerrors 403 /closed\n}}\n/closed {{ respond 200 \"Our own page\" }}\n/files/* {{ files www }}",
        application.address
    );
    let mut server = Server::answering(&lines, None);
    first_number(&server, "/shut/0");
    let answers = [ask(&server, "/shut/a?key=hidden", HTML), ask(&server, "/shut/b", JSON), ask(&server, "/shut/c%0akind%20login", "")];
    has(&answers[0], &["text/html", "<b>"]);
    has(&answers[1], &["application/problem+json", "\"status\":403"]);
    has(&answers[2], &["text/plain"]);
    let numbers = answers.each_ref().map(|answer| number(answer).unwrap());
    assert!(numbers.is_sorted_by(|a, b| a < b), "{numbers:?}");
    let post = "POST /get/x HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let post = number(&String::from_utf8_lossy(&server.send(post))).unwrap();
    // The page of the site shows none, and the event is there all the same.
    let own = ask(&server, "/own/x", HTML);
    has(&own, &["HTTP/1.1 403 ", "Our own page"]);
    assert_eq!(number(&own), None);
    // A number would tell that there is something, and an application has pages of its own.
    for (target, status) in [("/files/none", "404"), ("/status/403", "403"), ("/", "200")] {
        let answer = ask(&server, target, "");
        has(&answer, &[&format!("HTTP/1.1 {status} ")]);
        assert_eq!(number(&answer), None, "{answer}");
    }
    let store = kept(&mut server);
    for (number, path) in numbers.into_iter().zip(["/shut/a", "/shut/b", "/shut/c%0akind%20login"]) {
        let text = text(&store, number);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 9, "{text}");
        let request = format!("request GET http://example.org{path}");
        assert_eq!(lines[..5], ["kind access", "status 403", "client 127.0.0.1", &request, "site example.org"]);
        assert!(lines[5].starts_with("id ") && lines[5].len() == 35, "{text}");
        assert_eq!(lines[7..], ["text deny all", "detail This address may not come in here."]);
        stands(&text);
    }
    has(
        &text(&store, post),
        &["request POST http://example.org/get/x\n", "text deny all\n", "detail This address may not send POST here.\n"],
    );
    has(&text(&store, post + 1), &["kind access\n", "/own/x\n"]);
    assert_eq!(store.find(post + 2), None);
}

#[test]
fn a_refusal_of_the_firewall_names_the_rule_and_what_it_found_but_no_password() {
    let application = Application::start();
    let more = "SecRule ARGS:password \"@streq secret-word\" \"id:18,phase:1,deny,status:403\"\n";
    let mut server = Server::start(&application, Some(&format!("{RULES}{more}")));
    let refused = first_number(&server, "/?bad=hidden-word");
    let secret = number(&ask(&server, "/?password=secret-word", "")).unwrap();
    let store = kept(&mut server);
    let hidden = self::text(&store, secret);
    has(&hidden, &["\nrule 18\npart ARGS:password\nfound ***\n"]);
    assert!(!hidden.contains("secret-word"), "{hidden}");
    let text = text(&store, refused);
    has(
        &text,
        &[
            "kind firewall\nstatus 403\n",
            "request GET http://example.org/\n",
            "\nrule 17 A bad word: ...\npart ARGS:bad\nfound hidden-word\n",
            "\ntext rules rules.conf\n",
        ],
    );
    stands(&text);
}

#[test]
fn a_new_server_goes_on_with_higher_numbers() {
    let mut server = Server::answering("respond 200 open\n/shut/* {\ndeny all\n}", None);
    let before = first_number(&server, "/shut/before");
    let first = server.number;
    let (is_done, said) = server.restart();
    assert!(is_done && server.number != first, "{said}");
    // The one before keeps the store until the new one has shown that it is well.
    let after = first_number(&server, "/shut/after");
    assert!(after > before, "{after} after {before}");
    let store = kept(&mut server);
    has(&text(&store, before), &["/shut/before\n"]);
    has(&text(&store, after), &["/shut/after\n"]);
}

#[test]
fn every_other_refusal_names_its_line() {
    let application = Application::start();
    let site = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n/shut/* {{ deny all }}\n\
         /link/* signed {{query.s}} until {{query.until}} of \"{{query.until}}{{path}} my-secret\"\n\
         /staff/* login ./users \"Staff\"\n/api/* token keys.json {{ issuer https://accounts.example.com }}\n\
         /once/* {{ limit 1/h per client burst 0 }}\n/small/* {{ upload 1KB }}\n\
         /fixed {{ respond 403 }}\n/said {{ respond 403 \"Not here\" }}\n}}\n",
        application.address
    );
    let mut server = Server::with(&site, &[("users", USERS), ("keys.json", &keys(&[7; 32]))]);
    first_number(&server, "/shut/0");
    // Whoever has sent nothing yet is only asked, and one request is within the limit.
    for (target, status) in [("/staff/x", 401), ("/api/x", 401), ("/once/x", 200)] {
        let answer = ask(&server, target, "");
        has(&answer, &[&format!("HTTP/1.1 {status} ")]);
        assert_eq!(number(&answer), None, "{answer}");
    }
    let login = |who: &str| format!("Authorization: {}\r\n", basic(who));
    let cases = [
        (
            "/link/a?until=1&s=MYixXi4f5PJOwk9QqyrStuzYC_G0JuzjdeT91bJZ4Uk",
            String::new(),
            410,
            "signed",
            "signed ...",
            "The time of this link is over.",
        ),
        ("/link/a?until=1&s=x", String::new(), 403, "signed", "signed ...", "The signature of this link is missing or wrong."),
        ("/staff/x", login("bob:hidden-word"), 401, "login", "login ./users \"Staff\"", "The password for the name \"bob\" is wrong."),
        ("/staff/x", login("eve:hidden-word"), 401, "login", "login ./users", "The name \"eve\" is not in the file with the passwords."),
        ("/api/x", "Authorization: Bearer hidden-word\r\n".to_owned(), 401, "token", "token keys.json", ""),
        (
            "/once/x",
            String::new(),
            429,
            "limit",
            "limit 1/h per client burst 0",
            "There were more requests than the rate and a burst of 0 allow.",
        ),
        ("/small/x", "Content-Length: 5000\r\n".to_owned(), 413, "upload", "upload 1KB", "The body has 5000 bytes, and "),
        ("/fixed", String::new(), 403, "fixed", "respond 403", "Whoever comes here gets this answer."),
    ];
    let numbers = cases.each_ref().map(|(target, fields, status, ..)| {
        let answer = ask(&server, target, fields);
        has(&answer, &[&format!("HTTP/1.1 {status} ")]);
        number(&answer).unwrap_or_else(|| panic!("no number for {target} in\n{answer}"))
    });
    // The words of the site stay as they are, and the event is there all the same.
    let said = ask(&server, "/said", "");
    has(&said, &["HTTP/1.1 403 ", "Not here"]);
    assert_eq!(number(&said), None);
    // The length of a body in chunks is only known at its end.
    let chunk = format!("400\r\n{}\r\n", "x".repeat(1024)).repeat(3);
    let head = "POST /small/x HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let chunks = String::from_utf8_lossy(&server.send(&format!("{head}{chunk}0\r\n\r\n"))).into_owned();
    has(&chunks, &["HTTP/1.1 413 "]);
    let store = kept(&mut server);
    let chunks = text(&store, number(&chunks).unwrap());
    has(&chunks, &["kind upload\nstatus 413\n", "\ntext upload 1KB\n", "\ndetail The body has more than the 1"]);
    for (number, (_, _, status, kind, line, detail)) in numbers.into_iter().zip(&cases) {
        let text = text(&store, number);
        has(&text, &[&format!("kind {kind}\nstatus {status}\n"), &format!("\ntext {line}"), &format!("\ndetail {detail}")]);
        stands(&text);
        assert!(!text.contains("hidden-word") && !text.contains("my-secret"), "{text}");
    }
    let said = text(&store, numbers[numbers.len() - 1] + 1);
    has(&said, &["kind fixed\n", "/said\n", "text respond 403 \"Not here\"\n"]);
}

/// What a command says, and what it complains about.
fn say(server: &Server, words: &[&str]) -> (bool, String, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(words).arg(&server.folder).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (run.status.success(), text(run.stdout), text(run.stderr))
}

#[test]
fn a_command_leads_from_the_number_to_the_line() {
    let application = Application::start();
    let lines = format!(
        "app http://{}\n/shut/* {{\ndeny all\n}}\n/small/* {{ upload 1KB }}\n/once/* {{ limit 1/h per client burst 0 }}",
        application.address
    );
    let mut server = Server::answering(&lines, Some(RULES));
    let first = first_number(&server, "/shut/0");
    let page = ask(&server, "/shut/%1b%5b2Jx?key=hidden", HTML);
    let shown = page.split_once("Reference number: <b>").unwrap().1.split_once("</b>").unwrap().0;
    let address = number(&page).unwrap();
    // The page writes groups of three from 1000 on, so this one gets a group in front.
    for word in [shown.to_owned(), format!("000\u{a0}{address:03}"), format!("0-{address:03}"), format!("000 {address:03}")] {
        let (is_done, said, wrong) = say(&server, &["why", &word]);
        assert!(is_done && wrong.is_empty(), "{word}: {wrong}");
        has(
            &said,
            &[
                &format!("Refusal {address}, 2"),
                " UTC\n\nVisitor      127.0.0.1\nRequest      GET http://example.org/shut/%1b%5b2Jx\nAnswer       403\nRequest ID   ",
                "\nRefused by   /",
                "\n             deny all\nReason       This address may not come in here.\n\nIf that was a mistake, write this ",
                ":\n             allow 127.0.0.1\n",
            ],
        );
    }
    let found = number(&ask(&server, "/?bad=hidden-word", "")).unwrap().to_string();
    let (_, said, _) = say(&server, &["why", &found]);
    has(&said, &["\nRules        17 A bad word: ...\n               in ARGS:bad: ", &format!("\n             jetgate allow {found}\n")]);
    let large = number(&ask(&server, "/small/x", "Content-Length: 5000\r\n")).unwrap().to_string();
    has(&say(&server, &["why", &large]).1, &["Answer       413\n", "\n             upload 1KB\n", "\n             upload 1MB\n"]);
    ask(&server, "/once/x", "");
    let often = number(&ask(&server, "/once/x", "")).unwrap();
    has(&say(&server, &["why", &often.to_string()]).1, &["limit 1/h per client burst 0\n", "raise the rate or the burst of this limit."]);

    let (is_done, said, _) = say(&server, &["why"]);
    assert!(is_done);
    let lines: Vec<_> = said.lines().collect();
    let numbers: Vec<u64> = lines[1..lines.len() - 1].iter().map(|line| line.split_whitespace().next().unwrap().parse().unwrap()).collect();
    assert_eq!(numbers, (first..=often).rev().collect::<Vec<_>>(), "{said}");
    has(lines[1], &["  429     limit     127.0.0.1  GET http://example.org/once/x"]);
    assert!(!said.contains("hidden"), "{said}");

    let (_, said, _) = say(&server, &["why", &found, "--json"]);
    has(
        &said,
        &[
            &format!("{{\"number\":{found},\"time\":\"2"),
            "\"kind\":\"firewall\",\"status\":403,",
            "\"rules\":[{\"id\":\"17\",\"message\":\"A bad",
        ],
    );
    let (_, said, _) = say(&server, &["why", "--json"]);
    assert!(said.starts_with("[{\"number\":") && said.ends_with("}]\n") && said.matches("\"number\":").count() == numbers.len(), "{said}");

    for (wanted, why) in [("0", "30 days or when the store reaches 64 MB"), ("4 821 093", "The latest refusal on file is")] {
        let (is_done, said, wrong) = say(&server, &["why", wanted]);
        assert!(!is_done && said.is_empty(), "{said}");
        has(&wrong, &[why, "List recent refusals with: jetgate why"]);
    }
    server.signal(libc::SIGTERM);
    server.ended();
    let (is_done, said, wrong) = say(&server, &["why", &found]);
    assert!(!is_done && said.is_empty() && !wrong.is_empty(), "{said}{wrong}");
}
