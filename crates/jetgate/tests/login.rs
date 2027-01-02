//! Checks who comes in with a name and a password.
mod common;

use common::{
    bearer::{CLAIMS, SECRET, house, keys, token},
    logins::*,
    origin::{Origin, reply, target},
    *,
};
use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{self, Command},
    thread,
    time::{Duration, Instant},
};

fn get(server: &Server, target: &str, who: &str) -> (u16, String) {
    let line = if who.is_empty() { String::new() } else { format!("Authorization: {}\r\n", basic(who)) };
    let (status, body) = parts(ask(server, target, &line).as_bytes());
    (status, String::from_utf8(body).unwrap())
}

fn site(users: &str) -> Server {
    let lines = "listen 127.0.0.1:0\nrules off\nlogin ./users \"Staff\"\nrespond 200 in\n/open/* login off";
    Server::with(&format!("workers 1\nexample.org {{\n{lines}\n}}\n"), &[("users", users)])
}

/// A file with passwords whose path is known before the server starts.
fn file(name: &str) -> PathBuf {
    let path = env::temp_dir().join(format!("jetgate-{name}-{}", process::id()));
    fs::write(&path, USERS).unwrap();
    path
}

#[test]
fn only_a_right_password_lets_in() {
    let house = house();
    let site = format!("example.org {{\nlisten 127.0.0.1:0\n{}}}\n", lines(&house.address.to_string()));
    let server = Server::with(&site, &[("users", USERS)]);
    check_logins(&house, &mut |target, fields| {
        let answer = ask(&server, target, &fields.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect::<String>());
        let how = answer.split("\r\n").find_map(|line| line.strip_prefix("www-authenticate: ")).unwrap_or_default().to_owned();
        (parts(answer.as_bytes()).0, how)
    });
}

#[test]
fn a_conditional_response_waits_for_the_name_and_counts_the_first_request() {
    for key in ["client", "{user}"] {
        let config = format!(
            "example.org {{\nlisten 127.0.0.1:0\nrules off\nlogin ./users\nlimit 1/h per {key} burst 0\n\
             if {{method}} is GET {{ respond 200 {{user}} }}\n}}"
        );
        let server = Server::with(&config, &[("users", USERS)]);
        assert_eq!(get(&server, "/", "").0, 401);
        assert_eq!(get(&server, "/", "bob:bobs"), (200, "bob".to_owned()));
        assert_eq!(get(&server, "/", "bob:bobs").0, 429, "{key}");
    }
}

#[test]
fn a_conditional_response_waits_for_the_firewall_on_the_first_login() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules rules.conf\nlogin ./users\n\
                  if {method} is GET { respond 200 {user} }\n}";
    let server = Server::with(config, &[("users", USERS), ("rules.conf", RULES)]);
    assert_eq!(get(&server, "/?q=attack", "bob:bobs").0, 403);
    assert_eq!(get(&server, "/", "bob:bobs"), (200, "bob".to_owned()));
}

#[test]
fn a_page_with_many_files_has_its_password_checked_once() {
    let server = site(USERS);
    let time = |count| {
        let start = Instant::now();
        (0..count).for_each(|_| assert_eq!(get(&server, "/", "alice:secret").0, 200));
        start.elapsed()
    };
    let (first, others) = (time(1), time(50));
    assert!(others < first * 10, "{first:?} {others:?}");
    assert_eq!(get(&server, "/", "alice:wrong").0, 401);
}

#[test]
fn nobody_waits_for_the_password_of_somebody_else() {
    let server = site(SLOW);
    thread::scope(|scope| {
        let login = scope.spawn(|| {
            assert_eq!(get(&server, "/", "alice:wrong").0, 401);
            Instant::now()
        });
        thread::sleep(Duration::from_millis(30));
        (0..5).for_each(|_| assert_eq!(get(&server, "/open/a", "").0, 200));
        let others = Instant::now();
        assert!(others < login.join().unwrap(), "the only worker has checked the password itself");
    });
}

#[test]
fn nobody_guesses_faster_than_the_limit() {
    for (limit, first) in [("limit 1/h per client burst 0", 401), ("limit 1/h per client for 401", 401)] {
        let config = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nlogin ./users\n{limit}\nrespond 200 in\n}}\n");
        let server = Server::with(&config, &[("users", SLOW)]);
        assert_eq!(get(&server, "/", "alice:wrong").0, first);
        let start = Instant::now();
        // The right one tells nothing either.
        for password in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "secret", "secret"] {
            for method in ["GET", "POST"] {
                let who = basic(&format!("alice:{password}"));
                let head = format!(
                    "{method} / HTTP/1.1\r\nHost: example.org\r\nAuthorization: {who}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                assert_eq!(parts(&server.send(&head)).0, 429, "{limit}, {method} {password}");
            }
        }
        assert!(start.elapsed() < Duration::from_secs(1), "the passwords were checked all the same: {:?}", start.elapsed());
    }
}

/// Also where the limit lets more through at once than it gives back in an hour.
#[test]
fn a_limit_for_a_day_stops_guesses_too() {
    let limits = [("10/d", 10), ("30/d", 30), ("1/h burst 5", 5), ("10/h burst 20", 20)];
    let block =
        |(number, (limit, _)): (usize, &(&str, u32))| format!("/{number}/* {{ limit {limit} per client for 401; respond 200 in }}\n");
    let blocks: String = limits.iter().enumerate().map(block).collect();
    let config = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nlogin ./users\n{blocks}}}\n");
    let server = Server::with(&config, &[("users", USERS)]);
    for (number, (limit, most)) in limits.iter().enumerate() {
        let guess = |n: &u32| get(&server, &format!("/{number}/"), &format!("alice:wrong{n}")).0;
        let all: Vec<_> = (0..most + 3).map(|n| guess(&n)).collect();
        assert_eq!(all.iter().position(|status| *status == 429), Some(*most as usize), "{limit}: {all:?}");
    }
}

#[test]
fn many_guesses_at_once_are_no_way_around_the_limit() {
    let lines = "listen 127.0.0.1:0\nrules off\nlogin ./users\nlimit 3/h per client for 401\nrespond 200 in";
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[("users", SLOW)]);
    let at_once = |password: &(dyn Fn(usize) -> String + Sync)| {
        let mut all: Vec<u16> = thread::scope(|scope| {
            let send = |number| {
                let server = &server;
                scope.spawn(move || get(server, &format!("/{number}"), &format!("alice:{}", password(number))).0)
            };
            let threads: Vec<_> = (0..24).map(send).collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect()
        });
        all.sort_unstable();
        all
    };
    assert_eq!(at_once(&|_| "secret".to_owned()), [200; 24], "a page with many files brings the same password with each");
    let all = at_once(&|number| number.to_string());
    assert_eq!((&all[..3], &all[3..]), (&[401; 3][..], &[429; 21][..]));
}

#[test]
fn guesses_at_an_application_are_counted_one_by_one() {
    let house = Origin::new(|head, _, stream| {
        thread::sleep(Duration::from_millis(200));
        let is_right = head.contains(&basic("alice:secret"));
        reply(stream, if is_right { 200 } else { 401 }, "", b"");
    });
    let lines = format!("listen 127.0.0.1:0\nrules off\napp {}\nlimit 3/h per client for 401", house.address);
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[]);
    for (password, wanted) in [("secret", [200; 12]), ("", [401, 401, 401, 429, 429, 429, 429, 429, 429, 429, 429, 429])] {
        let mut all: Vec<u16> = thread::scope(|scope| {
            let send = |number: usize| {
                let (server, password) = (&server, if password.is_empty() { number.to_string() } else { password.to_owned() });
                scope.spawn(move || get(server, "/", &format!("alice:{password}")).0)
            };
            let threads: Vec<_> = (0..12).map(send).collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect()
        });
        all.sort_unstable();
        assert_eq!(all, wanted);
    }
}

#[test]
fn a_long_answer_keeps_no_place_of_a_limit() {
    let house = Origin::new(|head, _, stream| {
        if target(head) == "/long" {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nbegin").unwrap();
            thread::sleep(Duration::from_secs(3));
            let _ = stream.write_all(b"begin");
        } else {
            reply(stream, 200, "", b"");
        }
    });
    let lines = format!("listen 127.0.0.1:0\nrules off\napp {}\nlimit 1/h per client for 401", house.address);
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[]);
    let start = Instant::now();
    let post = |target: &str| server.send(&request(target, "Content-Length: 0\r\nConnection: close\r\n").replacen("GET", "POST", 1));
    thread::scope(|scope| {
        let long = scope.spawn(|| parts(&post("/long")));
        thread::sleep(Duration::from_millis(300));
        assert_eq!(parts(&post("/short")).0, 200);
        assert!(start.elapsed() < Duration::from_secs(2), "it has waited for the end of the long one: {:?}", start.elapsed());
        assert_eq!(long.join().unwrap(), (200, b"beginbegin".to_vec()));
    });
}

/// The status for somebody from this address who sends a form or a document.
fn send_form(server: &Server, target: &str, from: usize, kind: &str, body: &str) -> u16 {
    let more =
        format!("X-Forwarded-For: 203.0.113.{from}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    let text = request(target, &more).replacen("GET", "POST", 1) + body;
    parts(&server.send(&text)).0
}

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn guesses_for_one_name_count_together_from_all_addresses() {
    let lines = "listen 127.0.0.1:0\nrules off\ntrust 127.0.0.0/8 from X-Forwarded-For\nlogin ./users\nlimit 3/h per {user} for 401\nrespond 200 in";
    let users = format!("{SLOW}bob:{{PLAIN}}bobs\n");
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[("users", &users)]);
    let guess = |from: usize, who: &str| {
        let more = format!("X-Forwarded-For: 203.0.113.{from}\r\nAuthorization: {}\r\n", basic(who));
        parts(ask(&server, "/", &more).as_bytes()).0
    };
    let all: Vec<u16> = (1..=6).map(|from| guess(from, &format!("alice:{from}"))).collect();
    assert_eq!(all, [401, 401, 401, 429, 429, 429]);
    // The right one tells nothing either, a name that does not exist looks the same, and others come in.
    assert_eq!(guess(7, "alice:secret"), 429);
    assert_eq!((1..=4).map(|from| guess(from, "nobody:x")).collect::<Vec<_>>(), [401, 401, 401, 429]);
    assert_eq!((1..=6).map(|from| guess(from, "bob:bobs")).collect::<Vec<_>>(), [200; 6]);
}

#[test]
fn a_form_is_counted_by_the_name_in_it() {
    let lines = "listen 127.0.0.1:0\nrules on\ntrust 127.0.0.0/8 from X-Forwarded-For
        /login { limit 3/h per {form.log} for 200 as names; respond 200 wrong }
        /in { limit 3/h per {form.log} for 200 as names; respond 302 https://example.org/ }
        /json { limit 2/h per {form.user.name} for 401; respond 401 wrong }
        /many { limit 3/h per {form.log} for 200; respond 200 wrong }
        /mail { limit 1/h per {form.mail} burst 1; respond 200 sent }
        /office { limit 1/h per {form.log} for 200; respond 200 wrong; if {client} is 203.0.113.200/29 { limit none } }
        /from/* { try {path} @later }
        @later { limit 1/h per {form.log} for 200; respond 200 wrong }";
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[]);
    let form = |target: &str, from: usize, body: &str| send_form(&server, target, from, FORM, body);
    // Good ends cost nothing.
    assert_eq!((1..=6).map(|from| form("/in", from, "log=admin&pwd=right")).collect::<Vec<_>>(), [302; 6]);
    // The same account, written in another way each time.
    let spellings = ["admin", "Admin", "%3Cx%3Eadmin", "%C3%A1dmin", "ad%E2%80%8Bmin"];
    let all: Vec<u16> = (1..).zip(spellings).map(|(from, name)| form("/login", from, &format!("log={name}&pwd={from}"))).collect();
    assert_eq!(all, [200, 200, 200, 429, 429]);
    assert_eq!((form("/in", 9, "log=admin&pwd=right"), form("/in", 9, "log=anna&pwd=right")), (429, 302));
    // Nobody knows which of several names the application takes, or how it reads the name of a field.
    for body in
        ["log=x1&log=admin", "log=admin&log=x2", "+log=admin", "log%00x=admin", "LOG=admin", "log[]=admin", "log[0]=admin", "x=1;log=admin"]
    {
        assert_eq!(form("/login", 10, body), 429, "{body}");
    }
    for body in ["{\"log\":\"admin\"}", "{\"log\":[\"admin\"]}", "{\"log\":[[\"admin\"]]}"] {
        assert_eq!(send_form(&server, "/login", 10, "application/json", body), 429, "{body}");
    }
    let parts_of_form = "--b\r\nContent-Disposition: form-data; name=\"log\"\r\n\r\nadmin\r\n--b--\r\n";
    assert_eq!(send_form(&server, "/login", 10, "multipart/form-data; boundary=b", parts_of_form), 429);
    for query in ["log=admin", "x=1;log=admin", "log=admin;x=1"] {
        assert_eq!(parts(ask(&server, &format!("/login?{query}"), "").as_bytes()).0, 429, "{query}");
    }
    let names = (0..9).map(|number| format!("log=n{number}")).collect::<Vec<_>>().join("&");
    assert_eq!(form("/many", 10, &names), 429);
    // Without a name nobody guesses.
    assert_eq!((form("/login", 10, "pwd=x"), form("/login", 10, "log=&pwd=x"), form("/login", 10, "")), (200, 200, 200));
    let json = |from: usize| send_form(&server, "/json", from, "application/json", "{\"user\":{\"name\":\"anna\"},\"password\":\"x\"}");
    assert_eq!((1..=4).map(json).collect::<Vec<_>>(), [401, 401, 429, 429]);
    assert_eq!((1..=4).map(|from| form("/mail", from, "mail=anna@example.org")).collect::<Vec<_>>(), [200, 200, 429, 429]);
    // Some addresses can always come in.
    assert_eq!([1, 2, 201, 201].map(|from| form("/office", from, "log=admin")), [200, 429, 200, 200]);
    // Also if another block leads there.
    assert_eq!((1..=3).map(|from| form("/from/x", from, "log=admin")).collect::<Vec<_>>(), [200, 429, 429]);
}

#[test]
fn names_in_forms_that_nobody_can_read_count_together() {
    let lines = "listen 127.0.0.1:0\nrules watch\ntrust 127.0.0.0/8 from X-Forwarded-For
        /login { limit 2/h per {form.log} for 401; respond 401 wrong }
        /in { limit 2/h per {form.log} for 401; respond 200 in }";
    let server = Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[]);
    let hidden = "--b\r\nContent-Disposition: form-data; name*=utf-8''log\r\n\r\nadmin\r\n--b--\r\n";
    let long = format!("x={}&log=admin", "a".repeat(9_000_000));
    let parts = "multipart/form-data; boundary=b";
    assert_eq!((1..=4).map(|from| send_form(&server, "/in", from, parts, hidden)).collect::<Vec<_>>(), [200; 4]);
    let all = [(parts, hidden), (FORM, &*long), (parts, hidden), (FORM, &*long)];
    let all: Vec<u16> = (1..).zip(all).map(|(from, (kind, body))| send_form(&server, "/login", from, kind, body)).collect();
    assert_eq!(all, [401, 401, 429, 429]);
    // Everybody else goes on.
    assert_eq!(send_form(&server, "/login", 9, FORM, "log=anna&pwd=x"), 401);
}

#[test]
fn many_guesses_at_once_for_one_name_get_no_further() {
    let house = Origin::new(|_, _, stream| {
        thread::sleep(Duration::from_millis(300));
        reply(stream, 200, "", b"wrong");
    });
    let lines = format!("trust 127.0.0.0/8 from X-Forwarded-For\napp {}\n/login limit 2/h per {{form.log}} for 200", house.address);
    for protocol_lines in ["rules on", "rules watch"] {
        let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\n{protocol_lines}\n{lines}\n}}\n"), &[]);
        let mut all: Vec<u16> = thread::scope(|scope| {
            let send = |from| {
                let server = &server;
                scope.spawn(move || send_form(server, "/login", from, FORM, "log=admin&pwd=x"))
            };
            let threads: Vec<_> = (1..=8).map(send).collect();
            threads.into_iter().map(|thread| thread.join().unwrap()).collect()
        });
        all.sort_unstable();
        assert_eq!(all, [200, 200, 429, 429, 429, 429, 429, 429], "{protocol_lines}");
    }
}

#[test]
fn guesses_from_one_network_do_not_keep_others_out() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\ntrust 127.0.0.0/8 from X-Forwarded-For\nlogin ./users\nrespond 200 in\n}\n";
    let server = Server::with(config, &[("users", &format!("{SLOW}bob:{{PLAIN}}bobs\n"))]);
    let guess = |number: usize| {
        let mut stream = server.connect();
        let who = basic(&format!("alice:{number}"));
        let head =
            format!("GET / HTTP/1.1\r\nHost: example.org\r\nX-Forwarded-For: 203.0.113.{}\r\nAuthorization: {who}\r\n\r\n", number % 200);
        stream.write_all(head.as_bytes()).unwrap();
        stream
    };
    // More than there are places.
    let guesses: Vec<_> = (0..400).map(guess).collect();
    let who = format!("X-Forwarded-For: 198.51.100.1\r\nAuthorization: {}\r\n", basic("bob:bobs"));
    assert_eq!(parts(ask(&server, "/", &who).as_bytes()).0, 200);
    drop(guesses);
}

#[test]
fn a_changed_file_counts_without_a_reload() {
    let server = site("alice:{PLAIN}one\n");
    let file = server.folder.join("users");
    let wait = |who: &str, status: u16| {
        let start = Instant::now();
        while get(&server, "/", who).0 != status {
            assert!(start.elapsed() < PATIENCE, "{who} does not get {status}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    wait("alice:one", 200);
    fs::write(&file, "alice:{PLAIN}two\nbob:{PLAIN}three\n").unwrap();
    // It was right a moment ago, and is remembered.
    wait("alice:one", 401);
    wait("alice:two", 200);
    wait("bob:three", 200);
    fs::remove_file(&file).unwrap();
    wait("bob:three", 403);
    fs::write(&file, "bob:{PLAIN}three\n").unwrap();
    wait("bob:three", 200);
    wait("alice:two", 401);
}

/// The file may lie in the folder of a site. Its owner shall take neither the memory nor the workers of all others.
#[test]
fn a_file_with_very_many_lines_lets_nobody_in_and_no_worker_reads_it() {
    let server = site(USERS);
    let users = server.folder.join("users");
    assert_eq!(get(&server, "/", "bob:bobs").0, 200);
    let threads = fs::read_dir(format!("/proc/{}/task", serving(server.first()))).unwrap();
    let names = threads.filter_map(|thread| fs::read_to_string(thread.unwrap().path().join("comm")).ok()).collect::<String>();
    assert!(names.lines().any(|name| name == "password files"), "{names}");

    let wait = |status: u16| {
        let start = Instant::now();
        while get(&server, "/", "bob:bobs").0 != status {
            assert!(start.elapsed() < PATIENCE, "bob does not get {status}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    let put = |more: &str| {
        let other = server.folder.join("other");
        fs::write(&other, format!("{USERS}{more}")).unwrap();
        fs::rename(&other, &users).unwrap();
    };
    for (more, said) in [
        ("x\n".repeat(50_000), "it has more than 50000 lines. Keep at most 4 MB and 50000 lines in it"),
        (format!("#{}\n", "x".repeat(4 << 20)), "it has more than 4 MB. Keep at most 4 MB and 50000 lines in it"),
    ] {
        put(&more);
        wait(403);
        assert!(server.logged(said), "{}", server.log.lock().unwrap());
        assert_eq!(get(&server, "/", "").0, 401);
        assert_eq!(get(&server, "/open/a", "").0, 200);
        put("");
        wait(200);
    }
    // The log names a line, and not all that is in it.
    put(&"y".repeat(3 << 20));
    let start = Instant::now();
    while !(get(&server, "/", "bob:bobs").0 == 200 && server.log.lock().unwrap().contains("users:5: nobody gets in with this line")) {
        assert!(start.elapsed() < PATIENCE, "the log does not name the line");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(server.log.lock().unwrap().len() < 10_000);
}

#[test]
fn a_site_like_nginx_asks_with_the_same_line() {
    let (house, users) = (house(), file("staff"));
    let place = |path: &str, title: &str, lines: &str| {
        let (users, at) = (users.display(), house.address);
        format!("location {path} {{ {lines} auth_basic {title}; auth_basic_user_file {users}; proxy_pass http://{at}; }}\n")
    };
    let places = [
        place("/", "\"The inner circle\"", ""),
        place("/map/", "$realm", ""),
        place("/any/", "\"Any\"", "satisfy any; allow 127.0.0.2; deny all;"),
        place("/near/", "\"Any\"", "satisfy any; allow 127.0.0.1; deny all;"),
        place("/all/", "\"All\"", "allow 127.0.0.2; deny all;"),
        place("/gone/", "\"Gone\"", "").replace(&users.display().to_string(), "/nowhere/users"),
    ];
    let server = Server::with(
        &format!(
            "events {{}}\nhttp {{\nmap $http_x_from $realm {{ default \"Staff\"; office off; }}\nserver {{\nlisten 127.0.0.1:0;\n\
             proxy_set_header X-User $remote_user;\n{}}}\n}}\n",
            places.concat()
        ),
        &[],
    );
    let answer = ask(&server, "/", "");
    assert!(answer.contains("\r\nwww-authenticate: Basic realm=\"The inner circle\"\r\n"), "{answer}");
    let status = |target, who| get(&server, target, who).0;
    assert_eq!((status("/", ""), status("/", "alice:wrong"), status("/", "alice:secret")), (401, 401, 200));
    assert!(house.asked("/").remove(0).to_ascii_lowercase().contains("x-user: alice\r\n"));
    assert_eq!((status("/map/", ""), parts(ask(&server, "/map/", "X-From: office\r\n").as_bytes()).0), (401, 200));
    assert_eq!((status("/any/", ""), status("/any/", "alice:wrong"), status("/any/", "bob:bobs")), (401, 401, 200));
    assert_eq!((status("/near/", ""), status("/all/", ""), status("/all/", "bob:bobs")), (200, 403, 403));
    assert_eq!((status("/gone/", ""), status("/gone/", "bob:bobs")), (401, 403), "a file that is not there lets nobody in");
    fs::remove_file(users).unwrap();
}

/// With `satisfy any` one condition is enough, but a list of nginx says nothing about addresses that it does not name.
#[test]
fn whoever_a_list_of_nginx_does_not_name_is_asked_for_the_password() {
    let (house, users, right) = (house(), file("unnamed"), basic("bob:bobs"));
    let gate = Origin::new(|head, _, stream| reply(stream, if head.contains(&basic("bob:bobs")) { 200 } else { 401 }, "", b""));
    let (app, word) = (format!("proxy_pass http://{};", house.address), format!("proxy_pass http://{};", gate.address));
    let login = format!("auth_basic Staff; auth_basic_user_file {};", users.display());
    // It makes no difference where the lines stand. The first word says what a stranger gets, and what somebody whose address is named.
    let sites = |net: &str| {
        let list = format!("allow {net};");
        [
            (401, 200, "all", format!("satisfy any; {list} {login} location / {{ {app} }}")),
            (401, 200, "block", format!("location / {{ satisfy any; {list} {login} {app} }}")),
            (401, 200, "list", format!("satisfy any; {login} location / {{ {list} {app} }}")),
            (401, 200, "login", format!("satisfy any; {list} location / {{ {login} {app} }}")),
            (401, 200, "any", format!("{list} {login} location / {{ satisfy any; {app} }}")),
            (
                401,
                200,
                "gate",
                format!("location / {{ satisfy any; {list} auth_request /who; {app} }} location = /who {{ internal; {word} }}"),
            ),
            (401, 200, "token", format!("location / {{ satisfy any; {list} auth_jwt Staff; auth_jwt_key_file keys.json; {app} }}")),
            (401, 200, "closed", format!("location / {{ satisfy any; {list} deny all; {login} {app} }}")),
            // Here everybody needs the password, and nobody here.
            (401, 401, "both", format!("location / {{ satisfy all; {list} {login} {app} }}")),
            (200, 200, "open", format!("location / {{ satisfy any; {list} {app} }}")),
        ]
    };
    let (far, near) = (sites("192.0.2.0/24"), sites("127.0.0.0/8"));
    let mut servers = String::new();
    for (kind, lines) in
        far.iter().map(|site| (format!("far.{}", site.2), &site.3)).chain(near.iter().map(|site| (format!("near.{}", site.2), &site.3)))
    {
        servers += &format!("server {{ listen 127.0.0.1:0; server_name {kind}.test; {lines} }}\n");
    }
    let read = Server::with(&format!("events {{}}\nhttp {{\n{servers}}}\n"), &[("keys.json", &keys(&SECRET))]);
    let new = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("convert").arg(read.folder.join("jetgate.conf")).output().unwrap();
    let new = String::from_utf8(new.stdout).unwrap();
    assert!(new.contains("deny none\n") && !new.contains("allow all\n"), "{new}");
    // Version 1.0.0 has written this into the files that it made.
    let older = new.replace("deny none\n", "allow all\n");
    let [written, written_before] = [&new, &older].map(|text| Server::with(text, &[]));
    for (server, how) in [(&read, "as it is"), (&written, "converted"), (&written_before, "converted by 1.0.0")] {
        let status = |place: &str, kind: &str, who: &str| {
            let line = if who.is_empty() { String::new() } else { format!("Authorization: {who}\r\n") };
            parts(&server.send(&format!("GET / HTTP/1.1\r\nHost: {place}.{kind}.test\r\nConnection: close\r\n{line}\r\n"))).0
        };
        for (stranger, named, kind, _) in &far {
            let right = if *kind == "token" { format!("Bearer {}", token(&SECRET, CLAIMS)) } else { right.clone() };
            let seen = [status("far", kind, ""), status("near", kind, ""), status("far", kind, &right), status("near", kind, &right)];
            assert_eq!(seen, [*stranger, *named, 200, 200], "{kind}, {how}");
        }
    }
    fs::remove_file(users).unwrap();
}

#[test]
fn a_page_in_the_cache_is_only_for_those_who_come_in() {
    let house = Origin::new(|head, _, stream| {
        let who = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("authorization: ").map(str::to_owned));
        let scope = if target(head) == "/shared" { "public, " } else { "" };
        reply(stream, 200, &format!("Cache-Control: {scope}max-age=60\r\n"), who.unwrap_or_default().as_bytes());
    });
    let (users, at) = (file("cache"), house.address);
    let server = Server::with(
        &format!(
            "events {{}}\nhttp {{\nproxy_cache_path pages keys_zone=pages:1m;\nserver {{\nlisten 127.0.0.1:0;\nauth_basic \"Staff\";\n\
             auth_basic_user_file {};\nlocation / {{ proxy_pass http://{at}; proxy_cache pages; }}\n}}\n}}\n",
            users.display()
        ),
        &[],
    );
    let [alice, bob] = ["alice:secret", "bob:bobs"].map(|who| (200, basic(who).to_ascii_lowercase()));
    for _ in 0..2 {
        assert_eq!(get(&server, "/own", "alice:secret"), alice);
        assert_eq!(get(&server, "/own", "bob:bobs"), bob, "this is the page of alice");
        assert_eq!(get(&server, "/own", "").0, 401);
    }
    // The application says that everybody who may come in gets the same page.
    assert_eq!((get(&server, "/shared", "alice:secret"), get(&server, "/shared", "bob:bobs")), (alice.clone(), alice));
    assert_eq!((get(&server, "/shared", "").0, get(&server, "/shared", "bob:wrong").0), (401, 401));
    assert_eq!(house.count("/shared"), 1);
    fs::remove_file(users).unwrap();
}

#[test]
fn the_check_of_a_configuration_names_the_lines_that_let_nobody_in() {
    let server = site(USERS);
    let check = |users: &str| {
        let text = format!("example.org {{\nlisten 127.0.0.1:0\nlogin ./{users} \"Staff\"\nrespond 200 in\n}}\n");
        fs::write(server.folder.join("check.conf"), text).unwrap();
        let folder = server.folder.to_str().unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["-t", "-p", folder, "-c", "check.conf"]).output().unwrap();
        (out.status.success(), String::from_utf8([out.stdout, out.stderr].concat()).unwrap())
    };
    let (is_fine, text) = check("users");
    let line = "users:4: nobody gets in with this line, because jetgate does not know this kind of hash. Make a new one with: htpasswd -B ";
    assert!(is_fine && text.contains(line) && text.contains("\"carol\"") && !text.contains("bob"), "{text}");
    let (is_fine, text) = check("nowhere");
    assert!(is_fine && text.contains("nowhere: nobody gets in with a password of this file") && text.contains("htpasswd -B -c"), "{text}");
}

/// What a visitor gets who has sent `who`: the status, whether they are asked for a password, and the text.
fn shown(server: &Server, target: &str, who: &str) -> (u16, bool, String) {
    let line = if who.is_empty() { String::new() } else { format!("Authorization: {}\r\n", basic(who)) };
    let answer = ask(server, target, &line);
    let (status, body) = parts(answer.as_bytes());
    let text = String::from_utf8(body).unwrap();
    // The page of the server itself has words of its own.
    let text = if text.contains("in:") { text } else { String::new() };
    (status, answer.contains("\r\nwww-authenticate: "), text)
}

#[test]
fn the_page_for_an_error_keeps_the_login_of_its_own_block() {
    let house = Origin::new(|head, _, stream| reply(stream, 200, "", format!("in: {}", target(head)).as_bytes()));
    let files = [
        ("users", USERS),
        ("others", "carol:{PLAIN}carols\n"),
        ("www/members/lost.html", "in: the members"),
        ("www/please.html", "in: please"),
        ("www/lost.html", "in: lost"),
        ("www/secret/a.html", "in: secret"),
    ];
    let site = |lines: &str| {
        let lines = lines.replace("HOUSE", &house.address.to_string());
        Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &files)
    };
    let text = |text: &str| text.to_owned();

    // A page of a block with a login is for those who have one, whatever has led there.
    for way in ["errors 404 /members/lost.html", "errors 404 /members/{path}", "errors 404 as page /members/lost.html"] {
        let server = site(&format!("files www\n{way}\n/members/* login ./users"));
        let path = if way.contains("{path}") { "/lost.html" } else { "/nothing" };
        let status = if way.contains("as page") { 200 } else { 404 };
        if way.contains("{path}") {
            fs::remove_file(server.folder.join("www/lost.html")).unwrap();
        }
        assert_eq!(shown(&server, path, ""), (401, true, text("")), "{way}");
        assert_eq!(shown(&server, path, "bob:wrong"), (401, true, text("")), "{way}");
        assert_eq!(shown(&server, path, "bob:bobs"), (status, false, text("in: the members")), "{way}");
    }
    // The same with an application, and with a block that has only a name.
    for (page, block) in [("/inner/a", "/inner/*"), ("@inner", "@inner")] {
        let server = site(&format!("files www\nerrors 404 {page}\n{block} {{\nlogin ./users\napp HOUSE\n}}"));
        let inner = if page == "@inner" { "in: /nothing" } else { "in: /inner/a" };
        assert_eq!(shown(&server, "/nothing", ""), (401, true, text("")), "{page}");
        assert_eq!(shown(&server, "/nothing", "bob:bobs"), (404, false, text(inner)), "{page}");
    }

    // Whoever is refused by a login gets the page for that, and other errors have their page as well.
    let server = site("login ./users\nfiles www\nerrors 401 /please.html\nerrors 404 /lost.html");
    assert_eq!(shown(&server, "/lost.html", ""), (401, true, text("in: please")));
    assert_eq!(shown(&server, "/nothing", "bob:bobs"), (404, false, text("in: lost")));
    // Another login on the way to the page asks for itself.
    let server = site("login ./users\nfiles www\nerrors 401 /secret/a.html\n/secret/* login ./others");
    assert_eq!(shown(&server, "/lost.html", ""), (401, true, text("")));
    assert_eq!(shown(&server, "/lost.html", "bob:bobs"), (200, false, text("in: lost")));
    assert_eq!(shown(&server, "/lost.html", "carol:carols"), (401, true, text("in: secret")));

    // Some errors come before anybody is asked. The file that the line names is for everybody then, and nothing else.
    let lines = "login ./users\napp HOUSE\n/lost.html files www\n/sub/* files www/{query.folder}\n@app app HOUSE\n/shut/* {\ndeny all\nerrors 403 PAGE\n}";
    for (page, stranger, bob) in [
        ("/lost.html", "in: lost", "in: lost"),
        ("/sub/{query.page}", "", "in: secret"),
        ("/any", "", "in: /any?folder=secret&page=a.html"),
        ("@app", "", "in: /shut/a?folder=secret&page=a.html"),
    ] {
        let server = site(&lines.replace("PAGE", page));
        let target = "/shut/a?folder=secret&page=a.html";
        assert_eq!(shown(&server, target, ""), (403, false, text(stranger)), "{page}");
        assert_eq!(shown(&server, target, "bob:wrong"), (403, false, text(stranger)), "{page}");
        assert_eq!(shown(&server, target, "bob:bobs"), (403, false, text(bob)), "{page}");
    }

    // One of several rules is enough, also for the page.
    let any = "need any\nallow 192.0.2.0/24\nlogin ./users\nfiles www\nerrors 401 /please.html\nerrors 404 /lost.html";
    let server = site(any);
    assert_eq!(shown(&server, "/lost.html", ""), (401, true, text("in: please")));
    assert_eq!(shown(&server, "/nothing", "bob:bobs"), (404, false, text("in: lost")));
    assert_eq!(shown(&server, "/nothing", ""), (401, true, text("in: please")));
}

#[test]
fn a_path_to_a_login_is_no_way_around_its_limit() {
    for key in ["client", "{user}"] {
        let lines = format!("files www\n/door/* try {{path}} /staff/a.txt\n/staff/* {{\nlogin ./users\nlimit 1/h per {key} burst 0\n}}");
        let config = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n");
        let server = Server::with(&config, &[("users", USERS), ("www/staff/a.txt", "in: staff")]);
        if key == "client" {
            // One guess an hour, and the right password helps no more than a wrong one.
            assert_eq!(shown(&server, "/door/a", "bob:wrong").0, 401);
        } else {
            assert_eq!(shown(&server, "/door/a", "bob:wrong").0, 401);
            assert_eq!(shown(&server, "/door/a", "bob:bobs"), (200, false, "in: staff".to_owned()));
        }
        assert_eq!(shown(&server, "/door/a", "bob:bobs"), (429, false, String::new()), "{key}");
    }
}

#[test]
fn the_page_for_an_error_is_no_way_around_the_limit_for_passwords() {
    let page = "/late/* {\nlogin ./users\nrespond 200 \"in: late\"\n}";
    let lines = format!("limit 1/h per client burst 0\nlogin ./users\nrespond 200 \"in: all\"\nerrors 429 /late/a\n{page}");
    let server = Server::with(&format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}\n"), &[("users", SLOW)]);
    assert_eq!(shown(&server, "/", "alice:wrong"), (401, true, String::new()));
    let start = Instant::now();
    for password in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "secret", "secret"] {
        assert_eq!(shown(&server, "/", &format!("alice:{password}")), (429, false, String::new()), "{password}");
    }
    assert!(start.elapsed() < Duration::from_secs(1), "the passwords were checked all the same: {:?}", start.elapsed());
}
