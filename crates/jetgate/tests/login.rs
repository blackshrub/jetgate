//! Checks who comes in with a name and a password.
mod common;

use common::{
    bearer::house,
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
