//! Checks who comes in with a JSON Web Token, and what becomes of its claims.
mod common;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use common::{
    bearer::*,
    origin::{Origin, reply, target},
    *,
};
use std::{
    fs,
    io::{BufReader, Write},
    net::Shutdown,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// When a token ends that is good for long.
const FAR: u64 = 99_999_999_999;

fn with(secret: &[u8; 32], claims: &str) -> String {
    format!("Authorization: Bearer {}\r\n", token(secret, claims))
}

/// An issuer of our own. Each of its keys has a number, which is its name too.
struct Accounts {
    origin: Origin,
    /// The keys that it publishes. As long as the list is empty, everybody waits for an answer. Without a list, it hangs up.
    keys: Arc<Mutex<Option<Vec<u8>>>>,
}

fn key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[number; 32]).unwrap()
}

impl Accounts {
    fn new(keys: &[u8]) -> Self {
        let keys = Arc::new(Mutex::new(Some(keys.to_vec())));
        let all = keys.clone();
        let origin = Origin::new(move |head, _, stream| {
            let keys = loop {
                match &*all.lock().unwrap() {
                    Some(keys) if keys.is_empty() => {}
                    keys => break keys.clone(),
                }
                thread::sleep(Duration::from_millis(5));
            };
            let Some(keys) = keys else { return drop(stream.shutdown(Shutdown::Both)) };
            let host = head.lines().find_map(|line| line.strip_prefix("Host: ")).unwrap();
            let keys = keys.iter().map(|&number| {
                let public = base64url(key(number).public_key().as_ref());
                format!(r#"{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"{number}","x":"{public}"}}"#)
            });
            let text = match target(head) {
                "/keys" => format!(r#"{{"keys":[{}]}}"#, keys.collect::<Vec<_>>().join(",")),
                _ => format!(r#"{{"issuer":"http://{host}","jwks_uri":"http://{host}/keys"}}"#),
            };
            reply(stream, 200, "", text.as_bytes());
        });
        Self { origin, keys }
    }

    fn publish(&self, keys: Option<&[u8]>) {
        *self.keys.lock().unwrap() = keys.map(<[u8]>::to_vec);
    }

    fn server(&self) -> Server {
        let lines = format!("listen 127.0.0.1:0\nrules off\ntoken http://{}\nrespond 200 in", self.origin.address);
        Server::with(&format!("example.org {{\n{lines}\n}}\n"), &[])
    }

    /// What somebody gets whose token has this key and ends then.
    fn ask(&self, server: &Server, number: u8, end: u64) -> String {
        let claims = format!(r#"{{"iss":"http://{}","sub":"alice","exp":{end}}}"#, self.origin.address);
        let text = [format!(r#"{{"alg":"EdDSA","kid":"{number}"}}"#), claims].map(|part| base64url(part.as_bytes())).join(".");
        let seal = base64url(key(number).sign(text.as_bytes()).as_ref());
        ask(server, "/", &format!("Authorization: Bearer {text}.{seal}\r\n"))
    }

    /// Asks until the answer has this status, for as long as a busy machine may need. Until then, nobody may hear anything but "later".
    fn wait(&self, server: &Server, number: u8, status: u16) -> String {
        let end = Instant::now() + PATIENCE;
        loop {
            let answer = self.ask(server, number, FAR);
            if parts(answer.as_bytes()).0 == status {
                return answer;
            }
            assert!(answer.starts_with("HTTP/1.1 503 ") && Instant::now() < end, "{answer}");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn the_keys_of_an_issuer_are_there_at_all_times() {
    let accounts = Accounts::new(&[]);
    let mut server = accounts.server();
    has(&accounts.ask(&server, 1, FAR), &["HTTP/1.1 503 ", "retry-after: 5\r\n"]);
    accounts.publish(Some(&[1]));
    has(&accounts.wait(&server, 1, 200), &["\r\n\r\nin"]);
    // The issuer goes over to another key, and nobody is sent away because of that.
    accounts.publish(Some(&[1, 2]));
    has(&accounts.ask(&server, 2, FAR), &["HTTP/1.1 503 ", "retry-after: 1\r\n"]);
    accounts.wait(&server, 2, 200);
    let both = |server: &Server| [1, 2].iter().for_each(|&number| has(&accounts.ask(server, number, FAR), &["HTTP/1.1 200 "]));
    both(&server);
    // It is gone when the server starts again.
    let folder = server.folder.join("state/issuers");
    // While it is written, it has another name.
    let is_whole = |file: &fs::DirEntry| file.path().extension().is_some_and(|kind| kind == "json");
    let is_kept = |file: fs::DirEntry| is_whole(&file) && fs::read_to_string(file.path()).is_ok_and(|text| text.contains(r#""kid":"2""#));
    let end = Instant::now() + PATIENCE;
    while !fs::read_dir(&folder).is_ok_and(|mut files| files.any(|file| is_kept(file.unwrap()))) {
        assert!(Instant::now() < end, "nothing is kept in {}", folder.display());
        thread::sleep(Duration::from_millis(10));
    }
    accounts.publish(None);
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    both(&server);
    has(&accounts.ask(&server, 3, FAR), &["HTTP/1.1 503 "]);
    // A reload goes on with what is in memory.
    fs::remove_dir_all(&folder).unwrap();
    let (is_good, said) = server.say("reload");
    assert!(is_good, "{said}");
    both(&server);
}

#[test]
fn an_issuer_is_asked_once_for_a_key_that_it_does_not_have() {
    let accounts = Accounts::new(&[1]);
    let server = accounts.server();
    accounts.wait(&server, 1, 200);
    has(&accounts.ask(&server, 9, FAR), &["HTTP/1.1 503 ", "retry-after: 1\r\n"]);
    has(&accounts.wait(&server, 9, 401), &["a key that is not in the key set"]);
    // Somebody makes up one name after the other. The issuer hears of the next one later.
    has(&accounts.ask(&server, 8, FAR), &["HTTP/1.1 503 ", "retry-after: 1\r\n"]);
    has(&accounts.ask(&server, 9, FAR), &["HTTP/1.1 401 "]);
    // It is not asked for the key of a token that has ended.
    has(&accounts.ask(&server, 7, 1), &["HTTP/1.1 401 ", "The token has ended"]);
    assert_eq!(accounts.origin.count("/keys"), 2);
}

#[test]
fn only_a_good_token_lets_in() {
    let house = house();
    let site = format!("example.org {{\nlisten 127.0.0.1:0\n{}}}\n", lines(&house.address.to_string()));
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    check_tokens(&house, &mut |target, fields| {
        let answer = ask(&server, target, &fields.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect::<String>());
        let how = answer.split("\r\n").find_map(|line| line.strip_prefix("www-authenticate: ")).unwrap_or_default().to_owned();
        (parts(answer.as_bytes()).0, how)
    });
}

#[test]
fn new_keys_count_from_the_next_request_on() {
    let server = Server::with(
        "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken keys.json\nrespond 200 in\n}\n",
        &[("keys.json", &keys(&SECRET))],
    );
    let mut stream = BufReader::new(server.connect());
    let mut get = |secret| {
        let text = format!("GET /a HTTP/1.1\r\nHost: example.org\r\n{}\r\n", with(secret, CLAIMS));
        stream.get_mut().write_all(text.as_bytes()).unwrap();
        next_answer(&mut stream).0
    };
    assert_eq!((get(&SECRET), get(&OTHER)), (200, 401));
    put_keys(&server, &keys(&OTHER));
    let (is_good, said) = server.say("reload");
    assert!(is_good, "{said}");
    assert_eq!((get(&SECRET), get(&OTHER)), (401, 200));
    // With a broken file, everything stays as it was.
    put_keys(&server, "{}");
    let (is_good, said) = server.say("reload");
    assert!(!is_good && said.contains("keys.json"), "{said}");
    assert_eq!(get(&OTHER), 200);
}

#[test]
fn nobody_comes_in_before_the_issuer_has_given_its_keys() {
    let site = "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken https://127.0.0.1:9\nrespond 200 in
        /set/* token http://127.0.0.1:9 {\nkeys http://127.0.0.1:9/set\nneed role admin\n}\n/open/* token off\n}\n";
    let server = Server::with(site, &[]);
    for (target, fields) in [("/", String::new()), ("/", with(&SECRET, CLAIMS)), ("/set/a", with(&SECRET, CLAIMS))] {
        let answer = ask(&server, target, &fields);
        has(&answer, &["HTTP/1.1 503 ", "retry-after: 5\r\n"]);
        assert!(!answer.contains("www-authenticate") && !answer.ends_with("\r\n\r\nin"), "{answer}");
    }
    has(&ask(&server, "/open/a", ""), &["HTTP/1.1 200 ", "\r\n\r\nin"]);
}

#[test]
fn claims_are_values_like_others() {
    let site = "example.org {\nlisten 127.0.0.1:0\nrules off\ntoken keys.json { without-end }\nheader X-Who {token.sub}
        if {token.role} is chief {\nrespond 200 welcome\n}\nrespond 200 in
        /few/* limit 1/m per {token.sub}\n/any/* {\nneed any\nallow 192.0.2.1\n}\n}\n";
    let server = Server::with(site, &[("keys.json", &keys(&SECRET))]);
    let get = |target: &str, claims: &str| ask(&server, target, &with(&SECRET, claims));
    has(&get("/", r#"{"sub":"bob","role":"chief"}"#), &["HTTP/1.1 200 ", "X-Who: bob\r\n", "\r\n\r\nwelcome"]);
    // A name is no way to a header line of its own.
    let answer = get("/", r#"{"sub":"a\r\nX-Admin: 1","role":5}"#);
    has(&answer, &["HTTP/1.1 200 ", "X-Who: a  X-Admin: 1\r\n", "\r\n\r\nin"]);
    for (name, status) in [("bob", 200), ("bob", 200), ("bob", 429), ("eve", 200)] {
        assert_eq!(parts(get("/few/a", &format!(r#"{{"sub":"{name}"}}"#)).as_bytes()).0, status, "{name}");
    }
    has(&get("/any/a", r#"{"sub":"bob"}"#), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/any/a", ""), &["HTTP/1.1 401 ", "www-authenticate: Bearer\r\n"]);
}

#[test]
fn pages_are_kept_only_for_each_visitor() {
    let house = house();
    let site = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\ntoken keys.json {{ from cookie session }}\ncache 1m\nheader X-Cache {{cache}}
        app {}\n/own/* cache-key {{uri}}{{token.sub}}\n}}\n",
        house.address
    );
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    let is_kept = |target: &str, name: &str| {
        let answer = ask(&server, target, &format!("Cookie: session={}\r\n", token(&SECRET, &CLAIMS.replace("alice", name))));
        has(&answer, &["HTTP/1.1 200 "]);
        answer.contains("X-Cache: HIT\r\n")
    };
    assert_eq!([is_kept("/a", "alice"), is_kept("/a", "alice"), is_kept("/a", "bob")], [false; 3]);
    assert_eq!([is_kept("/own/a", "alice"), is_kept("/own/a", "alice"), is_kept("/own/a", "bob")], [false, true, false]);
    has(&ask(&server, "/own/a", ""), &["HTTP/1.1 401 "]);
    // The application could read the second cookie, which nobody has checked.
    let [good, bad] = [&SECRET, &OTHER].map(|secret| token(secret, CLAIMS));
    has(&ask(&server, "/a", &format!("Cookie: session={good}; session={good}\r\n")), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/a", &format!("Cookie: session={good}; session={bad}\r\n")), &["HTTP/1.1 400 ", "more than one token"]);
}

/// Applications do not agree on where a name ends and which letters are the same.
#[test]
fn a_second_token_under_a_name_that_an_application_reads_as_the_same_is_refused() {
    let app = Origin::new(|head, _, stream| reply(stream, 200, "", head.as_bytes()));
    let app = app.address;
    let site = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\n/cookie token keys.json {{ from cookie access_token }}\n/query token keys.json {{ from {{query.access_token}} }}
        app {app}\n}}\n"
    );
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    let (good, other) = (token(&SECRET, CLAIMS), token(&OTHER, CLAIMS));
    let encoded = other.replace('.', "%2E");
    let cookie = |line: &str| ask(&server, "/cookie", &format!("Cookie: {line}\r\n"));
    let query = |text: &str| ask(&server, &format!("/query?{text}"), "");
    for name in [
        "access_token ",
        "access_token\t",
        "access.token",
        "access token",
        "Access_Token",
        "access_token[0]",
        "access[token",
        "%61ccess_token",
    ] {
        for value in [&other, &encoded] {
            for line in [format!("{name}={value}; access_token={good}"), format!("a=b; access_token={good};{name}={value}")] {
                has(&cookie(&line), &["HTTP/1.1 400 ", "more than one token"]);
            }
        }
    }
    has(&cookie(&format!("a=b,access_token={other}; access_token={good}")), &["HTTP/1.1 400 "]);
    for name in
        ["access.token", "access+token", "access%20token", "+access_token", "ACCESS_TOKEN", "access_token%5B%5D", "access_token%00a"]
    {
        for value in [&other, &encoded] {
            for text in [format!("{name}={value}&access_token={good}"), format!("access_token={good}&{name}={value}")] {
                has(&query(&text), &["HTTP/1.1 400 ", "more than one token"]);
            }
        }
    }
    has(&query(&format!("a=b;access_token={other}&access_token={good}")), &["HTTP/1.1 400 "]);
    // The same one twice, a cookie that is no token and other names are as good as before. A blank does not hide the only one.
    for line in [
        format!("access.token={good}; access_token={good}"),
        format!("Access_Token=dark.mode; access_token={good}"),
        format!("access_token2={other}; my_access_token={other}; access_token={good}"),
        format!("access_token ={good}"),
    ] {
        has(&cookie(&line), &["HTTP/1.1 200 "]);
    }
    has(&query(&format!("access={other}&token={other}&access_token={good}")), &["HTTP/1.1 200 "]);
    has(&cookie(&format!("access.token={good}")), &["HTTP/1.1 401 "]);
}

/// What nginx's documentation shows, with keys from an issuer and from a file.
#[test]
fn the_lines_of_nginx_about_tokens_count() {
    let accounts = Accounts::new(&[1]);
    let app = Origin::new(|head, _, stream| reply(stream, 200, "", head.as_bytes()));
    let site = r#"events {}
http {
map $jwt_claim_aud $is_ours { shop 1; }
auth_jwt_claim_set $job info "job title";
auth_jwt_claim_set $roles https://example.org/roles;
server {
    listen 127.0.0.1:0;
    server_name example.org;
    auth_jwt "closed site";
    auth_jwt_key_file keys.json;
    proxy_set_header X-User $jwt_claim_sub;
    proxy_set_header X-Job $job;
    proxy_set_header X-Roles $roles;
    proxy_set_header X-Kind $jwt_header_alg;
    location / { auth_jwt_key_request /jwks; proxy_pass http://APP; }
    location = /jwks { internal; proxy_pass http://ISSUER/keys; }
    location /file/ { proxy_pass http://APP; }
    location /late/ { auth_jwt_leeway 1m; proxy_pass http://APP; }
    location /ours/ { auth_jwt_require $is_ours; proxy_pass http://APP; }
    location /chief/ { auth_jwt_require $is_ours $jwt_claim_chief error=403; proxy_pass http://APP; }
    location /query/ { auth_jwt "closed site" token=$arg_token; proxy_pass http://APP; }
    location /open/ { auth_jwt off; proxy_pass http://APP; }
}
}
"#;
    let site = site.replace("APP", &app.address.to_string()).replace("ISSUER", &accounts.origin.address.to_string());
    let server = Server::with(&site, &[("keys.json", &keys(&SECRET))]);
    let end = Instant::now() + PATIENCE;
    while accounts.ask(&server, 1, FAR).starts_with("HTTP/1.1 503 ") && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    has(&accounts.ask(&server, 1, FAR), &["HTTP/1.1 200 ", "X-User: alice\r\n", "X-Kind: EdDSA\r\n"]);

    let get = |target: &str, claims: &str| ask(&server, target, &with(&SECRET, claims));
    let closed = "www-authenticate: Bearer realm=\"closed site\"";
    let wrong = format!("{closed}, error=\"invalid_token\"");
    has(&ask(&server, "/file/a", ""), &["HTTP/1.1 401 ", &format!("{closed}\r\n")]);
    has(&ask(&server, "/file/a", &with(&[9; 32], r#"{"sub":"bob"}"#)), &["HTTP/1.1 401 ", &wrong]);
    // A token without an end is good. One that has just ended is not, unless the clocks may differ.
    let answer = get("/file/a", r#"{"sub":"bob","info":{"job title":"night guard"},"https://example.org/roles":["a","b"]}"#);
    has(&answer, &["HTTP/1.1 200 ", "X-User: bob\r\n", "X-Job: night guard\r\n", "X-Roles: a,b\r\n", "X-Kind: HS256\r\n"]);
    let ended = format!(r#"{{"exp":{}}}"#, SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - 10);
    has(&get("/file/a", &ended), &["HTTP/1.1 401 ", &wrong]);
    has(&get("/late/a", &ended), &["HTTP/1.1 200 "]);

    has(&get("/ours/a", r#"{"aud":"other"}"#), &["HTTP/1.1 401 ", &wrong]);
    has(&get("/ours/a", r#"{"aud":"shop"}"#), &["HTTP/1.1 200 "]);
    has(&get("/chief/a", r#"{"aud":"shop"}"#), &["HTTP/1.1 403 ", &format!("{closed}, error=\"insufficient_scope\"\r\n")]);
    has(&get("/chief/a", r#"{"aud":"shop","chief":true}"#), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/open/a", ""), &["HTTP/1.1 200 "]);

    // The application could read another token than the one that was checked.
    let (good, bad) = (token(&SECRET, r#"{"sub":"bob"}"#), token(&[9; 32], r#"{"sub":"eve"}"#));
    has(&ask(&server, &format!("/query/a?token={good}"), ""), &["HTTP/1.1 200 ", "X-User: bob\r\n"]);
    for name in ["token", "%74oken"] {
        has(&ask(&server, &format!("/query/a?token={good}&{name}={bad}"), ""), &["HTTP/1.1 400 "]);
    }
}
