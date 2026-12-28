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
    time::{Duration, Instant},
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

    /// Asks until the answer has this status, for two seconds at most. Until then, nobody may hear anything but "later".
    fn wait(&self, server: &Server, number: u8, status: u16) -> String {
        let end = Instant::now() + Duration::from_secs(2);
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
    let is_kept = |file: fs::DirEntry| fs::read_to_string(file.path()).is_ok_and(|text| text.contains(r#""kid":"2""#));
    let end = Instant::now() + Duration::from_secs(10);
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
