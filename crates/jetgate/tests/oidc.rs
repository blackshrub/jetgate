//! A page behind `login with` is closed for everybody who has not signed in, whatever a request brings along.
mod common;

use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{Ed25519KeyPair, KeyPair},
};
use common::{
    bearer::base64url,
    origin::{Origin, reply, target},
    *,
};
use signin::{Attempt, Purpose, Seal, Session};
use std::{
    env, fs,
    path::PathBuf,
    process::{self, Command},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FAR: u64 = 99_999_999_999;
const HOST: &str = "example.org";
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef\n";
const BROWSER: &str = "Sec-Fetch-Mode: navigate\r\n";

/// What the provider knows about a code: who may bring it, and what the token says then.
struct Grant {
    code: String,
    challenge: String,
    back: String,
    claims: String,
}

/// A provider that is the application as well: there it answers with the request that it got.
struct House {
    origin: Origin,
    folder: PathBuf,
    answers: Arc<AtomicBool>,
    /// Whoever asks for a token waits for ever.
    is_silent: Arc<AtomicBool>,
    /// Its description names a place to sign out.
    signs_out: Arc<AtomicBool>,
    /// The key that signs its tokens.
    key: Arc<AtomicU8>,
    grants: Arc<Mutex<Vec<Grant>>>,
}

impl Drop for House {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

impl House {
    fn new(name: &str) -> Self {
        let answers = Arc::new(AtomicBool::new(true));
        let may = answers.clone();
        let signs_out = Arc::<AtomicBool>::default();
        let has_way_out = signs_out.clone();
        let (is_silent, key, grants) = (Arc::<AtomicBool>::default(), Arc::new(AtomicU8::new(1)), Arc::<Mutex<Vec<Grant>>>::default());
        let (silent, signs, open) = (is_silent.clone(), key.clone(), grants.clone());
        let seen: Arc<OnceLock<Arc<Mutex<Vec<String>>>>> = Arc::default();
        let all = seen.clone();
        let origin = Origin::new(move |head, _, stream| {
            let host = head.lines().find_map(|line| line.strip_prefix("Host: ")).unwrap_or_default();
            let text = match target(head) {
                "/.well-known/openid-configuration" => {
                    while !may.load(SeqCst) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    let mut places = vec!["authorization_endpoint", "token_endpoint", "jwks_uri"];
                    places.extend(has_way_out.load(SeqCst).then_some("end_session_endpoint"));
                    let places: Vec<_> = places.iter().map(|name| format!(r#""{name}":"http://{host}/{name}""#)).collect();
                    format!(r#"{{"issuer":"http://{host}",{}}}"#, places.join(","))
                }
                "/jwks_uri" => keys(signs.load(SeqCst)),
                "/token_endpoint" => {
                    while silent.load(SeqCst) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    let is_ours = |request: &&String| target(request) == "/token_endpoint";
                    let request = all.get().unwrap().lock().unwrap().iter().rfind(is_ours).unwrap().clone();
                    let (status, text) = token_for(&request, &open, signs.load(SeqCst));
                    return reply(stream, status, "", text.as_bytes());
                }
                _ => head.to_owned(),
            };
            reply(stream, 200, "", text.as_bytes());
        });
        seen.set(origin.seen.clone()).unwrap();
        let folder = env::temp_dir().join(format!("jetgate-oidc-{name}-{}", process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("secret"), "very secret\n").unwrap();
        fs::write(folder.join("key"), KEY).unwrap();
        Self { origin, folder, answers, is_silent, signs_out, key, grants }
    }

    fn address(&self) -> String {
        self.origin.address.to_string()
    }

    /// A server with the key of the tests.
    fn server(&self, more: &str) -> Server {
        let key = self.folder.join("key");
        self.server_of(&self.address(), &format!("key file {}\n{more}", key.display()))
    }

    fn server_of(&self, provider: &str, more: &str) -> Server {
        let secret = self.folder.join("secret");
        let login = format!("login with http://{provider} {{\nclient shop\nsecret file {}\n{more}\n}}", secret.display());
        let rest = format!("app {}\napp-header remote-user {{login.email}}\n/open {{\nlogin off\n}}", self.address());
        let kept = "/kept/* {\ncache 1m\n}\n/each/* {\ncache 1m\ncache-key \"{path} {login.sub}\"\n}\n\
                    /address/* {\ncache 1m\ncache-key \"{path} {login.email}\"\n}\n/group {\napp shop\n}";
        let group = format!("group shop {{\n{}\nsticky shop-server\n}}\n", self.address());
        Server::with(&format!("{HOST} {{\nlisten 127.0.0.1:0\nrules off\n{login}\n{rest}\n{kept}\n}}\n{group}"), &[])
    }

    /// Asks for a page, and signs in at the provider as Anna. Returns the address that leads back, and the cookie of the attempt.
    fn sign_in(&self, server: &Server, page: &str, change: impl Fn(String) -> String) -> (String, String) {
        let answer = ask(server, page, BROWSER);
        let [state, nonce, challenge, back] =
            ["state", "nonce", "code_challenge", "redirect_uri"].map(|name| field(&answer, name).to_owned());
        let claims = format!(
            r#"{{"iss":"http://{}","aud":"shop","sub":"17","email":"anna@example.com","nonce":"{nonce}","iat":{},"exp":{}}}"#,
            self.address(),
            now(),
            now() + 300
        );
        let code = format!("a%2F{state}");
        self.grants.lock().unwrap().push(Grant { code: code.clone(), challenge, back, claims: change(claims) });
        let cookie = line(&answer, "set-cookie").split(';').next().unwrap().to_owned();
        (format!("/.jetgate/login?code={code}&state={state}"), cookie)
    }

    fn cookie(&self, session: &Session) -> String {
        cookie(KEY, &realm(HOST, &self.address(), "shop"), session)
    }
}

/// A key of the provider, made for these tests.
fn signer(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[number; 32]).unwrap()
}

fn keys(number: u8) -> String {
    let public = base64url(signer(number).public_key().as_ref());
    format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"{number}","x":"{public}"}}]}}"#)
}

/// The line of a client that shows its secret.
fn basic(secret: &str) -> String {
    let mut text = base64url(format!("shop:{secret}").as_bytes()).replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    format!("Authorization: Basic {text}\r\n")
}

/// What the token endpoint answers. A code is good once, and only for the client and the browser that have asked for it.
fn token_for(request: &str, grants: &Mutex<Vec<Grant>>, key: u8) -> (u16, String) {
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    let fields: Vec<_> = body.split('&').filter_map(|pair| pair.split_once('=')).collect();
    let field = |name: &str| fields.iter().find(|(own, _)| *own == name).map(|(_, value)| (*value).to_owned()).unwrap_or_default();
    let mut grants = grants.lock().unwrap();
    let found = grants.iter().position(|grant| grant.code == field("code")).map(|at| grants.remove(at));
    let is_client = head.starts_with("POST ") && ["very%20secret", "very+secret"].iter().any(|secret| head.contains(&basic(secret)));
    let challenge = base64url(digest(&SHA256, field("code_verifier").as_bytes()).as_ref());
    let is_good = |grant: &Grant| {
        is_client && field("grant_type") == "authorization_code" && grant.challenge == challenge && grant.back == field("redirect_uri")
    };
    let Some(grant) = found.filter(is_good) else {
        return (400, r#"{"error":"invalid_grant","error_description":"<i>evil</i>"}"#.to_owned());
    };
    let text = [format!(r#"{{"alg":"EdDSA","kid":"{key}"}}"#), grant.claims].map(|part| base64url(part.as_bytes())).join(".");
    let seal = base64url(signer(key).sign(text.as_bytes()).as_ref());
    (200, format!(r#"{{"access_token":"1","token_type":"Bearer","id_token":"{text}.{seal}"}}"#))
}

/// A browser that the provider has sent back, with its cookies.
fn come_back(server: &Server, back: &str, cookies: &str) -> String {
    ask(server, back, &format!("{BROWSER}Cookie: {cookies}\r\n"))
}

/// What an answer has in it that takes the session away.
const NO_SESSION: &str = "__Host-jetgate=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax\r\n";

/// Asks to sign out. What a button sends has a body.
fn sign_out(server: &Server, method: &str, more: &str) -> String {
    let body = if method == "POST" { "a=b" } else { "" };
    let head = request("/.jetgate/logout", &format!("Content-Length: {}\r\nConnection: close\r\n{more}", body.len()));
    String::from_utf8_lossy(&server.send(&(head.replacen("GET", method, 1) + body))).into_owned()
}

/// The cookie of the session that an answer brings.
fn session_of(answer: &str) -> &str {
    let mut cookies = answer.lines().filter_map(|line| line.split_once(": ")?.1.split(';').next());
    cookies.find(|cookie| cookie.starts_with("__Host-jetgate=")).unwrap_or_else(|| panic!("no session in {answer}"))
}

/// What a cookie is made for.
fn realm(host: &str, provider: &str, client: &str) -> String {
    format!("{host}\nhttp://{provider}\n{client}")
}

fn seal(key: &[u8]) -> Seal {
    let mut short = [0; 32];
    short.copy_from_slice(digest(&SHA256, key.trim_ascii()).as_ref());
    Seal::new(&short)
}

/// The line of somebody who has signed in.
fn cookie(key: &[u8], realm: &str, session: &Session) -> String {
    let text = session.to_text().unwrap();
    format!("Cookie: __Host-jetgate={}\r\n", seal(key).seal(Purpose::Session, realm, text.as_bytes(), [7; 12]))
}

fn anna(until: u64) -> Session {
    Session { sub: "17".to_owned(), email: Some("anna@example.com".to_owned()), name: None, claims: Vec::new(), until }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// The value of a line in the head of an answer.
fn line<'a>(answer: &'a str, name: &str) -> &'a str {
    let mut lines = answer.lines().filter_map(|line| line.split_once(": "));
    lines.find(|(own, _)| own.eq_ignore_ascii_case(name)).unwrap_or_else(|| panic!("no {name} in {answer}")).1
}

/// A field of the address that a browser is sent to.
fn field<'a>(answer: &'a str, name: &str) -> &'a str {
    let mut fields = line(answer, "location").split(['?', '&']).filter_map(|field| field.split_once('='));
    fields.find(|(own, _)| *own == name).unwrap_or_else(|| panic!("no {name} in {answer}")).1
}

#[test]
fn a_browser_is_sent_to_the_provider() {
    let house = House::new("sent");
    let server = house.server("");
    for browser in [BROWSER, "Accept: text/html,application/xhtml+xml\r\n"] {
        let answer = ask(&server, "/orders?page=2", browser);
        has(&answer, &["HTTP/1.1 302 ", "cache-control: no-store\r\n"]);
        assert!(line(&answer, "location").starts_with(&format!("http://{}/authorization_endpoint?", house.address())), "{answer}");
        let back = format!("https%3A%2F%2F{HOST}%2F.jetgate%2Flogin");
        for (name, value) in
            [("response_type", "code"), ("client_id", "shop"), ("code_challenge_method", "S256"), ("redirect_uri", back.as_str())]
        {
            assert_eq!(field(&answer, name), value, "{name}");
        }
        assert!(field(&answer, "scope").contains("openid"), "{answer}");
        assert_eq!(field(&answer, "code_challenge").len(), 43);
        let (sealed, rules) = line(&answer, "set-cookie").split_once("; ").unwrap();
        assert_eq!(rules, "Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax");
        let sealed = sealed.strip_prefix(&format!("__Host-jetgate-login-{}=", &field(&answer, "state")[..8])).unwrap();
        let text = seal(KEY).open(Purpose::Attempt, &realm(HOST, &house.address(), "shop"), sealed.as_bytes()).unwrap();
        let attempt = Attempt::from_text(&text, now()).unwrap();
        assert_eq!((attempt.state.as_str(), attempt.nonce.as_str()), (field(&answer, "state"), field(&answer, "nonce")));
        assert_eq!(attempt.wanted, "/orders?page=2");
    }
}

#[test]
fn everything_else_hears_that_it_has_to_sign_in() {
    let house = House::new("else");
    let server = house.server("");
    let script = "Sec-Fetch-Mode: cors\r\nAccept: text/html\r\n";
    for (path, lines) in [("/", ""), ("/", script)] {
        let answer = ask(&server, path, lines);
        has(&answer, &["HTTP/1.1 401 ", "cache-control: no-store\r\n", "This page needs a login."]);
        assert!(!answer.to_ascii_lowercase().contains("set-cookie"), "{answer}");
    }
    has(&ask(&server, "/open", ""), &["HTTP/1.1 200 ", "GET /open "]);
}

#[test]
fn who_signs_in_gets_the_page_that_they_wanted() {
    let house = House::new("way");
    let server = house.server("");
    let (back, cookie) = house.sign_in(&server, "/orders?page=2", |claims| claims);
    let answer = come_back(&server, &back, &cookie);
    let gone = format!("{}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax\r\n", cookie.split('=').next().unwrap());
    has(&answer, &["HTTP/1.1 303 ", "cache-control: no-store\r\n", "referrer-policy: no-referrer\r\n", &gone]);
    assert_eq!(line(&answer, "location"), format!("https://{HOST}/orders?page=2"));
    let session = session_of(&answer);
    let rules = answer.split_once(session).unwrap().1.lines().next().unwrap();
    assert!(rules.starts_with("; Path=/; Max-Age=") && rules.ends_with("; Secure; HttpOnly; SameSite=Lax"), "{rules}");
    let page = ask(&server, "/orders?page=2", &format!("Cookie: {session}\r\n"));
    has(&page, &["HTTP/1.1 200 ", "GET /orders?page=2 "]);
    assert!(page.to_ascii_lowercase().contains("remote-user: anna@example.com\r\n"), "{page}");
    // Whoever goes back in the browser has signed in already.
    assert_eq!(line(&come_back(&server, &back, session), "location"), format!("https://{HOST}/"));
    // A code is good once, and the page says nothing of what the provider says.
    let again = come_back(&server, &back, &cookie);
    let link = format!("<a href=\"https://{HOST}/orders?page=2\">Try again</a>");
    has(&again, &["HTTP/1.1 502 ", "text/html", "The sign-in did not work", &link]);
    assert!(!again.contains("evil") && !again.contains("__Host-jetgate="), "{again}");
    assert!(server.logged("invalid_grant: <i>evil</i>"));
    let seen = house.origin.seen.lock().unwrap();
    assert!(!seen.iter().any(|head| head.contains("/.jetgate/login")), "{seen:?}");
}

#[test]
fn an_answer_that_does_not_fit_lets_nobody_in() {
    let house = House::new("fit");
    let server = house.server("");
    let closed = |back: &str, cookie: &str, all: &[&str]| {
        let answer = come_back(&server, back, cookie);
        has(&answer, all);
        has(&answer, &["cache-control: no-store\r\n", "Try again</a>"]);
        let is_open = ["__Host-jetgate=", "location:", "evil"].iter().any(|part| answer.contains(part));
        assert!(!is_open, "{answer}");
    };
    let (back, cookie) = house.sign_in(&server, "/a?b=1&c=2", |claims| claims);
    let (code, state) = back.split_once("&state=").unwrap();
    let old = Attempt::new(&[3; 96], "/", now() - 1);
    let sealed = seal(KEY).seal(Purpose::Attempt, &realm(HOST, &house.address(), "shop"), old.to_text().as_bytes(), [7; 12]);
    let old_cookie = format!("__Host-jetgate-login-{}={sealed}", &old.state[..8]);
    let strays = [
        (back.clone(), "theme=dark"),
        (format!("{code}&state=x{state}"), &cookie),
        (format!("{back}x"), &cookie),
        (format!("{back}&state=1"), &cookie),
        ("/.jetgate/login?code=1&state=%0d%0aevil".to_owned(), &cookie),
        (format!("{code}&state={}", old.state), &old_cookie),
    ];
    for (back, cookie) in &strays {
        closed(back, cookie, &["HTTP/1.1 400 ", "This sign-in is no longer open"]);
    }
    assert!(server.logged("without an open sign-in"));
    let denied = format!("/.jetgate/login?error=access_denied&error_description=%3Cb%3Eevil%0Aline&state={state}");
    let link = format!("<a href=\"https://{HOST}/a?b=1&amp;c=2\">Try again</a>");
    closed(&denied, &cookie, &["HTTP/1.1 403 ", "You are not signed in", &link]);
    assert!(server.logged("The provider says access_denied. <b>evil?line"));
    closed(&format!("{back}&iss=https%3A%2F%2Fevil.example"), &cookie, &["HTTP/1.1 502 ", "The sign-in did not work"]);
    let changes = [("\"shop\"", "\"other\""), ("\"nonce\":\"", "\"nonce\":\"x"), ("\"iss\":\"http://", "\"iss\":\"http://evil.")];
    for (from, to) in changes {
        let (back, cookie) = house.sign_in(&server, "/", |claims| claims.replace(from, to));
        closed(&back, &cookie, &["HTTP/1.1 502 ", "The sign-in did not work"]);
    }
}

#[test]
fn two_tabs_sign_in_at_once() {
    let house = House::new("tabs");
    let server = house.server("");
    // Behind `//` stands another site.
    let tabs = [("/one", "/one"), ("//evil.example/", "/")].map(|(page, end)| (end, house.sign_in(&server, page, |claims| claims)));
    let both = tabs.each_ref().map(|(_, (_, cookie))| cookie.as_str()).join("; ");
    for (end, (back, _)) in &tabs {
        assert_eq!(line(&come_back(&server, back, &both), "location"), format!("https://{HOST}{end}"));
    }
    // The cookies of many tabs would make a request too long.
    let many: Vec<_> = (0..7).map(|n| format!("__Host-jetgate-login-tab0000{n}")).collect();
    let answer = ask(&server, "/", &format!("{BROWSER}Cookie: {}=1\r\n", many.join("=1; ")));
    let gone = many.iter().map(|name| answer.contains(&format!("{name}=; Path=/; Max-Age=0;"))).collect::<Vec<_>>();
    assert_eq!(gone, [true, true, true, false, false, false, false], "{answer}");
}

#[test]
fn a_login_for_a_part_of_the_site_has_a_way_back() {
    let house = House::new("part");
    let (address, key, secret) = (house.address(), house.folder.join("key"), house.folder.join("secret"));
    let files = format!("secret file {}\nkey file {}", secret.display(), key.display());
    let login = format!("login with http://{address} {{\nclient shop\n{files}\nfor groups staff\n}}");
    let part = format!("/admin/* {{\n{login}\napp-header remote-user {{login.email}}\napp-header x-role {{login.role}}\n}}");
    let server = Server::with(&format!("{HOST} {{\nlisten 127.0.0.1:0\nrules off\napp {address}\n{part}\n}}\n"), &[]);
    let says = |more: &str| {
        let (back, cookie) = house.sign_in(&server, "/admin/", |claims| claims.replace("\"sub\"", &format!("{more}\"sub\"")));
        come_back(&server, &back, &cookie)
    };
    let answer = says(r#""groups":["guests","staff"],"role":"cook","#);
    let admin = ask(&server, "/admin/", &format!("Cookie: {}\r\nX-Role: owner\r\n", session_of(&answer))).to_ascii_lowercase();
    assert!(admin.contains("remote-user: anna@example.com\r\n") && admin.contains("x-role: cook\r\n"), "{admin}");
    assert!(!admin.contains("owner"), "{admin}");
    // Nobody chooses what stands in these headers, also where there is no login.
    let open = ask(&server, "/", "Remote-User: root\r\nX-Role: owner\r\nX-Other: yes\r\n").to_ascii_lowercase();
    assert!(open.contains("x-other: yes\r\n") && !open.contains("root") && !open.contains("owner"), "{open}");
    // Who has signed in and is not one of those that `for` names.
    let answer = says("");
    assert_eq!(line(&answer, "location"), format!("https://{HOST}/admin/"));
    let admin = ask(&server, "/admin/", &format!("{BROWSER}Cookie: {}\r\n", session_of(&answer)));
    has(&admin, &["HTTP/1.1 403 ", "not open to your account"]);
    let answer = says(&format!(r#""groups":["staff","{}"],"#, "x".repeat(3000)));
    has(&answer, &["HTTP/1.1 502 ", "more about you than this site can keep"]);
    assert!(!answer.contains("__Host-jetgate=") && server.logged("The longest claim is \"groups\""), "{answer}");
}

#[test]
fn a_site_in_the_words_of_nginx_signs_in() {
    let house = House::new("nginx");
    let (address, secret) = (house.address(), house.folder.join("secret"));
    let lines =
        format!("issuer http://{address}; client_id shop; secret file {}; scope openid email; logout_uri /logout;", secret.display());
    let place = format!("auth_oidc idp; proxy_set_header username $oidc_claim_sub; proxy_pass http://{address};");
    let site = format!("server {{\nlisten 127.0.0.1:0;\nserver_name {HOST};\nlocation / {{ {place} }}\n}}");
    let server = Server::with(&format!("events {{}}\nhttp {{\noidc_provider idp {{ {lines} }}\n{site}\n}}\n"), &[]);
    let (back, cookie) = house.sign_in(&server, "/page", |claims| claims);
    let answer = come_back(&server, &back.replace("/.jetgate/login", "/oidc_callback"), &cookie);
    assert_eq!(line(&answer, "location"), format!("https://{HOST}/page"));
    let page = ask(&server, "/page", &format!("Cookie: {}\r\nUsername: root\r\n", session_of(&answer))).to_ascii_lowercase();
    assert!(page.contains("username: 17\r\n") && !page.contains("root"), "{page}");
    let out = ask(&server, "/logout", BROWSER);
    assert!(out.starts_with("HTTP/1.1 302 ") && line(&out, "location").ends_with("/.jetgate/logout"), "{out}");
}

#[test]
fn a_provider_that_says_nothing_ends_in_a_page() {
    let house = House::new("silent");
    let server = house.server("");
    let (back, cookie) = house.sign_in(&server, "/orders", |claims| claims);
    house.is_silent.store(true, SeqCst);
    let start = Instant::now();
    let answer = come_back(&server, &back, &cookie);
    house.is_silent.store(false, SeqCst);
    has(&answer, &["HTTP/1.1 502 ", "The sign-in service does not answer", "/orders\">Try again</a>"]);
    assert!(start.elapsed() < Duration::from_secs(40), "{:?}", start.elapsed());
}

#[test]
fn a_new_key_of_the_provider_is_asked_for() {
    let house = House::new("turned");
    let server = house.server("");
    assert!(server.logged("The keys from"));
    let (back, cookie) = house.sign_in(&server, "/", |claims| claims);
    house.key.store(2, SeqCst);
    has(&come_back(&server, &back, &cookie), &["HTTP/1.1 303 "]);
}

#[test]
fn a_session_lets_in_and_its_cookie_stays_here() {
    let house = House::new("in");
    let server = house.server("");
    let cookie = house.cookie(&anna(FAR)).replace("Cookie: ", "Cookie: theme=dark; ").replace("\r\n", "; lang=de\r\n");
    let lines = format!("{cookie}Remote-User: root\r\n");
    let answer = ask(&server, "/", &lines);
    has(&answer, &["HTTP/1.1 200 ", "cache-control: private\r\n"]);
    let seen = answer.to_ascii_lowercase();
    assert!(seen.contains("remote-user: anna@example.com\r\n") && seen.contains("cookie: theme=dark; lang=de\r\n"), "{answer}");
    assert!(!seen.contains("__host-jetgate") && !seen.contains("root"), "{answer}");
    // An application beside the login does not get the cookie either.
    let open = ask(&server, "/open", &lines).to_ascii_lowercase();
    assert!(open.contains("theme=dark; lang=de") && !open.contains("__host-jetgate"), "{open}");
    // Nor does one of a group that has a cookie of its own.
    let chosen = line(&ask(&server, "/group", &lines), "set-cookie").split(';').next().unwrap().to_owned();
    assert!(chosen.starts_with("shop-server="), "{chosen}");
    let group = ask(&server, "/group", &lines.replace("theme=dark", &format!("{chosen}; theme=dark"))).to_ascii_lowercase();
    assert!(group.contains("cookie: theme=dark; lang=de\r\n") && !group.contains("__host-jetgate"), "{group}");
    // The server in front says that the visitor came over http.
    has(&ask(&server, "/", &format!("{lines}X-Forwarded-Proto: http\r\n")), &["HTTP/1.1 403 "]);
    assert!(server.logged("A session travels only over https"));
    has(&ask(&server, "/", &format!("{lines}X-Forwarded-Proto: https\r\n")), &["HTTP/1.1 200 "]);
}

#[test]
fn a_cache_never_hands_the_page_of_one_visitor_to_another() {
    let house = House::new("cache");
    let server = house.server("");
    let nameless = |sub: &str| Session { sub: sub.to_owned(), email: None, ..anna(FAR) };
    let (anna, bert, carl) = (house.cookie(&anna(FAR)), house.cookie(&nameless("18")), house.cookie(&nameless("19")));
    let get = |path: &str, cookie: &str, number: u8| ask(&server, path, &format!("{cookie}X-Number: {number}\r\n")).to_ascii_lowercase();
    // Nothing in this key says whose page it is, so none is kept.
    for (number, cookie) in [&anna, &bert, &anna].into_iter().enumerate() {
        let answer = get("/kept/1", cookie, u8::try_from(number).unwrap());
        has(&answer, &["http/1.1 200 ", &format!("x-number: {number}\r\n"), "cache-control: private\r\n"]);
        assert_eq!(answer.contains("anna@"), number != 1, "{answer}");
    }
    has(&get("/each/1", &anna, 1), &["x-number: 1\r\n", "anna@"]);
    let other = get("/each/1", &bert, 2);
    assert!(other.contains("x-number: 2\r\n") && !other.contains("anna@"), "{other}");
    has(&get("/each/1", &anna, 3), &["x-number: 1\r\n", "anna@", "cache-control: private\r\n"]);
    has(&get("/each/1", "", 4), &["http/1.1 401 "]);
    // Nobody shares a page with others because none of them has an address.
    has(&get("/address/1", &bert, 5), &["x-number: 5\r\n"]);
    has(&get("/address/1", &carl, 6), &["x-number: 6\r\n"]);
    has(&get("/address/1", &anna, 7), &["x-number: 7\r\n"]);
    has(&get("/address/1", &anna, 8), &["x-number: 7\r\n"]);
    let check = Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("check").arg(server.folder.join("jetgate.conf")).output().unwrap();
    let said = String::from_utf8_lossy(&check.stdout).into_owned() + &String::from_utf8_lossy(&check.stderr);
    assert_eq!(said.matches("the cache keeps no pages behind this line").count(), 1, "{said}");
}

#[test]
fn no_other_cookie_lets_in() {
    let house = House::new("other");
    let server = house.server("");
    let (good, address) = (house.cookie(&anna(FAR)), house.address());
    let middle = good.len() / 2;
    let other = if good.as_bytes()[middle] == b'A' { "B" } else { "A" };
    let changed = format!("{}{other}{}", &good[..middle], &good[middle + 1..]);
    let text = anna(FAR).to_text().unwrap();
    let attempt = seal(KEY).seal(Purpose::Attempt, &realm(HOST, &address, "shop"), text.as_bytes(), [7; 12]);
    let bad = [
        ("changed", changed),
        ("another host", cookie(KEY, &realm("example.com", &address, "shop"), &anna(FAR))),
        ("another provider", cookie(KEY, &realm(HOST, "127.0.0.1:1", "shop"), &anna(FAR))),
        ("another client", cookie(KEY, &realm(HOST, &address, "office"), &anna(FAR))),
        ("another key", cookie(&[b'x'; 32], &realm(HOST, &address, "shop"), &anna(FAR))),
        ("over", house.cookie(&anna(now() - 1))),
        ("an attempt", format!("Cookie: __Host-jetgate={attempt}\r\n")),
        ("nothing", "Cookie: __Host-jetgate=\r\n".to_owned()),
    ];
    for (what, cookie) in bad {
        let answer = ask(&server, "/", &cookie);
        assert!(answer.starts_with("HTTP/1.1 401 "), "{what}: {answer}");
    }
    has(&ask(&server, "/", &good), &["HTTP/1.1 200 "]);
}

#[test]
fn only_those_that_for_names_come_in() {
    let house = House::new("for");
    let server = house.server("for email anna@example.com bert@example.com\nfor groups staff");
    let of = |email: Option<&str>, groups: &str| {
        let groups = tokens::json::Value::read(groups.as_bytes()).unwrap();
        Session { email: email.map(str::to_owned), claims: vec![("groups".to_owned(), groups)], ..anna(FAR) }
    };
    let anna_is = Some("anna@example.com");
    has(&ask(&server, "/", &house.cookie(&of(anna_is, r#"["guests","staff"]"#))), &["HTTP/1.1 200 "]);
    has(&ask(&server, "/", &house.cookie(&of(anna_is, r#""staff""#))), &["HTTP/1.1 200 "]);
    let others = [of(anna_is, r#"["guests"]"#), of(Some("carl@example.com"), r#"["staff"]"#), of(None, r#"["staff"]"#), anna(FAR)];
    for other in others {
        // The provider would send a browser back at once with the same account.
        has(&ask(&server, "/", &format!("{BROWSER}{}", house.cookie(&other))), &["HTTP/1.1 403 ", "not open to your account"]);
    }
}

#[test]
fn the_first_visitor_waits_for_the_provider() {
    let house = House::new("late");
    house.answers.store(false, SeqCst);
    let server = house.server("");
    let answers = house.answers.clone();
    let late = thread::spawn(move || {
        thread::sleep(Duration::from_millis(400));
        answers.store(true, SeqCst);
    });
    has(&ask(&server, "/", BROWSER), &["HTTP/1.1 302 "]);
    late.join().unwrap();
}

#[test]
fn without_its_provider_the_door_stays_closed() {
    let house = House::new("dead");
    let key = house.folder.join("key");
    let server = house.server_of("127.0.0.1:1", &format!("key file {}", key.display()));
    has(&ask(&server, "/", BROWSER), &["HTTP/1.1 502 ", "cache-control: no-store\r\n", "Try again in a minute."]);
    assert!(server.logged("Nobody can sign in with http://127.0.0.1:1"));
    has(&ask(&server, "/", ""), &["HTTP/1.1 401 "]);
    // Who has signed in before does not need it.
    has(&ask(&server, "/", &cookie(KEY, &realm(HOST, "127.0.0.1:1", "shop"), &anna(FAR))), &["HTTP/1.1 200 "]);
}

#[test]
fn a_session_outlives_a_restart_and_a_missing_file_is_named() {
    let house = House::new("restart");
    let mut server = house.server("");
    let (is_good, said) = server.restart();
    assert!(is_good, "{said}");
    has(&ask(&server, "/", &house.cookie(&anna(FAR))), &["HTTP/1.1 200 "]);
    let key = house.folder.join("key");
    fs::remove_file(&key).unwrap();
    let (is_good, said) = server.restart();
    let name = key.display().to_string();
    assert!(!is_good && (said.contains(&name) || server.logged(&name)), "{said}");
}

#[test]
fn a_server_makes_its_own_key_once() {
    use std::os::unix::fs::PermissionsExt;
    fn find(folder: &std::path::Path) -> Option<PathBuf> {
        fs::read_dir(folder)
            .ok()?
            .flatten()
            .map(|entry| entry.path())
            .find_map(|path| if path.is_dir() { find(&path) } else { path.ends_with("sessions.key").then_some(path) })
    }
    let house = House::new("own");
    let mut server = house.server_of(&house.address(), "");
    has(&ask(&server, "/", BROWSER), &["HTTP/1.1 302 "]);
    let file = find(&server.folder).expect("the key of the sessions");
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let key = fs::read(&file).unwrap();
    let (is_good, said) = server.restart();
    assert!(is_good, "{said}");
    has(&ask(&server, "/", &cookie(&key, &realm(HOST, &house.address(), "shop"), &anna(FAR))), &["HTTP/1.1 200 "]);
    assert_eq!(fs::read(&file).unwrap(), key);
}

#[test]
fn who_signs_out_does_so_at_the_provider_too() {
    let house = House::new("signs-out");
    house.signs_out.store(true, SeqCst);
    let server = house.server("");
    let (back, attempt) = house.sign_in(&server, "/", |claims| claims);
    let session = format!("Cookie: {}\r\n", session_of(&come_back(&server, &back, &attempt)));
    let back = format!("https%3A%2F%2F{HOST}%2F.jetgate%2Flogin");
    for method in ["GET", "HEAD", "POST"] {
        let answer = sign_out(&server, method, &session);
        has(&answer, &["HTTP/1.1 303 ", "cache-control: no-store\r\n", NO_SESSION]);
        assert!(line(&answer, "location").starts_with(&format!("http://{}/end_session_endpoint?", house.address())), "{answer}");
        for (name, value) in [("client_id", "shop"), ("post_logout_redirect_uri", back.as_str()), ("state", "signed-out")] {
            assert_eq!(field(&answer, name), value, "{name}");
        }
    }
    // The provider sends them back. Not every one sends the state along.
    for back in ["/.jetgate/login?state=signed-out", "/.jetgate/login"] {
        let page = ask(&server, back, BROWSER);
        has(&page, &["HTTP/1.1 200 ", "cache-control: no-store\r\n", "<h1>You are signed out</h1>", "<a href=\"/\">Sign in again</a>"]);
        assert!(!page.contains("at the provider") && !page.contains("Error"), "{page}");
        // Somebody who has signed in again by now is not told otherwise.
        assert_eq!(line(&ask(&server, back, &session), "location"), format!("https://{HOST}/"));
    }
    // Without the cookie a page needs a login again, and who has none does not go to the provider to sign out.
    has(&ask(&server, "/", BROWSER), &["HTTP/1.1 302 ", "/authorization_endpoint?"]);
    has(&sign_out(&server, "GET", ""), &["HTTP/1.1 200 ", "<h1>You are signed out</h1>"]);
    let seen = house.origin.seen.lock().unwrap();
    assert!(!seen.iter().any(|head| head.contains("/.jetgate/logout")), "{seen:?}");
}

#[test]
fn a_provider_without_a_place_to_sign_out_is_named_on_the_page() {
    let house = House::new("signs-out-here");
    let server = house.server("");
    let page = ["HTTP/1.1 200 ", "text/html", "cache-control: no-store\r\n", NO_SESSION, "<h1>You are signed out</h1>"];
    let there = "To use this page again, sign in again. Your account at the provider may still be signed in on this computer.";
    // This is the first request, so the provider may not have answered yet.
    let answer = sign_out(&server, "GET", &house.cookie(&anna(FAR)));
    has(&answer, &page);
    has(&answer, &[there, "<a href=\"/\">Sign in again</a>"]);
    // Nobody is signed in, or not any more.
    for nobody in [String::new(), house.cookie(&anna(now() - 1))] {
        let answer = sign_out(&server, "GET", &nobody);
        has(&answer, &page);
        assert!(!answer.contains("at the provider"), "{answer}");
    }
    // Over http no cookie comes along, so nobody reads that they are signed out.
    has(&sign_out(&server, "GET", "X-Forwarded-Proto: http\r\n"), &["HTTP/1.1 403 ", "cache-control: no-store\r\n"]);
}

#[test]
fn another_website_signs_nobody_out() {
    let house = House::new("signs-nobody-out");
    let server = house.server("");
    let cookie = house.cookie(&anna(FAR));
    for method in ["GET", "POST"] {
        let answer = sign_out(&server, method, &format!("Sec-Fetch-Site: cross-site\r\n{cookie}"));
        has(&answer, &["HTTP/1.1 200 ", "cache-control: no-store\r\n", "<h1>Do you want to sign out?</h1>"]);
        has(&answer, &["Another website has sent you here.", "<a href=\"/.jetgate/logout\">Sign out</a>"]);
        assert!(!answer.to_ascii_lowercase().contains("set-cookie"), "{answer}");
    }
    // The click on this link comes from the site itself.
    let answer = sign_out(&server, "GET", &format!("Sec-Fetch-Site: same-origin\r\n{cookie}"));
    has(&answer, &["HTTP/1.1 200 ", "<h1>You are signed out</h1>", NO_SESSION]);
}

#[test]
fn an_application_gets_what_does_not_sign_out() {
    let house = House::new("signs-out-path");
    has(&sign_out(&house.server(""), "PUT", &house.cookie(&anna(FAR))), &["HTTP/1.1 200 ", "PUT /.jetgate/logout "]);
    // This site has no login, another one of the same server has.
    let [secret, key] = ["secret", "key"].map(|name| house.folder.join(name).display().to_string());
    let login = format!("login with http://{} {{\nclient shop\nsecret file {secret}\nkey file {key}\n}}", house.address());
    let site = |name: &str, login: &str| format!("{name} {{\nlisten 127.0.0.1:0\nrules off\n{login}\napp {}\n}}\n", house.address());
    let server = Server::with(&(site(HOST, "") + &site("shop.example.org", &login)), &[]);
    for method in ["GET", "POST"] {
        has(&sign_out(&server, method, ""), &["HTTP/1.1 200 ", &format!("{method} /.jetgate/logout ")]);
    }
}
