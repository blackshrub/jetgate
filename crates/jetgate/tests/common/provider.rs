//! A provider of OpenID Connect to sign in at, and a browser that does so.
use super::{
    bearer::base64url,
    origin::{Origin, reply, target},
    *,
};
use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{Ed25519KeyPair, KeyPair},
};
use signin::{Purpose, Seal, Session};
use std::{
    env,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering::SeqCst},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub const HOST: &str = "example.org";
pub const KEY: &[u8] = b"0123456789abcdef0123456789abcdef\n";
pub const BROWSER: &str = "Sec-Fetch-Mode: navigate\r\n";

/// What the provider knows about a code: who may bring it, and what the token says then.
pub struct Grant {
    pub code: String,
    pub challenge: String,
    pub back: String,
    pub claims: String,
}

/// A provider that is the application as well: there it answers with the request that it got.
pub struct House {
    pub origin: Origin,
    pub folder: PathBuf,
    pub answers: Arc<AtomicBool>,
    /// Whoever asks for a token waits for ever.
    pub is_silent: Arc<AtomicBool>,
    /// Its description names a place to sign out.
    pub signs_out: Arc<AtomicBool>,
    /// The key that signs its tokens.
    pub key: Arc<AtomicU8>,
    pub grants: Arc<Mutex<Vec<Grant>>>,
}

impl Drop for House {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

impl House {
    pub fn new(name: &str) -> Self {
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

    pub fn address(&self) -> String {
        self.origin.address.to_string()
    }

    /// A server with the key of the tests.
    pub fn server(&self, more: &str) -> Server {
        self.server_of(&self.address(), &self.with_key(more))
    }

    /// These lines of a login, and the key of the tests.
    pub fn with_key(&self, more: &str) -> String {
        format!("key file {}\n{more}", self.folder.join("key").display())
    }

    /// What a site says that is for those who sign in at this provider.
    pub fn lines(&self, provider: &str, more: &str) -> String {
        let secret = self.folder.join("secret");
        let login = format!("login with http://{provider} {{\nclient shop\nsecret file {}\n{more}\n}}", secret.display());
        format!("{login}\napp {}\napp-header remote-user {{login.email}}\n/open {{\nlogin off\n}}", self.address())
    }

    pub fn server_of(&self, provider: &str, more: &str) -> Server {
        let lines = self.lines(provider, more);
        let kept = "/kept/* {\ncache 1m\n}\n/each/* {\ncache 1m\ncache-key \"{path} {login.sub}\"\n}\n\
                    /address/* {\ncache 1m\ncache-key \"{path} {login.email}\"\n}\n/group {\napp shop\n}";
        let group = format!("group shop {{\n{}\nsticky shop-server\n}}\n", self.address());
        Server::with(&format!("{HOST} {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n{kept}\n}}\n{group}"), &[])
    }

    /// Asks for a page, and signs in at the provider as Anna. Returns the address that leads back, and the cookie of the attempt.
    pub fn sign_in(&self, server: &Server, page: &str, change: impl Fn(String) -> String) -> (String, String) {
        let answer = ask(server, page, BROWSER);
        let cookie = line(&answer, "set-cookie").split(';').next().unwrap().to_owned();
        (self.agree(line(&answer, "location"), change), cookie)
    }

    /// Anna comes to this address of the provider and signs in. Returns the address that leads back.
    pub fn agree(&self, address: &str, change: impl Fn(String) -> String) -> String {
        let [state, nonce, challenge, back] =
            ["state", "nonce", "code_challenge", "redirect_uri"].map(|name| part(address, name).to_owned());
        let claims = format!(
            r#"{{"iss":"http://{}","aud":"shop","sub":"17","email":"anna@example.com","nonce":"{nonce}","iat":{},"exp":{}}}"#,
            self.address(),
            now(),
            now() + 300
        );
        let code = format!("a%2F{state}");
        self.grants.lock().unwrap().push(Grant { code: code.clone(), challenge, back, claims: change(claims) });
        format!("/.jetgate/login?code={code}&state={state}")
    }

    /// Signs in, sees the page and signs out, as a browser that sends each cookie in a field of its own.
    pub fn whole_way(&self, host: &str, mut ask: impl FnMut(&str, &str, &[(&str, &str)]) -> Answer) {
        let mut jar = vec!["theme=dark".to_owned(), "lang=en".to_owned()];
        let mut visit = |target: &str, jar: &mut Vec<String>| {
            let mut fields = vec![("sec-fetch-mode", "navigate")];
            fields.extend(jar.iter().map(|cookie| ("cookie", &**cookie)));
            let answer = ask("GET", target, &fields);
            keep(jar, answer.head.iter().filter(|(name, _)| name == "set-cookie").map(|(_, value)| &**value));
            answer
        };
        let provider = format!("http://{}/authorization_endpoint?", self.address());
        let answer = visit("/orders?page=2", &mut jar);
        let address = answer.field("location");
        assert!(answer.status() == "302" && address.starts_with(&provider), "{answer:?}");
        assert_eq!(part(address, "redirect_uri"), format!("https%3A%2F%2F{host}%2F.jetgate%2Flogin"));
        assert_eq!(jar.len(), 3, "{jar:?}");
        let answer = visit(&self.agree(address, |claims| claims), &mut jar);
        let page = format!("https://{host}/orders?page=2");
        assert_eq!((answer.status(), answer.field("location")), ("303", &*page), "{answer:?}");
        // The cookie of the attempt has gone, and that of the session has come.
        assert!(jar.len() == 3 && jar[2].starts_with("__Host-jetgate="), "{jar:?}");
        let answer = visit("/orders?page=2", &mut jar);
        let seen = String::from_utf8_lossy(&answer.body).to_ascii_lowercase();
        assert_eq!(answer.status(), "200", "{answer:?}");
        // The application gets the other cookies, in one line.
        has(&seen, &["get /orders?page=2 ", "\r\nremote-user: anna@example.com\r\n", "\r\ncookie: theme=dark; lang=en\r\n"]);
        assert_eq!(seen.matches("\r\ncookie: ").count(), 1, "{seen}");
        let answer = visit("/.jetgate/logout", &mut jar);
        assert_eq!(answer.status(), "200", "{answer:?}");
        has(&String::from_utf8_lossy(&answer.body), &["<h1>You are signed out</h1>"]);
        assert_eq!(jar, ["theme=dark", "lang=en"]);
        let answer = visit("/orders?page=2", &mut jar);
        assert!(answer.status() == "302" && answer.field("location").starts_with(&provider), "{answer:?}");
    }

    pub fn cookie(&self, session: &Session) -> String {
        cookie(KEY, &realm(HOST, &self.address(), "shop"), session)
    }
}

/// A key of the provider, made for these tests.
pub fn signer(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[number; 32]).unwrap()
}

pub fn keys(number: u8) -> String {
    let public = base64url(signer(number).public_key().as_ref());
    format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"{number}","x":"{public}"}}]}}"#)
}

/// The line of a client that shows its secret.
pub fn basic(secret: &str) -> String {
    let mut text = base64url(format!("shop:{secret}").as_bytes()).replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    format!("Authorization: Basic {text}\r\n")
}

/// What the token endpoint answers. A code is good once, and only for the client and the browser that have asked for it.
pub fn token_for(request: &str, grants: &Mutex<Vec<Grant>>, key: u8) -> (u16, String) {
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
pub fn come_back(server: &Server, back: &str, cookies: &str) -> String {
    ask(server, back, &format!("{BROWSER}Cookie: {cookies}\r\n"))
}

/// What an answer has in it that takes the session away.
pub const NO_SESSION: &str = "__Host-jetgate=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax\r\n";

/// Asks to sign out. What a button sends has a body.
pub fn sign_out(server: &Server, method: &str, more: &str) -> String {
    let body = if method == "POST" { "a=b" } else { "" };
    let head = request("/.jetgate/logout", &format!("Content-Length: {}\r\nConnection: close\r\n{more}", body.len()));
    String::from_utf8_lossy(&server.send(&(head.replacen("GET", method, 1) + body))).into_owned()
}

/// The cookie of the session that an answer brings.
pub fn session_of(answer: &str) -> &str {
    let mut cookies = answer.lines().filter_map(|line| line.split_once(": ")?.1.split(';').next());
    cookies.find(|cookie| cookie.starts_with("__Host-jetgate=")).unwrap_or_else(|| panic!("no session in {answer}"))
}

/// What a cookie is made for.
pub fn realm(host: &str, provider: &str, client: &str) -> String {
    format!("{host}\nhttp://{provider}\n{client}")
}

pub fn seal(key: &[u8]) -> Seal {
    let mut short = [0; 32];
    short.copy_from_slice(digest(&SHA256, key.trim_ascii()).as_ref());
    Seal::new(&short)
}

/// The line of somebody who has signed in.
pub fn cookie(key: &[u8], realm: &str, session: &Session) -> String {
    let text = session.to_text().unwrap();
    format!("Cookie: __Host-jetgate={}\r\n", seal(key).seal(Purpose::Session, realm, text.as_bytes(), [7; 12]))
}

pub fn anna(until: u64) -> Session {
    Session { sub: "17".to_owned(), email: Some("anna@example.com".to_owned()), name: None, claims: Vec::new(), until }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// The value of a line in the head of an answer.
pub fn line<'a>(answer: &'a str, name: &str) -> &'a str {
    let mut lines = answer.lines().filter_map(|line| line.split_once(": "));
    lines.find(|(own, _)| own.eq_ignore_ascii_case(name)).unwrap_or_else(|| panic!("no {name} in {answer}")).1
}

/// A field of the address that a browser is sent to.
pub fn field<'a>(answer: &'a str, name: &str) -> &'a str {
    part(line(answer, "location"), name)
}

/// A field of an address.
pub fn part<'a>(address: &'a str, name: &str) -> &'a str {
    let mut fields = address.split(['?', '&']).filter_map(|field| field.split_once('='));
    fields.find(|(own, _)| *own == name).unwrap_or_else(|| panic!("no {name} in {address}")).1
}

/// Does with the cookies of an answer what a browser does. The oldest one stands first.
pub fn keep<'a>(jar: &mut Vec<String>, cookies: impl Iterator<Item = &'a str>) {
    for cookie in cookies {
        let (pair, rules) = cookie.split_once("; ").unwrap();
        let name = pair.split_once('=').unwrap().0;
        jar.retain(|own| own.split_once('=').unwrap().0 != name);
        if !rules.contains("Max-Age=0;") {
            jar.push(pair.to_owned());
        }
    }
}
