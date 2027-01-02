//! The door of `login with`. Who has signed in at the provider comes in. A browser without a session is sent to the
//! provider, everything else hears that it has to sign in. In doubt the door stays closed.
pub mod ended;

use crate::{
    certificates::{roots, state},
    clock, errors,
    http::write_field,
    issuers::{Issuers, Source, place},
    known::{self, Known},
    route::{self, Next},
    runtime::{here, sleep},
    say,
    shares::{Share, Shares},
    token, why,
};
use ::signin::{Attempt, Exchange, Expected, Provider, Purpose, Seal, Session, printable};
use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    digest::{Context, SHA256, digest},
    rand,
};
use certificates::Client;
use config::model::{Config, SignIn};
use plain::named;
use std::{
    borrow::Cow,
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{self, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{self, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use tokens::{Keys, Wanted, Wrong, json::Value};

/// Every cookie of jetgate begins like this. No application gets to see one.
const OWN: &[u8] = b"__Host-jetgate";
/// The cookie of somebody who has signed in.
const SESSION: &str = "__Host-jetgate";
/// So begins the cookie of somebody who is on the way to the provider.
const ATTEMPT: &str = "__Host-jetgate-login";
/// Whoever opens this path signs out.
const LEAVE: &str = "/.jetgate/logout";
/// With this word the provider sends back whom it has signed out.
const SIGNED_OUT: &str = "signed-out";
/// So long somebody may take at the provider, in seconds.
const PATIENCE: u64 = 600;
/// A browser keeps a cookie of 4096 bytes, its name and its rules included.
const LONGEST: usize = 3800;
/// What a visitor reads when nobody can sign in.
const SILENT: &str = "The sign-in service does not answer. Try again in a minute.";
/// Whether this server has a `login with`. Without one no request is searched for its cookies.
static HAS_DOORS: AtomicBool = AtomicBool::new(false);
/// So many attempts of a browser can be open. With the cookies of more, its requests would be too long.
const OPEN: usize = 5;
/// For so many visitors who come back the provider can be asked at the same time, and for so many from one network.
static ASKED: Shares = Shares::new(128, 8);
/// So long somebody who comes back waits for the provider, and the time between two looks for its answer.
const LIMIT: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(20);
/// The longest answer with a token, in bytes.
const ANSWER: usize = 1 << 18;
/// When the log last heard of somebody without an open sign-in. Anybody can cause that line, so it takes the place of no other.
static STRAYS: AtomicU64 = AtomicU64::new(0);

/// Why nobody gets in without TLS.
const BY_HTTP: &str = "The request came over http, and a session travels only over https.";

/// What somebody reads whose sign-in did not work, or who signs out: the status, what has happened, and more about it. Nothing that they
/// or the provider have sent is in it.
struct Page(u16, &'static str, &'static str);

const OVER: Page = Page(400, "This sign-in is no longer open", "It was used already, or it took more than 10 minutes.");
const DENIED: Page = Page(403, "You are not signed in", "The sign-in service did not let you in, or you stopped there.");
const FAILED: Page = Page(502, "The sign-in did not work", "The sign-in service gave an answer that this site does not accept.");
const UNANSWERED: Page = Page(502, "The sign-in service does not answer", "Try again in a minute.");
const BUSY: Page = Page(502, "Too many people are signing in", "Try again in a minute.");
const TOO_LONG: Page = Page(502, "The sign-in did not work", "Your account says more about you than this site can keep.");
const OUT: Page = Page(200, "You are signed out", "To use this page again, sign in again.");
const OUT_HERE: Page = Page(
    200,
    "You are signed out",
    "To use this page again, sign in again. Your account at the provider may still be signed in on this computer.",
);
const SURE: Page = Page(200, "Do you want to sign out?", "Another website has sent you here.");

/// A page for the visitor, and a sentence for the log.
type Trouble = (Page, String);

/// The logins of a configuration.
#[derive(Default)]
pub struct SignIns {
    /// Each door by the place of its rule in memory.
    doors: HashMap<usize, Arc<Door>>,
    /// The rules of a site, whatever block they stand in, by the number of its main block.
    sites: HashMap<usize, Vec<Arc<SignIn>>>,
}

pub struct Door {
    /// What the provider gave to this server.
    secret: Option<String>,
    /// What closes the cookies. Without `key file` it is there as soon as the server serves, and not when somebody only checks.
    seal: OnceLock<Seal>,
    source: Arc<Source>,
    /// When the log got its last line, in seconds.
    said: AtomicU64,
}

/// The doors of a configuration. The files that it names have to be there.
pub fn doors<'a>(rules: impl Iterator<Item = &'a Arc<SignIn>>, config: &Config, base: &Path, issuers: &Issuers) -> Result<SignIns, String> {
    let mut all = SignIns::default();
    for rule in rules {
        let secret = rule.secret.as_ref().map(|file| secret(&base.join(file))).transpose()?;
        let key = rule.key.as_ref().map(|file| key(&base.join(file))).transpose()?;
        let seal = key.map_or_else(OnceLock::new, |key| OnceLock::from(Seal::new(&key)));
        if let Some(source) = issuers.get(&place(rule)).cloned() {
            all.doors.insert(Arc::as_ptr(rule).addr(), Arc::new(Door { secret, seal, source, said: AtomicU64::new(0) }));
        }
    }
    for site in &config.sites {
        let mut own: Vec<Arc<SignIn>> = Vec::new();
        for rule in site.areas().into_iter().filter_map(|area| area.settings.sign_in.as_ref()) {
            if !own.iter().any(|known| Arc::ptr_eq(known, rule)) {
                own.push(rule.clone());
            }
        }
        all.sites.insert(site.area.number, own);
    }
    if !all.doors.is_empty() {
        HAS_DOORS.store(true, Relaxed);
    }
    Ok(all)
}

/// Gives every door its key before the first visitor comes, and finds out which sessions were signed out. The workers have no right to open
/// these files.
pub fn unlock(all: &SignIns) {
    if all.doors.values().any(|door| door.seal.get().is_none()) {
        match own_key() {
            Ok(key) => all.doors.values().for_each(|door| _ = door.seal.get_or_init(|| Seal::new(&key))),
            Err(why) => say::error!("{why} Nobody can sign in. A file of your own does it as well: key file /etc/jetgate/sessions.key"),
        }
    }
    if !all.doors.is_empty() {
        let folder = state();
        // If that fails, the file cannot be opened either, and the log hears why.
        let _ = fs::create_dir_all(&folder);
        ended::open(&folder.join("sessions.ended"), clock::since_1970() / 1000);
    }
}

/// The secret that the provider gave to this server.
fn secret(file: &Path) -> Result<String, String> {
    let name = file.display();
    let text = named::read_to_string(file).map_err(|why| format!("The secret of \"login with\" cannot be read from {name}: {why}."))?;
    match text.trim() {
        "" => Err(format!("{name} is empty. Write the secret into it that the provider gave you.")),
        text => Ok(text.to_owned()),
    }
}

/// The key in a file, whatever its form is: 32 bytes or a text that stands for them.
fn key(file: &Path) -> Result<[u8; 32], String> {
    let name = file.display();
    let text = named::read(file).map_err(|why| format!("The key of the sessions cannot be read from {name}: {why}."))?;
    if text.len() < 32 {
        return Err(format!("{name} is too short for a key of the sessions. This makes a good one: openssl rand -hex 32 > {name}"));
    }
    let mut key = [0; 32];
    key.copy_from_slice(digest(&SHA256, text.trim_ascii()).as_ref());
    Ok(key)
}

/// The key of a server without `key file`. It is made once and stays beside the certificates, so that a session
/// outlives a restart and a new version.
fn own_key() -> Result<[u8; 32], String> {
    let folder = state();
    let file = folder.join("sessions.key");
    if !named::exists(&file) {
        make(&folder, &file).map_err(|why| format!("The key of the sessions cannot be written to {}: {why}.", file.display()))?;
    }
    key(&file)
}

fn make(folder: &Path, file: &Path) -> io::Result<()> {
    let (mut one, mut other) = ([0; 16], [0; 16]);
    rand::fill(&mut one).and_then(|()| rand::fill(&mut other)).map_err(io::Error::other)?;
    fs::create_dir_all(folder)?;
    let draft = folder.join(format!("sessions.key.{}", process::id()));
    let _ = fs::remove_file(&draft);
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&draft)?;
    write!(out, "{:032x}{:032x}", u128::from_ne_bytes(one), u128::from_ne_bytes(other))?;
    out.sync_all()?;
    // A link never replaces a file: when another process was faster, its key counts.
    let made = fs::hard_link(&draft, file);
    fs::remove_file(&draft)?;
    made.or_else(|why| if why.kind() == io::ErrorKind::AlreadyExists { Ok(()) } else { Err(why) })
}

/// The session of a visitor whom the rule lets in.
pub fn session(known: &Known, rule: &Arc<SignIn>) -> Option<Session> {
    let door = door(known, rule).filter(|_| is_safe(known))?;
    door.session(known, rule).filter(|session| is_meant(session, rule))
}

/// What everybody else gets. Nothing of it is kept anywhere.
pub fn refusal<'s>(known: &mut Known<'s>, rule: &'s Arc<SignIn>) -> Next<'s> {
    let next = answer(known, rule);
    if !matches!(next, Next::Wait(_)) {
        write_field(b"cache-control", b"no-store", &mut known.extra);
    }
    next
}

fn answer<'s>(known: &mut Known<'s>, rule: &'s Arc<SignIn>) -> Next<'s> {
    let Some(door) = door(known, rule) else { return Next::Refuse(500) };
    if !is_safe(known) {
        door.say(&format!(
            "A page behind \"login with {}\" was asked for over http. A session travels only over https, so nobody gets in \
             this way. Send visitors to https.",
            rule.issuer
        ));
        why::because(known, why::Kind::SignIn, Some(rule.at), BY_HTTP);
        return Next::Refuse(403);
    }
    if let Some(session) = door.session(known, rule) {
        let missing = missing(&session, rule).unwrap_or_default();
        let detail = format!("Signed in with {}, but the account has none of the values that \"for {missing}\" names.", rule.issuer);
        why::because(known, why::Kind::SignIn, Some(rule.at), detail);
        why::note(known, 403);
        let number = number(known).map(|number| format!("\nReference number: {number}")).unwrap_or_default();
        return sentence(403, &format!("You are signed in, but this page is not open to your account.{number}"));
    }
    // The way back never leads to the provider again, or a browser would go in circles.
    let back = way_back(known, rule).filter(|_| is_for_a_page(known) && known.path() != rule.back.as_bytes());
    let Some(back) = back else { return sentence(401, "This page needs a login. Open it in a browser to sign in.") };
    let begun = match door.source.provider() {
        None => return Next::Wait(rule),
        Some(Err(why)) => {
            door.say(&format!("Nobody can sign in with {}: {why}", rule.issuer));
            return sentence(502, SILENT);
        }
        Some(Ok(provider)) => door.begin(known, rule, &provider, &back),
    };
    match begun {
        Ok(address) => Next::Move(302, address.into_bytes()),
        Err(why) => {
            door.say(&why);
            Next::Refuse(500)
        }
    }
}

/// Waits for the first answer of a provider, 10 seconds at most.
pub async fn wait<'s>(known: &mut Known<'s>, rule: &'s Arc<SignIn>) -> Next<'s> {
    let Some(door) = door(known, rule) else { return route::come_in(known) };
    if door.has_answer().await {
        return route::come_in(known);
    }
    door.say(&format!("Nobody can sign in with {}: it has not answered yet.", rule.issuer));
    write_field(b"cache-control", b"no-store", &mut known.extra);
    sentence(502, SILENT)
}

/// Whether the provider of a login has sent this visitor back.
pub fn is_return(known: &Known) -> bool {
    HAS_DOORS.load(Relaxed) && !backs(known).is_empty()
}

/// Whether somebody wants to sign out of a site that has a login.
pub fn is_leaving(known: &Known) -> bool {
    HAS_DOORS.load(Relaxed)
        && [known.asked_path(), known.path()].contains(&LEAVE.as_bytes())
        && matches!(known.method(), b"GET" | b"HEAD" | b"POST")
        && rules(known).next().is_some()
}

/// Answers somebody whom the provider has sent back. Nobody is sent there again, or a browser would go in circles.
pub async fn come_back<'s>(known: &mut Known<'s>) -> Next<'s> {
    // The code stands in the address, and no other page gets to know that one.
    write_field(b"cache-control", b"no-store", &mut known.extra);
    write_field(b"referrer-policy", b"no-referrer", &mut known.extra);
    let Some(origin) = origin(known).filter(|_| is_safe(known)) else {
        note(&STRAYS, "Somebody came back from the provider of a login over http. A session travels only over https.");
        let at = backs(known).first().map(|rule| rule.at);
        why::because(known, why::Kind::SignIn, at, BY_HTTP);
        return Next::Refuse(403);
    };
    let Some((rule, door, attempt)) = open_attempt(known) else {
        // Whoever has signed in already went back in the browser.
        if backs(known).into_iter().any(|rule| door(known, rule).is_some_and(|door| door.session(known, rule).is_some())) {
            return Next::Move(303, format!("{origin}/").into_bytes());
        }
        // The provider has signed them out. Not every one sends the state along.
        let is_bare = ["code", "error", "state"].into_iter().all(|name| known.fields(name).next().is_none());
        if is_bare || field(known, "state").as_deref() == Some(SIGNED_OUT) {
            return page(known, &OUT, "Sign in again", "/");
        }
        note(&STRAYS, "Somebody came back from the provider of a login without an open sign-in.");
        return page(known, &OVER, "Try again", &format!("{origin}/"));
    };
    set_cookie(known, &name_of(&attempt.state), "", 0);
    let wanted = format!("{origin}{}", attempt.wanted);
    match door.finish(known, rule, attempt, origin + &rule.back).await {
        Ok(()) => Next::Move(303, wanted.into_bytes()),
        Err((what, why)) => {
            door.say(&format!("Somebody could not sign in with {}: {why}", rule.issuer));
            if what.0 == 403 {
                // What the provider says about it stands in the log. It came in the address, so it may be anything.
                let detail = format!("{} did not let them in, or they stopped there.", rule.issuer);
                why::because(known, why::Kind::SignIn, Some(rule.at), detail);
                why::note(known, 403);
            }
            page(known, &what, "Try again", &wanted)
        }
    }
}

/// Signs somebody out, here and at the provider. Every copy of the cookie ends with it.
pub async fn sign_out<'s>(known: &mut Known<'s>) -> Next<'s> {
    write_field(b"cache-control", b"no-store", &mut known.extra);
    let Some(origin) = origin(known).filter(|_| is_safe(known)) else {
        note(&STRAYS, "Somebody wanted to sign out over http. A session travels only over https.");
        let at = rules(known).next().map(|rule| rule.at);
        why::because(known, why::Kind::SignIn, at, BY_HTTP);
        return Next::Refuse(403);
    };
    // Nobody signs out by a link that they did not expect. A click on this page comes from the site itself.
    if known.header(b"sec-fetch-site").any(|from| from == b"cross-site") {
        return page(known, &SURE, "Sign out", LEAVE);
    }
    let found = rules(known).find_map(|rule| {
        let door = door(known, rule)?;
        let (sum, session) = door.open(known, rule)?;
        let account = digest(&SHA256, format!("{}\n{}", realm(known, rule), session.sub).as_bytes());
        let account = account.as_ref().iter().take(8).fold(0, |number, byte| number << 8 | u64::from(*byte));
        tell(known, &ended::end(&ended::record(sum, session.until, account), here().second()));
        Some((rule, door))
    });
    set_cookie(known, SESSION, "", 0);
    let Some((rule, door)) = found else { return page(known, &OUT, "Sign in again", "/") };
    // Right after a start the provider may not have answered yet.
    door.has_answer().await;
    let (back, provider) = (origin + &rule.back, door.source.provider().and_then(Result::ok));
    match provider.and_then(|provider| provider.way_out(&rule.client, &back, SIGNED_OUT)) {
        Some(address) => Next::Move(303, address.into_bytes()),
        None => page(known, &OUT_HERE, "Sign in again", "/"),
    }
}

/// Has the other servers of the cluster hear that these sessions were signed out.
fn tell(known: &Known, records: &[u8]) {
    known.setup.live.mates.iter().for_each(|mates| mates.tell_signed_out(records));
}

/// Makes one of these pages, with the number if somebody was refused.
fn page(known: &Known, page: &Page, link: &str, to: &str) -> Next<'static> {
    Next::Say(page.0, "text/html", errors::signed_out(page.0, page.1, page.2, link, to, number(known)))
}

/// The number that a refusal has got.
fn number(known: &Known) -> Option<u64> {
    known.why.as_ref()?.number
}

/// The rules of this site.
fn rules<'s>(known: &Known<'s>) -> impl Iterator<Item = &'s Arc<SignIn>> {
    let setup = known.setup;
    setup.live.sign_ins.sites.get(&known.site.area.number).into_iter().flatten()
}

/// Those whose provider sends people back to the path of this request.
fn backs<'s>(known: &Known<'s>) -> Vec<&'s Arc<SignIn>> {
    rules(known).filter(|rule| [known.asked_path(), known.path()].contains(&rule.back.as_bytes())).collect()
}

/// The attempt that this answer of a provider belongs to, with its rule: the one whose cookies it can be read from.
fn open_attempt<'s>(known: &Known<'s>) -> Option<(&'s Arc<SignIn>, Arc<Door>, Attempt)> {
    let state = field(known, "state").filter(|state| known.method() == b"GET" && is_state(state))?;
    let is_same = |attempt: &Attempt| verify_slices_are_equal(attempt.state.as_bytes(), state.as_bytes()).is_ok();
    backs(known).into_iter().find_map(|rule| {
        let door = door(known, rule)?;
        let (realm, now) = (realm(known, rule), here().second());
        let read = |sealed| Attempt::from_text(&door.seal.get()?.open(Purpose::Attempt, &realm, sealed)?, now);
        let attempt = known.cookies(&name_of(&state)).filter_map(read).find(is_same)?;
        Some((rule, door, attempt))
    })
}

/// The only field of the query with this name. One that is there twice does not count (RFC 6749, 3.1).
fn field(known: &Known, name: &str) -> Option<String> {
    let mut all = known.fields(name);
    let one = all.next().filter(|one| !one.is_empty())?;
    all.next().is_none().then(|| decoded(one))
}

fn decoded(value: &[u8]) -> String {
    let mut plain = Vec::new();
    firewall::transform::percent_decode(value, &mut plain);
    String::from_utf8_lossy(&plain).into_owned()
}

/// Whether a cookie can be named after this.
fn is_state(text: &str) -> bool {
    text.len() >= 8 && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// The cookie of an attempt. Each has a name of its own, so that two tabs do not get in each other's way.
fn name_of(state: &str) -> String {
    format!("{ATTEMPT}-{}", &state[..8])
}

/// The cookies of attempts that have to go before there is room for one more. A browser sends the oldest first.
fn too_many(known: &Known) -> Vec<String> {
    let pairs = known.header(b"cookie").flat_map(|line| line.split(|byte| *byte == b';')).map(<[u8]>::trim_ascii);
    let states = pairs.filter_map(|pair| pair.strip_prefix(ATTEMPT.as_bytes())?.strip_prefix(b"-")?.split(|byte| *byte == b'=').next());
    let states = states.filter_map(|state| std::str::from_utf8(state).ok()).filter(|state| is_state(state));
    let names: Vec<_> = states.map(name_of).collect();
    let count = (names.len() + 1).saturating_sub(OPEN);
    names.into_iter().take(count).collect()
}

/// Has the browser keep a cookie for so many seconds. No script gets to see it, and no other host.
fn set_cookie(known: &mut Known, name: &str, value: &str, seconds: u64) {
    let cookie = format!("{name}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax");
    write_field(b"set-cookie", cookie.as_bytes(), &mut known.cookies);
}

/// What all rules of this site that share a session want of it: the claims, and the shortest time.
fn shared(known: &Known, rule: &SignIn) -> (Vec<String>, Duration) {
    let live = &known.setup.live;
    let all = live.sign_ins.sites.get(&known.site.area.number).into_iter().flatten();
    let alike: Vec<_> = all.filter(|other| other.issuer == rule.issuer && other.client == rule.client).collect();
    let needs = alike.iter().flat_map(|other| &other.needs).map(|(name, _)| name);
    // These three are always kept.
    let is_more = |name: &&String| !["", "sub", "email", "name"].contains(&name.as_str());
    let claims = needs.chain(&live.config.login_claims).filter(is_more).cloned().collect();
    (claims, alike.iter().map(|other| other.keep).min().unwrap_or(rule.keep))
}

/// The seconds since 1970, for a thread that is no worker.
fn second() -> u64 {
    clock::since_1970() / 1000
}

/// One line a minute at most, so that many visitors do not fill the log.
fn note(said: &AtomicU64, why: &str) {
    let (now, before) = (clock::now() / 1000, said.load(Relaxed));
    if now >= before + 60 && said.compare_exchange(before, now, Relaxed, Relaxed).is_ok() {
        say::error!("{why}");
    }
}

/// What has to be known to ask the provider who has come back.
struct Question {
    source: Arc<Source>,
    rule: Arc<SignIn>,
    secret: Option<String>,
    attempt: Attempt,
    code: String,
    /// The address that the provider has sent them to.
    back: String,
    /// Who has sent them, if the address says so.
    issuers: Vec<String>,
    claims: Vec<String>,
    keep: Duration,
    limit: Instant,
}

impl Question {
    /// Has a thread ask, and waits for what it finds out. No worker stands still meanwhile.
    async fn answer(self, slot: Share) -> Result<Session, Trouble> {
        let (limit, (send, found)) = (self.limit, mpsc::channel());
        let work = move || {
            let _slot = slot;
            let _ = send.send(self.ask());
        };
        thread::Builder::new().spawn(work).map_err(|why| (BUSY, format!("There is no thread for it: {why}.")))?;
        while Instant::now() < limit {
            match found.try_recv() {
                Ok(found) => return found,
                Err(TryRecvError::Disconnected) => return Err((FAILED, "The question ended without an answer.".to_owned())),
                Err(TryRecvError::Empty) => sleep(PAUSE).await,
            }
        }
        Err((UNANSWERED, format!("It has not answered within {} seconds.", LIMIT.as_secs())))
    }

    /// Turns the code into a token, and the token into a session if it is good.
    fn ask(&self) -> Result<Session, Trouble> {
        let silent = |why: String| (UNANSWERED, why);
        let failed = |why: String| (FAILED, why);
        let provider = self.patiently(|| self.source.provider()).ok_or_else(|| silent("It has not answered yet.".to_owned()))?;
        let provider = provider.map_err(silent)?;
        // No provider gets a code that another one has made (RFC 9207).
        if self.issuers.iter().any(|issuer| *issuer != provider.issuer) {
            return Err(failed("Another provider has sent the visitor back.".to_owned()));
        }
        let (client, secret) = (&self.rule.client, self.secret.as_deref());
        let exchange = Exchange::new(&provider, client, secret, &self.code, &self.back, &self.attempt.verifier);
        let asker = Client::new(&roots(), Arc::default()).map_err(failed)?;
        let said = asker.post(&provider.token_endpoint, exchange.authorization.as_deref(), &exchange.body, ANSWER);
        let (status, answer) = said.map_err(silent)?;
        let token = Exchange::read(&answer).map_err(failed)?;
        if status != 200 {
            return Err(failed(format!("The provider sent a token with the status {status}.")));
        }
        let keys = self.keys(token.as_bytes()).ok_or_else(|| silent("Its keys are not here yet.".to_owned()))?;
        let now = second();
        let (issuer, nonce, until) = (&provider.issuer, &self.attempt.nonce, now + self.keep.as_secs());
        Session::new(&token, &keys, now, &Expected { issuer, client, nonce, claims: &self.claims, until }).map_err(failed)
    }

    /// The keys of the provider. If the one of this token is not among them, they are asked for once more.
    fn keys(&self, token: &[u8]) -> Option<Arc<Keys>> {
        let mut keys = self.patiently(|| self.source.keys())?;
        let is_missing = |keys: &Keys| matches!(keys.check(token, second(), &Wanted::default()), Err(Wrong::Key));
        while is_missing(&keys) && self.source.may_have(token, Some(&keys)) && Instant::now() < self.limit {
            thread::sleep(PAUSE);
            keys = self.source.keys()?;
        }
        Some(keys)
    }

    /// Looks for something until it is there or the time is over.
    fn patiently<T>(&self, look: impl Fn() -> Option<T>) -> Option<T> {
        loop {
            let found = look();
            if found.is_some() || Instant::now() >= self.limit {
                return found;
            }
            thread::sleep(PAUSE);
        }
    }
}

fn sentence(status: u16, text: &str) -> Next<'static> {
    Next::Say(status, "text/plain", format!("{text}\n").into_bytes())
}

fn door(known: &Known, rule: &Arc<SignIn>) -> Option<Arc<Door>> {
    known.setup.live.sign_ins.doors.get(&Arc::as_ptr(rule).addr()).cloned()
}

impl Door {
    /// The session in the cookie: whole, made for this place and not over. Whether it is one of those that `for` names
    /// is another question.
    fn session(&self, known: &Known, rule: &SignIn) -> Option<Session> {
        self.open(known, rule).map(|(_, session)| session)
    }

    /// The session that came along, and the sum by which it is known when it has ended.
    fn open(&self, known: &Known, rule: &SignIn) -> Option<([u8; 32], Session)> {
        let (seal, realm, now) = (self.seal.get()?, realm(known, rule), here().second());
        known.cookies(SESSION).find_map(|sealed| {
            let text = seal.open(Purpose::Session, &realm, sealed)?;
            let mut sum = Context::new(&SHA256);
            [realm.as_bytes(), b"\n", text.as_ref()].iter().for_each(|part| sum.update(part));
            let sum = sum.finish().as_ref().try_into().ok()?;
            let (is_signed_out, new) = ended::has(&sum, now);
            tell(known, &new);
            if is_signed_out {
                return None;
            }
            Some((sum, Session::from_text(&text, now)?))
        })
    }

    /// Waits for the first answer of the provider, 10 seconds at most.
    async fn has_answer(&self) -> bool {
        for _ in 0..200 {
            if self.source.provider().is_some() {
                return true;
            }
            sleep(Duration::from_millis(50)).await;
        }
        false
    }

    /// The address at the provider. A cookie remembers what was asked there and where the visitor wanted to go.
    fn begin(&self, known: &mut Known, rule: &SignIn, provider: &Provider, back: &str) -> Result<String, String> {
        let (mut random, mut nonce) = ([0; 96], [0; 12]);
        let filled = rand::fill(&mut random).and_then(|()| rand::fill(&mut nonce));
        filled.map_err(|_| "Nobody can sign in: the system gives no random numbers.".to_owned())?;
        let seal = self.seal.get().ok_or("Nobody can sign in: this server has no key for the sessions.")?;
        let mut attempt = Attempt::new(&random, &String::from_utf8_lossy(known.target()), here().second() + PATIENCE);
        if Seal::length(attempt.to_text().len()) > LONGEST {
            "/".clone_into(&mut attempt.wanted);
        }
        let sealed = seal.seal(Purpose::Attempt, &realm(known, rule), attempt.to_text().as_bytes(), nonce);
        for old in too_many(known) {
            set_cookie(known, &old, "", 0);
        }
        set_cookie(known, &name_of(&attempt.state), &sealed, PATIENCE);
        Ok(attempt.address(provider, &rule.client, back, &rule.scopes.join(" ")))
    }

    /// Finds out who has come back, and gives them the cookie of their session.
    async fn finish(&self, known: &mut Known<'_>, rule: &Arc<SignIn>, attempt: Attempt, back: String) -> Result<(), Trouble> {
        if let Some(error) = field(known, "error") {
            let about = field(known, "error_description").unwrap_or_default();
            let what = if error == "access_denied" { DENIED } else { FAILED };
            return Err((what, printable(&format!("The provider says {error}. {about}"))));
        }
        let code = field(known, "code").ok_or_else(|| (FAILED, "The provider sent no code.".to_owned()))?;
        let slot = ASKED.take(known.client.ip()).ok_or_else(|| {
            let text =
                format!("At this moment {} others are on their way back, or {} from the network of this one.", ASKED.most, ASKED.of_one);
            (BUSY, text)
        })?;
        let (claims, keep) = shared(known, rule);
        let question = Question {
            source: self.source.clone(),
            rule: rule.clone(),
            secret: self.secret.clone(),
            attempt,
            code,
            back,
            issuers: known.fields("iss").map(decoded).collect(),
            claims,
            keep,
            limit: Instant::now() + LIMIT,
        };
        let session = question.answer(slot).await?;
        let text = session.to_text().map_err(|why| (TOO_LONG, why))?;
        let mut nonce = [0; 12];
        rand::fill(&mut nonce).map_err(|_| (FAILED, "The system gives no random numbers.".to_owned()))?;
        let seal = self.seal.get().ok_or_else(|| (FAILED, "This server has no key for the sessions.".to_owned()))?;
        let sealed = seal.seal(Purpose::Session, &realm(known, rule), text.as_bytes(), nonce);
        set_cookie(known, SESSION, &sealed, session.until.saturating_sub(here().second()));
        Ok(())
    }

    fn say(&self, why: &str) {
        note(&self.said, why);
    }
}

/// A cookie counts only for the host, the provider and the client that it was made for.
fn realm(known: &Known, rule: &SignIn) -> String {
    let host = known.header(b"host").next().map(known::host).unwrap_or_default();
    format!("{}\n{}\n{}", String::from_utf8_lossy(&host), rule.issuer, rule.client)
}

/// Whether nobody on the way can read along: TLS up to here, or a server in front that has it, or this machine itself.
fn is_safe(known: &Known) -> bool {
    let (visitor, near) = (&known.visitor, known.visitor.peer.ip());
    // A connection over a unix socket has no address.
    let has_front = known.client != visitor.peer || near.is_loopback() || near.is_unspecified();
    // Whoever is in front may say so without being trusted: that only refuses.
    let is_told_http = || known.header(b"x-forwarded-proto").any(|scheme| scheme.eq_ignore_ascii_case(b"http"));
    known.is_secure() || has_front && known.front_tls.is_none() && !is_told_http()
}

/// Whether a browser asks for a page to show. A script could not do anything with the pages of the provider.
fn is_for_a_page(known: &Known) -> bool {
    let is_html = |kinds: &[u8]| kinds.to_ascii_lowercase().windows(9).any(|part| part == b"text/html");
    let mode = known.header(b"sec-fetch-mode").next();
    known.method() == b"GET" && mode.map_or_else(|| known.header(b"accept").any(is_html), |mode| mode == b"navigate")
}

/// The address that the provider sends people back to.
fn way_back(known: &Known, rule: &SignIn) -> Option<String> {
    Some(origin(known)? + &rule.back)
}

/// Where every address of this site begins. Only a browser on this machine accepts one without TLS.
fn origin(known: &Known) -> Option<String> {
    let host = std::str::from_utf8(known.header(b"host").next()?).ok().filter(|host| !host.is_empty())?;
    let name = String::from_utf8(known::host(host.as_bytes())).ok()?;
    let ip = name.trim_matches(['[', ']']).parse::<IpAddr>();
    let is_here = name == "localhost" || name.ends_with(".localhost") || ip.is_ok_and(|ip| ip.is_loopback());
    let scheme = if is_here && !known.is_secure() { "http" } else { "https" };
    Some(format!("{scheme}://{host}"))
}

/// Whether somebody is one of those that `for` names.
fn is_meant(session: &Session, rule: &SignIn) -> bool {
    missing(session, rule).is_none()
}

/// The first claim that `for` wants and that has none of the right values.
fn missing<'r>(session: &Session, rule: &'r SignIn) -> Option<&'r str> {
    let has = |(name, wanted): &&(String, Vec<String>)| {
        let is_wanted = |text: &str| wanted.iter().any(|one| one == text);
        match name.as_str() {
            "sub" => is_wanted(&session.sub),
            "email" => session.email.as_deref().is_some_and(is_wanted),
            "name" => session.name.as_deref().is_some_and(is_wanted),
            _ => session.claims.iter().filter(|(own, _)| own == name).any(|(_, value)| match value {
                Value::List(all) => all.iter().filter_map(token::text).any(is_wanted),
                one => token::text(one).is_some_and(is_wanted),
            }),
        }
    };
    rule.needs.iter().find(|need| !has(need)).map(|(name, _)| name.as_str())
}

/// What `{login}` and `{login.NAME}` stand for. Nothing in it begins a line of its own.
pub fn write(session: &Session, name: &str, out: &mut Vec<u8>) {
    let text = match name {
        "" => session.email.as_ref().or(Some(&session.sub)),
        "sub" => Some(&session.sub),
        "email" => session.email.as_ref(),
        "name" => session.name.as_ref(),
        _ => return token::write(session.claims.iter().find(|(own, _)| own == name).map(|(_, value)| value), out),
    };
    out.extend(text.into_iter().flat_map(|text| text.bytes()).filter(|byte| !byte.is_ascii_control()));
}

/// Whether a cookie of jetgate may be in there.
pub fn has_own(lines: &[u8]) -> bool {
    HAS_DOORS.load(Relaxed) && lines.split(|byte| *byte == b'_').any(|part| part.starts_with(&OWN[2..]))
}

/// Whether one cookie, its name first, is one of jetgate.
pub fn is_own(cookie: &[u8]) -> bool {
    cookie.starts_with(OWN)
}

/// The cookies of a request without those of jetgate.
pub fn others(cookies: &[u8]) -> Vec<u8> {
    let all = cookies.split(|byte| *byte == b';').map(<[u8]>::trim_ascii);
    all.filter(|one| !one.is_empty() && !is_own(one)).collect::<Vec<_>>().join(&b"; "[..])
}

/// Takes the cookies of jetgate out of the lines of a request, from `start` on.
pub fn clean(head: &mut Vec<u8>, start: usize) {
    if !has_own(&head[start..]) {
        return;
    }
    let lines = head.split_off(start);
    for line in lines.split_inclusive(|byte| *byte == b'\n') {
        match line.iter().position(|byte| *byte == b':') {
            Some(end) if line[..end].eq_ignore_ascii_case(b"cookie") => {
                let others = others(&line[end + 1..]);
                if !others.is_empty() {
                    write_field(b"cookie", &others, head);
                }
            }
            _ => head.extend_from_slice(line),
        }
    }
}

/// The lines of a request without the cookies of jetgate.
pub fn without_own(lines: &[u8]) -> Cow<'_, [u8]> {
    if !has_own(lines) {
        return Cow::Borrowed(lines);
    }
    let mut rest = lines.to_vec();
    clean(&mut rest, 0);
    Cow::Owned(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_application_sees_a_cookie_of_jetgate() {
        let first = "GET / HTTP/1.1\r\n";
        let clean = |lines: &str| {
            let mut head = [first, lines].concat().into_bytes();
            clean(&mut head, first.len());
            String::from_utf8(head).unwrap()
        };
        let lines = "Host: a\r\nCookie: a=1; __Host-jetgate=x; b=2\r\ncookie: __Host-jetgate-login=y\r\nX: __Host-jetgate\r\n";
        assert_eq!(clean(lines), [first, lines].concat());
        HAS_DOORS.store(true, Relaxed);
        assert_eq!(clean(lines), [first, "Host: a\r\ncookie: a=1; b=2\r\nX: __Host-jetgate\r\n"].concat());
    }
}
