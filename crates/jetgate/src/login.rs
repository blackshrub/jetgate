//! Checks the names and passwords of visitors. That takes as long as hundreds of requests with a good hash, so threads of their own do it,
//! and once for all files of a page.
use crate::{
    careless, clock,
    known::Known,
    later::Later,
    runtime::{self, here, sleep},
    say, server,
    setup::{self, Live},
    shares::Shares,
};
use aws_lc_rs::{hmac, rand::SystemRandom};
use config::model::Users;
use config::{model::Login, tree::At};
use passwords::{Mistake, Passwords, credentials};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, ErrorKind},
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, PoisonError, RwLock,
        atomic::{
            AtomicBool,
            Ordering::{Acquire, Release},
        },
    },
    time::{Duration, SystemTime},
};

/// So many signs of a name that somebody has tried are kept.
const LONGEST_NAME: usize = 100;
/// For so many seconds a right password is not checked again.
const REMEMBERED: u64 = 300;
/// So long a visitor waits for the check at most.
const PATIENCE: Duration = Duration::from_secs(30);
/// So many lines of a file are named that let nobody in.
const NAMED: usize = 10;

static CHECKS: Later = Later::wide("passwords", 5);
/// So many passwords wait for their check, and so many of them from one network. The others wait until one of those is done.
static PLACES: Shares = Shares::new(256, 8);
static RIGHT: LazyLock<Right> = LazyLock::new(|| Right {
    key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).expect("the kernel has random numbers"),
    sums: RwLock::default(),
});

/// The name of who has come in, or the status for somebody who does not.
pub type Outcome = Result<Vec<u8>, u16>;
/// What a check has found, and for which login.
pub type Found<'s> = Option<(&'s Login, Outcome)>;
/// The files with passwords of a configuration.
pub type Books = HashMap<Users, Arc<Book>>;

/// The passwords that were right in the last minutes. Of each there is only a sum, which nobody can make without the key.
struct Right {
    key: hmac::Key,
    /// Until which second each of them counts.
    sums: RwLock<HashMap<[u8; 32], u64>>,
}

/// A file with passwords.
pub struct Book {
    path: Option<PathBuf>,
    seen: RwLock<Seen>,
}

/// What a file was like at the last look.
#[derive(Default)]
struct Seen {
    second: Option<u64>,
    /// When it was changed, its size and its number.
    state: Option<(SystemTime, u64, u64)>,
    passwords: Option<Arc<Passwords>>,
    /// What the log says about it already.
    said: String,
}

/// Everything that a check needs.
struct Question {
    passwords: Arc<Passwords>,
    name: Vec<u8>,
    password: Vec<u8>,
    is_listed: bool,
    /// Stands for this password in the line of the file. Without a line that lets the name in, there is none.
    sum: Option<[u8; 32]>,
}

/// The files of these logins. What is known about one from before stays known.
pub fn books<'a>(logins: impl Iterator<Item = &'a Login>, base: &Path, before: Option<&Books>) -> Books {
    let book = |users: &Users| {
        let (path, passwords) = match users {
            Users::File(file) => (Some(base.join(file)), None),
            Users::Here(text) => (None, Some(text)),
        };
        let known = before.and_then(|before| before.get(users)).filter(|book| book.path == path);
        known.cloned().unwrap_or_else(|| {
            let passwords = passwords.map(|text| Arc::new(Passwords::read(text.as_bytes()).0));
            Arc::new(Book { path, seen: RwLock::new(Seen { passwords, ..Seen::default() }) })
        })
    };
    logins.map(|login| (login.users.clone(), book(&login.users))).collect()
}

/// What somebody should know about the files with passwords before the server uses them.
pub fn notes(live: &Live, base: &Path) -> Vec<(At, String)> {
    let (mut all, mut seen) = (Vec::new(), HashSet::new());
    for (_, area) in setup::blocks(&live.config) {
        let Some(login) = area.settings.login.as_ref().filter(|login| seen.insert(&login.users)) else { continue };
        let texts = match &login.users {
            Users::File(file) => {
                let path = base.join(file);
                match fs::read(&path) {
                    Ok(text) => [complain(&path, &Passwords::read(&text).1), Vec::from_iter(careless::weak(&path, &text))].concat(),
                    Err(e) => vec![trouble(&path, &e)],
                }
            }
            Users::Here(text) => {
                let said = |mistake: Mistake| format!("\"login\" does not let {} in: {}", mistake.name, mistake.why);
                Passwords::read(text.as_bytes()).1.into_iter().map(said).collect()
            }
        };
        all.extend(texts.into_iter().map(|text| (area.at, text)));
    }
    all
}

fn trouble(path: &Path, e: &io::Error) -> String {
    let file = path.display();
    let cure = match e.kind() {
        ErrorKind::NotFound => format!("Make it with: htpasswd -B -c {file} NAME"),
        ErrorKind::PermissionDenied => "Let the user that runs jetgate read it".to_owned(),
        _ => "Write the path of a file with a line NAME:HASH for everybody".to_owned(),
    };
    format!("{file}: nobody gets in with a password of this file, because it cannot be read: {e}. {cure}")
}

/// Names the lines that let nobody in.
fn complain(path: &Path, mistakes: &[Mistake]) -> Vec<String> {
    let file = path.display();
    let note = |Mistake { line, name, why }: &Mistake| {
        format!("{file}:{line}: nobody gets in with this line, because {why}. Make a new one with: htpasswd -B {file} {name:?}")
    };
    let more = mistakes.len().saturating_sub(NAMED);
    let rest = (more > 0).then(|| format!("{file}: nobody gets in with {more} more lines of this file"));
    mistakes.iter().take(NAMED).map(note).chain(rest).collect()
}

/// Whether the visitor comes in, if that is known without a check of the password.
pub fn known(known: &Known, login: &Login) -> Option<Outcome> {
    if let Some((_, outcome)) = known.login.as_ref().filter(|(own, _)| *own == login) {
        return Some(outcome.clone());
    }
    match Question::of(known, login) {
        Ok(question) => question.sum.is_some_and(|sum| RIGHT.has(&sum)).then_some(Ok(question.name)),
        Err(status) => Some(Err(status)),
    }
}

/// Why somebody does not come in, for the people who run the server. Nothing for those who have sent no password yet.
pub fn wrong(known: &Known, login: &Login, status: u16) -> Option<String> {
    let header = known.header(b"authorization").next()?;
    match status {
        403 => return Some("The file with the passwords could not be read.".to_owned()),
        401 => {}
        _ => return None,
    }
    let Some((name, _)) = credentials(header) else { return Some("No name and password were sent, but something else.".to_owned()) };
    let is_listed = login.names.is_empty() || login.names.iter().any(|own| own.as_bytes() == name);
    let passwords = known.setup.live.books.get(&login.users).and_then(|book| book.passwords());
    let is_there = passwords.is_some_and(|passwords| passwords.line(&name).is_some());
    let name: String = String::from_utf8_lossy(&name).chars().take(LONGEST_NAME).collect();
    Some(match (is_listed, is_there) {
        (false, _) => format!("The name \"{name}\" is not one of those that may come in here."),
        (_, false) => format!("The name \"{name}\" is not in the file with the passwords."),
        _ => format!("The password for the name \"{name}\" is wrong."),
    })
}

/// Has the password checked. Nobody waits for that but this visitor.
pub async fn check<'s>(known: &mut Known<'s>, login: &'s Login) {
    let outcome = match Question::of(known, login) {
        Ok(question) => question.ask(known.client.ip()).await,
        Err(status) => Err(status),
    };
    known.login = Some((login, outcome));
}

/// The same for a request that is only tried, where nobody else waits.
pub fn check_here<'s>(known: &mut Known<'s>, login: &'s Login) {
    let outcome = Question::of(known, login).and_then(|question| if question.is_right() { Ok(question.name) } else { Err(401) });
    known.login = Some((login, outcome));
}

impl Question {
    fn of(known: &Known, login: &Login) -> Result<Self, u16> {
        let mut headers = known.header(b"authorization");
        let header = headers.next();
        // The application could read the other one.
        if headers.next().is_some() {
            return Err(400);
        }
        let (name, password) = header.and_then(credentials).ok_or(401u16)?;
        let passwords = known.setup.live.books.get(&login.users).and_then(|book| book.passwords()).ok_or(403u16)?;
        let is_listed = login.names.is_empty() || login.names.iter().any(|own| own.as_bytes() == name);
        let sum = passwords.line(&name).filter(|_| is_listed).map(|line| RIGHT.sum(line, &password));
        Ok(Self { passwords, name, password, is_listed, sum })
    }

    async fn ask(self, client: IpAddr) -> Outcome {
        let (mut left, mut pause) = (PATIENCE, Duration::from_millis(5));
        let place = loop {
            if let Some(place) = PLACES.take(client) {
                break place;
            }
            if left.is_zero() {
                return Err(503);
            }
            sleep(pause).await;
            // Most of the files of a page come with the password that was right a moment ago.
            if self.sum.is_some_and(|sum| RIGHT.has(&sum)) {
                return Ok(self.name);
            }
            (left, pause) = (left.saturating_sub(pause), (pause * 2).min(Duration::from_millis(200)));
        };
        let (worker, shared) = server::place().ok_or(503u16)?;
        let (call, make) = runtime::call();
        let (name, is_right) = (self.name.clone(), Arc::new(AtomicBool::new(false)));
        let answer = Arc::downgrade(&is_right);
        let job = move || {
            // Nobody waits for it any more if the visitor has left.
            if answer.strong_count() > 0 {
                let is_right = self.is_right();
                answer.upgrade().iter().for_each(|answer| answer.store(is_right, Release));
            }
            drop(place);
            shared.tell(worker, make);
        };
        here().limit(PATIENCE);
        if !CHECKS.add(Box::new(job)) || call.wait().await.is_err() {
            return Err(503);
        }
        if is_right.load(Acquire) { Ok(name) } else { Err(401) }
    }

    fn is_right(&self) -> bool {
        // Another request with the same password may have been quicker.
        if self.sum.is_some_and(|sum| RIGHT.has(&sum)) {
            return true;
        }
        let is_right = self.passwords.check(&self.name, &self.password) && self.is_listed;
        if let Some(sum) = self.sum.filter(|_| is_right) {
            RIGHT.add(sum);
        }
        is_right
    }
}

impl Right {
    fn sum(&self, line: &[u8], password: &[u8]) -> [u8; 32] {
        let mut context = hmac::Context::with_key(&self.key);
        [&line.len().to_le_bytes()[..], line, password].iter().for_each(|part| context.update(part));
        let mut sum = [0; 32];
        sum.copy_from_slice(context.sign().as_ref());
        sum
    }

    fn has(&self, sum: &[u8; 32]) -> bool {
        let sums = self.sums.read().unwrap_or_else(PoisonError::into_inner);
        sums.get(sum).is_some_and(|until| clock::now() / 1000 < *until)
    }

    fn add(&self, sum: [u8; 32]) {
        let now = clock::now() / 1000;
        let mut sums = self.sums.write().unwrap_or_else(PoisonError::into_inner);
        sums.retain(|_, until| now < *until);
        sums.insert(sum, now + REMEMBERED);
    }
}

impl Book {
    /// The passwords as they are now. A change counts within a second. If the file cannot be read, there are none.
    fn passwords(&self) -> Option<Arc<Passwords>> {
        let now = Some(clock::now() / 1000);
        let seen = self.seen.read().unwrap_or_else(PoisonError::into_inner);
        let Some(path) = &self.path else { return seen.passwords.clone() };
        if seen.second == now {
            return seen.passwords.clone();
        }
        drop(seen);
        let mut seen = self.seen.write().unwrap_or_else(PoisonError::into_inner);
        if seen.second != now {
            seen.second = now;
            seen.look(path);
        }
        seen.passwords.clone()
    }
}

impl Seen {
    fn look(&mut self, path: &Path) {
        let state = fs::metadata(path).and_then(|data| Ok((data.modified()?, data.len(), data.ino())));
        if self.state.is_some() && self.state == state.as_ref().ok().copied() {
            return;
        }
        let text = match state.and_then(|state| Ok((state, fs::read(path)?))) {
            Ok((state, text)) => {
                let (passwords, mistakes) = Passwords::read(&text);
                (self.state, self.passwords) = (Some(state), Some(Arc::new(passwords)));
                complain(path, &mistakes).join("\n")
            }
            Err(e) => {
                (self.state, self.passwords) = (None, None);
                trouble(path, &e)
            }
        };
        if !text.is_empty() && text != self.said {
            say::error!("{text}");
        }
        self.said = text;
    }
}
