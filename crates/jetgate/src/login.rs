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
        Arc, LazyLock, Mutex, PoisonError, RwLock,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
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
/// A file with passwords has no more of them, and no more lines. It may lie in the folder of a site, and its owner shall not take the
/// memory of all others.
const MEGABYTES: u64 = 4;
const LINES: usize = 50_000;

static CHECKS: Later = Later::wide("passwords", 5);
/// Reads the files. One with many lines takes its time, and a worker has other visitors.
static FILES: Later = Later::new("password files", 5);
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
    /// The second of the last look at the file, or 0.
    second: AtomicU64,
    /// Nobody has it while the file is read.
    seen: RwLock<Seen>,
    /// For whoever reads the file.
    turn: Mutex<()>,
}

/// What a file was like at the last look.
#[derive(Default)]
struct Seen {
    /// When it was changed, its size and its number.
    state: Option<State>,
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
            let seen = RwLock::new(Seen { passwords, ..Seen::default() });
            Arc::new(Book { path, second: AtomicU64::new(0), seen, turn: Mutex::default() })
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
                match read(&path) {
                    Ok((_, text)) => [complain(&path, &Passwords::read(&text).1), Vec::from_iter(careless::weak(&path, &text))].concat(),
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
        ErrorKind::FileTooLarge => format!("Keep at most {MEGABYTES} MB and {LINES} lines in it, or ask the application for the login"),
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
    let passwords = match book(known, login) {
        // Who has sent no password needs no file. One that has changed is read first, and not here.
        Some(book) if sent(known).is_ok() => book.passwords()?,
        _ => None,
    };
    match Question::of(known, login, passwords) {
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
    let passwords = book(known, login).and_then(|book| book.seen.read().unwrap_or_else(PoisonError::into_inner).passwords.clone());
    let is_there = passwords.is_some_and(|passwords| passwords.line(&name).is_some());
    let name: String = String::from_utf8_lossy(&name).chars().take(LONGEST_NAME).collect();
    Some(match (is_listed, is_there) {
        (false, _) => format!("The name \"{name}\" is not one of those that may come in here."),
        (_, false) => format!("The name \"{name}\" is not in the file with the passwords."),
        _ => format!("The password for the name \"{name}\" is wrong."),
    })
}

fn book<'s>(known: &Known<'s>, login: &Login) -> Option<&'s Arc<Book>> {
    known.setup.live.books.get(&login.users)
}

/// The name and the password that a visitor has sent.
fn sent(known: &Known) -> Result<(Vec<u8>, Vec<u8>), u16> {
    let mut headers = known.header(b"authorization");
    let header = headers.next();
    // The application could read the other one.
    if headers.next().is_some() {
        return Err(400);
    }
    header.and_then(credentials).ok_or(401)
}

/// Has the password checked. Nobody waits for that but this visitor.
pub async fn check<'s>(known: &mut Known<'s>, login: &'s Login) {
    let passwords = match book(known, login) {
        Some(book) => match book.passwords() {
            Some(passwords) => Ok(passwords),
            None => {
                let book = book.clone();
                FILES.run(Some(PATIENCE), move || book.read()).await.map_err(|_| 503)
            }
        },
        None => Ok(None),
    };
    let outcome = match passwords.and_then(|passwords| Question::of(known, login, passwords)) {
        Ok(question) => question.ask(known.client.ip()).await,
        Err(status) => Err(status),
    };
    known.login = Some((login, outcome));
}

/// The same for a request that is only tried, where nobody else waits.
pub fn check_here<'s>(known: &mut Known<'s>, login: &'s Login) {
    let passwords = book(known, login).and_then(|book| book.read());
    let outcome = Question::of(known, login, passwords).and_then(|question| if question.is_right() { Ok(question.name) } else { Err(401) });
    known.login = Some((login, outcome));
}

impl Question {
    fn of(known: &Known, login: &Login, passwords: Option<Arc<Passwords>>) -> Result<Self, u16> {
        let (name, password) = sent(known)?;
        let passwords = passwords.ok_or(403u16)?;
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
    /// The passwords as they are now, or none if the file cannot be read. No answer if it has to be read first. A change counts within
    /// a second.
    fn passwords(&self) -> Option<Option<Arc<Passwords>>> {
        let now = clock::now() / 1000;
        let seen = self.seen.read().unwrap_or_else(PoisonError::into_inner);
        let Some(path) = &self.path else { return Some(seen.passwords.clone()) };
        if self.second.load(Relaxed) != now {
            if seen.state.is_none() || seen.state != fs::metadata(path).and_then(|about| state_of(&about)).ok() {
                return None;
            }
            self.second.store(now, Relaxed);
        }
        Some(seen.passwords.clone())
    }

    /// The same, and reads the file if that has to be.
    fn read(&self) -> Option<Arc<Passwords>> {
        // Many can come at once after a change, and the first of them reads for all.
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(passwords) = self.passwords() {
            return passwords;
        }
        let path = self.path.as_ref()?;
        // What was read before goes first, so that the memory never holds both.
        self.second.store(0, Relaxed);
        let before = std::mem::take(&mut *self.seen.write().unwrap_or_else(PoisonError::into_inner));
        drop(before.passwords);
        let new = Seen::of(path, &before.said);
        let passwords = new.passwords.clone();
        *self.seen.write().unwrap_or_else(PoisonError::into_inner) = new;
        self.second.store(clock::now() / 1000, Relaxed);
        passwords
    }
}

/// What changes with a file: its time, its size and its number.
type State = (SystemTime, u64, u64);

fn state_of(about: &fs::Metadata) -> io::Result<State> {
    Ok((about.modified()?, about.len(), about.ino()))
}

/// Reads a file with passwords, if it is one. What is known about it counts for the file that is read: somebody may put another one there
/// at any time.
fn read(path: &Path) -> io::Result<(State, Vec<u8>)> {
    let file = plain::open(path)?;
    let (state, text) = (state_of(&file.metadata()?)?, plain::read_from(&file, MEGABYTES)?);
    if text.iter().filter(|&&sign| sign == b'\n').count() > LINES {
        return Err(io::Error::new(ErrorKind::FileTooLarge, format!("it has more than {LINES} lines")));
    }
    Ok((state, text))
}

impl Seen {
    /// Reads the file. `said` is what the log says about it already.
    fn of(path: &Path, said: &str) -> Self {
        let (state, passwords, text) = match read(path) {
            Ok((state, text)) => {
                let (passwords, mistakes) = Passwords::read(&text);
                (Some(state), Some(Arc::new(passwords)), complain(path, &mistakes).join("\n"))
            }
            Err(e) => (None, None, trouble(path, &e)),
        };
        if !text.is_empty() && text != said {
            say::error!("{text}");
        }
        Self { state, passwords, said: text }
    }
}
