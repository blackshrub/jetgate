//! Gets the certificates of a server from an issuer such as Let's Encrypt and renews them, without any work for its owner.
#![forbid(unsafe_code)]
mod acme;
mod client;
mod der;
mod json;
mod store;
mod text;

use acme::{Account, Issued, Problem};
use der::Certificate;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use std::{
    collections::HashMap,
    io, mem,
    net::{IpAddr, Shutdown, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use store::Tries;

/// Who gives the certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issuer {
    /// The address of its directory.
    pub directory: String,
    /// The directory of its test server. After a failure an order has to go through there first.
    pub staging: Option<String>,
    pub email: Option<String>,
    /// ID and key of an account that was made on its website, for the issuers that want it.
    pub binding: Option<(String, String)>,
}

impl Default for Issuer {
    fn default() -> Self {
        Self {
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            staging: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_string()),
            email: None,
            binding: None,
        }
    }
}

/// What the server has to answer while an issuer checks its names. Shared with the threads that take requests.
#[derive(Default)]
pub struct Answers {
    /// Usually zero, and then nobody has to look any further.
    count: AtomicUsize,
    waiting: RwLock<Waiting>,
}

#[derive(Default)]
struct Waiting {
    tokens: HashMap<String, String>,
    names: HashMap<String, Arc<CertifiedKey>>,
}

impl Answers {
    /// The whole answer to `/.well-known/acme-challenge/TOKEN` over HTTP.
    pub fn token(&self, token: &str) -> Option<String> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.waiting.read().unwrap_or_else(PoisonError::into_inner).tokens.get(token).cloned()
    }

    /// The certificate for a handshake in which the client offers only the protocol `acme-tls/1`, by the name that it asks for.
    pub fn name(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.waiting.read().unwrap_or_else(PoisonError::into_inner).names.get(&name.to_ascii_lowercase()).cloned()
    }

    fn change(&self, change: impl FnOnce(&mut Waiting)) {
        let mut waiting = self.waiting.write().unwrap_or_else(PoisonError::into_inner);
        change(&mut waiting);
        self.count.store(waiting.tokens.len() + waiting.names.len(), Ordering::Release);
    }

    fn add_token(&self, token: &str, answer: String) {
        self.change(|waiting| drop(waiting.tokens.insert(token.to_string(), answer)));
    }

    fn add_name(&self, name: String, certificate: Arc<CertifiedKey>) {
        self.change(|waiting| drop(waiting.names.insert(name, certificate)));
    }

    fn remove(&self, tokens: &[String], names: &[String]) {
        self.change(|waiting| {
            tokens.iter().for_each(|token| drop(waiting.tokens.remove(token)));
            names.iter().for_each(|name| drop(waiting.names.remove(name)));
        });
    }
}

/// Ends the work from another thread.
#[derive(Default)]
pub struct Control {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    stopped: bool,
    woken: bool,
    /// The pauses after failures are to end.
    hurried: bool,
    /// The connection to an issuer that may be waited for right now.
    socket: Option<TcpStream>,
}

impl Control {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `run` returns within a second, also if it looks up a name, connects or waits for an answer.
    pub fn stop(&self) {
        let mut state = self.state();
        state.stopped = true;
        if let Some(socket) = state.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.changed.notify_all();
    }

    /// Looks at the clock again now instead of after the pause.
    pub fn wake(&self) {
        self.state().woken = true;
        self.changed.notify_all();
    }

    /// Tries again now what has failed, instead of after the pause, but at most once a minute for the same names.
    /// It may also be called before `run`.
    pub fn try_now(&self) {
        self.state().hurried = true;
        self.wake();
    }

    fn stopped(&self) -> bool {
        self.state().stopped
    }

    /// Remembers the connection, so that `stop` can end the wait for an answer.
    fn hold(&self, socket: &TcpStream) -> io::Result<()> {
        let mut state = self.state();
        if state.stopped {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        state.socket = Some(socket.try_clone()?);
        Ok(())
    }

    /// Sleeps. True if the work is to end.
    pub fn wait(&self, time: Duration) -> bool {
        let wait = self.changed.wait_timeout_while(self.state(), time, |state| !state.stopped && !state.woken);
        let mut state = wait.unwrap_or_else(PoisonError::into_inner).0;
        state.woken = false;
        state.stopped
    }
}

/// One certificate for all these names: domains and public addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub names: Vec<String>,
    pub issuer: Issuer,
    /// A kind of certificate that the issuer offers. Without one it takes its usual kind, for addresses the short-lived one.
    pub profile: Option<String>,
}

pub struct Settings {
    /// Where keys and certificates are kept. Only this user may read it.
    pub folder: PathBuf,
    /// Authorities that are trusted for the connection to an issuer besides the public ones.
    pub roots: Vec<CertificateDer<'static>>,
    pub control: Arc<Control>,
    /// Seconds since 1970.
    pub clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

#[derive(Debug)]
pub enum Event {
    /// To be used from now on for these names.
    Ready { names: Vec<String>, chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>, until: u64 },
    /// What is in use stays in use. `again` is the time of the next attempt. A start repeats it while the pause lasts.
    Failed { names: Vec<String>, why: String, again: u64 },
}

/// Seconds after the first failure, the second and so on. The last one repeats.
const PAUSES: [u64; 6] = [60, 300, 1800, 7200, 21600, 86400];

/// Seconds until the issuer is asked again when to renew, if it does not say.
const ASK_AGAIN: u64 = 21600;

/// Seconds between two tries for the same names, also if the owner asks for one.
const AT_LEAST: u64 = 60;

/// Keeps the wanted certificates in the folder and up to date until it is stopped. It needs a thread of its own.
pub fn run(settings: &Settings, wanted: &[Wanted], answers: &Answers, mut tell: impl FnMut(Event)) {
    let mut tasks: Vec<_> = wanted.iter().filter(|wanted| !wanted.names.is_empty()).map(Task::new).collect();
    for task in &mut tasks {
        task.resume(settings, &mut tell);
    }
    let mut accounts = Accounts { settings, open: HashMap::new() };
    loop {
        for task in &mut tasks {
            if settings.control.stopped() {
                return;
            }
            if task.tries.next <= (settings.clock)() {
                task.work(&mut accounts, answers, &mut tell);
            }
        }
        if mem::take(&mut settings.control.state().hurried) {
            let now = (settings.clock)();
            tasks.iter_mut().for_each(|task| task.hurry(now));
        }
        // At least once an hour, because the clock may have been changed.
        let next = tasks.iter().map(|task| task.tries.next).min().unwrap_or(u64::MAX);
        if settings.control.wait(Duration::from_secs(next.saturating_sub((settings.clock)()).min(3600))) {
            return;
        }
    }
}

fn ready(certificate: &Certificate, issued: Issued) -> Event {
    let chain = issued.chain.into_iter().map(CertificateDer::from).collect();
    Event::Ready { names: certificate.names.clone(), chain, key: PrivatePkcs8KeyDer::from(issued.key).into(), until: certificate.until }
}

/// The accounts in use, by the directory of their issuer.
struct Accounts<'a> {
    settings: &'a Settings,
    open: HashMap<String, Account>,
}

impl Accounts<'_> {
    fn get(&mut self, issuer: &Issuer) -> Result<&mut Account, Problem> {
        if !self.open.contains_key(&issuer.directory) {
            let (settings, control) = (self.settings, &self.settings.control);
            let key = store::account(&settings.folder, &issuer.directory)?;
            let client = client::Client::new(&settings.roots, control.clone())?;
            self.open.insert(issuer.directory.clone(), Account::open(client, control.clone(), issuer, &key)?);
        }
        self.open.get_mut(&issuer.directory).ok_or_else(|| "The account is gone.".into())
    }
}

/// The work for one certificate.
struct Task<'a> {
    wanted: &'a Wanted,
    names: Vec<String>,
    /// Its folder in the store.
    entry: String,
    held: Option<Certificate>,
    /// When to renew it.
    renew: u64,
    /// `next` is also the time of the next work if nothing has failed.
    tries: Tries,
}

impl<'a> Task<'a> {
    fn new(wanted: &'a Wanted) -> Self {
        let name = |name: &String| name.parse::<IpAddr>().map_or_else(|_| name.to_ascii_lowercase(), |address| address.to_string());
        let mut names: Vec<_> = wanted.names.iter().map(name).collect();
        let mut seen = std::collections::HashSet::new();
        names.retain(|name| seen.insert(name.clone()));
        let entry = store::entry(&names, &wanted.issuer.directory, wanted.profile.as_deref());
        Self { wanted, names, entry, held: None, renew: 0, tries: Tries::default() }
    }

    /// Goes on where the last run ended, so that a restart asks the issuer nothing, however often it happens.
    fn resume(&mut self, settings: &Settings, tell: &mut impl FnMut(Event)) {
        let now = (settings.clock)();
        self.tries = store::load_tries(&settings.folder, &self.entry).unwrap_or(Tries { ask: now + ASK_AGAIN, ..Tries::default() });
        // The clock may have been wrong when this was written, and no pause is longer than the last one.
        let (tries, latest) = (&mut self.tries, now + PAUSES[PAUSES.len() - 1]);
        tries.failures = tries.failures.min(PAUSES.len());
        tries.last = tries.last.min(now);
        tries.next = if tries.failures == 0 { now } else { tries.next.min(latest) };
        tries.ask = tries.ask.min(latest);
        match store::load(&settings.folder, &self.entry) {
            Ok(Some((certificate, issued))) if certificate.until > now => {
                tell(ready(&certificate, issued));
                self.renew = certificate.from + (certificate.until - certificate.from) / 3 * 2;
                self.held = Some(certificate);
            }
            Ok(_) => {}
            Err(why) => tell(Event::Failed { names: self.names.clone(), why, again: self.tries.next.max(now) }),
        }
        if self.tries.next > now {
            tell(Event::Failed { names: self.tries.names.clone(), why: self.tries.why.clone(), again: self.tries.next });
        }
    }

    /// Ends the pause after a failure. It still counts as one, so the test server of the issuer goes first.
    fn hurry(&mut self, now: u64) {
        if self.tries.failures > 0 {
            self.tries.failures = 1;
            self.tries.next = self.tries.next.min(self.tries.last.min(now) + AT_LEAST);
        }
    }

    /// Whether the certificate has all these names and need not be renewed yet.
    fn is_good_for(&self, names: &[String], now: u64) -> bool {
        now < self.renew && self.held.as_ref().is_some_and(|held| names.iter().all(|name| held.names.contains(name)))
    }

    fn work(&mut self, accounts: &mut Accounts, answers: &Answers, tell: &mut impl FnMut(Event)) {
        let settings = accounts.settings;
        let now = (settings.clock)();
        if self.tries.failures == 0 && now >= self.tries.ask {
            self.ask_when(accounts, now);
        }
        if self.tries.failures == 0 && self.is_good_for(&self.names, now) {
            self.tries.next = self.renew.min(self.tries.ask);
            return;
        }
        let pause = PAUSES[self.tries.failures.min(PAUSES.len() - 1)];
        // Written down as failed before it begins: a server that breaks down on the way must not try again at each start.
        let mut tries = Tries {
            failures: self.tries.failures + 1,
            last: now,
            next: now + pause,
            ask: self.tries.ask,
            names: self.names.clone(),
            why: "The server stopped during the last try.".to_string(),
        };
        let (mut names, mut failed, mut is_saved) = (self.names.clone(), None::<Problem>, false);
        if let Err(why) = store::save_tries(&settings.folder, &self.entry, &tries) {
            // A certificate could not be kept either.
            names.clear();
            failed = Some(why.into());
        }
        while !names.is_empty() && !(failed.is_some() && self.is_good_for(&names, now)) {
            match self.order(&names, accounts, answers, now) {
                Ok((certificate, issued)) => {
                    let saved = store::save(&settings.folder, &self.entry, &issued);
                    tell(ready(&certificate, issued));
                    let life = certificate.until.saturating_sub(certificate.from);
                    // Not at once again, also when the clock is wrong and the new one looks old already.
                    self.tries.ask = now + (life / 4).clamp(60, 86400);
                    self.renew = (certificate.from + life / 3 * 2).max(self.tries.ask);
                    self.held = Some(certificate);
                    is_saved = saved.is_ok();
                    if let Err(why) = saved {
                        tell(Event::Failed { names: names.clone(), why, again: self.renew });
                    }
                    break;
                }
                // The names without a problem go ahead without the others.
                Err(problem) => {
                    let before = names.len();
                    names.retain(|name| !problem.names.contains(name));
                    if names.len() == before {
                        names.clear();
                        accounts.open.clear();
                    }
                    let failed = failed.get_or_insert_default();
                    if !failed.why.is_empty() {
                        failed.why.push(' ');
                    }
                    failed.why.push_str(&problem.why);
                    failed.names.extend(problem.names);
                    failed.wait = failed.wait.max(problem.wait);
                }
            }
        }
        tries.ask = self.tries.ask;
        let Some(problem) = failed else {
            self.tries = Tries { next: self.renew.min(tries.ask), ask: tries.ask, ..Tries::default() };
            // Without the certificate in the store, a restart has to wait before it orders another one.
            if is_saved {
                self.keep(settings);
            }
            return;
        };
        if settings.control.stopped() {
            return;
        }
        tries.next = (settings.clock)() + pause.max(problem.wait);
        tries.why = problem.why;
        if !names.is_empty() && !problem.names.is_empty() {
            tries.names = problem.names;
        }
        self.tries = tries;
        self.keep(settings);
        tell(Event::Failed { names: self.tries.names.clone(), why: self.tries.why.clone(), again: self.tries.next });
    }

    /// If this fails, what was written before the try holds: the pause after a restart is only shorter then.
    fn keep(&self, settings: &Settings) {
        let _ = store::save_tries(&settings.folder, &self.entry, &self.tries);
    }

    /// Asks the issuer for the best time to renew. Without an answer it is after two thirds of the lifetime.
    fn ask_when(&mut self, accounts: &mut Accounts, now: u64) {
        let Some(held) = &self.held else { return };
        let said = held.id().and_then(|id| accounts.get(&self.wanted.issuer).ok()?.renewal(&id));
        self.tries.ask = now + said.map_or(ASK_AGAIN, |(_, _, wait)| wait);
        self.keep(accounts.settings);
        if let Some((from, until, _)) = said
            && !(from..=until).contains(&self.renew)
        {
            let mut random = [0; 8];
            let _ = aws_lc_rs::rand::fill(&mut random);
            self.renew = (from + u64::from_be_bytes(random) % (until - from).max(1)).min(held.until);
        }
    }

    /// One order. After a failure the test server of the issuer has to agree first, so the limits of the real one are not used up.
    fn order(&self, names: &[String], accounts: &mut Accounts, answers: &Answers, now: u64) -> Result<(Certificate, Issued), Problem> {
        let (issuer, profile) = (&self.wanted.issuer, self.wanted.profile.as_deref());
        if let Some(staging) = issuer.staging.clone().filter(|_| self.tries.failures > 0) {
            let staging = Issuer { directory: staging, staging: None, binding: None, ..issuer.clone() };
            accounts.get(&staging)?.order(names, profile, None, answers, now)?;
        }
        let replaces = self.held.as_ref().and_then(Certificate::id);
        let issued = accounts.get(issuer)?.order(names, profile, replaces.as_deref(), answers, now)?;
        let certificate = issued.chain.first().and_then(|first| Certificate::read(first)).ok_or("The new certificate is broken.")?;
        Ok((certificate, issued))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, path::Path, sync::atomic::AtomicU64, sync::mpsc, thread, time::Instant};

    /// Works in a thread of its own until the test stops it.
    struct Run {
        control: Arc<Control>,
        events: mpsc::Receiver<Event>,
        thread: thread::JoinHandle<()>,
    }

    impl Run {
        fn start(folder: &Path, time: &Arc<AtomicU64>, hurried: bool, wanted: Vec<Wanted>) -> Self {
            let (control, time) = (Arc::new(Control::default()), time.clone());
            if hurried {
                control.try_now();
            }
            let clock = Box::new(move || time.load(Ordering::SeqCst));
            let settings = Settings { folder: folder.into(), roots: Vec::new(), control: control.clone(), clock };
            let (send, events) = mpsc::channel();
            let thread = thread::spawn(move || run(&settings, &wanted, &Answers::default(), |event| send.send(event).unwrap()));
            Self { control, events, thread }
        }

        /// The names of the next failure, why it failed, and when the next try is.
        fn failure(&self) -> (String, String, u64) {
            match self.events.recv_timeout(Duration::from_secs(60)).unwrap() {
                Event::Failed { names, why, again } => (names.join(" "), why, again),
                Event::Ready { names, .. } => panic!("a certificate for {names:?}"),
            }
        }

        fn stop(self) {
            self.control.stop();
            self.thread.join().unwrap();
            assert!(self.events.try_recv().is_err());
        }
    }

    fn wanted(names: &str, listener: &str) -> Wanted {
        let issuer = Issuer { directory: format!("https://{listener}/dir"), staging: None, email: None, binding: None };
        Wanted { names: names.split(' ').map(str::to_string).collect(), issuer, profile: None }
    }

    #[test]
    fn pauses_grow_and_a_stop_is_prompt() {
        let folder = store::tests::Folder::new("run");
        let (time, control) = (Arc::new(AtomicU64::new(1_800_000_000)), Arc::new(Control::default()));
        let issuer = Issuer { directory: "https://127.0.0.1:1/dir".into(), staging: None, email: None, binding: None };
        let wanted = |name: &str| Wanted { names: vec![name.into()], issuer: issuer.clone(), profile: None };
        let wanted = [wanted("Kept.example"), wanted("new.example")];
        let entry = Task::new(&wanted[0]).entry;
        store::save(&folder.0, &entry, &store::tests::issued("kept.example", 1_800_000_000)).unwrap();
        let clock = time.clone();
        let clock = Box::new(move || clock.load(Ordering::SeqCst));
        let settings = Settings { folder: folder.0.clone(), roots: Vec::new(), control: control.clone(), clock };
        let (send, events) = mpsc::channel();
        let thread = thread::spawn(move || run(&settings, &wanted, &Answers::default(), |event| send.send(event).unwrap()));
        let next = || events.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(matches!(next(), Event::Ready { names, until, .. } if names == ["kept.example"] && until == 1_800_000_000 + 6 * 86400));
        for pause in [60, 300, 1800] {
            let Event::Failed { names, why, again } = next() else { panic!("no failure") };
            assert_eq!((names, again), (vec!["new.example".to_string()], time.load(Ordering::SeqCst) + pause));
            assert_eq!(why, "No connection to 127.0.0.1. May this server open connections to port 1?");
            time.store(again, Ordering::SeqCst);
            control.wake();
        }
        let asked = Instant::now();
        control.stop();
        thread.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_restart_keeps_the_pause_until_the_owner_asks() {
        const START: u64 = 1_800_000_000;
        let (folder, time) = (store::tests::Folder::new("restart"), Arc::new(AtomicU64::new(START)));
        // An issuer that hangs up on everyone and counts.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (place, asked) = (listener.local_addr().unwrap().to_string(), Arc::new(AtomicU64::new(0)));
        let count = asked.clone();
        thread::spawn(move || {
            for _connection in listener.incoming() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let asked = || asked.load(Ordering::SeqCst);
        let start = |hurried: bool, names: &[&str]| {
            Run::start(&folder.0, &time, hurried, names.iter().map(|names| wanted(names, &place)).collect())
        };
        let run = start(false, &["a.example"]);
        let first = run.failure();
        assert_eq!((first.0.as_str(), first.2, asked()), ("a.example", START + 60, 1));
        run.stop();
        // Again and again. The new name shows that the work has come past the old one.
        for count in 2..5 {
            let new = format!("new{count}.example");
            let run = start(false, &["a.example", &new]);
            assert_eq!(run.failure(), first);
            assert_eq!((run.failure().0, asked()), (new, count));
            run.stop();
        }
        time.store(START + 60, Ordering::SeqCst);
        let run = start(false, &["a.example"]);
        assert_eq!((run.failure().2, asked()), (START + 60 + 300, 5));
        // The owner asks, but the last try is not a minute ago.
        run.control.try_now();
        thread::sleep(Duration::from_millis(200));
        assert_eq!(asked(), 5);
        time.store(START + 120, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.failure().2, asked()), (START + 120 + 300, 6));
        run.stop();
        // The same with a restart between the two tries.
        let run = start(true, &["a.example"]);
        assert_eq!(run.failure().2, START + 120 + 300);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(asked(), 6);
        time.store(START + 180, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.failure().2, asked()), (START + 180 + 300, 7));
        run.stop();
        // Other names do not wait, and a damaged file stops nothing.
        let run = start(false, &["a.example www.a.example"]);
        assert_eq!((run.failure().2, asked()), (START + 180 + 60, 8));
        run.stop();
        let entry = Task::new(&wanted("a.example", &place)).entry;
        std::fs::write(folder.0.join(entry).join("tries.json"), "{\"failures\":").unwrap();
        let run = start(false, &["a.example"]);
        assert_eq!((run.failure().2, asked()), (START + 180 + 60, 9));
        run.stop();
    }

    #[test]
    fn a_stop_is_prompt_whatever_the_issuer_does() {
        let (folder, time) = (store::tests::Folder::new("hang"), Arc::new(AtomicU64::new(1_800_000_000)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let start = |name: &str| Run::start(&folder.0, &time, false, vec![wanted(name, &address.to_string())]);
        let stop = |run: Run| {
            let asked = Instant::now();
            run.stop();
            // If it did not look for the stop, it would take about ten. A busy disk can hold up the file that it writes at the end.
            assert!(asked.elapsed() < Duration::from_secs(5), "{:?}", asked.elapsed());
        };
        // It takes the connection and never answers.
        let run = start("a.example");
        let (mut silent, _) = listener.accept().unwrap();
        silent.read_exact(&mut [0]).unwrap();
        stop(run);
        // Once its queue is full, nobody gets a connection any more.
        let connect = || TcpStream::connect_timeout(&address, Duration::from_millis(250)).ok();
        let _queue: Vec<_> = std::iter::from_fn(connect).collect();
        let run = start("b.example");
        thread::sleep(Duration::from_millis(500));
        stop(run);
    }

    #[test]
    fn a_try_that_never_ends_counts_as_failed() {
        let (folder, time) = (store::tests::Folder::new("cut"), Arc::new(AtomicU64::new(1_800_000_000)));
        // It takes the connection and says nothing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let wanted = wanted("a.example", &listener.local_addr().unwrap().to_string());
        let run = Run::start(&folder.0, &time, false, vec![wanted.clone()]);
        let _connection = listener.accept().unwrap();
        // This is what a server leaves behind that breaks down now.
        let left = store::load_tries(&folder.0, &Task::new(&wanted).entry).unwrap();
        assert_eq!((left.failures, left.last, left.next), (1, 1_800_000_000, 1_800_000_060));
        run.stop();
        let run = Run::start(&folder.0, &time, false, vec![wanted]);
        let why = "The server stopped during the last try.";
        assert_eq!(run.failure(), ("a.example".to_string(), why.to_string(), 1_800_000_060));
        run.stop();
    }
}
