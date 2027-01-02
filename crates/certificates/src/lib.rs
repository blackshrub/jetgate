//! Gets the certificates of a server from an issuer such as Let's Encrypt and renews them, without any work for its owner.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::unwrap_used))]
mod acme;
mod client;
mod der;
mod dns;
mod hosts;
#[cfg(test)]
mod liar;
mod local;
mod route53;
mod store;
mod text;
mod update;

use acme::{Account, Issued, Problem};
pub use client::{Client, Timed};
pub use der::{Certificate, covers};
pub use dns::{Dns, Way};
pub use hosts::DnsHost;
pub use local::{Authority, Leaf, NAMED, Root};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    sign::CertifiedKey,
};
use std::{
    collections::{HashMap, VecDeque},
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
pub use store::{entry, write};
pub use text::{base64, day, from_base64};
use tokens::json;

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
    /// The way to prove names in the DNS. Without one they are proven over HTTP and TLS, and names with a star not at all.
    pub dns: Option<Dns>,
}

impl Default for Issuer {
    fn default() -> Self {
        Self {
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            staging: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_string()),
            email: None,
            binding: None,
            dns: None,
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
    /// Tokens and answers of other servers, the newest last.
    lent: VecDeque<(String, String)>,
}

/// So many answers of other servers are kept. Nobody says when they are not needed any more.
const MOST_LENT: usize = 1000;

impl Answers {
    /// The whole answer to `/.well-known/acme-challenge/TOKEN` over HTTP.
    pub fn token(&self, token: &str) -> Option<String> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let waiting = self.waiting.read().unwrap_or_else(PoisonError::into_inner);
        let lent = || waiting.lent.iter().find(|(known, _)| known == token).map(|(_, answer)| answer);
        waiting.tokens.get(token).or_else(lent).cloned()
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
        self.count.store(waiting.tokens.len() + waiting.names.len() + waiting.lent.len(), Ordering::Release);
    }

    /// Gives this answer too. Another server for the same names has ordered a certificate, and the issuer may ask here.
    pub fn lend(&self, answer: &str) {
        let Some((token, _)) = answer.split_once('.') else { return };
        self.change(|waiting| {
            waiting.lent.retain(|(known, _)| known != token);
            waiting.lent.push_back((token.to_owned(), answer.to_owned()));
            if waiting.lent.len() > MOST_LENT {
                waiting.lent.pop_front();
            }
        });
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
    /// How many records are in the DNS, or may be.
    records: usize,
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

    /// Whether the work is to end.
    pub fn stopped(&self) -> bool {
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

    /// Waits until no record of an order is left in the DNS, but not longer than `most`. For a program that is about to end after `stop`:
    /// without its thread, nobody would take them away.
    pub fn wait_for_records(&self, most: Duration) {
        drop(self.changed.wait_timeout_while(self.state(), most, |state| state.records > 0));
    }

    fn count_record(&self) {
        self.state().records += 1;
    }

    fn forget_records(&self, number: usize) {
        self.state().records -= number;
        self.changed.notify_all();
    }

    /// Nobody waits for the connection any more.
    fn release(&self) {
        self.state().socket = None;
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
    /// Chains and keys that another program got for these names. The best of them is used at once, also when that program renews it
    /// later, and one is ordered only when it is due.
    pub files: Vec<Files>,
}

/// A chain, its key, and a file with the password of the key if it is locked.
pub type Files = (PathBuf, PathBuf, Option<PathBuf>);

/// Whether the certificates in these files, each with its key, can be used at once for all of these names. If not, it says why.
pub fn check(files: &[Files], names: &[String], now: u64) -> Result<(), String> {
    let found = store::look_for_all(files, names, now)?;
    let is_lost = |name: &&String| !found.iter().any(|(one, _)| covers(&one.names, name));
    let lacks: Vec<_> = names.iter().filter(is_lost).map(String::as_str).collect();
    if lacks.is_empty() { Ok(()) } else { Err(format!("The certificate that is there is not for {}.", lacks.join(", "))) }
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
    /// To be used from now on for these names. Others keep what they have.
    Ready { names: Vec<String>, chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>, until: u64 },
    /// What is in use stays in use. `again` is the time of the next attempt. A start repeats it while the pause lasts.
    Failed { names: Vec<String>, why: String, again: u64 },
    /// The issuer is about to ask for this answer. Other servers for the same names have to have it before the call returns.
    Proof(String),
    /// A record that could not be taken out of the DNS, and why.
    Left(String),
}

/// Seconds after the first failure, the second and so on. The last one repeats.
const PAUSES: [u64; 6] = [60, 300, 1800, 7200, 21600, 86400];

/// Seconds until the issuer is asked again when to renew, if it does not say.
const ASK_AGAIN: u64 = 21600;

/// Seconds between two tries for the same names, also if the owner asks for one.
const AT_LEAST: u64 = 60;

/// Keeps the wanted certificates in the folder and up to date until it is stopped. It needs a thread of its own. What it tells comes with
/// the place of what was wanted, because a certificate may have names that somebody else here wants too.
pub fn run(settings: &Settings, wanted: &[Wanted], answers: &Answers, mut tell: impl FnMut(usize, Event)) {
    let wanted = wanted.iter().enumerate().filter(|(_, wanted)| !wanted.names.is_empty());
    let mut tasks: Vec<_> = wanted.map(|(place, wanted)| (place, Task::new(wanted))).collect();
    for (place, task) in &mut tasks {
        task.resume(settings, &mut |event| tell(*place, event));
    }
    let mut accounts = Accounts { settings, open: HashMap::new() };
    loop {
        for (place, task) in &mut tasks {
            if settings.control.stopped() {
                return;
            }
            if task.tries.next <= (settings.clock)() {
                task.work(&mut accounts, answers, &mut |event| tell(*place, event));
            }
        }
        if mem::take(&mut settings.control.state().hurried) {
            let now = (settings.clock)();
            tasks.iter_mut().for_each(|(_, task)| task.hurry(now));
        }
        // At least once an hour, because the clock may have been changed.
        let next = tasks.iter().map(|(_, task)| task.tries.next).min().unwrap_or(u64::MAX);
        if settings.control.wait(Duration::from_secs(next.saturating_sub((settings.clock)()).min(3600))) {
            return;
        }
    }
}

fn ready(certificate: &Certificate, issued: &Issued) -> Event {
    let chain = issued.chain.iter().cloned().map(CertificateDer::from).collect();
    Event::Ready { names: certificate.names.clone(), chain, key: issued.key.clone_key(), until: certificate.until }
}

/// The accounts in use, by the directory of their issuer.
struct Accounts<'a> {
    settings: &'a Settings,
    open: HashMap<String, Account>,
}

impl Accounts<'_> {
    /// The account, set to prove names in the way of this issuer.
    fn over(&mut self, issuer: &Issuer) -> Result<&mut Account, Problem> {
        let account = self.get(issuer)?;
        account.dns.clone_from(&issuer.dns);
        Ok(account)
    }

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
    /// What came from the files of another program, until it is in the store too.
    brought: Option<Issued>,
    /// The key in use is locked, in the files of another program. It is not written into the store, where it would lie open.
    is_locked: bool,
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
        Self { wanted, names, entry, held: None, brought: None, is_locked: false, renew: 0, tries: Tries::default() }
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
        if let Err(why) = self.load(settings, now, tell) {
            tell(Event::Failed { names: self.names.clone(), why, again: self.tries.next.max(now) });
        }
        if let Err(why) = self.look(now, tell)
            && self.held.is_none()
        {
            let why = format!("{why} A new one is ordered.");
            tell(Event::Failed { names: self.names.clone(), why, again: self.tries.next.max(now) });
        }
        // Until there is one for all names, the others keep the one that they have.
        let lacks = |held: &Certificate| self.names.iter().filter(|name| !covers(&held.names, name)).cloned().collect();
        let lacks: Vec<_> = self.held.as_ref().map(lacks).unwrap_or_default();
        if !lacks.is_empty() {
            let others = store::look_for_all(&self.wanted.files, &lacks, now).unwrap_or_default();
            others.iter().for_each(|(certificate, issued)| tell(ready(certificate, issued)));
        }
        if self.tries.next > now {
            tell(Event::Failed { names: self.tries.names.clone(), why: self.tries.why.clone(), again: self.tries.next });
        }
    }

    /// Takes what is in the store, if it is good for today.
    fn load(&mut self, settings: &Settings, now: u64, tell: &mut impl FnMut(Event)) -> Result<(), String> {
        let found = store::load(&settings.folder, &self.entry)?;
        if let Some((certificate, issued)) = found.filter(|(certificate, _)| (certificate.from..certificate.until).contains(&now)) {
            tell(ready(&certificate, &issued));
            self.renew = certificate.renewal();
            self.held = Some(certificate);
        }
        Ok(())
    }

    /// Takes what another program keeps in its files, if that is better than what is here. It may go on renewing for as long as it likes.
    /// If there is nothing for today, it says why.
    fn look(&mut self, now: u64, tell: &mut impl FnMut(Event)) -> Result<(), String> {
        if self.wanted.files.is_empty() {
            return Ok(());
        }
        let is_better = |found: &Certificate, held: &Certificate| {
            (found.lasts(now) || found.until > held.until) && found.rank(&self.names) > held.rank(&self.names)
        };
        let (found, issued, is_locked) = store::look(&self.wanted.files, &self.names, now)?;
        if self.held.as_ref().is_none_or(|held| is_better(&found, held)) {
            tell(ready(&found, &issued));
            self.renew = found.renewal();
            (self.held, self.brought, self.is_locked) = (Some(found), (!is_locked).then_some(issued), is_locked);
            if self.is_good_for(&self.names, now) {
                // Whatever went wrong before, nothing has to be ordered now.
                self.tries = Tries { next: now, ask: self.tries.ask, ..Tries::default() };
            }
        }
        Ok(())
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
        now < self.renew && self.held.as_ref().is_some_and(|held| names.iter().all(|name| covers(&held.names, name)))
    }

    fn work(&mut self, accounts: &mut Accounts, answers: &Answers, tell: &mut impl FnMut(Event)) {
        let settings = accounts.settings;
        let now = (settings.clock)();
        // A machine can start with a wrong clock. What was not good for that day may be good now.
        if self.held.is_none() && self.load(settings, now, tell).is_ok() && self.is_good_for(&self.names, now) {
            self.tries = Tries { next: now, ask: self.tries.ask, ..Tries::default() };
        }
        let _ = self.look(now, tell);
        if let Some(issued) = self.brought.take() {
            // From now on a restart finds it, also when the other program is gone with all its files.
            let _ = store::save(&settings.folder, &self.entry, &issued);
            self.keep(settings);
        }
        self.show(settings);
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
        // If a name fails, the others can wait for it as long as the old certificate does: it is good for all of them.
        let can_wait = |task: &Self, names: &[String]| {
            task.held.as_ref().is_some_and(|held| held.lasts(now) && names.iter().all(|name| covers(&held.names, name)))
        };
        while !names.is_empty() && !(failed.is_some() && can_wait(self, &names)) {
            match self.order(&names, accounts, answers, now, &mut *tell) {
                Ok((certificate, issued)) => {
                    let saved = store::save(&settings.folder, &self.entry, &issued);
                    tell(ready(&certificate, &issued));
                    let life = certificate.until.saturating_sub(certificate.from);
                    // Not at once again, also when the clock is wrong and the new one looks old already.
                    self.tries.ask = now + (life / 4).clamp(60, 86400);
                    self.renew = (certificate.from + life / 3 * 2).max(self.tries.ask);
                    (self.held, self.is_locked) = (Some(certificate), false);
                    self.show(settings);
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
                    // A name and its star fail for the same reason, which is told once.
                    if !failed.why.contains(&problem.why) {
                        if !failed.why.is_empty() {
                            failed.why.push(' ');
                        }
                        failed.why.push_str(&problem.why);
                    }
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

    /// Lets other programs find the certificate by its name.
    fn show(&self, settings: &Settings) {
        if self.held.is_some() && !self.is_locked {
            let _ = store::link(&settings.folder, &self.entry, &self.names);
        }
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
    fn order(
        &self,
        names: &[String],
        accounts: &mut Accounts,
        answers: &Answers,
        now: u64,
        tell: &mut dyn FnMut(Event),
    ) -> Result<(Certificate, Issued), Problem> {
        let (issuer, profile) = (&self.wanted.issuer, self.wanted.profile.as_deref());
        if let Some(staging) = issuer.staging.clone().filter(|_| self.tries.failures > 0) {
            let staging = Issuer { directory: staging, staging: None, binding: None, ..issuer.clone() };
            accounts.over(&staging)?.order(names, profile, None, answers, now, tell)?;
        }
        let replaces = self.held.as_ref().and_then(Certificate::id);
        let issued = accounts.over(issuer)?.order(names, profile, replaces.as_deref(), answers, now, tell)?;
        let certificate = issued.chain.first().and_then(|first| Certificate::read(first)).ok_or("The new certificate is broken.")?;
        // Issuing a certificate can take time. Its start can be later than the start of the order.
        let received = (accounts.settings.clock)();
        if !(certificate.from..certificate.until).contains(&received) {
            return Err("The new certificate is outside its validity period. Check the server clock and the issuer.".into());
        }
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
            let thread = thread::spawn(move || run(&settings, &wanted, &Answers::default(), |_, event| send.send(event).unwrap()));
            Self { control, events, thread }
        }

        /// The names of the next failure, why it failed, and when the next try is.
        fn failure(&self) -> (String, String, u64) {
            match self.events.recv_timeout(Duration::from_secs(60)).unwrap() {
                Event::Failed { names, why, again } => (names.join(" "), why, again),
                other => panic!("no failure: {other:?}"),
            }
        }

        /// When the certificate ends that comes next.
        fn ready(&self) -> u64 {
            match self.events.recv_timeout(Duration::from_secs(60)).unwrap() {
                Event::Ready { until, .. } => until,
                other => panic!("no certificate: {other:?}"),
            }
        }

        fn stop(self) {
            self.control.stop();
            self.thread.join().unwrap();
            assert!(self.events.try_recv().is_err());
        }
    }

    fn wanted(names: &str, listener: &str) -> Wanted {
        let issuer = Issuer { directory: format!("https://{listener}/dir"), staging: None, email: None, binding: None, dns: None };
        Wanted { names: names.split(' ').map(str::to_string).collect(), issuer, profile: None, files: Vec::new() }
    }

    #[test]
    fn pauses_grow_and_a_stop_is_prompt() {
        let folder = store::tests::Folder::new("run");
        let (time, control) = (Arc::new(AtomicU64::new(1_800_000_000)), Arc::new(Control::default()));
        let issuer = Issuer { directory: "https://127.0.0.1:1/dir".into(), staging: None, email: None, binding: None, dns: None };
        let wanted = |name: &str| Wanted { names: vec![name.into()], issuer: issuer.clone(), profile: None, files: Vec::new() };
        let wanted = [wanted("Kept.example"), wanted("new.example")];
        let entry = Task::new(&wanted[0]).entry;
        store::save(&folder.0, &entry, &store::tests::issued("kept.example", 1_800_000_000)).unwrap();
        let clock = time.clone();
        let clock = Box::new(move || clock.load(Ordering::SeqCst));
        let settings = Settings { folder: folder.0.clone(), roots: Vec::new(), control: control.clone(), clock };
        let (send, events) = mpsc::channel();
        let thread = thread::spawn(move || run(&settings, &wanted, &Answers::default(), |_, event| send.send(event).unwrap()));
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
        assert!(asked.elapsed() < Duration::from_secs(20));
    }

    /// An issuer that hangs up on everyone, and how many have asked it.
    fn rude_issuer() -> (String, impl Fn() -> u64) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (place, asked) = (listener.local_addr().unwrap().to_string(), Arc::new(AtomicU64::new(0)));
        let count = asked.clone();
        thread::spawn(move || {
            for connection in listener.incoming() {
                // Some machines have a program that asks every new port with plain HTTP. Only a greeting of TLS is ours.
                let (Ok(mut connection), mut first) = (connection, [0]) else { continue };
                // It hangs up when this round ends. Who notices that looks at the number at once.
                if connection.read_exact(&mut first).is_ok() && first == [0x16] {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        (place, move || asked.load(Ordering::SeqCst))
    }

    #[test]
    fn a_locked_key_of_another_program_is_used_and_stays_where_it_is() {
        const START: u64 = 1_800_000_000;
        const DAY: u64 = 86400;
        let (folder, others) = (store::tests::Folder::new("unlocked"), store::tests::Folder::new("locked"));
        let (time, (place, asked)) = (Arc::new(AtomicU64::new(START)), rude_issuer());
        store::save(&others.0, "other", &store::tests::issued("a.example", START - DAY)).unwrap();
        let file = |name: &str| others.0.join("other").join(name);
        let password = store::tests::lock(&file("key.pem"), &file("locked.pem"));
        let mut wanted = wanted("a.example", &place);
        wanted.files = vec![(file("chain.pem"), file("locked.pem"), Some(password))];
        let entry = Task::new(&wanted).entry;
        let run = Run::start(&folder.0, &time, false, vec![wanted]);
        assert_eq!(run.ready(), START + 5 * DAY);
        // By the time that a new one is due, all is written that would be.
        time.store(START + 4 * DAY, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.failure().2, asked()), (START + 4 * DAY + 60, 1));
        run.stop();
        let written: Vec<_> = std::fs::read_dir(folder.0.join(entry)).unwrap().map(|file| file.unwrap().file_name()).collect();
        assert_eq!(written, ["tries.json"]);
        assert!(!folder.0.join("live").exists());
    }

    #[test]
    fn what_another_program_got_is_used_at_once_and_again_after_it_renews() {
        const START: u64 = 1_800_000_000;
        const DAY: u64 = 86400;
        let (folder, others) = (store::tests::Folder::new("own"), store::tests::Folder::new("others"));
        let (time, (place, asked)) = (Arc::new(AtomicU64::new(START)), rude_issuer());
        let mut wanted = wanted("a.example", &place);
        wanted.files = vec![(others.0.join("other/chain.pem"), others.0.join("other/key.pem"), None)];
        // The other program gets certificates for six days.
        let renew = |at: u64| store::save(&others.0, "other", &store::tests::issued("a.example", at)).unwrap();
        let start = || Run::start(&folder.0, &time, false, vec![wanted.clone()]);
        let text = |path: &Path| std::fs::read_to_string(path).unwrap();
        // A newer certificate on disk is no use before its first day. Resume with the valid external one.
        store::save(&folder.0, &Task::new(&wanted).entry, &store::tests::issued("a.example", START + 2 * DAY)).unwrap();
        renew(START - DAY);
        let run = start();
        assert_eq!(run.ready(), START + 5 * DAY);
        // Everybody finds it by its name, and a restart also when the other program is gone.
        let live = folder.0.join("live/a.example/chain.pem");
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !live.exists() {
            assert!(std::time::Instant::now() < end, "it is not in the store");
            thread::sleep(Duration::from_millis(5));
        }
        run.stop();
        assert_eq!(text(&live), text(&wanted.files[0].0));
        std::fs::remove_dir_all(&others.0).unwrap();
        let run = start();
        assert_eq!(run.ready(), START + 5 * DAY);
        // The other program renews it in time.
        renew(START + 3 * DAY);
        time.store(START + 3 * DAY + 1, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.ready(), asked()), (START + 9 * DAY, 0));
        // The next time it does not. Then one is ordered, and the old one stays until the new one is here.
        time.store(START + 7 * DAY + 1, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.failure().2, asked()), (START + 7 * DAY + 1 + 60, 1));
        // It was only late.
        renew(START + 7 * DAY);
        time.store(START + 7 * DAY + 61, Ordering::SeqCst);
        run.control.wake();
        assert_eq!((run.ready(), asked()), (START + 13 * DAY, 1));
        run.stop();
        assert_eq!(text(&live), text(&wanted.files[0].0));
    }

    #[test]
    fn each_name_keeps_the_certificate_that_it_has_until_there_is_one_for_all() {
        const START: u64 = 1_800_000_000;
        let (folder, others) = (store::tests::Folder::new("joint"), store::tests::Folder::new("each"));
        let (time, (place, asked)) = (Arc::new(AtomicU64::new(START)), rude_issuer());
        let mut wanted = wanted("a.example www.a.example new.a.example", &place);
        for name in ["a.example", "www.a.example"] {
            store::save(&others.0, name, &store::tests::issued(name, START)).unwrap();
            wanted.files.push((others.0.join(name).join("chain.pem"), others.0.join(name).join("key.pem"), None));
        }
        // Also after a restart, when one of them is in the store already.
        for round in 1..=2 {
            let run = Run::start(&folder.0, &time, false, vec![wanted.clone()]);
            let mut names: Vec<_> = (0..2).map(|_| run.events.recv_timeout(Duration::from_secs(60)).unwrap()).collect();
            names.sort_by_key(|event| format!("{event:?}").len());
            let names = names.into_iter().map(|event| if let Event::Ready { names, .. } = event { names.concat() } else { String::new() });
            assert_eq!(names.collect::<Vec<_>>(), ["a.example", "www.a.example"], "{round}");
            assert_eq!(run.failure().0, "a.example www.a.example new.a.example");
            assert_eq!(asked(), 1);
            run.stop();
        }
    }

    #[test]
    fn files_that_are_no_good_are_named_and_a_new_one_is_ordered() {
        const START: u64 = 1_800_000_000;
        let (folder, others) = (store::tests::Folder::new("none"), store::tests::Folder::new("bad"));
        for (entry, name, at) in [
            ("old", "a.example", START - 10 * 86400),
            ("other", "b.example", START),
            ("star", "*.a.example", START),
            ("later", "b.example", START + 2 * 86400),
        ] {
            store::save(&others.0, entry, &store::tests::issued(name, at)).unwrap();
        }
        let file = |entry: &str, name: &str| others.0.join(entry).join(name);
        let pair = |entry: &str| (file(entry, "chain.pem"), file(entry, "key.pem"), None);
        let check = |files: &[Files], names: &str| {
            let names: Vec<_> = names.split(' ').map(str::to_owned).collect();
            check(files, &names, START).map_err(|why| why.replace(&format!("{}/", others.0.display()), ""))
        };
        let say = |text: &str| Err(text.to_owned());
        assert_eq!(check(&[pair("other")], "b.example"), Ok(()));
        assert_eq!(
            check(&[pair("later")], "b.example"),
            say("The certificate in later/chain.pem is not valid yet. Use a certificate that is valid now.")
        );
        assert_eq!(check(&[pair("later"), pair("other")], "b.example"), Ok(()));
        assert_eq!(check(&[pair("old"), pair("star")], "x.a.example"), Ok(()));
        assert_eq!(check(&[pair("old")], "a.example"), say("The certificate in old/chain.pem ended on 2027-01-11."));
        assert_eq!(check(&[pair("other")], "b.example c.example"), say("The certificate that is there is not for c.example."));
        assert_eq!(check(&[pair("other"), pair("old"), pair("star")], "b.example x.a.example"), Ok(()));
        assert_eq!(check(&[pair("star")], "a.example"), say("The certificate in star/chain.pem is not for a.example."));
        let gone = "none/chain.pem cannot be read: No such file or directory (os error 2).";
        assert_eq!(check(&[pair("none")], "a.example"), say(gone));
        let mixed = (file("other", "chain.pem"), file("old", "key.pem"), None);
        let why = "The certificate in other/chain.pem and the key in old/key.pem do not belong together, or one of them is broken.";
        assert_eq!(check(&[mixed], "b.example"), say(why));
        // A key that is locked needs its password.
        let locked = file("other", "locked.pem");
        let password = store::tests::lock(&file("other", "key.pem"), &locked);
        let files = |password| [(file("other", "chain.pem"), locked.clone(), password)];
        assert_eq!(check(&files(Some(password)), "b.example"), Ok(()));
        let why = check(&files(None), "b.example").unwrap_err();
        assert!(why.starts_with("The private key in the file other/locked.pem is locked with a password."), "{why}");

        let (time, (place, asked)) = (Arc::new(AtomicU64::new(START)), rude_issuer());
        let mut wanted = wanted("a.example", &place);
        wanted.files = vec![pair("old")];
        let run = Run::start(&folder.0, &time, false, vec![wanted]);
        assert!(run.failure().1.ends_with("ended on 2027-01-11. A new one is ordered."));
        assert_eq!((run.failure().2, asked()), (START + 60, 1));
        run.stop();
    }

    #[test]
    fn a_restart_keeps_the_pause_until_the_owner_asks() {
        const START: u64 = 1_800_000_000;
        let (folder, time) = (store::tests::Folder::new("restart"), Arc::new(AtomicU64::new(START)));
        let (place, asked) = rude_issuer();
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
            assert!(asked.elapsed() < Duration::from_secs(8), "{:?}", asked.elapsed());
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
    fn answers_for_other_servers_too() {
        let answers = Answers::default();
        answers.add_token("own", "own.thumb".to_owned());
        ["other.thumb", "other.newer", "no dot"].iter().for_each(|answer| answers.lend(answer));
        assert_eq!(answers.token("own").as_deref(), Some("own.thumb"));
        assert_eq!((answers.token("other").as_deref(), answers.token("no dot")), (Some("other.newer"), None));
        (0..MOST_LENT).for_each(|number| answers.lend(&format!("{number}.thumb")));
        assert_eq!((answers.token("other"), answers.token("0").as_deref()), (None, Some("0.thumb")), "the oldest makes room");
        answers.remove(&["own".to_owned(), "0".to_owned()], &[]);
        assert_eq!((answers.token("own"), answers.token("0").as_deref()), (None, Some("0.thumb")), "only its own order is over");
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
