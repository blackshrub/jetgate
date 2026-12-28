//! Gets the keys for tokens from their issuers. One thread asks, and the workers look at what it has found.
use crate::{
    certificates::{Running, roots, state},
    clock, faults, say,
    setup::Live,
    signin,
};
use ::signin::Provider;
use certificates::{Client, Control, entry, write};
use config::model::{SignIn, Token, TokenKeys};
use std::{
    collections::{HashMap, HashSet},
    fs,
    hash::{BuildHasher, RandomState},
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock},
    thread,
    time::Duration,
};
use tokens::{
    Keys,
    issuer::{Answer, Issuer, LONGEST, Place},
};

/// The folder for the last good key sets, below the one for what has to outlive a restart.
const FOLDER: &str = "issuers";
/// How many names of keys wait for an answer at most, because anybody can make them up.
const MOST: usize = 1000;
/// For how many seconds a key that the issuer did not have counts as one that nobody has.
const BELIEVED: u64 = 30;

/// All issuers of a configuration.
pub type Issuers = HashMap<Place, Arc<Source>>;

/// What is known about the keys of an issuer. The next configuration with the same issuer goes on with it.
pub struct Source {
    /// The last good set is in this file.
    file: String,
    /// Only the thread that asks needs these: how far the talk is, and the last problem that was said.
    talk: Mutex<(Issuer, String)>,
    /// The workers need these two, so nobody holds them for longer than it takes to put something in or to take it out.
    keys: RwLock<Option<Arc<Keys>>>,
    issuer: String,
    /// The address where the issuer describes itself. `None` when the configuration names that of its keys.
    description: Option<String>,
    provider: RwLock<Option<Result<Arc<Provider>, String>>>,
    missing: Mutex<Missing>,
    /// Makes short names of long ones.
    names: RandomState,
}

/// The names of keys that tokens have and that are in no key set.
#[derive(Default)]
struct Missing {
    /// Nobody knows yet whether the issuer has these.
    open: HashSet<u64>,
    /// The issuer did not have these when it was asked. After this second, it may have got them.
    gone: HashSet<u64>,
    until: u64,
    /// Wakes the thread that asks.
    control: Arc<Control>,
}

/// The issuers of these tokens. What is known about one from before stays known.
pub fn of<'a>(
    tokens: impl Iterator<Item = &'a Token>,
    sign_ins: impl Iterator<Item = &'a Arc<SignIn>>,
    before: Option<&Issuers>,
) -> Issuers {
    let tokens = tokens.filter_map(|token| match &token.keys {
        TokenKeys::Issuer(place) => Some(place.clone()),
        TokenKeys::File(_) => None,
    });
    let known = |place: &Place| before.and_then(|before| before.get(place)).cloned();
    let source = |place: Place| (known(&place).unwrap_or_else(|| Arc::new(Source::new(&place))), place);
    tokens.chain(sign_ins.map(|rule| place(rule))).map(source).map(|(source, place)| (place, source)).collect()
}

/// Where the provider of a login says what it can do and which keys it has.
pub fn place(rule: &SignIn) -> Place {
    // Some write their own name with a slash at the end.
    Place {
        address: rule.issuer.clone(),
        names: ["", "/"].map(|end| rule.issuer.trim_end_matches('/').to_owned() + end).into(),
        keys: None,
    }
}

/// Has a thread look after the keys of all issuers. Those from before a restart are in use at once. The thread from `before` ends first.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    before.iter().for_each(Running::stop);
    signin::unlock(&live.sign_ins);
    let sources: Vec<_> = live.issuers.values().cloned().collect();
    if sources.is_empty() {
        return None;
    }
    let control = Arc::<Control>::default();
    for source in &sources {
        lock(&source.missing).control = control.clone();
        source.restore();
    }
    let client = Client::new(&roots(), control.clone());
    let client = client.map_err(|why| say::error!("{why} No issuer can be asked for the keys of its tokens.")).ok()?;
    let own = control.clone();
    let thread = thread::spawn(move || {
        before.into_iter().for_each(|before| _ = before.thread.join());
        faults::again(|| run(&sources, &client, &own), |pause| _ = own.wait(pause));
    });
    Some(Running { control, thread })
}

/// Asks whoever is due, until the server does not need it any more.
fn run(sources: &[Arc<Source>], client: &Client, control: &Control) {
    while !control.stopped() {
        let now = clock::now() / 1000;
        let next = sources.iter().map(|source| (source.due(now), source)).min_by_key(|(due, _)| *due);
        let Some((due, source)) = next else { return };
        if due > now {
            control.wait(Duration::from_secs(due - now));
        } else {
            source.ask(client, control);
        }
    }
}

impl Source {
    fn new(place: &Place) -> Self {
        Self {
            file: entry(&place.names, &place.address, place.keys.as_deref()) + ".json",
            talk: Mutex::new((Issuer::new(place.clone()), String::new())),
            keys: RwLock::default(),
            issuer: place.address.clone(),
            // It is the first thing that is asked for.
            description: place.keys.is_none().then(|| Issuer::new(place.clone()).question().1),
            provider: RwLock::default(),
            missing: Mutex::default(),
            names: RandomState::new(),
        }
    }

    /// The newest keys. As long as there are none, no token can be good.
    pub fn keys(&self) -> Option<Arc<Keys>> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether the issuer may have a key for this token, which is not in the set that was `used`. Then it is asked for it, and the
    /// next request with the token knows more. If this is false, nobody has the key.
    pub fn may_have(&self, token: &[u8], used: Option<&Arc<Keys>>) -> bool {
        // The name of the key is in the head, and that is the same in all tokens with this key.
        let name = self.names.hash_one(token.split(|byte| *byte == b'.').next());
        let mut missing = lock(&self.missing);
        // Newer keys have come since the check.
        if !is_same(self.keys().as_ref(), used) {
            return true;
        }
        if missing.gone.contains(&name) && clock::now() / 1000 < missing.until {
            return false;
        }
        if missing.open.len() < MOST && missing.open.insert(name) {
            missing.control.wake();
        }
        true
    }

    /// Uses the keys from before the server was started again, so that nobody has to wait for an issuer that does not answer.
    fn restore(&self) {
        let mut talk = lock(&self.talk);
        if talk.0.keys().is_none() && fs::read(state().join(FOLDER).join(&self.file)).is_ok_and(|set| talk.0.restore(&set).is_ok()) {
            self.show(&talk.0);
        }
    }

    /// Has the workers use the keys that the issuer has now.
    fn show(&self, issuer: &Issuer) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = issuer.keys().cloned();
    }

    /// When the issuer has to be asked next.
    fn due(&self, now: u64) -> u64 {
        let is_missing = !lock(&self.missing).open.is_empty();
        let mut talk = lock(&self.talk);
        if is_missing {
            talk.0.unknown(now);
        }
        talk.0.question().0
    }

    /// Asks the issuer one question. The next one may be due at once, because the first answer can be where the keys are.
    fn ask(&self, client: &Client, control: &Control) {
        let address = lock(&self.talk).0.question().1;
        let asked = lock(&self.missing).open.clone();
        let found = client.fetch(&address, LONGEST);
        // It was cut short, and the next thread asks again.
        if control.stopped() {
            return;
        }
        let now = clock::now() / 1000;
        let mut talk = lock(&self.talk);
        let (issuer, said) = &mut *talk;
        let before = issuer.keys().cloned();
        let set = found.map_err(|why| issuer.failed(now, &why)).and_then(|(status, max_age, body)| {
            issuer.answer(now, &Answer { status, max_age, body: &body })?;
            Ok(body)
        });
        if self.description.as_ref() == Some(&address) {
            let about = set.as_ref().map_err(String::clone);
            self.describe(about.and_then(|about| Provider::read(&self.issuer, about)));
        }
        let trouble = match set {
            Ok(_) if is_same(before.as_ref(), issuer.keys()) => return,
            Ok(set) => {
                self.show(issuer);
                self.settle(asked, before.is_some(), now);
                let kept = self.keep(&set);
                kept.err().map(|why| format!("{why} After a restart, nobody gets in with a token until {address} has answered."))
            }
            Err(why) => {
                let rest = if before.is_some() { "The keys from before stay in use" } else { "Until there are keys, nobody gets in" };
                let end = if why.ends_with(['.', '?']) { "" } else { "." };
                Some(format!("{why}{end} {rest}."))
            }
        };
        match trouble {
            Some(trouble) if *said != trouble => {
                say::error!("{trouble}");
                *said = trouble;
            }
            None if before.is_none() || !said.is_empty() => {
                say::info!("The keys from {address} are here and in use.");
                said.clear();
            }
            _ => {}
        }
    }

    /// A new set has come. If a key that was asked for is not in it, nobody has it.
    fn settle(&self, asked: HashSet<u64>, had_keys: bool, now: u64) {
        let mut missing = lock(&self.missing);
        // Without any keys, those of good tokens were missing too. Whoever still lacks one says so again.
        missing.open.retain(|name| had_keys && !asked.contains(name));
        if !asked.is_empty() {
            (missing.gone, missing.until) = (asked, now + BELIEVED);
        }
    }

    /// Keeps a good set for the next start.
    fn keep(&self, set: &[u8]) -> Result<(), String> {
        let folder = state().join(FOLDER);
        if fs::read(folder.join(&self.file)).is_ok_and(|kept| kept == set) {
            return Ok(());
        }
        write(&folder, &[(&self.file, String::from_utf8_lossy(set).into_owned())])
    }

    /// What the issuer says about its login, or why that is not enough. `None` until it has answered.
    pub fn provider(&self) -> Option<Result<Arc<Provider>, String>> {
        self.provider.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Keeps what a login needs. Trouble does not replace what was good.
    fn describe(&self, found: Result<Provider, String>) {
        let mut provider = self.provider.write().unwrap_or_else(PoisonError::into_inner);
        if found.is_ok() || !matches!(*provider, Some(Ok(_))) {
            *provider = Some(found.map(Arc::new));
        }
    }
}

fn is_same(one: Option<&Arc<Keys>>, other: Option<&Arc<Keys>>) -> bool {
    one.map(Arc::as_ptr) == other.map(Arc::as_ptr)
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}
