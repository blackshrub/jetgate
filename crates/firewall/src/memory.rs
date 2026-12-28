//! What rules remember from one request to the next: the collections `IP`, `GLOBAL`, `SESSION`, `USER` and `RESOURCE`.
use crate::{template::number, vars::Var};
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    num::NonZeroU64,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Each has a lock of its own, so threads that work for different visitors rarely wait for each other.
const SHARDS: usize = 64;
/// Visitors choose keys, names and values. This is the most that one collection takes of them.
const MOST_VARIABLES: usize = 64;
const LONGEST_KEY: usize = 1 << 10;
const LONGEST_NAME: usize = 1 << 8;
const LONGEST_VALUE: usize = 4 << 10;
/// How many collections are compared when one has to make room.
const COMPARED: usize = 8;
/// What a collection takes besides its key, and a variable besides its name and value, in the lists and tables as well.
const OF_COLLECTION: usize = 256;
const OF_VARIABLE: usize = 96;

/// One store for all threads. It outlives the rules that use it.
pub struct Memory {
    shards: Box<[Mutex<Shard>]>,
    hasher: RandomState,
    /// The applications by their numbers, which another process does not know.
    owners: Mutex<Vec<(u64, Arc<str>)>>,
    /// How many seconds the clock is ahead. Only tests move it.
    ahead: AtomicU64,
}

#[derive(Default)]
struct Shard {
    places: HashMap<Arc<[u8]>, usize>,
    entries: Vec<Entry>,
    /// About how many bytes the collections take, and how many they may.
    size: usize,
    most: usize,
    random: u64,
}

/// One collection, such as everything about one address. Times are seconds since 1970.
struct Entry {
    key: Arc<[u8]>,
    variables: Vec<Variable>,
    made: u64,
    changed: u64,
    /// How many requests changed it.
    changes: u64,
    /// When the variables without a time of their own go.
    lasts: u64,
    /// When the last of its variables goes.
    ends: u64,
    size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    pub name: Box<[u8]>,
    pub value: Kept,
    /// The time that `expirevar` gave it.
    pub ends: Option<u64>,
    /// `deprecatevar` took off what was due until then.
    pub since: u64,
}

/// A collection on its way to the memory of another process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub store: Var,
    pub application: Arc<str>,
    pub key: Box<[u8]>,
    pub variables: Vec<Variable>,
    pub made: u64,
    pub changed: u64,
    pub changes: u64,
    pub lasts: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    Number(i64),
    Text(Box<[u8]>),
}

/// A collection that a request works with.
pub(crate) struct Opened {
    pub store: Var,
    /// The number of the collection, that of its application, and the key that a rule gave it.
    key: Vec<u8>,
    /// Whether this request changed it already.
    changed: bool,
}

/// What a collection says about itself.
#[derive(Default)]
pub(crate) struct Facts {
    pub made: u64,
    pub changed: u64,
    pub changes: u64,
}

impl Memory {
    /// Room for about this many bytes. When they are used up, the collections that expire first make room.
    pub fn new(most: usize) -> Self {
        let hasher = RandomState::new();
        let shards = (0..SHARDS).map(|i| Mutex::new(Shard { most: most / SHARDS, random: hasher.hash_one(i), ..Shard::default() }));
        Self { shards: shards.collect(), hasher, owners: Mutex::default(), ahead: AtomicU64::new(0) }
    }

    /// How many collections it holds. Expired ones count until others need their room.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).entries.len()).sum()
    }

    /// About how many bytes they take.
    pub fn size(&self) -> usize {
        self.shards.iter().map(|s| lock(s).size).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lets time pass, for tests.
    pub fn advance(&self, seconds: u64) {
        self.ahead.fetch_add(seconds, Relaxed);
    }

    pub(crate) fn now(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        now.saturating_add(self.ahead.load(Relaxed))
    }

    /// A number for an application, which has collections of its own.
    pub(crate) fn owner(&self, application: &str) -> u64 {
        let number = self.hasher.hash_one(application);
        let mut owners = lock(&self.owners);
        if !owners.iter().any(|(known, _)| *known == number) {
            owners.push((number, application.into()));
        }
        number
    }

    /// Copies of all collections that hold, except those with a key so long that only this process knows it.
    pub fn all(&self) -> impl Iterator<Item = Collection> {
        let (now, owners) = (self.now(), lock(&self.owners).clone());
        self.shards.iter().flat_map(move |shard| {
            let copy = |e: &Entry| {
                let (store, rest) = e.key.split_first()?;
                let (owner, key) = rest.split_first_chunk()?;
                let (_, application) = owners.iter().find(|(number, _)| *number == u64::from_ne_bytes(*owner))?;
                (e.ends > now && key.len() < LONGEST_KEY).then(|| Collection {
                    store: Var::ALL[usize::from(*store)],
                    application: application.clone(),
                    key: key.into(),
                    variables: e.variables.iter().filter(|v| v.is_left(e.lasts, now)).cloned().collect(),
                    made: e.made,
                    changed: e.changed,
                    changes: e.changes,
                    lasts: e.lasts,
                })
            };
            lock(shard).entries.iter().filter_map(copy).collect::<Vec<_>>()
        })
    }

    /// Puts in a collection from another process, unless this one has counted for the same key already.
    pub fn take(&self, from: Collection) {
        if from.key.len() >= LONGEST_KEY || from.variables.len() > MOST_VARIABLES {
            return;
        }
        let (key, now) = (self.opened(from.store, self.owner(&from.application), &from.key).key, self.now());
        let mut shard = self.shard(&key);
        if shard.find(&key, now).is_some() {
            return;
        }
        let place = shard.make(&key, now);
        let e = &mut shard.entries[place];
        (e.variables, e.made, e.changed, e.changes, e.lasts) = (from.variables, from.made, from.changed, from.changes, from.lasts);
        shard.has_changed(place);
    }

    pub(crate) fn opened(&self, store: Var, owner: u64, key: &[u8]) -> Opened {
        let mut text = Vec::with_capacity(1 + size_of_val(&owner) + key.len().min(LONGEST_KEY));
        text.push(store as u8);
        text.extend_from_slice(&owner.to_ne_bytes());
        if key.len() <= LONGEST_KEY {
            text.extend_from_slice(key);
        } else {
            // Long keys with the same start stay apart by a hash that no visitor can foresee.
            text.extend_from_slice(&key[..LONGEST_KEY - 16]);
            text.extend_from_slice(format!("{:016x}", self.hasher.hash_one(key)).as_bytes());
        }
        Opened { store, key: text, changed: false }
    }

    fn shard(&self, key: &[u8]) -> MutexGuard<'_, Shard> {
        lock(&self.shards[self.hasher.hash_one(key) as usize % SHARDS])
    }

    /// Shows every variable of a collection. There is none before a rule changed something in it.
    pub(crate) fn read(&self, at: &Opened, mut each: impl FnMut(&[u8], &Kept)) -> Option<Facts> {
        let now = self.now();
        let shard = self.shard(&at.key);
        let e = &shard.entries[shard.find(&at.key, now)?];
        e.variables.iter().filter(|v| v.is_left(e.lasts, now)).for_each(|v| each(&v.name, &v.value));
        Some(Facts { made: e.made, changed: e.changed, changes: e.changes })
    }

    /// Changes a collection under its lock. It is made only if `make` says so. Nothing happened if `f` returns nothing.
    fn change<T>(&self, at: &mut Opened, timeout: u64, make: bool, f: impl FnOnce(&mut Vec<Variable>, u64) -> Option<T>) -> Option<T> {
        let now = self.now();
        let mut shard = self.shard(&at.key);
        let place = match shard.find(&at.key, now) {
            Some(i) => i,
            None if make => shard.make(&at.key, now),
            None => return None,
        };
        let e = &mut shard.entries[place];
        let lasts = e.lasts;
        e.variables.retain(|v| v.is_left(lasts, now));
        let result = f(&mut e.variables, now)?;
        e.changed = now;
        e.changes += u64::from(!std::mem::replace(&mut at.changed, true));
        e.lasts = now.saturating_add(timeout);
        shard.has_changed(place);
        Some(result)
    }

    /// Adds to a number that all requests share, and returns the sum.
    pub(crate) fn add(&self, at: &mut Opened, timeout: u64, name: &[u8], n: i64) -> i64 {
        let sum = self.change(at, timeout, name.len() <= LONGEST_NAME, |variables, now| {
            let v = variable(variables, name, now)?;
            let sum = v.number().saturating_add(n);
            v.value = Kept::Number(sum);
            Some(sum)
        });
        // Without room for another variable it counts in this request only.
        sum.unwrap_or(n)
    }

    /// Sets a variable, or takes it away.
    pub(crate) fn put(&self, at: &mut Opened, timeout: u64, name: &[u8], value: Option<Kept>) {
        let make = value.is_some() && name.len() <= LONGEST_NAME;
        self.change(at, timeout, make, |variables, now| match value {
            Some(value) => {
                let v = variable(variables, name, now)?;
                v.since = now;
                v.value = match value {
                    Kept::Text(t) if t.len() > LONGEST_VALUE => Kept::Text(t[..LONGEST_VALUE].into()),
                    value => value,
                };
                Some(())
            }
            None => {
                let i = variables.iter().position(|v| *v.name == *name)?;
                variables.swap_remove(i);
                Some(())
            }
        });
    }

    /// Lets a variable go after some seconds. Returns whether it is gone already.
    pub(crate) fn expire(&self, at: &mut Opened, timeout: u64, name: &[u8], seconds: u64) -> bool {
        let found = self.change(at, timeout, false, |variables, now| {
            let v = variables.iter_mut().find(|v| *v.name == *name)?;
            v.ends = Some(now.saturating_add(seconds));
            Some(())
        });
        found.is_some() && seconds == 0
    }

    /// Takes `n` off a number for every `period` in seconds that passed, but not below 0. Returns what is left if that changed.
    pub(crate) fn decay(&self, at: &mut Opened, timeout: u64, name: &[u8], n: i64, period: NonZeroU64) -> Option<i64> {
        self.change(at, timeout, false, |variables, now| {
            let v = variables.iter_mut().find(|v| *v.name == *name)?;
            let periods = now.saturating_sub(v.since) / period;
            if periods == 0 {
                return None;
            }
            v.since += periods * period.get();
            let old = v.number();
            let off = n.saturating_mul(i64::try_from(periods).unwrap_or(i64::MAX));
            let left = old.saturating_sub(off).max(old.min(0));
            v.value = Kept::Number(left);
            Some(left)
        })
    }
}

impl Shard {
    fn find(&self, key: &[u8], now: u64) -> Option<usize> {
        self.places.get(key).copied().filter(|i| self.entries[*i].ends > now)
    }

    /// An empty collection, in the place of the expired one with this key or in a new place.
    fn make(&mut self, key: &[u8], now: u64) -> usize {
        let fresh = |key, size| Entry { key, variables: Vec::new(), made: now, changed: now, changes: 0, lasts: 0, ends: 0, size };
        if let Some(i) = self.places.get(key).copied() {
            let old = &self.entries[i];
            self.entries[i] = fresh(old.key.clone(), old.size);
            return i;
        }
        let (key, place): (Arc<[u8]>, _) = (key.into(), self.entries.len());
        self.entries.push(fresh(key.clone(), 0));
        self.places.insert(key, place);
        place
    }

    /// Counts a collection anew.
    fn has_changed(&mut self, place: usize) {
        let e = &mut self.entries[place];
        // A time from `expirevar` holds also when it is longer than that of the collection.
        e.ends = e.variables.iter().filter_map(|v| v.ends).fold(e.lasts, u64::max);
        let size = e.takes();
        let before = std::mem::replace(&mut e.size, size);
        self.size = self.size - before + size;
        self.make_room(place);
    }

    /// Takes others away until this one fits.
    fn make_room(&mut self, mut stays: usize) {
        while self.size > self.most && self.entries.len() > 1 {
            let mut first = self.other(stays);
            for _ in 1..COMPARED {
                let i = self.other(stays);
                if self.entries[i].ends < self.entries[first].ends {
                    first = i;
                }
            }
            let gone = self.entries.swap_remove(first);
            self.places.remove(&gone.key);
            self.size -= gone.size;
            // The last one is in its place now.
            if let Some(moved) = self.entries.get(first) {
                *self.places.get_mut(&moved.key).expect("every collection has a place") = first;
            }
            if stays == self.entries.len() {
                stays = first;
            }
        }
    }

    /// A place by chance, but not this one. There have to be two.
    fn other(&mut self, not: usize) -> usize {
        self.random = self.random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let i = (self.random >> 32) as usize % (self.entries.len() - 1);
        i + usize::from(i >= not)
    }
}

impl Entry {
    fn takes(&self) -> usize {
        // The list has as much room as it ever needed.
        let list = self.variables.capacity() * OF_VARIABLE;
        let texts = self.variables.iter().map(|v| v.name.len() + if let Kept::Text(t) = &v.value { t.len() } else { 0 });
        OF_COLLECTION + self.key.len() + list + texts.sum::<usize>()
    }
}

impl Variable {
    fn is_left(&self, lasts: u64, now: u64) -> bool {
        self.ends.unwrap_or(lasts) > now
    }

    fn number(&self) -> i64 {
        match &self.value {
            Kept::Number(n) => *n,
            Kept::Text(t) => number(t),
        }
    }
}

/// The variable of this name. A new one is 0. There is none if the name is too long or the collection full.
fn variable<'a>(variables: &'a mut Vec<Variable>, name: &[u8], now: u64) -> Option<&'a mut Variable> {
    let place = variables.iter().position(|v| *v.name == *name).unwrap_or(variables.len());
    if place == variables.len() {
        if place == MOST_VARIABLES || name.len() > LONGEST_NAME {
            return None;
        }
        variables.push(Variable { name: name.into(), value: Kept::Number(0), ends: None, since: now });
    }
    variables.get_mut(place)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
