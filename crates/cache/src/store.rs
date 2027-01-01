use crate::behind::{Behind, Label, Removed};
use crate::carry::PageId;
use crate::fill::{Fill, Job};
use crate::room::{Budget, Room};
use crate::settings::millis;
use crate::shard::{Changes, Id, Look, Note, Oldest, Shard};
use crate::stored::Stored;
use crate::vary::{self, Form, Head};
use crate::wait::{End, Fetching, Ticket};
use crate::watch::Watchers;
use crate::{News, Settings, Stale, rules};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Acquire, Ordering::Relaxed};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::Duration;

/// The oldest page is looked for in so many parts. In a small store these are all parts.
const SAMPLES: usize = 8;

/// The memory of answers. A clone is the same store.
#[derive(Clone)]
pub struct Store(pub(crate) Arc<Inner>);

/// The place behind the store, for a page that comes in.
pub struct Listener {
    behind: Arc<dyn Behind>,
    key: Arc<[u8]>,
    form: Form,
    came: u64,
}

pub struct Inner {
    pub budget: Arc<Budget>,
    idle: AtomicU64,
    page_limit: AtomicU64,
    mixer: RandomState,
    parts: Box<[Part]>,
    changes: Box<[Arc<Changes>]>,
    lanes: Box<[Lane]>,
    hand: AtomicUsize,
    serial: AtomicU64,
    pub watchers: Watchers,
    /// Whoever has put it there ends it.
    behind: RwLock<Option<Weak<dyn Behind>>>,
}

/// On cache lines of its own, so that threads in different parts do not slow each other down.
#[repr(align(128))]
pub struct Part(RwLock<Shard>);

/// Each thread counts in its own lane, for the same reason.
#[repr(align(128))]
#[derive(Default)]
pub struct Lane {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub stale: AtomicU64,
}

const LANES: usize = 64;
static THREADS: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static LANE: usize = THREADS.fetch_add(1, Relaxed) % LANES;
}

/// A request, as the store has to see it.
pub struct Ask<'a> {
    pub method: &'a str,
    pub key: &'a [u8],
    pub head: Head<'a>,
    pub settings: &'a Arc<Settings>,
}

/// What to do for a request. The application is always asked with GET, also for a visitor who sent HEAD, so that the
/// whole page can be kept.
pub enum Found {
    /// Send it.
    Fresh(Arc<Stored>),
    /// Old, but good enough while somebody else fetches a new one. Send it.
    Stale(Arc<Stored>),
    /// Old. Ask the application whether it changed since, with `old.etag()` and `old.last_modified()`.
    /// If `usable` is set, the visitor may have the old page right now.
    Renew { old: Arc<Stored>, usable: bool, fill: Fill },
    /// Not there. Fetch it, and show the answer to the fill.
    Fetch(Fill),
    /// Not there, but probably in the place behind the store. Look for it, and show what was found to `Fill::arrive`.
    Behind(Fill),
    /// Not there, and somebody fetches it. Wait for `Settings::together` at most, then go to the application alone.
    Wait(Ticket),
}

/// For the operator, since the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Numbers {
    pub hits: u64,
    /// The application was asked.
    pub misses: u64,
    /// Old pages that were sent because no new one was there.
    pub stale: u64,
    pub bytes: u64,
    pub pages: u64,
}

/// A request that `find` could not answer at once.
pub struct Errand {
    pub store: Arc<Inner>,
    pub settings: Arc<Settings>,
    pub key: Arc<[u8]>,
    pub number: u64,
    pub head: Box<[u8]>,
}

/// What is known about a page that is fetched now.
struct Task {
    form: u64,
    old: Option<Arc<Stored>>,
    regular: bool,
    /// The last answer for it could not be kept.
    alone: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    First,
    /// Only a page that is fetched now will do.
    New,
    /// It has waited, and was counted before.
    Again,
    /// It has waited in vain.
    Alone,
}

/// So many parts share the work, so that those who want something seldom wait for each other.
fn parts_for(bytes: u64) -> usize {
    (bytes >> 20).clamp(1, 256).next_power_of_two() as usize
}

impl Store {
    /// Never takes more than `bytes`, all together, and forgets what nobody has asked for within `idle`.
    pub fn new(bytes: u64, idle: Duration) -> Self {
        Self::with_page_limit(bytes, idle, bytes / 8)
    }

    /// Pages that take more than `page` are not kept.
    pub fn with_page_limit(bytes: u64, idle: Duration, page: u64) -> Self {
        let parts = parts_for(bytes);
        let notes = (bytes as usize / parts / 4096).clamp(64, 1 << 16) / 4 * 4;
        // The tables stay for the lifetime of the store.
        let tables = (size_of::<Part>() + notes * size_of::<Note>()) * parts + LANES * size_of::<Lane>();
        let budget = Budget::with_used(bytes, tables as u64);
        let changes: Box<[_]> = (0..parts).map(|_| Arc::<Changes>::default()).collect();
        let all = changes.iter().map(|changes| Part(RwLock::new(Shard::new(budget.clone(), changes.clone(), notes)))).collect();
        let lanes = (0..LANES).map(|_| Lane::default()).collect();
        let (hand, serial) = (AtomicUsize::new(0), AtomicU64::new(0));
        let (idle, page_limit, mixer) = (AtomicU64::new(millis(idle)), AtomicU64::new(page), RandomState::new());
        let (watchers, behind) = (Watchers::default(), RwLock::default());
        Self(Arc::new(Inner { budget, idle, page_limit, mixer, parts: all, changes, lanes, hand, serial, watchers, behind }))
    }

    /// From now on this place has what does not fit into memory. It is asked as long as it is there.
    pub fn put_behind(&self, behind: Weak<dyn Behind>) {
        *self.0.behind.write().unwrap_or_else(PoisonError::into_inner) = Some(behind);
    }

    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether it works well with so many bytes too. What it finds its pages with was made for those that it had first.
    pub fn suits(&self, bytes: u64) -> bool {
        parts_for(bytes) <= self.0.parts.len() * 8
    }

    /// From now on the store has these limits. If it becomes smaller, the oldest pages go.
    pub fn resize(&self, bytes: u64, idle: Duration, now: u64) {
        self.0.budget.change(bytes);
        self.0.idle.store(millis(idle), Relaxed);
        self.0.page_limit.store(bytes / 8, Relaxed);
        drop(self.0.make_room(0, now));
    }

    /// No body of a page is larger than this.
    pub fn largest(&self) -> u64 {
        self.0.page_limit()
    }

    /// Whether a page of this length fits in, with what is noted about it.
    pub fn takes(&self, length: u64) -> bool {
        length.checked_add(length / 1024 + 8192).is_some_and(|bytes| bytes <= self.0.page_limit())
    }

    pub(crate) fn number(&self, key: &[u8]) -> u64 {
        self.0.mixer.hash_one(key)
    }

    /// Another number than before: something has changed in the part that holds this key.
    pub(crate) fn changes(&self, number: u64) -> u64 {
        self.0.changes[self.0.place(number)].0.load(Acquire)
    }

    pub(crate) fn count_hit(&self) {
        self.0.lane().hits.fetch_add(1, Relaxed);
    }

    /// The one question for every request.
    pub fn find(&self, ask: &Ask, now: u64) -> Found {
        if !matches!(ask.method, "GET" | "HEAD") {
            return Found::Fetch(Fill::nothing());
        }
        self.find_numbered(ask, self.number(ask.key), now)
    }

    pub(crate) fn find_numbered(&self, ask: &Ask, number: u64, now: u64) -> Found {
        let mut form = Form::default();
        let new = ask.settings.obey_visitor && rules::wants_new(ask.head.sent);
        if !new && let Some(page) = self.0.fresh(number, ask.key, ask.head, &mut form, now) {
            return Found::Fresh(page);
        }
        self.errand(ask, number).decide(form, if new { How::New } else { How::First }, now)
    }

    /// For a request that must not be answered from the store. The answer is kept all the same.
    pub fn pass(&self, ask: &Ask, now: u64) -> Fill {
        if !matches!(ask.method, "GET" | "HEAD") {
            return Fill::nothing();
        }
        let errand = self.errand(ask, self.0.mixer.hash_one(ask.key));
        let mut shard = self.0.part(errand.number).write();
        let alone = shard.note(errand.number, now, errand.store.idle()).alone;
        errand.start(&mut shard, Task { form: 0, old: None, regular: false, alone }, now)
    }

    fn errand(&self, ask: &Ask, number: u64) -> Errand {
        Errand { store: self.0.clone(), settings: ask.settings.clone(), key: ask.key.into(), number, head: ask.head.all().into() }
    }

    /// Room for something that is made of a page, such as a smaller form. Old pages go if there is not enough.
    pub fn room(&self, bytes: u64, now: u64) -> Option<Room> {
        self.0.make_room(bytes, now)
    }

    /// Forgets a page in all its forms. An answer that is on its way is not kept either: it may be from before.
    /// Gives the number of forms.
    pub fn purge(&self, key: &[u8]) -> usize {
        self.0.watchers.tell(|| News::Gone { key: key.into(), is_beginning: false });
        self.remove(key, false)
    }

    /// The same for all keys that begin like this.
    pub fn purge_beginning(&self, beginning: &[u8]) -> usize {
        self.0.watchers.tell(|| News::Gone { key: beginning.into(), is_beginning: true });
        self.remove(beginning, true)
    }

    /// The same for one key or for all that begin like it, and nobody who watches this store hears of it.
    pub fn remove(&self, key: &[u8], is_beginning: bool) -> usize {
        let behind = self.0.behind();
        let mut memory = Removed { mixer: self.0.mixer.clone(), pages: Default::default() };
        let mut record = behind.as_ref().and(Some(&mut memory));
        let count = if is_beginning {
            let fits = |other: &[u8]| other.starts_with(key);
            self.0.parts.iter().map(|part| part.purge(|shard| shard.matching(fits), fits, record.as_deref_mut())).sum()
        } else {
            let number = self.0.mixer.hash_one(key);
            self.0.part(number).purge(|_| vec![number], |other| other == key, record)
        };
        behind.map_or(count, |behind| behind.went_counted(key, is_beginning, &memory))
    }

    pub fn purge_all(&self) -> usize {
        self.purge_beginning(b"")
    }

    /// Frees the memory of pages nobody has asked for within `idle`. The server calls it every few seconds.
    pub fn sweep(&self, now: u64) {
        let before = now.saturating_sub(self.0.idle());
        for part in &self.0.parts {
            let mut more = true;
            while more {
                let mut gone = Vec::new();
                more = part.write().sweep(before, &mut gone);
            }
        }
    }

    pub fn numbers(&self) -> Numbers {
        let mut sum = Numbers { bytes: self.0.budget.used(), ..Numbers::default() };
        for lane in &self.0.lanes {
            sum.hits += lane.hits.load(Relaxed);
            sum.misses += lane.misses.load(Relaxed);
            sum.stale += lane.stale.load(Relaxed);
        }
        sum.pages = self.0.parts.iter().map(|part| part.read().pages).sum();
        sum
    }
}

impl Part {
    pub fn read(&self) -> RwLockReadGuard<'_, Shard> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, Shard> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The page that should go first. The lock is free now and then while many pages are put in order.
    fn oldest(&self, regular: bool) -> Option<(u64, Id)> {
        let mut after = None;
        loop {
            match self.write().oldest(regular, &mut after) {
                Oldest::Page(used, id) => return Some((used, id)),
                Oldest::Nothing => return None,
                Oldest::NotSorted => {}
            }
        }
    }

    fn purge(&self, find: impl Fn(&Shard) -> Vec<u64>, fits: impl Fn(&[u8]) -> bool, mut record: Option<&mut Removed>) -> usize {
        let stopped = self.write().stop(|_, fetching| fits(&fetching.key));
        // The long search holds the lock only for reading.
        let numbers = find(&self.read());
        let mut count = 0;
        let mut batch = Vec::new();
        for some in numbers.chunks(32) {
            let mut gone = Vec::new();
            let mut shard = self.write();
            for &number in some {
                let forms = shard.forget(number, &mut gone);
                if record.is_some() {
                    batch.extend(forms.into_iter().map(|form| (number, form)));
                }
            }
            drop(shard);
            if let Some(memory) = &mut record {
                memory.pages.extend(batch.drain(..));
            }
            count += gone.len();
        }
        stopped.iter().for_each(|fetching| fetching.finish(End::GivenUp));
        count
    }
}

impl Inner {
    /// Other bits than the table inside uses.
    fn place(&self, number: u64) -> usize {
        (number >> 40) as usize & (self.parts.len() - 1)
    }

    pub fn parts(&self) -> impl Iterator<Item = &Part> {
        self.parts.iter()
    }

    pub fn part(&self, number: u64) -> &Part {
        &self.parts[self.place(number)]
    }

    pub fn lane(&self) -> &Lane {
        &self.lanes[LANE.with(|lane| *lane)]
    }

    pub fn numbered(&self, mut form: Form) -> Form {
        form.number = if form.names.is_some() { self.mixer.hash_one(&form.text) } else { 0 };
        form
    }

    fn form(&self, names: Option<Arc<[u8]>>, head: Head) -> Form {
        let text = names.as_deref().map(|names| vary::text(names, head.for_names(names))).unwrap_or_default();
        self.numbered(Form { names, text, number: 0 })
    }

    /// The usual case. Leaves the form of this request behind for the others.
    fn fresh(&self, number: u64, key: &[u8], head: Head, form: &mut Form, now: u64) -> Option<Arc<Stored>> {
        let part = self.part(number);
        for _ in 0..3 {
            let shard = part.read();
            let names = match shard.look(number, key, form) {
                Look::Page(page) if page.stored.is_fresh(now) && page.touch(now, self.idle()) => {
                    let stored = page.stored.clone();
                    drop(shard);
                    self.lane().hits.fetch_add(1, Relaxed);
                    return Some(stored);
                }
                Look::Varies(names) => names.clone(),
                _ => return None,
            };
            // Reading the head of the request takes longer than the look, so it is done without the lock.
            drop(shard);
            *form = self.form(names, head);
        }
        None
    }

    pub fn behind(&self) -> Option<Arc<dyn Behind>> {
        self.behind.read().unwrap_or_else(PoisonError::into_inner).as_ref()?.upgrade()
    }

    /// Whom to tell that a page comes in, and what it is called there.
    pub fn listener(&self, key: &Arc<[u8]>, form: &Form, came: u64) -> Option<Listener> {
        self.behind().map(|behind| Listener { behind, key: key.clone(), form: form.clone(), came })
    }

    /// A page has come. Never called with a lock of the store.
    pub fn tell_page(&self, page: PageId, listener: Option<Listener>) {
        self.watchers.tell(|| News::Page(page));
        if let Some(Listener { behind, key, form, came }) = listener {
            behind.came(page, &Label::new(&key, &form, came));
        }
    }

    pub fn idle(&self) -> u64 {
        self.idle.load(Relaxed)
    }

    pub fn page_limit(&self) -> u64 {
        self.page_limit.load(Relaxed)
    }

    /// Pushes out old pages until there is room. None: what is left is in use, or not enough.
    pub fn make_room(&self, bytes: u64, _now: u64) -> Option<Room> {
        loop {
            if let Some(room) = self.budget.take(bytes) {
                return Some(room);
            }
            // Newcomers have a tenth of the store. So a robot that reads every page once cannot push out the regulars.
            let limit = self.budget.limit();
            let crowded = self.budget.newcomers.load(Relaxed) > limit / 10;
            if bytes > limit || !(self.push_out(!crowded) || self.push_out(crowded)) {
                return None;
            }
        }
    }

    /// False: there is no page of this kind that could go.
    fn push_out(&self, regular: bool) -> bool {
        let start = self.hand.fetch_add(1, Relaxed);
        let parts = (0..self.parts.len()).map(|step| &self.parts[start.wrapping_add(step) & (self.parts.len() - 1)]);
        let found = parts.filter_map(|part| Some((part.oldest(regular)?, part))).take(SAMPLES);
        let Some(((_, id), part)) = found.min_by_key(|((used, _), _)| *used) else { return false };
        let gone = part.write().push_out(id);
        // If another thread was faster, there may be room now.
        drop(gone);
        true
    }
}

impl Errand {
    pub fn again(self, alone: bool, now: u64) -> Found {
        let mut form = Form::default();
        match self.store.fresh(self.number, &self.key, self.head[..].into(), &mut form, now) {
            Some(page) => Found::Fresh(page),
            None => self.decide(form, if alone { How::Alone } else { How::Again }, now),
        }
    }

    fn decide(self, mut form: Form, how: How, now: u64) -> Found {
        let store = self.store.clone();
        let is_behind = how != How::New && store.behind().is_some_and(|behind| behind.has(&self.key, &self.head));
        let part = store.part(self.number);
        let mut shard = part.write();
        if let Look::Varies(names) = shard.look(self.number, &self.key, &form) {
            form = store.form(names.clone(), self.head[..].into());
        }
        let old = match shard.look(self.number, &self.key, &form) {
            Look::Page(page) if page.touch(now, store.idle()) => Some(page.stored.clone()),
            _ => None,
        };
        if let Some(page) = old.as_ref().filter(|page| how != How::New && page.is_fresh(now)) {
            store.lane().hits.fetch_add(1, Relaxed);
            return Found::Fresh(page.clone());
        }
        let note = shard.note(self.number, now, store.idle());
        if old.is_none() && matches!(how, How::First | How::New) {
            note.count = note.count.saturating_add(1);
        }
        let (count, noted) = (u32::from(note.count), note.alone);
        let alone = noted || how == How::Alone;
        let together = self.settings.together.map(millis);
        let running = shard.running((self.number, form.number));
        let running = running.filter(|fetching| now.saturating_sub(fetching.since) < together.unwrap_or(u64::MAX)).cloned();
        let usable = old.as_ref().filter(|old| how != How::New && old.good_enough(Stale::Updating, &self.settings, now));
        if let (Some(old), Some(_)) = (usable, &running) {
            store.lane().stale.fetch_add(1, Relaxed);
            return Found::Stale(old.clone());
        }
        if let Some(fetching) = running.filter(|_| together.is_some() && !alone) {
            drop(shard);
            return Found::Wait(Ticket::new(self, fetching));
        }
        let uses = self.settings.uses.min(u16::MAX.into());
        if is_behind && old.is_none() {
            return Found::Behind(self.start(&mut shard, Task { form: form.number, old, regular: count > uses, alone: noted }, now));
        }
        store.lane().misses.fetch_add(1, Relaxed);
        if old.is_none() && count < uses {
            return Found::Fetch(Fill::nothing());
        }
        let (usable, regular) = (usable.is_some(), count > uses);
        let fill = self.start(&mut shard, Task { form: form.number, old: old.clone(), regular, alone: noted }, now);
        match old {
            Some(old) => Found::Renew { old, usable, fill },
            None => Found::Fetch(fill),
        }
    }

    fn start(self, shard: &mut Shard, task: Task, now: u64) -> Fill {
        let Task { form, old, regular, alone } = task;
        let place = (self.number, form, self.store.serial.fetch_add(1, Relaxed));
        let fetching = Fetching::new(self.key.clone(), now);
        shard.fetching.insert(place, fetching.clone());
        Fill::new(Job { errand: self, place, fetching, old, regular, alone, spares_old: false, draft: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_tables_do_not_keep_the_budget_alive() {
        let store = Store::new(1 << 20, Duration::from_secs(60));
        assert!(store.numbers().bytes > 0);
        let budget = Arc::downgrade(&store.0.budget);
        drop(store);
        assert!(budget.upgrade().is_none());
    }

    #[test]
    fn the_cost_of_a_body_must_fit_without_wrapping() {
        let store = Store::new(1 << 20, Duration::from_secs(60));
        assert!(!store.takes(18_428_747_250_222_997_528));
        assert!(!store.takes(u64::MAX));
    }

    #[test]
    fn looking_for_space_does_not_restart_the_idle_timer() {
        let (limit, now) = (1 << 20, 1000);
        let store = Store::new(limit, Duration::from_millis(500));
        let settings = Arc::new(Settings::default());
        let ask = Ask { method: "GET", key: b"/", head: b""[..].into(), settings: &settings };
        let mut fill = store.pass(&ask, now);
        assert!(fill.head(200, b"Cache-Control: max-age=60\r\n", now));
        let page = fill.commit(now).unwrap();
        assert!(store.room(limit, now + 400).is_none());
        drop(page);
        store.sweep(now + 500);
        assert_eq!(store.numbers().pages, 1);
        store.sweep(now + 501);
        assert_eq!(store.numbers().pages, 0);
    }

    #[test]
    fn busy_pages_do_not_hide_a_free_page_of_the_same_age() {
        let (limit, now) = (1 << 20, 1000);
        let store = Store::new(limit, Duration::from_secs(60));
        let settings = Arc::new(Settings::default());
        // More than one batch. Keep every page except the last one in the eviction order.
        let mut pages = Vec::new();
        for key in 0_u8..40 {
            let ask = Ask { method: "GET", key: &[key], head: b""[..].into(), settings: &settings };
            let mut fill = store.pass(&ask, now);
            assert!(fill.head(200, b"Cache-Control: max-age=60\r\n", now));
            pages.push((store.number(ask.key), fill.commit(now).unwrap()));
        }
        pages.sort_unstable_by_key(|(number, _)| *number);
        let need = limit - store.numbers().bytes + 1;
        assert!(store.room(need, now).is_none());
        pages.pop();
        assert!(store.room(need, now).is_some());
        assert_eq!(store.numbers().pages as usize, pages.len());
    }
}
