//! One part of the store, behind one lock.
use crate::carry::{Leaving, PageId};
use crate::room::Budget;
use crate::stored::Stored;
use crate::vary::Form;
use crate::wait::Fetching;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed, Ordering::Release};

/// The numbers of the key and of the form.
pub type Id = (u64, u64);
/// The same, and one that tells the fetches of a page apart.
pub type Place = (u64, u64, u64);
type Gone = Vec<Arc<Stored>>;

/// More forms of one page are a mistake of the application, and would make every look slow.
const MOST_FORMS: usize = 64;
/// So many pages are put in order at once, so that nobody waits long for the lock.
const STEPS: usize = 16;

pub struct Page {
    form: u64,
    text: Vec<u8>,
    pub stored: Arc<Stored>,
    /// When it was last asked for.
    used: AtomicU64,
    /// It was asked for again since it came.
    again: AtomicBool,
    /// Its place in the order. A hit changes only `used`, and the order is put right when room is needed: so a hit
    /// needs the lock only for reading.
    queued: u64,
    regular: bool,
}

struct Entry {
    key: Arc<[u8]>,
    names: Option<Arc<[u8]>>,
    pages: Vec<Page>,
}

pub struct New {
    pub id: Id,
    pub key: Arc<[u8]>,
    pub form: Form,
    pub stored: Arc<Stored>,
    pub regular: bool,
}

pub enum Look<'a> {
    Page(&'a Page),
    /// The forms of this page are told apart by other names.
    Varies(&'a Option<Arc<[u8]>>),
    Nothing,
}

/// The page of one kind that should go first.
pub enum Oldest {
    /// With the time it was last asked for.
    Page(u64, Id),
    Nothing,
    /// Ask again: many pages had to be put in order first.
    NotSorted,
}

/// What is known about a page that is not there.
#[derive(Clone, Copy, Default)]
pub struct Note {
    tag: u32,
    /// How often it was asked for lately.
    pub count: u16,
    /// Its answers cannot be kept, so nobody should wait for them.
    pub alone: bool,
    at: u64,
}

/// Grows with every page that comes or goes. On a cache line of its own, because all threads read it all the time.
#[repr(align(128))]
#[derive(Default)]
pub struct Changes(pub AtomicU64);

pub struct Shard {
    budget: Arc<Budget>,
    changes: Arc<Changes>,
    entries: HashMap<u64, Entry, BuildHasherDefault<AsIs>>,
    /// First the newcomers, which nobody has asked for again, then the regulars. The least recently used stands first.
    order: [BTreeSet<Place>; 2],
    pub fetching: BTreeMap<Place, Arc<Fetching>>,
    notes: Box<[Note]>,
    pub pages: u64,
}

impl Page {
    /// Somebody is sending it. To take it out would not free its memory.
    fn busy(&self) -> bool {
        let body = &self.stored.body;
        let has_readers = body.room.as_ref().is_some_and(|room| Arc::strong_count(room) > 1);
        has_readers || Arc::strong_count(&self.stored) > 1 || Arc::strong_count(body) > 1
    }

    pub fn is_idle(&self, now: u64, idle: u64) -> bool {
        now.saturating_sub(self.used.load(Relaxed)) > idle
    }

    /// Writes only what changes: many threads may read the same page.
    pub fn touch(&self, now: u64) {
        if self.used.load(Relaxed) < now {
            self.used.store(now, Relaxed);
        }
        if !self.again.load(Relaxed) {
            self.again.store(true, Relaxed);
        }
    }
}

impl Shard {
    /// The number of notes is a multiple of four.
    pub fn new(budget: Arc<Budget>, changes: Arc<Changes>, notes: usize) -> Self {
        let notes = vec![Note::default(); notes].into();
        let (entries, order, fetching) = (HashMap::default(), Default::default(), BTreeMap::new());
        Self { budget, changes, entries, order, fetching, notes, pages: 0 }
    }

    pub fn look(&self, number: u64, key: &[u8], form: &Form) -> Look<'_> {
        let Some(entry) = self.entries.get(&number).filter(|entry| *entry.key == *key) else { return Look::Nothing };
        if entry.names != form.names {
            return Look::Varies(&entry.names);
        }
        let page = entry.pages.iter().find(|page| page.form == form.number && page.text == form.text);
        page.map_or(Look::Nothing, Look::Page)
    }

    pub fn put(&mut self, new: New, now: u64, gone: &mut Gone) {
        let New { id, key, form, stored, regular } = new;
        // Forms that are told apart by other names cannot be found any more.
        if self.entries.get(&id.0).is_some_and(|entry| entry.key != key || entry.names != form.names) {
            self.forget(id.0, gone);
        }
        let old = self.take(id);
        let regular = regular || old.as_ref().is_some_and(|page| page.regular || page.again.load(Relaxed));
        gone.extend(old.map(|page| page.stored));
        let forms = self.entries.get(&id.0).map(|entry| &entry.pages).filter(|pages| pages.len() >= MOST_FORMS);
        if let Some(least) = forms.and_then(|pages| pages.iter().min_by_key(|page| page.used.load(Relaxed))).map(|page| page.form) {
            gone.extend(self.take((id.0, least)).map(|page| page.stored));
        }
        self.order[usize::from(regular)].insert((now, id.0, id.1));
        if !regular {
            self.budget.newcomers.fetch_add(stored.bytes(), Relaxed);
        }
        let (used, again) = (AtomicU64::new(now), AtomicBool::new(false));
        let page = Page { form: id.1, text: form.text, stored, used, again, queued: now, regular };
        let empty = || Entry { key, names: form.names, pages: Vec::with_capacity(1) };
        self.entries.entry(id.0).or_insert_with(empty).pages.push(page);
        self.pages += 1;
        self.changes.0.fetch_add(1, Release);
    }

    fn page(&mut self, id: Id) -> Option<&mut Page> {
        self.entries.get_mut(&id.0)?.pages.iter_mut().find(|page| page.form == id.1)
    }

    fn take(&mut self, id: Id) -> Option<Page> {
        let entry = self.entries.get_mut(&id.0)?;
        let at = entry.pages.iter().position(|page| page.form == id.1)?;
        let page = entry.pages.swap_remove(at);
        if entry.pages.is_empty() {
            self.entries.remove(&id.0);
        }
        self.order[usize::from(page.regular)].remove(&(page.queued, id.0, id.1));
        if !page.regular {
            self.budget.newcomers.fetch_sub(page.stored.bytes(), Relaxed);
        }
        self.pages -= 1;
        self.changes.0.fetch_add(1, Release);
        Some(page)
    }

    /// Takes a page out if it is still the one that is meant.
    pub fn take_if(&mut self, id: Id, fits: impl Fn(&Arc<Stored>) -> bool) -> Option<Arc<Stored>> {
        let fits = self.page(id).is_some_and(|page| fits(&page.stored));
        if fits { self.take(id).map(|page| page.stored) } else { None }
    }

    /// Takes out all forms of a page.
    pub fn forget(&mut self, number: u64, gone: &mut Gone) -> Vec<u64> {
        let entry = self.entries.get(&number);
        let forms: Vec<u64> = entry.map(|entry| entry.pages.iter().map(|page| page.form).collect()).unwrap_or_default();
        for &form in &forms {
            gone.extend(self.take((number, form)).map(|page| page.stored));
        }
        forms
    }

    pub fn list(&self, out: &mut Vec<(u64, PageId)>) {
        let all = self.entries.iter().flat_map(|(number, entry)| entry.pages.iter().map(|page| (*number, page)));
        out.extend(all.map(|(number, page)| (page.used.load(Relaxed), PageId((number, page.form)))));
    }

    pub fn leaving(&self, id: Id) -> Option<Leaving> {
        let entry = self.entries.get(&id.0)?;
        let page = entry.pages.iter().find(|page| page.form == id.1)?;
        let form = Form { names: entry.names.clone(), text: page.text.clone(), number: page.form };
        let (used, regular) = (page.used.load(Relaxed), page.regular || page.again.load(Relaxed));
        Some(Leaving { id, key: entry.key.clone(), form, stored: page.stored.clone(), used, regular })
    }

    /// Whether there is a page in the place of one from another store that is not older, or one whose forms are told apart by other names.
    pub fn has_newer(&self, number: u64, key: &[u8], form: &Form, came: u64) -> bool {
        match self.look(number, key, form) {
            Look::Page(page) => page.stored.came() >= came,
            Look::Varies(_) => true,
            Look::Nothing => false,
        }
    }

    pub fn matching(&self, fits: impl Fn(&[u8]) -> bool) -> Vec<u64> {
        self.entries.iter().filter(|(_, entry)| fits(&entry.key)).map(|(number, _)| *number).collect()
    }

    /// Puts a page where it belongs by now.
    fn requeue(&mut self, id: Id, used: u64) {
        let Some(page) = self.page(id) else { return };
        let (queued, before) = (page.queued, page.regular);
        page.regular |= page.again.load(Relaxed);
        page.queued = used;
        let (after, bytes) = (page.regular, page.stored.bytes());
        self.order[usize::from(before)].remove(&(queued, id.0, id.1));
        self.order[usize::from(after)].insert((used, id.0, id.1));
        if before != after {
            self.budget.newcomers.fetch_sub(bytes, Relaxed);
        }
    }

    pub fn oldest(&mut self, regular: bool, now: u64, after: &mut Option<Place>) -> Oldest {
        let mut best: Option<(u64, Id)> = None;
        for _ in 0..STEPS {
            let order = &self.order[usize::from(regular)];
            let first = match *after {
                Some(place) => order.range((Excluded(place), Unbounded)).next(),
                None => order.first(),
            };
            let Some(&(queued, key, form)) = first else { return Oldest::Nothing };
            let Some(page) = self.page((key, form)) else { return Oldest::Nothing };
            let (busy, stays) = (page.busy(), regular || !page.again.load(Relaxed));
            let used = if busy { now } else { page.used.load(Relaxed) }.max(queued);
            if used == queued && stays {
                if !busy {
                    return Oldest::Page(used, (key, form));
                }
                // Other pages of the same age may be free. Resume after this one even across lock breaks.
                *after = Some((queued, key, form));
                continue;
            }
            self.requeue((key, form), used);
            if stays && !busy && best.is_none_or(|(time, _)| used < time) {
                best = Some((used, (key, form)));
            }
        }
        best.map_or(Oldest::NotSorted, |(used, id)| Oldest::Page(used, id))
    }

    pub fn push_out(&mut self, id: Id) -> Option<Arc<Stored>> {
        let free = self.page(id).is_some_and(|page| !page.busy());
        if free { self.take(id).map(|page| page.stored) } else { None }
    }

    /// Takes out what nobody has asked for since `before`. True: there is more to do.
    pub fn sweep(&mut self, before: u64, gone: &mut Gone) -> bool {
        for kind in 0..2 {
            for _ in 0..STEPS {
                let Some(&(_, key, form)) = self.order[kind].first().filter(|place| place.0 < before) else { break };
                match self.page((key, form)).map(|page| page.used.load(Relaxed)) {
                    Some(used) if used >= before => self.requeue((key, form), used),
                    _ => gone.extend(self.take((key, form)).map(|page| page.stored)),
                }
            }
        }
        self.order.iter().any(|order| order.first().is_some_and(|place| place.0 < before))
    }

    /// The latest fetch of a page.
    pub fn running(&self, id: Id) -> Option<&Arc<Fetching>> {
        self.fetching.range((id.0, id.1, 0)..=(id.0, id.1, u64::MAX)).next_back().map(|(_, fetching)| fetching)
    }

    /// All serials of this form are next to one another. Leave unrelated fetches alone.
    pub fn stop_for(&mut self, id: Id) -> Vec<Arc<Fetching>> {
        let mut stopped = Vec::new();
        let serials = (id.0, id.1, 0)..=(id.0, id.1, u64::MAX);
        while let Some((&place, _)) = self.fetching.range(serials.clone()).next() {
            stopped.extend(self.fetching.remove(&place));
        }
        stopped
    }

    /// Takes out the fetches that fit. The caller ends them once the lock is free.
    pub fn stop(&mut self, fits: impl Fn(&Place, &Fetching) -> bool) -> Vec<Arc<Fetching>> {
        let mut stopped = Vec::new();
        self.fetching.retain(|place, fetching| {
            let stops = fits(place, fetching);
            if stops {
                stopped.push(fetching.clone());
            }
            !stops
        });
        stopped
    }

    /// The note for a key, a new one if it was not asked for within `idle`. There is only so much room for notes:
    /// each key has four places, and takes the one that was not used for the longest time.
    pub fn note(&mut self, number: u64, now: u64, idle: u64) -> &mut Note {
        let (tag, sets) = ((number >> 32) as u32, self.notes.len() / 4);
        let start = number as u32 as usize % sets * 4;
        let four = &mut self.notes[start..start + 4];
        let known = four.iter().position(|note| note.tag == tag && now.saturating_sub(note.at) <= idle);
        let at = known.unwrap_or_else(|| (0..4).min_by_key(|at| four[*at].at).unwrap_or(0));
        if known.is_none() {
            four[at] = Note { tag, ..Note::default() };
        }
        four[at].at = now;
        &mut four[at]
    }
}

/// The keys of the table are well mixed numbers already.
#[derive(Default)]
struct AsIs(u64);

impl Hasher for AsIs {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
        }
    }

    fn write_u64(&mut self, number: u64) {
        self.0 = number;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finishing_a_form_only_detaches_fetches_for_that_form() {
        let mut shard = Shard::new(Budget::new(1 << 20), Arc::default(), 4);
        let others = [(1, 3, 0), (2, 2, 0), (2, 4, 0), (3, 3, 0)];
        for place in others.into_iter().chain([(2, 3, 0), (2, 3, u64::MAX)]) {
            shard.fetching.insert(place, Fetching::new(Arc::default(), 1));
        }
        let stopped = shard.stop_for((2, 3));
        assert_eq!(stopped.len(), 2);
        assert!(stopped.iter().all(|fetching| !fetching.is_over()));
        assert!(shard.fetching.keys().copied().eq(others));
    }
}
