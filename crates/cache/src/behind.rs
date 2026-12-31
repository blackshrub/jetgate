//! A larger and slower place for pages behind a store, such as a disk, and the list of what lies there.
use crate::carry::{Fields, Leaving, PageId, push, push_text};
use crate::vary::{self, Form};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::Arc;

/// What a store has to know about the place behind it, and what it says to it. Nothing of this may take long.
pub trait Behind: Send + Sync {
    /// Whether it probably has the page for a request with this head.
    fn has(&self, key: &[u8], head: &[u8]) -> bool;
    /// This page has come into the store. What came before it for the same request is out of date.
    fn came(&self, page: PageId, label: &Label);
    /// The application has something else now that is not kept. So what came until then for a request with this head is out of date.
    fn outdated(&self, key: &[u8], head: &[u8], until: u64);
    /// The page with this key has just gone out of the store for good, or all whose keys begin like it. How many of them were here?
    fn went(&self, key: &[u8], is_beginning: bool) -> usize;
    /// The same purge, counting copies in memory and here only once. A place without an index can only give a lower bound.
    fn went_counted(&self, key: &[u8], is_beginning: bool, memory: &Removed) -> usize {
        self.went(key, is_beginning).max(memory.pages.len())
    }
}

/// The key and form numbers of pages already counted in memory during this purge.
#[derive(Default)]
pub struct Removed {
    pub(crate) mixer: RandomState,
    pub(crate) pages: HashSet<crate::shard::Id>,
}

impl Removed {
    fn contains(&self, key: &[u8], text: Option<&[u8]>) -> bool {
        let form = text.map_or(0, |text| self.mixer.hash_one(text));
        self.pages.contains(&(self.mixer.hash_one(key), form))
    }
}

/// What stands beside a page, so that it is found again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label<'a> {
    pub key: &'a [u8],
    /// The names from `Vary`, and what the request had there.
    names: Option<&'a [u8]>,
    text: &'a [u8],
    /// When the answer came.
    pub came: u64,
}

impl<'a> Label<'a> {
    pub(crate) fn new(key: &'a [u8], form: &'a Form, came: u64) -> Self {
        Self { key, names: form.names.as_deref(), text: &form.text, came }
    }

    pub fn of(page: &'a Leaving) -> Self {
        Self::new(&page.key, &page.form, page.stored.came())
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.key.len() + self.text.len() + 40);
        push(&mut out, self.came);
        for text in [self.key, self.names.unwrap_or_default(), self.text] {
            push_text(&mut out, text);
        }
        out
    }

    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut fields = Fields(bytes);
        let came = fields.number()?;
        Some(Self { came, key: fields.text()?, names: fields.some_text()?, text: fields.text()? })
    }
}

#[derive(Debug, Clone, Copy)]
struct Spot<P> {
    place: P,
    came: u64,
}

/// Nearly all pages have one form.
enum Forms<P> {
    One(Spot<P>),
    Many(Box<Many<P>>),
}

struct Many<P> {
    names: Arc<[u8]>,
    all: Vec<(Box<[u8]>, Spot<P>)>,
}

/// Where the pages lie. The keys are sorted, so all that begin alike stand together.
pub struct Index<P> {
    pages: BTreeMap<Box<[u8]>, Forms<P>>,
    count: usize,
    bytes: u64,
}

/// What a key takes beside its text, and what one more form takes.
const KEY: usize = 112;
const FORM: usize = 72;
/// More forms of one page are a mistake of the application.
const MOST_FORMS: usize = 64;

impl<P> Default for Index<P> {
    fn default() -> Self {
        Self { pages: BTreeMap::new(), count: 0, bytes: 0 }
    }
}

impl<P: Copy> Forms<P> {
    fn count(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(many) => many.all.len(),
        }
    }

    /// When the last one came.
    fn came(&self) -> u64 {
        match self {
            Self::One(spot) => spot.came,
            Self::Many(many) => many.all.iter().map(|(_, spot)| spot.came).max().unwrap_or(0),
        }
    }

    fn bytes(&self, key: &[u8]) -> usize {
        KEY + key.len()
            + match self {
                Self::One(_) => 0,
                Self::Many(many) => many.names.len() + many.all.iter().map(|(text, _)| FORM + text.len()).sum::<usize>(),
            }
    }

    fn spot(&self, names: Option<&[u8]>, text: &[u8]) -> Option<&Spot<P>> {
        match self {
            Self::One(spot) => names.is_none().then_some(spot),
            Self::Many(many) => many.all.iter().find(|(own, _)| Some(&*many.names) == names && **own == *text).map(|(_, spot)| spot),
        }
    }
}

impl<P: Copy> Index<P> {
    pub fn pages(&self) -> usize {
        self.count
    }

    /// The memory that it takes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The page for a request with this head.
    pub fn find(&self, key: &[u8], head: &[u8]) -> Option<P> {
        let forms = self.pages.get(key)?;
        let spot = match forms {
            Forms::One(spot) => Some(spot),
            Forms::Many(many) => forms.spot(Some(&many.names), &vary::text(&many.names, head)),
        };
        spot.map(|spot| spot.place)
    }

    /// Where exactly this answer lies.
    pub fn place(&self, label: &Label) -> Option<P> {
        let spot = self.pages.get(label.key)?.spot(label.names, label.text)?;
        (spot.came == label.came).then_some(spot.place)
    }

    /// Forgets what came until then for a request with this head.
    pub fn forget(&mut self, key: &[u8], head: &[u8], until: u64) -> bool {
        let own = match self.pages.get(key) {
            None => return false,
            Some(Forms::One(_)) => None,
            Some(Forms::Many(many)) => Some(vary::text(&many.names, head)),
        };
        self.keep(key, |text, spot| spot.came > until || text != own.as_deref()) > 0
    }

    /// Forgets what came before this answer for the same request.
    pub fn make_way(&mut self, label: &Label) -> bool {
        let Some(forms) = self.pages.get(label.key) else { return false };
        let is_other = match forms {
            Forms::One(_) => label.names.is_some(),
            Forms::Many(many) => label.names != Some(&many.names),
        };
        let (key, text) = (label.key, label.text);
        // Forms that are told apart by other names cannot be found any more.
        self.keep(key, |own, spot| spot.came >= label.came || !(is_other || own.is_none_or(|own| own == text))) > 0
    }

    /// Notes where a page lies now. One that came later stays.
    pub fn put(&mut self, label: &Label, place: P) {
        let (spot, text) = (Spot { place, came: label.came }, label.text);
        let new = |names: Option<&[u8]>| match names {
            None => Forms::One(spot),
            Some(names) => Forms::Many(Box::new(Many { names: names.into(), all: vec![(text.into(), spot)] })),
        };
        match self.pages.entry(label.key.into()) {
            Entry::Vacant(entry) => {
                let forms = new(label.names);
                (self.count, self.bytes) = (self.count + 1, self.bytes + forms.bytes(entry.key()) as u64);
                entry.insert(forms);
            }
            Entry::Occupied(mut entry) => {
                let before = (entry.get().count(), entry.get().bytes(entry.key()));
                match (entry.get_mut(), label.names) {
                    (Forms::One(old), None) => {
                        if old.came <= spot.came {
                            *old = spot;
                        }
                    }
                    (Forms::Many(many), Some(names)) if *many.names == *names => {
                        match many.all.iter_mut().find(|(own, _)| **own == *text) {
                            Some((_, old)) if old.came > spot.came => {}
                            Some((_, old)) => *old = spot,
                            None => {
                                if many.all.len() >= MOST_FORMS {
                                    many.all.remove(0);
                                }
                                many.all.push((text.into(), spot));
                            }
                        }
                    }
                    // Forms that are told apart by other names cannot be found any more.
                    (forms, names) if forms.came() <= spot.came => *forms = new(names),
                    _ => {}
                }
                let after = (entry.get().count(), entry.get().bytes(entry.key()));
                self.count = self.count + after.0 - before.0;
                self.bytes = self.bytes + after.1 as u64 - before.1 as u64;
            }
        }
    }

    fn take(&mut self, key: &[u8]) -> usize {
        let Some((key, forms)) = self.pages.remove_entry(key) else { return 0 };
        self.count -= forms.count();
        self.bytes -= forms.bytes(&key) as u64;
        forms.count()
    }

    /// Forgets the page with this key, or all whose keys begin like it. Gives the number of forms.
    pub fn remove(&mut self, key: &[u8], is_beginning: bool) -> usize {
        self.remove_if(key, is_beginning, |_, _, _| true)
    }

    /// How many forms went from this index, and from both places together.
    pub fn remove_counted(&mut self, key: &[u8], is_beginning: bool, memory: &Removed) -> (usize, usize) {
        if memory.pages.is_empty() {
            let here = self.remove(key, is_beginning);
            return (here, here);
        }
        let mut total = memory.pages.len();
        let here = self.remove_if(key, is_beginning, |key, text, _| {
            total += usize::from(!memory.contains(key, text));
            true
        });
        (here, total)
    }

    /// The same for those that came until `time`.
    pub fn remove_until(&mut self, key: &[u8], is_beginning: bool, time: u64) -> usize {
        self.remove_if(key, is_beginning, |_, _, spot| spot.came <= time)
    }

    fn remove_if(&mut self, key: &[u8], is_beginning: bool, mut fits: impl FnMut(&[u8], Option<&[u8]>, &Spot<P>) -> bool) -> usize {
        let mut all: Vec<Box<[u8]>> = Vec::new();
        if is_beginning {
            let alike = self.pages.range::<[u8], _>((Included(key), Unbounded)).take_while(|(own, _)| own.starts_with(key));
            all.extend(alike.map(|(own, _)| own.clone()));
        } else {
            all.push(key.into());
        }
        all.iter().map(|key| self.keep(key, |text, spot| !fits(key, text, spot))).sum()
    }

    /// Keeps only the forms that fit. Gives the number of the others.
    fn keep(&mut self, key: &[u8], mut fits: impl FnMut(Option<&[u8]>, &Spot<P>) -> bool) -> usize {
        let Some(forms) = self.pages.get_mut(key) else { return 0 };
        let before = (forms.count(), forms.bytes(key));
        let stays = match forms {
            Forms::One(spot) => fits(None, spot),
            Forms::Many(many) => {
                many.all.retain(|(text, spot)| fits(Some(text), spot));
                !many.all.is_empty()
            }
        };
        if !stays {
            // What is left of it now is counted there.
            let after = (forms.count(), forms.bytes(key));
            (self.count, self.bytes) = (self.count + after.0 - before.0, self.bytes + after.1 as u64 - before.1 as u64);
            self.take(key);
            return before.0;
        }
        let after = (forms.count(), forms.bytes(key));
        (self.count, self.bytes) = (self.count + after.0 - before.0, self.bytes + after.1 as u64 - before.1 as u64);
        before.0 - after.0
    }

    /// Forgets those that are not there any more, among the next `steps` keys behind `after`. Gives the last of these keys, or nothing
    /// after the end.
    pub fn tidy(&mut self, after: Option<&[u8]>, steps: usize, is_there: impl Fn(P) -> bool) -> Option<Box<[u8]>> {
        let start = after.map_or(Unbounded, Excluded);
        let (mut last, mut gone, mut seen) = (None, Vec::new(), 0);
        for (key, forms) in self.pages.range::<[u8], _>((start, Unbounded)).take(steps) {
            let is_whole = match forms {
                Forms::One(spot) => is_there(spot.place),
                Forms::Many(many) => many.all.iter().all(|(_, spot)| is_there(spot.place)),
            };
            if !is_whole {
                gone.push(key.clone());
            }
            (last, seen) = (Some(key), seen + 1);
        }
        let last = last.filter(|_| seen == steps).cloned();
        for key in gone {
            self.keep(&key, |_, spot| is_there(spot.place));
        }
        last
    }
}
