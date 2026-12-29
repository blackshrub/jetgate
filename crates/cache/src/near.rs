//! The pages that one thread is asked for again and again. It finds them without a lock, and without a counter that all
//! threads share: with one page that everybody wants, these are what costs the most time.
use crate::store::{Ask, Found, Store};
use crate::stored::Stored;
use crate::{Fill, rules, vary};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

/// So many pages at most, in groups. A page may lie anywhere in the group for its key.
const SLOTS: usize = 1024;
const GROUP: usize = 4;
/// So long nobody looks into the store for a page that is here. It has to know now and then that the page is still in use.
const TRUST: u64 = 1000;

/// A page, and what the server has made of it for the next time.
pub struct Held<T> {
    pub page: Arc<Stored>,
    pub more: T,
    key: Box<[u8]>,
    /// What tells it apart from other forms of the page.
    text: Vec<u8>,
    /// How the one said it who brought it here.
    words: Box<[Option<Box<[u8]>>]>,
    /// The state of its part of the store when it was found there, and the time.
    changes: Cell<u64>,
    looked: Cell<u64>,
    used: Cell<u64>,
}

enum Slot<T> {
    Empty,
    /// Asked for once, and when.
    Seen(u64, u64),
    Held(u64, Rc<Held<T>>),
}

/// For one thread and one store.
pub struct Near<T>(RefCell<Box<[Slot<T>]>>);

/// Where the group for a key begins. Whoever finds keys that share one only has them looked for in the store.
fn group(key: &[u8]) -> usize {
    let (words, rest) = key.as_chunks();
    let mix = |sum: u64, word: u64| (sum ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_right(29);
    let sum = words.iter().fold(key.len() as u64, |sum, word| mix(sum, u64::from_le_bytes(*word)));
    let sum = mix(sum, rest.iter().fold(0, |sum, byte| sum << 8 | u64::from(*byte)));
    (sum >> 7) as usize % (SLOTS / GROUP) * GROUP
}

/// Where a page was found.
pub enum Look<T> {
    /// Fresh, and here.
    Near(Rc<Held<T>>),
    /// What the store says.
    Far(Found),
}

impl<T> Default for Near<T> {
    fn default() -> Self {
        Self(RefCell::new((0..SLOTS).map(|_| Slot::Empty).collect()))
    }
}

impl<T: Default> Near<T> {
    /// The same as `Store::find`.
    pub fn find(&self, store: &Store, ask: &Ask, now: u64) -> Look<T> {
        if !matches!(ask.method, "GET" | "HEAD") {
            return Look::Far(Found::Fetch(Fill::nothing()));
        }
        let group = group(ask.key);
        let is_it = |slot: &Slot<T>| if let Slot::Held(number, held) = slot { held.is_for(ask).then_some(*number) } else { None };
        let held = self.0.borrow()[group..][..GROUP].iter().enumerate().find_map(|(at, slot)| Some((at, is_it(slot)?)));
        // To make the number costs more than all the rest of this, and it lies here already.
        let (at, number) = held.map_or_else(|| (None, store.number(ask.key)), |(at, number)| (Some(at), number));
        let changes = store.changes(number);
        if let Some(at) = at
            && let Slot::Held(_, held) = &self.0.borrow()[group + at]
            && held.is_good(ask, changes, now)
        {
            held.used.set(now);
            store.count_hit();
            return Look::Near(held.clone());
        }
        let page = match store.find_numbered(ask, number, now) {
            Found::Fresh(page) => page,
            other => return Look::Far(other),
        };
        let slots = &mut self.0.borrow_mut()[group..][..GROUP];
        if let Some(Slot::Held(_, held)) = at.map(|at| &slots[at])
            && Arc::ptr_eq(&held.page, &page)
        {
            [&held.looked, &held.used].iter().for_each(|time| time.set(now));
            held.changes.set(changes);
            return Look::Near(held.clone());
        }
        // What is here takes room in the store for as long as it is here, so once is not enough.
        let is_wanted = slots.iter().any(|slot| slot.is_of(number) && now.saturating_sub(slot.time()) < TRUST);
        // Its own place, or else that of the one that was not asked for the longest.
        let place = |slot: &Slot<T>| (!matches!(slot, Slot::Seen(whose, _) if *whose == number), slot.time());
        let free = || (0..GROUP).filter(|at| slots[*at].is_free(now)).min_by_key(|at| place(&slots[*at]));
        let Some(slot) = at.or_else(free).map(|at| &mut slots[at]) else { return Look::Far(Found::Fresh(page)) };
        if !is_wanted {
            *slot = Slot::Seen(number, now);
            return Look::Far(Found::Fresh(page));
        }
        let names = page.vary();
        let text = names.map(|names| vary::text(names, ask.head)).unwrap_or_default();
        let words = names.into_iter().flat_map(|names| vary::words(names, ask.head)).map(|word| word.map(Into::into)).collect();
        let key = ask.key.into();
        let (changes, looked, used) = (changes.into(), now.into(), now.into());
        let held = Rc::new(Held { page, more: T::default(), key, text, words, changes, looked, used });
        *slot = Slot::Held(number, held.clone());
        Look::Near(held)
    }

    /// Lets go of what was not asked for lately. To be called every second or so. True: nothing is left.
    pub fn tidy(&self, now: u64) -> bool {
        let mut is_empty = true;
        for slot in self.0.borrow_mut().iter_mut() {
            match slot {
                Slot::Held(_, held) if now.saturating_sub(held.used.get()) < 2 * TRUST => is_empty = false,
                Slot::Empty => {}
                _ => *slot = Slot::Empty,
            }
        }
        is_empty
    }
}

impl<T> Slot<T> {
    fn is_of(&self, number: u64) -> bool {
        matches!(self, Self::Seen(whose, _) | Self::Held(whose, _) if *whose == number)
    }

    fn time(&self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::Seen(_, when) => *when,
            Self::Held(_, held) => held.used.get(),
        }
    }

    /// Another page may take its place.
    fn is_free(&self, now: u64) -> bool {
        !matches!(self, Self::Held(..)) || now.saturating_sub(self.time()) >= TRUST
    }
}

impl<T> Held<T> {
    fn is_for(&self, ask: &Ask) -> bool {
        let says_the_same = |names| vary::words(names, ask.head).eq(self.words.iter().map(Option::as_deref));
        *self.key == *ask.key && self.page.vary().is_none_or(|names| says_the_same(names) || vary::text(names, ask.head) == self.text)
    }

    /// The store would say the same.
    fn is_good(&self, ask: &Ask, changes: u64, now: u64) -> bool {
        self.changes.get() == changes
            && now.saturating_sub(self.looked.get()) < TRUST
            && self.page.is_fresh(now)
            && !(ask.settings.obey_visitor && rules::wants_new(ask.head))
    }
}
