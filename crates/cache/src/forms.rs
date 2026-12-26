//! Smaller forms of a text, each made once for all threads.
use crate::room::Room;
use std::fmt;
use std::sync::atomic::{
    AtomicU8, AtomicU32,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// So many kinds there are. The server knows what they stand for.
pub const KINDS: usize = 3;
/// What the forms of a text cost besides their own bytes.
pub const FORMS: u64 = 512;

type Hook = Box<dyn FnOnce() + Send>;

/// The first form of a kind is made while somebody waits for it. Later there may be a better one, which was made without a hurry.
#[derive(Default)]
pub struct Forms {
    made: [[OnceLock<Form>; 2]; KINDS],
    count: AtomicU32,
    /// Those who wait for a first form that somebody makes right now.
    waiting: [Mutex<Option<Vec<Hook>>>; KINDS],
    /// The kinds of which somebody wants a better one.
    asked: AtomicU8,
}

struct Form {
    bytes: Box<[u8]>,
    _room: Room,
}

/// One of the forms of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Which {
    pub kind: usize,
    pub is_better: bool,
}

impl Forms {
    /// How many there are. Whoever has looked at them sees from this whether there is a new one.
    pub fn count(&self) -> u32 {
        self.count.load(Acquire)
    }

    /// The smallest form of the kinds that fit.
    pub fn smallest(&self, fits: impl Fn(usize) -> bool) -> Option<Which> {
        let all = (0..KINDS).filter(|&kind| fits(kind)).flat_map(|kind| [true, false].map(|is_better| Which { kind, is_better }));
        all.filter(|&which| self.form(which).is_some()).min_by_key(|&which| self.bytes(which).len())
    }

    /// Nothing if there is no such form.
    pub fn bytes(&self, which: Which) -> &[u8] {
        self.form(which).map_or(&[], |form| &form.bytes)
    }

    fn form(&self, which: Which) -> Option<&Form> {
        self.made[which.kind][usize::from(which.is_better)].get()
    }

    /// Whoever gets the turn makes the first form of a kind. All others get nothing, and their hook is called when it is there or was
    /// given up. Then they look again.
    pub fn begin(&self, kind: usize, hook: impl FnOnce() + Send + 'static) -> Option<Making<'_>> {
        let mut waiting = self.waiting(kind);
        if self.made[kind][0].get().is_some() {
            drop(waiting);
            hook();
            return None;
        }
        if let Some(waiting) = &mut *waiting {
            waiting.push(Box::new(hook));
            return None;
        }
        *waiting = Some(Vec::new());
        Some(Making { forms: self, kind })
    }

    /// True only once for each kind, for the one who then sees to it that there will be a better form.
    pub fn ask_for_better(&self, kind: usize) -> bool {
        let bit = 1 << kind;
        self.asked.load(Relaxed) & bit == 0 && self.asked.fetch_or(bit, Relaxed) & bit == 0
    }

    pub fn add_better(&self, kind: usize, bytes: Vec<u8>, room: Room) {
        self.add(Which { kind, is_better: true }, bytes, room);
    }

    fn add(&self, which: Which, bytes: Vec<u8>, mut room: Room) {
        room.shrink(bytes.len() as u64 + FORMS);
        let form = Form { bytes: bytes.into(), _room: room };
        if self.made[which.kind][usize::from(which.is_better)].set(form).is_ok() {
            self.count.fetch_add(1, Release);
        }
    }

    fn waiting(&self, kind: usize) -> MutexGuard<'_, Option<Vec<Hook>>> {
        self.waiting[kind].lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Forms {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} forms", self.count())
    }
}

/// The right to make the first form of a kind. Dropped without a form, it goes to the next one who asks.
pub struct Making<'a> {
    forms: &'a Forms,
    kind: usize,
}

impl Making<'_> {
    pub fn finish(self, bytes: Vec<u8>, room: Room) {
        self.forms.add(Which { kind: self.kind, is_better: false }, bytes, room);
    }
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        let waiting = self.forms.waiting(self.kind).take();
        waiting.into_iter().flatten().for_each(|hook| hook());
    }
}
