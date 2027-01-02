//! A page on its way. Others can send it while it comes in.
use crate::heads;
use crate::room::Room;
use crate::stored::Front;
use crate::vary::Form;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub type Hook = Box<dyn FnOnce() + Send>;

/// Whom to call. Each of them has a number, so that it can be taken out again.
#[derive(Default)]
pub struct Hooks {
    all: BTreeMap<u64, Hook>,
    last: u64,
}

impl Hooks {
    pub fn add(&mut self, hook: Hook) -> u64 {
        self.last += 1;
        self.all.insert(self.last, hook);
        self.last
    }

    pub fn remove(&mut self, number: u64) -> Option<Hook> {
        self.all.remove(&number)
    }

    /// To be called without any lock, so that the hooks may use the store.
    pub fn take(&mut self) -> Vec<Hook> {
        std::mem::take(&mut self.all).into_values().collect()
    }
}

pub fn call(hooks: Vec<Hook>) {
    for hook in hooks {
        // One broken hook must not leave the others asleep.
        let _ = catch_unwind(AssertUnwindSafe(hook));
    }
}

/// The page itself. Its length is known, and there is room for all of it.
pub struct Growing {
    front: Front,
    form: Form,
    length: u64,
    /// Its pieces stay in memory for as long as somebody sends it.
    _room: Arc<Room>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    pieces: Vec<Arc<[u8]>>,
    /// Whether it is complete, once nothing more comes.
    end: Option<bool>,
    hooks: Hooks,
}

impl Growing {
    pub fn new(mut front: Front, form: Form, length: u64, room: Arc<Room>) -> Arc<Self> {
        front.finish(length);
        Arc::new(Self { front, form, length, _room: room, state: Mutex::default() })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, piece: Arc<[u8]>) {
        let hooks = {
            let mut state = self.state();
            state.pieces.push(piece);
            state.hooks.take()
        };
        call(hooks);
    }

    pub fn finish(&self, is_whole: bool) {
        let hooks = {
            let mut state = self.state();
            state.end.get_or_insert(is_whole);
            state.hooks.take()
        };
        call(hooks);
    }

    /// Whether it is the answer to such a request too, and still fresh.
    pub fn fits(&self, request: &[u8], now: u64) -> bool {
        self.front.is_fresh(now) && self.front.form(request).text == self.form.text
    }
}

/// What there is of a page.
pub enum More {
    Piece(Arc<[u8]>),
    /// Not yet.
    Later,
    /// That was all.
    End,
    /// The application broke off, so the page never becomes complete.
    Broken,
}

/// For one who sends a page while it comes in.
pub struct Coming {
    page: Arc<Growing>,
    hook: Option<u64>,
}

impl Coming {
    pub(crate) fn new(page: Arc<Growing>) -> Self {
        Self { page, hook: None }
    }

    pub fn status(&self) -> u16 {
        self.page.front.status()
    }

    /// Lines as those of a stored page.
    pub fn head(&self) -> &[u8] {
        self.page.front.head()
    }

    /// The bytes of the whole body.
    pub fn length(&self) -> u64 {
        self.page.length
    }

    pub fn age(&self, now: u64) -> u64 {
        self.page.front.age(now)
    }

    pub fn etag(&self) -> Option<&[u8]> {
        heads::value(self.head(), "etag")
    }

    pub fn last_modified(&self) -> Option<&[u8]> {
        heads::value(self.head(), "last-modified")
    }

    pub fn piece(&self, number: usize) -> More {
        let state = self.page.state();
        match (state.pieces.get(number), state.end) {
            (Some(piece), _) => More::Piece(piece.clone()),
            (None, None) => More::Later,
            (None, Some(true)) => More::End,
            (None, Some(false)) => More::Broken,
        }
    }

    /// Calls the hook once, from any thread, when the piece with this number is there or nothing more comes. If that is so
    /// already, it is called right now. It takes the place of an earlier hook, and is forgotten when this is dropped.
    pub fn on_more(&mut self, number: usize, hook: impl FnOnce() + Send + 'static) {
        self.cancel();
        let mut state = self.page.state();
        if state.pieces.len() > number || state.end.is_some() {
            drop(state);
            return hook();
        }
        self.hook = Some(state.hooks.add(Box::new(hook)));
    }

    fn cancel(&mut self) {
        if let Some(number) = self.hook.take() {
            let hook = self.page.state().hooks.remove(number);
            drop(hook);
        }
    }
}

impl Drop for Coming {
    fn drop(&mut self) {
        self.cancel();
    }
}
