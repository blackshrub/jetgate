//! One fetches a page, the others wait for it.
use crate::store::{Errand, Found};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

type Hook = Box<dyn FnOnce() + Send>;

/// How a fetch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The page is there.
    Kept,
    /// The page is not for the store: nobody needs to wait for it.
    NotKept,
    /// Somebody else has to try.
    GivenUp,
}

/// A fetch under way. It stands in its part of the store, and whoever takes it out there also ends it.
pub struct Fetching {
    pub key: Arc<[u8]>,
    pub since: u64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    end: Option<End>,
    hooks: BTreeMap<u64, Hook>,
    last: u64,
}

impl Fetching {
    pub fn new(key: Arc<[u8]>, since: u64) -> Arc<Self> {
        Arc::new(Self { key, since, state: Mutex::default() })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_over(&self) -> bool {
        self.state().end.is_some()
    }

    /// The hooks are called without any lock, so they may use the store.
    pub fn finish(&self, end: End) {
        let hooks = {
            let mut state = self.state();
            state.end.get_or_insert(end);
            std::mem::take(&mut state.hooks)
        };
        for hook in hooks.into_values() {
            // One broken hook must not leave the others asleep.
            let _ = catch_unwind(AssertUnwindSafe(hook));
        }
    }
}

/// For one who waits until somebody else has fetched the page.
pub struct Ticket {
    errand: Errand,
    call: Call,
}

struct Call {
    fetching: Arc<Fetching>,
    hook: Option<u64>,
}

impl Ticket {
    pub(crate) fn new(errand: Errand, fetching: Arc<Fetching>) -> Self {
        Self { errand, call: Call { fetching, hook: None } }
    }

    /// Calls the hook once, from any thread, when the page is there or the fetch was given up. If that is so already,
    /// it is called right now. It takes the place of an earlier hook, and is forgotten when the ticket is dropped.
    pub fn on_end(&mut self, hook: impl FnOnce() + Send + 'static) {
        self.call.cancel();
        let mut state = self.call.fetching.state();
        if state.end.is_some() {
            drop(state);
            return hook();
        }
        state.last += 1;
        let number = state.last;
        state.hooks.insert(number, Box::new(hook));
        self.call.hook = Some(number);
    }

    /// Asks again for the same page.
    pub fn again(self, now: u64) -> Found {
        let alone = self.call.fetching.state().end == Some(End::NotKept);
        self.errand.again(alone, now)
    }
}

impl Call {
    fn cancel(&mut self) {
        if let Some(number) = self.hook.take() {
            let hook = self.fetching.state().hooks.remove(&number);
            drop(hook);
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.cancel();
    }
}
