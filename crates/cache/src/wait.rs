//! One fetches a page, the others wait for it.
use crate::coming::{self, Coming, Growing, Hooks};
use crate::store::{Errand, Found};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
    /// The page, once it can be sent while it comes in.
    page: Option<Arc<Growing>>,
    hooks: Hooks,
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

    pub fn finish(&self, end: End) {
        let hooks = {
            let mut state = self.state();
            state.end.get_or_insert(end);
            state.hooks.take()
        };
        coming::call(hooks);
    }

    /// Those who wait can send this from now on.
    pub fn show(&self, page: Arc<Growing>) {
        let hooks = {
            let mut state = self.state();
            state.page = Some(page);
            state.hooks.take()
        };
        coming::call(hooks);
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

    /// Calls the hook once, from any thread, when the page is there, or its first part, or when the fetch was given up. If
    /// that is so already, it is called right now. It takes the place of an earlier hook, and is forgotten when the ticket
    /// is dropped.
    pub fn on_news(&mut self, hook: impl FnOnce() + Send + 'static) {
        self.call.cancel();
        let mut state = self.call.fetching.state();
        if state.end.is_some() || state.page.is_some() {
            drop(state);
            return hook();
        }
        self.call.hook = Some(state.hooks.add(Box::new(hook)));
    }

    /// The page, if it is on its way and right for this request too.
    pub fn coming(&self, now: u64) -> Option<Coming> {
        let page = self.call.fetching.state().page.clone();
        page.filter(|page| page.fits(&self.errand.head, now)).map(Coming::new)
    }

    /// Asks again for the same page.
    pub fn again(self, now: u64) -> Found {
        let state = self.call.fetching.state();
        // A page that is on its way and was not taken is another one than this visitor wants.
        let alone = state.end == Some(End::NotKept) || state.end.is_none() && state.page.is_some();
        drop(state);
        self.errand.again(alone, now)
    }
}

impl Call {
    fn cancel(&mut self) {
        if let Some(number) = self.hook.take() {
            let hook = self.fetching.state().hooks.remove(number);
            drop(hook);
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.cancel();
    }
}
