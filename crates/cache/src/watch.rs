//! Those who want to know what happens in a store. There are only some for a moment, while another server takes over.
use crate::carry::News;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering::Acquire, Ordering::Release};
use std::sync::{Mutex, MutexGuard, PoisonError};

type Hook = Box<dyn Fn(News) -> bool + Send>;

#[derive(Default)]
pub struct Watchers {
    is_watched: AtomicBool,
    hooks: Mutex<Vec<Hook>>,
}

impl Watchers {
    fn hooks(&self) -> MutexGuard<'_, Vec<Hook>> {
        self.hooks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, hook: Hook) {
        let mut hooks = self.hooks();
        hooks.push(hook);
        self.is_watched.store(true, Release);
    }

    /// Never called with a lock of the store.
    pub fn tell(&self, news: impl Fn() -> News) {
        if self.is_watched.load(Acquire) {
            let mut hooks = self.hooks();
            hooks.retain(|hook| hook(news()));
            self.is_watched.store(!hooks.is_empty(), Release);
        }
    }
}

impl fmt::Debug for Watchers {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} watchers", self.hooks().len())
    }
}
