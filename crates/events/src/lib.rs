//! The store for events: every refused request, every error and every change of the server gets a number, and whoever
//! has the number finds the event again.
//!
//! Reporting an event never waits for the disk. One thread writes, and the oldest file goes when a limit is reached.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod entry;
mod files;
#[cfg(test)]
mod tests;

use files::{Files, Numbers, Part};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use entry::LONGEST;

/// What may wait for the thread that writes. The writing itself holds the same again at most.
const QUEUE: usize = 16 << 20;
/// So many numbers are set aside at once. Half of them is more than the queue can hold events.
const AHEAD: u64 = 1 << 21;
/// So long the thread collects events before it writes them together.
const COLLECT: Duration = Duration::from_millis(10);
const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3600);

/// The space for the events and the time they are kept. Less than 1 MB counts as 1 MB, and 0 days is no limit in days.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: u64,
    pub days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub number: u64,
    /// Microseconds since 1970.
    pub time: u64,
    pub kind: u8,
    pub text: Vec<u8>,
}

struct State {
    queue: Vec<u8>,
    /// The number of the next event. It stays below `ceiling`, which is on the disk.
    next: u64,
    ceiling: u64,
    /// Every event below this number is in a file or lost.
    written: u64,
    hurry: bool,
    closing: bool,
    ended: bool,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    written: Condvar,
    dropped: AtomicU64,
}

pub struct Store {
    folder: PathBuf,
    shared: Arc<Shared>,
    parts: Arc<Mutex<Vec<Part>>>,
    thread: Option<JoinHandle<()>>,
}

/// A mistake in one thread must not take the others down.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The time now in the unit of the events.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_micros() as u64)
}

impl Store {
    /// Opens the folder, or makes it when only its last part is missing. One process at a time can have it open.
    pub fn open(folder: impl AsRef<Path>, limits: Limits) -> io::Result<Store> {
        let path = folder.as_ref();
        let folder = files::folder(path)?;
        let (numbers, saved) = Numbers::open(path)?;
        let (mut files, next) = Files::open(path, folder, limits, saved)?;
        let ceiling = next.checked_add(AHEAD).ok_or_else(|| io::Error::other("no event numbers left"))?;
        numbers.write(ceiling)?;
        files.prune(now(), 0);
        let state = State { queue: vec![], next, ceiling, written: next, hurry: false, closing: false, ended: false };
        let shared = Shared { state: Mutex::new(state), wake: Condvar::new(), written: Condvar::new(), dropped: AtomicU64::new(0) };
        let (shared, parts) = (Arc::new(shared), files.parts());
        let writer = shared.clone();
        let thread = std::thread::Builder::new().name("events".into()).spawn(move || write(&writer, files, &numbers))?;
        Ok(Store { folder: path.into(), shared, parts, thread: Some(thread) })
    }

    /// Reports an event and gives its number at once. `None`: the queue is full or the text longer than `LONGEST`, and
    /// the event is counted in `dropped`.
    pub fn note(&self, kind: u8, text: &[u8]) -> Option<u64> {
        let time = now();
        let mut state = lock(&self.shared.state);
        let full = state.queue.len() + entry::HEAD + text.len() > QUEUE || state.next >= state.ceiling;
        if full || text.len() > LONGEST {
            drop(state);
            self.shared.dropped.fetch_add(1, Relaxed);
            return None;
        }
        let number = state.next;
        state.next += 1;
        let first = state.queue.is_empty();
        entry::push(&mut state.queue, number, time, kind, text);
        let hurry = !state.hurry && state.queue.len() > QUEUE / 4;
        state.hurry |= hurry;
        drop(state);
        if first || hurry {
            self.shared.wake.notify_one();
        }
        Some(number)
    }

    /// How many events were lost since the opening: the queue was full, the text too long or the disk full.
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Relaxed)
    }

    pub fn find(&self, number: u64) -> Option<Event> {
        files::find(&self.folder, &self.settled(number), number)
    }

    /// The events from one time to another, both included, the newest first, and `most` of them at most.
    pub fn between(&self, from: u64, to: u64, most: usize) -> Vec<Event> {
        files::between(&self.folder, &self.settled(u64::MAX), from, to, most)
    }

    /// The files once they hold every event up to this number. A disk that hangs is waited for one second, no longer.
    fn settled(&self, number: u64) -> Vec<Part> {
        let mut state = lock(&self.shared.state);
        let until = state.next.min(number.saturating_add(1));
        if state.written < until {
            state.hurry = true;
            self.shared.wake.notify_one();
            let waited = self.shared.written.wait_timeout_while(state, SECOND, |state| state.written < until);
            drop(waited.unwrap_or_else(PoisonError::into_inner));
        } else {
            drop(state);
        }
        lock(&self.parts).clone()
    }
}

impl Drop for Store {
    /// Writes what is in the queue. After a second it goes on without the thread, which then ends by itself.
    fn drop(&mut self) {
        let mut state = lock(&self.shared.state);
        state.closing = true;
        self.shared.wake.notify_one();
        let (state, _) =
            self.shared.written.wait_timeout_while(state, SECOND, |state| !state.ended).unwrap_or_else(PoisonError::into_inner);
        let ended = state.ended;
        drop(state);
        if let Some(thread) = self.thread.take().filter(|_| ended) {
            let _ = thread.join();
        }
    }
}

fn write(shared: &Shared, mut files: Files, numbers: &Numbers) {
    fn wait<'a>(wake: &Condvar, state: MutexGuard<'a, State>, time: Duration, more: fn(&mut State) -> bool) -> MutexGuard<'a, State> {
        wake.wait_timeout_while(state, time, more).unwrap_or_else(PoisonError::into_inner).0
    }
    let mut batch = vec![];
    let mut synced = Instant::now();
    loop {
        let pause = if files.unsynced { SECOND.saturating_sub(synced.elapsed()) } else { HOUR };
        let mut state = wait(&shared.wake, lock(&shared.state), pause, |state| state.queue.is_empty() && !state.closing);
        if !state.queue.is_empty() {
            state = wait(&shared.wake, state, COLLECT, |state| !state.hurry && !state.closing);
        }
        state.hurry = false;
        std::mem::swap(&mut state.queue, &mut batch);
        let (next, mut ceiling, closing) = (state.next, state.ceiling, state.closing);
        drop(state);

        if batch.is_empty() {
            files.prune(now(), 0);
        }
        shared.dropped.fetch_add(files.append(&mut batch), Relaxed);
        batch.clear();
        batch.shrink_to(1 << 20);
        if ceiling - next < AHEAD / 2
            && let Some(more) = next.checked_add(AHEAD)
            && numbers.write(more).is_ok()
        {
            ceiling = more;
        }
        let mut state = lock(&shared.state);
        (state.written, state.ceiling) = (next, ceiling);
        drop(state);
        shared.written.notify_all();

        if closing || (files.unsynced && synced.elapsed() >= SECOND) {
            files.sync();
            synced = Instant::now();
        }
        if closing {
            // After an orderly end no number is left out.
            let _ = numbers.write(next);
            break;
        }
    }
    lock(&shared.state).ended = true;
    shared.written.notify_all();
}
