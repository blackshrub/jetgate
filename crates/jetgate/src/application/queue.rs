//! Requests that wait while all applications of a group are at their limit. All workers share the line, and whoever came first is next.
use super::{Busy, Group, Refused};
use crate::runtime::{call, here};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

/// An application may have room without a request that ends there, for example because it is well again. Those in the line look so often.
const LOOK_AGAIN: Duration = Duration::from_millis(250);

type Wake = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct Queue {
    line: Mutex<VecDeque<(u64, Option<Wake>)>>,
    /// How many there are in it, for those who want to know only that.
    length: AtomicUsize,
    last: AtomicU64,
}

/// Somebody in the line. When this is dropped, the next one may go on.
struct Place<'a> {
    queue: &'a Queue,
    number: u64,
}

impl Queue {
    /// The line of a group, also from the configuration before this one.
    pub fn of(group: &str) -> Arc<Self> {
        static ALL: LazyLock<Mutex<HashMap<String, Weak<Queue>>>> = LazyLock::new(Mutex::default);
        let mut all = ALL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = all.get(group).and_then(Weak::upgrade) {
            return known;
        }
        all.retain(|_, known| known.strong_count() > 0);
        let new = Arc::default();
        all.insert(group.to_owned(), Arc::downgrade(&new));
        new
    }

    fn line(&self) -> MutexGuard<'_, VecDeque<(u64, Option<Wake>)>> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many requests wait.
    pub fn length(&self) -> usize {
        self.length.load(SeqCst)
    }

    /// Has the first one look whether there is room.
    pub fn call_first(&self) {
        if self.length() == 0 {
            return;
        }
        let wake = self.line().front_mut().and_then(|(_, wake)| wake.take());
        if let Some(wake) = wake {
            wake();
        }
    }

    fn line_up(&self, most: usize) -> Option<Place<'_>> {
        let mut line = self.line();
        if line.len() >= most {
            return None;
        }
        let number = self.last.fetch_add(1, SeqCst);
        line.push_back((number, None));
        self.length.store(line.len(), SeqCst);
        Some(Place { queue: self, number })
    }
}

impl Place<'_> {
    /// Says how to call it from now on. Returns whether it is the first.
    fn listen(&self, wake: Wake) -> bool {
        let mut line = self.queue.line();
        let Some(place) = line.iter().position(|(number, _)| *number == self.number) else { return false };
        line[place].1 = Some(wake);
        place == 0
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut line = self.queue.line();
        let Some(place) = line.iter().position(|(number, _)| *number == self.number) else { return };
        line.remove(place);
        self.queue.length.store(line.len(), SeqCst);
        drop(line);
        // It may have been called for room that it does not need, and there may be more room than for one.
        if place == 0 {
            self.queue.call_first();
        }
    }
}

impl Group {
    /// Waits until somebody has room, for as long as the group allows.
    pub async fn wait(&self, key: &[u8], tried: u64) -> Result<(usize, Busy), Refused> {
        let Some((queue, most, time)) = &self.queue else { return Err(Refused::Full) };
        let place = queue.line_up(*most).ok_or(Refused::Full)?;
        let until = here().now() + time.as_millis() as u64;
        let mut is_late = false;
        loop {
            let (call, wake) = call();
            // Whoever ends between this look and the last one has called nobody. That is why it looks after it can be called.
            if place.listen(Box::new(wake)) || is_late {
                match self.look(key, tried) {
                    Err(Refused::Full) => {}
                    chosen => return chosen,
                }
            }
            let left = Duration::from_millis(until.saturating_sub(here().now()));
            if left.is_zero() {
                return Err(Refused::Full);
            }
            here().limit(left.min(LOOK_AGAIN));
            // The first one may wait for another application than the rest, so everybody looks now and then.
            is_late = call.wait().await.is_err();
        }
    }
}
