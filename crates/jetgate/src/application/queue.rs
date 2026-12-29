//! Requests that wait while all applications of a group are at their limit. All workers share the line, and whoever came first is next.
use super::{Busy, Group, Refused, Tried};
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
    line: Mutex<VecDeque<Waiting>>,
    /// How many there are in it, for those who want to know only that.
    length: AtomicUsize,
    last: AtomicU64,
}

struct Waiting {
    number: u64,
    /// The only one that it waits for, because the visitor stays there. Without this it takes any.
    own: Option<usize>,
    wake: Option<Wake>,
}

/// What those in front wait for.
#[derive(Default)]
pub struct Front {
    takes_any: bool,
    wanted: Vec<usize>,
}

/// Somebody in the line. When this is dropped, the next one may go on.
struct Place<'a> {
    queue: &'a Queue,
    number: u64,
}

impl Front {
    pub(super) fn add(&mut self, own: Option<usize>) {
        match own {
            Some(own) if !self.wants(own) => self.wanted.push(own),
            Some(_) => {}
            None => self.takes_any = true,
        }
    }

    /// Whether somebody in front waits for this one alone.
    pub fn wants(&self, member: usize) -> bool {
        self.wanted.contains(&member)
    }

    /// Whether nobody in front would take the place that this one waits for.
    pub fn leaves(&self, own: Option<usize>) -> bool {
        !self.takes_any && own.is_none_or(|own| !self.wants(own))
    }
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

    fn line(&self) -> MutexGuard<'_, VecDeque<Waiting>> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many requests wait.
    pub fn length(&self) -> usize {
        self.length.load(SeqCst)
    }

    /// What everybody in the line waits for.
    pub fn front(&self) -> Front {
        let mut front = Front::default();
        for waiting in self.line().iter() {
            front.add(waiting.own);
            if front.takes_any {
                break;
            }
        }
        front
    }

    /// Has the first one who can use it look whether there is room at this one.
    pub fn call(&self, member: usize) {
        if self.length() == 0 {
            return;
        }
        let wake = self.line().iter_mut().find(|waiting| waiting.own.is_none_or(|own| own == member)).and_then(|first| first.wake.take());
        if let Some(wake) = wake {
            wake();
        }
    }

    /// Has everybody look who has nobody in front for the same place.
    fn call_all_first(&self) {
        let (mut front, mut wakes) = (Front::default(), Vec::new());
        for waiting in self.line().iter_mut() {
            if front.leaves(waiting.own) {
                wakes.extend(waiting.wake.take());
            }
            front.add(waiting.own);
            if front.takes_any {
                break;
            }
        }
        wakes.into_iter().for_each(|wake| wake());
    }

    fn line_up(&self, most: usize, own: Option<usize>) -> Option<Place<'_>> {
        let mut line = self.line();
        if line.len() >= most {
            return None;
        }
        let number = self.last.fetch_add(1, SeqCst);
        line.push_back(Waiting { number, own, wake: None });
        self.length.store(line.len(), SeqCst);
        Some(Place { queue: self, number })
    }
}

impl Place<'_> {
    /// Says how to call it from now on, and what it waits for. Returns what those in front of it wait for.
    fn listen(&self, wake: Wake, own: Option<usize>) -> Front {
        let (mut line, mut front) = (self.queue.line(), Front::default());
        for waiting in line.iter_mut() {
            if waiting.number == self.number {
                (waiting.wake, waiting.own) = (Some(wake), own);
                break;
            }
            front.add(waiting.own);
        }
        front
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut line = self.queue.line();
        let Some(place) = line.iter().position(|waiting| waiting.number == self.number) else { return };
        let mut front = Front::default();
        line.iter().take(place).for_each(|waiting| front.add(waiting.own));
        let was_first = line.remove(place).is_some_and(|gone| front.leaves(gone.own));
        self.queue.length.store(line.len(), SeqCst);
        drop(line);
        // It may have been called for room that it does not need, and there may be more room than for one.
        if was_first {
            self.queue.call_all_first();
        }
    }
}

impl Group {
    /// Waits until somebody has room, for as long as the group allows. A visitor who stays with one of them waits for that one, and goes
    /// elsewhere only when the time is over.
    pub async fn wait(&self, key: &[u8], tried: &Tried, own: Option<usize>) -> Result<(usize, Busy), Refused> {
        let Some((queue, most, time)) = &self.queue else { return Err(Refused::Full) };
        let own_now = || own.filter(|&own| self.answers_its_own(own, tried));
        let id = |own: usize| self.members[own].id();
        let elsewhere = || {
            own_now().ok_or(Refused::Full)?;
            let front = queue.front();
            if front.leaves(None) { self.look_behind(&front, key, tried) } else { Err(Refused::Full) }
        };
        let Some(place) = queue.line_up(*most, own_now().map(id)) else { return elsewhere() };
        let until = here().now() + time.as_millis() as u64;
        let mut is_late = false;
        loop {
            let (call, wake) = call();
            let own = own_now();
            // Whoever ends between this look and the last one has called nobody. That is why it looks after it can be called.
            let front = place.listen(Box::new(wake), own.map(id));
            if front.leaves(own.map(id)) || is_late {
                let chosen = match own {
                    Some(own) => self.take(own).ok_or(Refused::Full),
                    None => self.look_behind(&front, key, tried),
                };
                match chosen {
                    Err(Refused::Full) => {}
                    chosen => return chosen,
                }
            }
            let left = Duration::from_millis(until.saturating_sub(here().now()));
            if left.is_zero() {
                drop(place);
                return elsewhere();
            }
            here().limit(left.min(LOOK_AGAIN));
            // The first one may wait for another application than the rest, so everybody looks now and then.
            is_late = call.wait().await.is_err();
        }
    }
}
