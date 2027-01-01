//! Requests that wait while all applications of a group are at their limit. All workers share the line, and whoever came first is next.
use super::{Busy, Group, Member, Refused, Tried};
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

/// A member's position and limit in the configuration that admitted a request.
pub(super) type Members = HashMap<usize, (usize, u32)>;

struct Waiting {
    members: Arc<Members>,
    tried: Tried,
    number: u64,
    /// The only one that it waits for, because the visitor stays there. Without this it takes any.
    own: Option<usize>,
    wake: Option<Wake>,
}

impl Waiting {
    /// The limit when this request joined the line, if it can use this member.
    fn limit_at(&self, member: &Member) -> Option<u32> {
        let id = member.id();
        let &(n, limit) = self.members.get(&id)?;
        if self.own.is_some_and(|own| own != id) || self.tried.contains(n) {
            return None;
        }
        if self.own.is_none() && member.health.is_paused() {
            return None;
        }
        Some(limit)
    }

    /// Reserve a place even if it opens during selection, unless it is above the earlier limit.
    fn has_priority(&self, member: &Member) -> bool {
        self.limit_at(member)
            .is_some_and(|limit| limit == 0 || (member.limit != 0 && member.limit <= limit) || member.health.has_place(limit))
    }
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
    group: &'a Group,
    number: u64,
}

impl Front {
    /// Reserve only the places that an earlier request can use, including after a reload or retry.
    fn before(group: &Group, line: &VecDeque<Waiting>, place: usize) -> Self {
        let mut front = Self::default();
        if place > 0 {
            for member in &group.members {
                if line.range(..place).any(|waiting| waiting.has_priority(member)) {
                    front.add(member.id());
                }
            }
            front.takes_any = front.wanted.len() == group.members.len();
        }
        front
    }

    pub(super) fn add(&mut self, member: usize) {
        self.wanted.push(member);
    }

    /// Whether somebody in front has priority at this member.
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
    pub fn front(&self, group: &Group) -> Front {
        let line = self.line();
        Front::before(group, &line, line.len())
    }

    /// Has the first one who can use it look whether there is room at this one.
    pub fn call(&self, member: &Member) {
        if self.length() == 0 {
            return;
        }
        let wake = Self::first(&mut self.line(), member);
        if let Some(wake) = wake {
            wake();
        }
    }

    /// A return can leave the application full under an older, lower limit.
    fn first(line: &mut VecDeque<Waiting>, member: &Member) -> Option<Wake> {
        let first =
            line.iter_mut().find(|waiting| waiting.limit_at(member).is_some_and(|limit| limit == 0 || member.health.has_place(limit)))?;
        first.wake.take()
    }

    fn line_up<'a>(&'a self, most: usize, own: Option<usize>, group: &'a Group, tried: &Tried) -> Option<Place<'a>> {
        let members = group.queue_members.get_or_init(|| {
            let available = group.members.iter().enumerate().filter(|(_, member)| !member.is_down);
            Arc::new(available.map(|(n, member)| (member.id(), (n, member.limit))).collect())
        });
        let mut line = self.line();
        if line.len() >= most {
            return None;
        }
        let number = self.last.fetch_add(1, SeqCst);
        line.push_back(Waiting { number, own, wake: None, members: members.clone(), tried: tried.clone() });
        self.length.store(line.len(), SeqCst);
        Some(Place { queue: self, group, number })
    }
}

impl Place<'_> {
    /// Says how to call it from now on, and what it waits for. Returns what those in front of it wait for.
    fn listen(&self, wake: Wake, own: Option<usize>) -> Front {
        let mut line = self.queue.line();
        let place = line.iter().position(|waiting| waiting.number == self.number).expect("still in line");
        let waiting = &mut line[place];
        (waiting.wake, waiting.own) = (Some(wake), own);
        Front::before(self.group, &line, place)
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut line = self.queue.line();
        let Some(place) = line.iter().position(|waiting| waiting.number == self.number) else { return };
        let gone = line.remove(place).expect("it was found there");
        self.queue.length.store(line.len(), SeqCst);
        if place == line.len() {
            return;
        }
        // One call may stand for several returned places. Those ahead may belong to a different configuration.
        let mut wakes = Vec::new();
        for member in &self.group.members {
            if gone.limit_at(member).is_some() {
                wakes.extend(Queue::first(&mut line, member));
            }
        }
        drop(line);
        wakes.into_iter().for_each(|wake| wake());
    }
}

impl Group {
    /// Waits until somebody has room, for as long as the group allows. A visitor who stays with one of them waits for that one, and goes
    /// elsewhere only when the time is over.
    pub async fn wait(&self, key: &[u8], tried: &Tried, own: Option<usize>) -> Result<(usize, Busy), Refused> {
        let (Some(queue), Some((most, time))) = (&self.queue, self.queue_limit) else { return Err(Refused::Full) };
        let own_now = || own.filter(|&own| self.answers_its_own(own, tried));
        let id = |own: usize| self.members[own].id();
        // If this member goes down while the request waits, the visitor can still go elsewhere.
        let assigned = own_now();
        let elsewhere = || {
            let own = assigned.ok_or(Refused::Full)?;
            let front = queue.front(self);
            if !front.leaves(None) {
                return Err(Refused::Full);
            }
            // The assigned member cannot get the same request a second time after its deadline.
            let mut others = tried.clone();
            others.insert(own);
            self.look_behind(&front, key, &others).map_err(|_| Refused::Full)
        };
        let Some(place) = queue.line_up(most, assigned.map(id), self, tried) else { return elsewhere() };
        let until = here().now() + time.as_millis() as u64;
        loop {
            // A place may have become free after the deadline but before this worker ran again.
            let left = Duration::from_millis(until.saturating_sub(here().now()));
            if left.is_zero() {
                drop(place);
                return elsewhere();
            }
            let (call, wake) = call();
            let own = own_now();
            // Whoever ends between this look and the last one has called nobody. That is why it looks after it can be called.
            let front = place.listen(Box::new(wake), own.map(id));
            if front.leaves(own.map(id)) {
                let chosen = match own {
                    Some(own) => self.take(own).ok_or(Refused::Full),
                    None => self.look_behind(&front, key, tried),
                };
                match chosen {
                    Err(Refused::Full) => {}
                    chosen => return chosen,
                }
            }
            here().limit(left.min(LOOK_AGAIN));
            // The first one may wait for another application than the rest, so everybody looks now and then.
            let _ = call.wait().await;
        }
    }
}

#[test]
fn a_place_returned_after_the_deadline_is_too_late() {
    use crate::runtime::{sleep, tests::in_both};
    use config::model;
    use std::{future::poll_fn, net::Ipv4Addr, pin::pin, task::Poll};

    in_both(|| async {
        let member = |port| model::Member {
            address: model::Address::Ip(Ipv4Addr::LOCALHOST.into(), port),
            weight: 1,
            backup: false,
            down: false,
            failures: 1,
            pause: Duration::from_secs(30),
            limit: 1,
            slow_start: Duration::ZERO,
        };
        let time = Duration::from_millis(10);
        for (own, fail) in [(None, false), (Some(0), false), (Some(0), true)] {
            let mut members = vec![member(18101)];
            if fail {
                members.push(member(18102));
            }
            let settings = model::Group { name: "deadline".to_owned(), members, queue: Some((2, time)), ..Default::default() };
            let group = Group::new(&settings, None, None, None);
            let first = &group.members[0];
            let busy = Busy::new(first).unwrap();
            let tried = Tried::default();
            let mut waiting = pin!(group.wait(b"", &tried, own));
            poll_fn(|cx| {
                assert!(waiting.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if fail {
                first.health.has_failed(1, Duration::from_secs(30), || "maintenance".to_owned());
                assert!(!group.answers_its_own(0, &tried));
            }
            // Neither the free place nor the failed member is seen until the next poll.
            let until = here().now() + time.as_millis() as u64;
            while here().now() < until {
                sleep(time).await;
            }
            drop(busy);
            if fail {
                assert!(matches!(waiting.await, Ok((1, _))));
            } else {
                assert!(matches!(waiting.await, Err(Refused::Full)));
                assert!(group.choose(b"", &tried, None).is_ok());
            }
        }
    });
}

#[test]
fn a_periodic_check_does_not_pass_the_first_waiter() {
    use crate::runtime::tests::in_both;

    in_both(|| async {
        let mut group = reload::group("periodic", 8078, 1, true, None);
        let queue = group.queue.as_ref().unwrap();
        group.queue_limit = Some((2, LOOK_AGAIN + Duration::from_millis(20)));
        for own in [None, Some(0)] {
            let busy = Busy::new(&group.members[0]).unwrap();
            let first = queue.line_up(2, own.map(|_| group.members[0].id()), &group, &Tried::default()).unwrap();
            // The first worker has been called but has not run yet.
            drop(busy);
            assert!(matches!(group.wait(b"", &Tried::default(), own).await, Err(Refused::Full)));
            drop(first);
            assert!(group.choose(b"", &Tried::default(), own).is_ok());
        }
    });
}

#[cfg(test)]
mod reload {
    use super::*;
    use config::model;
    use std::{net::Ipv4Addr, sync::mpsc};

    pub(super) fn group(name: &str, port: u16, limit: u32, queued: bool, before: Option<&Group>) -> Group {
        let member = model::Member {
            address: model::Address::Ip(Ipv4Addr::LOCALHOST.into(), port),
            weight: 1,
            backup: false,
            down: false,
            failures: 0,
            pause: Duration::ZERO,
            limit,
            slow_start: Duration::ZERO,
        };
        let queue = queued.then_some((3, Duration::from_secs(5)));
        let config = model::Group { name: name.to_owned(), members: vec![member], queue, ..Default::default() };
        Group::new(&config, None, None, before)
    }

    fn waiting<'a>(queue: &'a Queue, group: &'a Group) -> (Place<'a>, mpsc::Receiver<()>) {
        let place = queue.line_up(3, None, group, &Tried::default()).unwrap();
        let (send, received) = mpsc::channel();
        place.listen(
            Box::new(move || {
                let _ = send.send(());
            }),
            None,
        );
        (place, received)
    }

    #[test]
    fn a_new_limit_counts_in_flight_requests_from_all_workers() {
        let name = "first-limit";
        let old = group(name, 8074, 0, false, None);
        let other = group(name, 8074, 0, false, None);
        let first = Busy::new(&old.members[0]).unwrap();
        let second = Busy::new(&other.members[0]).unwrap();
        let new = group(name, 8074, 2, false, Some(&old));
        let member = &new.members[0];
        assert_eq!(member.health.busy(), 2);
        assert!(!member.has_room());
        assert!(matches!(new.choose(b"", &Tried::default(), None), Err(Refused::Full)));
        drop(first);
        let third = Busy::new(member).unwrap();
        assert_eq!(member.health.busy(), 2);
        assert!(Busy::new(member).is_none());
        drop(second);
        drop(third);
        assert_eq!(member.health.busy(), 0);
        assert!(member.has_room());
    }

    #[test]
    fn an_unlimited_request_releases_a_place_in_a_later_queue() {
        let name = "first-limit-queue";
        let old = group(name, 8075, 0, false, None);
        let busy = Busy::new(&old.members[0]).unwrap();
        let new = group(name, 8075, 1, true, Some(&old));
        let queue = Queue::of(name);
        let (_place, called) = waiting(&queue, &new);
        drop(busy);
        assert_eq!(called.try_recv(), Ok(()));
    }

    #[test]
    fn enabling_the_queue_wakes_a_waiter_when_an_old_request_ends() {
        let name = "queue-on";
        let old = group(name, 8076, 1, false, None);
        let busy = Busy::new(&old.members[0]).unwrap();
        let new = group(name, 8076, 1, true, Some(&old));
        let queue = Queue::of(name);
        let (_place, called) = waiting(&queue, &new);
        drop(busy);
        assert_eq!(called.try_recv(), Ok(()));
    }

    #[test]
    fn disabling_the_queue_keeps_the_place_of_somebody_already_waiting() {
        let name = "queue-off";
        let old = group(name, 8077, 1, true, None);
        let busy = Busy::new(&old.members[0]).unwrap();
        let queue = Queue::of(name);
        let (place, called) = waiting(&queue, &old);
        let new = group(name, 8077, 1, false, Some(&old));
        assert!(!new.has_queue());
        drop(busy);
        assert_eq!(called.try_recv(), Ok(()));
        // A new arrival cannot join the line or take the place before the earlier worker runs.
        assert!(matches!(new.choose(b"", &Tried::default(), None), Err(Refused::Full)));
        drop(place);
        assert!(new.choose(b"", &Tried::default(), None).is_ok());
    }

    #[test]
    fn removing_the_last_limit_keeps_priority_when_a_waiter_can_run() {
        let name = "last-limit";
        let old = group(name, 8073, 0, false, None);
        let busy = Busy::new(&old.members[0]).unwrap();
        let limited = group(name, 8073, 1, true, Some(&old));
        let queue = Queue::of(name);
        let (place, called) = waiting(&queue, &limited);
        let new = group(name, 8073, 0, false, Some(&limited));
        // While the old limit is full, new requests may use the extra capacity.
        let (_, extra) = new.choose(b"", &Tried::default(), None).unwrap();
        drop(extra);
        assert!(called.try_recv().is_err());
        drop(busy);
        assert_eq!(called.try_recv(), Ok(()));
        // The first worker has been called but has not taken the place yet.
        assert!(matches!(new.choose(b"", &Tried::default(), None), Err(Refused::Full)));
        drop(place);
        assert!(new.choose(b"", &Tried::default(), None).is_ok());
    }

    #[test]
    fn returning_a_place_calls_the_first_whose_limit_allows_it() {
        let name = "higher-limit";
        let queue = Queue::of(name);
        let old = group(name, 8079, 1, true, None);
        let first = Busy::new(&old.members[0]).unwrap();
        let (_old, before) = waiting(&queue, &old);
        let new = group(name, 8079, 2, true, Some(&old));
        let second = Busy::new(&new.members[0]).unwrap();
        let (_new, after) = waiting(&queue, &new);
        drop(first);
        assert_eq!(after.try_recv(), Ok(()));
        assert!(before.try_recv().is_err());
        drop(second);
        assert_eq!(before.try_recv(), Ok(()));
    }

    #[test]
    fn two_places_returned_together_reach_both_waiters_for_a_new_member() {
        let name = "new-member";
        let queue = Queue::of(name);
        let old = group(name, 8081, 1, true, None);
        let _held = Busy::new(&old.members[0]).unwrap();
        let (_old, before) = waiting(&queue, &old);
        let new = group(name, 8082, 2, true, Some(&old));
        let busy = [0, 1].map(|_| Busy::new(&new.members[0]).unwrap());
        let (first, one) = waiting(&queue, &new);
        let (_second, two) = waiting(&queue, &new);
        drop(busy);
        assert_eq!(one.try_recv(), Ok(()));
        let _taken = Busy::new(&new.members[0]).unwrap();
        drop(first);
        assert_eq!(two.try_recv(), Ok(()));
        assert!(before.try_recv().is_err());
    }
}
