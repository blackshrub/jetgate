//! Faults that nobody thought of. Each ends the request, the connection or the job that met it, and nothing else: what a server needs for as
//! long as it runs begins anew.
use crate::{runtime::sleep, say};
use std::{
    backtrace::{Backtrace, BacktraceStatus},
    future::poll_fn,
    panic::{self, AssertUnwindSafe, Location},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    task::Poll,
    time::Duration,
};

/// A task waits this long before it begins anew. A fault that is back at once would otherwise take all the time there is.
const PAUSE: Duration = Duration::from_millis(10);
/// Threads often ask others, who must not be asked all the time. So the work of one waits twice as long after each fault, up to the second.
const PAUSES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3600)];
const REPORTS: &str = "https://github.com/blackshrub/jetgate/issues";

/// So many since this server has begun.
static SEEN: AtomicU64 = AtomicU64::new(0);

pub fn seen() -> u64 {
    SEEN.load(Relaxed)
}

/// Has every fault counted, and told in words that help whoever runs the server.
pub fn watch() {
    panic::set_hook(Box::new(|fault| {
        SEEN.fetch_add(1, Relaxed);
        let what = fault.payload();
        let what = what.downcast_ref::<String>().map(String::as_str).or(what.downcast_ref::<&str>().copied());
        let what = what.unwrap_or("no reason is known");
        let place = fault.location().map(place).unwrap_or_default();
        say::error!(
            "jetgate {} has met a fault of its own: {what} ({place}). Only the request, connection or job with this fault has ended. Please \
             report this line: {REPORTS}",
            env!("CARGO_PKG_VERSION")
        );
        // Only if RUST_BACKTRACE asks for it.
        let way = Backtrace::capture();
        if way.status() == BacktraceStatus::Captured {
            say::error!("{way}");
        }
    }));
}

/// The place in the source, without the folders of whoever has built the program.
fn place(at: &Location) -> String {
    let file = at.file();
    let file = file.split_once("/registry/src/").and_then(|(_, rest)| rest.split_once('/')).map_or(file, |(_, rest)| rest);
    format!("{file}:{}", at.line())
}

/// Does something whose fault must not end more than itself.
pub fn only<T>(work: impl FnOnce() -> T) -> Option<T> {
    panic::catch_unwind(AssertUnwindSafe(work)).ok()
}

/// Work that a worker needs until it says itself that it is done.
pub async fn ever<T: Future<Output = ()>>(begin: impl Fn() -> T) {
    loop {
        let mut work = Box::pin(begin());
        let is_done = poll_fn(|context| match only(|| work.as_mut().poll(context)) {
            Some(Poll::Pending) => Poll::Pending,
            result => Poll::Ready(result.is_some()),
        });
        if is_done.await {
            return;
        }
        // What it held may still ask the kernel for something.
        only(|| drop(work));
        sleep(PAUSE).await;
    }
}

/// The same for the work of a thread. `wait` ends early when nobody needs it any more.
pub fn again<T>(mut work: impl FnMut() -> T, wait: impl Fn(Duration)) -> T {
    let [mut pause, longest] = PAUSES;
    loop {
        if let Some(result) = only(&mut work) {
            return result;
        }
        wait(pause);
        pause = (2 * pause).min(longest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::tests::in_both;
    use std::cell::{Cell, RefCell};

    #[test]
    fn a_task_begins_anew_after_a_fault() {
        async fn trial() -> (u32, bool) {
            let times = Cell::new(0);
            // Whoever drops it learns that nothing of the time before is left.
            struct Held<'a>(&'a Cell<u32>);
            impl Drop for Held<'_> {
                fn drop(&mut self) {
                    self.0.set(self.0.get() + 1);
                }
            }
            let gone = Cell::new(0);
            ever(async || {
                let _held = Held(&gone);
                times.set(times.get() + 1);
                sleep(Duration::from_millis(1)).await;
                assert!(times.get() > 2, "a fault for this test");
            })
            .await;
            (times.get(), gone.get() == 3)
        }
        assert_eq!(in_both(trial), [(3, true); 2]);
    }

    #[test]
    fn a_thread_waits_longer_after_each_fault() {
        let (mut times, pauses) = (0, RefCell::new(Vec::new()));
        let result = again(
            || {
                times += 1;
                assert!(times > 14, "a fault for this test");
                times
            },
            |pause| pauses.borrow_mut().push(pause.as_secs()),
        );
        assert_eq!((result, pauses.take()), (15, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 3600, 3600]));
    }

    #[test]
    fn nobody_sees_the_folders_of_the_builder() {
        let place = place(Location::caller());
        assert!(place.contains("src/faults.rs:") && !place.starts_with('/'), "{place}");
    }
}
