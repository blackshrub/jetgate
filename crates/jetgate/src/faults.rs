//! Faults that nobody thought of. Each ends the request, the connection or the job that met it, and nothing else: what a server needs for as
//! long as it runs begins anew.
use crate::{runtime::sleep, say};
use std::{
    backtrace::{Backtrace, BacktraceStatus},
    borrow::Cow,
    future::poll_fn,
    panic::{self, AssertUnwindSafe, Location},
    ptr, slice,
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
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
/// Whether there is a server at all, or only a command.
static SERVES: AtomicBool = AtomicBool::new(false);

pub fn seen() -> u64 {
    SEEN.load(Relaxed)
}

/// From now on a fault only ends what has met it.
pub fn serve() {
    SERVES.store(true, Relaxed);
}

/// Has every fault counted, and told in words that help whoever runs the server. Nobody else can read its place, so this comes first.
pub fn watch() {
    panic::set_hook(Box::new(|fault| {
        SEEN.fetch_add(1, Relaxed);
        let what = fault.payload();
        let what = what.downcast_ref::<String>().map(String::as_str).or(what.downcast_ref::<&str>().copied());
        let what = what.unwrap_or("no reason is known");
        let place = fault.location().map(place).unwrap_or_default();
        let end = if SERVES.load(Relaxed) { " Only the request, connection or job with this fault has ended." } else { "" };
        say::error!(
            "jetgate {} has met a fault of its own: {what} ({place}).{end} Please report this line: {REPORTS}",
            env!("CARGO_PKG_VERSION")
        );
        // Only if RUST_BACKTRACE asks for it.
        let way = Backtrace::capture();
        if way.status() == BacktraceStatus::Captured {
            say::error!("{way}");
        }
    }));
}

/// The name of the file. Where `bench/relative.py` has been at work, the program holds the distance to it in place of its address, and the
/// highest bit of the length says so. Then nothing but this function may ask for the name.
fn file<'a>(at: &'a Location) -> Cow<'a, str> {
    const RELATIVE: usize = 1 << (usize::BITS - 1);
    const { assert!(size_of::<Location>() >= size_of::<[usize; 2]>()) };
    // SAFETY: a place is at least two words long and lies as they do. They are only looked at.
    let [distance, length] = unsafe { ptr::from_ref(at).cast::<[usize; 2]>().read() };
    if length & RELATIVE == 0 {
        return at.file().into();
    }
    // SAFETY: `relative::check` has followed each of them to its name after the last link.
    let name = unsafe { slice::from_raw_parts(ptr::from_ref(at).cast::<u8>().wrapping_add(distance), length ^ RELATIVE) };
    String::from_utf8_lossy(name)
}

/// The place in the source, without the folders of whoever has built the program.
fn place(at: &Location) -> String {
    let file = &*file(at);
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
    fn a_place_may_hold_the_distance_to_the_name() {
        #[repr(C)]
        struct Program([usize; 3], [u8; 9]);
        let name = "src/it.rs";
        // The line and the column, as the compiler puts them after the name.
        let line = usize::from_ne_bytes([7_u32.to_ne_bytes(), 3_u32.to_ne_bytes()].concat().try_into().unwrap());
        let program = Program([size_of::<[usize; 3]>(), name.len() | 1 << (usize::BITS - 1), line], *b"src/it.rs");
        // SAFETY: it lies in memory as the compiler and `bench/relative.py` leave it, and `file` is the only one who reads the name.
        assert_eq!(place(unsafe { &*ptr::from_ref(&program).cast::<Location>() }), "src/it.rs:7");
    }

    #[test]
    fn nobody_sees_the_folders_of_the_builder() {
        let place = place(Location::caller());
        assert!(place.contains("src/faults.rs:") && !place.starts_with('/'), "{place}");
    }
}
