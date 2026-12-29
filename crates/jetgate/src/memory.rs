//! Memory that nobody needs any more goes back to the system.
//!
//! The library of the system would keep nearly all that was ever in use at the same time, up to 64 MB for each thread.
use crate::net;
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

/// From this size on, a piece of memory has pages of its own, which go back at once. No answer needs a new one that is so large.
#[cfg(target_env = "gnu")]
const LARGE: i32 = 256 << 10;
/// So much each thread may keep of the smaller ones. Under load it takes and frees about as much again and again.
#[cfg(target_env = "gnu")]
const SPARE: i32 = 4 << 20;

/// The workers that have something to do, or had until a moment ago.
static AWAKE: AtomicUsize = AtomicUsize::new(0);

/// Sets the limits. It has to come before there are other threads.
pub fn begin() {
    #[cfg(target_env = "musl")]
    crate::copies::begin();
    #[cfg(target_env = "gnu")]
    // SAFETY: this only sets two numbers.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, LARGE);
        libc::mallopt(libc::M_TRIM_THRESHOLD, SPARE);
    }
}

/// A worker has something to do.
pub fn wake() {
    AWAKE.fetch_add(1, Relaxed);
}

/// A worker has nothing left to do. The last one gives back what all of them have kept, because now nobody has to wait for that.
pub fn rest() {
    if AWAKE.fetch_sub(1, Relaxed) == 1 {
        trim();
        net::forget_code();
    }
}

/// So much the system can still give to this process, as far as it says that.
pub fn spare() -> u64 {
    let about = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let free = named(&about, "MemAvailable:").unwrap_or(0).saturating_mul(1024);
    let groups = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let Some(own) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else { return free };
    // Each group around this one may have a limit too.
    let all = Path::new(own).ancestors().filter_map(|group| left(&Path::new("/sys/fs/cgroup").join(group)));
    all.fold(free, u64::min)
}

/// What a control group may still take. None without a limit.
fn left(group: &Path) -> Option<u64> {
    let number = |name: &str| fs::read_to_string(group.join(name)).ok()?.trim().parse::<u64>().ok();
    let limit = ["memory.max", "memory.high"].into_iter().filter_map(number).min()?;
    // The kernel gives up what it only keeps of files.
    let files = named(&fs::read_to_string(group.join("memory.stat")).ok()?, "file").unwrap_or(0);
    Some(limit.saturating_sub(number("memory.current")?.saturating_sub(files)))
}

/// The number behind a name at the beginning of a line.
fn named(text: &str, name: &str) -> Option<u64> {
    let mut lines = text.lines().map(str::split_whitespace);
    lines.find_map(|mut words| words.next().filter(|first| *first == name).and(words.next()))?.parse().ok()
}

/// Gives back what is free.
pub fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only memory that is free goes back.
    unsafe {
        libc::malloc_trim(0)
    };
    #[cfg(target_env = "musl")]
    // SAFETY: collects unused pages of the calling thread's heap. Takes no application pointers.
    unsafe {
        libmimalloc_sys::mi_collect(true)
    };
}

// A static build cannot trim the system heap. Reuse freed pages across configuration reloads.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;
