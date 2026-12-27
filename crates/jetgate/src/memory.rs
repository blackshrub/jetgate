//! Memory that nobody needs any more goes back to the system.
//!
//! The library of the system would keep nearly all that was ever in use at the same time, up to 64 MB for each thread.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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
    }
}

/// Gives back what is free.
pub fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only memory that is free goes back.
    unsafe {
        libc::malloc_trim(0)
    };
}
