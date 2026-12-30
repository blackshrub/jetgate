//! Memory that nobody needs any more goes back to the system.
//!
//! The library of the system would keep nearly all that was ever in use at the same time, up to 64 MB for each thread.
use crate::net;
#[cfg(target_env = "gnu")]
use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
};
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

#[cfg(target_env = "gnu")]
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

/// Up to this size a thread keeps some of the pieces that it frees, and takes them again without a lock.
#[cfg(target_env = "gnu")]
const SMALL: usize = 1024;

/// The memory of the system. Only a small piece that gets another size moves in a way of its own: the library would lock the place where
/// the piece was made, and take the new one from there too. So all workers would wait for each other at the place of the first thread, whose
/// pieces they have used since the start.
#[cfg(target_env = "gnu")]
struct Allocator;

// SAFETY: everything goes to the allocator of the system, with the layouts that it gets.
#[cfg(target_env = "gnu")]
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller has promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller has promised.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, piece: *mut u8, layout: Layout) {
        // SAFETY: as the caller has promised.
        unsafe { System.dealloc(piece, layout) }
    }

    unsafe fn realloc(&self, piece: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: as the caller has promised, and the new piece is another one, with room for what both can hold.
        unsafe {
            if layout.size() > SMALL {
                return System.realloc(piece, layout, size);
            }
            let new = System.alloc(Layout::from_size_align_unchecked(size, layout.align()));
            if !new.is_null() {
                ptr::copy_nonoverlapping(piece, new, layout.size().min(size));
                System.dealloc(piece, layout);
            }
            new
        }
    }
}

#[test]
fn a_piece_that_changes_its_size_keeps_what_is_in_it() {
    #[repr(align(256))]
    #[derive(Clone, Copy)]
    struct Wide(u8);
    let (mut bytes, mut wide) = (Vec::new(), Vec::new());
    for n in 0..5000 {
        bytes.push(n as u8);
        wide.push(Wide(n as u8));
        assert_eq!(wide.as_ptr() as usize % 256, 0);
    }
    for length in [5000, 1500, 1024, 700, 3, 0] {
        bytes.truncate(length);
        bytes.shrink_to_fit();
        assert!(bytes.iter().enumerate().all(|(n, &byte)| byte == n as u8), "{length}");
    }
    assert!(wide.iter().enumerate().all(|(n, one)| one.0 == n as u8));
}
