//! Memory that nobody needs any more goes back to the system, and when it runs short, those who waste it have to go.
//!
//! The library of the system would keep nearly all that was ever in use at the same time, up to 64 MB for each thread.
use crate::{later::Later, net, runtime, say, server, setup::Live};
#[cfg(target_env = "gnu")]
use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
};
use std::{
    fs, iter,
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::Duration,
};

/// From this size on, a piece of memory has pages of its own, which go back at once. No answer needs a new one that is so large.
#[cfg(target_env = "gnu")]
const LARGE: i32 = 256 << 10;
/// So much each thread may keep of the smaller ones. Under load it takes and frees about as much again and again.
#[cfg(target_env = "gnu")]
const SPARE: i32 = 4 << 20;

/// A server that has taken less than this is not the one that leaves too little for others. A container may have little more in all.
const LITTLE: u64 = 32 << 20;
/// Somebody looks this often how much is left, in milliseconds: as long as it is much, and more than this server has taken, and otherwise.
const CALM: u64 = 1000;
const QUICK: u64 = 100;
const MUCH: u64 = 1 << 30;
/// So many milliseconds pass before the log says once more that memory runs short.
const QUIET: u64 = 60_000;

/// So many bytes have to pass in each second for which somebody waits, on average, and so many when memory runs short.
const CRAWLS: u64 = 100;
const HURRIES: u64 = 1000;

/// There is enough memory.
const ENOUGH: u8 = 0;
/// Clients who take nothing of their answers have to go.
const SHORT: u8 = 1;
/// Nobody new gets in.
const USED_UP: u8 = 2;

/// One entry for each active configuration on each worker.
static AWAKE: AtomicUsize = AtomicUsize::new(0);

/// How much memory there is, as somebody has seen it the last time, and when it is time to look again.
static STATE: AtomicU8 = AtomicU8::new(ENOUGH);
static NEXT: AtomicU64 = AtomicU64::new(0);
/// The most that the configuration allows. Zero: as much as the system can give.
static MOST: AtomicU64 = AtomicU64::new(0);
/// So much was left when somebody looked the last time.
static LEFT: AtomicU64 = AtomicU64::new(u64::MAX);
/// To look takes longer than a worker may be away from its visitors.
static LOOKER: Later = Later::new("memory", 0);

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

/// A worker has something to do for a configuration.
pub fn wake() {
    AWAKE.fetch_add(1, Relaxed);
}

/// Balance every wake. When the last worker rests, nobody has to wait for it to give back unused memory.
pub fn rest(count: usize) {
    if AWAKE.fetch_sub(count, Relaxed) == count {
        trim();
        net::forget_code();
    }
}

/// Sets the most that the configuration allows.
pub fn allow(most: Option<u64>) {
    MOST.store(most.unwrap_or(0), Relaxed);
    LEFT.store(left(taken()), Relaxed);
}

/// So much may wait for everybody who is slow: half of what was left the last time somebody looked.
pub fn room() -> u64 {
    LEFT.load(Relaxed) / 2
}

/// The part of that which this worker has. Nothing when memory runs short.
pub fn room_here() -> usize {
    let workers = server::place().map_or(1, |(_, shared)| shared.loads.len() as u64);
    if is_short() { 0 } else { usize::try_from(room() / workers).unwrap_or(usize::MAX) }
}

/// Whether there is so little memory left that clients who take nothing of their answers have to go.
pub fn is_short() -> bool {
    STATE.load(Relaxed) >= SHORT
}

/// Whether there is not even enough for somebody new.
pub fn is_used_up() -> bool {
    STATE.load(Relaxed) >= USED_UP
}

/// What has to pass in so many thousandths of a second. Whoever takes or sends less only keeps the connection, and what waits for it.
pub fn least(time: u64) -> u64 {
    time * if is_short() { HURRIES } else { CRAWLS } / 1000
}

/// Has somebody look how much is left, if that is due. Whoever serves somebody new, or waits until a client takes something, calls this.
pub fn watch() {
    let (now, next) = (runtime::here().now(), NEXT.load(Relaxed));
    if now < next || NEXT.compare_exchange(next, u64::MAX, Relaxed, Relaxed).is_err() {
        return;
    }
    let is_little = MOST.load(Relaxed) == 0 && held() < LITTLE;
    let begins = || {
        let ((_, shared), setup) = (server::place()?, server::current()?);
        let live = Arc::downgrade(&setup.live);
        LOOKER.add(Box::new(move || look(shared, &live))).then_some(())
    };
    if is_little || begins().is_none() {
        NEXT.store(now + QUICK, Relaxed);
    }
}

/// Looks until there is enough.
fn look(shared: &server::Shared, live: &Weak<Live>) {
    static SAID: AtomicU64 = AtomicU64::new(0);
    let now = || runtime::millis(libc::CLOCK_MONOTONIC_COARSE);
    let mut has_said = false;
    for round in 0_u64.. {
        // The next one who comes brings the new configuration.
        let Some(live) = live.upgrade() else {
            STATE.fetch_min(SHORT, Relaxed);
            return NEXT.store(0, Relaxed);
        };
        let kept: u64 = live.stores.iter().map(|store| store.numbers().bytes).sum();
        drop(live);
        let all = taken();
        // The caches have limits of their own, and are full most of the time.
        let (left, used) = (left(all), all.saturating_sub(kept));
        LEFT.store(left, Relaxed);
        let before = STATE.load(Relaxed);
        let state = judge(used, left, before);
        STATE.store(state, Relaxed);
        if state > before {
            shared.tell_all_within(Duration::ZERO, |_| Box::new(|| runtime::here().hurry()));
        }
        if state == ENOUGH {
            if has_said {
                say::info!("There is enough memory again: {} are left.", size(left));
            }
            return NEXT.store(now() + if left < used.max(MUCH) { QUICK } else { CALM }, Relaxed);
        }
        if !has_said && now() >= SAID.load(Relaxed) {
            has_said = true;
            SAID.store(now() + QUIET, Relaxed);
            say::warning!(
                "Memory runs short: this server uses {}, and {} are left. Until there is more, a response ends when its client accepts next to \
                 nothing of it for 5 seconds, and new connections are closed when nearly nothing is left. If the visitors need that much, give the \
                 server more memory. If a few addresses cause it, limit how many requests each of them has at the same time: \
                 limit 50 connections per client",
                size(all),
                size(left)
            );
        }
        if (round * QUICK).is_multiple_of(CALM) {
            trim_all(shared);
        }
        thread::sleep(Duration::from_millis(QUICK));
    }
}

/// Has what all workers keep for later go back.
fn trim_all(shared: &server::Shared) {
    if cfg!(target_env = "musl") {
        shared.tell_all(|_| Box::new(trim));
    } else {
        trim();
    }
}

/// What there is when so much is taken and left. It takes a little more to be enough again, so that this does not change all the time.
fn judge(used: u64, left: u64, before: u8) -> u8 {
    match left {
        _ if left < used / 4 => USED_UP,
        _ if left < used / 2 || before > ENOUGH && left < used / 3 * 2 => SHORT,
        _ => ENOUGH,
    }
}

/// What is left for a server that has taken so much.
fn left(all: u64) -> u64 {
    match MOST.load(Relaxed) {
        0 => spare(),
        most => spare().min(most.saturating_sub(all)),
    }
}

/// What this server has taken, together with what the kernel keeps for its connections.
fn taken() -> u64 {
    let held = held();
    let of_the_kernel = groups().next().and_then(|own| fs::read_to_string(own.join("memory.stat")).ok()).map_or(0.0, |about| {
        let number = |name| named(&about, name);
        let all = number("kernel").or_else(|| number("slab")).unwrap_or(0) + number("sock").unwrap_or(0);
        let stays = all.saturating_sub(number("slab_reclaimable").unwrap_or(0));
        // Others in the group have connections too, about as many more as they have more memory.
        stays as f64 * held as f64 / number("anon").unwrap_or(0).max(held).max(1) as f64
    });
    held + of_the_kernel as u64
}

/// The memory that this process has for itself. Without files, which the system can take back.
fn held() -> u64 {
    let text = fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let mut pages = text.split(' ').skip(1).map_while(|word| word.parse::<u64>().ok());
    let (Some(all), Some(of_files)) = (pages.next(), pages.next()) else { return 0 };
    all.saturating_sub(of_files) * net::page_size() as u64
}

fn size(bytes: u64) -> String {
    format!("{} MB", bytes >> 20)
}

/// So much the system can still give to this process, as far as it says that.
pub fn spare() -> u64 {
    let about = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let free = named(&about, "MemAvailable:").unwrap_or(0).saturating_mul(1024);
    groups().filter_map(|group| left_in(&group)).fold(free, u64::min)
}

/// The control group of this process, and those around it. Each of them may have a limit.
fn groups() -> impl Iterator<Item = PathBuf> {
    let about = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = about.lines().find_map(|line| line.strip_prefix("0::/")).map(PathBuf::from);
    iter::successors(own, |group| group.parent().map(PathBuf::from)).map(|group| Path::new("/sys/fs/cgroup").join(group))
}

/// What a control group may still take. None without a limit.
fn left_in(group: &Path) -> Option<u64> {
    let number = |name: &str| fs::read_to_string(group.join(name)).ok()?.trim().parse::<u64>().ok();
    let limit = ["memory.max", "memory.high"].into_iter().filter_map(number).min()?;
    let about = fs::read_to_string(group.join("memory.stat")).ok()?;
    let [files, in_memory, names] = ["file", "shmem", "slab_reclaimable"].map(|name| named(&about, name).unwrap_or(0));
    // The kernel gives up what it only keeps of files and of their names. A file that is nowhere but in memory has to stay.
    let can_go = files.saturating_sub(in_memory) + names;
    Some(limit.saturating_sub(number("memory.current")?.saturating_sub(can_go)))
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
fn a_group_has_what_the_kernel_can_give_up() {
    let group = std::env::temp_dir().join(format!("jetgate-group-{}", std::process::id()));
    fs::create_dir_all(&group).unwrap();
    let write = |name: &str, text: &str| fs::write(group.join(name), text).unwrap();
    write("memory.current", "298000000\n");
    write("memory.high", "max\n");
    write(
        "memory.stat",
        "anon 16000000\nfile 50000000\nshmem 30000000\ninactive_file 9000000\nslab_reclaimable 230000000\nslab 232000000\n",
    );
    write("memory.max", "max\n");
    assert_eq!(left_in(&group), None);
    write("memory.max", "300000000\n");
    assert_eq!(left_in(&group), Some(252_000_000));
    fs::remove_dir_all(&group).unwrap();
}

#[test]
fn memory_is_judged_by_what_is_left_beside_what_is_used() {
    for (used, left, before, expected) in [
        (800, 401, ENOUGH, ENOUGH),
        (800, 399, ENOUGH, SHORT),
        (800, 199, ENOUGH, USED_UP),
        // It has to be clearly more again.
        (800, 401, SHORT, SHORT),
        (800, 201, USED_UP, SHORT),
        (800, 534, SHORT, ENOUGH),
        (0, 0, ENOUGH, ENOUGH),
    ] {
        assert_eq!(judge(used, left, before), expected, "{used} {left} {before}");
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
