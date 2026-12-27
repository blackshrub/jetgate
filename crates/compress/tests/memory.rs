//! Learning needs little memory, and leaves nothing behind but what it has learned.
use compress::learn;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

struct Counted;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: all of it is left to the allocator of the system.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(layout.size(), Relaxed) + layout.size(), Relaxed);
        // SAFETY: the caller keeps the rules for both.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(place, layout) }
    }

    unsafe fn realloc(&self, place: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let now = NOW.fetch_add(size.wrapping_sub(layout.size()), Relaxed).wrapping_add(size).wrapping_sub(layout.size());
        MOST.fetch_max(now, Relaxed);
        // SAFETY: as above.
        unsafe { System.realloc(place, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counted = Counted;

/// The answer of an API for one visitor. No text consists of more and shorter parts.
fn list(visitor: u64) -> String {
    let number = |n: u64| (visitor * 1000 + n).wrapping_mul(0x9e37_79b1_85eb_ca87) >> 40;
    let one = |n| {
        format!("{{\"id\":{},\"name\":\"n{}\",\"paid\":{},\"total\":{}}}", number(n), number(n + 500), n % 2 == 0, number(n + 700) % 1000)
    };
    format!("{{\"orders\":[{}]}}", (0..300).map(one).collect::<Vec<_>>().join(","))
}

#[test]
fn learning_takes_less_memory_than_three_times_the_answers() {
    let answers: Vec<String> = (0..96).map(list).collect();
    let bytes: usize = answers.iter().map(String::len).sum();
    let before = NOW.load(Relaxed);
    MOST.store(before, Relaxed);
    let common = learn(&answers, 5).expect("the names of the fields are the same");
    let (most, stays) = (MOST.load(Relaxed) - before, NOW.load(Relaxed) - before);
    assert!(most < 3 * bytes, "{most} bytes for answers of {bytes}");
    assert!(stays < common.size() * 5 / 4, "{stays} bytes stay, and {} are needed", common.size());
}
