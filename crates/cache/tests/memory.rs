//! The store counts its tables too: full of tiny pages it takes no more memory than it was given.
#![cfg(target_os = "linux")]
mod common;
use common::{MINUTE, NOW, Site};

fn resident() -> u64 {
    let text = std::fs::read_to_string("/proc/self/statm").unwrap();
    text.split(' ').nth(1).unwrap().parse::<u64>().unwrap() * 4096
}

#[test]
fn tiny_pages_take_no_more_than_the_limit() {
    let limit = 64 << 20;
    let before = resident();
    let site = Site::new(limit, |_| ());
    for number in 0..90_000 {
        site.put(&format!("https://example.com/page/{number}"), "", MINUTE, &[b'x'; 300], NOW + number).unwrap();
    }
    let (taken, numbers) = (resident() - before, site.store.numbers());
    println!("{} pages, {} bytes counted, {taken} bytes taken", numbers.pages, numbers.bytes);
    assert!(numbers.bytes <= limit && numbers.bytes > limit / 10 * 9 && taken <= limit, "{taken} {numbers:?}");
}
