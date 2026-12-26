//! Shows what the firewall makes of single regression tests: `crs_test 942100-1 920100-4`
#[path = "../tests/common/mod.rs"]
mod common;

use firewall::{engine::Firewall, program::load_text};
use std::path::Path;

fn main() {
    let wanted: Vec<String> = std::env::args().skip(1).collect();
    let (dir, text) = common::rules("").expect("CRS_DIR and MODSECURITY_DIR are not set");
    let f = Firewall::new(load_text(&text, Path::new("crs.conf")).unwrap_or_else(|e| panic!("{e:?}")));
    let mut thread = common::Thread::default();
    for test in common::tests(&dir).iter().filter(|t| wanted.contains(&t.name)) {
        for s in &test.stages {
            println!("=== {} expects {:?}, not {:?}\n{}\n---", test.name, s.expect_ids, s.no_expect_ids, String::from_utf8_lossy(&s.raw));
            match common::parse(&s.raw) {
                Ok(r) => {
                    let (status, log) = common::send(&f, &mut thread, &r, true);
                    thread.1.dump();
                    println!("{status}\n{log}");
                }
                Err(e) => println!("refused with {e}"),
            }
        }
    }
}
