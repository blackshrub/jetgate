//! What the tests of several languages have in common.
#![allow(dead_code, reason = "not every test needs all of it")]
use config::report::Checked;
use std::{
    env,
    path::{Path, PathBuf},
    process, thread,
};

/// The folder of a test for this name. Another test with the same name gets another folder, because each has a thread of its own.
pub fn place(name: &str) -> PathBuf {
    let thread = thread::current();
    let test = thread.name().unwrap_or_default().replace("::", "-");
    env::temp_dir().join(format!("jetgate-{}-{test}-{name}", process::id()))
}

/// Whatever jetgate understands can be converted, and the new file says the same. What has a cure has to be cured before.
pub fn there_and_back(checked: &Checked, base: &Path) {
    if !checked.is_fine() {
        return;
    }
    if let Err(problems) = checked.converted(base) {
        let is_known = !problems.is_empty() && problems.iter().all(|problem| checked.notes.contains(problem));
        assert!(is_known, "{problems:#?}\n{}", config::tree::write(&checked.lines));
    }
}
