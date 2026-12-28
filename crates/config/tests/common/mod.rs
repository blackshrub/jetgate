//! What the tests of several languages have in common.
use config::report::Checked;
use std::path::Path;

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
