//! Takes the source of jetgate as it is, and only replaces its locks and atomic numbers with those of Loom.
use std::{env, fs, path::Path};

fn main() {
    let out = env::var("OUT_DIR").unwrap();
    let take = |from: &str, name: &str, part: fn(&str) -> &str| {
        let from = Path::new("../crates").join(from);
        println!("cargo::rerun-if-changed={}", from.display());
        let text = fs::read_to_string(&from).unwrap();
        // The first lines speak about the whole file, which is not allowed in an included one.
        let lines = part(&text).lines().filter(|line| !line.starts_with("//!"));
        let text: String = lines.map(|line| line.replace("std::sync::", "crate::sync::") + "\n").collect();
        fs::write(Path::new(&out).join(name), text).unwrap();
    };
    take("cache/src/forms.rs", "forms.rs", |all| all);
    take("cache/src/watch.rs", "watch.rs", |all| all);
    take("certificates/src/lib.rs", "answers.rs", |all| {
        let start = all.find("#[derive(Default)]\npub struct Answers {").expect("Answers has another beginning now");
        let methods = start + all[start..].find("\nimpl Answers {").expect("Answers has no methods any more");
        &all[start..methods + all[methods..].find("\n}\n").unwrap() + 3]
    });
}
