//! Notes the commit that the program is made of. `jetgate -V` names it, so nobody has to guess which corrections a program contains.
use std::{env, fs, process::Command};

fn git(words: &[&str]) -> Option<String> {
    let said = Command::new("git").args(words).output().ok().filter(|said| said.status.success())?;
    Some(String::from_utf8(said.stdout).ok()?.trim().to_owned())
}

fn commit() -> Option<String> {
    // `git archive` writes the commit into this file, also for the archives that GitHub offers.
    let written = fs::read_to_string("COMMIT").ok()?.trim().to_owned();
    if !written.starts_with('$') {
        return Some(written);
    }
    // Without this question, the sources in a folder of somebody else's project would name a commit of that project.
    git(&["ls-files", "--error-unmatch", "COMMIT"])?;
    println!("cargo:rerun-if-changed={}", git(&["rev-parse", "--git-path", "logs/HEAD"])?);
    let is_changed = !git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty();
    Some(git(&["rev-parse", "HEAD"])? + if is_changed { " with changes" } else { "" })
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Programs for tests do not name it: every commit would build them again.
    let is_release = env::var("OUT_DIR").is_ok_and(|folder| folder.contains("/release/"));
    if is_release {
        ["COMMIT", "..", "../../Cargo.lock"].iter().for_each(|part| println!("cargo:rerun-if-changed={part}"));
    }
    let commit = if is_release { commit() } else { None };
    println!("cargo:rustc-env=JETGATE_COMMIT={}", commit.unwrap_or_default());
}
