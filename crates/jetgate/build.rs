//! Notes the commit that the program is made of. `jetgate -V` names it, so nobody has to guess which corrections a program contains.
use std::{env, fs, path::Path, process::Command};

fn output(words: &[&str]) -> Option<Vec<u8>> {
    let said = Command::new("git").args(words).output().ok()?;
    said.status.success().then_some(said.stdout)
}

fn git(words: &[&str]) -> Option<String> {
    Some(String::from_utf8(output(words)?).ok()?.trim_end_matches('\n').to_owned())
}

/// Use the nearest enclosing folder when neither the name nor a link can be printed.
fn watch(mut file: &[u8]) -> &str {
    loop {
        if let Ok(name) = std::str::from_utf8(file)
            && !name.contains(['\n', '\r'])
            && name.trim_end() == name
        {
            return name;
        }
        let Some(at) = file.iter().rposition(|&byte| byte == b'/') else { return "." };
        file = &file[..at];
    }
}

/// Cargo accepts one UTF-8 line per path. A link in its build folder can name a file which that line cannot.
#[cfg(unix)]
pub(crate) fn tracked(output: &Path, index: usize, file: &[u8]) -> Option<String> {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};

    let path = env::current_dir().ok()?.join(std::ffi::OsStr::from_bytes(file));
    let link = output.join(format!("tracked-{index}"));
    let name = link.to_str().filter(|name| !name.contains(['\r', '\n']))?;
    if let Ok(target) = fs::read_link(&link) {
        if target == path {
            return Some(name.to_owned());
        }
        fs::remove_file(&link).ok()?;
    }
    symlink(path, &link).ok()?;
    Some(name.to_owned())
}

/// The second letter in the short status describes the working tree.
fn missing(status: &[u8]) -> bool {
    status.split(|&b| b == b'\n').any(|line| line.get(1) == Some(&b'D'))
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
    // Match the scope of git status. The index also changes when a file is added or removed.
    println!("cargo:rerun-if-changed={}", git(&["rev-parse", "--git-path", "index"])?);
    let files = output(&["ls-files", "-z", "--", ":/"])?;
    for (index, file) in files.split(|&byte| byte == 0).filter(|file| !file.is_empty()).enumerate() {
        let name = watch(file);
        #[cfg(unix)]
        if name.as_bytes() != file
            && let Some(output) = env::var_os("OUT_DIR")
            && let Some(link) = tracked(Path::new(&output), index, file)
        {
            println!("cargo:rerun-if-changed={link}");
            continue;
        }
        println!("cargo:rerun-if-changed={name}");
    }
    let status = output(&["--no-optional-locks", "status", "--porcelain", "--untracked-files=no"])?;
    // A file moved back can be older than this build. Keep checking until it returns or leaves the index.
    if missing(&status)
        && let Some(output) = env::var_os("OUT_DIR")
    {
        println!("cargo:rerun-if-changed={}", Path::new(&output).join("missing").display());
    }
    let is_changed = !status.is_empty();
    Some(git(&["rev-parse", "HEAD"])? + if is_changed { " with changes" } else { "" })
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Programs for tests do not name it: every commit would build them again.
    // OUT_DIR ends in <profile>/build/<package>/out. A parent folder can have the same name.
    let is_release =
        env::var_os("OUT_DIR").is_some_and(|dir| Path::new(&dir).ancestors().nth(3).is_some_and(|profile| profile.ends_with("release")));
    if is_release {
        println!("cargo:rerun-if-changed=COMMIT");
    }
    let commit = if is_release { commit() } else { None };
    println!("cargo:rustc-env=JETGATE_COMMIT={}", commit.unwrap_or_default());
}

#[test]
fn cargo_can_follow_a_tracked_name_it_cannot_print() {
    assert_eq!(watch(b"\xf1"), ".");
    assert_eq!(watch(b"../../docs/with spaces.md"), "../../docs/with spaces.md");
    assert_eq!(watch(b"../../docs/caf\xe9.txt"), "../../docs");
    assert_eq!(watch(b"../../docs/one\ntwo/a.txt"), "../../docs");
    assert_eq!(watch(b"one\rtwo.txt"), ".");
    assert_eq!(watch(b"../../docs/last.md "), "../../docs");
}

#[test]
fn only_an_unstaged_deletion_needs_another_check() {
    assert!(missing(b" M COMMIT\n D README.md\n"));
    assert!(!missing(b"D  README.md\n M COMMIT\n"));
    assert!(!missing(b""));
}
