//! Where rule files come from: the disk, or this program itself, which has its own engine and the OWASP Core Rule Set in it.
use std::{
    cell::RefCell,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    path::{Path, PathBuf},
};

include!(concat!(env!("OUT_DIR"), "/files.rs"));

/// The folder that is not on any disk.
const FOLDER: &str = "built-in";

thread_local! {
    /// What has been read from the disk, while somebody wants to know it.
    static NOTED: RefCell<Option<Vec<(PathBuf, u64)>>> = const { RefCell::new(None) };
}

/// The files and folders that rules came from, as they were then.
#[derive(Default)]
pub struct Seen(Vec<(PathBuf, u64)>);

impl Seen {
    /// Does something, and notes what it reads.
    pub fn during<T>(what: impl FnOnce() -> T) -> (T, Self) {
        NOTED.set(Some(Vec::new()));
        let result = what();
        (result, Self(NOTED.take().unwrap_or_default()))
    }

    /// Whether everything is still the same.
    pub fn is_same(&self) -> bool {
        let now = |path: &Path| if path.is_dir() { list(path).map(|files| sum(&files)) } else { read(path).map(|text| sum(&text)) };
        self.0.iter().all(|(path, then)| now(path).is_ok_and(|now| now == *then))
    }
}

fn sum(what: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    what.hash(&mut hasher);
    hasher.finish()
}

fn note(path: &Path, what: &impl Hash) {
    NOTED.with_borrow_mut(|noted| noted.iter_mut().for_each(|noted| noted.push((path.to_owned(), sum(what)))));
}

/// The administrator stages a reviewed copy under remote/HOST/PATH. No URL from a
/// rule file can start a download, send an access key or change a running rule set.
pub(crate) fn mirror(file: &Path, url: &str) -> Result<PathBuf, String> {
    let path = url.strip_prefix("https://").ok_or("use an HTTPS address with a local copy in remote/HOST/PATH")?;
    if !path.contains('/')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == ".." || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b)))
    {
        return Err("use an HTTPS host and a plain path without dot segments or a query string".into());
    }
    let folder = file.parent().unwrap_or(Path::new(""));
    let dir =
        folder.ancestors().find(|f| f.file_name().is_some_and(|n| n == "remote")).map_or_else(|| folder.join("remote"), Path::to_owned);
    Ok(dir.join(path))
}

/// The file that leads to the OWASP rules, in the program and in each version that is fetched.
pub const OWASP: &str = "jetgate.conf";

/// The OWASP rules that come with the program.
pub fn owasp() -> PathBuf {
    Path::new(FOLDER).join(OWASP)
}

/// The file that leads to the engine of the server.
pub const ENGINE: &str = "engine.conf";

/// The engine that comes with the program.
pub fn engine() -> PathBuf {
    Path::new(FOLDER).join(ENGINE)
}

/// Whether a file with rules comes from us, with the program or fetched later.
pub(crate) fn is_ours(file: &Path) -> bool {
    is_built_in(file) || [OWASP, ENGINE].iter().any(|name| file.ends_with(name))
}

pub fn is_built_in(file: &Path) -> bool {
    file.starts_with(FOLDER)
}

/// Whether somebody has written this file for this server. What the server adds by itself has no name.
pub(crate) fn is_of_administrator(file: &Path) -> bool {
    !file.as_os_str().is_empty() && !is_built_in(file)
}

/// A file as it was written. The rules that come with the program cannot be replaced by a folder of the same name.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let Ok(name) = path.strip_prefix(FOLDER) else {
        let text = fs::read(path)?;
        note(path, &text);
        return Ok(text);
    };
    let found = FILES.iter().find(|(known, _)| Path::new(known) == name);
    found.map(|(_, text)| text.to_vec()).ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// The files in a folder.
pub fn list(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let Ok(name) = folder.strip_prefix(FOLDER) else {
        let mut files: Vec<_> = fs::read_dir(folder)?.filter_map(|entry| Some(entry.ok()?.path())).collect();
        files.sort();
        note(folder, &files);
        return Ok(files);
    };
    let names = FILES.iter().map(|(known, _)| Path::new(known)).filter(|known| known.parent() == Some(name));
    Ok(names.map(|known| Path::new(FOLDER).join(known)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_files_stay_in_the_reviewed_tree() {
        let file = Path::new("/rules/jetgate.conf");
        let path = mirror(file, "https://example.org/rules/one.conf").unwrap();
        assert_eq!(path, Path::new("/rules/remote/example.org/rules/one.conf"));
        assert_eq!(mirror(&path, "https://example.org/ip").unwrap(), Path::new("/rules/remote/example.org/ip"));
        for url in ["http://example.org/file", "https://example.org/../file", "https://example.org//a", "https://example.org/a?key"] {
            assert!(mirror(file, url).is_err());
        }
    }

    #[test]
    fn notices_a_change() {
        let folder = std::env::temp_dir().join(format!("jetgate-seen-{}", std::process::id()));
        let rule = folder.join("one.conf");
        fs::create_dir_all(&folder).unwrap();
        fs::write(&rule, "SecRuleEngine On").unwrap();
        let (_, seen) = Seen::during(|| (list(&folder).unwrap(), read(&rule).unwrap(), read(&owasp()).unwrap()));
        assert_eq!(seen.0.len(), 2);
        assert!(seen.is_same());
        fs::write(folder.join("two.conf"), "").unwrap();
        assert!(!seen.is_same());
        fs::remove_file(folder.join("two.conf")).unwrap();
        assert!(seen.is_same());
        fs::write(&rule, "SecRuleEngine Off").unwrap();
        assert!(!seen.is_same());
        fs::remove_dir_all(&folder).unwrap();
        assert!(!seen.is_same());
    }
}
