//! Where rule files come from: the disk, or this program itself, which has the OWASP Core Rule Set in it.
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

/// The rules that come with the program.
pub fn built_in() -> PathBuf {
    Path::new(FOLDER).join("jetgate.conf")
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
    fn notices_a_change() {
        let folder = std::env::temp_dir().join(format!("jetgate-seen-{}", std::process::id()));
        let rule = folder.join("one.conf");
        fs::create_dir_all(&folder).unwrap();
        fs::write(&rule, "SecRuleEngine On").unwrap();
        let (_, seen) = Seen::during(|| (list(&folder).unwrap(), read(&rule).unwrap(), read(&built_in()).unwrap()));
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
