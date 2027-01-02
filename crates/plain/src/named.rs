//! The files that a configuration names, and those that it consists of. Everything that reads such a file goes this way.
//!
//! The server has no rights of its own while it runs, and a key or a password often belongs to root. What the system refuses to it is asked
//! of a helper, which has these rights and a list of what the configuration names. Whoever makes that list reads the configuration once
//! after [`note`], so nothing that the server needs can be missing in it.
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, DirEntry, File, Metadata},
    io::{Error, ErrorKind, Read, Result},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
};

/// What is wanted of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wish {
    /// A file that is open for reading.
    Read,
    /// What the system knows about it: a descriptor from which nothing can be read.
    Look,
    /// The same about a link itself, and not about what it leads to.
    Link,
    /// What is in a folder, as a file that [`pack`] has written.
    List,
}

/// What a name in a folder stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Folder,
    Link,
    Other,
}

impl Kind {
    fn sign(self) -> u8 {
        match self {
            Self::Folder => b'd',
            Self::Link => b'l',
            Self::Other => b'-',
        }
    }

    fn of(sign: u8) -> Self {
        match sign {
            b'd' => Self::Folder,
            b'l' => Self::Link,
            _ => Self::Other,
        }
    }
}

/// Who has written the name of a file. Whoever reads one says it each time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum From {
    /// Whoever looks after the server. It may be any file.
    Server,
    /// Whoever has written the files of a site, such as a `.htaccess` in it. It may only be one that visitors of the site could get too.
    Site,
}

/// Somebody who may do more, and who decides what of it.
pub type Helper = fn(&Path, Wish, From) -> Result<File>;

/// What was asked for, who has named it, and what for.
pub type Noted = BTreeSet<(PathBuf, From, Wish)>;

static HELPER: OnceLock<Helper> = OnceLock::new();
/// All that was asked for in this process, while somebody wants to know it.
static NOTED: Mutex<Option<Noted>> = Mutex::new(None);

/// From now on, what the system refuses to this process is asked of this one.
pub fn ask(helper: Helper) {
    let _ = HELPER.set(helper);
}

/// From now on it is noted what this process asks for, whichever thread does, also where nothing is.
pub fn note() {
    *NOTED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Noted::new());
}

/// What was asked for since then.
pub fn noted() -> Noted {
    NOTED.lock().unwrap_or_else(PoisonError::into_inner).take().unwrap_or_default()
}

/// Tries it, and asks the helper where the system refuses it. If that one does not help either, the first answer counts.
pub(crate) fn tried<T>(
    path: &Path,
    from: From,
    wish: Wish,
    own: impl FnOnce() -> Result<T>,
    take: impl FnOnce(File) -> Result<T>,
) -> Result<T> {
    if let Some(noted) = &mut *NOTED.lock().unwrap_or_else(PoisonError::into_inner) {
        noted.extend(std::path::absolute(path).map(|path| (path, from, wish)));
    }
    let own = own();
    match (&own, HELPER.get()) {
        (Err(error), Some(helper)) if error.kind() == ErrorKind::PermissionDenied => {
            std::path::absolute(path).and_then(|path| helper(&path, wish, from)).and_then(take).or(own)
        }
        _ => own,
    }
}

/// The path of an open file, without any links in it.
fn place(found: &File) -> Result<PathBuf> {
    // The system says "deleted" behind the name of a file that is gone, and somebody else may have one with this name.
    if found.metadata()?.nlink() == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    fs::read_link(format!("/proc/self/fd/{}", found.as_raw_fd()))
}

impl From {
    pub fn open(self, path: &Path) -> Result<File> {
        tried(path, self, Wish::Read, || File::open(path), Ok)
    }

    pub fn read(self, path: &Path) -> Result<Vec<u8>> {
        let whole = |mut file: File| {
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).map(|_| contents)
        };
        tried(path, self, Wish::Read, || fs::read(path), whole)
    }

    pub fn read_to_string(self, path: &Path) -> Result<String> {
        String::from_utf8(self.read(path)?).map_err(|_| Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
    }

    /// About what the path leads to, behind all links.
    pub fn metadata(self, path: &Path) -> Result<Metadata> {
        tried(path, self, Wish::Look, || fs::metadata(path), |found| found.metadata())
    }

    /// About a link itself.
    pub fn symlink_metadata(self, path: &Path) -> Result<Metadata> {
        tried(path, self, Wish::Link, || fs::symlink_metadata(path), |found| found.metadata())
    }

    pub fn is_file(self, path: &Path) -> bool {
        self.metadata(path).is_ok_and(|about| about.is_file())
    }

    pub fn is_dir(self, path: &Path) -> bool {
        self.metadata(path).is_ok_and(|about| about.is_dir())
    }

    pub fn exists(self, path: &Path) -> bool {
        self.metadata(path).is_ok()
    }

    /// The path without any links in it.
    pub fn canonicalize(self, path: &Path) -> Result<PathBuf> {
        tried(path, self, Wish::Look, || fs::canonicalize(path), |found| place(&found))
    }

    /// The same, and what the system knows about exactly what is there.
    pub fn find(self, path: &Path) -> Result<(PathBuf, Metadata)> {
        let own = || File::options().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path);
        let found = tried(path, self, Wish::Look, own, Ok)?;
        // Without /proc, as in a bare container, the system looks for it once more.
        let has_proc = || Path::new("/proc/self/fd").exists();
        let place = place(&found).or_else(|error| if has_proc() { Err(error) } else { fs::canonicalize(path) })?;
        Ok((place, found.metadata()?))
    }

    /// The names of all that is in a folder, in no order.
    pub fn entries(self, folder: &Path) -> Result<Vec<(Kind, OsString)>> {
        tried(folder, self, Wish::List, || entries_here(folder), unpack)
    }

    /// The paths of all that is in a folder, in no order.
    pub fn list(self, folder: &Path) -> Result<Vec<PathBuf>> {
        Ok(self.entries(folder)?.into_iter().map(|(_, name)| folder.join(name)).collect())
    }

    /// Whether nothing is in a folder.
    pub fn is_empty(self, folder: &Path) -> Result<bool> {
        let own = || fs::read_dir(folder)?.next().transpose().map(|first| first.is_none());
        tried(folder, self, Wish::List, own, |file| unpack(file).map(|names| names.is_empty()))
    }
}

pub fn open(path: &Path) -> Result<File> {
    From::Server.open(path)
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    From::Server.read(path)
}

pub fn read_to_string(path: &Path) -> Result<String> {
    From::Server.read_to_string(path)
}

/// About what the path leads to, behind all links.
pub fn metadata(path: &Path) -> Result<Metadata> {
    From::Server.metadata(path)
}

pub fn is_file(path: &Path) -> bool {
    From::Server.is_file(path)
}

pub fn is_dir(path: &Path) -> bool {
    From::Server.is_dir(path)
}

pub fn exists(path: &Path) -> bool {
    From::Server.exists(path)
}

/// The path without any links in it.
pub fn canonicalize(path: &Path) -> Result<PathBuf> {
    From::Server.canonicalize(path)
}

/// The same, and what the system knows about exactly what is there.
pub fn find(path: &Path) -> Result<(PathBuf, Metadata)> {
    From::Server.find(path)
}

/// The names of all that is in a folder, in no order.
pub fn entries(folder: &Path) -> Result<Vec<(Kind, OsString)>> {
    From::Server.entries(folder)
}

/// The paths of all that is in a folder, in no order.
pub fn list(folder: &Path) -> Result<Vec<PathBuf>> {
    From::Server.list(folder)
}

/// Whether somebody keeps others out of a folder, on purpose or with a link that leads back to itself or to a name that is too long. With
/// any other error, something is wrong with the folder or its disk.
pub fn is_closed(why: &Error) -> bool {
    why.kind() == ErrorKind::PermissionDenied || matches!(why.raw_os_error(), Some(libc::ELOOP | libc::ENAMETOOLONG))
}

/// Whether this process, or the whole machine, has as many files open as it may.
pub fn has_too_many(why: &Error) -> bool {
    matches!(why.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

/// The names of all that is in a folder, without any help.
pub fn entries_here(folder: &Path) -> Result<Vec<(Kind, OsString)>> {
    // Something that is gone in this moment still has its name here. Whoever opens it finds out.
    let about = |entry: DirEntry| {
        let kind = entry.file_type().map_or(Kind::Other, |kind| match kind {
            kind if kind.is_dir() => Kind::Folder,
            kind if kind.is_symlink() => Kind::Link,
            _ => Kind::Other,
        });
        (kind, entry.file_name())
    };
    fs::read_dir(folder)?.map(|entry| entry.map(about)).collect()
}

/// These names as a helper hands them over.
pub fn pack(names: &[(Kind, OsString)]) -> Vec<u8> {
    let mut all = Vec::new();
    for (kind, name) in names {
        all.push(kind.sign());
        all.extend_from_slice(name.as_bytes());
        all.push(0);
    }
    // Nothing has no sign, so this is the end.
    all.push(0);
    all
}

fn unpack(mut file: File) -> Result<Vec<(Kind, OsString)>> {
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    let Some(names) = all.strip_suffix(b"\0").filter(|names| matches!(names.last(), None | Some(0))) else {
        return Err(Error::new(ErrorKind::UnexpectedEof, "the list of the names has no end"));
    };
    let names = names.split(|&sign| sign == 0).filter_map(|name| name.split_first());
    Ok(names.map(|(&sign, name)| (Kind::of(sign), OsStr::from_bytes(name).to_owned())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Seek, Write},
        os::unix::{
            fs::{PermissionsExt, symlink},
            process::CommandExt,
        },
        process::Command,
        thread,
    };

    fn file_of(contents: &[u8]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(contents).unwrap();
        file.rewind().unwrap();
        file
    }

    /// Has the rights that the test takes away, and only helps with what is called so.
    fn helper(path: &Path, wish: Wish, from: From) -> Result<File> {
        assert_eq!(from, if path.ends_with("link") { From::Site } else { From::Server });
        match path.file_name().and_then(OsStr::to_str) {
            Some("never") => return Err(Error::other("not on the list")),
            Some("half") => return Ok(file_of(b"-one\0-tw")),
            _ => {}
        }
        let folder = path.ancestors().find(|folder| folder.ends_with("closed")).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
        let found = match wish {
            Wish::Read => File::open(path),
            Wish::Look => File::options().read(true).custom_flags(libc::O_PATH).open(path),
            Wish::Link => File::options().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(path),
            Wish::List => entries_here(path).map(|names| file_of(&pack(&names))),
        };
        if path.ends_with("gone") {
            fs::remove_file(path)?;
        }
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000))?;
        found
    }

    #[test]
    fn what_is_refused_is_asked_of_the_helper() {
        let root = tempfile::tempdir().unwrap();
        if fs::metadata(root.path()).unwrap().uid() == 0 {
            // Nothing is refused to root, so somebody else runs this test.
            let mut other = Command::new("/proc/self/exe");
            other.args(["--exact", "named::tests::what_is_refused_is_asked_of_the_helper"]).env("TMPDIR", "/tmp").uid(65534).gid(65534);
            let said = other.current_dir("/").output().unwrap();
            assert!(said.status.success() && String::from_utf8_lossy(&said.stdout).contains("1 passed"), "{said:?}");
            return;
        }
        let closed = root.path().join("closed");
        let at = |name: &str| closed.join(name);
        fs::create_dir_all(at("empty")).unwrap();
        for name in ["one", "two", "never", "gone"] {
            fs::write(at(name), name).unwrap();
        }
        symlink("one", at("link")).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(read(&at("one")).is_err() && !exists(&at("one")) && list(&closed).is_err());
        ask(helper);
        let real = fs::canonicalize(root.path()).unwrap().join("closed/one");
        assert_eq!(read(&at("one")).unwrap(), b"one");
        assert_eq!(read_to_string(&at("two")).unwrap(), "two");
        assert_eq!(From::Site.read(&at("link")).unwrap(), b"one");
        assert_eq!(From::Site.metadata(&at("link")).unwrap().len(), 3);
        assert!(From::Site.is_file(&at("link")) && is_dir(&at(".")) && !exists(&at("nothing")));
        assert_eq!(From::Site.canonicalize(&at("link")).unwrap(), real);
        assert!(From::Site.symlink_metadata(&at("link")).unwrap().is_symlink());
        let (path, about) = From::Site.find(&at("link")).unwrap();
        assert_eq!((path, about.len()), (real, 3));
        assert_eq!(canonicalize(&at("gone")).unwrap_err().kind(), ErrorKind::PermissionDenied, "no name that somebody else may have");
        assert!(entries(&closed).unwrap().contains(&(Kind::Link, "link".into())));
        assert!(entries(&at("empty")).unwrap().is_empty());
        assert!(!From::Server.is_empty(&closed).unwrap() && From::Server.is_empty(&at("empty")).unwrap());
        let mut names = list(&closed).unwrap();
        names.sort();
        assert_eq!(names, ["empty", "link", "never", "one", "two"].map(at));
        assert_eq!(read(&at("never")).unwrap_err().kind(), ErrorKind::PermissionDenied, "what the system has said");
        assert!(list(&at("half")).is_err(), "nobody knows what else is there");
        assert_eq!(crate::read(&at("one"), 1).unwrap(), b"one");
        // Nobody forgets who has named it, whichever thread asks.
        thread::scope(|all| all.spawn(|| From::Site.read(&at("link")).unwrap()).join().unwrap());
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn says_what_was_asked_for() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        fs::write(at("one"), "").unwrap();
        note();
        let _ = (read(&at("one")), is_file(&at("one")), list(root.path()), read(Path::new("here")));
        thread::scope(|all| all.spawn(|| From::Site.is_file(&at("nothing"))).join().unwrap());
        let noted = noted();
        let here = std::env::current_dir().unwrap().join("here");
        assert!(noted.contains(&(here, From::Server, Wish::Read)));
        // Another test may ask for something at the same time.
        let own: Vec<_> = noted.into_iter().filter(|(path, ..)| path.starts_with(root.path())).collect();
        let all = [
            (root.path().to_owned(), From::Server, Wish::List),
            (at("nothing"), From::Site, Wish::Look),
            (at("one"), From::Server, Wish::Read),
            (at("one"), From::Server, Wish::Look),
        ];
        assert_eq!(own, all);
    }
}
