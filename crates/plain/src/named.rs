//! The files that a configuration names, and those that it consists of. Everything that reads such a file goes this way.
//!
//! The server has no rights of its own while it runs, and a key or a password often belongs to root. What the system refuses to it is asked
//! of a helper, which has these rights and a list of what the configuration names. Whoever makes that list reads the configuration once
//! with [`noting`], so nothing that the server needs can be missing in it.
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, DirEntry, File, Metadata},
    io::{ErrorKind, Read, Result},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// What is wanted of a path.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Wish {
    /// A file that is open for reading.
    Read,
    /// What the system knows about it: a descriptor from which nothing can be read.
    Look,
    /// The same about a link itself, and not about what it leads to.
    Link,
    /// What is in a folder, as a file: for each a sign, its name, and a zero.
    List,
}

/// What a name in a folder stands for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Folder,
    Link,
    Other,
}

impl Kind {
    pub fn sign(self) -> u8 {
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

/// Who has written the name of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum From {
    /// Whoever looks after the server. It may be any file.
    Server,
    /// Whoever has written the files of a site, such as a `.htaccess` in it. It may only be one that visitors of the site could get too.
    Site,
}

/// Somebody who may do more, and who decides what of it.
pub type Helper = fn(&Path, Wish, From) -> Result<File>;

/// What was asked for, and who has named it.
pub type Noted = BTreeSet<(PathBuf, From)>;

static HELPER: OnceLock<Helper> = OnceLock::new();

thread_local! {
    /// All paths that were asked for, while somebody wants to know them.
    static NOTED: RefCell<Option<Noted>> = const { RefCell::new(None) };
    static FROM: Cell<From> = const { Cell::new(From::Server) };
}

/// From now on, what the system refuses to this process is asked of this one.
pub fn ask(helper: Helper) {
    let _ = HELPER.set(helper);
}

/// Does something, and says which paths it has asked for, also those where nothing was.
pub fn noting<T>(what: impl FnOnce() -> T) -> (T, Noted) {
    NOTED.set(Some(BTreeSet::new()));
    let result = what();
    (result, NOTED.take().unwrap_or_default())
}

/// Does something with files that a site has named.
pub fn of_site<T>(what: impl FnOnce() -> T) -> T {
    let before = FROM.replace(From::Site);
    let result = what();
    FROM.set(before);
    result
}

/// Tries it, and asks the helper where the system refuses it. If that one does not help either, the first answer counts.
pub(crate) fn tried<T>(path: &Path, wish: Wish, own: impl FnOnce() -> Result<T>, take: impl FnOnce(File) -> Result<T>) -> Result<T> {
    NOTED.with_borrow_mut(|noted| {
        if let (Some(noted), Ok(path)) = (noted, std::path::absolute(path)) {
            noted.insert((path, FROM.get()));
        }
    });
    let own = own();
    match (&own, HELPER.get()) {
        (Err(error), Some(helper)) if error.kind() == ErrorKind::PermissionDenied => {
            let helped = std::path::absolute(path).and_then(|path| helper(&path, wish, FROM.get())).and_then(take);
            helped.or(own)
        }
        _ => own,
    }
}

pub fn open(path: &Path) -> Result<File> {
    tried(path, Wish::Read, || File::open(path), Ok)
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    let whole = |mut file: File| {
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).map(|_| contents)
    };
    tried(path, Wish::Read, || fs::read(path), whole)
}

pub fn read_to_string(path: &Path) -> Result<String> {
    let whole = |mut file: File| {
        let mut contents = String::new();
        file.read_to_string(&mut contents).map(|_| contents)
    };
    tried(path, Wish::Read, || fs::read_to_string(path), whole)
}

/// About what the path leads to, behind all links.
pub fn metadata(path: &Path) -> Result<Metadata> {
    tried(path, Wish::Look, || fs::metadata(path), |found| found.metadata())
}

/// About a link itself.
pub fn symlink_metadata(path: &Path) -> Result<Metadata> {
    tried(path, Wish::Link, || fs::symlink_metadata(path), |found| found.metadata())
}

pub fn is_file(path: &Path) -> bool {
    metadata(path).is_ok_and(|about| about.is_file())
}

pub fn is_dir(path: &Path) -> bool {
    metadata(path).is_ok_and(|about| about.is_dir())
}

pub fn exists(path: &Path) -> bool {
    metadata(path).is_ok()
}

/// The path without any links in it.
pub fn canonicalize(path: &Path) -> Result<PathBuf> {
    // The system knows where the descriptor leads.
    let real = |found: File| fs::read_link(format!("/proc/self/fd/{}", found.as_raw_fd()));
    tried(path, Wish::Look, || fs::canonicalize(path), real)
}

/// The names of all that is in a folder, in no order.
pub fn entries(folder: &Path) -> Result<Vec<(Kind, OsString)>> {
    let names = |mut file: File| {
        let mut names = Vec::new();
        file.read_to_end(&mut names)?;
        let names = names.split(|&c| c == 0).filter_map(|name| name.split_first());
        Ok(names.map(|(&sign, name)| (Kind::of(sign), OsStr::from_bytes(name).to_owned())).collect())
    };
    tried(folder, Wish::List, || entries_here(folder), names)
}

/// The same, without any help.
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

/// The paths of all that is in a folder, in no order.
pub fn list(folder: &Path) -> Result<Vec<PathBuf>> {
    Ok(entries(folder)?.into_iter().map(|(_, name)| folder.join(name)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Error, Seek, Write},
        os::unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
        process::Command,
    };

    /// Has the rights that the test takes away, and only helps with what is called so.
    fn helper(path: &Path, wish: Wish, from: From) -> Result<File> {
        assert_eq!(from, if path.ends_with("link") { From::Site } else { From::Server });
        if path.file_name().is_some_and(|name| name == "never") {
            return Err(Error::other("not on the list"));
        }
        let folder = path.ancestors().find(|folder| folder.ends_with("closed")).unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
        let found = match wish {
            Wish::Read => File::open(path),
            Wish::Look => File::options().read(true).custom_flags(libc::O_PATH).open(path),
            Wish::Link => File::options().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(path),
            Wish::List => {
                let mut names = tempfile::tempfile()?;
                for (kind, name) in entries_here(path)? {
                    names.write_all(&[&[kind.sign()], name.as_bytes(), b"\0"].concat())?;
                }
                names.rewind()?;
                Ok(names)
            }
        };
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
        fs::create_dir(&closed).unwrap();
        for name in ["one", "two", "never"] {
            fs::write(closed.join(name), name).unwrap();
        }
        std::os::unix::fs::symlink("one", closed.join("link")).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(read(&closed.join("one")).is_err() && !exists(&closed.join("one")) && list(&closed).is_err());
        ask(helper);
        assert_eq!(read(&closed.join("one")).unwrap(), b"one");
        assert_eq!(read_to_string(&closed.join("two")).unwrap(), "two");
        assert_eq!(of_site(|| metadata(&closed.join("link"))).unwrap().len(), 3);
        assert!(of_site(|| is_file(&closed.join("link"))) && is_dir(&closed.join(".")) && !exists(&closed.join("nothing")));
        assert_eq!(of_site(|| canonicalize(&closed.join("link"))).unwrap(), fs::canonicalize(root.path()).unwrap().join("closed/one"));
        assert!(of_site(|| symlink_metadata(&closed.join("link"))).unwrap().is_symlink());
        assert!(entries(&closed).unwrap().contains(&(Kind::Link, "link".into())));
        let mut names = list(&closed).unwrap();
        names.sort();
        assert_eq!(names, ["link", "never", "one", "two"].map(|name| closed.join(name)));
        assert_eq!(read(&closed.join("never")).unwrap_err().kind(), ErrorKind::PermissionDenied, "what the system has said");
        assert_eq!(crate::read(&closed.join("one"), 1).unwrap(), b"one");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn says_what_was_asked_for() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("one"), "").unwrap();
        let (_, noted) = noting(|| {
            let _ = (read(&root.path().join("one")), list(root.path()), read(Path::new("here")));
            of_site(|| is_file(&root.path().join("nothing")));
        });
        let here = std::env::current_dir().unwrap().join("here");
        let all = [(root.path().into(), From::Server), (root.path().join("one"), From::Server), (here, From::Server)];
        assert_eq!(noted, all.into_iter().chain([(root.path().join("nothing"), From::Site)]).collect());
        assert!(read(&root.path().join("one")).is_ok(), "nobody wants to know this");
    }
}
