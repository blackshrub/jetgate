//! Every change on the disk goes through here: whole or not at all, and a test can end the program before each of them.
use crate::{Error, Result};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, ErrorKind::NotFound, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown, symlink},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub mode: u32,
    pub user: u32,
    pub group: u32,
}

impl Rights {
    pub fn of(found: &fs::Metadata) -> Self {
        Self { mode: found.mode() & 0o7777, user: found.uid(), group: found.gid() }
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub enum Trouble {
    None,
    /// The program ends before this step.
    Crash(usize),
    /// This step fails, and the ones after it work again.
    Fail(usize),
}

#[cfg(test)]
thread_local!(pub static TROUBLE: std::cell::Cell<Trouble> = const { std::cell::Cell::new(Trouble::None) });

#[cfg(test)]
fn step() -> io::Result<()> {
    let (next, result) = match TROUBLE.get() {
        Trouble::Crash(0) => std::panic::resume_unwind(Box::new("the program ended")),
        Trouble::Fail(0) => (Trouble::None, Err(io::Error::other("this step fails"))),
        Trouble::Crash(left) => (Trouble::Crash(left - 1), Ok(())),
        Trouble::Fail(left) => (Trouble::Fail(left - 1), Ok(())),
        Trouble::None => (Trouble::None, Ok(())),
    };
    TROUBLE.set(next);
    result
}

#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "in a test it fails")]
const fn step() -> io::Result<()> {
    Ok(())
}

/// A new file that is on the disk when this returns. Without rights only its owner reads it.
pub fn write_new(path: &Path, contents: &[u8], rights: Option<Rights>) -> Result<()> {
    remove(path)?;
    let write = || {
        step()?;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        step()?;
        file.write_all(contents)?;
        if let Some(rights) = rights {
            let now = Rights::of(&file.metadata()?);
            if (now.user, now.group) != (rights.user, rights.group) {
                fchown(&file, Some(rights.user), Some(rights.group))?;
            }
            file.set_permissions(Permissions::from_mode(rights.mode))?;
        }
        step()?;
        file.sync_all()
    };
    write().map_err(|error| {
        _ = fs::remove_file(path);
        Error::disk("write", path, error)
    })
}

pub fn write_link(path: &Path, text: &Path) -> Result<()> {
    remove(path)?;
    step().and_then(|()| symlink(text, path)).map_err(|error| Error::disk("write", path, error))
}

pub fn rename(from: &Path, to: &Path) -> Result<()> {
    step().and_then(|()| fs::rename(from, to)).map_err(|error| Error::disk("replace", to, error))
}

/// It is no mistake when the file is gone already.
pub fn remove(path: &Path) -> Result<()> {
    match step().and_then(|()| fs::remove_file(path)) {
        Err(error) if error.kind() != NotFound => Err(Error::disk("remove", path, error)),
        _ => Ok(()),
    }
}

/// Only then a new name in a folder outlives a power failure.
pub fn sync_folder(folder: &Path) -> Result<()> {
    step().and_then(|()| File::open(folder)?.sync_all()).map_err(|error| Error::disk("write", folder, error))
}
