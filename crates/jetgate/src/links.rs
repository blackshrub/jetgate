//! Opens what lies at a path, where not every link may be followed. Each part of the path is opened in the one before it, so nobody can
//! put a link there after somebody has looked.
use config::model::Links;
use std::{
    ffi::CString,
    fs::{File, Metadata},
    io::{self, ErrorKind},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

/// Which links may be followed on the way to a file.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub links: Links,
    /// It does not count for this first part of a path.
    pub from: &'a [u8],
}

/// The error for a link that may not be followed.
pub const REFUSED: i32 = libc::ELOOP;

fn refused() -> io::Error {
    io::Error::from_raw_os_error(REFUSED)
}

/// What there is about a place, and the file itself if it is one that can be read.
pub fn open(path: &[u8], rule: Rule) -> io::Result<(Metadata, Option<File>)> {
    let (about, place, is_file) = reach(path, rule)?;
    Ok((about, is_file.then_some(place)))
}

/// A folder, to read what is in it. Nothing stands against links unless there is a rule.
pub fn folder(path: &[u8], rule: Option<Rule>) -> io::Result<File> {
    let how = libc::O_RDONLY | libc::O_DIRECTORY;
    match rule {
        None => open_at(None, path, how),
        Some(rule) => open_at(Some(&reach(path, rule)?.1), b".", how),
    }
}

/// A folder on the way to something else. The right to go through it is enough.
pub fn way(path: &[u8], rule: Option<Rule>) -> io::Result<File> {
    let Some(rule) = rule else { return open_at(None, path, libc::O_PATH | libc::O_DIRECTORY) };
    let (about, place, _) = reach(path, rule)?;
    if about.is_dir() { Ok(place) } else { Err(ErrorKind::NotADirectory.into()) }
}

/// Goes to a place, and says whether it is a file, which is open for reading then.
fn reach(path: &[u8], rule: Rule) -> io::Result<(Metadata, File, bool)> {
    let is_below = |rest: &[u8]| rest.is_empty() || rest[0] == b'/' || rule.from.ends_with(b"/");
    let from = path.strip_prefix(rule.from).filter(|rest| is_below(rest)).map_or(0, |_| rule.from.len());
    let start: &[u8] = match (from, path.first()) {
        (0, Some(b'/')) => b"/",
        (0, _) => b".",
        _ => &path[..from],
    };
    let mut place = open_at(None, start, libc::O_PATH)?;
    let mut about = place.metadata()?;
    let mut names = path[from..].split(|&c| c == b'/').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        let folder = place;
        (place, about) = found(open_at(Some(&folder), name, libc::O_PATH | libc::O_NOFOLLOW)?)?;
        let mut follows = libc::O_NOFOLLOW;
        if about.file_type().is_symlink() {
            let owner = about.uid();
            if rule.links == Links::Refused {
                return Err(refused());
            }
            (place, about) = found(open_at(Some(&folder), name, libc::O_PATH)?)?;
            if rule.links == Links::OfOneOwner && about.uid() != owner {
                return Err(refused());
            }
            follows = 0;
        }
        if names.peek().is_none() && about.is_file() {
            if path.ends_with(b"/") {
                return Err(ErrorKind::NotADirectory.into());
            }
            let (file, now) = found(open_at(Some(&folder), name, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | follows)?)?;
            // Behind a link there may be something else by now.
            let is_good = now.is_file() && (follows != 0 || now.uid() == about.uid());
            return if is_good { Ok((now, file, true)) } else { Err(refused()) };
        }
    }
    Ok((about, place, false))
}

fn found(file: File) -> io::Result<(File, Metadata)> {
    let about = file.metadata()?;
    Ok((file, about))
}

/// Opens this in a folder, or where the process is.
pub fn open_at(folder: Option<&File>, name: &[u8], how: i32) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| ErrorKind::InvalidInput)?;
    let folder = folder.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // SAFETY: the name ends with a zero, and nobody else has the descriptor that comes back.
    unsafe {
        let opened = libc::openat(folder, name.as_ptr(), how | libc::O_CLOEXEC);
        if opened < 0 { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_fd(opened)) }
    }
}
