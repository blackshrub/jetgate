//! Opens what lies at a path, where not every link may be followed. Each part of the path is opened in the one before it, so nobody can
//! put a link there after somebody has looked.
use crate::rights::{self, Rights};
use config::model::Links;
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path},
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

/// Makes a folder with all that is missing above it, and gives it to somebody. A link on the way counts only if it belongs to the same user
/// as what it leads to.
pub fn make_folder(path: &Path, owner: &Rights) -> io::Result<()> {
    let there = path.ancestors().find(|folder| folder.exists()).unwrap_or(Path::new("."));
    let mut place = way(there.as_os_str().as_bytes(), Some(Rule { links: Links::OfOneOwner, from: b"" }))?;
    let mut names = path.strip_prefix(there).unwrap_or(path).components().peekable();
    while let Some(name) = names.next() {
        let Component::Normal(name) = name else { return Err(ErrorKind::InvalidInput.into()) };
        let (text, mode) = (CString::new(name.as_bytes())?, if names.peek().is_some() { 0o755 } else { 0o750 });
        // SAFETY: the name ends with a zero, and the folder is open.
        if unsafe { libc::mkdirat(place.as_raw_fd(), text.as_ptr(), mode) } < 0 {
            return Err(io::Error::last_os_error());
        }
        place = open_at(Some(&place), name.as_bytes(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
    }
    owner.give(&place)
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

/// Opens a file to write there. A link in its place counts only if root or the user of this process has made it: where others may write
/// to the folder, one of them could lead a server that runs as root into any file.
pub fn open_to_write(path: &Path, how: &OpenOptions, flags: i32) -> io::Result<File> {
    let mut path = path.to_owned();
    // SAFETY: this call only reads.
    let own = unsafe { libc::geteuid() };
    // As many links as the kernel follows.
    for _ in 0..40 {
        match how.clone().custom_flags(flags | libc::O_NOFOLLOW).open(&path) {
            Err(e) if e.raw_os_error() == Some(REFUSED) => {}
            done => return done,
        }
        let (link, about) = found(open_at(None, path.as_os_str().as_bytes(), libc::O_PATH | libc::O_NOFOLLOW)?)?;
        if !about.file_type().is_symlink() {
            continue;
        }
        if ![0, own].contains(&about.uid()) {
            let why = format!("it is a link that the user {} has made, and only one of root is followed", rights::user_name(about.uid()));
            return Err(io::Error::new(ErrorKind::PermissionDenied, why));
        }
        // A link to what this process has open, like /dev/stdout, leads to something without a path.
        if fs::symlink_metadata("/proc/self").is_ok_and(|proc| proc.dev() == about.dev()) {
            return how.clone().custom_flags(flags).open(&path);
        }
        let mut target = [0; libc::PATH_MAX as usize];
        // SAFETY: the kernel writes no more than fits, and an empty name stands for the link itself.
        let length = unsafe { libc::readlinkat(link.as_raw_fd(), c"".as_ptr(), target.as_mut_ptr().cast(), target.len()) };
        let length = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
        path = path.parent().unwrap_or(Path::new("/")).join(OsStr::from_bytes(&target[..length]));
    }
    Err(refused())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::unix::fs::{lchown, symlink},
    };

    #[test]
    fn a_link_of_somebody_else_leads_nowhere() {
        let folder = std::env::temp_dir().join(format!("jetgate-links-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (file, link, further) = (folder.join("file"), folder.join("link"), folder.join("further"));
        fs::write(&file, "old\n").unwrap();
        symlink("file", &link).unwrap();
        symlink(&link, &further).unwrap();
        let mut how = OpenOptions::new();
        how.append(true).create(true);
        writeln!(open_to_write(&further, &how, 0).unwrap(), "new").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "old\nnew\n");
        // SAFETY: this call only reads.
        if unsafe { libc::geteuid() } == 0 {
            lchown(&link, Some(4321), Some(4321)).unwrap();
            for path in [&link, &further] {
                let error = open_to_write(path, &how, 0).unwrap_err().to_string();
                assert!(error.contains("a link that the user 4321 has made"), "{error}");
            }
        }
        // Where the messages of a container go.
        symlink("/dev/stderr", folder.join("messages")).unwrap();
        open_to_write(&folder.join("messages"), &how, 0).unwrap();
        // A log that is not there yet, behind a link.
        symlink("later", folder.join("log")).unwrap();
        open_to_write(&folder.join("log"), &how, 0).unwrap();
        assert!(folder.join("later").is_file());
        // A link to itself.
        symlink("circle", folder.join("circle")).unwrap();
        assert_eq!(open_to_write(&folder.join("circle"), &how, 0).unwrap_err().raw_os_error(), Some(REFUSED));
        fs::remove_dir_all(folder).unwrap();
    }
}
