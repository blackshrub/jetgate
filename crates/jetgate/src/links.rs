//! Opens what lies at a path, where not every link may be followed. Each part of the path is opened in the one before it, so nobody can
//! put a link there after somebody has looked.
use crate::rights::{self, Rights};
use config::model::Links;
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata},
    io::{self, ErrorKind},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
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

/// Opens a file to write there, and makes it if `how` says so. It never waits, not even for somebody who reads a pipe.
///
/// A link counts only if root or the user of this process has made it. Above the file it may also lead to something of the user who has
/// made it. Where others may write to a folder on the way, one of them could lead a server that runs as root into any other.
pub fn open_to_write(path: &Path, how: i32, mode: u32) -> io::Result<File> {
    let parts = |path: &[u8]| path.split(|&c| c == b'/').rev().filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect::<Vec<_>>();
    let start = |path: &[u8]| open_at(None, if path.starts_with(b"/") { b"/" } else { b"." }, libc::O_PATH | libc::O_DIRECTORY);
    let path = path.as_os_str().as_bytes();
    if path.ends_with(b"/") {
        return Err(ErrorKind::IsADirectory.into());
    }
    // SAFETY: this call only reads.
    let own = unsafe { libc::geteuid() };
    let (mut folder, mut rest) = (start(path)?, parts(path));
    // As many links as the kernel follows.
    let mut links = 0..40;
    while let Some(name) = rest.pop() {
        let is_last = rest.is_empty();
        let opened = match is_last {
            true => make_at(Some(&folder), &name, how | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY, mode),
            // A folder that is asked for as one is mounted first, where that happens by itself.
            false => open_at(Some(&folder), &name, libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW),
        };
        let error = match opened {
            Ok(file) if is_last => return patient(file),
            Ok(next) => {
                folder = next;
                continue;
            }
            Err(error) => error,
        };
        if !matches!(error.raw_os_error(), Some(REFUSED | libc::ENOTDIR)) {
            return Err(error);
        }
        if links.next().is_none() {
            return Err(refused());
        }
        let (link, about) = found(open_at(Some(&folder), &name, libc::O_PATH | libc::O_NOFOLLOW)?)?;
        if !about.file_type().is_symlink() {
            if error.raw_os_error() == Some(libc::ENOTDIR) {
                return Err(error);
            }
            // It was one a moment ago.
            rest.push(name);
            continue;
        }
        let is_foreign = ![0, own].contains(&about.uid());
        let why = || {
            let (name, user) = (OsStr::from_bytes(&name).display(), rights::user_name(about.uid()));
            let why = format!("{name} is a link that the user {user} has made, and only one of root is followed");
            io::Error::new(ErrorKind::PermissionDenied, why)
        };
        // A link to what this process has open, like /dev/stdout, leads to something without a path.
        let is_of_process = fs::symlink_metadata("/proc/self").is_ok_and(|proc| proc.dev() == about.dev());
        match is_last {
            true if is_foreign => return Err(why()),
            true if is_of_process => return make_at(Some(&folder), &name, how, mode),
            false if is_foreign || is_of_process => {
                let (next, target) = found(open_at(Some(&folder), &name, libc::O_PATH | libc::O_DIRECTORY)?)?;
                if is_foreign && target.uid() != about.uid() {
                    return Err(why());
                }
                folder = next;
            }
            _ => {
                let mut target = [0; libc::PATH_MAX as usize];
                // SAFETY: the kernel writes no more than fits, and an empty name stands for the link itself.
                let length = unsafe { libc::readlinkat(link.as_raw_fd(), c"".as_ptr(), target.as_mut_ptr().cast(), target.len()) };
                let target = &target[..usize::try_from(length).map_err(|_| io::Error::last_os_error())?];
                if target.starts_with(b"/") {
                    folder = start(target)?;
                }
                rest.extend(parts(target));
            }
        }
    }
    // The path leads to the folder where it began.
    Err(ErrorKind::IsADirectory.into())
}

/// Who writes to a file may wait for the disk. For the reader of a pipe nobody waits: that one may have stopped.
fn patient(file: File) -> io::Result<File> {
    if !file.metadata()?.file_type().is_fifo() {
        // SAFETY: the file is open, and nobody else has it yet.
        let done = unsafe {
            let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
            flags >= 0 && libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) >= 0
        };
        if !done {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(file)
}

fn found(file: File) -> io::Result<(File, Metadata)> {
    let about = file.metadata()?;
    Ok((file, about))
}

/// Opens this in a folder, or where the process is.
pub fn open_at(folder: Option<&File>, name: &[u8], how: i32) -> io::Result<File> {
    make_at(folder, name, how, 0)
}

/// Opens this in a folder, or where the process is. If it is not there and `how` has it made, `mode` says who may use it.
fn make_at(folder: Option<&File>, name: &[u8], how: i32, mode: u32) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| ErrorKind::InvalidInput)?;
    let folder = folder.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // SAFETY: the name ends with a zero, and nobody else has the descriptor that comes back.
    unsafe {
        let opened = libc::openat(folder, name.as_ptr(), how | libc::O_CLOEXEC, mode);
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
        let open = |path: &Path| open_to_write(path, libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT, 0o600);
        writeln!(open(&further).unwrap(), "new").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "old\nnew\n");
        // SAFETY: this call only reads.
        if unsafe { libc::geteuid() } == 0 {
            lchown(&link, Some(4321), Some(4321)).unwrap();
            for path in [&link, &further] {
                let error = open(path).unwrap_err().to_string();
                assert!(error.contains("a link that the user 4321 has made"), "{error}");
            }
        }
        // Where the messages of a container go.
        symlink("/dev/stderr", folder.join("messages")).unwrap();
        open(&folder.join("messages")).unwrap();
        // A log that is not there yet, behind a link.
        symlink("later", folder.join("log")).unwrap();
        open(&folder.join("log")).unwrap();
        assert!(folder.join("later").is_file());
        // A link to itself.
        symlink("circle", folder.join("circle")).unwrap();
        assert_eq!(open(&folder.join("circle")).unwrap_err().raw_os_error(), Some(REFUSED));
        // Nobody reads this pipe yet, and then somebody does who never takes anything.
        let pipe = folder.join("pipe");
        let name = CString::new(pipe.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name ends with a zero.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(open(&pipe).unwrap_err().raw_os_error(), Some(libc::ENXIO));
        let reader = open_at(None, name.as_bytes(), libc::O_RDONLY | libc::O_NONBLOCK).unwrap();
        let much = vec![b'a'; 1 << 20];
        let (written, error) = (open(&pipe).unwrap().write(&much).unwrap(), open(&pipe).unwrap().write_all(&much).unwrap_err());
        assert!(written < much.len() && error.kind() == ErrorKind::WouldBlock, "{written} {error}");
        drop(reader);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_link_above_a_file_leads_only_to_something_of_its_owner() {
        let folder = std::env::temp_dir().join(format!("jetgate-links-above-{}", std::process::id()));
        for name in ["root", "shop/logs", "shop/sites"] {
            fs::create_dir_all(folder.join(name)).unwrap();
        }
        let open = |path: &str| open_to_write(&folder.join(path), libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT, 0o600);
        for (link, target) in [("one", "shop/logs"), ("two", "./one/../../one/"), ("shop/own", "logs"), ("shop/foreign", "../root")] {
            symlink(target, folder.join(link)).unwrap();
        }
        symlink(folder.join("shop"), folder.join("whole")).unwrap();
        // SAFETY: this call only reads.
        let is_root = unsafe { libc::geteuid() } == 0;
        if is_root {
            for name in ["shop", "shop/logs", "shop/own", "shop/foreign"] {
                lchown(folder.join(name), Some(4321), Some(4321)).unwrap();
            }
        }
        for path in ["one/a", "two/b", "whole/logs/c", "shop/own/d", "shop/sites/../logs/e"] {
            open(path).unwrap_or_else(|error| panic!("{path}: {error}"));
        }
        let made = fs::read_dir(folder.join("shop/logs")).unwrap().count();
        let refused = open("whole/foreign/f").map_err(|error| error.to_string());
        let is_there = folder.join("root/f").exists();
        let others = ["one/a/b", "nowhere/a", "one/"].map(|path| open(path).unwrap_err().kind());
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(made, 5);
        assert_eq!(others, [ErrorKind::NotADirectory, ErrorKind::NotFound, ErrorKind::IsADirectory]);
        if is_root {
            assert!(
                !is_there && refused.as_ref().is_err_and(|error| error.starts_with("foreign is a link that the user 4321")),
                "{refused:?}"
            );
        }
    }
}
