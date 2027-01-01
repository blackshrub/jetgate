//! Files without a name, for what waits until a slow visitor takes or has sent the rest, and does not fit into memory.
use crate::{
    later::Later,
    memory,
    part::Part,
    rights,
    runtime::{Ask, Keep, here},
    socket,
};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    future::poll_fn,
    io::{self, ErrorKind},
    mem::MaybeUninit,
    ops::Range,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    task::Poll,
};

/// Opens and closes them. That can take as long as the disk is busy, and a worker has others to serve.
static HELPER: Later = Later::new("files", 0);

/// A file is promised this much room at first, and never more than it has already. So many small ones leave room for each other.
const FIRST: u64 = 256 << 10;
/// The disk is looked at again after this many bytes of a file at the latest, because others fill it too.
const LOOK: u64 = 8 << 20;
/// What all files together have been promised and have not written yet. The disk does not know of it.
static PROMISED: AtomicU64 = AtomicU64::new(0);
/// So much may wait in the memory of a worker for slow visitors. What comes after that goes into files.
const MOST: usize = 64 << 20;

thread_local!(static ALL: Cell<usize> = const { Cell::new(0) });

/// What all workers together hold in memory for bodies that the rules read as a whole, and for lists of drives.
static TOGETHER: AtomicUsize = AtomicUsize::new(0);

/// A part of that. When it goes, others have the place.
#[derive(Default)]
pub struct Share(usize);

impl Share {
    /// Takes so much more, and says whether that still fits: a quarter of what was free at first or 256 MB, and only if there is room now.
    pub fn grows(&mut self, bytes: usize) -> bool {
        static MOST: OnceLock<usize> = OnceLock::new();
        let most = MOST.get_or_init(|| usize::try_from(memory::spare() / 4).unwrap_or(usize::MAX).max(256 << 20));
        self.0 += bytes;
        TOGETHER.fetch_add(bytes, Relaxed) + bytes <= *most && bytes as u64 <= memory::room()
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        TOGETHER.fetch_sub(self.0, Relaxed);
    }
}

/// Counts the memory in which something waits for a slow visitor.
#[derive(Default)]
pub struct Weight(Cell<usize>);

impl Weight {
    pub fn add(&self, bytes: usize) {
        self.0.set(self.0.get() + bytes);
        ALL.set(ALL.get() + bytes);
    }

    pub fn take(&self, bytes: usize) {
        self.0.set(self.0.get() - bytes);
        ALL.set(ALL.get() - bytes);
    }

    pub fn get(&self) -> usize {
        self.0.get()
    }

    /// Whether all of them together hold as much as they may.
    pub fn is_too_much() -> bool {
        ALL.get() >= MOST.min(memory::room_here())
    }
}

impl Drop for Weight {
    fn drop(&mut self) {
        self.take(self.get());
    }
}

/// The room on the disk that a file may still fill. What is left of it goes back with the file.
struct Promise {
    all: &'static AtomicU64,
    left: Cell<u64>,
}

impl Promise {
    fn new(all: &'static AtomicU64) -> Self {
        Self { all, left: Cell::new(0) }
    }

    /// Fails if the disk has no room for so many bytes more and for what other files have been promised.
    fn covers(&self, bytes: u64, written: u64, free: impl FnOnce() -> io::Result<u64>) -> io::Result<()> {
        let left = self.left.get();
        if bytes <= left {
            return Ok(());
        }
        let more = written.clamp(FIRST, LOOK).max(bytes) - left;
        self.left.set(left + more);
        // Whoever comes at the same time sees this one, or this one sees them.
        let all = self.all.fetch_add(more, Relaxed) + more;
        if free().is_ok_and(|free| all <= free) {
            return Ok(());
        }
        self.keep(more);
        Err(io::Error::from_raw_os_error(libc::ENOSPC))
    }

    /// So many bytes are on the disk now, or nobody needs the room for them any more.
    fn keep(&self, bytes: u64) {
        let bytes = bytes.min(self.left.get());
        self.left.set(self.left.get() - bytes);
        self.all.fetch_sub(bytes, Relaxed);
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        self.keep(u64::MAX);
    }
}

/// A file that nobody can open but this server, and that is gone with it, whatever happens.
pub struct Spool {
    file: Option<Arc<File>>,
    room: Promise,
    /// So much of the last tenth of the disk belongs to others.
    others: u64,
}

impl Spool {
    /// Makes one in this folder.
    pub async fn new(folder: &Arc<Path>) -> io::Result<Self> {
        let folder = folder.clone();
        HELPER.run(None, move || open(&folder)).await?.map(|file| Self::of(Arc::new(file), u64::MAX))
    }

    /// Writes into a file that somebody else has made. The last tenth of the disk, or so many bytes of it, stays free for others.
    pub fn of(file: Arc<File>, others: u64) -> Self {
        Self { file: Some(file), room: Promise::new(&PROMISED), others }
    }

    /// Writes a part from this place on, if the disk has room for it. Says how much of it is there, and gives back the rest if that is
    /// not all.
    pub async fn write(&self, mut part: Part, at: u64) -> (u64, Option<(io::Error, Part)>) {
        let Some(file) = &self.file else { return (0, Some((ErrorKind::NotFound.into(), part))) };
        if let Err(e) = self.room.covers(part.len() as u64, at, || free_but(file, self.others)) {
            return (0, Some((e, part)));
        }
        let mut written = 0;
        while !part.is_empty() {
            let ask = Ask::Write { file: file.as_raw_fd(), at: at + written, bytes: part.as_ptr(), length: part.len() };
            let asked = here().ask(ask, Keep::File(part, file.clone()));
            let (result, _) = poll_fn(|_| asked.next().map_or(Poll::Pending, Poll::Ready)).await;
            part = asked.take_back();
            match result {
                1.. => {
                    part.skip(result as usize);
                    written += result as u64;
                    self.room.keep(result as u64);
                }
                0 => return (written, Some((ErrorKind::WriteZero.into(), part))),
                error => return (written, Some((io::Error::from_raw_os_error(-error), part))),
            }
        }
        (written, None)
    }

    /// Reads as much of this as is sent at once.
    pub async fn read(&self, range: Range<u64>) -> io::Result<Part> {
        socket::read(self.file.as_ref().ok_or(ErrorKind::NotFound)?, range).await
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // To give back the room of a large one takes a while. If too much is to be done already, it is closed right here.
        let file = self.file.take();
        HELPER.add(Box::new(move || drop(file)));
    }
}

fn open(folder: &Path) -> io::Result<File> {
    let mut how = OpenOptions::new();
    how.read(true).write(true).mode(0o600);
    match how.clone().custom_flags(libc::O_TMPFILE).open(folder) {
        // Some file systems only know files that have a name.
        Err(e) if needs_name(&e) => {
            let path = folder.join(format!("jetgate-{:032x}", u128::from_ne_bytes(random()?)));
            let file = how.create_new(true).open(&path)?;
            fs::remove_file(&path)?;
            Ok(file)
        }
        result => result,
    }
}

/// Whether a file system has refused to make a file without a name, because it knows no such files.
pub fn needs_name(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL))
}

/// Bytes that nobody can guess.
pub fn random() -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    // SAFETY: the kernel writes this many bytes at most.
    let count = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    if count == bytes.len() as isize { Ok(bytes) } else { Err(io::Error::last_os_error()) }
}

/// So many bytes the disk of a file has room for. Its last tenth belongs to others.
pub fn free(file: &File) -> io::Result<u64> {
    free_but(file, u64::MAX)
}

/// The same if others need no more than so many bytes of that tenth.
pub fn free_but(file: &File, others: u64) -> io::Result<u64> {
    let mut about = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the kernel fills it in if it says so.
    let about = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), about.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        about.assume_init()
    };
    let (free, all, unit) = (about.f_bavail as u64, about.f_blocks as u64, about.f_frsize as u64);
    Ok((free * unit).saturating_sub((all / 10 * unit).min(others)))
}

/// Fails if the disk of a file has no room for more.
fn has_room(file: &File) -> io::Result<()> {
    if free(file)? > 0 { Ok(()) } else { Err(ErrorKind::StorageFull.into()) }
}

/// Says why files cannot be made in a folder, if that is so. Whoever makes them has to ask.
pub fn check(folder: &Path) -> Option<String> {
    let error = open(folder).and_then(|file| has_room(&file)).err()?;
    Some(trouble(folder, &error))
}

/// What the log says when nothing can wait in a folder.
pub fn trouble(folder: &Path, error: &io::Error) -> String {
    let place = folder.display();
    let (why, more) = match error.kind() {
        ErrorKind::StorageFull => ("less than a tenth of the disk is free".to_owned(), String::new()),
        ErrorKind::PermissionDenied => {
            let name = rights::own_name();
            (format!("the user {name} may not write there"), format!("Let it with: chown {name} {place}. "))
        }
        _ => (error.to_string(), String::new()),
    };
    format!(
        "Nothing can wait in {place} for a slow visitor: {why}. Applications wait instead. {more}Another folder: temporary-files FOLDER"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIECE: u64 = 64 << 10;

    /// Files of so many bytes each that write in turns, until the disk has no room for them. Returns how much is written then.
    fn written(all: &'static AtomicU64, files: usize, size: u64, disk: u64) -> u64 {
        let files: Vec<_> = (0..files).map(|_| (Promise::new(all), Cell::new(0))).collect();
        let sum = || files.iter().map(|(_, written)| written.get()).sum::<u64>();
        loop {
            let before = sum();
            // All of them ask before the first one has written something.
            let may: Vec<_> = files
                .iter()
                .filter(|(_, written)| written.get() < size)
                .filter(|(room, written)| room.covers(PIECE, written.get(), || Ok(disk.saturating_sub(before))).is_ok())
                .collect();
            for (room, written) in may {
                written.set(written.get() + PIECE);
                room.keep(PIECE);
            }
            assert!(sum() <= disk, "{} of {disk}", sum());
            if sum() == before {
                return before;
            }
        }
    }

    #[test]
    fn files_together_never_get_more_than_there_is() {
        static ALL: AtomicU64 = AtomicU64::new(0);
        for (files, size, disk) in [(1, 1 << 30, 100 << 20), (600, 8 << 20, 1 << 30), (5_000, 1 << 20, 1 << 30), (30, 1 << 30, 1 << 30)] {
            let written = written(&ALL, files, size, disk);
            // Some of it is promised to files that want no more.
            assert!(written >= disk / 2, "{files} files: only {written} of {disk}");
            assert_eq!(ALL.load(Relaxed), 0, "nothing is promised to files that are gone");
        }
    }

    #[test]
    fn a_disk_that_cannot_be_asked_takes_nothing() {
        static ALL: AtomicU64 = AtomicU64::new(0);
        let room = Promise::new(&ALL);
        assert!(room.covers(PIECE, 0, || Err(ErrorKind::NotFound.into())).is_err());
        assert!(room.covers(PIECE, 0, || Ok(FIRST - 1)).is_err());
        assert!(room.covers(PIECE, 0, || Ok(FIRST)).is_ok());
        assert_eq!(ALL.load(Relaxed), FIRST);
        // Somebody has to ask the disk again only when the promise is used up.
        room.keep(PIECE);
        assert!(room.covers(FIRST - PIECE, PIECE, || Ok(0)).is_ok());
        assert!(room.covers(FIRST, PIECE, || Ok(FIRST - 1)).is_err());
        assert_eq!(ALL.load(Relaxed), FIRST - PIECE, "a promise that was not given changes nothing");
    }
}
