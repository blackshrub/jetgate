//! Files without a name, for what waits until a slow visitor takes or has sent the rest, and does not fit into memory.
use crate::{
    later::Later,
    part::Part,
    rights,
    runtime::{self, Ask, Keep, here},
    server, socket,
};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    future::poll_fn,
    io::{self, ErrorKind},
    mem::{self, MaybeUninit},
    ops::Range,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    task::Poll,
};

/// Opens and closes them. That can take as long as the disk is busy, and a worker has others to serve.
static HELPER: Later = Later::new("files", 0);

/// A file is looked at again after this many bytes, because others fill the disk too.
pub const LOOK: u64 = 8 << 20;
/// So much may wait in the memory of a worker for slow visitors. What comes after that goes into files.
const MOST: usize = 64 << 20;

thread_local!(static ALL: Cell<usize> = const { Cell::new(0) });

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
        ALL.get() >= MOST
    }
}

impl Drop for Weight {
    fn drop(&mut self) {
        self.take(self.get());
    }
}

/// A file that nobody can open but this server, and that is gone with it, whatever happens.
pub struct Spool(Option<Arc<File>>);

impl Spool {
    /// Makes one in this folder.
    pub async fn new(folder: &Arc<Path>) -> io::Result<Self> {
        let (worker, shared) = server::place().ok_or(ErrorKind::NotFound)?;
        let place = Arc::new(Mutex::new(Err(ErrorKind::TimedOut.into())));
        let (call, make) = runtime::call();
        let (slot, folder) = (place.clone(), folder.clone());
        let job = move || {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = open(&folder);
            // Only the worker itself can wake its tasks.
            shared.tell(worker, make);
        };
        if !HELPER.add(Box::new(job)) {
            return Err(io::Error::other("too many others need one"));
        }
        here().unlimited();
        call.wait().await?;
        let mut place = place.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Self(Some(Arc::new(mem::replace(&mut *place, Err(ErrorKind::NotFound.into()))?))))
    }

    /// Fails if the disk has no room for more.
    pub fn has_room(&self) -> io::Result<()> {
        has_room(self.0.as_ref().ok_or(ErrorKind::NotFound)?)
    }

    /// Writes a part from this place on. Says how much of it is there, and gives back the rest if that is not all.
    pub async fn write(&self, mut part: Part, at: u64) -> (u64, Option<(io::Error, Part)>) {
        let Some(file) = &self.0 else { return (0, Some((ErrorKind::NotFound.into(), part))) };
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
                }
                0 => return (written, Some((ErrorKind::WriteZero.into(), part))),
                error => return (written, Some((io::Error::from_raw_os_error(-error), part))),
            }
        }
        (written, None)
    }

    /// Reads as much of this as is sent at once.
    pub async fn read(&self, range: Range<u64>) -> io::Result<Part> {
        let file = self.0.clone().ok_or(ErrorKind::NotFound)?;
        socket::read(file.as_raw_fd(), range).await
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // To give back the room of a large one takes a while. If too much is to be done already, it is closed right here.
        let file = self.0.take();
        HELPER.add(Box::new(move || drop(file)));
    }
}

fn open(folder: &Path) -> io::Result<File> {
    let mut how = OpenOptions::new();
    how.read(true).write(true).mode(0o600);
    match how.clone().custom_flags(libc::O_TMPFILE).open(folder) {
        // Some file systems only know files that have a name.
        Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL)) => {
            let mut name = [0; 16];
            // SAFETY: the kernel writes this many bytes at most.
            if unsafe { libc::getrandom(name.as_mut_ptr().cast(), name.len(), 0) } != name.len() as isize {
                return Err(io::Error::last_os_error());
            }
            let path = folder.join(format!("jetgate-{:032x}", u128::from_ne_bytes(name)));
            let file = how.create_new(true).open(&path)?;
            fs::remove_file(&path)?;
            Ok(file)
        }
        result => result,
    }
}

/// So many bytes the disk of a file has room for. Its last tenth belongs to others.
pub fn free(file: &File) -> io::Result<u64> {
    let mut about = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the kernel fills it in if it says so.
    let about = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), about.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        about.assume_init()
    };
    Ok(about.f_bavail.saturating_sub(about.f_blocks / 10) as u64 * about.f_frsize as u64)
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
