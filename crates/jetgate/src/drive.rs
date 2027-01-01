//! Works on the files of a folder that is open as a drive (RFC 4918). All of it waits for the disk, so it is done on threads of its own.
use crate::{
    clock, files,
    http::write_field,
    known::{behind, clean, encode},
    later::Later,
    links::{self, Rule},
    list::Reach,
    route,
    spool::{self, needs_name, random},
    tags::{names, unmarked},
};
use cache::carry::{Fields, push, push_text};
use config::{
    glob,
    model::{Drive, Links, Settings},
    tree::At,
};
use dav::{Asked, Blocked, Caller, Change, Depth, Entry, Held, Locks, Properties, Tokens, Wish, Wrong};
use std::{
    cell::Cell,
    ffi::{CStr, CString, OsStr},
    fs::{self, File, FileTimes, Metadata, Permissions},
    io::{self, ErrorKind},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

/// For what takes a moment.
pub static QUICK: Later = Later::wide("jetgate-drive", 0);
/// For the last step of a file that comes. It waits for the disk, but for nothing else, least of all for copies of large folders.
pub static FILES: Later = Later::wide("jetgate-files", 0);
/// A folder may hold many files.
pub static LONG: Later = Later::wide("jetgate-folders", 5);
/// Files that are being written have such names, if they need one.
pub const OWN: &[u8] = b".jetgate-";

/// So much of the last tenth of a disk stays free.
pub const RESERVE: u64 = 1 << 30;
/// So many files of a folder are listed at most.
const MOST: usize = 50_000;
/// So many folders may lie in each other: all of them are open at the same time while something happens to them.
const DEEPEST: usize = 100;
/// So many files are named that something could not be done with.
const NAMED: usize = 100;
/// What programs have said about a file is kept in this attribute of it, up to this size. Most file systems have room for 4 KB.
const PROPERTIES: &CStr = c"user.jetgate.properties";
const LARGEST: usize = 60_000;
/// A list for a program is no longer than this, and no more than this is read for it of what programs have said.
const LONGEST_LIST: usize = 100 << 20;
/// A lock lasts for so many seconds at most. Programs renew it as long as they need it.
pub const LONGEST: u32 = 3600;

static LOCKS: Mutex<Locks> = Mutex::new(Locks::new());

fn locks() -> MutexGuard<'static, Locks> {
    LOCKS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// All locks, as another server reads them. Whoever has a file open can go on when this one starts again, or gives its place to the next.
pub fn locks_for_others() -> Vec<Vec<u8>> {
    let (locks, now, time) = (locks(), now(), clock::since_1970() / 1000);
    let one = |held: &Held| {
        let mut out = Vec::with_capacity(256);
        [&held.token[..], &held.user, &held.path, &held.href, &held.owner].into_iter().for_each(|text| push_text(&mut out, text));
        let numbers = [held.is_deep.into(), held.is_shared.into(), time + u64::from(held.left(now))];
        numbers.into_iter().for_each(|number| push(&mut out, number));
        out
    };
    locks.all(now).map(one).collect()
}

pub fn has_locks() -> bool {
    locks().all(now()).next().is_some()
}

/// Says all of them to the next version, as many at once as one message has room for.
pub fn tell_locks(mut say: impl FnMut(&str) -> bool) {
    const ROOM: usize = 60_000;
    let mut text = String::new();
    let digits = |lock: Vec<u8>| lock.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let mut lines = locks_for_others().into_iter().map(digits).filter(|line| line.len() < ROOM).peekable();
    while let Some(line) = lines.next() {
        text = if text.is_empty() { format!("locks\n{line}") } else { format!("{text}\n{line}") };
        if lines.peek().is_none_or(|next| text.len() + next.len() > ROOM) && !say(&mem::take(&mut text)) {
            return;
        }
    }
}

/// The other side of this.
pub fn hear_locks(text: &str) {
    let byte = |pair: &[u8]| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok();
    let lines = text.lines().filter_map(|line| line.as_bytes().chunks(2).map(byte).collect::<Option<Vec<u8>>>());
    lines.for_each(|lock| _ = take_lock(&lock));
}

/// Takes one of them from the server before.
pub fn take_lock(fields: &[u8]) -> Option<()> {
    let mut rest = Fields(fields);
    let token = rest.text()?.try_into().ok()?;
    let mut text = || rest.text().map(<[u8]>::to_vec);
    let (user, path, href, owner) = (text()?, text()?, text()?, text()?);
    let (is_deep, is_shared, ends) = (rest.number()? != 0, rest.number()? != 0, rest.number()?);
    let (left, now) = (ends.saturating_sub(clock::since_1970() / 1000).min(LONGEST.into()), now());
    let held = Held { token, user, path, href, is_deep, is_shared, owner, until: now + left };
    if left > 0 {
        let _ = locks().take(held, now);
    }
    Some(())
}

/// An answer: its status, its own headers and its body in XML.
#[derive(Default)]
pub struct Said {
    pub status: u16,
    pub head: Vec<u8>,
    pub text: Vec<u8>,
}

impl From<u16> for Said {
    fn from(status: u16) -> Self {
        Self { status, ..Self::default() }
    }
}

/// Why something was not done: the status of the answer, and a line for the log if the people who run the server can do something.
#[derive(Debug)]
pub struct No(pub u16, pub Option<String>, pub Option<At>);

impl From<u16> for No {
    fn from(status: u16) -> Self {
        Self(status, None, None)
    }
}

impl From<Wrong> for No {
    fn from(wrong: Wrong) -> Self {
        wrong.status().into()
    }
}

pub type Done<T = Said> = Result<T, No>;

/// What has gone wrong with a file or a folder.
fn no(place: &[u8], e: &io::Error) -> No {
    let (status, cure) = match (e.kind(), e.raw_os_error()) {
        (ErrorKind::NotFound | ErrorKind::NotADirectory, _) => return 404.into(),
        (ErrorKind::InvalidInput, _) => return 400.into(),
        (_, Some(libc::ENAMETOOLONG)) => return 414.into(),
        (_, Some(libc::ENOSPC | libc::EDQUOT | libc::EFBIG)) => (507, "There is no room for it"),
        (_, Some(links::REFUSED)) => (403, "A symbolic link leads there, and the line \"links\" does not allow it"),
        (_, Some(libc::EROFS)) => (403, "Its file system can only be read, or the service may not write there"),
        (ErrorKind::PermissionDenied, _) => (403, "The user of jetgate needs the right to read and write there"),
        _ => (500, "Nothing is known about the cause"),
    };
    No(status, Some(format!("A program that uses a drive could not reach {} ({e}). {cure}", String::from_utf8_lossy(place))), None)
}

/// A file or a folder that a request names. It may not be there yet.
#[derive(Clone)]
pub struct Place {
    /// On the site. That of a folder ends with a slash if it was written so.
    pub path: Vec<u8>,
    /// On the disk, without a slash at the end.
    pub on_disk: Vec<u8>,
}

impl Place {
    fn is_named_as_folder(&self) -> bool {
        self.path.ends_with(b"/")
    }

    /// The path of something in this folder.
    fn member(&self, name: &[u8], is_folder: bool) -> Vec<u8> {
        let slash: &[u8] = if self.is_named_as_folder() { b"" } else { b"/" };
        [&self.path[..], slash, name, if is_folder { b"/" } else { b"" }].concat()
    }
}

/// The folder around it and its own name there.
fn split(place: &[u8]) -> (&[u8], &[u8]) {
    let at = place.iter().rposition(|&c| c == b'/').unwrap_or_default();
    (if at == 0 { b"/" } else { &place[..at] }, &place[at + 1..])
}

/// Whether a file may take the place of what is there.
fn is_replaceable(old: Option<&Metadata>) -> Done<()> {
    match old.map(Metadata::file_type) {
        Some(kind) if kind.is_dir() => Err(405.into()),
        // Another program may listen there.
        Some(kind) if !kind.is_file() && !kind.is_symlink() => Err(403.into()),
        _ => Ok(()),
    }
}

/// Seconds from some moment on.
fn now() -> u64 {
    clock::now() / 1000
}

fn is_below(inner: &[u8], outer: &[u8]) -> bool {
    inner.strip_prefix(outer).is_some_and(|rest| rest.starts_with(b"/"))
}

/// What `If-Match` and its like ask for.
#[derive(Default)]
pub struct Wishes {
    pub matches: Option<Vec<u8>>,
    pub others: Option<Vec<u8>>,
    /// In seconds since 1970.
    pub since: Option<i64>,
}

impl Wishes {
    fn hold(&self, old: Option<&Metadata>) -> bool {
        let etag = old.filter(|about| about.is_file()).map(files::etag);
        let is_there = |list: &Vec<u8>, weak_too| old.is_some() && names(&unmarked(list), etag.as_deref().map(str::as_bytes), weak_too);
        let is_unchanged = |since: &i64| old.is_none_or(|about| about.mtime() <= *since);
        match &self.matches {
            Some(list) if !is_there(list, false) => return false,
            None if !self.since.iter().all(is_unchanged) => return false,
            _ => {}
        }
        !self.others.iter().any(|list| is_there(list, true))
    }
}

/// A name in a folder that is open.
struct Spot {
    folder: File,
    name: CString,
}

/// What a call to the system says.
fn result(code: i32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// A name that nobody else has.
fn own_name() -> io::Result<CString> {
    let name = format!("{}{:032x}", String::from_utf8_lossy(OWN), u128::from_ne_bytes(random()?));
    Ok(CString::new(name).expect("there is no zero in it"))
}

/// Makes a file in a folder.
fn make(folder: &File, name: &CString, how: i32) -> io::Result<File> {
    // SAFETY: the name ends with a zero, and nobody else has the descriptor that comes back.
    unsafe {
        let made = libc::openat(folder.as_raw_fd(), name.as_ptr(), how | libc::O_CLOEXEC, 0o666 as libc::c_uint);
        if made < 0 { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_fd(made)) }
    }
}

impl Spot {
    fn new(folder: File, name: &[u8]) -> io::Result<Self> {
        Ok(Self { folder, name: CString::new(name).map_err(|_| ErrorKind::InvalidInput)? })
    }

    /// The same folder with a name that nobody else has.
    fn beside(&self) -> io::Result<Self> {
        Ok(Self { folder: self.folder.try_clone()?, name: own_name()? })
    }

    /// What there is, if there is something. A link is not followed.
    fn about(&self) -> io::Result<Option<Metadata>> {
        match links::open_at(Some(&self.folder), self.name.as_bytes(), libc::O_PATH | libc::O_NOFOLLOW) {
            Ok(it) => it.metadata().map(Some),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn make_folder(&self, mode: Option<u32>) -> io::Result<()> {
        // SAFETY: the name ends with a zero.
        result(unsafe { libc::mkdirat(self.folder.as_raw_fd(), self.name.as_ptr(), 0o777) })?;
        // Whoever may read a folder has to get into it.
        mode.map_or(Ok(()), |mode| self.open_folder()?.set_permissions(Permissions::from_mode(mode | (mode & 0o444) >> 2)))
    }

    fn open_folder(&self) -> io::Result<File> {
        links::open_at(Some(&self.folder), self.name.as_bytes(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)
    }

    fn remove(&self, is_folder: bool) -> io::Result<()> {
        // SAFETY: the name ends with a zero.
        result(unsafe { libc::unlinkat(self.folder.as_raw_fd(), self.name.as_ptr(), if is_folder { libc::AT_REMOVEDIR } else { 0 }) })
    }

    /// Lets this and another one change places in one step.
    fn change_places(&self, other: &Self) -> io::Result<()> {
        let (from, to, flags) = (self.folder.as_raw_fd(), other.folder.as_raw_fd(), libc::RENAME_EXCHANGE);
        // SAFETY: both names end with a zero.
        result(unsafe { libc::syscall(libc::SYS_renameat2, from, self.name.as_ptr(), to, other.name.as_ptr(), flags) } as i32)
    }

    /// Gives this another place. Without `replaces`, nothing may be there.
    fn go_to(&self, other: &Self, replaces: bool) -> io::Result<()> {
        let go = |flags: libc::c_uint| {
            let (from, to) = (self.folder.as_raw_fd(), other.folder.as_raw_fd());
            // SAFETY: both names end with a zero.
            result(unsafe { libc::syscall(libc::SYS_renameat2, from, self.name.as_ptr(), to, other.name.as_ptr(), flags) } as i32)
        };
        match go(if replaces { 0 } else { libc::RENAME_NOREPLACE }) {
            // Some file systems cannot look and rename in one step.
            Err(e) if !replaces && matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                if other.about()?.is_some() {
                    Err(ErrorKind::AlreadyExists.into())
                } else {
                    go(0)
                }
            }
            result => result,
        }
    }
}

/// What is in a folder: the name of each file, and whether it is a folder.
fn members(folder: &File) -> io::Result<impl Iterator<Item = io::Result<(Vec<u8>, fs::DirEntry)>>> {
    // By its number it is this folder, whatever somebody has put at its place in the meantime.
    let all = fs::read_dir(format!("/proc/self/fd/{}", folder.as_raw_fd()))?;
    Ok(all.map(|entry| entry.map(|entry| (entry.file_name().into_vec(), entry))))
}

/// Whoever changes what is said about a file, or puts another one at its place. Two at the same time would lose what one of them says.
static ONE: Mutex<()> = Mutex::new(());

fn one() -> MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What programs have said about a file, or about something in a folder. A link has nothing of its own.
fn said_about(file: &File, member: Option<&[u8]>) -> Vec<u8> {
    let own = format!("/proc/self/fd/{}", file.as_raw_fd()).into_bytes();
    let (path, ask) = match member {
        Some(name) => ([&own[..], b"/", name].concat(), libc::lgetxattr as unsafe extern "C" fn(_, _, _, _) -> _),
        None => (own, libc::getxattr as _),
    };
    let Ok(path) = CString::new(path) else { return Vec::new() };
    // SAFETY: both texts end with a zero, and the system writes no more than there is room.
    let read = |room: &mut [u8]| -> isize { unsafe { ask(path.as_ptr(), PROPERTIES.as_ptr(), room.as_mut_ptr().cast(), room.len()) } };
    loop {
        // Without room, the system says how much it would be.
        let mut text = vec![0; usize::try_from(read(&mut [])).unwrap_or_default()];
        if text.is_empty() {
            return text;
        }
        let length = read(&mut text);
        // It has become longer in between.
        if length < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) {
            continue;
        }
        text.truncate(usize::try_from(length).unwrap_or_default());
        return text;
    }
}

/// Keeps what programs have said about a file.
fn say_about(file: &File, text: &[u8]) -> io::Result<()> {
    if text.len() > LARGEST {
        return Err(io::Error::from_raw_os_error(libc::E2BIG));
    }
    let (file, name) = (file.as_raw_fd(), PROPERTIES.as_ptr());
    // SAFETY: the name ends with a zero, and the system reads no more than there is.
    let done = unsafe {
        if text.is_empty() { libc::fremovexattr(file, name) } else { libc::fsetxattr(file, name, text.as_ptr().cast(), text.len(), 0) }
    };
    match result(done) {
        Err(e) if text.is_empty() && e.raw_os_error() == Some(libc::ENODATA) => Ok(()),
        done => done,
    }
}

/// A file that comes in, for the worker that writes it.
pub struct Coming(Option<Arrival>);

impl Coming {
    pub fn file(&self) -> Option<&Arc<File>> {
        self.0.as_ref().map(|arrival| &arrival.file)
    }
}

impl Drop for Coming {
    fn drop(&mut self) {
        // To give back the room of a large file takes a while, and a worker has no time for that.
        if let Some(arrival) = self.0.take() {
            QUICK.add(Box::new(move || drop(arrival)));
        }
    }
}

/// A file that nobody finds until all of it is here. If that never happens, it goes again.
struct Arrival {
    file: Arc<File>,
    /// Where it lies until then. Most file systems need no name for that.
    beside: Option<Spot>,
    goal: Spot,
}

impl Arrival {
    fn new(goal: Spot) -> io::Result<Self> {
        let here = CString::from(c".");
        let (file, beside) = match make(&goal.folder, &here, libc::O_TMPFILE | libc::O_RDWR) {
            Err(e) if needs_name(&e) => {
                let beside = goal.beside()?;
                (make(&beside.folder, &beside.name, libc::O_CREAT | libc::O_EXCL | libc::O_RDWR)?, Some(beside))
            }
            file => (file?, None),
        };
        Ok(Self { file: Arc::new(file), beside, goal })
    }

    fn has_room(&self, size: u64) -> io::Result<()> {
        if size > spool::free_but(&self.file, RESERVE)? { Err(io::Error::from_raw_os_error(libc::ENOSPC)) } else { Ok(()) }
    }

    /// Gives the file its name. Without `replaces`, nothing may be there.
    fn arrive(&mut self, replaces: bool) -> io::Result<()> {
        if self.beside.is_none() {
            let own = CString::new(format!("/proc/self/fd/{}", self.file.as_raw_fd())).expect("there is no zero in it");
            let link = |to: &Spot| {
                let folder = to.folder.as_raw_fd();
                // SAFETY: both names end with a zero.
                result(unsafe { libc::linkat(libc::AT_FDCWD, own.as_ptr(), folder, to.name.as_ptr(), libc::AT_SYMLINK_FOLLOW) })
            };
            if !replaces {
                return link(&self.goal);
            }
            let beside = self.goal.beside()?;
            link(&beside)?;
            self.beside = Some(beside);
        }
        let Some(beside) = &self.beside else { return Ok(()) };
        beside.go_to(&self.goal, replaces)?;
        self.beside = None;
        Ok(())
    }
}

impl Drop for Arrival {
    fn drop(&mut self) {
        if let Some(beside) = &self.beside {
            let _ = beside.remove(false);
        }
    }
}

/// Keeps for a file what programs have said about another one. The file is worth more than that, and not all file systems can keep it.
fn say_again(arrival: &Arrival, said: &[u8]) {
    if !said.is_empty() {
        let _ = say_about(&arrival.file, said);
    }
}

/// Gives a file its rights and its time, and waits until it is on the disk.
fn write_out(arrival: &Arrival, mode: Option<u32>, changed: Option<SystemTime>) -> io::Result<()> {
    if let Some(mode) = mode {
        arrival.file.set_permissions(Permissions::from_mode(mode))?;
    }
    // The clock of the file system stands still for some milliseconds, and two versions of the same length would have one entity tag.
    arrival.file.set_times(FileTimes::new().set_modified(changed.unwrap_or_else(SystemTime::now)))?;
    // Otherwise a loss of power could leave a file that is there and empty.
    arrival.file.sync_data()
}

/// Files that something could not be done with, and why.
#[derive(Default)]
struct Left(Vec<(Vec<u8>, u16)>);

impl Left {
    fn add(&mut self, path: Vec<u8>, status: u16) {
        if self.0.len() < NAMED {
            self.0.push((path, status));
        }
    }

    /// The answer that names them, or this one if there are none.
    fn or(self, status: u16) -> Said {
        if self.0.is_empty() {
            return status.into();
        }
        let mut text = Vec::new();
        dav::start(&mut text);
        for (path, status) in &self.0 {
            let mut href = Vec::new();
            encode(path, &mut href);
            dav::refused(&href, *status, &mut text);
        }
        dav::end(&mut text);
        Said { status: 207, text, ..Said::default() }
    }
}

/// A request for a drive, with all that the disk has to know about it.
pub struct Work {
    pub reach: Reach,
    /// The files of the configuration. For a drive they are not there, and nothing takes their place.
    pub own: files::Origins,
    /// Where the configuration looks for more files.
    pub sought: Arc<[PathBuf]>,
    pub settings: Arc<Settings>,
    pub drive: Drive,
    /// The folder of the drive, without a slash at the end.
    pub top: Vec<u8>,
    /// So many bytes of a path are the block's own.
    pub skip: usize,
    pub links_from: Vec<u8>,
    /// What the visitor calls this server.
    pub host: Vec<u8>,
    pub here: Place,
    /// The path as the visitor has written it, with %XX.
    pub href: Vec<u8>,
    pub user: Vec<u8>,
    pub tokens: Tokens,
    pub wishes: Wishes,
    pub depth: Depth,
    pub judged: Option<Judged>,
}

/// The path that an address in a header means.
pub fn goal(address: &[u8], host: &[u8]) -> Done<Vec<u8>> {
    let path = dav::destination(address, host)?;
    Ok(clean(path).ok_or(400)?.unwrap_or_else(|| path.to_vec()))
}

/// What a condition that judges the path says about others than the one of the request.
#[derive(Clone, Copy)]
pub struct Judged {
    pub at: At,
    /// It says the same about what is in the folder as about the folder itself.
    pub is_same_below: bool,
}

impl Work {
    fn rule(&self) -> Option<Rule<'_>> {
        let links = self.settings.links;
        (links != Links::Followed).then_some(Rule { links, from: &self.links_from })
    }

    /// Where the file of a path lies.
    pub fn on_disk(top: &[u8], skip: usize, path: &[u8]) -> Option<Vec<u8>> {
        let rest = behind(path, skip)?;
        let mut place = [top, if rest.starts_with(b"/") { b"" } else { b"/" }, rest].concat();
        while place.len() > 1 && place.ends_with(b"/") {
            place.pop();
        }
        Some(place)
    }

    /// The file that an address in a header means.
    pub fn locate(&self, address: &[u8]) -> Done<Place> {
        let path = goal(address, &self.host)?;
        if !self.reach.is_own(&path) || route::is_kept_back(&path) {
            return Err(403.into());
        }
        let place = Place { on_disk: Self::on_disk(&self.top, self.skip, &path).ok_or(403)?, path };
        // A program may leave out the slash of a folder, and another block may answer for what is in it.
        if self.reach.changes(&place.member(b"", false), b"PUT") { Ok(place) } else { Err(403.into()) }
    }

    fn is_top(&self, place: &Place) -> bool {
        place.on_disk == self.top
    }

    /// Whether it lies on one of the levels that stay as they are.
    fn is_kept(&self, place: &Place) -> bool {
        let below = place.on_disk.strip_prefix(&self.top[..]).unwrap_or_default();
        below.split(|&c| c == b'/').filter(|name| !name.is_empty()).count() <= self.drive.keeps.into()
    }

    /// Something that is there. The folder of the drive itself is not to be changed.
    fn spot(&self, place: &Place) -> Done<(Spot, Metadata)> {
        if self.is_top(place) {
            return Err(403.into());
        }
        let (folder, name) = split(&place.on_disk);
        let found = links::way(folder, self.rule()).and_then(|folder| Spot::new(folder, name)).and_then(|spot| Ok((spot.about()?, spot)));
        match found.map_err(|e| no(&place.on_disk, &e))? {
            (Some(about), _) if place.is_named_as_folder() && about.is_file() => Err(404.into()),
            (Some(about), _) if self.own.holds(&about) => Err(404.into()),
            (Some(about), _) if about.is_dir() && self.own.has_below(&place.on_disk) => Err(403.into()),
            (Some(about), spot) => Ok((spot, about)),
            (None, _) => Err(404.into()),
        }
    }

    /// Something that may not be there yet. Its folder has to be, unless the drive makes it.
    fn goal(&self, place: &Place) -> Done<(Spot, Option<Metadata>)> {
        let (folder, name) = split(&place.on_disk);
        let is_missing = |e: &io::Error| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory);
        let around = match links::way(folder, self.rule()) {
            Err(e) if e.kind() == ErrorKind::NotFound && self.drive.makes_parents => self.make_way(folder),
            around => around,
        };
        let around = around.map_err(|e| if is_missing(&e) { 409.into() } else { no(folder, &e) })?;
        let spot = Spot::new(around, name).map_err(|e| no(&place.on_disk, &e))?;
        let about = spot.about().map_err(|e| no(&place.on_disk, &e))?;
        if about.as_ref().is_some_and(|about| self.own.holds(about) || about.is_dir() && self.own.has_below(&place.on_disk)) {
            return Err(403.into());
        }
        if self.is_sought(place, None) { Err(403.into()) } else { Ok((spot, about)) }
    }

    /// Whether the configuration would read what comes to this place, or something in it if it is a folder with this content.
    fn is_sought(&self, place: &Place, content: Option<&Place>) -> bool {
        let (folder, name) = split(&place.on_disk);
        let Ok(folder) = fs::canonicalize(OsStr::from_bytes(folder)) else { return false };
        let (path, content) = (folder.join(OsStr::from_bytes(name)), content.map(|place| Path::new(OsStr::from_bytes(&place.on_disk))));
        self.sought.iter().any(|pattern| glob::would_find(pattern, &path, content))
    }

    /// Makes all folders that are missing on the way.
    fn make_way(&self, folder: &[u8]) -> io::Result<File> {
        let mut end = self.top.len();
        for name in folder.get(end..).unwrap_or_default().split(|&c| c == b'/').filter(|name| !name.is_empty()) {
            let spot = Spot::new(links::way(&folder[..end], self.rule())?, name)?;
            match spot.make_folder(self.drive.mode) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
                _ => end += 1 + name.len(),
            }
        }
        links::way(folder, self.rule())
    }

    /// Whether the request may go on: what it asks for holds, and nobody else has locked what changes. With each place comes whether all
    /// below it changes too.
    fn judge(&self, old: Option<&Metadata>, changing: &[(&[u8], bool)]) -> Done<()> {
        if !self.wishes.hold(old) {
            return Err(412.into());
        }
        let about = |address: Option<&[u8]>| match address {
            None => old.cloned(),
            Some(address) => self.locate(address).and_then(|place| self.spot(&place)).ok().map(|(_, about)| about),
        };
        let etag = |address: Option<&[u8]>| about(address).filter(Metadata::is_file).map(|about| files::etag(&about).into_bytes());
        let is_known = |address: Option<&[u8]>, token: &[u8]| {
            let other = address.map(|address| self.locate(address).map(|place| place.on_disk));
            match other {
                None => locks().knows(&self.here.on_disk, token, now()),
                Some(place) => place.is_ok_and(|place| locks().knows(&place, token, now())),
            }
        };
        if !self.tokens.holds(etag, is_known) {
            return Err(412.into());
        }
        let (caller, locks, now) = (Caller { user: &self.user, tokens: &self.tokens }, locks(), now());
        let is_free = changing.iter().all(|&(place, is_deep)| locks.allows(place, is_deep, caller, now));
        if is_free { Ok(()) } else { Err(423.into()) }
    }

    /// The same for something that may be new: then its folder changes too.
    fn judge_goal(&self, place: &Place, old: Option<&Metadata>) -> Done<()> {
        let changing = [(&place.on_disk[..], false), (split(&place.on_disk).0, false)];
        self.judge(old, &changing[..if old.is_some() { 1 } else { 2 }])
    }

    /// Looks whether a file may come to this place, and makes one that nobody sees yet.
    pub fn begin(&self, length: Option<u64>) -> Done<Coming> {
        let place = &self.here;
        if place.is_named_as_folder() || self.is_top(place) {
            return Err(405.into());
        }
        let (goal, old) = self.goal(place)?;
        self.judge_goal(place, old.as_ref())?;
        is_replaceable(old.as_ref())?;
        let arrival = Arrival::new(goal).and_then(|arrival| arrival.has_room(length.unwrap_or_default()).map(|()| arrival));
        arrival.map(|arrival| Coming(Some(arrival))).map_err(|e| no(&place.on_disk, &e))
    }

    /// What has gone wrong with the file that the request is about.
    pub fn trouble(&self, e: &io::Error) -> No {
        no(&self.here.on_disk, e)
    }

    /// Puts a file that is here as a whole at its place.
    pub fn finish(&self, mut coming: Coming, changed: Option<SystemTime>) -> Done {
        let failed = |e: io::Error| self.trouble(&e);
        let mut arrival = coming.0.take().ok_or(500)?;
        // A large file takes its time, and nobody else has to wait for that.
        write_out(&arrival, self.drive.mode, changed).map_err(failed)?;
        // From here on nobody else puts something at this place or locks it, so what holds now also holds at the end.
        let one = one();
        let old = arrival.goal.about().map_err(failed)?;
        self.judge_goal(&self.here, old.as_ref())?;
        is_replaceable(old.as_ref())?;
        if let Some(old) = &old {
            if self.drive.mode.is_none() {
                arrival.file.set_permissions(Permissions::from_mode(old.mode() & 0o777)).map_err(failed)?;
            }
            // What programs have said about a file also counts for its new content, and so does what they say right now.
            say_again(&arrival, &said_about(&arrival.goal.folder, Some(arrival.goal.name.as_bytes())));
        }
        arrival.arrive(old.is_some()).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => 409.into(),
            _ => failed(e),
        })?;
        drop(one);
        let mut said = Said::from(if old.is_some() { 204 } else { 201 });
        write_field(b"etag", files::etag(&arrival.file.metadata().map_err(failed)?).as_bytes(), &mut said.head);
        Ok(said)
    }

    pub fn make_folder(&self) -> Done {
        if self.is_top(&self.here) {
            return Err(405.into());
        }
        let (goal, old) = self.goal(&self.here)?;
        if old.is_some() {
            return Err(405.into());
        }
        self.judge_goal(&self.here, None)?;
        goal.make_folder(self.drive.mode).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => 405.into(),
            _ => no(&self.here.on_disk, &e),
        })?;
        Ok(201.into())
    }

    pub fn delete(&self) -> Done {
        let (spot, old) = self.spot(&self.here)?;
        if self.is_kept(&self.here) {
            return Err(403.into());
        }
        if old.is_dir() && self.depth != Depth::All {
            return Err(400.into());
        }
        self.whole(Some(&old))?;
        self.judge(Some(&old), &[(&self.here.on_disk, true), (split(&self.here.on_disk).0, false)])?;
        let mut left = Left::default();
        self.remove(&spot, old.is_dir(), Some(&self.here.path), 0, &mut left);
        locks().moved(&self.here.on_disk);
        if left.0.len() == 1 && left.0[0].0 == self.here.path {
            return Err(left.0[0].1.into());
        }
        Ok(left.or(204))
    }

    /// Deletes a file, or a folder with all that is in it. Links go, and what they lead to stays. Without a path, no other block is asked.
    fn remove(&self, spot: &Spot, is_folder: bool, path: Option<&[u8]>, level: usize, left: &mut Left) {
        let (count, is_asked, path) = (left.0.len(), path.is_some(), path.unwrap_or_default());
        if is_folder {
            let path = [path, if path.ends_with(b"/") { &b""[..] } else { b"/" }].concat();
            let emptied = if level == DEEPEST { Err(io::Error::from_raw_os_error(libc::EMFILE)) } else { spot.open_folder() };
            let emptied = emptied.and_then(|folder| {
                for member in members(&folder)? {
                    let (name, entry) = member?;
                    let is_folder = entry.file_type()?.is_dir();
                    let member = [&path[..], &name, if is_folder { b"/" } else { b"" }].concat();
                    if !is_asked || self.reach.changes(&member, b"DELETE") {
                        self.remove(&Spot::new(folder.try_clone()?, &name)?, is_folder, is_asked.then_some(&member), level + 1, left);
                    } else {
                        left.add(member, 403);
                    }
                }
                Ok(())
            });
            if let Err(e) = emptied {
                left.add(path, no(b"", &e).0);
            }
        }
        // Whoever knows what stays in it knows that the folder stays.
        if left.0.len() == count
            && let Err(e) = spot.remove(is_folder)
            && e.kind() != ErrorKind::NotFound
        {
            left.add(path.to_vec(), no(b"", &e).0);
        }
    }

    /// Whether all below a folder may be changed. Each path is tried with its rest behind the folder.
    fn is_open_below(&self, folder: &File, rest: &[u8], level: usize, is_open: &dyn Fn(&[u8]) -> bool) -> io::Result<bool> {
        if level == DEEPEST {
            return Ok(false);
        }
        for member in members(folder)? {
            let (name, entry) = member?;
            let is_folder = entry.file_type()?.is_dir();
            let rest = [rest, &name, if is_folder { b"/" } else { b"" }].concat();
            if !is_open(&rest) {
                return Ok(false);
            }
            let is_good = !is_folder || {
                let inner = Spot::new(folder.try_clone()?, &name)?.open_folder()?;
                self.is_open_below(&inner, &rest, level + 1, is_open)?
            };
            if !is_good {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Looks whether another block has something against it that a folder goes from here to there, or away if there is no other place.
    fn may_go(&self, folder: &Spot, from: &Place, to: Option<&Place>) -> Done<()> {
        let is_shared = |place: &Place| self.reach.is_shared_below(&place.member(b"", false));
        if !is_shared(from) && !to.is_some_and(is_shared) {
            return Ok(());
        }
        let may = |rest: &[u8]| {
            let goes = self.reach.changes(&from.member(rest, false), b"DELETE");
            goes && to.is_none_or(|to| self.reach.changes(&to.member(rest, false), b"PUT"))
        };
        let is_open = folder.open_folder().and_then(|inner| self.is_open_below(&inner, b"", 0, &may));
        if is_open.map_err(|e| no(&from.on_disk, &e))? { Ok(()) } else { Err(403.into()) }
    }

    /// Nobody knows what a condition says about each path in a folder. So a whole one stays as it is.
    fn whole(&self, about: Option<&Metadata>) -> Done<()> {
        let Some(judged) = self.judged.filter(|_| about.is_some_and(Metadata::is_dir)) else { return Ok(()) };
        let line = "A program cannot copy, move, delete or lock a whole folder here, because a condition judges the path, and a folder holds many of \
                    them. Give the path a block of its own, such as /files/private/* { login ... }";
        Err(No(403, Some(line.to_owned()), Some(judged.at)))
    }

    /// What stands at the place that something goes to. With `replaces` it may be something.
    fn target(&self, there: &Place, replaces: bool) -> Done<(Spot, Option<Metadata>)> {
        let (here, there_too) = (&self.here.on_disk, &there.on_disk);
        // Something cannot go into itself, and what is around it would go first.
        if self.is_top(there) || here == there_too || is_below(there_too, here) || is_below(here, there_too) {
            return Err(403.into());
        }
        let (goal, target) = self.goal(there)?;
        if self.is_sought(there, Some(&self.here)) {
            return Err(403.into());
        }
        if target.is_some() && !replaces {
            return Err(412.into());
        }
        self.whole(target.as_ref())?;
        if target.as_ref().is_some_and(Metadata::is_dir) {
            if self.is_kept(there) {
                return Err(403.into());
            }
            self.may_go(&goal, there, None)?;
        }
        Ok((goal, target))
    }

    /// Gives something the place of what is there, which goes for good. At every moment one of the two is there.
    fn put(&self, new: &Spot, goal: &Spot, target: Option<&Metadata>, is_folder: bool) -> io::Result<()> {
        // A file takes the place of another one in one step.
        let Some(target) = target.filter(|target| is_folder || target.is_dir()) else { return new.go_to(goal, target.is_some()) };
        let aside = goal.beside()?;
        match new.change_places(goal) {
            Ok(()) => new.go_to(&aside, false)?,
            // Some file systems cannot do that, and no folder changes places with one that is in it.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                goal.go_to(&aside, false)?;
                if let Err(e) = new.go_to(goal, false) {
                    aside.go_to(goal, false)?;
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        self.remove(&aside, target.is_dir(), None, 0, &mut Left::default());
        Ok(())
    }

    pub fn move_to(&self, there: &Place, replaces: bool) -> Done {
        let (spot, old) = self.spot(&self.here)?;
        if self.is_kept(&self.here) {
            return Err(403.into());
        }
        if old.is_dir() && self.depth != Depth::All {
            return Err(400.into());
        }
        self.whole(Some(&old))?;
        let (goal, target) = self.target(there, replaces)?;
        let [from, to] = [&self.here, there].map(|place| (&place.on_disk[..], split(&place.on_disk).0));
        let changing = [(from.0, true), (from.1, false), (to.0, true), (to.1, false)];
        self.judge(Some(&old), &changing[..if target.is_some() { 3 } else { 4 }])?;
        if old.is_dir() {
            self.may_go(&spot, &self.here, Some(there))?;
        }
        let mut left = Left::default();
        let moved = match self.put(&spot, &goal, target.as_ref(), old.is_dir()) {
            // It lies on another file system.
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) && (old.is_dir() || old.is_file()) => {
                let copied = self.copy_all(&goal, target.as_ref(), there, &mut left);
                if copied.is_ok() && left.0.is_empty() {
                    self.remove(&spot, old.is_dir(), Some(&self.here.path), 0, &mut left);
                }
                copied
            }
            result => result,
        };
        moved.map_err(|e| self.failed(there, e))?;
        locks().moved(from.0);
        if old.is_dir() || target.as_ref().is_some_and(Metadata::is_dir) {
            locks().moved(to.0);
        }
        Ok(left.or(if target.is_some() { 204 } else { 201 }))
    }

    pub fn copy_to(&self, there: &Place, replaces: bool) -> Done {
        if self.depth == Depth::One {
            return Err(400.into());
        }
        let old = self.source().map_err(|e| no(&self.here.on_disk, &e))?.0;
        self.whole(Some(&old))?;
        let (goal, target) = self.target(there, replaces)?;
        let changing = [(&there.on_disk[..], true), (split(&there.on_disk).0, false)];
        self.judge(Some(&old), &changing[..if target.is_some() { 1 } else { 2 }])?;
        let mut left = Left::default();
        let copied = self.copy_all(&goal, target.as_ref(), there, &mut left);
        copied.map_err(|e| self.failed(there, e))?;
        if old.is_dir() || target.as_ref().is_some_and(Metadata::is_dir) {
            locks().moved(&there.on_disk);
        }
        Ok(left.or(if target.is_some() { 204 } else { 201 }))
    }

    fn failed(&self, there: &Place, e: io::Error) -> No {
        if e.kind() == ErrorKind::AlreadyExists { 412.into() } else { no(&there.on_disk, &e) }
    }

    /// What the request is about, open for reading.
    fn source(&self) -> io::Result<(Metadata, File)> {
        let (place, rule) = (&self.here.on_disk[..], self.rule());
        let file = links::open(place, rule.unwrap_or(Rule { links: Links::Followed, from: b"" }))?;
        let (about, file) = match file {
            (about, Some(file)) => (about, file),
            (about, None) if about.is_dir() => (about, links::folder(place, rule)?),
            _ => return Err(ErrorKind::PermissionDenied.into()),
        };
        let is_closed = self.own.holds(&about) || self.here.is_named_as_folder() && !about.is_dir();
        if is_closed { Err(ErrorKind::NotFound.into()) } else { Ok((about, file)) }
    }

    /// Copies what the request is about.
    fn copy_all(&self, goal: &Spot, target: Option<&Metadata>, there: &Place, left: &mut Left) -> io::Result<()> {
        let (about, source) = self.source()?;
        let is_folder = about.is_dir();
        if !is_folder && !target.is_some_and(Metadata::is_dir) {
            let again = Spot { folder: goal.folder.try_clone()?, name: goal.name.clone() };
            return self.copy_file(&source, &about, again, target.is_some());
        }
        // Nobody sees a folder that is only half full, and what it replaces stays until then.
        let beside = goal.beside()?;
        if !is_folder {
            let again = Spot { folder: beside.folder.try_clone()?, name: beside.name.clone() };
            self.copy_file(&source, &about, again, false)?;
            let result = self.put(&beside, goal, target, false);
            return result.inspect_err(|_| self.remove(&beside, false, None, 0, &mut Left::default()));
        }
        beside.make_folder(self.drive.mode)?;
        let paths = [&self.here, there].map(|place| place.member(b"", false));
        let filled = self.fill(&source, &beside, [&paths[0], &paths[1]], 0, left);
        let result = filled.and_then(|()| self.put(&beside, goal, target, true));
        if result.is_err() {
            self.remove(&beside, true, None, 0, &mut Left::default());
        }
        result
    }

    fn copy_file(&self, mut source: &File, about: &Metadata, goal: Spot, replaces: bool) -> io::Result<()> {
        let mut arrival = Arrival::new(goal)?;
        arrival.has_room(about.size())?;
        io::copy(&mut source, &mut &*arrival.file)?;
        let mode = self.drive.mode.unwrap_or(about.mode() & 0o777);
        say_again(&arrival, &said_about(source, None));
        write_out(&arrival, Some(mode), about.modified().ok())?;
        arrival.arrive(replaces)
    }

    /// Copies all that is in a folder into a new one. The paths are those of both folders.
    fn fill(&self, source: &File, goal: &Spot, paths: [&[u8]; 2], level: usize, left: &mut Left) -> io::Result<()> {
        if level == DEEPEST {
            left.add(paths[1].to_vec(), 507);
            return Ok(());
        }
        let folder = goal.open_folder()?;
        let said = said_about(source, None);
        if !said.is_empty() {
            let _ = say_about(&folder, &said);
        }
        if self.depth == Depth::Zero {
            return Ok(());
        }
        for member in members(source)? {
            let (name, entry) = member?;
            let kind = entry.file_type()?;
            if name.starts_with(OWN) {
                continue;
            }
            let [old, new] = paths.map(|path| [path, &name, if kind.is_dir() { b"/" } else { b"" }].concat());
            // A link could lead anywhere, also back into this folder.
            if !(kind.is_dir() || kind.is_file()) || !self.reach.reads(&old) || !self.reach.changes(&new, b"PUT") {
                left.add(new, 403);
                continue;
            }
            let (from, to) = (Spot::new(source.try_clone()?, &name)?, Spot::new(folder.try_clone()?, &name)?);
            if kind.is_dir() {
                to.make_folder(self.drive.mode)?;
                self.fill(&from.open_folder()?, &to, [&old, &new], level + 1, left)?;
                continue;
            }
            let how = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW;
            let file = links::open_at(Some(source), &name, how)?;
            let about = file.metadata()?;
            if !self.own.holds(&about) {
                self.copy_file(&file, &about, to, false)?;
            }
        }
        Ok(())
    }

    /// Tells about a file, or about a folder and what is in it.
    pub fn list(&self, asked: &Asked) -> Done {
        let failed = |e: io::Error| no(&self.here.on_disk, &e);
        let (about, folder) = self.source().map_err(failed)?;
        if about.is_dir() && self.depth == Depth::All {
            return Err(403.into());
        }
        let mut found = Vec::new();
        let is_long = about.is_dir() && self.depth == Depth::One;
        // Without its slash, the path of the folder does not say who may see what is in it.
        let is_open = || self.reach.is_own(&self.here.member(b"", false)) && self.judged.is_none_or(|judged| judged.is_same_below);
        if is_long && !self.here.is_named_as_folder() && !is_open() {
            return Err(403.into());
        }
        let inside = is_long.then(|| members(&folder)).transpose().map_err(failed)?;
        for member in inside.into_iter().flatten() {
            let (name, entry) = member.map_err(failed)?;
            if route::is_kept_back(&name) {
                continue;
            }
            if found.len() == MOST {
                let place = String::from_utf8_lossy(&self.here.on_disk);
                let line = format!("{place} holds more than {MOST} files, so a drive cannot list it. Divide them among several folders");
                return Err(No(507, Some(line), None));
            }
            let inner = [&self.here.on_disk[..], b"/", &name].concat();
            let about = entry.metadata().and_then(|about| match self.rule() {
                _ if !about.is_symlink() => Ok(about),
                None => fs::metadata(entry.path()),
                Some(rule) => links::open(&inner, rule).map(|(about, _)| about),
            });
            // What cannot be opened is not shown, as in the list for people.
            let is_shown = |about: &Metadata| {
                (about.is_dir() || about.is_file()) && !self.own.holds(about) && self.reach.sees(&self.here.member(&name, about.is_dir()))
            };
            if let Some(about) = about.ok().filter(is_shown) {
                found.push((name, inner, about));
            }
        }
        let mut href = self.href.clone();
        if about.is_dir() && !href.ends_with(b"/") {
            href.push(b'/');
        }
        let mut text = Vec::with_capacity(1024 + 768 * found.len());
        let (now, length) = (now(), href.len());
        let (is_about_own, read) = (asked.is_about_own(), Cell::new(0));
        let mut kind = Vec::new();
        let mut tell = |href: &[u8], place: &[u8], member: Option<&[u8]>, about: &Metadata, text: &mut Vec<u8>| {
            let etag = if about.is_file() { files::etag(about) } else { String::new() };
            let said = if is_about_own { said_about(&folder, member) } else { Vec::new() };
            read.set(read.get() + said.len());
            let own = Properties::read(&said);
            kind.clear();
            if about.is_file() {
                route::write_kind_value(&self.settings, place, "", &mut kind);
            }
            // Only now, because everybody who changes something waits for the locks.
            let locks = locks();
            let entry = Entry {
                href,
                is_folder: about.is_dir(),
                size: about.size(),
                changed: about.mtime(),
                etag: etag.as_bytes(),
                kind: &kind,
                locks: Some((&locks, place, now)),
                own: &own,
            };
            dav::entry(asked, &entry, text);
        };
        dav::start(&mut text);
        tell(&href, &self.here.on_disk, None, &about, &mut text);
        for (name, place, about) in &found {
            href.truncate(length);
            encode(name, &mut href);
            href.extend_from_slice(if about.is_dir() { b"/" } else { b"" });
            tell(&href, place, Some(name), about, &mut text);
            if text.len().max(read.get()) > LONGEST_LIST {
                return Err(507.into());
            }
        }
        dav::end(&mut text);
        Ok(Said { status: 207, text, ..Said::default() })
    }

    /// Keeps what a program says about a file.
    pub fn patch(&self, changes: Vec<Change>) -> Done {
        let one = one();
        let (about, file) = self.source().map_err(|e| no(&self.here.on_disk, &e))?;
        self.judge(Some(&about), &[(&self.here.on_disk, false)])?;
        let (mut own, is_from_windows) = (Properties::read(&said_about(&file, None)), dav::is_from_windows(&changes));
        let mut said = own.change(changes);
        let is_fine = said.iter().all(|(_, status)| *status == 200);
        if is_fine
            && let Err(e) = say_about(&file, &own.write())
            && !is_from_windows
        {
            let status = if e.kind() == ErrorKind::PermissionDenied { 403 } else { 507 };
            said.iter_mut().for_each(|(_, own)| *own = status);
        }
        drop(one);
        let mut text = Vec::new();
        dav::start(&mut text);
        dav::patched(&self.href, &said, &mut text);
        dav::end(&mut text);
        Ok(Said { status: 207, text, ..Said::default() })
    }

    /// Takes a lock, or renews one if there is no wish. A lock on a file that is not there yet makes an empty one.
    pub fn lock(&self, wish: Option<Wish>, seconds: u32) -> Done {
        let (place, caller) = (&self.here.on_disk[..], Caller { user: &self.user, tokens: &self.tokens });
        let tell = |held: &Held, status| {
            let mut said = Said::from(status);
            dav::locked(held, held.left(now()), &mut said.text);
            said
        };
        let Some(wish) = wish else {
            return locks().renew(place, caller, seconds, now()).map(|held| tell(held, 200)).ok_or(412.into());
        };
        if self.depth == Depth::One {
            return Err(400.into());
        }
        let failed = |e: io::Error| no(place, &e);
        let (goal, old) = match self.is_top(&self.here) {
            true => (None, Some(self.source().map_err(failed)?.0)),
            false => self.goal(&self.here).map(|(goal, old)| (Some(goal), old))?,
        };
        if self.depth == Depth::All && old.as_ref().is_some_and(Metadata::is_dir) {
            self.whole(old.as_ref())?;
            // Those who may change files there would have to wait for somebody who may not even see them.
            if self.reach.is_changed_by_others(&self.here.member(b"", false)) {
                return Err(403.into());
            }
        }
        let folder = [(split(place).0, false)];
        let _one = one();
        self.judge(old.as_ref(), if old.is_some() { &[] } else { &folder })?;
        if old.is_none() && !self.drive.takes(b"PUT") {
            return Err(404.into());
        }
        if old.is_none() && self.here.is_named_as_folder() {
            return Err(409.into());
        }
        let held = Held {
            token: dav::token(random().map_err(failed)?),
            user: self.user.clone(),
            path: place.to_vec(),
            href: self.href.clone(),
            is_deep: self.depth == Depth::All,
            is_shared: wish.is_shared,
            owner: wish.owner,
            until: now() + u64::from(seconds),
        };
        let token = held.header();
        let mut said = locks().take(held, now()).map(|held| tell(held, if old.is_some() { 200 } else { 201 })).map_err(Blocked::status)?;
        if let Some(goal) = goal.filter(|_| old.is_none()) {
            let made = make(&goal.folder, &goal.name, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY);
            let made = made.and_then(|file| self.drive.mode.map_or(Ok(()), |mode| file.set_permissions(Permissions::from_mode(mode))));
            if let Err(e) = made {
                locks().leave(place, &self.user, &token);
                return Err(failed(e));
            }
        }
        write_field(b"lock-token", &token, &mut said.head);
        Ok(said)
    }

    pub fn unlock(&self, token: &[u8]) -> Done {
        if locks().leave(&self.here.on_disk, &self.user, token) { Ok(204.into()) } else { Err(409.into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Some file systems do not know files without a name, for example those of other machines.
    #[test]
    fn files_arrive_also_where_they_need_a_name() {
        let folder = std::env::temp_dir().join(format!("jetgate-arrival-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let start = |text: &[u8]| {
            let goal = Spot::new(File::open(&folder).unwrap(), b"a.txt").unwrap();
            let beside = goal.beside().unwrap();
            let file = make(&beside.folder, &beside.name, libc::O_CREAT | libc::O_EXCL | libc::O_RDWR).unwrap();
            io::Write::write_all(&mut &file, text).unwrap();
            Arrival { file: Arc::new(file), beside: Some(beside), goal }
        };
        let settle = |mut arrival: Arrival, mode, changed, replaces| {
            write_out(&arrival, mode, changed)?;
            arrival.arrive(replaces)
        };
        let all = || fs::read_dir(&folder).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();
        settle(start(b"one"), None, None, false).unwrap();
        assert_eq!((all(), fs::read(folder.join("a.txt")).unwrap()), (vec!["a.txt".to_owned()], b"one".to_vec()));
        // Nothing takes the place of a file that nobody has seen before.
        let late = settle(start(b"two"), None, None, false).unwrap_err();
        assert_eq!(
            (late.kind(), all(), fs::read(folder.join("a.txt")).unwrap()),
            (ErrorKind::AlreadyExists, vec!["a.txt".to_owned()], b"one".to_vec())
        );
        settle(start(b"three"), Some(0o600), Some(SystemTime::UNIX_EPOCH), true).unwrap();
        let about = fs::metadata(folder.join("a.txt")).unwrap();
        assert_eq!((all(), about.mode() & 0o777, about.mtime(), about.size()), (vec!["a.txt".to_owned()], 0o600, 0, 5));
        // Whoever goes away in the middle leaves nothing.
        drop(start(b"four"));
        assert_eq!(all(), ["a.txt"]);
        fs::remove_dir_all(&folder).unwrap();
    }
}
