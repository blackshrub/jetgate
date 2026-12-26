//! Files as answers. Small ones stay in memory, once for all workers, and the system sends the others by itself.
use crate::{
    clock,
    http::{reason, values, write_field},
    known::Known,
    part::Part,
    route,
    runtime::here,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    ffi::OsStr,
    fs::{self, Metadata},
    io::{self, ErrorKind, Read, Write},
    ops::Range,
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::Path,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

/// A place is looked at again after so many thousandths of a second.
const FRESH: u64 = 1000;
/// Files up to this size stay in memory,
const SMALL: u64 = 256 * 1024;
/// unless all of them together would need more than this.
const TOGETHER: usize = 64 << 20;
/// So many places a worker remembers.
const MANY: usize = 2048;
/// Smaller forms of a file may lie next to it, under its name and one of these endings.
const FORMS: [(&str, &str); 3] = [(".br", "br"), (".zst", "zstd"), (".gz", "gzip")];

/// What lies at a place.
pub enum What {
    File(Rc<File>),
    Folder,
    /// Something is there that cannot be opened, or that is neither a file nor a folder.
    Closed,
    Nothing,
}

pub struct Entry {
    pub what: What,
    /// Smaller forms of the file, the smallest first.
    forms: Vec<(&'static str, Rc<File>)>,
    looked: Cell<u64>,
}

/// Two files that are the same in all of this have the same content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Id {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Id {
    fn of(about: &Metadata) -> Self {
        Self {
            device: about.dev(),
            inode: about.ino(),
            size: about.size(),
            modified: (about.mtime(), about.mtime_nsec()),
            changed: (about.ctime(), about.ctime_nsec()),
        }
    }
}

pub struct File {
    id: Id,
    pub is_program: bool,
    pub length: u64,
    modified: u64,
    /// The same as a date, and the name of this very content.
    date: String,
    etag: String,
    content: Content,
}

enum Content {
    Held(Rc<Held>),
    Open(fs::File),
}

/// The bytes of a small file. All workers have the same, and each counts for itself who uses it, so that they do not have to wait for
/// each other.
struct Held(Arc<Bytes>);

struct Bytes {
    bytes: Vec<u8>,
    all: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        self.all.fetch_sub(self.bytes.len(), Relaxed);
    }
}

/// The small files that some worker has in memory.
#[derive(Default)]
pub struct Shelf {
    held: Mutex<HashMap<Id, Weak<Bytes>>>,
    all: Arc<AtomicUsize>,
}

impl Shelf {
    /// Reads a small file, or finds what another worker has read. Nothing if there is no room for it, or if it is being changed.
    fn hold(&self, id: Id, file: &fs::File) -> Option<Held> {
        if id.size > SMALL {
            return None;
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bytes) = held.get(&id).and_then(Weak::upgrade) {
            return Some(Held(bytes));
        }
        let size = id.size as usize;
        if self.all.load(Relaxed) + size > TOGETHER {
            return None;
        }
        let mut bytes = Vec::with_capacity(size + 1);
        file.take(SMALL + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() != size {
            return None;
        }
        self.all.fetch_add(size, Relaxed);
        let bytes = Arc::new(Bytes { bytes, all: self.all.clone() });
        if held.len() > MANY {
            held.retain(|_, bytes| bytes.strong_count() > 0);
        }
        held.insert(id, Arc::downgrade(&bytes));
        Some(Held(bytes))
    }
}

impl File {
    fn open(path: &Path, shelf: &Shelf) -> io::Result<Self> {
        let file = fs::File::options().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path)?;
        let about = file.metadata()?;
        if !about.is_file() {
            return Err(ErrorKind::Unsupported.into());
        }
        let id = Id::of(&about);
        let modified = u64::try_from(id.modified.0).unwrap_or(0);
        Ok(Self {
            id,
            is_program: about.mode() & 0o111 != 0,
            length: id.size,
            modified,
            date: clock::date(modified),
            etag: format!("\"{modified:x}-{:x}\"", id.size),
            content: shelf.hold(id, &file).map_or_else(|| Content::Open(file), |held| Content::Held(Rc::new(held))),
        })
    }

    /// A part of a file that is in memory.
    pub fn part(&self, range: &Range<u64>) -> Option<Part> {
        let Content::Held(held) = &self.content else { return None };
        Some(Part::shared(held.clone(), range.start as usize, range.end as usize))
    }

    /// A file that is not in memory.
    pub fn descriptor(&self) -> RawFd {
        if let Content::Open(file) = &self.content { file.as_raw_fd() } else { -1 }
    }
}

/// What a worker knows about places in the file system.
#[derive(Default)]
pub struct Files(RefCell<HashMap<Vec<u8>, Rc<Entry>>>);

impl Files {
    pub fn look(&self, path: &[u8], shelf: &Shelf) -> Rc<Entry> {
        let now = here().now();
        let old = self.0.borrow().get(path).cloned();
        match old {
            Some(entry) if now < entry.looked.get() + FRESH => entry,
            old => self.look_again(path, old, now, shelf),
        }
    }

    fn look_again(&self, path: &[u8], old: Option<Rc<Entry>>, now: u64, shelf: &Shelf) -> Rc<Entry> {
        let known = |name: &Path, about: &Metadata, old: Option<&Rc<File>>| {
            let id = Id::of(about);
            let same = old.filter(|file| file.id == id).cloned();
            same.map_or_else(|| File::open(name, shelf).map(Rc::new), Ok)
        };
        let name = Path::new(OsStr::from_bytes(path));
        let old = old.as_deref();
        let what = match fs::metadata(name) {
            Ok(about) if about.is_dir() => What::Folder,
            Ok(about) if about.is_file() => {
                let old = old.and_then(|entry| if let What::File(file) = &entry.what { Some(file) } else { None });
                known(name, &about, old).map_or(What::Closed, What::File)
            }
            Ok(_) => What::Closed,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => What::Closed,
            Err(_) => What::Nothing,
        };
        let mut forms = Vec::new();
        if let What::File(file) = &what {
            for (end, encoding) in FORMS {
                let path = [path, end.as_bytes()].concat();
                let name = Path::new(OsStr::from_bytes(&path));
                // One that is older than the file was made from something else.
                let Ok(about) = fs::metadata(name) else { continue };
                if about.is_file() && about.size() < file.length && Id::of(&about).modified >= file.id.modified {
                    let old = old.and_then(|entry| entry.forms.iter().find(|(name, _)| *name == encoding).map(|(_, file)| file));
                    forms.extend(known(name, &about, old).ok().map(|file| (encoding, file)));
                }
            }
            forms.sort_by_key(|(_, file)| file.length);
        }
        let entry = Rc::new(Entry { what, forms, looked: Cell::new(now) });
        let mut places = self.0.borrow_mut();
        if places.len() >= MANY {
            places.retain(|_, entry| now < entry.looked.get() + FRESH);
            if places.len() > MANY / 2 {
                places.clear();
            }
        }
        places.insert(path.to_vec(), entry.clone());
        entry
    }

    /// Forgets the places that nobody has asked for lately, with the memory and the open files that belong to them.
    pub fn tidy(&self, now: u64) -> bool {
        let mut places = self.0.borrow_mut();
        places.retain(|_, entry| now < entry.looked.get() + 60 * FRESH);
        places.is_empty()
    }
}

impl Entry {
    pub fn file(&self) -> Option<&Rc<File>> {
        if let What::File(file) = &self.what { Some(file) } else { None }
    }

    pub fn is_folder(&self) -> bool {
        matches!(self.what, What::Folder)
    }
}

/// Whether a list such as `gzip, br;q=0.8` has this name. A quality of zero means no.
pub fn accepts(list: &[u8], name: &str) -> bool {
    list.split(|&c| c == b',').any(|item| {
        let mut parts = item.split(|&c| c == b';').map(<[u8]>::trim_ascii);
        let is_it = parts.next().is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()));
        is_it && !parts.any(|p| p.strip_prefix(b"q=").is_some_and(|q| q.iter().all(|c| matches!(c, b'0' | b'.'))))
    })
}

/// The part that is asked for. Nothing means the whole, and also what cannot be read, or several parts at once. An error means that
/// the file is not that long.
fn range(text: &[u8], length: u64) -> Option<Result<Range<u64>, ()>> {
    let (unit, text) = text.split_at_checked(6)?;
    let (from, to) = std::str::from_utf8(text).ok().filter(|_| unit.eq_ignore_ascii_case(b"bytes="))?.trim().split_once('-')?;
    let number = |text: &str| text.bytes().all(|c| c.is_ascii_digit()).then(|| text.parse::<u64>().ok()).flatten();
    if from.is_empty() {
        let last = number(to)?.min(length);
        return Some(if last == 0 { Err(()) } else { Ok(length - last..length) });
    }
    let from = number(from)?;
    let end = if to.is_empty() { length } else { number(to).filter(|&to| to >= from)?.saturating_add(1).min(length) };
    Some(if from >= length { Err(()) } else { Ok(from..end) })
}

/// Whether the visitor names this very content.
fn names(list: &[u8], own: Option<&[u8]>, weak_too: bool) -> bool {
    // A tag may be marked as weak, by whoever made it or by somebody in between. That makes no difference for a copy.
    let bare = |tag| if weak_too { <[u8]>::strip_prefix(tag, b"W/").unwrap_or(tag) } else { tag };
    let own = own.map(bare).filter(|own| !own.starts_with(b"W/"));
    list.split(|&c| c == b',').map(<[u8]>::trim_ascii).any(|tag| tag == b"*" || Some(bare(tag)) == own)
}

/// What there is, to compare it with what a visitor has or wants.
pub struct Offer<'a> {
    pub etag: Option<&'a [u8]>,
    /// When it was changed, as its head says it and in seconds since 1970.
    pub changed: Option<(&'a [u8], u64)>,
    /// Nothing if nobody knows it yet.
    pub length: Option<u64>,
}

/// Finds out whether a visitor has the content already, and which bytes of it are wanted. The status says the same. Or returns the
/// error, for which there may be a line in `known.extra`.
pub fn wanted(known: &mut Known, offer: &Offer) -> Result<(u16, Range<u64>), u16> {
    let all = 0..offer.length.unwrap_or(u64::MAX);
    if known.is_plain() {
        return Ok((200, all));
    }
    let changed = offer.changed.map(|(_, when)| when);
    let date = |text: &[u8]| if offer.changed.is_some_and(|(own, _)| own == text) { changed } else { clock::read_date(text) };
    let first = |name: &'static [u8]| known.header(name).next();
    let is_another = first(b"if-match").is_some() && !known.header(b"if-match").any(|list| names(list, offer.etag, false));
    let is_newer = first(b"if-unmodified-since").and_then(date).is_some_and(|since| changed.is_some_and(|changed| since < changed));
    if is_another || is_newer {
        return Err(412);
    }
    let is_known = if first(b"if-none-match").is_some() {
        known.header(b"if-none-match").any(|list| names(list, offer.etag, true))
    } else {
        changed.is_some() && first(b"if-modified-since").and_then(date) == changed
    };
    if is_known {
        return Ok((304, 0..0));
    }
    let asked = first(b"range").filter(|_| known.method() == b"GET");
    // Whoever has a part of another content gets the whole.
    let fits = first(b"if-range").is_none_or(|which| names(which, offer.etag, false) || changed.is_some() && date(which) == changed);
    let Some(length) = offer.length else { return Ok((200, all)) };
    match asked.and_then(|asked| range(asked, length)).filter(|_| fits) {
        Some(Ok(part)) => Ok((206, part)),
        Some(Err(())) => {
            write_field(b"content-range", format!("bytes */{length}").as_bytes(), &mut known.extra);
            Err(416)
        }
        None => Ok((200, all)),
    }
}

/// What is sent of a file.
pub struct Choice {
    pub status: u16,
    pub file: Rc<File>,
    pub range: Range<u64>,
}

/// Finds out what is sent, and writes the head of the answer up to the lines that are the same for all. Or returns the error, for which
/// there may be a line in `known.extra`.
pub fn choose(known: &mut Known, entry: &Entry, head: &mut Vec<u8>) -> Result<Choice, u16> {
    let plain = entry.file().ok_or(404u16)?;
    if !known.is_page && !matches!(known.method(), b"GET" | b"HEAD") {
        write_field(b"allow", b"GET, HEAD", &mut known.extra);
        return Err(405);
    }
    let settings = &known.area.settings;
    let forms = if settings.compress.ready_made { &entry.forms[..] } else { &[] };
    let accepted = |encoding: &str| known.header(b"accept-encoding").any(|list| accepts(list, encoding));
    let (encoding, file) = forms.iter().find(|(encoding, _)| accepted(encoding)).map_or(("", plain), |(encoding, file)| (*encoding, file));

    let (mut status, mut all) = (known.page_status.unwrap_or(200), 0..file.length);
    if status == 200 {
        let changed = Some((file.date.as_bytes(), file.modified));
        (status, all) = wanted(known, &Offer { etag: Some(file.etag.as_bytes()), changed, length: Some(file.length) })?;
    }

    let _ = write!(head, "HTTP/1.1 {status} {}\r\n", reason(status));
    let dropped = &known.setup.ready(known.area).dropped;
    let is_free = |name: &[u8]| !dropped.has(name) && (known.extra.is_empty() || values(&known.extra, name).next().is_none());
    if status != 304 {
        if is_free(b"content-type") {
            route::write_kind(settings, known.path(), "", head);
        }
        let _ = write!(head, "content-length: {}\r\n", all.end - all.start);
        if !encoding.is_empty() {
            write_field(b"content-encoding", encoding.as_bytes(), head);
        }
    }
    if status == 206 {
        let _ = write!(head, "content-range: bytes {}-{}/{}\r\n", all.start, all.end - 1, file.length);
    }
    if known.page_status.is_none() {
        for (name, value) in [(&b"last-modified"[..], &file.date), (b"etag", &file.etag)] {
            if is_free(name) {
                write_field(name, value.as_bytes(), head);
            }
        }
        head.extend_from_slice(b"accept-ranges: bytes\r\n");
    }
    if !forms.is_empty() {
        head.extend_from_slice(b"vary: accept-encoding\r\n");
    }
    Ok(Choice { status, file: file.clone(), range: all })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ranges() {
        for (text, expected) in [
            ("bytes=0-4", Some(Ok(0..5))),
            ("Bytes=3-", Some(Ok(3..10))),
            ("bytes=-3", Some(Ok(7..10))),
            ("bytes=-30", Some(Ok(0..10))),
            ("bytes=8-100", Some(Ok(8..10))),
            ("bytes=10-", Some(Err(()))),
            ("bytes=-0", Some(Err(()))),
            ("bytes=5-4", None),
            ("bytes=0-1,3-4", None),
            ("bytes=+1-2", None),
            ("bytes=", None),
            ("lines=1-2", None),
            ("bytes=99999999999999999999999-", None),
        ] {
            assert_eq!(range(text.as_bytes(), 10), expected, "{text}");
        }
        assert_eq!(range(b"bytes=0-", 0), Some(Err(())), "an empty file has no part");
    }

    #[test]
    fn compares_tags() {
        for (list, own, copy, same) in [
            ("\"a\"", "\"a\"", true, true),
            ("\"b\", W/\"a\"", "\"a\"", true, false),
            ("\"a\"", "W/\"a\"", true, false),
            ("W/\"a\"", "W/\"a\"", true, false),
            ("\"b\"", "\"a\"", false, false),
            ("*", "\"a\"", true, true),
        ] {
            let is = |weak_too| names(list.as_bytes(), Some(own.as_bytes()), weak_too);
            assert_eq!((is(true), is(false)), (copy, same), "{list} and {own}");
        }
        assert!(!names(b"\"a\"", None, true));
        assert!(names(b"*", None, true), "there is something, whatever its name is");
    }

    #[test]
    fn reads_what_is_accepted() {
        for (list, is) in
            [("br, gzip", true), ("gzip;q=0.5", false), ("BR;q=0.1", true), ("br;q=0", false), ("br;q=0.0", false), ("", false)]
        {
            assert_eq!(accepts(list.as_bytes(), "br"), is, "{list}");
        }
    }
}
