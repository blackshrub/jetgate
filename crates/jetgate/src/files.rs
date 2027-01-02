//! Files as answers. Small ones stay in memory, once for all workers, and the system sends the others by itself.
use crate::{
    clock,
    exchange::{Changes, drive, is_good},
    http::{values, write_count, write_field, write_number, write_status},
    known::Known,
    links::{self, Rule},
    own::Own,
    part::{Part, Shared},
    route,
    runtime::here,
    smaller,
    tags::{self, names, unmarked},
};
use cache::{Budget, Forms, KINDS, Room, Which};
use compress::{Coding, Codings};
use config::model::Links;
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs::{self, Metadata},
    io::{self, ErrorKind, Read, Write},
    ops::Range,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex, PoisonError, Weak},
};

/// A place is looked at again after so many thousandths of a second.
const FRESH: u64 = 1000;
/// Files can change twice under the same time. The clock of a file system stands still for some milliseconds, that of an old one for
/// two seconds. What has changed so many thousandths of a second ago is therefore read again.
const SETTLED: u64 = 2000;
/// Files up to this size stay in memory,
const SMALL: u64 = 256 * 1024;
/// unless all of them together would need more than this, with their smaller forms.
const TOGETHER: u64 = 64 << 20;
/// So many places a worker remembers.
const MANY: usize = 2048;
/// Smaller forms of a file may lie next to it, under its name and one of these endings.
const LYING: [(&str, Coding); 3] = [(".br", Coding::Brotli), (".zst", Coding::Zstd), (".gz", Coding::Gzip)];

/// What lies at a place.
pub enum What {
    File(Rc<File>),
    Folder,
    /// Something is there that cannot be opened, or that is neither a file nor a folder.
    Closed,
    /// The way there leads through a link that may not be followed.
    Link,
    Nothing,
}

pub struct Entry {
    pub what: What,
    /// Smaller forms that lie next to the file, the smallest first.
    lying: Vec<(Coding, Rc<File>)>,
    /// Its path without links, once somebody has asked for it.
    real: OnceCell<Vec<u8>>,
    looked: Cell<u64>,
}

/// Two files that are the same in all of this have the same content, once it is settled.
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

    /// Whether every later change gives another one. The time has to be from before somebody has asked the system about the file.
    fn is_settled(&self, now: u64) -> bool {
        let (seconds, rest) = self.changed;
        now.abs_diff(u64::try_from(seconds * 1000 + rest / 1_000_000).unwrap_or_default()) > SETTLED
    }
}

pub struct File {
    id: Id,
    is_settled: bool,
    pub is_program: bool,
    pub length: u64,
    modified: i64,
    /// The same as a date, and the name of this very content.
    pub date: String,
    etag: String,
    content: Content,
    shared: Arc<Common>,
    /// Its smaller forms as this worker sends them, and how often it did.
    forms: [[OnceCell<Rc<Form>>; 2]; KINDS],
    uses: Cell<u32>,
}

enum Content {
    Held(Rc<Held>),
    Open(Arc<fs::File>),
}

/// What all workers have together of a file: its bytes if it is small, and its smaller forms. Each of them counts for itself who uses
/// it, so that they do not have to wait for each other.
struct Common {
    bytes: Option<(Vec<u8>, Room)>,
    forms: Forms,
    budget: Arc<Budget>,
}

struct Held(Arc<Common>, Own);

impl Shared for Held {
    fn bytes(&self) -> &[u8] {
        self.0.bytes.as_ref().map_or(&[], |(bytes, _)| bytes)
    }

    /// Never the file on the disk: it may be written over while it is sent.
    fn file(&self) -> Option<Arc<fs::File>> {
        self.1.file(self.bytes())
    }
}

/// A smaller form of a file.
struct Form(Arc<Common>, Which, Own);

impl Shared for Form {
    fn bytes(&self) -> &[u8] {
        self.0.forms.bytes(self.1)
    }

    fn file(&self) -> Option<Arc<fs::File>> {
        self.2.file(self.bytes())
    }
}

/// The files that some worker knows.
pub struct Shelf {
    /// Each with whether it was settled when somebody read it.
    known: Mutex<HashMap<Id, (bool, Weak<Common>)>>,
    budget: Arc<Budget>,
}

impl Default for Shelf {
    fn default() -> Self {
        Self { known: Mutex::default(), budget: Budget::new(TOGETHER) }
    }
}

impl Shelf {
    /// What there is of a file. Reads it if it is small, unless another worker has done that since it is settled.
    fn share(&self, id: Id, is_settled: bool, file: &fs::File) -> Arc<Common> {
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let old = known.get(&id).and_then(|(was_settled, shared)| Some((*was_settled, shared.upgrade()?)));
        if let Some((true, shared)) = old {
            return shared;
        }
        let bytes = self.read(id.size, file);
        let shared = match old {
            // Its smaller forms stay.
            Some((_, shared)) if bytes.as_ref().is_some_and(|(bytes, _)| shared.bytes.as_ref().is_some_and(|(old, _)| old == bytes)) => {
                shared
            }
            _ => Arc::new(Common { bytes, forms: Forms::default(), budget: self.budget.clone() }),
        };
        if known.len() > MANY {
            known.retain(|_, (_, shared)| shared.strong_count() > 0);
        }
        known.insert(id, (is_settled, Arc::downgrade(&shared)));
        shared
    }

    /// Nothing if the file is too long, if there is no room for it, or if it is being changed.
    fn read(&self, size: u64, file: &fs::File) -> Option<(Vec<u8>, Room)> {
        let room = if size <= SMALL { self.budget.take(size) } else { None }?;
        let mut bytes = Vec::with_capacity(size as usize + 1);
        file.take(SMALL + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 == size).then_some((bytes, room))
    }
}

/// Two versions of a file may have the same size and have been written in the same second.
pub fn etag(about: &Metadata) -> String {
    let numbers = [about.mtime() as u64, about.mtime_nsec() as u64, about.size()];
    let mut tag = Vec::with_capacity(32);
    for (n, number) in numbers.into_iter().enumerate() {
        tag.push(if n == 0 { b'"' } else { b'-' });
        write_number::<16>(number, &mut tag);
    }
    tag.push(b'"');
    String::from_utf8(tag).unwrap_or_default()
}

impl File {
    fn open(path: &Path) -> io::Result<fs::File> {
        fs::File::options().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path)
    }

    fn new(file: fs::File, shelf: &Shelf) -> io::Result<Self> {
        let now = clock::since_1970();
        let about = file.metadata()?;
        if !about.is_file() {
            return Err(ErrorKind::Unsupported.into());
        }
        let id = Id::of(&about);
        let is_settled = id.is_settled(now);
        let modified = id.modified.0;
        let shared = shelf.share(id, is_settled, &file);
        let is_held = shared.bytes.is_some();
        Ok(Self {
            id,
            is_settled,
            is_program: about.mode() & 0o111 != 0,
            length: id.size,
            modified,
            date: clock::file_date(modified),
            etag: etag(&about),
            content: if is_held { Content::Held(Rc::new(Held(shared.clone(), Own::default()))) } else { Content::Open(Arc::new(file)) },
            shared,
            forms: Default::default(),
            uses: Cell::default(),
        })
    }

    pub fn forms(&self) -> &Forms {
        &self.shared.forms
    }

    /// Its content, if it is small enough to be here.
    pub fn held(&self) -> Option<&[u8]> {
        self.shared.bytes.as_ref().map(|(bytes, _)| &bytes[..])
    }

    pub fn form(&self, which: Which) -> Rc<dyn Shared> {
        self.forms[which.kind][usize::from(which.is_better)]
            .get_or_init(|| Rc::new(Form(self.shared.clone(), which, Own::default())))
            .clone()
    }

    /// Room for a form.
    pub fn room(&self, bytes: u64) -> Option<Room> {
        self.shared.budget.take(bytes)
    }

    /// Whether what was read of it belongs together.
    pub fn is_unchanged(&self) -> bool {
        let Content::Open(file) = &self.content else { return true };
        file.metadata().is_ok_and(|about| Id::of(&about) == self.id)
    }

    /// Has a better form made if this one is sent often.
    fn improve(&self, known: &Known, codings: Codings) {
        known.setup.live.improver.look(Some(&self.uses), codings, (self.forms(), self.length), |which, level| {
            let (shared, id, length) = (Arc::downgrade(&self.shared), self.id, self.length as usize);
            let file = if let Content::Open(file) = &self.content { Some(file.try_clone().ok()?) } else { None };
            Some(Box::new(move || {
                let Some(shared) = shared.upgrade() else { return };
                let read = file.map(|file| {
                    let mut bytes = vec![0; length];
                    let is_whole = file.read_exact_at(&mut bytes, 0).is_ok() && file.metadata().is_ok_and(|about| Id::of(&about) == id);
                    if is_whole { bytes } else { Vec::new() }
                });
                let Some(text) = read.as_ref().or(shared.bytes.as_ref().map(|(bytes, _)| bytes)).filter(|text| !text.is_empty()) else {
                    return;
                };
                smaller::make(&shared.forms, which, level, [&text[..]].into_iter(), |bytes| shared.budget.take(bytes));
            }))
        });
    }

    /// A part of a file that is in memory.
    pub fn part(&self, range: &Range<u64>) -> Option<Part> {
        let Content::Held(held) = &self.content else { return None };
        Some(Part::shared(held.clone(), range.start as usize, range.end as usize))
    }

    /// A file that is not in memory.
    pub fn on_disk(&self) -> io::Result<&Arc<fs::File>> {
        if let Content::Open(file) = &self.content { Ok(file) } else { Err(ErrorKind::NotFound.into()) }
    }
}

/// The file at a place: the one from before if nothing has changed, otherwise a new one.
fn known(path: &[u8], about: &Metadata, opened: Option<fs::File>, old: Option<&Rc<File>>, shelf: &Shelf) -> io::Result<Rc<File>> {
    let id = Id::of(about);
    if let Some(same) = old.filter(|file| file.is_settled && file.id == id) {
        return Ok(same.clone());
    }
    let file = opened.map_or_else(|| File::open(Path::new(OsStr::from_bytes(path))), Ok)?;
    File::new(file, shelf).map(Rc::new)
}

/// The files that the configuration comes from, by their numbers on the disk: another path or a link leads to the same number.
#[derive(Default)]
pub struct Origins {
    read: Arc<[PathBuf]>,
    numbers: HashSet<(u64, u64)>,
}

impl Origins {
    pub fn of(read: &Arc<[PathBuf]>) -> Self {
        // Who changes a link changes what is read as well.
        let about = read.iter().flat_map(|path| [fs::metadata(path), fs::symlink_metadata(path)]);
        Self { read: read.clone(), numbers: about.flatten().map(|about| (about.dev(), about.ino())).collect() }
    }

    pub fn holds(&self, about: &Metadata) -> bool {
        self.numbers.contains(&(about.dev(), about.ino()))
    }

    /// Whether one of them lies somewhere in this folder.
    pub fn has_below(&self, folder: &[u8]) -> bool {
        let Ok(folder) = fs::canonicalize(OsStr::from_bytes(folder)) else { return false };
        let is_below = |path: &PathBuf| {
            let real = path.parent().and_then(|parent| fs::canonicalize(parent).ok());
            real.is_some_and(|parent| parent.starts_with(&folder)) || fs::canonicalize(path).is_ok_and(|path| path.starts_with(&folder))
        };
        self.read.iter().any(is_below)
    }
}

/// What a worker knows about places in the file system. Where links are not followed or the folder is a drive, the key says it behind
/// the path.
#[derive(Default)]
pub struct Files(RefCell<HashMap<Vec<u8>, Rc<Entry>>>, RefCell<(u64, Origins)>);

impl Files {
    pub fn look(&self, path: &[u8], rule: Option<Rule>, is_drive: bool, shelf: &Shelf, read: &Arc<[PathBuf]>) -> Rc<Entry> {
        if rule.is_none() && !is_drive {
            return self.look_as(path, path, None, false, shelf, read);
        }
        let (links, from) = rule.map_or((Links::Followed, &b""[..]), |rule| (rule.links, rule.from));
        self.look_as(&[path, &[0, links as u8, u8::from(is_drive)], from].concat(), path, rule, is_drive, shelf, read)
    }

    fn look_as(&self, key: &[u8], path: &[u8], rule: Option<Rule>, is_drive: bool, shelf: &Shelf, read: &Arc<[PathBuf]>) -> Rc<Entry> {
        let now = here().now();
        let old = self.0.borrow().get(key).cloned();
        match old {
            // Whoever has just written a file to a drive wants to read it.
            Some(entry) if now < entry.looked.get() + FRESH && !is_drive => entry,
            old => self.look_again((key, path), rule, old, now, shelf, read),
        }
    }

    fn look_again(
        &self,
        (key, path): (&[u8], &[u8]),
        rule: Option<Rule>,
        old: Option<Rc<Entry>>,
        now: u64,
        shelf: &Shelf,
        read: &Arc<[PathBuf]>,
    ) -> Rc<Entry> {
        let find = |path: &[u8]| {
            let found = match rule {
                None => fs::metadata(OsStr::from_bytes(path)).map(|about| (about, None)),
                Some(rule) => links::open(path, rule),
            }?;
            if self.is_own(&found.0, now, read) { Err(io::Error::from(ErrorKind::NotFound)) } else { Ok(found) }
        };
        let old = old.as_deref();
        let what = match find(path) {
            Ok((about, _)) if about.is_dir() => What::Folder,
            Ok((about, file)) if about.is_file() => {
                let old = old.and_then(|entry| if let What::File(file) = &entry.what { Some(file) } else { None });
                known(path, &about, file, old, shelf).map_or(What::Closed, What::File)
            }
            Ok(_) => What::Closed,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => What::Closed,
            Err(e) if rule.is_some() && e.raw_os_error() == Some(links::REFUSED) => What::Link,
            Err(_) => What::Nothing,
        };
        let mut lying = Vec::new();
        if let What::File(file) = &what {
            for (end, coding) in LYING {
                let path = [path, end.as_bytes()].concat();
                // One that is older than the file was made from something else.
                let Ok((about, opened)) = find(&path) else { continue };
                if about.is_file() && about.size() < file.length && Id::of(&about).modified >= file.id.modified {
                    let old = old.and_then(|entry| entry.lying.iter().find(|(other, _)| *other == coding).map(|(_, file)| file));
                    lying.extend(known(&path, &about, opened, old, shelf).ok().map(|file| (coding, file)));
                }
            }
            lying.sort_by_key(|(_, file)| file.length);
        }
        let entry = Rc::new(Entry { what, lying, real: OnceCell::new(), looked: Cell::new(now) });
        let mut places = self.0.borrow_mut();
        if places.len() >= MANY {
            places.retain(|_, entry| now < entry.looked.get() + FRESH);
            if places.len() > MANY / 2 {
                places.clear();
            }
        }
        places.insert(key.to_vec(), entry.clone());
        entry
    }

    /// Whether the configuration comes from this file. Their numbers are looked up once in a while, and for a file that has just changed:
    /// it may have taken the place of one of them.
    fn is_own(&self, about: &Metadata, now: u64, read: &Arc<[PathBuf]>) -> bool {
        let (looked, own) = &mut *self.1.borrow_mut();
        if now >= *looked + FRESH || !Arc::ptr_eq(&own.read, read) || about.is_file() && !Id::of(about).is_settled(clock::since_1970()) {
            (*looked, *own) = (now, Origins::of(read));
        }
        own.holds(about)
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

    /// Where this place really is, once all links in its path are followed.
    pub fn real(&self, path: &[u8]) -> &Vec<u8> {
        let find = || fs::canonicalize(OsStr::from_bytes(path)).map_or_else(|_| path.to_vec(), |path| path.into_os_string().into_vec());
        self.real.get_or_init(find)
    }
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

/// What there is, to compare it with what a visitor has or wants.
pub struct Offer<'a> {
    pub etag: Option<&'a [u8]>,
    /// When it was changed, as its head says it and in seconds since 1970.
    pub changed: Option<(&'a [u8], i64)>,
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
    let matches = |name: &'static [u8], weak| {
        let mut lists = known.header(name).peekable();
        lists.peek()?;
        Some(lists.any(|list| names(&unmarked(list), offer.etag, weak)))
    };
    // An entity tag takes precedence over the corresponding date (RFC 9110, section 13.2.2).
    let modified_since = |name: &'static [u8]| Some(changed? > date(known.single_header(name)?)?);
    if !matches(b"if-match", false).unwrap_or_else(|| modified_since(b"if-unmodified-since") != Some(true)) {
        return Err(412);
    }
    let reads = matches!(known.method(), b"GET" | b"HEAD");
    if matches(b"if-none-match", true).unwrap_or_else(|| reads && modified_since(b"if-modified-since") == Some(false)) {
        return if reads { Ok((304, 0..0)) } else { Err(412) };
    }
    let Some(length) = offer.length else { return Ok((200, all)) };
    let asked = known.single_header(b"range").filter(|_| known.method() == b"GET");
    // If-Range takes one strong entity tag or an exact date, never a list or a wildcard.
    let fits = || {
        let mut fields = known.header(b"if-range");
        let Some(which) = fields.next() else { return true };
        fields.next().is_none()
            && if which.starts_with(b"\"") { offer.etag == Some(which) } else { changed.is_some() && date(which) == changed }
    };
    match asked.and_then(|asked| range(asked, length)).filter(|_| fits()) {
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
    pub what: Sent,
    pub range: Range<u64>,
    /// What changes in it on the way.
    pub changes: Option<Box<Changes>>,
}

pub enum Sent {
    /// The file, or one that lies next to it.
    File(Rc<File>),
    /// A smaller form that is in memory.
    Form(Rc<dyn Shared>),
    /// All of it in a smaller form that has to be made first, or with other texts in it.
    Made(Rc<File>, Codings),
}

/// Finds out what is sent, and writes the head of the answer up to the lines that are the same for all. Or returns the error, for which
/// there may be a line in `known.extra`.
pub fn choose(known: &mut Known, entry: &Entry, head: &mut Vec<u8>) -> Result<Choice, u16> {
    let plain = entry.file().ok_or(404u16)?;
    if !known.is_page && !matches!(known.method(), b"GET" | b"HEAD") {
        drive::tell_methods(known);
        return Err(405);
    }
    let (settings, ready) = (&known.area.settings, known.setup.ready(known.area));
    let kind = route::kind_of(settings, known.path());
    let changes = Changes::of_text(known, kind.as_bytes(), false).filter(|_| plain.length > 0);
    let is_changed = changes.is_some();
    let lying = if settings.compress.ready_made && !is_changed { &entry.lying[..] } else { &[] };
    let own = ready.smaller.as_ref().filter(|own| own.fits_file(kind, plain.length));
    let offered = lying.iter().fold(own.map_or(Codings::NONE, |own| own.offered), |all, (coding, _)| all.with(*coding));
    let describe = |known: &Known, file: &File, status: u16, made: bool, head: &mut Vec<u8>| {
        let led_with = known.rare.led_with.as_deref().filter(|_| is_good(status)).unwrap_or_default();
        let is_free = |name: &[u8]| values(led_with, name).next().is_none();
        if status != 304 && is_free(b"content-type") {
            route::write_kind(known, status, "", head);
        }
        if known.page_status.is_none() && !is_changed {
            let keep = |name: &[u8], value: &[u8]| is_free(name) && !ready.dropped_for_own.takes(name, value, true);
            if keep(b"last-modified", file.date.as_bytes()) {
                write_field(b"last-modified", file.date.as_bytes(), head);
            }
            let etag = file.etag.as_bytes();
            let marked = if status == 304 { Some(tags::held(known, etag, made)) } else { if made { tags::marked(etag) } else { None } };
            let tag = marked.as_deref().unwrap_or(etag);
            if keep(b"etag", tag) {
                write_field(b"etag", tag, head);
            }
            if !made && keep(b"accept-ranges", b"bytes") {
                head.extend_from_slice(b"accept-ranges: bytes\r\n");
            }
        }
        if !offered.is_empty() && !ready.tells_vary[usize::from(is_good(status))] {
            head.extend_from_slice(b"vary: accept-encoding\r\n");
        }
    };
    // A header can choose the original file by its type, date or size, even if a compressed copy is ready.
    // A 304 leaves out the type and length even when compression is off.
    if ready.policy_reads_answer && (!offered.is_empty() || !known.is_plain()) {
        known.status = known.page_status.unwrap_or(200);
        let mut lines = Vec::new();
        describe(known, plain, known.status, false, &mut lines);
        if !is_changed {
            write_count(b"content-length", plain.length, &mut lines);
        }
        crate::exchange::site_lines(known, is_good(known.status), true, false, &mut lines);
        known.answer_lines = lines;
    }
    let codings = if offered.is_empty() || smaller::keep_body(known, 200) {
        Codings::NONE
    } else {
        compress::wanted(known.header(b"accept-encoding"), offered)
    };
    let lies = lying.iter().find(|(coding, _)| codings.has(*coding));
    let file = lies.map_or(plain, |(_, file)| file);

    let (mut status, mut all) = (known.page_status.unwrap_or(200), 0..file.length);
    // Nobody can have a changed one already, because it has no name.
    if status == 200 && !is_changed {
        let changed = Some((file.date.as_bytes(), file.modified));
        (status, all) = wanted(known, &Offer { etag: Some(file.etag.as_bytes()), changed, length: Some(file.length) })?;
    }

    // What this server has made of the file, or will make of it.
    let own = own.filter(|_| lies.is_none() && !codings.is_empty() && status != 206);
    let form = own.filter(|_| !is_changed).and_then(|_| smaller::smallest(plain.forms(), codings)).map(|which| (which, plain.form(which)));
    let is_as_it_is = form.as_ref().is_some_and(|(_, bytes)| bytes.bytes().is_empty());
    let own = own.filter(|_| !is_as_it_is);
    let (mut length, mut coding, mut what) = (Some(all.end - all.start), lies.map(|(coding, _)| *coding), Sent::File(file.clone()));
    match (own, form) {
        (Some(_), _) if status == 304 => {}
        (Some(_), Some((which, bytes))) => {
            if !which.is_better {
                plain.improve(known, codings);
            }
            let size = bytes.bytes().len() as u64;
            (length, coding, all, what) = (Some(size), Some(Coding::ALL[which.kind]), 0..size, Sent::Form(bytes));
        }
        (Some(_), None) if known.is_head() => (length, coding) = (None, codings.quickest()),
        (Some(_), None) => (length, what) = (None, Sent::Made(plain.clone(), codings)),
        (None, _) if is_changed => (length, what) = (None, Sent::Made(plain.clone(), Codings::NONE)),
        (None, _) => {}
    }

    write_status(status, head);
    describe(known, file, status, own.is_some(), head);
    if status != 304 {
        if let Some(length) = length {
            write_count(b"content-length", length, head);
        }
        if let Some(coding) = coding {
            write_field(b"content-encoding", coding.name().as_bytes(), head);
        }
    }
    if status == 206 {
        let _ = write!(head, "content-range: bytes {}-{}/{}\r\n", all.start, all.end - 1, file.length);
    }
    Ok(Choice { status, what, range: all, changes })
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

    /// The system stamps a file with a time that stands still for some milliseconds, and gives a new file the number of one that is gone.
    #[test]
    fn a_file_that_has_just_changed_is_read_again() {
        let folder = std::env::temp_dir().join(format!("jetgate-files-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (path, other, shelf) = (folder.join("a"), folder.join("b"), Shelf::default());
        let mut old = None;
        let mut wrong = [0; 3];
        for round in 1000..4000 {
            let text = round.to_string();
            match round % 3 {
                0 => fs::write(&path, &text).unwrap(),
                1 => {
                    fs::remove_file(&path).unwrap_or_default();
                    fs::write(&path, &text).unwrap();
                }
                _ => {
                    fs::write(&other, &text).unwrap();
                    fs::rename(&other, &path).unwrap();
                }
            }
            let file = known(path.as_os_str().as_bytes(), &fs::metadata(&path).unwrap(), None, old.as_ref(), &shelf).unwrap();
            wrong[round % 3] += usize::from(file.held() != Some(text.as_bytes()));
            old = Some(file);
        }
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(wrong, [0; 3], "old content: written over, made anew, put in its place");
    }
}
