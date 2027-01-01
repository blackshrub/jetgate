//! The cache goes along when another server takes the place of this one, and waits in a file while none runs. So does what the rules of the
//! firewall remember.
//!
//! The new server makes a way for the pages and gives the other end to the one before. That one sends them, first those that were asked for
//! last. As long as it may have to go on it keeps all of them, and sends no more than fits into the memory twice. After that, each page
//! leaves it. Whatever is taken out of a cache in the meantime stays out of it. The new one says a word when something is taken out there: if
//! it falls over, the pages of the one before may be among that.
//!
//! What goes this way and what stands in the file are records. The first byte says what follows:
//!
//! | Byte | What follows                                                      |
//! | ---- | ----------------------------------------------------------------- |
//! | `S`  | the name of a store, and the first of them has the number 0       |
//! | `C`  | a collection of the firewall                                      |
//! | `P`  | the number of a store, and a page out of it                       |
//! | `G`  | what was taken out: a store, whether it is a beginning, and a key |
//! | `L`  | a lock on a file of a drive, only in the file and behind the pages |
//! | `A`  | nothing, because this was all for now                             |
use super::apps;
use crate::{
    clock,
    depot::{self, Before},
    drive, faults,
    handover::Line,
    later,
    list::short,
    mates::Mates,
    memory, rights, say,
    server::Shared,
    setup::{Live, remembered},
    spool,
};
use cache::{
    Arrived, Leaving, News, PageId, Store,
    carry::{Fields, push, push_text, read_fields, write_fields},
};
use config::report::count;
use firewall::{
    memory::{Collection, Kept as Value, Memory, Variable},
    vars::Var,
};
use std::{
    collections::HashSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufReader, BufWriter, ErrorKind, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Whoever changes the records has to ask with another number, because the server before sends them as it knows them. So does whoever changes
/// what a key says: version 1.0.0 could keep a page under the key of others. The files on the disk have such a number too, see `disk`.
pub(super) const FORMAT: &str = "3";
/// The file begins with this.
const START: &[u8] = b"jetgate pages 3\n";
/// A new server waits no longer than this for the pages, however many there are. The rest comes while it serves.
pub(super) const PATIENCE: Duration = Duration::from_secs(2);
/// If the new server takes nothing for so long, it needs no more.
const SILENCE: Duration = Duration::from_secs(10);
/// So long a server that has let go still says what is taken out. Whatever could do that there is over by then.
const LAST: Duration = Duration::from_secs(60);
/// So long a server waits for the disk before it sends the first page.
const NOTING: Duration = Duration::from_secs(5);
/// The file takes no longer than this, because whoever ends a server does not wait for ever.
const WRITING: Duration = Duration::from_secs(3);
/// After so many keys and beginnings that were taken out, no more pages from before are taken in.
const MOST_KEYS: usize = 100_000;
const MOST_BEGINNINGS: usize = 1_000;
const PIECE: usize = 64 * 1024;

/// What goes along.
struct All {
    stores: Vec<(String, Store)>,
    /// None if no rule remembers anything.
    remembered: Option<&'static Memory>,
    has_drives: bool,
}

impl All {
    /// None: there is nothing that could go along.
    fn of(live: &Live) -> Option<Self> {
        let names = live.config.caches.iter().map(|cache| cache.name.clone());
        let (stores, remembered): (Vec<_>, _) = (names.zip(live.stores.iter().cloned()).collect(), remembered());
        let has_drives = live.config.sites.iter().flat_map(|site| site.areas()).any(|area| area.settings.drive.is_some());
        (!stores.is_empty() || remembered.is_some() || has_drives).then_some(Self { stores, remembered, has_drives })
    }

    fn is_empty(&self) -> bool {
        let has_no_pages = self.stores.iter().all(|(_, store)| store.numbers().pages == 0);
        has_no_pages && self.remembered.is_none_or(Memory::is_empty) && !(self.has_drives && drive::has_locks())
    }

    /// All pages, the one that was asked for last at the end.
    fn list(&self) -> Vec<(usize, PageId)> {
        let of = |(number, (_, store)): (usize, &(_, Store))| store.list().into_iter().map(move |(used, id)| (used, number, id));
        let mut all: Vec<_> = self.stores.iter().enumerate().flat_map(of).collect();
        all.sort_unstable_by_key(|(used, ..)| *used);
        all.into_iter().map(|(_, number, id)| (number, id)).collect()
    }

    fn leaving(&self, (store, id): (usize, PageId)) -> Option<Leaving> {
        self.stores[store].1.leaving(id)
    }
}

fn collection(from: &Collection) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_text(&mut out, from.store.name().as_bytes());
    push_text(&mut out, from.application.as_bytes());
    push_text(&mut out, &from.key);
    [from.made, from.changed, from.changes, from.lasts].into_iter().for_each(|number| push(&mut out, number));
    for variable in &from.variables {
        push_text(&mut out, &variable.name);
        let (is_text, number, text): (_, _, &[u8]) = match &variable.value {
            Value::Number(number) => (false, *number, b""),
            Value::Text(text) => (true, 0, text),
        };
        [is_text.into(), number.cast_unsigned(), variable.ends.unwrap_or(0), variable.since]
            .into_iter()
            .for_each(|number| push(&mut out, number));
        push_text(&mut out, text);
    }
    out
}

fn read_collection(fields: &[u8]) -> Option<Collection> {
    let mut rest = Fields(fields);
    let mut text = || str::from_utf8(rest.text()?).ok();
    let (store, application) = (Var::parse(text()?)?, text()?.into());
    let (key, made, changed) = (rest.text()?.into(), rest.number()?, rest.number()?);
    let (changes, lasts, mut variables) = (rest.number()?, rest.number()?, Vec::new());
    while !rest.0.is_empty() {
        let name = rest.text()?.into();
        let (is_text, number, ends, since) = (rest.number()? != 0, rest.number()?, rest.number()?, rest.number()?);
        let text = rest.text()?.into();
        let value = if is_text { Value::Text(text) } else { Value::Number(number.cast_signed()) };
        variables.push(Variable { name, value, ends: Some(ends).filter(|ends| *ends > 0), since });
    }
    Some(Collection { store, application, key, variables, made, changed, changes, lasts })
}

/// Writes records.
struct Records<W>(W);

impl<W: Write> Records<W> {
    /// Everything except the pages.
    fn begin(out: W, all: &All) -> io::Result<Self> {
        let mut own = Self(out);
        all.stores.iter().try_for_each(|(name, _)| own.say(b'S', name.as_bytes()))?;
        let mut remembered = all.remembered.iter().flat_map(|memory| memory.all());
        remembered.try_for_each(|one| own.say(b'C', &collection(&one)))?;
        Ok(own)
    }

    fn say(&mut self, what: u8, fields: &[u8]) -> io::Result<()> {
        self.0.write_all(&[what])?;
        write_fields(&mut self.0, fields)
    }

    fn page(&mut self, store: usize, page: &Leaving) -> io::Result<()> {
        let mut fields = Vec::with_capacity(8);
        push(&mut fields, store as u64);
        self.say(b'P', &fields)?;
        page.write(&mut self.0)
    }

    fn gone(&mut self, store: usize, key: &[u8], is_beginning: bool) -> io::Result<()> {
        let mut fields = Vec::with_capacity(key.len() + 24);
        push(&mut fields, store as u64);
        push(&mut fields, is_beginning.into());
        push_text(&mut fields, key);
        self.say(b'G', &fields)
    }

    /// That was all for now.
    fn all(&mut self) -> io::Result<()> {
        self.say(b'A', b"")?;
        self.0.flush()
    }
}

enum Word {
    News(usize, News),
    /// The next server is well, and this one cannot go on any more.
    Settled,
    End,
}

/// The pages on their way to the next server.
pub(super) struct Moving {
    says: mpsc::Sender<Word>,
    has_sent_all: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    way: Arc<UnixStream>,
}

impl Moving {
    /// None if there is nothing to send. The other end hears that.
    pub fn begin(live: &Live, way: OwnedFd, shared: &'static Shared) -> Option<Self> {
        let (all, way) = (All::of(live)?, Arc::new(UnixStream::from(way)));
        way.set_write_timeout(Some(SILENCE)).ok()?;
        let (says, hears) = mpsc::channel();
        for (number, (_, store)) in all.stores.iter().enumerate() {
            let says = says.clone();
            store.watch(move |news| says.send(Word::News(number, news)).is_ok());
        }
        let has_sent_all = Arc::<AtomicBool>::default();
        let (is_over, out) = (has_sent_all.clone(), way.clone());
        // The next server only hears of what is taken out from now on. What was taken out before stands on the disk when it looks there.
        let noted = depot::pass_on(live);
        let work = move || {
            later::let_others_go_first(10);
            noted(NOTING);
            // Whatever goes wrong, the next server asks the applications again for the pages that it has not got.
            faults::only(|| send(&all, &out, &hears, &is_over, shared));
            is_over.store(true, Relaxed);
            let _ = out.shutdown(Shutdown::Write);
        };
        let thread = thread::Builder::new().name("pages".to_owned()).spawn(work).ok()?;
        Some(Self { says, has_sent_all, thread, way })
    }

    /// Whether the next server, which has ended, has taken something out of its caches.
    pub fn has_heard(&self) -> bool {
        self.way.set_nonblocking(true).is_ok() && matches!((&*self.way).read(&mut [0]), Ok(1))
    }

    /// This server does not go on any more, so it needs none of its pages.
    pub fn settle(&self) {
        let _ = self.says.send(Word::Settled);
    }

    pub fn has_sent_all(&self) -> bool {
        self.has_sent_all.load(Relaxed)
    }

    /// Nobody needs the pages any more.
    pub fn stop(&self) {
        let _ = self.says.send(Word::End);
    }

    /// Waits until everything has left.
    pub fn part(self) {
        self.stop();
        let _ = self.thread.join();
    }
}

fn send(all: &All, way: &UnixStream, hears: &mpsc::Receiver<Word>, has_sent_all: &AtomicBool, shared: &Shared) -> io::Result<()> {
    let mut out = Records::begin(BufWriter::with_capacity(PIECE, way), all)?;
    let (mut left, mut spare) = (all.list(), memory::spare() / 2);
    let (mut settled, mut has_said_all) = (None, false);
    loop {
        let has_more = !left.is_empty() && (settled.is_some() || spare > 0);
        if !has_more {
            if !has_said_all {
                (has_said_all, _) = (true, out.all()?);
            }
            out.0.flush()?;
            if settled.is_some() && !has_sent_all.load(Relaxed) {
                // Those that the next server has got before.
                for one in all.list() {
                    all.leaving(one).iter().for_each(|page| all.stores[one.0].1.let_go(page));
                }
                // The static allocator returns pages on the thread that allocated them.
                if cfg!(target_env = "musl") {
                    for number in 0..shared.loads.len() {
                        shared.tell(number, memory::trim);
                    }
                }
                memory::trim();
                has_sent_all.store(true, Relaxed);
            }
        }
        let word = match settled {
            // What has happened in the meantime comes first.
            _ if has_more => hears.try_recv().ok(),
            Some(until) => Some(hears.recv_timeout(Instant::saturating_duration_since(&until, Instant::now())).unwrap_or(Word::End)),
            None => Some(hears.recv().unwrap_or(Word::End)),
        };
        match word {
            Some(Word::News(store, News::Page(id))) => left.push((store, id)),
            Some(Word::News(store, News::Gone { key, is_beginning })) => {
                // It may still be there, and must not leave after this.
                all.stores[store].1.remove(&key, is_beginning);
                out.gone(store, &key, is_beginning)?;
            }
            Some(Word::Settled) => settled = Some(Instant::now() + LAST),
            Some(Word::End) => {
                while let Some(one) = left.pop() {
                    all.leaving(one).map_or(Ok(()), |page| out.page(one.0, &page))?;
                }
                return out.0.flush();
            }
            None => {
                let Some(one) = left.pop() else { continue };
                let Some(page) = all.leaving(one) else { continue };
                out.page(one.0, &page)?;
                spare = spare.saturating_sub(page.bytes());
                if settled.is_some() {
                    all.stores[one.0].1.let_go(&page);
                }
            }
        }
    }
}

/// What was taken out of the stores since the pages began to come. Those that come later may be from before that.
#[derive(Default)]
struct Taken {
    keys: HashSet<(usize, Box<[u8]>)>,
    beginnings: HashSet<(usize, Box<[u8]>)>,
    is_too_much: bool,
    /// To the server before this one, until it has heard that there is something.
    way: Option<UnixStream>,
}

impl Taken {
    fn note(&mut self, store: usize, key: Box<[u8]>, is_beginning: bool) {
        // If this server falls over, the one before does not go on with a page that is gone.
        if let Some(mut way) = self.way.take() {
            let _ = way.write(&[1]);
        }
        if !self.is_too_much {
            (if is_beginning { &mut self.beginnings } else { &mut self.keys }).insert((store, key));
        }
        if self.keys.len() > MOST_KEYS || self.beginnings.len() > MOST_BEGINNINGS {
            *self = Self { is_too_much: true, ..Self::default() };
        }
    }

    fn holds(&self, store: usize, key: &[u8]) -> bool {
        self.is_too_much
            || self.keys.contains(&(store, key.into()))
            || self.beginnings.iter().any(|(own, beginning)| *own == store && key.starts_with(beginning))
    }
}

/// Takes pages into the stores until no more come.
struct Taking {
    all: All,
    /// None: nobody hears any more what is taken out.
    taken: Arc<Mutex<Option<Taken>>>,
    pages: usize,
    bytes: u64,
    has_said: bool,
    /// None of the pages is good any more.
    is_late: bool,
    /// Hears when everything is here that comes before the first page.
    start: Option<mpsc::Sender<()>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Taking {
    /// From now on it knows what is taken out of these stores.
    fn new(all: All, way: Option<UnixStream>) -> Self {
        let taken = Arc::new(Mutex::new(Some(Taken { way, ..Taken::default() })));
        for (number, (_, store)) in all.stores.iter().enumerate() {
            let taken = taken.clone();
            store.watch(move |news| {
                let mut taken = lock(&taken);
                if let (Some(taken), News::Gone { key, is_beginning }) = (&mut *taken, news) {
                    taken.note(number, key, is_beginning);
                }
                taken.is_some()
            });
        }
        Self { all, taken, pages: 0, bytes: 0, has_said: false, is_late: false, start: None }
    }

    fn is_taken(&self, store: usize, key: &[u8]) -> bool {
        lock(&self.taken).as_ref().is_none_or(|taken| taken.holds(store, key))
    }

    /// An end or wrong bytes: what was good until there stays. `says` hears when all is here that was there at the beginning.
    fn all(mut self, input: impl Read, says: Option<mpsc::Sender<()>>) {
        let result = self.read(BufReader::with_capacity(PIECE, input), says);
        self.say();
        if result.is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
            say::warning!("Some pages from before could not be read, so they are fetched again.");
        }
    }

    /// Says once what has come.
    fn say(&mut self) {
        if self.pages > 0 && !std::mem::replace(&mut self.has_said, true) {
            say::info!("the cache begins with {} from before ({})", count(self.pages, "page"), short(self.bytes));
        }
    }

    fn read(&mut self, mut input: impl Read, mut says: Option<mpsc::Sender<()>>) -> io::Result<()> {
        let wrong = || io::Error::from(ErrorKind::InvalidData);
        // By the number that a store has there, the one it has here.
        let mut known: Vec<Option<usize>> = Vec::new();
        loop {
            let mut what = [0];
            match input.read_exact(&mut what) {
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                result => result?,
            }
            let fields = read_fields(&mut input)?;
            let mut rest = Fields(&fields);
            let mut store = || known.get(usize::try_from(rest.number()?).ok()?).copied();
            match what[0] {
                b'S' => known.push(self.all.stores.iter().position(|(name, _)| name.as_bytes() == fields)),
                b'C' => {
                    let one = read_collection(&fields).ok_or_else(wrong)?;
                    self.all.remembered.iter().for_each(|memory| memory.take(one.clone()));
                }
                b'P' => {
                    drop(self.start.take());
                    let store = store().ok_or_else(wrong)?;
                    let largest = store.map_or(0, |store| self.all.stores[store].1.largest());
                    if let (Some(page), Some(store)) = (Arrived::read(&mut input, largest)?, store) {
                        self.take(store, page);
                    }
                }
                b'G' => {
                    let store = store().ok_or_else(wrong)?;
                    let (is_beginning, key) = (rest.number().ok_or_else(wrong)? != 0, rest.text().ok_or_else(wrong)?);
                    if let Some((_, store)) = store.map(|store| &self.all.stores[store]) {
                        _ = if is_beginning { store.purge_beginning(key) } else { store.purge(key) };
                    }
                }
                b'L' => drive::take_lock(&fields).ok_or_else(wrong)?,
                b'A' => {
                    self.say();
                    drop(says.take());
                }
                _ => return Err(wrong()),
            }
        }
    }

    fn take(&mut self, number: usize, page: Arrived) {
        let (store, key, bytes) = (&self.all.stores[number].1, page.key().to_vec(), page.bytes());
        if self.is_late || self.is_taken(number, &key) || !store.admit(page, clock::since_1970()) {
            return;
        }
        // It may have been taken out since the question.
        if self.is_taken(number, &key) {
            store.remove(&key, false);
            return;
        }
        (self.pages, self.bytes) = (self.pages + 1, self.bytes + bytes);
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        *lock(&self.taken) = None;
    }
}

/// The pages that the server before sends to this one.
pub(super) struct Coming(mpsc::Receiver<()>);

impl Coming {
    /// Asks for them.
    pub fn ask(line: &Line, live: &Live) -> Option<Self> {
        let all_here = All::of(live)?;
        let (own, other) = UnixStream::pair().ok()?;
        // A server that does not know this closes its end.
        line.give(&format!("pages {FORMAT}"), &[other.as_raw_fd()]).ok()?;
        let ((says, all), taking) = (mpsc::channel(), Taking::new(all_here, own.try_clone().ok()));
        let work = move || _ = faults::only(|| taking.all(own, Some(says)));
        thread::Builder::new().name("pages".to_owned()).spawn(work).ok()?;
        Some(Self(all))
    }

    /// Waits for them, but not longer than this. What it gives back ends when all are here.
    pub fn wait(self, time: Duration) -> Before {
        let _ = self.0.recv_timeout(time);
        Arc::new(Mutex::new(self.0))
    }
}

/// The place of the pages while no server runs. It belongs to the server that has made it, so one that ends late does not bring back what
/// another one has taken out since then.
pub(super) struct Kept {
    file: File,
    path: PathBuf,
}

impl Kept {
    /// Makes an empty one. If this is the first server, it gets the pages that the last one has left.
    pub fn begin(config: &Path, live: &Live, is_first: bool) -> Option<Self> {
        let path = apps::file("cache", config);
        // Opening a pipe that somebody has put there would wait for a writer.
        let how = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let before = OpenOptions::new().read(true).custom_flags(how).open(&path);
        let before = before.ok().filter(|file| file.metadata().is_ok_and(|about| about.is_file()));
        let _ = fs::remove_file(&path);
        let here = All::of(live)?;
        if let Some(before) = before
            && is_first
        {
            let ((start, has_started), mut taking, mates) = (mpsc::channel(), Taking::new(here, None), live.mates.clone());
            taking.start = Some(start);
            let work = move || {
                let _ = faults::only(|| {
                    let Some((is_late, input)) = open(before, mates.as_deref()) else { return };
                    taking.is_late = is_late;
                    taking.all(input, None);
                });
            };
            let _ = thread::Builder::new().name("pages".to_owned()).spawn(work);
            // A file that somebody works on stays locked, and whom the rules keep out stays out, from the first request on.
            let _ = has_started.recv_timeout(PATIENCE);
        }
        Self::create(path).ok()
    }

    fn create(path: PathBuf) -> io::Result<Self> {
        path.parent().map_or(Ok(()), |folder| DirBuilder::new().recursive(true).mode(0o700).create(folder))?;
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        Ok(Self { file, path })
    }

    /// The last thing that a server does if none has taken its place.
    pub fn write(own: Option<Self>, config: &Path, live: &Live) {
        let Some(all) = All::of(live).filter(|all| !all.is_empty()) else { return own.iter().for_each(Self::remove) };
        let path = apps::file("cache", config);
        // Without one, there was no cache when this server began, or it could not be made.
        let written = own.map_or_else(|| Self::create(path.clone()), Ok).and_then(|own| own.fill(&all).inspect_err(|_| own.remove()));
        match written {
            Ok(0) => {}
            Ok(1) => say::info!("1 page of the cache waits for the next start"),
            Ok(pages) => say::info!("{} of the cache wait for the next start", count(pages, "page")),
            Err(e) => {
                let folder = path.parent().filter(|folder| e.kind() == io::ErrorKind::PermissionDenied && folder.exists());
                let cure = folder.map_or_else(String::new, |folder| {
                    let (user, folder) = (rights::own_name(), folder.display());
                    format!(" This server runs as the user {user}, who needs this folder: chown -R {user}: {folder}")
                });
                say::warning!("The cache cannot be kept for the next start in {}: {e}.{cure}", path.display());
            }
        }
    }

    /// Whether nobody has made another one in its place.
    fn is_there(&self) -> bool {
        let which = |about: fs::Metadata| (about.dev(), about.ino());
        self.path.metadata().is_ok_and(|there| self.file.metadata().is_ok_and(|own| which(own) == which(there)))
    }

    fn remove(&self) {
        if self.is_there() {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn fill(&self, all: &All) -> io::Result<usize> {
        if !self.is_there() {
            return Ok(0);
        }
        let (until, mut spare, mut pages) = (Instant::now() + WRITING, spool::free(&self.file)? / 2, 0);
        (&self.file).write_all(START)?;
        (&self.file).write_all(&clock::since_1970().to_le_bytes())?;
        let mut out = Records::begin(BufWriter::with_capacity(PIECE, Sealing(&self.file)), all)?;
        // The next version hears about them by another way, when its first visitors come.
        drive::locks_for_others().iter().try_for_each(|lock| out.say(b'L', lock))?;
        for one in all.list().into_iter().rev() {
            let Some(page) = all.leaving(one) else { continue };
            spare = spare.saturating_sub(page.bytes());
            if spare == 0 {
                say::warning!(
                    "The cache in {} has no room for the remaining pages. Free disk space before the next stop. jetgate reserves 10% for other files.",
                    self.path.display()
                );
                break;
            }
            if Instant::now() > until {
                break;
            }
            out.page(one.0, &page)?;
            pages += 1;
        }
        out.all()?;
        Ok(pages)
    }
}

/// What the last server has left, if it can be used, and whether it is too late for its pages.
fn open(mut file: File, mates: Option<&Mates>) -> Option<(bool, impl Read)> {
    let (mut start, mut time) = ([0; START.len()], [0; 8]);
    file.read_exact(&mut start).and_then(|()| file.read_exact(&mut time)).ok()?;
    // What the others have taken out in the meantime is not repeated for ever.
    let is_late = mates.is_some_and(|mates| !mates.can_restore(u64::from_le_bytes(time)));
    (start == START).then(|| (is_late, Opening { input: BufReader::with_capacity(PIECE, file), piece: Vec::new(), at: 0 }))
}

/// Puts a sum before each piece, because a file may be cut off or damaged.
struct Sealing<W>(W);

/// Reads what `Sealing` has written, and stops at the first piece that is not as it was.
struct Opening<R> {
    input: R,
    piece: Vec<u8>,
    at: usize,
}

/// Every step can be undone, so one word that has changed always changes the sum, and more of them practically always.
fn sum(bytes: &[u8]) -> u64 {
    let step = |sum: u64, word: u64| (sum ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    let (words, rest) = bytes.as_chunks::<8>();
    let sum = words.iter().fold(bytes.len() as u64, |sum, word| step(sum, u64::from_le_bytes(*word)));
    rest.iter().fold(sum, |sum, byte| step(sum, (*byte).into()))
}

impl<W: Write> Write for Sealing<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let piece = &bytes[..bytes.len().min(4 * PIECE)];
        if !piece.is_empty() {
            self.0.write_all(&(piece.len() as u64).to_le_bytes())?;
            self.0.write_all(&sum(piece).to_le_bytes())?;
            self.0.write_all(piece)?;
        }
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<R: Read> Opening<R> {
    fn next(&mut self) -> io::Result<()> {
        let (mut length, mut wanted) = ([0; 8], [0; 8]);
        match self.input.read_exact(&mut length) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            result => result?,
        }
        self.input.read_exact(&mut wanted)?;
        let length = u64::from_le_bytes(length);
        if length > 4 * PIECE as u64 {
            return Err(ErrorKind::InvalidData.into());
        }
        self.piece.resize(length as usize, 0);
        self.input.read_exact(&mut self.piece)?;
        if sum(&self.piece) != u64::from_le_bytes(wanted) {
            return Err(ErrorKind::InvalidData.into());
        }
        self.at = 0;
        Ok(())
    }
}

impl<R: Read> Read for Opening<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.piece.len() {
            self.piece.clear();
            (self.at, _) = (0, self.next()?);
        }
        let count = out.len().min(self.piece.len() - self.at);
        out[..count].copy_from_slice(&self.piece[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::{Opening, PIECE, Sealing, Taken, sum};
    use std::io::{Read, Write};

    #[test]
    fn a_damaged_file_gives_only_what_is_right() {
        let mut random = 7u64;
        let mut below = |most: usize| {
            random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) as usize % most
        };
        let bytes: Vec<u8> = (0..20 * PIECE).map(|_| below(256) as u8).collect();
        let mut sealed = Sealing(Vec::new());
        for piece in bytes.chunks(5 * PIECE) {
            sealed.write_all(piece).unwrap();
        }
        let open = |file: &[u8]| {
            let (mut got, mut opening) = (Vec::new(), Opening { input: file, piece: Vec::new(), at: 0 });
            opening.read_to_end(&mut got).map(|_| got.clone()).map_err(|_| got)
        };
        assert_eq!(open(&sealed.0).unwrap(), bytes);
        for round in 0..200 {
            let mut file = sealed.0.clone();
            if round % 2 == 0 {
                file.truncate(below(file.len()));
            } else {
                let at = below(file.len());
                file[at] ^= 1 << below(8);
            }
            let (Ok(got) | Err(got)) = open(&file);
            assert!(got.len() < bytes.len() && bytes.starts_with(&got));
        }
        assert_ne!(sum(&[0; 8]), sum(&[0; 16]));
    }

    #[test]
    fn what_was_taken_out_is_known() {
        let mut taken = Taken::default();
        taken.note(0, (*b"one").into(), false);
        taken.note(1, (*b"many/").into(), true);
        assert!(taken.holds(0, b"one") && !taken.holds(1, b"one") && !taken.holds(0, b"one more"));
        assert!(taken.holds(1, b"many/pages") && !taken.holds(0, b"many/pages"));
        // More than it can remember: then nothing from before is good.
        (0..=super::MOST_BEGINNINGS).for_each(|number| taken.note(0, number.to_string().into_bytes().into(), true));
        assert!(taken.holds(5, b"any") && taken.beginnings.is_empty());
    }
}
