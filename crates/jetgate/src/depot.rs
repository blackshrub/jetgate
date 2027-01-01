//! The place on the disk behind a cache. What comes into the store goes there too. It comes back from there when the memory has forgotten
//! it, or when the server has started again.
//!
//! Each store with such a place has a thread that writes there. What was taken out of the cache is noted on the disk before anybody hears
//! that it is gone, so it does not come back after a crash either.
use crate::{
    clock, faults,
    later::{self, Later},
    links,
    list::short,
    log,
    rights::{self, Rights},
    runtime::{self, here},
    say, server,
    setup::Live,
};
use cache::{
    Arrived, Behind, Index, Label, PageId, Room, Store,
    carry::{Fields, push, push_text},
};
use config::report::count;
use disk::{Disk, Place, Seen};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::DirBuilder,
    io::ErrorKind,
    iter, mem,
    ops::Bound::{Included, Unbounded},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
        atomic::{
            AtomicBool, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

/// So many orders wait for the disk. A page beyond that stays in memory only.
const MOST: usize = 4096;
/// A page that is fresh for less than these thousandths of a second is not worth the way.
const SHORT: u64 = 10_000;
/// If the disk does not give a page back within this time, the application is asked.
const READING: Duration = Duration::from_secs(2);
/// So long a request waits until it is noted that its page is gone.
const NOTING: Duration = Duration::from_secs(10);
/// A folder that cannot be used is tried again after this time. What goes wrong all the time is not said more often either.
const AGAIN: Duration = Duration::from_secs(60);
/// So long a server waits for the one before it, which still has something to note there.
const BEFORE: Duration = Duration::from_secs(10);
/// So many notes go to the disk at the price of one.
const TOGETHER: usize = 256;
/// So many keys are looked at in one go, because nobody can use the index meanwhile.
const STEP: usize = 1000;

static READS: Later = Later::wide("disk", 0);

/// Nothing comes there. It ends when whoever was in the folder before has noted everything.
pub type Before = Arc<Mutex<mpsc::Receiver<()>>>;

pub struct Depot {
    inner: Arc<Inner>,
    orders: mpsc::Sender<Order>,
    /// Until its thread begins.
    hears: Mutex<Option<mpsc::Receiver<Order>>>,
}

struct Inner {
    /// That of the store.
    name: String,
    folder: PathBuf,
    store: Store,
    /// What the store may take in memory, and this place on the disk.
    memory: AtomicU64,
    size: AtomicU64,
    /// It is there as soon as it is known what lies in it.
    disk: OnceLock<Disk>,
    index: RwLock<Index<Place>>,
    /// The page that is on its way to the disk right now.
    now: Mutex<Option<Now>>,
    /// Orders that are not done yet.
    waiting: AtomicUsize,
    /// The writer took a purge off the queue but could not record it yet.
    unrecorded: AtomicBool,
    /// Its thread is gone after a fault, so nobody waits for it, and nothing comes back from the disk either.
    is_gone: AtomicBool,
    hits: AtomicU64,
    /// The configuration does not name it any more.
    is_over: AtomicBool,
    /// The next server looks at the folder, and would not know what this one writes there after that.
    is_passed_on: AtomicBool,
}

struct Now {
    key: Box<[u8]>,
    /// It was taken out in the meantime.
    is_gone: bool,
}

enum Order {
    /// This page is new in the store. `older`: it stands for one that lay here.
    Page {
        id: PageId,
        label: Vec<u8>,
        older: bool,
    },
    Gone(Gone),
    /// No other server is there any more, and what it has written is not known here.
    Alone,
    /// Everything before this is done.
    Tell(Box<dyn FnOnce() + Send>),
    /// Ends the present file properly. If nobody looks after the folder from now on, nothing in it may come back later.
    Close {
        forget: Option<Gone>,
        done: mpsc::Sender<()>,
    },
}

/// What must not come back.
#[derive(Clone)]
struct Gone {
    key: Vec<u8>,
    is_beginning: bool,
    /// What has come later may stay.
    until: u64,
    /// Otherwise it only counts if something like this lies here.
    is_sure: bool,
}

impl Gone {
    fn write(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.key.len() + 24);
        push(&mut out, self.until);
        push(&mut out, self.is_beginning.into());
        push_text(&mut out, &self.key);
        out
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut fields = Fields(bytes);
        let (until, is_beginning) = (fields.number()?, fields.number()? != 0);
        Some(Self { key: fields.text()?.to_vec(), is_beginning, until, is_sure: true })
    }

    /// Everything that has come until now.
    fn all() -> Self {
        Self { key: Vec::new(), is_beginning: true, until: clock::since_1970(), is_sure: true }
    }

    /// What this page stands for now.
    fn before(label: &Label) -> Self {
        Self { key: label.key.to_vec(), is_beginning: false, until: label.came.saturating_sub(1), is_sure: true }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Depot {
    /// Touches nothing on the disk before `start`.
    pub fn new(name: &str, folder: PathBuf, store: Store, memory: u64, size: u64) -> Self {
        let (orders, hears) = mpsc::channel();
        let inner = Inner {
            name: name.to_owned(),
            folder,
            store,
            memory: memory.into(),
            size: size.into(),
            disk: OnceLock::new(),
            index: RwLock::default(),
            now: Mutex::default(),
            waiting: AtomicUsize::new(0),
            unrecorded: AtomicBool::new(false),
            is_gone: AtomicBool::new(false),
            hits: AtomicU64::new(0),
            is_over: AtomicBool::new(false),
            is_passed_on: AtomicBool::new(false),
        };
        Self { inner: Arc::new(inner), orders, hears: Mutex::new(Some(hears)) }
    }

    pub fn is_for(&self, store: &Store, folder: &Path) -> bool {
        self.inner.store.is_same(store) && self.inner.folder == folder
    }

    pub fn resize(&self, memory: u64, size: u64) {
        self.inner.memory.store(memory, Relaxed);
        self.inner.size.store(size, Relaxed);
        self.inner.disk.get().iter().for_each(|disk| disk.resize(size, self.inner.full()));
    }

    /// Why nobody can write into the folder, if it is there already. Whoever writes there has to ask.
    pub fn complain(&self) -> Option<String> {
        let folder = &self.inner.folder;
        let error = folder.exists().then(|| log::can_create(&folder.join("records")).err())??;
        let (folder, name) = (folder.display(), rights::own_name());
        let (why, cure) = match error.kind() {
            ErrorKind::PermissionDenied => {
                (format!("the user {name} may not write there"), format!(". Let it with: chown {name} {folder}"))
            }
            _ => (error.to_string(), String::new()),
        };
        Some(format!("The cache-store \"{}\" keeps its pages in memory only, and not in {folder}: {why}{cure}", self.inner.name))
    }

    /// Has its thread begin, unless it is there.
    fn start(self: &Arc<Self>, rights: Option<&Rights>, before: Option<Before>) {
        let Some(orders) = lock(&self.hears).take() else { return };
        if let Some(rights) = rights {
            make_folder(&self.inner.folder, rights);
        }
        let (inner, rights) = (self.inner.clone(), rights.cloned());
        let work = move || {
            later::let_others_go_first(10);
            let name = inner.name.clone();
            if let Some(Err(e)) = rights.map(|rights| rights.take()) {
                inner.is_gone.store(true, Release);
                return say::warning!("the cache-store \"{name}\" keeps its pages in memory only, because its thread cannot start: {e}");
            }
            if let Some(before) = before {
                let _ = lock(&before).recv_timeout(BEFORE);
            }
            Writer::new(inner, orders).work();
        };
        match thread::Builder::new().name("disk".to_owned()).spawn(work) {
            Ok(_) => {
                let own: Weak<Self> = Arc::downgrade(self);
                self.inner.store.put_behind(own);
            }
            Err(e) => {
                self.inner.is_gone.store(true, Release);
                say::warning!("the cache-store \"{}\" keeps its pages in memory only, because a thread is missing: {e}", self.inner.name)
            }
        }
    }

    /// Nobody asks here any more. The answer ends when everything is noted.
    fn end(&self, is_forgotten: bool) -> Ending {
        self.inner.is_over.store(true, Relaxed);
        // A later configuration may already be using the folder when the writer gets here.
        let forget = is_forgotten.then(Gone::all);
        Ending { done: self.close(forget.clone()), forget }
    }

    /// Ends the present file properly.
    fn close(&self, forget: Option<Gone>) -> mpsc::Receiver<()> {
        let (done, heard) = mpsc::channel();
        self.send(Order::Close { forget, done });
        heard
    }

    /// Ends when all orders until now are done.
    fn told(&self) -> mpsc::Receiver<()> {
        let (says, told) = mpsc::channel();
        self.send(Order::Tell(Box::new(move || drop(says))));
        told
    }

    /// Without a thread nothing comes back from the disk either.
    fn send(&self, order: Order) {
        let _ = self.orders.send(order);
    }

    /// The same for an order that others wait for.
    fn have_done(&self, order: Order) {
        self.inner.waiting.fetch_add(1, Relaxed);
        if self.orders.send(order).is_err() {
            self.inner.is_gone.store(true, Release);
            self.inner.waiting.fetch_sub(1, Release);
        }
    }

    /// Whether every order is done.
    fn is_idle(&self) -> bool {
        self.inner.waiting.load(Acquire) == 0 && self.inner.recorded()
    }

    /// The page for a request with this head, if the disk gives it back in time.
    pub async fn fetch(&self, key: &[u8], head: &[u8]) -> Option<Arrived> {
        let place = self.inner.find(key, head)?;
        let (worker, shared) = server::place()?;
        let ((call, make), found) = (runtime::call(), Arc::new(Mutex::new(None)));
        let (inner, answer) = (self.inner.clone(), found.clone());
        let job = move || {
            *lock(&answer) = inner.read(place);
            shared.tell(worker, make);
        };
        here().limit(READING);
        if !READS.add(Box::new(job)) || call.wait().await.is_err() {
            return None;
        }
        lock(&found).take()
    }

    pub fn numbers(&self) -> Numbers {
        let inner = &self.inner;
        Numbers { pages: inner.index().pages() as u64, bytes: inner.disk.get().map_or(0, Disk::size), hits: inner.hits.load(Relaxed) }
    }
}

pub struct Numbers {
    pub pages: u64,
    pub bytes: u64,
    /// Pages that have come back from there.
    pub hits: u64,
}

impl Behind for Depot {
    fn has(&self, key: &[u8], head: &[u8]) -> bool {
        self.inner.find(key, head).is_some()
    }

    fn came(&self, id: PageId, label: &Label) {
        let older = self.inner.index_mut().make_way(label);
        if self.inner.waiting.load(Relaxed) < MOST {
            self.have_done(Order::Page { id, label: label.write(), older });
        } else if older {
            self.have_done(Order::Gone(Gone::before(label)));
        }
    }

    fn outdated(&self, key: &[u8], head: &[u8], until: u64) {
        let (inner, is_open) = (&self.inner, self.inner.disk.get().is_some());
        let waiting = inner.waiting.load(Relaxed);
        if waiting > 0 {
            inner.take_back(&mut lock(&inner.now), key, false);
        }
        // Most answers that nobody keeps have never been here, and those who only read do not hold up each other.
        let was_here = inner.index().find(key, head).is_some() && inner.index_mut().forget(key, head, until);
        if was_here || (!is_open && waiting < MOST) {
            self.have_done(Order::Gone(Gone { key: key.to_vec(), is_beginning: false, until, is_sure: was_here }));
        }
    }

    fn went(&self, key: &[u8], is_beginning: bool) -> usize {
        self.went_counted(key, is_beginning, &cache::Removed::default())
    }

    fn went_counted(&self, key: &[u8], is_beginning: bool, memory: &cache::Removed) -> usize {
        let inner = &self.inner;
        // No page comes into the index until this is over, and none begins to be used.
        let mut now = lock(&inner.now);
        inner.take_back(&mut now, key, is_beginning);
        let (count, total) = inner.index_mut().remove_counted(key, is_beginning, memory);
        if count > 0 || inner.disk.get().is_none() || !self.is_idle() {
            self.have_done(Order::Gone(Gone { key: key.to_vec(), is_beginning, until: clock::since_1970(), is_sure: true }));
        }
        total
    }
}

impl Inner {
    fn recorded(&self) -> bool {
        !self.unrecorded.load(Acquire) && !self.is_gone.load(Acquire)
    }

    fn index(&self) -> RwLockReadGuard<'_, Index<Place>> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn index_mut(&self) -> RwLockWriteGuard<'_, Index<Place>> {
        self.index.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_over(&self) -> bool {
        self.is_over.load(Relaxed)
    }

    /// The size of a file. The largest page fits into one, unless that would be most of the place.
    fn full(&self) -> u64 {
        let size = self.size.load(Relaxed);
        disk::usual(size).max((self.store.largest() + (1 << 20)).min(size / 4))
    }

    fn find(&self, key: &[u8], head: &[u8]) -> Option<Place> {
        let disk = self.disk.get().filter(|_| !self.is_over())?;
        self.index().find(key, head).filter(|place| disk.is_there(*place))
    }

    fn read(&self, place: Place) -> Option<Arrived> {
        let bytes = self.disk.get()?.read(place).ok()??;
        let page = Arrived::read(&mut &bytes[..], self.store.largest()).ok()??;
        self.hits.fetch_add(1, Relaxed);
        Some(page)
    }

    /// The page that is on its way does not count any more if this is its key, or the beginning of it.
    fn take_back(&self, now: &mut Option<Now>, key: &[u8], is_beginning: bool) {
        if let Some(now) = now
            && if is_beginning { now.key.starts_with(key) } else { *now.key == *key }
        {
            now.is_gone = true;
        }
    }
}

/// Counts orders as done at its end, also after a fault.
struct Done<'a>(&'a AtomicUsize, usize);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Release);
    }
}

/// The thread that writes.
struct Writer {
    inner: Arc<Inner>,
    orders: mpsc::Receiver<Order>,
    /// Orders that have come already.
    next: VecDeque<Order>,
    /// Removals that neither a note nor a full clear could make permanent.
    retry: Vec<Gone>,
    /// The index takes its memory from that of the store.
    room: Option<Room>,
    /// The number of the oldest file, when somebody has last looked.
    oldest: u32,
    /// When it has last said that the disk takes nothing.
    has_said: Option<Instant>,
}

impl Writer {
    fn new(inner: Arc<Inner>, orders: mpsc::Receiver<Order>) -> Self {
        Self { inner, orders, next: VecDeque::new(), retry: Vec::new(), room: None, oldest: 0, has_said: None }
    }

    /// It ends when nobody can give it an order any more, and the last file ends properly with it.
    fn work(mut self) {
        if faults::only(|| self.open()).is_none_or(|is_open| !is_open) {
            return self.inner.is_gone.store(true, Release);
        }
        while let Some(order) = self.next.pop_front().or_else(|| self.orders.recv().ok()) {
            faults::only(|| self.handle(order));
        }
    }

    /// Finds out what lies there, however long that takes. False: nobody needs it any more.
    fn open(&mut self) -> bool {
        let (inner, mut gone, mut reason) = (self.inner.clone(), Vec::new(), String::new());
        loop {
            let mut found = There { most: inner.memory.load(Relaxed) / 2, ..There::default() };
            match Disk::open_with(&inner.folder, inner.size.load(Relaxed), inner.full(), &mut |seen| found.take(seen)) {
                Ok(disk) => {
                    self.begin(disk, found, gone);
                    return true;
                }
                Err(e) => {
                    let why = e.to_string();
                    // Whoever has started the server knows it already if it may not write there.
                    if why != reason && !(inner.folder.exists() && log::can_create(&inner.folder.join("records")).is_err()) {
                        say::warning!(
                            "the cache-store \"{}\" keeps its pages in memory only: {why}. It tries again every minute",
                            inner.name
                        );
                    }
                    reason = why;
                }
            }
            // A regular file in place of the folder cannot contain any saved pages.
            let may_have_pages = !inner.folder.is_file();
            let until = Instant::now() + AGAIN;
            loop {
                match self.orders.recv_timeout(until.saturating_duration_since(Instant::now())) {
                    Ok(order) => self.put_off(order, &mut gone, may_have_pages),
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => return false,
                }
            }
        }
    }

    /// Without a disk no page goes there, but what was taken out is noted as soon as there is one.
    fn put_off(&self, order: Order, gone: &mut Vec<Gone>, may_have_pages: bool) {
        match order {
            Order::Page { .. } | Order::Alone => drop(Done(&self.inner.waiting, 1)),
            Order::Gone(one) => {
                let _done = Done(&self.inner.waiting, 1);
                if one.is_sure {
                    if may_have_pages {
                        self.inner.unrecorded.store(true, Release);
                    }
                    gone.push(one);
                }
                if gone.len() > MOST {
                    *gone = vec![Gone::all()];
                }
            }
            Order::Tell(done) => done(),
            // Dropping the sender leaves the removal with the next writer for this folder.
            Order::Close { .. } => {}
        }
    }

    /// From now on, what lies there can be used.
    fn begin(&mut self, disk: Disk, mut found: There, mut gone: Vec<Gone>) {
        let inner = self.inner.clone();
        gone.iter().for_each(|one| _ = found.index.remove_until(&one.key, one.is_beginning, one.until));
        let put_off = gone.len();
        self.catch_up(&mut found.index, &mut gone);
        // Nothing is taken out until the index is in its place.
        let now = lock(&inner.now);
        self.catch_up(&mut found.index, &mut gone);
        *inner.index_mut() = found.index;
        let disk = inner.disk.get_or_init(|| disk);
        drop(now);
        let done = Done(&inner.waiting, gone.len() - put_off);
        self.note(disk, &gone);
        drop(done);
        while disk.oldest() < found.from && disk.drop_oldest().unwrap_or(false) {}
        self.look_after(disk);
        let pages = inner.index().pages();
        if pages > 0 {
            say::info!("the cache-store \"{}\" has {} on the disk ({})", inner.name, count(pages, "page"), short(disk.size()));
        }
    }

    /// Takes in what has happened while somebody has looked at the disk.
    fn catch_up(&mut self, index: &mut Index<Place>, gone: &mut Vec<Gone>) {
        while let Ok(order) = self.orders.try_recv() {
            match order {
                Order::Gone(one) => {
                    let _ = index.remove_until(&one.key, one.is_beginning, one.until);
                    gone.push(one);
                }
                Order::Page { id, label, mut older } => {
                    older |= Label::read(&label).is_some_and(|label| index.make_way(&label));
                    self.next.push_back(Order::Page { id, label, older });
                }
                other => self.next.push_back(other),
            }
        }
    }

    fn handle(&mut self, order: Order) {
        let inner = self.inner.clone();
        let Some(disk) = inner.disk.get() else { return };
        match order {
            Order::Page { id, label, older } => {
                let _done = Done(&inner.waiting, 1);
                self.page(disk, id, &label, older);
                self.look_after(disk);
            }
            Order::Gone(first) => {
                let mut all = vec![first];
                while all.len() < TOGETHER {
                    match self.next.pop_front().or_else(|| self.orders.try_recv().ok()) {
                        Some(Order::Gone(one)) => all.push(one),
                        Some(other) => {
                            self.next.push_front(other);
                            break;
                        }
                        None => break,
                    }
                }
                let _done = Done(&inner.waiting, all.len());
                all.retain(|one| one.is_sure || inner.index_mut().remove_until(&one.key, one.is_beginning, one.until) > 0);
                self.note(disk, &all);
            }
            Order::Alone => {
                let _done = Done(&inner.waiting, 1);
                if disk.drop_others().is_err() {
                    *inner.index_mut() = Index::default();
                    self.note(disk, &[Gone::all()]);
                }
            }
            Order::Tell(done) => {
                self.note(disk, &[]);
                done();
            }
            Order::Close { forget, done } => {
                self.note(disk, forget.as_slice());
                if inner.is_over() {
                    (*inner.index_mut(), self.room) = (Index::default(), None);
                }
                disk.close();
                if inner.recorded() {
                    let _ = done.send(());
                }
            }
        }
    }

    fn page(&mut self, disk: &Disk, id: PageId, text: &[u8], older: bool) {
        let inner = self.inner.clone();
        let Some(label) = Label::read(text) else { return };
        // The one that lies there may have come there after this one was new.
        let older = inner.index_mut().make_way(&label) || older;
        let is_good = |place| disk.is_there(place) && !disk.is_old(place);
        let place = inner.index().place(&label);
        if place.is_some_and(is_good) {
            return;
        }
        *lock(&inner.now) = Some(Now { key: label.key.into(), is_gone: false });
        let place = self.write(disk, id, text);
        let mut now = lock(&inner.now);
        let is_gone = now.take().is_none_or(|now| now.is_gone);
        if let Some(place) = place.filter(|_| !is_gone) {
            inner.index_mut().put(&label, place);
        }
        drop(now);
        // Neither this one nor what it stands for may come back.
        if is_gone || (older && place.is_none()) {
            let before = Gone::before(&label);
            self.note(disk, &[Gone { until: before.until + u64::from(is_gone), ..before }]);
        }
    }

    /// None: it does not go there.
    fn write(&mut self, disk: &Disk, id: PageId, label: &[u8]) -> Option<Place> {
        if self.inner.is_over() || self.inner.is_passed_on.load(Relaxed) {
            return None;
        }
        let page = self.inner.store.leaving(id).filter(|page| page.fresh_for() >= SHORT)?;
        let (head, body) = page.plain();
        let pieces: Vec<&[u8]> = iter::once(&*head).chain(body.iter().map(|piece| &**piece)).collect();
        disk.write(label, &pieces).unwrap_or_else(|e| {
            if self.has_said.is_none_or(|time| time.elapsed() > AGAIN) {
                self.has_said = Some(Instant::now());
                let (name, folder) = (&self.inner.name, self.inner.folder.display());
                say::warning!("the cache-store \"{name}\" cannot write into {folder}, so new pages stay in memory only: {e}");
            }
            if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) {
                let _ = disk.drop_oldest();
            }
            None
        })
    }

    /// Notes what must not come back, and waits until the disk has it.
    fn note(&mut self, disk: &Disk, all: &[Gone]) {
        if all.is_empty() && self.retry.is_empty() {
            return;
        }
        let texts: Vec<_> = self.retry.iter().chain(all).map(Gone::write).collect();
        // The disk may only be full.
        let result = disk.notes(&texts).or_else(|_| disk.drop_oldest().and_then(|_| disk.notes(&texts)));
        if let Err(e) = result {
            let (name, folder) = (&self.inner.name, self.inner.folder.display());
            if disk.clear().is_err() {
                if self.retry.is_empty() {
                    say::error!(
                        "the cache-store \"{name}\" cannot note in {folder} what was taken out: {e}. Delete the files there before the server starts \
                         again, or old pages come back"
                    );
                }
                self.retry.extend_from_slice(all);
                if self.retry.len() > MOST {
                    self.retry = vec![Gone::all()];
                }
                self.inner.unrecorded.store(true, Release);
                return;
            }
            *self.inner.index_mut() = Index::default();
            say::warning!("the cache-store \"{name}\" cannot note in {folder} what was taken out, so it has deleted all pages there: {e}");
        }
        // A purge note can take the place of an entire file of pages.
        self.look_after(disk);
        self.retry.clear();
        self.inner.unrecorded.store(false, Release);
    }

    /// Forgets what the disk has deleted, and has the memory for the rest.
    fn look_after(&mut self, disk: &Disk) {
        let inner = self.inner.clone();
        loop {
            if mem::replace(&mut self.oldest, disk.oldest()) != self.oldest {
                let mut after = None;
                loop {
                    after = inner.index_mut().tidy(after.as_deref(), STEP, |place| disk.is_there(place));
                    if after.is_none() {
                        break;
                    }
                }
            }
            let (needed, held) = (inner.index().bytes(), self.room.as_ref().map_or(0, Room::bytes));
            let memory = inner.memory.load(Relaxed);
            let step = (memory / 128).max(4096);
            if held > needed + 2 * step {
                self.room.iter_mut().for_each(|room| room.shrink(needed + step));
            }
            if held >= needed {
                return;
            }
            let more = Some(step.max(needed - held)).filter(|more| held + more <= memory / 2);
            match (more.and_then(|more| inner.store.room(more, clock::since_1970())), &mut self.room) {
                (Some(more), Some(room)) => room.join(more),
                (Some(more), room) => *room = Some(more),
                // It knows fewer pages then.
                (None, _) => {
                    if !disk.drop_oldest().unwrap_or(false) {
                        return;
                    }
                }
            }
        }
    }
}

/// What lies on the disk, as far as somebody has looked.
#[derive(Default)]
struct There {
    index: Index<Place>,
    /// What was taken out, and until when.
    keys: HashMap<Box<[u8]>, u64>,
    beginnings: BTreeMap<Box<[u8]>, u64>,
    /// The memory for the index.
    most: u64,
    /// Files before the one with this number are too many.
    from: u32,
}

impl There {
    fn take(&mut self, seen: Seen<'_>) {
        match seen {
            Seen::Record { place, label, .. } => {
                let Some(label) = Label::read(label).filter(|label| !self.is_gone(label)) else { return };
                self.index.make_way(&label);
                self.index.put(&label, place);
                while self.index.bytes() > self.most && self.from < place.segment() {
                    self.from += 1;
                    let from = self.from;
                    self.index.tidy(None, usize::MAX, |place| place.segment() >= from);
                }
            }
            Seen::Note(text) => {
                let Some(gone) = Gone::read(text) else { return };
                // What stands before it is gone whatever its time says, because clocks are put right now and then.
                self.index.remove(&gone.key, gone.is_beginning);
                let key = gone.key.into();
                let until = if gone.is_beginning { self.beginnings.entry(key).or_default() } else { self.keys.entry(key).or_default() };
                *until = gone.until.max(*until);
            }
        }
    }

    /// Two servers may have written at the same time, so what stands behind a note may have come before it.
    fn is_gone(&self, label: &Label) -> bool {
        if self.keys.get(label.key).is_some_and(|until| *until >= label.came) {
            return true;
        }
        let mut rest = label.key;
        // A beginning of the key stands before everything else that begins like it. So it is the last one until here, or a beginning of what
        // the last one has in common with the key.
        while let Some((beginning, until)) = self.beginnings.range::<[u8], _>((Unbounded, Included(rest))).next_back() {
            let common = iter::zip(&**beginning, rest).take_while(|(one, other)| one == other).count();
            if common == beginning.len() {
                if *until >= label.came {
                    return true;
                }
                if common == 0 {
                    return false;
                }
                rest = &rest[..common - 1];
            } else {
                rest = &rest[..common];
            }
        }
        false
    }
}

/// Makes a folder that is missing, for whoever the workers are. If that does not work, the thread says why it cannot write there. Where the
/// workers can write, one that somebody has taken over could lead root elsewhere with a link, so they make the folder there themselves.
fn make_folder(folder: &Path, rights: &Rights) {
    let make = || DirBuilder::new().recursive(true).mode(0o750).create(folder).is_ok();
    if !folder.exists() && rights.with(make) != Some(true) {
        let _ = links::make_folder(folder, rights);
    }
}

/// A folder can disappear for several reloads before its writer has finished.
#[derive(Default)]
pub struct Closing(HashMap<PathBuf, Ending>);

struct Ending {
    done: mpsc::Receiver<()>,
    /// The next writer must repeat the removal if this one could not record it.
    forget: Option<Gone>,
}

impl Closing {
    /// Only the next writer for the same folder waits. The server can take over the configuration at once.
    pub fn change(&mut self, old: &[Option<Arc<Depot>>], new: &[Option<Arc<Depot>>], rights: Option<&Rights>) {
        self.0.retain(|_, end| match end.done.try_recv() {
            Ok(()) => false,
            Err(mpsc::TryRecvError::Empty) => true,
            Err(mpsc::TryRecvError::Disconnected) => end.forget.is_some(),
        });
        let own = || new.iter().flatten();
        for old in old.iter().flatten().filter(|old| own().all(|new| !Arc::ptr_eq(new, old))) {
            let folder = &old.inner.folder;
            let forgotten = own().all(|new| new.inner.folder != *folder);
            self.0.insert(folder.clone(), old.end(forgotten));
        }
        for depot in own() {
            let before = self.0.remove(&depot.inner.folder).map(|end| {
                if let Some(gone) = end.forget {
                    depot.have_done(Order::Gone(gone));
                }
                Arc::new(Mutex::new(end.done))
            });
            depot.start(rights, before);
        }
    }
}

/// Starts the writers of the first configuration, after the previous process has finished with the folders.
pub fn start(live: &Live, rights: Option<&Rights>, coming: Option<&Before>) {
    live.depots.iter().flatten().for_each(|depot| depot.start(rights, coming.cloned()));
}

/// What it gives back waits until each place knows what lies on its disk.
pub fn known(live: &Live) -> impl FnOnce(Duration) -> bool + use<> {
    all_of(live.depots.iter().flatten().map(|depot| depot.told()).collect())
}

/// Whether the disks know everything that was taken out.
pub fn is_noted(live: &Live) -> bool {
    live.depots.iter().flatten().all(|depot| depot.is_idle())
}

/// Waits for that. False if a disk could not record the purge in time.
pub async fn noted(live: &Live) -> bool {
    for depot in live.depots.iter().flatten().filter(|depot| !depot.is_idle()) {
        if depot.inner.is_gone.load(Acquire) {
            return false;
        }
        let Some((worker, shared)) = server::place() else { return false };
        let (call, make) = runtime::call();
        depot.send(Order::Tell(Box::new(move || shared.tell(worker, make))));
        here().limit(NOTING);
        if call.wait().await.is_err() || !depot.inner.recorded() {
            return false;
        }
    }
    true
}

/// The same for a thread that is no worker. What it gives back waits.
pub fn noting(live: &Live) -> impl FnOnce(Duration) -> bool + use<> {
    wait_for(&live.depots)
}

fn wait_for(depots: &[Option<Arc<Depot>>]) -> impl FnOnce(Duration) -> bool + use<> {
    let waiting = depots.iter().flatten().filter(|depot| !depot.is_idle());
    let (told, disks): (_, Vec<_>) = waiting.map(|depot| (depot.told(), depot.inner.clone())).unzip();
    let done = all_of(told);
    move |time| done(time) && disks.iter().all(|disk| disk.recorded())
}

/// From now on no page goes to the disk, because the next server looks at what lies there. What it gives back waits until everything until
/// now is written.
pub fn pass_on(live: &Live) -> impl FnOnce(Duration) -> bool + use<> {
    live.depots.iter().flatten().for_each(|depot| depot.inner.is_passed_on.store(true, Relaxed));
    noting(live)
}

/// There is no next server after all. `has_served`: it has had visitors, so it may have written there.
pub fn go_on(live: &Live, has_served: bool) {
    for depot in live.depots.iter().flatten() {
        depot.inner.is_passed_on.store(false, Relaxed);
        if has_served {
            depot.have_done(Order::Alone);
        }
    }
}

/// Ends the files of all places properly, because the server ends. What it gives back waits for that.
pub fn close(live: &Live) -> impl FnOnce(Duration) -> bool + use<> {
    all_of(live.depots.iter().flatten().map(|depot| depot.close(None)).collect())
}

fn all_of(told: Vec<mpsc::Receiver<()>>) -> impl FnOnce(Duration) -> bool {
    move |time| {
        let until = Instant::now() + time;
        let left = || until.saturating_duration_since(Instant::now());
        told.iter().all(|told| told.recv_timeout(left()) != Err(RecvTimeoutError::Timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn writing(name: &str) -> (Depot, Writer) {
        let folder = std::env::temp_dir().join(format!("jetgate-depot-{}-{name}", std::process::id()));
        let store = Store::new(1 << 20, Duration::from_secs(600));
        let depot = Depot::new("one", folder, store, 1 << 20, 64 << 20);
        let orders = lock(&depot.hears).take().unwrap();
        let writer = Writer::new(depot.inner.clone(), orders);
        (depot, writer)
    }

    #[test]
    fn a_link_of_a_worker_leads_no_folder_elsewhere() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
        // SAFETY: the call takes nothing.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: only root gives folders to others");
            return;
        }
        let config = config::model::Config { user: Some(("nobody".to_owned(), None)), ..Default::default() };
        let (rights, (nobody, group)) = (Rights::find(&config).unwrap().unwrap(), rights::user("nobody").unwrap());
        let top = std::env::temp_dir().join(format!("jetgate-places-{}", std::process::id()));
        let (own, closed) = (top.join("own"), top.join("closed"));
        for folder in [&top, &own, &closed] {
            fs::create_dir(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        }
        lchown(&own, Some(nobody), Some(group)).unwrap();
        symlink(&closed, own.join("eu")).unwrap();
        lchown(own.join("eu"), Some(nobody), Some(group)).unwrap();
        symlink(&closed, top.join("link")).unwrap();
        let made = |folder: &str| {
            make_folder(&top.join(folder), &rights);
            fs::metadata(top.join(folder)).ok().map(|about| (about.uid(), about.mode() & 0o777))
        };
        assert_eq!(made("own/eu/pictures"), None);
        assert_eq!(made("own/eu/some/pictures"), None);
        assert!(fs::read_dir(&closed).unwrap().next().is_none());
        // All the others are made as before, also behind a link of root.
        assert_eq!(made("own/some/pictures"), Some((nobody, 0o750)));
        assert_eq!(made("new/some/pictures"), Some((nobody, 0o750)));
        assert_eq!(made("link/pictures"), Some((nobody, 0o750)));
        assert_eq!(fs::metadata(top.join("new/some")).unwrap().uid(), 0);
        fs::remove_dir_all(top).unwrap();
    }

    fn notes_on_disk(depot: &Depot) -> Vec<Vec<u8>> {
        depot.inner.disk.get().unwrap().close();
        let mut notes = Vec::new();
        let folder = &depot.inner.folder;
        Disk::open(folder, 64 << 20, &mut |seen| {
            if let Seen::Note(note) = seen {
                notes.push(note.to_vec());
            }
        })
        .unwrap();
        fs::remove_dir_all(folder).unwrap();
        notes
    }

    #[test]
    fn a_purge_awaits_the_disk_even_when_the_order_queue_is_empty() {
        let (depot, mut writer) = writing("start");
        let depot = Arc::new(depot);
        let depots = [Some(depot.clone())];
        let mut later = Vec::new();
        depot.went(b"/news", true);
        let done = wait_for(&depots);
        writer.put_off(writer.orders.try_recv().unwrap(), &mut later, true);
        writer.put_off(writer.orders.try_recv().unwrap(), &mut later, true);
        assert!(!done(Duration::ZERO));
        assert!(!depot.is_idle());
        let wanted = later[0].write();
        fs::create_dir(&depot.inner.folder).unwrap();
        writer.begin(Disk::open(&depot.inner.folder, 64 << 20, &mut |_| {}).unwrap(), There::default(), later);
        assert!(depot.is_idle());
        assert!(wait_for(&depots)(Duration::ZERO));
        assert_eq!(notes_on_disk(&depot), [wanted]);
    }

    #[test]
    fn a_late_close_does_not_discard_pages_from_the_next_configuration() {
        let (depot, mut writer) = writing("reattach");
        let folder = &depot.inner.folder;
        fs::create_dir(folder).unwrap();
        writer.begin(Disk::open(folder, 64 << 20, &mut |_| {}).unwrap(), There::default(), Vec::new());
        let depot = Arc::new(depot);
        let mut closing = Closing::default();
        closing.change(&[Some(depot.clone())], &[], None);
        // An intervening reload with no disk must not forget the pending writer.
        closing.change(&[], &[], None);
        let done = &closing.0.get(&depot.inner.folder).unwrap().done;
        assert_eq!(done.try_recv(), Err(mpsc::TryRecvError::Empty));
        // The writer has not run yet. A later configuration has already received another page.
        let removed = clock::since_1970();
        let start = Instant::now();
        while clock::since_1970() <= removed {
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(1));
        }
        let arrived = clock::since_1970();
        writer.handle(writer.orders.try_recv().unwrap());
        closing.change(&[], &[], None);
        assert!(closing.0.is_empty());
        let notes = notes_on_disk(&depot);
        assert_eq!(notes.len(), 1);
        let until = Gone::read(&notes[0]).unwrap().until;
        assert!(until < arrived, "the close removed pages through {until}, the new page arrived at {arrived}");
    }

    #[test]
    fn removing_an_unavailable_folder_is_remembered_until_it_opens_again() {
        let (old, writer) = writing("unavailable");
        let mut closing = Closing::default();
        closing.change(&[Some(Arc::new(old))], &[], None);
        writer.put_off(writer.orders.try_recv().unwrap(), &mut Vec::new(), true);
        closing.change(&[], &[], None);
        let (depot, mut writer) = writing("unavailable");
        let depot = Arc::new(depot);
        let folder = &depot.inner.folder;
        let wanted = closing.0[folder].forget.as_ref().unwrap().write();
        closing.change(&[], &[Some(depot.clone())], None);
        assert!(closing.0.is_empty());
        assert!(!depot.is_idle());
        fs::create_dir(folder).unwrap();
        writer.begin(Disk::open(folder, 64 << 20, &mut |_| {}).unwrap(), There::default(), Vec::new());
        assert!(depot.is_idle());
        assert_eq!(notes_on_disk(&depot), [wanted]);
    }

    #[test]
    fn a_failed_note_is_kept_until_the_disk_takes_it() {
        let (depot, mut writer) = writing("offline");
        let folder = &depot.inner.folder;
        fs::create_dir(folder).unwrap();
        writer.begin(Disk::open(folder, 64 << 20, &mut |_| {}).unwrap(), There::default(), Vec::new());
        fs::remove_dir(folder).unwrap();
        // A missing directory alone is created again by the next write.
        fs::write(folder, b"offline").unwrap();
        let first = gone("/one", 100);
        depot.have_done(Order::Gone(Gone::read(&first).unwrap()));
        writer.handle(writer.orders.try_recv().unwrap());
        assert!(!depot.is_idle());
        fs::remove_file(folder).unwrap();
        fs::create_dir(folder).unwrap();
        let second = gone("/two", 120);
        depot.have_done(Order::Gone(Gone::read(&second).unwrap()));
        writer.handle(writer.orders.try_recv().unwrap());
        assert!(depot.is_idle());
        assert_eq!(notes_on_disk(&depot), [first, second]);
    }

    fn gone(key: &str, until: u64) -> Vec<u8> {
        let (key, is_beginning) = key.strip_suffix('*').map_or((key, false), |key| (key, true));
        Gone { key: key.into(), is_beginning, until, is_sure: true }.write()
    }

    #[test]
    fn a_note_counts_for_all_that_begin_like_it_and_came_before() {
        let mut there = There { most: u64::MAX, ..There::default() };
        for note in [gone("a/b/*", 10), gone("a/*", 5), gone("a/b/c/d*", 20), gone("a/b/x", 30), gone("b*", 7)] {
            there.take(Seen::Note(&note));
        }
        let is_gone = |key: &str, came: u64| {
            let mut label = Vec::new();
            push(&mut label, came);
            [key.as_bytes(), b"", b""].iter().for_each(|text| push_text(&mut label, text));
            there.is_gone(&Label::read(&label).unwrap())
        };
        for (key, until) in
            [("a/b/c", 10), ("a/z", 5), ("a/", 5), ("a", 0), ("a/b/c/d/e", 20), ("a/b/x", 30), ("a/b/xy", 10), ("b", 7), ("c", 0), ("", 0)]
        {
            assert_eq!((is_gone(key, until.max(1)), is_gone(key, until + 1)), (until > 0, false), "{key}");
        }
        there.take(Seen::Note(&gone("*", 40)));
        assert!(there.beginnings.contains_key(&b""[..]));
    }

    #[test]
    fn many_notes_say_the_same_as_each_of_them_alone() {
        let mut dice = 7_u64;
        let mut below = |end: u64| {
            dice = dice.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (dice >> 33) % end
        };
        for _ in 0..3000 {
            let mut there = There { most: u64::MAX, ..There::default() };
            let key = |below: &mut dyn FnMut(u64) -> u64| (0..below(6)).map(|_| b"ab/"[below(3) as usize]).collect::<Vec<u8>>();
            let notes: Vec<_> = (0..below(12)).map(|_| (key(&mut below), below(2) == 0, 1 + below(9))).collect();
            for (key, is_beginning, until) in &notes {
                there.take(Seen::Note(&Gone { key: key.clone(), is_beginning: *is_beginning, until: *until, is_sure: true }.write()));
            }
            for _ in 0..20 {
                let (page, came) = (key(&mut below), 1 + below(10));
                let mut label = Vec::new();
                push(&mut label, came);
                [&page[..], b"", b""].iter().for_each(|text| push_text(&mut label, text));
                let fits = |key: &[u8], is_beginning: bool| if is_beginning { page.starts_with(key) } else { page == key };
                let wanted = notes.iter().any(|(key, is_beginning, until)| fits(key, *is_beginning) && *until >= came);
                assert_eq!(there.is_gone(&Label::read(&label).unwrap()), wanted, "{page:?} {came} {notes:?}");
            }
            // Whatever stands in a file that others have written, it does no harm.
            let bytes: Vec<u8> = (0..below(40)).map(|_| below(256) as u8).collect();
            there.take(Seen::Note(&bytes));
        }
    }
}
