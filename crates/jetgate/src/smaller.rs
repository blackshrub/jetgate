//! Texts that get smaller on their way to a visitor: which ones, for whom, and what is kept for the next one.
use crate::{
    clock,
    files::File,
    http::{self, Headers},
    known::Known,
    part::{Part, Text},
    runtime::give_way,
    socket,
};
use cache::{FORMS, Forms, KINDS, Room, Store, Stored, Which};
use compress::{Coding, Codings, Encoder, LEAST_PADDING, Then};
use config::{model::Compress, types};
use std::{
    cell::{Cell, RefCell},
    hash::{BuildHasher, RandomState},
    io,
    rc::Rc,
    sync::{Arc, OnceLock, mpsc},
    thread,
};

/// Texts up to this size are made smaller once and stay like that. Longer ones are made smaller each time, while they are sent.
pub const LONGEST: u64 = 16 << 20;
/// So much of a text is done before others get their turn.
const SLICE: u64 = 32 * 1024;
/// An answer for one visitor gets this much longer at most, on top of the least there is.
const PADDING: u64 = 100;
/// So many answers a worker makes smaller at the same time. Each needs memory for as long as it lasts.
const MANY: usize = 64;
/// The encoders wait so many seconds for the next answer.
const PATIENCE: u32 = 5;
/// Once a worker has sent a form this often, a better one is worth its time,
const OFTEN: u32 = 32;
/// but not for longer texts, nor for a page that will soon be another one.
const NOT_BETTER: u64 = 2 << 20;
const SOON: u64 = 10_000;

type Levels = [u8; Coding::ALL.len()];

const _: () = assert!(Coding::ALL.len() == KINDS);

/// Which answers of a block get smaller, and how.
pub struct Smaller {
    pub offered: Codings,
    levels: Levels,
    /// Shorter ones stay as they are.
    least: u64,
    /// More types than those that are texts anyway.
    types: Vec<String>,
}

/// Headers of answers that may have to stay as they are. The last ones say which bytes an answer has.
const FIXED: [&[u8]; 6] = [b"content-encoding", b"cache-control", b"digest", b"repr-digest", b"content-md5", b"content-digest"];

impl Smaller {
    /// Nothing if all answers stay as they are.
    pub fn new(how: &Compress) -> Option<Self> {
        let levels = [how.zstd, how.brotli, how.gzip];
        let is_on = Coding::ALL.into_iter().filter(|&coding| levels[coding as usize].is_some());
        let offered = is_on.fold(Codings::NONE, Codings::with);
        let (levels, types) = (levels.map(Option::unwrap_or_default), how.types.clone());
        // Something that is empty must stay empty.
        (!offered.is_empty()).then_some(Self { offered, levels, least: (how.least as u64).max(1), types })
    }

    /// Whether an answer can get smaller, by what its head says.
    pub fn fits(&self, status: u16, head: &(impl Headers + ?Sized)) -> bool {
        if matches!(status, 100..=199 | 204 | 206 | 304) || !head.first(b"content-type").is_some_and(|kind| self.is_text(kind)) {
            return false;
        }
        if head.first(b"content-length").and_then(http::number).is_some_and(|length| length < self.least) {
            return false;
        }
        if !head.may_have(const { http::marks(&FIXED) }) {
            return true;
        }
        let [coding, control, digests @ ..] = &FIXED;
        let is_smaller = head.all(coding).any(|how| !how.eq_ignore_ascii_case(b"identity"));
        let is_fixed = || head.all(control).any(|how| http::has_word(how, "no-transform"));
        !is_smaller && !is_fixed() && !digests.iter().any(|name| head.all(name).next().is_some())
    }

    /// The same for a file.
    pub fn fits_file(&self, kind: &str, length: u64) -> bool {
        length >= self.least && self.is_text(kind.as_bytes())
    }

    fn is_text(&self, kind: &[u8]) -> bool {
        types::is_text(kind) || self.types.iter().any(|more| more.as_bytes().eq_ignore_ascii_case(types::bare(kind)))
    }

    /// What this visitor likes best.
    pub fn wanted(&self, known: &Known) -> Codings {
        compress::wanted(known.header(b"accept-encoding"), self.offered)
    }
}

/// How much longer an answer gets that is meant for one visitor. Whoever makes a browser ask again and again, with a part of the
/// question of their own choice, and sees how long the answers are, could otherwise find out what else they say (BREACH).
#[derive(Default)]
pub struct Padding {
    keys: RandomState,
    count: Cell<u64>,
}

impl Padding {
    /// Nobody can foresee this number.
    fn next(&self) -> usize {
        self.count.set(self.count.get() + 1);
        LEAST_PADDING + (self.keys.hash_one(self.count.get()) % PADDING) as usize
    }
}

/// The encoders of a worker.
#[derive(Default)]
pub struct Encoders {
    padding: Padding,
    spare: RefCell<Vec<Encoder>>,
    busy: Cell<usize>,
    /// The most that were busy at the same time since the last look.
    most: Cell<usize>,
    /// For how many seconds nobody has needed one.
    idle: Cell<u32>,
}

impl Encoders {
    fn take(&self, coding: Coding, level: u8) -> Option<Encoder> {
        if self.busy.get() >= MANY {
            return None;
        }
        self.busy.set(self.busy.get() + 1);
        self.most.set(self.most.get().max(self.busy.get()));
        let mut spare = self.spare.borrow_mut();
        // The last one that was used is still in the cache of the processor.
        let at = spare.iter().rposition(|encoder| encoder.is_for(coding, level));
        Some(at.map_or_else(|| Encoder::new(coding, level), |at| spare.remove(at)))
    }

    fn keep(&self, encoder: Encoder) {
        self.busy.set(self.busy.get() - 1);
        self.idle.set(0);
        self.spare.borrow_mut().push(encoder);
    }

    /// Gives the memory back of those that are not needed. Called every second as long as there are any, which it says.
    pub fn tidy(&self) -> bool {
        self.idle.set(self.idle.get() + 1);
        let (busy, most) = (self.busy.get(), self.most.get());
        let mut spare = self.spare.borrow_mut();
        if self.idle.get() > PATIENCE {
            *spare = Vec::new();
        } else if self.idle.get() == 1 {
            // One of each kind stays, so that a single visitor does not have to wait for a new one.
            let extra = (spare.len() + busy).saturating_sub(most.max(Coding::ALL.len()));
            spare.drain(..extra);
        }
        self.most.set(busy);
        spare.is_empty() && busy == 0
    }
}

/// Makes the body of one answer smaller.
pub struct Press {
    pub coding: Coding,
    encoders: Rc<Encoders>,
    encoder: Option<Encoder>,
}

impl Press {
    /// Gets ready for a body, whose length may be known. Nothing if it is better to leave it as it is.
    pub fn begin(known: &Known, codings: Codings, length: Option<u64>, is_personal: bool) -> Option<Self> {
        let smaller = known.setup.ready(known.area).smaller.as_ref()?;
        let coding = codings.quickest().filter(|_| length.is_none_or(|length| length >= smaller.least))?;
        let mut encoder = known.setup.encoders.take(coding, smaller.levels[coding as usize])?;
        known.setup.tidy();
        encoder.begin(length);
        if is_personal {
            encoder.pad(known.setup.encoders.padding.next());
        }
        Some(Self { coding, encoders: known.setup.encoders.clone(), encoder: Some(encoder) })
    }

    /// Adds a part of the body, and returns what comes out of it.
    pub fn add(&mut self, text: &[u8], then: Then) -> Text {
        let mut out = Text::new();
        self.write(text, then, &mut out);
        out
    }

    fn write(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        if let Some(encoder) = &mut self.encoder {
            encoder.add(text, then, out);
        }
    }
}

impl Drop for Press {
    fn drop(&mut self) {
        if let Some(encoder) = self.encoder.take() {
            self.encoders.keep(encoder);
        }
    }
}

/// A text that is here from its start to its end, and that keeps its smaller forms.
pub enum Whole {
    /// A page, and the store that it lies in.
    Page(Arc<Stored>, Option<Store>),
    File(Rc<File>),
}

/// One of the forms of a page.
struct FormOfPage(Arc<Stored>, Which);

impl AsRef<[u8]> for FormOfPage {
    fn as_ref(&self) -> &[u8] {
        self.0.forms().bytes(self.1)
    }
}

pub fn form_of_page(page: &Arc<Stored>, which: Which) -> Rc<dyn AsRef<[u8]>> {
    Rc::new(FormOfPage(page.clone(), which))
}

/// The smallest form that is there already.
pub fn smallest(forms: &Forms, codings: Codings) -> Option<Which> {
    forms.smallest(|kind| codings.has(Coding::ALL[kind]))
}

/// Whether each visitor has an own page here.
fn is_personal(page: &Stored, known: &Known) -> bool {
    known.setup.ready(known.area).keeps_personal
        || page.vary().is_some_and(|names| ["cookie", "authorization"].iter().any(|name| http::has_word(names, name)))
}

impl Whole {
    pub fn forms(&self) -> &Forms {
        match self {
            Self::Page(page, _) => page.forms(),
            Self::File(file) => file.forms(),
        }
    }

    pub fn length(&self) -> u64 {
        match self {
            Self::Page(page, _) => page.length(),
            Self::File(file) => file.length,
        }
    }

    pub fn form(&self, which: Which) -> Rc<dyn AsRef<[u8]>> {
        match self {
            Self::Page(page, _) => form_of_page(page, which),
            Self::File(file) => file.form(which),
        }
    }

    /// Whether it may say something that is only meant for one visitor.
    fn is_personal(&self, known: &Known) -> bool {
        match self {
            Self::Page(page, _) => is_personal(page, known),
            Self::File(_) => false,
        }
    }

    /// Room for a form of this many bytes.
    pub fn room(&self, bytes: usize) -> Option<Room> {
        match self {
            Self::Page(_, store) => store.as_ref()?.room(bytes as u64 + FORMS, clock::since_1970()),
            Self::File(file) => file.room(bytes as u64 + FORMS),
        }
    }

    /// A part of it, from this place on.
    pub async fn part(&self, at: u64) -> io::Result<Part> {
        let end = self.length().min(at + SLICE);
        match self {
            Self::Page(page, _) => {
                let mut start = 0;
                for piece in page.pieces() {
                    let next = start + piece.len() as u64;
                    if at < next {
                        return Ok(Part::shared(Rc::new(piece.clone()), (at - start) as usize, (end.min(next) - start) as usize));
                    }
                    start = next;
                }
                Ok(Part::EMPTY)
            }
            Self::File(file) => match file.part(&(at..end)) {
                Some(part) => Ok(part),
                None => socket::read(file.descriptor(), at..end).await,
            },
        }
    }

    /// Makes a form of all of it. Nothing if there is no encoder free.
    pub async fn press(&self, known: &Known<'_>, codings: Codings) -> io::Result<Option<Vec<u8>>> {
        let (length, mut at, mut out) = (self.length(), 0, Vec::new());
        let Some(mut press) = Press::begin(known, codings, Some(length), self.is_personal(known)) else { return Ok(None) };
        loop {
            let part = self.part(at).await?;
            at += part.len() as u64;
            let is_last = at >= length;
            press.write(&part, if is_last { Then::Nothing } else { Then::More }, &mut out);
            if is_last {
                // A file may have been changed meanwhile.
                let is_right = if let Self::File(file) = self { file.is_unchanged() } else { true };
                return Ok(is_right.then_some(out));
            }
            give_way().await;
        }
    }
}

/// Makes the smallest forms there are, one after the other, while nobody else needs the processor.
#[derive(Default)]
pub struct Improver(OnceLock<mpsc::SyncSender<Job>>);

type Job = Box<dyn FnOnce() + Send>;

impl Improver {
    /// Counts how often a form was sent, and has a better one made if it is worth it.
    pub fn look(&self, uses: &Cell<u32>, codings: Codings, forms: &Forms, length: u64, job: impl FnOnce(Coding, u8) -> Option<Job>) {
        let count = uses.get().wrapping_add(1);
        uses.set(count);
        if !count.is_multiple_of(OFTEN) || length > NOT_BETTER {
            return;
        }
        // gzip at its best is hardly smaller than it is anyway.
        let Some((coding, level)) = [(Coding::Brotli, 11), (Coding::Zstd, 19)].into_iter().find(|(coding, _)| codings.has(*coding)) else {
            return;
        };
        if forms.ask_for_better(coding as usize)
            && let Some(job) = job(coding, level)
        {
            // If there is too much to do already, the form stays as it is.
            let _ = self.0.get_or_init(begin).try_send(job);
        }
    }

    pub fn look_at_page(&self, uses: &Cell<u32>, codings: Codings, page: &Arc<Stored>, store: &Store, known: &Known) {
        if is_personal(page, known) {
            return;
        }
        self.look(uses, codings, page.forms(), page.length(), |coding, level| {
            let (page, store) = (page.is_fresh(clock::since_1970() + SOON).then(|| Arc::downgrade(page))?, store.clone());
            Some(Box::new(move || {
                let Some(page) = page.upgrade() else { return };
                let bytes = at_once(coding, level, page.pieces().iter().map(|piece| &piece[..]));
                if let Some(room) = store.room(bytes.len() as u64 + FORMS, clock::since_1970()) {
                    page.forms().add_better(coding as usize, bytes, room);
                }
            }))
        });
    }
}

/// Lets everybody else go first.
fn be_last() {
    // SAFETY: both only change how this thread is served, and all zeros is a parameter.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        libc::sched_setscheduler(0, libc::SCHED_IDLE, &std::mem::zeroed());
    }
}

fn begin() -> mpsc::SyncSender<Job> {
    let (sender, jobs) = mpsc::sync_channel::<Job>(256);
    let work = move || {
        be_last();
        jobs.into_iter().for_each(|job| job());
    };
    // Without a thread every job is refused, and the forms stay as they are.
    let _ = thread::Builder::new().name("smaller".to_owned()).spawn(work);
    sender
}

/// Makes a form of a text whose parts are all here.
pub fn at_once<'a>(coding: Coding, level: u8, parts: impl Iterator<Item = &'a [u8]> + Clone) -> Vec<u8> {
    let (mut encoder, mut out) = (Encoder::new(coding, level), Vec::new());
    encoder.begin(Some(parts.clone().map(|part| part.len() as u64).sum()));
    parts.for_each(|part| encoder.add(part, Then::More, &mut out));
    encoder.add(b"", Then::Nothing, &mut out);
    out
}
