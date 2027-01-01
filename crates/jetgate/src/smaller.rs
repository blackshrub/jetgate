//! Texts that get smaller on their way to a visitor: which ones, for whom, and what is kept for the next one.
use crate::{
    clock,
    files::File,
    http::{self, Headers},
    known::Known,
    later::{Job, Later},
    learned::{Learned, Learner, Sample},
    memory,
    own::Own,
    part::{Part, Shared, Text},
    runtime::{give_way, here},
    socket,
};
use cache::{FORMS, Forms, KINDS, Room, Store, Stored, Which};
use compress::{Coding, Codings, Encoder, LEAST_PADDING, Then};
use config::{model::Compress, types};
use std::{
    cell::{Cell, RefCell},
    fs,
    hash::{BuildHasher, RandomState},
    io,
    rc::Rc,
    sync::{Arc, OnceLock},
};

/// Texts up to this size are made smaller once and stay like that. Longer ones are made smaller each time, while they are sent.
pub const LONGEST: u64 = 16 << 20;
/// So much of a text is done before others get their turn.
const SLICE: u64 = 32 * 1024;
/// What goes to one visitor alone gets up to three times as many bytes longer, on top of the least there is.
const PADDING: u16 = 33;
/// So many answers a worker makes smaller at the same time. Each needs memory for as long as it lasts, about so much.
const MANY: usize = 64;
const SIZE: usize = 256 * 1024;
/// The encoders wait so many seconds for the next answer.
const PATIENCE: u32 = 5;
/// One of so many answers is looked at, to see how much of it was new.
const SOME: u32 = 16;
/// The smallest form there is takes a hundred times as long as a good one, so a text has to be sent this often before it is worth it.
const OFTEN: u32 = 16;
/// How hard to try when nobody waits: for a text that is sent once more, and for one that is sent often. The good form of the others
/// is there already, because the first visitor got it. Zstandard in a good form is hardly smaller than in the first one, so it has
/// none of its own.
const WITHOUT_HURRY: [(Coding, Option<u8>, u8); 3] = [(Coding::Brotli, Some(6), 11), (Coding::Zstd, None, 19), (Coding::Gzip, None, 9)];
/// For a longer text than this, the smallest form would take ten seconds and more, and 50 MB of memory meanwhile.
const LONG: u64 = 4 << 20;
/// Nothing is worth it for a page that will soon be another one.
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
    /// What the answers of each kind have in common. Nothing if nobody wants to know.
    learned: Option<Arc<[OnceLock<Arc<Learned>>; 3]>>,
    learner: Arc<Learner>,
}

/// What an answer is written in, as far as that says what others are like.
#[derive(Clone, Copy)]
pub enum TextKind {
    Page,
    Data,
    Other,
}

impl TextKind {
    pub fn of(head: &(impl Headers + ?Sized)) -> Self {
        let name = types::bare(head.first(b"content-type").unwrap_or_default());
        let is_data = name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(b"json");
        if is_data {
            Self::Data
        } else if name.eq_ignore_ascii_case(b"text/html") {
            Self::Page
        } else {
            Self::Other
        }
    }
}

/// Header lines that depend on this request or the status of its response.
pub fn keep_body(known: &Known, status: u16) -> bool {
    let ready = known.setup.ready(known.area);
    let good = crate::exchange::is_good(known.page_status.unwrap_or(status));
    good && ready.keep_good_body
        || ready.filled.iter().any(|(name, value, always)| {
            (good || *always) && name.eq_ignore_ascii_case("cache-control") && http::has_word(&known.filled(value), "no-transform")
        })
}

impl Smaller {
    /// Nothing if all answers stay as they are. `before` is what was here with the last configuration, if it was the same.
    pub fn new(how: &Compress, learner: &Arc<Learner>, before: Option<&Self>) -> Option<Self> {
        let levels = [how.zstd, how.brotli, how.gzip];
        let is_on = Coding::ALL.into_iter().filter(|&coding| levels[coding as usize].is_some());
        let offered = is_on.fold(Codings::NONE, Codings::with);
        let (levels, types) = (levels.map(Option::unwrap_or_default), how.types.clone());
        let shares = |coding: Coding| offered.has(coding) && coding.shares(levels[coding as usize]);
        let known = before.and_then(|before| before.learned.clone());
        let learned = (how.learn && Coding::ALL.into_iter().any(shares)).then(|| known.unwrap_or_default());
        // Something that is empty must stay empty.
        let least = (how.least as u64).max(1);
        (!offered.is_empty()).then(|| Self { offered, levels, least, types, learned, learner: learner.clone() })
    }

    /// What is known about answers of this kind.
    fn learned(&self, kind: Option<TextKind>) -> Option<&Arc<Learned>> {
        Some(self.learned.as_ref()?[kind? as usize].get_or_init(|| Learned::new(self.learner.clone())))
    }

    /// The coding that takes the least time for an answer, and the number of what is known about others of its kind. Once something is
    /// known, only what is new has to be compressed, and no other coding is quicker than that.
    pub fn quickest(&self, codings: Codings, kind: Option<TextKind>) -> Option<(Coding, u32)> {
        match self.learned(kind).map_or(0, |learned| learned.number()) {
            number @ 1.. if codings.has(Coding::Gzip) => Some((Coding::Gzip, number)),
            _ => Some((codings.quickest()?, 0)),
        }
    }

    /// Whether an answer can get smaller, by what its head says.
    pub fn fits(&self, status: u16, head: &(impl Headers + ?Sized)) -> bool {
        if matches!(status, 100..=199 | 204 | 206 | 304) || !head.first(b"content-type").is_some_and(|kind| self.is_text(kind)) {
            return false;
        }
        if head.first(b"content-length").and_then(http::number).is_some_and(|length| length < self.least) {
            return false;
        }
        if !head.may_have(const { http::marks(&Compress::FIXED) }) {
            return true;
        }
        let [coding, control, digests @ ..] = &Compress::FIXED;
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

    /// A visitor can accept compressed content but ask the proxy to leave the application's response alone.
    pub fn wanted(&self, known: &Known, status: u16) -> Codings {
        let codings = compress::wanted(known.header(b"accept-encoding"), self.offered);
        if !codings.is_empty()
            && (keep_body(known, status) || known.header(b"cache-control").any(|how| http::has_word(how, "no-transform")))
        {
            return Codings::NONE;
        }
        codings
    }
}

/// How much longer each part of an answer gets that is meant for one visitor. Whoever makes a browser ask again and again, with a part of
/// the question of their own choice, and sees how long the answers are, could otherwise find out what else they say (BREACH).
///
/// It is the sum of three numbers, because a single one has a shortest and a longest length that are as frequent as all others. After some
/// hundred answers both have been there, and the length without the padding is known.
#[derive(Default)]
pub struct Padding {
    keys: RandomState,
    count: Cell<u64>,
}

impl Padding {
    /// Nobody can foresee this number.
    fn next(&self) -> usize {
        self.count.set(self.count.get() + 1);
        let random = self.keys.hash_one(self.count.get());
        LEAST_PADDING + [0, 16, 32].map(|place| usize::from((random >> place) as u16 % (PADDING + 1))).iter().sum::<usize>()
    }
}

/// An encoder, and the number of what it knows about the answers that it gets.
struct Taught {
    encoder: Encoder,
    number: u32,
}

/// The encoders of a worker.
#[derive(Default)]
pub struct Encoders {
    padding: Padding,
    spare: RefCell<Vec<Taught>>,
    busy: Cell<usize>,
    /// The most that were busy at the same time since the last look.
    most: Cell<usize>,
    /// For how many seconds nobody has needed one.
    idle: Cell<u32>,
    /// Counts the answers that something is known about.
    turn: Cell<u32>,
    /// Those who have begun here to gather answers, to learn from them.
    waiting: RefCell<Vec<Arc<Learned>>>,
}

impl Encoders {
    fn take(&self, coding: Coding, level: u8, number: u32, learned: Option<&Arc<Learned>>) -> Option<Taught> {
        if self.busy.get() >= MANY.min(memory::room_here() / SIZE) {
            here().lacks_encoders();
            return None;
        }
        here().has_encoder(true);
        self.busy.set(self.busy.get() + 1);
        self.most.set(self.most.get().max(self.busy.get()));
        let mut spare = self.spare.borrow_mut();
        // The last one that was used is still in the cache of the processor.
        let fits = |taught: &Taught| taught.encoder.is_for(coding, level);
        let at = spare.iter().rposition(|taught| taught.number == number && fits(taught)).or_else(|| spare.iter().rposition(fits));
        let mut taught = at.map_or_else(|| Taught { encoder: Encoder::new(coding, level), number: 0 }, |at| spare.remove(at));
        if taught.number != number {
            let (common, number) = learned.filter(|_| number > 0).map_or((None, 0), |learned| learned.common());
            taught.encoder.share(common);
            taught.number = number;
        }
        Some(taught)
    }

    fn keep(&self, taught: Taught) {
        here().has_encoder(false);
        self.busy.set(self.busy.get() - 1);
        self.idle.set(0);
        if !memory::is_short() {
            self.spare.borrow_mut().push(taught);
        }
    }

    /// What is to be learned from an answer.
    fn lesson(&self, known: &Known, number: u32, learned: &Arc<Learned>) -> Option<Lesson> {
        if let Some((sample, is_first)) = learned.sample(known) {
            if is_first {
                self.waiting.borrow_mut().push(learned.clone());
            }
            return Some(Lesson::Sample(sample));
        }
        if number == 0 {
            return None;
        }
        self.turn.set(self.turn.get().wrapping_add(1));
        self.turn.get().is_multiple_of(SOME).then(|| Lesson::Count(learned.clone()))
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
        let mut waiting = self.waiting.borrow_mut();
        waiting.retain(|learned| learned.is_waiting(here().now()));
        spare.is_empty() && busy == 0 && waiting.is_empty()
    }
}

/// What is to be learned from an answer: what others will have in common with it, or only how much of it was new.
enum Lesson {
    Sample(Sample),
    Count(Arc<Learned>),
}

/// Makes the body of one answer smaller.
pub struct Press {
    pub coding: Coding,
    encoders: Rc<Encoders>,
    taught: Option<Taught>,
    lesson: Option<Lesson>,
    is_personal: bool,
}

impl Press {
    /// Gets ready for a body, whose length may be known. Nothing if it is better to leave it as it is. The kind is only of interest if
    /// each visitor gets an answer of their own.
    pub fn begin(known: &Known, codings: Codings, length: Option<u64>, is_personal: bool, kind: Option<TextKind>) -> Option<Self> {
        let smaller = known.setup.ready(known.area).smaller.as_ref()?;
        if length.is_some_and(|length| length < smaller.least) {
            return None;
        }
        let (encoders, learned) = (&known.setup.encoders, smaller.learned(kind));
        let (coding, number) = smaller.quickest(codings, kind)?;
        let mut taught = encoders.take(coding, smaller.levels[coding as usize], number, learned)?;
        known.setup.tidy();
        taught.encoder.begin(length);
        if is_personal {
            taught.encoder.pad(encoders.padding.next());
        }
        let lesson = learned.and_then(|learned| encoders.lesson(known, number, learned));
        Some(Self { coding, encoders: encoders.clone(), taught: Some(taught), lesson, is_personal })
    }

    /// Adds a part of the body, and returns what comes out of it. It goes out alone, so others can see how long each part is.
    pub fn add(&mut self, text: &[u8], then: Then) -> Text {
        if let Some(taught) = self.taught.as_mut().filter(|_| self.is_personal) {
            taught.encoder.pad(self.encoders.padding.next());
        }
        let mut out = Text::new();
        self.write(text, then, &mut out);
        out
    }

    fn write(&mut self, text: &[u8], then: Then, out: &mut Vec<u8>) {
        let Some(Taught { encoder, .. }) = &mut self.taught else { return };
        encoder.add(text, then, out);
        match self.lesson.take() {
            Some(Lesson::Sample(sample)) => self.lesson = sample.add(text, then).map(Lesson::Sample),
            // An answer that comes in parts says less.
            Some(Lesson::Count(learned)) if then == Then::Nothing => {
                encoder.new_bytes().into_iter().for_each(|new| learned.count(text.len(), new));
            }
            _ => {}
        }
    }
}

impl Drop for Press {
    fn drop(&mut self) {
        if let Some(taught) = self.taught.take() {
            self.encoders.keep(taught);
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
struct FormOfPage(Arc<Stored>, Which, Own);

impl Shared for FormOfPage {
    fn bytes(&self) -> &[u8] {
        self.0.forms().bytes(self.1)
    }

    fn file(&self) -> Option<Arc<fs::File>> {
        self.2.file(self.bytes())
    }
}

pub fn form_of_page(page: &Arc<Stored>, which: Which) -> Rc<dyn Shared> {
    Rc::new(FormOfPage(page.clone(), which, Own::default()))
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

    pub fn form(&self, which: Which) -> Rc<dyn Shared> {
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

    pub fn parts(&self) -> Parts<'_> {
        match self {
            Self::Page(page, _) => Parts::Page(page.pieces(), 0),
            Self::File(file) => Parts::File(file, 0),
        }
    }

    /// Makes a form of all of it. Nothing if there is no encoder free.
    pub async fn press(&self, known: &Known<'_>, codings: Codings) -> io::Result<Option<Vec<u8>>> {
        let (length, mut at, mut out) = (self.length(), 0, Vec::new());
        let Some(mut press) = Press::begin(known, codings, Some(length), self.is_personal(known), None) else { return Ok(None) };
        let mut parts = self.parts();
        loop {
            let part = parts.next().await?;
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

/// Where to continue reading a page or file after the worker has given way.
pub enum Parts<'a> {
    Page(&'a [Arc<[u8]>], usize),
    File(&'a File, u64),
}

impl Parts<'_> {
    pub async fn next(&mut self) -> io::Result<Part> {
        match self {
            Self::Page(pieces, offset) => {
                while let Some((piece, rest)) = pieces.split_first() {
                    if *offset < piece.len() {
                        let start = *offset;
                        *offset = piece.len().min(start + SLICE as usize);
                        return Ok(Part::shared(Rc::new(piece.clone()), start, *offset));
                    }
                    *pieces = rest;
                    *offset = 0;
                }
                Ok(Part::EMPTY)
            }
            Self::File(file, at) => {
                let range = *at..file.length.min(*at + SLICE);
                let part = match file.part(&range) {
                    Some(part) => part,
                    None => socket::read(file.on_disk()?, range).await?,
                };
                *at += part.len() as u64;
                Ok(part)
            }
        }
    }
}

/// Makes better forms, one after the other, and lets everybody else go first.
pub struct Improver {
    good: Later,
    /// These take so long that the good ones do not wait for them.
    best: Later,
}

impl Default for Improver {
    fn default() -> Self {
        Self { good: Later::new("smaller", 19), best: Later::new("smallest", 19) }
    }
}

impl Improver {
    /// Counts that a text was sent, and has a better form of it made if it is worth it. `own` is the count of this worker.
    pub fn look(
        &self,
        own: Option<&Cell<u32>>,
        codings: Codings,
        (forms, length): (&Forms, u64),
        job: impl FnOnce(Which, u8) -> Option<Job>,
    ) {
        let Some(uses) = forms.count_use(own) else { return };
        let Some((coding, good, best)) = WITHOUT_HURRY.into_iter().find(|(coding, ..)| codings.has(*coding)) else { return };
        let is_better = uses >= OFTEN && length <= LONG;
        let which = Which { kind: coding as usize, is_better };
        let (level, line) = if is_better { (Some(best), &self.best) } else { (good, &self.good) };
        if let Some(level) = level
            && forms.ask_for(which)
            && !job(which, level).is_some_and(|job| line.add(job))
        {
            // There is too much to do already, or it is too late for this one. Somebody may ask again.
            forms.give_up(which);
        }
    }

    pub fn look_at_page(&self, own: Option<&Cell<u32>>, codings: Codings, page: &Arc<Stored>, store: &Store, known: &Known) {
        if is_personal(page, known) {
            return;
        }
        self.look(own, codings, (page.forms(), page.length()), |which, level| {
            let (page, store) = (page.is_fresh(clock::since_1970() + SOON).then(|| Arc::downgrade(page))?, store.clone());
            Some(Box::new(move || {
                let Some(page) = page.upgrade() else { return };
                let room = |bytes| store.room(bytes, clock::since_1970());
                make(page.forms(), which, level, page.pieces().iter().map(|piece| &piece[..]), room);
            }))
        });
    }
}

/// Makes a form of a text whose parts are all here, if there is room for it. Nobody needs a good one any more where the best one was
/// quicker.
pub fn make<'a>(
    forms: &Forms,
    which: Which,
    level: u8,
    parts: impl Iterator<Item = &'a [u8]> + Clone,
    room: impl FnOnce(u64) -> Option<Room>,
) {
    if !forms.bytes(Which { is_better: true, ..which }).is_empty() {
        return;
    }
    let bytes = at_once(which, level, parts);
    if let Some(room) = room(bytes.len() as u64 + FORMS) {
        forms.add(which, bytes, room);
    }
}

fn at_once<'a>(which: Which, level: u8, parts: impl Iterator<Item = &'a [u8]> + Clone) -> Vec<u8> {
    let (mut encoder, mut out) = (Encoder::new(Coding::ALL[which.kind], level), Vec::new());
    encoder.begin(Some(parts.clone().map(|part| part.len() as u64).sum()));
    parts.for_each(|part| encoder.add(part, Then::More, &mut out));
    encoder.add(b"", Then::Nothing, &mut out);
    out
}

#[test]
fn a_page_continues_within_a_piece_and_across_empty_ones() {
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };
    let mut first = vec![b'a'; SLICE as usize];
    first.push(b'b');
    let pieces = [Arc::from(first), Arc::from(&b""[..]), Arc::from(&b"cd"[..])];
    let mut parts = Parts::Page(&pieces, 0);
    let mut next = || {
        let Poll::Ready(Ok(part)) = pin!(parts.next()).poll(&mut Context::from_waker(Waker::noop())) else { panic!() };
        part
    };
    assert_eq!(&*next(), &[b'a'; SLICE as usize]);
    assert_eq!(&*next(), b"b");
    assert_eq!(&*next(), b"cd");
    assert!(next().is_empty());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shortest_and_the_longest_padding_are_rare() {
        let padding = Padding::default();
        let (least, most) = (LEAST_PADDING, LEAST_PADDING + 3 * usize::from(PADDING));
        let all: Vec<_> = (0..20_000).map(|_| padding.next()).collect();
        assert!(all.iter().all(|length| (least..=most).contains(length)));
        // Of a single number, one in ten would be there.
        let near = all.iter().filter(|&&length| length < least + 5 || length > most - 5).count();
        assert!(near < 200, "{near}");
        let middle = all.iter().sum::<usize>() / all.len();
        assert!(middle.abs_diff((least + most) / 2) <= 1, "{middle}");
    }
}
