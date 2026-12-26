use crate::Stale;
use crate::heads;
use crate::room::{PAGE, PIECE, Room};
use crate::shard::{New, Place};
use crate::store::Errand;
use crate::stored::{Body, Front, Stored};
use crate::vary::Form;
use crate::wait::{End, Fetching};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

/// Takes an answer while it comes from the application. Dropped before `commit`, it leaves nothing behind, and one of
/// those who wait fetches the page.
pub struct Fill {
    /// None: nothing is kept any more.
    job: Option<Box<Job>>,
}

pub struct Job {
    pub errand: Errand,
    pub place: Place,
    pub fetching: Arc<Fetching>,
    pub old: Option<Arc<Stored>>,
    /// It was here before, not long ago.
    pub regular: bool,
    pub draft: Option<Draft>,
}

pub struct Draft {
    front: Front,
    form: Form,
    room: Room,
    pieces: Vec<Arc<[u8]>>,
    body: Room,
    length: u64,
    /// What the application said.
    expected: Option<u64>,
}

impl Fill {
    pub(crate) fn new(job: Job) -> Self {
        Self { job: Some(Box::new(job)) }
    }

    pub(crate) fn nothing() -> Self {
        Self { job: None }
    }

    /// The head of the final answer, as `name: value\r\n`. False: the page is not kept, and nobody waits for it any more.
    pub fn head(&mut self, status: u16, lines: &[u8], now: u64) -> bool {
        let Some(job) = &mut self.job else { return false };
        job.draft = job.draft(status, lines, now);
        let kept = job.draft.is_some();
        if !kept {
            // After an error one tries at a time. All at once would not help an application in trouble.
            self.end(if status < 500 { End::NotKept } else { End::GivenUp });
        }
        kept
    }

    /// The next piece of the body. False: the page is not kept.
    pub fn piece(&mut self, piece: Arc<[u8]>, now: u64) -> bool {
        let Some(job) = &mut self.job else { return false };
        let kept = job.add(piece, now).is_some();
        if !kept {
            self.end(End::NotKept);
        }
        kept
    }

    /// The answer is complete. None: it is not in the store, for example because it was shorter than announced.
    pub fn commit(mut self, now: u64) -> Option<Arc<Stored>> {
        let draft = self.job.as_mut()?.draft.take()?;
        if draft.expected.is_some_and(|length| length != draft.length) {
            return None;
        }
        let Draft { mut front, form, room, pieces, body, length, .. } = draft;
        front.finish(length);
        let body = Arc::new(Body { pieces: pieces.into(), length, room: Some(body) });
        let stored = Arc::new(Stored { front, body, room: Some(room) });
        self.job.take()?.keep(stored.clone(), form, now).then_some(stored)
    }

    /// The application answered 304: the old page is still right, with these lines in place of its old ones.
    /// Gives the page to send. None: there was no old page.
    pub fn refresh(mut self, lines: &[u8], now: u64) -> Option<Arc<Stored>> {
        let job = self.job.as_ref()?;
        let (old, errand) = (job.old.clone()?, &job.errand);
        let lines = old.front.renewed(lines);
        let (mut front, keep) = Front::read(old.status(), &lines, &errand.head, &errand.settings, now);
        front.finish(old.length());
        let form = errand.store.numbered(front.form(&errand.head));
        let bytes = PAGE + front.bytes() + (errand.key.len() + form.text.len()) as u64;
        let room = if keep { errand.store.make_room(bytes, now) } else { None };
        let keep = room.is_some();
        let stored = Arc::new(Stored { front, body: old.body.clone(), room });
        match self.job.take_if(|_| keep) {
            Some(job) => _ = job.keep(stored.clone(), form, now),
            None => self.end(End::NotKept),
        }
        Some(stored)
    }

    /// The application failed. Gives the old page if it is good enough, and then the fetch is over. None: go on with
    /// the answer of the application, if there is one.
    pub fn fall_back(&mut self, why: Stale, now: u64) -> Option<Arc<Stored>> {
        let job = self.job.as_ref()?;
        let old = job.old.clone().filter(|old| old.good_enough(why, &job.errand.settings, now))?;
        job.errand.store.lane().stale.fetch_add(1, Relaxed);
        self.end(End::GivenUp);
        Some(old)
    }

    /// The operator does not want this page in the store. Those who wait fetch it for themselves.
    pub fn refuse(mut self) {
        self.end(End::NotKept);
    }

    fn end(&mut self, end: End) {
        if let Some(job) = self.job.take() {
            job.leave(end);
        }
    }
}

impl Drop for Fill {
    fn drop(&mut self) {
        self.end(End::GivenUp);
    }
}

impl Job {
    fn draft(&self, status: u16, lines: &[u8], now: u64) -> Option<Draft> {
        let (errand, store) = (&self.errand, &self.errand.store);
        let (front, keep) = Front::read(status, lines, &errand.head, &errand.settings, now);
        let expected = heads::value(lines, "content-length").and_then(|value| std::str::from_utf8(value).ok()?.parse().ok());
        if !keep || expected.is_some_and(|length: u64| length > store.page_limit) {
            return None;
        }
        let form = store.numbered(front.form(&errand.head));
        let bytes = PAGE + front.bytes() + (errand.key.len() + form.text.len()) as u64;
        let room = if bytes <= store.page_limit { store.make_room(bytes, now)? } else { return None };
        Some(Draft { front, form, room, pieces: Vec::new(), body: store.budget.take(0)?, length: 0, expected })
    }

    /// None: too large, no room, or somebody ended this fetch.
    fn add(&mut self, piece: Arc<[u8]>, now: u64) -> Option<()> {
        let (store, draft) = (&self.errand.store, self.draft.as_mut()?);
        let bytes = piece.len() as u64 + PIECE;
        if self.fetching.is_over() || draft.room.bytes() + draft.body.bytes() + bytes > store.page_limit {
            return None;
        }
        draft.body.join(store.make_room(bytes, now)?);
        draft.length += piece.len() as u64;
        draft.pieces.push(piece);
        Some(())
    }

    /// Puts the page into the store and ends all fetches of it. False: this one was ended before.
    fn keep(self, stored: Arc<Stored>, form: Form, now: u64) -> bool {
        let (errand, (number, asked, _)) = (self.errand, self.place);
        let mut gone = Vec::new();
        let mut shard = errand.store.part(number).write();
        if !shard.fetching.contains_key(&self.place) {
            return false;
        }
        let stopped = shard.stop(|place, _| (place.0, place.1) == (number, asked));
        shard.note(number, now, errand.store.idle).alone = false;
        shard.put(New { id: (number, form.number), key: errand.key, form, stored, regular: self.regular }, now, &mut gone);
        drop(shard);
        stopped.iter().for_each(|fetching| fetching.finish(End::Kept));
        true
    }

    fn leave(self, end: End) {
        let (number, form, _) = self.place;
        let store = &self.errand.store;
        let mut shard = store.part(number).write();
        let running = shard.fetching.remove(&self.place).is_some();
        let mut gone = None;
        if running && end == End::NotKept {
            shard.note(number, self.fetching.since, store.idle).alone = true;
            // The application has something newer, so the old page has no use any more.
            gone = self.old.as_ref().and_then(|old| shard.take_if((number, form), |stored| Arc::ptr_eq(stored, old)));
        }
        drop(shard);
        drop(gone);
        self.fetching.finish(end);
    }
}
