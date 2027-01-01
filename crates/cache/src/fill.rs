use crate::coming::{Coming, Growing};
use crate::room::{PAGE, PIECE, Room};
use crate::shard::{New, Place};
use crate::store::Errand;
use crate::stored::{Body, Front, IN_PARTS, Stored};
use crate::vary::Form;
use crate::wait::{End, Fetching};
use crate::{Arrived, Found, PageId, Stale, heads, rules};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};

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
    /// The last answer could not be kept.
    pub alone: bool,
    /// Only this visitor gets no page that is kept, so the old one stays.
    pub spares_old: bool,
    pub draft: Option<Draft>,
}

pub struct Draft {
    front: Front,
    form: Form,
    room: Room,
    pieces: Vec<Arc<[u8]>>,
    // Used only if unusually small pieces exhaust the space for their bookkeeping.
    pending: Vec<u8>,
    body: Arc<Room>,
    length: u64,
    /// What the application said.
    expected: Option<u64>,
    /// The same page for those who send it while it comes in.
    growing: Option<Arc<Growing>>,
}

/// Pages in smaller pieces than this are put together in larger ones.
const SMALL: u64 = 64 * 1024;
const LARGE: usize = 256 * 1024;

impl Fill {
    pub(crate) fn new(job: Job) -> Self {
        Self { job: Some(Box::new(job)) }
    }

    pub(crate) fn nothing() -> Self {
        Self { job: None }
    }

    /// Whether the answer will probably be kept. If not, the request goes to the application best as the visitor sent it.
    pub fn is_likely(&self) -> bool {
        self.job.as_ref().is_some_and(|job| !job.alone)
    }

    /// The page as the others see it who send it already. Nothing before its head is here, or if nobody knows its length.
    pub fn coming(&self) -> Option<Coming> {
        self.job.as_ref()?.draft.as_ref()?.growing.clone().map(Coming::new)
    }

    /// After `Found::Behind`: what was found behind the store, if it was still there. Says how the request goes on.
    pub fn arrive(mut self, page: Option<Arrived>, now: u64) -> Found {
        let Some(job) = &mut self.job else { return Found::Fetch(self) };
        let store = job.errand.store.clone();
        let Some((stored, form)) = page.and_then(|page| page.settle(&job.errand, now)) else {
            store.lane().misses.fetch_add(1, Relaxed);
            return Found::Fetch(self);
        };
        let (stored, is_kept) = (Arc::new(stored), !job.fetching.is_over());
        if stored.is_fresh(now) && is_kept {
            store.lane().hits.fetch_add(1, Relaxed);
            match self.job.take_if(|_| stored.room.is_some()) {
                Some(job) => _ = job.keep(stored.clone(), form, now),
                // Without room it is only for this request. It still lies behind the store.
                None => self.job.take().into_iter().for_each(|job| job.leave(End::NotKept)),
            }
            return Found::Fresh(stored);
        }
        store.lane().misses.fetch_add(1, Relaxed);
        if !is_kept {
            // Somebody has taken it out in the meantime.
            return Found::Fetch(self);
        }
        job.show(&stored, form, now);
        job.old = Some(stored.clone());
        let usable = stored.good_enough(Stale::Updating, &job.errand.settings, now);
        Found::Renew { old: stored, usable, fill: self }
    }

    /// The head of the final answer, as `name: value\r\n`. False: the page is not kept, and nobody waits for it any more.
    pub fn head(&mut self, status: u16, lines: &[u8], now: u64) -> bool {
        self.start(status, lines, now, status != IN_PARTS)
    }

    /// The same for a page that is kept in parts: under its key stands only what tells where they are. The lines are those of the page,
    /// but without its length.
    pub fn head_in_parts(&mut self, lines: &[u8], now: u64) -> bool {
        self.start(IN_PARTS, lines, now, true)
    }

    fn start(&mut self, status: u16, lines: &[u8], now: u64, is_whole: bool) -> bool {
        let Some(job) = &mut self.job else { return false };
        job.draft = if is_whole { job.draft(status, lines, now) } else { None };
        if job.draft.is_none() {
            job.spares_old = job.is_only_for_them(status, lines, now);
            // After an error one tries at a time. All at once would not help an application in trouble.
            self.end(if status < 500 { End::NotKept } else { End::GivenUp });
            return false;
        }
        true
    }

    /// The next piece of the body. With the first one, those who wait can start to send the page. False: the page is not kept, and
    /// nobody else sends it.
    pub fn piece(&mut self, piece: Arc<[u8]>, now: u64) -> bool {
        let Some(job) = &mut self.job else { return false };
        let kept = job.add(piece, now).is_some();
        if !kept {
            self.end(End::NotKept);
        }
        kept
    }

    /// For the visitor who gets the pieces while they come in. The limit counts them until this is gone.
    pub fn room(&self) -> Option<Arc<Room>> {
        Some(self.job.as_ref()?.draft.as_ref()?.body.clone())
    }

    /// The answer is complete. None: it is not in the store, for example because it was shorter than announced.
    pub fn commit(mut self, now: u64) -> Option<Arc<Stored>> {
        let job = self.job.as_mut()?;
        // On a short response leave the draft in place so Drop can wake readers with a failure.
        let draft = job.draft.as_ref()?;
        if draft.expected.is_some_and(|length| length != draft.length) {
            return None;
        }
        let Draft { mut front, form, room, pieces, body, length, growing, .. } = job.draft.take()?;
        body.shrink(length + PIECE * pieces.len() as u64);
        front.finish(length);
        let job = self.job.take()?;
        // Many applications make the same page again and again. Then all that was made of the old one is still right.
        let same =
            job.old.as_ref().map(|old| &old.body).filter(|old| old.room.is_some() && old.length == length && is_same(&old.pieces, &pieces));
        let new = || Arc::new(Body { pieces: tidy(pieces, length), length, room: Some(body), forms: OnceLock::new() });
        let stored = Arc::new(Stored { front, body: same.cloned().unwrap_or_else(new), room: Some(room) });
        let is_kept = job.keep(stored.clone(), form, now);
        // Whoever has waited for its end finds it in the store now.
        if let Some(growing) = growing {
            growing.finish(true);
        }
        is_kept.then_some(stored)
    }

    /// The application answered 304: the old page is still right, with these lines in place of its old ones.
    /// Gives the page to send. None: there was no old page.
    pub fn refresh(self, lines: &[u8], now: u64) -> Option<Arc<Stored>> {
        self.refresh_if(lines, now, |_, _| true)
    }

    /// Like `refresh`, but the operator can leave the new answer out of the store after seeing its status and combined headers.
    pub fn refresh_if(mut self, lines: &[u8], now: u64, may_keep: impl FnOnce(u16, &[u8]) -> bool) -> Option<Arc<Stored>> {
        let job = self.job.as_ref()?;
        let (old, errand) = (job.old.clone()?, &job.errand);
        let lines = old.front.renewed(lines);
        let (mut front, keep) = Front::read(old.status(), &lines, &errand.head, &errand.settings, job.fetching.since, now);
        front.finish(old.length());
        let form = errand.store.numbered(front.form(&errand.head));
        let bytes = PAGE + front.bytes() + (errand.key.len() + form.text.len()) as u64;
        // A disk read can serve the current request even when its body did not fit in memory.
        let left_out = keep && !may_keep(old.status(), &lines);
        let room = if keep && !left_out && old.body.room.is_some() { errand.store.make_room(bytes, now) } else { None };
        let keep = room.is_some();
        let stored = Arc::new(Stored { front, body: old.body.clone(), room });
        match self.job.take_if(|_| keep) {
            Some(job) => _ = job.keep(stored.clone(), form, now),
            None if left_out => self.leave_out(),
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

    /// The operator does not want what this visitor gets in the store. Those who wait fetch it for themselves.
    pub fn leave_out(mut self) {
        self.job.iter_mut().for_each(|job| job.spares_old = true);
        self.end(End::NotKept);
    }

    /// This page is not for the store. Those who wait fetch it for themselves.
    pub fn refuse(mut self) {
        self.end(End::NotKept);
    }

    /// This answer is not kept, but the next one can be if it is asked for in another way. So the page is likely again, if it may be kept at
    /// all.
    pub fn leave_to_next(mut self, lines: &[u8], now: u64) {
        let Some(job) = &self.job else { return };
        let (errand, number) = (&job.errand, job.place.0);
        let may_stay = rules::timing(200, &errand.head, lines, &errand.settings, job.fetching.since, now).1.is_some();
        if may_stay {
            errand.store.part(number).write().note(number, now, errand.store.idle()).alone = false;
        }
        self.end(if may_stay { End::GivenUp } else { End::NotKept });
    }

    fn end(&mut self, end: End) {
        let Some(job) = self.job.take() else { return };
        if let Some(behind) = job.errand.store.behind().filter(|_| end == End::NotKept && !job.spares_old) {
            behind.outdated(&job.errand.key, &job.errand.head, job.fetching.since);
        }
        job.leave(end);
    }
}

impl Drop for Fill {
    fn drop(&mut self) {
        self.end(End::GivenUp);
    }
}

impl Job {
    /// Whether only the request stands against keeping this answer, such as a password that came with it.
    fn is_only_for_them(&self, status: u16, lines: &[u8], now: u64) -> bool {
        let life = |request| rules::timing(status, request, lines, &self.errand.settings, self.fetching.since, now).1;
        life(&self.errand.head).is_none() && life(b"").is_some()
    }

    fn draft(&self, status: u16, lines: &[u8], now: u64) -> Option<Draft> {
        let (errand, store) = (&self.errand, &self.errand.store);
        let (front, keep) = Front::read(status, lines, &errand.head, &errand.settings, self.fetching.since, now);
        let expected = heads::value(lines, "content-length").and_then(|value| std::str::from_utf8(value).ok()?.parse().ok());
        if !keep || expected.is_some_and(|length: u64| length > store.page_limit()) {
            return None;
        }
        let form = store.numbered(front.form(&errand.head));
        let bytes = PAGE + front.bytes() + (errand.key.len() + form.text.len()) as u64;
        // The first piece goes out at once. Reserve enough slots for the rest even under memory pressure.
        let length = expected.unwrap_or(0);
        let all = if length == 0 { 0 } else { length.checked_add(PIECE * (1 + (length - 1).div_ceil(LARGE as u64)))? };
        if bytes.checked_add(all)? > store.page_limit() {
            return None;
        }
        let (room, body) = (store.make_room(bytes, now)?, Arc::new(store.make_room(all, now)?));
        let growing = expected.map(|length| Growing::new(front.clone(), form.clone(), length, body.clone()));
        Some(Draft { front, form, room, pieces: Vec::new(), pending: Vec::new(), body, length: 0, expected, growing })
    }

    /// None: too large, no room, or somebody ended this fetch.
    fn add(&mut self, mut piece: Arc<[u8]>, now: u64) -> Option<()> {
        let (store, draft) = (&self.errand.store, self.draft.as_mut()?);
        let (bytes, is_over) = (piece.len() as u64, self.fetching.is_over());
        draft.length = draft.length.checked_add(bytes)?;
        match (&draft.growing, draft.expected) {
            (Some(growing), Some(expected)) => {
                // Two hold it here: the draft, and the fetch that it was shown to.
                let is_sent = Arc::strong_count(growing) > 2;
                if draft.length > expected || is_over && !is_sent {
                    return None;
                }
                if bytes == 0 {
                    return Some(());
                }
                // Every piece costs space in both lists. When that would exceed the budget,
                // gather a full block instead, so readers of a page already in flight still get it all.
                let left = expected - draft.length;
                let slots = draft.pieces.len() as u64 + 1 + left.div_ceil(LARGE as u64);
                if slots > (draft.body.bytes() - expected) / PIECE {
                    let fits = draft.room.bytes() + draft.body.bytes() <= store.page_limit().saturating_sub(PIECE);
                    if fits
                        && draft.pending.is_empty()
                        && let Some(extra) = store.budget.take(PIECE)
                    {
                        draft.body.join(extra);
                    } else {
                        draft.pending.extend_from_slice(&piece);
                        return Some(());
                    }
                }
                if !draft.pending.is_empty() {
                    draft.pending.extend_from_slice(&piece);
                    piece = std::mem::take(&mut draft.pending).into();
                }
                growing.add(piece.clone());
                if draft.pieces.is_empty() {
                    self.fetching.show(growing.clone());
                }
            }
            _ => {
                if bytes == 0 {
                    return (!is_over).then_some(());
                }
                if is_over || draft.room.bytes() + draft.body.bytes() + bytes + PIECE > store.page_limit() {
                    return None;
                }
                draft.body.join(store.make_room(bytes + PIECE, now)?);
            }
        }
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
        let stopped = shard.stop_for((number, asked));
        shard.note(number, now, errand.store.idle()).alone = false;
        let (form_number, listener) = (form.number, errand.store.listener(&errand.key, &form, stored.came()));
        shard.put(New { id: (number, form_number), key: errand.key, form, stored, regular: self.regular }, now, &mut gone);
        drop(shard);
        stopped.iter().for_each(|fetching| fetching.finish(End::Kept));
        errand.store.tell_page(PageId((number, form_number)), listener);
        true
    }

    /// Puts an old page into the store, while this fetch goes on.
    fn show(&self, stored: &Arc<Stored>, form: Form, now: u64) {
        let (errand, number) = (&self.errand, self.place.0);
        let mut gone = Vec::new();
        let mut shard = errand.store.part(number).write();
        if stored.room.is_some() && shard.fetching.contains_key(&self.place) {
            let id = (number, form.number);
            shard.put(New { id, key: errand.key.clone(), form, stored: stored.clone(), regular: self.regular }, now, &mut gone);
        }
    }

    fn leave(self, end: End) {
        if let Some(growing) = self.draft.as_ref().and_then(|draft| draft.growing.as_ref()) {
            growing.finish(false);
        }
        let (number, store) = (self.place.0, &self.errand.store);
        let mut shard = store.part(number).write();
        let running = shard.fetching.remove(&self.place).is_some();
        let mut gone = None;
        if running && end == End::NotKept {
            shard.note(number, self.fetching.since, store.idle()).alone = true;
            // The application has something newer, so the old page has no use any more. One from behind the store may stand under
            // another form than the request, which did not know what the page depends on.
            gone = self.old.as_ref().filter(|_| !self.spares_old).and_then(|old| {
                let form = store.numbered(old.front.form(&self.errand.head));
                shard.take_if((number, form.number), |stored| Arc::ptr_eq(stored, old))
            });
        }
        drop(shard);
        drop(gone);
        self.fetching.finish(end);
    }
}

/// Whether two texts of the same length are the same, however they are cut into pieces.
fn is_same(one: &[Arc<[u8]>], other: &[Arc<[u8]>]) -> bool {
    let (mut others, mut left) = (other.iter(), &[][..]);
    one.iter().all(|piece| {
        let mut piece = &piece[..];
        while !piece.is_empty() {
            if left.is_empty() {
                let Some(next) = others.next() else { return false };
                left = next;
            }
            let (head, rest) = piece.split_at(piece.len().min(left.len()));
            let (start, more) = left.split_at(head.len());
            if head != start {
                return false;
            }
            (piece, left) = (rest, more);
        }
        true
    })
}

/// Puts small pieces together, so that nobody has to send many of them.
fn tidy(mut pieces: Vec<Arc<[u8]>>, length: u64) -> Box<[Arc<[u8]>]> {
    if pieces.len() < 2 {
        return pieces.into();
    }
    if length / pieces.len() as u64 >= SMALL {
        // The first one is small when it was wanted at once. What is small does not wait for its turn among the files of a page.
        if (pieces[0].len() as u64) < SMALL {
            let both = [&*pieces[0], &*pieces[1]].concat();
            pieces.splice(..2, [both.into()]);
        }
        return pieces.into();
    }
    // Each small one goes as soon as it is copied, unless somebody still sends it.
    let (mut large, mut held) = (Vec::new(), Vec::with_capacity(LARGE.min(length as usize)));
    for piece in pieces {
        let mut left = &piece[..];
        while !left.is_empty() {
            let (head, rest) = left.split_at(left.len().min(LARGE - held.len()));
            held.extend_from_slice(head);
            left = rest;
            if held.len() == LARGE {
                large.push(held[..].into());
                held.clear();
            }
        }
    }
    if !held.is_empty() {
        large.push(held[..].into());
    }
    large.into()
}
