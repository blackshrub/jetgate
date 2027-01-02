//! Lets a request go its way once more. Some steps ask who the visitor is, and only the rules of the block that it gets to can say that. So these
//! steps are left out at first. When the rules have let the visitor in, the request sets out again, and then they are done.
use super::{Groups, Known, Slot};
use config::model::Ask;
use passwords::credentials;
use signin::Session;
use std::mem;
use tokens::Claims;

/// So often a request sets out. More than one time for each block on its way is only needed if blocks with logins of their own lead to each other in
/// a circle.
const WAYS: u8 = 16;

/// Where a request sets out for.
#[derive(Clone)]
pub enum Aim {
    /// What the visitor has asked for, past all lines of the site.
    Asked,
    /// A path that the configuration or an application has named.
    Path,
    /// The block with this name.
    Block(String),
}

/// What a request was like when it set out, and what has come to light since.
pub struct Start<'s> {
    aim: Aim,
    path: Option<Vec<u8>>,
    query: Option<Vec<u8>>,
    is_rewritten: bool,
    is_final: bool,
    is_led: bool,
    is_let_in: bool,
    turns: u8,
    moves: u32,
    site_case: usize,
    site_cases: Vec<usize>,
    /// With what a service has said since.
    slots: Vec<Option<Slot>>,
    groups: Groups,
    by_maps: Vec<(usize, Slot)>,
    ways: u8,
    /// A step on the way asks who the visitor is.
    has_late: bool,
    /// Such a step is being done.
    is_late: bool,
    /// For whom they are done, and what a service had said by then. Nothing: they are left out.
    done_for: Option<(Who, Vec<Option<Slot>>)>,
    /// For whom they were done last before the request has set out.
    before: Option<Who>,
    /// How far it had come when it was last clear that nobody has asked who the visitor is.
    nobody_until: u8,
    /// The questions that have got a yes, and what the request was like then.
    agreed: Vec<(&'s Ask, Asked)>,
}

/// Who the visitor is, as far as anybody has found out.
struct Who {
    user: Vec<u8>,
    session: Option<Session>,
    claims: Option<Claims>,
}

impl Who {
    fn of(known: &Known) -> Self {
        let claims = known.token.borrow().as_ref().and_then(|token| token.claims().cloned());
        Self { user: known.user.clone(), session: known.rare.signed_in.clone(), claims }
    }

    fn is_nobody(&self) -> bool {
        self.user.is_empty() && self.session.is_none() && self.claims.is_none()
    }

    fn is_of(&self, known: &Known) -> bool {
        let token = known.token.borrow();
        let claims = token.as_ref().and_then(|token| token.claims());
        self.user == known.user && self.session == known.rare.signed_in && self.claims.as_ref() == claims
    }
}

/// Everything about a request that a service may be told, and that may be different on another way.
pub struct Asked {
    path: Vec<u8>,
    query: Option<Vec<u8>>,
    who: Who,
    slots: Vec<Option<Slot>>,
}

impl Asked {
    /// Whether the service would be told the same again. What it has said itself since then does not count.
    fn is_like(&self, known: &Known) -> bool {
        let is_same = |(then, now): (&Option<Slot>, &Option<Slot>)| now.as_ref().is_some_and(|now| now.is_told) || then == now;
        self.path == known.path()
            && self.query.as_deref() == known.query()
            && self.who.is_of(known)
            && self.slots.iter().zip(&known.slots).all(is_same)
    }
}

impl<'s> Known<'s> {
    /// Notes that the request sets out from here, in a site with steps that ask who the visitor is.
    pub fn set_out(&mut self, aim: Aim) {
        if !self.site.asks_who {
            return;
        }
        let before = self.start.take().and_then(|start| start.done_for).map(|(who, _)| who);
        self.start = Some(Box::new(Start {
            // The lines of the site are not looked at on the first way to a block that is called by its name.
            has_late: matches!(aim, Aim::Block(_)),
            aim,
            path: self.path.clone(),
            query: self.query.clone(),
            is_rewritten: self.is_rewritten,
            is_final: self.is_final,
            is_led: self.is_led,
            is_let_in: self.is_let_in,
            turns: self.turns,
            moves: self.moves,
            site_case: self.site_case,
            site_cases: self.rare.site_cases.clone(),
            slots: self.slots.clone(),
            groups: self.groups.borrow().clone(),
            by_maps: self.by_maps.borrow().clone(),
            ways: 1,
            is_late: false,
            done_for: None,
            before,
            nobody_until: 0,
            agreed: Vec::new(),
        }));
    }

    /// Whether a step that asks who the visitor is has to be left out, because nobody has been asked for it yet.
    pub fn leaves_out(&mut self) -> bool {
        let Some(start) = &mut self.start else { return false };
        start.has_late = true;
        start.done_for.is_none()
    }

    /// Does something with the name that comes with the request, before anybody has checked it.
    pub fn as_tried<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let name = self.header(b"authorization").next().and_then(credentials).map(|(name, _)| name);
        let before = mem::replace(&mut self.user, name.unwrap_or_default());
        let result = work(self);
        self.user = before;
        result
    }

    /// Does such a step. With nginx, that is before anybody has checked the name that comes with the request.
    pub fn as_late<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let is_late = self.start.as_mut().is_some_and(|start| mem::replace(&mut start.is_late, true));
        let is_claimed = self.site.area.settings.like_nginx && self.user.is_empty();
        if is_claimed {
            let name = self.header(b"authorization").next().and_then(credentials).map(|(name, _)| name);
            self.user = name.unwrap_or_default();
        }
        let result = work(self);
        if is_claimed {
            self.user.clear();
        }
        if let Some(start) = &mut self.start {
            start.is_late = is_late;
        }
        result
    }

    /// Whether the request has to go its way once more: more is known about the visitor than when its steps were done.
    pub fn is_unsettled(&self) -> bool {
        // Whoever takes a page out of the cache is not asked who they are.
        let Some(start) = self.start.as_ref().filter(|start| start.has_late && !self.is_purge()) else { return false };
        start.done_for.as_ref().is_none_or(|(who, slots)| !who.is_of(self) || *slots != start.slots)
    }

    /// Notes that the request goes on to another block. If nobody has asked who the visitor is yet, that one may do so, and the steps that have to
    /// know it wait for that. After an answer of the last block, each of the next ones gets one chance.
    pub fn go_on(&mut self) {
        let Some(start) = self.start.as_mut().filter(|start| start.nobody_until < self.turns) else { return };
        if start.done_for.as_ref().is_some_and(|(who, _)| who.is_nobody()) {
            (start.done_for, start.nobody_until) = (None, self.turns);
        }
    }

    /// Puts the request back to where it has set out, and says what for. Nothing if it did that too often.
    pub fn go_back(&mut self) -> Option<Aim> {
        let mut start = self.start.take().filter(|start| start.ways < WAYS)?;
        start.ways += 1;
        start.done_for = Some((Who::of(self), start.slots.clone()));
        (self.path, self.query) = (start.path.clone(), start.query.clone());
        (self.is_rewritten, self.is_final, self.is_led, self.is_let_in) =
            (start.is_rewritten, start.is_final, start.is_led, start.is_let_in);
        (self.turns, self.moves, self.site_case) = (start.turns, start.moves, start.site_case);
        self.slots.clone_from(&start.slots);
        (self.groups, self.by_maps) = (start.groups.clone().into(), start.by_maps.clone().into());
        if let Some(rare) = self.rare.there() {
            rare.rules.clear();
            rare.passed.clear();
            (rare.behind, rare.at_hand) = (None, None);
        }
        if self.rare.site_cases != start.site_cases {
            self.rare.own().site_cases.clone_from(&start.site_cases);
        }
        (self.pending, self.purge) = (None, None);
        (self.question, self.agreed) = (None, None);
        (self.block, self.is_known_script, self.is_reread) = ("", false, false);
        let aim = start.aim.clone();
        self.start = Some(start);
        Some(aim)
    }

    /// Whether it goes its way again.
    pub fn is_settling(&self) -> bool {
        self.start.as_ref().is_some_and(|start| start.done_for.is_some())
    }

    /// Whether the visitor is somebody else than when the lines of the site were done for them.
    pub fn is_new(&self) -> bool {
        self.start.as_ref().is_some_and(|start| start.before.as_ref().is_none_or(|before| !before.is_of(self)))
    }

    /// Does something that gives values to names. Only those stay that say who the visitor is.
    pub fn only_late(&mut self, work: impl FnOnce(&mut Self)) {
        let (slots, groups, by_maps) = (self.slots.clone(), self.groups.borrow().clone(), self.by_maps.borrow().clone());
        work(self);
        let done = mem::replace(&mut self.slots, slots);
        for (place, new) in self.slots.iter_mut().zip(done).filter(|(_, new)| new.as_ref().is_some_and(|new| new.is_late)) {
            *place = new;
        }
        (self.groups, self.by_maps) = (groups.into(), by_maps.into());
    }

    /// What a service gets to know about the request that it is asked about.
    pub fn as_asked(&self) -> Option<Asked> {
        self.start.as_ref()?;
        let query = self.query().map(<[u8]>::to_vec);
        Some(Asked { path: self.path().to_vec(), query, who: Who::of(self), slots: self.slots.clone() })
    }

    /// Notes that a service has let the request pass that it was `asked` about.
    pub fn agree(&mut self, question: &'s Ask, asked: Option<Asked>) {
        self.agreed = Some(question);
        if let (Some(start), Some(asked)) = (&mut self.start, asked) {
            start.agreed.push((question, asked));
        }
    }

    /// Whether a service has let the same request pass on a way that it went before. What was said then counts from here on.
    pub fn was_agreed(&mut self, is_same: impl Fn(&Ask) -> bool) -> bool {
        let Some(start) = &self.start else { return false };
        if !start.agreed.iter().any(|(question, asked)| is_same(question) && asked.is_like(self)) {
            return false;
        }
        for (place, said) in self.slots.iter_mut().zip(&start.slots) {
            if let Some(said) = said.as_ref().filter(|said| said.is_told) {
                *place = Some(Slot { is_told: false, ..said.clone() });
            }
        }
        true
    }

    /// Keeps what a service has said for all of the request. It counts from the first line on when the request sets out again.
    pub(super) fn keep_said(&mut self, slot: usize) {
        let Some(said) = self.slots.get(slot).and_then(Option::as_ref).filter(|_| self.site.asks_who) else { return };
        let said = Slot { is_told: true, ..said.clone() };
        let told = &mut self.rare.own().told;
        told.retain(|(known, _)| *known != slot);
        told.push((slot, said.clone()));
        if let Some(place) = self.start.as_mut().and_then(|start| start.slots.get_mut(slot)) {
            *place = Some(said);
        }
    }

    /// Whether a step may give a name another value. What a service has said stays until the line that asks it, but for a step that knows as much.
    pub(super) fn may_put(&self, slot: usize) -> bool {
        let is_told = || self.slots.get(slot).and_then(Option::as_ref).is_some_and(|slot| slot.is_told);
        self.is_doing_late() || self.start.is_none() || !is_told()
    }

    pub(super) fn is_doing_late(&self) -> bool {
        self.start.as_ref().is_some_and(|start| start.is_late)
    }
}
