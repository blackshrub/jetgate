//! Finds the steps that ask who the visitor is. A login, a token or a service says that, and it is asked once it is clear which block a request
//! has got to. So these steps are left out on the first way there, and the request goes its way again as soon as the visitor is known.
use crate::{
    model::{Access, Answer, App, Area, Beside, Config, Map, Site, Step, Test, To},
    pattern::Pattern,
    tree::Problem,
    value::{Piece, Text, Value},
    visitor::visit,
};
use std::{
    collections::HashSet,
    {iter, mem},
};

/// Marks these steps in all sites, and says where one of them can never do what it says.
pub fn mark(config: &mut Config) -> Vec<Problem> {
    let mut notes = Vec::new();
    for site in &mut config.sites {
        let mut late = Late::new(site, &config.maps, &config.slots);
        while late.learn(site) {}
        late.begin(site.area.number);
        site.steps.iter_mut().for_each(|step| late.mark(step, &site.area, &mut notes));
        for area in iter::once(&mut site.area).chain(site.named.values_mut()) {
            visit(area, &mut |area| {
                let mut steps = mem::take(&mut area.steps);
                if !steps.is_empty() {
                    late.begin(area.number);
                }
                steps.iter_mut().for_each(|step| late.mark(step, area, &mut notes));
                area.steps = steps;
            });
        }
        // With nginx, conditions go by the name that comes with the request, before anybody has checked it.
        site.asks_who = late.has_marked && !late.like_nginx;
    }
    notes
}

/// The steps that stand in one, or none.
pub fn inside(step: &Step) -> impl Iterator<Item = &Step> {
    let branches = if let Step::If(branches) = step.inner() { &branches[..] } else { &[] };
    branches.iter().flat_map(|branch| &branch.steps)
}

fn leads_on(step: &Step) -> bool {
    matches!(step, Step::Rewrite { .. }) || inside(step).any(leads_on)
}

/// The patterns of a condition whose parts can be filled in later.
fn patterns<'t>(test: &'t Test, each: &mut impl FnMut(&'t Pattern)) {
    match test {
        Test::Matches(_, pattern) => each(pattern),
        Test::Not(test) => patterns(test, each),
        Test::All(tests) | Test::Any(tests) => tests.iter().for_each(|test| patterns(test, each)),
        _ => {}
    }
}

/// Whether addresses that no line names may come in.
fn lets_others_in(access: &Access) -> bool {
    access.iter().find(|(_, net, _)| net.is_none()).is_none_or(|&(lets_in, ..)| lets_in)
}

/// Where something counts that a step or a service has found.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    /// A service has said it, for all of the request.
    Everywhere,
    /// In all blocks, because the request can get there from the one that has found it.
    Blocks,
    /// In the steps behind it in this block. What a site finds counts in its blocks too.
    Block(usize),
}

/// What nobody can say before the visitor is known.
struct Late<'c> {
    maps: &'c [Map],
    /// What the names are called that a line or a pattern can fill.
    names: &'c [String],
    /// The number of the site.
    site: usize,
    like_nginx: bool,
    /// Those of the names that a service fills that was asked, or a step that is late itself.
    slots: HashSet<(Place, usize)>,
    /// Where the parts count that the pattern of such a step has found.
    parts: HashSet<Place>,
    /// The blocks whose steps lead on to other ones, and take along what they have found.
    leading: HashSet<usize>,
    has_marked: bool,
}

impl<'c> Late<'c> {
    fn new(site: &Site, maps: &'c [Map], names: &'c [String]) -> Self {
        let like_nginx = site.area.settings.like_nginx;
        let areas = site.areas();
        let leading = areas.iter().filter(|area| area.steps.iter().any(leads_on)).map(|area| area.number).collect();
        let (slots, parts) = (HashSet::new(), HashSet::new());
        let mut late = Self { maps, names, site: site.area.number, like_nginx, slots, parts, leading, has_marked: false };
        // With nginx, a service is asked after all steps, and none of them is done again.
        for ask in areas.iter().filter_map(|area| area.settings.ask.as_ref()).filter(|_| !like_nginx) {
            late.slots.extend(ask.sets.iter().map(|(slot, _)| (Place::Everywhere, *slot)));
            // What the block of that path sets is known to the request that it was asked about.
            if let Beside::Path(path) = &ask.who
                && let Some(Piece::Fixed(path)) = path.0.first()
            {
                let path = path.split('?').next().unwrap_or_default();
                site.find(path.as_bytes()).steps.iter().for_each(|step| late.note(step, Place::Everywhere));
            }
        }
        late
    }

    /// Notes what late steps fill that lead to other blocks. Returns whether there is more than before, because other steps may be late by that.
    fn learn(&mut self, site: &Site) -> bool {
        let count = |late: &Self| {
            late.slots.iter().filter(|(place, _)| *place == Place::Blocks).count() + usize::from(late.parts.contains(&Place::Blocks))
        };
        let before = count(self);
        self.begin(self.site);
        site.steps.iter().for_each(|step| self.read(step, &site.area));
        for area in site.areas().into_iter().filter(|area| !area.steps.is_empty()) {
            self.begin(area.number);
            area.steps.iter().for_each(|step| self.read(step, area));
        }
        before != count(self)
    }

    /// Nothing was found yet in a block whose first step comes now.
    fn begin(&mut self, number: usize) {
        self.slots.retain(|(place, _)| *place != Place::Block(number));
        self.parts.remove(&Place::Block(number));
    }

    fn read(&mut self, step: &Step, area: &Area) {
        if self.is_late(step, area) {
            self.found(step, area);
        } else {
            inside(step).for_each(|step| self.read(step, area));
        }
    }

    /// Notes what a late step finds.
    fn found(&mut self, step: &Step, area: &Area) {
        // With nginx, they are done in their order.
        if !self.like_nginx {
            self.note(step, if self.leading.contains(&area.number) { Place::Blocks } else { Place::Block(area.number) });
        }
    }

    /// Whether something counts in a block that was found there.
    fn counts(&self, place: Place, area: &Area) -> bool {
        match place {
            Place::Everywhere => true,
            // Where a request goes on, the lines of the site are read as if nobody had found anything yet.
            Place::Blocks => area.number != self.site,
            Place::Block(number) => number == self.site || number == area.number,
        }
    }

    /// Notes everything that a step fills.
    fn note(&mut self, step: &Step, place: Place) {
        match step {
            Step::Set(slot, _) => _ = self.slots.insert((place, *slot)),
            Step::Rewrite { pattern, .. } => self.note_parts(pattern, place),
            Step::If(branches) => {
                let tests = branches.iter().filter_map(|branch| branch.test.as_ref());
                tests.for_each(|test| patterns(test, &mut |pattern| self.note_parts(pattern, place)));
            }
            Step::Respond(_) | Step::Break | Step::Late(_) => {}
        }
        inside(step).for_each(|step| self.note(step, place));
    }

    fn note_parts(&mut self, pattern: &Pattern, place: Place) {
        if pattern.has_groups() {
            self.parts.insert(place);
        }
        let slots = pattern.names().iter().filter_map(|(_, name)| self.names.iter().position(|known| known == name));
        self.slots.extend(slots.map(|slot| (place, slot)));
    }

    /// Whether a step has to wait until the visitor is known.
    fn is_late(&self, step: &Step, area: &Area) -> bool {
        match step {
            Step::Set(_, text) => self.asks(text, area, 0),
            // The parts in it are those of its own pattern.
            Step::Rewrite { to, .. } => to.values().any(|value| !matches!(value, Value::Group(_)) && self.says_who(value, area, 0)),
            // Only the first one that is met counts, so none of them can be judged without those before it.
            Step::If(branches) => {
                let mut tests = branches.iter().filter_map(|branch| branch.test.as_ref());
                tests.any(|test| test.texts().into_iter().any(|text| self.asks(text, area, 0)))
            }
            Step::Late(_) => true,
            Step::Respond(_) | Step::Break => false,
        }
    }

    fn asks(&self, text: &Text, area: &Area, depth: usize) -> bool {
        text.values().any(|value| self.says_who(value, area, depth))
    }

    /// Whether a value is another one once the visitor is known.
    fn says_who(&self, value: &Value, area: &Area, depth: usize) -> bool {
        let asks = |text: &Text| self.asks(text, area, depth + 1);
        match value {
            // Maps that lead to each other in a circle say nothing.
            _ if depth > 8 => false,
            Value::User | Value::Login(_) => true,
            // Where a block has a rule for tokens, the token is checked as soon as somebody wants to know what it says.
            Value::Token(_) | Value::TokenHead(_) => area.settings.token.is_none(),
            Value::Slot(slot) | Value::Defined(slot) => self.slots.iter().any(|(place, own)| own == slot && self.counts(*place, area)),
            Value::Group(_) => self.parts.iter().any(|place| self.counts(*place, area)),
            Value::Map(number) => {
                self.maps.get(*number).is_some_and(|map| [&map.from, &map.other].into_iter().chain(&map.values).any(asks))
            }
            Value::File | Value::Root | Value::RealRoot => area.settings.root.as_ref().is_some_and(|folder| asks(&folder.root)),
            Value::App | Value::AppPort => matches!(&area.answer, Answer::App(App { to: To::Text(text), .. }) if asks(text)),
            _ => false,
        }
    }

    fn mark(&mut self, step: &mut Step, area: &Area, notes: &mut Vec<Problem>) {
        if self.is_late(step, area) {
            self.found(step, area);
            self.has_marked = true;
            notes.extend(note_vain(step, area).filter(|_| !self.like_nginx));
            let own = mem::replace(step, Step::Break);
            *step = Step::Late(Box::new(own));
        } else if let Step::If(branches) = step {
            branches.iter_mut().flat_map(|branch| &mut branch.steps).for_each(|step| self.mark(step, area, notes));
        }
    }
}

/// Says that a condition about the visitor lets nobody in, because their address is refused before anybody is asked who they are.
fn note_vain(step: &Step, area: &Area) -> Option<Problem> {
    let Step::If(branches) = step else { return None };
    let usual = &area.settings;
    let is_refused = !usual.any && !lets_others_in(&usual.access);
    let lets_in = |case: usize| lets_others_in(&area.in_case(case).settings.access);
    let branch = branches.iter().find(|branch| is_refused && branch.case.is_some_and(lets_in))?;
    let text = "this condition lets nobody in: an address that \"deny\" refuses is refused before anybody is asked who they are. To let in \
                only some of those with a password, name them at the login: login FILE for NAME";
    Some(Problem::note(branch.at, text))
}
