//! Finds the drives where a condition judges the path in a roundabout way: by a map, by a name that a line or a pattern has filled, or inside another
//! condition. A program that opens a folder as a drive names the goal of a move in a header and works with whole folders, so the server has to look
//! at such a condition for these paths as well. One that judges the path directly is a mistake there, and the loader says so.
use crate::{
    late::inside,
    load::find_drives,
    model::{Answer, Area, Branch, Config, Map, Settings, Site, Step, Test},
    pattern::Pattern,
    tree::{At, Problem},
    value::{Piece, Text, Value},
};
use std::collections::HashSet;

/// Notes these blocks in all sites, each with the place of the condition, and says what programs cannot do there.
pub fn mark(config: &mut Config) -> Vec<Problem> {
    let mut places = Vec::new();
    for site in &mut config.sites {
        site.judging = judging(site, &config.maps, &config.slots);
        places.extend(site.judging.iter().map(|&(_, at)| at));
    }
    let mut said = HashSet::new();
    places.retain(|at| said.insert(*at));
    let text = "a program that opens this folder as a drive cannot copy, move, delete or lock a whole folder, because this condition judges the path, \
                and a folder holds many of them. Give the path a block of its own instead, such as /files/private/* { login ... }";
    places.into_iter().map(|at| Problem::note(at, text)).collect()
}

fn judging(site: &Site, maps: &[Map], names: &[String]) -> Vec<(usize, At)> {
    let mut drives = Vec::new();
    find_drives(&site.area, b"/", None, &mut drives);
    site.named.values().for_each(|area| find_drives(area, b"/", None, &mut drives));
    drives.retain(|(area, ..)| area.answer == Answer::Files);
    if drives.is_empty() {
        return Vec::new();
    }
    let areas = site.areas();
    let paths = Paths::of(site, maps, names);
    let is_other = |one: &Settings, other: &Settings| !one.asks_like(other) || one.drive != other.drive;
    let mut found: Vec<(usize, At)> = Vec::new();
    for (drive, start, ..) in drives {
        let Some(area) = areas.iter().find(|area| area.number == drive.block) else { continue };
        let at = [&site.steps, &area.steps].into_iter().find_map(|steps| paths.judged(area, steps, &start, is_other));
        found.extend(at.filter(|_| !found.iter().any(|(number, _)| *number == area.number)).map(|at| (area.number, at)));
    }
    found
}

/// What depends on the path of a request.
pub struct Paths<'c> {
    maps: &'c [Map],
    /// What the names are called that a line or a pattern can fill.
    names: &'c [String],
    slots: HashSet<usize>,
}

impl<'c> Paths<'c> {
    pub fn of(site: &Site, maps: &'c [Map], names: &'c [String]) -> Self {
        let areas = site.areas();
        let mut paths = Self { maps, names, slots: HashSet::new() };
        areas.iter().flat_map(|area| &area.patterns).for_each(|(pattern, _)| paths.note(pattern));
        // What one step fills may be what the next one goes by.
        let mut before = None;
        while before != Some(paths.slots.len()) {
            before = Some(paths.slots.len());
            areas.iter().flat_map(|area| &area.steps).chain(&site.steps).for_each(|step| paths.learn(step, false));
        }
        paths
    }

    /// Notes the names that a pattern fills with parts of the path.
    fn note(&mut self, pattern: &Pattern) {
        let slots = pattern.names().iter().filter_map(|(_, name)| self.names.iter().position(|known| known == name));
        self.slots.extend(slots);
    }

    /// Notes the names that a step fills with something else for another path. That also holds for a fixed text if a condition on the path decides
    /// whether the step is done.
    fn learn(&mut self, step: &Step, is_judged: bool) {
        match step.inner() {
            Step::Set(slot, text) if is_judged || self.follow(text) => _ = self.slots.insert(*slot),
            Step::Rewrite { pattern, .. } => self.note(pattern),
            Step::If(branches) => {
                let tests = || branches.iter().filter_map(|branch| branch.test.as_ref());
                tests().for_each(|test| self.learn_parts(test));
                let is_judged = is_judged || tests().any(|test| test.texts().into_iter().any(|text| self.follow(text)));
                inside(step).for_each(|step| self.learn(step, is_judged));
            }
            _ => {}
        }
    }

    fn learn_parts(&mut self, test: &Test) {
        match test {
            Test::Matches(text, pattern) if self.follow(text) => self.note(pattern),
            Test::Not(test) => self.learn_parts(test),
            Test::All(tests) | Test::Any(tests) => tests.iter().for_each(|test| self.learn_parts(test)),
            _ => {}
        }
    }

    /// Whether a text has a part of the path in it that a pattern has found.
    pub fn has_part(&self, text: &Text) -> bool {
        self.has_part_in(text, 0)
    }

    fn has_part_in(&self, text: &Text, depth: usize) -> bool {
        text.values().any(|value| match value {
            Value::Group(_) => true,
            Value::Slot(slot) | Value::Defined(slot) => self.slots.contains(slot),
            // Maps may lead to each other in a circle.
            Value::Map(number) => {
                depth > 8
                    || self.maps.get(*number).is_some_and(|map| {
                        [&map.from, &map.other].into_iter().chain(&map.values).any(|text| self.has_part_in(text, depth + 1))
                    })
            }
            _ => false,
        })
    }

    fn follow(&self, text: &Text) -> bool {
        text.values().any(|value| self.follows(value, b"/", 0))
    }

    /// Whether a value is another one for some of the paths that begin like this.
    fn follows(&self, value: &Value, start: &[u8], depth: usize) -> bool {
        use Value::*;
        let leads = |text: &Text| text.values().any(|value| self.follows(value, start, depth + 1));
        match value {
            Path | Uri | RawPath | Request | File | Script | ScriptRest | Group(_) => true,
            Slot(slot) | Defined(slot) => self.slots.contains(slot),
            // Maps may lead to each other in a circle.
            Map(_) if depth > 8 => true,
            Map(number) => self.maps.get(*number).is_some_and(|map| {
                let is_plain = matches!(&map.from.0[..], [Piece::Value(Path | Uri)]);
                (if is_plain { map.tells_apart(start) } else { leads(&map.from) }) || map.values.iter().chain([&map.other]).any(leads)
            }),
            _ => false,
        }
    }

    /// Whether a condition may be met for one path that begins like this, and not for another one.
    fn judges(&self, test: &Test, start: &[u8]) -> bool {
        // Only of a text with the path itself it is clear which paths it means.
        let is_clear =
            |text: &&Text| text.values().all(|value| matches!(value, Value::Path | Value::Uri) || !self.follows(value, start, 0));
        match test {
            Test::Not(test) => self.judges(test, start),
            Test::Any(tests) => tests.iter().any(|test| self.judges(test, start)),
            Test::All(tests) => {
                let mut clear = tests.iter().filter(|test| test.reads_path() && test.texts().iter().all(is_clear));
                clear.all(|test| test.judges_below(start)) && tests.iter().any(|test| self.judges(test, start))
            }
            test if test.texts().iter().all(is_clear) => test.judges_below(start),
            _ => true,
        }
    }

    /// The first condition by which the path decides who may do what in a block. `is_other` compares the settings in it with those around it.
    pub fn judged(&self, area: &Area, steps: &[Step], start: &[u8], is_other: fn(&Settings, &Settings) -> bool) -> Option<At> {
        let is_left = steps.iter().any(Step::turns_away);
        steps.iter().find_map(|step| {
            let Step::If(branches) = step.inner() else { return None };
            // If one of them is not met, the next one counts.
            let judging = branches.iter().find(|branch| self.is_judging(branch, start))?;
            branches.iter().any(|branch| decides(area, branch, 0, is_left, is_other)).then_some(judging.at)
        })
    }

    fn is_judging(&self, branch: &Branch, start: &[u8]) -> bool {
        let mut inner =
            branch.steps.iter().filter_map(|step| if let Step::If(branches) = step.inner() { Some(branches) } else { None }).flatten();
        branch.test.as_ref().is_some_and(|test| self.judges(test, start)) || inner.any(|branch| self.is_judging(branch, start))
    }
}

/// Whether some visitors get in or do something else if a condition is met. `case` is that of the conditions around it. `is_left` says that a line
/// behind it turns visitors away if nothing in it ends the steps before.
fn decides(area: &Area, branch: &Branch, case: usize, is_left: bool, is_other: fn(&Settings, &Settings) -> bool) -> bool {
    let own = case + branch.case.unwrap_or_default();
    let (settings, usual) = (&area.in_case(own).settings, &area.in_case(case).settings);
    let ends = |step: &Step| step.turns_away() || is_left && matches!(step.inner(), Step::Break | Step::Respond(_));
    is_other(settings, usual)
        || branch.steps.iter().any(|step| match step.inner() {
            Step::If(branches) => branches.iter().any(|branch| decides(area, branch, own, is_left, is_other)),
            step => ends(step),
        })
}
