//! Chains that one text decides. Many tests of the Core Rule Set have two links: the first keeps a part of a text in a
//! variable, the second looks that variable up in a list. When nobody else can tell whether the first link ran, the filter
//! does both, and the rule runs only for a text that may be in the list.
use crate::{
    fold::{parameter, uses},
    operator::Operator,
    pattern::Pattern,
    program::{Change, Link, Name, Pick, Program, Rule, SetVar, Target},
    template::{Piece, Template},
    transform::UnicodeMap,
    vars::Var,
};

pub(crate) struct Chain {
    /// What the first link puts into the variable. Slots in it are its captures.
    kept: Template,
    /// The operator of the second link, when its text had to be filled in.
    operator: Option<Operator>,
    /// The name of the variable, and the patterns with which other rules may find it.
    name: Template,
    others: Vec<Pattern>,
}

impl Chain {
    /// Whether the rule may match when this text is tested. `None` when the first link does not match it.
    pub fn may_match(&self, first: &Operator, second: &Link, text: &[u8], unicode: Option<&UnicodeMap>) -> Option<bool> {
        let mut groups = Vec::new();
        if !first.matches(text, &|_, _| {}, Some(&mut |n, group: &[u8]| groups.push((n, group.to_vec())))) {
            return None;
        }
        let fill_in = |t: &Template| {
            let piece = |p| match p {
                &Piece::Slot(n) => groups.iter().rfind(|g| g.0 == usize::from(n)).map_or(&[][..], |g| &g.1),
                Piece::Text(s) => s,
                Piece::Var(..) => text,
            };
            t.0.iter().map(piece).collect::<Vec<_>>().concat()
        };
        let kept = second.pipeline.iter().fold(fill_in(&self.kept), |text, step| {
            let mut next = Vec::new();
            step.apply(&text, &mut next, unicode);
            next
        });
        let matches = self.operator.as_ref().unwrap_or(&second.operator).matches(&kept, &|_, _| {}, None) != second.negated;
        Some(
            matches
                || !self.others.is_empty() && {
                    let name = fill_in(&self.name).to_ascii_lowercase();
                    self.others.iter().any(|p| p.is_match(&name))
                },
        )
    }
}

/// Which rules look at what others leave behind.
pub(crate) struct Readers<'a> {
    p: &'a Program,
    /// The rules that read each slot.
    of_slot: Vec<Vec<usize>>,
    /// Some rule reads captures that are not its own.
    of_captures: bool,
}

impl<'a> Readers<'a> {
    pub fn new(p: &'a Program) -> Self {
        let mut of_slot = vec![Vec::new(); p.names.len()];
        for (i, rule) in p.rules.iter().enumerate() {
            uses(p, rule).0.iter().for_each(|s| of_slot[usize::from(*s)].push(i));
        }
        Self { p, of_slot, of_captures: p.rules.iter().any(reads_old_captures) }
    }

    /// The chain that starts at the link `first` of a rule. `text` writes out a template that is the same in every request,
    /// `settle` does so for an operator.
    pub fn chain(
        &self,
        rule: usize,
        first: usize,
        text: impl Fn(&Template) -> Option<Vec<u8>>,
        settle: impl Fn(&Operator) -> Option<Operator>,
    ) -> Option<Chain> {
        let [one, two, ..] = &self.p.rules[rule].links[first..] else { return None };
        let [SetVar { store, name, change: Change::Set(kept) }] = &one.sets[..] else { return None };
        let [Target { var, count: false, pick: Some(pick) }] = &two.targets[..] else { return None };
        // Another request may read what stays in the other collections.
        if var != store || *store != Var::Tx || one.negated || one.every_step || two.every_step || !one.controls.is_empty() {
            return None;
        }
        if one.capture && self.of_captures {
            return None;
        }
        let nothing = Template::default();
        let (name, others) = match (name, pick) {
            (Name::Slot(set), Pick::Slot(read)) if set == read && self.of_slot[usize::from(*set)].iter().all(|r| *r == rule) => {
                (&nothing, Vec::new())
            }
            (Name::Template(name), Pick::Slots(pattern, slots)) if slots.is_empty() => {
                (name, self.others(rule, *store, &name.start(), pattern)?)
            }
            _ => return None,
        };
        let piece = |p: &Piece| match p {
            Piece::Slot(n) if usize::from(*n) < Pattern::GROUPS => one.capture.then(|| p.clone()),
            Piece::Var(Var::MatchedVar, _) => Some(p.clone()),
            p => text(&Template(vec![p.clone()])).map(|t| Piece::Text(t.into())),
        };
        let settle_all = |t: &Template| t.0.iter().map(piece).collect::<Option<_>>().map(Template);
        let kept = settle_all(kept)?;
        let name = if others.is_empty() { nothing } else { settle_all(name)? };
        let operator = settle(&two.operator);
        (operator.is_some() || two.operator.is_fixed()).then_some(Chain { kept, operator, name, others })
    }

    /// The patterns with which other rules may find a variable whose name begins with `start`. `None` when they may read it in
    /// another way, or set one that `pattern` finds.
    fn others(&self, rule: usize, store: Var, start: &[u8], pattern: &Pattern) -> Option<Vec<Pattern>> {
        if self.p.names.iter().any(|(_, s, name)| s == store && name.starts_with(start)) {
            return None;
        }
        let sets = |s: &SetVar| matches!(&s.name, Name::Template(t) if s.store == store && pattern.fits_after(&t.start()));
        let mut found = Vec::new();
        for link in self.p.rules.iter().enumerate().filter(|(i, _)| *i != rule).flat_map(|(_, r)| &r.links) {
            if link.sets.iter().any(sets) {
                return None;
            }
            for t in link.targets.iter().filter(|t| t.var == store) {
                match &t.pick {
                    Some(Pick::Slots(other, _)) if other.fits_after(start) => found.push(other.clone()),
                    Some(Pick::Slots(..) | Pick::Slot(_)) => {}
                    _ => return None,
                }
            }
        }
        Some(found)
    }
}

/// Whether a rule reads captures before it has made its own.
fn reads_old_captures(rule: &Rule) -> bool {
    let is_capture = |s: &u16| usize::from(*s) < Pattern::GROUPS;
    let reads = |t: &Template| t.0.iter().any(|p| matches!(p, Piece::Slot(s) if is_capture(s)));
    for link in &rule.links {
        let sees = |t: &Target| match &t.pick {
            Some(Pick::Slot(s)) => is_capture(s),
            Some(Pick::Slots(_, list)) => list.iter().any(is_capture),
            _ => t.var == Var::Tx,
        };
        if link.targets.iter().any(sees) || parameter(&link.operator).is_some_and(reads) {
            return true;
        }
        if link.capture && !link.negated && link.operator.captures() {
            return false;
        }
        let in_name = |s: &SetVar| matches!(&s.name, Name::Template(t) if reads(t));
        let in_change = |s: &SetVar| matches!(&s.change, Change::Set(t) | Change::Add(t) | Change::Subtract(t) if reads(t));
        if link.sets.iter().any(|s| in_name(s) || in_change(s)) || link.remembers.iter().any(|(_, r)| r.texts().any(&reads)) {
            return true;
        }
    }
    let to = if let crate::program::Outcome::Redirect(_, to) = &rule.outcome { reads(to) } else { false };
    to || reads(&rule.message) || reads(&rule.data)
}
