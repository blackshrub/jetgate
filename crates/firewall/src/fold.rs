//! Runs the rules that come out the same for every request once, when the rule set is loaded.
//!
//! A rule set spends many rules on itself: defaults, levels, limits, and jumps that depend on them. A request starts with
//! what those rules leave behind and does not run them. When it does something they did not foresee, such as turning off
//! one of them, `Firewall::unfold` takes back what later rules did, and from there on every rule runs.
use crate::{
    bits::Bits,
    chain::{Chain, Readers},
    engine::{Data, Firewall, Inspection},
    operator::{Operator, Param},
    pattern::Pattern,
    program::{Change, Control, Link, Name, Outcome, Pick, Program, Remember, Rule, SetVar, Target},
    template::{Names, Piece, Template, number},
    vars::Var,
};
use std::ops::Range;

#[derive(Default)]
pub(crate) struct Fold {
    /// The rules that no request has to run.
    pub fixed: Bits,
    /// What rules have set when a request starts, and the texts this refers to.
    pub slots: Vec<Data>,
    pub texts: Vec<u8>,
    /// Every change the fixed rules made to a slot, in order: the rule, the slot, and the value before.
    pub changes: Vec<(usize, u16, Data)>,
    /// For each set of rules, whether something here would be different without them.
    pub relies_on: Vec<bool>,
    /// The link of each rule that is worth testing first. Those before it match in every request and do nothing else.
    pub first: Vec<usize>,
    /// The operator of that link when it compares with something these rules have set, with the text filled in.
    pub operators: Vec<Option<Operator>>,
    /// The chain that starts there, when a text alone decides whether it can match.
    pub chains: Vec<Option<Chain>>,
}

/// What is known about the slots before a rule runs.
struct Slots {
    /// The value depends on the request.
    open: Vec<bool>,
    /// A rule that requests run reads or writes the slot.
    touched: Vec<bool>,
    written: Vec<bool>,
    /// What the names begin with that rules make up while a request runs.
    made: Vec<(Var, Vec<u8>)>,
}

impl Fold {
    /// Nothing is known beforehand.
    pub fn none(p: &Program) -> Self {
        Self {
            fixed: Bits::new(p.rules.len()),
            slots: vec![Data::None; p.names.len()],
            relies_on: vec![false; p.sets.len()],
            first: vec![0; p.rules.len()],
            operators: p.rules.iter().map(|_| None).collect(),
            chains: p.rules.iter().map(|_| None).collect(),
            ..Self::default()
        }
    }

    pub fn new(f: &Firewall) -> Self {
        let p = &f.program;
        let mut fold = Self::none(p);
        if p.rules
            .iter()
            .flat_map(|r| &r.links)
            .any(|l| !l.exec.is_empty() || matches!(l.operator, Operator::Script(_) | Operator::Inspect(_)))
        {
            return fold;
        }
        let mut t = Inspection::default();
        t.reset(f, false);
        let no = vec![false; p.names.len()];
        let made = p.rules.iter().flat_map(|r| &r.links).flat_map(|l| &l.sets).filter_map(|s| match &s.name {
            Name::Template(t) => Some((s.store, t.start())),
            Name::Slot(_) => None,
        });
        // A collection may bring variables of any name from earlier requests.
        let brought = p.rules.iter().flat_map(|r| &r.links).flat_map(|l| &l.remembers).filter_map(|(_, r)| match r {
            Remember::Open(var, _) => Some((*var, Vec::new())),
            _ => None,
        });
        let mut slots = Slots { open: no.clone(), touched: no.clone(), written: no, made: made.chain(brought).collect() };
        for list in [&mut slots.open, &mut slots.touched, &mut slots.written] {
            // Set by the form reader, not by a rule.
            list[usize::from(Names::MISMATCH)] = true;
            for (slot, var, name) in p.names.iter() {
                if var == Var::Geo || var == Var::Tx && name.starts_with(b"msc_pcre_") {
                    list[usize::from(slot)] = true;
                }
            }
        }
        // Rules that changed something here, and jumps with the rules they skip.
        let (mut active, mut jumps) = (Bits::new(p.rules.len()), Vec::new());
        // Where the jumps of rules that requests run end, and the last of those places.
        let (mut ends, mut unsure) = (Vec::new(), 0);
        let mut at = 0;
        while at < p.rules.len() {
            let (i, rule) = (at, &p.rules[at]);
            at += 1;
            let before = t.slots.clone();
            let links = rule.links.iter().take_while(|l| slots.knows(l)).count();
            t.rule = i;
            let matched = links > 0 && f.run(&mut t, i, rule, links, false);
            let decided = if matched { links == rule.links.len() } else { links > 0 };
            let acts = matched || rule.links.len() > 1;
            let opens = |s: u16| slots.open[usize::from(s)] && rule.links.iter().any(|l| l.changes(s));
            if !decided
                || acts && !rule.links.iter().all(|l| slots.knows_acts(l))
                || acts && !matched && (0..p.names.len() as u16).any(opens)
            {
                t.slots = before;
                slots.touch(p, rule, true);
                let idle = |l: &Link| l.sets.is_empty() && l.remembers.is_empty() && l.controls.is_empty() && !l.capture;
                if matched && !decided && rule.links[..links].iter().all(idle) && rule.links[links].targets.len() == 1 {
                    fold.first[i] = links;
                }
                if rule.next > at {
                    ends.push(rule.next);
                    unsure = unsure.max(rule.next);
                }
                continue;
            }
            // To replace an unknown value is a change, whatever the new one is.
            let changes = |s: &u16| !t.is_same(before[usize::from(*s)], t.slots[usize::from(*s)]) || matched && opens(*s);
            let changed: Vec<_> = (0..p.names.len() as u16).filter(changes).collect();
            let jump = matched && rule.next > at;
            let crossed = jump && ends.iter().any(|end| (at..rule.next).contains(end));
            let plain = !rule.log && !rule.audit && rule.severity.is_none() && matches!(rule.outcome, Outcome::Pass);
            let settable = i >= unsure && changed.iter().all(|s: &u16| !slots.touched[usize::from(*s)]);
            if !changed.is_empty() || crossed {
                active.set(i);
            }
            if matched && !plain || crossed || !changed.is_empty() && !settable {
                slots.touch(p, rule, false);
                // After a jump that may have skipped this rule, nobody knows whether it ran.
                changed.iter().for_each(|s| slots.open[usize::from(*s)] = i < unsure);
            } else {
                fold.fixed.set(i);
                for s in changed {
                    // Nothing else changed the slot so far, or it would have been touched.
                    let slot = &mut fold.slots[usize::from(s)];
                    fold.changes.push((i, s, *slot));
                    *slot = t.slots[usize::from(s)];
                }
            }
            if crossed {
                ends.push(rule.next);
                unsure = unsure.max(rule.next);
            } else if jump {
                fold.fixed.set_range(at..rule.next);
                jumps.push((i, at..rule.next));
                at = rule.next;
            }
        }
        for (set, relies) in p.sets.iter().zip(&mut fold.relies_on) {
            // Without a jump, the rules it skips would run, unless they are in the set as well.
            let runs_others = |(rule, skipped): &(usize, Range<usize>)| set.has(*rule) && !skipped.clone().all(|s| set.has(s));
            *relies = active.meets(set) || jumps.iter().any(runs_others);
        }
        fold.keep(&t);
        // Nothing changes what a slot holds after a rule has read it, unless a rule that requests run writes it.
        t.start_with(&fold);
        let text = |template: &Template| {
            let is_settled = |p: &Piece| matches!(p, Piece::Text(_)) || matches!(p, Piece::Slot(s) if !slots.written[usize::from(*s)]);
            template.0.iter().all(is_settled).then(|| {
                let mut text = Vec::new();
                t.expand(p, template, &mut text);
                text
            })
        };
        let settle = |operator: &Operator| {
            let text = text(parameter(operator)?)?;
            Some(match operator {
                Operator::Number(order, _) => Operator::Number(*order, Param::Fixed(number(&text))),
                Operator::Text(kind, _) => Operator::Text(*kind, Template(vec![Piece::Text(text.into())])),
                _ => unreachable!("only these have a parameter"),
            })
        };
        let readers = Readers::new(p);
        for (i, rule) in p.rules.iter().enumerate().filter(|(i, _)| !fold.fixed.has(*i)) {
            fold.operators[i] = settle(&rule.links[fold.first[i]].operator);
            fold.chains[i] = readers.chain(i, fold.first[i], text, settle);
        }
        fold
    }

    /// Copies the values and the texts they refer to.
    fn keep(&mut self, t: &Inspection) {
        let texts = &mut self.texts;
        let mut keep = |d: Data| t.move_text(d, texts);
        self.slots.iter_mut().for_each(|d| *d = keep(*d));
        self.changes.iter_mut().for_each(|c| c.2 = keep(c.2));
    }

    /// Whether a request that runs `c` leaves what was foreseen here.
    pub fn is_upset_by(&self, c: &Control) -> bool {
        match c {
            Control::Remove(set) => self.relies_on[*set],
            Control::RemoveTargets(_, targets) => targets.iter().any(|t| t.var.is_store()),
            _ => false,
        }
    }
}

impl Slots {
    fn knows_text(&self, t: &Template) -> bool {
        t.0.iter().all(|p| match p {
            Piece::Text(_) | Piece::Var(Var::Rule, _) => true,
            Piece::Slot(s) => !self.open[usize::from(*s)],
            Piece::Var(..) => false,
        })
    }

    /// Whether every request gets the same answer from the test of a link.
    fn knows(&self, link: &Link) -> bool {
        let known = |s: &u16| !self.open[usize::from(*s)];
        let target = |t: &Target| match &t.pick {
            Some(Pick::Slot(s)) => known(s),
            Some(Pick::Slots(pattern, list)) => {
                list.iter().all(known) && !self.made.iter().any(|(store, start)| *store == t.var && pattern.fits_after(start))
            }
            _ => false,
        };
        !matches!(link.operator, Operator::GeoLookup | Operator::Dynamic(..) | Operator::Bounded(..))
            && link.targets.iter().all(target)
            && parameter(&link.operator).is_none_or(|t| self.knows_text(t))
    }

    /// Whether the actions of a link do the same in every request.
    fn knows_acts(&self, link: &Link) -> bool {
        let known = |s: &SetVar| match (&s.name, &s.change) {
            (Name::Template(_), _) => false,
            (_, Change::Unset | Change::Number(_)) => true,
            (_, Change::Set(t)) => self.knows_text(t),
            (Name::Slot(slot), Change::Add(t) | Change::Subtract(t)) => !self.open[usize::from(*slot)] && self.knows_text(t),
        };
        // Whether there was something to capture is not worth finding out.
        let captures = link.capture && self.open[..Pattern::GROUPS].contains(&true);
        let stays = |s: &SetVar| s.store != Var::Tx && self.made.iter().any(|(store, start)| *store == s.store && start.is_empty());
        // What has to be there in the next request is set by this one, not beforehand.
        link.controls.is_empty() && link.remembers.is_empty() && !captures && link.sets.iter().all(|s| known(s) && !stays(s))
    }

    /// Notes what a rule reads and writes that requests run. With `open`, what it writes depends on the request.
    fn touch(&mut self, p: &Program, rule: &Rule, open: bool) {
        let (read, written) = uses(p, rule);
        read.iter().chain(&written).for_each(|s| self.touched[usize::from(*s)] = true);
        written.iter().for_each(|s| self.written[usize::from(*s)] = true);
        if open {
            written.iter().for_each(|s| self.open[usize::from(*s)] = true);
        }
    }
}

impl Link {
    fn changes(&self, slot: u16) -> bool {
        self.sets.iter().any(|s| matches!(s.name, Name::Slot(n) if n == slot))
    }
}

/// The slots that a rule may read, and those that it may write.
pub(crate) fn uses(p: &Program, rule: &Rule) -> (Vec<u16>, Vec<u16>) {
    let (mut read, mut written) = (Vec::new(), Vec::new());
    let text =
        |t: &Template, read: &mut Vec<u16>| read.extend(t.0.iter().filter_map(|p| if let Piece::Slot(s) = p { Some(*s) } else { None }));
    text(&rule.message, &mut read);
    text(&rule.data, &mut read);
    if let Outcome::Redirect(_, to) = &rule.outcome {
        text(to, &mut read);
    }
    for link in &rule.links {
        for t in link.targets.iter().filter(|t| t.var.is_store()) {
            match &t.pick {
                Some(Pick::Slot(s)) => read.push(*s),
                Some(Pick::Slots(_, list)) => read.extend(list),
                _ => read.extend(p.names.iter().filter(|n| n.1 == t.var).map(|n| n.0)),
            }
        }
        if let Some(t) = parameter(&link.operator) {
            text(t, &mut read);
        }
        if link.capture {
            written.extend(0..Pattern::GROUPS as u16);
        }
        for s in &link.sets {
            match &s.name {
                Name::Slot(slot) => written.push(*slot),
                // The name is made up later. It can be any that starts like the template.
                Name::Template(t) => {
                    text(t, &mut read);
                    let start = t.start();
                    written.extend(p.names.iter().filter(|n| n.1 == s.store && n.2.starts_with(&start)).map(|n| n.0));
                }
            }
            if let Change::Set(t) | Change::Add(t) | Change::Subtract(t) = &s.change {
                text(t, &mut read);
            }
        }
        for (_, r) in &link.remembers {
            r.texts().for_each(|t| text(t, &mut read));
            let (Remember::Open(var, _) | Remember::Expire(var, ..) | Remember::Decay(var, ..)) = r;
            written.extend(p.names.iter().filter(|n| n.1 == *var).map(|n| n.0));
        }
    }
    (read, written)
}

/// The template an operator compares with, if it has one.
pub(crate) fn parameter(o: &Operator) -> Option<&Template> {
    match o {
        Operator::Text(_, t) | Operator::Number(_, Param::Template(t)) => Some(t),
        _ => None,
    }
}

/// Whether the first test of a rule looks at what the last matching rule left behind, whichever that was.
pub(crate) fn looks_at_last_match(rule: &Rule) -> bool {
    let last = |v: Var| matches!(v, Var::MatchedVar | Var::MatchedVarName);
    let link = &rule.links[0];
    link.targets.iter().any(|t| last(t.var))
        || parameter(&link.operator).is_some_and(|t| t.0.iter().any(|p| matches!(p, Piece::Var(v, _) if last(*v))))
}
