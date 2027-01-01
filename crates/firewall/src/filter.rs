//! Decides which rules are worth running on a value. One pass over a text stands in for hundreds of patterns.
//!
//! A filter may let a rule through that does not match, never the other way round.
use crate::{
    bits::{Bits, Mix},
    bytes::ByteSet,
    engine::{Firewall, Hits, Inspection, Span},
    fold::Fold,
    judge::{self, Kind, Kinds, effort},
    literals::Literals,
    memo::Memo,
    model::Model,
    operator::{Operator, Order, Param},
    pattern::Need,
    program::{Link, Name, Outcome, Pick, Program, Rule, Target},
    transform::Transform,
    vars::{Source, Var},
};
use std::{
    collections::HashMap,
    hash::BuildHasherDefault,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// Texts by the bytes they are made of. Most rules look for something that a plain word or a path does not have.
const ALPHABETS: [ByteSet; 4] = [
    ByteSet::EMPTY,
    ByteSet::of(b"-_.").with(b'0', b'9').with(b'A', b'Z').with(b'a', b'z'),
    ByteSet::of(b"-_. /:,;=*+?()").with(b'0', b'9').with(b'A', b'Z').with(b'a', b'z'),
    ByteSet([!0; 4]),
];

/// The kind of a text has a bit for each set of bytes that a transformation looks for, one that is always there, and
/// the number of its alphabet above them.
const ALWAYS: u32 = 1 << 27;
const ALPHABET: u32 = 28;

/// A text that rules look at: the value itself, or the text of another node after one more transformation.
#[derive(Clone)]
struct Node {
    parent: usize,
    step: Option<Transform>,
    /// The step changes nothing in a text without this bit in its kind.
    touches: u32,
    rules: Bits,
    /// The rules of this node and of all that come from it.
    below: Bits,
}

/// What to do with a text of one kind that stands for some nodes.
struct Page {
    /// The rules that can match it, also those of nodes whose steps change nothing.
    rules: Bits,
    /// The steps that may change it, each with the nodes it leads to.
    steps: Vec<(Transform, usize)>,
}

/// What to do with the values of one source and name. Pages are written when they are needed first.
struct Plan {
    rules: Bits,
    pages: HashMap<(usize, u32), Page, BuildHasherDefault<Mix>>,
}

/// The plans for a source: their numbers for any name, and for single names.
#[derive(Clone)]
struct Plans {
    any: usize,
    named: Vec<(Box<[u8]>, usize)>,
    /// A bit for the length of each of these names.
    lengths: u64,
}

impl Plans {
    fn find(&self, name: &[u8]) -> usize {
        if self.lengths >> name.len().min(63) & 1 == 0 {
            return self.any;
        }
        self.named.iter().find(|n| n.0.eq_ignore_ascii_case(name)).map_or(self.any, |n| n.1)
    }
}

/// The plans for the rules that are on. Requests differ little in that, so this is worked out once.
pub(crate) struct View {
    /// No other view ever has this number.
    id: u64,
    active: Bits,
    plans: Vec<Option<Plan>>,
    /// Nodes that have the same text, by number.
    states: Vec<Vec<usize>>,
    pages: usize,
}

impl View {
    /// More pages than any ordinary traffic needs.
    const MOST_PAGES: usize = 2048;

    fn new(active: &Bits) -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(1);
        Self { id: COUNT.fetch_add(1, Relaxed), active: active.clone(), plans: Vec::new(), states: Vec::new(), pages: 0 }
    }

    fn page<'a>(&'a mut self, f: &Filter, plan: usize, state: usize, kind: u32) -> &'a Page {
        let plan = self.plans[plan].as_mut().expect("a plan is there before its pages");
        plan.pages.entry((state, kind)).or_insert_with(|| {
            self.pages += 1;
            f.page(&plan.rules, &mut self.states, state, kind)
        })
    }
}

/// The views of the last requests. Sites that switch different rules off take turns.
#[derive(Default)]
pub(crate) struct Views {
    list: Vec<View>,
    oldest: usize,
}

impl Views {
    const MOST: usize = 16;

    /// The view for the rules in `active`.
    pub fn find(&mut self, active: &Bits) -> &mut View {
        let at = self.list.iter().position(|v| v.active == *active).unwrap_or_else(|| {
            if self.list.len() < Self::MOST {
                self.list.push(View::new(active));
                return self.list.len() - 1;
            }
            self.oldest = (self.oldest + 1) % Self::MOST;
            self.list[self.oldest] = View::new(active);
            self.oldest
        });
        &mut self.list[at]
    }
}

/// What the first tests of rules need, by the rule, the link, and whether its operator was filled in.
pub(crate) type Known = HashMap<(usize, usize, bool), Need>;

/// What a text must contain before a rule can match it.
#[derive(Clone, Default)]
struct Needs {
    /// One byte of every set.
    sets: Vec<ByteSet>,
    /// One of these bytes or one of the literals of the rule.
    or_byte: ByteSet,
    least: usize,
    most: usize,
}

impl Needs {
    fn fits(&self, length: usize, present: &ByteSet) -> bool {
        self.least <= length && length <= self.most && self.sets.iter().all(|set| set.meets(present))
    }
}

/// A comparison with a fixed number.
#[derive(Clone, Copy)]
pub(crate) struct Test {
    order: Order,
    than: i64,
    negated: bool,
}

impl Test {
    fn of(operator: &Operator, negated: bool) -> Option<Self> {
        let Operator::Number(order, Param::Fixed(than)) = operator else { return None };
        Some(Self { order: *order, than: *than, negated })
    }

    pub fn holds(&self, n: i64) -> bool {
        self.order.holds(n, self.than) != self.negated
    }
}

/// A rule that only skips others, when a number says so. A rule set keeps most of its rules behind these.
#[derive(Clone)]
pub(crate) struct Guard {
    pub rule: usize,
    pub store: Var,
    pub slot: u16,
    pub test: Test,
    pub next: usize,
}

impl Guard {
    fn of(index: usize, rule: &Rule) -> Option<Self> {
        let [link] = &rule.links[..] else { return None };
        let [Target { var, pick: Some(Pick::Slot(slot)), count: false }] = &link.targets[..] else { return None };
        let quiet = !rule.log && !rule.audit && rule.severity.is_none() && matches!(rule.outcome, Outcome::Pass) && !link.capture;
        let plain = link.sets.is_empty()
            && link.remembers.is_empty()
            && link.controls.is_empty()
            && link.hidden.is_empty()
            && link.pipeline.is_empty();
        let test = Test::of(&link.operator, link.negated).filter(|_| quiet && plain)?;
        Some(Self { rule: index, store: *var, slot: *slot, test, next: rule.next })
    }
}

/// The first test of a rule that always runs, when it only compares a number.
#[derive(Clone)]
pub(crate) struct Quick {
    pub rule: usize,
    pub what: What,
    pub test: Test,
}

#[derive(Clone)]
pub(crate) enum What {
    Slot(u16),
    IsSet(u16),
    /// How many values a variable has, with any name or a certain one.
    Count(Var, Option<Box<[u8]>>),
    Live(Var),
}

impl Quick {
    fn of(rule: usize, link: &Link, operator: &Operator) -> Option<Self> {
        let [target] = &link.targets[..] else { return None };
        let test = Test::of(operator, link.negated).filter(|_| link.hidden.is_empty() && link.pipeline.is_empty())?;
        let what = match (&target.pick, target.count) {
            (Some(Pick::Slot(s)), true) => What::IsSet(*s),
            (Some(Pick::Slot(s)), false) => What::Slot(*s),
            (None, false) if !target.var.is_store() => What::Live(target.var),
            (None, true) if !target.var.is_live() => What::Count(target.var, None),
            (Some(Pick::Exact(name)), true) if !target.var.is_live() => What::Count(target.var, Some(name.clone())),
            _ => return None,
        };
        Some(Self { rule, what, test })
    }
}

/// One distinct text of a value, with the rules that look at it.
struct Group {
    text: Span,
    present: ByteSet,
    kind: u32,
    rules: Bits,
    /// The group whose literals are the same.
    literals: usize,
}

/// Memory that is used again for every value.
#[derive(Default)]
pub(crate) struct Scratch {
    groups: Vec<Group>,
    /// How many of the groups belong to this value.
    used: usize,
    /// Steps still to be done, each with the nodes it leads to and the group it starts from.
    todo: Vec<(Transform, usize, usize)>,
    /// The rules with a literal in each group, once somebody asked.
    found: Vec<(bool, Bits)>,
    /// The rules that a value matches, each with the text that does. For a quiet one the value stands in for the text.
    matched: Vec<(u32, Span)>,
    rules: Vec<u32>,
}

/// The rules that ask the same model, each with what it looks for. The model reads a text once for all of them.
type Asked = (Arc<Model>, Bits, Vec<(usize, Kind)>);

#[derive(Clone)]
pub(crate) struct Filter {
    /// Rules that run whatever the request looks like. Guards are not among them.
    pub always: Bits,
    /// What to ask such a rule first, by its number in the program.
    pub quick: Vec<Option<Quick>>,
    pub guards: Vec<Guard>,
    pub guard_rules: Bits,
    /// For each slot, the last guard that compares it.
    pub last_guard: Vec<usize>,
    /// Rules before this one run without the filter, because they set what the guards compare.
    pub settled: usize,
    /// The rules that it can rule out, each with the link that it tests. From here on the position stands for the rule.
    rules: Vec<(usize, usize)>,
    nodes: Vec<Node>,
    /// The byte sets behind the bits of a kind.
    touches: Vec<ByteSet>,
    plans: Vec<Bits>,
    plans_of: Vec<Plans>,
    possible: [Bits; ALPHABETS.len()],
    needs: Vec<Needs>,
    /// Rules that look at the text after every transformation.
    every_step: Bits,
    /// Rules whose first test depends on nothing but the value, and those whose second test does as well.
    decided: Bits,
    chains: Bits,
    models: Vec<Asked>,
    /// Rules that need a literal, or a byte in its place.
    literal: Bits,
    or_byte: Bits,
    literals: Literals,
}

impl Filter {
    /// In a text of at least this many bytes, the literals of all rules are only looked for when more than `FEW` rules need
    /// one. To test few rules one by one takes less time.
    const LONG: usize = 256;
    const FEW: u32 = 4;

    /// A filter for the rules in `range` that `fold` leaves to requests. Without `shortcuts`, guards run like other rules.
    /// `known` keeps what the first tests need, because every filter asks for much the same.
    pub fn new(p: &Program, range: Range<usize>, fold: &Fold, shortcuts: bool, known: &mut Known) -> Self {
        let operator = |i: usize| fold.operators[i].as_ref().unwrap_or(&p.rules[i].links[fold.first[i]].operator);
        let mut always = Bits::new(p.rules.len());
        let mut quick = vec![None; p.rules.len()];
        let mut guards = Vec::new();
        let mut rules = Vec::new();
        for i in range.clone().filter(|i| !fold.fixed.has(*i)) {
            let link = &p.rules[i].links[fold.first[i]];
            if let Some(guard) = Guard::of(i, &p.rules[i]).filter(|_| shortcuts) {
                guards.push(guard);
            } else if link.targets.is_empty() || link.targets.iter().any(|t| t.count || t.var.is_live()) {
                always.set(i);
                quick[i] = Quick::of(i, link, operator(i));
            } else {
                rules.push((i, fold.first[i]));
            }
        }

        let empty = Bits::new(rules.len());
        let mut nodes = vec![Node { parent: 0, step: None, touches: 0, rules: empty.clone(), below: empty.clone() }];
        let mut touches = Vec::new();
        let mut needs = Vec::new();
        let [mut literal, mut or_byte, mut every_step, mut decided, mut chains] = std::array::from_fn(|_| empty.clone());
        let mut possible = ALPHABETS.map(|_| empty.clone());
        let mut models: Vec<(Arc<Model>, Bits, Vec<_>)> = Vec::new();
        let mut owners: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        for (i, (rule, link)) in rules.iter().enumerate() {
            let link = &p.rules[*rule].links[*link];
            let mut path = vec![0];
            for step in &link.pipeline {
                path.push(node(&mut nodes, &mut touches, path[path.len() - 1], *step, &empty));
            }
            if link.every_step {
                every_step.set(i);
                path.iter().for_each(|n| nodes[*n].rules.set(i));
            } else {
                nodes[path[path.len() - 1]].rules.set(i);
            }
            path.iter().for_each(|n| nodes[*n].below.set(i));

            if let Operator::Attack(model, kind) = operator(*rule)
                && !link.negated
            {
                let at = models.iter().position(|(known, ..)| Arc::ptr_eq(known, model)).unwrap_or_else(|| {
                    models.push((model.clone(), empty.clone(), Vec::new()));
                    models.len() - 1
                });
                models[at].1.set(i);
                models[at].2.push((i, *kind));
            } else if operator(*rule).is_fixed() {
                decided.set(i);
                if fold.chains[*rule].is_some() {
                    chains.set(i);
                }
            }
            let filled_in = fold.operators[*rule].is_some();
            let need = || if link.negated { Need::default() } else { operator(*rule).need() };
            let need = known.entry((*rule, fold.first[*rule], filled_in)).or_insert_with(need).clone();
            let (bytes, texts): (Vec<_>, Vec<_>) = need.literals.into_iter().partition(|l| l.len() == 1);
            let bytes =
                bytes.iter().fold(ByteSet::EMPTY, |set, b| set.with(b[0], b[0]).with(b[0].to_ascii_uppercase(), b[0].to_ascii_uppercase()));
            let mut n = Needs { sets: need.sets, or_byte: ByteSet::EMPTY, least: need.least, most: need.most };
            if !texts.is_empty() {
                literal.set(i);
                n.or_byte = bytes;
                if bytes != ByteSet::EMPTY {
                    or_byte.set(i);
                }
            } else if bytes != ByteSet::EMPTY {
                n.sets.push(bytes);
            }
            for (a, possible) in ALPHABETS.iter().zip(&mut possible) {
                let within = |l: &Vec<u8>| ByteSet::present(l).is_within(a);
                let fits = if *a == ByteSet::EMPTY { n.least == 0 } else { n.most > 0 };
                if fits && n.sets.iter().all(|s| s.meets(a)) && (texts.is_empty() || bytes.meets(a) || texts.iter().any(within)) {
                    possible.set(i);
                }
            }
            needs.push(n);
            texts.into_iter().for_each(|l| owners.entry(l).or_default().push(i as u32));
        }

        let mut plans: Vec<Bits> = Vec::new();
        let mut number = |rules: Bits| {
            plans.iter().position(|p| *p == rules).unwrap_or_else(|| {
                plans.push(rules);
                plans.len() - 1
            })
        };
        let plans_of = Source::all().map(|source| {
            let mut any = empty.clone();
            let mut keys: Vec<&[u8]> = Vec::new();
            for (i, (rule, link)) in rules.iter().enumerate() {
                let link = &p.rules[*rule].links[*link];
                for t in link.targets.iter().filter(|t| source.is(t.var)) {
                    if !matches!(t.pick, Some(Pick::Exact(_))) {
                        any.set(i);
                    }
                }
                for t in link.targets.iter().chain(&link.hidden).filter(|t| source.is(t.var)) {
                    if let Some(Pick::Exact(key)) = &t.pick
                        && !keys.iter().any(|k| k.eq_ignore_ascii_case(key))
                    {
                        keys.push(key);
                    }
                }
            }
            // A rule that leaves a name out never gets to see its value, so nobody reads the value for it.
            let rules_for = |key: &[u8]| {
                let mut bits = empty.clone();
                let sees = |(rule, link): &(usize, usize)| p.rules[*rule].links[*link].covering(source, key).next().is_some();
                rules.iter().enumerate().filter(|(_, rule)| sees(rule)).for_each(|(i, _)| bits.set(i));
                bits
            };
            let named: Vec<(Box<[u8]>, Bits)> = keys.into_iter().map(|key| (key.into(), rules_for(key))).collect();
            let lengths = named.iter().fold(0, |lengths, n| lengths | 1 << n.0.len().min(63));
            Plans { any: number(any), named: named.into_iter().map(|(key, rules)| (key, number(rules))).collect(), lengths }
        });
        let plans_of = plans_of.collect();

        // What a guard compares is settled after the last rule before it that sets the slot in any case.
        let sets_slot =
            |i: usize, slot: u16| p.rules[i].links.iter().flat_map(|l| &l.sets).any(|s| matches!(s.name, Name::Slot(n) if n == slot));
        let settled = guards.iter().filter(|g| rules.iter().any(|r| (g.rule..g.next).contains(&r.0))).filter_map(|g| {
            let mut before = range.start..g.rule;
            before.rfind(|i| always.has(*i) && sets_slot(*i, g.slot))
        });
        let settled = settled.max().map_or(range.start, |i| i + 1);

        let (mut guard_rules, mut last_guard) = (Bits::new(p.rules.len()), vec![0; p.names.len()]);
        for g in &guards {
            guard_rules.set(g.rule);
            last_guard[usize::from(g.slot)] = g.rule;
        }
        let mut owners: Vec<_> = owners.into_iter().collect();
        owners.sort_unstable();
        Self {
            always,
            quick,
            guards,
            guard_rules,
            last_guard,
            settled,
            rules,
            nodes,
            touches,
            plans,
            plans_of,
            possible,
            needs,
            every_step,
            decided,
            chains,
            models,
            literal,
            or_byte,
            literals: Literals::new(&owners),
        }
    }

    fn kind(&self, present: &ByteSet) -> u32 {
        let alphabet = ALPHABETS.iter().position(|a| present.is_within(a)).unwrap_or(ALPHABETS.len() - 1);
        let touches = self.touches.iter().enumerate().map(|(n, set)| u32::from(set.meets(present)) << n);
        touches.fold(ALWAYS | (alphabet as u32) << ALPHABET, |kind, bit| kind | bit)
    }

    /// Works out what the rules of a plan do with a text of some kind that stands for the nodes in `states[state]`.
    fn page(&self, plan: &Bits, states: &mut Vec<Vec<usize>>, state: usize, kind: u32) -> Page {
        let mut same = vec![false; self.nodes.len()];
        states[state].iter().for_each(|n| same[*n] = true);
        let mut rules = Bits::new(self.rules.len());
        let mut steps: Vec<(Transform, Vec<usize>)> = Vec::new();
        for (n, node) in self.nodes.iter().enumerate() {
            if !same[n] {
                let Some(step) = node.step.filter(|_| same[node.parent] && node.below.meets(plan)) else { continue };
                if node.touches & kind != 0 {
                    match steps.iter_mut().find(|s| s.0 == step) {
                        Some(s) => s.1.push(n),
                        None => steps.push((step, vec![n])),
                    }
                    continue;
                }
                same[n] = true;
            }
            rules.add(&node.rules);
        }
        rules.keep(plan);
        rules.keep(&self.possible[(kind >> ALPHABET) as usize]);
        let steps = steps.into_iter().map(|(step, nodes)| {
            let state = states.iter().position(|s| *s == nodes).unwrap_or_else(|| {
                states.push(nodes);
                states.len() - 1
            });
            (step, state)
        });
        Page { rules, steps: steps.collect() }
    }

    /// Finds the rules of a view that are worth running on a value and hands them to `t.hits`.
    pub fn scan(&self, t: &mut Inspection, f: &Firewall, value: usize, view: &mut View, memo: &mut Memo, s: &mut Scratch) {
        let v = &t.values[value];
        let data = v.data;
        let plan = self.plans_of[v.source.index()].find(t.bytes_of(v.name));
        if view.plans.is_empty() || view.pages > View::MOST_PAGES {
            view.plans.clear();
            view.plans.resize_with(self.plans.len(), || None);
            (view.states, view.pages) = (vec![vec![0]], 0);
        }
        let active = &view.active;
        let rules = &view.plans[plan].get_or_insert_with(|| {
            let mut rules = self.plans[plan].clone();
            self.rules.iter().enumerate().filter(|(_, rule)| !active.has(rule.0)).for_each(|(i, _)| rules.unset(i));
            Plan { rules, pages: HashMap::default() }
        });
        if rules.rules.is_empty() {
            return;
        }
        let (source, name) = (v.source.index(), v.name);
        let known = v.whole();
        let key = (known.len() <= Memo::LONGEST).then(|| memo.key(view.id, source, name.len(), t.bytes_of(known)));
        if let Some(rules) = key.and_then(|key| memo.get(key)) {
            rules.iter().for_each(|r| t.hits.push(*r, value, data));
            return;
        }
        s.found.iter_mut().for_each(|f| f.0 = false);
        s.used = 0;
        let before = t.arena.len();
        let present = ByteSet::present(t.bytes_of(data));
        let kind = self.kind(&present);
        open(view.page(self, plan, 0, kind), data, present, kind, None, s);
        while let Some((step, state, from)) = s.todo.pop() {
            let Group { text: before, kind, literals, .. } = s.groups[from];
            let text = t.apply(&f.program, step, before);
            if text == before {
                join(view.page(self, plan, state, kind), from, s);
                continue;
            }
            let present = ByteSet::present(t.bytes_of(text));
            let kind = self.kind(&present);
            let page = view.page(self, plan, state, kind);
            // Other steps may have led to the same text. Rules that look at every step need them in order.
            let twin = (0..s.used).find(|g| t.bytes_of(s.groups[*g].text) == t.bytes_of(text));
            match twin.filter(|_| !page.rules.meets(&self.every_step)) {
                Some(twin) => join(page, twin, s),
                None => {
                    let literals = (step == Transform::Lowercase).then_some(literals);
                    open(page, text, present, kind, literals, s);
                }
            }
        }
        s.matched.clear();
        (0..s.used).for_each(|group| self.check(t, f, value, group, s));
        if s.matched.iter().any(|m| m.1 != data) {
            // Nothing is left of the other texts when the request is over, so they cannot be remembered.
            return;
        }
        t.arena.truncate(before);
        // What nobody has read is not known the next time.
        if let Some(key) = key.filter(|_| t.work <= effort::MOST) {
            s.rules.clear();
            s.rules.extend(s.matched.iter().map(|m| m.0));
            memo.insert(key, &s.rules);
        }
    }

    /// Hands over the rules of a group that its text may match.
    fn check(&self, t: &mut Inspection, f: &Firewall, value: usize, group: usize, s: &mut Scratch) {
        let Group { text, ref present, ref mut rules, literals, .. } = s.groups[group];
        let length = text.len();
        let mut found = None;
        if rules.meets(&self.literal) {
            if s.found.len() <= literals {
                s.found.resize_with(literals + 1, Default::default);
            }
            let (done, literals) = &mut s.found[literals];
            let need_one = || rules.words().iter().zip(self.literal.words()).map(|(r, l)| (r & l).count_ones()).sum::<u32>();
            if !*done && (length < Self::LONG || need_one() > Self::FEW) {
                *done = true;
                literals.reset(self.needs.len());
                self.literals.find(t.bytes_of(text), literals);
            }
            if *done {
                let words = rules.words_mut().iter_mut().zip(self.literal.words()).zip(literals.words()).zip(self.or_byte.words());
                words.for_each(|(((w, literal), found), or_byte)| *w &= !literal | found | or_byte);
                found = Some(&*literals);
            }
        }
        for (model, asking, wanted) in &self.models {
            if !rules.meets(asking) {
                continue;
            }
            let is_worth_it = length >= 3 && judge::is_worth_reading(t.bytes_of(text), present);
            // A request that needs more than this is refused, so nobody has to read the rest of it.
            let (kinds, work) = if is_worth_it && t.work <= effort::MOST {
                judge::search(model, t.bytes_of(text), t.holds_files(value))
            } else {
                (Kinds::default(), 0)
            };
            t.work += work;
            wanted.iter().filter(|(_, kind)| !kinds.has(*kind)).for_each(|(r, _)| rules.unset(*r));
        }
        for r in rules.iter() {
            let needs = &self.needs[r];
            let or_byte = !self.or_byte.has(r) || found.is_none_or(|f| f.has(r)) || needs.or_byte.meets(present);
            if !or_byte || !needs.fits(length, present) {
                continue;
            }
            let rule = self.rules[r].0 as u32;
            let hit = match self.may_match(t, f, r, value, text) {
                None => continue,
                Some(true) => (rule, text),
                Some(false) => (rule | Hits::QUIET, t.values[value].data),
            };
            t.hits.push(hit.0, value, hit.1);
            s.matched.push(hit);
        }
    }

    /// Whether a rule may match with a text, as far as the text decides that. `None` when even its first test fails.
    fn may_match(&self, t: &Inspection, f: &Firewall, r: usize, value: usize, text: Span) -> Option<bool> {
        if !self.decided.has(r) {
            return Some(true);
        }
        let (rule, first) = self.rules[r];
        let links = &f.program.rules[rule].links[first..];
        let operator = f.fold.operators[rule].as_ref().unwrap_or(&links[0].operator);
        let text = t.bytes_of(text);
        let result = match f.fold.chains[rule].as_ref().filter(|_| self.chains.has(r)) {
            Some(chain) => chain.may_match(operator, &links[1], text, f.program.settings.unicode.as_ref())?,
            None if operator.matches(text, &|_, _| {}, None) == links[0].negated => return None,
            None => true,
        };
        let v = &t.values[value];
        links[0].covering(v.source, t.bytes_of(v.name)).next().map(|_| result)
    }

    /// Says what the filter is made of.
    pub fn summary(&self) -> String {
        let (rules, always, guards) = (self.rules.len(), self.always.iter().count(), self.guards.len());
        let chains = self.chains.iter().count();
        let longest = self.literals.longest_list();
        format!(
            "{rules} filtered rules with {chains} chains, {always} that always run, {guards} guards, settled at {}, {} nodes, \
             longest list {longest}",
            self.settled,
            self.nodes.len()
        )
    }
}

/// Starts a group for a new text. `literals` is the group with the same literals.
fn open(page: &Page, text: Span, present: ByteSet, kind: u32, literals: Option<usize>, s: &mut Scratch) {
    let at = s.used;
    let literals = literals.unwrap_or(at);
    match s.groups.get_mut(at) {
        Some(g) => {
            g.rules.clone_from(&page.rules);
            (g.text, g.present, g.kind, g.literals) = (text, present, kind, literals);
        }
        None => s.groups.push(Group { text, present, kind, rules: page.rules.clone(), literals }),
    }
    s.used += 1;
    s.todo.extend(page.steps.iter().map(|(step, state)| (*step, *state, at)));
}

/// Adds the rules of a page to a group with the same text.
fn join(page: &Page, group: usize, s: &mut Scratch) {
    s.groups[group].rules.add(&page.rules);
    s.todo.extend(page.steps.iter().map(|(step, state)| (*step, *state, group)));
}

fn node(nodes: &mut Vec<Node>, sets: &mut Vec<ByteSet>, parent: usize, step: Transform, empty: &Bits) -> usize {
    if let Some(i) = nodes.iter().position(|n| n.parent == parent && n.step == Some(step)) {
        return i;
    }
    let touches = step.touches().map_or(ALWAYS, |set| {
        let bit = sets.iter().position(|s| *s == set).unwrap_or_else(|| {
            sets.push(set);
            sets.len() - 1
        });
        assert!(1 << bit < ALWAYS, "there are fewer transformations than bits");
        1 << bit
    });
    nodes.push(Node { parent, step: Some(step), touches, rules: empty.clone(), below: empty.clone() });
    nodes.len() - 1
}
