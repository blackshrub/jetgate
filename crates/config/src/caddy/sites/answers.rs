//! Who answers in a site of Caddy. Caddy goes through the lines in an order of its own, and the first one that fits answers. In our
//! files the longest path wins. So every path of a site gets a block with the answer that Caddy finds for it.
use super::{
    LATER, Sites, WITHOUT,
    fields::{self, Change},
    logins::is_guard,
    matchers::{Asks, Condition, Fit, Matcher, always, is_on_path, with_groups},
    options::begin_anew,
    paths::{CAPITALS, Php, SCRIPT, SLASHES, split, strips, usual_try, with_try},
    proxy::App,
    smaller::WHOLE,
};
use crate::{
    haproxy::conditions::escape,
    nginx::{make, word},
    tree::{At, Line, Problem, Word},
};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
};

/// The order of Caddy. "handle_path" has the place of "handle", and "skip_log" is the old name of "log_skip".
const ORDER: &[&str] = &[
    "vars",
    "root",
    "log_skip",
    "header",
    "redir",
    "rewrite",
    "uri",
    "try_files",
    "basic_auth",
    "forward_auth",
    "request_header",
    "invoke",
    "handle",
    "route",
    "abort",
    "error",
    "respond",
    "metrics",
    "reverse_proxy",
    "php_fastcgi",
    "file_server",
];

/// More conditions than this on the ways to one address make a file that nobody can read.
const MOST_FORKS: usize = 200;

/// Matchers with a name. One that is not read is none, and a problem tells about it.
pub(super) type Named = HashMap<String, Option<Matcher>>;

/// A line that has a say in who answers.
struct Route {
    name: &'static str,
    at: At,
    /// The paths as they are written. Caddy sorts by them.
    written: Vec<String>,
    /// Without a matcher a line comes behind the others.
    is_for_all: bool,
    /// The same for a request that still has its whole path. Without any the line is for all paths.
    fits: Vec<Fit>,
    /// The line is not for these.
    never: Vec<Fit>,
    /// The number of a condition that has to be met as well.
    asks: Option<usize>,
    does: Does,
}

enum Does {
    Root(Word),
    Answer(usize),
    Change(usize),
    /// A change of the path, and the path from then on.
    Path(usize, String),
    /// The lines of a block, and the start of the path that they do not see.
    Block(Vec<Route>, String),
}

enum Answer {
    Respond(Line),
    Files { index: Line, root: Option<Word>, lists: bool },
    App(App),
    Php(Php),
}

/// What the lines of a site say.
#[derive(Default)]
struct Plan {
    /// Changes the path of the whole site, before a block is looked for.
    path: Option<Line>,
    answers: Vec<Answer>,
    changes: Vec<Change>,
    conditions: Vec<Condition>,
    /// Lines with a value such as `{1}`, and the condition with the pattern that finds it.
    groups: Vec<(At, usize)>,
}

/// Some paths of a site: exactly one, or all that begin and end in the same way.
#[derive(Clone, Copy)]
struct Part<'p> {
    path: &'p str,
    is_exact: bool,
    end: &'p str,
}

/// What Caddy finds for them.
#[derive(Clone, Default)]
struct Found {
    answer: Option<usize>,
    /// What changes on the way to it, in the order of Caddy, and the condition for that.
    changes: Vec<(usize, Option<usize>)>,
    root: Option<Word>,
    /// Where the conditions of these changes look for files.
    folder: Option<Word>,
    /// So much of the start of the path is gone.
    cut: usize,
    /// A "handle_path" that fits and does not answer.
    open: Option<At>,
    /// "php_fastcgi" answers, and leaves what is no script to the "file_server" behind it.
    is_php: bool,
    files: Option<usize>,
}

/// The way to an answer. A condition on it has two sides.
enum Way {
    Found(Found),
    If {
        number: usize,
        /// Where the condition looks for files.
        folder: Option<Word>,
        met: Box<Self>,
        not: Box<Self>,
    },
}

/// All parts of a site that may have an answer of their own.
struct Parts {
    /// Paths, and whether they are exactly that or only the start. The first one is the site itself.
    paths: Vec<(String, bool)>,
    /// How paths end, the longest first.
    ends: Vec<String>,
    /// For each path what is found there, and then the same with each of the ends.
    found: Vec<Vec<Way>>,
    has_too_many: bool,
}

impl Answer {
    fn at(&self) -> At {
        match self {
            Self::Respond(line) | Self::Files { index: line, .. } => line.at(),
            Self::App(app) => app.at(),
            Self::Php(php) => php.line.at(),
        }
    }

    /// Whether it keeps visitors out. Then no other way of writing the path may lead around it.
    fn refuses(&self) -> bool {
        matches!(self, Self::Respond(line) if line.words.get(1).is_some_and(|word| word.text.parse::<u16>().is_ok_and(|status| status >= 400)))
    }
}

impl Part<'_> {
    fn fits(&self, fit: &Fit) -> bool {
        match fit {
            Fit::Exact(path) => self.is_exact && self.path.eq_ignore_ascii_case(path),
            Fit::Start(start) => begins(self.path, start),
            Fit::End(end) => finishes(if self.is_exact { self.path } else { self.end }, end),
        }
    }
}

impl Plan {
    /// The number of a condition. The same questions have the same one.
    fn number(&mut self, from: Option<Word>, asks: Asks) -> Option<usize> {
        let from = from.filter(|_| asks != always())?;
        let known = self.conditions.iter().position(|known| known.asks == asks);
        Some(known.unwrap_or_else(|| {
            self.conditions.push(Condition { from, asks });
            self.conditions.len() - 1
        }))
    }

    /// Gives an answer what it needs of all that was found. `closed` is the one for a script that would go out as a text.
    fn settle(&self, found: &mut Found, closed: Option<usize>) {
        let needs_folder = found.changes.iter().filter_map(|(_, asks)| *asks).any(|number| self.conditions[number].needs_folder());
        found.folder = found.root.clone().filter(|_| needs_folder);
        match found.answer.map(|number| &self.answers[number]) {
            Some(Answer::Files { .. }) if closed.is_some() => (found.answer, found.root) = (closed, None),
            Some(Answer::Files { root: Some(own), .. }) => found.root = Some(own.clone()),
            Some(Answer::Files { .. } | Answer::Php(_)) => {}
            _ => found.root = None,
        }
    }

    /// Whether files or scripts go out from a folder.
    fn is_files(&self, found: &Found) -> bool {
        found.answer.is_some_and(|number| matches!(self.answers[number], Answer::Files { .. } | Answer::Php(_)))
    }

    /// Whether our line for this counts at once in a condition, before the blocks inside are looked at.
    fn is_early(&self, found: &Found) -> bool {
        is_moved(&self.changes, found) || found.answer.is_some_and(|number| matches!(self.answers[number], Answer::Respond(_)))
    }

    /// The logins on the way to an answer.
    fn logins(&self, found: &Found) -> Vec<usize> {
        found.changes.iter().map(|(number, _)| *number).filter(|number| self.changes[*number].lines.iter().any(is_guard)).collect()
    }

    fn refuses(&self, found: &Found) -> bool {
        found.answer.is_some_and(|number| self.answers[number].refuses())
    }
}

fn is_same_folder(one: Option<&Word>, other: Option<&Word>) -> bool {
    one.map(|folder| &folder.text) == other.map(|folder| &folder.text)
}

impl Found {
    fn is_like(&self, other: &Self) -> bool {
        let has_same =
            is_same_folder(self.root.as_ref(), other.root.as_ref()) && is_same_folder(self.folder.as_ref(), other.folder.as_ref());
        has_same && (self.answer, self.cut, &self.changes) == (other.answer, other.cut, &other.changes)
    }
}

impl Way {
    /// Goes through the lines, and both ways where a condition decides.
    fn new(routes: &[Route], part: Part, plan: &Plan, closed: Option<usize>, assumed: &mut Vec<(usize, bool)>, forks: &mut usize) -> Self {
        let mut found = Found::default();
        let asked = find(routes, part, assumed, &mut found).err();
        *forks += usize::from(asked.is_some());
        let Some(number) = asked.filter(|_| *forks <= MOST_FORKS) else {
            plan.settle(&mut found, closed);
            return Self::Found(found);
        };
        let mut side = |is_met| {
            assumed.push((number, is_met));
            let way = Self::new(routes, part, plan, closed, assumed, forks);
            assumed.pop();
            way
        };
        let (met, not) = (side(true), side(false));
        if met.is_like(&not) {
            return met;
        }
        let folder = found.root.filter(|_| plan.conditions[number].needs_folder());
        Self::If { number, folder, met: Box::new(met), not: Box::new(not) }
    }

    /// All ends of the way, first those where a condition is met.
    fn leaves(&self) -> Vec<&Found> {
        match self {
            Self::Found(found) => vec![found],
            Self::If { met, not, .. } => [met.leaves(), not.leaves()].concat(),
        }
    }

    fn each(&mut self, change: &mut dyn FnMut(&mut Found)) {
        match self {
            Self::Found(found) => change(found),
            Self::If { met, not, .. } => {
                met.each(change);
                not.each(change);
            }
        }
    }

    fn is_like(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Found(one), Self::Found(other)) => one.is_like(other),
            (Self::If { number, folder, met, not }, Self::If { number: other, folder: other_folder, met: other_met, not: other_not }) => {
                number == other
                    && is_same_folder(folder.as_ref(), other_folder.as_ref())
                    && met.is_like(other_met)
                    && not.is_like(other_not)
            }
            _ => false,
        }
    }

    /// The ends that are left when this is known about some conditions.
    fn under(&self, assumed: &[(usize, bool)]) -> Vec<&Found> {
        match self {
            Self::Found(found) => vec![found],
            Self::If { number, met, not, .. } => match assumed.iter().find(|(known, _)| known == number) {
                Some((_, true)) => met.under(assumed),
                Some(_) => not.under(assumed),
                None => [met.under(assumed), not.under(assumed)].concat(),
            },
        }
    }

    /// How many changes come first at all ends of the way. They stand in front of its conditions.
    fn shared(&self, plan: &Plan) -> usize {
        let leaves = self.leaves();
        let is_same = |&(at, (number, asks)): &(usize, &(usize, Option<usize>))| {
            let change = &plan.changes[*number];
            let is_first = asks.is_none() && !change.is_late && change.lines.iter().all(is_shared);
            is_first && leaves.iter().all(|found| found.changes.get(at) == Some(&(*number, None)))
        };
        leaves[0].changes.iter().enumerate().take_while(is_same).count()
    }

    /// Whether the lines of this way may also count for another one that lies inside of it, and before the lines of that one.
    fn agrees(&self, inner: &Self, plan: &Plan) -> bool {
        self.is_like(inner) || self.is_fine_for(inner, plan, self.shared(plan), &mut Vec::new())
    }

    fn is_fine_for(&self, inner: &Self, plan: &Plan, shared: usize, assumed: &mut Vec<(usize, bool)>) -> bool {
        let found = match self {
            Self::If { number, met, not, .. } => {
                return [(met, true), (not, false)].into_iter().all(|(side, is_met)| {
                    assumed.push((*number, is_met));
                    let is_fine = side.is_fine_for(inner, plan, shared, assumed);
                    assumed.pop();
                    is_fine
                });
            }
            Self::Found(found) => found,
        };
        let is_early = if assumed.is_empty() { is_moved(&plan.changes, found) } else { plan.is_early(found) };
        if is_early {
            return inner.under(assumed).iter().all(|inner| inner.is_like(found));
        }
        // Files and applications are only for the block itself, and what changes in a condition is for the blocks inside as well.
        !(self.has_ifs() || !assumed.is_empty()) || found.changes.len() == shared
    }

    /// Whether some of its lines stand in a condition.
    fn has_ifs(&self) -> bool {
        match self {
            Self::Found(found) => found.changes.iter().any(|(_, asks)| asks.is_some()),
            Self::If { .. } => true,
        }
    }
}

impl Parts {
    /// `closed` is the answer for a script that would go out as a text.
    fn new(routes: &[Route], plan: &Plan, closed: Option<usize>) -> Self {
        let mut parts = Self { paths: vec![("/".to_owned(), false)], ends: Vec::new(), found: Vec::new(), has_too_many: false };
        parts.collect(routes);
        if closed.is_some() && !parts.ends.iter().any(|end| end.eq_ignore_ascii_case(".php")) {
            parts.ends.push(".php".to_owned());
        }
        parts.ends.sort_by_key(|end| Reverse(end.len()));
        for (path, is_exact) in &parts.paths {
            let ends = std::iter::once("").chain(parts.ends.iter().map(|end| &**end));
            let found = ends.map(|end| {
                let (closed, mut forks) = (closed.filter(|_| finishes(if *is_exact { path } else { end }, ".php")), 0);
                let way = Way::new(routes, Part { path, is_exact: *is_exact, end }, plan, closed, &mut Vec::new(), &mut forks);
                parts.has_too_many |= forks > MOST_FORKS;
                way
            });
            parts.found.push(found.collect());
        }
        parts
    }

    fn collect(&mut self, routes: &[Route]) {
        for route in routes {
            for fit in route.fits.iter().chain(&route.never) {
                let path = match fit {
                    Fit::End(end) => {
                        if !self.ends.iter().any(|known| known.eq_ignore_ascii_case(end)) {
                            self.ends.push(end.clone());
                        }
                        continue;
                    }
                    Fit::Start(start) if start.is_empty() => continue,
                    Fit::Start(start) => (start.clone(), false),
                    Fit::Exact(path) => (path.clone(), true),
                };
                if !self.paths.contains(&path) {
                    self.paths.push(path);
                }
            }
            match &route.does {
                Does::Block(inner, _) => self.collect(inner),
                Does::Path(_, to) if !self.paths.contains(&(to.clone(), true)) => self.paths.push((to.clone(), true)),
                _ => {}
            }
        }
    }

    fn leaves(&self) -> impl Iterator<Item = &Found> {
        self.found.iter().flatten().flat_map(Way::leaves)
    }

    /// Whether a path lies below another one.
    fn holds(&self, around: usize, path: usize) -> bool {
        let ((start, is_exact), (path, is_one)) = (&self.paths[around], &self.paths[path]);
        !is_exact && begins(path, start) && (*is_one || path.len() > start.len())
    }

    /// The longest path around another one, or the site itself.
    fn around(&self, path: usize) -> usize {
        let around = (0..self.paths.len()).filter(|&around| self.holds(around, path)).max_by_key(|&around| self.paths[around].0.len());
        around.unwrap_or(0)
    }

    /// Whether a path gets something else than the longest one around it.
    fn is_new(&self, path: usize) -> bool {
        let around = &self.found[self.around(path)];
        !self.found[path].iter().zip(around).all(|(found, around)| found.is_like(around))
    }

    /// Whether a path keeps out visitors whom the paths around it let in.
    fn is_closed(&self, path: usize, plan: &Plan) -> bool {
        let (own, around) = (self.found[path][0].leaves(), self.found[self.around(path)][0].leaves());
        let is_own = |found: &&Found| found.cut == 0 && !around.iter().any(|around| around.answer == found.answer);
        // The same letters in another size do not lead around a login.
        let whole = self.found[0][0].leaves();
        let has_login = |found: &&Found| {
            let logins = plan.logins(found);
            found.cut == 0 && !logins.is_empty() && whole.iter().any(|whole| plan.logins(whole) != logins)
        };
        own.iter().all(|found| plan.refuses(found)) || own.iter().any(|found| plan.refuses(found) && is_own(found) || has_login(found))
    }

    /// The ends that get something else than the rest of a path.
    fn own_ends(&self, path: usize) -> Vec<usize> {
        let found = &self.found[path];
        let is_new = |&end: &usize| {
            let wider = (end + 1..self.ends.len()).find(|&other| finishes(&self.ends[end], &self.ends[other]));
            !found[end + 1].is_like(&found[wider.map_or(0, |wider| wider + 1)])
        };
        (0..self.ends.len()).filter(is_new).collect()
    }
}

fn begins(path: &str, start: &str) -> bool {
    path.as_bytes().get(..start.len()).is_some_and(|path| path.eq_ignore_ascii_case(start.as_bytes()))
}

fn finishes(path: &str, end: &str) -> bool {
    path.len().checked_sub(end.len()).is_some_and(|from| path.as_bytes()[from..].eq_ignore_ascii_case(end.as_bytes()))
}

/// Goes through the lines as Caddy does it. Of "root" and "handle" only the first one that fits counts. `assumed` says which conditions
/// are met. The number of another one comes back if somebody has to know it.
fn find<'p>(routes: &'p [Route], mut part: Part<'p>, assumed: &[(usize, bool)], found: &mut Found) -> Result<(), usize> {
    let mut had = HashSet::new();
    for route in routes {
        let is_fit = route.fits.is_empty() || route.fits.iter().any(|fit| part.fits(fit));
        if !is_fit || route.never.iter().any(|fit| part.fits(fit)) || (found.is_php && route.name != "file_server") {
            continue;
        }
        let is_met = |number| assumed.iter().find(|(known, _)| *known == number).map(|(_, is_met)| *is_met);
        let open = route.asks.filter(|&number| is_met(number) != Some(true));
        match open {
            Some(number) if is_met(number).is_some() => continue,
            // The answer is the same with this change and without it.
            Some(number) if !matches!(route.does, Does::Change(_)) => return Err(number),
            _ => {}
        }
        if matches!(route.name, "root" | "handle" | "rewrite") && !had.insert(route.name) {
            continue;
        }
        match &route.does {
            Does::Root(folder) => found.root = Some(folder.clone()),
            Does::Answer(number) if found.is_php => found.files = Some(*number),
            Does::Answer(number) => {
                found.answer = Some(*number);
                found.is_php = route.name == "php_fastcgi";
            }
            Does::Change(number) => found.changes.push((*number, open)),
            Does::Path(number, to) => {
                // A path that stays what it is needs no line, and would come here again and again.
                if !part.is_exact || part.path != to {
                    found.changes.push((*number, None));
                }
                part = Part { path: to, is_exact: true, end: "" };
            }
            Does::Block(inner, cut) => {
                found.cut = cut.len();
                find(inner, part, assumed, found)?;
                if found.answer.is_none() && !cut.is_empty() {
                    found.open = Some(route.at);
                    return Ok(());
                }
            }
        }
        if found.answer.is_some() && !(found.is_php && found.files.is_none()) {
            return Ok(());
        }
    }
    Ok(())
}

/// Whether the path changes on the way to the answer.
fn is_moved(changes: &[Change], found: &Found) -> bool {
    found.changes.iter().any(|&(number, _)| changes[number].lines.iter().any(|line| line.name() == "rewrite"))
}

/// Whether two lines are about the same header.
fn is_same_field(one: &Line, other: &Line) -> bool {
    let field = |line: &Line| line.words.get(1).map(|word| word.text.trim_start_matches(['-', '+']).to_lowercase());
    one.name() == other.name() && field(one) == field(other)
}

/// Lines that may stand around a condition and around blocks, because these can take them back.
fn is_shared(line: &Line) -> bool {
    matches!(line.name(), "header" | "log") || is_guard(line)
}

/// Takes back a login and a question from around these lines if Caddy has none here.
fn open_again<'l>(around: impl DoubleEndedIterator<Item = &'l Line> + Clone, lines: &mut Vec<Line>) {
    for name in ["login", "ask"] {
        let last = around.clone().rfind(|line| line.name() == name);
        let has_one = last.is_some_and(|line| line.words.get(1).is_none_or(|word| word.text != "off"));
        if has_one && !lines.is_empty() && !lines.iter().any(|line| line.name() == name) {
            lines.insert(0, Line::new(lines[0].at(), [name, "off"]));
        }
    }
}

/// Takes back where another question leads those who are not let in. The pages for errors of the whole site stay: they stand before it.
fn refuse_again<'l>(around: impl Iterator<Item = &'l Line>, lines: &mut Vec<Line>) {
    let texts = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
    let around: Vec<_> = around.filter(|line| matches!(line.name(), "ask" | "errors")).collect();
    let start = around.iter().rposition(|line| line.name() == "errors" && line.words[1].text == "none").map_or(0, |at| at + 1);
    let mut held = around[start..].iter().copied();
    let mut wanted: Vec<_> = held.by_ref().take_while(|line| line.name() == "errors").cloned().collect();
    let others: Vec<_> = held.filter(|line| line.name() == "errors").map(texts).collect();
    let own: Vec<_> = lines.iter().filter(|line| line.name() == "errors").map(texts).collect();
    let Some(at) = lines.first().filter(|line| line.name() != "rewrite").map(Line::at) else { return };
    if !others.is_empty() && others != own {
        wanted.insert(0, Line::new(at, ["errors", "none"]));
        lines.splice(0..0, wanted);
    }
}

/// The part of a folder that a block stands for.
fn below(rest: &str, is_exact: bool) -> &str {
    if is_exact { &rest[..rest.rfind('/').unwrap_or(0)] } else { rest.trim_end_matches('/') }
}

/// An exact handler for /news/ also serves its index, even if /news/index.html belongs to another handler.
fn file_choice(choices: &mut Vec<Line>, from: &Line, file: Word, folder: Option<Vec<Line>>) {
    let kind = if folder.is_some() { "folder" } else { "file" };
    let mut choice = make(from, "if", vec![word(&file, kind), file.clone()]);
    if !choices.is_empty() {
        choice.words.insert(0, word(&file, "else"));
    }
    choices.push(choice.with_block(folder.unwrap_or_else(|| {
        let mut block = vec![make(from, "file", vec![file.clone()]), make(from, "try", vec![word(&file, "off")])];
        if let Some((_, end)) = file.text.rsplit_once('.')
            && let Some(kind) = crate::types::known(&end.to_ascii_lowercase())
        {
            block.push(make(from, "default-type", vec![word(&file, kind)]));
        }
        block
    })));
}

fn indexes(from: &Line, folder: &str) -> Vec<Line> {
    let mut choices = Vec::new();
    for name in &from.words[1..] {
        let file = word(name, format!("{}/{}", folder.trim_end_matches('/'), name.text.trim_start_matches('/')));
        file_choice(&mut choices, from, file, None);
    }
    choices
}

/// Caddy tries the named files before looking for a folder index. Only an explicit slash tries a folder.
fn exact_files(from: &Line, root: &str, folder: &str, cut: &str, rest: &str, trial: Option<&mut Line>) -> Vec<Line> {
    let Some(trial) = trial else { return indexes(from, folder) };
    let tries = std::mem::replace(trial, make(from, "try", vec![word(&from.words[0], "off")]));
    let mut choices = Vec::new();
    for name in tries.words.iter().skip(2) {
        if name.text.parse::<u16>().is_ok() {
            let response = make(from, "respond", vec![name.clone()]);
            if choices.is_empty() {
                return vec![response];
            }
            choices.push(make(from, "else", vec![]).with_block(vec![response]));
            return choices;
        }
        let path = name.text.trim_end_matches("{?query}");
        let path = path.strip_prefix(cut).unwrap_or(path);
        let relative = path.replace("{path}", rest);
        let file = word(name, format!("{}/{}", root.trim_end_matches('/'), relative.trim_start_matches('/')));
        let contents = path.ends_with('/').then(|| {
            let mut block = vec![make(from, "files", vec![file.clone()])];
            block.extend(indexes(from, &file.text));
            block
        });
        file_choice(&mut choices, from, file, contents);
    }
    let fallback = indexes(from, folder);
    if !fallback.is_empty() {
        choices.push(make(from, "else", vec![]).with_block(fallback));
    }
    choices
}

/// The lines for the folder of an answer. They come from its "index", or from "php", which has an index of its own.
fn folder(
    answers: &[Answer],
    found: &Found,
    block: Option<(&String, bool)>,
    from: &Line,
    lists: bool,
    trial: Option<&mut Line>,
) -> Vec<Line> {
    let Some(root) = &found.root else { return Vec::new() };
    let own = |text: String| word(&from.words[0], text);
    let (rest, is_exact) = block.map_or(("", false), |(path, is_exact)| (&path[found.cut..], is_exact));
    // Caddy shows the folder itself here. The links in its page need the slash.
    if let (Some((path, _)), "", 1..) = (block, rest, found.cut)
        && !path.ends_with('/')
    {
        return vec![make(from, "redirect", vec![own("308".to_owned()), own(format!("{path}/"))])];
    }
    // Our folder is the one for the path of the block, and Caddy names the one for the whole site.
    let below = below(rest, is_exact);
    let folder = if below.is_empty() { root.text.clone() } else { format!("{}{below}", root.text.trim_end_matches('/')) };
    let mut lines = vec![make(from, "files", vec![word(root, &folder)])];
    if from.name() == "index" {
        if let Some((path, true)) = block
            && path.ends_with('/')
        {
            lines.push(make(from, "index", vec![word(root, "none")]));
            lines.extend(exact_files(from, &root.text, &folder, &path[..found.cut], rest, trial));
        } else {
            lines.push(from.clone());
        }
    }
    // A block has the lines of those around it, so it says when it is different.
    if lists || answers.iter().any(|answer| matches!(answer, Answer::Files { lists: true, .. })) {
        lines.push(make(from, "list", vec![own(if lists { "on" } else { "off" }.to_owned())]));
    }
    // Caddy says so for each text out of a folder, but not for those of an application.
    lines.push(make(from, "charset", vec![own("utf-8".to_owned())]));
    lines
}

/// Whether Caddy looks at a line before another one.
fn is_before(one: &Route, other: &Route) -> bool {
    if one.name != other.name {
        let place = |route: &Route| ORDER.iter().position(|name| *name == route.name);
        return place(one) < place(other);
    }
    // The last value counts, so the line for the most special path comes last.
    let (one, other) = if one.name == "vars" { (other, one) } else { (one, other) };
    match (&*one.written, &*other.written) {
        ([one], [other]) if one.trim_end_matches('*') == other.trim_end_matches('*') => one.len() < other.len(),
        ([one], [other]) => one.len() > other.len(),
        _ => !one.is_for_all && other.is_for_all,
    }
}

/// Puts lines into the order of Caddy. Lines with several paths have no place of their own there, so what comes out depends on the
/// steps, and these are the same.
fn sort(routes: &mut [Route]) {
    for last in 1..routes.len() {
        for at in (1..=last).rev() {
            if !is_before(&routes[at], &routes[at - 1]) {
                break;
            }
            routes.swap(at, at - 1);
        }
    }
}

/// Whether a line, or one in its block, has this matcher.
fn is_user(line: &Line, matcher: &str) -> bool {
    line.words.get(1).is_some_and(|word| word.text == matcher) || line.block.iter().flatten().any(|line| is_user(line, matcher))
}

impl Sites<'_> {
    /// What visitors get.
    pub(super) fn answers(&mut self, site: &Line, lines: &[Line], out: &mut Vec<Line>) {
        let before = self.said.problems.len();
        let (errors, pages) = self.errors(lines);
        out.extend(errors);
        let mut plan = Plan::default();
        let parted = split(lines, ORDER);
        let mut routes = self.routes(parted.as_deref().unwrap_or(lines), &Named::new(), None, &mut plan);
        if parted.is_some() {
            self.note(site.at(), SLASHES);
            self.note(site.at(), CAPITALS);
            // Both blocks have told about the same lines.
            for problem in self.said.problems.split_off(before) {
                if !self.said.problems.iter().any(|known| known.at == problem.at && known.text == problem.text) {
                    self.said.problems.push(problem);
                }
            }
        }
        self.check_names();
        sort(&mut routes);
        let has_php = plan.answers.iter().any(|answer| matches!(answer, Answer::Php(_)));
        let closed = has_php.then_some(plan.answers.len());
        plan.answers.extend(closed.map(|_| Answer::Respond(Line::new(site.at(), ["respond", "404"]))));
        let mut parts = Parts::new(&routes, &plan, closed);
        if parts.has_too_many {
            let text = format!("this site has more than {MOST_FORKS} conditions on the ways to one address");
            self.wrong(site.at(), text, "Split the site into several, or give more of its lines a path instead of a condition");
            return;
        }
        for (number, answer) in plan.answers.iter().enumerate() {
            if Some(number) != closed && !parts.leaves().any(|found| [found.answer, found.files].contains(&Some(number))) {
                let text = "nobody gets to this line, because the lines before it answer every request";
                self.said.notes.push(Problem::note(answer.at(), text));
            }
        }
        self.check_paths(&routes, &parts, &plan, closed);
        if let Some(at) = parts.leaves().find_map(|found| found.open) {
            let fix =
                "Write a line that answers into the block, such as respond 404. jetgate does not go on behind it with the shorter path";
            self.wrong(at, "the lines in this \"handle_path\" do not answer every request", fix);
        }
        let bare = parts.leaves().filter(|found| found.root.is_none() && plan.is_files(found)).find_map(|found| found.answer);
        if let Some(files) = bare.map(|number| &plan.answers[number])
            && self.said.problems.len() == before
        {
            let text = match files {
                Answer::Php(_) => "\"php_fastcgi\" has no folder with the scripts",
                _ => "\"file_server\" has no folder to send files from",
            };
            self.wrong(files.at(), text, "Write root * /var/www in the line above");
        }
        if parts.leaves().any(|found| found.answer.is_none()) && self.said.problems.len() == before {
            self.note(
                site.at(),
                match plan.answers.len() {
                    0 => "this site has no line that answers, so everybody gets an empty page, as from Caddy",
                    _ => "no line of this site answers for the other paths, so visitors get an empty page there, as from Caddy",
                },
            );
            let number = plan.answers.len();
            parts.found.iter_mut().flatten().for_each(|way| way.each(&mut |found| _ = found.answer.get_or_insert(number)));
            plan.answers.push(Answer::Respond(Line::new(site.at(), ["respond", "200"])));
        }

        let from = |way: &Way| way.leaves()[0].answer.map_or(site.at(), |number| plan.answers[number].at());
        // Our paths are only for the letters that stand there. What keeps visitors out becomes a pattern for all of them.
        let is_closed = |path: &usize| parts.is_closed(*path, &plan);
        let (mut closed, open): (Vec<_>, Vec<_>) = (1..parts.paths.len()).filter(|&path| parts.is_new(path)).partition(is_closed);
        closed.sort_by_key(|&path| Reverse((parts.paths[path].0.len(), parts.paths[path].1)));
        if let Some(&path) = open.iter().find(|&&path| parts.paths[path].0.contains(char::is_alphabetic)) {
            let text = format!("Caddy takes {} in large and small letters, and jetgate only as it is written here", parts.paths[path].0);
            self.said.notes.push(Problem::note(from(&parts.found[path][0]), text));
        }
        // With "handle_path" the block has to stay a path. So nobody comes around its login by the same path in other letters.
        let has_letters = |path: &&usize| parts.paths[**path].0.contains(char::is_alphabetic);
        let guards: Vec<Line> = open
            .iter()
            .filter(has_letters)
            .filter(|&&path| parts.found[path].iter().flat_map(Way::leaves).any(|found| found.cut > 0 && !plan.logins(found).is_empty()))
            .map(|&path| {
                let (text, is_exact) = &parts.paths[path];
                let pattern = format!("^{}{}", escape(text), if *is_exact { "$" } else { "" });
                let at = from(&parts.found[path][0]);
                let refusal = Line::new(at, ["respond", "404"]);
                Line::new(at, ["if", "{path}", "~*", &pattern, "and", "{path}", "!~", &pattern]).with_block(vec![refusal])
            })
            .collect();
        let mut blocks: Vec<(usize, Line)> = Vec::new();
        let mut order = open.clone();
        order.sort_by_key(|&path| (parts.paths[path].0.len(), parts.paths[path].1));
        for path in std::iter::once(0).chain(order) {
            let (text, is_exact) = &parts.paths[path];
            let way = &parts.found[path][0];
            let inside: Vec<_> = closed.iter().copied().filter(|&inner| parts.holds(path, inner)).collect();
            let ends = parts.own_ends(path);
            // Our folder ends with a slash, so in a block for `/img*` it does not fit. A pattern gets the whole path.
            let has_files = way.leaves().iter().any(|found| plan.is_files(found) && !is_moved(&plan.changes, found));
            // What a condition or a "rewrite" says also counts for the blocks inside, and before theirs. So it may need a pattern of its own.
            let is_target = |other: usize| {
                let is_there = |line: &Line| line.name() == "rewrite" && line.words[2].text == parts.paths[other].0;
                matches!(way, Way::Found(found) if found.changes.iter().any(|(number, _)| plan.changes[*number].lines.iter().any(is_there)))
            };
            let below = (1..parts.paths.len()).filter(|&other| parts.holds(path, other) && !is_target(other));
            let mut others = below.flat_map(|other| &parts.found[other]).chain(ends.iter().map(|end| &parts.found[path][end + 1]));
            let is_apart = !others.all(|other| way.agrees(other, &plan));
            let is_loose = has_files && !is_exact && !text.ends_with('/') || path > 0 && is_apart;
            let is_rest = path == 0 && is_apart && way.has_ifs();
            // The lines of a block also hold in those for longer paths.
            let wider = blocks.iter().filter(|(other, _)| parts.holds(*other, path)).flat_map(|(_, block)| block.block.iter().flatten());
            let around: Vec<_> = out.iter().chain(wider).cloned().collect();
            let own = (path > 0).then_some((text, *is_exact));
            let mut block =
                if is_loose && !is_rest { Vec::new() } else { self.part(&plan, way, own, if path > 0 { &around[..] } else { &[] }) };
            let mut rest = Vec::new();
            if is_rest {
                rest = block.split_off(block.iter().position(|line| !is_shared(line)).unwrap_or(block.len()));
            }
            let mut add = |words: &[&str], way: &Way| {
                let around: Vec<_> = around.iter().chain(&block).cloned().collect();
                let inner = self.part(&plan, way, None, &around);
                if !inner.is_empty() {
                    block.push(Line::new(from(way), words.iter().copied()).with_block(inner));
                }
            };
            // The first pattern that fits wins, so the narrow ones come first.
            for inner in inside {
                let (start, is_exact) = &parts.paths[inner];
                let start = format!("^{}", escape(start));
                for end in parts.own_ends(inner) {
                    add(&["~*", &format!("{start}.*{}$", escape(&parts.ends[end]))], &parts.found[inner][end + 1]);
                }
                add(&["~*", &format!("{start}{}", if *is_exact { "$" } else { "" })], &parts.found[inner][0]);
            }
            for end in ends {
                let way = &parts.found[path][end + 1];
                if way.leaves().iter().any(|found| !plan.logins(found).is_empty()) {
                    add(&["~*", &format!("{}$", escape(&parts.ends[end]))], way);
                } else {
                    add(&[&format!("*{}", parts.ends[end])], way);
                }
            }
            if is_rest {
                block.push(Line::new(from(way), ["~", "^/"]).with_block(rest));
            } else if is_loose {
                add(&["~", "^/"], way);
            }
            if path == 0 {
                out.append(&mut block);
            } else if !block.is_empty() {
                let head = format!("{text}{}", if *is_exact { "" } else { "*" });
                blocks.push((path, Line::new(from(&parts.found[path][0]), [head]).with_block(block)));
            }
        }
        blocks.sort_by_key(|(path, _)| open.iter().position(|other| other == path));
        out.extend(plan.path.clone());
        out.extend(guards);
        out.extend(blocks.into_iter().map(|(_, block)| block));
        out.extend(pages);
    }

    /// What is not the same as in Caddy where paths change and scripts run.
    fn check_paths(&mut self, routes: &[Route], parts: &Parts, plan: &Plan, closed: Option<usize>) {
        let (found, Plan { answers, changes, .. }) = (|| parts.leaves(), plan);
        let is_app = |found: &&Found| found.answer.is_some_and(|number| matches!(answers[number], Answer::App(_)));
        let mut told = HashSet::new();
        for &(line, _) in found().filter(is_app).flat_map(|found| &found.changes).filter(|&&(change, _)| told.insert(change)) {
            let Some(line) = changes[line].lines.first().filter(|line| line.name() == "try") else { continue };
            let text = "\"try_files\" looks for files here, and an application answers these paths";
            let fix = "Give each a block of its own: handle /api/* { reverse_proxy app:3000 } and handle { file_server }, with this line in the second";
            self.wrong(line.at(), text, fix);
        }
        for route in routes {
            let Does::Path(number, to) = &route.does else { continue };
            let Some(new) = parts.paths.iter().position(|(path, is_exact)| *is_exact && path == to) else { continue };
            let (new, site) = (&parts.found[new][0], &parts.found[0][0]);
            let has = |found: &Found| found.changes.iter().any(|(change, _)| change == number);
            // A line in the site itself comes before all of its blocks.
            let is_for_all = !site.has_ifs() && site.leaves().into_iter().any(has);
            let is_same = |found: &Found| {
                let mut old = found.clone();
                old.changes.retain(|(change, _)| change != number);
                new.leaves().into_iter().any(|new| old.is_like(new)) || !(is_for_all || has(found))
            };
            if !found().all(is_same) {
                let text = format!("jetgate changes the path first, and then only the lines for {to} count");
                self.wrong(route.at, text, format!("Write the other lines for {to} as well, or send visitors on: redir /old {to}"));
            }
        }
        for (path, (text, is_exact)) in parts.paths.iter().enumerate().skip(1) {
            let is_php = |found: &&Found| found.answer.is_some_and(|number| matches!(answers[number], Answer::Php(_)));
            let Some(here) = parts.found[path][0].leaves().into_iter().find(is_php) else { continue };
            let Some(Answer::Php(php)) = here.answer.map(|number| &answers[number]) else { continue };
            if *is_exact || here.cut > 0 || !parts.is_new(path) || is_moved(changes, here) {
                continue;
            }
            let front = Way::new(routes, Part { path: SCRIPT, is_exact: true, end: "" }, plan, None, &mut Vec::new(), &mut 0);
            // The script for all that is not there has the lines of its own path.
            let is_here = |front: &Found| {
                let changes = here.changes.clone();
                Found { cut: here.cut, changes, folder: here.folder.clone(), ..front.clone() }.is_like(here)
            };
            if !text.ends_with('/') {
                let text = text.as_str();
                let what = format!("jetgate runs PHP below a folder, and {text}* also takes paths such as {text}s");
                self.wrong(php.line.at(), what, format!("Write {text}/* here, and redir {text} {text}/ for the folder itself"));
            } else if !front.leaves().into_iter().any(is_here) {
                let what = format!("\"php_fastcgi\" gives what is not there to {SCRIPT}, and that path is not below {text}");
                let fix = "Write php_fastcgi without a path, give PHP a site of its own, or a folder of its own with handle_path";
                self.wrong(php.line.at(), what, fix);
            }
        }
        let Some(php) = answers.iter().find(|answer| matches!(answer, Answer::Php(_))).map(Answer::at) else { return };
        if found().any(|found| found.is_php && found.cut > 0) {
            self.note(php, "PHP gets the whole path in SCRIPT_NAME, and Caddy leaves out the start of it in \"handle_path\"");
        }
        if found().any(|found| found.answer == closed) {
            self.note(php, "scripts outside of \"php_fastcgi\" get status 404, and Caddy sends their text");
        }
        if found().any(|found| found.is_php && found.files.is_none()) {
            self.note(php, "jetgate also sends the files next to the scripts, and Caddy does so only with \"file_server\"");
        }
    }

    /// The lines for a part of a site, without those that hold there already.
    fn part(&mut self, plan: &Plan, way: &Way, block: Option<(&String, bool)>, around: &[Line]) -> Vec<Line> {
        self.check_groups(plan, way, None);
        let mut all: Vec<_> = way.leaves().into_iter().map(|found| self.lines(plan, found, block)).collect();
        let texts = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
        // What all of them begin with stands before the conditions.
        let mut out = if all.len() == 1 {
            all.remove(0)
        } else {
            let is_same =
                |(at, line): &(usize, &Line)| all.iter().all(|other| other.get(*at).is_some_and(|other| texts(other) == texts(line)));
            let first = all[0].iter().enumerate().take_while(|(_, line)| is_shared(line));
            first.take_while(is_same).map(|(_, line)| line.clone()).collect()
        };
        begin_anew(around.iter(), &mut out);
        open_again(around.iter(), &mut out);
        refuse_again(around.iter(), &mut out);
        usual_try(around.iter(), &mut out);
        for lines in &mut all {
            begin_anew(around.iter().chain(&out), lines);
            open_again(around.iter().chain(&out), lines);
            refuse_again(around.iter().chain(&out), lines);
            usual_try(around.iter().chain(&out), lines);
        }
        if !all.is_empty() {
            out.extend(self.ifs(plan, way, &mut all.into_iter(), "if"));
        }
        out
    }

    /// One condition behind the other, with the lines of its answer in each.
    fn ifs(&mut self, plan: &Plan, way: &Way, lines: &mut std::vec::IntoIter<Vec<Line>>, first: &str) -> Vec<Line> {
        let Way::If { number, folder, met, not } = way else { return lines.next().unwrap_or_default() };
        let words = self.condition(plan, *number, folder.as_ref(), first);
        let other = vec![word(&words[0], "else")];
        let mut out = vec![Line { words, block: Some(self.ifs(plan, met, lines, "if")), ..Line::default() }];
        let rest = self.ifs(plan, not, lines, "else if");
        match **not {
            Way::If { .. } => out.extend(rest),
            Way::Found(_) => out.push(Line { words: other, block: Some(rest), ..Line::default() }),
        }
        out
    }

    fn condition(&mut self, plan: &Plan, number: usize, folder: Option<&Word>, first: &str) -> Vec<Word> {
        let condition = &plan.conditions[number];
        let at = condition.from.at;
        if folder.is_none() && condition.needs_folder() && !self.said.problems.iter().any(|problem| problem.at == at) {
            self.wrong(at, "this matcher looks for files, and no line says in which folder", "Write root * /var/www in the line above");
        }
        condition.words(first, folder.map_or("", |folder| &folder.text))
    }

    /// `{1}` is what the last pattern has found, so no other one may come between it and a line that needs it.
    fn check_groups(&mut self, plan: &Plan, way: &Way, last: Option<usize>) {
        let is_pattern = |number: usize| plan.conditions[number].has_pattern();
        let found = match way {
            Way::If { number, met, not, .. } => {
                self.check_groups(plan, met, if is_pattern(*number) { Some(*number) } else { last });
                return self.check_groups(plan, not, last.filter(|_| !is_pattern(*number)));
            }
            Way::Found(found) => found,
        };
        let is_last = !found.changes.iter().any(|(_, asks)| asks.is_some_and(is_pattern));
        let answer = found.answer.map(|number| (plan.answers[number].at(), last.filter(|_| is_last)));
        let changes = found.changes.iter().flat_map(|&(number, asks)| {
            let last = asks.filter(|&number| is_pattern(number)).or(last.filter(|_| is_last));
            plan.changes[number].lines.iter().map(move |line| (line.at(), last))
        });
        for (at, last) in answer.into_iter().chain(changes) {
            let is_other = plan.groups.iter().any(|(line, number)| *line == at && Some(*number) != last);
            if is_other && !self.said.problems.iter().any(|problem| problem.at == at) {
                let text = "another matcher comes between this line and the pattern that finds its values";
                self.wrong(at, text, "Write the pattern into the last matcher before this line, or into a \"handle\" of its own");
            }
        }
    }

    /// Caddy asks for each of these on the way to a page, and in our block only one of them counts.
    fn guards(&mut self, lines: &mut Vec<Line>) {
        let text = |line: &Line| crate::tree::write(std::slice::from_ref(line));
        for name in ["login", "ask"] {
            let all: Vec<_> = lines.iter().filter(|line| line.name() == name).cloned().collect();
            if let Some(other) = all.iter().skip(1).find(|line| text(line) != text(&all[0])) {
                let said = if name == "ask" { "forward_auth" } else { "basic_auth" };
                let fix = format!("Let each {said} have paths of its own, for example with a matcher that has \"not path /admin/*\"");
                let what =
                    format!("two lines \"{said}\" are for the same paths here. Caddy wants both to agree, and jetgate asks one of them");
                self.wrong(other.at(), what, fix);
            }
            let mut is_first = true;
            lines.retain(|line| line.name() != name || std::mem::take(&mut is_first));
        }
    }

    /// A service that is asked first and the application behind it have the same lines about certificates and addresses.
    fn once(&mut self, lines: &mut Vec<Line>) {
        if !lines.iter().any(|line| line.name() == "ask") {
            return;
        }
        let texts = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
        let certificates: Vec<_> = lines.iter().filter(|line| line.name() == "app-certificate").collect();
        if let [one, .., other] = &certificates[..]
            && texts(one) != texts(other)
        {
            let text = "jetgate checks the certificates of this application and of the service in \"forward_auth\" in the same way";
            let at = other.at();
            self.wrong(at, text, "Give both a certificate that this server trusts, or reach one of them with http://");
        }
        let mut known = HashSet::new();
        lines.retain(|line| !matches!(line.name(), "app-header" | "app-certificate") || known.insert(texts(line)));
    }

    /// The lines for an answer, and before them those that change something on the way to it.
    fn lines(&mut self, plan: &Plan, found: &Found, block: Option<(&String, bool)>) -> Vec<Line> {
        let mut before = fields::lines(&plan.changes, &found.changes);
        // The block of the new path has all the other lines.
        if is_moved(&plan.changes, found) {
            return before.into_iter().map(|(line, _)| line).filter(|line| line.name() == "rewrite").collect();
        }
        let trial = before.iter_mut().find(|(line, asks)| asks.is_none() && line.name() == "try").map(|(line, _)| line);
        let mut lines = self.own_lines(&plan.answers, found, block, trial);
        if lines.is_empty() {
            return lines;
        }
        let mut ifs: Vec<(usize, Vec<Line>)> = Vec::new();
        for (at, (line, asks)) in before.iter().enumerate() {
            let Some(number) = *asks else { continue };
            // Our conditions come last, so they bring along what Caddy adds to the same header later. What it writes anew counts alone.
            let later = before[at + 1..].iter().filter(|(_, asks)| asks.is_none()).map(|(line, _)| line).chain(&lines);
            let later: Vec<_> = later.filter(|later| is_same_field(line, later)).cloned().collect();
            if later.iter().any(|later| !later.words[1].text.starts_with('+')) {
                continue;
            }
            let own = std::iter::once(line.clone()).chain(later);
            match ifs.last_mut() {
                Some((known, lines)) if *known == number => lines.extend(own),
                _ => ifs.push((number, own.collect())),
            }
        }
        // The first "try" finds something, and Caddy stays with that in the next one.
        let mut is_first = lines.iter().any(|line| line.name() == "files");
        lines.splice(0..0, before.into_iter().filter(|(_, asks)| asks.is_none()).map(|(line, _)| line));
        lines.retain(|line| line.name() != "try" || std::mem::take(&mut is_first));
        self.guards(&mut lines);
        self.once(&mut lines);
        // Inside of a condition nothing comes after these two.
        let end = lines.iter().position(|line| matches!(line.name(), "respond" | "redirect")).unwrap_or(lines.len());
        for (at, (number, block)) in ifs.into_iter().enumerate() {
            let words = self.condition(plan, number, found.folder.as_ref(), "if");
            lines.insert(end + at, Line { words, block: Some(block), ..Line::default() });
        }
        lines
    }

    /// The lines for an answer. A block has a path, and a pattern and the site itself have none.
    fn own_lines(&mut self, answers: &[Answer], found: &Found, block: Option<(&String, bool)>, trial: Option<&mut Line>) -> Vec<Line> {
        let Some(answer) = found.answer.map(|number| &answers[number]) else { return Vec::new() };
        // The path of the block as the lines of Caddy see it.
        let rest = block.map_or("", |(path, _)| &path[found.cut..]);
        match answer {
            Answer::Respond(line) => vec![line.clone()],
            _ if found.cut > 0 && block.is_none() => {
                let fix = "Take \"handle\" instead of \"handle_path\", or a matcher that says how the path begins: /images/*";
                self.wrong(answer.at(), "jetgate cannot leave out the start of a path for a matcher such as *.css or /img*", fix);
                Vec::new()
            }
            Answer::App(app) => {
                let by = (found.cut > 0).then_some(if rest.is_empty() { "/" } else { rest });
                let mut lines = app.lines(by, answers.iter().any(|answer| matches!(answer, Answer::App(app) if app.host.is_some())));
                if answers.iter().any(|answer| matches!(answer, Answer::Files { .. } | Answer::Php(_))) {
                    lines.push(Line::new(answer.at(), ["charset", "off"]));
                }
                lines
            }
            Answer::Files { index, lists, .. } => folder(answers, found, block, index, *lists, trial),
            Answer::Php(php) => {
                let mut lines = folder(answers, found, block, &php.line, false, None);
                // The other line that comes alone is the redirect to the folder.
                if lines.first().is_some_and(|line| line.name() == "files") {
                    let (path, is_exact) = block.map_or(("", false), |(path, is_exact)| (path.as_str(), is_exact));
                    lines.extend(php.lines(&path[..found.cut], below(&path[found.cut..], is_exact)));
                }
                lines
            }
        }
    }

    /// The lines of a site, or of a block inside it. Those in a block do not see `cut` at the start of the path.
    fn routes(&mut self, lines: &[Line], named: &Named, cut: Option<&str>, plan: &mut Plan) -> Vec<Route> {
        let with_try = with_try(lines);
        let lines = with_try.as_deref().unwrap_or(lines);
        let mut named = named.clone();
        // One that nobody uses changes nothing.
        for line in lines.iter().filter(|line| line.name().starts_with('@') && lines.iter().any(|user| is_user(user, line.name()))) {
            named.insert(line.name().to_owned(), self.matcher(line));
        }
        let around = self.names.maps.clone();
        self.maps(lines);
        let mut routes = Vec::new();
        for line in lines.iter().filter(|line| !line.name().starts_with('@') && line.name() != "map") {
            let name = line.name();
            let known = match name {
                "handle_path" => "handle",
                "skip_log" => "log_skip",
                "basicauth" => "basic_auth",
                _ => name,
            };
            let Some(&place) = ORDER.iter().find(|place| **place == known) else {
                self.unknown(line, cut.is_some());
                continue;
            };
            // What a pattern finds has another name here.
            let (mut places, mut own) = (Vec::new(), None);
            if let Some(Some(matcher)) = line.words.get(1).and_then(|word| named.get(&word.text))
                && !matcher.groups.is_empty()
            {
                own = Some(with_groups(line, &matcher.groups, &mut places));
            }
            let line = own.as_ref().unwrap_or(line);
            // The only word of "root" is the folder, although it begins with a slash, and "try_files" has no matcher.
            let is_folder = name == "try_files" || (matches!(name, "root" | "rewrite") && line.words.len() == 2);
            let front = if is_folder { Some((None, &line.words[1..])) } else { self.front(line, &named) };
            let Some((matcher, words)) = front else { continue };
            let is_for_all = matcher.is_none();
            let Matcher { from, fits, never, asks, .. } = matcher.unwrap_or_default();
            if cut.is_some_and(|cut| !cut.is_empty()) && is_on_path(&asks) {
                let text = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate asks for the whole path";
                self.wrong(line.at(), text, "Take \"handle\" instead of \"handle_path\", or a matcher that does not ask for the path");
                continue;
            }
            let asks = plan.number(from, asks);
            if let Some(number) = asks {
                plan.groups.extend(places.iter().map(|&at| (at, number)));
            }
            let written = fits.iter().map(Fit::written).collect();
            let whole = |fits: Vec<Fit>| fits.into_iter().flat_map(|fit| fit.whole(cut.unwrap_or_default())).collect::<Vec<_>>();
            let (mut fits, never) = (whole(fits), whole(never));
            let answer = match place {
                "redir" | "abort" | "error" => self.away(line, words, cut).map(Answer::Respond),
                "respond" => self.respond(line, words, cut.is_some()).map(Answer::Respond),
                "metrics" => {
                    line.block.iter().flatten().for_each(|option| self.unread(option, "metrics"));
                    self.note(line.at(), "only this machine may read the numbers of \"metrics\", unless \"allow\" says who else");
                    Some(Answer::Respond(make(line, "metrics", Vec::new())))
                }
                "file_server" => self.files(line, words),
                "reverse_proxy" => self.proxy(line, words).map(Answer::App),
                "php_fastcgi" => self.php(line, words, cut.unwrap_or_default()).map(Answer::Php),
                _ => None,
            };
            let change = match place {
                "header" | "request_header" => Some(self.fields(line, words, cut.is_some_and(|cut| !cut.is_empty()))),
                "vars" => self.vars(line, words, (asks.is_some(), cut.is_some_and(|cut| !cut.is_empty()))),
                "basic_auth" | "forward_auth" if asks.is_some() => {
                    let fix =
                        format!("Give it paths, as in {place} /admin/*. Who comes in without it says our \"need any\" with \"allow\"");
                    self.wrong(line.at(), "jetgate decides by the path only who has to show who they are", fix);
                    None
                }
                "basic_auth" => self.login(line, words),
                "forward_auth" => self.ask(line, words, cut.is_some_and(|cut| !cut.is_empty())),
                "log_skip" => self.log_skip(line, cut.is_some()),
                "try_files" => {
                    let own = self.tries(line, words, cut.unwrap_or_default());
                    own.map(|own| Change { lines: vec![own], is_late: false })
                }
                "uri" => {
                    plan.path = self.uri(line, words, lines, cut.is_some()).or(plan.path.take());
                    None
                }
                _ => None,
            };
            let does = match (place, words) {
                _ if answer.is_some() => {
                    plan.answers.extend(answer);
                    Some(Does::Answer(plan.answers.len() - 1))
                }
                _ if change.is_some() => {
                    plan.changes.extend(change);
                    Some(Does::Change(plan.changes.len() - 1))
                }
                ("rewrite", _) => self.rewrite(line, words, cut.is_some()).map(|(own, to)| {
                    plan.changes.push(Change { lines: vec![own], is_late: false });
                    Does::Path(plan.changes.len() - 1, to)
                }),
                ("root", [folder]) => Some(Does::Root(self.path(folder))),
                ("root", _) => {
                    self.wrong(line.at(), "\"root\" needs one folder", "Write root * /var/www");
                    None
                }
                ("invoke", _) => self.invoked(line, words).map(|(name, lines)| {
                    self.invoking.push(name);
                    let inner = self.routes(&lines, &Named::new(), Some(cut.unwrap_or_default()), plan);
                    self.invoking.pop();
                    Does::Block(inner, cut.unwrap_or_default().to_owned())
                }),
                ("handle" | "route", _) if cut.is_some() => {
                    let fix = "Move it out of that block, with the whole path in front of it: handle /api/v1/* { respond 404 }";
                    self.wrong(line.at(), format!("jetgate does not read \"{name}\" inside another block"), fix);
                    None
                }
                ("handle" | "route", _) => self.block(line, words, &mut fits, &named, plan),
                _ => None,
            };
            routes.extend(does.map(|does| Route { name: place, at: line.at(), written, is_for_all, fits, never, asks, does }));
        }
        self.names.maps = around;
        routes
    }

    /// "handle", "handle_path" and "route" have lines of their own.
    fn block(&mut self, line: &Line, words: &[Word], fits: &mut Vec<Fit>, named: &Named, plan: &mut Plan) -> Option<Does> {
        let (name, mut cut) = (line.name(), String::new());
        let has_path = line.words.get(1).is_some_and(|path| path.text.starts_with('/'));
        let (Some(block), true) = (&line.block, words.is_empty() && (has_path || name != "handle_path")) else {
            let what = if name == "handle_path" { "a path" } else { "one matcher at most" };
            self.wrong(line.at(), format!("\"{name}\" needs {what} and a block"), format!("Write {name} /api/* {{ respond 404 }}"));
            return None;
        };
        let start = line.words.get(1).map_or("", |path| path.text.trim_end_matches('*').trim_end_matches('/'));
        let strip = (name != "handle_path" && has_path).then(|| strips(block, start, name == "route")).flatten();
        let block: Vec<_> = block.iter().enumerate().filter(|(number, _)| Some(*number) != strip).map(|(_, line)| line.clone()).collect();
        if strip.is_some() {
            self.note(line.at(), SLASHES);
            self.note(line.at(), CAPITALS);
        }
        if name == "handle_path" || strip.is_some() {
            *fits = match fits.pop()? {
                Fit::Start(start) if !start.is_empty() && !start.ends_with('/') => {
                    self.note(
                        line.at(),
                        "a path such as /api* gets /api and all below /api/ here. Caddy also takes /apix, and leaves only x of it",
                    );
                    cut.clone_from(&start);
                    vec![Fit::Start(format!("{start}/")), Fit::Exact(start)]
                }
                Fit::Exact(path) => {
                    cut.clone_from(&path);
                    vec![Fit::Exact(path)]
                }
                fit => {
                    if let Fit::Start(start) = &fit {
                        cut = start.trim_end_matches('/').to_owned();
                    }
                    vec![fit]
                }
            };
        }
        let mut inner = self.routes(&block, named, Some(&cut), plan);
        if name != "route" {
            sort(&mut inner);
        }
        Some(Does::Block(inner, cut))
    }

    /// The matcher in front of the other words of a line, and these words. Without one the line is for everybody.
    fn front<'b>(&mut self, line: &'b Line, named: &Named) -> Option<(Option<Matcher>, &'b [Word])> {
        let words = &line.words[1..];
        match words.split_first() {
            Some((all, rest)) if all.text == "*" => Some((None, rest)),
            Some((path, rest)) if path.text.starts_with('/') => {
                Some((Some(Matcher { fits: vec![self.fit(path)?], ..Matcher::default() }), rest))
            }
            Some((name, rest)) if name.text.starts_with('@') => {
                if let Some(matcher) = named.get(&*name.text) {
                    return Some((Some(matcher.clone()?), rest));
                }
                self.wrong(name.at, format!("there is no matcher {}", name.text), format!("Write one: {} path /api/*", name.text));
                None
            }
            _ => Some((None, words)),
        }
    }

    /// A line that does not say who answers.
    fn unknown(&mut self, line: &Line, is_inside: bool) {
        let name = line.name();
        if WHOLE.contains(&name) || name == "handle_errors" {
            if is_inside {
                self.misplaced(line);
            }
        } else if let Some((_, instead)) = LATER.iter().find(|(names, _)| names.contains(&name)) {
            let text = format!("jetgate does not read \"{name}\" of Caddy yet");
            self.wrong(line.at(), text, format!("jetgate has a line for that: {instead}"));
        } else if WITHOUT.contains(&name) {
            let text = format!("jetgate has nothing like \"{name}\" of Caddy");
            self.wrong(line.at(), text, "Take it out if the site can do without it, or let an application do this");
        } else {
            let text = format!("jetgate does not know the directive \"{name}\". It belongs to a plugin or to a newer Caddy");
            let fix = "Take it out if the site can do without it. If it is the address of another site, put braces around each site";
            self.wrong(line.at(), text, fix);
        }
    }

    pub(super) fn respond(&mut self, line: &Line, words: &[Word], is_cut: bool) -> Option<Line> {
        let is_status = |word: &Word| word.text.len() == 3 && word.text.parse::<u16>().is_ok_and(|status| status > 0);
        let (mut status, mut body) = match words {
            [] => (None, None),
            [status] if is_status(status) => (Some(status), None),
            [body] => (None, Some(body)),
            [body, status] if is_status(status) => (Some(status), Some(body)),
            _ => {
                self.wrong(line.at(), "\"respond\" takes a text and a status", "Write respond \"Not found\" 404");
                return None;
            }
        };
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("body", [text]) => body = Some(text),
                ("status", [number]) if is_status(number) => status = Some(number),
                ("close", []) => self.note(option.at(), "jetgate closes connections when it has to, and no line is needed for that"),
                _ => self.unread(option, "\"respond\""),
            }
        }
        let body = match body {
            Some(body) if self.names.has_rewrite && ["{uri}", "{http.request.uri}"].iter().any(|name| body.text.contains(name)) => {
                let text = "Caddy puts in the address behind \"rewrite\" here, and jetgate the one that the visitor sent";
                self.wrong(body.at, text, "Write {path} for the new path, or {orig_uri} for what the visitor sent");
                return None;
            }
            Some(body) => Some(self.value(&self.literal(body))?),
            None => None,
        };
        let mut words = vec![status.cloned().unwrap_or_else(|| word(&line.words[0], "200"))];
        words.extend(body.map(|body| Word { quoted: true, ..body }));
        let own = make(line, "respond", words);
        self.whole_path(line, std::slice::from_ref(&own), is_cut);
        Some(own)
    }

    /// The folder may stand in here as well.
    fn files(&mut self, line: &Line, words: &[Word]) -> Option<Answer> {
        let mut root = None;
        let mut index = vec![word(&line.words[0], "index.html"), word(&line.words[0], "index.txt")];
        let mut lists = matches!(words, [browse] if browse.text == "browse");
        if !words.is_empty() && !lists {
            self.wrong(
                words[0].at,
                format!("\"file_server\" does not take \"{}\"", words[0].text),
                "Write file_server, or file_server browse",
            );
        }
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("root", [folder]) => root = Some(self.path(folder)),
                ("index", names @ [_, ..]) => index = names.to_vec(),
                ("browse", []) if option.block.is_none() => lists = true,
                ("hide", names @ [_, ..]) => self.hidden(option, names),
                _ => self.unread(option, "\"file_server\""),
            }
        }
        Some(Answer::Files { index: make(line, "index", index), root, lists })
    }

    /// "hide" keeps files from visitors, so nobody should take it out without another line in its place.
    fn hidden(&mut self, option: &Line, names: &[Word]) {
        let is_plain = |name: &Word| !name.text.contains(|sign: char| sign.is_whitespace() || "/[]{}\\\"`".contains(sign));
        let (matcher, place) = if names.iter().all(is_plain) {
            let pattern = |name: &Word| escape(&name.text).replace("\\*", "[^/]*").replace("\\?", "[^/]");
            let all = names.iter().map(pattern).collect::<Vec<_>>().join("|");
            (format!("path_regexp (^|/)({all})(/|$)"), "")
        } else {
            ("path /private/*".to_owned(), ", with the addresses of these files")
        };
        let fix = format!(
            "Do not only take it out: visitors could then open these files. Write two lines into the site in its place{place}: \
             \"@hidden {matcher}\" and \"respond @hidden 404\""
        );
        self.wrong(option.at(), "jetgate does not read \"hide\" of \"file_server\"", fix);
    }
}
