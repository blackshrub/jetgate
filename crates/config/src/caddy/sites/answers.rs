//! Who answers in a site of Caddy. Caddy goes through the lines in an order of its own, and the first one that fits answers. In our
//! files the longest path wins. So every path of a site gets a block with the answer that Caddy finds for it.
use super::{
    LATER, Sites, WITHOUT,
    fields::{self, Change},
    has_placeholder,
    options::begin_anew,
    paths::{Php, SCRIPT, strips, usual_try},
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
    "root",
    "log_skip",
    "header",
    "redir",
    "rewrite",
    "uri",
    "try_files",
    "request_header",
    "handle",
    "route",
    "abort",
    "error",
    "respond",
    "reverse_proxy",
    "php_fastcgi",
    "file_server",
];

/// Paths as Caddy writes them. It makes no difference between large and small letters.
#[derive(Clone)]
enum Fit {
    Exact(String),
    Start(String),
    End(String),
}

/// Matchers with a name. One that is not read has no paths, and a problem tells about it.
type Named = HashMap<String, Option<Vec<Fit>>>;

/// A line that has a say in who answers.
struct Route {
    name: &'static str,
    at: At,
    /// The paths as they are written. Caddy sorts by them.
    written: Vec<String>,
    /// The same for a request that still has its whole path. Without any the line is for everybody.
    fits: Vec<Fit>,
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
    /// What changes on the way to it, in the order of Caddy.
    changes: Vec<usize>,
    root: Option<Word>,
    /// So much of the start of the path is gone.
    cut: usize,
    /// A "handle_path" that fits and does not answer.
    open: Option<At>,
    /// "php_fastcgi" answers, and leaves what is no script to the "file_server" behind it.
    is_php: bool,
    files: Option<usize>,
}

/// All parts of a site that may have an answer of their own.
struct Parts {
    /// Paths, and whether they are exactly that or only the start. The first one is the site itself.
    paths: Vec<(String, bool)>,
    /// How paths end, the longest first.
    ends: Vec<String>,
    /// For each path what is found there, and then the same with each of the ends.
    found: Vec<Vec<Found>>,
}

impl Fit {
    fn written(&self) -> String {
        match self {
            Self::Exact(path) => path.clone(),
            Self::Start(path) => format!("{path}*"),
            Self::End(path) => format!("*{path}"),
        }
    }

    /// The same paths for somebody who also sees the start that a block has left out.
    fn whole(self, cut: &str) -> Vec<Self> {
        match self {
            Self::Exact(path) if path == "/" && !cut.is_empty() => vec![Self::Exact(cut.to_owned()), Self::Exact(format!("{cut}/"))],
            Self::Exact(path) => vec![Self::Exact(format!("{cut}{path}"))],
            Self::Start(path) if path == "/" => vec![Self::Start(cut.to_owned())],
            Self::Start(path) => vec![Self::Start(format!("{cut}{path}"))],
            end @ Self::End(_) => vec![end],
        }
    }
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
        matches!(self, Self::Respond(line) if line.words[1].text.parse::<u16>().is_ok_and(|status| status >= 400))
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

impl Found {
    fn is_like(&self, other: &Self) -> bool {
        let has_same_root = self.root.as_ref().map(|root| &*root.text) == other.root.as_ref().map(|root| &*root.text);
        has_same_root && (self.answer, self.cut, &self.changes) == (other.answer, other.cut, &other.changes)
    }
}

impl Parts {
    /// `closed` is the answer for a script that would go out as a text.
    fn new(routes: &[Route], answers: &[Answer], closed: Option<usize>) -> Self {
        let mut parts = Self { paths: vec![("/".to_owned(), false)], ends: Vec::new(), found: Vec::new() };
        parts.collect(routes);
        if closed.is_some() && !parts.ends.iter().any(|end| end.eq_ignore_ascii_case(".php")) {
            parts.ends.push(".php".to_owned());
        }
        parts.ends.sort_by_key(|end| Reverse(end.len()));
        for (path, is_exact) in &parts.paths {
            let ends = std::iter::once("").chain(parts.ends.iter().map(|end| &**end));
            let found = ends.map(|end| {
                let mut found = Found::default();
                find(routes, Part { path, is_exact: *is_exact, end }, &mut found);
                match found.answer.map(|number| &answers[number]) {
                    Some(Answer::Files { .. }) if closed.is_some() && finishes(if *is_exact { path.as_str() } else { end }, ".php") => {
                        (found.answer, found.root) = (closed, None);
                    }
                    Some(Answer::Files { root: Some(own), .. }) => found.root = Some(own.clone()),
                    Some(Answer::Files { .. } | Answer::Php(_)) => {}
                    _ => found.root = None,
                }
                found
            });
            parts.found.push(found.collect());
        }
        parts
    }

    fn collect(&mut self, routes: &[Route]) {
        for route in routes {
            for fit in &route.fits {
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

    /// Whether a path lies below another one.
    fn holds(&self, around: usize, path: usize) -> bool {
        let ((start, is_exact), (path, is_one)) = (&self.paths[around], &self.paths[path]);
        !is_exact && begins(path, start) && (*is_one || path.len() > start.len())
    }

    /// Whether a path gets something else than the longest one around it.
    fn is_new(&self, path: usize) -> bool {
        let around = (0..self.paths.len()).filter(|&around| self.holds(around, path)).max_by_key(|&around| self.paths[around].0.len());
        let around = &self.found[around.unwrap_or(0)];
        !self.found[path].iter().zip(around).all(|(found, around)| found.is_like(around))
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

/// Goes through the lines as Caddy does it. Of "root" and "handle" only the first one that fits counts.
fn find<'p>(routes: &'p [Route], mut part: Part<'p>, found: &mut Found) {
    let mut had = HashSet::new();
    for route in routes {
        let is_fit = route.fits.is_empty() || route.fits.iter().any(|fit| part.fits(fit));
        if !is_fit || (found.is_php && route.name != "file_server") {
            continue;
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
            Does::Change(number) => found.changes.push(*number),
            Does::Path(number, to) => {
                // A path that stays what it is needs no line, and would come here again and again.
                if !part.is_exact || part.path != to {
                    found.changes.push(*number);
                }
                part = Part { path: to, is_exact: true, end: "" };
            }
            Does::Block(inner, cut) => {
                found.cut = cut.len();
                find(inner, part, found);
                if found.answer.is_none() && !cut.is_empty() {
                    found.open = Some(route.at);
                    return;
                }
            }
        }
        if found.answer.is_some() && !(found.is_php && found.files.is_none()) {
            return;
        }
    }
}

/// Whether the path changes on the way to the answer.
fn is_moved(changes: &[Change], found: &Found) -> bool {
    found.changes.iter().any(|&number| changes[number].lines.iter().any(|line| line.name() == "rewrite"))
}

/// The part of a folder that a block stands for.
fn below(rest: &str, is_exact: bool) -> &str {
    if is_exact { &rest[..rest.rfind('/').unwrap_or(0)] } else { rest.trim_end_matches('/') }
}

/// The lines for the folder of an answer. They come from its "index", or from "php", which has an index of its own.
fn folder(answers: &[Answer], found: &Found, block: Option<(&String, bool)>, from: &Line, lists: bool) -> Vec<Line> {
    let Some(root) = &found.root else { return Vec::new() };
    let own = |text: String| word(&from.words[0], text);
    let (rest, is_exact) = block.map_or(("", false), |(path, is_exact)| (&path[found.cut..], is_exact));
    // Caddy shows the folder itself here. The links in its page need the slash.
    if let (Some((path, _)), "", 1..) = (block, rest, found.cut) {
        return vec![make(from, "redirect", vec![own("308".to_owned()), own(format!("{path}/"))])];
    }
    // Our folder is the one for the path of the block, and Caddy names the one for the whole site.
    let below = below(rest, is_exact);
    let folder = if below.is_empty() { root.text.clone() } else { format!("{}{below}", root.text.trim_end_matches('/')) };
    let mut lines = vec![make(from, "files", vec![word(root, folder)])];
    lines.extend(Some(from).filter(|line| line.name() == "index").cloned());
    // A block has the lines of those around it, so it says when it is different.
    if lists || answers.iter().any(|answer| matches!(answer, Answer::Files { lists: true, .. })) {
        lines.push(make(from, "list", vec![own(if lists { "on" } else { "off" }.to_owned())]));
    }
    lines
}

/// Whether Caddy looks at a line before another one.
fn is_before(one: &Route, other: &Route) -> bool {
    if one.name != other.name {
        let place = |route: &Route| ORDER.iter().position(|name| *name == route.name);
        return place(one) < place(other);
    }
    match (&*one.written, &*other.written) {
        ([one], [other]) if one.trim_end_matches('*') == other.trim_end_matches('*') => one.len() < other.len(),
        ([one], [other]) => one.len() > other.len(),
        (one, other) => !one.is_empty() && other.is_empty(),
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

impl Sites<'_> {
    /// What visitors get.
    pub(super) fn answers(&mut self, site: &Line, lines: &[Line], out: &mut Vec<Line>) {
        let before = self.said.problems.len();
        let (mut answers, mut changes) = (Vec::new(), Vec::new());
        let mut routes = self.routes(lines, &Named::new(), None, &mut answers, &mut changes);
        sort(&mut routes);
        let has_php = answers.iter().any(|answer| matches!(answer, Answer::Php(_)));
        let closed = has_php.then_some(answers.len());
        answers.extend(closed.map(|_| Answer::Respond(Line::new(site.at(), ["respond", "404"]))));
        let mut parts = Parts::new(&routes, &answers, closed);
        let found = || parts.found.iter().flatten();
        for (number, answer) in answers.iter().enumerate() {
            if Some(number) != closed && !found().any(|found| [found.answer, found.files].contains(&Some(number))) {
                let text = "nobody gets to this line, because the lines before it answer every request";
                self.said.notes.push(Problem::note(answer.at(), text));
            }
        }
        self.check_paths(&routes, &parts, &answers, &changes, closed);
        if let Some(at) = found().find_map(|found| found.open) {
            let fix =
                "Write a line that answers into the block, such as respond 404. jetgate does not go on behind it with the shorter path";
            self.wrong(at, "the lines in this \"handle_path\" do not answer every request", fix);
        }
        let is_bare = |answer: &&Answer| matches!(answer, Answer::Files { .. } | Answer::Php(_));
        let bare = found().filter(|found| found.root.is_none()).filter_map(|found| Some(&answers[found.answer?])).find(is_bare);
        if let Some(files) = bare
            && self.said.problems.len() == before
        {
            let text = match files {
                Answer::Php(_) => "\"php_fastcgi\" has no folder with the scripts",
                _ => "\"file_server\" has no folder to send files from",
            };
            self.wrong(files.at(), text, "Write root * /var/www in the line above");
        }
        let empty: Vec<_> = parts.found.iter_mut().flatten().filter(|found| found.answer.is_none()).collect();
        if !empty.is_empty() && self.said.problems.len() == before {
            self.note(
                site.at(),
                match answers.len() {
                    0 => "this site has no line that answers, so everybody gets an empty page, as from Caddy",
                    _ => "no line of this site answers for the other paths, so visitors get an empty page there, as from Caddy",
                },
            );
            empty.into_iter().for_each(|found| found.answer = Some(answers.len()));
            answers.push(Answer::Respond(Line::new(site.at(), ["respond", "200"])));
        }

        let from = |found: &Found| found.answer.map_or(site.at(), |number| answers[number].at());
        let refuses = |path: &usize| parts.found[*path][0].answer.is_some_and(|number| answers[number].refuses());
        // Our paths are only for the letters that stand there. What keeps visitors out becomes a pattern for all of them.
        let (mut closed, open): (Vec<_>, Vec<_>) = (1..parts.paths.len()).filter(|&path| parts.is_new(path)).partition(refuses);
        closed.sort_by_key(|&path| Reverse((parts.paths[path].0.len(), parts.paths[path].1)));
        if let Some(&path) = open.iter().find(|&&path| parts.paths[path].0.contains(char::is_alphabetic)) {
            let text = format!("Caddy takes {} in large and small letters, and jetgate only as it is written here", parts.paths[path].0);
            self.said.notes.push(Problem::note(from(&parts.found[path][0]), text));
        }
        let mut blocks = Vec::new();
        for path in std::iter::once(0).chain(open) {
            let (text, is_exact) = &parts.paths[path];
            // Our folder ends with a slash, so in a block for `/img*` it does not fit. A pattern gets the whole path.
            let here = &parts.found[path][0];
            let is_files = here.answer.is_some_and(|number| matches!(answers[number], Answer::Files { .. } | Answer::Php(_)));
            let is_loose = is_files && !is_exact && !text.ends_with('/') && !is_moved(&changes, here);
            let own = (path > 0).then_some((text, *is_exact));
            let mut block = if is_loose { Vec::new() } else { self.lines(&answers, &changes, &parts.found[path][0], own) };
            if path > 0 {
                begin_anew(out.iter(), &mut block);
                usual_try(out.iter(), &mut block);
            }
            let mut add = |words: &[&str], found: &Found| {
                let mut inner = self.lines(&answers, &changes, found, None);
                if !inner.is_empty() {
                    begin_anew(out.iter().chain(&block), &mut inner);
                    usual_try(out.iter().chain(&block), &mut inner);
                    block.push(Line::new(from(found), words.iter().copied()).with_block(inner));
                }
            };
            // The first pattern that fits wins, so the narrow ones come first.
            for &inner in closed.iter().filter(|&&inner| parts.holds(path, inner)) {
                let (start, is_exact) = &parts.paths[inner];
                let start = format!("^{}", escape(start));
                for end in parts.own_ends(inner) {
                    add(&["~*", &format!("{start}.*{}$", escape(&parts.ends[end]))], &parts.found[inner][end + 1]);
                }
                add(&["~*", &format!("{start}{}", if *is_exact { "$" } else { "" })], &parts.found[inner][0]);
            }
            for end in parts.own_ends(path) {
                add(&[&format!("*{}", parts.ends[end])], &parts.found[path][end + 1]);
            }
            if is_loose {
                add(&["~", "^/"], &parts.found[path][0]);
            }
            if path == 0 {
                out.append(&mut block);
            } else if !block.is_empty() {
                let head = format!("{text}{}", if *is_exact { "" } else { "*" });
                blocks.push(Line::new(from(&parts.found[path][0]), [head]).with_block(block));
            }
        }
        out.append(&mut blocks);
    }

    /// What is not the same as in Caddy where paths change and scripts run.
    fn check_paths(&mut self, routes: &[Route], parts: &Parts, answers: &[Answer], changes: &[Change], closed: Option<usize>) {
        let found = || parts.found.iter().flatten();
        let is_app = |found: &&Found| found.answer.is_some_and(|number| matches!(answers[number], Answer::App(_)));
        let mut told = HashSet::new();
        for line in found().filter(is_app).flat_map(|found| &found.changes).filter(|&change| told.insert(change)) {
            let Some(line) = changes[*line].lines.first().filter(|line| line.name() == "try") else { continue };
            let text = "\"try_files\" looks for files here, and an application answers these paths";
            let fix = "Give each a block of its own: handle /api/* { reverse_proxy app:3000 } and handle { file_server }, with this line in the second";
            self.wrong(line.at(), text, fix);
        }
        for route in routes {
            let Does::Path(number, to) = &route.does else { continue };
            let Some(new) = parts.paths.iter().position(|(path, is_exact)| *is_exact && path == to) else { continue };
            let (new, is_for_all) = (&parts.found[new][0], parts.found[0][0].changes.contains(number));
            let is_same = |found: &Found| {
                let mut old = found.clone();
                old.changes.retain(|change| change != number);
                old.is_like(new) || !(is_for_all || found.changes.contains(number))
            };
            if !found().all(is_same) {
                let text = format!("jetgate changes the path first, and then only the lines for {to} count");
                self.wrong(route.at, text, format!("Write the other lines for {to} as well, or send visitors on: redir /old {to}"));
            }
        }
        for (path, (text, is_exact)) in parts.paths.iter().enumerate().skip(1) {
            let here = &parts.found[path][0];
            let Some(Answer::Php(php)) = here.answer.map(|number| &answers[number]) else { continue };
            if *is_exact || here.cut > 0 || !parts.is_new(path) || is_moved(changes, here) {
                continue;
            }
            let mut front = Found::default();
            find(routes, Part { path: SCRIPT, is_exact: true, end: "" }, &mut front);
            // The script for all that is not there has the lines of its own path.
            (front.cut, front.changes) = (here.cut, here.changes.clone());
            if !text.ends_with('/') {
                let text = text.as_str();
                let what = format!("jetgate runs PHP below a folder, and {text}* also takes paths such as {text}s");
                self.wrong(php.line.at(), what, format!("Write {text}/* here, and redir {text} {text}/ for the folder itself"));
            } else if !front.is_like(here) {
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

    /// The lines for an answer, and before them those that change something on the way to it.
    fn lines(&mut self, answers: &[Answer], changes: &[Change], found: &Found, block: Option<(&String, bool)>) -> Vec<Line> {
        let mut before = fields::lines(changes, &found.changes);
        // The block of the new path has all the other lines.
        if is_moved(changes, found) {
            before.retain(|line| line.name() == "rewrite");
            return before;
        }
        let mut lines = self.own_lines(answers, found, block);
        if !lines.is_empty() {
            // The first "try" finds something, and Caddy stays with that in the next one.
            let mut is_first = lines.iter().any(|line| line.name() == "files");
            lines.splice(0..0, before);
            lines.retain(|line| line.name() != "try" || std::mem::take(&mut is_first));
        }
        lines
    }

    /// The lines for an answer. A block has a path, and a pattern and the site itself have none.
    fn own_lines(&mut self, answers: &[Answer], found: &Found, block: Option<(&String, bool)>) -> Vec<Line> {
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
                app.lines(by, answers.iter().any(|answer| matches!(answer, Answer::App(app) if app.host.is_some())))
            }
            Answer::Files { index, lists, .. } => folder(answers, found, block, index, *lists),
            Answer::Php(php) => {
                let mut lines = folder(answers, found, block, &php.line, false);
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
    fn routes(
        &mut self,
        lines: &[Line],
        named: &Named,
        cut: Option<&str>,
        answers: &mut Vec<Answer>,
        changes: &mut Vec<Change>,
    ) -> Vec<Route> {
        let mut named = named.clone();
        for line in lines.iter().filter(|line| line.name().starts_with('@')) {
            named.insert(line.name().to_owned(), self.matcher(line));
        }
        let mut routes = Vec::new();
        for line in lines.iter().filter(|line| !line.name().starts_with('@')) {
            let name = line.name();
            let known = match name {
                "handle_path" => "handle",
                "skip_log" => "log_skip",
                _ => name,
            };
            let Some(&place) = ORDER.iter().find(|place| **place == known) else {
                self.unknown(line, cut.is_some());
                continue;
            };
            // The only word of "root" is the folder, although it begins with a slash, and "try_files" has no matcher.
            let is_folder = name == "try_files" || (matches!(name, "root" | "rewrite") && line.words.len() == 2);
            let front = if is_folder { Some((Vec::new(), &line.words[1..])) } else { self.front(line, &named) };
            let Some((fits, words)) = front else { continue };
            let written = fits.iter().map(Fit::written).collect();
            let mut fits: Vec<_> = fits.into_iter().flat_map(|fit| fit.whole(cut.unwrap_or_default())).collect();
            let answer = match place {
                "redir" | "abort" | "error" => self.away(line, words, cut).map(Answer::Respond),
                "respond" => self.respond(line, words).map(Answer::Respond),
                "file_server" => self.files(line, words),
                "reverse_proxy" => self.proxy(line, words).map(Answer::App),
                "php_fastcgi" => self.php(line, words, cut.unwrap_or_default()).map(Answer::Php),
                _ => None,
            };
            let change = match place {
                "header" | "request_header" => Some(self.fields(line, words, cut.is_some_and(|cut| !cut.is_empty()))),
                "log_skip" => self.log_skip(line, cut.is_some()),
                "try_files" => {
                    let own = self.tries(line, words, cut.unwrap_or_default());
                    own.map(|own| Change { lines: vec![own], is_late: false })
                }
                "uri" => {
                    self.uri(line, words);
                    None
                }
                _ => None,
            };
            let does = match (place, words) {
                _ if answer.is_some() => {
                    answers.extend(answer);
                    Some(Does::Answer(answers.len() - 1))
                }
                _ if change.is_some() => {
                    changes.extend(change);
                    Some(Does::Change(changes.len() - 1))
                }
                ("rewrite", _) => self.rewrite(line, words, cut.is_some()).map(|(own, to)| {
                    changes.push(Change { lines: vec![own], is_late: false });
                    Does::Path(changes.len() - 1, to)
                }),
                ("root", [folder]) => Some(Does::Root(self.path(folder))),
                ("root", _) => {
                    self.wrong(line.at(), "\"root\" needs one folder", "Write root * /var/www");
                    None
                }
                ("handle" | "route", _) if cut.is_some() => {
                    let fix = "Move it out of that block, with the whole path in front of it: handle /api/v1/* { respond 404 }";
                    self.wrong(line.at(), format!("jetgate does not read \"{name}\" inside another block"), fix);
                    None
                }
                ("handle" | "route", _) => self.block(line, words, &mut fits, &named, answers, changes),
                _ => None,
            };
            routes.extend(does.map(|does| Route { name: place, at: line.at(), written, fits, does }));
        }
        routes
    }

    /// "handle", "handle_path" and "route" have lines of their own.
    fn block(
        &mut self,
        line: &Line,
        words: &[Word],
        fits: &mut Vec<Fit>,
        named: &Named,
        answers: &mut Vec<Answer>,
        changes: &mut Vec<Change>,
    ) -> Option<Does> {
        let (name, mut cut) = (line.name(), String::new());
        let has_path = line.words.get(1).is_some_and(|path| path.text.starts_with('/'));
        let (Some(block), true) = (&line.block, words.is_empty() && (has_path || name != "handle_path")) else {
            let what = if name == "handle_path" { "a path" } else { "one matcher at most" };
            self.wrong(line.at(), format!("\"{name}\" needs {what} and a block"), format!("Write {name} /api/* {{ respond 404 }}"));
            return None;
        };
        let start = line.words.get(1).map_or("", |path| path.text.trim_end_matches('*').trim_end_matches('/'));
        let strip = (name == "handle" && has_path).then(|| strips(block, start)).flatten();
        let block: Vec<_> = block.iter().enumerate().filter(|(number, _)| Some(*number) != strip).map(|(_, line)| line.clone()).collect();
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
        let mut inner = self.routes(&block, named, Some(&cut), answers, changes);
        if name != "route" {
            sort(&mut inner);
        }
        Some(Does::Block(inner, cut))
    }

    /// The paths in front of a line, and the words behind them. Without paths the line is for everybody.
    fn front<'b>(&mut self, line: &'b Line, named: &Named) -> Option<(Vec<Fit>, &'b [Word])> {
        let words = &line.words[1..];
        match words.split_first() {
            Some((all, rest)) if all.text == "*" => Some((Vec::new(), rest)),
            Some((path, rest)) if path.text.starts_with('/') => Some((vec![self.fit(path)?], rest)),
            Some((name, rest)) if name.text.starts_with('@') => {
                if let Some(fits) = named.get(&*name.text) {
                    return Some((fits.clone()?, rest));
                }
                self.wrong(name.at, format!("there is no matcher {}", name.text), format!("Write one: {} path /api/*", name.text));
                None
            }
            _ => Some((Vec::new(), words)),
        }
    }

    /// The paths of a matcher with a name. It may stand in one line, or have a block.
    fn matcher(&mut self, line: &Line) -> Option<Vec<Fit>> {
        let tests: Vec<_> = match &line.block {
            Some(block) if line.words.len() == 1 => block.iter().map(|test| (&test.words[..], test.block.is_none())).collect(),
            block => vec![(&line.words[1..], block.is_none())],
        };
        let is_path = |(words, is_line): &(&[Word], bool)| *is_line && words.len() > 1 && words[0].text == "path";
        if tests.is_empty() || !tests.iter().all(is_path) {
            let text = format!("jetgate reads matchers with \"path\" only, and {} has something else", line.name());
            self.wrong(line.at(), text, "jetgate has a line for that: if {method} is POST { respond 405 }");
            return None;
        }
        let fits: Vec<_> = tests.iter().flat_map(|(words, _)| &words[1..]).map(|path| self.fit(path)).collect();
        fits.into_iter().collect()
    }

    /// Reads a path: `/foo` is one address, `/foo/*` all that begin like this, and `*.css` all that end like this.
    fn fit(&mut self, word: &Word) -> Option<Fit> {
        let text = &*word.text;
        let is_odd = text.contains(['%', '?', '[', '\\', '{']) || text.contains("//");
        let fit = match (text.strip_prefix('*'), text.strip_suffix('*')) {
            _ if is_odd => None,
            (Some(""), _) => Some(Fit::Start("/".to_owned())),
            (Some(end), None) if !end.contains('*') => Some(Fit::End(end.to_owned())),
            (None, Some(start)) if text.starts_with('/') && !start.contains('*') => Some(Fit::Start(start.to_owned())),
            (None, None) if text.starts_with('/') && !text.contains('*') => Some(Fit::Exact(text.to_owned())),
            _ => None,
        };
        if fit.is_none() {
            let text = format!("jetgate does not read this form of a path of Caddy: {text}");
            self.wrong(word.at, text, "Write one address, how it begins or how it ends: /foo, /foo/* or *.css");
        }
        fit
    }

    /// A line that does not say who answers.
    fn unknown(&mut self, line: &Line, is_inside: bool) {
        let name = line.name();
        if WHOLE.contains(&name) {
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
            let text = format!("Caddy itself has no directive \"{name}\", so it belongs to a plugin");
            let fix = "Take it out if the site can do without it. If it is the address of another site, put braces around each site";
            self.wrong(line.at(), text, fix);
        }
    }

    fn respond(&mut self, line: &Line, words: &[Word]) -> Option<Line> {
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
        if let Some(body) = body.filter(|body| has_placeholder(&body.text)) {
            self.placeholder(body);
        }
        let mut words = vec![status.cloned().unwrap_or_else(|| word(&line.words[0], "200"))];
        words.extend(body.map(|body| Word { quoted: true, ..body.clone() }));
        Some(make(line, "respond", words))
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
                _ => self.unread(option, "\"file_server\""),
            }
        }
        Some(Answer::Files { index: make(line, "index", index), root, lists })
    }
}
