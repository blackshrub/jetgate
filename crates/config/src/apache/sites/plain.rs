//! Says the rarer lines about applications in the words of the usual ones, before the sites are read: `ProxyPassMatch` about a
//! beginning, `ProxySet`, and the rules in `<Proxy>`.
use super::{
    Line, Problem, Word,
    groups::balancer,
    paths::SPECIAL,
    proxy::{covers, is_wide},
};
use crate::{
    nginx::{make, word},
    tree::Fix,
};

/// So many addresses one pattern may stand for.
const MANY: usize = 64;

/// The lines as they are read, and what is said about them.
#[derive(Default)]
pub struct Plain {
    pub lines: Vec<Line>,
    pub problems: Vec<Problem>,
    pub notes: Vec<Problem>,
}

/// What `<Proxy>` or `ProxySet` says about the connections to one application.
struct Worker {
    line: Line,
    url: String,
    keys: Vec<Word>,
    /// Which line of the site it is. Those above the sites have none.
    at: Option<usize>,
    is_used: bool,
}

/// A `<Proxy>` with rules for visitors or headers.
struct Rules {
    section: Line,
    /// The beginning of the addresses of applications.
    start: String,
    lines: Vec<Line>,
}

/// An application, and where the site hands requests to it.
struct Way {
    from: String,
    /// Nothing if the site keeps these addresses.
    to: Option<String>,
    is_pattern: bool,
}

fn is_section(line: &Line, name: &str) -> bool {
    line.block.is_some() && line.name().strip_suffix("match").unwrap_or(line.name()) == name
}

fn is_pattern(section: &Line) -> bool {
    section.name().ends_with("match") || section.words.get(1).is_some_and(|word| word.text == "~")
}

fn is_php(text: &str) -> bool {
    text.contains("fcgi://")
}

/// The line that sets the cookie of a balancer stays with it.
fn is_of_balancer(line: &Line) -> bool {
    matches!(line.name(), "proxyset" | "balancermember") || line.words.iter().any(|word| word.text.contains("BALANCER_WORKER_ROUTE"))
}

/// Reads letters that stand for themselves. The rest of the pattern comes back too.
fn letters(pattern: &str) -> (String, &str) {
    let mut out = String::new();
    let mut signs = pattern.char_indices();
    while let Some((at, sign)) = signs.next() {
        let plain = match sign {
            '\\' => signs.next().map(|(_, next)| next).filter(|next| !next.is_ascii_alphanumeric()),
            _ => Some(sign).filter(|&sign| !SPECIAL.contains(sign)),
        };
        // A sign behind it can say how often it comes.
        match plain.filter(|_| !signs.as_str().starts_with(['*', '+', '?', '{'])) {
            Some(plain) => out.push(plain),
            None => return (out, &pattern[at..]),
        }
    }
    (out, "")
}

/// Splits `(a|b)c` into its words, whether they are kept as `$1`, and the rest.
fn choice(pattern: &str) -> Option<(Vec<String>, bool, &str)> {
    let (inner, rest) = pattern.strip_prefix('(')?.split_once(')')?;
    let (inner, is_kept) = inner.strip_prefix("?:").map_or((inner, true), |inner| (inner, false));
    let words = inner.split('|').map(|one| Some(letters(one)).filter(|(_, rest)| rest.is_empty()).map(|(text, _)| text));
    let words = words.collect::<Option<Vec<_>>>()?;
    (!inner.is_empty() && !rest.starts_with(['*', '+', '?', '{'])).then_some((words, is_kept, rest))
}

/// The lines `ProxyPass` that say the same as a pattern and its target, if the pattern is about beginnings.
fn beginnings(pattern: &str, to: &str) -> Option<Vec<(String, String)>> {
    let pattern = pattern.strip_prefix('^')?;
    // `^(/shop/.*)$` keeps the whole address.
    let whole = pattern.strip_prefix('(').and_then(|inner| inner.strip_suffix(")$").or_else(|| inner.strip_suffix(')')));
    if let Some(inner) = whole.filter(|inner| inner.starts_with('/') && !inner.contains(['(', '|'])) {
        let to = to.strip_suffix("$1").unwrap_or(to);
        return beginnings(&format!("^{inner}"), to);
    }
    // Each beginning with the words that `$1` and the others stand for.
    let mut all = vec![(String::new(), Vec::new())];
    let mut rest = pattern;
    loop {
        let (text, behind) = letters(rest);
        all.iter_mut().for_each(|(from, _)| from.push_str(&text));
        rest = behind;
        let Some((words, is_kept, behind)) = choice(rest) else { break };
        let each = all.iter().flat_map(|(from, kept): &(String, Vec<String>)| {
            words.iter().map(move |one| {
                let kept = kept.iter().cloned().chain(is_kept.then(|| one.clone())).collect();
                (format!("{from}{one}"), kept)
            })
        });
        all = each.collect();
        rest = behind;
        if all.len() > MANY {
            return None;
        }
    }
    let ends = |from: &str| from.ends_with('/');
    let (is_below, is_kept) = match rest {
        "" | ".*" | ".*$" => (true, false),
        "(.*)" | "(.*)$" | "(.*?)$" => (true, true),
        "(/.*)?$" => (false, true),
        "(?:/.*)?$" | "(/|$)" | "(?:/|$)" => (false, false),
        _ => return None,
    };
    let one = |(from, kept): (String, Vec<String>)| {
        if !from.starts_with('/') || ends(&from) != is_below {
            return None;
        }
        if to == "!" {
            return Some((from, to.to_owned()));
        }
        // Without `$1`, Apache writes the whole address behind the target.
        if !to.contains('$') {
            return Some((from.clone(), format!("{}{from}", to.trim_end_matches('/'))));
        }
        let last = format!("${}", kept.len() + 1);
        let mut target = if is_kept { to.strip_suffix(&*last)?.to_owned() } else { return None };
        for (number, word) in kept.iter().enumerate() {
            target = target.replace(&format!("${}", number + 1), word);
        }
        let is_whole = !target.contains('$') && ends(&target) == is_below;
        is_whole.then_some((from, target))
    };
    all.into_iter().map(one).collect()
}

/// The beginning of addresses that `<Proxy>` is about.
fn start(section: &Line) -> Option<String> {
    let text = &section.words.last()?.text;
    if !is_pattern(section) {
        let start = text.strip_suffix('*').unwrap_or(text);
        return (!start.contains(['*', '?', '['])).then(|| start.to_owned());
    }
    let is_all = |rest: &str| matches!(rest, "" | ".*" | ".*$");
    if is_all(text.strip_prefix('^').unwrap_or(text)) {
        return Some(String::new());
    }
    let (start, rest) = letters(text.strip_prefix('^')?);
    is_all(rest).then_some(start)
}

/// Whether a line hands addresses to an application, or keeps them from one.
fn is_way(line: &Line) -> bool {
    line.name() == "proxypass" || line.name() == "proxypassmatch" && !line.words.get(2).is_some_and(|to| is_php(&to.text))
}

/// What the site hands on, outside of sections and in `<Location>`.
fn ways(lines: &[Line]) -> Vec<Way> {
    let way =
        |from: &Word, to: &Word, is_pattern| Way { from: from.text.clone(), to: Some(to.text.clone()).filter(|to| to != "!"), is_pattern };
    let mut all = Vec::new();
    for line in lines {
        match &line.words[..] {
            [name, from, to, ..] if is_way(line) => all.push(way(from, to, name.text != "proxypass")),
            [_, from] if line.name() == "location" => {
                let inner = line.block.iter().flatten().filter(|line| line.name() == "proxypass");
                all.extend(inner.filter_map(|line| Some(way(from, line.words.get(1)?, false))));
            }
            _ => {}
        }
    }
    all
}

/// Whether one of these lines is there at all. Most files have none.
fn is_needed(lines: &[Line]) -> bool {
    lines.iter().any(|line| {
        matches!(line.name(), "proxypassmatch" | "proxyset" | "proxy" | "proxymatch") || line.block.as_deref().is_some_and(is_needed)
    })
}

impl Plain {
    pub fn read(lines: &[Line]) -> Option<Self> {
        if !is_needed(lines) {
            return None;
        }
        let mut plain = Self::default();
        let mut main = plain.patterns(lines);
        let (mut workers, rules) = plain.taken(&mut main, None);
        for line in main.iter_mut().filter(|line| line.name() == "virtualhost") {
            let Some(block) = &mut line.block else { continue };
            let mut inner = plain.patterns(block);
            let (own, own_rules) = plain.taken(&mut inner, Some(0));
            let known = workers.len();
            workers.extend(own);
            plain.connect(&mut inner, &mut workers);
            plain.unused(workers.drain(known..));
            plain.guard(&mut inner, rules.iter().chain(&own_rules));
            *block = inner;
        }
        plain.connect(&mut main, &mut workers);
        plain.unused(workers.into_iter());
        plain.guard(&mut main, rules.iter());
        plain.lines = main;
        Some(plain)
    }

    fn wrong(&mut self, line: &Line, text: String, fix: &str) {
        self.problems.push(Problem::new(line.at(), text, Fix::Do(fix.to_owned())));
    }

    /// Says `ProxyPassMatch` as `ProxyPass` where its pattern is about beginnings.
    fn patterns(&mut self, lines: &[Line]) -> Vec<Line> {
        let mut out = Vec::new();
        for line in lines {
            match (line.name(), &line.words[..]) {
                ("proxypassmatch", [_, pattern, to, keys @ ..]) if is_way(line) => match beginnings(&pattern.text, &to.text) {
                    Some(all) => out.extend(all.into_iter().map(|(from, target)| {
                        let words = [word(pattern, from), word(to, target)].into_iter().chain(keys.iter().cloned());
                        make(line, "proxypass", words.collect())
                    })),
                    None => out.push(line.clone()),
                },
                _ if is_section(line, "location") && is_pattern(line) => {
                    let is_ours = |line: &&Line| is_way(line) && line.words.get(1).is_some_and(|to| !is_php(&to.text));
                    let (inside, rest): (Vec<_>, Vec<_>) = line.block.iter().flatten().partition(is_ours);
                    out.push(Line { block: Some(rest.into_iter().cloned().collect()), ..line.clone() });
                    let (Some(way), Some(pattern)) = (inside.last(), line.words.last()) else { continue };
                    let Some(all) = beginnings(&pattern.text, &way.words[1].text) else {
                        let text = format!("<LocationMatch {}> hands requests to an application by a pattern", pattern.text);
                        self.wrong(line, text, "Write it outside of the section: ProxyPassMatch PATTERN ADDRESS");
                        continue;
                    };
                    for (from, target) in all {
                        let words = [word(&way.words[1], target)].into_iter().chain(way.words[2..].iter().cloned());
                        let inner = make(way, "proxypass", words.collect());
                        out.push(Line { block: Some(vec![inner]), ..make(line, "location", vec![word(pattern, from)]) });
                    }
                }
                _ => out.push(line.clone()),
            }
        }
        out
    }

    /// Takes out what `ProxySet` and `<Proxy>` say. What is about a balancer or PHP-FPM stays, because others read it.
    fn taken(&mut self, lines: &mut Vec<Line>, first: Option<usize>) -> (Vec<Worker>, Vec<Rules>) {
        let (mut workers, mut rules) = (Vec::new(), Vec::new());
        let mut out = Vec::new();
        for mut line in std::mem::take(lines) {
            let at = first.map(|_| out.len());
            if is_section(&line, "proxy") {
                let Some(about) = line.words.last().map(|word| word.text.clone()).filter(|text| !is_php(text)) else {
                    out.push(line);
                    continue;
                };
                let is_balancer = balancer(&about).is_some();
                let (kept, others): (Vec<_>, Vec<_>) = line.block.take().unwrap_or_default().into_iter().partition(is_of_balancer);
                if !others.iter().all(is_wide) {
                    match start(&line) {
                        Some(start) => rules.push(Rules { section: line.clone(), start, lines: others }),
                        None => {
                            let text = format!("<{} {about}> is not about a beginning of addresses", spelled(&line));
                            self.wrong(&line, text, "Write the beginning and a star, such as <Proxy \"http://10.0.0.5:8080/*\">");
                        }
                    }
                }
                if is_balancer {
                    out.push(Line { block: Some(kept), ..line });
                    continue;
                }
                for inner in kept.iter().filter(|inner| inner.name() == "proxyset") {
                    let keys = inner.words[1..].iter().filter(|word| !word.text.contains("://")).cloned().collect();
                    workers.push(Worker { line: line.clone(), url: about.trim_end_matches('/').to_owned(), keys, at, is_used: false });
                }
                continue;
            }
            let mut set = |line: &Line| match line.words.get(1) {
                Some(url) if balancer(&url.text).is_some() => false,
                Some(url) if url.text.contains("://") => {
                    let (url, keys) = (url.text.trim_end_matches('/').to_owned(), line.words[2..].to_vec());
                    workers.push(Worker { line: line.clone(), url, keys, at, is_used: false });
                    true
                }
                _ => {
                    self.wrong(
                        line,
                        "ProxySet does not name the application that it is about".to_owned(),
                        "Write the address of ProxyPass in front, such as: ProxySet http://10.0.0.5:8080 timeout=30",
                    );
                    true
                }
            };
            if line.name() == "proxyset" && set(&line) {
                continue;
            }
            if is_section(&line, "location")
                && let Some(block) = &mut line.block
            {
                block.retain(|line| line.name() != "proxyset" || !set(line));
            }
            out.push(line);
        }
        *lines = out;
        (workers, rules)
    }

    /// Writes behind `ProxyPass` what others say about the same application. Of two addresses that fit Apache takes the longer one,
    /// and what stands above it before that counts alone.
    fn connect(&mut self, lines: &mut [Line], workers: &mut [Worker]) {
        for (number, line) in lines.iter_mut().enumerate() {
            let is_inside = line.name() == "location";
            let ways: Vec<&mut Line> = if is_inside {
                line.block.iter_mut().flatten().filter(|line| line.name() == "proxypass").collect()
            } else if is_way(line) {
                vec![line]
            } else {
                continue;
            };
            for way in ways {
                let place = if is_inside { 1 } else { 2 };
                let Some(to) = way.words.get(place).map(|to| to.text.trim_end_matches('/').to_owned()) else { continue };
                let is_first = |worker: &Worker| worker.at.is_none_or(|at| at <= number);
                let fits = |worker: &&mut Worker| {
                    let is_around = worker.at.is_some() && is_first(worker) && to.starts_with(&format!("{}/", worker.url));
                    worker.url == to || is_around
                };
                let mut found: Vec<_> = workers.iter_mut().filter(fits).collect();
                let Some(longest) = found.iter().map(|worker| worker.url.len()).max() else { continue };
                found.retain(|worker| worker.url.len() == longest);
                if let Some(above) = found.iter().find(|worker| is_first(worker)).filter(|_| way.words.len() > place + 1) {
                    let own: Vec<_> = way.words.drain(place + 1..).map(|word| word.text).collect();
                    let text = format!(
                        "Apache leaves \"{}\" out here, because line {} says before how the connections to this application are",
                        own.join(" "),
                        above.line.at().line
                    );
                    self.notes.push(Problem::note(way.at(), text));
                }
                for worker in found {
                    worker.is_used = true;
                    way.words.extend(worker.keys.iter().cloned());
                }
            }
        }
    }

    fn unused(&mut self, workers: impl Iterator<Item = Worker>) {
        for worker in workers.filter(|worker| !worker.is_used && !worker.keys.is_empty()) {
            let text = format!("no ProxyPass leads to {}, so what stands here about its connections does nothing", worker.url);
            self.notes.push(Problem::note(worker.line.at(), text));
        }
    }

    /// Says the rules of `<Proxy>` for the addresses of the site. They come before those of `<Location>`, as Apache reads them.
    fn guard<'r>(&mut self, lines: &mut Vec<Line>, rules: impl Iterator<Item = &'r Rules>) {
        let ways = ways(lines);
        let mut out = Vec::new();
        for Rules { section, start, lines } in rules {
            let shown = format!("<{} {}>", spelled(section), section.words.last().map_or("", |word| &word.text));
            // Where these rules hold, and which way leads there.
            let places: Vec<_> = ways.iter().map(|way| Some((place(way, start)?, way))).collect();
            for (number, found) in places.iter().enumerate() {
                let Some((place, way)) = found else { continue };
                let is_other = |(other, one): (usize, &Way)| {
                    other != number && places[other].is_none() && (one.is_pattern || covers(place, &one.from) && one.from != way.from)
                };
                if way.is_pattern || !place.ends_with('/') && *place != way.from {
                    let text = format!("{shown} is about a part of the addresses of an application, and nobody can say here which ones");
                    self.wrong(section, text, "Write its rules into a <Location> with the address that visitors ask for");
                } else if ways.iter().enumerate().any(is_other) {
                    let text = format!("{shown} holds for {place}, but not for all that the site has below it");
                    self.wrong(section, text, "Write its rules into a <Location> for each address");
                } else {
                    let head = make(section, "proxy", vec![word(&section.words[0], place.clone())]);
                    out.push(Line { block: Some(lines.clone()), ..head });
                }
            }
        }
        lines.splice(0..0, out);
    }
}

/// The address of a site under which a rule about applications holds. A star at its end is gone already.
fn place(way: &Way, start: &str) -> Option<String> {
    let to = way.to.as_deref()?;
    if to.starts_with(start) || to == start.trim_end_matches('/') {
        return Some(way.from.clone());
    }
    let rest = start.strip_prefix(to.trim_end_matches('/'))?.strip_prefix('/')?;
    Some(format!("{}/{rest}", way.from.trim_end_matches('/')))
}

fn spelled(section: &Line) -> &'static str {
    if section.name().ends_with("match") { "ProxyMatch" } else { "Proxy" }
}

#[cfg(test)]
mod tests {
    use super::beginnings;

    #[test]
    fn patterns_about_beginnings_become_plain_addresses() {
        let one = |from: &str, to: &str| Some(vec![(from.to_owned(), to.to_owned())]);
        for (pattern, to, expected) in [
            ("^/api/(.*)$", "http://b/x/$1", one("/api/", "http://b/x/")),
            ("^/(.*)$", "http://b/$1", one("/", "http://b/")),
            ("^/api(/.*)?$", "http://b/api$1", one("/api", "http://b/api")),
            ("^/\\.well-known/", "!", one("/.well-known/", "!")),
            ("^/docs(/|$)", "!", one("/docs", "!")),
            ("^/img/", "http://b", one("/img/", "http://b/img/")),
            ("^(/shop/.*)$", "http://b$1", one("/shop/", "http://b/shop/")),
            ("^/shop", "http://b/", None),
            ("^/shop$", "http://b/", None),
            ("^/(.*\\.gif)$", "http://b/$1", None),
            ("^/a+/(.*)$", "http://b/$1", None),
            ("^/api/(.*)$", "http://b/x$1", None),
        ] {
            assert_eq!(beginnings(pattern, to), expected, "{pattern}");
        }
        let both = beginnings("^/(app|web)/v(1|2)(/.*)?$", "http://b/$1-$2$3").unwrap();
        let both: Vec<_> = both.iter().map(|(from, to)| format!("{from} {to}")).collect();
        assert_eq!(both, ["/app/v1 http://b/app-1", "/app/v2 http://b/app-2", "/web/v1 http://b/web-1", "/web/v2 http://b/web-2"]);
    }
}
