//! Rules that go by the method of a request: `<Limit>`, `<LimitExcept>` and `AllowMethods`.

use std::collections::BTreeSet;

use super::logins::Login;
use super::sections::{Ask, Who};
use super::{Line, Sites};

/// The methods that a `<Limit>` is about, or all others.
#[derive(Clone)]
pub(super) struct Limit<'a> {
    line: &'a Line,
    names: Vec<String>,
    is_except: bool,
}

/// A line in a section, with the `<Limit>` around it and who gets in by it.
pub(super) type Rule<'a, T> = (Option<Limit<'a>>, &'a Line, T);

/// Without a name it is about all methods that no `<Limit>` of the section names.
fn holds<T>(rule: &Rule<T>, method: Option<&str>) -> bool {
    rule.0.as_ref().is_none_or(|limit| method.is_some_and(|name| limit.names.iter().any(|one| one == name)) != limit.is_except)
}

/// Every method that one of the rules names, and at the end all others.
pub(super) fn methods<T>(rules: &[Rule<T>]) -> Vec<Option<String>> {
    let names: BTreeSet<_> = rules.iter().filter_map(|rule| rule.0.as_ref()).flat_map(|limit| limit.names.iter().cloned()).collect();
    names.into_iter().map(Some).chain([None]).collect()
}

/// The rules that count for one method.
pub(super) fn of<'r, 'a, T>(rules: &'r [Rule<'a, T>], method: Option<&'r str>) -> impl Iterator<Item = &'r Rule<'a, T>> {
    rules.iter().filter(move |rule| holds(rule, method))
}

/// Apache takes HEAD for GET.
fn with_head(names: impl Iterator<Item = String>) -> Vec<String> {
    names.flat_map(|name| if name == "GET" { vec![name, "HEAD".to_owned()] } else { vec![name] }).collect()
}

impl Who {
    /// Who gets in with each method, as one. The last one is about all methods without a name.
    pub(super) fn by_method(all: Vec<(Option<String>, Self)>) -> Self {
        if all.iter().all(|(_, who)| *who == all[0].1) {
            return all.into_iter().next().map(|(_, who)| who).unwrap_or_default();
        }
        if all.iter().any(|(_, who)| who.is_mixed || who.is_either()) {
            return Self::mixed();
        }
        let (names, whos): (Vec<_>, Vec<_>) = all.into_iter().unzip();
        let last = names.len() - 1;
        let when = |places: &[usize]| {
            let is_not = places.contains(&last);
            let named = names.iter().enumerate().filter(|(place, _)| places.contains(place) != is_not).filter_map(|(_, name)| name.clone());
            (places.len() <= last).then(|| Ask::Is("{method}".to_owned(), with_head(named), is_not))
        };
        let (mut login, mut asked): (Option<Login>, _) = (None, Vec::new());
        let mut reasons: Vec<(Vec<Ask>, Vec<usize>)> = Vec::new();
        for (place, mut who) in whos.into_iter().enumerate() {
            if let Some(one) = who.login.take() {
                asked.push(place);
                if login.get_or_insert_with(|| one.clone()).names != one.names {
                    return Self::mixed();
                }
            }
            for reason in who.reasons() {
                match reasons.iter_mut().find(|(other, _)| *other == reason) {
                    Some((_, places)) => places.push(place),
                    None => reasons.push((reason, vec![place])),
                }
            }
        }
        let one = |(mut reason, places): (Vec<Ask>, Vec<usize>)| {
            if let Some(when) = when(&places) {
                // An address that is in no list at all is every address.
                reason.retain(|ask| !matches!(ask, Ask::Address(nets, true) if nets.is_empty()));
                reason.insert(0, when);
            }
            reason
        };
        let mut who = Self::of(reasons.into_iter().map(one).collect());
        if let Some(login) = &mut login {
            login.methods = when(&asked);
        }
        who.login = login;
        who
    }
}

impl<'a> Sites<'a> {
    /// The names of methods in a line. Apache compares them letter by letter, so `get` is not GET.
    fn method_names(&mut self, line: &Line) -> Option<Vec<String>> {
        let names: Vec<_> = line.words[1..].iter().map(|word| word.text.clone()).collect();
        let is_name = |name: &String| !name.is_empty() && name.bytes().all(|sign| sign.is_ascii_uppercase() || b"-_".contains(&sign));
        if names.is_empty() || !names.iter().all(is_name) {
            let text = format!("\"{}\" needs the names of methods in capital letters", self.shown(line).trim_end());
            self.once(line.at(), text, Some("Write them like this: GET POST"));
            return None;
        }
        Some(names)
    }

    /// `<Limit GET POST>` or `<LimitExcept GET POST>`.
    pub(super) fn limit(&mut self, line: &'a Line) -> Option<Limit<'a>> {
        let names = self.method_names(line)?.into_iter().map(|name| if name == "HEAD" { "GET".to_owned() } else { name }).collect();
        Some(Limit { line, names, is_except: line.name() == "limitexcept" })
    }

    /// Adds `AllowMethods` to what the section allows so far. An empty list allows all.
    pub(super) fn allow_methods(&mut self, line: &Line, so_far: &mut Option<Vec<String>>) {
        if line.words.len() == 2 && line.words[1].text.eq_ignore_ascii_case("reset") {
            *so_far = Some(Vec::new());
            return;
        }
        let Some(names) = self.method_names(line) else { return };
        let all: BTreeSet<_> = names.into_iter().map(|name| if name == "HEAD" { "GET".to_owned() } else { name }).collect();
        let all = with_head(all.into_iter());
        let list = so_far.get_or_insert_default();
        list.extend(all.into_iter().filter(|name| !list.contains(name)).collect::<Vec<_>>());
    }

    /// Names each `<Limit>` that should keep somebody out, where a line beside it lets in everybody.
    pub(super) fn limits_without_use(&mut self, rules: &[Rule<'a, Who>]) {
        let everybody = Who::default();
        for (limit, _, who) in rules {
            let Some(limit) = limit else { continue };
            let is_idle = |method: &Option<String>| of(rules, method.as_deref()).any(|(_, _, who)| *who == everybody);
            let mut own = methods(rules).into_iter().filter(|name| holds(&(Some(limit.clone()), limit.line, ()), name.as_deref()));
            if !who.is_nobody() || !own.all(|name| is_idle(&name)) {
                continue;
            }
            let instead = if limit.is_except { format!(", or write: AllowMethods {}", limit.names.join(" ")) } else { String::new() };
            let text = format!(
                "<{}> keeps nobody out, because a line beside it lets in everybody, and one line \"Require\" is enough. To keep \
                them out, delete that line{instead}",
                self.shown(limit.line).trim_end()
            );
            self.once(limit.line.at(), text, None);
        }
    }
}
