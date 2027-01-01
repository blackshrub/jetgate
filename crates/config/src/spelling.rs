//! Finds the sites whose rules go by the path while a program answers in them. Many programs take a path that is written in another way for the one that
//! they know: `/ADMIN`, `/admin;x`, `/admin/`. So the server has to hold the rules against these spellings as well. Files are found by jetgate itself, just by
//! the path that the rules have seen.
use crate::{
    drives::Paths,
    model::{Answer, Area, Beside, Config, Counter, NewPath, Otherwise, Readings, Settings, Site, Step, To},
    pattern::Pattern,
};
use std::iter;

/// Notes in all sites what the server has to know about other spellings.
pub fn mark(config: &mut Config) {
    for site in &mut config.sites {
        site.readings = readings(site, &Paths::of(site, &config.maps, &config.slots), &config.counters).map(Box::new);
    }
}

fn readings(site: &Site, paths: &Paths, counters: &[Counter]) -> Option<Readings> {
    let areas = site.areas();
    if !areas.iter().any(|area| reaches_program(area)) {
        return None;
    }
    let mut readings = Readings {
        judges: paths.judged(&site.area, &site.steps, b"/", asks_other).is_some()
            || areas.iter().any(|area| paths.judged(area, &area.steps, b"/", asks_other).is_some()),
        parts: areas.iter().filter(|area| need_part(&area.settings, paths, counters)).map(|area| area.block).collect(),
        ..Readings::default()
    };
    let has_rules = learn(&mut readings, &site.area, &site.area);
    (has_rules || readings.judges).then_some(readings)
}

/// Whether two blocks ask visitors for something else.
fn asks_other(one: &Settings, other: &Settings) -> bool {
    !one.asks_like(other) || one.limits != other.limits
}

/// Whether what a block asks for depends on a part of the path that a pattern has found.
fn need_part(settings: &Settings, paths: &Paths, counters: &[Counter]) -> bool {
    let is_asked = |who: &Beside| match who {
        Beside::Path(path) => paths.has_part(path),
        Beside::App(area) => {
            let Answer::App(app) = &area.answer else { return false };
            matches!(&app.path, Some(NewPath::Whole(path)) if paths.has_part(path))
                || matches!(&app.to, To::Text(to) if paths.has_part(to))
                || area.settings.app_headers.iter().filter_map(|(_, text)| text.as_ref()).any(|text| paths.has_part(text))
        }
    };
    settings.limits.iter().any(|limit| paths.has_part(&counters[limit.counter].key))
        || settings.ask.as_ref().is_some_and(|ask| is_asked(&ask.who))
        || settings.token.as_ref().is_some_and(|token| token.must.iter().any(|(text, _)| paths.has_part(text)))
}

fn reaches_program(area: &Area) -> bool {
    let falls_to = area.settings.tries.as_ref().map(|(_, otherwise)| otherwise);
    let falls_to = falls_to.and_then(|otherwise| if let Otherwise::Answer(answer) = otherwise { Some(&**answer) } else { None });
    iter::once(&area.answer).chain(falls_to).any(|answer| matches!(answer, Answer::App(_)))
}

/// Whether a block itself has other rules than the site, in one of its cases.
fn is_other(site: &Area, area: &Area) -> bool {
    let is_closed = |answer: &Answer| matches!(answer, Answer::Respond(respond) if respond.status >= 400);
    iter::once(area)
        .chain(area.cases.iter().map(|case| &**case))
        .any(|area| asks_other(&area.settings, &site.settings) || is_closed(&area.answer) || area.steps.iter().any(Step::turns_away))
}

/// Goes through the blocks that a path leads to. Returns whether one of them has other rules than the site.
fn learn(readings: &mut Readings, site: &Area, area: &Area) -> bool {
    let has_capitals = |name: &[u8]| name.iter().any(u8::is_ascii_uppercase);
    let is_there: Vec<bool> = area.below.iter().map(|below| learn(readings, site, below) || is_other(site, below)).collect();
    for (name, &number) in &area.exact {
        readings.exact.insert(name.clone());
        if has_capitals(name) {
            readings.small.entry(area.number).or_default().insert(name.to_ascii_lowercase(), number);
        }
        if is_there[number] {
            let small = name.to_ascii_lowercase();
            readings.slashes.insert(small.strip_suffix(b"/").map_or_else(|| [&small[..], b"/"].concat(), <[u8]>::to_vec));
        }
    }
    for (name, number, _) in &area.starts {
        readings.has_capitals |= has_capitals(name);
        if let Some(name) = name.strip_suffix(b"/").filter(|_| is_there[*number]) {
            readings.slashes.insert(name.to_ascii_lowercase());
        }
    }
    readings.has_capitals |= !readings.small.is_empty();
    for (pattern, number) in &area.patterns {
        if is_there[*number] {
            readings.adds |= may_need_slash(pattern.text());
            readings.takes |= looks_at_end(pattern.text());
        }
        if pattern.any_case().is_some() {
            (readings.has_capitals, readings.has_pattern) = (true, true);
        }
    }
    is_there.contains(&true)
}

/// Whether a pattern may match a path and not the same one with a slash behind it. A pattern that does not look at the end matches both.
fn looks_at_end(pattern: &str) -> bool {
    let has = |signs: &str| pattern.contains(signs);
    has("$") || ["\\z", "\\Z", "\\b", "\\B", "\\>", "(?=", "(?!", "(?<"].into_iter().any(has)
}

/// Whether a pattern may match a path only with a slash behind it. `\.php$` and the like never do.
fn may_need_slash(pattern: &str) -> bool {
    let Some(before) = pattern.strip_suffix('$').filter(|before| !before.contains('|')) else { return true };
    let mut last = before.chars().rev();
    let (sign, sign_before) = (last.next(), last.next());
    let is_sign = sign.is_some_and(|sign| sign.is_ascii_alphanumeric()) && sign_before != Some('\\');
    !is_sign
}

/// Whether a pattern that looks at the end holds for any folder, like `/$`, and not for this one by its name. `path` ends with a slash that the server
/// has added. Such a rule is about the slash, so it says nothing about a path without one.
pub fn is_about_slash(pattern: &Pattern, path: &[u8]) -> bool {
    let Some(before) = path.strip_suffix(b"/").and_then(|path| path.iter().rposition(|&sign| sign == b'/')) else { return false };
    // No rule names a folder like this.
    let is_match = |other: &str| pattern.is_match(&[&path[..=before], other.as_bytes()].concat());
    looks_at_end(pattern.text()) && is_match("zqxj/") && is_match("zqxj/zqxj/")
}

/// Another way in which a path may be written, to be compared with the names of the blocks.
pub struct Spelling<'a> {
    pub path: &'a [u8],
    /// The same in small letters.
    pub small: &'a [u8],
    /// Capitals do not count for patterns either. Otherwise a pattern has to match one of the two as it is written.
    pub is_loose: bool,
    /// The server has added the slash at the end.
    pub is_added: bool,
}

impl Spelling<'_> {
    pub fn is_matched(&self, pattern: &Pattern) -> bool {
        let has_small = self.path != self.small;
        let holds = |pattern: &Pattern, path: &[u8]| pattern.is_match(path) && !(self.is_added && is_about_slash(pattern, path));
        let is_match = |pattern: &Pattern| holds(pattern, self.path) || has_small && holds(pattern, self.small);
        is_match(pattern) || self.is_loose && pattern.any_case().is_some_and(is_match)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_for_any_folder_is_about_the_slash() {
        for (pattern, path, is_about) in [
            ("/$", "/a.jpg/", true),
            ("/$", "/", false),
            ("^/files/.*/$", "/files/a.jpg/", true),
            ("^/files/.*/$", "/files/2026/a.jpg/", true),
            ("^/files/(.*/)?$", "/files/", false),
            ("^/files/", "/files/", false),
            ("^/admin(/|$)", "/admin/", false),
            ("^/users/[^/]+/$", "/users/5/", false),
            ("^/private/.+/", "/private/a/", false),
        ] {
            assert_eq!(is_about_slash(&Pattern::new(pattern, false).unwrap(), path.as_bytes()), is_about, "{pattern} for {path}");
        }
    }

    #[test]
    fn a_pattern_says_whether_a_slash_at_the_end_counts() {
        for (pattern, takes, adds) in [
            (r"\.php$", true, false),
            (r"^/adm$", true, false),
            (r"^/adm/", false, true),
            (r"^/adm(/|$)", true, true),
            (r"^/x/$|\.php$", true, true),
            (r"^/adm\S$", true, true),
            (r"^/adm\b", true, true),
        ] {
            assert_eq!((looks_at_end(pattern), may_need_slash(pattern)), (takes, adds), "{pattern}");
        }
    }
}
