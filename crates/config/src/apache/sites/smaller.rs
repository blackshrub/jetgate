//! What Apache makes smaller before it goes out.
use super::{Line, Sites, Word, all, make, marks, word};
use crate::types;

/// What holds in one place: nothing gets smaller, or these types do beside the texts.
#[derive(Clone, Default, PartialEq)]
struct Smaller {
    off: bool,
    /// `SetEnv no-gzip` counts more than every filter.
    marked: bool,
    more: Vec<String>,
}

fn is_filter(line: &Line) -> bool {
    matches!(line.name(), "addoutputfilterbytype" | "addoutputfilter" | "setoutputfilter")
}

/// Whether a line sets `no-gzip` or takes it away.
fn is_marked(line: &Line) -> bool {
    marks::variables(line).iter().any(|(_, name, _)| marks::keeps_big(name))
}

/// Whether `SetEnv no-gzip` stands in a section among these lines.
fn has_marked_section(lines: &[Line]) -> bool {
    let is_it = |line: &Line| line.name() == "setenv" && is_marked(line);
    let is_section = |line: &&Line| !matches!(line.name(), "virtualhost" | "ifmodule");
    lines.iter().filter(is_section).any(|line| line.block.as_deref().is_some_and(|inner| is_anywhere(inner, &is_it)))
}

/// The endings in a pattern such as `\.(?:gif|jpe?g|png)$`. Nothing if it is about more than that.
fn endings(pattern: &str) -> Option<Vec<String>> {
    let pattern = pattern.strip_prefix("^.*").or_else(|| pattern.strip_prefix(".*")).unwrap_or(pattern);
    let inner = pattern.strip_prefix("\\.")?.strip_suffix('$')?;
    let inner = match inner.strip_suffix(')') {
        Some(group) => group.strip_prefix("(?:").or_else(|| group.strip_prefix('('))?,
        None => inner,
    };
    let mut out = Vec::new();
    for one in inner.split('|') {
        // `jpe?g` is two of them.
        if let Some((start, end)) = one.split_once('?') {
            out.push(format!("{}{end}", &start[..start.len().checked_sub(1)?]));
        }
        out.push(one.replacen('?', "", 1));
    }
    out.iter().all(|one| !one.is_empty() && one.bytes().all(|byte| byte.is_ascii_alphanumeric())).then_some(out)
}

/// Whether one of the filters, which stand behind each other with `;`, makes answers smaller.
fn makes_smaller(line: &Line) -> bool {
    let is = |name: &str| ["deflate", "brotli_compress"].iter().any(|known| name.eq_ignore_ascii_case(known));
    line.words.get(1).is_some_and(|names| names.text.split(';').any(is))
}

/// The type of the files with this ending, as the lines `AddType` or our own list have it.
fn type_of(ending: &str, places: &[&[Line]]) -> Option<String> {
    let ending = ending.trim_start_matches('.').to_ascii_lowercase();
    let is_for = |line: &&Line| line.words.iter().skip(2).any(|one| one.text.trim_start_matches('.').eq_ignore_ascii_case(&ending));
    let said = places.iter().rev().find_map(|lines| all(lines, "addtype").rev().find(is_for));
    said.map(|line| line.words[1].text.clone()).or_else(|| types::known().remove(&ending))
}

/// Whether a line like this stands anywhere in the file.
fn is_anywhere(lines: &[Line], is: &dyn Fn(&Line) -> bool) -> bool {
    lines.iter().any(|line| is(line) || line.block.as_deref().is_some_and(|inner| is_anywhere(inner, is)))
}

fn is_none(line: &Line) -> bool {
    line.name() == "setoutputfilter" && line.words.get(1).is_some_and(|word| word.text.eq_ignore_ascii_case("none"))
}

/// Lets pages be put together of parts. This is off unless a line says so.
fn allows_parts(line: &Line) -> bool {
    let is_one = |word: &Word| ["all", "includes", "includesnoexec"].contains(&&*word.text.trim_start_matches('+').to_ascii_lowercase());
    line.name() == "options" && line.words[1..].iter().any(is_one)
}

impl Smaller {
    /// Adds what a place says to what the places around it say, which stand before it in `places`.
    fn add(&mut self, places: &[&[Line]]) {
        let Some(lines) = places.last() else { return };
        self.marked = all(lines, "setenv").any(is_marked) || self.marked && !all(lines, "unsetenv").any(is_marked);
        let set = all(lines, "setoutputfilter").next_back();
        if set.is_some_and(is_none) {
            self.off = true;
        } else if set.is_some_and(makes_smaller) {
            self.off = false;
        }
        for line in lines.iter().filter(|line| line.name().starts_with("addoutputfilter") && makes_smaller(line)) {
            self.off = false;
            for word in line.words.iter().skip(2) {
                let kind = if line.name() == "addoutputfilter" { type_of(&word.text, places) } else { Some(word.text.clone()) };
                self.more.extend(kind.filter(|kind| !types::is_text(kind.as_bytes()) && !self.more.contains(kind)));
            }
        }
    }
}

impl<'a> Sites<'a> {
    /// jetgate makes texts smaller by itself, so only what differs from that needs a line. Apache adds up the types of a place and of
    /// those around it. Our line replaces the one around it, so it repeats them.
    pub(super) fn smaller(&mut self, lines: &'a [Line], around: &[&'a [Line]], out: &mut Vec<Line>) {
        let Some(line) = lines.iter().rfind(|line| is_filter(line) || is_marked(line)) else { return };
        let mut places = Vec::new();
        let mut outer = Smaller::default();
        for place in around {
            places.push(*place);
            outer.add(&places);
        }
        places.push(lines);
        let mut own = outer.clone();
        own.add(&places);
        let mut is_fine = true;
        for line in lines.iter().filter(|line| is_filter(line)) {
            is_fine &= self.filters(line, &places);
        }
        for line in lines.iter().filter(|line| is_marked(line)) {
            self.exception(line, &places, &own);
        }
        let (is_off, is_section) = (own.off || own.marked, around.len() > 1);
        let has_filter = lines.iter().any(is_filter);
        // A section around this one may say "off", and `around` only has the lines outside of all sections.
        let differs = own != outer || is_section && has_filter && is_anywhere(self.main, &is_none);
        let is_back = differs || all(lines, "unsetenv").any(is_marked);
        if is_section && !is_off && is_back && around.iter().any(|place| has_marked_section(place)) {
            let text = format!(
                "\"{}\" and \"SetEnv no-gzip\" stand in different sections, and this version cannot tell which of them counts",
                self.shown(line)
            );
            self.once(line.at(), text, Some("Write one of them outside of all sections, or take it out."));
        } else if differs {
            let texts = match () {
                () if is_off => vec!["off"],
                () if own.more.is_empty() => vec!["on"],
                () => std::iter::once("types").chain(own.more.iter().map(|kind| &**kind)).collect(),
            };
            out.push(make(line, "compress", texts.into_iter().map(|text| word(&line.words[0], text)).collect()));
        } else if has_filter && is_fine && !is_off && self.is_new("smaller by itself") {
            self.note(line.at(), "jetgate makes texts smaller without a line for it, for each browser in the best way it knows");
        }
    }

    /// `no-gzip` for some requests only. Files that stay as they are anyway need no line for it.
    fn exception(&mut self, line: &Line, places: &[&[Line]], own: &Smaller) {
        let Some((seen, pattern)) = marks::test(line) else { return };
        if seen.eq_ignore_ascii_case("user-agent") || own.off || own.marked {
            return;
        }
        let shown = format!("\"{}\"", self.shown(line));
        let gets_smaller =
            |ending: &String| type_of(ending, places).is_some_and(|kind| types::is_text(kind.as_bytes()) || own.more.contains(&kind));
        if !seen.eq_ignore_ascii_case("request_uri") {
            let text = format!("{shown} keeps some answers from getting smaller, and this version cannot pick them out");
            self.once(
                line.at(),
                text,
                Some("Take no-gzip out if they may get smaller. If not, write it for all answers: SetEnv no-gzip 1"),
            );
        } else if endings(&pattern.text).is_some_and(|endings| !endings.iter().any(gets_smaller)) {
            self.once(line.at(), format!("{shown} is not needed, because jetgate leaves these files as they are"), None);
        } else {
            let sign = if line.name().ends_with("nocase") { "~*" } else { "~" };
            let text = format!("{shown} is also about files that jetgate makes smaller, and this version cannot leave them out yet");
            let fix = format!("Write it into the site in our own language: {sign} {} {{ compress off }}", pattern.text);
            self.once(line.at(), text, Some(&fix));
        }
    }

    /// Looks for filters that do something else, and for files whose type nobody knows.
    fn filters(&mut self, line: &Line, places: &[&[Line]]) -> bool {
        let shown = format!("\"{}\"", self.shown(line));
        let is_all = line.name() == "setoutputfilter";
        let Some(names) = line.words.get(1).filter(|_| is_all || line.words.len() > 2) else {
            self.wrong(line.at(), format!("{shown} is not whole"), "Write it like: AddOutputFilterByType DEFLATE text/html");
            return false;
        };
        let mut is_fine = true;
        for name in names.text.split(';') {
            let fix = match &*name.to_ascii_uppercase() {
                "DEFLATE" | "BROTLI_COMPRESS" => continue,
                "NONE" if is_all => continue,
                // Red Hat has this for .shtml in every file, and nobody allows it.
                "INCLUDES" if !is_anywhere(self.main, &allows_parts) => {
                    self.once(line.at(), format!("{shown} does nothing, because no line allows it with \"Options Includes\""), None);
                    continue;
                }
                "INCLUDES" => "Let the application put the parts of these pages together, or write whole pages.",
                "SUBSTITUTE" => "Write it into the site in our own language: replace \"old\" \"new\"",
                "RATE_LIMIT" => "Write it into the site in our own language: speed 400KB",
                _ => "Take the line out if you can do without it.",
            };
            is_fine = false;
            self.once(line.at(), format!("{shown} sends answers through \"{name}\", which jetgate does not have"), Some(fix));
        }
        if line.name() == "addoutputfilter" && makes_smaller(line) {
            for one in line.words[2..].iter().filter(|one| type_of(&one.text, places).is_none()) {
                is_fine = false;
                let ending = one.text.trim_start_matches('.');
                let text = format!("nobody says which type the files with the ending .{ending} have, and jetgate goes by types");
                self.once(one.at, text, Some(&format!("Write their type above this line, like: AddType text/plain .{ending}")));
            }
        }
        if is_all && is_fine && makes_smaller(line) {
            let text = format!("{shown} is about all answers. Pictures, films and archives stay as they are here: they do not get smaller");
            self.once(line.at(), text, None);
        }
        is_fine
    }
}
