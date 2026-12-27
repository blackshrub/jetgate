//! What Apache makes smaller before it goes out.
use super::{Line, Sites, Word, all, make, word};
use crate::types;

/// What holds in one place: nothing gets smaller, or these types do beside the texts.
#[derive(Clone, Default, PartialEq)]
struct Smaller {
    off: bool,
    more: Vec<String>,
}

fn is_about(line: &Line) -> bool {
    matches!(line.name(), "addoutputfilterbytype" | "addoutputfilter" | "setoutputfilter")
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
        let Some(line) = lines.iter().rfind(|line| is_about(line)) else { return };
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
        for line in lines.iter().filter(|line| is_about(line)) {
            is_fine &= self.filters(line, &places);
        }
        // A section around this one may say "off", and `around` only has the lines outside of all sections.
        if own != outer || around.len() > 1 && is_anywhere(self.main, &is_none) {
            let texts = match () {
                () if own.off => vec!["off"],
                () if own.more.is_empty() => vec!["on"],
                () => std::iter::once("types").chain(own.more.iter().map(|kind| &**kind)).collect(),
            };
            out.push(make(line, "compress", texts.into_iter().map(|text| word(&line.words[0], text)).collect()));
        } else if is_fine && self.is_new("smaller by itself") {
            self.note(line.at(), "jetgate makes texts smaller without a line for it, for each browser in the best way it knows");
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
