//! What Caddy changes on the way to an answer: the headers of answers and of requests.
use super::Sites;
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};

/// A line that changes something, and the lines behind it have their say as well.
pub(super) struct Change {
    pub lines: Vec<Line>,
    /// Caddy waits with it until it sends the answer.
    pub is_late: bool,
}

/// The lines of some changes, each with the number of its condition. Those that wait for the answer come behind the others, and the last of
/// them is the first one then.
pub(super) fn lines(changes: &[Change], numbers: &[(usize, Option<usize>)]) -> Vec<(Line, Option<usize>)> {
    let all = numbers.iter().map(|&(number, asks)| (&changes[number], asks));
    let (late, now): (Vec<_>, Vec<_>) = all.partition(|(change, _)| change.is_late);
    let each = |(change, asks): (&Change, Option<usize>)| change.lines.iter().map(|line| (line.clone(), asks)).collect::<Vec<_>>();
    now.into_iter().chain(late.into_iter().rev()).flat_map(each).collect()
}

impl Sites<'_> {
    /// "header" and "request_header", with one header or a block of them.
    pub(super) fn fields(&mut self, line: &Line, words: &[Word], is_cut: bool) -> Change {
        let is_answer = line.name() == "header";
        let mut change = Change { lines: Vec::new(), is_late: false };
        let alone = (!words.is_empty() || line.block.is_none()).then_some((line, words));
        let inner = line.block.iter().flatten().map(|option| (option, &*option.words));
        for (from, words) in alone.into_iter().chain(inner) {
            match words.first().map_or("", |field| &*field.text) {
                "defer" if is_answer => change.is_late = true,
                "match" if is_answer => {
                    let text = "\"match\" picks the answers that get these headers, and jetgate writes them into every answer";
                    self.wrong(from.at(), text, "Take \"match\" out if every answer may have them");
                }
                field => {
                    change.is_late |= is_answer && field.starts_with(['-', '>']);
                    change.lines.extend(self.one_field(from, line.name(), words));
                }
            }
        }
        self.whole_path(line, &change.lines, is_cut);
        // In one block Caddy adds first, then it writes, and it takes out at the end.
        change.lines.sort_by_key(|line| (line.words[1].text.starts_with('-'), !line.words[1].text.starts_with('+')));
        change
    }

    /// In "handle_path" the path has another meaning.
    pub(super) fn whole_path(&mut self, line: &Line, lines: &[Line], is_cut: bool) {
        let mut texts = lines.iter().flat_map(|line| &line.words).map(|word| &word.text);
        if is_cut && texts.any(|text| text.contains("{uri}") || text.contains("{path}")) {
            let text = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate puts in the whole path";
            self.wrong(line.at(), text, "Write the value without {path} and {uri}, or take \"handle\" instead of \"handle_path\"");
        }
    }

    /// Our line for one header. `name` is the line of Caddy that it belongs to, and `words` say which header, and what becomes of it.
    pub(super) fn one_field(&mut self, from: &Line, name: &str, words: &[Word]) -> Option<Line> {
        let is_up = matches!(name, "header_up" | "request_header");
        let ours = |words| Some(make(from, if is_up { "app-header" } else { "header" }, words));
        let is_name = |text: &str| {
            let is_fine = |sign: u8| sign.is_ascii_alphanumeric() || b"-_".contains(&sign);
            !text.is_empty() && !text.starts_with('-') && text.bytes().all(is_fine)
        };
        let bare = |text: &str| text.strip_prefix('>').or(text.strip_prefix('+').filter(|_| !is_up)).map_or(text.to_owned(), str::to_owned);
        let (text, fix) = match words {
            [field] if field.text.strip_prefix('-').is_some_and(is_name) => return ours(vec![field.clone()]),
            [field, value] if is_name(&bare(&field.text)) => {
                let value = self.value(value)?;
                return ours(vec![word(field, field.text.trim_start_matches('>')), value]);
            }
            [field, _] if is_up && field.text.starts_with('+') => (
                "jetgate gives an application each header once".to_owned(),
                format!("Write all of its values into one line: {name} X-A \"a, b\""),
            ),
            [field, ..] if field.text.starts_with('?') => (
                format!("\"{}\" is for answers without that header, and jetgate writes a header into every answer", field.text),
                "Take the question mark out if every answer may have this value".to_owned(),
            ),
            [field] if field.text.starts_with('-') && field.text.contains('*') => {
                ("jetgate takes out a header by its whole name".to_owned(), format!("Write a line for each of them: {name} -X-A"))
            }
            [_, _, _, ..] => (
                format!("\"{name}\" changes a part of a value here, and jetgate writes whole values"),
                format!("Write the value itself: {name} X-A value"),
            ),
            _ => (
                format!("\"{name}\" needs the name of a header and a value, or - and a name"),
                format!("Write {name} X-A value, or {name} -X-A"),
            ),
        };
        self.wrong(from.at(), text, fix);
        None
    }
}
