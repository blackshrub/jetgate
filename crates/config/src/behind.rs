//! What may stand behind a line of another server. A newer version adds words to lines that exist already, and nobody would notice if such a
//! word did nothing here.
use crate::tree::{Fix, Line, Problem, Word};
use std::{collections::HashMap, sync::LazyLock};

/// The first two come out of the source code of nginx, Angie and Apache, and the third out of the manual of HAProxy.
pub const NGINX: &str = include_str!("behind/nginx.txt");
pub const APACHE: &str = include_str!("behind/apache.txt");
pub const HAPROXY: &str = include_str!("behind/haproxy.txt");

/// Blocks of nginx that have no lines. The first word in them is a name or a value that somebody chose.
const DATA: &[&str] = &["map", "geo", "split_clients", "charset_map", "types", "match"];

/// nginx reads its flags without regard to case. Names and values in tables keep their spelling.
pub fn nginx_flags(lines: &mut [Line]) {
    static FLAGS: LazyLock<HashMap<&str, Vec<&str>>> = LazyLock::new(|| {
        NGINX
            .lines()
            .filter_map(row)
            .filter_map(|(name, behind)| {
                let (0, flags) = behind.named? else { return None };
                // A store can also name a file.
                let switch = matches!(flags.as_slice(), ["off", "on"] | ["always" | "merge", "off", "on"]);
                (switch && behind.most == Some(1) && !name.ends_with("_store")).then_some((name, flags))
            })
            .collect()
    });
    for line in lines {
        if DATA.contains(&line.name()) {
            continue;
        }
        if let Some(block) = &mut line.block {
            nginx_flags(block);
        } else if let Some(flags) = FLAGS.get(line.name())
            && let Some(value) = line.words.get_mut(1)
            && flags.iter().any(|flag| value.text.eq_ignore_ascii_case(flag))
        {
            value.text.make_ascii_lowercase();
        }
    }
}

struct Behind {
    /// How many words, if there is a limit.
    most: Option<usize>,
    /// After this many free words, only these.
    named: Option<(usize, Vec<&'static str>)>,
}

/// Adds a mistake for each line with a word that the server did not have when the table was made, unless something is wrong with the line
/// already.
pub fn check(table: &'static str, lines: &[Line], problems: &mut Vec<Problem>) {
    let table: HashMap<&str, Behind> = table.lines().filter(|row| !row.starts_with('#')).filter_map(row).collect();
    let mut found = Vec::new();
    look(lines, &table, &mut found);
    for (name, word) in found {
        let is_said = |problem: &Problem| (problem.at.file, problem.at.line) == (word.at.file, word.at.line);
        if !problems.iter().any(is_said) {
            let text = format!("jetgate does not know \"{}\" behind \"{name}\"", word.text);
            let what = "It may be newer than this version of jetgate. Take it out if the site can do without it.";
            problems.push(Problem::new(word.at, text, Fix::Do(what.to_owned())));
        }
    }
}

/// `NAME MOST [FREE WORD...]`. A name of two words has a `.` between them.
fn row(row: &'static str) -> Option<(&'static str, Behind)> {
    let mut words = row.split(' ');
    let name = words.next()?;
    let most = words.next()?.parse().ok();
    let named = words.next().and_then(|free| free.parse().ok()).map(|free| (free, words.collect()));
    Some((name, Behind { most, named }))
}

fn look<'l>(lines: &'l [Line], table: &HashMap<&str, Behind>, found: &mut Vec<(String, &'l Word)>) {
    for line in lines {
        if let Some(block) = &line.block {
            if !DATA.contains(&line.name()) {
                look(block, table, found);
            }
            continue;
        }
        let name = line.name().to_ascii_lowercase();
        let long = line.words.get(1).map(|word| format!("{name}.{}", word.text)).filter(|long| table.contains_key(&**long));
        let words = if long.is_some() { &line.words[2..] } else { &line.words[1..] };
        let Some(behind) = table.get(long.as_deref().unwrap_or(&name)) else { continue };
        let surplus = behind.most.and_then(|most| words.get(most));
        let strange = behind.named.as_ref().and_then(|(free, named)| strange(words.get(*free..)?, named));
        found.extend(surplus.or(strange).map(|word| (long.map_or(line.name().to_owned(), |long| long.replace('.', " ")), word)));
    }
}

/// The first word that is none of these. `x=` has its value in the same word, and `x+` in the next one.
fn strange<'l>(words: &'l [Word], named: &[&str]) -> Option<&'l Word> {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let text = word.text.trim_start_matches(['+', '-']);
        let is_it = |one: &&&str| match one.strip_suffix('+') {
            Some(one) => text.eq_ignore_ascii_case(one),
            None if one.ends_with(['=', ':', '/']) => text.get(..one.len()).is_some_and(|start| start.eq_ignore_ascii_case(one)),
            None => text.eq_ignore_ascii_case(one),
        };
        match named.iter().find(is_it) {
            Some(one) if one.ends_with('+') => drop(words.next()),
            Some(_) => {}
            // What it is only shows when a request comes.
            None if text.contains(['$', '%']) => {}
            None => return Some(word),
        }
    }
    None
}
