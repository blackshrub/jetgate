//! Pages that Apache puts together of parts, like `<!--#include virtual="/menu.html" -->`.
use super::{Line, Word, smaller::is_none, word};

/// Which pages a line is about.
pub(super) enum About<'a> {
    /// The files with these endings.
    Endings(&'a [Word]),
    /// All pages of its place. This also says that nothing is done with them.
    All(bool),
}

pub(super) fn about(line: &Line) -> Option<About<'_>> {
    let what = line.words.get(1).map_or("", |word| &*word.text);
    let fills = what.split(';').any(|name| name.eq_ignore_ascii_case("includes"));
    // The old way to say it.
    let is_old = what.eq_ignore_ascii_case("server-parsed");
    match line.name() {
        "addoutputfilter" if fills => line.words.get(2..).map(About::Endings),
        "addhandler" if is_old => line.words.get(2..).map(About::Endings),
        "setoutputfilter" => Some(About::All(fills)),
        "sethandler" if is_old => Some(About::All(true)),
        _ => None,
    }
}

pub(super) fn fills(line: &Line) -> bool {
    about(line).is_some_and(|about| !matches!(about, About::All(false)))
}

/// Whether a line like this stands anywhere in the file.
pub(super) fn is_anywhere(lines: &[Line], is: &dyn Fn(&Line) -> bool) -> bool {
    lines.iter().any(|line| is(line) || line.block.as_deref().is_some_and(|inner| is_anywhere(inner, is)))
}

/// Lines that stand anywhere in the file.
#[derive(Default)]
pub(super) struct Anywhere {
    /// One lets pages be put together of parts.
    pub allowed: bool,
    /// One says which pages are.
    pub filled: bool,
    /// One takes all filters away.
    pub none: bool,
}

impl Anywhere {
    pub fn new(main: &[Line]) -> Self {
        let has = |is: &dyn Fn(&Line) -> bool| is_anywhere(main, is);
        Self { allowed: has(&is_allowed), filled: has(&fills), none: has(&is_none) }
    }
}

/// Lets pages be put together of parts. This is off unless a line says so.
pub(super) fn is_allowed(line: &Line) -> bool {
    let is_one = |word: &Word| ["all", "includes", "includesnoexec"].contains(&&*word.text.trim_start_matches('+').to_ascii_lowercase());
    line.name() == "options" && line.words[1..].iter().any(is_one)
}

/// The names of start pages in these lines and all blocks in them.
fn starts<'l>(lines: impl IntoIterator<Item = &'l Line>, out: &mut Vec<&'l str>) {
    for line in lines {
        if line.name() == "directoryindex" {
            out.extend(line.words[1..].iter().map(|word| &*word.text));
        }
        starts(line.block.as_deref().unwrap_or_default(), out);
    }
}

/// The names of these files below an address, as our pattern has them. A folder may show one of them as its start page.
pub(super) fn pattern(endings: &[Word], below: &str, [main, site]: [&[Line]; 2]) -> Option<Vec<Word>> {
    let names: Vec<_> = endings.iter().map(|word| word.text.trim_start_matches('.').to_ascii_lowercase()).collect();
    let is_plain = |name: &String| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if names.is_empty() || !names.iter().all(is_plain) {
        return None;
    }
    let mut pages = Vec::new();
    starts(main.iter().chain(site).filter(|line| line.name() != "virtualhost"), &mut pages);
    if pages.is_empty() {
        pages.push("index.html");
    }
    let is_one = |page: &&str| page.rsplit_once('.').is_some_and(|(_, end)| names.iter().any(|name| name.eq_ignore_ascii_case(end)));
    let one = if let [name] = &names[..] { format!("\\.{name}") } else { format!("\\.(?:{})", names.join("|")) };
    let end = if pages.iter().any(is_one) { format!("(?:{one}|/)$") } else { format!("{one}$") };
    let start = if below.len() > 1 { format!("^{}/.*", below.trim_end_matches('/').replace('.', "\\.")) } else { String::new() };
    Some(vec![word(&endings[0], "~*"), word(&endings[0], format!("{start}{end}"))])
}
