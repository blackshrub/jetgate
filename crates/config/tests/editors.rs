//! The files for editors know the same words as the server.
use config::{
    value::{self, NAMED_VALUES},
    words::{self, Place, place},
};
use std::collections::BTreeSet;

const TEXTMATE: &str = include_str!("../../../editors/vscode/syntaxes/jetgate.tmLanguage.json");
const VIM: &str = include_str!("../../../editors/vim/syntax/jetgate.vim");
/// These decide or end something, so they have a colour of their own.
const CONTROL: [&str; 3] = ["break", "else", "if"];

/// What differs between two lists, each word with what to do about it.
fn compare(what: &str, right: impl IntoIterator<Item = String>, found: BTreeSet<String>, wrong: &mut Vec<String>) {
    let right: BTreeSet<String> = right.into_iter().collect();
    wrong.extend(right.difference(&found).map(|word| format!("{what}: add {word}")));
    wrong.extend(found.difference(&right).map(|word| format!("{what}: remove {word}")));
}

/// The words of the first `(?:a|b)` or `\%(a\|b\)` after this text.
fn choices(file: &str, after: &str) -> BTreeSet<String> {
    let (_, rest) = file.split_once(after).unwrap_or_else(|| panic!("{after} is missing"));
    let (list, _) = rest.split_once('(').and_then(|(_, rest)| rest.split_once(')')).unwrap();
    list.trim_start_matches("?:").replace('\\', "").split('|').map(str::to_owned).collect()
}

/// The words of a `syn keyword` line.
fn keywords(group: &str) -> BTreeSet<String> {
    let start = format!("syn keyword {group} ");
    let line = VIM.lines().find_map(|line| line.strip_prefix(&start)).unwrap_or_else(|| panic!("{start}is missing"));
    line.split(' ').filter(|word| !word.starts_with("nextgroup=") && *word != "skipwhite").map(str::to_owned).collect()
}

#[test]
fn the_editors_know_every_directive_and_no_other() {
    type Kind = fn(Place) -> bool;
    let kinds: [(&str, &str, Kind); 3] = [
        ("server", "jetgateServer", |place| place == Place::Top),
        ("site", "jetgateSite", |place| matches!(place, Place::Site | Place::Stream)),
        ("request", "jetgateRequest", |place| matches!(place, Place::Anywhere | Place::Inside)),
    ];
    let mut wrong = Vec::new();
    for (textmate, vim, is_kind) in kinds {
        let right = || words::names().filter(|name| is_kind(place(name).unwrap()) && !CONTROL.contains(name)).map(str::to_owned);
        compare(&format!("{textmate} in jetgate.tmLanguage.json"), right(), choices(TEXTMATE, &format!("\"{textmate}\": {{")), &mut wrong);
        compare(&format!("{vim} in jetgate.vim"), right(), keywords(vim), &mut wrong);
    }
    let control = || words::names().filter(|name| CONTROL.contains(name)).map(str::to_owned);
    let mut found = choices(TEXTMATE, "\"control\": {");
    found.retain(|word| !word.starts_with("else["));
    compare("control in jetgate.tmLanguage.json", control(), found, &mut wrong);
    compare("jetgateControl in jetgate.vim", control(), keywords("jetgateControl"), &mut wrong);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_editors_know_every_value_and_no_other() {
    let mut wrong = Vec::new();
    // Of a value such as {header.user-agent}, only the part before the last dot is a word of the language.
    let families = || NAMED_VALUES.iter().filter_map(|(name, _)| Some(name.rsplit_once('.')?.0.to_owned()));
    let own = || value::all().map(|(name, _)| name.to_owned());
    let (_, vim) = VIM.split_once("syn match jetgateValue ").unwrap();
    for (file, own_values, named) in [
        (
            "jetgate.tmLanguage.json",
            choices(TEXTMATE, "variable.language.value.jetgate"),
            choices(TEXTMATE, "variable.language.named-value.jetgate"),
        ),
        ("jetgate.vim", choices(vim, "contained"), choices(vim, "syn match jetgateValue")),
    ] {
        compare(&format!("values in {file}"), own(), own_values, &mut wrong);
        compare(&format!("values with a name of their own in {file}"), families(), named, &mut wrong);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn both_editors_mark_the_same_options() {
    let mut vim = keywords("jetgateOption");
    vim.remove("contained");
    // These are also directives. Vim matches them separately inside a line.
    for word in ["except", "limit"] {
        assert!(VIM.contains(&format!(r"syn match jetgateOption contained /\S\@1<!{word}\S\@!/")), "{word}");
        vim.insert(word.to_owned());
    }
    let (_, option) = TEXTMATE.split_once("\"option\": {").unwrap();
    assert_eq!(choices(TEXTMATE, "\"option-line\": {"), vim);
    assert_eq!(choices(option, r"(?<!\\S)"), vim);
    for word in ["after", "at", "down", "last", "ok", "public"] {
        assert!(vim.contains(word), "{word} is missing");
    }
}
