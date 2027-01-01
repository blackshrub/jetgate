//! Everything that a rule file can contain is on the page about the language.
use firewall::{transform::Transform, vars::Var};

const PAGE: &str = include_str!("../../../docs/rules.md");

/// The words in quotes that choose a branch between two places of a source file.
fn words<'a>(source: &'a str, from: &str, to: &str) -> Vec<&'a str> {
    let start = source.find(from).unwrap_or_else(|| panic!("{from} is gone"));
    let end = start + source[start..].find(to).unwrap_or_else(|| panic!("{to} is gone"));
    let parts: Vec<&str> = source[start..end].split('"').collect();
    let chooses =
        |after: &str| [" |", " =>", ") =>", " if "].iter().any(|sign| after.starts_with(sign)) || after.trim_start().starts_with('|');
    let is_word = |word: &str| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    parts.windows(2).skip(1).step_by(2).filter(|pair| is_word(pair[0]) && chooses(pair[1])).map(|pair| pair[0]).collect()
}

#[test]
fn every_word_of_the_language_is_on_its_page() {
    let page = PAGE.to_ascii_lowercase();
    let (program, operator) = (include_str!("../src/program.rs"), include_str!("../src/operator.rs"));
    let directives = words(program, "let update = match name {", "return Ok(());\n            }\n        };");
    let directives: Vec<_> = directives.into_iter().filter(|word| word.starts_with("sec")).collect();
    let actions = words(program, "match &a.name[..] {\n                \"t\" if", "the action {other} is not supported");
    let controls = words(program, "Ok(Some(match &name[..] {", "ctl:{name} is not supported");
    let operators = words(operator, "pub fn parse(", "is not supported");
    for (words, least) in [(&directives, 60), (&actions, 40), (&controls, 14), (&operators, 35)] {
        assert!(words.len() >= least, "only {words:?}");
    }
    let is_there = |word: &str| page.contains(&word.to_ascii_lowercase());
    let missing = |list: Vec<&'static str>| list.into_iter().filter(|word| !is_there(word)).collect::<Vec<_>>();
    assert_eq!(missing(directives), [""; 0]);
    assert_eq!(missing(actions.into_iter().filter(|word| !word.starts_with("sanitize") && *word != "none").collect()), [""; 0]);
    assert_eq!(missing(controls), [""; 0]);
    let operators: Vec<_> = operators.into_iter().filter(|word| !page.contains(&format!("`@{word}"))).collect();
    assert_eq!(operators, [""; 0]);
    let variables = Var::ALL.iter().filter(|var| **var != Var::XmlPath).map(|var| var.name()).collect();
    assert_eq!(missing(variables), [""; 0]);
    // And nothing is there that the program does not know.
    let part = PAGE.split("## Transformations").nth(1).and_then(|rest| rest.split("## Actions").next()).expect("it has this part");
    let rows = part.lines().filter(|line| line.starts_with("| ") && line.contains('`'));
    for name in rows.flat_map(|line| line.split('`').skip(1).step_by(2)) {
        assert!(Transform::parse(name).is_some(), "{name}");
    }
}
