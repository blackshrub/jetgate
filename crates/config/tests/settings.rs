//! Lines that hold for the whole server, as the server reads them.
use config::{
    load::load,
    tree::{Sources, parse},
};
use std::path::Path;

/// Whether the OWASP rules stay as they are, whether a site has rules, and whether these only watch.
fn rules(lines: &str) -> (bool, bool, bool) {
    let mut sources = Sources::default();
    let file = sources.add("jetgate.conf".as_ref(), format!("{lines}\nexample.com {{\nfiles /var/www\n}}\n"));
    let (config, _) = load(&parse(&sources, file).ok().unwrap(), Path::new("")).ok().unwrap();
    let settings = &config.sites[0].find(b"/").settings;
    (config.keeps_rules, settings.rules.is_some(), settings.watch)
}

#[test]
fn newer_rules_are_asked_for_unless_a_line_says_no() {
    assert!(!rules("").0 && !rules("rules update on").0);
    assert!(rules("rules update off").0);
    // The other line still says what the rules do, before or after it.
    assert_eq!(rules("rules watch\nrules update off"), (true, true, true));
    assert_eq!(rules("rules update off\nrules off"), (true, false, false));
    // In quotes it is the name of a file.
    assert_eq!(rules("rules \"update\""), (false, true, false));
}
