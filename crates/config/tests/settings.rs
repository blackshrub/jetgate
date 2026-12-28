//! Lines that hold for the whole server, as the server reads them.
use config::{
    load::load,
    report::{check_text, explain},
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

#[test]
fn explain_names_the_conditions_that_may_change_its_answer() {
    let text = "http://example.org {
    app 127.0.0.1:3000
    rules off
    if {method} is TRACE { respond 405 }
    /api/* {
        set {a} 1
        if {cookie.beta} is 1 {
            app 127.0.0.1:3001
            if {header.x-a} { header X-A 1 }
        } else if {cookie.beta} is 2 { app 127.0.0.1:3002 }
        else {
            cache 1m
        }
    }
}
";
    let checked = check_text("jetgate.conf", text.to_owned(), "");
    let wanted = "example.org/api/x on port 80

  site      http://example.org  (jetgate.conf:1)
  block     /api/*  (jetgate.conf:5)
  steps     1 step before that
  answer    app 127.0.0.1:3000
  if        {method} is TRACE { respond 405 }  (jetgate.conf:4)
  if        {cookie.beta} is 1  (jetgate.conf:7)
  if        {header.x-a} { header X-A 1 }  (jetgate.conf:9)
  else      if {cookie.beta} is 2 { app 127.0.0.1:3002 }  (jetgate.conf:10)
  else      (jetgate.conf:11)
  rules     off
";
    assert_eq!(explain(&checked, "http://example.org/api/x").unwrap(), wanted);
}
