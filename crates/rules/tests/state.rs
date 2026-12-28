//! What is written down about the versions of the rules, and what becomes of it.
use firewall::source::built_in;
use rules::{
    Version,
    state::{self, State},
};
use std::{env, fs, process};

fn version(text: &str) -> Option<Version> {
    Some(text.parse().unwrap())
}

#[test]
fn it_is_read_as_it_was_written() {
    let folder = env::temp_dir().join(format!("jetgate-rules-state-{}", process::id()));
    let mut messages = Vec::new();
    assert_eq!(State::read(&folder, &mut messages), State::default());
    assert_eq!(state::start(&folder, None), built_in());

    let (used, before) = (version("4.99.1"), version("4.99.0"));
    let refused = vec![version("4.98.0").unwrap(), version("4.98.1").unwrap()];
    let mut all = State {
        used,
        before,
        trial: Some(1_000),
        disagreed: Some(2_000),
        disagreements: 7,
        refused,
        asked: Some(3_000),
        said: Some(4_000),
        is_off: true,
    };
    all.write(&folder).unwrap();
    all.write(&folder).unwrap();
    assert_eq!(State::read(&folder, &mut messages), all);
    assert_eq!(all.trial_until(), Some(1_000 + 7 * 24 * 60 * 60));
    assert_eq!(state::start(&folder, all.used), folder.join("4.99.1/jetgate.conf"));

    // What the program has itself, or something newer, is no longer needed.
    let own = Version::of(&built_in());
    all.before = own;
    all.refused.push(version("4.0.0").unwrap());
    all.write(&folder).unwrap();
    let read = State::read(&folder, &mut messages);
    assert_eq!((read.used, read.before, read.trial, read.refused.len()), (used, None, Some(1_000), 2));
    all.used = own;
    all.write(&folder).unwrap();
    let read = State::read(&folder, &mut messages);
    assert_eq!((read.used, read.before, read.trial_until(), read.asked), (None, None, None, Some(3_000)));
    assert!(messages.is_empty(), "{messages:?}");

    for damaged in ["used 4.99", "used", "trial 4.99.0", "trial 99999999999", "tried 1", "\0\0\0"] {
        fs::write(folder.join("state"), format!("asked 1\n{damaged}\n")).unwrap();
        assert_eq!(State::read(&folder, &mut messages), State::default(), "{damaged}");
        let message = messages.pop().unwrap();
        assert!(message.contains(&format!("line 2 is {damaged:?}")), "{message}");
    }
    fs::remove_dir_all(folder).unwrap();
}
