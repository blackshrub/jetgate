//! What is written down about the versions of the rules, and what becomes of it.
use rules::{Set, Version, state::State};
use std::{env, fs, process};

fn version(text: &str) -> Option<Version> {
    Some(text.parse().unwrap())
}

#[test]
fn it_is_read_as_it_was_written() {
    let folder = env::temp_dir().join(format!("jetgate-rules-state-{}", process::id()));
    let mut messages = Vec::new();
    let state = |messages: &mut Vec<String>| State::read(Set::Owasp, &folder, messages);
    assert_eq!(state(&mut messages), State::default());
    for (set, start) in [(Set::Owasp, "4.99.1/jetgate.conf"), (Set::Engine, "4.99.1/engine.conf")] {
        assert_eq!(set.file(&folder, None), set.built_in());
        assert_eq!(set.file(&folder, version("4.99.1")), folder.join(start));
    }

    let (used, before) = (version("4.99.1"), version("4.99.0"));
    let refused = vec![version("4.98.0").unwrap(), version("4.98.1").unwrap()];
    let mut all = State {
        used,
        before,
        trial: Some(1_000),
        is_urgent: true,
        disagreed: Some(2_000),
        disagreements: 7,
        refused,
        asked: Some(3_000),
        said: Some(4_000),
        is_off: true,
    };
    all.write(&folder).unwrap();
    all.write(&folder).unwrap();
    assert_eq!(state(&mut messages), all);
    // An urgent trial takes an hour at most, and ends 10 minutes after the last request that only the new rules refused.
    assert_eq!([all.trial_until(), all.trial_end()], [Some(1_000 + 60 * 60), Some(2_000 + 10 * 60)]);
    all.is_urgent = false;
    let day = 24 * 60 * 60;
    assert_eq!([all.trial_until(), all.trial_end()], [Some(1_000 + 7 * day), Some(2_000 + day)]);

    // What the program has itself, or something newer, is no longer needed.
    let own = Set::Owasp.in_program();
    all.before = own;
    all.refused.push(version("4.0.0").unwrap());
    all.write(&folder).unwrap();
    let read = state(&mut messages);
    assert_eq!((read.used, read.before, read.trial, read.refused.len()), (used, None, Some(1_000), 2));
    all.used = own;
    all.write(&folder).unwrap();
    let read = state(&mut messages);
    assert_eq!((read.used, read.before, read.trial_until(), read.asked), (None, None, None, Some(3_000)));
    assert!(messages.is_empty(), "{messages:?}");

    for damaged in ["used 4.99", "used", "trial 4.99.0", "trial 99999999999", "tried 1", "\0\0\0"] {
        fs::write(folder.join("state"), format!("asked 1\n{damaged}\n")).unwrap();
        assert_eq!(state(&mut messages), State::default(), "{damaged}");
        let message = messages.pop().unwrap();
        assert!(message.contains(&format!("line 2 is {damaged:?}")), "{message}");
    }
    fs::remove_dir_all(folder).unwrap();
}
