//! Smaller forms of a page: made once, counted in the store, and gone with the page.
mod common;
use cache::{Forms, Found, Which};
use common::{Calls, MINUTE, NOW, Site, complete, kind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;

#[test]
fn a_form_is_made_once_and_the_others_wait_for_it() {
    let site = Site::new(4 << 20, |_| {});
    let page = site.put("/", "", MINUTE, &[b'a'; 10_000], NOW).unwrap();
    let (forms, calls) = (page.forms(), Calls::default());
    assert_eq!((forms.count(), forms.smallest(|_| true)), (0, None));
    let before = site.store.numbers().bytes;

    let making = forms.begin(1, calls.hook()).expect("nobody else makes it");
    assert!(forms.begin(1, calls.hook()).is_none());
    assert!(forms.begin(1, calls.hook()).is_none());
    assert!(forms.begin(0, calls.hook()).is_some(), "another kind has nothing to do with it");
    assert_eq!(calls.count(), 0);
    making.finish(vec![1; 3000], site.store.room(5000, NOW).unwrap());
    assert_eq!(calls.count(), 2, "those who wait learn that it is there");
    assert!(forms.begin(1, calls.hook()).is_none());
    assert_eq!(calls.count(), 3, "and whoever comes too late as well");

    let quick = Which { kind: 1, is_better: false };
    assert_eq!((forms.count(), forms.smallest(|_| true), forms.bytes(quick).len()), (1, Some(quick), 3000));
    assert_eq!(forms.smallest(|kind| kind != 1), None);
    assert!(forms.bytes(Which { kind: 2, is_better: true }).is_empty());

    assert!(forms.ask_for_better(1) && !forms.ask_for_better(1) && forms.ask_for_better(2));
    forms.add_better(1, vec![2; 2000], site.store.room(3000, NOW).unwrap());
    forms.add_better(2, vec![3; 2500], site.store.room(2500, NOW).unwrap());
    let better = Which { kind: 1, is_better: true };
    assert_eq!((forms.count(), forms.smallest(|_| true)), (3, Some(better)));
    assert_eq!(forms.smallest(|kind| kind == 2), Some(Which { kind: 2, is_better: true }));

    let taken = site.store.numbers().bytes - before;
    assert!((7500..=7500 + 3 * 512).contains(&taken), "{taken} bytes");
}

#[test]
fn whoever_gives_up_leaves_it_to_the_next_one() {
    let (forms, calls) = (Forms::default(), Calls::default());
    let making = forms.begin(0, calls.hook()).unwrap();
    assert!(forms.begin(0, calls.hook()).is_none());
    drop(making);
    assert_eq!((calls.count(), forms.count()), (1, 0));
    assert!(forms.begin(0, calls.hook()).is_some());
}

#[test]
fn a_renewed_page_keeps_its_forms() {
    let site = Site::new(4 << 20, |_| {});
    let page = site.put("/", "", "ETag: \"1\"\r\nCache-Control: max-age=1\r\n", b"text", NOW).unwrap();
    page.forms().begin(2, || {}).unwrap().finish(vec![7; 3], site.store.room(3, NOW).unwrap());
    let Found::Renew { fill, .. } = site.ask("/", "", NOW + 2000) else { panic!("it is old") };
    let new = fill.refresh(MINUTE.as_bytes(), NOW + 2000).unwrap();
    assert!(!Arc::ptr_eq(&page, &new));
    assert_eq!(new.forms().bytes(new.forms().smallest(|_| true).unwrap()), [7; 3]);
}

#[test]
fn their_memory_is_free_when_the_page_is_gone() {
    let site = Site::new(2 << 20, |_| {});
    let before = site.store.numbers().bytes;
    let page = site.put("/", "", MINUTE, &[b'a'; 20_000], NOW).unwrap();
    page.forms().begin(0, || {}).unwrap().finish(vec![0; 9000], site.store.room(9000, NOW).unwrap());
    site.store.purge(b"/");
    assert!(site.store.numbers().bytes > before + 29_000, "whoever sends it still needs it");
    drop(page);
    assert_eq!(site.store.numbers().bytes, before);
}

#[test]
fn many_threads_make_it_once() {
    let site = Site::new(4 << 20, |_| {});
    let page = site.put("/", "", MINUTE, b"text", NOW).unwrap();
    let made = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let thread = thread::current();
                while page.forms().smallest(|_| true).is_none() {
                    let thread = thread.clone();
                    match page.forms().begin(0, move || thread.unpark()) {
                        Some(making) => {
                            made.fetch_add(1, SeqCst);
                            making.finish(vec![1], site.store.room(1, NOW).unwrap());
                        }
                        None => thread::park(),
                    }
                }
            });
        }
    });
    assert_eq!(made.load(SeqCst), 1);
}

#[test]
fn a_page_that_nobody_was_told_about_codings_for_is_one_for_all() {
    let vary = "Vary: Accept-Encoding, Accept-Language\r\nCache-Control: max-age=60\r\n";
    let site = Site::new(4 << 20, |settings| settings.one_coding = true);
    let page = site.put("/", "Accept-Encoding: gzip\r\nAccept-Language: id\r\n", vary, b"text", NOW).unwrap();
    assert_eq!(page.vary(), Some(&b"accept-language"[..]));
    assert!(page.head().windows(15).any(|line| line == b"Accept-Encoding"), "the visitors are told all the same");
    let how = |head: &str| kind(&site.ask("/", head, NOW));
    assert_eq!(how("Accept-Encoding: br\r\nAccept-Language: id\r\n"), "fresh");
    assert_eq!(how("Accept-Encoding: br\r\nAccept-Language: en\r\n"), "fetch");

    let site = Site::new(4 << 20, |settings| settings.one_coding = true);
    let fill = site.fetch("/", "Accept-Encoding: gzip\r\n", NOW);
    assert!(complete(fill, 200, "Vary: accept-encoding\r\nCache-Control: max-age=60\r\n", b"text", NOW).unwrap().vary().is_none());
}
