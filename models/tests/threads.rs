use jetgate_models::{
    answers::Answers,
    forms::{Forms, Memory, Which},
    watch::{Event, Watchers},
};
use loom::{
    model,
    model::Builder,
    sync::{Arc, Mutex, RwLock, mpsc},
    thread,
};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

const FIRST: Which = Which { kind: 0, is_better: false };

/// What a request does that wants a smaller form of a text: it makes the form, or waits for the one who does. Then it looks again.
fn visit(forms: &Forms, made: &AtomicUsize, mut gives_up: bool) {
    while forms.bytes(FIRST).is_empty() {
        let (says, hears) = mpsc::channel();
        match forms.begin(0, move || says.send(()).unwrap()) {
            Some(making) if gives_up => {
                gives_up = false;
                drop(making);
            }
            Some(making) => {
                made.fetch_add(1, Relaxed);
                making.finish(vec![1], Memory);
            }
            None => hears.recv().unwrap(),
        }
    }
}

/// Each of these visitors has a thread. Some give up the first time that they get the turn. Loom stops a thread at most three times where
/// it could go on: without a limit, three visitors take hours.
fn visitors(gives_up: &'static [bool]) {
    let mut some = Builder::new();
    some.preemption_bound = Some(3);
    some.check(move || {
        let (forms, made) = (Arc::new(Forms::default()), std::sync::Arc::new(AtomicUsize::new(0)));
        let visitors = gives_up.iter().map(|&gives_up| {
            let (forms, made) = (forms.clone(), made.clone());
            thread::spawn(move || visit(&forms, &made, gives_up))
        });
        visitors.collect::<Vec<_>>().into_iter().for_each(|visitor| visitor.join().unwrap());
        assert_eq!((forms.bytes(FIRST), forms.count(), made.load(Relaxed)), (&[1][..], 1, 1));
    });
}

/// Nobody waits forever, and the work is done once.
#[test]
fn a_smaller_form_is_made_once_and_reaches_everybody() {
    visitors(&[false; 3]);
}

/// The next one who waits gets the turn.
#[test]
fn a_form_that_was_given_up_is_made_by_the_next() {
    visitors(&[true, false]);
}

/// During an update the next server gets every page: with the first look at the store, or as news.
#[test]
fn a_page_that_comes_during_the_handover_is_not_missed() {
    model(|| {
        let (pages, watchers) = (Arc::new(RwLock::new(Vec::new())), Arc::new(Watchers::default()));
        let new = [1, 2].map(|page| {
            let (pages, watchers) = (pages.clone(), watchers.clone());
            thread::spawn(move || {
                pages.write().unwrap().push(page);
                watchers.tell(|| Event(page));
            })
        });
        let news = Arc::new(Mutex::new(Vec::new()));
        let heard = news.clone();
        watchers.add(Box::new(move |Event(page)| {
            heard.lock().unwrap().push(page);
            true
        }));
        let mut all = pages.read().unwrap().clone();
        new.into_iter().for_each(|new| new.join().unwrap());
        all.extend(&*news.lock().unwrap());
        assert!(all.contains(&1) && all.contains(&2), "{all:?}");
    });
}

/// A certificate authority that asks for a proof gets it, whatever other orders begin and end at the same time.
#[test]
fn the_proof_for_a_certificate_is_there_while_another_order_ends() {
    model(|| {
        let answers = Arc::new(Answers::default());
        answers.add("old");
        let other = answers.clone();
        let other = thread::spawn(move || other.take_out("old"));
        answers.add("new");
        assert_eq!(answers.token("new").as_deref(), Some("new.key"));
        other.join().unwrap();
        assert_eq!((answers.token("old"), answers.token("new").as_deref()), (None, Some("new.key")));
    });
}
