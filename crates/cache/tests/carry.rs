//! Pages that move from one store to another.
mod common;

use cache::{Arrived, FORMS, Found, News, Store, Stored, Which};
use common::*;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// All pages of a store as bytes, the one that was asked for last first.
fn packed(store: &Store) -> Vec<u8> {
    let mut list = store.list();
    list.sort_by_key(|(used, _)| std::cmp::Reverse(*used));
    let mut bytes = Vec::new();
    for (_, id) in list {
        store.leaving(id).unwrap().write(&mut bytes).unwrap();
    }
    bytes
}

/// Puts all of them into a store. Gives the numbers of those that were kept and those that were not.
fn unpack(mut bytes: &[u8], store: &Store, now: u64) -> [usize; 2] {
    let mut count = [0; 2];
    while !bytes.is_empty() {
        let is_kept = Arrived::read(&mut bytes, u64::MAX).unwrap().is_some_and(|page| store.admit(page, now));
        count[usize::from(!is_kept)] += 1;
    }
    count
}

fn whole(page: &Stored) -> Vec<u8> {
    page.pieces().concat()
}

/// All that a visitor can see of what a store says to a request.
fn seen(found: &Found, now: u64) -> String {
    let page = match found {
        Found::Fresh(page) | Found::Stale(page) | Found::Renew { old: page, .. } => page,
        _ => return kind(found).to_owned(),
    };
    let forms: Vec<_> = (0..6)
        .map(|n| page.forms().bytes(Which { kind: n / 2, is_better: n % 2 == 1 }))
        .map(|form| (form.len(), form.first().copied()))
        .collect();
    let head = String::from_utf8_lossy(page.head());
    let (status, age, body) = (page.status(), page.age(now), whole(page));
    let sum = body.iter().fold(body.len() as u64, |sum, byte| sum.wrapping_mul(31).wrapping_add((*byte).into()));
    format!("{} {status} {age} {head:?} {:?} {:?} {sum} {forms:?}", kind(found), page.etag(), page.last_modified())
}

#[test]
fn time_in_transit_still_counts_after_a_move() {
    for delay in [0, 900] {
        let (one, other) = (Site::new(1 << 20, |_| {}), Site::new(1 << 20, |_| {}));
        let lines = "Cache-Control: max-age=60\r\nAge: 20\r\n";
        complete(one.fetch("/", "", NOW), 200, lines, b"body", NOW + delay).unwrap();
        let now = NOW + 1000;
        assert_eq!(unpack(&packed(&one.store), &other.store, now), [1, 0]);
        let Found::Fresh(page) = other.ask("/", "", now) else { panic!() };
        assert_eq!(page.age(now), 21);
        assert!(!page.is_fresh(NOW + 40_000));
    }
}

#[test]
fn another_store_says_the_same_about_every_page() {
    let mut dice = Dice(0x5eed_1234_9876_4321);
    for _ in 0..60 {
        let (one, other) = (Site::new(64 << 20, |_| {}), Site::new(64 << 20, |_| {}));
        let languages = ["Accept-Language: id\r\n", "Accept-Language: en\r\n", ""];
        for _ in 0..200 {
            let (key, language) = (format!("https://example.org/{}", dice.roll(60)), languages[dice.roll(3) as usize]);
            let now = NOW + dice.roll(120_000);
            let mut answer = format!("Cache-Control: max-age={}\r\nETag: \"{}\"\r\n", dice.roll(200), dice.roll(9));
            for (sides, line) in [
                (2, "Vary: Accept-Language\r\n"),
                (3, "Age: 7\r\n"),
                (4, "Last-Modified: Fri, 15 Jan 2027 07:00:00 GMT\r\n"),
                (5, "X-Accel-Expires: 90\r\n"),
                (6, "Cache-Control: must-revalidate\r\n"),
                (3, "Cache-Control: stale-while-revalidate=30, stale-if-error=60\r\n"),
            ] {
                if dice.roll(sides) == 0 {
                    answer.push_str(line);
                }
            }
            let size = [0, 1, 700, 20_000, 300_000][dice.roll(5) as usize] + dice.roll(500);
            let body: Vec<u8> = (0..size).map(|at| (at * 7 + size) as u8).collect();
            let (Found::Fetch(fill) | Found::Renew { fill, .. }) = one.ask(&key, language, now) else { continue };
            let page = if dice.roll(4) == 0 { fill.refresh(answer.as_bytes(), now) } else { complete(fill, 200, &answer, &body, now) };
            if let Some(page) = page.filter(|page| dice.roll(2) == 0 && page.length() > 100) {
                let which = Which { kind: dice.roll(3) as usize, is_better: dice.roll(2) == 0 };
                let room = one.store.room(50 + FORMS, now).unwrap();
                page.forms().add(which, vec![dice.roll(250) as u8; 50], room);
            }
        }
        let now = NOW + 121_000;
        let pages = one.store.numbers().pages as usize;
        assert!(pages > 40, "{pages}");
        assert_eq!(unpack(&packed(&one.store), &other.store, now), [pages, 0]);
        assert_eq!(other.store.numbers().pages as usize, pages);
        for number in 0..60 {
            for language in languages {
                let key = format!("https://example.org/{number}");
                let [one, other] = [&one, &other].map(|site| seen(&site.ask(&key, language, now), now));
                assert_eq!(one, other, "{key} {language}");
            }
        }
    }
}

#[test]
fn the_newer_page_stays() {
    let (one, other) = (Site::new(1 << 20, |_| {}), Site::new(1 << 20, |_| {}));
    one.put("a", "", MINUTE, b"old", NOW).unwrap();
    one.put("b", "", MINUTE, b"new", NOW + 2).unwrap();
    other.put("a", "", MINUTE, b"new", NOW + 1).unwrap();
    other.put("b", "", MINUTE, b"old", NOW + 1).unwrap();
    // The forms of this page are told apart by something else by now.
    one.put("c", "", &format!("{MINUTE}Vary: Cookie\r\n"), b"old", NOW).unwrap();
    other.put("c", "", MINUTE, b"new", NOW).unwrap();
    assert_eq!(unpack(&packed(&one.store), &other.store, NOW + 3), [1, 2]);
    for key in ["a", "b", "c"] {
        let Found::Fresh(page) = other.ask(key, "", NOW + 3) else { panic!("{key}") };
        assert_eq!(whole(&page), b"new", "{key}");
    }
}

#[test]
fn a_page_that_nobody_wants_or_from_a_wrong_clock_is_left_out() {
    let one = Site::new(1 << 20, |_| {});
    one.put("a", "", "Cache-Control: max-age=999999\r\n", b"text", NOW).unwrap();
    let bytes = packed(&one.store);
    // Nobody has asked for it within the hour that this store waits.
    for (now, wanted) in [(NOW + 3_600_000, [1, 0]), (NOW + 3_600_001, [0, 1]), (NOW - 60_000, [1, 0]), (NOW - 60_001, [0, 1])] {
        assert_eq!(unpack(&bytes, &Site::new(1 << 20, |_| {}).store, now), wanted, "{now}");
    }
}

#[test]
fn a_smaller_store_takes_what_was_asked_for_last() {
    let (one, small) = (Site::new(16 << 20, |_| {}), Site::new(1 << 20, |_| {}));
    let body = vec![b'x'; 40_000];
    for number in 0..100_u64 {
        one.put(&number.to_string(), "", MINUTE, &body, NOW + number).unwrap();
    }
    one.put("large", "", MINUTE, &vec![b'x'; 1 << 20], NOW + 200).unwrap();
    let [kept, left_out] = unpack(&packed(&one.store), &small.store, NOW + 300);
    assert!((15..26).contains(&kept) && kept + left_out == 101, "{kept} {left_out}");
    assert!(small.store.numbers().bytes <= 1 << 20);
    for number in 0..100_usize {
        assert_eq!(matches!(small.ask(&number.to_string(), "", NOW + 300), Found::Fresh(_)), number >= 100 - kept, "{number}");
    }
}

/// Whoever reads wrong bytes gets an error or another page, but nothing breaks.
#[test]
fn wrong_bytes_break_nothing() {
    let one = Site::new(1 << 20, |_| {});
    let page = one.put("https://example.org/", "Accept: a\r\n", &format!("{MINUTE}Vary: Accept\r\n"), &[b'x'; 3000], NOW).unwrap();
    page.forms().add(Which { kind: 1, is_better: true }, vec![1; 200], one.store.room(200 + FORMS, NOW).unwrap());
    let good = packed(&one.store);
    let store = Site::new(1 << 20, |_| {}).store;
    for length in 0..good.len() {
        assert!(Arrived::read(&mut &good[..length], u64::MAX).is_err(), "{length}");
    }
    // Too large for the one who reads it, but the next one is found all the same.
    let two = [&good[..], &good[..]].concat();
    let mut rest = &two[..];
    assert!(Arrived::read(&mut rest, 2999).unwrap().is_none());
    assert!(Arrived::read(&mut rest, 3000).unwrap().is_some() && rest.is_empty());
    let (mut dice, start) = (Dice(0xbad_c0de), Instant::now());
    for _ in 0..20_000 {
        let mut bytes = good.clone();
        for _ in 0..=dice.roll(3) {
            let at = dice.roll(600) as usize;
            bytes[at] = dice.roll(256) as u8;
        }
        if let Ok(Some(page)) = Arrived::read(&mut &bytes[..], 1 << 20) {
            store.admit(page, NOW);
        }
    }
    assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
}

#[test]
fn whoever_watches_a_store_hears_of_every_change() {
    let site = Site::new(1 << 20, |_| {});
    site.put("a", "", MINUTE, b"before", NOW).unwrap();
    let (says, hears) = mpsc::channel();
    site.store.watch(move |news| says.send(news).is_ok());
    site.put("b", "", MINUTE, b"one", NOW).unwrap();
    site.store.purge(b"b");
    site.put("b", "", MINUTE, b"another", NOW).unwrap();
    assert_eq!(site.store.purge_beginning(b"a"), 1);
    // This one is the affair of whoever does it.
    assert_eq!(site.store.remove(b"b", false), 1);
    // Such an answer is not kept.
    assert!(site.put("c", "", "Cache-Control: no-store\r\n", b"", NOW).is_none());
    let news: Vec<_> = hears.try_iter().collect();
    let gone = |key: &str, is_beginning| News::Gone { key: key.as_bytes().into(), is_beginning };
    let (News::Page(first), News::Page(second)) = (&news[0], &news[2]) else { panic!("{news:?}") };
    assert_eq!((first, &news[1], &news[3], news.len()), (second, &gone("b", false), &gone("a", true), 4));
    assert!(site.store.leaving(*first).is_none());
    drop(hears);
    site.store.purge_all();
    site.put("d", "", MINUTE, b"", NOW).unwrap();
}

#[test]
fn a_page_that_has_left_frees_its_memory_here() {
    let site = Site::new(1 << 20, |_| {});
    let before = site.store.numbers().bytes;
    site.put("a", "", MINUTE, &[b'x'; 5000], NOW).unwrap();
    let [(_, id)] = site.store.list()[..] else { panic!() };
    let page = site.store.leaving(id).unwrap();
    assert!(page.bytes() > 5000);
    // It was fetched anew in the meantime, and this one has not left.
    let newer = Arc::new(site.put("b", "", MINUTE, b"b", NOW).unwrap());
    let fill = site.store.pass(&cache::Ask { method: "GET", key: b"a", head: b""[..].into(), settings: &site.settings }, NOW + 1);
    complete(fill, 200, MINUTE, b"newer", NOW + 1).unwrap();
    site.store.let_go(&page);
    assert_eq!(site.store.numbers().pages, 2);
    drop(page);
    let page = site.store.leaving(id).unwrap();
    site.store.let_go(&page);
    drop((page, newer));
    assert_eq!(site.store.remove(b"b", false), 1);
    assert_eq!(site.store.numbers().bytes, before);
}
