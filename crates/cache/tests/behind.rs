//! A place behind the store keeps what does not fit into memory.
mod common;

use cache::{Arrived, Behind, Fill, Found, Index, Label, PageId, Stale, Store, Stored};
use common::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

/// Stands for a disk. What has come is written when somebody says so.
#[derive(Default)]
struct Place {
    index: RwLock<Index<usize>>,
    records: RwLock<Vec<Vec<u8>>>,
    waiting: Mutex<Vec<PageId>>,
}

impl Behind for Place {
    fn has(&self, key: &[u8], head: &[u8]) -> bool {
        self.index.read().unwrap().find(key, head).is_some()
    }

    fn came(&self, page: PageId, label: &Label) {
        self.index.write().unwrap().make_way(label);
        self.waiting.lock().unwrap().push(page);
    }

    fn outdated(&self, key: &[u8], head: &[u8], until: u64) {
        self.index.write().unwrap().forget(key, head, until);
    }

    fn went(&self, key: &[u8], is_beginning: bool) -> usize {
        self.index.write().unwrap().remove(key, is_beginning)
    }

    fn went_counted(&self, key: &[u8], is_beginning: bool, memory: &cache::Removed) -> usize {
        self.index.write().unwrap().remove_counted(key, is_beginning, memory).1
    }
}

impl Place {
    fn behind(store: &Store) -> Arc<Self> {
        let place = Arc::<Self>::default();
        let weak: Weak<Self> = Arc::downgrade(&place);
        store.put_behind(weak);
        place
    }

    fn write(&self, store: &Store) {
        for id in self.waiting.lock().unwrap().drain(..) {
            let Some(page) = store.leaving(id) else { continue };
            let label = Label::of(&page).write();
            let (start, pieces) = page.plain();
            let mut records = self.records.write().unwrap();
            records.push([start, pieces.concat()].concat());
            self.index.write().unwrap().put(&Label::read(&label).unwrap(), records.len() - 1);
        }
    }

    fn read(&self, key: &str, head: &str) -> Option<Arrived> {
        let place = self.index.read().unwrap().find(key.as_bytes(), head.as_bytes())?;
        Arrived::read(&mut &self.records.read().unwrap()[place][..], u64::MAX).unwrap()
    }
}

fn whole(page: &Stored) -> Vec<u8> {
    page.pieces().concat()
}

fn behind(found: Found) -> Fill {
    let Found::Behind(fill) = found else { panic!("{}", kind(&found)) };
    fill
}

/// What the application would say now about each page, and what a visitor may get at most.
struct Truth {
    body: Vec<u8>,
    came: u64,
    fresh: u64,
}

#[test]
fn nobody_asks_the_application_for_a_page_that_lies_behind() {
    let mut dice = Dice(0x0dd5_eed5);
    let (mut fetched, mut found_behind, mut renewed) = (0, 0, 0);
    for round in 0..20 {
        // Room for a few of the 180 pages.
        let site = Site::with(Store::with_page_limit(600_000, Duration::from_secs(3600), 200_000), |_| {});
        let place = Place::behind(&site.store);
        let mut truth: HashMap<(String, usize), Truth> = HashMap::new();
        let languages = ["Accept-Language: id\r\n", "Accept-Language: en\r\n", ""];
        let mut now = NOW;
        for step in 0..1500u64 {
            now += dice.roll(400);
            let (number, language) = (dice.roll(60), dice.roll(3) as usize);
            // Every third page has the same form for everybody.
            let key = format!("https://example.org/{}/{number}", number % 4);
            let language = if number % 3 == 0 { 2 } else { language };
            let varies = if number % 3 == 0 { "" } else { "Vary: Accept-Language\r\n" };
            match dice.roll(40) {
                0 => {
                    let is_there = truth.keys().any(|(own, _)| *own == key);
                    assert_eq!(site.store.purge(key.as_bytes()) > 0, is_there, "{key}");
                    truth.retain(|(own, _), _| *own != key);
                    continue;
                }
                1 => {
                    let beginning = &key[..key.len() - 1];
                    site.store.purge_beginning(beginning.as_bytes());
                    truth.retain(|(own, _), _| !own.starts_with(beginning));
                    continue;
                }
                _ => {}
            }
            let about = (key.clone(), language);
            let mut found = site.ask(&key, languages[language], now);
            if let Found::Behind(fill) = found {
                found_behind += 1;
                found = fill.arrive(place.read(&key, languages[language]), now);
                assert!(!matches!(found, Found::Fetch(_) | Found::Behind(_)));
            }
            let known = truth.get(&about);
            match found {
                Found::Fresh(page) => {
                    let known = known.unwrap();
                    let ages = (now - page.came(), now - known.came, known.fresh);
                    assert!(whole(&page) == known.body && ages.0 == ages.1 && ages.1 < ages.2, "{key} {ages:?} {step}");
                }
                Found::Renew { old, fill, .. } => {
                    let known = known.unwrap();
                    let ages = (now - old.came(), now - known.came, known.fresh);
                    assert!(whole(&old) == known.body && ages.0 == ages.1 && ages.1 >= ages.2, "{key} {ages:?} {step}");
                    renewed += 1;
                    match dice.roll(4) {
                        0 => {
                            let page = fill.refresh(b"", now).unwrap();
                            assert_eq!(whole(&page), known.body);
                            truth.get_mut(&about).unwrap().came = now;
                        }
                        1 => {
                            let body = vec![step as u8; 1 + dice.roll(40_000) as usize];
                            complete(fill, 200, &format!("Cache-Control: max-age=60\r\n{varies}"), &body, now).unwrap();
                            truth.insert(about, Truth { body, came: now, fresh: 60_000 });
                        }
                        2 => {
                            assert!(complete(fill, 200, "Cache-Control: no-store\r\n", b"only for one", now).is_none());
                            truth.remove(&about);
                        }
                        // The application is away, and the old page stays.
                        _ => drop(fill),
                    }
                }
                Found::Fetch(fill) => {
                    assert!(known.is_none(), "{key} {language}");
                    fetched += 1;
                    let (body, age) = (vec![step as u8; 1 + dice.roll(40_000) as usize], 1 + dice.roll(200));
                    complete(fill, 200, &format!("Cache-Control: max-age={age}\r\n{varies}"), &body, now).unwrap();
                    truth.insert(about, Truth { body, came: now, fresh: age * 1000 });
                }
                other => panic!("{}", kind(&other)),
            }
            place.write(&site.store);
            assert!(site.store.numbers().bytes <= 600_000);
        }
        assert_eq!(place.index.read().unwrap().pages(), truth.len(), "{round}");
    }
    assert!(fetched > 1000 && found_behind > 5000 && renewed > 1000, "{fetched} {found_behind} {renewed}");
}

/// A site with one page that lies only behind the store.
fn with_one_page(settings: impl FnOnce(&mut cache::Settings), answer: &str) -> (Site, Arc<Place>) {
    with_body(settings, answer, b"page")
}

const LIMIT: u64 = 16 << 20;

fn with_body(settings: impl FnOnce(&mut cache::Settings), answer: &str, body: &[u8]) -> (Site, Arc<Place>) {
    let site = Site::new(LIMIT, settings);
    let place = Place::behind(&site.store);
    for _ in 0..site.settings.uses {
        if let Found::Fetch(fill) = site.ask("/a", "", NOW) {
            complete(fill, 200, answer, body, NOW);
        }
    }
    place.write(&site.store);
    // It goes out of the memory after an hour, and nobody says that it is gone for good.
    site.store.sweep(NOW + 3_700_000);
    assert_eq!((site.store.numbers().pages, place.index.read().unwrap().pages()), (0, 1));
    (site, place)
}

const LONG: &str = "Cache-Control: max-age=90000\r\n";
const LATER: u64 = NOW + 3_700_000;

#[test]
fn a_purge_counts_each_form_once_across_both_places() {
    let (site, place) = with_one_page(|_| {}, LONG);
    // /a only on disk, /b in both places, /c only in memory.
    site.put("/b", "", LONG, b"both", LATER).unwrap();
    place.write(&site.store);
    site.put("/c", "", LONG, b"memory", LATER).unwrap();
    assert_eq!(site.store.purge_beginning(b"/"), 3);
    assert_eq!(site.store.purge_all(), 0);

    let varies = format!("{LONG}Vary: Accept-Language\r\n");
    site.put("/d", "Accept-Language: nl\r\n", &varies, b"een", LATER).unwrap();
    place.write(&site.store);
    site.store.sweep(LATER + 3_700_000);
    site.put("/d", "Accept-Language: it\r\n", &varies, b"uno", LATER + 3_700_000).unwrap();
    assert_eq!(site.store.purge(b"/d"), 2);
    assert_eq!(place.index.read().unwrap().pages(), 0);
}

#[test]
fn one_looks_behind_and_the_others_wait() {
    let (site, place) = with_one_page(|_| {}, LONG);
    let fill = behind(site.ask("/a", "", LATER));
    let Found::Wait(mut ticket) = site.ask("/a", "", LATER) else { panic!() };
    let calls = Calls::default();
    ticket.on_news(calls.hook());
    let Found::Fresh(page) = fill.arrive(place.read("/a", ""), LATER) else { panic!() };
    assert_eq!((whole(&page), page.age(LATER), calls.count()), (b"page".to_vec(), 3700, 1));
    let Found::Fresh(page) = ticket.again(LATER) else { panic!() };
    assert_eq!(whole(&page), b"page");
    // It is in memory now, and the same as behind.
    assert_eq!(kind(&site.ask("/a", "", LATER)), "fresh");
    let id = place.waiting.lock().unwrap().pop().unwrap();
    let page = site.store.leaving(id).unwrap();
    assert!(place.index.read().unwrap().place(&Label::of(&page)).is_some());
    let numbers = site.store.numbers();
    assert_eq!((numbers.hits, numbers.misses), (3, 1));
}

#[test]
fn what_was_taken_out_in_the_meantime_does_not_come_back() {
    let (site, place) = with_one_page(|_| {}, LONG);
    let fill = behind(site.ask("/a", "", LATER));
    let page = place.read("/a", "");
    assert_eq!(site.store.purge(b"/a"), 1);
    assert_eq!(kind(&fill.arrive(page, LATER)), "fetch");
    assert_eq!((site.store.numbers().pages, kind(&site.ask("/a", "", LATER))), (0, "fetch"));
}

#[test]
fn what_is_wrong_or_missing_there_comes_from_the_application() {
    let (site, place) = with_one_page(|_| {}, LONG);
    // Nothing, and then the page of another address.
    let Found::Fetch(fill) = behind(site.ask("/a", "", LATER)).arrive(None, LATER) else { panic!() };
    complete(fill, 200, LONG, b"new", LATER).unwrap();
    let (key, head) = (b"/b", b"");
    place.index.write().unwrap().put(&Label::read(&other_label(key)).unwrap(), 0);
    assert!(place.has(key, head));
    let found = behind(site.ask("/b", "", LATER)).arrive(place.read("/b", ""), LATER);
    assert_eq!(kind(&found), "fetch");
}

/// The label of a page with this key and without other forms.
fn other_label(key: &[u8]) -> Vec<u8> {
    let mut out = NOW.to_le_bytes().to_vec();
    for text in [key, b"", b""] {
        out.extend((text.len() as u64).to_le_bytes());
        out.extend(text);
    }
    out
}

#[test]
fn an_old_page_from_there_is_asked_about_once() {
    let stale = |settings: &mut cache::Settings| settings.stale = vec![Stale::Updating, Stale::Failure];
    let (site, place) = with_one_page(stale, "Cache-Control: max-age=60\r\nETag: \"1\"\r\n");
    let Found::Renew { old, usable: true, fill } = behind(site.ask("/a", "", LATER)).arrive(place.read("/a", ""), LATER) else { panic!() };
    assert_eq!((old.etag(), whole(&old)), (Some(&b"\"1\""[..]), b"page".to_vec()));
    // The others get it while one asks.
    assert_eq!(kind(&site.ask("/a", "", LATER)), "stale");
    let page = fill.refresh(b"", LATER).unwrap();
    assert!(page.is_fresh(LATER) && whole(&page) == b"page");
    assert_eq!(kind(&site.ask("/a", "", LATER)), "fresh");
}

#[test]
fn whoever_wants_a_new_page_gets_no_old_one() {
    let (site, place) = with_one_page(|settings| settings.obey_visitor = true, LONG);
    let Found::Fetch(fill) = site.ask("/a", "Cache-Control: no-cache\r\n", LATER) else { panic!() };
    complete(fill, 200, LONG, b"new", LATER).unwrap();
    // The old one does not come back, even if there was no time to write the new one.
    assert_eq!(place.index.read().unwrap().pages(), 0);
    site.store.sweep(LATER + 3_700_000);
    assert_eq!(kind(&site.ask("/a", "", LATER + 3_700_000)), "fetch");
}

#[test]
fn what_the_application_does_not_give_to_all_any_more_is_forgotten() {
    let (site, place) = with_one_page(|settings| settings.obey_visitor = true, LONG);
    let Found::Fetch(fill) = site.ask("/a", "Cache-Control: no-cache\r\n", LATER) else { panic!() };
    // An error says nothing about the page.
    assert!(complete(fill, 503, "", b"", LATER).is_none());
    assert_eq!(place.index.read().unwrap().pages(), 1);
    let Found::Fetch(fill) = site.ask("/a", "Cache-Control: no-cache\r\n", LATER) else { panic!() };
    assert!(complete(fill, 200, "Cache-Control: private\r\n", b"mine", LATER).is_none());
    assert_eq!((place.index.read().unwrap().pages(), kind(&site.ask("/a", "", LATER))), (0, "fetch"));
}

#[test]
fn a_page_that_lies_there_was_wanted_often_enough() {
    let (site, place) = with_one_page(|settings| settings.uses = 3, LONG);
    // The store has forgotten how often it was asked for.
    let found = behind(site.ask("/a", "", LATER + 9_000_000)).arrive(place.read("/a", ""), LATER + 9_000_000);
    assert_eq!(kind(&found), "fresh");
}

#[test]
fn a_page_without_room_is_only_for_one() {
    let (site, place) = with_one_page(|_| {}, LONG);
    let all = site.store.room(16 << 20, LATER).or_else(|| (1..).find_map(|n| site.store.room((16 << 20) - n * 4096, LATER)));
    let Found::Fresh(page) = behind(site.ask("/a", "", LATER)).arrive(place.read("/a", ""), LATER) else { panic!() };
    assert_eq!((whole(&page), site.store.numbers().pages), (b"page".to_vec(), 0));
    drop(all);
    assert_eq!(kind(&site.ask("/a", "", LATER)), "behind");
}

#[test]
fn a_304_without_room_serves_only_the_waiting_visitor() {
    let body = vec![b'x'; 64 * 1024];
    let (site, place) = with_body(|_| {}, MINUTE, &body);
    let (fill, _held) = renew_without_room(&site, &place);
    let page = fill.refresh(b"", LATER).unwrap();
    assert!(page.is_fresh(LATER) && whole(&page) == body);
    assert_eq!(site.store.numbers().pages, 0);
}

#[test]
fn an_identical_200_still_pays_for_the_body() {
    let body = vec![b'x'; 64 * 1024];
    let (site, place) = with_body(|_| {}, MINUTE, &body);
    let empty = site.store.numbers().bytes;
    let (fill, held) = renew_without_room(&site, &place);
    drop(held);
    complete(fill, 200, MINUTE, &body, LATER).unwrap();
    let numbers = site.store.numbers();
    assert_eq!(numbers.pages, 1);
    assert!(numbers.bytes >= empty + body.len() as u64);
}

fn renew_without_room(site: &Site, place: &Place) -> (Fill, cache::Room) {
    // The headers fit, but the body from disk can only be used for this request.
    let held = site.store.room(LIMIT - site.store.numbers().bytes - 4096, LATER).unwrap();
    let Found::Renew { fill, .. } = behind(site.ask("/a", "", LATER)).arrive(place.read("/a", ""), LATER) else { panic!() };
    assert_eq!(site.store.numbers().pages, 0);
    (fill, held)
}

#[test]
fn nobody_is_asked_who_has_gone() {
    let (site, place) = with_one_page(|_| {}, LONG);
    drop(place);
    assert_eq!(kind(&site.ask("/a", "", LATER)), "fetch");
}

#[test]
fn the_list_of_what_is_there_is_exact() {
    let mut dice = Dice(0x1157);
    let site = Site::new(64 << 20, |_| {});
    let label = |key: &str, language: &str, varies: bool, now: u64| {
        let varies = if varies { "Vary: Accept-Language\r\n" } else { "" };
        site.put(key, language, &format!("{LONG}{varies}"), b"x", now).unwrap();
        let (_, id) = *site.store.list().iter().max_by_key(|(used, _)| *used).unwrap();
        let page = site.store.leaving(id).unwrap();
        site.store.purge_all();
        Label::of(&page).write()
    };
    let languages = ["Accept-Language: id\r\n", "Accept-Language: en\r\n"];
    let (mut index, mut model) = (Index::<usize>::default(), HashMap::<String, HashMap<usize, (usize, u64)>>::new());
    for place in 0..4000 {
        let (number, language) = (dice.roll(50), dice.roll(2) as usize);
        let (key, varies, came) = (format!("/{}/{number}", number % 7), number % 2 == 0, NOW + dice.roll(1000));
        let form = if varies { language } else { 0 };
        match dice.roll(10) {
            0 => assert_eq!(index.remove(key.as_bytes(), false), model.remove(&key).map_or(0, |forms| forms.len())),
            1 => {
                let beginning = format!("/{}/", number % 7);
                let before: usize = model.values().map(HashMap::len).sum();
                model.retain(|key, _| !key.starts_with(&beginning));
                assert_eq!(index.remove(beginning.as_bytes(), true), before - model.values().map(HashMap::len).sum::<usize>());
            }
            2 => {
                model.values_mut().for_each(|forms| forms.retain(|_, (_, own)| *own > came));
                model.retain(|_, forms| !forms.is_empty());
                index.remove_until(b"", true, came);
            }
            3 => {
                let is_there = |place: usize| !place.is_multiple_of(5);
                model.values_mut().for_each(|forms| forms.retain(|_, (place, _)| is_there(*place)));
                model.retain(|_, forms| !forms.is_empty());
                let mut last = index.tidy(None, 7, is_there);
                while last.is_some() {
                    last = index.tidy(last.as_deref(), 7, is_there);
                }
            }
            4 => {
                let known = model.get_mut(&key).and_then(|forms| forms.get(&form).copied().filter(|(_, own)| *own <= came));
                assert_eq!(index.forget(key.as_bytes(), languages[language].as_bytes(), came), known.is_some());
                if known.is_some() {
                    model.get_mut(&key).unwrap().remove(&form);
                }
            }
            5 => {
                let known = model.get_mut(&key).and_then(|forms| forms.get(&form).copied().filter(|(_, own)| *own < came));
                let label = label(&key, languages[language], varies, came);
                assert_eq!(index.make_way(&Label::read(&label).unwrap()), known.is_some());
                if known.is_some() {
                    model.get_mut(&key).unwrap().remove(&form);
                }
            }
            _ => {
                index.put(&Label::read(&label(&key, languages[language], varies, came)).unwrap(), place);
                let old = model.entry(key).or_default().entry(form).or_insert((place, came));
                if old.1 <= came {
                    *old = (place, came);
                }
            }
        }
        assert_eq!(index.pages(), model.values().map(HashMap::len).sum::<usize>());
        for number in 0..50 {
            let key = format!("/{}/{number}", number % 7);
            for (language, head) in languages.iter().enumerate() {
                let form = if number % 2 == 0 { language } else { 0 };
                let wanted = model.get(&key).and_then(|forms| forms.get(&form)).map(|(place, _)| *place);
                assert_eq!(index.find(key.as_bytes(), head.as_bytes()), wanted, "{key} {language}");
            }
        }
    }
    index.remove(b"", true);
    assert_eq!((index.pages(), index.bytes()), (0, 0));
}

#[test]
fn damaged_labels_are_refused() {
    let label = other_label(b"/a");
    assert_eq!(Label::read(&label).unwrap().key, b"/a");
    for length in 0..label.len() {
        assert!(Label::read(&label[..length]).is_none(), "{length}");
    }
}
