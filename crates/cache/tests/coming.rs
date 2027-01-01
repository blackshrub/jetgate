//! Pages that are sent while they come in, and those that a thread finds again without asking the store.
mod common;
use cache::{Ask, Coming, Found, Look, More, Near};
use common::{Calls, MINUTE, NOW, Site, complete, kind};
use std::sync::Arc;

fn text(coming: &Coming, number: usize) -> String {
    match coming.piece(number) {
        More::Piece(piece) => String::from_utf8_lossy(&piece).into_owned(),
        More::Later => "later".into(),
        More::End => "end".into(),
        More::Broken => "broken".into(),
    }
}

fn head(length: usize, more: &str) -> Vec<u8> {
    format!("Content-Length: {length}\r\n{MINUTE}{more}").into_bytes()
}

#[test]
fn those_who_wait_get_a_page_while_it_comes_in() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    let (ticket, calls) = site.wait("/", NOW);
    assert!(fill.head(200, &head(12, ""), NOW));
    assert!(ticket.coming(NOW).is_none() && calls.count() == 0, "there is nothing to send yet");
    assert!(fill.piece(b"one "[..].into(), NOW));
    assert_eq!(calls.count(), 1);
    let mut coming = ticket.coming(NOW).unwrap();
    assert_eq!((coming.status(), coming.length(), coming.age(NOW + 3000)), (200, 12, 3));
    assert!(coming.head().ends_with(b"Content-Length: 12\r\n"));
    let more = Calls::default();
    coming.on_more(1, more.hook());
    assert_eq!((text(&coming, 0), text(&coming, 1), more.count()), ("one ".into(), "later".into(), 0));
    assert!(fill.piece(b"two "[..].into(), NOW));
    assert_eq!((text(&coming, 1), text(&coming, 2), more.count()), ("two ".into(), "later".into(), 1));
    // One who comes later sees all of it.
    let (late, _) = site.wait("/", NOW);
    assert_eq!(text(&late.coming(NOW).unwrap(), 0), "one ");
    coming.on_more(2, more.hook());
    assert!(fill.piece(b"last"[..].into(), NOW));
    assert!(fill.commit(NOW).is_some());
    assert_eq!((text(&coming, 2), text(&coming, 3), more.count()), ("last".into(), "end".into(), 2));
    assert_eq!(kind(&ticket.again(NOW)), "fresh");
}

#[test]
fn a_page_that_breaks_off_is_no_whole_one() {
    let site = Site::new(1 << 20, |_| ());
    let (mut fill, ticket) = (site.fetch("/", "", NOW), site.wait("/", NOW).0);
    fill.head(200, &head(8, ""), NOW);
    fill.piece(b"half"[..].into(), NOW);
    let mut coming = ticket.coming(NOW).unwrap();
    drop(fill);
    assert_eq!((text(&coming, 0), text(&coming, 1)), ("half".into(), "broken".into()));
    let late = Calls::default();
    coming.on_more(1, late.hook());
    assert_eq!((late.count(), kind(&ticket.again(NOW))), (1, "fetch"));
    // More than was said is wrong too.
    let mut fill = site.fetch("/more", "", NOW);
    fill.head(200, &head(2, ""), NOW);
    let coming = fill.coming().unwrap();
    assert!(!fill.piece(b"three"[..].into(), NOW));
    assert_eq!(text(&coming, 0), "broken");
}

#[test]
fn fragmented_pages_finish_even_when_the_budget_fills_up() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    assert!(fill.head(200, &head(65_536, ""), NOW));
    let coming = fill.coming().unwrap();
    let reserved = site.store.numbers().bytes;
    let _rest = site.store.room((1 << 20) - reserved, NOW).unwrap();
    let byte: Arc<[u8]> = b"x"[..].into();
    for _ in 0..65_536 {
        assert!(fill.piece(Arc::default(), NOW));
        assert!(fill.piece(byte.clone(), NOW));
    }
    let kept = fill.commit(NOW).unwrap();
    assert_eq!(kept.pieces().concat(), vec![b'x'; 65_536]);
    assert_eq!(text(&coming, 0), "x");
    assert!(matches!(coming.piece(1), More::Piece(part) if part.len() == 65_535));
    assert!(matches!(coming.piece(2), More::End));
    assert!(site.store.numbers().bytes <= 1 << 20);
}

#[test]
fn a_short_commit_wakes_readers_waiting_for_the_rest() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    let (ticket, _) = site.wait("/", NOW);
    assert!(fill.head(200, &head(8, ""), NOW));
    assert!(fill.piece(b"half"[..].into(), NOW));
    let mut coming = ticket.coming(NOW).unwrap();
    let calls = Calls::default();
    coming.on_more(1, calls.hook());
    assert_eq!(calls.count(), 0);
    assert!(fill.commit(NOW).is_none());
    assert_eq!(calls.count(), 1);
    assert!(matches!(coming.piece(1), More::Broken));
    assert_eq!(kind(&ticket.again(NOW)), "fetch");
}

#[test]
fn a_purge_does_not_cut_off_those_who_send_a_page_already() {
    let site = Site::new(1 << 20, |_| ());
    let (mut fill, ticket) = (site.fetch("/", "", NOW), site.wait("/", NOW).0);
    fill.head(200, &head(8, ""), NOW);
    assert!(fill.piece(b"half"[..].into(), NOW));
    let coming = ticket.coming(NOW).unwrap();
    site.store.purge(b"/");
    assert!(fill.piece(Arc::default(), NOW));
    assert!(fill.piece(b"rest"[..].into(), NOW));
    assert!(fill.commit(NOW).is_none(), "it may be from before the purge");
    assert_eq!((text(&coming, 1), text(&coming, 2)), ("rest".into(), "end".into()));
    // Without them there is no reason to go on.
    let mut fill = site.fetch("/", "", NOW);
    fill.head(200, &head(8, ""), NOW);
    site.store.purge(b"/");
    assert!(!fill.piece(b"half"[..].into(), NOW));
}

#[test]
fn another_form_or_an_unknown_length_is_waited_for_or_fetched() {
    let site = Site::new(4 << 20, |_| ());
    let mut fill = site.fetch("/", "Accept-Language: de\r\n", NOW);
    let Found::Wait(german) = site.ask("/", "Accept-Language: de\r\n", NOW) else { panic!() };
    let Found::Wait(french) = site.ask("/", "Accept-Language: fr\r\n", NOW) else { panic!() };
    fill.head(200, &head(1, "Vary: Accept-Language\r\n"), NOW);
    assert!(fill.piece(b"x"[..].into(), NOW));
    assert!(german.coming(NOW).is_some() && french.coming(NOW).is_none());
    assert_eq!(kind(&french.again(NOW)), "fetch", "not one to wait for");
    let mut fill = site.fetch("/chunks", "", NOW);
    let (ticket, calls) = site.wait("/chunks", NOW);
    assert!(fill.head(200, MINUTE.as_bytes(), NOW) && fill.coming().is_none());
    assert_eq!((calls.count(), ticket.coming(NOW).is_none()), (0, true));
    // Many small pieces become a few large ones.
    (0..100).for_each(|_| assert!(fill.piece([b'x'; 3000][..].into(), NOW)));
    let page = fill.commit(NOW).unwrap();
    assert_eq!((page.pieces().len(), page.length(), calls.count()), (2, 300_000, 1));
}

#[test]
fn a_fill_knows_whether_it_is_worth_the_effort() {
    let site = Site::new(1 << 20, |_| ());
    let fill = site.fetch("/", "", NOW);
    assert!(fill.is_likely());
    assert!(complete(fill, 200, "Cache-Control: private\r\n", b"", NOW).is_none());
    let fill = site.fetch("/", "", NOW);
    assert!(!fill.is_likely());
    assert!(complete(fill, 200, MINUTE, b"", NOW).is_some());
    assert!(site.fetch("/", "", NOW + 61_000).is_likely());
    let twice = Site::new(1 << 20, |settings| settings.uses = 2);
    assert!(!twice.fetch("/", "", NOW).is_likely());
}

#[test]
fn a_hit_on_any_thread_keeps_the_page_in_use() {
    let store = cache::Store::new(1 << 20, std::time::Duration::from_millis(500));
    let site = Site::with(store, |_| ());
    let ask = Ask { method: "GET", key: b"/", head: b""[..].into(), settings: &site.settings };
    site.put("/", "", MINUTE, b"one", NOW).unwrap();
    let (one, two) = (Near::<()>::default(), Near::<()>::default());
    for near in [&one, &two] {
        assert!(matches!(near.find(&site.store, &ask, NOW), Look::Far(Found::Fresh(_))));
        assert!(matches!(near.find(&site.store, &ask, NOW), Look::Near(_)));
    }
    assert!(matches!(one.find(&site.store, &ask, NOW + 500), Look::Near(_)));
    let pages = site.store.list();
    assert!(matches!(pages.as_slice(), [(time, _)] if *time == NOW + 500));
    site.store.sweep(NOW + 501);
    assert_eq!(site.store.list(), pages);
    assert!(matches!(two.find(&site.store, &ask, NOW + 900), Look::Near(_)));
    assert_eq!(kind(&site.ask("/", "", NOW + 1400)), "fresh");
    assert!(matches!(one.find(&site.store, &ask, NOW + 1901), Look::Far(Found::Fetch(_))));
    site.store.sweep(NOW + 1901);
    assert!(site.store.list().is_empty());
    site.put("/", "", MINUTE, b"two", NOW + 2000).unwrap();
    let two = Near::<()>::default();
    assert!(matches!(two.find(&site.store, &ask, NOW + 2000), Look::Far(Found::Fresh(_))));
    assert!(matches!(two.find(&site.store, &ask, NOW + 2000), Look::Near(_)));
    assert!(matches!(two.find(&site.store, &ask, NOW + 2501), Look::Far(Found::Fetch(_))));
}

#[test]
fn a_thread_keeps_what_it_is_asked_for_again() {
    let site = Site::new(1 << 20, |_| ());
    let near = Near::<u8>::default();
    let find = |key: &str, head: &str, now: u64| {
        let ask = Ask { method: "GET", key: key.as_bytes(), head: head.as_bytes().into(), settings: &site.settings };
        match near.find(&site.store, &ask, now) {
            Look::Near(held) => ("near", Some(held.page.clone())),
            Look::Far(Found::Fresh(page)) => ("far", Some(page)),
            Look::Far(other) => (kind(&other), None),
        }
    };
    let page = site.put("/", "", MINUTE, b"one", NOW).unwrap();
    assert_eq!([find("/", "", NOW).0, find("/", "", NOW).0, find("/", "", NOW).0], ["far", "near", "near"]);
    assert_eq!(site.store.numbers().hits, 3);
    // A new page, a purge and the end of its time are seen at once.
    let pass = site.store.pass(&Ask { method: "GET", key: b"/", head: b""[..].into(), settings: &site.settings }, NOW);
    let new = complete(pass, 200, MINUTE, b"two", NOW).unwrap();
    let (how, found) = find("/", "", NOW);
    assert!(how == "near" && Arc::ptr_eq(&found.unwrap(), &new) && !Arc::ptr_eq(&page, &new));
    assert_eq!((find("/", "", NOW + 59_000).0, find("/", "", NOW + 60_000).0), ("near", "renew, usable"));
    site.store.purge(b"/");
    assert_eq!(find("/", "", NOW).0, "fetch");
    // The forms of a page stay side by side.
    let forms = ["Accept: a\r\n", "Accept: b\r\n"];
    let pages = forms.map(|form| site.put("/forms", form, &format!("Vary: Accept\r\n{MINUTE}"), form.as_bytes(), NOW).unwrap());
    assert_eq!(forms.map(|form| find("/forms", form, NOW).0), ["far", "near"], "the first look was for the same page");
    for _ in 0..3 {
        for (form, page) in forms.iter().zip(&pages) {
            let (how, found) = find("/forms", form, NOW);
            assert!(how == "near" && Arc::ptr_eq(&found.unwrap(), page));
        }
    }
    assert_eq!(find("/forms", "Accept: c\r\n", NOW).0, "fetch");
    // It lets go of what nobody wants any more, so that the store can have its room back.
    assert!(!near.tidy(NOW + 60_000));
    assert!(near.tidy(NOW + 62_000));
    assert_eq!(find("/forms", forms[0], NOW + 3000).0, "far");
}

#[test]
fn the_page_that_all_want_does_not_wait_for_room() {
    let site = Site::new(16 << 20, |_| ());
    let near = Near::<u8>::default();
    let is_near = |key: &str, now: u64| {
        let ask = Ask { method: "GET", key: key.as_bytes(), head: b""[..].into(), settings: &site.settings };
        matches!(near.find(&site.store, &ask, now), Look::Near(_))
    };
    let pages: Vec<_> = (0..2000).map(|number| format!("/{number}")).collect();
    pages.iter().for_each(|page| assert!(site.put(page, "", MINUTE, b"one", NOW).is_some()));
    // All of them, each time in another order.
    let round = |now: u64| (0..2000).filter(|at| is_near(&pages[at * (10 * (now - NOW) as usize + 1) % 2000], now)).count();
    // There are more pages than places. Nearly all that have one keep it, because all are asked for as often.
    let held: Vec<_> = (0..100).map(|time| round(NOW + time)).collect();
    assert!(held[50..].iter().all(|held| (950..=1024).contains(held)), "{held:?}");
    // Then many ask for one page.
    let homes: Vec<_> = (0..50).map(|number| format!("/home/{number}")).collect();
    for home in &homes {
        assert!(site.put(home, "", MINUTE, b"home", NOW).is_some());
        let far = (0..100).take_while(|time| !is_near(home, NOW + 100 + time / 10)).count();
        assert!(far <= 24, "{home}: {far}");
    }
}

#[test]
fn a_thread_keeps_values_with_their_own_vary_field() {
    let site = Site::new(1 << 20, |_| ());
    let near = Near::<()>::default();
    let find = |head: &[u8]| near.find(&site.store, &Ask { method: "GET", key: b"/", head: head.into(), settings: &site.settings }, NOW);
    let first = "Color: size\r\n";
    site.put("/", first, &format!("Vary: Color, Size\r\n{MINUTE}"), b"one", NOW).unwrap();
    assert!(matches!(find(first.as_bytes()), Look::Far(Found::Fresh(_))));
    assert!(matches!(find(first.as_bytes()), Look::Near(_)));
    assert!(matches!(find(b"Size: size\r\n"), Look::Far(Found::Fetch(_))));
}
