//! Fetching, waiting, renewing, making room and purging.
mod common;
use cache::Found;
use common::{Calls, MINUTE, NOW, Site, complete, kind};
use std::sync::Arc;

#[test]
fn many_wait_for_one() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    let (ticket, calls) = site.wait("/", NOW);
    let (dropped, forgotten) = site.wait("/", NOW);
    drop(dropped);
    assert!(fill.head(200, format!("ETag: \"a\"\r\nLast-Modified: x\r\n{MINUTE}").as_bytes(), NOW));
    assert!(fill.piece(b"hello "[..].into(), NOW) && fill.piece(b"world"[..].into(), NOW));
    assert_eq!(calls.count(), 0);
    let page = fill.commit(NOW).unwrap();
    assert_eq!((calls.count(), forgotten.count()), (1, 0));
    let Found::Fresh(same) = ticket.again(NOW) else { panic!() };
    assert!(Arc::ptr_eq(&page, &same));
    assert_eq!((page.status(), page.length(), page.pieces().concat()), (200, 11, b"hello world".to_vec()));
    assert_eq!((page.etag(), page.last_modified(), page.came()), (Some(&b"\"a\""[..]), Some(&b"x"[..]), NOW));
    let numbers = site.store.numbers();
    assert_eq!((numbers.hits, numbers.misses, numbers.stale, numbers.pages), (1, 1, 0, 1));
}

#[test]
fn one_takes_over_when_a_fetch_is_given_up() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    let ((first, one), (mut second, two)) = (site.wait("/", NOW), site.wait("/", NOW));
    fill.head(200, MINUTE.as_bytes(), NOW);
    fill.piece(b"half"[..].into(), NOW);
    drop(fill);
    assert_eq!((one.count(), two.count(), site.store.numbers().pages), (1, 1, 0));
    let late = Calls::default();
    second.on_news(late.hook());
    assert_eq!(late.count(), 1, "it is over already");
    let first = first.again(NOW);
    assert_eq!((kind(&first), kind(&second.again(NOW))), ("fetch", "wait"));
    // An error is no reason to go all at once either.
    let (ticket, _) = site.wait("/", NOW);
    let Found::Fetch(fill) = first else { panic!() };
    assert!(complete(fill, 500, "", b"", NOW).is_none());
    let next = ticket.again(NOW);
    assert_eq!((kind(&next), kind(&site.ask("/", "", NOW))), ("fetch", "wait"));
}

#[test]
fn nobody_waits_for_a_page_that_is_not_kept() {
    let site = Site::new(1 << 20, |_| ());
    let mut fill = site.fetch("/", "", NOW);
    let ((one, calls), (two, _)) = (site.wait("/", NOW), site.wait("/", NOW));
    assert!(!fill.head(200, b"Cache-Control: private\r\n", NOW));
    assert_eq!(calls.count(), 1);
    let found = [one.again(NOW), two.again(NOW), site.ask("/", "", NOW)];
    assert_eq!(found.each_ref().map(kind), ["fetch"; 3]);
    // One of them can be kept after all, and then all is as usual.
    let [Found::Fetch(fill), ..] = found else { panic!() };
    assert!(complete(fill, 200, MINUTE, b"", NOW).is_some());
    assert_eq!(kind(&site.ask("/", "", NOW)), "fresh");
    let fill = site.fetch("/other", "", NOW);
    let (ticket, _) = site.wait("/other", NOW);
    fill.refuse();
    assert_eq!((kind(&ticket.again(NOW)), kind(&site.ask("/other", "", NOW))), ("fetch", "fetch"));
}

#[test]
fn a_fetch_that_takes_too_long_is_overtaken() {
    let site = Site::new(1 << 20, |_| ());
    let mut slow = site.fetch("/", "", NOW);
    slow.head(200, MINUTE.as_bytes(), NOW);
    let (_ticket, calls) = site.wait("/", NOW + 4999);
    let quick = site.fetch("/", "", NOW + 5000);
    assert!(complete(quick, 200, MINUTE, b"new", NOW + 5002).is_some());
    assert_eq!(calls.count(), 1);
    assert!(!slow.piece(b"old"[..].into(), NOW + 5003) && slow.commit(NOW + 5003).is_none());
    let Found::Fresh(page) = site.ask("/", "", NOW + 5004) else { panic!() };
    assert_eq!(page.pieces().concat(), b"new");
    let alone = Site::new(1 << 20, |settings| settings.together = None);
    let found = [alone.ask("/", "", NOW), alone.ask("/", "", NOW)];
    assert_eq!(found.each_ref().map(kind), ["fetch"; 2]);
}

#[test]
fn a_renewed_page_keeps_its_body() {
    let site = Site::new(1 << 20, |_| ());
    let old = site.put("/", "", &format!("ETag: \"a\"\r\nX: 1\r\n{MINUTE}"), b"body", NOW).unwrap();
    let later = NOW + 60_000;
    let new = site.fetch("/", "", later).refresh(b"x: 2\r\nCache-Control: max-age=5\r\nContent-Length: 0\r\n", later).unwrap();
    assert_eq!(new.head(), b"ETag: \"a\"\r\nx: 2\r\nCache-Control: max-age=5\r\nContent-Length: 4\r\n");
    assert!(Arc::ptr_eq(&old.pieces()[0], &new.pieces()[0]));
    drop(old);
    assert_eq!((kind(&site.ask("/", "", later + 4999)), kind(&site.ask("/", "", later + 5000))), ("fresh", "renew, usable"));
    // What only we were told still counts, and is not shown to visitors.
    let page = site.put("/accel", "", "X-Accel-Expires: 7\r\nCache-Control: private\r\n", b"", NOW).unwrap();
    assert_eq!(page.head(), b"Cache-Control: private\r\nContent-Length: 0\r\n");
    let page = site.fetch("/accel", "", later).refresh(b"", later).unwrap();
    assert_eq!((page.fresh_for(), page.came()), (7000, later));
    drop(new);
    // Now it is private: the visitor gets it, the store does not.
    let bytes = site.store.numbers().bytes;
    assert!(site.fetch("/", "", later + 5000).refresh(b"Cache-Control: private\r\n", later + 5000).is_some());
    assert_eq!(kind(&site.ask("/", "", later + 5000)), "fetch");
    assert!(site.store.numbers().bytes < bytes);
    assert!(site.fetch("/none", "", NOW).refresh(b"", NOW).is_none());
}

#[test]
fn an_old_page_goes_when_the_new_one_is_private_but_not_after_an_error() {
    let site = Site::new(1 << 20, |_| ());
    site.put("/", "", MINUTE, b"", NOW).unwrap();
    assert!(!site.fetch("/", "", NOW + 60_000).head(503, b"", NOW + 60_000));
    assert_eq!(site.store.numbers().pages, 1);
    assert!(!site.fetch("/", "", NOW + 60_000).head(200, b"Cache-Control: private\r\n", NOW + 60_000));
    assert_eq!(site.store.numbers().pages, 0);
}

#[test]
fn a_page_is_kept_once_enough_have_asked() {
    let site = Site::new(1 << 20, |settings| settings.uses = 3);
    assert!(site.put("/", "", MINUTE, b"", NOW).is_none() && site.put("/", "", MINUTE, b"", NOW).is_none());
    assert!(site.put("/other", "", MINUTE, b"", NOW).is_none());
    assert!(site.put("/", "", MINUTE, b"", NOW).is_some());
}

#[test]
fn the_page_not_asked_for_longest_goes_first() {
    let site = Site::new(1 << 20, |_| ());
    let page = vec![b'x'; 100_000];
    for number in 0..10 {
        site.put(&number.to_string(), "", MINUTE, &page, NOW + number).unwrap();
    }
    for (time, number) in [5, 1, 2, 3, 4, 0, 6, 7, 8, 9].into_iter().enumerate() {
        assert_eq!(kind(&site.ask(&number.to_string(), "", NOW + 100 + time as u64)), "fresh");
    }
    site.put("new", "", MINUTE, &page, NOW + 200).unwrap();
    let there: Vec<u64> = (0..10).filter(|number| kind(&site.ask(&number.to_string(), "", NOW + 300)) == "fresh").collect();
    assert_eq!(there, [0, 1, 2, 3, 4, 6, 7, 8, 9]);
    assert!(site.store.numbers().bytes <= 1 << 20);
}

#[test]
fn a_robot_that_reads_everything_does_not_push_out_the_regulars() {
    let site = Site::new(1 << 20, |settings| settings.times = vec![(vec![], std::time::Duration::from_secs(999))]);
    let page = vec![b'x'; 10_000];
    let read_all = |from: u64| (from..from + 1000).for_each(|number| _ = site.put(&format!("/all/{number}"), "", "", &page, NOW + number));
    let popular: Vec<String> = (0..60).map(|number| format!("/popular/{number}")).collect();
    let there = || popular.iter().filter(|key| kind(&site.ask(key, "", NOW + 1)) == "fresh").count();
    popular.iter().for_each(|key| _ = site.put(key, "", "", &page, NOW));
    assert_eq!(there(), 60);
    read_all(10);
    assert_eq!(there(), 60);
    // A new page that is asked for again becomes a regular.
    site.put("/new", "", "", &page, NOW + 1010).unwrap();
    assert_eq!(kind(&site.ask("/new", "", NOW + 1011)), "fresh");
    read_all(2000);
    assert_eq!((kind(&site.ask("/new", "", NOW + 3001)), there()), ("fresh", 60));
}

#[test]
fn what_is_too_large_or_has_no_room_does_no_harm() {
    let site = Site::new(1 << 20, |_| ());
    let empty = site.store.numbers().bytes;
    let mut fill = site.fetch("/", "", NOW);
    let (ticket, calls) = site.wait("/", NOW);
    assert!(fill.head(200, MINUTE.as_bytes(), NOW));
    let fitting = (0..100).take_while(|_| fill.piece(vec![0; 10_000].into(), NOW)).count();
    assert_eq!((fitting, calls.count(), site.store.numbers().bytes), (12, 1, empty));
    assert_eq!(kind(&ticket.again(NOW)), "fetch");
    assert!(!site.fetch("/said", "", NOW).head(200, format!("Content-Length: 999999\r\n{MINUTE}").as_bytes(), NOW));
    // Pages that are being sent stay, for their memory is in use.
    let sent: Vec<_> = (0..20).map_while(|number| site.put(&format!("/{number}"), "", MINUTE, &[0; 100_000], NOW)).collect();
    assert_eq!((sent.len(), site.store.numbers().pages), (10, 10));
    drop(sent);
    assert!(site.put("/late", "", MINUTE, &[0; 100_000], NOW).is_some());
}

#[test]
fn pages_nobody_asks_for_go() {
    let (site, hour) = (Site::new(1 << 24, |_| ()), 3_600_000);
    let empty = site.store.numbers().bytes;
    let answer = "Cache-Control: max-age=99999\r\n";
    for number in 0..500 {
        site.put(&number.to_string(), "", answer, b"", NOW).unwrap();
    }
    assert_eq!(kind(&site.ask("7", "", NOW + 1000)), "fresh");
    site.store.sweep(NOW + hour);
    assert_eq!(site.store.numbers().pages, 500);
    assert_eq!(kind(&site.ask("8", "", NOW + hour + 1)), "fetch");
    site.store.sweep(NOW + hour + 1);
    assert_eq!(site.store.numbers().pages, 1);
    site.store.sweep(NOW + hour + 1001);
    assert_eq!(site.store.numbers().bytes, empty);
}

#[test]
fn purges_reach_pages_and_answers_on_their_way() {
    let site = Site::new(1 << 24, |_| ());
    let keys = ["/a/1", "/a/2", "/b/1"];
    keys.iter().for_each(|key| _ = site.put(key, "", MINUTE, b"", NOW));
    assert_eq!((site.store.purge(b"/a/1"), site.store.purge(b"/a/1")), (1, 0));
    let (one, two) = (site.fetch("/a/1", "", NOW), site.fetch("/c", "", NOW));
    let (ticket, calls) = site.wait("/a/1", NOW);
    assert_eq!((site.store.purge_beginning(b"/a/"), calls.count()), (1, 1));
    let next = ticket.again(NOW);
    assert_eq!(kind(&next), "fetch");
    assert!(complete(one, 200, MINUTE, b"from before", NOW).is_none());
    assert!(complete(two, 200, MINUTE, b"", NOW).is_some());
    assert_eq!((site.store.purge_all(), site.store.numbers().pages), (2, 0));
    let Found::Fetch(fill) = next else { panic!() };
    assert!(complete(fill, 200, MINUTE, b"", NOW).is_none(), "the last purge was after this fetch began");
}

#[test]
fn a_request_can_pass_the_store_and_still_fill_it() {
    let site = Site::new(1 << 20, |_| ());
    site.put("/", "", MINUTE, b"old", NOW).unwrap();
    let ask = cache::Ask { method: "GET", key: b"/", head: b""[..].into(), settings: &site.settings };
    assert!(complete(site.store.pass(&ask, NOW), 200, MINUTE, b"new", NOW).is_some());
    let Found::Fresh(page) = site.ask("/", "", NOW) else { panic!() };
    assert_eq!(page.pieces().concat(), b"new");
}

#[test]
fn a_broken_hook_does_not_leave_the_others_asleep() {
    let site = Site::new(1 << 20, |_| ());
    let fill = site.fetch("/", "", NOW);
    let Found::Wait(mut broken) = site.ask("/", "", NOW) else { panic!() };
    broken.on_news(|| std::panic::resume_unwind(Box::new("broken")));
    let (_ticket, calls) = site.wait("/", NOW);
    drop(fill);
    assert_eq!(calls.count(), 1);
}

#[test]
fn a_store_changes_its_size() {
    let site = Site::new(1 << 20, |_| ());
    let body = vec![7; 20_000];
    let fill = |number: usize| complete(site.fetch(&format!("/{number}"), "", NOW), 200, MINUTE, &body, NOW).is_some();
    assert!((0..30).all(fill));
    let before = site.store.numbers();
    assert_eq!(before.pages, 30);
    site.store.resize(300_000, std::time::Duration::from_secs(3600), NOW);
    let after = site.store.numbers();
    assert!(after.bytes <= 300_000 && (5..30).contains(&after.pages), "{} pages in {} bytes", after.pages, after.bytes);
    // It takes new ones, but none that is too large for it now.
    assert!(fill(100) && site.store.numbers().bytes <= 300_000);
    assert!(complete(site.fetch("/large", "", NOW), 200, MINUTE, &[7; 60_000], NOW).is_none());
    site.store.resize(1 << 20, std::time::Duration::from_secs(3600), NOW);
    assert!((200..230).all(fill) && site.store.numbers().bytes > 600_000);
    assert!(site.store.suits(4 << 20) && !site.store.suits(1 << 30));
}

#[test]
fn a_page_counts_for_as_long_as_a_visitor_holds_pieces_of_it() {
    let limit = 8 << 20;
    let site = Site::new(limit, |_| ());
    let mut held = Vec::new();
    for number in 0..40 {
        let now = NOW + number;
        let mut fill = site.fetch(&format!("https://example.com/long?{number}"), "", now);
        let is_kept = fill.head(200, MINUTE.as_bytes(), now) && (0..3).all(|_| fill.piece(vec![b'x'; 256 << 10].into(), now));
        let room = fill.room();
        // Without room this visitor gets the page too, only nobody keeps it.
        if is_kept && fill.commit(now).is_some() {
            held.push(room.unwrap());
        }
    }
    assert!((5..=10).contains(&held.len()), "{}", held.len());
    assert!(site.store.numbers().bytes <= limit);
    let after = NOW + 100;
    assert!(site.put("https://example.com/other", "", MINUTE, &[b'x'; 768 << 10], after).is_none());
    drop(held);
    assert!(site.put("https://example.com/other", "", MINUTE, &[b'x'; 768 << 10], after).is_some());
}
