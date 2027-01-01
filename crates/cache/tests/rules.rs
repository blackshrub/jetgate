//! May an answer be kept, for how long, and when is an old one good enough.
mod common;
use cache::{Ask, Found, Settings, Stale};
use common::{MINUTE, NOW, Site, complete, kind};
use std::time::Duration;

/// Seconds the answer is fresh. None: not kept.
fn kept(request: &str, status: u16, answer: &str, change: impl FnOnce(&mut Settings)) -> Option<u64> {
    let site = Site::new(1 << 20, change);
    let stored = complete(site.fetch("/", request, NOW), status, answer, b"body", NOW);
    assert_eq!(site.store.numbers().pages, u64::from(stored.is_some()));
    stored.map(|page| page.fresh_for() / 1000)
}

#[test]
fn the_answer_says_how_long() {
    for (answer, expected) in [
        ("Cache-Control: max-age=60", Some(60)),
        ("cache-control: MAX-AGE=60 , S-MaxAge = 90", Some(90)),
        ("Cache-Control: max-age=\"60\"", Some(60)),
        ("Cache-Control: max-age=60\r\nExpires: 0", Some(60)),
        ("Cache-Control: max-age=60\r\nAge: 20", Some(40)),
        ("Cache-Control: max-age=60\r\nAge: 60", None),
        ("Cache-Control: max-age=60, stale-while-revalidate=10\r\nAge: 70", None),
        ("Expires: Fri, 15 Jan 2027 07:59:45 GMT\r\nDate: Fri, 15 Jan 2027 07:59:30 GMT", None),
        ("Cache-Control: max-age=99999999999999999999999999", Some(1 << 31)),
        ("Cache-Control: max-age=0", None),
        ("Cache-Control: max-age=soon", None),
        ("Cache-Control: max-age=0, stale-while-revalidate=9", Some(0)),
        ("Cache-Control: max-age=0, stale-if-error=9", Some(0)),
        ("Cache-Control: max-age=0, stale-if-error=9\r\nAge: 9", None),
        ("Cache-Control: private, max-age=60", None),
        ("Cache-Control: max-age=60\r\nCache-Control: No-Store", None),
        ("Cache-Control: no-cache=\"a, b\", max-age=60", None),
        ("Cache-Control: other=\"no-store, private\", max-age=60", Some(60)),
        ("Cache-Control: other=\"no, private, max-age=60", None),
        ("Cache-Control: public", None),
        ("Expires: Fri, 15 Jan 2027 08:01:00 GMT", Some(60)),
        ("Expires: Fri, 15 Jan 2027 08:01:00 GMT\r\nDate: Fri, 15 Jan 2027 08:00:30 GMT", Some(30)),
        ("Expires: Fri, 15 Jan 2027 07:59:00 GMT", None),
        ("Expires: 0", None),
        ("X-Accel-Expires: 5\r\nCache-Control: private, max-age=60\r\nAge: 9", Some(5)),
        ("X-Accel-Expires: 0\r\nCache-Control: max-age=60", None),
        ("X-Accel-Expires: @1800000007", Some(7)),
        ("X-Accel-Expires: @17\r\nCache-Control: max-age=60", None),
        ("X-Accel-Expires: often\r\nCache-Control: max-age=60", Some(60)),
        ("Set-Cookie: a=b\r\nCache-Control: max-age=60", None),
        ("Vary: *\r\nCache-Control: max-age=60", None),
        ("Vary: accept, *\r\nCache-Control: max-age=60", None),
        ("Cache-Control: max-age=60\r\n private", None),
        ("Cache-Control: max-age=60\r\nX: a\rb", None),
        ("Content-Length: 5\r\nCache-Control: max-age=60", None),
        ("Content-Length: 4\r\nCache-Control: max-age=60", Some(60)),
        ("", None),
    ] {
        assert_eq!(kept("", 200, &format!("{answer}\r\n"), |_| ()), expected, "{answer}");
    }
}

#[test]
fn age_counts_once_and_a_validation_starts_a_new_clock() {
    let site = Site::new(1 << 20, |settings| settings.stale.clear());
    let lines = "Date: Fri, 15 Jan 2027 07:59:30 GMT\r\nCache-Control: max-age=60\r\nAge: 20\r\n";
    let page = site.put("/", "", lines, b"body", NOW).unwrap();
    assert_eq!(page.fresh_for(), 30_000);
    assert_eq!(page.age(NOW + 1000), 31);
    let now = NOW + 30_000;
    let page = site.fetch("/", "", now).refresh(b"", now).unwrap();
    assert_eq!(page.fresh_for(), 60_000);
    assert_eq!(page.age(now), 0);

    let fill = site.fetch("/slow", "", NOW);
    let lines = "Cache-Control: max-age=60\r\nAge: 20\r\n";
    let page = complete(fill, 200, lines, b"body", NOW + 2000).unwrap();
    assert_eq!(page.fresh_for(), 38_000);
    assert_eq!(page.age(NOW + 3000), 23);
}

#[test]
fn fractions_of_a_second_count_up_to_the_end_of_freshness() {
    let now = NOW + 20_900;
    let expires = "Expires: Fri, 15 Jan 2027 08:01:00 GMT\r\n";
    let dated = format!("Date: Fri, 15 Jan 2027 08:00:00 GMT\r\nAge: 20\r\n{expires}");
    let allowed = "Cache-Control: max-age=60\r\nAge: 20\r\n";
    for (sent, lines, left, age) in
        [(now, dated.as_str(), 39_100, 60), (now, expires, 39_100, 39), (NOW + 20_000, allowed, 39_100, 60), (now, allowed, 40_000, 59)]
    {
        let site = Site::new(1 << 20, |_| {});
        let page = complete(site.fetch("/", "", sent), 200, lines, b"body", now).unwrap();
        assert_eq!(page.fresh_for(), left, "{lines}");
        assert!(page.is_fresh(now + left - 1));
        assert!(!page.is_fresh(now + left));
        assert_eq!(page.age(NOW + 60_000), age);
    }
}

#[test]
fn a_fraction_counts_against_the_remaining_stale_time() {
    let site = Site::new(1 << 20, |settings| settings.stale.clear());
    let lines = "Cache-Control: max-age=60, stale-while-revalidate=10\r\nAge: 65\r\n";
    complete(site.fetch("/", "", NOW), 200, lines, b"body", NOW + 900).unwrap();
    let first = site.ask("/", "", NOW + 4999);
    assert_eq!(kind(&first), "renew, usable");
    assert_eq!(kind(&site.ask("/", "", NOW + 5000)), "wait");
}

#[test]
fn the_operator_says_how_long_if_the_answer_does_not() {
    let times = |settings: &mut Settings| {
        let seconds = Duration::from_secs;
        settings.times = vec![(vec![], seconds(10)), (vec![404, 410], seconds(5)), (vec![500], seconds(0)), (vec![0], seconds(1))];
    };
    for (status, expected) in
        [(200, Some(10)), (301, Some(10)), (302, Some(10)), (410, Some(5)), (500, None), (403, Some(1)), (206, None), (304, None)]
    {
        assert_eq!(kept("", status, "", times), expected, "{status}");
    }
    assert_eq!(kept("", 200, MINUTE, times), Some(60));
    assert_eq!(kept("", 206, MINUTE, times), None);
    assert_eq!(kept("", 200, "Cache-Control: private\r\n", times), None);
}

#[test]
fn headers_can_be_ignored() {
    let ignore = |names: &[&str]| {
        let names = names.iter().map(ToString::to_string).collect();
        |settings: &mut Settings| (settings.ignore, settings.times) = (names, vec![(vec![], Duration::from_secs(10))])
    };
    assert_eq!(kept("", 200, "Cache-Control: private\r\n", ignore(&["cache-control"])), Some(10));
    assert_eq!(kept("", 200, "X-Accel-Expires: 3\r\nExpires: 0\r\n", ignore(&["X-Accel-Expires", "Expires"])), Some(10));
    assert_eq!(kept("", 200, "Vary: *\r\n", ignore(&["Vary"])), Some(10));
    let site = Site::new(1 << 20, ignore(&["Set-Cookie"]));
    let page = site.put("/", "", "Set-Cookie: secret\r\nConnection: x-own\r\nX-Own: 1\r\nAge: 5\r\nX: 1\r\n", b"body", NOW).unwrap();
    // The cookie belongs to the one who fetched the page.
    assert_eq!(page.head(), b"X: 1\r\nContent-Length: 4\r\n");
    assert_eq!((page.age(NOW), page.age(NOW + 2500)), (5, 7));
}

#[test]
fn answers_for_one_who_logged_in_need_a_permission() {
    let login = "authorization: Basic YTpi\r\n";
    for (answer, expected) in
        [("max-age=60", None), ("public, max-age=60", Some(60)), ("s-maxage=60", Some(60)), ("must-revalidate, max-age=60", Some(60))]
    {
        assert_eq!(kept(login, 200, &format!("Cache-Control: {answer}\r\n"), |_| ()), expected, "{answer}");
    }
    assert_eq!(kept(login, 200, "X-Accel-Expires: 60\r\n", |_| ()), None);
}

#[test]
fn a_visitor_with_a_password_does_not_take_the_old_page_from_the_others() {
    let site = Site::new(1 << 20, |_| ());
    assert!(site.put("/", "", "Cache-Control: max-age=1, stale-if-error=60\r\n", b"old", NOW).is_some());
    let mut fill = site.fetch("/", "authorization: Basic YTpi\r\n", NOW + 2000);
    assert!(!fill.head(200, b"Cache-Control: max-age=60\r\n", NOW + 2000));
    assert!(matches!(site.ask("/", "", NOW + 2001), Found::Renew { .. }), "nothing is left");
    let Found::Renew { fill, .. } = site.ask("/", "", NOW + 2001) else { panic!() };
    fill.leave_out();
    let Found::Renew { mut fill, .. } = site.ask("/", "", NOW + 2001) else { panic!() };
    // The page itself has become private.
    assert!(!fill.head(200, b"Cache-Control: private\r\n", NOW + 2001));
    assert!(matches!(site.ask("/", "", NOW + 2002), Found::Fetch(_)));
}

#[test]
fn only_get_and_head() {
    let site = Site::new(1 << 20, |_| ());
    let ask = |method| site.store.find(&Ask { method, key: b"/", head: b""[..].into(), settings: &site.settings }, NOW);
    let Found::Fetch(fill) = ask("POST") else { panic!() };
    assert!(complete(fill, 200, MINUTE, b"body", NOW).is_none());
    let Found::Fetch(fill) = ask("HEAD") else { panic!() };
    assert!(complete(fill, 200, MINUTE, b"body", NOW).is_some());
    assert_eq!([ask("GET"), ask("HEAD"), ask("DELETE")].each_ref().map(kind), ["fresh", "fresh", "fetch"]);
}

#[test]
fn visitors_may_ask_for_a_new_page_if_the_operator_allows_it() {
    for (obey, request, expected) in [
        (false, "Cache-Control: no-cache\r\n", "fresh"),
        (false, "Cache-Control: max-age=0\r\n", "fresh"),
        (true, "Cache-Control: no-cache\r\n", "renew"),
        (true, "Cache-Control: max-age=0\r\n", "renew"),
        (true, "Cache-Control: max-age=5\r\n", "fresh"),
    ] {
        let site = Site::new(1 << 20, |settings| settings.obey_visitor = obey);
        site.put("/", "", MINUTE, b"body", NOW).unwrap();
        assert_eq!(kind(&site.ask("/", request, NOW)), expected, "{obey} {request}");
    }
    assert_eq!(kept("Cache-Control: no-store\r\n", 200, MINUTE, |settings| settings.obey_visitor = true), None);
}

#[test]
fn old_pages_while_a_new_one_is_fetched() {
    let nothing = |settings: &mut Settings| settings.stale = Vec::new();
    let anything = |_: &mut Settings| ();
    let look = |answer: &str, change: fn(&mut Settings), later: u64| {
        let site = Site::new(1 << 20, change);
        site.put("/", "", &format!("Cache-Control: {answer}\r\n"), b"body", NOW).unwrap();
        let first = site.ask("/", "", NOW + later);
        (kind(&first), kind(&site.ask("/", "", NOW + later)))
    };
    assert_eq!(look("max-age=60", anything, 59_999), ("fresh", "fresh"));
    assert_eq!(look("max-age=60", anything, 60_000), ("renew, usable", "stale"));
    assert_eq!(look("max-age=60", nothing, 60_000), ("renew", "wait"));
    assert_eq!(look("max-age=60, stale-while-revalidate=10", nothing, 69_999), ("renew, usable", "stale"));
    assert_eq!(look("max-age=60, stale-while-revalidate=10", nothing, 70_000), ("renew", "wait"));
    assert_eq!(look("max-age=60, must-revalidate, stale-while-revalidate=10", anything, 60_000), ("renew", "wait"));
    assert_eq!(look("s-maxage=60", anything, 60_000), ("renew", "wait"));
    let aged = "max-age=60, stale-while-revalidate=10\r\nAge: 65";
    assert_eq!(look(aged, nothing, 4_999), ("renew, usable", "stale"));
    assert_eq!(look(aged, nothing, 5_000), ("renew", "wait"));
    assert_eq!(look("max-age=60, proxy-revalidate", anything, 60_000), ("renew", "wait"));
}

#[test]
fn old_pages_when_the_application_fails() {
    let helps = |answer: &str, stale: &[Stale], why: Stale, later: u64| {
        let site = Site::new(1 << 20, |settings| settings.stale = stale.to_vec());
        site.put("/", "", &format!("Cache-Control: {answer}\r\n"), b"body", NOW).unwrap();
        let mut fill = site.fetch("/", "", NOW + later);
        let old = fill.fall_back(why, NOW + later);
        assert_eq!(site.store.numbers().stale, u64::from(old.is_some()));
        old.is_some()
    };
    let window = "max-age=60, stale-if-error=10";
    assert!(!helps("max-age=60", &[], Stale::Failure, 60_000));
    assert!(helps("max-age=60", &[Stale::Failure], Stale::Failure, 3_000_000));
    assert!(!helps("max-age=60", &[Stale::Failure], Stale::Timeout, 60_000));
    assert!(helps("max-age=60", &[Stale::Status(404)], Stale::Status(404), 60_000));
    assert!(helps(window, &[], Stale::Status(503), 69_999) && helps(window, &[], Stale::Timeout, 69_999));
    let aged = "max-age=60, stale-if-error=10\r\nAge: 65";
    assert!(helps(aged, &[], Stale::Status(503), 4_999));
    assert!(!helps(aged, &[], Stale::Status(503), 5_000));
    assert!(!helps(aged, &[], Stale::Updating, 0));
    assert!(!helps(window, &[], Stale::Status(503), 70_000) && !helps(window, &[], Stale::Status(404), 60_000));
    assert!(!helps("max-age=60, must-revalidate", &[Stale::Failure], Stale::Failure, 60_000));
}

#[test]
fn a_long_list_of_codings_names_the_same_form() {
    let site = Site::new(1 << 20, |_| ());
    let answer = format!("Vary: Accept-Encoding\r\n{MINUTE}");
    let short = "Accept-Encoding: br, deflate, gzip, zstd\r\n";
    site.put("/", short, &answer, b"same", NOW).unwrap();
    for copies in [2, 3, 10] {
        let more = "Accept-Encoding: ZSTD, gzip, BR, deflate\r\n".repeat(copies);
        assert_eq!(kind(&site.ask("/", &more, NOW)), "fresh");
        let other = more + "Accept-Encoding: identity\r\n";
        assert_eq!(kind(&site.ask("/", &other, NOW)), "fetch");
    }
}

#[test]
fn a_tab_before_a_weight_is_like_a_space() {
    let site = Site::new(1 << 20, |_| ());
    let lines = format!("Vary: Accept-Language, Accept-Encoding\r\n{MINUTE}");
    let request = "Accept-Language: id, en; q=0.8\r\nAccept-Encoding: gzip, br; q=0.8\r\n";
    site.put("/", request, &lines, b"first", NOW).unwrap();
    let same = "Accept-Language: id, en;\tq=0.8\r\nAccept-Encoding: br;\tq=0.8, gzip\r\n";
    assert_eq!(kind(&site.ask("/", same, NOW)), "fresh");
    for other in [same.replacen("0.8", "0.7", 1), same.replace("br;\tq=0.8", "br;\tq=0.9"), same.replace("id", "fr")] {
        assert_eq!(kind(&site.ask("/", &other, NOW)), "fetch");
    }
}

#[test]
fn a_page_has_a_form_for_each_kind_of_request() {
    let site = Site::new(1 << 20, |_| ());
    let answer = format!("Vary: Accept-Encoding, Cookie\r\nvary: accept-encoding\r\n{MINUTE}");
    let gzip = "Accept-Encoding: gzip, br\r\nCookie: a=1\r\n";
    let page = site.put("/", gzip, &answer, b"gzip", NOW).unwrap();
    assert_eq!(page.vary(), Some(&b"accept-encoding,cookie"[..]));
    let same = "x: y\r\nACCEPT-ENCODING:BR\r\ncookie:  a=1 \r\naccept-encoding: gzip\r\n";
    assert_eq!(kind(&site.ask("/", same, NOW)), "fresh");
    for other in
        ["", "Accept-Encoding: gzip, br\r\n", "Accept-Encoding: gzip, br\r\nCookie:\r\n", "Accept-Encoding: gzip, br\r\nCookie: A=1\r\n"]
    {
        site.put("/", other, &answer, other.as_bytes(), NOW).unwrap();
        let Found::Fresh(page) = site.ask("/", other, NOW) else { panic!("{other}") };
        assert_eq!(page.pieces().concat(), other.as_bytes());
    }
    assert_eq!(site.store.numbers().pages, 5);
    // With other names nothing can be compared any more.
    site.put("/", "Cookie: b\r\n", &format!("Vary: Cookie\r\n{MINUTE}"), b"new", NOW).unwrap();
    assert_eq!((site.store.numbers().pages, kind(&site.ask("/", gzip, NOW))), (1, "fetch"));
    for visitor in 0..200 {
        site.put("/", &format!("Cookie: {visitor}\r\n"), &format!("Vary: Cookie\r\n{MINUTE}"), b"", NOW + visitor).unwrap();
    }
    assert_eq!((site.store.numbers().pages, site.store.purge(b"/")), (64, 64));
}
