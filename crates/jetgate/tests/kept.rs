//! Checks that the cache goes along to the next server, and stays through a restart.
mod common;

use common::{origin::*, *};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

const LONG: &str = "Cache-Control: max-age=600\r\nContent-Type: text/html\r\n";

/// An application whose pages say how often they were asked for.
fn application(size: usize) -> Origin {
    let text = "a text that takes some room ".repeat(size / 28 + 1);
    Origin::new(move |_, count, stream| reply(stream, 200, LONG, format!("{count} {text}").as_bytes()))
}

fn site(origin: &Origin, more: &str) -> String {
    format!(
        "{more}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Cache {{cache}}\ncache 10m\ncache-purge from 127.0.0.0/8\napp {}\n}}\n",
        origin.address
    )
}

/// How the cache had to do with it, and the number that the application has written into the page.
fn seen(server: &Server, target: &str) -> (String, String) {
    let answer = ask(server, target, "");
    let how = answer.split("X-Cache: ").nth(1).unwrap().split("\r\n").next().unwrap();
    let body = answer.split("\r\n\r\n").nth(1).unwrap();
    (how.to_owned(), body.split(' ').next().unwrap().to_owned())
}

fn kept(server: &Server) -> PathBuf {
    let mut all = fs::read_dir(server.folder.join("state/cache")).unwrap().map(|entry| entry.unwrap().path());
    let file = all.next().unwrap();
    assert!(all.next().is_none());
    file
}

fn hit(number: &str) -> (String, String) {
    ("HIT".to_owned(), number.to_owned())
}

#[test]
fn the_next_server_has_the_pages_of_the_one_before() {
    let origin = application(20_000);
    let mut server = Server::with(&site(&origin, ""), &[]);
    for number in 0..60 {
        ask(&server, &format!("/{number}"), "");
    }
    // This one is packed, and the next server does not have to do that again.
    let packed = "Accept-Encoding: gzip\r\n";
    let start = Instant::now();
    while !ask(&server, "/0", packed).contains("content-encoding: gzip") {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..2 {
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        has(&said, &["the cache begins with 60 pages from before (1.2 MB)"]);
        assert!((0..60).all(|number| seen(&server, &format!("/{number}")) == hit("0")));
        has(&ask(&server, "/0", packed), &["content-encoding: gzip", "X-Cache: HIT"]);
    }
    assert_eq!(origin.seen.lock().unwrap().len(), 60);
}

#[test]
fn the_cache_stays_through_a_restart() {
    let origin = application(20_000);
    let mut server = Server::with(&site(&origin, ""), &[]);
    let file = kept(&server);
    assert_eq!((fs::metadata(&file).unwrap().len(), fs::metadata(&file).unwrap().permissions().mode() & 0o777), (0, 0o600));
    for number in 0..40 {
        ask(&server, &format!("/{number}"), "");
    }
    assert_eq!(server.get("/3").0, 200);
    has(&server.say("purge http://example.org/7").1, &["One page"]);
    assert!(server.say("stop").0);
    assert_eq!(server.ended().0, Some(0));
    assert!(server.logged("39 pages of the cache wait for the next start"));
    let good = fs::read(&file).unwrap();
    assert!(good.len() > 39 * 20_000 && fs::metadata(&file).unwrap().permissions().mode() & 0o777 == 0o600);
    server.again();
    assert!(server.logged("the cache begins with 39 pages from before"));
    assert_eq!(fs::metadata(&file).unwrap().len(), 0, "nobody can read them there while the server runs");
    for number in 0..40 {
        let wanted = if number == 7 { ("MISS".to_owned(), "1".to_owned()) } else { hit("0") };
        assert_eq!(seen(&server, &format!("/{number}")), wanted, "{number}");
    }

    // What was damaged is fetched again. The rest is as it was.
    let mut random = Random(0x5eed);
    for round in 0..6 {
        assert!(server.say("stop").0);
        server.ended();
        let mut bytes = good.clone();
        match round {
            0 => bytes.truncate(random.below(bytes.len())),
            1 => bytes.truncate(random.below(40)),
            _ => {
                let at = random.below(bytes.len());
                bytes[at] ^= 1 << random.below(8);
            }
        }
        fs::write(&file, bytes).unwrap();
        server.again();
        for number in 0..40 {
            let answer = ask(&server, &format!("/{number}"), "");
            let body = answer.split("\r\n\r\n").nth(1).unwrap();
            assert!(body.ends_with(&"a text that takes some room ".repeat(715)) && body.len() == 715 * 28 + 2, "{number}");
        }
    }

    // A server that was killed has left nothing.
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
    assert_eq!(seen(&server, "/3").0, "MISS");
}

#[test]
fn a_page_that_is_taken_out_does_not_come_back() {
    // Large enough that some are still on their way when the next server begins.
    let origin = application(200_000);
    let mut server = Server::with(&site(&origin, ""), &[]);
    for round in 0..4 {
        let all: Vec<_> = (0..200).map(|number| seen(&server, &format!("/{number}")).1).collect();
        assert!(all.iter().all(|number| *number == round.to_string()), "{all:?}");
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        // Both in one, so that the pages are taken out in the middle of their way at least once.
        thread::sleep(Duration::from_millis([0, 3, 30, 300][round]));
        assert!(server.say("purge *").0);
        let left: Vec<_> = (0..200).filter(|number| seen(&server, &format!("/{number}")).1 == round.to_string()).collect();
        assert!(left.is_empty(), "these are still there: {left:?}");
    }
}

#[test]
fn the_server_before_still_has_its_pages_if_the_next_one_falls_over() {
    let origin = application(1000);
    let mut server = Server::with(&site(&origin, ""), &[]);
    for number in 0..20 {
        ask(&server, &format!("/{number}"), "");
    }
    let first = server.number;
    assert!(server.restart().0);
    ask(&server, "/new", "");
    server.signal(libc::SIGKILL);
    server.number = first;
    assert!(server.logged("The new server has fallen over, and the one before goes on."));
    assert!((0..20).all(|number| seen(&server, &format!("/{number}")) == hit("0")));
    assert_eq!(seen(&server, "/new").0, "MISS");
    // The file belongs to it as before.
    assert!(server.say("stop").0);
    server.ended();
    server.again();
    assert!(server.logged("the cache begins with 21 pages from before"));
}

#[test]
fn rules_remember_a_visitor_after_an_upgrade_and_a_restart() {
    let rules = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}\"\n\
        SecRule ARGS_NAMES \"@streq login\" \"id:2,phase:1,nolog,pass,setvar:ip.tries=+1,setvar:ip.last=%{ARGS.login},expirevar:ip.last=3000\"\n\
        SecRule IP:TRIES \"@gt 5\" \"id:3,phase:1,deny,status:429,log,msg:'After %{ip.last}'\"\n";
    let origin = application(100);
    // Without a cache there is only this to pass on.
    for cache in ["", "cache 10m\n"] {
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules own.conf\n{cache}app {}\n}}\n", origin.address);
        let mut server = Server::with(&config, &[("own.conf", rules)]);
        let login = |server: &Server, count: usize| (0..count).map(|_| server.get("/?login=anna").0).collect::<Vec<_>>();
        assert_eq!(login(&server, 2), [200; 2]);
        assert!(server.restart().0);
        assert_eq!(login(&server, 2), [200; 2]);
        assert!(server.say("stop").0);
        server.ended();
        server.again();
        assert_eq!(login(&server, 2), [200, 429]);
        assert!(server.logged("After anna"));
        assert_eq!(server.get("/").0, 429);
    }
}

/// What a process holds in memory of its own, in MB.
fn memory(process: u32) -> usize {
    let about = fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let line = about.lines().find_map(|line| line.strip_prefix("RssAnon:")).unwrap();
    line.split_whitespace().next().unwrap().parse::<usize>().unwrap() / 1024
}

#[test]
fn the_pages_leave_the_server_before() {
    let (is_free, own) = (Arc::<AtomicUsize>::default(), "a text that takes some room ".repeat(36_000));
    let waits = is_free.clone();
    let origin = Origin::new(move |head, _, stream| {
        while head.starts_with("GET /held") && waits.load(SeqCst) == 0 {
            thread::sleep(Duration::from_millis(5));
        }
        reply(stream, 200, LONG, own.as_bytes());
    });
    let mut server = Server::with(&site(&origin, "cache-store large 1g\n").replace("cache 10m", "cache 10m in large"), &[]);
    let first = server.number;
    for number in 0..150 {
        ask(&server, &format!("/{number}"), "");
    }
    let full = memory(first);
    // A visitor who stays with the server before for a long time.
    let mut held = server.connect();
    held.write_all(request("/held", "Connection: close\r\n").as_bytes()).unwrap();
    let start = Instant::now();
    while origin.count("/held") == 0 {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(server.restart().0);
    // With this the next server is on its own, and the one before cannot go on any more.
    assert!(server.say("reload").0);
    while memory(first) > 60 {
        assert!(start.elapsed() < PATIENCE, "{} MB of {full}", memory(first));
        thread::sleep(Duration::from_millis(20));
    }
    println!("{full} MB before, {} MB after, {} MB in the next one", memory(first), memory(server.number));
    assert!(full > 140);
    is_free.store(1, SeqCst);
    // What it has fetched for its last visitor goes along as well.
    assert!(std::io::read_to_string(held).unwrap().ends_with("room "));
    let start = Instant::now();
    while !ask(&server, "/held", "").contains("X-Cache: HIT") {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(5));
    }
    assert!((0..150).all(|number| ask(&server, &format!("/{number}"), "").contains("X-Cache: HIT")));
    assert!(origin.count("/held") <= 2);
}

#[test]
fn a_large_cache_follows_while_the_next_server_works() {
    // Some ask for pages all the time, and none of them gets a wrong one or an error.
    let origin = application(100_000);
    let mut server = Server::with(&site(&origin, "cache-store large 1g\n").replace("cache 10m", "cache 10m in large"), &[]);
    for number in 0..600 {
        ask(&server, &format!("/{number}"), "");
    }
    let (address, asked) = (server.address, Arc::new(AtomicUsize::new(0)));
    let visitors: Vec<_> = (0..4)
        .map(|own| {
            let asked = asked.clone();
            thread::spawn(move || {
                let (mut random, start) = (Random(own + 7), Instant::now());
                while start.elapsed() < Duration::from_secs(3) {
                    let mut stream = std::net::TcpStream::connect(address).unwrap();
                    stream.write_all(request(&format!("/{}", random.below(600)), "Connection: close\r\n").as_bytes()).unwrap();
                    let answer = std::io::read_to_string(stream).unwrap();
                    assert!(answer.starts_with("HTTP/1.1 200") && answer.len() > 100_000, "{}", &answer[..200]);
                    asked.fetch_add(1, SeqCst);
                }
            })
        })
        .collect();
    for _ in 0..3 {
        thread::sleep(Duration::from_millis(300));
        assert!(server.restart().0);
    }
    visitors.into_iter().for_each(|visitor| visitor.join().unwrap());
    let fetched = origin.seen.lock().unwrap().len();
    println!("{} answers, {fetched} pages were fetched", asked.load(SeqCst));
    assert!(fetched < 660, "{fetched}");
}
