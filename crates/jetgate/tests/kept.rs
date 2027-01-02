//! Checks that the cache goes along to the next server, stays through a restart, and lies on the disk if somebody wants that.
mod common;

use common::{origin::*, *};
use std::{
    ffi::CString,
    fs,
    io::Write,
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, PermissionsExt, chown},
        },
    },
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

/// A restart writes the cache only if a tenth of the volume can stay free.
/// Keep its small snapshot away from the build files, even when the build disk fills up.
struct State(PathBuf);

impl State {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("jetgate-kept-{}-{}", std::process::id(), COUNT.fetch_add(1, SeqCst));
        for root in ["/dev/shm", env!("CARGO_TARGET_TMPDIR")] {
            let path = PathBuf::from(root).join(&name);
            if fs::DirBuilder::new().mode(0o700).create(&path).is_err() {
                continue;
            }
            let state = Self(path);
            let dir = fs::File::open(&state.0).unwrap();
            let mut about = MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: the directory stays open and the kernel initializes the result on success.
            let space = unsafe {
                if libc::fstatvfs(dir.as_raw_fd(), about.as_mut_ptr()) != 0 {
                    continue;
                }
                about.assume_init()
            };
            if space.f_bavail.saturating_sub(space.f_blocks / 10) * space.f_frsize >= 4 << 20 {
                return state;
            }
        }
        panic!("Free 4 MiB beyond the 10% reserve on the build volume or in /dev/shm for the cache restart test.");
    }

    fn launch(&self, origin: &Origin) -> Server {
        Server::launch(&site(origin, ""), &[], &[("JETGATE_STATE", self.0.to_str().unwrap())])
    }

    fn kept(&self) -> PathBuf {
        let mut all = fs::read_dir(self.0.join("cache")).unwrap().map(|entry| entry.unwrap().path());
        let file = all.next().unwrap();
        assert!(all.next().is_none());
        file
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
    let state = State::new();
    let mut server = state.launch(&origin);
    let file = state.kept();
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

    // An older version may have kept a page for others than this one would.
    assert!(server.say("stop").0);
    server.ended();
    let own = fs::read(&file).unwrap();
    assert!(own.starts_with(b"jetgate pages 3\n"));
    fs::write(&file, [b"jetgate pages 1\n", &own[16..]].concat()).unwrap();
    server.again();
    assert_eq!(seen(&server, "/3").0, "MISS");
    fs::write(&file, b"").unwrap();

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

/// Locks a file of a drive for an hour.
fn lock(server: &Server) {
    for place in ["www", "www/a.txt"] {
        fs::set_permissions(server.folder.join(place), fs::Permissions::from_mode(0o777)).unwrap();
    }
    let wish = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    assert_eq!(change(server, "LOCK", wish), "200");
    assert_eq!(change(server, "PUT", "x"), "423");
}

/// How the server answers somebody who does not have the lock.
fn change(server: &Server, method: &str, body: &str) -> String {
    let lines = format!("Host: example.org\r\nTimeout: Second-3600\r\nContent-Length: {}\r\nConnection: close", body.len());
    let answer = server.send(&format!("{method} /files/a.txt HTTP/1.1\r\n{lines}\r\n\r\n{body}"));
    String::from_utf8_lossy(&answer[9..12]).into_owned()
}

const DRIVE: &str = "/files/* {\nfiles www\nallow all\nwebdav on\n}\napp ";

/// However many pages have to be read first.
#[test]
fn a_locked_file_is_locked_from_the_first_request_on() {
    let (origin, state) = (application(20_000), State::new());
    let config = site(&origin, "").replace("app ", DRIVE);
    let mut server = Server::launch(&config, &[("www/a.txt", "a")], &[("JETGATE_STATE", state.0.to_str().unwrap())]);
    for number in 0..150 {
        ask(&server, &format!("/{number}"), "");
    }
    lock(&server);
    for round in 0..8 {
        assert!(server.say("stop").0);
        server.ended();
        server.again();
        assert_eq!(change(&server, "PUT", "x"), "423", "start {round}");
        // Whoever is stopped before has only a part of the pages to leave.
        assert!(server.logged("the cache begins with 150 pages"), "start {round}");
    }
    assert_eq!(seen(&server, "/3"), hit("0"));
}

/// After a minute, a server of a cluster no longer knows which pages the others have taken out. That says nothing about files.
#[test]
fn a_file_stays_locked_when_the_pages_are_too_old_for_a_cluster() {
    let (origin, state) = (application(200), State::new());
    let port = std::net::UdpSocket::bind("127.0.0.4:0").unwrap().local_addr().unwrap().port();
    fs::write(state.0.join("key"), "key".repeat(20)).unwrap();
    fs::set_permissions(state.0.join("key"), fs::Permissions::from_mode(0o600)).unwrap();
    let cluster = format!("cluster 127.0.0.1 127.0.0.2 {{\nkey {}\nport {port}\n}}", state.0.join("key").display());
    let config = site(&origin, &cluster).replace("app ", DRIVE);
    let mut server = Server::launch(&config, &[("www/a.txt", "a")], &[("JETGATE_STATE", state.0.to_str().unwrap())]);
    ask(&server, "/3", "");
    lock(&server);
    for (ago, page) in [(0, hit("0")), (100_000, ("MISS".to_owned(), "1".to_owned()))] {
        assert!(server.say("stop").0);
        server.ended();
        let mut bytes = fs::read(state.kept()).unwrap();
        let time = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) - ago;
        bytes[16..24].copy_from_slice(&time.to_le_bytes());
        fs::write(state.kept(), bytes).unwrap();
        server.again();
        assert_eq!(change(&server, "PUT", "x"), "423", "after {ago} ms");
        assert_eq!(seen(&server, "/3"), page, "after {ago} ms");
    }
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
    let state = State::new();
    let mut server = state.launch(&origin);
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
    let about = fs::read_to_string(format!("/proc/{}/status", serving(process))).unwrap();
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

/// Some of the pages go to a folder next to the configuration.
fn on_disk(origin: &Origin, store: &str) -> String {
    let name = store.split(' ').nth(1).unwrap();
    site(origin, store).replace("cache 10m", &format!("cache 10m in {name}\n/numbers {{\nmetrics\n}}"))
}

const DISK: &str = "cache-store large 8MB disk pages 100MB";

fn number(server: &Server, name: &str) -> usize {
    let all = ask(server, "/numbers", "");
    let line = all.lines().find(|line| line.starts_with(&format!("{name}{{"))).unwrap_or_else(|| panic!("no {name} in {all}"));
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

/// Waits until so many pages are on the disk.
#[track_caller]
fn until_there(server: &Server, wanted: usize) {
    let start = Instant::now();
    while number(server, "jetgate_cache_disk_pages") != wanted {
        assert!(start.elapsed() < PATIENCE, "{} pages, not {wanted}", number(server, "jetgate_cache_disk_pages"));
        thread::sleep(Duration::from_millis(5));
    }
}

/// The server ends without a chance to put anything in order, and comes back.
fn crash(server: &mut Server) {
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
}

fn purge(server: &Server, target: &str) {
    let answer = server.send(&format!("PURGE {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"));
    assert_eq!(parts(&answer).0, 200, "{target}");
}

fn miss(number: &str) -> (String, String) {
    ("MISS".to_owned(), number.to_owned())
}

/// The files with the pages, the oldest one first.
fn records(server: &Server) -> Vec<PathBuf> {
    let mut all: Vec<_> = fs::read_dir(server.folder.join("pages")).unwrap().map(|entry| entry.unwrap().path()).collect();
    all.sort_unstable();
    all
}

#[test]
fn the_disk_has_more_pages_than_the_memory_and_outlives_a_crash() {
    let origin = application(200_000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    let all = |server: &Server| assert!((0..100).all(|number| seen(server, &format!("/{number}")) == hit("0")));
    for number in 0..100 {
        assert_eq!(seen(&server, &format!("/{number}")), miss("0"));
        until_there(&server, number + 1);
    }
    all(&server);
    assert!(number(&server, "jetgate_cache_disk_hits_total") > 60);
    assert!(number(&server, "jetgate_cache_bytes") < 8 << 20 && number(&server, "jetgate_cache_disk_bytes") > 20_000_000);
    crash(&mut server);
    assert!(server.logged("the cache-store \"large\" has 100 pages on the disk (20"));
    all(&server);
    // The next version has them too, however many pages do not go along in memory.
    for _ in 0..2 {
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
        until_there(&server, 100);
        all(&server);
    }
    assert_eq!(origin.seen.lock().unwrap().len(), 100);
}

#[test]
fn the_disk_count_excludes_pages_displaced_by_a_purge_note() {
    for (size, left) in [("1MB", 0), ("100MB", 1)] {
        let origin = application(1000);
        let mut server = Server::with(&on_disk(&origin, &format!("cache-store large 8MB disk pages {size}")), &[]);
        for path in ["/a", "/b"] {
            assert_eq!(seen(&server, path), miss("0"));
        }
        until_there(&server, 2);
        // The next write needs a new segment. Only the larger cache has room to keep the first one.
        crash(&mut server);
        until_there(&server, 2);
        let (done, said) = server.say("purge example.org/a");
        assert!(done && !said.contains("The disk has not noted it"), "{said}");
        assert_eq!(number(&server, "jetgate_cache_disk_pages"), left, "{size}");
        crash(&mut server);
        assert_eq!(seen(&server, "/b"), if left == 0 { miss("1") } else { hit("0") });
    }
}

#[test]
fn what_was_taken_out_does_not_come_back_from_the_disk() {
    let origin = application(1000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    for target in ["/a/1", "/a/2", "/b/1", "/b/2", "/c", "/d"] {
        assert_eq!(seen(&server, target), miss("0"));
    }
    until_there(&server, 6);
    purge(&server, "/c");
    purge(&server, "/a/*");
    // Whoever has heard that it is gone can rely on that.
    crash(&mut server);
    assert!(["/a/1", "/a/2", "/c"].iter().all(|target| seen(&server, target) == miss("1")));
    assert!(["/b/1", "/b/2", "/d"].iter().all(|target| seen(&server, target) == hit("0")));
    until_there(&server, 6);
    let (is_done, said) = server.say("purge example.org/b/*");
    assert!(is_done && !said.contains("The disk has not noted it"), "{said}");
    crash(&mut server);
    assert_eq!((seen(&server, "/b/1"), seen(&server, "/c"), seen(&server, "/d")), (miss("1"), hit("1"), hit("0")));
    // Neither the next version nor the one after it finds them.
    purge(&server, "/d");
    assert!(server.restart().0);
    assert_eq!((seen(&server, "/d"), seen(&server, "/a/1")), (miss("1"), hit("1")));
    purge(&server, "/a/1");
    assert!(server.restart().0);
    // With this it is on its own, and the one before does not take its place again.
    assert!(server.say("reload").0);
    crash(&mut server);
    assert_eq!((seen(&server, "/a/1"), seen(&server, "/a/2"), seen(&server, "/d")), (miss("2"), hit("1"), hit("1")));
}

#[test]
fn what_a_server_has_taken_out_stays_away_if_it_falls_over() {
    let origin = application(1000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    assert_eq!((seen(&server, "/a"), seen(&server, "/b")), (miss("0"), miss("0")));
    until_there(&server, 2);
    let first = server.number;
    assert!(server.restart().0);
    purge(&server, "/a");
    server.signal(libc::SIGKILL);
    server.number = first;
    assert!(server.logged("The new server has fallen over, and the one before goes on"));
    // It does not know what else is gone, so it begins again.
    assert_eq!((seen(&server, "/a"), seen(&server, "/b")), (miss("1"), miss("1")));
}

#[test]
fn a_server_that_goes_on_leaves_nothing_of_the_one_that_fell_over() {
    let origin = application(1000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    assert_eq!((seen(&server, "/a"), seen(&server, "/b")), (miss("0"), miss("0")));
    until_there(&server, 2);
    let first = server.number;
    assert!(server.restart().0);
    assert_eq!(seen(&server, "/c"), miss("0"));
    until_there(&server, 3);
    server.signal(libc::SIGKILL);
    server.number = first;
    assert!(server.logged("The new server has fallen over, and the one before goes on"));
    // This one has never had the page, so it could not note that it is gone.
    purge(&server, "/c");
    assert_eq!((seen(&server, "/a"), seen(&server, "/d")), (hit("0"), miss("0")));
    until_there(&server, 3);
    crash(&mut server);
    let all = ["/a", "/b", "/d", "/c"].map(|target| seen(&server, target));
    assert_eq!(all, [hit("0"), hit("0"), hit("0"), miss("1")]);
}

#[test]
fn every_form_of_a_page_comes_back_and_an_old_one_is_asked_about() {
    let origin = Origin::new(|head, count, stream| {
        let small = head.to_ascii_lowercase();
        let language = small.split("accept-language: ").nth(1).map_or("none", |rest| rest.split("\r\n").next().unwrap());
        if small.contains("if-none-match: \"one\"") {
            return reply(stream, 304, "ETag: \"one\"\r\nCache-Control: max-age=600\r\n", b"");
        }
        let lines = match target(head) {
            // The disk only gets what is fresh for ten seconds.
            "/old" => "Cache-Control: max-age=600\r\nAge: 589\r\nETag: \"one\"\r\n".to_owned(),
            "/short" => "Cache-Control: max-age=5\r\n".to_owned(),
            _ => format!("{LONG}Vary: Accept-Language\r\n"),
        };
        reply(stream, 200, &lines, format!("{count} {language}").as_bytes());
    });
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    let start = Instant::now();
    let speaks = |server: &Server, language: &str| {
        let answer = ask(server, "/page", &format!("Accept-Language: {language}\r\n"));
        (answer.split("X-Cache: ").nth(1).unwrap()[..4].trim().to_owned(), answer.split("\r\n\r\n").nth(1).unwrap().to_owned())
    };
    for (count, language) in ["id", "en", "de"].into_iter().enumerate() {
        assert_eq!(speaks(&server, language), ("MISS".to_owned(), format!("{count} {language}")));
    }
    assert_eq!((seen(&server, "/old"), seen(&server, "/short")), (miss("0"), miss("0")));
    until_there(&server, 4);
    crash(&mut server);
    for (count, language) in ["id", "en", "de"].into_iter().enumerate() {
        assert_eq!(speaks(&server, language), ("HIT".to_owned(), format!("{count} {language}")));
    }
    assert_eq!(speaks(&server, "fr"), ("MISS".to_owned(), "3 fr".to_owned()));
    assert_eq!(seen(&server, "/short"), miss("1"));
    thread::sleep(Duration::from_secs(12).saturating_sub(start.elapsed()));
    crash(&mut server);
    // The visitor gets it at once, and the application only says that it is still the same.
    assert_eq!(seen(&server, "/old"), ("STALE".to_owned(), "0".to_owned()));
    let start = Instant::now();
    while seen(&server, "/old") != hit("0") {
        assert!(start.elapsed() < PATIENCE);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(origin.count("/old") == 2 && origin.asked("/old")[1].to_ascii_lowercase().contains("if-none-match: \"one\""));
}

#[test]
fn a_damaged_file_costs_pages_but_shows_nothing_wrong() {
    let origin = application(50_000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    let wanted: Vec<_> =
        (0..40).map(|number| ask(&server, &format!("/{number}"), "").split_once("\r\n\r\n").unwrap().1.to_owned()).collect();
    until_there(&server, 40);
    server.signal(libc::SIGKILL);
    server.ended();
    for file in records(&server) {
        let mut bytes = fs::read(&file).unwrap();
        for at in (100_000..bytes.len()).step_by(300_000) {
            bytes[at] ^= 0x40;
        }
        // The last page is only there in part.
        bytes.truncate(bytes.len().saturating_sub(20_000));
        fs::write(&file, bytes).unwrap();
    }
    server.again();
    let mut lost = 0;
    for (number, wanted) in wanted.iter().enumerate() {
        let answer = ask(&server, &format!("/{number}"), "");
        let body = answer.split_once("\r\n\r\n").unwrap().1;
        let is_lost = answer.contains("X-Cache: MISS");
        lost += usize::from(is_lost);
        assert!(if is_lost { body[1..] == wanted[1..] && body.starts_with('1') } else { body == wanted }, "{number}: {}", &answer[..300]);
    }
    println!("{lost} pages of {} were lost", wanted.len());
    assert!((2..30).contains(&lost), "{lost}");
}

#[test]
fn a_folder_that_nobody_can_use_leaves_the_pages_in_memory() {
    let origin = application(1000);
    let server = Server::with(&on_disk(&origin, DISK), &[("pages", "a file and no folder")]);
    assert!(server.logged("The cache-store \"large\" keeps its pages in memory only, and not in "));
    assert_eq!((seen(&server, "/a"), seen(&server, "/a")), (miss("0"), hit("0")));
    purge(&server, "/a");
    assert_eq!(seen(&server, "/a"), miss("1"));
    assert_eq!(number(&server, "jetgate_cache_disk_pages"), 0);
}

#[test]
fn a_new_configuration_can_have_another_place_or_none() {
    let origin = application(1000);
    let mut server = Server::with(&on_disk(&origin, DISK), &[]);
    assert_eq!((seen(&server, "/a"), seen(&server, "/b")), (miss("0"), miss("0")));
    until_there(&server, 2);
    // Another store with the same folder has what lies there.
    let (is_done, said) = server.change(&on_disk(&origin, &DISK.replace("large", "other")));
    assert!(is_done, "{said}");
    until_there(&server, 2);
    assert_eq!((seen(&server, "/a"), seen(&server, "/b")), (hit("0"), hit("0")));
    // Nobody notes there what is taken out in the meantime, so nothing of it may come back.
    assert!(server.change(&on_disk(&origin, "cache-store other 8MB")).0);
    assert_eq!(seen(&server, "/a"), hit("0"));
    purge(&server, "/a");
    assert!(server.change(&on_disk(&origin, &DISK.replace("large", "other"))).0);
    // Wait for the reopened disk to read its index without removing any of the pages under test.
    purge(&server, "/unused");
    assert_eq!(number(&server, "jetgate_cache_disk_pages"), 0);
    assert_eq!(seen(&server, "/c"), miss("0"));
    until_there(&server, 1);
    crash(&mut server);
    assert_eq!((seen(&server, "/a"), seen(&server, "/b"), seen(&server, "/c")), (miss("1"), miss("1"), hit("0")));
    // Less room, more room, and another folder.
    assert!(server.change(&on_disk(&origin, "cache-store other 16MB disk pages 50MB")).0);
    assert_eq!(seen(&server, "/c"), hit("0"));
    assert!(server.change(&on_disk(&origin, "cache-store other 16MB disk elsewhere 50MB")).0);
    assert_eq!((seen(&server, "/c"), seen(&server, "/d")), (hit("0"), miss("0")));
    until_there(&server, 1);
    crash(&mut server);
    assert_eq!((seen(&server, "/c"), seen(&server, "/d")), (miss("1"), hit("0")));
}

#[test]
fn a_pipe_in_the_place_of_the_pages_does_not_hold_up_a_start() {
    let (origin, state) = (application(100), State::new());
    let mut server = state.launch(&origin);
    let file = state.kept();
    assert!(server.say("stop").0);
    server.ended();
    let _ = fs::remove_file(&file);
    let name = CString::new(file.as_os_str().as_bytes()).unwrap();
    // SAFETY: the name ends with a zero.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    // SAFETY: the call takes nothing.
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root {
        chown(&state.0, Some(65534), Some(65534)).unwrap();
    }
    server.again();
    assert_eq!(seen(&server, "/1"), ("MISS".to_owned(), "0".to_owned()));
    assert!(fs::symlink_metadata(&file).unwrap().is_file());
    if is_root {
        assert!(server.logged(&format!("{} belongs to the user ", state.0.display())));
    }
}
