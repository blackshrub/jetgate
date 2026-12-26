//! Checks how a server lives: that it takes over changes while visitors stay, and ends when they have their answers.
mod common;

use common::{origin::*, *};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::net::UnixDatagram,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

/// A site that answers with a word, and passes some of its paths on.
fn site(word: &str, application: &Application) -> String {
    let app = application.address;
    format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nlog access.log\nrespond 200 {word}\n/slow/* {{\nheader X-Site {word}\napp {app}\n}}\n\
         /upgrade {{\napp {app}\n}}\n}}\n"
    )
}

fn visit(server: &Server) -> (TcpStream, BufReader<TcpStream>) {
    let stream = server.connect();
    (stream.try_clone().unwrap(), BufReader::new(stream))
}

fn ask_on(stream: &mut TcpStream, target: &str) {
    stream.write_all(request(target, "").as_bytes()).unwrap();
}

/// Whether nobody listens at an address any more.
fn is_closed(address: SocketAddr) -> bool {
    TcpStream::connect(address).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
}

#[test]
fn visitors_stay_while_the_configuration_changes() {
    let application = Application::start();
    for has_ring in [true, false] {
        let server = Server::begin(&site("one", &application), &[], has_ring);
        let (mut waiting, mut answers) = visit(&server);
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"one".to_vec()));
        // One is in the middle of an answer, and one speaks something else.
        let (mut slow, mut slow_answers) = visit(&server);
        ask_on(&mut slow, "/slow/700");
        let (mut tunnel, mut heard) = visit(&server);
        tunnel.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: shout\r\n").as_bytes()).unwrap();
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            heard.read_line(&mut line).unwrap();
        }
        let mut word = [0; 2];
        heard.read_exact(&mut word).unwrap();
        thread::sleep(Duration::from_millis(100));

        let (is_done, said) = server.change(&site("two", &application));
        assert!(is_done, "{said}");
        has(&said, &[" is in use as it is now: 1 site on 1 address"]);
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"two".to_vec()));
        assert_eq!(server.get("/"), (200, b"two".to_vec()));
        let (head, body) = next_head(&mut slow_answers);
        has(&head, &["X-Site: one", "200"]);
        assert_eq!(body, b"slow");
        // The same connection gets what holds now.
        ask_on(&mut slow, "/slow/1");
        has(&next_head(&mut slow_answers).0, &["X-Site: two"]);
        tunnel.write_all(b"go on").unwrap();
        let mut echo = [0; 5];
        heard.read_exact(&mut echo).unwrap();
        assert_eq!((&word, &echo), (b"HI", b"GO ON"));
    }
}

#[test]
fn a_mistake_changes_nothing() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let here = server.folder.join("here.sock").display().to_string();
    for (config, wanted) in [
        ("example.org {\nlisten 127.0.0.1:0\nrespnd 200 two\n}\n".to_owned(), "respond 200 two"),
        (site("two", &application).replace("access.log", "missing/access.log"), "mkdir -p"),
        (site("two", &application).replace("rules off", "rules missing.conf"), "missing.conf"),
        // The last one that is opened is the one that does not work.
        (
            site("two", &application).replace("listen ", &format!("listen unix:{here}\nlisten unix:{here}/there.sock\nlisten ")),
            "/there.sock",
        ),
        (site("two", &application).replace("listen ", "listen 203.0.113.1:80\nlisten "), "cannot listen on 203.0.113.1:80"),
    ] {
        let (is_done, said) = server.change(&config);
        assert!(!is_done, "{said}");
        has(&said, &[wanted, "goes on as before"]);
        assert_eq!(server.get("/"), (200, b"one".to_vec()));
        has(&server.say("status").1, &["not taken over"]);
    }
    assert!(!server.folder.join("here.sock").exists());
    assert!(server.change(&site("three", &application)).0);
    assert_eq!(server.get("/"), (200, b"three".to_vec()));
    assert!(!server.say("status").1.contains("not taken over"));
}

/// An address that nobody else uses.
fn free() -> SocketAddr {
    static COUNT: AtomicUsize = AtomicUsize::new(1);
    let [.., high, low] = std::process::id().to_be_bytes();
    SocketAddr::from(([127, high | 128, low, COUNT.fetch_add(1, Relaxed) as u8], 8080))
}

#[test]
fn doors_open_and_close() {
    let (first, second) = (free(), free());
    let config = |doors: &[&str], word: &str| {
        let doors: String = doors.iter().map(|door| format!("listen {door}\n")).collect();
        format!("example.org {{\n{doors}rules off\nrespond 200 {word}\n}}\n")
    };
    let (one, two) = (first.to_string(), second.to_string());
    for has_ring in [true, false] {
        let mut server = Server::begin(&config(&[&one], "one"), &[], has_ring);
        let door = server.folder.join("door.sock");
        let (mut waiting, mut answers) = visit(&server);
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"one".to_vec()));
        let (_silent, mut nothing) = visit(&server);

        let (is_done, said) = server.change(&config(&[&one, &two, &format!("unix:{}", door.display())], "two"));
        assert!(is_done && said.contains(&format!("\nlistening on {second}\n")) && said.contains("listening on unix:"), "{said}");
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"two".to_vec()));
        let mut local = std::os::unix::net::UnixStream::connect(&door).unwrap();
        local.write_all(request("/", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut BufReader::new(local)), (200, b"two".to_vec()));

        let (is_done, said) = server.change(&config(&[&two], "three"));
        assert!(is_done && said.contains(&format!("no longer listening on {first}\n")), "{said}");
        // Whoever has its answers has to leave where the door is closed, and nobody new gets in.
        assert_eq!(answers.read(&mut [0; 10]).unwrap(), 0);
        assert_eq!(nothing.read(&mut [0; 10]).unwrap(), 0);
        assert!(is_closed(first) && !door.exists());
        server.address = second;
        assert_eq!(server.get("/"), (200, b"three".to_vec()));

        // A door can be opened again.
        assert!(server.change(&config(&[&one], "four")).0);
        server.address = first;
        assert_eq!(server.get("/"), (200, b"four".to_vec()));
        assert!(is_closed(second));
    }
}

#[test]
fn nobody_notices_many_changes() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let extra = free();
    let (is_over, answered) = (AtomicBool::new(false), AtomicUsize::new(0));
    thread::scope(|scope| {
        for number in 0..6 {
            let (server, is_over, answered) = (&server, &is_over, &answered);
            scope.spawn(move || {
                let (mut stream, mut answers) = visit(server);
                while !is_over.load(Relaxed) {
                    // Half of them come anew each time.
                    if number % 2 == 0 {
                        (stream, answers) = visit(server);
                    }
                    ask_on(&mut stream, if number < 4 { "/" } else { "/slow/1" });
                    let (status, body) = next_answer(&mut answers);
                    assert!(status == 200 && matches!(&*body, b"one" | b"two" | b"slow"), "{status} {body:?}");
                    answered.fetch_add(1, Relaxed);
                }
            });
        }
        let _end = End(&is_over);
        for number in 0..60 {
            let config = site(["two", "one"][number % 2], &application);
            let config = if number % 3 == 0 { config.replace("listen ", &format!("listen {extra}\nlisten ")) } else { config };
            let (is_done, said) = server.change(&config);
            assert!(is_done, "{said}");
        }
    });
    assert!(answered.load(Relaxed) > 500, "{answered:?}");
    // Every request is in the log once.
    let wanted = answered.load(Relaxed);
    let start = Instant::now();
    while fs::read_to_string(server.folder.join("access.log")).unwrap().lines().count() < wanted && start.elapsed().as_secs() < 5 {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fs::read_to_string(server.folder.join("access.log")).unwrap().lines().count(), wanted);
}

/// Has the others stop, also when a test fails.
struct End<'a>(&'a AtomicBool);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

#[test]
fn what_the_server_knows_outlives_a_change() {
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "Cache-Control: max-age=100\r\n", b"page"));
    let config = |word: &str| {
        // The lines are at other places than before, and the store has another size.
        let app = origin.address;
        let first = if word == "one" { "cache-store pages 1MB" } else { "\ncache-store pages 2MB" };
        format!(
            "{first}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nheader X-Site {word}\nheader X-Cache \"{{cache}}\"\napp {app}\ncache in pages\n\
             /few {{\nrespond 200 few\nlimit 2/h\n}}\n}}\n"
        )
    };
    let server = Server::with(&config("one"), &[]);
    has(&ask(&server, "/a", ""), &["X-Site: one", "X-Cache: MISS"]);
    let few = || -> Vec<u16> { (0..4).map(|_| server.get("/few").0).collect() };
    assert_eq!(few(), [200, 200, 200, 429]);
    assert!(server.change(&config("two")).0);
    has(&ask(&server, "/a", ""), &["X-Site: two", "X-Cache: HIT"]);
    assert_eq!(few(), [429; 4]);
}

#[test]
fn logs_go_on_in_a_new_file() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let read = |name: &str| fs::read_to_string(server.folder.join(name)).unwrap_or_default().lines().count();
    for word in ["reopen", "USR1"] {
        (0..5).for_each(|_| assert_eq!(server.get("/").0, 200));
        fs::rename(server.folder.join("access.log"), server.folder.join("old.log")).unwrap();
        if word == "reopen" {
            let (is_done, said) = server.say("reopen");
            assert!(is_done && said == "1 log was opened again.\n", "{said}");
        } else {
            server.signal(libc::SIGUSR1);
            let start = Instant::now();
            while !server.folder.join("access.log").exists() && start.elapsed().as_secs() < 5 {
                thread::sleep(Duration::from_millis(1));
            }
        }
        // Nobody writes to the old file any more, and nothing is missing in it.
        assert_eq!(read("old.log"), 5);
        assert_eq!(server.get("/new").0, 200);
        let lines = server.written("access.log", "/new");
        assert_eq!(lines.lines().count(), 1, "{lines}");
        assert_eq!(read("old.log"), 5);
        fs::remove_file(server.folder.join("access.log")).unwrap();
        assert!(server.say("reopen").0);
    }
}

#[test]
fn it_ends_when_everybody_has_an_answer() {
    let application = Application::start();
    for (how, has_ring) in [("stop", true), ("quit", true), ("TERM", false), ("QUIT", false), ("INT", true)] {
        let address = free();
        let door = std::env::temp_dir().join(format!("jetgate-door-{}.sock", std::process::id()));
        let config = site("one", &application).replace("127.0.0.1:0", &format!("{address}\nlisten unix:{}", door.display()));
        let mut server = Server::begin(&format!("pid-file number\n{config}"), &[], has_ring);
        assert!(server.address == address && door.exists());
        let number = fs::read_to_string(server.folder.join("number")).unwrap();
        assert_eq!(number.trim(), server.number().to_string());
        let (mut idle, mut idle_answers) = visit(&server);
        ask_on(&mut idle, "/");
        assert_eq!(next_answer(&mut idle_answers).0, 200);
        let (mut slow, mut slow_answers) = visit(&server);
        ask_on(&mut slow, "/slow/800");
        thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        let ending = thread::scope(|scope| {
            let command = scope.spawn(|| match how {
                "TERM" => server.signal(libc::SIGTERM),
                "QUIT" => server.signal(libc::SIGQUIT),
                "INT" => server.signal(libc::SIGINT),
                word => assert_eq!(server.say(word), (true, "The server has ended.\n".to_owned())),
            });
            // Whoever waits for nothing has to leave at once.
            assert_eq!(idle_answers.read(&mut [0; 10]).unwrap(), 0);
            assert!(start.elapsed() < Duration::from_millis(400), "{how}: {:?}", start.elapsed());
            // One worker may be a little later than the other.
            while !is_closed(address) {
                assert!(start.elapsed() < Duration::from_millis(400), "{how}: it still lets others in");
            }
            has(&server.say("status").1, &["It ends as soon as everybody has the whole answer"]);
            assert_eq!(server.say("reload"), (false, "The server ends right now, so nothing new is taken over.\n".to_owned()));
            let (head, body) = next_head(&mut slow_answers);
            has(&head, &["connection: close"]);
            assert_eq!(body, b"slow");
            command.join().unwrap();
            start.elapsed()
        });
        assert_eq!(server.ended().0, Some(0));
        assert!(ending < Duration::from_secs(2), "{how}: {ending:?}");
        assert!(!server.folder.join("number").exists() && !door.exists());
        // The last lines are in the log too.
        assert_eq!(server.written("access.log", "/slow/800").lines().count(), 2);
        assert!(server.logged("ending, because "));
    }
}

#[test]
fn nobody_has_to_wait_for_the_end_for_long() {
    let application = Application::start();
    // The configuration says how long.
    let mut server = Server::with(&("finish-within 300ms\n".to_owned() + &site("one", &application)), &[]);
    let (mut slow, _answers) = visit(&server);
    ask_on(&mut slow, "/slow/60000");
    thread::sleep(Duration::from_millis(100));
    server.signal(libc::SIGQUIT);
    let (status, time) = server.ended();
    assert!(status == Some(0) && time > Duration::from_millis(200) && time < Duration::from_secs(2), "{time:?}");
    // Whoever says it twice means it.
    let mut server = Server::with(&site("one", &application), &[]);
    let (mut slow, _answers) = visit(&server);
    ask_on(&mut slow, "/slow/60000");
    thread::sleep(Duration::from_millis(100));
    server.signal(libc::SIGTERM);
    assert!(server.logged("1 visitor may still get their answers, for 5 seconds at most"));
    server.signal(libc::SIGTERM);
    let (status, time) = server.ended();
    assert!(status == Some(0) && time < Duration::from_secs(1), "{time:?}");
}

#[test]
fn systemd_hears_how_it_is() {
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("notify-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let place = folder.join("notify.sock");
    let _ = fs::remove_file(&place);
    let ear = UnixDatagram::bind(&place).unwrap();
    ear.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let next = || {
        let mut text = [0; 500];
        let count = ear.recv(&mut text).unwrap();
        String::from_utf8_lossy(&text[..count]).into_owned()
    };
    let application = Application::start();
    let variables = [("NOTIFY_SOCKET", place.to_str().unwrap()), ("WATCHDOG_USEC", "400000")];
    let mut server = Server::launch(&site("one", &application), &[], &variables);
    assert_eq!(next(), "READY=1\nSTATUS=1 site on 1 address");
    assert_eq!(next(), "WATCHDOG=1");
    assert!(server.change(&site("two", &application)).0);
    let mut heard = next();
    while heard == "WATCHDOG=1" {
        heard = next();
    }
    has(&heard, &["RELOADING=1\nMONOTONIC_USEC="]);
    has(&next(), &["READY=1"]);
    server.signal(libc::SIGTERM);
    let mut heard = next();
    while heard == "WATCHDOG=1" {
        heard = next();
    }
    assert_eq!(heard, "STOPPING=1");
    assert_eq!(server.ended().0, Some(0));
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn whoever_answers_may_not_read_everything() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    // Everybody has to be able to get to the folder of the test, and to one of the files.
    let folder = std::env::temp_dir().join(format!("jetgate-rights-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let allow = |path: &std::path::Path, mode| fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    for (name, mode) in [("open.txt", 0o644), ("secret.txt", 0o600)] {
        fs::write(folder.join(name), name).unwrap();
        allow(&folder.join(name), mode);
    }
    allow(&folder, 0o755);
    let config = |user: &str| format!("{user}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nfiles {}\n}}\n", folder.display());
    for (user, secret) in [("", 403), ("user nobody", 403), ("user 65534", 403), ("user root", 200)] {
        let server = Server::with(&config(user), &[]);
        assert_eq!((server.get("/open.txt").0, server.get("/secret.txt").0), (200, secret), "{user}");
        // It can still open what only root may open.
        assert!(server.change(&config(&format!("{user}\npid-file number"))).0);
        assert!(server.folder.join("number").exists());
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_server_is_found_by_its_configuration_too() {
    let application = Application::start();
    let (one, two) = (Server::with(&site("one", &application), &[]), Server::with(&site("two", &application), &[]));
    let run = |args: &[&str]| {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).args(args).output().unwrap();
        (run.status.code().unwrap(), String::from_utf8([run.stdout, run.stderr].concat()).unwrap())
    };
    let folder = two.folder.to_str().unwrap();
    let (end, said) = run(&["status", folder]);
    assert_eq!(end, 0);
    has(&said, &[&format!("runs as process {}", two.number()), "Listening on   127.0.0.1:", "Workers        2", "Connections    0"]);
    assert_eq!(run(&["-s", "reload", "-c", folder]).0, 0);
    let (end, said) = run(&["reload"]);
    assert_eq!(end, 1);
    has(&said, &["Several servers run here", &one.number().to_string(), one.folder.to_str().unwrap()]);
    let (end, said) = run(&["stop", "/not/there"]);
    assert_eq!(end, 1);
    has(&said, &["No jetgate runs with /not/there", folder]);
}

#[test]
fn many_changes_leave_nothing_behind() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let memory = || {
        let status = fs::read_to_string(format!("/proc/{}/status", server.number())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:")).unwrap();
        line.trim().trim_end_matches(" kB").parse::<usize>().unwrap()
    };
    let files = || fs::read_dir(format!("/proc/{}/fd", server.number())).unwrap().count();
    let change = |times: usize| {
        for number in 0..times {
            assert!(server.change(&site(["one", "two"][number % 2], &application)).0);
            assert_eq!(server.get("/").0, 200);
        }
        // What is old goes within a second or two.
        thread::sleep(Duration::from_millis(2500));
        (memory(), files())
    };
    let (before, open) = change(20);
    let (after, open_now) = change(100);
    assert!(after < before + 1000 && open_now <= open + 2, "{before} kB and {open} files, then {after} kB and {open_now}");
}
