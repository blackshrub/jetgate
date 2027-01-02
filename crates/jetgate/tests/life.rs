//! Checks how a server lives: that it takes over changes while visitors stay, and ends when they have their answers.
mod common;

use common::{origin::*, *};
use std::{
    fs,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::{PermissionsExt, lchown, symlink},
            net::{SocketAddr as Local, UnixDatagram},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// A site that answers with a word, and passes some of its paths on.
fn site(word: &str, application: &Application) -> String {
    let app = application.address;
    format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nlog access.log\nrespond 200 {word}\n/slow/* {{\nheader X-Site {word}\napp {app}\n}}\n/held/* {{\nheader X-Site {word}\napp {app}\n}}\n\
         /upgrade {{\napp {app}\n}}\n}}\n"
    )
}

/// How many requests of a test stand in this log. Some tools look for web servers on a machine and ask every port. They do not know the name of
/// the site, so their lines say 421.
fn lines(log: &str) -> usize {
    log.lines().filter(|line| !line.contains("\" 421 ")).count()
}

fn visit(server: &Server) -> (TcpStream, BufReader<TcpStream>) {
    let stream = server.connect();
    (stream.try_clone().unwrap(), BufReader::new(stream))
}

fn ask_on(stream: &mut TcpStream, target: &str) {
    stream.write_all(request(target, "").as_bytes()).unwrap();
}

/// A place in memory for what a server keeps. At its end it waits until the disk has all of that, which takes seconds if others keep the disk
/// busy. The tests that use this measure how long it waits for visitors.
struct InMemory(PathBuf);

impl InMemory {
    fn new(name: &str) -> Self {
        let name = format!("jetgate-life-{}-{name}", std::process::id());
        let mut places = ["/dev/shm", env!("CARGO_TARGET_TMPDIR")].into_iter().map(|root| Path::new(root).join(&name));
        Self(places.find(|place| fs::create_dir(place).is_ok()).expect("a place for the state of the server"))
    }

    fn server(&self, config: &str, has_ring: bool) -> Server {
        let variables = [("JETGATE_STATE", self.0.to_str().unwrap()), ("JETGATE_WITHOUT_IO_URING", "1")];
        Server::launch(config, &[], &variables[..if has_ring { 1 } else { 2 }])
    }
}

impl Drop for InMemory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whether nobody listens at an address any more.
fn is_closed(address: SocketAddr) -> bool {
    // Where another connection had the same two ports a moment ago, the kernel says nothing for a minute. The next one has other ports.
    let mut last = ErrorKind::TimedOut;
    while last == ErrorKind::TimedOut {
        last = TcpStream::connect_timeout(&address, Duration::from_secs(1)).map_or_else(|e| e.kind(), |_| ErrorKind::Other);
    }
    last == ErrorKind::ConnectionRefused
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
        let path = format!("/held/{has_ring}");
        ask_on(&mut slow, &path);
        application.wait_for(&path);
        let (mut tunnel, mut heard) = visit(&server);
        tunnel.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: shout\r\n").as_bytes()).unwrap();
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            heard.read_line(&mut line).unwrap();
        }
        let mut word = [0; 2];
        heard.read_exact(&mut word).unwrap();

        let (is_done, said) = server.change(&site("two", &application));
        assert!(is_done, "{said}");
        has(&said, &[" is in use as it is now: 1 site on 1 address"]);
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"two".to_vec()));
        assert_eq!(server.get("/"), (200, b"two".to_vec()));
        application.let_go(&path);
        let (head, body) = next_head(&mut slow_answers);
        has(&head, &["X-Site: one", "200"]);
        assert_eq!(body, b"held");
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

#[test]
fn its_number_never_goes_into_the_file_of_somebody_else() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let (number, other) = (server.folder.join("number"), server.folder.join("other"));
    fs::write(&other, "precious\n").unwrap();
    let config = format!("pid-file number\n{}", site("two", &application));
    // A link that somebody else has made there, and a second name of a file.
    symlink("other", &number).unwrap();
    lchown(&number, Some(4321), Some(4321)).unwrap();
    has(&server.change(&config).1, &["a link that the user 4321 has made", "Remove what is there"]);
    assert_eq!(fs::read_to_string(&other).unwrap(), "precious\n");
    fs::remove_file(&number).unwrap();
    fs::hard_link(&other, &number).unwrap();
    has(&server.change(&config).1, &["it is not a file of its own"]);
    assert_eq!(fs::read_to_string(&other).unwrap(), "precious\n");
    fs::remove_file(&number).unwrap();
    // What an old server has left there is replaced, however long it is.
    fs::write(&number, "123456789012\n").unwrap();
    assert!(server.change(&config).0);
    assert_eq!(fs::read_to_string(&number).unwrap(), format!("{}\n", server.number));
    assert!(server.change(&site("three", &application)).0 && !number.exists());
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
            more(&answered, 5);
        }
    });
    // Every request is in the log once.
    let wanted = answered.load(Relaxed);
    let start = Instant::now();
    while lines(&fs::read_to_string(server.folder.join("access.log")).unwrap()) < wanted && start.elapsed() < PATIENCE {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(lines(&fs::read_to_string(server.folder.join("access.log")).unwrap()), wanted);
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
fn every_format_goes_on_in_the_new_log() {
    let server = Server::answering("log access.log \"A {path}\"\nlog access.log \"B {path}\"\nrespond 200 ok", None);
    let path = server.folder.join("access.log");
    let before = server.folder.join("old.log");
    fs::rename(&path, &before).unwrap();
    assert_eq!(server.say("reopen"), (true, "1 log was opened again.\n".to_owned()));
    assert_eq!(server.get("/new").0, 200);
    assert!(server.say("reopen").0);
    has(&fs::read_to_string(path).unwrap(), &["A /new", "B /new"]);
    assert!(!fs::read_to_string(before).unwrap().contains("/new"));
}

#[test]
fn logs_go_on_in_a_new_file() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let read = |name: &str| lines(&fs::read_to_string(server.folder.join(name)).unwrap_or_default());
    for word in ["reopen", "USR1"] {
        (0..5).for_each(|_| assert_eq!(server.get("/").0, 200));
        fs::rename(server.folder.join("access.log"), server.folder.join("old.log")).unwrap();
        if word == "reopen" {
            let (is_done, said) = server.say("reopen");
            assert!(is_done && said == "1 log was opened again.\n", "{said}");
        } else {
            server.signal(libc::SIGUSR1);
            let start = Instant::now();
            while !server.folder.join("access.log").exists() && start.elapsed() < PATIENCE {
                thread::sleep(Duration::from_millis(1));
            }
        }
        // Nobody writes to the old file any more, and nothing is missing in it.
        assert_eq!(read("old.log"), 5);
        assert_eq!(server.get("/new").0, 200);
        let new = server.written("access.log", "/new");
        assert_eq!(lines(&new), 1, "{new}");
        assert_eq!(read("old.log"), 5);
        fs::remove_file(server.folder.join("access.log")).unwrap();
        assert!(server.say("reopen").0);
    }
}

/// Whoever may write to the folder of one site can put anything in the place of its log and its passwords.
#[test]
fn the_files_of_one_site_never_stop_the_others() {
    let config = "example.org {\nlisten 127.0.0.1:0\nrules off\nrespond 200 hello\n\
                  /shop/* {\nlog shop/access.log\nrespond 200 shop\n}\n\
                  /staff/* {\nlogin shop/users\nrespond 200 staff\n}\n/numbers {\nmetrics\n}\n}\n";
    let (folders, login) = ([("shop/users", logins::USERS), ("shop/access.log/in", "")], logins::basic("bob:bobs"));
    let mut server = Server::with(config, &folders);
    let login = format!("Authorization: {login}\r\n");
    let staff = |server: &Server| ask(server, "/staff/", &login).split(' ').nth(1).unwrap().to_owned();
    let fine = |server: &Server| {
        // Each worker gets some of these.
        (0..8).for_each(|_| assert_eq!(server.get("/"), (200, b"hello".to_vec())));
        assert_eq!(server.get("/shop/"), (200, b"shop".to_vec()));
    };
    let log = server.folder.join("shop/access.log");
    let users = server.folder.join("shop/users");
    let pipe = |path: &Path| assert!(Command::new("mkfifo").arg(path).status().unwrap().success());

    // A folder is in the place of the log from the start.
    fine(&server);
    let closed = |cause: &str, cure: &str| {
        format!("the log {} cannot be written: {cause}. {cure}. Then run: jetgate reload. Until then, its lines are lost", log.display())
    };
    let is_folder = closed("Is a directory (os error 21)", "Remove the folder with this name, or write another path");
    assert!(server.logged(&is_folder), "{}", server.log.lock().unwrap());
    wait_for_lost(&server, 1);
    fs::remove_dir_all(&log).unwrap();

    // Then it is a pipe that nobody reads.
    pipe(&log);
    let (is_done, said) = server.say("reload");
    let is_pipe = closed("it is a pipe that nobody reads", "Start the program that reads it first, or remove the pipe");
    assert!(is_done && said.contains(&is_pipe), "{said}");
    fine(&server);
    server.signal(libc::SIGKILL);
    server.ended();
    server.again();
    fine(&server);
    fs::remove_file(&log).unwrap();
    let (is_done, said) = server.say("reload");
    assert!(is_done && !said.contains("cannot be written"), "{said}");
    fine(&server);
    server.written("shop/access.log", "/shop/");

    // What cannot be opened later leaves the log as it was.
    fs::rename(&log, server.folder.join("shop/old")).unwrap();
    pipe(&log);
    let (is_done, said) = server.say("reopen");
    assert!(!is_done && said.contains("Until then, it goes on in the old file.\n"), "{said}");
    fine(&server);
    server.written("shop/old", "/shop/");

    // Nobody gets in with passwords that cannot be read, and nobody else waits for them.
    assert_eq!(staff(&server), "200");
    for other in ["pipe", "/dev/zero"] {
        fs::remove_file(&users).unwrap();
        if other == "pipe" {
            pipe(&users)
        } else {
            symlink(other, &users).unwrap()
        };
        wait_until("the passwords are looked at again", || staff(&server) == "403");
        (0..8).for_each(|_| assert_eq!(staff(&server), "403"));
        fine(&server);
        assert!(server.say("reload").0);
    }
    fs::remove_file(&users).unwrap();
    fs::write(&users, logins::USERS).unwrap();
    wait_until("the passwords count again", || staff(&server) == "200");
}

/// Waits until the metric says that this many lines are lost.
fn wait_for_lost(server: &Server, number: usize) {
    let (line, start) = (format!("\njetgate_log_lines_lost_total {number}\n"), Instant::now());
    while !String::from_utf8(server.get("/numbers").1).unwrap().contains(&line) {
        assert!(start.elapsed() < PATIENCE, "there are never {number} lost lines");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_full_disk_costs_lines_but_no_answers() {
    // Each write there fails as on a full disk.
    let server = Server::answering("respond 200 hello\n/log {\nlog /dev/full\n}\n/numbers {\nmetrics\n}", None);
    for lost in [5, 10] {
        (0..5).for_each(|_| assert_eq!(server.get("/log").0, 200));
        wait_for_lost(&server, lost);
    }
    let said = server.log.lock().unwrap().clone();
    let message = "the log /dev/full cannot be written, so its lines are lost: No space left on device (os error 28)\n";
    assert!(said.contains(message) && said.matches("/dev/full").count() == 1, "{said}");
}

#[test]
fn a_log_goes_on_with_a_new_line_when_there_is_room_again() {
    // SAFETY: nobody else here waits for this signal. It comes with the limit below, and would end the server.
    unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    let server = Server::answering("respond 200 hello\n/log/* {\nlog access.log\n}\n/numbers {\nmetrics\n}", None);
    // A limit for the size of files cuts off a line as a full disk does.
    let room = |bytes| {
        let limit = libc::rlimit { rlim_cur: bytes, rlim_max: libc::RLIM_INFINITY };
        // SAFETY: the limit lives until the call is over.
        assert_eq!(unsafe { libc::prlimit(serving(server.first()) as i32, libc::RLIMIT_FSIZE, &limit, ptr::null_mut()) }, 0);
    };
    let ask = |target: &str| assert_eq!(server.get(target).0, 200);
    ask("/log/first");
    let first = server.written("access.log", "/log/first");
    room(first.len() as u64 + 20);
    ask("/log/cut");
    wait_for_lost(&server, 1);
    (0..5).for_each(|_| ask("/log/lost"));
    wait_for_lost(&server, 6);
    room(libc::RLIM_INFINITY);
    ask("/log/last");
    let all = server.written("access.log", "/log/last");
    let lines: Vec<_> = all.strip_prefix(&first).unwrap().split('\n').collect();
    assert!(matches!(lines[..], [cut, last, ""] if cut.len() == 20 && last.starts_with("127.0.0.1 ")), "{all}");
    assert!(server.logged("access.log is written again. Lines lost: 6\n"));

    // Nothing has to be ended in a file that somebody has emptied.
    room(all.len() as u64 + 20);
    ask("/log/cut");
    wait_for_lost(&server, 7);
    fs::write(server.folder.join("access.log"), "").unwrap();
    room(libc::RLIM_INFINITY);
    ask("/log/new");
    let new = server.written("access.log", "/log/new");
    assert!(new.starts_with("127.0.0.1 ") && new.lines().count() == 1, "{new}");
    assert!(server.logged("access.log is written again. Lines lost: 1\n"));
    let said = server.log.lock().unwrap().clone();
    let message = "access.log cannot be written, so its lines are lost: File too large (os error 27)\n";
    assert!(said.matches(message).count() == 2 && said.matches("access.log").count() == 4, "{said}");
}

#[test]
fn quitting_finishes_requests_already_read_together() {
    let application = Application::start();
    for has_ring in [true, false] {
        let mut server = Server::begin(&site("second", &application), &[], has_ring);
        let (mut stream, mut answers) = visit(&server);
        let first = format!("/held/pipeline-{has_ring}");
        stream.write_all(format!("{}{}", request(&first, ""), request("/", "")).as_bytes()).unwrap();
        application.wait_for(&first);
        server.signal(libc::SIGQUIT);
        let start = Instant::now();
        while !is_closed(server.address) {
            assert!(start.elapsed() < PATIENCE);
        }
        application.let_go(&first);
        let (head, body) = next_head(&mut answers);
        assert_eq!(body, b"held");
        assert!(!head.contains("connection: close"), "{head}");
        let (head, body) = next_head(&mut answers);
        assert_eq!(body, b"second");
        assert!(head.contains("connection: close"), "{head}");
        assert_eq!(server.ended().0, Some(0));
    }
}

#[test]
fn it_ends_when_everybody_has_an_answer() {
    let (application, state) = (Application::start(), InMemory::new("answer"));
    for (how, has_ring) in [("stop", true), ("quit", true), ("TERM", false), ("QUIT", false), ("INT", true)] {
        let address = free();
        let door = std::env::temp_dir().join(format!("jetgate-door-{}.sock", std::process::id()));
        let config = site("one", &application).replace("127.0.0.1:0", &format!("{address}\nlisten unix:{}", door.display()));
        let mut server = state.server(&format!("pid-file number\n{config}"), has_ring);
        assert!(server.address == address && door.exists());
        let number = fs::read_to_string(server.folder.join("number")).unwrap();
        assert_eq!(number.trim(), server.number.to_string());
        let (mut idle, mut idle_answers) = visit(&server);
        ask_on(&mut idle, "/");
        assert_eq!(next_answer(&mut idle_answers).0, 200);
        let (mut slow, mut slow_answers) = visit(&server);
        let held = format!("/held/{how}");
        ask_on(&mut slow, &held);
        application.wait_for(&held);
        let start = Instant::now();
        let ending = thread::scope(|scope| {
            let command = scope.spawn(|| match how {
                "TERM" => server.signal(libc::SIGTERM),
                "QUIT" => server.signal(libc::SIGQUIT),
                "INT" => server.signal(libc::SIGINT),
                word => assert_eq!(server.say(word), (true, "The server has ended.\n".to_owned())),
            });
            // Whoever waits for nothing has to leave at once, and nobody else comes in.
            assert_eq!(idle_answers.read(&mut [0; 10]).unwrap(), 0);
            // One worker may be a little later than the other.
            while !is_closed(address) {
                assert!(start.elapsed() < PATIENCE, "{how}: it still lets others in");
            }
            has(&server.say("status").1, &["It ends as soon as everybody has the whole answer"]);
            assert_eq!(server.say("reload"), (false, "The server ends right now, so nothing new is taken over.\n".to_owned()));
            let done = Instant::now();
            application.let_go(&held);
            let (head, body) = next_head(&mut slow_answers);
            has(&head, &["connection: close"]);
            assert_eq!(body, b"held");
            command.join().unwrap();
            done
        });
        assert_eq!(server.ended().0, Some(0));
        // It does not wait for the end of the five seconds that some of these words give everybody.
        assert!(ending.elapsed() < Duration::from_secs(4), "{how}: {:?}", ending.elapsed());
        assert!(!server.folder.join("number").exists() && !door.exists());
        // The last lines are in the log too.
        assert_eq!(lines(&server.written("access.log", &held)), 2);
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
    application.wait_for("/slow/60000");
    server.signal(libc::SIGQUIT);
    let (status, time) = server.ended();
    assert!(status == Some(0) && time > Duration::from_millis(200) && time < Duration::from_secs(20), "{time:?}");
    // Whoever says it twice means it.
    let state = InMemory::new("twice");
    let mut server = state.server(&site("one", &application), true);
    let (mut slow, _answers) = visit(&server);
    ask_on(&mut slow, "/slow/60001");
    application.wait_for("/slow/60001");
    server.signal(libc::SIGTERM);
    assert!(server.logged("1 visitor may still get their answers, for 5 seconds at most"));
    server.signal(libc::SIGTERM);
    let (status, time) = server.ended();
    assert!(status == Some(0) && time < Duration::from_secs(4), "{time:?}");
}

#[test]
fn systemd_hears_how_it_is() {
    let notes = Notes::new();
    let place = notes.place();
    let application = Application::start();
    let variables = [("NOTIFY_SOCKET", &*place), ("WATCHDOG_USEC", "400000")];
    let mut server = Server::launch(&site("one", &application), &[], &variables);
    assert_eq!(notes.next(), "READY=1\nSTATUS=1 site on 1 address");
    assert_eq!(notes.next(), "WATCHDOG=1");
    assert!(server.change(&site("two", &application)).0);
    has(&notes.word(), &["RELOADING=1\nMONOTONIC_USEC="]);
    has(&notes.word(), &["READY=1"]);
    server.signal(libc::SIGTERM);
    assert_eq!(notes.word(), "STOPPING=1");
    assert_eq!(server.ended().0, Some(0));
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
    has(&said, &[&format!("runs as process {}", two.number), "Listening on   127.0.0.1:", "Workers        2", "Connections    0"]);
    assert_eq!(run(&["-s", "reload", "-c", folder]).0, 0);
    let (end, said) = run(&["reload"]);
    assert_eq!(end, 1);
    has(&said, &["Several servers run here", &one.number.to_string(), one.folder.to_str().unwrap()]);
    let (end, said) = run(&["stop", "/not/there"]);
    assert_eq!(end, 1);
    has(&said, &["No jetgate runs with /not/there", folder]);
}

#[test]
fn many_changes_leave_nothing_behind() {
    let application = Application::start();
    let server = Server::with(&site("one", &application), &[]);
    let memory = || {
        let status = fs::read_to_string(format!("/proc/{}/status", server.serving())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:")).unwrap();
        line.trim().trim_end_matches(" kB").parse::<usize>().unwrap()
    };
    let files = || fs::read_dir(format!("/proc/{}/fd", server.serving())).unwrap().count();
    let round = || {
        for number in 0..100 {
            assert!(server.change(&site(["one", "two"][number % 2], &application)).0);
            assert_eq!(server.get("/").0, 200);
        }
        // What is old goes within a second or two.
        thread::sleep(Duration::from_millis(2500));
        (memory(), files())
    };
    // The first rounds take more: the more changes come at once, the more of the old ones are still there together, and what that needed
    // is kept for the next time. What a change leaves behind would come on top in every round.
    let mut seen = vec![round()];
    let has_grown = |seen: &[(usize, usize)]| !seen.windows(2).any(|two| two[1].0 < two[0].0 + 100 && two[1].1 <= two[0].1 + 2);
    while has_grown(&seen) {
        assert!(seen.len() < 10, "kB of memory and open files after each hundred changes: {seen:?}");
        seen.push(round());
    }
}

/// How many threads a process has. None if it is gone.
fn threads(number: u32) -> Option<usize> {
    fs::read_dir(format!("/proc/{}/task", serving(number))).ok().map(Iterator::count)
}

/// Waits for something that takes a moment.
#[track_caller]
fn wait_until(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < PATIENCE, "{what}: this has not come");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Waits until so many more have their answers, however busy the machine is.
fn more(answered: &AtomicUsize, count: usize) {
    let (wanted, start) = (answered.load(Relaxed) + count, Instant::now());
    while answered.load(Relaxed) < wanted {
        assert!(start.elapsed() < PATIENCE, "{answered:?} of {wanted}");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn nobody_notices_that_another_server_takes_over() {
    let application = Application::start();
    for has_ring in [true, false] {
        let mut server = Server::begin(&site("one", &application), &[], has_ring);
        let (address, first) = (server.address, server.first());
        let (mut waiting, mut answers) = visit(&server);
        ask_on(&mut waiting, "/");
        assert_eq!(next_answer(&mut answers), (200, b"one".to_vec()));
        let (mut upload, mut upload_answers) = visit(&server);
        upload.write_all(b"POST /slow/1 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 10\r\n\r\nhalf ").unwrap();
        let (mut tunnel, mut heard) = visit(&server);
        tunnel.write_all(request("/upgrade", "Connection: Upgrade\r\nUpgrade: shout\r\n").as_bytes()).unwrap();
        let mut greeting = String::new();
        while !greeting.ends_with("\r\n\r\n") {
            heard.read_line(&mut greeting).unwrap();
        }
        heard.read_exact(&mut [0; 2]).unwrap();

        let (is_over, answered) = (AtomicBool::new(false), AtomicUsize::new(0));
        thread::scope(|scope| {
            for number in 0..4 {
                let (is_over, answered) = (&is_over, &answered);
                scope.spawn(move || {
                    let come = || {
                        let stream = TcpStream::connect(address).unwrap();
                        stream.set_read_timeout(Some(PATIENCE)).unwrap();
                        (stream.try_clone().unwrap(), BufReader::new(stream))
                    };
                    let (mut stream, mut answers) = come();
                    while !is_over.load(Relaxed) {
                        ask_on(&mut stream, "/");
                        let (head, body) = next_head(&mut answers);
                        assert!(head.contains(" 200 ") && matches!(&*body, b"one" | b"two"), "{head} {body:?}");
                        answered.fetch_add(1, Relaxed);
                        // Half of them come anew each time, and the others when they are told to.
                        if number % 2 == 0 || head.to_ascii_lowercase().contains("\r\nconnection: close\r\n") {
                            (stream, answers) = come();
                        }
                    }
                });
            }
            let _end = End(&is_over);
            more(&answered, 100);
            server.write(&site("two", &application));
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
            has(&said, &["jetgate ", " has taken over as process ", "visitors may still get their answers from the one before"]);
            more(&answered, 100);
        });
        assert_ne!(server.number, first);
        assert_eq!(server.get("/"), (200, b"two".to_vec()));

        // Those from before get what they have asked for, and hear that they should come anew.
        ask_on(&mut waiting, "/");
        let (head, body) = next_head(&mut answers);
        assert_eq!(body, b"one");
        has(&head.to_ascii_lowercase(), &["\r\nconnection: close\r\n"]);
        assert_eq!(answers.read(&mut [0; 9]).unwrap(), 0);
        upload.write_all(b"done!").unwrap();
        let (head, body) = next_head(&mut upload_answers);
        has(&head, &["X-Site: one"]);
        assert_eq!(body, b"slow");
        // Once all is well, only the last of them holds the one before.
        assert!(server.say("reload").0);
        wait_until("one visitor is left", || {
            server.say("status").1.contains(&format!("Process {first}, the server before this one, still has 1 visitor."))
        });
        tunnel.write_all(b"go on").unwrap();
        let mut echo = [0; 5];
        heard.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"GO ON");
        assert!(threads(first).unwrap() > 1);
        drop((tunnel, heard));
        // Whoever has started the first one can still talk to it.
        wait_until("somebody small stands in", || threads(first) == Some(1));
        wait_until("the new one knows it", || !server.say("status").1.contains("the server before this one"));
        server.write(&site("three", &application));
        assert_eq!(unsafe { libc::kill(first as i32, libc::SIGHUP) }, 0);
        wait_until("the change", || server.get("/").1 == b"three");
        assert_eq!(unsafe { libc::kill(first as i32, libc::SIGTERM) }, 0);
        assert_eq!(server.ended().0, Some(0));
        assert!(is_closed(address) && threads(server.number).is_none());
    }
}

/// The process in the middle has begun to exit and cannot forward the signal any more.
/// Its child is still serving. A single stop request to the original PID must reach it.
#[test]
fn a_stop_reaches_a_server_adopted_after_the_signal() {
    use std::process::Stdio;
    // Keep the child alive on a pipe until it gets the signal, even if the supervisor takes time to start.
    // The child itself announces that it has restored the default action for TERM.
    let script = r#"
        exec 3<&0
        (trap 'exit 0' TERM; (trap - TERM; echo ready; read -r line <&3) & wait) &
        export JETGATE_TASK='stand in'
        exec "$1"
    "#;
    let mut first = Command::new("sh")
        .args(["-c", script, "test", env!("CARGO_BIN_EXE_jetgate")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_open = first.stdin.take().unwrap();
    let mut line = String::new();
    BufReader::new(first.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    let pid = first.id();
    wait_until("the supervisor listens for signals", || {
        fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .flatten()
            .any(|fd| fs::read_link(fd.path()).is_ok_and(|path| path == std::path::Path::new("anon_inode:[signalfd]")))
    });
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGTERM) }, 0);
    wait_until("the last server has ended", || first.try_wait().unwrap().is_some());
    assert_eq!(first.wait().unwrap().code(), Some(128 + libc::SIGTERM));
}

#[test]
fn many_servers_can_follow_each_other() {
    let application = Application::start();
    let config = |word: &str, server: Option<&Server>| {
        let door = server.map_or(String::new(), |server| format!("listen unix:{}\n", server.folder.join("door.sock").display()));
        site(word, &application).replace("rules off", &format!("{door}timeout body 10m\nrules off"))
    };
    let mut server = Server::with(&config("one", None), &[]);
    assert!(server.change(&config("one", Some(&server))).0);
    let door = server.folder.join("door.sock");
    let files = |number: u32| fs::read_dir(format!("/proc/{}/fd", serving(number))).unwrap().count();
    // One of them stays in the first server all the time.
    let (mut upload, mut upload_answers) = visit(&server);
    upload.write_all(b"POST /slow/1 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 10\r\n\r\nhalf ").unwrap();
    let mut most = None;
    for word in ["two", "three", "four", "five"] {
        let before = server.number;
        let first = server.first() as i32;
        let signal = |signal| assert_eq!(unsafe { libc::kill(first, signal) }, 0);
        // It hears at once that the one between them has ended, and who comes after it.
        let is_held = word == "four";
        if is_held {
            signal(libc::SIGSTOP);
        }
        server.write(&config(word, Some(&server)));
        // It can be said by a signal as well.
        if word == "three" {
            server.signal(libc::SIGUSR2);
            let place = server.folder.to_str().unwrap().to_owned();
            let run = || std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["status", &place]).output().unwrap().stdout;
            wait_until("a new server", || {
                let said = String::from_utf8(run()).unwrap();
                said.contains("runs as process ")
                    && !said.contains(&format!("runs as process {before} "))
                    && !said.contains(&format!("runs as process {before},"))
            });
            let said = String::from_utf8(run()).unwrap();
            let rest = said.split_once("runs as process ").unwrap().1;
            server.number = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
        } else {
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
        }
        assert_eq!(server.get("/"), (200, word.as_bytes().to_vec()));
        let mut local = std::os::unix::net::UnixStream::connect(&door).unwrap();
        local.write_all(request("/", "").as_bytes()).unwrap();
        assert_eq!(next_answer(&mut BufReader::new(local)), (200, word.as_bytes().to_vec()));
        assert!(server.say("reload").0);
        if is_held {
            wait_until("the one between them is over", || fs::read_to_string(format!("/proc/{before}/stat")).unwrap().contains(") Z "));
            signal(libc::SIGCONT);
        }
        if before != server.first() {
            wait_until("the one between them has ended", || threads(before).is_none());
        }
        // The folder opens even when the previous server still holds the lock. Count only once this one can read the store.
        wait_until("the store of the refusals", || {
            Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("why").arg(&server.folder).output().unwrap().status.success()
        });
        // What is under way may need one more for a moment, but nothing piles up from server to server.
        let most = *most.get_or_insert_with(|| files(server.number));
        wait_until("as few open files as in the first of them", || files(server.number) <= most);
    }
    upload.write_all(b"done!").unwrap();
    has(&next_head(&mut upload_answers).0, &["HTTP/1.1 200", "X-Site: one"]);
    let first = server.first();
    wait_until("somebody small stands in", || threads(first) == Some(1));
    // The one that stands in ends like the last server.
    server.signal(libc::SIGKILL);
    assert_eq!(server.ended().0, Some(128 + libc::SIGKILL));
}

/// A program of its own for a server, in a folder that is gone afterwards.
struct Copy(std::path::PathBuf);

impl Copy {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("program-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed));
        let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&folder).unwrap();
        let copy = Self(folder.join("jetgate"));
        copy.put(&fs::read(env!("CARGO_BIN_EXE_jetgate")).unwrap());
        copy
    }

    /// Puts another program into its place, as the package managers do it.
    fn put(&self, program: &[u8]) {
        let (new, data) = (self.0.with_extension("new"), self.0.with_extension("data"));
        // Another test may begin a process at this moment. It would hold a file that is written here, and Linux starts no program that
        // somebody writes to. So another process writes it.
        fs::write(&data, program).unwrap();
        assert!(Command::new("cp").args([&data, &new]).status().unwrap().success());
        fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        fs::rename(new, &self.0).unwrap();
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
    }
}

#[test]
fn a_new_version_that_does_not_work_harms_nobody() {
    let application = Application::start();
    let program = Copy::new();
    let numbers = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("numbers-{}", std::process::id()));
    let site = |word: &str, application: &Application| format!("pid-file {}\n{}", numbers.display(), site(word, application));
    let mut server = Server::of(&program.0, &site("one", &application), &[], &[]);
    let first = server.number;
    let works = |server: &Server, word: &str| {
        assert_eq!(server.get("/"), (200, word.as_bytes().to_vec()));
        assert!(server.say("status").0);
        assert_eq!(fs::read_to_string(&numbers).unwrap().trim(), server.number.to_string());
    };
    // With a mistake in the configuration, it does not even begin.
    server.write("example.org {\nlisten 127.0.0.1:0\nrespnd 200 two\n}\n");
    let (is_done, said) = server.restart();
    assert!(!is_done, "{said}");
    has(&said, &["respond 200 two", "The new server has not started, and the one before goes on."]);
    works(&server, "one");
    server.write(&site("two", &application));

    // One reports an error, one exits silently, one is killed, and one cannot start.
    for (script, wanted) in [
        ("#!/bin/sh\necho 'no such library' >&2\nexit 7\n", "no such library"),
        ("#!/bin/sh\nexit 7\n", "The new server has ended with the answer 7, without a word."),
        ("#!/bin/sh\nkill -9 $$\n", "The new server has ended by signal 9, without a word."),
        // Some systems run plain text through a shell. The shell itself cannot be a directory.
        ("#!/bin/sh/jetgate\n", "cannot be started"),
    ] {
        program.put(script.as_bytes());
        has(&server.say("status").1, &["The program was changed since then", "jetgate restart"]);
        let (is_done, said) = server.restart();
        assert!(!is_done, "{said}");
        has(&said, &[wanted]);
        assert_eq!(server.number, first);
        works(&server, "one");
    }
    program.put(&fs::read(env!("CARGO_BIN_EXE_jetgate")).unwrap());
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    assert_ne!(server.number, first);
    works(&server, "two");
    assert!(!server.say("status").1.contains("The program was changed"));

    // It falls over right after it has taken over. The one before is still there, with its own configuration.
    server.signal(libc::SIGKILL);
    server.number = first;
    assert!(server.logged("The new server has fallen over, and the one before goes on. It has ended by signal 9, after "));
    works(&server, "one");
    has(&server.say("status").1, &["The new server has fallen over"]);
    // It can be tried again, and nothing speaks of the trouble any more.
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    works(&server, "two");
    assert!(!server.say("status").1.contains("fallen over"));
    assert!(server.say("stop").0);
    assert_eq!(server.ended().0, Some(0));
    assert!(!numbers.exists());
}

/// Where a server tells systemd how it is.
struct Notes {
    name: String,
    heard: mpsc::Receiver<String>,
    reader: Option<thread::JoinHandle<()>>,
}

impl Notes {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        // A cross-build directory alone can exceed the Unix socket path limit.
        let name = format!("jetgate-notify-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed));
        let ear = UnixDatagram::bind_addr(&Local::from_abstract_name(&name).unwrap()).unwrap();
        let (tell, heard) = mpsc::channel();
        // A new network has only ten places for what nobody has read yet, and the server waits for one while a test waits for the server.
        let reader = thread::spawn(move || {
            let mut text = [0; 500];
            while let Ok(count) = ear.recv(&mut text)
                && count != 0
                && tell.send(String::from_utf8_lossy(&text[..count]).into_owned()).is_ok()
            {}
        });
        Self { name, heard, reader: Some(reader) }
    }

    fn place(&self) -> String {
        format!("@{}", self.name)
    }

    #[track_caller]
    fn next(&self) -> String {
        self.heard.recv_timeout(PATIENCE).unwrap()
    }

    /// The next one that is more than a sign of life.
    #[track_caller]
    fn word(&self) -> String {
        let start = Instant::now();
        loop {
            let next = self.next();
            if next != "WATCHDOG=1" {
                return next;
            }
            assert!(start.elapsed() < PATIENCE, "only signs of life have come");
        }
    }
}

impl Drop for Notes {
    fn drop(&mut self) {
        // Wake the reader even when the server has already sent its last message.
        if let Ok(at) = Local::from_abstract_name(&self.name)
            && UnixDatagram::unbound().and_then(|socket| socket.send_to_addr(&[], &at)).is_ok()
            && let Some(reader) = self.reader.take()
        {
            let _ = reader.join();
        }
    }
}

#[test]
fn the_notification_reader_releases_its_address() {
    let notes = Notes::new();
    let at = Local::from_abstract_name(&notes.name).unwrap();
    drop(notes);
    // A child of another test can hold the socket until it calls exec.
    let start = Instant::now();
    loop {
        match UnixDatagram::bind_addr(&at) {
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::AddrInUse && start.elapsed() < PATIENCE => thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("notification address still in use: {error}"),
        }
    }
}

/// Whoever has started it may have the socket open and read nothing.
#[test]
fn nobody_holds_it_up_by_not_listening() {
    let name = Local::from_abstract_name(format!("jetgate-deaf-{}", std::process::id())).unwrap();
    let _ear = UnixDatagram::bind_addr(&name).unwrap();
    let place = format!("@jetgate-deaf-{}", std::process::id());
    let server = Server::launch("example.org {\nlisten 127.0.0.1:0\nrules off\nrespond 200 hello\n}\n", &[], &[("NOTIFY_SOCKET", &place)]);
    // One sender alone may reach its own limit before that of the socket.
    loop {
        let mouth = UnixDatagram::unbound().unwrap();
        mouth.set_nonblocking(true).unwrap();
        if mouth.send_to_addr(b"full", &name).is_err() {
            break;
        }
        while mouth.send_to_addr(b"full", &name).is_ok() {}
    }
    let start = Instant::now();
    let (is_done, said) = server.say("reload");
    assert!(is_done && start.elapsed() < PATIENCE, "{said}");
}

#[test]
fn systemd_hears_who_has_taken_over() {
    let notes = Notes::new();
    let application = Application::start();
    let place = notes.place();
    let variables = [("NOTIFY_SOCKET", &*place), ("WATCHDOG_USEC", "400000")];
    let mut server = Server::launch(&site("one", &application), &[], &variables);
    let first = server.first();
    has(&notes.word(), &["READY=1"]);
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    // Until all is well, it still looks at the first one, which lives.
    assert_eq!((notes.next(), notes.next()), ("WATCHDOG=1".to_owned(), "WATCHDOG=1".to_owned()));
    assert!(server.say("reload").0);
    assert_eq!(notes.word(), format!("MAINPID={}", server.number));
    has(&notes.word(), &["READY=1\nSTATUS=1 site"]);
    has(&notes.word(), &["RELOADING=1"]);
    has(&notes.word(), &["READY=1"]);
    assert_eq!(notes.next(), "WATCHDOG=1");
    // Nobody has to stand in for it, because systemd knows the next one.
    assert_eq!(server.ended().0, Some(0));
    assert!(threads(first).is_none());
    assert_eq!(server.get("/"), (200, b"one".to_vec()));
    assert!(server.say("stop").0);
    assert_eq!(notes.word(), "STOPPING=1");
}

#[test]
fn the_end_waits_for_the_servers_before_too() {
    let application = Application::start();
    for (word, is_whole) in [("quit", true), ("stop", false)] {
        let mut server = Server::with(&("finish-within 1m\n".to_owned() + &site("one", &application)), &[]);
        let (mut waiting, mut answers) = visit(&server);
        let held = format!("/held/{word}");
        ask_on(&mut waiting, &held);
        application.wait_for(&held);
        assert!(server.restart().0);
        let (start, is_free) = (Instant::now(), AtomicBool::new(!is_whole));
        thread::scope(|scope| {
            if is_whole {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(500));
                    is_free.store(true, Relaxed);
                    application.let_go(&held);
                });
            }
            // It comes back when all of them are gone, and not before.
            let (is_done, said) = server.say(word);
            assert!(is_done && is_free.load(Relaxed), "{said}");
        });
        assert_eq!(server.ended().0, Some(0));
        if is_whole {
            assert_eq!(next_answer(&mut answers), (200, b"held".to_vec()));
        } else {
            assert_eq!(answers.read(&mut [0; 9]).unwrap_or(0), 0);
            // This word gives everybody five seconds, whatever the configuration says.
            assert!(start.elapsed() < Duration::from_secs(30), "{:?}", start.elapsed());
        }
    }
}

/// If something ever goes wrong inside of the server, this decides how far it reaches.
#[test]
fn it_keeps_only_the_rights_that_it_needs() {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let application = Application::start();
    let mut server = Server::with(&("user nobody\n".to_owned() + &site("one", &application)), &[]);
    for is_new in [false, true] {
        // The version that takes over has no more than the one before.
        assert!(!is_new || server.restart().0);
        let (mut workers, mut others) = (0, 0);
        for task in fs::read_dir(format!("/proc/{}/task", server.serving())).unwrap() {
            let task = task.unwrap().path();
            let Ok(status) = fs::read_to_string(task.join("status")) else {
                // A helper may have ended since its name was read.
                assert!(!task.exists(), "{}", task.display());
                continue;
            };
            let value = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).unwrap().trim().to_owned();
            assert_eq!(value("NoNewPrivs:"), "1");
            // CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, SETGID, SETUID, NET_BIND_SERVICE and IPC_LOCK.
            // The first process has SYS_RESOURCE too. No program gets that back from this set, because NoNewPrivs is there.
            assert_eq!(u64::from_str_radix(&value("CapBnd:"), 16).unwrap() & !(0x44cf | 1 << 24), 0, "{status}");
            let own = u64::from_str_radix(&value("CapPrm:"), 16).unwrap() | u64::from_str_radix(&value("CapEff:"), 16).unwrap();
            if value("Uid:").starts_with("0\t") {
                assert_eq!(own & !0x44cf, 0, "{status}");
                others += 1;
            } else {
                assert_eq!(own, 0, "{status}");
                // Programs of that user, for example scripts of PHP, cannot end or stop the whole server with a signal to one of its threads.
                let thread = task.file_name().unwrap().to_str().unwrap();
                let mut kill = Command::new("sh");
                kill.args(["-c", "kill -0 \"$1\"", "sh", thread]).uid(65534).gid(65534).stderr(Stdio::null());
                assert!(!kill.status().unwrap().success(), "{status}");
                workers += 1;
            }
        }
        assert!(workers > 0 && others > 0, "{workers} workers, {others} others");
        assert_eq!(server.get("/"), (200, b"one".to_vec()));
    }
}

/// Each worker needs open files from its first moment on, before there are any visitors. And what opens files for visitors has a limit for
/// processes that root does not have: it must not keep the server from saying what is wrong.
#[test]
fn starts_with_small_limits() {
    // SAFETY: the call takes nothing.
    let is_root = unsafe { libc::geteuid() } == 0;
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("limits-{}", std::process::id()));
    fs::create_dir_all(base.join("closed/www")).unwrap();
    fs::set_permissions(base.join("closed"), fs::Permissions::from_mode(0o700)).unwrap();
    let limits = if is_root { "--nofile=64:4096 --nproc=2" } else { "--nofile=64:4096" };
    let text = format!(
        "#!/bin/sh\nsed -i '1s/workers 2/workers 80/' \"$1/jetgate.conf\"\nexec prlimit {limits} {} \"$@\"\n",
        env!("CARGO_BIN_EXE_jetgate")
    );
    fs::write(base.join("text"), text).unwrap();
    // Made by somebody else: a program that another test starts could hold it open for writing, and then the system does not run it.
    assert!(Command::new("install").args(["-m755".as_ref(), base.join("text").as_path(), &base.join("run")]).status().unwrap().success());
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nfiles {}\n}}\n", base.join("closed/www").display());
    for variables in [&[][..], &[("JETGATE_WITHOUT_IO_URING", "1")]] {
        let server = Server::of(&base.join("run"), &config, &[], variables);
        let threads = fs::read_dir(format!("/proc/{}/task", serving(server.first()))).unwrap();
        // One that has only looked at something may end right now.
        let names = threads.filter_map(|thread| fs::read_to_string(thread.ok()?.path().join("comm")).ok());
        assert_eq!(names.filter(|name| name.starts_with("worker ")).count(), 80);
        assert_eq!(server.get("/").0, if is_root { 403 } else { 404 });
        assert!(!is_root || server.logged("Nobody can get the files in"), "{}", server.log.lock().unwrap());
    }
    fs::remove_dir_all(base).unwrap();
}

/// Whatever it is that no longer fits, the message names the line to change.
#[test]
fn says_which_limit_is_too_small() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("limit-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let config = folder.join("jetgate.conf");
    fs::write(&config, "workers 80\n127.0.0.1:0 {\nrules off\nrespond 200 here\n}\n").unwrap();
    for without_ring in [None, Some(("JETGATE_WITHOUT_IO_URING", "1"))] {
        let starts = (40..).step_by(20).find(|limit| {
            let mut server = Command::new("prlimit");
            server.arg(format!("--nofile={limit}:{limit}")).arg(env!("CARGO_BIN_EXE_jetgate")).arg(&config);
            server.env("JETGATE_STATE", folder.join("state")).envs(without_ring).stderr(Stdio::piped());
            let mut server = server.spawn().unwrap();
            let mut said = String::new();
            for line in BufReader::new(server.stderr.take().unwrap()).lines().map_while(Result::ok) {
                said += &format!("{line}\n");
                if line.contains("listening on") {
                    // SAFETY: the process has not been waited for, so the number is still its own.
                    unsafe { libc::kill(server.id() as i32, libc::SIGKILL) };
                }
            }
            let has_started = server.wait().unwrap().code().is_none();
            assert!(has_started || said.contains("LimitNOFILE="), "{limit}: {said}");
            has_started
        });
        assert!(starts > Some(80), "{starts:?}");
    }
    fs::remove_dir_all(folder).unwrap();
}
