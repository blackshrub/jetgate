//! A server that was started as root is two processes: one that the system and the commands know, and one that serves the visitors.
#[macro_use]
mod common;

use common::*;
use std::{
    fs,
    io::Write,
    net::TcpStream,
    os::{
        fd::AsRawFd,
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

const SITE: &str = "example.org {\nlisten 127.0.0.1:0\nrules off\nrespond 200 {process}\n}";

/// Nobody can have two such processes without root.
fn apart() -> Option<Server> {
    let server = Server::with(SITE, &[]);
    // SAFETY: the call takes nothing.
    let is_root = unsafe { libc::geteuid() } == 0;
    assert_eq!(server.serving() != server.number, is_root);
    is_root.then_some(server)
}

#[track_caller]
fn is_soon(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < PATIENCE, "{what}: this has not come");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Whoever looks for the server finds one number for it everywhere.
#[test]
fn both_are_one_server_to_everybody() {
    let Some(server) = apart() else { return };
    let number = server.number.to_string();
    assert_eq!(server.get("/"), (200, number.clone().into_bytes()));
    has(&server.say("status").1, &[&format!("runs as process {number}, ")]);
    let tasks = fs::read_dir(format!("/proc/{number}/task")).unwrap().count();
    assert_eq!(tasks, 1, "the first of them has one thread only");
    let names = [server.number, server.serving()].map(|one| fs::read_to_string(format!("/proc/{one}/comm")).unwrap());
    assert_eq!(names[0], names[1]);
}

/// None of them goes on without the other one.
#[test]
fn they_end_together() {
    for is_first in [true, false] {
        let Some(mut server) = apart() else { return };
        let (serving, address) = (server.serving(), server.address);
        let ended = if is_first { server.number } else { serving };
        // SAFETY: the call takes numbers only.
        assert_eq!(unsafe { libc::kill(ended as i32, libc::SIGKILL) }, 0);
        // It ends by a signal, as the one that was killed has, and not with an answer.
        assert_eq!(server.ended().0, None, "{is_first}");
        is_soon("the other one ends too", || !Path::new(&format!("/proc/{serving}")).exists());
        // The system closes the last sockets of a process a moment after its end.
        is_soon("the port is free", || TcpStream::connect(address).is_err());
    }
}

/// A signal to all processes of the server at once, as a terminal or a service sends it, is one signal. A second one would cut off
/// whoever still gets an answer.
#[test]
fn a_signal_to_both_counts_once() {
    let Some(mut server) = apart() else { return };
    // SAFETY: the call takes numbers only. The server has a group of its own.
    assert_eq!(unsafe { libc::kill(-(server.number as i32), libc::SIGHUP) }, 0);
    is_soon("it reads its configuration", || server.logged("is in use as it is now"));
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(-(server.number as i32), libc::SIGTERM) }, 0);
    assert_eq!(server.ended().0, Some(0));
    let log = server.log.lock().unwrap().clone();
    assert_eq!((log.matches("is in use as it is now").count(), log.matches("ending, because").count()), (1, 1), "{log}");
}

/// Only the first process sets it, for the second one.
#[test]
fn somebody_who_sets_the_variable_by_hand_hears_why_nothing_starts() {
    let said = std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("/not/there").env("JETGATE_GUARD", "x").output().unwrap();
    assert!(!said.status.success());
    has(&String::from_utf8(said.stderr).unwrap(), &["JETGATE_GUARD is set"]);
}

/// The name behind which the server hears commands.
fn door(server: &Server) -> String {
    // Other programs may call theirs as they like.
    let all = String::from_utf8_lossy(&fs::read("/proc/net/unix").unwrap()).into_owned();
    let is_ours = |name: &&str| name.starts_with("@jetgate/") && name.split('/').nth(1) == Some(&server.number.to_string());
    all.split_whitespace().find(is_ours).expect("the place for commands")[1..].to_owned()
}

/// A script that does this first, and is the server after that.
fn behind(name: &str, line: &str) -> PathBuf {
    let script = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let text = format!("#!/bin/sh\n{line}\nexec '{}' \"$@\"\n", env!("CARGO_BIN_EXE_jetgate"));
    // Another process writes it. A test beside this one could start something in this moment, which would hold it open for writing.
    let write = "printf %s \"$1\" > \"$0\" && chmod 755 \"$0\"";
    assert!(std::process::Command::new("sh").args(["-c", write]).arg(&script).arg(text).status().unwrap().success());
    script
}

/// A container often starts its application first, and then the server in the place of the shell. The application is a child of the server
/// then, but no server: it hears nothing that is meant for one, and nobody takes it for one that goes on when the server has ended.
#[test]
fn another_child_of_the_first_process_is_no_server() {
    let script = behind("container", "sleep 1000 > /dev/null 2>&1 &");
    for has_next in [false, true] {
        let application = Application::start();
        let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n}}", application.address);
        let mut server = Server::of(&script, &site, &[], &[]);
        let parent =
            |child: &u32| fs::read_to_string(format!("/proc/{child}/stat")).ok()?.rsplit_once(") ")?.1.split(' ').nth(1)?.parse().ok();
        let is_sleeping = |child: &u32| fs::read(format!("/proc/{child}/cmdline")).is_ok_and(|line| line.starts_with(b"sleep\0"));
        let all = fs::read_dir("/proc").unwrap().flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok());
        let other = all.into_iter().find(|child| is_sleeping(child) && parent(child) == Some(server.number)).expect("the other child");
        if has_next {
            // As long as somebody waits for an answer of it, the server before stays, and hands on what it hears.
            let mut visitor = TcpStream::connect(server.address).unwrap();
            visitor.write_all(b"GET /held/long HTTP/1.1\r\nHost: example.org\r\n\r\n").unwrap();
            application.wait_for("/held/long");
            let (is_done, said) = server.say("restart");
            assert!(is_done, "{said}");
            server.signal(libc::SIGHUP);
            is_soon("the next server reads its configuration", || server.logged("is in use as it is now"));
            assert!(is_sleeping(&other), "a signal for the next server has reached the application");
            server.signal(libc::SIGTERM);
            application.let_go("/held/long");
        } else {
            // SAFETY: the call takes numbers only.
            assert_eq!(unsafe { libc::kill(server.serving() as i32, libc::SIGKILL) }, 0);
            assert_eq!(server.ended().0, None, "by the same signal");
            assert!(is_sleeping(&other));
        }
        // SAFETY: as above.
        unsafe { libc::kill(other as i32, libc::SIGKILL) };
    }
    fs::remove_file(script).unwrap();
}

/// A program that is not there any more when the test has ended, however that was.
struct Started(std::process::Child);

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whoever stops a server that still reads its configuration does not have to say it again later.
#[test]
fn a_stop_counts_from_the_first_moment_on() {
    // SAFETY: the call takes nothing.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("early-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    // It takes a while to read all of them.
    let sites: String = (0..3000).map(|number| format!("site{number}.example.org {{\nlisten 127.0.0.1:0\nrespond 200 x\n}}\n")).collect();
    fs::write(folder.join("jetgate.conf"), format!("workers 1; certificates https://127.0.0.1:1/directory\n{sites}")).unwrap();
    let send = |number: u32, signal| {
        // SAFETY: the call takes numbers only.
        assert_eq!(unsafe { libc::kill(number as i32, signal) }, 0);
    };
    let mut server = Started(
        std::process::Command::new(env!("CARGO_BIN_EXE_jetgate")).arg(&folder).stderr(std::process::Stdio::null()).spawn().unwrap(),
    );
    let mut second = server.0.id();
    is_soon("the second process", || {
        second = serving(server.0.id());
        second != server.0.id()
    });
    send(second, libc::SIGSTOP);
    let about = fs::read_to_string(format!("/proc/{second}/status")).unwrap();
    let blocked = about.lines().find_map(|line| line.strip_prefix("SigBlk:")).map(|set| u64::from_str_radix(set.trim(), 16).unwrap());
    assert_eq!(blocked, Some(0), "it has not begun to hear signals, so they have to end it");
    send(server.0.id(), libc::SIGTERM);
    send(second, libc::SIGCONT);
    let mut status = None;
    is_soon("it ends", || {
        status = server.0.try_wait().unwrap();
        status.is_some()
    });
    assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status.unwrap()), Some(libc::SIGTERM));
    fs::remove_dir_all(folder).unwrap();
}

/// Everybody on the machine can knock where commands come in. Those who may not give any are sent away, and nobody else waits for that.
#[test]
fn strangers_at_the_door_do_not_keep_it_busy() {
    let Some(mut server) = apart() else { return };
    let (name, is_over) = (door(&server), Arc::new(AtomicUsize::new(0)));
    let knock = |_| {
        let (place, is_over) = (SocketAddr::from_abstract_name(&name).unwrap(), is_over.clone());
        thread::spawn(move || {
            // SAFETY: the call takes numbers only. Unlike the function of the library it changes the user of this thread alone, which ends.
            assert_eq!(unsafe { libc::syscall(libc::SYS_setresuid, 65534, 65534, 65534) }, 0);
            while is_over.load(Relaxed) == 0 {
                let _ = UnixStream::connect_addr(&place);
            }
        })
    };
    let strangers: Vec<_> = (0..4).map(knock).collect();
    thread::sleep(Duration::from_millis(300));
    server.signal(libc::SIGHUP);
    is_soon("it reads its configuration", || server.logged("is in use as it is now"));
    server.signal(libc::SIGTERM);
    assert_eq!(server.ended().0, Some(0));
    is_over.store(1, Relaxed);
    strangers.into_iter().for_each(|stranger| stranger.join().unwrap());
}

/// Both processes ask each other. However many commands come while the server is busy, none of the two waits for the other one for ever.
#[test]
fn many_commands_at_once_do_not_bring_it_to_a_standstill() {
    // Each change of the configuration is also news for systemd, which only the first process may tell.
    let place = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("systemd-{}", std::process::id()));
    let systemd = UnixDatagram::bind(&place).unwrap();
    thread::spawn(move || while systemd.recv(&mut [0; 4096]).is_ok() {});
    let mut server = Server::launch(SITE, &[], &[("NOTIFY_SOCKET", place.to_str().unwrap())]);
    if server.serving() == server.number {
        return;
    }
    let name = door(&server);
    server.hold(true);
    let count = Arc::new(AtomicUsize::new(0));
    let callers = thread::spawn({
        let count = count.clone();
        move || {
            let place = SocketAddr::from_abstract_name(name).unwrap();
            let call = |_| {
                let mut stream = UnixStream::connect_addr(&place).ok()?;
                stream.write_all(b"reload\n").ok()?;
                count.fetch_add(1, Relaxed);
                Some(stream)
            };
            (0..1000).map_while(call).collect::<Vec<_>>()
        }
    });
    // Nobody gets in any more once both processes have taken as many as they have room for.
    let mut before = 0;
    is_soon("there is no room for more", || {
        thread::sleep(Duration::from_millis(200));
        let now = count.load(Relaxed);
        now > 0 && std::mem::replace(&mut before, now) == now
    });
    server.signal(libc::SIGHUP);
    server.signal(libc::SIGTERM);
    server.hold(false);
    assert_eq!(server.ended().0, Some(0), "after {before} commands");
    drop(callers.join());
    fs::remove_file(place).unwrap();
}

/// A site whose application keeps a visitor waiting for as long as a test wants.
fn holding(application: &Application) -> String {
    format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n}}", application.address)
}

/// Has a visitor wait for an answer, so that this server stays after a restart.
fn hold(server: &Server, application: &Application, path: &str) -> TcpStream {
    let mut visitor = TcpStream::connect(server.address).unwrap();
    visitor.write_all(format!("GET {path} HTTP/1.1\r\nHost: example.org\r\n\r\n").as_bytes()).unwrap();
    application.wait_for(path);
    visitor
}

/// Whether a process has ended, also if nobody has asked how yet.
fn is_gone(number: u32) -> bool {
    let about = fs::read_to_string(format!("/proc/{number}/stat")).unwrap_or_default();
    about.rsplit_once(") ").is_none_or(|(_, rest)| rest.starts_with(['Z', 'X']))
}

/// A server is a child of the one before it for as long as that one has visitors. The first process counts it all the same, whichever of them
/// ends first, and hands on what it hears to the last one.
#[test]
fn servers_may_end_in_any_order() {
    // SAFETY: the call takes nothing.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let application = Application::start();
    let mut server = Server::with(&holding(&application), &[]);
    let (first, serving) = (server.number, server.serving());
    let (mut numbers, mut visitors) = (Vec::new(), Vec::new());
    for path in ["/held/1", "/held/2", "/held/3"] {
        visitors.push(hold(&server, &application, path));
        numbers.push(server.number);
        let (is_done, said) = server.restart();
        assert!(is_done, "{said}");
    }
    application.let_go("/held/2");
    is_soon("the second server ends", || is_gone(numbers[1]));
    application.let_go("/held/1");
    is_soon("the first server ends", || is_gone(serving));
    // What it would do wrong, it would do at once.
    thread::sleep(Duration::from_millis(300));
    assert!(!is_gone(first) && !is_gone(server.number), "the first process has to stay as long as a server runs");
    // SAFETY: the call takes numbers only.
    assert_eq!(unsafe { libc::kill(first as i32, libc::SIGTERM) }, 0);
    is_soon("the last server hears the signal", || is_gone(server.number));
    server.ended();
}

/// What the first server does not read any more, because it ends in this moment, is for the next one.
#[test]
fn a_stop_is_not_lost_with_the_server_that_ends() {
    // SAFETY: the call takes nothing.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let application = Application::start();
    let mut server = Server::with(&holding(&application), &[]);
    let (first, serving) = (server.number as i32, server.serving() as i32);
    let _visitor = hold(&server, &application, "/held/1");
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    for (number, signal) in [(serving, libc::SIGSTOP), (first, libc::SIGTERM), (serving, libc::SIGKILL)] {
        // SAFETY: the call takes numbers only.
        assert_eq!(unsafe { libc::kill(number, signal) }, 0);
    }
    is_soon("the next server hears the signal", || is_gone(server.number));
    server.ended();
}

/// Puts open files on their way to somebody who does not take them. The kernel counts them for all programs of this user.
fn under_way(many: usize) -> UnixStream {
    let (here, there) = UnixStream::pair().unwrap();
    let files = vec![there.as_raw_fd(); many];
    let (size, mut notes, mut byte) = (size_of_val(&files[..]), [0_u64; 140], [0_u8]);
    let mut text = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    // SAFETY: everything that the message points to lives until the call is over, and the notes have room for 253 files, the most of all.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        (message.msg_iov, message.msg_iovlen, message.msg_control) = (&raw mut text, 1, notes.as_mut_ptr().cast());
        message.msg_controllen = libc::CMSG_SPACE(size as u32) as _;
        let note = libc::CMSG_FIRSTHDR(&raw const message);
        ((*note).cmsg_level, (*note).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
        (*note).cmsg_len = libc::CMSG_LEN(size as u32) as _;
        std::ptr::copy_nonoverlapping(files.as_ptr().cast::<u8>(), libc::CMSG_DATA(note), size);
        libc::sendmsg(there.as_raw_fd(), &raw const message, 0)
    };
    assert_eq!(sent, 1, "{}", std::io::Error::last_os_error());
    // As long as this end is there and has not read them, they stay under way.
    here
}

/// Takes the right from the server with which root goes beyond limits, as many services and containers do.
const LIMITED: &str = "[ \"$LIMITED\" ] || LIMITED=1 exec setpriv --bounding-set=-sys_resource,-sys_admin -- \"$0\" \"$@\"";

/// Whether this system lets a test take it away.
fn can_limit() -> bool {
    // SAFETY: the call takes nothing.
    let is_root = unsafe { libc::geteuid() } == 0;
    let take = ["--bounding-set=-sys_resource,-sys_admin", "true"];
    is_root && std::process::Command::new("setpriv").args(take).output().is_ok_and(|output| output.status.success())
}

/// Most programs may have 1024 files open until they ask for more, and the kernel lets nobody hand over a file while more than that are under
/// way. So the first process has to ask for more too.
#[test]
fn a_busy_machine_does_not_keep_it_from_handing_things_over() {
    if !can_limit() {
        return;
    }
    let _files = under_way(200);
    let mut server = Server::of(&behind("few", &format!("{LIMITED}\nulimit -Sn 128")), SITE, &[], &[]);
    let (is_done, said) = server.say("status");
    assert!(is_done, "{said}");
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
}

/// If it may not have more, whoever has asked for something hears that, and goes on.
#[test]
fn what_cannot_be_handed_over_holds_up_nobody() {
    if !can_limit() {
        return;
    }
    let mut server = Server::of(&behind("fewest", &format!("{LIMITED}\nulimit -n 256")), SITE, &[], &[]);
    let files = [under_way(200), under_way(200)];
    server.signal(libc::SIGUSR2);
    is_soon("the server says that no other one can start", || server.logged("the system does not hand over open files"));
    // A command does not reach the server either. Whoever has typed it hears why, and not that no server is there.
    is_soon("the command says why", || server.say("status").1.contains("does not hand over open files"));
    drop(files);
    // Other tests have some under way too, and a command comes in over such a file.
    is_soon("it hears commands again", || server.say("status").0);
    // Nothing is left of the one that could not start, so its end is not taken for that of the server.
    server.signal(libc::SIGTERM);
    assert_eq!(server.ended().0, Some(0));
}

/// What others have under way is no limit for the first process of a server with all rights of root. Otherwise root in a container could
/// keep it from hearing a command.
#[test]
fn others_cannot_keep_it_from_handing_things_over() {
    let about = fs::read_to_string("/proc/self/status").unwrap();
    let rights = about.lines().find_map(|line| line.strip_prefix("CapEff:")).map(|rights| u64::from_str_radix(rights.trim(), 16).unwrap());
    // Without the right to it, or with one that the kernel does not count, as in many containers, nothing is tested.
    let is_whole = fs::read_to_string("/proc/self/uid_map").unwrap().split_whitespace().eq(["0", "0", "4294967295"]);
    if !is_whole || rights.unwrap_or(0) & 1 << 24 == 0 {
        return;
    }
    let server = Server::of(&behind("free", "ulimit -n 256"), SITE, &[], &[]);
    let _files = [under_way(200), under_way(200)];
    let (is_done, said) = server.say("status");
    assert!(is_done, "{said}");
}

/// A bare folder, or a small container, may have nothing in /proc. Without the rights to hide it, nothing is tested.
#[test]
fn nobody_needs_proc() {
    // SAFETY: the call takes nothing.
    let is_root = unsafe { libc::geteuid() } == 0;
    let hide = || std::process::Command::new("unshare").args(["--mount", "true"]).output();
    if !is_root || !hide().is_ok_and(|output| output.status.success()) {
        return;
    }
    let script = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bare-{}", std::process::id()));
    let hide = "mount -t tmpfs none /proc && exec \"$0\" \"$@\"";
    let text = format!("#!/bin/sh\nexec unshare --mount sh -c '{hide}' '{}' \"$@\"\n", env!("CARGO_BIN_EXE_jetgate"));
    let write = "printf %s \"$1\" > \"$0\" && chmod 755 \"$0\"";
    assert!(std::process::Command::new("sh").args(["-c", write]).arg(&script).arg(text).status().unwrap().success());
    let config = |word: &str| format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nrespond 200 {word}\n}}");
    let mut server = Server::of(&script, &config("first"), &[], &[]);
    assert_eq!(server.get("/"), (200, b"first".to_vec()));
    // Commands do not find a server that cannot say in which container it is, so it hears signals only.
    let first = server.first();
    let after = || fs::read_to_string(format!("/proc/{first}/task/{first}/children")).unwrap();
    let next = |word: &str| {
        let before = after();
        server.write(&config(word));
        server.signal(libc::SIGUSR2);
        is_soon("only the new server is there", || after() != before && after().split_whitespace().count() == 1);
        assert_eq!(server.get("/"), (200, word.as_bytes().to_vec()));
    };
    next("second");
    // The first process goes on, and a stop that comes to it ends the newest server too.
    server.signal(libc::SIGTERM);
    server.ended();
    fs::remove_file(script).unwrap();
}
