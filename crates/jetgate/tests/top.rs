//! `jetgate top`: whether all is well, and what each site does at this moment.
mod common;
use common::{Application, PATIENCE, Server, ask, has, nobody};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem,
    net::{SocketAddr, TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::Command,
    ptr,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
    time::{Duration, Instant},
};

const RULES: &str = "SecRuleEngine On\nSecRule ARGS:bad \"@streq hidden-word\" \"id:17,phase:1,deny,status:403,msg:'A bad word'\"\n";

/// What the command says while visitors ask for these pages, and whether all is well.
fn shown(server: &Server, targets: &[&str], option: &str) -> (bool, String) {
    let is_done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_done.load(Relaxed) {
                targets.iter().for_each(|target| _ = ask(server, target, ""));
                thread::sleep(Duration::from_millis(5));
            }
        });
        let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["top", option]).arg(&server.folder).output();
        is_done.store(true, Relaxed);
        let run = run.unwrap();
        assert!(run.stderr.is_empty(), "{}", String::from_utf8_lossy(&run.stderr));
        (run.status.success(), String::from_utf8(run.stdout).unwrap())
    })
}

#[test]
fn it_says_whether_all_is_well() {
    let application = Application::start();
    // Nobody listens at port 1. The configuration has no "metrics", so only the command has the requests counted.
    let config = format!(
        "group dead {{\n127.0.0.1:1\ncheck / every 100ms fails 1\n}}\n\
         example.org {{\nlisten 127.0.0.1:0\nrules rules.conf\napp http://{}\n/down/* {{ app dead }}\n}}\n",
        application.address
    );
    let server = Server::with(&config, &[("rules.conf", RULES)]);
    // The store of the refusals opens after the start, and a busy disk may take seconds for it.
    let start = Instant::now();
    while !Command::new(env!("CARGO_BIN_EXE_jetgate")).arg("why").arg(&server.folder).output().unwrap().status.success() {
        assert!(start.elapsed() < PATIENCE, "the store of the refusals does not open");
        thread::sleep(Duration::from_millis(5));
    }

    let (_, said) = shown(&server, &["/", "/?bad=hidden-word"], "--once");
    has(
        &said,
        &[
            " requests/s",
            " refused by the firewall",
            "Requests/s  Errors",
            "\nexample.org ",
            "\nRefused lately",
            "  firewall  127.0.0.1  GET ",
        ],
    );
    assert!(!said.contains('\x1b') && said.lines().all(|line| line.chars().count() <= 100), "{said}");

    let (is_well, said) = shown(&server, &["/", "/down/1"], "--once");
    assert!(!is_well, "{said}");
    has(&said, &[" problems\n! The application 127.0.0.1:1 is down", "\n! example.org has failed to answer "]);

    let (is_well, said) = shown(&server, &["/", "/down/1", "/?bad=hidden-word"], "--json");
    assert!(!is_well, "{said}");
    has(
        &said,
        &[
            "{\"well\":false,\"problems\":[\"The application ",
            "\"name\":\"example.org\",\"requests_per_second\":",
            "\"state\":\"out\"",
            "\"refusals\":[{",
        ],
    );
    assert!(!said.contains("\"errors\":0") && !said.contains("\"refused\":0") && !said.contains("\"p95_ms\":null"), "{said}");
}

/// A connection may have been open for days before somebody looks, and the configuration has no "metrics".
#[test]
fn it_shows_the_services_whose_connections_are_sent_on() {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let there = echo.local_addr().unwrap();
    thread::spawn(move || {
        for stream in echo.incoming().flatten() {
            thread::spawn(move || io::copy(&mut &stream, &mut &stream));
        }
    });
    let [good, dead, closed] = [(); 3].map(|()| nobody());
    let name = |address: SocketAddr| format!("tcp://:{}", address.port());
    let service = |address: SocketAddr, lines: &str| format!("{} {{\nlisten {address}\n{lines}\n}}\n", name(address));
    let config = [
        "http:// {\nlisten 127.0.0.1:0\nrules off\nrespond 200\n}\n",
        &service(good, &format!("app {there}")),
        &service(dead, "app 127.0.0.1:1"),
        &service(closed, &format!("deny all\napp {there}")),
    ]
    .concat();
    let server = Server::with(&config, &[]);
    let mut open = TcpStream::connect(good).unwrap();
    let echoed = |stream: &mut TcpStream| {
        stream.write_all(&[7; 1000]).unwrap();
        stream.read_exact(&mut [0; 1000]).unwrap();
    };
    echoed(&mut open);

    let is_done = AtomicBool::new(false);
    let look = |option: &str, others: &[SocketAddr]| {
        is_done.store(false, Relaxed);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !is_done.load(Relaxed) {
                    others.iter().for_each(|other| _ = TcpStream::connect(other).unwrap().read(&mut [0]));
                    thread::sleep(Duration::from_millis(20));
                }
            });
            let run = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["top", option]).arg(&server.folder).output();
            is_done.store(true, Relaxed);
            let run = run.unwrap();
            (run.status.success(), String::from_utf8(run.stdout).unwrap())
        })
    };
    let (is_well, said) = look("--once", &[]);
    let line = said.lines().find(|line| line.starts_with(&format!("{} ", name(good)))).unwrap_or_else(|| panic!("{said}"));
    assert_eq!(line.split_whitespace().nth(1), Some("1"), "{said}");
    assert!(is_well && said.contains("\nService ") && said.contains("  New/s  Received/s "), "{said}");

    let (is_well, said) = look("--json", &[dead, closed]);
    assert!(!is_well && said.contains(&format!("\"{} has reached no application for ", name(dead))), "{said}");
    let about = |address| said.split("{\"name\":").find(|part| part.starts_with(&format!("\"{}\"", name(address)))).unwrap();
    assert!(about(good).contains("\"open\":1,") && about(good).contains("\"errors\":0,\"refused\":0,"), "{said}");
    assert!(!about(dead).contains("\"errors\":0,") && about(dead).contains("\"refused\":0,"), "{said}");
    assert!(about(closed).contains("\"errors\":0,") && !about(closed).contains("\"refused\":0,"), "{said}");
}

#[test]
fn a_quiet_server_is_well() {
    let application = Application::start();
    let server = Server::start(&application, None);
    let (is_well, said) = shown(&server, &["/"], "--once");
    assert!(is_well && said.starts_with("All is well\n") && !said.contains("Refused lately"), "{said}");
}

/// "kill", or a connection over SSH that breaks: the shell behind it has to get its terminal back.
#[test]
fn a_signal_leaves_the_terminal_as_it_was() {
    let server = Server::with("http:// {\n listen 127.0.0.1:0\n rules off\n respond 200\n}\n", &[]);
    let size = libc::winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut ours, mut theirs) = (0, 0);
    // SAFETY: both numbers and the size belong to us, and the new descriptors to nobody else.
    let (mut ours, theirs) = unsafe {
        assert_eq!(libc::openpty(&raw mut ours, &raw mut theirs, ptr::null_mut(), ptr::null(), &raw const size), 0);
        (File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
    };
    let state = || {
        // SAFETY: the call fills it, and the descriptor is open.
        let state = unsafe {
            let mut state: libc::termios = mem::zeroed();
            assert_eq!(libc::tcgetattr(theirs.as_raw_fd(), &raw mut state), 0);
            state
        };
        (state.c_iflag, state.c_oflag, state.c_lflag)
    };
    let before = state();
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_jetgate"));
        command.arg("top").arg(&server.folder).env("TERM", "xterm");
        // Under "nohup", a program does not end with SIGHUP, and everything that the tests start would inherit that.
        // SAFETY: the call is allowed between fork and exec, and touches nothing else.
        unsafe {
            command.pre_exec(move || {
                libc::signal(signal, libc::SIG_DFL);
                Ok(())
            })
        };
        let mut top = command.stdin(theirs.try_clone().unwrap()).stdout(theirs.try_clone().unwrap()).spawn().unwrap();
        let (mut said, mut bytes) = (String::new(), [0; 4096]);
        let mut read_until = |sign: &str| {
            while !said.contains(sign) {
                let length = ours.read(&mut bytes).unwrap();
                said.push_str(&String::from_utf8_lossy(&bytes[..length]));
            }
        };
        read_until("q ends this");
        assert_ne!(state(), before);
        // SAFETY: the process is a child that nobody has waited for.
        unsafe { libc::kill(top.id() as i32, signal) };
        read_until("\x1b[?25h\x1b[?1049l");
        assert_eq!(top.wait().unwrap().signal(), Some(signal));
        assert_eq!(state(), before);
    }
}
