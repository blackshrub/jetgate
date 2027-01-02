//! UDP services: each client has a session with one server, and gets the answers of that one.
mod common;

use common::*;
use std::{
    cell::Cell,
    collections::HashSet,
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    path::PathBuf,
    process::{self, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering::Relaxed},
    },
    thread,
    time::Duration,
};

fn both(test: impl Fn(bool)) {
    [true, false].into_iter().for_each(test);
}

/// Starts a server with one door for connections besides, because the tests wait until it says that such a one is open.
fn begin(config: &str, has_ring: bool) -> Server {
    Server::begin(&format!("{config}tcp://:{} {{\n app 127.0.0.1:9\n}}\n", free()), &[], has_ring)
}

/// A port that nobody has, and that the kernel gives to nobody.
fn free() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 20_000 + (process::id() as u16 % 100 * 100 + NEXT.fetch_add(1, Relaxed)) % 10_000;
        if UdpSocket::bind(("::", port)).is_ok() && TcpListener::bind(("::", port)).is_ok() {
            return port;
        }
    }
}

/// A server that does this with each datagram and its sender.
fn behind(serve: impl Fn(&UdpSocket, &[u8], SocketAddr) + Send + 'static) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut room = vec![0; 65_536];
        loop {
            let (length, from) = socket.recv_from(&mut room).unwrap();
            serve(&socket, &room[..length], from);
        }
    });
    address
}

/// Its answers begin with its name and the port of the session.
fn named(name: &'static str) -> SocketAddr {
    behind(move |socket, bytes, from| {
        let answer = format!("{name} {} {}", from.port(), String::from_utf8_lossy(bytes));
        socket.send_to(answer.as_bytes(), from).unwrap();
    })
}

fn echo() -> SocketAddr {
    behind(|socket, bytes, from| _ = socket.send_to(bytes, from).unwrap())
}

/// It only hears what comes from the address that it asks.
fn client(from: &str, to: &str, port: u16) -> UdpSocket {
    let socket = UdpSocket::bind((from, 0)).unwrap();
    socket.connect((to, port)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket
}

fn hear(client: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut room = vec![0; 65_536];
    let length = client.recv(&mut room)?;
    room.truncate(length);
    Ok(room)
}

/// Returns the name of the server and the port of the session.
fn ask(client: &UdpSocket) -> (String, String) {
    client.send(b"question").unwrap();
    session(&hear(client).expect("there is no answer"))
}

/// The same on a machine whose queues are full. It loses datagrams, so whoever gets no answer asks again.
fn ask_until_heard(client: &UdpSocket) -> (String, String) {
    client.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    let answer = (0..80).find_map(|_| {
        client.send(b"question").unwrap();
        hear(client).ok()
    });
    session(&answer.expect("there is no answer"))
}

fn session(answer: &[u8]) -> (String, String) {
    let words: Vec<&str> = str::from_utf8(answer).unwrap().split(' ').collect();
    assert_eq!(words[2], "question");
    (words[0].to_owned(), words[1].to_owned())
}

/// All that is sent there leaves in pieces of this size.
fn cut(socket: &UdpSocket, size: i32) {
    let (value, length) = ((&raw const size).cast(), size_of_val(&size) as u32);
    // SAFETY: the kernel reads one number.
    assert_eq!(unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_UDP, libc::UDP_SEGMENT, value, length) }, 0);
}

#[test]
fn a_question_is_answered_from_the_address_that_it_went_to() {
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("udp://:{port} {{\n app {}\n}}\n", named("one")), has_ring);
        for to in ["127.0.0.1", "127.0.0.2"] {
            assert_eq!(ask(&client("127.0.0.1", to, port)).0, "one");
        }
        assert_eq!(ask(&client("::1", "::1", port)).0, "one");
    });
}

#[test]
fn servers_take_turns_and_a_client_stays_with_its_own() {
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("udp://:{port} {{\n app {}, {}\n}}\n", named("one"), named("two")), has_ring);
        let mut names = HashSet::new();
        for _ in 0..64 {
            let client = client("127.0.0.1", "127.0.0.1", port);
            let first = ask(&client);
            assert_eq!(ask(&client), first);
            names.insert(first.0);
        }
        assert_eq!(names.len(), 2);
    });
}

#[test]
fn the_first_question_finds_the_server_that_is_there() {
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("udp://:{port} {{\n app 127.0.0.1:{}, {}\n}}\n", free(), named("two")), has_ring);
        for _ in 0..8 {
            assert_eq!(ask(&client("127.0.0.1", "127.0.0.1", port)).0, "two");
        }
    });
}

#[test]
fn a_session_ends_with_its_answers_or_with_silence() {
    both(|has_ring| {
        for (line, pause) in [("answers 1", 0), ("timeout idle 1s", 2100), ("answers 2", 0)] {
            let port = free();
            let server = begin(&format!("udp://:{port} {{\n app {}\n {line}\n log streams.log\n}}\n", named("one")), has_ring);
            let client = client("127.0.0.1", "127.0.0.1", port);
            let first = ask(&client);
            thread::sleep(Duration::from_millis(pause));
            let second = ask(&client);
            if line == "answers 2" {
                assert_eq!(first, second);
            } else {
                // The next session may have the same port as this one, but it has a line of its own in the log.
                has(&server.written("streams.log", "end="), &[" in=8 out="]);
            }
        }
    });
}

#[test]
fn datagrams_arrive_whole_and_in_order() {
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("udp://:{port} {{\n app {}\n}}\n", echo()), has_ring);
        let client = client("127.0.0.1", "127.0.0.1", port);
        let filled = |size: usize, number: usize| (0..size).map(|at| (at * 7 + number) as u8).collect::<Vec<u8>>();
        for window in 0..125 {
            let all: Vec<_> = (0..16).map(|number| filled(1200, window * 16 + number)).collect();
            all.iter().for_each(|one| assert_eq!(client.send(one).unwrap(), 1200));
            all.iter().for_each(|one| assert!(hear(&client).unwrap() == *one));
        }
        for size in [1, 2, 0, 1472, 1473, 9000, 30_000, 60_000, 0, 1] {
            client.send(&filled(size, 1)).unwrap();
            assert!(hear(&client).unwrap() == filled(size, 1), "{size}");
        }
    });
}

#[test]
fn datagrams_that_the_kernel_puts_together_keep_their_borders() {
    both(|has_ring| {
        let port = free();
        let app = behind(|socket, bytes, from| {
            cut(socket, 1000);
            socket.send_to(bytes, from).unwrap();
        });
        let _server = begin(&format!("udp://:{port} {{\n app {app}\n}}\n"), has_ring);
        let client = client("127.0.0.1", "127.0.0.1", port);
        cut(&client, 1200);
        assert_eq!(client.send(&[7; 6100]).unwrap(), 6100);
        let sizes: Vec<usize> = (0..11).map(|_| hear(&client).unwrap().len()).collect();
        assert_eq!(sizes, [1000, 200, 1000, 200, 1000, 200, 1000, 200, 1000, 200, 100]);
    });
}

#[test]
fn whoever_is_denied_gets_no_answer() {
    both(|has_ring| {
        let port = free();
        let site = format!("udp://:{port} {{\n app {}\n answers 1\n deny 127.0.0.3\n log streams.log\n}}\n", named("one"));
        let server = begin(&site, has_ring);
        let denied = client("127.0.0.3", "127.0.0.1", port);
        denied.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        for _ in 0..20 {
            denied.send(b"question").unwrap();
        }
        assert!(hear(&denied).is_err());
        assert_eq!(ask(&client("127.0.0.1", "127.0.0.1", port)).0, "one");
        // Nobody fills the disk with datagrams that are refused. A minute may have begun in the meantime.
        let log = server.written("streams.log", "end=application");
        assert!((1..=2).contains(&log.matches("end=denied").count()), "{log}");
    });
}

/// Runs a test again in a network of its own, in which the kernel has only so many ports to give. Returns true in there. Nothing happens if
/// nobody may make such a network here.
fn has_few_ports(test: &str, count: u16) -> bool {
    if env::var_os("FEW_PORTS").is_some() {
        return true;
    }
    let works =
        |flag: &&str| Command::new("unshare").args([flag, "true"]).stderr(Stdio::null()).status().is_ok_and(|status| status.success());
    if let Some(flag) = ["-n", "-rn"].into_iter().find(works) {
        let range = format!("{} {}", 50_000, 50_000 + count - 1);
        let script = format!("ip link set lo up && echo {range} > /proc/sys/net/ipv4/ip_local_port_range && exec \"$0\" --exact {test}");
        let again =
            Command::new("unshare").args([flag, "sh", "-c", &script]).arg(env::current_exe().unwrap()).env("FEW_PORTS", "1").output();
        let again = again.unwrap();
        assert!(again.status.success(), "{}{}", String::from_utf8_lossy(&again.stdout), String::from_utf8_lossy(&again.stderr));
    }
    false
}

/// Many clients of one address, with ports that the kernel gives to nobody.
fn crowd(from: IpAddr, port: u16, count: u16) -> impl Iterator<Item = UdpSocket> {
    (0..count).map(move |number| {
        let socket = UdpSocket::bind((from, 40_000 + number)).unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        socket
    })
}

#[test]
fn a_flood_leaves_ports_for_others() {
    if !has_few_ports("a_flood_leaves_ports_for_others", 100) {
        return;
    }
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("workers 1\nudp://:{port} {{\n app {}\n}}\n", echo()), has_ring);
        let mut crowd: Vec<_> = crowd([127, 0, 0, 1].into(), port, 150).collect();
        for client in &mut crowd {
            client.send(b"question").unwrap();
            assert_eq!(hear(client).expect("a client of the crowd got no answer"), b"question");
        }
        UdpSocket::bind("127.0.0.1:0").expect("another program gets no port");
    });
}

#[test]
fn a_flood_ends_only_its_own_sessions() {
    if !has_few_ports("a_flood_ends_only_its_own_sessions", 100) {
        return;
    }
    both(|has_ring| {
        let (port, slow) = (free(), free());
        let sites = [(port, named("one")), (slow, late(Duration::from_millis(700)))];
        let sites = sites.map(|(port, app)| format!("udp://:{port} {{\n app {app}\n}}\n")).concat();
        let _server = begin(&format!("workers 1\n{sites}"), has_ring);
        let faithful = client("127.0.0.2", "127.0.0.1", port);
        let first = ask(&faithful);
        assert_eq!(ask(&faithful), first);

        // One stranger with many ports does not even push out somebody who waits for a first answer.
        let waiting = client("127.0.0.3", "127.0.0.1", slow);
        waiting.send(b"question").unwrap();
        crowd([127, 0, 0, 1].into(), port, 300).for_each(|client| _ = client.send(b"question").unwrap());
        assert_eq!(hear(&waiting).expect("the flood has ended a session of somebody else"), b"question");
        assert_eq!(ask(&faithful), first);

        // Whoever invents addresses does not see the answers, and does not push out somebody who does.
        for number in 0..300u16 {
            let from = IpAddr::from([127, 1, (number / 250) as u8, (number % 250) as u8 + 1]);
            crowd(from, port, 1).for_each(|client| _ = client.send(b"question").unwrap());
        }
        assert_eq!(ask(&faithful), first);
    });
}

#[test]
fn a_flood_of_long_datagrams_leaves_room_for_a_new_client() {
    both(|has_ring| {
        let port = free();
        // It says nothing to those who send anything else.
        let app = behind(|socket, bytes, from| {
            if bytes == b"question" {
                socket.send_to(bytes, from).unwrap();
            }
        });
        let _server = begin(&format!("workers 1\nudp://:{port} {{\n app {app}\n}}\n"), has_ring);
        // Ever shorter ones take the room that the long ones leave, down to the last byte.
        for (length, count) in [(60_000, 300), (6000, 12), (600, 12), (6, 12), (1, 12)] {
            for _ in 0..count {
                client("127.0.0.1", "127.0.0.1", port).send(&vec![0; length]).unwrap();
                thread::sleep(Duration::from_micros(500));
            }
        }
        // A busy kernel drops datagrams as well, so one of ten clients is enough.
        let new: Vec<_> = (0..10).map(|_| client("127.0.0.2", "127.0.0.1", port)).collect();
        new.iter().for_each(|client| _ = client.send(b"question").unwrap());
        let has_answer = new.iter().any(|client| {
            client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            hear(client).is_ok_and(|answer| answer == b"question")
        });
        assert!(has_answer, "no new client got an answer to its first datagram");
    });
}

#[test]
fn an_answer_that_comes_too_late_reaches_nobody() {
    if !has_few_ports("an_answer_that_comes_too_late_reaches_nobody", 16) {
        return;
    }
    both(|has_ring| {
        let port = free();
        let app = behind(|socket, bytes, from| {
            if bytes == b"mine" {
                let socket = socket.try_clone().unwrap();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(1700));
                    socket.send_to(b"an answer for one", from).unwrap();
                });
            }
        });
        let _server = begin(&format!("workers 1\nudp://:{port} {{\n app {app}\n timeout idle 1s\n}}\n"), has_ring);
        crowd([127, 0, 0, 2].into(), port, 1).for_each(|client| _ = client.send(b"mine").unwrap());
        thread::sleep(Duration::from_millis(1300));
        // The session is over by now. These take most of the ports that are left.
        let others: Vec<_> = crowd([127, 0, 0, 1].into(), port, 11).collect();
        others.iter().for_each(|client| _ = client.send(b"yours").unwrap());
        thread::sleep(Duration::from_millis(600));
        for client in &others {
            client.set_nonblocking(true).unwrap();
            assert!(hear(client).is_err(), "somebody got the answer for another client");
        }
    });
}

#[test]
fn tcp_and_udp_share_a_port_and_a_block() {
    both(|has_ring| {
        let port = free();
        // Somebody else may have the port of the first one for TCP.
        let (app, listener) = (0..50).map(|_| named("one")).find_map(|app| Some((app, TcpListener::bind(app).ok()?))).unwrap();
        thread::spawn(move || listener.incoming().for_each(|stream| stream.unwrap().write_all(b"over TCP").unwrap()));
        let _server = begin(&format!("tcp://:{port} udp://:{port} {{\n app {app}\n}}\n"), has_ring);
        assert_eq!(ask(&client("127.0.0.1", "127.0.0.1", port)).0, "one");
        let mut said = String::new();
        TcpStream::connect((IpAddr::from([127, 0, 0, 1]), port)).unwrap().read_to_string(&mut said).unwrap();
        assert_eq!(said, "over TCP");
    });
}

#[test]
fn a_new_configuration_leaves_sessions_as_they_are() {
    both(|has_ring| {
        let (port, other, one, two) = (free(), free(), named("one"), named("two"));
        let site = |port: u16, app: SocketAddr| format!("udp://:{port} {{\n app {app}\n}}\n");
        let server = begin(&site(port, one), has_ring);
        let change = |config: &str| {
            let (is_done, said) = server.change(config);
            assert!(is_done, "{said}");
        };
        let before = client("127.0.0.1", "127.0.0.1", port);
        let first = ask(&before);
        change(&(site(port, two) + &site(other, two)));
        assert_eq!(ask(&before), first);
        for port in [port, other] {
            assert_eq!(ask(&client("127.0.0.1", "127.0.0.1", port)).0, "two");
        }
        // Another program can have a port that is gone.
        change(&site(other, two));
        let is_closed = || {
            UdpSocket::bind(("0.0.0.0", port)).is_ok() || {
                thread::sleep(Duration::from_millis(20));
                false
            }
        };
        assert!((0..100).any(|_| is_closed()));
        change(&site(port, one));
        assert_eq!(ask(&client("127.0.0.1", "127.0.0.1", port)).0, "one");
    });
}

#[test]
fn a_reply_after_the_idle_time_does_not_revive_a_session() {
    both(|has_ring| {
        let app = late(Duration::from_millis(30));
        let port = free();
        let server = begin(&format!("udp://:{port} {{\n app {app}\n answers 1\n timeout idle 10ms\n log streams.log\n}}\n"), has_ring);
        let socket = client("127.0.0.1", "127.0.0.1", port);
        socket.send(b"question").unwrap();
        let log = server.written("streams.log", "end=");
        assert!(log.contains("in=8 out=0 ") && log.contains("end=idle"), "{log}");
        socket.set_nonblocking(true).unwrap();
        assert_eq!(socket.recv(&mut [0; 32]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    });
}

/// Answers each question after this time.
fn late(time: Duration) -> SocketAddr {
    behind(move |socket, bytes, from| {
        let (socket, bytes) = (socket.try_clone().unwrap(), bytes.to_vec());
        thread::spawn(move || {
            thread::sleep(time);
            socket.send_to(&bytes, from).unwrap();
        });
    })
}

#[test]
fn no_question_is_lost_while_another_server_takes_over() {
    both(|has_ring| {
        let port = free();
        let app = late(Duration::from_millis(300));
        let mut server = begin(&format!("udp://127.0.0.1:{port} {{\n app {app}\n timeout idle 2s\n log streams.log\n}}\n"), has_ring);
        let is_over = Arc::new(AtomicBool::new(false));
        // One of them has always asked something when the servers change, and gets its answer from the one that it has asked.
        let clients: Vec<_> = (0..8)
            .map(|number| {
                let is_over = is_over.clone();
                thread::spawn(move || {
                    let client = client("127.0.0.1", "127.0.0.1", port);
                    let mut count = 0;
                    while !is_over.load(Relaxed) {
                        count += 1;
                        let question = format!("{number} {count}");
                        client.send(question.as_bytes()).unwrap();
                        let answer = hear(&client).unwrap_or_else(|e| panic!("{question}: {e}"));
                        assert_eq!(String::from_utf8(answer).unwrap(), question);
                    }
                    count
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(400));
        for _ in 0..3 {
            let (is_done, said) = server.restart();
            assert!(is_done, "{said}");
            thread::sleep(Duration::from_millis(400));
        }
        is_over.store(true, Relaxed);
        clients.into_iter().for_each(|client| assert!(client.join().unwrap() > 4));
        // Those of all servers end, and each has its line.
        let lines = || fs::read_to_string(server.folder.join("streams.log")).unwrap_or_default();
        let is_quiet = || lines().matches("end=idle").count() == 32;
        assert!((0..100).any(|_| is_quiet() || (thread::sleep(Duration::from_millis(50)), false).1), "{}", lines());
    });
}

#[test]
fn a_port_goes_back_when_the_next_server_falls_over() {
    both(|has_ring| {
        let (port, other) = (free(), free());
        let site = |port: u16, name| format!("udp://127.0.0.1:{port} {{\n app {}\n}}\n", named(name));
        let mut server = begin(&site(port, "one"), has_ring);
        let first = server.number;
        let client = client("127.0.0.1", "127.0.0.1", port);
        assert_eq!(ask(&client).0, "one");
        // The next one has another port, and this one is closed.
        let door = format!("tcp://:{} {{\n app 127.0.0.1:9\n}}\n", free());
        server.write(&(site(other, "two") + &door));
        assert!(server.restart().0);
        assert_eq!(ask(&self::client("127.0.0.1", "127.0.0.1", other)).0, "two");
        let is_closed =
            || client.send(b"question").is_err() || client.recv(&mut [0; 99]).is_err_and(|e| e.kind() != io::ErrorKind::WouldBlock);
        assert!((0..100).any(|_| is_closed()));
        server.signal(libc::SIGKILL);
        assert!(server.logged("The new server has fallen over, and the one before goes on."));
        server.number = first;
        assert_eq!(ask(&self::client("127.0.0.1", "127.0.0.1", port)).0, "one");
    });
}

#[test]
fn an_answer_that_is_still_to_come_is_waited_for_at_the_end() {
    both(|has_ring| {
        let port = free();
        let app = late(Duration::from_millis(500));
        let mut server = begin(&format!("udp://127.0.0.1:{port} {{\n app {app}\n answers 1\n}}\n"), has_ring);
        let client = client("127.0.0.1", "127.0.0.1", port);
        client.send(b"question").unwrap();
        thread::sleep(Duration::from_millis(100));
        server.signal(libc::SIGTERM);
        assert_eq!(hear(&client).unwrap(), b"question");
        assert!(server.ended().1 < Duration::from_secs(3));
    });
}

#[test]
fn a_server_that_has_gone_silent_is_left_out() {
    both(|has_ring| {
        let port = Cell::new(free());
        let nobody = UdpSocket::bind("127.0.0.1:0").unwrap();
        // It answers questions, and nothing else.
        let picky = behind(|socket, bytes, from| _ = (bytes == b"question").then(|| socket.send_to(b"picky 1 question", from).unwrap()));
        let site = |app| {
            format!(
                "udp://127.0.0.1:{} {{\n app {app} pause 10m, {} failures 0\n answers 1\n timeout idle 1s\n}}\n",
                port.get(),
                named("two")
            )
        };
        let begin_to_ask = || {
            let client = client("127.0.0.1", "127.0.0.1", port.get());
            client.send(b"question").unwrap();
            client
        };
        let server = begin(&site(nobody.local_addr().unwrap()), has_ring);
        // Whoever comes to the silent one gets nothing, and the others hear of it.
        let clients: Vec<_> = (0..8).map(|_| begin_to_ask()).collect();
        assert!(server.logged("no answer within 1s"));
        nobody.set_nonblocking(true).unwrap();
        let is_asked = || nobody.recv(&mut [0; 64]).is_ok();
        while is_asked() {}
        for _ in 0..16 {
            // On a busy machine an answer may take longer than the second that a session waits for it. Then the client asks again.
            let answer = (0..12).find_map(|_| hear(&begin_to_ask()).ok()).expect("there is no answer");
            assert!(answer.starts_with(b"two "));
        }
        assert!(!is_asked(), "the silent server got another question");
        let has_answer = |client: &&UdpSocket| client.set_nonblocking(true).is_ok() && hear(client).is_ok();
        assert!(clients.iter().filter(has_answer).count() < 8);
        drop(server);
        // The kernel gives the port of a server that was killed back late.
        port.set(free());
        // Nobody can have a server left out with something that it does not answer.
        let server = begin(&site(picky), has_ring);
        for _ in 0..3 {
            for _ in 0..8 {
                client("127.0.0.1", "127.0.0.1", port.get()).send(b"nonsense").unwrap();
            }
            for _ in 0..12 {
                thread::sleep(Duration::from_millis(100));
                ask(&client("127.0.0.1", "127.0.0.1", port.get()));
            }
        }
        let names: HashSet<_> = (0..16).map(|_| ask(&client("127.0.0.1", "127.0.0.1", port.get())).0).collect();
        assert_eq!(names.len(), 2);
        assert!(!server.log.lock().unwrap().contains("no answer"));
    });
}

#[test]
fn each_session_has_a_line_in_the_log() {
    both(|has_ring| {
        let app = named("one");
        let nobody = SocketAddr::from(([127, 0, 0, 1], free()));
        for (lines, end) in [("answers 1", "application"), ("deny 127.0.0.1", "denied"), ("idle 1s", "idle"), ("", "unreachable")] {
            let (port, app) = (free(), if end == "unreachable" { nobody } else { app });
            let server = begin(&format!("udp://:{port} {{\n app {app}\n {lines}\n log streams.log\n}}\n"), has_ring);
            let client = client("127.0.0.1", "127.0.0.1", port);
            client.send(b"question").unwrap();
            let log = server.written("streams.log", &format!("end={end}"));
            let (name, answer) = if end == "denied" { ("-".to_owned(), 0) } else { (app.to_string(), if app == nobody { 0 } else { 18 }) };
            assert!(log.starts_with("127.0.0.1 - - ["), "{log}");
            assert!(log.contains(&format!("\"-\" {name} in=8 out={answer} time=")), "{log}");
        }
    });
}

/// How many files and sockets the servers of this test have open.
fn open_files() -> usize {
    let own = format!("PPid:\t{}", process::id());
    let is_own = |path: &PathBuf| fs::read_to_string(path.join("status")).is_ok_and(|about| about.lines().any(|line| line == own));
    let servers = fs::read_dir("/proc").unwrap().flatten().map(|entry| entry.path()).filter(is_own);
    servers.map(|path| fs::read_dir(path.join("fd")).unwrap().count()).sum()
}

#[test]
#[ignore = "takes half of the ports of a machine: unshare --net sh -c 'ip link set lo up; ulimit -n 100000; cargo test --test udp -- --ignored'"]
fn many_clients_do_not_fill_the_memory() {
    both(|has_ring| {
        let port = free();
        let _server = begin(&format!("workers 1\nudp://:{port} {{\n app {}\n}}\n", named("one")), has_ring);
        let faithful = client("127.0.0.1", "127.0.0.1", port);
        let first = ask_until_heard(&faithful);
        for number in 0..40_000u32 {
            let from = (IpAddr::from([127, 1, (number / 4000) as u8, 1]), 10_000 + (number % 4000) as u16);
            UdpSocket::bind(from).unwrap().send_to(b"question", ("127.0.0.1", port)).unwrap();
            if number % 250 == 0 {
                assert_eq!(ask_until_heard(&faithful), first);
            }
        }
        let open = open_files();
        // Room is made for a thousand at once.
        assert!((15_000..17_000).contains(&open), "{open}");
        assert_eq!(ask_until_heard(&faithful), first);
        assert_eq!(ask_until_heard(&client("127.0.0.1", "127.0.0.1", port)).0, "one");
    });
}
