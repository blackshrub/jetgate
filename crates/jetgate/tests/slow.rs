//! Checks that an application is free for others while a visitor is slow.
mod common;

use common::{authority::*, forms::open, origin::*, *};
use rustls::{ClientConnection, StreamOwned};
use std::{
    env,
    ffi::CString,
    fs,
    io::{BufRead, BufReader, Read, Write},
    mem::MaybeUninit,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{fd::FromRawFd, unix::fs::PermissionsExt},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// A visitor who has asked for something, and does not read yet.
fn visitor(server: &Server, target: &str, more: &str) -> TcpStream {
    let mut stream = server.connect();
    hold_little(&stream, libc::SO_RCVBUF);
    stream.write_all(request(target, &format!("{more}Connection: close\r\n")).as_bytes()).unwrap();
    stream
}

fn rest(mut stream: impl Read) -> Vec<u8> {
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    parts(&answer).1
}

/// Time enough for the server to notice that nobody reads.
fn wait() {
    thread::sleep(Duration::from_millis(1500));
}

#[test]
fn an_application_does_not_wait_for_a_visitor() {
    let (origin, notes) = large_answers();
    for (kind, lines, has_ring) in [("ring", "", true), ("epoll", "", false), ("finish", "app-finishes on", true)] {
        let server = Server::begin(
            &format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {}\nbuffer answers 100MB\n{lines}\n}}", origin.address),
            &[],
            has_ring,
        );
        for path in ["length", "chunks"] {
            let target = format!("/{path}/{kind}");
            let stream = visitor(&server, &target, "");
            notes.wait(&format!("{target} is done"));
            assert!(rest(stream) == body(LARGE), "{target}");
        }
    }
}

#[test]
fn a_page_that_is_too_large_for_the_store_waits_too() {
    let (origin, notes) = large_answers();
    let lines = format!("app {}\ncache in pages\ncache 1m\nbuffer answers 100MB", origin.address);
    let server = Server::with(&format!("cache-store pages 1MB\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[]);
    for path in ["/length", "/chunks"] {
        let stream = visitor(&server, path, "");
        notes.wait(&format!("{path} is done"));
        assert!(rest(stream) == body(LARGE), "{path}");
    }
}

#[test]
fn an_encrypted_answer_does_not_hold_it_up_either() {
    let (origin, notes) = large_answers();
    let server = two_sites(&format!("app {}\nbuffer answers 100MB\n", origin.address), "", &[], true);
    for path in ["length", "chunks"] {
        let stream = server.connect();
        hold_little(&stream, libc::SO_RCVBUF);
        let name = "site.test".to_owned().try_into().unwrap();
        let mut stream = StreamOwned::new(ClientConnection::new(client(false, false), name).unwrap(), stream);
        write!(stream, "GET /{path} HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n").unwrap();
        notes.wait(&format!("/{path} is done"));
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        assert!(parts(&answer).1 == body(LARGE), "{path}");
    }
}

#[test]
fn it_waits_if_that_is_wanted() {
    let (origin, notes) = large_answers();
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\napp {0}\n/off/* {{\nbuffer answers off\n}}\n/much/* {{\nbuffer answers 100MB\n}}\n}}",
        origin.address
    );
    let server = Server::with(&config, &[]);
    let wanted = [
        // Only one megabyte waits in memory if nothing is said.
        ("/two/length", "", false),
        ("/two/chunks", "", false),
        ("/off/two/length", "", false),
        ("/off/two/chunks", "", false),
        // The application knows more about this answer.
        ("/much/two/chunks/1", "X-Lines: X-Accel-Buffering: no\r\n", false),
        ("/much/two/length/1", "X-Lines: X-Accel-Buffering: No\r\n", false),
        ("/much/two/chunks/2", "X-Lines: Content-Type: text/event-stream; charset=utf-8\r\n", false),
        ("/much/two/chunks/3", "X-Lines: X-Accel-Buffering: yes\r\n", true),
    ];
    let visitors: Vec<TcpStream> = wanted.iter().map(|(target, more, _)| visitor(&server, target, more)).collect();
    wanted.iter().filter(|(.., is_done)| *is_done).for_each(|(target, ..)| notes.wait(&format!("{target} is done")));
    wait();
    for (target, _, is_done) in wanted {
        assert_eq!(notes.has(&format!("{target} is done")), is_done, "{target}");
    }
    let wanted = body(LARGE).repeat(2);
    for (number, stream) in visitors.into_iter().enumerate() {
        assert!(rest(stream) == wanted, "answer {number}");
    }
}

#[test]
fn nothing_gets_lost_on_the_way_through_a_file() {
    let (origin, _) = large_answers();
    // The file is full again and again.
    let server = Server::answering(&format!("app {}\nbuffer answers 3MB", origin.address), None);
    let wanted = body(LARGE);
    thread::scope(|scope| {
        for path in ["/length", "/chunks"] {
            let (server, wanted) = (&server, &wanted);
            scope.spawn(move || {
                let mut stream = visitor(server, path, "");
                let mut answer = Vec::new();
                let mut piece = vec![0; 700_000];
                // Sometimes the visitor is faster than the application, and sometimes slower.
                for turn in 0.. {
                    if turn % 7 == 0 {
                        thread::sleep(Duration::from_millis(100));
                    }
                    match stream.read(&mut piece).unwrap() {
                        0 => break,
                        count => answer.extend_from_slice(&piece[..count]),
                    }
                }
                assert!(parts(&answer).1 == *wanted, "{path}");
            });
        }
    });
}

#[test]
fn answers_that_get_smaller_wait_too() {
    let text = "All that this application says has been said before. ".repeat(200_000);
    let notes = Notes::default();
    let (all, whole) = (notes.clone(), text.clone());
    let origin = Origin::new(move |_, _, stream| {
        hold_little(stream, libc::SO_SNDBUF);
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Accel-Buffering: yes\r\nConnection: close\r\n\r\n");
        // It says a random number with each line, so that not much is left out.
        let (mut seed, mut said) = (1u32, Vec::new());
        for line in whole.as_bytes().chunks(53) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            said.extend_from_slice(line);
            said.extend_from_slice(format!("{seed:x}\n").as_bytes());
        }
        if stream.write_all(&said).is_err() {
            return;
        }
        all.add("done");
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });
    let server = Server::answering(&format!("app {}\nbuffer answers 100MB", origin.address), None);
    let stream = visitor(&server, "/", "Accept-Encoding: zstd\r\n");
    notes.wait("done");
    let answer = open("zstd", &rest(stream));
    let lines: Vec<&str> = std::str::from_utf8(&answer).unwrap().lines().collect();
    assert!(lines.len() == 200_000 && lines.iter().all(|line| line.starts_with("All that this application")), "{}", lines.len());
}

#[test]
fn without_a_folder_it_goes_on_as_the_visitor_wants() {
    let (origin, notes) = large_answers();
    let config = |folder: &str| {
        let lines = format!("app {}\nbuffer answers 100MB\nbuffer requests unlimited", origin.address);
        format!("temporary-files {folder}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}")
    };
    let server = Server::with(&config("nowhere"), &[]);
    for path in ["/two/length", "/two/chunks"] {
        let stream = visitor(&server, path, "");
        notes.wait_until_stuck(path);
        assert!(!notes.has(&format!("{path} is done")), "{path}");
        assert!(rest(stream) == body(LARGE).repeat(2), "{path}");
    }
    // At its start and with each visitor.
    for part in ["", " (GET example.org/"] {
        let line = format!(
            "for a slow visitor: No such file or directory (os error 2). Applications wait instead. Another folder: temporary-files FOLDER{part}"
        );
        assert!(server.logged(&line), "somebody has to know");
    }
}

/// Runs a test again with a disk of its own for 80 MB, whose folder it returns in there. Nothing happens if nobody may have one here.
fn small_disk(test: &str) -> Option<String> {
    if let Ok(folder) = env::var("SMALL_DISK") {
        return Some(folder);
    }
    let works =
        |flag: &&str| Command::new("unshare").args([flag, "true"]).stderr(Stdio::null()).status().is_ok_and(|status| status.success());
    let flag = ["-m", "-rm"].into_iter().find(works)?;
    let folder = format!("{}/{test}-{}", env!("CARGO_TARGET_TMPDIR"), std::process::id());
    fs::create_dir_all(&folder).unwrap();
    let script = format!("mount -t tmpfs -o size=80m,mode=1777 none \"$SMALL_DISK\" && exec \"$0\" --exact {test}");
    let again =
        Command::new("unshare").args([flag, "sh", "-c", &script]).arg(env::current_exe().unwrap()).env("SMALL_DISK", &folder).output();
    let again = again.unwrap();
    fs::remove_dir(&folder).unwrap();
    assert!(again.status.success(), "{}{}", String::from_utf8_lossy(&again.stdout), String::from_utf8_lossy(&again.stderr));
    None
}

/// How many bytes are free on the disk of this folder, and how many it has.
fn room(folder: &str) -> (u64, u64) {
    let (folder, mut about) = (CString::new(folder).unwrap(), MaybeUninit::<libc::statvfs>::uninit());
    // SAFETY: the name ends with a zero, and the kernel fills in the rest if it says so.
    let about = unsafe {
        assert_eq!(libc::statvfs(folder.as_ptr(), about.as_mut_ptr()), 0);
        about.assume_init()
    };
    (about.f_bavail * about.f_frsize, about.f_blocks * about.f_frsize)
}

#[test]
fn many_slow_visitors_leave_a_tenth_of_the_disk_free() {
    let Some(folder) = small_disk("many_slow_visitors_leave_a_tenth_of_the_disk_free") else { return };
    for is_upload in [false, true] {
        let (origin, notes) = large_answers();
        let lines = format!("app {}\nbuffer answers 100MB\nbuffer requests 100MB", origin.address);
        let server = Server::with(&format!("temporary-files {folder}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[]);
        let upload = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Type: a/b\r\nContent-Length: 50000000\r\n\r\n";
        let ask = |number| {
            if !is_upload {
                return visitor(&server, &format!("/length/{number}"), "");
            }
            let mut stream = server.connect();
            stream.write_all(upload.as_bytes()).unwrap();
            stream
        };
        let visitors: Vec<TcpStream> = (0..40).map(ask).collect();
        // Each of them has less than the disk is looked at for, and together they have four times as much as there is. An upload that
        // finds no room goes on to the application, and its file goes too. So what counts is the moment when the least is free.
        let all = room(&folder).1;
        let least = thread::scope(|scope| {
            for mut stream in visitors.iter().filter(|_| is_upload) {
                stream.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
                scope.spawn(move || stream.write_all(&body(7_500_000)));
            }
            let (start, mut least) = (Instant::now(), all);
            while start.elapsed() < Duration::from_secs(4) {
                least = least.min(room(&folder).0);
                thread::sleep(Duration::from_millis(1));
            }
            least
        });
        assert!(least < all / 2, "the disk is not full, {least} of {all} bytes are free, uploads: {is_upload}");
        assert!(least >= all / 10, "only {least} of {all} bytes are free, uploads: {is_upload}");
        // Nobody keeps the room of those who have gone.
        drop(visitors);
        let start = Instant::now();
        while room(&folder).0 < all / 10 * 9 {
            assert!(start.elapsed() < Duration::from_secs(20), "{:?}", room(&folder));
            thread::sleep(Duration::from_millis(50));
        }
        let stream = visitor(&server, "/length/last", "");
        notes.wait("/length/last is done");
        drop(stream);
    }
}

/// A connection on which little is on its way at any time, as over a slow line.
fn narrow(server: &Server) -> TcpStream {
    // SAFETY: the calls only read what is passed, and nobody else has this socket.
    let stream = unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let bytes = 536;
        assert_eq!(libc::setsockopt(socket, libc::IPPROTO_TCP, libc::TCP_MAXSEG, (&raw const bytes).cast(), 4), 0);
        let SocketAddr::V4(to) = server.address else { panic!("{}", server.address) };
        let place = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: to.port().to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(*to.ip()).to_be() },
            sin_zero: [0; 8],
        };
        assert_eq!(libc::connect(socket, (&raw const place).cast(), size_of_val(&place) as u32), 0);
        TcpStream::from_raw_fd(socket)
    };
    hold_little(&stream, libc::SO_RCVBUF);
    stream
}

/// Some programs say after their request that they send nothing more, and mean only that.
#[test]
fn whoever_sends_nothing_more_gets_the_whole_answer() {
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "", &body(1_000_000)));
    for has_ring in [true, false] {
        let config = format!("workers 1\nexample.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}\n}}", origin.address);
        let server = Server::begin(&config, &[], has_ring);
        for _ in 0..3 {
            let mut stream = narrow(&server);
            stream.write_all(request("/", "").as_bytes()).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            wait();
            let (mut answer, mut piece) = (Vec::new(), [0; 16384]);
            while let Ok(length @ 1..) = stream.read(&mut piece) {
                answer.extend_from_slice(&piece[..length]);
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(parts(&answer).1.len(), 1_000_000, "{has_ring}");
        }
    }
}

#[test]
fn whoever_leaves_holds_up_nobody() {
    let (origin, notes) = large_answers();
    let server = Server::answering(&format!("app {}\nbuffer answers 3MB\n/finish/* {{\napp-finishes on\n}}", origin.address), None);
    for path in ["length", "chunks"] {
        for (start, end) in [("/finish", "is done"), ("/ten", "was cut off")] {
            let target = format!("{start}/{path}");
            let stream = visitor(&server, &target, "");
            wait();
            drop(stream);
            notes.wait(&format!("{target} {end}"));
        }
    }
}

/// An application that says when a request has begun, and answers with what it got.
fn listener() -> (std::net::SocketAddr, Notes) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (address, notes) = (listener.local_addr().unwrap(), Notes::default());
    let all = notes.clone();
    thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let (mut stream, all) = (stream.unwrap(), all.clone());
            all.add(&format!("connection {}", n + 1));
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if !matches!(reader.read_line(&mut head), Ok(1..)) {
                            return;
                        }
                    }
                    all.add(&format!("{} has begun", target(&head)));
                    let Ok(body) = content(&head, &mut reader) else { return };
                    let is_right = body == common::body(body.len());
                    let kind = if head.to_lowercase().contains("transfer-encoding: chunked") { "chunked" } else { "with a length" };
                    reply(&mut stream, 200, "", format!("{} bytes {kind}, {is_right}", body.len()).as_bytes());
                }
            });
        }
    });
    (address, notes)
}

/// Sends the head and half of a body, waits until the test says so, and sends the rest.
fn upload(server: &Server, target: &str, size: usize, has_length: bool, between: impl FnOnce()) -> String {
    let body = body(size);
    let (line, body) = match has_length {
        true => (format!("Content-Length: {size}"), body),
        false => ("Transfer-Encoding: chunked".to_owned(), chunked(&body, 50_000)),
    };
    let mut stream = server.connect();
    let head = format!("POST {target} HTTP/1.1\r\nHost: example.org\r\nContent-Type: a/b\r\nConnection: close\r\n{line}\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let (first, second) = body.split_at(body.len() / 2);
    stream.write_all(first).unwrap();
    between();
    stream.write_all(second).unwrap();
    String::from_utf8(rest(stream)).unwrap()
}

#[test]
fn a_copy_does_not_hold_up_a_streamed_upload() {
    let (address, notes) = listener();
    let (got, received) = mpsc::channel();
    let second = Origin::new(move |head, _, stream| {
        got.send(target(head).to_owned()).unwrap();
        reply(stream, 200, "", b"");
    });
    let server = Server::answering(&format!("app {address}\nbuffer requests off\ncopy {}", second.address), None);
    for has_length in [true, false] {
        let target = format!("/copy/{has_length}");
        let size = 150_000;
        let answer = upload(&server, &target, size, has_length, || {
            notes.wait(&format!("{target} has begun"));
            assert_eq!(second.count(&target), 0);
        });
        let kind = if has_length { "with a length" } else { "chunked" };
        assert_eq!(answer, format!("{size} bytes {kind}, true"));
        assert_eq!(received.recv_timeout(PATIENCE).unwrap(), target);
        let copies = second.asked(&target);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].split_once("\r\n\r\n").unwrap().1, String::from_utf8_lossy(&body(size)));
    }
}

#[test]
fn an_upload_that_waits_for_its_end_is_not_held_in_memory_for_its_copy() {
    let (address, _) = listener();
    let (got, received) = mpsc::channel();
    let second = Origin::new(move |head, _, stream| {
        got.send(target(head).to_owned()).unwrap();
        reply(stream, 200, "", b"");
    });
    let server = Server::answering(&format!("upload 100MB\napp {address}\nbuffer requests 100MB\ncopy {}", second.address), None);
    assert_eq!(upload(&server, "/first", 1000, true, || ()), "1000 bytes with a length, true");
    assert_eq!(received.recv_timeout(PATIENCE).unwrap(), "/first");
    let before = server.memory();
    for has_length in [true, false] {
        let target = format!("/copy/{has_length}");
        let size = 32 << 20;
        let answer = upload(&server, &target, size, has_length, || {
            for _ in 0..50 {
                let held = server.memory().saturating_sub(before);
                assert!(held < 8 << 10, "{held} KB for the first half of an upload of {size} bytes");
                thread::sleep(Duration::from_millis(10));
            }
        });
        // It is whole before the application gets it, so its length is known.
        assert_eq!(answer, format!("{size} bytes with a length, true"));
        assert_eq!(received.recv_timeout(PATIENCE).unwrap(), target);
        let copies = second.asked(&target);
        assert!(copies.len() == 1 && copies[0].split_once("\r\n\r\n").unwrap().1 == String::from_utf8_lossy(&body(size)), "another body");
    }
}

#[test]
fn an_application_gets_a_request_once_it_is_whole() {
    let (address, notes) = listener();
    let lines = "/off/* {\nbuffer requests off\n}\n/some/* {\nbuffer requests 2MB\n}\n/all/* {\nbuffer requests unlimited\n}";
    for has_ring in [true, false] {
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp {address}\n{lines}\n}}");
        let server = Server::begin(&config, &[], has_ring);
        for (path, size, has_length, is_held) in [
            // Without a word about it: up to 1 MB if the length is known.
            ("/usual", 900_000, true, true),
            ("/usual", 3_000_000, true, false),
            ("/usual", 900_000, false, false),
            ("/off", 900_000, true, false),
            ("/off", 900_000, false, false),
            ("/some", 1_900_000, true, true),
            ("/some", 1_900_000, false, true),
            ("/some", 9_000_000, true, false),
            ("/all", 20_000_000, true, true),
            ("/all", 20_000_000, false, true),
        ] {
            let target = format!("{path}/{size}/{has_length}/{has_ring}");
            let has_begun = format!("{target} has begun");
            let answer = upload(&server, &target, size, has_length, || match is_held {
                true => {
                    thread::sleep(Duration::from_millis(300));
                    assert!(!notes.has(&has_begun), "{target}");
                }
                false => notes.wait(&has_begun),
            });
            let kind = if has_length || is_held { "with a length" } else { "chunked" };
            assert_eq!(answer, format!("{size} bytes {kind}, true"), "{target}");
        }
        // Half of it is more than what is held, so the rest follows as it comes.
        let answer = upload(&server, &format!("/some/more/{has_ring}"), 9_000_000, false, || {
            notes.wait(&format!("/some/more/{has_ring} has begun"));
        });
        assert_eq!(answer, "9000000 bytes chunked, true");
    }
}

/// Firefox shows an answer only after it has sent everything.
#[test]
fn a_client_may_finish_what_nobody_wants() {
    let finish = |has_ring| {
        let server = Server::begin("example.org {\nlisten 127.0.0.1:0\nupload 1MB\nrespond 200\n}", &[], has_ring);
        let mut stream = server.connect();
        stream.write_all(b"POST / HTTP/1.1\r\nHost: example.org\r\nContent-Type: a/b\r\nContent-Length: 3000000\r\n\r\n").unwrap();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(300));
            stream.write_all(&[b'a'; 300_000]).unwrap();
        }
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
    };
    thread::scope(|scope| {
        [true, false].map(|has_ring| scope.spawn(move || finish(has_ring))).into_iter().for_each(|it| it.join().unwrap())
    });
}

/// Sends one body after the other through the same connection, some of them with a request right behind them.
fn many_uploads(stream: impl Read + Write, sizes: &[usize]) {
    let mut stream = BufReader::new(stream);
    for (n, &size) in sizes.iter().enumerate() {
        let (body, is_chunked, has_more) = (body(size), n % 3 == 1, n % 2 == 1);
        let line = if is_chunked { "Transfer-Encoding: chunked".to_owned() } else { format!("Content-Length: {size}") };
        let head = format!("POST /{size} HTTP/1.1\r\nHost: site.test\r\nContent-Type: a/b\r\n{line}\r\n\r\n");
        let mut all = [head.as_bytes(), &if is_chunked { chunked(&body, 30_011) } else { body }].concat();
        if has_more {
            all.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: site.test\r\n\r\n");
        }
        // Not all of it is there at once.
        for part in all.chunks(77_003) {
            stream.get_mut().write_all(part).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let (status, said) = next_answer(&mut stream);
        let said = String::from_utf8(said).unwrap();
        assert!(status == 200 && said.starts_with(&format!("{size} bytes ")) && said.ends_with(", true"), "{size}: {status} {said}");
        if has_more {
            assert_eq!(next_answer(&mut stream), (200, b"0 bytes with a length, true".to_vec()), "behind {size}");
        }
    }
}

#[test]
fn bodies_arrive_as_they_were_sent() {
    // Around the sizes where something changes: the buffers, how it is held, and where.
    let sizes = [1, 8_191, 8_192, 8_193, 65_535, 65_537, 131_071, 131_072, 131_073, 300_000, 1_048_575, 1_048_576, 1_048_577, 3_000_000];
    let backwards: Vec<usize> = sizes.iter().rev().copied().collect();
    for (lines, has_ring) in
        [("", true), ("buffer requests off", true), ("buffer requests unlimited", true), ("buffer requests unlimited", false)]
    {
        let (address, notes) = listener();
        let encrypted = two_sites(&format!("app {address}\n{lines}"), "", &[], has_ring);
        let plain = Server::begin(&format!("site.test {{\nlisten 127.0.0.1:0\nrules off\napp {address}\n{lines}\n}}"), &[], has_ring);
        for sizes in [&sizes[..], &backwards] {
            many_uploads(plain.connect(), sizes);
            let name = "site.test".to_owned().try_into().unwrap();
            many_uploads(StreamOwned::new(ClientConnection::new(client(false, false), name).unwrap(), encrypted.connect()), sizes);
        }
        // Two servers with two workers each have at most one for each of them, because one request follows the other.
        assert!(!notes.has("connection 5"), "the connections of the application are used again: {lines}");
    }
}

#[test]
fn bodies_that_the_rules_have_seen_arrive_too() {
    let (address, _notes) = listener();
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 200000\nSecRequestBodyLimitAction ProcessPartial\n\
                 SecRule REQUEST_BODY \"@contains attack\" \"id:1,phase:2,deny,status:403\"";
    let config = format!("site.test {{\nlisten 127.0.0.1:0\nrules own.conf\napp {address}\n}}");
    let server = Server::with(&config, &[("own.conf", rules)]);
    many_uploads(server.connect(), &[100, 9_000, 131_072, 150_000, 199_999, 200_000, 200_001, 900_000, 2_000_000]);
}

#[test]
fn an_upload_that_no_file_takes_goes_on_as_it_comes() {
    let (address, notes) = listener();
    let lines = format!("app {address}\nbuffer requests unlimited");
    let server = Server::with(&format!("temporary-files nowhere\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[]);
    for has_length in [true, false] {
        let target = format!("/{has_length}");
        let answer = upload(&server, &target, 9_000_000, has_length, || notes.wait(&format!("{target} has begun")));
        assert_eq!(answer, format!("9000000 bytes {}, true", if has_length { "with a length" } else { "chunked" }));
    }
    assert!(server.logged("No such file or directory"));
}

fn half_an_upload(times: &str) -> (Server, TcpStream, BufReader<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = Server::answering(&format!("app {address}\nbuffer requests off\n{times}"), None);
    let mut client = server.connect();
    client.write_all(b"POST / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nContent-Length: 8\r\n\r\nabcd").unwrap();
    let mut app = BufReader::new(listener.accept().unwrap().0);
    app.get_ref().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(app.read_line(&mut head).unwrap() > 0);
    }
    let mut part = [0; 4];
    app.read_exact(&mut part).unwrap();
    assert_eq!(&part, b"abcd");
    (server, client, app)
}

#[test]
fn an_informational_response_does_not_end_a_streamed_upload() {
    let (_server, mut client, mut app) = half_an_upload("timeout answer 3s");
    app.get_mut().write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </one.css>\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n").unwrap();
    client.write_all(b"efgh").unwrap();
    let mut part = [0; 4];
    app.read_exact(&mut part).unwrap();
    assert_eq!(&part, b"efgh");
    app.get_mut().write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok").unwrap();
    assert_eq!(next_answer(&mut BufReader::new(client)), (201, b"ok".to_vec()));
}

#[test]
fn the_rest_of_an_early_answer_uses_the_answer_timeout() {
    let (_server, client, mut app) = half_an_upload("timeout body 1s\ntimeout answer 10s");
    app.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 409 Conflict\r\n").unwrap();
    // Leave a gap longer than the body timeout but well within the answer timeout.
    thread::sleep(Duration::from_millis(1800));
    app.get_mut().write_all(b"Content-Length: 4\r\nConnection: close\r\n\r\nbusy").unwrap();
    assert_eq!(next_answer(&mut BufReader::new(client)), (409, b"busy".to_vec()));
}

#[test]
fn an_answer_may_come_before_a_body_from_a_file_has_left() {
    // It answers as soon as it has the head, and reads no more.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let ((sender, told), (done, is_done)) = (mpsc::channel(), mpsc::channel::<()>());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            hold_little(&stream, libc::SO_RCVBUF);
            let mut head = [0; 1000];
            assert!(stream.read(&mut head).unwrap() > 0);
            let _ = stream.write_all(b"HTTP/1.1 403 No\r\nContent-Length: 5\r\nConnection: close\r\n\r\nNever");
            sender.send(()).unwrap();
            // It stays open until the visitor has the answer, as many do.
            let _ = is_done.recv_timeout(PATIENCE);
        }
    });
    let server = Server::answering(&format!("app {address}\nbuffer requests unlimited\ntimeout app-send 3s"), None);
    let mut stream = server.connect();
    let head = format!("POST / HTTP/1.1\r\nHost: example.org\r\nContent-Type: a/b\r\nConnection: close\r\nContent-Length: {LARGE}\r\n\r\n");
    stream.write_all(&[head.as_bytes(), &body(LARGE)].concat()).unwrap();
    told.recv_timeout(PATIENCE).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    assert_eq!(parts(&answer), (403, b"Never".to_vec()));
    drop(done);
}

#[test]
fn files_have_no_names_and_are_gone_with_their_visitors() {
    let (origin, notes) = large_answers();
    let lines = format!("app {}\nbuffer answers 100MB", origin.address);
    let server =
        Server::with(&format!("temporary-files files\nexample.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &[("files/a.txt", "")]);
    let folder = fs::canonicalize(server.folder.join("files")).unwrap();
    // The server gives up its rights. It says at its start that it cannot make files there, and how that can be changed.
    // SAFETY: the call takes nothing.
    if unsafe { libc::geteuid() } == 0 {
        assert!(server.logged(" may not write there. Applications wait instead. Let it with: chown "));
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        let (is_fine, said) = server.say("reload");
        assert!(is_fine && !said.contains("may not write"), "{said}");
    }
    // The sizes of the open files that lie in the folder.
    let open = || {
        let all = fs::read_dir(format!("/proc/{}/fd", server.number)).unwrap();
        all.filter_map(|entry| {
            let fd = entry.unwrap().path();
            if !fs::read_link(&fd).ok()?.starts_with(&folder) {
                return None;
            }
            fs::metadata(fd).ok().map(|file| file.len())
        })
        .collect::<Vec<_>>()
    };
    let stream = visitor(&server, "/chunks", "");
    // The disk can cross its reserve while the application is sending. Check the outcome of this request instead of
    // sampling free space before the first write. The warning may only reach the log once the visitor reads again.
    notes.wait_until_stuck("/chunks");
    // A slow disk holds up the application as well, but not for long.
    let start = std::time::Instant::now();
    while !notes.has("/chunks is done") && start.elapsed() < Duration::from_secs(10) {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1, "only the file that was there");
    let files = open();
    assert!(files.iter().all(|size| *size > 0), "an empty file is still open on the full disk");
    if notes.has("/chunks is done") {
        assert_eq!(files.len(), 1);
        drop(stream);
    } else {
        assert!(rest(stream) == body(LARGE));
        assert!(server.logged(concat!(
            "less than a tenth of the disk is free. Applications wait instead. ",
            "Another folder: temporary-files FOLDER (GET example.org/chunks)"
        )));
    }
    let start = std::time::Instant::now();
    while !open().is_empty() {
        assert!(start.elapsed() < PATIENCE, "the file is still open");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Whoever is slow gets a file of this size as it was, also when it is written over in the meantime.
#[test]
fn a_file_that_is_written_over_arrives_as_it_was() {
    let old = "0123456789abcde\n".repeat(16 * 1024);
    let names: Vec<_> = (0..40).map(|number| format!("www/{number}")).collect();
    let files: Vec<_> = names.iter().map(|name| (&name[..], &old[..])).collect();
    let server = Server::with("* {\nlisten 127.0.0.1:0\nrules off\nfiles www\n}\n", &files);
    let mut stream = server.connect();
    hold_little(&stream, libc::SO_RCVBUF);
    // They are known then, and none of them has been sent often.
    for number in 0..files.len() {
        assert!(server.get(&format!("/{number}")) == (200, old.clone().into_bytes()));
    }
    let asked: String = (0..files.len()).map(|number| request(&format!("/{number}"), "")).collect();
    stream.write_all(asked.as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(300));
    let new = "x".repeat(100_000);
    for name in &names {
        // The same file, with less in it and other bytes.
        fs::write(server.folder.join(name), &new).unwrap();
    }
    let mut reader = BufReader::new(stream);
    for number in 0..files.len() {
        let (status, came) = next_answer(&mut reader);
        let is_whole = came == old.as_bytes() || came == new.as_bytes();
        assert!(status == 200 && is_whole, "file {number}: {status} with {} bytes", came.len());
    }
}

/// A long file leaves straight out of the kernel, after some time from pages that only one worker has, and a short one out of memory. A
/// visitor who does not read makes all of them wait.
#[test]
fn files_arrive_whole_at_a_slow_visitor() {
    let sizes = [100, 32_767, 32_768, 65_536, 262_144, 262_145, 3_000_000];
    let texts = sizes.map(|size| (format!("www/{size}"), "0123456789abcde\n".repeat(size / 16 + 1)[..size].to_owned()));
    let files: Vec<_> = texts.iter().map(|(name, text)| (&name[..], &text[..])).collect();
    let server = Server::with("* {\nlisten 127.0.0.1:0\nrules off\nfiles www\n}\n", &files);
    let (mut asked, mut wanted) = (String::new(), Vec::new());
    for _ in 0..12 {
        for (size, (_, text)) in sizes.iter().zip(&texts) {
            asked += &request(&format!("/{size}"), "");
            wanted.push((200, text.as_bytes().to_vec()));
            // Parts that begin and end somewhere, shorter and longer than what leaves out of the kernel.
            for (from, to) in [(1, size / 2), (size / 3, size - 1)] {
                asked += &request(&format!("/{size}"), &format!("Range: bytes={from}-{to}\r\n"));
                wanted.push((206, text.as_bytes()[from..=to].to_vec()));
            }
        }
    }
    let mut stream = server.connect();
    stream.write_all(asked.as_bytes()).unwrap();
    wait();
    let mut reader = BufReader::new(stream);
    for (number, wanted) in wanted.iter().enumerate() {
        let came = next_answer(&mut reader);
        assert!(came == *wanted, "answer {number}: {} with {} bytes instead of {} with {}", came.0, came.1.len(), wanted.0, wanted.1.len());
    }
}

/// It could go on for a day like this, and keep a connection and a place in memory for all that time.
#[test]
fn a_body_that_only_crawls_is_cut_off() {
    // It answers once it has the whole body.
    let origin = Origin::new(|_, _, stream| reply(stream, 200, "", b"it is here"));
    for (rules, hold) in [("watch", ""), ("off", ""), ("off", "buffer requests 1")] {
        let app = origin.address;
        let lines = format!("listen 127.0.0.1:0\nrules {rules}\ntimeout body 1s\napp {app}\n{hold}");
        let server = Server::with(&format!("example.org {{\n{lines}\n}}"), &[]);
        let send = |part: &'static [u8], pause| {
            let mut stream = server.connect();
            let head =
                "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Type: text/plain\r\nContent-Length: 4000\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).unwrap();
            let mut writer = stream.try_clone().unwrap();
            let sender = thread::spawn(move || {
                for _ in 0..4000 / part.len() {
                    if writer.write_all(part).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(pause));
                }
            });
            let mut answer = Vec::new();
            _ = stream.read_to_end(&mut answer);
            drop(stream);
            sender.join().unwrap();
            String::from_utf8(answer).unwrap()
        };
        // Never silent for a second, and far from done after it.
        let answer = send(b"aaaaaaaaaa", 200);
        assert!(answer.starts_with("HTTP/1.1 408 "), "rules {rules}, {hold}: {answer}");
        // This takes longer than a second too, but it comes to an end.
        let answer = send(&[b'a'; 1000], 400);
        assert!(answer.ends_with("it is here"), "rules {rules}, {hold}: {answer}");
    }
}
