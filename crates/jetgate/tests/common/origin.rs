//! An application that answers as a test says.
use super::content;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

pub fn target(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

/// An application that answers as the test says, and remembers what it was asked.
pub struct Origin {
    pub address: SocketAddr,
    pub seen: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    /// The test gets the head of a request and how many came before it for the same target.
    pub fn new(reply: impl Fn(&str, usize, &mut TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = Self { address: listener.local_addr().unwrap(), seen: Arc::default() };
        let (all, reply) = (origin.seen.clone(), Arc::new(reply));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, all, reply) = (stream.unwrap(), all.clone(), reply.clone());
                thread::spawn(move || {
                    stream.set_nodelay(true).unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut head = String::new();
                        while !head.ends_with("\r\n\r\n") {
                            if !matches!(reader.read_line(&mut head), Ok(1..)) {
                                return;
                            }
                        }
                        let Ok(body) = content(&head, &mut reader) else { return };
                        let count = {
                            let mut all = all.lock().unwrap();
                            all.push(format!("{head}{}", String::from_utf8_lossy(&body)));
                            all.iter().filter(|other| target(other) == target(&head)).count() - 1
                        };
                        reply(&head, count, &mut stream);
                    }
                });
            }
        });
        origin
    }

    /// The requests it got for a target.
    pub fn asked(&self, what: &str) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|head| target(head) == what).cloned().collect()
    }

    pub fn count(&self, what: &str) -> usize {
        self.asked(what).len()
    }
}

pub fn reply(stream: &mut TcpStream, status: u16, lines: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {status} Fine\r\n{lines}Content-Length: {}\r\n\r\n", body.len());
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}

/// What an application says about its work.
#[derive(Clone, Default)]
pub struct Notes(Arc<Mutex<Vec<String>>>);

impl Notes {
    #[track_caller]
    pub fn wait(&self, text: &str) {
        let start = Instant::now();
        while !self.0.lock().unwrap().iter().any(|line| line == text) {
            assert!(start.elapsed() < Duration::from_secs(12), "no {text:?} in {:?}", self.0.lock().unwrap());
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// An application that works on its answer for a while, and says how somebody has left it alone meanwhile. The second time it answers at
/// once.
pub fn worker() -> (Origin, Notes) {
    let notes = Notes::default();
    let all = notes.clone();
    let origin = Origin::new(move |head, count, stream| {
        let path = target(head).to_owned();
        let note = |what: &str| all.0.lock().unwrap().push(format!("{path} {what}"));
        if count > 0 {
            return reply(stream, 200, "", b"again");
        }
        note("begins");
        stream.set_read_timeout(Some(Duration::from_millis(if path.contains("short") { 300 } else { 4000 }))).unwrap();
        // Nothing comes unless the server ends the connection.
        if stream.read(&mut [0]).is_ok() {
            return note("was told");
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let is_whole = (0..20).all(|_| {
            thread::sleep(Duration::from_millis(20));
            stream.write_all(format!("8000\r\n{}\r\n", "x".repeat(0x8000)).as_bytes()).is_ok()
        });
        note(if is_whole && stream.write_all(b"0\r\n\r\n").is_ok() { "has finished" } else { "was cut off" });
        stream.set_read_timeout(None).unwrap();
    });
    (origin, notes)
}
